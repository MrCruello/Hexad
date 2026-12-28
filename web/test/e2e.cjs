// Drives dist/hexad.html from file:// in Chromium and exchanges keys and messages with dist/hexad.jar.
// Usage: node web/test/e2e.cjs [SCREENSHOT_DIR]
const { chromium } = require('playwright');
const { execFileSync } = require('node:child_process');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const root = path.resolve(__dirname, '../..');
const shots = process.argv[2];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hexad-e2e-'));
const file = (n) => path.join(tmp, n);
const PASS = 'correct horse';
fs.writeFileSync(file('pass'), PASS);
fs.writeFileSync(file('word'), 'message word');

function jar(args, code = 0) {
  try {
    const out = execFileSync('java', ['-XX:TieredStopAtLevel=1', '-jar', path.join(root, 'dist/hexad.jar'), ...args, '--home', file('jar'), '--passphrase-file', file('pass')], { stdio: ['ignore', 'pipe', 'pipe'] });
    assert.equal(code, 0, `jar ${args[0]} should have failed`);
    return out;
  } catch (e) {
    if (e.status === undefined || e.status === null || e.status !== code) throw new Error(`jar ${args.join(' ')}: ${e.stderr || e.message}`);
    return null;
  }
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1200, height: 860 }, deviceScaleFactor: 2, acceptDownloads: true });
  const page = await ctx.newPage();
  const problems = [];
  const requests = [];
  page.on('pageerror', (e) => problems.push(`error: ${e.message}`));
  page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) problems.push(`console: ${m.text()}`); });
  ctx.on('request', (r) => { if (!/^(blob|data):/.test(r.url())) requests.push(r.url()); });
  const url = pathToFileURL(path.join(root, 'dist/hexad.html')).href;
  const step = async (name, fn) => { const t = Date.now(); await fn(); console.log(`ok   ${name} (${Date.now() - t} ms)`); };
  const shot = async (name) => { if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`) }); };
  const btn = (name, scope = page) => scope.getByRole('button', { name, exact: true });
  const nav = (name) => page.getByRole('navigation').getByRole('button', { name }).click();
  const dlg = page.getByRole('dialog');
  const save = async (b, name) => { const [d] = await Promise.all([page.waitForEvent('download'), b.click()]); await d.saveAs(file(name)); return d.suggestedFilename(); };

  async function create(name, profile, pass) {
    await btn('New key').click();
    await dlg.getByLabel('Name').fill(name);
    await dlg.getByLabel('Email').fill(`${name.toLowerCase()}@example.org`);
    await dlg.getByLabel('Type').selectOption(profile);
    if (pass) {
      await dlg.getByLabel('Passphrase', { exact: false }).first().fill(pass);
      await dlg.getByLabel('Repeat it').fill(pass);
    } else {
      await btn('Create key', dlg).click();
      await dlg.getByText('tick "Use no passphrase"').waitFor();
      await dlg.getByLabel(/Use no passphrase/).check();
    }
    await btn('Create key', dlg).click();
    await dlg.waitFor({ state: 'detached', timeout: 90000 });
    await page.getByRole('region', { name: new RegExp(name) }).waitFor();
  }

  await step('starts from file://', async () => { await page.goto(url); await page.getByText('No keys yet').waitFor({ timeout: 30000 }); await shot('1-empty'); });
  await step('create ML-DSA-65 key', () => create('Alice', 'mldsa65', PASS));
  await step('create classical key without passphrase', () => create('Bob', 'curve25519', null));
  await shot('2-keys');

  await step('keys survive a reload', async () => {
    await page.reload();
    await nav('Keys');
    assert.equal(await page.locator('.items button').count(), 2);
    await page.getByText('Your keys exist only in this browser').waitFor();
  });

  let alice;
  await step('exchange public keys with the JAR', async () => {
    await page.locator('.items button', { hasText: 'Alice' }).click();
    await save(btn('Save public key'), 'alice.asc');
    alice = jar(['import', file('alice.asc')]).toString().trim();
    assert.match(alice, /^[0-9A-F]{64}$/);
    const carol = jar(['generate', 'mldsa87', 'Carol <carol@example.org>']).toString().trim();
    jar(['export', carol, '--out', file('carol.asc')]);
    await btn('Import').click();
    await dlg.getByLabel('Key text').fill(fs.readFileSync(file('carol.asc'), 'utf8'));
    await btn('Import', dlg).click();
    await page.getByRole('region', { name: /Carol/ }).waitFor();
    assert.match(await page.locator('.facts').innerText(), /ML-DSA-87\+Ed448[^]*Expires\s+Never/);
    assert.equal((await page.locator('.fpr span').allInnerTexts()).join(''), carol);
    await btn('Mark as verified').click();
    await page.getByText('You marked this fingerprint').waitFor();
    await shot('3-carol');
    fs.writeFileSync(file('carol.fpr'), carol);
  });
  const carol = fs.readFileSync(file('carol.fpr'), 'utf8');

  await step('encrypt and sign text here, open it in the JAR', async () => {
    await nav('Encrypt');
    await page.getByLabel('Text to encrypt').fill('Grüße, 世界');
    await page.getByRole('checkbox', { name: /Bob/ }).check();
    await page.getByText('These recipients have classical keys: Bob <bob@example.org>.').waitFor();
    await page.getByRole('checkbox', { name: /Bob/ }).uncheck();
    await page.getByRole('checkbox', { name: /Carol/ }).check();
    await page.getByText('Every recipient key resists').waitFor();
    await page.getByLabel('Sign as').selectOption(alice);
    await page.getByLabel('Passphrase of the signing key').fill('wrong');
    await btn('Encrypt', page.getByRole('main')).click();
    await page.getByText('Wrong passphrase for this key.').waitFor();
    await page.getByLabel('Passphrase of the signing key').fill(PASS);
    await btn('Encrypt', page.getByRole('main')).click();
    const out = page.getByLabel('Result');
    await out.waitFor();
    fs.writeFileSync(file('m.asc'), await out.inputValue());
    await shot('4-encrypt');
    assert.equal(jar(['decrypt', file('m.asc')]).toString(), 'Grüße, 世界');
  });

  await step('open a signed message from the JAR', async () => {
    fs.writeFileSync(file('t.txt'), 'Hello <b>Alice</b>\n');
    jar(['encrypt', file('t.txt'), '--to', alice, '--sign', carol, '--out', file('t.asc')]);
    await nav('Decrypt');
    await page.getByLabel('Message', { exact: true }).fill(fs.readFileSync(file('t.asc'), 'utf8'));
    await page.getByLabel(/Passphrase of Alice/).fill('nope');
    await btn('Decrypt', page.getByRole('main')).click();
    await page.getByText('Wrong passphrase for this key.').waitFor();
    await page.getByLabel(/Passphrase of Alice/).fill(PASS);
    await btn('Decrypt', page.getByRole('main')).click();
    await page.getByText('Valid signature from a verified key').waitFor();
    assert.equal(await page.locator('.out').innerText(), 'Hello <b>Alice</b>\n');
    await page.getByText('Post-quantum.').waitFor();
    await shot('5-decrypt');
  });

  await step('files with a password, both ways', async () => {
    const body = require('node:crypto').randomBytes(3_000_000);
    fs.writeFileSync(file('photo.bin'), body);
    await nav('Encrypt');
    await btn('Files').click();
    await page.locator('input[type=file]').setInputFiles(file('photo.bin'));
    await page.getByLabel(/^Password/).fill('message word');
    await btn('Encrypt', page.getByRole('main')).click();
    await page.getByText('Encrypted.').waitFor();
    assert.equal(await save(btn('Save'), 'p.pgp'), 'photo.bin.pgp');
    jar(['decrypt', file('p.pgp'), '--password-file', file('word'), '--out', file('p.out')]);
    assert.ok(fs.readFileSync(file('p.out')).equals(body));
    jar(['encrypt', file('photo.bin'), '--password-file', file('word'), '--binary', '--out', file('q.pgp')]);
    await nav('Decrypt');
    await btn('File').click();
    await page.locator('input[type=file]').first().setInputFiles(file('q.pgp'));
    await page.getByLabel('Message password').fill('message word');
    await btn('Decrypt', page.getByRole('main')).click();
    await btn('Save as file').waitFor();
    assert.equal(await save(btn('Save as file'), 'q.out'), 'photo.bin');
    assert.ok(fs.readFileSync(file('q.out')).equals(body));
  });

  await step('sign text and files, both ways', async () => {
    await nav('Sign');
    await page.getByLabel('Text to sign').fill('- agreed\nFrom now on');
    await page.getByLabel('Sign as').selectOption(alice);
    await page.getByLabel('Passphrase of the signing key').fill(PASS);
    await btn('Sign', page.getByRole('main')).click();
    const signed = await page.getByLabel('Result').inputValue();
    fs.writeFileSync(file('s.asc'), signed);
    jar(['verify', file('s.asc')]);
    fs.writeFileSync(file('s2.asc'), signed.replace('agreed', 'refused'));
    jar(['verify', file('s2.asc')], 1);
    await nav('Decrypt');
    await page.getByLabel('Message', { exact: true }).fill(signed.replace('agreed', 'refused'));
    await btn('Verify').click();
    await page.getByText('INVALID signature').waitFor();
    jar(['sign', file('photo.bin'), '--sign', carol, '--binary', '--out', file('photo.sig')]);
    await btn('File').click();
    await page.locator('input[type=file]').first().setInputFiles(file('photo.sig'));
    await page.getByLabel(/separate signature/).setInputFiles(file('photo.bin'));
    await btn('Verify').click();
    await page.getByText('Valid signature from a verified key').waitFor();
    await page.getByLabel(/separate signature/).setInputFiles(file('t.txt'));
    await btn('Verify').click();
    await page.getByText('INVALID signature').waitFor();
  });

  await step('damaged message is refused', async () => {
    const b = fs.readFileSync(file('q.pgp'));
    b[b.length >> 1] ^= 1;
    fs.writeFileSync(file('bad.pgp'), b);
    await nav('Decrypt');
    await btn('File').click();
    await page.locator('input[type=file]').first().setInputFiles(file('bad.pgp'));
    await page.getByLabel('Message password').fill('message word');
    await btn('Decrypt', page.getByRole('main')).click();
    await page.getByText('damaged or was altered').waitFor();
    assert.equal(await btn('Save as file').count(), 0);
  });

  await step('expiry, passphrase, backup, revoke, delete, restore', async () => {
    await nav('Keys');
    await page.locator('.items button', { hasText: 'Alice' }).click();
    await btn('Change expiry').click();
    await dlg.getByLabel('Expiry date').fill('2040-06-01');
    await dlg.getByLabel('Passphrase').fill(PASS);
    await btn('Change', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await page.locator('.facts', { hasText: '2040' }).waitFor();
    await btn('Change passphrase').click();
    await dlg.getByLabel('Current passphrase').fill(PASS);
    await dlg.getByLabel('New passphrase').fill('second');
    await dlg.getByLabel('Repeat it').fill('second');
    await btn('Change', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await btn('Back up all').click();
    await save(btn('Save anyway', dlg), 'backup.asc');
    fs.writeFileSync(file('pass'), 'second');
    jar(['import', file('backup.asc')]);
    jar(['sign', file('t.txt'), '--sign', alice, '--out', file('x.sig')]);
    await btn('Revoke').click();
    await dlg.getByLabel('Passphrase').fill('second');
    await btn('Revoke', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await page.getByText('This key was withdrawn').waitFor();
    await shot('6-revoked');
    await btn('Delete').click();
    await btn('Delete', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await page.locator('.items button', { hasText: 'Alice' }).waitFor({ state: 'detached' });
    await btn('Import').click();
    await btn('Files', dlg).click();
    await dlg.locator('input[type=file]').setInputFiles(file('backup.asc'));
    await btn('Import', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await page.locator('.items button', { hasText: 'Alice' }).waitFor();
  });

  await step('phone layout has no sideways scrolling', async () => {
    await page.setViewportSize({ width: 360, height: 740 });
    for (const p of ['Encrypt', 'Decrypt', 'Sign', 'Keys']) {
      await nav(p);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.ok(over <= 0, `${p} overflows by ${over}`);
      await shot(`phone-${p.toLowerCase()}`);
    }
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.setViewportSize({ width: 1200, height: 860 });
    await shot('7-dark');
  });

  assert.deepEqual(problems, []);
  assert.deepEqual([...new Set(requests)], [url], 'the page must not use the network');
  console.log('no errors, no network requests');
  await browser.close();
  fs.rmSync(tmp, { recursive: true });
})().catch((e) => { console.error(e); process.exit(1); });
