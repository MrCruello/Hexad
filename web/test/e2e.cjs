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
  page.setDefaultTimeout(15000);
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
  await step('create classical key without passphrase', () => create('Bob', 'v4-p384', null));
  await shot('2-keys');

  await step('keys survive a reload', async () => {
    await page.reload();
    await nav('Keys');
    assert.equal(await page.locator('.items button').count(), 2);
    await page.getByText('Your keys exist only in this browser').waitFor();
  });

  let alice;
  await step('exchange public keys with the JAR', async () => {
    await page.locator('.items button', { hasText: 'Bob' }).click();
    await save(btn('Save public key'), 'bob.asc');
    jar(['import', file('bob.asc')]);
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
    const frank = jar(['generate', 'v4-p521', 'Frank']).toString().trim();
    jar(['export', frank, '--out', file('frank.asc')]);
    await btn('Import').click();
    await dlg.getByLabel('Key text').fill(fs.readFileSync(file('frank.asc'), 'utf8'));
    await btn('Import', dlg).click();
    await page.getByRole('region', { name: /Frank/ }).waitFor();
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

  await step('look at the structure of a recipient without losing the text', async () => {
    await page.getByLabel('Text to encrypt').fill('still here');
    await page.getByRole('checkbox', { name: /Carol/ }).uncheck();
    await btn('Structure of Carol <carol@example.org>').click();
    const text = await dlg.innerText();
    for (const t of ['ML-KEM-1024+X448', 'used for this message', 'AES-256 OCB (SEIPD v2)', 'You marked this fingerprint', 'Primary key']) assert.ok(text.includes(t), `${t} in ${text}`);
    assert.equal(await dlg.locator('.part.used').count(), 1);
    // The JAR must say the same about every part.
    const said = jar(['inspect-key', carol]).toString();
    for (const f of await dlg.locator('.part .code').allInnerTexts()) assert.ok(said.includes(f), f);
    assert.equal(await dlg.evaluate((d) => d.scrollTop), 0, 'must open at the top');
    await shot('4b-structure');
    await btn('Add as recipient', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await page.getByRole('checkbox', { name: /Carol/, checked: true }).waitFor();
    assert.equal(await page.getByLabel('Text to encrypt').inputValue(), 'still here');
    await btn('Structure of Frank').click();
    await dlg.getByText('not safe against quantum computers').waitFor();
    await btn('Mark as verified', dlg).click();
    await dlg.getByText('You marked this fingerprint').waitFor();
    await btn('Cancel', dlg).click();
    assert.equal(await page.getByLabel('Text to encrypt').inputValue(), 'still here');
  });

  await step('more options: two signers, hidden recipients, two passwords, expiry', async () => {
    await page.getByText('More options').click();
    await page.getByLabel('Sign as').selectOption(alice);
    await page.getByLabel('Passphrase of the signing key').fill(PASS);
    await page.getByRole('group', { name: 'Also sign with' }).getByRole('checkbox', { name: /Bob/ }).check();
    await page.getByLabel(/Signature expires/).fill('2090-01-02');
    await page.getByRole('checkbox', { name: /Do not say who/ }).check();
    await page.getByRole('checkbox', { name: /Compress/ }).check();
    await page.getByLabel(/^Password \(/).fill('first word');
    await btn('Add another password').click();
    await page.getByLabel('Password 2').fill('message word');
    await btn('Encrypt', page.getByRole('main')).click();
    await page.getByLabel('Result').waitFor();
    await shot('4c-options');
    fs.writeFileSync(file('o.asc'), await page.getByLabel('Result').inputValue());
    assert.equal(jar(['decrypt', file('o.asc')]).toString(), 'still here');
    assert.equal(jar(['decrypt', file('o.asc'), '--password-file', file('word')]).toString(), 'still here');
    await nav('Decrypt');
    await page.getByLabel('Message', { exact: true }).fill(fs.readFileSync(file('o.asc'), 'utf8'));
    await page.getByLabel('Message password').or(page.getByLabel('Or the message password')).fill('message word');
    await btn('Decrypt', page.getByRole('main')).click();
    await page.locator('.out').waitFor();
    assert.equal(await page.getByText(/^Valid signature/).count(), 2);
  });

  await step('names, subkeys, revocation certificate, certifying', async () => {
    await nav('Keys');
    await page.locator('.items button', { hasText: 'Alice' }).click();
    await btn('Names').click();
    await btn('Add a name', dlg).click();
    await dlg.getByLabel('Name', { exact: true }).fill('Alice Work');
    await dlg.getByLabel('Passphrase').fill(PASS);
    await btn('Add', dlg).click();
    await dlg.getByText('Alice Work').waitFor();
    await shot('8-names');
    await btn('Close', dlg).click();
    await btn('Subkeys').click();
    await dlg.getByRole('listitem').filter({ hasText: 'encrypts' }).getByRole('button', { name: 'Replace' }).click();
    await dlg.getByLabel('Type').selectOption('mlkem1024');
    await dlg.getByLabel('Passphrase').fill(PASS);
    await btn('Replace', dlg).click();
    await dlg.getByText('ML-KEM-1024').waitFor();
    await dlg.getByText(/revoked/).waitFor();
    await shot('9-subkeys');
    await btn('Close', dlg).click();
    await btn('Structure').click();
    await dlg.getByText('Alice Work').waitFor();
    await btn('Close', dlg).click();
    await btn('Revocation certificate').click();
    await dlg.getByLabel('Passphrase').fill(PASS);
    assert.match(await save(btn('Save', dlg), 'rev.asc'), /REVOCATION/);
    await save(btn('Save public key'), 'alice2.asc');
    jar(['import', file('alice2.asc')]);
    assert.match(jar(['inspect-key', alice]).toString(), /Alice Work[^]*ML-KEM-1024/);
    await page.locator('.items button', { hasText: 'Carol' }).click();
    await btn('Certify').click();
    await dlg.getByLabel('Certify as').selectOption(alice);
    await dlg.getByLabel('Passphrase').fill(PASS);
    await btn('Certify', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await btn('Structure').click();
    await dlg.getByText(/Certified by Alice.*private/).waitFor();
    await btn('Close', dlg).click();
    await btn('Import').click();
    await dlg.getByLabel('Key text').fill(fs.readFileSync(file('alice2.asc'), 'utf8'));
    await btn('Check the structure first', dlg).click();
    await page.getByRole('dialog', { name: 'Key structure' }).getByText('Alice Work').waitFor();
    await btn('Close', page.getByRole('dialog', { name: 'Key structure' })).click();
    await btn('Cancel', dlg).click();
  });

  await step('default key (mldsa87)', () => create('Dora', 'mldsa87', null));
  await step('highest security key (max)', () => create('Max', 'max', null));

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

  await step('a key made by 1.1.0 is flagged, warns and still works', async () => {
    const old = (n) => fs.readFileSync(path.join(root, 'interop/vectors/deprecated', n), 'utf8');
    const kinds = async () => (await dlg.locator('option').evaluateAll((l) => l.map((o) => o.value))).join(' ');
    await btn('New key').click();
    assert.match(await kinds(), /^max mldsa87 slhdsa256s mldsa65 slhdsa128s slhdsa128f v4-mlkem768 v4-p521 v4-p384$/);
    await btn('Cancel', dlg).click();
    await btn('Import').click();
    await dlg.getByLabel('Key text').fill(old('hexad-v4.asc'));
    await btn('Import', dlg).click();
    const region = page.getByRole('region', { name: /Old v4/ });
    await region.getByText('Create a new key, send it to your contacts').waitFor();
    await region.getByText('Classical, deprecated').waitFor();
    await page.locator('.items button', { hasText: 'Old v4' }).getByText('Deprecated').waitFor();
    await shot('8-deprecated');
    await btn('Subkeys').click();
    await btn('Add a subkey', dlg).click();
    await dlg.locator('option').first().waitFor({ state: 'attached' });
    assert.equal(await kinds(), 'mlkem768 p521-encrypt p384-encrypt p521-sign p384-sign');
    await btn('Cancel', dlg.last()).click();
    await btn('Close', dlg).click();
    await dlg.waitFor({ state: 'detached' });
    await btn('Structure', region).click();
    await dlg.getByText('this key relies on Ed25519 and Curve25519').waitFor();
    assert.equal(await dlg.getByText('deprecated', { exact: true }).count(), 3);
    await shot('8b-structure');
    await page.keyboard.press('Escape');
    await nav('Encrypt');
    await page.getByLabel('Text to encrypt').fill('to an old key');
    await page.getByRole('checkbox', { name: /Old v4.*deprecated/ }).check();
    await page.getByText('Encryption to these keys relies on algorithms').waitFor();
    await page.getByLabel('Sign as').selectOption({ label: await page.getByLabel('Sign as').locator('option', { hasText: 'Old v4' }).innerText() });
    await page.getByText('This key signs with a deprecated algorithm').waitFor();
    await page.getByLabel('Passphrase of the signing key').fill('correct horse');
    await shot('8c-encrypt');
    await btn('Encrypt', page.getByRole('main')).click();
    const m = await page.getByLabel('Result').inputValue();
    for (const [text, want] of [[old('hexad-v4.message.asc'), 'made by 1.1.0'], [m, 'to an old key']]) {
      await nav('Decrypt');
      await page.getByLabel('Message').fill(text);
      await page.getByLabel(/^Passphrase of Old v4/).fill('correct horse');
      await btn('Decrypt', page.getByRole('main')).click();
      await page.getByText('Ed25519 is deprecated: US agencies advise replacing it quickly.').waitFor();
      assert.equal((await page.locator('.out').innerText()).trim(), want);
    }
    await shot('8d-decrypt');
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
