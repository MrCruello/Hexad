'use strict';
/* The page. All text from keys and messages is added as text nodes, never as HTML. */

const NAME = 'Hexad';
const PROFILES = [
  ['mldsa65', 'ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519', 'Recommended. Post-quantum, and the suite every RFC 9980 program must support.'],
  ['mldsa87', 'ML-DSA-87 + Ed448 / ML-KEM-1024 + X448', 'Higher security level. Larger keys and signatures.'],
  ['slhdsa128s', 'SLH-DSA-SHAKE-128s / ML-KEM-768 + X25519', 'Hash-based signatures, small variant. Signing is slow.'],
  ['slhdsa128f', 'SLH-DSA-SHAKE-128f / ML-KEM-768 + X25519', 'Hash-based signatures, fast variant. Signatures are about 17 KB.'],
  ['slhdsa256s', 'SLH-DSA-SHAKE-256s / ML-KEM-1024 + X448', 'Hash-based signatures at the highest level. Signing is very slow.'],
  ['curve25519', 'Ed25519 / X25519', 'Classical v6 key. Small and fast, but not safe against quantum computers.'],
];
const SIGNATURE = {
  VALID_VERIFIED: ['good', 'Valid signature from a verified key'],
  VALID_UNVERIFIED: ['warn', "Valid signature, but you have not verified this key's fingerprint"],
  UNKNOWN_KEY: ['warn', 'Signed by a key you do not have; cannot be checked'],
  KEY_EXPIRED: ['bad', 'The signing key had expired when this was signed'],
  KEY_REVOKED: ['bad', 'The signing key has been revoked'],
  SIGNATURE_EXPIRED: ['bad', 'The signature has expired'],
  WEAK: ['bad', 'The signature uses an algorithm that is no longer considered safe'],
  INVALID: ['bad', 'INVALID signature. The content may have been altered'],
};
const SHOW_LIMIT = 256 * 1024;

// ---- small helpers ---------------------------------------------------------------------------------------

function h(tag, props, ...children) {
  const [name, ...classes] = tag.split('.');
  const e = document.createElement(name || 'div');
  if (classes.length) e.className = classes.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list' && !k.startsWith('aria')) e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat(3).filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

const utf8 = (s) => new TextEncoder().encode(s);
const day = (s) => new Date(s * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
const moment = (s) => new Date(s * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const nameOf = (k) => k.userIds[0] || `Key ${k.fingerprint.slice(0, 16)}`;
const shortId = (k) => k.fingerprint.slice(0, 16).replace(/(.{4})(?=.)/g, '$1 ');
const size = (n) => (n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);

/** Filled when a key resists quantum attack, half when only partly, outline when classical, crossed when unusable. Always next to text. */
function hexIcon(level) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('class', 'hex');
  svg.setAttribute('aria-hidden', 'true');
  const path = (d, a) => {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    for (const [k, v] of Object.entries(a)) p.setAttribute(k, v);
    svg.append(p);
  };
  const line = { fill: 'none', stroke: 'var(--accent)', 'stroke-width': '2.5', 'stroke-linejoin': 'round' };
  if (level === 1) path('M16 3v26L4.500 22.500v-13z', { fill: 'var(--accent)' });
  path('M16 3l11.500 6.500v13L16 29 4.500 22.500v-13z', level === 2 ? { ...line, fill: 'var(--accent)' } : line);
  if (level === -1) path('M10.500 10.500l11 11M21.500 10.500l-11 11', line);
  return svg;
}
const pqLevel = (k) => (k.postQuantumEncryption && k.postQuantumSigning ? 2 : k.postQuantumEncryption || k.postQuantumSigning ? 1 : 0);
/** Signing strength is only known for keys whose signing part is usable; others are described by what they can do. */
function pqText(k) {
  if (pqLevel(k) === 2) return 'Post-quantum';
  if (k.postQuantumEncryption) return 'Post-quantum encryption, classical signatures';
  if (k.postQuantumSigning) return 'Classical encryption, post-quantum signatures';
  return 'Classical';
}
const statusText = (k) => ({ VALID: '', EXPIRED: 'Expired', REVOKED: 'Revoked', INVALID: 'Not usable' }[k.status]);

const field = (label, input, hint) => h('label.field', null, label, input, hint && h('span.hint', null, hint));
const check = (label, props, hint) => {
  const input = h('input', { type: 'checkbox', ...props });
  return { input, el: h('label.check', null, input, h('span', null, label, hint && h('span.hint', null, ` ${hint}`))) };
};
const note = (kind, title, text) => h(`div.note${kind ? `.${kind}` : ''}`, { role: kind === 'bad' ? 'alert' : 'status' }, title && h('strong', null, title), text);
const button = (label, onclick, kind) => h(`button.btn${kind ? `.${kind}` : ''}`, { type: 'button', onclick }, label);

function download(data, name) {
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

function copyButton(get, label = 'Copy') {
  const b = button(label, async () => {
    try {
      await navigator.clipboard.writeText(get());
    } catch {
      // Some browsers have no clipboard access on local files.
      const t = h('textarea', { value: get() });
      document.body.append(t);
      t.select();
      document.execCommand('copy');
      t.remove();
    }
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = label; }, 1500);
  });
  return b;
}

// ---- engine ----------------------------------------------------------------------------------------------

const engine = {
  worker: null, wasm: null, waiting: new Map(), next: 1,

  async start() {
    if (!this.wasm) {
      const b64 = document.getElementById('engine').textContent;
      const packed = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      const plain = new Blob([packed]).stream().pipeThrough(new DecompressionStream('gzip'));
      this.wasm = await new Response(plain).arrayBuffer();
    }
    const url = URL.createObjectURL(new Blob([document.getElementById('worker-source').textContent], { type: 'text/javascript' }));
    this.worker = new Worker(url);
    this.worker.onmessage = ({ data }) => {
      const w = this.waiting.get(data.id);
      this.waiting.delete(data.id);
      if (data.error) w.no(Object.assign(new Error(data.error.message), { kind: data.error.kind }));
      else w.ok(data.value);
    };
    this.worker.onerror = (e) => { for (const w of this.waiting.values()) w.no(new Error(e.message)); this.waiting.clear(); };
    const r = await this.send('init', { wasm: this.wasm });
    URL.revokeObjectURL(url);
    return r;
  },

  send(op, args) {
    return new Promise((ok, no) => {
      const id = this.next++;
      this.waiting.set(id, { ok, no });
      this.worker.postMessage({ id, op, args });
    });
  },

  async call(op, args) {
    try {
      return await this.send(op, args);
    } catch (e) {
      if (e.kind !== 'Crash') throw e;
      // After a crash the engine's memory is unusable, so start a fresh one from the stored keys.
      this.worker.terminate();
      this.waiting.clear();
      if (state.stored) await this.start();
      throw new Error('That did not fit in the browser\'s memory, or the data is badly damaged. For very large files use the desktop version.');
    }
  },
};

// ---- state and frame -------------------------------------------------------------------------------------

const state = { page: 'encrypt', keys: [], selected: null, stored: true, backupDue: false };
const byId = (f) => state.keys.find((k) => k.fingerprint === f);
const refresh = async () => { state.keys = await engine.call('list'); };

const PAGES = { encrypt: ['Encrypt', encryptPage], decrypt: ['Decrypt', decryptPage], sign: ['Sign', signPage], keys: ['Keys', keysPage] };

function render(focus) {
  const nav = h('nav', { 'aria-label': 'Sections' },
    h('div.brand', null, hexIcon(2), NAME),
    Object.entries(PAGES).map(([id, [label]]) => h('button', {
      type: 'button', 'aria-current': id === state.page ? 'page' : null, onclick: () => go(id),
    }, label)),
    h('p.foot', null, 'Works offline. Nothing leaves this page.'));
  const main = h('main', { id: 'main', tabIndex: -1 }, PAGES[state.page][1]());
  document.getElementById('app').replaceChildren(nav, main);
  document.title = `${PAGES[state.page][0]} · ${NAME}`;
  if (focus) main.focus({ preventScroll: true });
}

function go(page) {
  state.page = page;
  render(true);
}

const head = (title, ...actions) => h('header', null, h('h1', null, title), actions);

/** Runs a job with the button disabled and a progress line; failures land in `out`. */
async function run(btn, out, text, job) {
  btn.disabled = true;
  out.replaceChildren(h('p.busy', { role: 'status' }, text));
  try {
    const r = await job();
    out.replaceChildren(...[r].flat().filter(Boolean));
    out.firstElementChild?.scrollIntoView({ block: 'nearest' });
  } catch (e) {
    out.replaceChildren(note('bad', null, e.message));
  } finally {
    btn.disabled = false;
  }
}

/** Text or files, with drag and drop. */
function source({ label, placeholder, multiple = true, onchange }) {
  const src = { mode: 'text', files: [], text: () => area.value };
  const area = h('textarea.code', { placeholder, 'aria-label': label, oninput: () => onchange?.() });
  area.spellcheck = false;
  const list = h('ul.files');
  const pick = h('input', { type: 'file', multiple, hidden: true, onchange: () => { add(pick.files); pick.value = ''; } });
  const drop = h('div.drop', null, h('p', null, multiple ? 'Drop files here' : 'Drop a file here'), button(multiple ? 'Choose files' : 'Choose a file', () => pick.click()), pick);
  const tab = (mode, text) => h('button', { type: 'button', onclick: () => { src.mode = mode; show(); onchange?.(); } }, text);
  const tabs = { text: tab('text', 'Text'), file: tab('file', multiple ? 'Files' : 'File') };
  const body = h('div.stack');
  function add(files) {
    src.files = multiple ? [...src.files, ...files] : [...files].slice(0, 1);
    src.mode = 'file';
    show();
    onchange?.();
  }
  function show() {
    for (const [m, b] of Object.entries(tabs)) b.setAttribute('aria-pressed', String(m === src.mode));
    list.replaceChildren(...src.files.map((f) => h('li', null, h('span', null, `${f.name} (${size(f.size)})`),
      button('Remove', () => { src.files = src.files.filter((x) => x !== f); show(); onchange?.(); }))));
    body.replaceChildren(...(src.mode === 'text' ? [area] : [drop, list]));
  }
  src.el = h('div.stack', {
    ondragover: (e) => { e.preventDefault(); src.el.classList.add('over'); },
    ondragleave: () => src.el.classList.remove('over'),
    ondrop: (e) => { e.preventDefault(); src.el.classList.remove('over'); if (e.dataTransfer.files.length) add(e.dataTransfer.files); },
  }, h('div.row', null, h('div.tabs', { role: 'group', 'aria-label': 'What to work on' }, tabs.text, tabs.file)), body);
  src.set = (t) => { area.value = t; src.mode = 'text'; show(); onchange?.(); };
  show();
  return src;
}

const bytes = async (file) => new Uint8Array(await file.arrayBuffer());
const passInput = (props) => h('input', { type: 'password', autocomplete: 'off', ...props });

function output(text, fileName) {
  return h('div.stack', null, h('textarea.code.long', { readOnly: true, value: text, 'aria-label': 'Result' }),
    h('div.row', null, copyButton(() => text), button('Save as file', () => download(utf8(text), fileName))));
}

// ---- encrypt and sign ------------------------------------------------------------------------------------

function signerSelect(first) {
  const mine = state.keys.filter((k) => k.canSign);
  const select = h('select', null, first && h('option', { value: '' }, first),
    mine.map((k) => h('option', { value: k.fingerprint }, `${nameOf(k)} (${k.fingerprint.slice(0, 8)}, ${k.postQuantumSigning ? 'post-quantum' : 'classical'})`)));
  const pass = passInput();
  const passField = field('Passphrase of the signing key', pass);
  const update = () => { passField.hidden = !(select.value && byId(select.value).passphraseProtected); };
  select.addEventListener('change', update);
  update();
  return { select, pass, passField, mine };
}

function encryptPage() {
  const to = new Set();
  const usable = state.keys.filter((k) => k.canEncrypt);
  const src = source({ label: 'Text to encrypt', placeholder: 'Write or paste text' });
  const safety = h('div', { 'aria-live': 'polite' });
  const out = h('div.stack');
  const filter = h('input', { type: 'search', placeholder: 'Find a key', 'aria-label': 'Find a key', oninput: () => fill() });
  const list = h('ul.pick');
  const password = passInput({ oninput: () => judge() });
  const signer = signerSelect('Do not sign');
  const armor = check('Save files as text', {}, 'Larger, but survives being pasted into a message.');

  function fill() {
    const q = filter.value.toLowerCase();
    list.replaceChildren(...usable.filter((k) => to.has(k.fingerprint) || `${k.userIds.join(' ')} ${k.fingerprint}`.toLowerCase().includes(q))
      .map((k) => h('li', null, h('label', null,
        h('input', { type: 'checkbox', checked: to.has(k.fingerprint), onchange: (e) => { if (e.target.checked) to.add(k.fingerprint); else to.delete(k.fingerprint); judge(); } }),
        hexIcon(k.postQuantumEncryption ? 2 : 0),
        h('span.who', null, nameOf(k), h('small', null, `${shortId(k)} · ${k.postQuantumEncryption ? 'post-quantum' : 'classical'}${k.verified ? '' : ' · fingerprint not verified'}`))))));
  }
  async function judge() {
    if (!to.size && !password.value) { safety.replaceChildren(); return; }
    const s = await engine.call('assess', { recipients: [...to], password: Boolean(password.value) });
    safety.replaceChildren(s.postQuantum
      ? note('good', 'Post-quantum', 'Every recipient key resists attack by a quantum computer.')
      : s.weakRecipients.length
        ? note('warn', 'Not post-quantum', `These recipients have classical keys: ${s.weakRecipients.join(', ')}.`)
        : note('', 'Password added', 'Anyone who knows or guesses the password can open this, so its strength matters.'));
  }

  const go = button('Encrypt', () => run(go, out, signer.select.value ? 'Signing and encrypting…' : 'Encrypting…', async () => {
    if (!to.size && !password.value) throw new Error('Choose a recipient or enter a password.');
    const args = { recipients: [...to], password: password.value, signer: signer.select.value, signerPass: signer.pass.value };
    if (src.mode === 'text') {
      if (!src.text()) throw new Error('There is no text to encrypt.');
      const r = await engine.call('encrypt', { ...args, data: utf8(src.text()), armored: true });
      return output(new TextDecoder().decode(r), 'message.asc');
    }
    if (!src.files.length) throw new Error('Choose at least one file.');
    const done = h('ul.files');
    for (const f of src.files) {
      const armored = armor.input.checked;
      const r = await engine.call('encrypt', { ...args, data: await bytes(f), armored });
      const name = `${f.name}.${armored ? 'asc' : 'pgp'}`;
      done.append(h('li', null, h('span', null, `${name} (${size(r.length)})`), button('Save', () => download(r, name))));
    }
    return [note('good', null, done.children.length === 1 ? 'Encrypted.' : `Encrypted ${done.children.length} files.`), done];
  }), 'main');

  fill();
  return [head('Encrypt'), h('div.two', null,
    h('div.panel.stack', null, src.el),
    h('div.panel.stack.side', null,
      h('fieldset', null, h('legend', null, 'Who can open it'),
        usable.length ? h('div.stack', null, usable.length > 5 && filter, list)
          : note('', 'No keys to encrypt to yet', h('div.row', null, 'Create your own or import someone else\'s.', button('Go to keys', () => goKeys())))),
      field('Password (optional)', password, 'Also lets anyone with this password open it.'),
      safety,
      field('Sign as', signer.select, signer.mine.length ? null : 'You need a secret key of your own to sign.'),
      signer.passField,
      armor.el),
    h('div.stack', null, go, out))];
}
const goKeys = () => go('keys');

function signPage() {
  const src = source({ label: 'Text to sign', placeholder: 'Write or paste text' });
  const signer = signerSelect();
  const out = h('div.stack');
  const go = button('Sign', () => run(go, out, 'Signing…', async () => {
    const args = { signer: signer.select.value, pass: signer.pass.value };
    if (src.mode === 'text') {
      if (!src.text()) throw new Error('There is no text to sign.');
      return output(await engine.call('signCleartext', { ...args, text: src.text() }), 'signed.txt.asc');
    }
    if (!src.files.length) throw new Error('Choose at least one file.');
    const done = h('ul.files');
    for (const f of src.files) {
      const r = await engine.call('signDetached', { ...args, data: await bytes(f), armored: false });
      done.append(h('li', null, h('span', null, `${f.name}.sig`), button('Save', () => download(r, `${f.name}.sig`))));
    }
    return [note('good', null, 'Signed. Send each .sig file together with its original.'), done];
  }), 'main');
  if (!signer.mine.length) {
    return [head('Sign'), note('', 'You need a key of your own to sign', h('div.row', null, 'Create one first.', button('Go to keys', goKeys)))];
  }
  return [head('Sign'), h('div.two', null, h('div.panel.stack', null, src.el),
    h('div.panel.stack.side', null, field('Sign as', signer.select), signer.passField,
      h('p.hint', null, 'Text stays readable, with the signature underneath. For files you get a separate .sig file. Signing does not hide anything.')),
    h('div.stack', null, go, out))];
}

// ---- decrypt and verify ----------------------------------------------------------------------------------

function signatures(list, encrypted) {
  if (!list.length) {
    return note('', 'Not signed', encrypted ? 'Anyone who has your public key or the password could have written this.' : 'Nothing shows who wrote this.');
  }
  return list.map((s) => {
    const [kind, title] = SIGNATURE[s.status];
    const parts = [s.signerName, s.algorithm && `${s.algorithm}${s.postQuantum ? ', post-quantum' : ''}`, s.created && moment(s.created)].filter(Boolean).join(' · ');
    return note(kind, title, s.detail ? `${parts}. ${s.detail}` : parts);
  });
}

function plainName(name) {
  return /\.(pgp|gpg|asc)$/i.test(name) ? name.replace(/\.(pgp|gpg|asc)$/i, '') : `${name}.decrypted`;
}

function content(data, fallback, fileName) {
  let text = null;
  if (data.length <= SHOW_LIMIT && !data.includes(0)) {
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(data); } catch { /* not text */ }
  }
  const save = button('Save as file', () => download(data, fileName || fallback));
  return text === null
    ? h('div.row', null, h('span', null, `${fileName || fallback} (${size(data.length)})`), save)
    : h('div.stack', null, h('div.out', { tabIndex: 0, role: 'region', 'aria-label': 'Decrypted text' }, text), h('div.row', null, copyButton(() => text), save));
}

function decryptPage() {
  const need = h('div.stack');
  const out = h('div.stack');
  const keyPass = passInput();
  const password = passInput();
  let info = null;
  let original = null;
  let turn = 0;
  const src = source({ label: 'Message', placeholder: 'Paste an encrypted or signed message', multiple: false, onchange: () => look() });

  const input = async () => (src.mode === 'text' ? utf8(src.text()) : src.files[0] ? bytes(src.files[0]) : new Uint8Array());

  async function look() {
    const mine = ++turn;
    info = null;
    original = null;
    need.replaceChildren();
    out.replaceChildren();
    act.textContent = 'Decrypt or verify';
    const data = await input();
    if (!data.length || mine !== turn) return;
    let i;
    try { i = await engine.call('inspect', { data }); } catch (e) {
      if (mine === turn && src.mode === 'file') need.replaceChildren(note('bad', null, e.message));
      return;
    }
    if (mine !== turn) return;
    info = i;
    if (i.type === 'ENCRYPTED') {
      act.textContent = 'Decrypt';
      const locked = i.usableKeys.filter((k) => k.passphraseProtected);
      if (locked.length) need.append(field(`Passphrase of ${locked.map(nameOf).join(' or ')}`, keyPass));
      if (i.passwordAccepted) need.append(field(i.usableKeys.length ? 'Or the message password' : 'Message password', password));
      if (!i.usableKeys.length && !i.passwordAccepted) need.append(note('bad', 'You cannot open this message', `None of your secret keys match. It was encrypted to: ${i.recipients.join(', ')}.`));
    } else if (i.type === 'DETACHED_SIGNATURE') {
      act.textContent = 'Verify';
      const pick = h('input', { type: 'file', onchange: () => { original = pick.files[0]; } });
      need.append(field('This is a separate signature. Choose the file it belongs to', pick));
    } else if (i.type === 'KEY') {
      act.textContent = 'Import this key';
    } else {
      act.textContent = 'Verify';
    }
  }

  const act = button('Decrypt or verify', () => run(act, out, 'Working…', async () => {
    const data = await input();
    if (!data.length) throw new Error('Paste a message or choose a file first.');
    const type = info ? info.type : (await engine.call('inspect', { data })).type;
    if (type === 'KEY') return importKeys(data);
    if (type === 'CLEARTEXT_SIGNED') {
      const r = await engine.call('verifyCleartext', { text: new TextDecoder().decode(data) });
      return [signatures(r.info), h('p.hint', null, 'Only this text was signed:'), content(r.data, 'text.txt')].flat();
    }
    if (type === 'DETACHED_SIGNATURE') {
      if (!original) throw new Error('Choose the file this signature belongs to.');
      return signatures(await engine.call('verifyDetached', { data: await bytes(original), signature: data }));
    }
    const r = await engine.call('decrypt', { data, keyPass: keyPass.value, password: password.value });
    keyPass.value = password.value = '';
    const name = src.mode === 'file' ? plainName(src.files[0].name) : 'message.txt';
    return [signatures(r.info.signatures, r.info.encrypted),
      r.info.encrypted && h('p.hint', null, `Encrypted with ${r.info.cipher}. ${r.info.postQuantumEncryption ? 'Post-quantum.' : 'Not post-quantum.'}`),
      content(r.data, name, r.info.fileName)].flat();
  }), 'main');

  keyPass.addEventListener('keydown', (e) => { if (e.key === 'Enter') act.click(); });
  password.addEventListener('keydown', (e) => { if (e.key === 'Enter') act.click(); });
  return [head('Decrypt or verify'), h('div.two', null, h('div.panel.stack', null, src.el, need, act), out)];
}

// ---- keys ------------------------------------------------------------------------------------------------

async function importKeys(data) {
  const keys = await engine.call('import', { data });
  await refresh();
  if (keys.some((k) => k.secret)) state.backupDue = true;
  state.selected = keys[0].fingerprint;
  return [note('good', keys.length === 1 ? 'Key imported' : `${keys.length} keys imported`, keys.map(nameOf).join(', ')),
    button('Show it in Keys', goKeys)];
}

function fingerprint(fpr) {
  return h('div.fpr', { role: 'img', 'aria-label': `Fingerprint ${fpr.match(/.{4}/g).join(' ')}` }, fpr.match(/.{4}/g).map((g) => h('span', null, g)));
}

function keysPage() {
  const groups = [['Your keys', state.keys.filter((k) => k.secret)], ["Other people's keys", state.keys.filter((k) => !k.secret)]];
  const selected = byId(state.selected) || state.keys[0];
  const list = groups.filter(([, ks]) => ks.length).map(([title, ks]) => h('section.keylist', null, h('h2', null, title), h('ul.items', null,
    ks.map((k) => h('li', null, h('button', {
      type: 'button', 'aria-current': k === selected ? 'true' : null, onclick: () => { state.selected = k.fingerprint; render(); },
    }, hexIcon(k.status === 'VALID' ? pqLevel(k) : -1), h('span.who', null, nameOf(k), h('small', null, [shortId(k), statusText(k) || (k.verified ? 'Verified' : 'Not verified')].join(' · ')))))))));
  return [
    head('Keys', button('New key', newKey, 'main'), button('Import', importDialog), state.keys.length > 0 && button('Back up all', backup)),
    h('div.stack', null,
      !state.stored && note('warn', 'Keys will not be kept', 'This browser does not let the page store data, so keys are gone when you close it. Save a backup before you do.'),
      state.stored && state.backupDue && note('warn', 'Your keys exist only in this browser', h('div.row', null, 'Clearing the browser\'s data deletes them for good.', button('Save a backup', backup))),
      state.problems?.length > 0 && note('bad', 'Some stored keys could not be read', state.problems.join('; ')),
      state.keys.length
        ? h('div.keys', null, h('div.stack', null, list), keyDetail(selected))
        : h('div.panel.stack', null, h('h2', null, 'No keys yet'), h('p', null, 'Create a key so that others can write to you, then import the public keys of the people you want to write to.'), h('div.row', null, button('Create my key', newKey, 'main'), button('Import a key', importDialog)))),
  ];
}

function keyDetail(k) {
  const status = k.status === 'VALID' ? null
    : note('bad', statusText(k), { REVOKED: 'This key was withdrawn by its owner. Do not use it for new messages.', EXPIRED: 'This key is past its expiry date.', INVALID: 'This key has no usable self-signature.' }[k.status]);
  const act = (op, args) => async () => {
    try { await engine.call(op, args); await refresh(); render(); } catch (e) { alertDialog(e.message); }
  };
  return h('section.panel.stack', { 'aria-label': nameOf(k) },
    h('div.row', null, hexIcon(k.status === 'VALID' ? pqLevel(k) : -1), h('h2.who', null, nameOf(k))),
    status,
    h('div.stack', null, h('h3', null, 'Fingerprint'), fingerprint(k.fingerprint),
      k.verified ? h('div.row', null, h('span', null, '✓ You marked this fingerprint as verified.'), !k.secret && button('Undo', act('setVerified', { fpr: k.fingerprint, on: false })))
        : h('div.row', null, h('span.hint.who', null, 'Compare every group with the owner, in person or by phone. Then:'), button('Mark as verified', act('setVerified', { fpr: k.fingerprint, on: true })))),
    h('dl.facts', null, [
      k.status === 'VALID' && ['Safety', pqText(k)],
      ['Type', `OpenPGP v${k.version}, ${k.algorithm}`],
      ...k.subkeys.map((s) => ['Subkey', `${s.algorithm} (${[s.encrypts && 'encrypts', s.signs && 'signs'].filter(Boolean).join(', ') || 'not in use'})`]),
      ['Created', day(k.created)],
      ['Expires', k.expires ? day(k.expires) : 'Never'],
      k.secret && ['Secret key', k.passphraseProtected ? 'Yes, locked with a passphrase' : 'Yes, WITHOUT a passphrase'],
      ...k.userIds.slice(1).map((u) => ['Also known as', u]),
    ].filter(Boolean).map(([a, b]) => [h('dt', null, a), h('dd', null, b)])),
    h('div.row', null,
      button('Copy public key', async (e) => { const b = e.target; const t = await engine.call('exportPublic', { fpr: k.fingerprint }); copyButton(() => t).click(); b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy public key'; }, 1500); }),
      button('Save public key', async () => download(utf8(await engine.call('exportPublic', { fpr: k.fingerprint })), fileFor(k, 'public'))),
      k.secret && button('Save secret key', () => exportSecret(k))),
    k.secret && h('div.row', null,
      button('Change passphrase', () => passphraseDialog(k)),
      k.version === 6 && k.status !== 'REVOKED' && button('Change expiry', () => expiryDialog(k)),
      k.status !== 'REVOKED' && button('Revoke', () => revokeDialog(k), 'danger')),
    h('div.row', null, button('Delete', () => deleteDialog(k), 'danger')));
}

const fileFor = (k, what) => `${(nameOf(k).split(/[<@]/)[0].trim().replace(/[^\p{L}\p{N}]+/gu, '-') || 'key')}-${k.fingerprint.slice(0, 8)}-${what}.asc`;

async function backup() {
  if (state.keys.some((k) => k.secret && !k.passphraseProtected)
    && !await confirmDialog('Backup with an unlocked key', 'At least one secret key has no passphrase. Anyone who gets the backup file can use it.', 'Save anyway')) return;
  const text = await engine.call('backup');
  download(utf8(text), `hexad-backup-${new Date().toISOString().slice(0, 10)}.asc`);
  await engine.call('backupDone');
  state.backupDue = false;
  render();
}

async function exportSecret(k) {
  const warn = k.passphraseProtected ? 'The file stays locked with your passphrase. Keep it private all the same.' : 'This key has no passphrase, so anyone who gets the file can use it.';
  if (await confirmDialog('Save the secret key', warn, 'Save')) download(utf8(await engine.call('exportSecret', { fpr: k.fingerprint })), fileFor(k, 'SECRET'));
}

// ---- dialogs ---------------------------------------------------------------------------------------------

/** A form in a dialog. `submit` may throw to keep it open with a message. */
function dialog(title, body, label, submit, kind = 'main') {
  return new Promise((done) => {
    const error = h('div');
    let result = false;
    const ok = h(`button.btn.${kind}`, { type: 'submit' }, label);
    const cancel = submit && button('Cancel', () => d.close());
    const form = h('form.stack', {
      onsubmit: async (e) => {
        e.preventDefault();
        if (!submit) { d.close(); return; }
        ok.disabled = cancel.disabled = true;
        error.replaceChildren(h('p.busy', { role: 'status' }, 'Working…'));
        try { result = (await submit()) ?? true; d.close(); } catch (x) { error.replaceChildren(note('bad', null, x.message)); } finally { ok.disabled = cancel.disabled = false; }
      },
    }, h('h1', null, title), body, error, h('div.row.end', null, cancel, ok));
    const d = h('dialog', { 'aria-label': title, onclose: () => { d.remove(); done(result); }, oncancel: (e) => { if (ok.disabled) e.preventDefault(); } }, form);
    document.body.append(d);
    d.showModal();
  });
}
const alertDialog = (text) => dialog('That did not work', h('p', null, text), 'Close');
const confirmDialog = (title, text, label, kind) => dialog(title, h('p', null, text), label, () => true, kind);

function newPassphrase(label = 'Passphrase') {
  const a = passInput({ autocomplete: 'new-password' });
  const b = passInput({ autocomplete: 'new-password' });
  const none = check('Use no passphrase', { onchange: () => { a.disabled = b.disabled = none.input.checked; } }, 'Anyone who can use this browser or a copy of the key could then read your messages.');
  return {
    el: [field(label, a, 'Several random words work well. It cannot be reset if you forget it.'), field('Repeat it', b), none.el],
    get() {
      if (none.input.checked) return '';
      if (!a.value) throw new Error('Enter a passphrase, or tick "Use no passphrase".');
      if (a.value !== b.value) throw new Error('The two passphrases are different.');
      return a.value;
    },
  };
}

function expiryInput(current) {
  const date = h('input', { type: 'date', value: current ? new Date(current * 1000).toISOString().slice(0, 10) : '', min: new Date(Date.now() + 864e5).toISOString().slice(0, 10) });
  return { el: field('Expiry date', date, 'Leave empty for no expiry. You can change it later.'), get: () => (date.value ? Date.parse(`${date.value}T23:59:59`) / 1000 : null) };
}

async function newKey() {
  const name = h('input', { type: 'text', autocomplete: 'name', required: true });
  const mail = h('input', { type: 'text', autocomplete: 'email', inputMode: 'email' });
  const kind = h('select', { onchange: () => about() }, PROFILES.map(([id, label]) => h('option', { value: id }, label)));
  const desc = h('p.hint');
  const about = () => { desc.textContent = PROFILES.find(([id]) => id === kind.value)[2]; };
  about();
  const pass = newPassphrase();
  const expiry = expiryInput();
  const made = await dialog('New key', [field('Name', name), field('Email (optional)', mail, 'Others see both. The email is not checked.'), field('Type', kind), desc, pass.el, expiry.el], 'Create key', async () => {
    const m = mail.value.trim().replace(/[<>]/g, '');
    const uid = name.value.trim().replace(/[<>]/g, '') + (m ? ` <${m}>` : '');
    return engine.call('generate', { profile: kind.value, uid, pass: pass.get(), expires: expiry.get() });
  });
  if (!made) return;
  state.selected = made.fingerprint;
  state.backupDue = true;
  await refresh();
  state.page = 'keys';
  render();
}

async function importDialog() {
  const src = source({ label: 'Key text', placeholder: 'Paste a key that starts with -----BEGIN PGP' });
  const got = await dialog('Import keys', [h('p.hint', null, 'Public keys, secret keys and Hexad backups all work.'), src.el], 'Import', async () => {
    const all = [];
    const inputs = src.mode === 'text' ? [utf8(src.text())] : await Promise.all(src.files.map(bytes));
    if (!inputs.length || !inputs[0].length) throw new Error('Paste a key or choose a file.');
    for (const data of inputs) all.push(...await engine.call('import', { data }));
    return all;
  });
  if (!got) return;
  if (got.some((k) => k.secret)) state.backupDue = true;
  state.selected = got[0].fingerprint;
  await refresh();
  render();
}

async function change(title, k, body, label, op, args, kind) {
  const pass = passInput();
  const ok = await dialog(title, [body, k.passphraseProtected && field(op === 'changePassphrase' ? 'Current passphrase' : 'Passphrase', pass)].filter(Boolean).reverse(), label,
    () => engine.call(op, { fpr: k.fingerprint, pass: pass.value, ...args(pass.value) }), kind);
  if (!ok) return;
  if (op === 'changePassphrase') state.backupDue = true;
  await refresh();
  render();
}

function passphraseDialog(k) {
  const next = newPassphrase('New passphrase');
  return change('Change passphrase', k, h('div.stack', null, next.el), 'Change', 'changePassphrase', (old) => ({ old, pass: next.get() }));
}

function expiryDialog(k) {
  const e = expiryInput(k.expires);
  return change('Change expiry', k, h('div.stack', null, e.el, h('p.hint', null, 'Send your public key to your contacts again afterwards.')), 'Change', 'setExpiry', () => ({ expires: e.get() }));
}

function revokeDialog(k) {
  const why = h('select', null, h('option', { value: '' }, 'I no longer use it'), h('option', { value: '1' }, 'Someone else may have the secret key'));
  const text = h('input', { type: 'text' });
  return change('Revoke this key', k, h('div.stack', null,
    note('warn', 'This cannot be undone', 'Nobody will be able to encrypt to this key. You can still open old messages. Send the revoked public key to your contacts afterwards.'),
    field('Reason', why), field('Note for others (optional)', text)), 'Revoke', 'revoke', () => ({ compromised: Boolean(why.value), reason: text.value }), 'danger');
}

async function deleteDialog(k) {
  const text = k.secret ? 'Without a backup, messages encrypted to this key can never be opened again.' : 'You can import it again later.';
  if (!await confirmDialog(`Delete ${nameOf(k)}?`, text, 'Delete', 'danger')) return;
  await engine.call('delete', { fpr: k.fingerprint });
  state.selected = null;
  await refresh();
  render();
}

// ---- start -----------------------------------------------------------------------------------------------

(async () => {
  try {
    const r = await engine.start();
    Object.assign(state, { stored: r.stored, problems: r.problems, backupDue: r.backupDue });
    await refresh();
    if (!state.keys.length) state.page = 'keys';
    render();
    navigator.storage?.persist?.();
  } catch (e) {
    document.getElementById('boot').textContent = `${NAME} could not start: ${e.message}. It needs a current version of Firefox, Chrome, Edge or Safari.`;
  }
})();
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());
