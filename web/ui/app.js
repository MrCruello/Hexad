'use strict';
/* The page. All text from keys and messages is added as text nodes, never as HTML. */

const NAME = 'Hexad';
// Strongest first. The same list as KeyProfile.java and suite.rs.
const PROFILES = [
  ['max', 'Maximum: SLH-DSA-SHAKE-256s, ML-DSA-87 + Ed448 / ML-KEM-1024 + X448', 'The strongest. Your identity rests on hash functions alone, everyday signing stays fast. Creating it is slow.'],
  ['mldsa87', 'ML-DSA-87 + Ed448 / ML-KEM-1024 + X448', 'Recommended. Post-quantum at the highest security level, and fast.'],
  ['slhdsa256s', 'SLH-DSA-SHAKE-256s / ML-KEM-1024 + X448', 'Every signature rests on hash functions alone. Highest level, but signing is very slow.'],
  ['mldsa65', 'ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519', 'Widest post-quantum compatibility: every RFC 9980 program supports it. One security level lower.'],
  ['slhdsa128s', 'SLH-DSA-SHAKE-128s / ML-KEM-768 + X25519', 'Hash-based signatures at the lowest level, small variant. Signing is slow.'],
  ['slhdsa128f', 'SLH-DSA-SHAKE-128f / ML-KEM-768 + X25519', 'Hash-based signatures at the lowest level, fast variant. Signatures are about 17 KB.'],
  ['v4-mlkem768', 'Version 4: NIST P-384 / ML-KEM-768 + X25519', 'Compatibility. Older key format with post-quantum encryption. Its signatures are not quantum-safe.'],
  ['v4-p521', 'Version 4: NIST P-521', 'Compatibility with older programs such as GnuPG. Not safe against quantum computers. NIST deprecates it from 2029.'],
  ['v4-p384', 'Version 4: NIST P-384', 'Compatibility like P-521, one level lower but supported by more programs. Not safe against quantum computers.'],
];
const DEFAULT_PROFILE = 'mldsa87';
// What a subkey can be made of: id, name, whether it signs. The last lists are what a version 4 key may contain, and what only it may contain.
const PARTS = [
  ['mlkem1024', 'ML-KEM-1024 + X448', false],
  ['mlkem768', 'ML-KEM-768 + X25519', false],
  ['p521-encrypt', 'NIST P-521', false],
  ['p384-encrypt', 'NIST P-384', false],
  ['mldsa87', 'ML-DSA-87 + Ed448', true],
  ['mldsa65', 'ML-DSA-65 + Ed25519', true],
  ['slhdsa256s', 'SLH-DSA-SHAKE-256s', true],
  ['slhdsa128s', 'SLH-DSA-SHAKE-128s', true],
  ['slhdsa128f', 'SLH-DSA-SHAKE-128f', true],
  ['p521-sign', 'NIST P-521', true],
  ['p384-sign', 'NIST P-384', true],
];
const V4_ONLY = ['p521-encrypt', 'p384-encrypt', 'p521-sign', 'p384-sign'];
const V4_PARTS = ['mlkem768', ...V4_ONLY];
const ADVICE = 'US agencies advised on 30 December 2026 to replace';
const SIGNATURE = {
  VALID_VERIFIED: ['good', 'Valid signature from a verified key'],
  VALID_UNVERIFIED: ['warn', "Valid signature, but you have not verified this key's fingerprint"],
  UNKNOWN_KEY: ['warn', 'Signed by a key you do not have; cannot be checked'],
  KEY_EXPIRED: ['bad', 'The signing key had expired when this was signed'],
  KEY_REVOKED: ['bad', 'The signing key has been revoked'],
  SIGNATURE_EXPIRED: ['bad', 'The signature has expired'],
  OTHER_RECIPIENT: ['bad', 'Genuine, but made for other recipients. Someone may have passed it on to you'],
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
const pqText = (k) => strength(k) + (deprecated(k) ? ', deprecated' : '');
function strength(k) {
  if (pqLevel(k) === 2) return 'Post-quantum';
  if (k.postQuantumEncryption) return 'Post-quantum encryption, classical signatures';
  if (k.postQuantumSigning) return 'Classical encryption, post-quantum signatures';
  return 'Classical';
}
const deprecated = (k) => k.deprecatedEncryption || k.deprecatedSigning;
/** One word for lists, about encryption or about signing. */
const label = (pq, old) => (pq ? (old ? 'post-quantum, deprecated' : 'post-quantum') : old ? 'deprecated' : 'classical');
const signLabel = (k) => label(k.postQuantumSigning, k.deprecatedSigning);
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
    mine.map((k) => h('option', { value: k.fingerprint }, `${nameOf(k)} (${k.fingerprint.slice(0, 8)}, ${signLabel(k)})`)));
  const pass = passInput();
  const passOnly = field('Passphrase of the signing key', pass);
  const old = h('div');
  const passField = h('div.stack', null, old, passOnly);
  const update = () => {
    const k = select.value && byId(select.value);
    passOnly.hidden = !(k && k.passphraseProtected);
    old.replaceChildren(...(k && k.deprecatedSigning ? [note('warn', 'Deprecated', `This key signs with a deprecated algorithm. ${ADVICE} it quickly. Create a new key of the recommended type.`)] : []));
    old.hidden = !old.firstChild;
    passField.hidden = passOnly.hidden && old.hidden;
  };
  select.addEventListener('change', update);
  update();
  return { select, pass, passField, mine };
}

/** The rarely needed choices, closed until asked for. */
function moreOptions(signer, encrypting) {
  const others = signer.mine.map((k) => {
    const pass = passInput();
    const passField = field(`Passphrase of ${nameOf(k)}`, pass);
    const on = check(nameOf(k), { onchange: () => update() }, `${k.fingerprint.slice(0, 8)}, ${signLabel(k)}`);
    return { k, pass, passField, on, el: h('div.stack', null, on.el, passField) };
  });
  const update = () => {
    for (const o of others) {
      o.el.hidden = o.k.fingerprint === signer.select.value;
      o.passField.hidden = !o.on.input.checked || !o.k.passphraseProtected;
    }
  };
  signer.select.addEventListener('change', update);
  update();
  const words = h('div.stack');
  const addWord = button('Add another password', () => words.append(field(`Password ${words.children.length + 2}`, passInput())));
  const expires = h('input', { type: 'date', min: new Date(Date.now() + 864e5).toISOString().slice(0, 10) });
  const hide = check('Do not say who can open it', {}, 'The message no longer names the keys it is for. Recipients with several keys may have to try each.');
  const pad = check('Hide the exact size', { checked: true }, 'Adds a little random data. Only for recipients whose key supports the newer message format.');
  const zip = check('Compress', {}, 'Smaller, if every recipient accepts it. The size then says something about the content.');
  const text = check('Allow other line endings', {}, 'For text files that mail programs or other systems may convert.');
  const el = h('details.stack', null, h('summary', null, 'More options'), h('div.stack', null,
    others.length > 1 && h('fieldset', null, h('legend', null, 'Also sign with'), h('div.stack', null, others.map((o) => o.el))),
    others.length > 0 && field('Signature expires (optional)', expires, 'After this day the signature no longer counts.'),
    encrypting ? [h('fieldset', null, h('legend', null, 'More passwords'), h('div.stack', null, words, h('div.row', null, addWord))), hide.el, pad.el, zip.el] : text.el));
  return {
    el,
    get asText() { return text.input.checked; },
    /** What the engine calls MessageOptions. */
    get(recipients, password, armor) {
      const first = byId(signer.select.value);
      const signers = first ? [{ fingerprint: first.fingerprint, passphrase: signer.pass.value }] : [];
      for (const o of others) if (o.on.input.checked && o.k !== first && !o.el.hidden) signers.push({ fingerprint: o.k.fingerprint, passphrase: o.pass.value });
      return {
        recipients, signers, armor,
        passwords: [password, ...[...words.querySelectorAll('input')].map((i) => i.value)].filter(Boolean),
        hideRecipients: hide.input.checked, hideSize: pad.input.checked, compress: zip.input.checked,
        signatureExpires: signers.length && expires.value ? Date.parse(`${expires.value}T23:59:59`) / 1000 : null,
      };
    },
  };
}

function encryptPage() {
  const to = new Set();
  const usable = () => state.keys.filter((k) => k.canEncrypt);
  const src = source({ label: 'Text to encrypt', placeholder: 'Write or paste text' });
  const safety = h('div.stack', { 'aria-live': 'polite' });
  const out = h('div.stack');
  const filter = h('input', { type: 'search', placeholder: 'Find a key', 'aria-label': 'Find a key', oninput: () => fill() });
  const list = h('ul.pick');
  const password = passInput({ oninput: () => judge() });
  const signer = signerSelect('Do not sign');
  const more = moreOptions(signer, true);
  const armor = check('Save files as text', {}, 'Larger, but survives being pasted into a message.');

  function fill() {
    const q = filter.value.toLowerCase();
    list.replaceChildren(...usable().filter((k) => to.has(k.fingerprint) || `${k.userIds.join(' ')} ${k.fingerprint}`.toLowerCase().includes(q))
      .map((k) => h('li.split', null, h('label', null,
        h('input', { type: 'checkbox', checked: to.has(k.fingerprint), onchange: (e) => { if (e.target.checked) to.add(k.fingerprint); else to.delete(k.fingerprint); judge(); } }),
        hexIcon(k.postQuantumEncryption ? 2 : 0),
        h('span.who', null, nameOf(k), h('small', null, `${shortId(k)} · ${label(k.postQuantumEncryption, k.deprecatedEncryption)}${k.verified ? '' : ' · fingerprint not verified'}`))),
        h('button.btn.small', { type: 'button', 'aria-label': `Structure of ${nameOf(k)}`, onclick: () => structureOf(k) }, 'Structure'))));
  }
  /** Opens on top of the page, so nothing written here is lost. */
  async function structureOf(k) {
    const f = k.fingerprint;
    await structureDialog(await engine.call('inspectKey', { fpr: f }), {
      forMessage: true,
      choice: [to.has(f) ? 'Remove as recipient' : 'Add as recipient', () => { if (!to.delete(f)) to.add(f); }],
    });
    fill();
    judge();
  }
  async function judge() {
    if (!to.size && !password.value) { safety.replaceChildren(); return; }
    const s = await engine.call('assess', { recipients: [...to], password: Boolean(password.value) });
    safety.replaceChildren(s.postQuantum
      ? note('good', 'Post-quantum', 'Every recipient key resists attack by a quantum computer.')
      : s.weakRecipients.length
        ? note('warn', 'Not post-quantum', `These recipients have classical keys: ${s.weakRecipients.join(', ')}.`)
        : note('', 'Password added', 'Anyone who knows or guesses the password can open this, so its strength matters.'));
    if (s.deprecatedRecipients.length) safety.append(note('warn', 'Deprecated', `Encryption to these keys relies on algorithms that US agencies advised on 30 December 2026 to replace quickly: ${s.deprecatedRecipients.join(', ')}. Ask for new keys.`));
  }

  const go = button('Encrypt', () => run(go, out, signer.select.value ? 'Signing and encrypting…' : 'Encrypting…', async () => {
    const options = more.get([...to], password.value, true);
    if (!to.size && !options.passwords.length) throw new Error('Choose a recipient or enter a password.');
    if (src.mode === 'text') {
      if (!src.text()) throw new Error('There is no text to encrypt.');
      const r = await engine.call('write', { data: utf8(src.text()), options });
      return output(new TextDecoder().decode(r), 'message.asc');
    }
    if (!src.files.length) throw new Error('Choose at least one file.');
    const done = h('ul.files');
    for (const f of src.files) {
      const armored = armor.input.checked;
      const r = await engine.call('write', { data: await bytes(f), options: { ...options, armor: armored } });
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
        usable().length ? h('div.stack', null, usable().length > 5 && filter, list)
          : note('', 'No keys to encrypt to yet', h('div.row', null, 'Create your own or import someone else\'s.', button('Go to keys', () => goKeys())))),
      field('Password (optional)', password, 'Also lets anyone with this password open it.'),
      safety,
      field('Sign as', signer.select, signer.mine.length ? null : 'You need a secret key of your own to sign.'),
      signer.passField,
      armor.el,
      more.el),
    h('div.stack', null, go, out))];
}
const goKeys = () => go('keys');

function signPage() {
  const src = source({ label: 'Text to sign', placeholder: 'Write or paste text' });
  const signer = signerSelect();
  const more = moreOptions(signer, false);
  const out = h('div.stack');
  const go = button('Sign', () => run(go, out, 'Signing…', async () => {
    const options = more.get([], '', false);
    if (src.mode === 'text') {
      if (!src.text()) throw new Error('There is no text to sign.');
      return output(await engine.call('signReadable', { text: src.text(), options }), 'signed.txt.asc');
    }
    if (!src.files.length) throw new Error('Choose at least one file.');
    const done = h('ul.files');
    for (const f of src.files) {
      const r = await engine.call('signSeparately', { data: await bytes(f), text: more.asText, options });
      done.append(h('li', null, h('span', null, `${f.name}.sig`), button('Save', () => download(r, `${f.name}.sig`))));
    }
    return [note('good', null, 'Signed. Send each .sig file together with its original.'), done];
  }), 'main');
  if (!signer.mine.length) {
    return [head('Sign'), note('', 'You need a key of your own to sign', h('div.row', null, 'Create one first.', button('Go to keys', goKeys)))];
  }
  return [head('Sign'), h('div.two', null, h('div.panel.stack', null, src.el),
    h('div.panel.stack.side', null, field('Sign as', signer.select), signer.passField,
      h('p.hint', null, 'Text stays readable, with the signature underneath. For files you get a separate .sig file. Signing does not hide anything.'),
      more.el),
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
    return note(s.deprecated && kind === 'good' ? 'warn' : kind, title, s.detail ? `${parts}. ${s.detail}` : parts);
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
    return [signatures(r.info.signatures, r.info.encrypted), ...r.info.warnings.map((w) => note('warn', null, w)),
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
  return h(fpr.length === 40 ? 'div.fpr.short' : 'div.fpr', { role: 'img', 'aria-label': `Fingerprint ${fpr.match(/.{4}/g).join(' ')}` }, fpr.match(/.{4}/g).map((g) => h('span', null, g)));
}

function keysPage() {
  const groups = [['Your keys', state.keys.filter((k) => k.secret)], ["Other people's keys", state.keys.filter((k) => !k.secret)]];
  const selected = byId(state.selected) || state.keys[0];
  const list = groups.filter(([, ks]) => ks.length).map(([title, ks]) => h('section.keylist', null, h('h2', null, title), h('ul.items', null,
    ks.map((k) => h('li', null, h('button', {
      type: 'button', 'aria-current': k === selected ? 'true' : null, onclick: () => { state.selected = k.fingerprint; render(); },
    }, hexIcon(k.status === 'VALID' ? pqLevel(k) : -1), h('span.who', null, nameOf(k), h('small', null, [shortId(k), statusText(k) || (k.verified ? 'Verified' : 'Not verified'), deprecated(k) && 'Deprecated'].filter(Boolean).join(' · ')))))))));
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
  const live = k.status !== 'REVOKED';
  const status = k.status === 'VALID' ? null
    : note('bad', statusText(k), { REVOKED: 'This key was withdrawn by its owner. Do not use it for new messages.', EXPIRED: 'This key is past its expiry date.', INVALID: 'This key has no usable self-signature.' }[k.status]);
  const act = (op, args) => async () => {
    try { await engine.call(op, args); await refresh(); render(); } catch (e) { alertDialog(e.message); }
  };
  return h('section.panel.stack', { 'aria-label': nameOf(k) },
    h('div.row', null, hexIcon(k.status === 'VALID' ? pqLevel(k) : -1), h('h2.who', null, nameOf(k))),
    status,
    deprecated(k) && note('warn', 'Deprecated', `This key relies on an algorithm that ${ADVICE} quickly. Structure shows which part. ${k.secret ? 'Create a new key, send it to your contacts and keep this one to open old messages.' : 'Ask the owner for a new key.'}`),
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
      k.secret && button('Save secret key', () => exportSecret(k)),
      button('Structure', () => structurePage(k))),
    k.secret && h('div.row', null,
      button('Change passphrase', () => passphraseDialog(k)),
      live && button('Change expiry', () => expiryDialog(k)),
      live && button('Names', () => namesDialog(k)),
      live && button('Subkeys', () => subkeysDialog(k)),
      live && button('Revocation certificate', () => certificateDialog(k)),
      live && button('Revoke', () => revokeDialog(k), 'danger')),
    h('div.row', null, !k.secret && k.status === 'VALID' && state.keys.some(certifier) && button('Certify', () => certifyDialog(k)), button('Delete', () => deleteDialog(k), 'danger')));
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
function dialog(title, body, label, submit, kind = 'main', size = '') {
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
    const d = h(`dialog${size}`, { 'aria-label': title, onclose: () => { d.remove(); done(result); }, oncancel: (e) => { if (ok.disabled) e.preventDefault(); } }, form);
    document.body.append(d);
    d.showModal();
    // The browser focuses the first button, which may be far down.
    if (size) { const t = form.firstElementChild; t.tabIndex = -1; t.focus(); d.scrollTop = 0; }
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
  const kind = h('select', { onchange: () => about() }, 
    PROFILES.filter(([, , d]) => !d.startsWith('Compat')).map(([id, label]) => h('option', { value: id }, label)),
    h('optgroup', { label: 'Compatibility' }, PROFILES.filter(([, , d]) => d.startsWith('Compat')).map(([id, label]) => h('option', { value: id }, label))));
  kind.value = DEFAULT_PROFILE;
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
  const seen = h('div');
  const inputs = async () => {
    const all = src.mode === 'text' ? [utf8(src.text())] : await Promise.all(src.files.map(bytes));
    if (!all.length || !all[0].length) throw new Error('Paste a key or choose a file.');
    return all;
  };
  const look = button('Check the structure first', async () => {
    try {
      seen.replaceChildren();
      for (const data of await inputs()) for (const s of await engine.call('inspectKeys', { data })) await structureDialog(s, { outside: true });
    } catch (e) { seen.replaceChildren(note('bad', null, e.message)); }
  });
  const got = await dialog('Import keys', [h('p.hint', null, 'Public keys, secret keys, revocation certificates and Hexad backups all work.'), src.el, h('div.row', null, look), seen], 'Import', async () => {
    const all = [];
    for (const data of await inputs()) all.push(...await engine.call('import', { data }));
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
  if (['changePassphrase', 'addName', 'addSubkey'].includes(op)) state.backupDue = true;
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

function revokeForm(title, k, text, op, extra) {
  const why = h('select', null, h('option', { value: '' }, 'I no longer use it'), h('option', { value: '1' }, 'Someone else may have the secret key'));
  const comment = h('input', { type: 'text' });
  return change(title, k, h('div.stack', null, note('warn', 'This cannot be undone', `${text} Send the changed public key to your contacts afterwards.`),
    field('Reason', why), field('Note for others (optional)', comment)), 'Revoke', op, () => ({ ...extra, compromised: Boolean(why.value), reason: comment.value }), 'danger');
}
const revokeDialog = (k) => revokeForm('Revoke this key', k, 'Nobody will be able to encrypt to this key. You can still open old messages.', 'revoke');

// ---- key structure ---------------------------------------------------------------------------------------

const lower = (x) => x.toLowerCase();
const facts = (rows) => h('dl.facts', null, rows.filter(Boolean).map(([a, b]) => [h('dt', null, a), h('dd', null, b)]));
const badge = (kind, text) => h(`span.badge${kind ? `.${kind}` : ''}`, null, text);
const pretty = (f) => f.match(/.{1,4}/g).join(' ');

/** Shows how a key is built. `choice` is [label, action] for adding or removing it as a recipient. */
async function structureDialog(s, { forMessage = false, outside = false, choice = null } = {}) {
  const main = s.names.find((n) => n.main)?.text || `Key ${s.fingerprint.slice(0, 16)}`;
  const mark = h('div');
  const verified = () => mark.replaceChildren(s.verified
    ? h('p', null, '✓ You marked this fingerprint as verified.')
    : outside ? h('p.hint', null, 'Compare every group with the owner before you trust this key.')
      : h('div.row', null, h('span.hint.who', null, 'Compare every group with the owner, in person or by phone. Then:'),
        button('Mark as verified', async () => {
          await engine.call('setVerified', { fpr: s.fingerprint, on: true });
          await refresh();
          s.verified = true;
          verified();
        })));
  verified();
  const part = (p, i) => h('li', null, h(`div.part${p.used ? '.used' : ''}`, null,
    h('div.row', null, h('strong', null, i ? 'Subkey' : 'Primary key'), h('span', null, `${p.algorithm}, ${p.size}`),
      badge(p.postQuantum ? 'good' : 'warn', p.postQuantum ? 'post-quantum' : 'classical'),
      p.deprecated && badge('bad', 'deprecated'),
      p.status !== 'VALID' && badge('bad', lower(p.status)),
      p.used && badge('used', forMessage ? 'used for this message' : 'used for messages')),
    h('p.code', null, pretty(p.fingerprint)),
    facts([['Purpose', p.purpose || [p.certifies && 'certify', p.signs && 'sign', p.encrypts && 'encrypt'].filter(Boolean).join(', ') || 'none'],
      ['Version', p.version], ['Created', day(p.created)], ['Expires', p.expires ? day(p.expires) : 'Never'],
      ['Why', p.reason], ['Check', p.check]])));
  const [primary, ...subs] = s.parts;
  const list = (l) => (l.length ? l.join(', ') : 'none listed');
  const body = h('div.stack', null,
    h('p.who', null, main),
    s.problems.map((p) => note(s.status === 'VALID' ? 'warn' : 'bad', null, p)),
    fingerprint(s.fingerprint), mark,
    h('h2', null, 'Parts'),
    h('ul.tree', null, h('li', null, part(primary, 0).firstElementChild,
      h('ul.tree', null,
        s.names.map((n) => h('li', null, h('div.part', null,
          h('div.row', null, h('strong', null, 'Name'), h('span.who', null, n.text), n.main && badge('', 'main'), n.status !== 'VALID' && badge('bad', lower(n.status))),
          n.certifications.map((c) => h('p.hint', null, `Certified by ${c.name} (${c.by.slice(0, 16)}) on ${day(c.made)}${c.exportable ? '' : ', private'}`))))),
        subs.map((p) => part(p, 1))))),
    h('h2', null, 'What the key accepts'),
    facts([['Ciphers', list(s.ciphers)], ['Modes', list(s.modes) + (s.seipdV2 ? '' : ' (no support for the newer message format)')], ['Hashes', list(s.hashes)],
      ['A message gets', s.encryption || 'Nobody can encrypt to this key']]),
    s.notes.map((n) => h('p.hint', null, n)));
  if (!choice) return dialog('Key structure', body, 'Close', null, 'main', '.wide');
  return dialog('Key structure', body, choice[0], choice[1], 'main', '.wide');
}

async function structurePage(k) {
  await structureDialog(await engine.call('inspectKey', { fpr: k.fingerprint }));
  render();
}

// ---- names, subkeys, certifications ----------------------------------------------------------------------

/** Lists parts of a key with a button for each thing to do; comes back after every change. */
async function manage(title, k, hint, items) {
  for (;;) {
    const s = await engine.call('inspectKey', { fpr: k.fingerprint });
    let next = null;
    const { rows, extra } = items(s, byId(k.fingerprint));
    const act = (label, job) => button(label, (e) => { next = job; e.target.closest('dialog').close(); });
    const line = ([text, sub, ...actions]) => h('li', null, h('span.who', null, text, h('small', null, sub)), h('span.row', null, actions.filter(Boolean).map(([l, j]) => act(l, j))));
    await dialog(title, [h('p.hint', null, hint), h('ul.files', null, rows.map(line)), h('div.row', null, extra.map(([l, j]) => act(l, j)))], 'Close', null, 'main', '.wide');
    if (!next) return;
    await next();
  }
}

function namesDialog(k) {
  return manage('Names', k, 'Send your public key to your contacts again after a change.', (s, now) => ({
    rows: s.names.map((n) => [n.text, [n.main && 'main', n.status !== 'VALID' && lower(n.status)].filter(Boolean).join(', '),
      n.status === 'VALID' && !n.main && ['Make main', () => change('Make this the main name', now, h('p', null, n.text), 'Change', 'addName', () => ({ name: n.text, main: true }))],
      n.status === 'VALID' && ['Revoke', () => change('Revoke this name', now, note('warn', n.text, 'Others will see that this name no longer belongs to your key.'), 'Revoke', 'revokeName', () => ({ name: n.text }), 'danger')]]),
    extra: [['Add a name', () => {
      const name = h('input', { type: 'text', required: true });
      const mail = h('input', { type: 'text', inputMode: 'email' });
      const main = check('Make it the main name', {});
      return change('Add a name', now, h('div.stack', null, field('Name', name), field('Email (optional)', mail), main.el), 'Add', 'addName',
        () => ({ name: name.value.trim().replace(/[<>]/g, '') + (mail.value.trim() ? ` <${mail.value.trim().replace(/[<>]/g, '')}>` : ''), main: main.input.checked }));
    }]],
  }));
}

function subkeysDialog(k) {
  const add = (now, old) => {
    const kind = h('select', null, PARTS.filter(([id]) => (now.version === 6 ? !V4_ONLY.includes(id) : V4_PARTS.includes(id)))
      .map(([id, label, signs]) => h('option', { value: id }, `${label} (${signs ? 'signs' : 'encrypts'})`)));
    const e = expiryInput();
    return change(old ? 'Replace a subkey' : 'Add a subkey', now, h('div.stack', null,
      old && h('p', null, `The new subkey takes the place of ${old.algorithm}, ${pretty(old.fingerprint.slice(0, 16))}. The old one is revoked but still opens old messages.`),
      field('Type', kind), e.el), old ? 'Replace' : 'Add', 'addSubkey', () => ({ kind: kind.value, expires: e.get(), replaces: old?.fingerprint }));
  };
  return manage('Subkeys', k, 'Subkeys do the daily work of signing and encrypting. Send your public key to your contacts again after a change.', (s, now) => ({
    rows: s.parts.slice(1).map((p) => [`${p.algorithm} (${[p.signs && 'signs', p.encrypts && 'encrypts'].filter(Boolean).join(', ') || 'no purpose'})`,
      `${pretty(p.fingerprint.slice(0, 16))} · ${lower(p.status)}${p.expires ? ` · expires ${day(p.expires)}` : ''}`,
      p.status === 'VALID' && ['Replace', () => add(now, p)],
      ['VALID', 'EXPIRED'].includes(p.status) && ['Change expiry', () => { const e = expiryInput(p.expires); return change('Change expiry', now, e.el, 'Change', 'setSubkeyExpiry', () => ({ sub: p.fingerprint, expires: e.get() })); }],
      p.status !== 'REVOKED' && p.status !== 'INVALID' && ['Revoke', () => revokeForm('Revoke this subkey', now, 'Nobody will use this subkey for new messages. It still opens old ones.', 'revokeSubkey', { sub: p.fingerprint })]]),
    extra: [['Add a subkey', () => add(now)]],
  }));
}

async function certificateDialog(k) {
  const pass = passInput();
  const text = await dialog('Revocation certificate', [
    h('p', null, 'With this file you can withdraw your key even if you lose it or forget the passphrase: import the file, then send the revoked key to your contacts.'),
    note('warn', 'Keep it apart from the key', 'Anyone who gets it can withdraw your key.'), k.passphraseProtected && field('Passphrase', pass)].filter(Boolean),
  'Save', () => engine.call('revocationCertificate', { fpr: k.fingerprint, pass: pass.value }));
  if (text) download(utf8(text), fileFor(k, 'REVOCATION'));
}

/** Keys of your own that can vouch for others. */
const certifier = (k) => k.secret && k.status === 'VALID';

async function certifyDialog(k) {
  const mine = state.keys.filter(certifier);
  const signer = h('select', null, mine.map((m) => h('option', { value: m.fingerprint }, `${nameOf(m)} (${m.fingerprint.slice(0, 8)})`)));
  const pass = passInput();
  const passField = field('Passphrase', pass);
  signer.addEventListener('change', () => { passField.hidden = !byId(signer.value).passphraseProtected; });
  signer.dispatchEvent(new Event('change'));
  const name = h('select', null, h('option', { value: '' }, 'All names'), k.userIds.map((u) => h('option', null, u)));
  const open = check('Others may see it', {}, 'Otherwise the statement stays on this device and is not part of the exported key.');
  const undo = check('Withdraw my earlier statement instead', { onchange: () => { name.disabled = open.input.disabled = undo.input.checked; } });
  const ok = await dialog('Certify this key', h('div.stack', null, h('p', null, 'You state with your key that this key belongs to the person it names. Compare the whole fingerprint first:'),
    fingerprint(k.fingerprint), field('Name', name), field('Certify as', signer), passField, open.el, undo.el), 'Certify', () => {
    const args = { fpr: k.fingerprint, signer: signer.value, pass: pass.value };
    return undo.input.checked ? engine.call('withdraw', args) : engine.call('certify', { ...args, name: name.value || null, exportable: open.input.checked });
  });
  if (!ok) return;
  await refresh();
  render();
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
