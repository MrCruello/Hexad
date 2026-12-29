/* Runs the OpenPGP engine off the page's thread and keeps the keyring in IndexedDB.
   build.mjs puts the wasm-bindgen glue in front of this file. */
'use strict';

let ring = null;
let db = null;

const wait = (req) => new Promise((ok, no) => { req.onsuccess = () => ok(req.result); req.onerror = () => no(req.error); });

async function openStore() {
  const req = indexedDB.open('hexad', 1);
  req.onupgradeneeded = () => { req.result.createObjectStore('keys'); req.result.createObjectStore('meta'); };
  return wait(req);
}

const finished = (tx) => new Promise((ok, no) => { tx.oncomplete = ok; tx.onerror = tx.onabort = () => no(tx.error); });

/** Writes the named keys; a key no longer in the ring is removed. */
async function store(fprs, meta = {}) {
  if (!db) return;
  const list = new Map(JSON.parse(ring.list()).map((k) => [k.fingerprint, k]));
  const tx = db.transaction(['keys', 'meta'], 'readwrite', { durability: 'strict' });
  for (const f of fprs) {
    const k = list.get(f);
    if (k) tx.objectStore('keys').put({ data: ring.save(f), verified: k.verified }, f);
    else tx.objectStore('keys').delete(f);
  }
  for (const [k, v] of Object.entries(meta)) tx.objectStore('meta').put(v, k);
  await finished(tx);
}

const changed = async (json, meta) => {
  const k = JSON.parse(json);
  await store((Array.isArray(k) ? k : [k]).map((x) => x.fingerprint), meta);
  return k;
};

const opened = (o) => {
  const r = { info: JSON.parse(o.info), data: o.take() };
  o.free();
  return r;
};

const ops = {
  async init({ wasm }) {
    await wasm_bindgen({ module_or_path: wasm });
    ring = new wasm_bindgen.Keyring();
    const problems = [];
    let backupDue = false;
    try {
      db = await openStore();
      const tx = db.transaction(['keys', 'meta']);
      const keys = tx.objectStore('keys');
      const [ids, rows, due] = await Promise.all([wait(keys.getAllKeys()), wait(keys.getAll()), wait(tx.objectStore('meta').get('backupDue'))]);
      backupDue = Boolean(due);
      rows.forEach((r, i) => {
        try { ring.load(r.data, r.verified); } catch (e) { problems.push(`${String(ids[i]).slice(0, 16)}: ${readable(e).message}`); }
      });
    } catch (e) {
      db = null;
    }
    return { stored: Boolean(db), problems, backupDue };
  },
  list: () => JSON.parse(ring.list()),
  generate: ({ profile, uid, pass, expires }) => changed(ring.generate(profile, uid, pass, expires ?? undefined), { backupDue: true }),
  import: async ({ data }) => {
    const k = JSON.parse(ring.import(data));
    await store(k.map((x) => x.fingerprint), k.some((x) => x.secret) ? { backupDue: true } : {});
    return k;
  },
  exportPublic: ({ fpr }) => ring.exportPublic(fpr),
  exportSecret: ({ fpr }) => ring.exportSecret(fpr),
  backup: () => ring.backup(),
  backupDone: () => store([], { backupDue: false }),
  async delete({ fpr }) { ring.delete(fpr); await store([fpr]); },
  async setVerified({ fpr, on }) { ring.setVerified(fpr, on); await store([fpr]); },
  changePassphrase: ({ fpr, old, pass }) => changed(ring.changePassphrase(fpr, old, pass), { backupDue: true }),
  setExpiry: ({ fpr, pass, expires }) => changed(ring.setExpiry(fpr, pass, expires ?? undefined)),
  revoke: ({ fpr, pass, compromised, reason }) => changed(ring.revoke(fpr, pass, compromised, reason)),
  revocationCertificate: ({ fpr, pass }) => ring.revocationCertificate(fpr, pass),
  addName: ({ fpr, pass, name, main }) => changed(ring.addName(fpr, pass, name, main), { backupDue: true }),
  revokeName: ({ fpr, pass, name }) => changed(ring.revokeName(fpr, pass, name)),
  addSubkey: ({ fpr, pass, kind, expires, replaces }) => changed(ring.addSubkey(fpr, pass, kind, expires ?? undefined, replaces ?? undefined), { backupDue: true }),
  revokeSubkey: ({ fpr, pass, sub, compromised, reason }) => changed(ring.revokeSubkey(fpr, pass, sub, compromised, reason)),
  setSubkeyExpiry: ({ fpr, pass, sub, expires }) => changed(ring.setSubkeyExpiry(fpr, pass, sub, expires ?? undefined)),
  certify: ({ fpr, name, signer, pass, exportable }) => changed(ring.certify(fpr, name ?? undefined, signer, pass, exportable)),
  withdraw: ({ fpr, signer, pass }) => changed(ring.withdraw(fpr, signer, pass)),
  inspectKey: ({ fpr }) => JSON.parse(ring.inspectKey(fpr)),
  inspectKeys: ({ data }) => JSON.parse(ring.inspectKeys(data)),
  assess: ({ recipients, password }) => JSON.parse(ring.assess(recipients, password)),
  write: ({ data, options }) => ring.write(data, JSON.stringify(options)),
  signSeparately: ({ data, text, options }) => ring.signSeparately(data, text, JSON.stringify(options)),
  signReadable: ({ text, options }) => ring.signReadable(text, JSON.stringify(options)),
  inspect: ({ data }) => JSON.parse(ring.inspect(data)),
  decrypt: ({ data, keyPass, password }) => opened(ring.decrypt(data, keyPass, password)),
  verifyDetached: ({ data, signature }) => JSON.parse(ring.verifyDetached(data, signature)),
  verifyCleartext: ({ text }) => opened(ring.verifyCleartext(text)),
};

function readable(e) {
  if (typeof e === 'string') { try { return JSON.parse(e); } catch { /* not ours */ } }
  return { kind: 'Crash', message: String(e && e.message || e) };
}

let queue = Promise.resolve();
self.onmessage = ({ data: { id, op, args } }) => {
  // One at a time: an operation must not see the keyring half-way through another one's change.
  queue = queue.then(async () => {
    try {
      const value = await ops[op](args || {});
      const move = [value, value && value.data].filter((v) => v instanceof Uint8Array).map((v) => v.buffer);
      self.postMessage({ id, value }, move);
    } catch (e) {
      self.postMessage({ id, error: readable(e) });
    }
  });
};
