//! What the page's worker can call. Structured results travel as JSON text, content as bytes.

use wasm_bindgen::prelude::*;

use crate::{
    error::{Fail, Kind},
    keys, message,
};

fn err(f: Fail) -> JsValue {
    // The page shows `message` and reacts to `kind`; both cross as one JSON string.
    JsValue::from_str(&serde_json::json!({ "kind": format!("{:?}", f.kind), "message": f.message }).to_string())
}

fn json(v: &impl serde::Serialize) -> String {
    serde_json::to_string(v).expect("plain data")
}

fn parsed(options: &str) -> Result<message::MessageOptions, JsValue> {
    serde_json::from_str(options)
        .map_err(|_| err(Fail { kind: Kind::InvalidInput, message: "The options are not complete.".into() }))
}

type Out<T> = Result<T, JsValue>;

/// Bytes plus the description that belongs to them.
#[wasm_bindgen]
pub struct Opened {
    data: Vec<u8>,
    info: String,
}

#[wasm_bindgen]
impl Opened {
    /// Hands the content over; a second call returns nothing.
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.data)
    }
    #[wasm_bindgen(getter)]
    pub fn info(&self) -> String {
        self.info.clone()
    }
}

#[wasm_bindgen]
#[derive(Default)]
pub struct Keyring(keys::Keyring);

#[wasm_bindgen]
impl Keyring {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores one stored key.
    pub fn load(&mut self, data: &[u8], verified: bool) -> Out<()> {
        self.0.restore(data, verified).map_err(err)
    }

    /// The stored form of one key: binary, with secret parts still locked by the passphrase.
    pub fn save(&self, fpr: &str) -> Out<Vec<u8>> {
        self.0.get(fpr).and_then(|k| k.to_bytes()).map_err(err)
    }

    pub fn list(&self) -> String {
        json(&self.0.list())
    }

    pub fn generate(&mut self, profile: &str, uid: &str, pass: &str, expires: Option<f64>) -> Out<String> {
        self.0.generate(profile, uid, pass, expires.map(|e| e as u64)).map(|k| json(&k)).map_err(err)
    }

    pub fn import(&mut self, data: &[u8]) -> Out<String> {
        self.0.import(data).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = exportPublic)]
    pub fn export_public(&self, fpr: &str) -> Out<String> {
        self.0.export_public(fpr).map_err(err)
    }

    #[wasm_bindgen(js_name = exportSecret)]
    pub fn export_secret(&self, fpr: &str) -> Out<String> {
        self.0.export_secret(fpr).map_err(err)
    }

    pub fn backup(&self) -> Out<String> {
        self.0.backup().map_err(err)
    }

    pub fn delete(&mut self, fpr: &str) -> Out<()> {
        self.0.delete(fpr).map_err(err)
    }

    #[wasm_bindgen(js_name = setVerified)]
    pub fn set_verified(&mut self, fpr: &str, on: bool) -> Out<()> {
        self.0.set_verified(fpr, on).map_err(err)
    }

    #[wasm_bindgen(js_name = changePassphrase)]
    pub fn change_passphrase(&mut self, fpr: &str, old: &str, new: &str) -> Out<String> {
        self.0.change_passphrase(fpr, old, new).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = setExpiry)]
    pub fn set_expiry(&mut self, fpr: &str, pass: &str, expires: Option<f64>) -> Out<String> {
        self.0.set_expiry(fpr, pass, expires.map(|e| e as u64)).map(|k| json(&k)).map_err(err)
    }

    pub fn revoke(&mut self, fpr: &str, pass: &str, compromised: bool, reason: &str) -> Out<String> {
        self.0.revoke(fpr, pass, compromised, reason).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = revocationCertificate)]
    pub fn revocation_certificate(&self, fpr: &str, pass: &str) -> Out<String> {
        self.0.revocation_certificate(fpr, pass).map_err(err)
    }

    #[wasm_bindgen(js_name = addName)]
    pub fn add_name(&mut self, fpr: &str, pass: &str, name: &str, main: bool) -> Out<String> {
        self.0.add_name(fpr, pass, name, main).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = revokeName)]
    pub fn revoke_name(&mut self, fpr: &str, pass: &str, name: &str) -> Out<String> {
        self.0.revoke_name(fpr, pass, name).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = addSubkey)]
    pub fn add_subkey(
        &mut self,
        fpr: &str,
        pass: &str,
        kind: &str,
        expires: Option<f64>,
        replaces: Option<String>,
    ) -> Out<String> {
        let e = expires.map(|e| e as u64);
        self.0.add_subkey(fpr, pass, kind, e, replaces.as_deref()).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = revokeSubkey)]
    pub fn revoke_subkey(&mut self, fpr: &str, pass: &str, sub: &str, compromised: bool, reason: &str) -> Out<String> {
        self.0.revoke_subkey(fpr, pass, sub, compromised, reason).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = setSubkeyExpiry)]
    pub fn set_subkey_expiry(&mut self, fpr: &str, pass: &str, sub: &str, expires: Option<f64>) -> Out<String> {
        self.0.set_subkey_expiry(fpr, pass, sub, expires.map(|e| e as u64)).map(|k| json(&k)).map_err(err)
    }

    pub fn certify(
        &mut self,
        target: &str,
        name: Option<String>,
        signer: &str,
        pass: &str,
        exportable: bool,
    ) -> Out<String> {
        self.0.certify(target, name.as_deref(), signer, pass, exportable).map(|k| json(&k)).map_err(err)
    }

    pub fn withdraw(&mut self, target: &str, signer: &str, pass: &str) -> Out<String> {
        self.0.withdraw(target, signer, pass).map(|k| json(&k)).map_err(err)
    }

    #[wasm_bindgen(js_name = inspectKey)]
    pub fn inspect_key(&self, fpr: &str) -> Out<String> {
        self.0.inspect_key(fpr).map(|s| json(&s)).map_err(err)
    }

    /// Describes the keys in a file without adding them.
    #[wasm_bindgen(js_name = inspectKeys)]
    pub fn inspect_keys(&self, data: &[u8]) -> Out<String> {
        self.0.inspect_data(data).map(|s| json(&s)).map_err(err)
    }

    pub fn assess(&self, recipients: Vec<String>, password: bool) -> Out<String> {
        self.0.assess(&recipients, password).map(|s| json(&s)).map_err(err)
    }

    /// Encrypts and/or signs. `options` is a `MessageOptions` as JSON.
    pub fn write(&self, data: Vec<u8>, options: &str) -> Out<Vec<u8>> {
        self.0.write(data, &parsed(options)?).map_err(err)
    }

    #[wasm_bindgen(js_name = signSeparately)]
    pub fn sign_separately(&self, data: &[u8], text: bool, options: &str) -> Out<Vec<u8>> {
        self.0.sign_separately(data, text, &parsed(options)?).map_err(err)
    }

    #[wasm_bindgen(js_name = signReadable)]
    pub fn sign_readable(&self, text: &str, options: &str) -> Out<String> {
        self.0.sign_readable(text, &parsed(options)?).map_err(err)
    }

    pub fn inspect(&self, data: &[u8]) -> Out<String> {
        self.0.inspect(data).map(|i| json(&i)).map_err(err)
    }

    pub fn decrypt(&self, data: &[u8], key_pass: &str, password: &str) -> Out<Opened> {
        let (data, info): (Vec<u8>, message::DecryptResult) = self.0.decrypt(data, key_pass, password).map_err(err)?;
        Ok(Opened { data, info: json(&info) })
    }

    #[wasm_bindgen(js_name = verifyDetached)]
    pub fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Out<String> {
        self.0.verify_detached(data, signature).map(|s| json(&s)).map_err(err)
    }

    #[wasm_bindgen(js_name = verifyCleartext)]
    pub fn verify_cleartext(&self, message: &str) -> Out<Opened> {
        let (text, sigs) = self.0.verify_cleartext(message).map_err(err)?;
        Ok(Opened { data: text.into_bytes(), info: json(&sigs) })
    }
}
