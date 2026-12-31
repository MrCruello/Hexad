//! The keyring: generating, importing, changing and describing keys.

use std::collections::BTreeSet;

use pgp::{
    composed::{ArmorOptions, PublicOrSecret, SignedPublicKey, SignedPublicSubKey, SignedSecretKey},
    crypto::hash::HashAlgorithm,
    packet::{Packet, PacketTrait, RevocationCode, Signature, SignatureType},
    ser::Serialize,
    types::{Fingerprint, KeyDetails, KeyId, KeyVersion, Password, S2kParams, SecretParams, StringToKey},
};

use crate::{
    edit::Editor,
    error::{Fail, Kind, Res, damaged, fail},
    packets,
    policy::{self, Part},
    structure::{self, KeyStructure},
};

/// The Argon2 memory a stranger's file may demand, as a power of two in KiB. A browser tab has at most 4 GiB of
/// WebAssembly memory and no single allocation may reach 2 GiB, so 1 GiB is the practical ceiling there.
pub const MAX_ARGON2_EXP: u8 = if cfg!(target_pointer_width = "32") { 20 } else { 21 };

const MAX_IMPORT: usize = 64 << 20;

pub struct Key {
    pub public: SignedPublicKey,
    pub secret: Option<SignedSecretKey>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SubkeyInfo {
    pub fingerprint: String,
    pub algorithm: String,
    pub signs: bool,
    pub encrypts: bool,
    pub post_quantum: bool,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub fingerprint: String,
    pub version: u8,
    pub user_ids: Vec<String>,
    pub algorithm: String,
    pub subkeys: Vec<SubkeyInfo>,
    pub created: u64,
    pub expires: Option<u64>,
    /// VALID, EXPIRED, REVOKED or INVALID
    pub status: &'static str,
    pub secret: bool,
    pub passphrase_protected: bool,
    pub can_encrypt: bool,
    pub can_sign: bool,
    pub post_quantum_encryption: bool,
    pub post_quantum_signing: bool,
    /// What others encrypt to relies on an algorithm that US agencies advise replacing.
    pub deprecated_encryption: bool,
    /// The same for its signatures or its identity.
    pub deprecated_signing: bool,
    pub verified: bool,
}

impl KeyInfo {
    pub fn name(&self) -> String {
        self.user_ids.first().cloned().unwrap_or_else(|| format!("Key {}", &self.fingerprint[..16]))
    }
}

/// Names come from strangers. Control and text-direction characters could make one look like another.
pub fn display_safe(s: &str) -> String {
    let bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    s.chars().map(|c| if bad(c) { '\u{fffd}' } else { c }).collect()
}

pub fn hex(f: &Fingerprint) -> String {
    f.as_bytes().iter().map(|b| format!("{b:02X}")).collect()
}

pub fn hash() -> HashAlgorithm {
    HashAlgorithm::Sha512
}

pub fn check_s2k(s: &StringToKey) -> Res<()> {
    if let StringToKey::Argon2 { t, p, m_enc, .. } = s {
        if *m_enc > MAX_ARGON2_EXP || *t > 10 || *p > 16 {
            return fail(Kind::Unsupported, "The password protection needs more memory than this device allows.");
        }
    }
    Ok(())
}

pub fn check_secret_cost(p: &SecretParams) -> Res<()> {
    let SecretParams::Encrypted(e) = p else { return Ok(()) };
    match e.string_to_key_params() {
        S2kParams::Aead { s2k, .. } | S2kParams::Cfb { s2k, .. } | S2kParams::MalleableCfb { s2k, .. } => {
            check_s2k(s2k)
        }
        _ => Ok(()),
    }
}

fn protected(p: &SecretParams) -> bool {
    p.is_encrypted()
}

impl Key {
    pub fn fingerprint(&self) -> String {
        hex(&self.public.primary_key.fingerprint())
    }

    fn from_secret(secret: SignedSecretKey) -> Self {
        Key { public: secret.to_public_key(), secret: Some(secret) }
    }

    pub fn secret_available(&self, part: Part) -> bool {
        let Some(s) = &self.secret else { return false };
        match part {
            Part::Primary => true,
            Part::Sub(i) => {
                let f = self.public.public_subkeys[i].key.fingerprint();
                s.secret_subkeys.iter().any(|k| k.key.fingerprint() == f)
            }
        }
    }

    pub fn info(&self, verified: bool) -> KeyInfo {
        let k = &self.public;
        let now = policy::now();
        let names = structure::names(self, &[]);
        let with = |status| names.iter().filter(|n| n.status == status).map(|n| n.text.clone()).collect::<Vec<_>>();
        let mut user_ids = with("VALID");
        if user_ids.is_empty() {
            user_ids = with("REVOKED");
        }
        let expires = policy::primary_expiry(k);
        let status = structure::status(self);
        let enc = policy::encryption_parts(k);
        let sign = policy::signing_part(k, |p| self.secret.is_none() || self.secret_available(p));
        let algorithm = |p: &Part| match p {
            Part::Primary => k.primary_key.algorithm(),
            Part::Sub(i) => k.public_subkeys[*i].key.algorithm(),
        };
        let old = |p: &Part| match p {
            Part::Primary => policy::deprecated(&k.primary_key).is_some(),
            Part::Sub(i) => policy::deprecated(&k.public_subkeys[*i].key).is_some(),
        };
        KeyInfo {
            fingerprint: self.fingerprint(),
            version: k.primary_key.version().into(),
            user_ids,
            algorithm: policy::algorithm_name(k.primary_key.algorithm()),
            subkeys: k
                .public_subkeys
                .iter()
                .map(|s| SubkeyInfo {
                    fingerprint: hex(&s.key.fingerprint()),
                    algorithm: policy::algorithm_name(s.key.algorithm()),
                    signs: policy::subkey_can_sign(k, s, now),
                    encrypts: policy::subkey_can_encrypt(k, s, now),
                    post_quantum: policy::is_pq_kem(s.key.algorithm()) || policy::is_pq_sig(s.key.algorithm()),
                })
                .collect(),
            created: policy::secs(k.primary_key.created_at()),
            expires,
            status,
            secret: self.secret.is_some(),
            passphrase_protected: self.secret.as_ref().is_some_and(|s| {
                protected(s.primary_key.secret_params())
                    && s.secret_subkeys.iter().all(|k| protected(k.key.secret_params()))
            }),
            can_encrypt: !enc.is_empty(),
            can_sign: self.secret.is_some() && sign.is_some(),
            post_quantum_encryption: !enc.is_empty() && enc.iter().all(|p| policy::is_pq_kem(algorithm(p))),
            post_quantum_signing: sign.is_some_and(|p| policy::is_pq_sig(algorithm(&p))),
            deprecated_encryption: enc.iter().any(old),
            deprecated_signing: old(&Part::Primary) || sign.is_some_and(|p| old(&p)),
            verified,
        }
    }

    /// Removes certifications that are private to a device, except those `keep` accepts.
    fn drop_private(&mut self, keep: impl Fn(&Signature) -> bool) {
        let secret = self.secret.iter_mut().map(|s| &mut s.details);
        for d in std::iter::once(&mut self.public.details).chain(secret) {
            for u in &mut d.users {
                u.signatures.retain(|s| s.exportable_certification() || keep(s));
            }
        }
    }

    /// The form that may be handed to others.
    fn shared(&self) -> Key {
        let mut k = Key { public: self.public.clone(), secret: self.secret.clone() };
        k.drop_private(|_| false);
        k
    }

    /// Checks the passphrase against the primary key.
    fn unlock_check(&self, pass: &str) -> Res<&SignedSecretKey> {
        let Some(s) = &self.secret else {
            return fail(Kind::NoKey, "You only have the public part of that key.");
        };
        try_unlock(s.primary_key.secret_params(), pass, |p| {
            s.primary_key.unlock(p, |_, _| Ok(())).map(|_| ())
        })?;
        Ok(s)
    }

    pub fn to_bytes(&self) -> Res<Vec<u8>> {
        match &self.secret {
            Some(s) => s.to_bytes(),
            None => self.public.to_bytes(),
        }
        .map_err(|e| damaged("Could not save the key", e))
    }
}

/// Runs `unlock` and turns its failure into a clear message.
pub fn try_unlock(params: &SecretParams, pass: &str, unlock: impl FnOnce(&Password) -> pgp::errors::Result<()>) -> Res<()> {
    check_secret_cost(params)?;
    if params.is_encrypted() && pass.is_empty() {
        return fail(Kind::NeedsPassphrase, "This key needs its passphrase.");
    }
    unlock(&Password::from(pass)).map_err(|_| Fail {
        kind: Kind::BadPassphrase,
        message: "Wrong passphrase for this key.".into(),
    })
}

pub struct Keyring {
    pub keys: Vec<Key>,
    pub verified: BTreeSet<String>,
    /// The most a message may expand to.
    pub max_plain: u64,
}

impl Default for Keyring {
    fn default() -> Self {
        Keyring { keys: vec![], verified: BTreeSet::new(), max_plain: crate::message::MAX_PLAIN }
    }
}

impl Keyring {
    pub fn list(&self) -> Vec<KeyInfo> {
        let mut v: Vec<_> = self.keys.iter().map(|k| k.info(self.verified.contains(&k.fingerprint()))).collect();
        v.sort_by_cached_key(|k| (!k.secret, k.name().to_lowercase()));
        v
    }

    pub fn get(&self, fpr: &str) -> Res<&Key> {
        self.keys
            .iter()
            .find(|k| k.fingerprint().eq_ignore_ascii_case(fpr))
            .ok_or_else(|| Fail { kind: Kind::NoKey, message: "That key is not in your keyring.".into() })
    }

    pub fn info(&self, fpr: &str) -> Res<KeyInfo> {
        let k = self.get(fpr)?;
        Ok(k.info(self.verified.contains(&k.fingerprint())))
    }

    fn put(&mut self, key: Key) -> KeyInfo {
        let f = key.fingerprint();
        self.keys.retain(|k| k.fingerprint() != f);
        let info = key.info(self.verified.contains(&f));
        self.keys.push(key);
        info
    }

    pub fn generate(&mut self, profile_id: &str, user_id: &str, pass: &str, expires: Option<u64>) -> Res<KeyInfo> {
        let uid = user_id.trim();
        if uid.is_empty() {
            return fail(Kind::InvalidInput, "Enter a name or email address for the key.");
        }
        let key = Key::from_secret(Editor::create(profile_id, uid, pass, expires)?);
        let f = key.fingerprint();
        self.verified.insert(f);
        Ok(self.put(key))
    }

    /// Adds every key found. Keys already present are merged, and revocations applied to the key they name.
    pub fn import(&mut self, data: &[u8]) -> Res<Vec<KeyInfo>> {
        let (found, revocations) = parse(data)?;
        for key in &found {
            if structure::status(key) == "INVALID" {
                return fail(
                    Kind::Damaged,
                    format!("The key {} has no valid self-signature, so it was not added.", &key.fingerprint()[..16]),
                );
            }
        }
        let mut added = Vec::new();
        for mut k in found {
            // Private certifications only count here if one of your own keys made them (RFC 9580, section 5.2.3.19).
            let own: Vec<Fingerprint> =
                self.keys.iter().filter(|k| k.secret.is_some()).map(|k| k.public.primary_key.fingerprint()).collect();
            k.drop_private(|s| s.issuer_fingerprint().iter().any(|f| own.contains(f)));
            let merged = match self.keys.iter().find(|o| o.fingerprint() == k.fingerprint()) {
                Some(old) => merge(old, k),
                None => k,
            };
            added.push(self.put(merged));
        }
        for r in revocations {
            added.push(self.apply_revocation(r)?);
        }
        if added.is_empty() {
            return fail(Kind::InvalidInput, "No OpenPGP key was found in that data.");
        }
        Ok(added)
    }

    /// Puts back a key as it was stored, including private certifications.
    pub fn restore(&mut self, data: &[u8], verified: bool) -> Res<()> {
        for k in parse(data)?.0 {
            let f = k.fingerprint();
            self.put(k);
            if verified {
                self.verified.insert(f);
            }
        }
        Ok(())
    }

    fn apply_revocation(&mut self, sigs: Vec<Signature>) -> Res<KeyInfo> {
        for s in &sigs {
            let (f, i) = (s.issuer_fingerprint(), s.issuer_key_id());
            let named = |k: &&Key| {
                let p = &k.public.primary_key;
                f.iter().any(|f| **f == p.fingerprint()) || i.iter().any(|i| **i == p.legacy_key_id())
            };
            let Some(k) = self.keys.iter().find(named) else { continue };
            let p = &k.public.primary_key;
            if !policy::acceptable(s, p) || s.verify_key(p).is_err() {
                return fail(Kind::Damaged, "That revocation was not made by the key it names.");
            }
            let mut public = k.public.clone();
            union(&mut public.details.revocation_signatures, vec![s.clone()]);
            let changed = merge(k, Key { public, secret: None });
            return Ok(self.put(changed));
        }
        let who = sigs.iter().find_map(|s| s.issuer_fingerprint().first().map(|f| format!(" ({})", &hex(f)[..16])));
        fail(
            Kind::NoKey,
            format!("This revokes a key you do not have{}. Import that key first.", who.unwrap_or_default()),
        )
    }

    /// How a stored key is built and how messages to it would be encrypted.
    pub fn inspect_key(&self, fpr: &str) -> Res<KeyStructure> {
        let k = self.get(fpr)?;
        Ok(structure::describe(k, self.verified.contains(&k.fingerprint()), &self.keys))
    }

    /// The same for keys in a file, which are not added.
    pub fn inspect_data(&self, data: &[u8]) -> Res<Vec<KeyStructure>> {
        let (found, _) = parse(data)?;
        if found.is_empty() {
            return fail(Kind::InvalidInput, "No OpenPGP key was found in that data.");
        }
        Ok(found.iter().map(|k| structure::describe(k, self.verified.contains(&k.fingerprint()), &self.keys)).collect())
    }

    pub fn export_public(&self, fpr: &str) -> Res<String> {
        self.get(fpr)?.shared().public.to_armored_string(armor()).map_err(|e| damaged("Could not export the key", e))
    }

    pub fn export_secret(&self, fpr: &str) -> Res<String> {
        match &self.get(fpr)?.shared().secret {
            Some(s) => s.to_armored_string(armor()).map_err(|e| damaged("Could not export the key", e)),
            None => fail(Kind::NoKey, "You only have the public part of that key."),
        }
    }

    pub fn backup(&self) -> Res<String> {
        let mut out = String::new();
        for i in self.list() {
            let k = self.get(&i.fingerprint)?;
            // Unlike an export, this keeps private certifications.
            out += &match &k.secret {
                Some(s) => s.to_armored_string(armor()),
                None => k.public.to_armored_string(armor()),
            }
            .map_err(|e| damaged("Could not export the keys", e))?;
            out.push('\n');
        }
        Ok(out)
    }

    pub fn delete(&mut self, fpr: &str) -> Res<()> {
        let f = self.get(fpr)?.fingerprint();
        self.keys.retain(|k| k.fingerprint() != f);
        self.verified.remove(&f);
        Ok(())
    }

    pub fn set_verified(&mut self, fpr: &str, on: bool) -> Res<()> {
        let f = self.get(fpr)?.fingerprint();
        if on {
            self.verified.insert(f);
        } else {
            self.verified.remove(&f);
        }
        Ok(())
    }

    pub fn change_passphrase(&mut self, fpr: &str, old: &str, new: &str) -> Res<KeyInfo> {
        let mut s = self.get(fpr)?.unlock_check(old)?.clone();
        let (old, new_pw) = (Password::from(old), Password::from(new));
        let bad = |e| damaged("Could not change the passphrase", e);
        let mut rng = rand::rng();
        s.primary_key.remove_password(&old).map_err(bad)?;
        if !new.is_empty() {
            s.primary_key.set_password_with_s2k(&new_pw, S2kParams::new_default(&mut rng, KeyVersion::V6)).map_err(bad)?;
        }
        for k in &mut s.secret_subkeys {
            check_secret_cost(k.key.secret_params())?;
            k.key.remove_password(&old).map_err(bad)?;
            if !new.is_empty() {
                k.key.set_password_with_s2k(&new_pw, S2kParams::new_default(&mut rng, KeyVersion::V6)).map_err(bad)?;
            }
        }
        Ok(self.put(Key::from_secret(s)))
    }

    fn edit(&mut self, fpr: &str, pass: &str, change: impl FnOnce(&mut Editor) -> Res<()>) -> Res<KeyInfo> {
        let mut e = Editor::new(self.get(fpr)?.unlock_check(pass)?.clone(), pass);
        change(&mut e)?;
        Ok(self.put(Key::from_secret(e.key)))
    }

    /// Only a valid or expired key can be given new names and parts.
    fn alive(&self, fpr: &str) -> Res<()> {
        let status = structure::status(self.get(fpr)?);
        if status != "VALID" && status != "EXPIRED" {
            let s = status.to_lowercase();
            return fail(Kind::InvalidInput, format!("This key is {s}, so it can no longer be changed."));
        }
        Ok(())
    }

    pub fn set_expiry(&mut self, fpr: &str, pass: &str, expires: Option<u64>) -> Res<KeyInfo> {
        self.edit(fpr, pass, |e| e.set_expiry(expires))
    }

    pub fn revoke(&mut self, fpr: &str, pass: &str, compromised: bool, reason: &str) -> Res<KeyInfo> {
        self.edit(fpr, pass, |e| {
            let sig = e.revocation(code(compromised), reason)?;
            e.key.details.revocation_signatures.push(sig);
            Ok(())
        })
    }

    /// A statement that revokes the key when someone imports it, to be kept in a safe place for the day the key or its
    /// passphrase is lost. The key itself is not changed.
    pub fn revocation_certificate(&self, fpr: &str, pass: &str) -> Res<String> {
        let k = self.get(fpr)?;
        let e = Editor::new(k.unlock_check(pass)?.clone(), pass);
        let bad = |e| damaged("Could not create the revocation certificate", e);
        let sig = e.revocation(RevocationCode::NoReason, "")?;
        let mut data = Vec::new();
        // RFC 9580, sections 10.1.2 and 10.1.4: the newer form also names the key.
        if k.public.primary_key.version() == KeyVersion::V6 {
            k.public.primary_key.to_writer_with_header(&mut data).map_err(bad)?;
        }
        sig.to_writer_with_header(&mut data).map_err(bad)?;
        let note = format!("Importing this revokes the key {} for good", &k.fingerprint()[..16]);
        let headers = std::collections::BTreeMap::from([("Comment".to_string(), vec![note])]);
        let mut out = Vec::new();
        pgp::armor::write(&Raw(data), pgp::armor::BlockType::PublicKey, &mut out, Some(&headers), false).map_err(bad)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    // ---- names, subkeys and certifications -----------------------------------------------------------------

    /// Adds a name to your key. `main` makes it the one shown first; with an existing name, it only does that.
    pub fn add_name(&mut self, fpr: &str, pass: &str, name: &str, main: bool) -> Res<KeyInfo> {
        let name = name.trim();
        if name.is_empty() {
            return fail(Kind::InvalidInput, "Enter a name or email address.");
        }
        self.alive(fpr)?;
        if !main && self.info(fpr)?.user_ids.iter().any(|u| u == name) {
            return fail(Kind::InvalidInput, "The key already has that name.");
        }
        self.edit(fpr, pass, |e| e.add_name(name, main))
    }

    pub fn revoke_name(&mut self, fpr: &str, pass: &str, name: &str) -> Res<KeyInfo> {
        self.alive(fpr)?;
        let k = self.get(fpr)?;
        let Some(real) = k.public.details.users.iter().find_map(|u| u.id.as_str().filter(|s| display_safe(s) == name))
        else {
            return fail(Kind::InvalidInput, "The key has no such name.");
        };
        let real = real.to_string();
        let valid: Vec<_> = structure::names(k, &[]).into_iter().filter(|n| n.status == "VALID").collect();
        if !valid.iter().any(|n| n.text == name) {
            return fail(Kind::InvalidInput, "That name is already revoked.");
        }
        if valid.len() == 1 {
            return fail(Kind::InvalidInput, "This is the only name of the key. Add another one first.");
        }
        self.edit(fpr, pass, |e| e.revoke_name(&real))
    }

    /// Adds a subkey. `replaces` is the fingerprint of one that is retired in the same step.
    pub fn add_subkey(&mut self, fpr: &str, pass: &str, kind: &str, expires: Option<u64>, replaces: Option<&str>) -> Res<KeyInfo> {
        self.alive(fpr)?;
        self.edit(fpr, pass, |e| {
            e.add_part(kind, policy::now(), expires)?;
            replaces.map_or(Ok(()), |r| e.revoke_part(r, RevocationCode::KeySuperseded, ""))
        })
    }

    pub fn revoke_subkey(&mut self, fpr: &str, pass: &str, sub: &str, compromised: bool, reason: &str) -> Res<KeyInfo> {
        self.edit(fpr, pass, |e| e.revoke_part(sub, code(compromised), reason))
    }

    pub fn set_subkey_expiry(&mut self, fpr: &str, pass: &str, sub: &str, expires: Option<u64>) -> Res<KeyInfo> {
        self.alive(fpr)?;
        self.edit(fpr, pass, |e| e.set_part_expiry(sub, expires))
    }

    /// States with your key `signer` that `name` (or every valid name) belongs to the key `target`. Unless
    /// `exportable`, the statement never leaves this device with the key.
    pub fn certify(&mut self, target: &str, name: Option<&str>, signer: &str, pass: &str, exportable: bool) -> Res<KeyInfo> {
        self.certification(target, name, signer, pass, exportable, false)
    }

    /// Takes back what `certify` stated.
    pub fn withdraw(&mut self, target: &str, signer: &str, pass: &str) -> Res<KeyInfo> {
        self.certification(target, None, signer, pass, false, true)
    }

    fn certification(&mut self, target: &str, name: Option<&str>, signer: &str, pass: &str, exportable: bool, withdraw: bool) -> Res<KeyInfo> {
        let (theirs, mine) = (self.get(target)?, self.get(signer)?);
        let me = mine.fingerprint();
        if theirs.fingerprint() == me {
            return fail(Kind::InvalidInput, "A key cannot certify itself.");
        }
        let secret = mine.unlock_check(pass)?.clone();
        let flags = policy::primary_self_sig(&mine.public, policy::now()).map(|s| s.key_flags()).unwrap_or_default();
        if structure::status(mine) != "VALID" || !flags.certify() {
            return fail(Kind::InvalidInput, format!("Cannot certify with {}.", mine.info(false).name()));
        }
        let s = self.inspect_key(target)?;
        if !withdraw && s.status != "VALID" {
            return fail(Kind::InvalidInput, "Only a valid key can be certified.");
        }
        let e = Editor::new(secret, pass);
        let mut public = theirs.public.clone();
        let primary = public.primary_key.clone();
        let mut any = false;
        for n in &s.names {
            let old = n.certifications.iter().find(|c| c.by == me);
            if name.is_some_and(|x| x != n.text) || if withdraw { old.is_none() } else { n.status != "VALID" } {
                continue;
            }
            let shown = |u: &&mut pgp::types::SignedUser| display_safe(&String::from_utf8_lossy(u.id.id())) == n.text;
            let Some(u) = public.details.users.iter_mut().find(shown) else { continue };
            // Withdrawing has to reach whoever got the statement.
            let sig = e.certify(&primary, u, old.filter(|_| withdraw).map_or(exportable, |c| c.exportable), withdraw)?;
            u.signatures.push(sig);
            any = true;
        }
        if !any {
            return fail(
                Kind::InvalidInput,
                if withdraw { "You have not certified that key with this one." } else { "The key has no such valid name." },
            );
        }
        let changed = merge(theirs, Key { public, secret: None });
        Ok(self.put(changed))
    }
}

fn code(compromised: bool) -> RevocationCode {
    if compromised { RevocationCode::KeyCompromised } else { RevocationCode::KeyRetired }
}

/// Bytes that are already in OpenPGP format.
pub struct Raw(pub Vec<u8>);

impl Serialize for Raw {
    fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
        Ok(w.write_all(&self.0)?)
    }
    fn write_len(&self) -> usize {
        self.0.len()
    }
}

/// The keys in armored or binary data, and separately what is nothing but a revocation.
fn parse(data: &[u8]) -> Res<(Vec<Key>, Vec<Vec<Signature>>)> {
    if data.len() > MAX_IMPORT {
        return fail(Kind::InvalidInput, "Could not read the key data: it is too large.");
    }
    let bad = |e| damaged("The key data is damaged or not supported", e);
    let (mut keys, mut revocations) = (Vec::new(), Vec::new());
    for block in armor_blocks(data) {
        let raw = if is_binary(block) { packets::small(block)? } else { packets::small(&packets::dearmor(block)?)? };
        if let Some(r) = bare_revocation(&raw) {
            revocations.push(r);
            continue;
        }
        packets::exact_secrets(&raw)?;
        for k in PublicOrSecret::from_bytes_many(std::io::Cursor::new(raw.as_slice())).map_err(bad)? {
            keys.push(match k.map_err(bad)? {
                PublicOrSecret::Public(p) => Key { public: p, secret: None },
                PublicOrSecret::Secret(s) => Key::from_secret(s),
            });
        }
    }
    Ok((keys, revocations))
}

/// The signatures, if data is nothing but a revocation with or without the primary key it is for.
fn bare_revocation(raw: &[u8]) -> Option<Vec<Signature>> {
    let mut out = Vec::new();
    for (i, p) in pgp::packet::PacketParser::new(raw).enumerate() {
        match p.ok()? {
            Packet::PublicKey(_) if i == 0 => {}
            Packet::Signature(s) if s.typ() == Some(SignatureType::KeyRevocation) => out.push(s),
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn armor() -> ArmorOptions<'static> {
    ArmorOptions { headers: None, include_checksum: false }
}

fn union(into: &mut Vec<Signature>, from: Vec<Signature>) {
    for s in from {
        if !into.contains(&s) {
            into.push(s);
        }
    }
}

/// Adds what is new in `new` to `old`. Secret material already held always wins.
fn merge(old: &Key, new: Key) -> Key {
    let mut p = old.public.clone();
    union(&mut p.details.revocation_signatures, new.public.details.revocation_signatures);
    union(&mut p.details.direct_signatures, new.public.details.direct_signatures);
    for u in new.public.details.users {
        match p.details.users.iter_mut().find(|x| x.id.id() == u.id.id()) {
            Some(x) => union(&mut x.signatures, u.signatures),
            None => p.details.users.push(u),
        }
    }
    for s in new.public.public_subkeys {
        match p.public_subkeys.iter_mut().find(|x| x.key.fingerprint() == s.key.fingerprint()) {
            Some(x) => union(&mut x.signatures, s.signatures),
            None => p.public_subkeys.push(s),
        }
    }
    let mut secret = old.secret.clone();
    match (&mut secret, new.secret) {
        // Secret parts added on another device.
        (Some(s), Some(n)) => {
            for k in n.secret_subkeys {
                if !s.secret_subkeys.iter().any(|x| x.key.fingerprint() == k.key.fingerprint()) {
                    s.secret_subkeys.push(k);
                }
            }
        }
        (s @ None, n) => *s = n,
        _ => {}
    }
    let secret = secret.map(|mut s| {
        s.details = p.details.clone();
        let mut rest: Vec<SignedPublicSubKey> = Vec::new();
        for sub in &p.public_subkeys {
            match s.secret_subkeys.iter_mut().find(|x| x.key.fingerprint() == sub.key.fingerprint()) {
                Some(x) => x.signatures = sub.signatures.clone(),
                None => rest.push(sub.clone()),
            }
        }
        s.public_subkeys = rest;
        s
    });
    match secret {
        Some(s) => Key::from_secret(s),
        None => Key { public: p, secret: None },
    }
}

/// Whether this is raw OpenPGP data rather than text. Every packet starts with the top bit set, but so does text
/// that begins with an accented letter or a byte order mark, so valid text holding an armored block wins.
pub fn is_binary(data: &[u8]) -> bool {
    if data.first().is_none_or(|b| b & 0x80 == 0) {
        return false;
    }
    let head = &data[..data.len().min(1 << 16)];
    let text = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or(""),
        Err(_) => return true,
    };
    !text.contains("-----BEGIN PGP ")
}

/// Splits text into its armored blocks; binary data is returned whole.
pub fn armor_blocks(data: &[u8]) -> Vec<&[u8]> {
    if is_binary(data) {
        return vec![data];
    }
    let find = |from: usize, what: &[u8]| {
        data.get(from..)?.windows(what.len()).position(|w| w == what).map(|p| p + from)
    };
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = find(at, b"-----BEGIN PGP ") {
        let Some(end) = find(start, b"-----END PGP ") else { break };
        let stop = find(end + 13, b"-----").map_or(data.len(), |p| p + 5);
        out.push(&data[start..stop]);
        at = stop;
    }
    out
}

pub fn key_id_hex(k: &KeyId) -> String {
    k.as_ref().iter().map(|b| format!("{b:02X}")).collect()
}
