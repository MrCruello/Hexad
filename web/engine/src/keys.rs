//! The keyring: generating, importing, changing and describing keys.

use std::{collections::BTreeSet, num::NonZero};

use pgp::{
    composed::{
        ArmorOptions, EncryptionCaps, KeyType, PublicOrSecret, SecretKeyParamsBuilder,
        SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
    },
    crypto::{aead::AeadAlgorithm, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData},
    ser::Serialize,
    types::{
        CompressionAlgorithm, ExpirationDuration, Fingerprint, KeyDetails, KeyId, KeyVersion, Password, S2kParams,
        SecretParams, SigningKey, StringToKey, Timestamp,
    },
};
use smallvec::smallvec;

use crate::{
    error::{Fail, Kind, Res, damaged, fail},
    packets,
    policy::{self, Part},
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
        let mut user_ids: Vec<(bool, String)> = k
            .details
            .users
            .iter()
            .filter_map(|u| {
                let sig = policy::user_id_sig(k, u, now)?;
                Some((sig.is_primary(), display_safe(&String::from_utf8_lossy(u.id.id()))))
            })
            .collect();
        user_ids.sort_by_key(|(primary, _)| !primary);
        let expires = policy::primary_expiry(k);
        let status = if policy::primary_revoked(k, now) {
            "REVOKED"
        } else if expires.is_some_and(|e| e <= now) {
            "EXPIRED"
        } else if policy::primary_usable(k, now) {
            "VALID"
        } else {
            "INVALID"
        };
        let enc = policy::encryption_parts(k);
        let sign = policy::signing_part(k, |p| self.secret.is_none() || self.secret_available(p));
        let algorithm = |p: &Part| match p {
            Part::Primary => k.primary_key.algorithm(),
            Part::Sub(i) => k.public_subkeys[*i].key.algorithm(),
        };
        KeyInfo {
            fingerprint: self.fingerprint(),
            version: k.primary_key.version().into(),
            user_ids: user_ids.into_iter().map(|(_, s)| s).collect(),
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
            verified,
        }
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

/// (primary and signing algorithm, encryption algorithm)
fn profile(id: &str) -> Res<(KeyType, KeyType)> {
    Ok(match id {
        "mldsa65" => (KeyType::MlDsa65Ed25519, KeyType::MlKem768X25519),
        "mldsa87" => (KeyType::MlDsa87Ed448, KeyType::MlKem1024X448),
        "slhdsa128s" => (KeyType::SlhDsaShake128s, KeyType::MlKem768X25519),
        "slhdsa128f" => (KeyType::SlhDsaShake128f, KeyType::MlKem768X25519),
        "slhdsa256s" => (KeyType::SlhDsaShake256s, KeyType::MlKem1024X448),
        "curve25519" => (KeyType::Ed25519, KeyType::X25519),
        _ => return fail(Kind::InvalidInput, format!("Unknown key type: {id}")),
    })
}

/// Builds a self-signature by `key` with a fixed creation time.
fn self_signature(key: &impl SigningKey, typ: SignatureType, at: u64, extra: Vec<SubpacketData>) -> Res<SignatureConfig> {
    let bad = |e| damaged("Could not sign the key", e);
    let mut rng = rand::rng();
    let mut c = match key.version() {
        KeyVersion::V6 => SignatureConfig::v6(&mut rng, typ, key.algorithm(), hash()).map_err(bad)?,
        _ => SignatureConfig::v4(typ, key.algorithm(), hash()),
    };
    let mut hashed = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(at as u32))).map_err(bad)?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).map_err(bad)?,
    ];
    for d in extra {
        let critical = matches!(d, SubpacketData::KeyFlags(_) | SubpacketData::KeyExpirationTime(_));
        hashed.push(if critical { Subpacket::critical(d) } else { Subpacket::regular(d) }.map_err(bad)?);
    }
    c.hashed_subpackets = hashed;
    if key.version() != KeyVersion::V6 {
        c.unhashed_subpackets =
            vec![Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).map_err(bad)?];
    }
    Ok(c)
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
        let (sign, encrypt) = profile(profile_id)?;
        let pass_opt = (!pass.is_empty()).then(|| pass.to_string());
        let bad = |e: String| damaged("Could not create the key", e);
        let sub = |b: &mut SubkeyParamsBuilder| {
            b.version(KeyVersion::V6).passphrase(pass_opt.clone()).build().map_err(|e| bad(e.to_string()))
        };
        // Same shape as the other Hexad apps: a certify-only primary, one signing and one encryption subkey.
        let signing = sub(SubkeyParamsBuilder::default().key_type(sign.clone()).can_sign(true))?;
        let encryption = sub(SubkeyParamsBuilder::default().key_type(encrypt).can_encrypt(EncryptionCaps::All))?;
        let secret = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(sign)
            .can_certify(true)
            .feature_seipd_v2(true)
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128])
            .preferred_hash_algorithms(smallvec![
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha3_512,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha256
            ])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .preferred_aead_algorithms(smallvec![
                (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb),
                (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Ocb)
            ])
            .primary_user_id(uid.to_string())
            .passphrase(pass_opt.clone())
            .subkey(signing)
            .subkey(encryption)
            .build()
            .map_err(|e| bad(e.to_string()))?
            .generate(&mut rand::rng())
            .map_err(|e| bad(e.to_string()))?;
        let mut key = Key::from_secret(secret);
        if let Some(e) = expires {
            key = with_expiry(&key, pass, Some(e))?;
        }
        let f = key.fingerprint();
        self.verified.insert(f);
        Ok(self.put(key))
    }

    pub fn import(&mut self, data: &[u8]) -> Res<Vec<KeyInfo>> {
        if data.len() > MAX_IMPORT {
            return fail(Kind::InvalidInput, "Could not read the key data: it is too large.");
        }
        let mut found = Vec::new();
        for block in armor_blocks(data) {
            let raw = if is_binary(block) { packets::small(block)? } else { packets::small(&packets::dearmor(block)?)? };
            packets::exact_secrets(&raw)?;
            let iter = PublicOrSecret::from_bytes_many(std::io::Cursor::new(raw.as_slice()))
                .map_err(|e| damaged("The key data is damaged or not supported", e))?;
            for k in iter {
                let k = k.map_err(|e| damaged("The key data is damaged or not supported", e))?;
                let key = match k {
                    PublicOrSecret::Public(p) => Key { public: p, secret: None },
                    PublicOrSecret::Secret(s) => Key::from_secret(s),
                };
                if key.info(false).status == "INVALID" {
                    return fail(
                        Kind::Damaged,
                        format!("The key {} has no valid self-signature, so it was not added.", &key.fingerprint()[..16]),
                    );
                }
                found.push(key);
            }
        }
        if found.is_empty() {
            return fail(Kind::InvalidInput, "No OpenPGP key was found in that data.");
        }
        Ok(found
            .into_iter()
            .map(|k| {
                let merged = match self.keys.iter().find(|o| o.fingerprint() == k.fingerprint()) {
                    Some(old) => merge(old, k),
                    None => k,
                };
                self.put(merged)
            })
            .collect())
    }

    pub fn export_public(&self, fpr: &str) -> Res<String> {
        self.get(fpr)?.public.to_armored_string(armor()).map_err(|e| damaged("Could not export the key", e))
    }

    pub fn export_secret(&self, fpr: &str) -> Res<String> {
        match &self.get(fpr)?.secret {
            Some(s) => s.to_armored_string(armor()).map_err(|e| damaged("Could not export the key", e)),
            None => fail(Kind::NoKey, "You only have the public part of that key."),
        }
    }

    pub fn backup(&self) -> Res<String> {
        let mut out = String::new();
        for k in self.list() {
            out += &if k.secret { self.export_secret(&k.fingerprint)? } else { self.export_public(&k.fingerprint)? };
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

    pub fn set_expiry(&mut self, fpr: &str, pass: &str, expires: Option<u64>) -> Res<KeyInfo> {
        let k = self.get(fpr)?;
        k.unlock_check(pass)?;
        let changed = with_expiry(k, pass, expires)?;
        Ok(self.put(changed))
    }

    pub fn revoke(&mut self, fpr: &str, pass: &str, compromised: bool, reason: &str) -> Res<KeyInfo> {
        let mut s = self.get(fpr)?.unlock_check(pass)?.clone();
        let code = if compromised { RevocationCode::KeyCompromised } else { RevocationCode::KeyRetired };
        let c = self_signature(
            &s.primary_key,
            SignatureType::KeyRevocation,
            policy::now(),
            vec![SubpacketData::RevocationReason(code, reason.as_bytes().to_vec().into())],
        )?;
        let sig = c
            .sign_key(&s.primary_key, &Password::from(pass), s.primary_key.public_key())
            .map_err(|e| damaged("Could not revoke the key", e))?;
        s.details.revocation_signatures.push(sig);
        Ok(self.put(Key::from_secret(s)))
    }
}

pub fn armor() -> ArmorOptions<'static> {
    ArmorOptions { headers: None, include_checksum: false }
}

fn with_expiry(key: &Key, pass: &str, expires: Option<u64>) -> Res<Key> {
    let Some(mut s) = key.secret.clone() else {
        return fail(Kind::NoKey, "You only have the public part of that key.");
    };
    if s.primary_key.version() != KeyVersion::V6 {
        return fail(Kind::Unsupported, "The expiry date can only be changed on v6 keys.");
    }
    let created = policy::secs(s.primary_key.created_at());
    let life = match expires {
        None => 0,
        Some(e) if e <= policy::now() || e <= created => {
            return fail(Kind::InvalidInput, "The expiry date must be in the future.");
        }
        Some(e) => u32::try_from(e - created)
            .map_err(|_| Fail { kind: Kind::InvalidInput, message: "The expiry date is too far away.".into() })?,
    };
    let Some(old) = policy::primary_self_sig(&key.public, policy::now()) else {
        return fail(Kind::Damaged, "The key has no valid self-signature.");
    };
    let mut data: Vec<SubpacketData> = old
        .config()
        .into_iter()
        .flat_map(|c| c.hashed_subpackets())
        .filter(|s| {
            matches!(
                s.data,
                SubpacketData::KeyFlags(_)
                    | SubpacketData::Features(_)
                    | SubpacketData::PreferredSymmetricAlgorithms(_)
                    | SubpacketData::PreferredHashAlgorithms(_)
                    | SubpacketData::PreferredCompressionAlgorithms(_)
                    | SubpacketData::PreferredAeadAlgorithms(_)
            )
        })
        .map(|s| s.data.clone())
        .collect();
    if let Some(l) = NonZero::new(life) {
        data.push(SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(l)));
    }
    // The newest direct-key signature wins and times have one-second resolution. Replacing the old signatures,
    // rather than adding to them, keeps the result unambiguous without having to wait for the clock.
    let c = self_signature(&s.primary_key, SignatureType::Key, policy::now(), data)?;
    let sig = c
        .sign_key(&s.primary_key, &Password::from(pass), s.primary_key.public_key())
        .map_err(|e| damaged("Could not change the expiry date", e))?;
    let same_second = |o: &Signature| o.created().map(policy::secs) >= sig.created().map(policy::secs);
    s.details.direct_signatures.retain(|o| !same_second(o));
    s.details.direct_signatures.push(sig);
    Ok(Key::from_secret(s))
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
    let secret = old.secret.clone().or(new.secret).map(|mut s| {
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
