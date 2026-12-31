//! Creating and changing one unlocked key. Every change is a new signature by the primary key.
//! Mirrors `core/.../KeyEditor.java` and `SelfSigs.java`.

use std::num::NonZero;

use pgp::{
    composed::{KeyType, SignedKeyDetails, SignedPublicKey, SignedSecretKey, SignedSecretSubKey},
    crypto::{aead::AeadAlgorithm, ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{
        Features, KeyFlags, PublicKey, PublicSubkey, RevocationCode, SecretKey, SecretSubkey, Signature, SignatureConfig,
        SignatureType, SignatureVersionSpecific, Subpacket, SubpacketData, UserId,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm, ExpirationDuration, KeyDetails, KeyVersion, Password, S2kParams, SignedUser, SigningKey,
        Tag, Timestamp, VerifyingKey,
    },
};
use smallvec::smallvec;

use crate::{
    error::{Fail, Kind, Res, damaged, fail},
    keys::hex,
    policy,
};

pub struct Profile {
    version: KeyVersion,
    primary: &'static str,
    signing: &'static str,
    encryption: &'static str,
}

pub fn profile(id: &str) -> Res<Profile> {
    let (v, primary, signing, encryption) = match id {
        "max" => (6, "slhdsa256s", "mldsa87", "mlkem1024"),
        "mldsa87" => (6, id, id, "mlkem1024"),
        "slhdsa256s" => (6, id, id, "mlkem1024"),
        "mldsa65" => (6, id, id, "mlkem768"),
        "slhdsa128s" => (6, id, id, "mlkem768"),
        "slhdsa128f" => (6, id, id, "mlkem768"),
        "v4-mlkem768" => (4, "p384-sign", "p384-sign", "mlkem768"),
        "v4-p521" => (4, "p521-sign", "p521-sign", "p521-encrypt"),
        "v4-p384" => (4, "p384-sign", "p384-sign", "p384-encrypt"),
        "curve448" | "curve25519" | "v4" => {
            return fail(Kind::InvalidInput, gone(id) + "Use mldsa87, or v4-p521 or v4-p384 for older programs.");
        }
        _ => return fail(Kind::InvalidInput, format!("Unknown key type: {id}")),
    };
    // Part names are static, so look the borrowed ones up again.
    let fixed = |s: &str| PARTS.iter().find(|p| p.0 == s).expect("listed").0;
    Ok(Profile {
        version: if v == 6 { KeyVersion::V6 } else { KeyVersion::V4 },
        primary: fixed(primary),
        signing: fixed(signing),
        encryption: fixed(encryption),
    })
}

fn gone(id: &str) -> String {
    format!("{id} is deprecated since the statement of US agencies of 30 December 2026 and is no longer created. ")
}

/// (name, label, signs)
const PARTS: [(&str, &str, bool); 11] = [
    ("mlkem1024", "ML-KEM-1024 + X448", false),
    ("mlkem768", "ML-KEM-768 + X25519", false),
    ("p521-encrypt", "NIST P-521", false),
    ("p384-encrypt", "NIST P-384", false),
    ("mldsa87", "ML-DSA-87 + Ed448", true),
    ("mldsa65", "ML-DSA-65 + Ed25519", true),
    ("slhdsa256s", "SLH-DSA-SHAKE-256s", true),
    ("slhdsa128s", "SLH-DSA-SHAKE-128s", true),
    ("slhdsa128f", "SLH-DSA-SHAKE-128f", true),
    ("p521-sign", "NIST P-521", true),
    ("p384-sign", "NIST P-384", true),
];

/// The library's name for a part type in a key of that version, and whether it signs.
fn part_type(id: &str, version: KeyVersion) -> Res<(KeyType, bool)> {
    if ["x448", "x25519", "ed448", "ed25519"].contains(&id) {
        let instead = "Use a post-quantum type, or for version 4 keys p521-sign, p521-encrypt, p384-sign or p384-encrypt.";
        return fail(Kind::InvalidInput, gone(id) + instead);
    }
    let Some((_, label, signs)) = PARTS.iter().find(|p| p.0 == id) else {
        return fail(Kind::InvalidInput, format!("Unknown subkey type: {id}"));
    };
    let v4 = version == KeyVersion::V4;
    let t = match id {
        "mlkem768" => KeyType::MlKem768X25519,
        // Only for programs that know nothing newer, so version 6 keys do not get them.
        "p521-encrypt" if v4 => KeyType::ECDH(ECCCurve::P521),
        "p384-encrypt" if v4 => KeyType::ECDH(ECCCurve::P384),
        "p521-sign" if v4 => KeyType::ECDSA(ECCCurve::P521),
        "p384-sign" if v4 => KeyType::ECDSA(ECCCurve::P384),
        _ if id.starts_with('p') => {
            return fail(Kind::InvalidInput, format!("{label} is only for version 4 keys. Use a post-quantum type here."));
        }
        // ML-KEM-768 is the only post-quantum algorithm allowed in a version 4 key (RFC 9980, section 3.5).
        _ if version != KeyVersion::V6 => {
            return fail(
                Kind::InvalidInput,
                format!("A version {} key cannot hold {label}: the OpenPGP standard does not allow it.", u8::from(version)),
            );
        }
        "mlkem1024" => KeyType::MlKem1024X448,
        "mldsa87" => KeyType::MlDsa87Ed448,
        "mldsa65" => KeyType::MlDsa65Ed25519,
        "slhdsa256s" => KeyType::SlhDsaShake256s,
        "slhdsa128s" => KeyType::SlhDsaShake128s,
        _ => KeyType::SlhDsaShake128f,
    };
    Ok((t, *signs))
}

fn bad(e: pgp::errors::Error) -> Fail {
    damaged("Could not change the key", e)
}

/// Prepares a signature by `key` dated `at`.
fn signature(key: &impl SigningKey, typ: SignatureType, at: u64, extra: Vec<SubpacketData>) -> Res<SignatureConfig> {
    let hash = HashAlgorithm::Sha512;
    let mut c = match key.version() {
        KeyVersion::V6 => SignatureConfig::v6(&mut rand::rng(), typ, key.algorithm(), hash).map_err(bad)?,
        _ => SignatureConfig::v4(typ, key.algorithm(), hash),
    };
    let mut hashed = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(at as u32))).map_err(bad)?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).map_err(bad)?,
    ];
    for d in extra {
        let critical = matches!(
            d,
            SubpacketData::KeyFlags(_)
                | SubpacketData::KeyExpirationTime(_)
                | SubpacketData::EmbeddedSignature(_)
                | SubpacketData::RevocationReason(..)
                | SubpacketData::ExportableCertification(_)
        );
        hashed.push(if critical { Subpacket::critical(d) } else { Subpacket::regular(d) }.map_err(bad)?);
    }
    c.hashed_subpackets = hashed;
    if key.version() != KeyVersion::V6 {
        c.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).map_err(bad)?];
    }
    Ok(c)
}

/// The hash a certification signs. The version of the signature decides how the key is framed (RFC 9580, section 5.2.4);
/// rPGP goes by the version of the key instead, which only differs when an older key certifies a newer one or the
/// reverse, and then nobody else could check the result.
fn certification_hash(c: &SignatureConfig, target: &PublicKey, id: &UserId) -> pgp::errors::Result<Vec<u8>> {
    let mut h = c.hash_alg.new_hasher()?;
    let key = target.to_bytes()?;
    if let SignatureVersionSpecific::V6 { salt } = &c.version_specific {
        h.update(salt);
        h.update(&[0x9b]);
        h.update(&(key.len() as u32).to_be_bytes());
    } else {
        h.update(&[0x99]);
        h.update(&(key.len() as u16).to_be_bytes());
    }
    h.update(&key);
    h.update(&[0xb4]);
    h.update(&(id.id().len() as u32).to_be_bytes());
    h.update(id.id());
    let len = c.hash_signature_data(&mut h)?;
    h.update(&c.trailer(len)?);
    Ok(h.finalize().to_vec())
}

/// Whether `by` made this certification of the name `id` on the key `target`. The caller checks versions and rules.
pub fn certified(sig: &Signature, target: &PublicKey, by: &PublicKey, id: &UserId) -> bool {
    let (Some(c), Some(value)) = (sig.config(), sig.signature()) else { return false };
    let kind = matches!(
        c.typ(),
        SignatureType::CertGeneric
            | SignatureType::CertPersona
            | SignatureType::CertCasual
            | SignatureType::CertPositive
            | SignatureType::CertRevocation
    );
    kind && certification_hash(c, target, id).is_ok_and(|h| by.verify(c.hash_alg, &h, value).is_ok())
}

/// A moment later than every given signature. Signature times are whole seconds and the newest one counts, so this
/// may have to wait until that second has come.
fn after<'a>(old: impl Iterator<Item = &'a Signature>) -> u64 {
    let now = policy::now();
    // One dated in the future is not in force and must not be waited for.
    let t = old.filter_map(policy::created).filter(|c| *c <= now).max().map_or(now, |c| now.max(c + 1));
    while policy::now() < t {
        // There is no sleep in WebAssembly, and this takes less than a second.
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    t
}

/// Seconds from creation to expiry; `None` for never.
fn life(k: &impl KeyDetails, expires: Option<u64>) -> Res<Option<SubpacketData>> {
    let Some(e) = expires else { return Ok(None) };
    let created = policy::secs(k.created_at());
    if e <= policy::now() || e <= created {
        return fail(Kind::InvalidInput, "The expiry date must be in the future.");
    }
    let l = u32::try_from(e - created)
        .map_err(|_| Fail { kind: Kind::InvalidInput, message: "The expiry date is too far away.".into() })?;
    Ok(NonZero::new(l).map(|l| SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(l))))
}

/// Purposes and preferences, to be carried over to a replacement.
fn preferences(from: &Signature) -> Vec<SubpacketData> {
    use SubpacketData::*;
    from.config()
        .into_iter()
        .flat_map(|c| c.hashed_subpackets())
        .filter(|s| {
            matches!(
                s.data,
                KeyFlags(_)
                    | Features(_)
                    | PreferredSymmetricAlgorithms(_)
                    | PreferredHashAlgorithms(_)
                    | PreferredCompressionAlgorithms(_)
                    | PreferredAeadAlgorithms(_)
                    | KeyServerPreferences(_)
                    | PreferredKeyServer(_)
            )
        })
        .map(|s| s.data.clone())
        .collect()
}

fn expiry_of(s: &Signature) -> Option<SubpacketData> {
    s.key_expiration_time().map(SubpacketData::KeyExpirationTime)
}

pub struct Editor {
    pub key: SignedSecretKey,
    pass: Password,
    /// For new parts; empty if the key has no passphrase.
    lock: String,
}

fn new_key(id: &str, version: KeyVersion, at: u64) -> Res<(PublicKey, pgp::types::SecretParams, bool)> {
    let (t, signs) = part_type(id, version)?;
    let (public, secret) = t.generate(&mut rand::rng()).map_err(bad)?;
    let p = PublicKey::new(version, t.to_alg(), Timestamp::from_secs(at as u32), None, public).map_err(bad)?;
    Ok((p, secret, signs))
}

impl Editor {
    /// `key` must already have been checked to open with `pass`.
    pub fn new(key: SignedSecretKey, pass: &str) -> Self {
        let lock = if key.primary_key.secret_params().is_encrypted() { pass.to_string() } else { String::new() };
        Editor { key, pass: Password::from(pass), lock }
    }

    /// Always the same shape: a primary key that only certifies, one signing part and one encryption part.
    pub fn create(profile_id: &str, name: &str, pass: &str, expires: Option<u64>) -> Res<SignedSecretKey> {
        let p = profile(profile_id)?;
        let now = policy::now();
        let (public, secret, _) = new_key(p.primary, p.version, now)?;
        let primary = SecretKey::new(public, secret).map_err(bad)?;
        let key = SignedSecretKey {
            primary_key: primary,
            details: SignedKeyDetails::new(vec![], vec![], vec![], vec![]),
            public_subkeys: vec![],
            secret_subkeys: vec![],
        };
        // The secret part stays open until everything is signed.
        let mut e = Editor { key, pass: Password::empty(), lock: pass.to_string() };
        // Programs that need a plain version 4 key do not know SEIPD version 2.
        let v2 = p.encryption.starts_with("mlkem");
        let mut flags = KeyFlags::default();
        flags.set_certify(true);
        let mut features = Features::default();
        features.set_seipd_v1(true);
        features.set_seipd_v2(v2);
        let mut main = vec![
            SubpacketData::KeyFlags(flags),
            SubpacketData::Features(features),
            SubpacketData::PreferredSymmetricAlgorithms(smallvec![
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES128
            ]),
            SubpacketData::PreferredHashAlgorithms(smallvec![
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha3_512,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha256
            ]),
            SubpacketData::PreferredCompressionAlgorithms(smallvec![
                CompressionAlgorithm::Uncompressed,
                CompressionAlgorithm::ZLIB,
                CompressionAlgorithm::ZIP
            ]),
        ];
        if v2 {
            main.push(SubpacketData::PreferredAeadAlgorithms(smallvec![
                (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb),
                (SymmetricKeyAlgorithm::AES128, AeadAlgorithm::Ocb)
            ]));
        }
        main.extend(life(&e.key.primary_key, expires)?);
        let mut on_name = vec![];
        if p.version == KeyVersion::V6 {
            e.add_direct(now, main)?;
        } else {
            on_name = main;
        }
        on_name.push(SubpacketData::IsPrimary(true));
        e.certify_name(name, now, on_name)?;
        e.add_part(p.signing, now, None)?;
        e.add_part(p.encryption, now, None)?;
        if !pass.is_empty() {
            let s2k = S2kParams::new_default(&mut rand::rng(), KeyVersion::V6);
            e.key.primary_key.set_password_with_s2k(&Password::from(pass), s2k).map_err(bad)?;
        }
        Ok(e.key)
    }

    fn public(&self) -> SignedPublicKey {
        self.key.to_public_key()
    }

    // ---- the key as a whole -------------------------------------------------------------------------------

    fn add_direct(&mut self, at: u64, data: Vec<SubpacketData>) -> Res<()> {
        let k = &self.key.primary_key;
        let sig = signature(k, SignatureType::Key, at, data)?.sign_key(k, &self.pass, k.public_key()).map_err(bad)?;
        self.key.details.direct_signatures.push(sig);
        Ok(())
    }

    pub fn set_expiry(&mut self, expires: Option<u64>) -> Res<()> {
        let c = self.public();
        let now = policy::now();
        let expiry = life(&self.key.primary_key, expires)?;
        let Some(old) = policy::primary_self_sig(&c, now) else {
            return fail(Kind::Damaged, "The key has no valid self-signature.");
        };
        let own = c.details.direct_signatures.iter().chain(c.details.users.iter().flat_map(|u| &u.signatures));
        let at = after(own);
        if policy::direct_sig(&c, now).is_some() {
            let mut data = preferences(old);
            data.extend(expiry.clone());
            self.add_direct(at, data)?;
        }
        if c.primary_key.version() == KeyVersion::V6 {
            return Ok(());
        }
        // Older keys carry the date with every name.
        for u in &c.details.users {
            let Some(s) = policy::user_id_sig(&c, u, now) else { continue };
            let Ok(text) = std::str::from_utf8(u.id.id()) else { continue };
            let mut data = preferences(s);
            data.extend(expiry.clone());
            if s.is_primary() {
                data.push(SubpacketData::IsPrimary(true));
            }
            self.certify_name(text, at, data)?;
        }
        Ok(())
    }

    pub fn revocation(&self, code: RevocationCode, reason: &str) -> Res<Signature> {
        let k = &self.key.primary_key;
        let at = after(self.key.details.revocation_signatures.iter().chain(&self.key.details.direct_signatures));
        let why = SubpacketData::RevocationReason(code, reason.as_bytes().to_vec().into());
        signature(k, SignatureType::KeyRevocation, at, vec![why])?.sign_key(k, &self.pass, k.public_key()).map_err(bad)
    }

    // ---- names --------------------------------------------------------------------------------------------

    fn sign_name(&self, typ: SignatureType, name: &str, at: u64, data: Vec<SubpacketData>) -> Res<(UserId, Signature)> {
        let k = &self.key.primary_key;
        let id = UserId::from_str(Default::default(), name).map_err(bad)?;
        let sig = signature(k, typ, at, data)?
            .sign_certification(k, k.public_key(), &self.pass, Tag::UserId, &id)
            .map_err(bad)?;
        Ok((id, sig))
    }

    fn certify_name(&mut self, name: &str, at: u64, data: Vec<SubpacketData>) -> Res<()> {
        let (id, sig) = self.sign_name(SignatureType::CertPositive, name, at, data)?;
        match self.key.details.users.iter_mut().find(|u| u.id.id() == name.as_bytes()) {
            Some(u) => u.signatures.push(sig),
            None => self.key.details.users.push(SignedUser::new(id, vec![sig])),
        }
        Ok(())
    }

    /// Adds a name, or confirms an existing one again. `main` makes it the one shown first.
    pub fn add_name(&mut self, name: &str, main: bool) -> Res<()> {
        let c = self.public();
        let mut data = vec![];
        if c.primary_key.version() != KeyVersion::V6 {
            if let Some(s) = policy::primary_self_sig(&c, policy::now()) {
                data = preferences(s);
                data.extend(expiry_of(s));
            }
        }
        if main {
            data.push(SubpacketData::IsPrimary(true));
        }
        // The newest main name wins, so this has to be newer than every other name.
        let at = after(c.details.users.iter().flat_map(|u| &u.signatures));
        self.certify_name(name, at, data)
    }

    pub fn revoke_name(&mut self, name: &str) -> Res<()> {
        let old = self.key.details.users.iter().filter(|u| u.id.id() == name.as_bytes()).flat_map(|u| &u.signatures);
        let at = after(old);
        let why = SubpacketData::RevocationReason(RevocationCode::CertUserIdInvalid, Vec::new().into());
        let (_, sig) = self.sign_name(SignatureType::CertRevocation, name, at, vec![why])?;
        for u in self.key.details.users.iter_mut().filter(|u| u.id.id() == name.as_bytes()) {
            u.signatures.push(sig.clone());
        }
        Ok(())
    }

    // ---- subkeys ------------------------------------------------------------------------------------------

    pub fn add_part(&mut self, id: &str, at: u64, expires: Option<u64>) -> Res<()> {
        let k = &self.key.primary_key;
        let (t, signs) = part_type(id, k.version())?;
        let (public, secret) = t.generate(&mut rand::rng()).map_err(bad)?;
        let sub = PublicSubkey::new(k.version(), t.to_alg(), Timestamp::from_secs(at as u32), None, public).map_err(bad)?;
        let mut sub = SecretSubkey::new(sub, secret).map_err(bad)?;
        let mut flags = KeyFlags::default();
        let mut data = vec![];
        if signs {
            flags.set_sign(true);
            let consent = signature(&sub, SignatureType::KeyBinding, at, vec![])?
                .sign_primary_key_binding(&sub, sub.public_key(), &Password::empty(), k.public_key())
                .map_err(bad)?;
            data.push(SubpacketData::EmbeddedSignature(Box::new(consent)));
        } else {
            flags.set_encrypt_comms(true);
            flags.set_encrypt_storage(true);
        }
        data.push(SubpacketData::KeyFlags(flags));
        data.extend(life(&sub, expires)?);
        let binding = self.bind(SignatureType::SubkeyBinding, sub.public_key(), at, data)?;
        if !self.lock.is_empty() {
            let s2k = S2kParams::new_default(&mut rand::rng(), KeyVersion::V6);
            sub.set_password_with_s2k(&Password::from(self.lock.as_str()), s2k).map_err(bad)?;
        }
        self.key.secret_subkeys.push(SignedSecretSubKey::new(sub, vec![binding]));
        Ok(())
    }

    fn bind(&self, typ: SignatureType, sub: &PublicSubkey, at: u64, data: Vec<SubpacketData>) -> Res<Signature> {
        let k = &self.key.primary_key;
        signature(k, typ, at, data)?.sign_subkey_binding(k, k.public_key(), &self.pass, sub).map_err(bad)
    }

    /// Adds a signature of `typ` to the subkey with that fingerprint.
    fn on_part(&mut self, fpr: &str, typ: SignatureType, data: impl FnOnce(&PublicSubkey, &[Signature]) -> Res<Vec<SubpacketData>>) -> Res<()> {
        let fpr: String = fpr.split_whitespace().collect();
        let open = self.key.public_subkeys.iter().map(|s| (s.key.clone(), s.signatures.clone()));
        let secret = self.key.secret_subkeys.iter().map(|s| (s.key.public_key().clone(), s.signatures.clone()));
        let found = open.chain(secret).find(|(k, _)| hex(&k.fingerprint()).eq_ignore_ascii_case(&fpr));
        let Some((sub, sigs)) = found else {
            return fail(Kind::NoKey, "This key has no such subkey.");
        };
        let data = data(&sub, &sigs)?;
        let sig = self.bind(typ, &sub, after(sigs.iter()), data)?;
        let f = sub.fingerprint();
        for s in self.key.public_subkeys.iter_mut().filter(|s| s.key.fingerprint() == f) {
            s.signatures.push(sig.clone());
        }
        for s in self.key.secret_subkeys.iter_mut().filter(|s| s.key.fingerprint() == f) {
            s.signatures.push(sig.clone());
        }
        Ok(())
    }

    pub fn set_part_expiry(&mut self, fpr: &str, expires: Option<u64>) -> Res<()> {
        let c = self.public();
        self.on_part(fpr, SignatureType::SubkeyBinding, |sub, _| {
            let expiry = life(sub, expires)?;
            let old = c.public_subkeys.iter().find(|s| s.key.fingerprint() == sub.fingerprint());
            let Some(old) = old.and_then(|s| policy::subkey_binding(&c, s, policy::now())) else {
                return fail(Kind::Damaged, "That subkey is not validly bound to the key.");
            };
            let mut data = preferences(old);
            data.extend(expiry);
            if let (true, Some(e)) = (old.key_flags().sign(), old.embedded_signature()) {
                data.push(SubpacketData::EmbeddedSignature(Box::new(e.clone())));
            }
            Ok(data)
        })
    }

    pub fn revoke_part(&mut self, fpr: &str, code: RevocationCode, reason: &str) -> Res<()> {
        self.on_part(fpr, SignatureType::SubkeyRevocation, |_, _| {
            Ok(vec![SubpacketData::RevocationReason(code, reason.as_bytes().to_vec().into())])
        })
    }

    // ---- other people's keys --------------------------------------------------------------------------------

    /// Signs `user` on the key `target`, or withdraws an earlier signature on it.
    pub fn certify(&self, target: &PublicKey, user: &SignedUser, exportable: bool, withdraw: bool) -> Res<Signature> {
        let k = &self.key.primary_key;
        let f = k.fingerprint();
        let at = after(user.signatures.iter().filter(|s| s.issuer_fingerprint().iter().any(|i| **i == f)));
        let data = if exportable { vec![] } else { vec![SubpacketData::ExportableCertification(false)] };
        let typ = if withdraw { SignatureType::CertRevocation } else { SignatureType::CertGeneric };
        let c = signature(k, typ, at, data)?;
        let hash = certification_hash(&c, target, &user.id).map_err(bad)?;
        let value = k.sign(&self.pass, c.hash_alg, &hash).map_err(bad)?;
        Signature::from_config(c, [hash[0], hash[1]], value).map_err(bad)
    }
}
