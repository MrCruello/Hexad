//! OpenPGP semantics on top of rPGP's packet operations: which self-signatures count, whether a key is expired
//! or revoked at a given moment, what each subkey may be used for, and how a document signature is judged.
//! It follows RFC 9580 and RFC 9980 and mirrors `core/.../Pgp.java` and `Engine.java`.

use pgp::{
    composed::{SignedPublicKey, SignedPublicSubKey},
    crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm, public_key::PublicKeyAlgorithm as Pk},
    packet::{RevocationCode, Signature, SignatureType, SignatureVersion, SubpacketData},
    types::{EcdhPublicParams, EddsaLegacyPublicParams, KeyDetails, KeyVersion, PublicParams, Tag, Timestamp},
};

pub const CLOCK_SKEW: u64 = 5 * 60;
/// 2023-02-01: SHA-1 self-signatures on old v4 keys made after this are not accepted.
const SHA1_CUTOFF: u64 = 1_675_209_600;

pub fn now() -> u64 {
    secs(Timestamp::now())
}

pub fn secs(t: Timestamp) -> u64 {
    u64::from(t.as_secs())
}

pub fn is_pq_kem(a: Pk) -> bool {
    matches!(a, Pk::MlKem768X25519 | Pk::MlKem1024X448)
}

pub fn is_pq_sig(a: Pk) -> bool {
    matches!(
        a,
        Pk::MlDsa65Ed25519 | Pk::MlDsa87Ed448 | Pk::SlhDsaShake128s | Pk::SlhDsaShake128f | Pk::SlhDsaShake256s
    )
}

pub fn algorithm_name(a: Pk) -> String {
    match a {
        Pk::RSA | Pk::RSAEncrypt | Pk::RSASign => "RSA",
        Pk::ElgamalEncrypt | Pk::Elgamal => "ElGamal",
        Pk::DSA => "DSA",
        Pk::ECDH => "ECDH",
        Pk::ECDSA => "ECDSA",
        Pk::EdDSALegacy => "EdDSA (legacy)",
        Pk::X25519 => "X25519",
        Pk::X448 => "X448",
        Pk::Ed25519 => "Ed25519",
        Pk::Ed448 => "Ed448",
        Pk::MlDsa65Ed25519 => "ML-DSA-65+Ed25519",
        Pk::MlDsa87Ed448 => "ML-DSA-87+Ed448",
        Pk::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
        Pk::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
        Pk::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
        Pk::MlKem768X25519 => "ML-KEM-768+X25519",
        Pk::MlKem1024X448 => "ML-KEM-1024+X448",
        other => return format!("Algorithm {}", u8::from(other)),
    }
    .to_string()
}

fn can_encrypt_algorithm(a: Pk) -> bool {
    // ElGamal is left out on purpose: it is obsolete and not offered by the other Hexad apps' policy either.
    is_pq_kem(a) || matches!(a, Pk::RSA | Pk::RSAEncrypt | Pk::ECDH | Pk::X25519 | Pk::X448)
}

/// Whether the algorithm is one for encryption at all, however outdated.
pub fn could_encrypt(a: Pk) -> bool {
    can_encrypt_algorithm(a) || matches!(a, Pk::ElgamalEncrypt | Pk::Elgamal)
}

fn can_sign_algorithm(a: Pk) -> bool {
    is_pq_sig(a) || matches!(a, Pk::RSA | Pk::RSASign | Pk::ECDSA | Pk::EdDSALegacy | Pk::Ed25519 | Pk::Ed448)
}

/// Version 6 ECDH keys must use the hash and cipher their curve calls for (RFC 9580, section 11.5.1).
fn ecdh_standard(p: &EcdhPublicParams) -> bool {
    use ECCCurve::*;
    let (hash, cipher) = match p.curve_params.curve() {
        P256 | BrainpoolP256r1 => (HashAlgorithm::Sha256, SymmetricKeyAlgorithm::AES128),
        P384 | BrainpoolP384r1 => (HashAlgorithm::Sha384, SymmetricKeyAlgorithm::AES192),
        P521 | BrainpoolP512r1 => (HashAlgorithm::Sha512, SymmetricKeyAlgorithm::AES256),
        _ => return false,
    };
    p.hash == hash && p.alg_sym == cipher
}

/// The name of what US agencies advised on 30 December 2026 to move away from, if `k` relies on it: DSA and prime-field
/// curves other than P-384 and P-521. A curve combined with a post-quantum algorithm does not count, because the other
/// half still protects. `Algorithms.java` has the same rule.
pub fn deprecated(k: &impl KeyDetails) -> Option<String> {
    let curve = |c: &ECCCurve| (!matches!(c, ECCCurve::P384 | ECCCurve::P521)).then(|| curve_name(c));
    match (k.algorithm(), k.public_params()) {
        (a @ (Pk::DSA | Pk::ElgamalEncrypt | Pk::Elgamal | Pk::X25519 | Pk::X448 | Pk::Ed25519 | Pk::Ed448), _) => {
            Some(algorithm_name(a))
        }
        (_, PublicParams::ECDSA(p)) => curve(&p.curve()),
        (_, PublicParams::ECDH(p)) => curve(&p.curve_params.curve()),
        (_, PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Unsupported { curve: c, .. })) => curve(c),
        (Pk::EdDSALegacy, _) => curve(&ECCCurve::Ed25519Legacy),
        (a @ (Pk::ECDSA | Pk::ECDH), _) => Some(algorithm_name(a)),
        _ => None,
    }
}

/// `names` is not empty.
pub fn deprecation(names: &[String], own: bool) -> String {
    let all = match names {
        [rest @ .., last] if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => names.concat(),
    };
    let what = if own {
        "Create a new key, send it to your contacts and keep this one to open old messages."
    } else {
        "Ask the owner for a new key."
    };
    format!(
        "Deprecated: this key relies on {all}. US agencies advised on 30 December 2026 to replace such algorithms \
         quickly. {what}"
    )
}

pub fn curve_name(c: &ECCCurve) -> String {
    match c {
        ECCCurve::P256 => "NIST P-256",
        ECCCurve::P384 => "NIST P-384",
        ECCCurve::P521 => "NIST P-521",
        ECCCurve::BrainpoolP256r1 => "Brainpool P256r1",
        ECCCurve::BrainpoolP384r1 => "Brainpool P384r1",
        ECCCurve::BrainpoolP512r1 => "Brainpool P512r1",
        ECCCurve::Curve25519Legacy => "Curve25519",
        ECCCurve::Ed25519Legacy => "Ed25519",
        ECCCurve::Secp256k1 => "secp256k1",
        ECCCurve::Unknown(_) => return format!("curve {}", c.oid_str()),
    }
    .into()
}

/// Refuses algorithms and sizes too weak to rely on, and those that do not go with the key's version
/// (RFC 9580, section 9.2; RFC 9980, section 4.3).
pub fn strong_enough(k: &impl KeyDetails) -> bool {
    let v6 = k.version() == KeyVersion::V6;
    match k.public_params() {
        PublicParams::RSA(p) => {
            use rsa::traits::PublicKeyParts;
            p.key.n().bit_width() >= 2048
        }
        PublicParams::DSA(_) | PublicParams::Elgamal(_) => false,
        PublicParams::ECDH(p) if v6 => ecdh_standard(p),
        PublicParams::EdDSALegacy(_) if v6 => false,
        _ if !v6 && (is_pq_sig(k.algorithm()) || k.algorithm() == Pk::MlKem1024X448) => false,
        _ => can_encrypt_algorithm(k.algorithm()) || can_sign_algorithm(k.algorithm()),
    }
}

fn modern_hash(h: HashAlgorithm) -> bool {
    matches!(
        h,
        HashAlgorithm::Sha224
            | HashAlgorithm::Sha256
            | HashAlgorithm::Sha384
            | HashAlgorithm::Sha512
            | HashAlgorithm::Sha3_256
            | HashAlgorithm::Sha3_512
    )
}

/// A critical subpacket we do not understand makes a signature unusable (RFC 9580, section 5.2.3.7).
fn has_unknown_critical(sig: &Signature) -> bool {
    sig.config().is_none_or(|c| {
        c.hashed_subpackets().any(|s| {
            s.is_critical
                && matches!(
                    s.data,
                    SubpacketData::Experimental(..) | SubpacketData::Other(..) | SubpacketData::Notation(..)
                )
        })
    })
}

/// Creation time from the *hashed* area only; the unhashed area is not protected by the signature.
pub fn created(sig: &Signature) -> Option<u64> {
    sig.config()?.hashed_subpackets().find_map(|s| match &s.data {
        SubpacketData::SignatureCreationTime(t) => Some(secs(*t)),
        _ => None,
    })
}

fn hashed_u32(sig: &Signature, pick: impl Fn(&SubpacketData) -> Option<u64>) -> u64 {
    sig.config().and_then(|c| c.hashed_subpackets().find_map(|s| pick(&s.data))).unwrap_or(0)
}

fn key_lifetime(sig: &Signature) -> u64 {
    hashed_u32(sig, |d| match d {
        SubpacketData::KeyExpirationTime(t) => t.as_secs().map(u64::from),
        _ => None,
    })
}

pub fn sig_lifetime(sig: &Signature) -> u64 {
    hashed_u32(sig, |d| match d {
        SubpacketData::SignatureExpirationTime(t) => t.as_secs().map(u64::from),
        _ => None,
    })
}

/// Version, hash and other rules for a signature that `by` made on a key. The caller checks the mathematics.
pub fn acceptable(sig: &Signature, by: &impl KeyDetails) -> bool {
    let (Some(made), Some(hash)) = (created(sig), sig.hash_alg()) else { return false };
    let v6 = by.version() == KeyVersion::V6;
    v6 == (sig.version() == SignatureVersion::V6)
        && (modern_hash(hash) || (!v6 && hash == HashAlgorithm::Sha1 && made < SHA1_CUTOFF))
        && !has_unknown_critical(sig)
}

/// The same with its dates, for a self-signature about `key` as seen at `at`.
fn self_sig_applies(sig: &Signature, key: &impl KeyDetails, at: u64) -> bool {
    let (Some(made), life) = (created(sig), sig_lifetime(sig)) else { return false };
    made <= at && made >= secs(key.created_at()) && (life == 0 || made + life > at) && acceptable(sig, key)
}

fn latest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| created(s))
}

pub fn direct_sig(k: &SignedPublicKey, at: u64) -> Option<&Signature> {
    let p = &k.primary_key;
    latest(k.details.direct_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && self_sig_applies(s, p, at) && s.verify_key(p).is_ok()
    }))
}

/// The self-signature that carries expiry, flags and preferences for the primary key at `at`.
/// For v6 this must be a direct-key signature; without one the key is unusable (RFC 9580, section 5.2.3.10).
pub fn primary_self_sig(k: &SignedPublicKey, at: u64) -> Option<&Signature> {
    let direct = direct_sig(k, at);
    if k.primary_key.version() == KeyVersion::V6 {
        return direct;
    }
    let uid = latest(k.details.users.iter().filter_map(|u| user_id_sig(k, u, at)));
    match (uid, direct) {
        (Some(u), Some(d)) if created(d) > created(u) => Some(d),
        (u, d) => u.or(d),
    }
}

/// The newest confirmation of a name by the key itself, even if the name was revoked later.
pub fn name_sig<'a>(k: &SignedPublicKey, u: &'a pgp::types::SignedUser, at: u64) -> Option<&'a Signature> {
    let p = &k.primary_key;
    latest(u.signatures.iter().filter(|s| {
        s.typ() != Some(SignatureType::CertRevocation)
            && self_sig_applies(s, p, at)
            && s.verify_certification(p, Tag::UserId, &u.id).is_ok()
    }))
}

pub fn name_revoked(k: &SignedPublicKey, u: &pgp::types::SignedUser, confirmed: &Signature, at: u64) -> bool {
    let p = &k.primary_key;
    u.signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::CertRevocation)
            && created(s) >= created(confirmed)
            && self_sig_applies(s, p, at)
            && s.verify_certification(p, Tag::UserId, &u.id).is_ok()
    })
}

/// The newest valid binding of a user ID, unless that user ID was revoked afterwards.
pub fn user_id_sig<'a>(k: &SignedPublicKey, u: &'a pgp::types::SignedUser, at: u64) -> Option<&'a Signature> {
    name_sig(k, u, at).filter(|s| !name_revoked(k, u, s, at))
}

/// "Hard" means the key may be in someone else's hands, so nothing it ever signed can be trusted.
fn is_hard(sig: &Signature) -> bool {
    let code = sig.config().and_then(|c| {
        c.hashed_subpackets().find_map(|s| match &s.data {
            SubpacketData::RevocationReason(code, _) => Some(*code),
            _ => None,
        })
    });
    !matches!(
        code,
        Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired | RevocationCode::CertUserIdInvalid)
    )
}

fn revocation_counts(sig: &Signature, at: u64) -> bool {
    let acceptable = sig.hash_alg().is_some_and(|h| {
        modern_hash(h) || (h == HashAlgorithm::Sha1 && created(sig).is_some_and(|c| c < SHA1_CUTOFF))
    });
    acceptable && (is_hard(sig) || created(sig).is_some_and(|c| c <= at))
}

pub fn primary_revoked(k: &SignedPublicKey, at: u64) -> bool {
    k.details.revocation_signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::KeyRevocation)
            && revocation_counts(s, at)
            && s.verify_key(&k.primary_key).is_ok()
    })
}

pub fn subkey_revoked(k: &SignedPublicKey, sub: &SignedPublicSubKey, at: u64) -> bool {
    sub.signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::SubkeyRevocation)
            && revocation_counts(s, at)
            && s.verify_subkey_binding(&k.primary_key, &sub.key).is_ok()
    })
}

/// When the primary key expires according to its newest self-signature, or `None` if never.
pub fn primary_expiry(k: &SignedPublicKey) -> Option<u64> {
    let life = primary_self_sig(k, now()).map_or(0, key_lifetime);
    (life > 0).then(|| secs(k.primary_key.created_at()) + life)
}

/// The newest binding of a subkey. One that allows signing only counts if the subkey itself has signed the primary key
/// ("back-signature"). Without that an attacker could attach your subkey to their certificate and claim your signatures
/// as theirs.
pub fn subkey_binding<'a>(k: &SignedPublicKey, sub: &'a SignedPublicSubKey, at: u64) -> Option<&'a Signature> {
    let consent = |s: &Signature| {
        s.embedded_signature().is_some_and(|e| {
            acceptable(e, &sub.key) && e.verify_primary_key_binding(&sub.key, &k.primary_key).is_ok()
        })
    };
    latest(sub.signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::SubkeyBinding)
            && self_sig_applies(s, &sub.key, at)
            && s.verify_subkey_binding(&k.primary_key, &sub.key).is_ok()
            && (!s.key_flags().sign() || consent(s))
    }))
}

pub fn subkey_expiry(k: &SignedPublicKey, sub: &SignedPublicSubKey) -> Option<u64> {
    let life = subkey_binding(k, sub, now()).map_or(0, key_lifetime);
    (life > 0).then(|| secs(sub.key.created_at()) + life)
}

/// Whether the certificate as a whole can be used at `at`.
pub fn primary_usable(k: &SignedPublicKey, at: u64) -> bool {
    secs(k.primary_key.created_at()) <= at
        && strong_enough(&k.primary_key)
        && primary_self_sig(k, at).is_some()
        && !primary_revoked(k, at)
        && primary_expiry(k).is_none_or(|e| e > at)
}

fn subkey_usable<'a>(k: &SignedPublicKey, sub: &'a SignedPublicSubKey, at: u64) -> Option<&'a Signature> {
    let binding = subkey_binding(k, sub, at)?;
    (primary_usable(k, at)
        && strong_enough(&sub.key)
        && !subkey_revoked(k, sub, at)
        && subkey_expiry(k, sub).is_none_or(|e| e > at))
    .then_some(binding)
}

pub fn subkey_can_encrypt(k: &SignedPublicKey, sub: &SignedPublicSubKey, at: u64) -> bool {
    subkey_usable(k, sub, at).is_some_and(|b| {
        let f = b.key_flags();
        can_encrypt_algorithm(sub.key.algorithm()) && (f.encrypt_comms() || f.encrypt_storage())
    })
}

pub fn subkey_can_sign(k: &SignedPublicKey, sub: &SignedPublicSubKey, at: u64) -> bool {
    subkey_usable(k, sub, at).is_some_and(|b| can_sign_algorithm(sub.key.algorithm()) && b.key_flags().sign())
}

pub fn primary_can_sign(k: &SignedPublicKey, at: u64) -> bool {
    primary_usable(k, at)
        && can_sign_algorithm(k.primary_key.algorithm())
        && primary_self_sig(k, at).is_some_and(|s| s.key_flags().sign())
}

pub fn primary_can_encrypt(k: &SignedPublicKey, at: u64) -> bool {
    primary_usable(k, at)
        && can_encrypt_algorithm(k.primary_key.algorithm())
        && primary_self_sig(k, at).is_some_and(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
}

/// Which component of a certificate: the primary key or the n-th subkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Primary,
    Sub(usize),
}

/// Keys to encrypt to. If any post-quantum subkey exists only those are used: adding a classical one would let a
/// quantum attacker open the message anyway (RFC 9980, section 8.1).
pub fn encryption_parts(k: &SignedPublicKey) -> Vec<Part> {
    let at = now();
    let mut all: Vec<(Part, bool)> = Vec::new();
    if primary_can_encrypt(k, at) {
        all.push((Part::Primary, false));
    }
    for (i, s) in k.public_subkeys.iter().enumerate() {
        if subkey_can_encrypt(k, s, at) {
            all.push((Part::Sub(i), is_pq_kem(s.key.algorithm())));
        }
    }
    let any_pq = all.iter().any(|(_, pq)| *pq);
    all.into_iter().filter(|(_, pq)| *pq == any_pq).map(|(p, _)| p).collect()
}

/// The one key to sign with: post-quantum first, then the newest.
pub fn signing_part(k: &SignedPublicKey, available: impl Fn(Part) -> bool) -> Option<Part> {
    let at = now();
    let mut all: Vec<(Part, bool, u64)> = Vec::new();
    if primary_can_sign(k, at) && available(Part::Primary) {
        all.push((Part::Primary, is_pq_sig(k.primary_key.algorithm()), secs(k.primary_key.created_at())));
    }
    for (i, s) in k.public_subkeys.iter().enumerate() {
        if available(Part::Sub(i)) && subkey_can_sign(k, s, at) {
            all.push((Part::Sub(i), is_pq_sig(s.key.algorithm()), secs(s.key.created_at())));
        }
    }
    all.into_iter().max_by_key(|(_, pq, t)| (*pq, *t)).map(|(p, _, _)| p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SigStatus {
    ValidVerified,
    ValidUnverified,
    UnknownKey,
    KeyExpired,
    KeyRevoked,
    SignatureExpired,
    /// Genuine, but made for other recipients.
    OtherRecipient,
    Weak,
    Invalid,
}

/// Applies policy to a document signature that is already known to be mathematically correct.
pub fn judge(sig: &Signature, k: &SignedPublicKey, part: Part) -> (SigStatus, Option<&'static str>) {
    use SigStatus::*;
    let (algorithm, version, key_created) = match part {
        Part::Primary => (k.primary_key.algorithm(), k.primary_key.version(), secs(k.primary_key.created_at())),
        Part::Sub(i) => {
            let s = &k.public_subkeys[i].key;
            (s.algorithm(), s.version(), secs(s.created_at()))
        }
    };
    if !matches!(sig.typ(), Some(SignatureType::Binary | SignatureType::Text)) {
        return (Invalid, Some("It is not a signature over a document."));
    }
    if sig.config().is_none_or(|c| algorithm_name(c.pub_alg) != algorithm_name(algorithm)) {
        return (Invalid, Some("The signature names another algorithm than its key."));
    }
    let v6 = sig.version() == SignatureVersion::V6;
    if v6 != (version == KeyVersion::V6) || (is_pq_sig(algorithm) && !v6) {
        return (Invalid, Some("The signature version does not match the key."));
    }
    // v3 signatures keep the time outside subpackets, but always hashed.
    let made = match sig.version() {
        SignatureVersion::V2 | SignatureVersion::V3 => sig.created().map(secs),
        _ => created(sig),
    };
    let Some(made) = made else {
        return (Invalid, Some("It has no date."));
    };
    if made > now() + CLOCK_SKEW {
        return (Invalid, Some("It is dated in the future."));
    }
    if made < key_created {
        return (Invalid, Some("It is dated before the key was created."));
    }
    // RFC 9980 asks for at least a 256-bit digest with the post-quantum algorithms.
    let short = is_pq_sig(algorithm) && sig.hash_alg() == Some(HashAlgorithm::Sha224);
    if short || !sig.hash_alg().is_some_and(modern_hash) || has_unknown_critical(sig) {
        return (Weak, None);
    }
    let strong = match part {
        Part::Primary => strong_enough(&k.primary_key),
        Part::Sub(i) => strong_enough(&k.public_subkeys[i].key),
    };
    if !strong {
        return (Weak, None);
    }
    let sub_revoked = matches!(part, Part::Sub(i) if subkey_revoked(k, &k.public_subkeys[i], made));
    if primary_revoked(k, made) || sub_revoked {
        return (KeyRevoked, None);
    }
    let sub_expiry = match part {
        Part::Primary => None,
        Part::Sub(i) => subkey_expiry(k, &k.public_subkeys[i]),
    };
    if [primary_expiry(k), sub_expiry].into_iter().flatten().any(|e| e <= made) {
        return (KeyExpired, None);
    }
    let allowed = match part {
        Part::Primary => primary_can_sign(k, made),
        Part::Sub(i) => subkey_can_sign(k, &k.public_subkeys[i], made),
    };
    if !allowed {
        return (Invalid, Some("That key is not allowed to sign documents."));
    }
    let life = sig_lifetime(sig);
    if life > 0 && made + life <= now() {
        return (SignatureExpired, None);
    }
    (ValidUnverified, None)
}

/// The date in UTC as YYYY-MM-DD.
pub fn day(t: u64) -> String {
    let z = t as i64 / 86_400 + 719_468;
    let e = z / 146_097;
    let r = z % 146_097;
    let y = (r - r / 1460 + r / 36_524 - r / 146_096) / 365;
    let n = r - (365 * y + y / 4 - y / 100);
    let m = (5 * n + 2) / 153;
    let (d, m) = (n - (153 * m + 2) / 5 + 1, if m < 10 { m + 3 } else { m - 9 });
    format!("{:04}-{m:02}-{d:02}", y + e * 400 + i64::from(m <= 2))
}
