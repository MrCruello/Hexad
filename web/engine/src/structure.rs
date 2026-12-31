//! How a key is built and what Hexad would do with it, in the same words as `core/.../KeyStructure.java`.
//! Which parts are used comes from the code that encrypts, not from a second opinion here.

use pgp::{
    crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm},
    packet::{Signature, SignatureType, SubpacketData, UserId},
    types::{EddsaLegacyPublicParams, KeyDetails, PublicParams, Tag},
};

use crate::{
    edit::certified,
    keys::{Key, display_safe, hex},
    policy::{self, Part as At, secs},
    suite,
};

/// `status` is VALID, REVOKED or INVALID.
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Name {
    pub text: String,
    pub main: bool,
    pub status: &'static str,
    pub certifications: Vec<Certification>,
}

/// A statement by another key you hold that the name belongs to this key.
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Certification {
    pub by: String,
    pub name: String,
    pub made: u64,
    pub exportable: bool,
}

/// `status` is VALID, EXPIRED, REVOKED, INVALID or WEAK.
#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    pub fingerprint: String,
    pub version: u8,
    pub algorithm: String,
    pub size: String,
    pub post_quantum: bool,
    pub deprecated: bool,
    pub created: u64,
    pub expires: Option<u64>,
    pub certifies: bool,
    pub signs: bool,
    pub encrypts: bool,
    pub status: &'static str,
    pub secret: bool,
    pub used: bool,
    pub reason: String,
    pub check: String,
}

impl Part {
    pub fn purpose(&self) -> String {
        let l: Vec<&str> = [(self.certifies, "certify"), (self.signs, "sign"), (self.encrypts, "encrypt")]
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, w)| *w)
            .collect();
        if l.is_empty() { "none".into() } else { l.join(", ") }
    }
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KeyStructure {
    pub fingerprint: String,
    pub version: u8,
    pub status: &'static str,
    pub secret: bool,
    pub verified: bool,
    pub names: Vec<Name>,
    pub parts: Vec<Part>,
    pub ciphers: Vec<String>,
    pub modes: Vec<String>,
    pub hashes: Vec<String>,
    pub seipd_v2: bool,
    /// How a message to this key alone would be encrypted, if it can be.
    pub encryption: Option<String>,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

fn hash_name(h: HashAlgorithm) -> String {
    match u8::from(h) {
        1 => "MD5".into(),
        2 => "SHA-1".into(),
        3 => "RIPEMD-160".into(),
        8 => "SHA-256".into(),
        9 => "SHA-384".into(),
        10 => "SHA-512".into(),
        11 => "SHA-224".into(),
        12 => "SHA3-256".into(),
        14 => "SHA3-512".into(),
        n => format!("hash {n}"),
    }
}

/// How strong an algorithm is, in the terms people compare: key length, curve, or NIST security category.
fn size(k: &impl KeyDetails) -> String {
    use PublicParams::*;
    match k.public_params() {
        MlKem1024X448(_) | MlDsa87Ed448(_) | SlhDsaShake256s(_) => "security category 5 of 5".into(),
        MlKem768X25519(_) | MlDsa65Ed25519(_) => "security category 3 of 5".into(),
        SlhDsaShake128s(_) | SlhDsaShake128f(_) => "security category 1 of 5".into(),
        X25519(_) | Ed25519(_) => "256 bits".into(),
        X448(_) => "448 bits".into(),
        Ed448(_) => "456 bits".into(),
        ECDSA(p) => policy::curve_name(&p.curve()),
        ECDH(p) => policy::curve_name(&p.curve_params.curve()),
        EdDSALegacy(EddsaLegacyPublicParams::Unsupported { curve, .. }) => policy::curve_name(curve),
        EdDSALegacy(_) => policy::curve_name(&ECCCurve::Ed25519Legacy),
        RSA(p) => {
            use rsa::traits::PublicKeyParts;
            format!("{} bits", p.key.n().bit_width())
        }
        _ => "obsolete".into(),
    }
}

fn from(s: &Signature, key: &impl KeyDetails) -> bool {
    s.issuer_fingerprint().iter().any(|f| **f == key.fingerprint())
        || s.issuer_key_id().iter().any(|i| **i == key.legacy_key_id())
}

/// Why something was revoked, as an addition in brackets.
fn why<'a>(sigs: impl Iterator<Item = &'a Signature>) -> String {
    for s in sigs {
        let Some(code) = s.revocation_reason_code() else { continue };
        let text = s.revocation_reason_string().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
        let text = display_safe(&text).trim().to_string();
        let kind = match u8::from(*code) {
            1 => "replaced",
            2 => "compromised",
            3 => "no longer used",
            _ => "no reason given",
        };
        return if text.is_empty() { format!(" ({kind})") } else { format!(" ({kind}: {text})") };
    }
    String::new()
}

/// What `names` counts on the way.
#[derive(Default)]
struct Odd {
    unsound: usize,
    unknown: usize,
}

/// The names with the main one first.
pub fn names(k: &Key, known: &[Key]) -> Vec<Name> {
    list_names(k, known, &mut Odd::default())
}

fn list_names(k: &Key, known: &[Key], odd: &mut Odd) -> Vec<Name> {
    let now = policy::now();
    let p = &k.public.primary_key;
    let mut out: Vec<Name> = Vec::new();
    let mut main: Option<usize> = None;
    let mut best: Option<u64> = None;
    for u in &k.public.details.users {
        let sig = policy::name_sig(&k.public, u, now);
        let status = match sig {
            None => "INVALID",
            Some(s) if policy::name_revoked(&k.public, u, s, now) => "REVOKED",
            Some(_) => "VALID",
        };
        if let (Some(s), "VALID") = (sig, status) {
            let made = policy::created(s);
            if s.is_primary() && (best.is_none() || made > best) {
                best = made;
                main = Some(out.len());
            } else if main.is_none() {
                main = Some(out.len());
            }
        }
        let mut certs: Vec<Certification> = Vec::new();
        for s in &u.signatures {
            if from(s, p) {
                if !(policy::acceptable(s, p) && s.verify_certification(p, Tag::UserId, &u.id).is_ok()) {
                    odd.unsound += 1;
                }
                continue;
            }
            if s.typ() == Some(SignatureType::CertRevocation) {
                continue;
            }
            let Some(by) = known.iter().find(|o| from(s, &o.public.primary_key)) else {
                odd.unknown += 1;
                continue;
            };
            let Some(c) = certification(k, &u.id, &u.signatures, s, by, now) else { continue };
            // Of several by the same key, the newest counts.
            if certs.iter().any(|o| o.by == c.by && o.made > c.made) {
                continue;
            }
            certs.retain(|o| o.by != c.by);
            certs.push(c);
        }
        let text = display_safe(&String::from_utf8_lossy(u.id.id()));
        out.push(Name { text, main: false, status, certifications: certs });
    }
    if let Some(i) = main {
        let mut n = out.remove(i);
        n.main = true;
        out.insert(0, n);
    }
    out
}

/// The certification if it is genuine, in force and not withdrawn since.
fn certification(k: &Key, id: &UserId, all: &[Signature], s: &Signature, by: &Key, now: u64) -> Option<Certification> {
    let (p, signer) = (&k.public.primary_key, &by.public.primary_key);
    let good = |s: &Signature| policy::acceptable(s, signer) && certified(s, p, signer, id);
    let made = policy::created(s)?;
    let life = policy::sig_lifetime(s);
    if made > now || (life > 0 && made + life <= now) || policy::primary_revoked(&by.public, made) || !good(s) {
        return None;
    }
    let withdrawn = all.iter().any(|r| {
        r.typ() == Some(SignatureType::CertRevocation)
            && from(r, signer)
            && policy::created(r).is_some_and(|c| c >= made && c <= now)
            && good(r)
    });
    if withdrawn {
        return None;
    }
    let theirs = names(by, &[]);
    let name = match theirs.first() {
        Some(n) if n.main => n.text.clone(),
        _ => format!("Key {}", &by.fingerprint()[..16]),
    };
    Some(Certification { by: by.fingerprint(), name, made, exportable: s.exportable_certification() })
}

fn part(k: &Key, at: At, whole: &str, used: &[At], pq_used: bool, now: u64) -> Part {
    let c = &k.public;
    let (algorithm, fingerprint, version, created, size, strong, old) = match at {
        At::Primary => {
            let p = &c.primary_key;
            (p.algorithm(), p.fingerprint(), p.version(), p.created_at(), size(p), policy::strong_enough(p), policy::deprecated(p))
        }
        At::Sub(i) => {
            let p = &c.public_subkeys[i].key;
            (p.algorithm(), p.fingerprint(), p.version(), p.created_at(), size(p), policy::strong_enough(p), policy::deprecated(p))
        }
    };
    let primary = at == At::Primary;
    let (sig, revoked, expires) = match at {
        At::Primary => (policy::primary_self_sig(c, now), policy::primary_revoked(c, now), policy::primary_expiry(c)),
        At::Sub(i) => {
            let s = &c.public_subkeys[i];
            (policy::subkey_binding(c, s, now), policy::subkey_revoked(c, s, now), policy::subkey_expiry(c, s))
        }
    };
    let flags = sig.map(|s| s.key_flags()).unwrap_or_default();
    let status = if sig.is_none() {
        "INVALID"
    } else if revoked {
        "REVOKED"
    } else if expires.is_some_and(|e| e <= now) {
        "EXPIRED"
    } else if !strong {
        "WEAK"
    } else {
        "VALID"
    };
    let encrypts = (flags.encrypt_comms() || flags.encrypt_storage()) && policy::could_encrypt(algorithm);
    let is_used = used.contains(&at);
    let reason = if is_used {
        "Messages are encrypted to this part.".to_string()
    } else if sig.is_none() {
        "Not used: nothing valid ties it to the key.".into()
    } else if !encrypts {
        "Not meant for encryption.".into()
    } else {
        match status {
            "REVOKED" => {
                let w = match at {
                    At::Primary => why(c.details.revocation_signatures.iter()),
                    At::Sub(i) => why(
                        c.public_subkeys[i].signatures.iter().filter(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
                    ),
                };
                format!("Not used: it was revoked{w}.")
            }
            "EXPIRED" => "Not used: it has expired.".into(),
            "WEAK" => "Not used: its algorithm or size is too weak, or not allowed here.".into(),
            _ if whole != "VALID" => "Not used: the key as a whole is not usable.".into(),
            _ if pq_used => "Not used: a post-quantum part of this key is used instead.".into(),
            _ => "Not used.".into(),
        }
    };
    let check = match sig {
        None if primary => "No valid self-signature.".into(),
        None => "No valid binding to the key.".into(),
        Some(s) => format!(
            "{} valid, made with {}.{}",
            if primary { "Self-signature" } else { "Binding" },
            s.hash_alg().map(hash_name).unwrap_or_default(),
            if !primary && flags.sign() { " Confirmed by the signing part itself." } else { "" }
        ),
    };
    Part {
        fingerprint: hex(&fingerprint),
        version: version.into(),
        algorithm: policy::algorithm_name(algorithm),
        size,
        post_quantum: policy::is_pq_kem(algorithm) || policy::is_pq_sig(algorithm),
        deprecated: old.is_some(),
        created: secs(created),
        expires,
        certifies: flags.certify(),
        signs: flags.sign(),
        encrypts,
        status,
        secret: k.secret_available(at),
        used: is_used,
        reason,
        check,
    }
}

/// VALID, EXPIRED, REVOKED or INVALID for the key as a whole.
pub fn status(k: &Key) -> &'static str {
    let (c, now) = (&k.public, policy::now());
    if policy::primary_revoked(c, now) {
        "REVOKED"
    } else if policy::primary_expiry(c).is_some_and(|e| e <= now) {
        "EXPIRED"
    } else if policy::primary_usable(c, now) {
        "VALID"
    } else {
        "INVALID"
    }
}

pub fn describe(k: &Key, verified: bool, known: &[Key]) -> KeyStructure {
    let (c, now) = (&k.public, policy::now());
    let whole = status(k);
    let mut problems: Vec<String> = Vec::new();
    match whole {
        "REVOKED" => problems.push(format!("The key was revoked{}.", why(c.details.revocation_signatures.iter()))),
        "EXPIRED" => problems.push("The key has expired.".into()),
        "INVALID" => problems.push("The key has no valid self-signature, or its algorithm is not allowed.".into()),
        _ => {}
    }
    let used = if whole == "VALID" { policy::encryption_parts(c) } else { vec![] };
    let algorithm = |p: &At| match p {
        At::Primary => c.primary_key.algorithm(),
        At::Sub(i) => c.public_subkeys[*i].key.algorithm(),
    };
    let pq_used = used.iter().any(|p| policy::is_pq_kem(algorithm(p)));
    let mut old: Vec<String> = Vec::new();
    let mut parts = Vec::new();
    for at in std::iter::once(At::Primary).chain((0..c.public_subkeys.len()).map(At::Sub)) {
        let x = part(k, at, whole, &used, pq_used, now);
        let sig = match at {
            At::Primary => policy::primary_self_sig(c, now),
            At::Sub(i) => policy::subkey_binding(c, &c.public_subkeys[i], now),
        };
        if sig.and_then(|s| s.hash_alg()) == Some(HashAlgorithm::Sha1) {
            problems.push(format!("Part {} still relies on the outdated SHA-1 hash.", &x.fingerprint[..16]));
        }
        // An encryption part that is passed over in favour of a post-quantum one does no harm.
        if at == At::Primary || x.status == "VALID" && (x.signs || x.used) {
            let name = match at {
                At::Primary => policy::deprecated(&c.primary_key),
                At::Sub(i) => policy::deprecated(&c.public_subkeys[i].key),
            };
            old.extend(name.filter(|n| !old.contains(n)));
        }
        parts.push(x);
    }
    if whole == "VALID" && used.is_empty() {
        problems.push("Nobody can encrypt to this key: it has no usable part for encryption.".into());
    } else if whole == "VALID" && !pq_used {
        problems.push("Encryption to this key is not safe against quantum computers.".into());
    }

    if !old.is_empty() {
        problems.push(policy::deprecation(&old, k.secret.is_some()));
    }

    let mut odd = Odd::default();
    let names = list_names(k, known, &mut odd);
    let p = &c.primary_key;
    let own = || c.details.revocation_signatures.iter().chain(&c.details.direct_signatures);
    odd.unsound += own().filter(|s| from(s, p) && !(policy::acceptable(s, p) && s.verify_key(p).is_ok())).count();
    match odd.unsound {
        0 => {}
        1 => problems.push("One signature claims to come from this key but does not check out. It is ignored.".into()),
        n => problems.push(format!("{n} signatures claim to come from this key but do not check out. They are ignored.")),
    }
    let mut notes: Vec<String> = Vec::new();
    if !old.is_empty() && old.iter().all(|n| n == "Ed448" || n == "X448") {
        notes.push(
            "The agencies do not name Curve448, but their wording covers it. NIST accepts Ed448 until the end of 2028.".into(),
        );
    }
    if names.is_empty() {
        notes.push("The key names nobody.".into());
    }
    match odd.unknown {
        0 => {}
        1 => notes.push("One certification is by a key you do not have.".into()),
        n => notes.push(format!("{n} certifications are by keys you do not have.")),
    }
    if !c.details.user_attributes.is_empty() {
        notes.push("It contains a photo or similar, which Hexad does not show.".into());
    }
    let main = policy::primary_self_sig(c, now);
    let has = |s: &Signature, f: fn(&SubpacketData) -> bool| {
        s.config().is_some_and(|c| c.hashed_subpackets().any(|x| f(&x.data)))
    };
    if main.is_some_and(|s| has(s, |d| matches!(d, SubpacketData::Notation(_)))) {
        notes.push("It contains notations, which Hexad does not use.".into());
    }
    if own().any(|s| has(s, |d| matches!(d, SubpacketData::RevocationKey(_)))) {
        notes.push("It names another key that may revoke it, which Hexad does not support.".into());
    }

    KeyStructure {
        fingerprint: k.fingerprint(),
        version: p.version().into(),
        status: whole,
        secret: k.secret.is_some(),
        verified,
        names,
        parts,
        ciphers: main.map_or(vec![], |s| s.preferred_symmetric_algs().iter().map(|a| suite::cipher_name(*a)).collect()),
        modes: main.map_or(vec![], |s| {
            s.preferred_aead_algs()
                .iter()
                .map(|(a, m)| format!("{} {}", suite::cipher_name(*a), suite::mode_name(*m)))
                .collect()
        }),
        hashes: main.map_or(vec![], |s| s.preferred_hash_algs().iter().map(|h| hash_name(*h)).collect()),
        seipd_v2: main.and_then(|s| s.features()).is_some_and(|f| f.seipd_v2()),
        encryption: (!used.is_empty()).then(|| suite::negotiate(&[c]).describe()),
        problems,
        notes,
    }
}
