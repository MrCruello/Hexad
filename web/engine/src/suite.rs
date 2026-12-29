//! Which encryption a message will use. Mirrors `core/.../Suite.java`.

use pgp::{
    composed::SignedPublicKey,
    crypto::{aead::AeadAlgorithm, sym::SymmetricKeyAlgorithm as Sym},
    types::{CompressionAlgorithm, KeyDetails},
};

use crate::policy;

/// `mode` is set for SEIPD version 2 and absent for version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub cipher: Sym,
    pub mode: Option<AeadAlgorithm>,
}

const MODES: [AeadAlgorithm; 3] = [AeadAlgorithm::Ocb, AeadAlgorithm::Gcm, AeadAlgorithm::Eax];

/// AEAD when every recipient supports it; AES-256 whenever all accept it. The mode is the one they all like best,
/// else OCB, GCM or EAX, whichever all accept.
pub fn negotiate(certs: &[&SignedPublicKey]) -> Suite {
    let sig = |c| policy::primary_self_sig(c, policy::now());
    if !certs.iter().all(|c| sig(c).and_then(|s| s.features()).is_some_and(|f| f.seipd_v2())) {
        let strong = certs.iter().all(|c| accepts(c, Sym::AES256, None));
        return Suite { cipher: if strong { Sym::AES256 } else { Sym::AES128 }, mode: None };
    }
    if certs.is_empty() {
        return Suite { cipher: Sym::AES256, mode: Some(AeadAlgorithm::Ocb) };
    }
    let favourite = |c| {
        sig(c)
            .and_then(|s| s.preferred_aead_algs().iter().find(|(a, m)| *a == Sym::AES256 && MODES.contains(m)))
            .map_or(AeadAlgorithm::Ocb, |(_, m)| *m)
    };
    let first = favourite(certs[0]);
    let agreed = certs.iter().all(|c| favourite(c) == first).then_some(first);
    for m in agreed.into_iter().chain(MODES) {
        if certs.iter().all(|c| accepts(c, Sym::AES256, Some(m))) {
            return Suite { cipher: Sym::AES256, mode: Some(m) };
        }
    }
    // Every SEIPD v2 program must know this one (RFC 9580, section 5.2.3.15).
    Suite { cipher: Sym::AES128, mode: Some(AeadAlgorithm::Ocb) }
}

/// Whether a key says it accepts a cipher in an AEAD mode or, without one, in SEIPD version 1. AES-128 is always
/// accepted, and so is AES-256 by keys with a post-quantum part (RFC 9580, sections 5.2.3.14 and 5.2.3.15; RFC 9980,
/// section 7.1).
pub fn accepts(c: &SignedPublicKey, cipher: Sym, mode: Option<AeadAlgorithm>) -> bool {
    let pq = std::iter::once(c.primary_key.algorithm())
        .chain(c.public_subkeys.iter().map(|s| s.key.algorithm()))
        .any(|a| policy::is_pq_kem(a) || policy::is_pq_sig(a));
    let implicit = cipher == Sym::AES128 || pq && cipher == Sym::AES256;
    let sig = policy::primary_self_sig(c, policy::now());
    match mode {
        Some(m) => {
            implicit && m == AeadAlgorithm::Ocb || sig.is_some_and(|s| s.preferred_aead_algs().contains(&(cipher, m)))
        }
        None => implicit || sig.is_some_and(|s| s.preferred_symmetric_algs().contains(&cipher)),
    }
}

/// The first compression every recipient accepts, or none (RFC 9580, section 12.3.1).
pub fn compression(certs: &[&SignedPublicKey]) -> CompressionAlgorithm {
    let accepts = |c: &&&SignedPublicKey, a| {
        policy::primary_self_sig(c, policy::now()).is_some_and(|s| s.preferred_compression_algs().contains(&a))
    };
    [CompressionAlgorithm::ZLIB, CompressionAlgorithm::ZIP]
        .into_iter()
        .find(|a| certs.iter().all(|c| accepts(&c, *a)))
        .unwrap_or(CompressionAlgorithm::Uncompressed)
}

pub fn cipher_name(a: Sym) -> String {
    match a {
        Sym::AES128 => "AES-128".into(),
        Sym::AES192 => "AES-192".into(),
        Sym::AES256 => "AES-256".into(),
        Sym::Camellia128 => "Camellia-128".into(),
        Sym::Camellia192 => "Camellia-192".into(),
        Sym::Camellia256 => "Camellia-256".into(),
        Sym::Twofish => "Twofish".into(),
        other => format!("cipher {}", u8::from(other)),
    }
}

pub fn mode_name(m: AeadAlgorithm) -> String {
    match u8::from(m) {
        1 => "EAX".into(),
        2 => "OCB".into(),
        3 => "GCM".into(),
        n => format!("mode {n}"),
    }
}

impl Suite {
    pub fn describe(&self) -> String {
        match self.mode {
            Some(m) => format!("{} {} (SEIPD v2)", cipher_name(self.cipher), mode_name(m)),
            None => format!("{} with a tamper check (SEIPD v1)", cipher_name(self.cipher)),
        }
    }
}
