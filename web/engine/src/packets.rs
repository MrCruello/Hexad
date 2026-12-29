//! Prepares OpenPGP data for rPGP, which gives up where RFC 9580 asks to carry on. Padding, markers and unknown
//! non-critical packets are left out, as are signatures, subkeys and session-key packets of an unknown kind
//! (sections 4.3, 5.2.5 and 5.14). An unknown critical packet is an error. Mirrors `core/.../Packets.java`.

use std::io::{Cursor, Read};

use pgp::{packet::PacketTrait, ser::Serialize, types::Tag};

use crate::error::{Fail, Kind, Res, fail};

fn cut_off<T>() -> Res<T> {
    fail(Kind::Damaged, "The data is damaged (it is cut off).")
}

/// The content of an armored block. The checksum is ignored whatever it says (section 6.1), and so are blanks.
pub fn dearmor(block: &[u8]) -> Res<Vec<u8>> {
    let mut at = match block.iter().position(|b| *b == b'\n') {
        Some(p) => p + 1,
        None => return cut_off(),
    };
    while let Some(n) = block[at..].iter().position(|b| *b == b'\n') {
        let line = &block[at..at + n];
        if line.iter().all(u8::is_ascii_whitespace) {
            at += n + 1;
            break;
        }
        if !line.contains(&b':') {
            // A block without its blank line still has its data.
            break;
        }
        at += n + 1;
    }
    let mut out = Vec::with_capacity((block.len() - at) / 4 * 3);
    let (mut acc, mut bits, mut tail) = (0u32, 0, false);
    for c in &block[at..] {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                tail = true;
                continue;
            }
            b'-' => return Ok(out),
            _ => continue,
        };
        if !tail {
            acc = acc << 6 | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
    }
    cut_off()
}

/// One packet: its type, the position of its header, where its body starts, and where it ends.
struct Raw {
    tag: u8,
    start: usize,
    end: usize,
    /// Set when the body is in one piece.
    whole: Option<usize>,
}

fn number(d: &[u8], at: usize, n: usize) -> Res<usize> {
    match d.get(at..at + n) {
        Some(b) => Ok(b.iter().fold(0, |a, x| a << 8 | usize::from(*x))),
        None => cut_off(),
    }
}

fn next(d: &[u8], start: usize) -> Res<Raw> {
    let head = d[start];
    if head & 0x80 == 0 {
        return fail(Kind::Damaged, "The data is damaged (unexpected data between packets).");
    }
    if head & 0x40 == 0 {
        let (tag, kind) = (head >> 2 & 15, head & 3);
        let (body, end) = if kind == 3 {
            (start + 1, d.len())
        } else {
            let n = 1usize << kind;
            let body = start + 1 + n;
            (body, body.saturating_add(number(d, start + 1, n)?))
        };
        return if end > d.len() { cut_off() } else { Ok(Raw { tag, start, end, whole: Some(body) }) };
    }
    let mut at = start + 1;
    let mut pieces = 0;
    loop {
        let b = number(d, at, 1)?;
        let (skip, len) = match b {
            0..=191 => (1, b),
            192..=223 => (2, ((b - 192) << 8) + number(d, at + 1, 1)? + 192),
            255 => (5, number(d, at + 1, 4)?),
            _ => (1, 1usize << (b & 31)),
        };
        let body = at + skip;
        at = body.saturating_add(len);
        if at > d.len() {
            return cut_off();
        }
        if !(224..255).contains(&b) {
            return Ok(Raw { tag: head & 0x3f, start, end: at, whole: (pieces == 0).then_some(body) });
        }
        pieces += 1;
    }
}

fn skipped(tag: u8) -> Res<bool> {
    match tag {
        10 | 21 | 40.. => Ok(true),
        0 | 15 | 16 | 22.. => {
            fail(Kind::Damaged, format!("The data is damaged (unknown critical packet of type {tag})."))
        }
        _ => Ok(false),
    }
}

/// Section 3.2: the numbers in version 6 packets have no leading zeros and leave no gap.
fn numbers_fit(d: &[u8], p: &Raw) -> bool {
    let Some(b) = p.whole.map(|b| &d[b..p.end]) else { return true };
    if p.tag > 2 || b.first() != Some(&6) {
        return true;
    }
    let numbers = || -> Option<(usize, &[u8])> {
        if p.tag == 2 {
            let algorithm = *b.get(2)?;
            let mut at = 4;
            for _ in 0..2 {
                at += 4 + number(b, at, 4).ok()?;
            }
            at += 2;
            at += 1 + usize::from(*b.get(at)?);
            Some((match algorithm { 1 | 3 => 1, 17 | 19 => 2, _ => 0 }, b.get(at..)?))
        } else {
            let at = 2 + usize::from(*b.get(1)?);
            Some((usize::from(matches!(b.get(at)?, 1 | 2)), b.get(at + 1..)?))
        }
    };
    let Some((count, mut rest)) = numbers() else { return false };
    if count == 0 {
        return true;
    }
    for _ in 0..count {
        let Ok(bits) = number(rest, 0, 2) else { return false };
        let len = bits.div_ceil(8);
        let Some(n) = rest.get(2..2 + len) else { return false };
        if n.first().is_some_and(|f| (len - 1) * 8 + 8 - f.leading_zeros() as usize != bits) {
            return false;
        }
        rest = &rest[2 + len..];
    }
    rest.is_empty()
}

/// Section 9.5: no SHA-1 or older hash between passphrase and key.
fn strong_s2k(s: &pgp::types::StringToKey) -> bool {
    use pgp::{crypto::hash::HashAlgorithm::*, types::StringToKey as S};
    match s {
        S::Simple { hash_alg } | S::Salted { hash_alg, .. } | S::IteratedAndSalted { hash_alg, .. } => {
            !matches!(hash_alg, Md5 | Sha1 | Ripemd160)
        }
        _ => true,
    }
}

fn readable(d: &[u8], p: &Raw) -> bool {
    use pgp::packet::Packet;
    if !numbers_fit(d, p) {
        return false;
    }
    let Some(Ok(parsed)) = pgp::packet::PacketParser::new(Cursor::new(&d[p.start..p.end])).next() else { return false };
    match &parsed {
        // An unknown version or algorithm is kept by rPGP as raw data; there is nothing to check it with.
        Packet::Signature(s) => s.config().is_some(),
        Packet::PublicKeyEncryptedSessionKey(e) => e.algorithm().is_ok() && e.values().is_ok(),
        Packet::SymKeyEncryptedSessionKey(e) => {
            e.s2k().is_some_and(|s| first_octet(d, p) != Some(6) || strong_s2k(s))
        }
        _ => parsed.tag() == Tag::from(p.tag),
    }
}

/// Everything in a message before its content, cleaned, and the rest as it is.
pub fn message(d: &[u8]) -> Res<impl Read + std::io::BufRead + std::fmt::Debug + '_> {
    let mut head = Vec::new();
    let mut keys: Vec<Raw> = Vec::new();
    let mut at = 0;
    while at < d.len() {
        let p = next(d, at)?;
        if !skipped(p.tag)? {
            match p.tag {
                1 | 3 => {
                    if readable(d, &p) {
                        keys.push(p);
                    }
                }
                _ => {
                    // A session key for the other version of the content must not count (section 10.3.2.1).
                    let content = (p.tag == 18).then(|| first_octet(d, &p)).flatten();
                    for k in keys.drain(..) {
                        let v6 = first_octet(d, &k) == Some(6);
                        if content.is_none_or(|c| v6 == (c == 2)) {
                            head.extend_from_slice(&d[k.start..k.end]);
                        }
                    }
                    if p.tag != 2 && p.tag != 4 {
                        break;
                    }
                    if readable(d, &p) {
                        head.extend_from_slice(&d[p.start..p.end]);
                    }
                }
            }
        }
        at = next(d, at)?.end;
    }
    Ok(Cursor::new(head).chain(Cursor::new(&d[at..])))
}

fn first_octet(d: &[u8], p: &Raw) -> Option<u8> {
    let at = p.whole.unwrap_or(p.start + 2);
    d.get(at).copied()
}

/// The packets of a key or of separate signatures, without what is to be ignored and without the subkeys no
/// implementation may use: those of another version than the primary key (section 10.1), and those whose
/// algorithm does not go with their version.
pub fn small(d: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::with_capacity(d.len());
    let mut version = 0;
    let mut dropping = false;
    let mut at = 0;
    while at < d.len() {
        let p = next(d, at)?;
        at = p.end;
        if skipped(p.tag)? {
            continue;
        }
        match p.tag {
            5 | 6 => {
                version = first_octet(d, &p).unwrap_or(0);
                dropping = false;
            }
            7 | 14 => {
                let alg = p.whole.and_then(|b| d.get(b + 5)).copied().unwrap_or(0);
                dropping = first_octet(d, &p) != Some(version)
                    || match version {
                        6 => alg == 22,
                        _ => (30..=34).contains(&alg) || alg == 36,
                    }
                    || !readable(d, &p);
            }
            2 if !readable(d, &p) => continue,
            _ => {}
        }
        if !dropping {
            out.extend_from_slice(&d[p.start..p.end]);
        }
    }
    Ok(out)
}

/// Section 5.5.3: an unprotected version 6 secret key ends exactly where its last number ends.
pub fn exact_secrets(d: &[u8]) -> Res<()> {
    let mut at = 0;
    while at < d.len() {
        let p = next(d, at)?;
        at = p.end;
        if !matches!(p.tag, 5 | 7) {
            continue;
        }
        let parsed = pgp::packet::PacketParser::new(Cursor::new(&d[p.start..p.end])).next();
        let Some(Ok(k)) = parsed else { continue };
        let (len, params, v6) = match &k {
            pgp::packet::Packet::SecretKey(k) => (k.write_len(), k.secret_params(), is_v6(k)),
            pgp::packet::Packet::SecretSubkey(k) => (k.write_len(), k.secret_params(), is_v6(k)),
            _ => continue,
        };
        use pgp::types::{S2kParams, SecretParams, StringToKey};
        let bad = match params {
            SecretParams::Plain(_) => v6 && p.whole.is_some_and(|b| len != p.end - b),
            // Section 3.7.2.1: Argon2 only together with AEAD.
            SecretParams::Encrypted(e) => matches!(
                e.string_to_key_params(),
                S2kParams::Cfb { s2k: StringToKey::Argon2 { .. }, .. }
                    | S2kParams::MalleableCfb { s2k: StringToKey::Argon2 { .. }, .. }
            ) || matches!(
                e.string_to_key_params(),
                S2kParams::Cfb { s2k, .. } | S2kParams::Aead { s2k, .. } if v6 && !strong_s2k(s2k)
            ),
        };
        if bad {
            return Err(Fail {
                kind: Kind::Damaged,
                message: "The secret part of this key is stored in a way the OpenPGP standard forbids, so it was \
                          not added."
                    .into(),
            });
        }
    }
    Ok(())
}

fn is_v6(k: &impl pgp::types::KeyDetails) -> bool {
    k.version() == pgp::types::KeyVersion::V6
}
