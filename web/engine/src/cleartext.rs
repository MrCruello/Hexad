//! The cleartext signature framework (RFC 9580, section 7). Mirrors `core/.../Cleartext.java`.

use crate::error::{Kind, Res, fail};

pub const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG: &str = "-----BEGIN PGP SIGNATURE-----";
const END: &str = "-----END PGP SIGNATURE-----";

pub struct Cleartext {
    pub text: String,
    pub signature: String,
}

fn trim_end(s: &str) -> &str {
    s.trim_end_matches([' ', '\t'])
}

/// Uses \n line ends and drops trailing blanks, which the signature does not cover.
pub fn normalize(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    text.split('\n').map(trim_end).collect::<Vec<_>>().join("\n")
}

pub fn signed_bytes(normalized: &str) -> Vec<u8> {
    normalized.replace('\n', "\r\n").into_bytes()
}

pub fn format(normalized: &str, hash: Option<&str>, armored: &str) -> String {
    let mut out = format!("{BEGIN}\n");
    if let Some(h) = hash {
        out += &format!("Hash: {h}\n");
    }
    out.push('\n');
    for l in normalized.split('\n') {
        if l.starts_with('-') || l.starts_with("From ") {
            out += "- ";
        }
        out += l;
        out.push('\n');
    }
    out + armored.trim() + "\n"
}

fn bad<T>(why: &str) -> Res<T> {
    fail(Kind::Damaged, format!("The signed text could not be read: {why}."))
}

/// Anything else after "Hash:" could pass for signed text (RFC 9580, section 6.2.2.3).
fn hash_header(line: &str) -> bool {
    line.strip_prefix("Hash:").is_some_and(|v| {
        v.split(',').all(|h| {
            let h = h.trim_matches(' ');
            !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    })
}

pub fn parse(message: &str) -> Res<Cleartext> {
    let message = message.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = message.split('\n');
    if !lines.any(|l| trim_end(l) == BEGIN) {
        return bad("no signed text was found");
    }
    // Only Hash headers are allowed. Showing anything else as signed would be a spoofing route.
    for l in lines.by_ref() {
        if trim_end(l).is_empty() {
            break;
        }
        if !hash_header(trim_end(l)) {
            return bad("unexpected header in the signed text");
        }
    }
    let mut text: Vec<&str> = Vec::new();
    let mut signature = String::new();
    for l in lines.by_ref() {
        if trim_end(l) == SIG {
            signature = format!("{l}\n");
            break;
        }
        let l = match l.strip_prefix("- ") {
            Some(rest) => rest,
            None if l.starts_with('-') => return bad("unescaped dash in the signed text"),
            None => l,
        };
        text.push(trim_end(l));
    }
    for l in lines {
        signature += l;
        signature.push('\n');
        if trim_end(l) == END {
            return Ok(Cleartext { text: text.join("\n"), signature });
        }
    }
    bad("the signature is cut off")
}
