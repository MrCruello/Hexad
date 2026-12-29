//! Runs interop/vectors/cases.tsv. The Java engine runs the same file; see interop/make_cases.py.
use hexad_engine::{keys::Keyring, message::SignatureResult, policy::SigStatus::*};

fn base64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        acc = acc << 6 | A.iter().position(|a| *a == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn valid(r: Vec<SignatureResult>) -> String {
    r.iter().filter(|s| matches!(s.status, ValidVerified | ValidUnverified)).count().to_string()
}

fn run(op: &str, data: &[u8], second: &[u8]) -> String {
    let mut r = Keyring::default();
    if !second.is_empty() {
        // Keys below the minimum are refused here already; their signatures then count as unknown.
        let _ = r.import(second);
    }
    match op {
        "decrypt" => match r.decrypt(data, "", "pw") {
            Ok((text, d)) => {
                assert_eq!(String::from_utf8(text).unwrap().replace('!', ""), "hello");
                if d.warnings.is_empty() { "ok" } else { "warn" }.into()
            }
            Err(_) => "fail".into(),
        },
        "verify" => r.verify_detached(b"hello\nworld\n", data).map_or("0".into(), valid),
        "clear" => r.verify_cleartext(std::str::from_utf8(data).unwrap()).map_or("0".into(), |r| valid(r.1)),
        "cipher" => {
            let k = r.import(data).unwrap().remove(0).fingerprint;
            let m = r.encrypt(b"hello".to_vec(), &[k], "", None, "", true).unwrap();
            assert!(!String::from_utf8_lossy(&m).contains("\n="), "own output must have no checksum");
            let d = r.decrypt(&m, "", "").unwrap().1;
            if d.warnings.is_empty() { d.cipher.unwrap() } else { format!("warned: {:?}", d.warnings) }
        }
        _ => match r.import(data) {
            Ok(k) => match (k[0].can_encrypt, k[0].can_sign) {
                (true, true) => "ES",
                (true, false) => "E",
                (false, true) => "S",
                _ => "-",
            },
            Err(_) => "-",
        }
        .into(),
    }
}

#[test]
fn every_case() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../interop/vectors/cases.tsv")).unwrap();
    let mut wrong = Vec::new();
    for line in text.lines() {
        let c: Vec<&str> = line.split('\t').collect();
        let (data, second) = (base64(c[4]), base64(c[5]));
        let got = std::panic::catch_unwind(|| run(c[2], &data, &second)).unwrap_or("panic".into());
        if got != c[3] {
            wrong.push(format!("{} {}: {}: wanted {}, got {got}", c[1], c[2], c[0], c[3]));
        }
    }
    assert!(wrong.is_empty(), "{} wrong\n{}", wrong.len(), wrong.join("\n"));
}
