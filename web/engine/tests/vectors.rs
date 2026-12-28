//! The official sample data from RFC 9980 (post-quantum) and RFC 9580 (v6).
use hexad_engine::{error::Kind, keys::Keyring, policy::SigStatus::*};

fn vec(prefix: &str) -> Vec<u8> {
    let (dir, name) = prefix.split_once('/').unwrap();
    let dir = format!("{}/../../interop/vectors/{dir}", env!("CARGO_MANIFEST_DIR"));
    let f = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).find(|p| {
        let n = p.file_name().unwrap().to_str().unwrap();
        n.strip_prefix(name).is_some_and(|r| r.starts_with(['-', '.']))
    });
    std::fs::read(f.unwrap()).unwrap()
}

#[test]
fn rfc9980_messages() {
    for (set, msg) in [(1, 3), (2, 3), (2, 4), (3, 3), (4, 3), (5, 3)] {
        let mut r = Keyring::default();
        let k = r.import(&vec(&format!("rfc9980/a.{set}.1"))).unwrap().remove(0);
        assert_eq!(k.status, "VALID");
        assert!(k.post_quantum_encryption);
        assert_eq!(set >= 3, k.post_quantum_signing, "{set}");
        let (out, d) = r.decrypt(&vec(&format!("rfc9980/a.{set}.{msg}")), "", "").unwrap();
        assert_eq!(out, b"Testing\n");
        assert!(d.encrypted && d.post_quantum_encryption);
        assert_eq!(d.signatures.len(), 1);
        assert_eq!(d.signatures[0].status, ValidUnverified, "{set}.{msg} {d:?}");
    }
}

#[test]
fn rfc9980_detached_signatures() {
    for (set, sig) in [(3, 4), (4, 4), (5, 4), (6, 3), (7, 3)] {
        let mut r = Keyring::default();
        r.import(&vec(&format!("rfc9980/a.{set}.2"))).unwrap();
        let s = vec(&format!("rfc9980/a.{set}.{sig}"));
        let ok = r.verify_detached(b"Testing\n", &s).unwrap();
        assert_eq!(ok[0].status, ValidUnverified, "{set} {ok:?}");
        assert!(ok[0].post_quantum);
        assert_eq!(r.verify_detached(b"Testing!", &s).unwrap()[0].status, Invalid);
    }
}

#[test]
fn rfc9980_secret_and_public_agree() {
    for set in 1..=7 {
        let mut r = Keyring::default();
        let p = r.import(&vec(&format!("rfc9980/a.{set}.2"))).unwrap().remove(0);
        let s = r.import(&vec(&format!("rfc9980/a.{set}.1"))).unwrap().remove(0);
        assert!(!p.secret && s.secret);
        assert_eq!(p.fingerprint, s.fingerprint);
        assert_eq!(r.list().len(), 1);
    }
}

#[test]
fn rfc9580_samples() {
    let mut r = Keyring::default();
    let k = r.import(&vec("rfc9580/a.4")).unwrap().remove(0);
    assert_eq!(k.fingerprint, "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9");
    let clear = String::from_utf8(vec("rfc9580/a.6")).unwrap();
    let (text, s) = r.verify_cleartext(&clear).unwrap();
    assert_eq!(s[0].status, ValidUnverified, "{s:?}");
    assert!(text.contains("- tofu"));
    assert_eq!(r.verify_cleartext(&clear.replace("tofu", "t0fu")).unwrap().1[0].status, Invalid);
    assert_eq!(r.decrypt(&vec("rfc9580/a.7"), "", "").unwrap().1.signatures[0].status, ValidUnverified);
    let (out, d) = r.decrypt(&vec("rfc9580/a.8.5"), "", "").unwrap();
    assert_eq!(out, b"Hello, world!");
    assert!(!d.post_quantum_encryption);
}

#[test]
fn rfc9580_password_messages() {
    for v in ["a.9.5", "a.10.5", "a.11.5", "a.12.1", "a.12.2", "a.12.3"] {
        let (out, _) = Keyring::default().decrypt(&vec(&format!("rfc9580/{v}")), "", "password").unwrap();
        assert_eq!(out, b"Hello, world!", "{v}");
    }
}

#[test]
fn rfc9580_locked_key() {
    let mut r = Keyring::default();
    let k = r.import(&vec("rfc9580/a.5")).unwrap().remove(0);
    assert!(k.passphrase_protected);
    assert_eq!(r.sign_cleartext("x", &k.fingerprint, "nope").unwrap_err().kind, Kind::BadPassphrase);
    r.sign_cleartext("x", &k.fingerprint, "correct horse battery staple").unwrap();
}
