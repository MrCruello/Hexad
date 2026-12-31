use hexad_engine::{
    cleartext,
    error::Kind,
    message::{MessageOptions, SignatureResult},
    keys::{KeyInfo, Keyring},
    policy::{SigStatus::*, now},
};
use pgp::types::{S2kParams, SecretParams, StringToKey};
use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};

const PASS: &str = "correct horse";
const DAY: u64 = 86_400;

fn enc(r: &Keyring, text: &str, to: &[&KeyInfo], pw: &str, signer: Option<&KeyInfo>) -> Vec<u8> {
    let to: Vec<String> = to.iter().map(|k| k.fingerprint.clone()).collect();
    r.encrypt(text.into(), &to, pw, signer.map(|k| k.fingerprint.as_str()), PASS, true).unwrap()
}

fn round_trip(profile: &str) {
    let v4 = profile.starts_with("v4");
    let pq = !matches!(profile, "v4-p384" | "v4-p521");
    let (mut a, mut b) = (Keyring::default(), Keyring::default());
    let alice = a.generate(profile, "Alice <alice@example.org>", PASS, None).unwrap();
    assert_eq!((alice.version, alice.status), (if v4 { 4 } else { 6 }, "VALID"));
    assert_eq!((alice.post_quantum_encryption, alice.post_quantum_signing), (pq, pq && !v4));
    assert!(alice.passphrase_protected && alice.can_encrypt && alice.can_sign && alice.verified);
    let s = a.get(&alice.fingerprint).unwrap().secret.clone().unwrap();
    for p in std::iter::once(s.primary_key.secret_params()).chain(s.secret_subkeys.iter().map(|k| k.key.secret_params())) {
        let SecretParams::Encrypted(e) = p else { panic!("not encrypted") };
        assert!(matches!(e.string_to_key_params(), S2kParams::Aead { s2k: StringToKey::Argon2 { .. }, .. }));
    }
    b.import(a.export_public(&alice.fingerprint).unwrap().as_bytes()).unwrap();
    assert_eq!(b.assess(&[alice.fingerprint.clone()], false).unwrap().post_quantum, pq);

    let m = enc(&a, "Grüße\n", &[&alice], "", Some(&alice));
    let mi = a.inspect(&m).unwrap();
    assert_eq!((mi.typ, mi.usable_keys.len()), ("ENCRYPTED", 1));
    let (out, d) = a.decrypt(&m, PASS, "").unwrap();
    assert_eq!(out, "Grüße\n".as_bytes());
    assert_eq!(d.post_quantum_encryption, pq);
    assert_eq!(d.cipher.as_deref(), Some(if !pq { "AES-256 (SEIPD v1)" } else { "AES-256 OCB (SEIPD v2)" }));
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    assert_eq!(d.signatures[0].status, ValidVerified, "{d:?}");

    let sig = a.sign_detached(b"file", &alice.fingerprint, PASS, false).unwrap();
    assert_eq!(a.inspect(&sig).unwrap().typ, "DETACHED_SIGNATURE");
    assert_eq!(b.verify_detached(b"file", &sig).unwrap()[0].status, ValidUnverified);
    assert_eq!(b.verify_detached(b"filE", &sig).unwrap()[0].status, Invalid);
    b.set_verified(&alice.fingerprint, true).unwrap();
    assert_eq!(b.verify_detached(b"file", &sig).unwrap()[0].status, ValidVerified);

    let text = "- dash\nFrom me  \n\n-----BEGIN PGP fake\ntrail\t\nend";
    let clear = a.sign_cleartext(text, &alice.fingerprint, PASS).unwrap();
    let (t, s) = b.verify_cleartext(&clear.replace('\n', "\r\n")).unwrap();
    assert_eq!(t, cleartext::normalize(text));
    assert_eq!(s[0].status, ValidVerified);
}

#[test] fn round_trip_mldsa65() { round_trip("mldsa65") }
#[test] fn round_trip_mldsa87() { round_trip("mldsa87") }
#[test] fn round_trip_slhdsa128s() { round_trip("slhdsa128s") }
#[test] fn round_trip_slhdsa128f() { round_trip("slhdsa128f") }
#[test] fn round_trip_slhdsa256s() { round_trip("slhdsa256s") }
#[test] fn round_trip_v4_p384() { round_trip("v4-p384") }
#[test] fn round_trip_max() { round_trip("max") }
#[test] fn round_trip_v4_p521() { round_trip("v4-p521") }
#[test] fn round_trip_v4_mlkem768() { round_trip("v4-mlkem768") }

#[test]
fn password_and_mixed_recipients() {
    let mut a = Keyring::default();
    let b = Keyring::default();
    let pq = a.generate("mldsa65", "PQ", PASS, None).unwrap();
    let ec = a.generate("v4-p384", "Classic", PASS, None).unwrap();
    let s = a.assess(&[pq.fingerprint.clone(), ec.fingerprint.clone()], false).unwrap();
    assert!(!s.post_quantum && s.weak_recipients == ["Classic"]);
    assert!(!a.assess(&[pq.fingerprint.clone()], true).unwrap().post_quantum);
    let m = enc(&a, "hi", &[&pq, &ec], "pw", None);
    let (out, d) = b.decrypt(&m, "", "pw").unwrap();
    assert!(out == b"hi" && !d.post_quantum_encryption);
    let kind = |r: &Keyring, m: &[u8], k: &str, p: &str| r.decrypt(m, k, p).unwrap_err().kind;
    assert_eq!(kind(&b, &m, "", "no"), Kind::BadPassphrase);
    assert_eq!(kind(&b, &m, "", ""), Kind::NeedsPassphrase);
    let only = enc(&a, "x", &[&pq], "", None);
    assert_eq!(kind(&a, &only, "no", ""), Kind::BadPassphrase);
    assert_eq!(kind(&a, &only, "", ""), Kind::NeedsPassphrase);
    assert_eq!(kind(&b, &only, PASS, ""), Kind::NoKey);
}

#[test]
fn unknown_signer_is_reported_not_hidden() {
    let mut a = Keyring::default();
    let k = a.generate("mldsa65", "A", PASS, None).unwrap();
    let (_, d) = Keyring::default().decrypt(&enc(&a, "hi", &[], "pw", Some(&k)), "", "pw").unwrap();
    assert_eq!(d.signatures[0].status, UnknownKey);
    let signed = enc(&a, "hi", &[], "", Some(&k));
    assert_eq!(a.inspect(&signed).unwrap().typ, "SIGNED");
    assert!(!a.decrypt(&signed, "", "").unwrap().1.encrypted);
}

#[test]
fn every_damaged_message_is_rejected() {
    let mut a = Keyring::default();
    let k = a.generate("mldsa65", "A", "", None).unwrap();
    let mut r = StdRng::seed_from_u64(2);
    let mut body = vec![0u8; 200_000];
    r.fill_bytes(&mut body);
    let m = a.encrypt(body.clone(), &[k.fingerprint.clone()], "", None, "", false).unwrap();
    for _ in 0..150 {
        let mut bad = m.clone();
        let at = r.random_range(0..bad.len());
        bad[at] ^= 1 << r.random_range(0..8);
        assert!(a.decrypt(&bad, "", "").is_err(), "flip at {at}");
        assert!(a.decrypt(&m[..r.random_range(0..m.len())], "", "").is_err());
    }
    assert!(a.decrypt(&[m.clone(), m.clone()].concat(), "", "").is_err(), "appended message");
    assert!(a.decrypt(&m, "", "").unwrap().0 == body);
}

#[test]
fn damaged_signatures_never_verify() {
    let mut a = Keyring::default();
    let k = a.generate("mldsa65", "A", "", None).unwrap();
    let sig = a.sign_detached(b"file", &k.fingerprint, "", false).unwrap();
    let mut r = StdRng::seed_from_u64(3);
    let n = sig.len();
    for i in 0..300 {
        // The last 64+3309 bytes hold both halves of the composite; hit each half and the metadata.
        let at = match i % 3 {
            0 => n - 3309 - 1 - r.random_range(0..64),
            1 => n - 1 - r.random_range(0..3309),
            _ => r.random_range(0..80),
        };
        let mut bad = sig.clone();
        bad[at] ^= 1 << r.random_range(0..8);
        for s in a.verify_detached(b"file", &bad).unwrap_or_default() {
            assert!(!(matches!(s.status, ValidVerified | ValidUnverified) && at > 80), "byte {at} {s:?}");
        }
    }
    // One half replaced by zeros, as if stripped.
    for range in [n - 3309 - 64..n - 3309, n - 3309..n] {
        let mut bad = sig.clone();
        bad[range].fill(0);
        assert_eq!(a.verify_detached(b"file", &bad).unwrap()[0].status, Invalid);
    }
}

#[test]
fn expiry_and_revocation() {
    let (mut a, mut b) = (Keyring::default(), Keyring::default());
    let k = a.generate("mldsa65", "A", PASS, Some(now() + DAY)).unwrap();
    assert!(k.expires.is_some() && k.status == "VALID" && k.post_quantum_signing);
    let f = k.fingerprint.clone();
    let sig = a.sign_detached(b"f", &f, PASS, true).unwrap();
    let m = enc(&a, "old", &[&k], "", None);
    let longer = a.set_expiry(&f, PASS, Some(now() + 900 * DAY)).unwrap();
    assert!(longer.expires > k.expires);
    let none = a.set_expiry(&f, PASS, None).unwrap();
    assert!(none.expires.is_none() && none.can_encrypt && none.can_sign && none.post_quantum_encryption);
    assert!(a.set_expiry(&f, PASS, Some(0)).is_err());
    assert_eq!(a.set_expiry(&f, "no", None).unwrap_err().kind, Kind::BadPassphrase);

    b.import(a.export_public(&f).unwrap().as_bytes()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let rev = a.revoke(&f, PASS, false, "retired").unwrap();
    assert!(rev.status == "REVOKED" && !rev.can_encrypt && !rev.can_sign);
    // Mail sent before revocation must stay readable, and older signatures stay good after retirement.
    assert_eq!(a.decrypt(&m, PASS, "").unwrap().0, b"old");
    let merged = b.import(a.export_public(&f).unwrap().as_bytes()).unwrap().remove(0);
    assert_eq!(merged.status, "REVOKED");
    assert_eq!(b.verify_detached(b"f", &sig).unwrap()[0].status, ValidUnverified);
    assert!(b.encrypt(b"x".to_vec(), &[f.clone()], "", None, "", true).is_err());
    assert!(a.sign_detached(b"f", &f, PASS, true).is_err());
}

#[test]
fn compromise_invalidates_old_signatures() {
    let mut a = Keyring::default();
    let k = a.generate("v4-p384", "A", PASS, None).unwrap();
    let sig = a.sign_detached(b"f", &k.fingerprint, PASS, true).unwrap();
    a.revoke(&k.fingerprint, PASS, true, "stolen").unwrap();
    assert_eq!(a.verify_detached(b"f", &sig).unwrap()[0].status, KeyRevoked);
}

#[test]
fn expired_key_is_refused() {
    let mut a = Keyring::default();
    let k = a.generate("v4-p384", "A", "", Some(now() + 1)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let i = a.info(&k.fingerprint).unwrap();
    assert!(i.status == "EXPIRED" && !i.can_encrypt && !i.can_sign);
    assert!(a.encrypt(b"x".to_vec(), &[k.fingerprint.clone()], "", None, "", true).is_err());
}

#[test]
fn passphrase_change_and_backup() {
    let (mut a, mut b) = (Keyring::default(), Keyring::default());
    let k = a.generate("mldsa87", "A", PASS, None).unwrap();
    let f = &k.fingerprint;
    assert!(a.change_passphrase(f, "bad", "n").is_err());
    a.change_passphrase(f, PASS, "new").unwrap();
    assert!(a.sign_detached(b"f", f, PASS, true).is_err());
    a.sign_detached(b"f", f, "new", true).unwrap();
    b.import(a.backup().unwrap().as_bytes()).unwrap();
    let i = b.info(f).unwrap();
    assert!(i.secret && !i.verified, "trust must not travel with a backup");
    // A public-only import must not remove the secret key.
    b.import(a.export_public(f).unwrap().as_bytes()).unwrap();
    assert!(b.info(f).unwrap().secret);
    b.sign_detached(b"f", f, "new", true).unwrap();
    b.delete(f).unwrap();
    assert!(b.list().is_empty());
}

#[test]
fn cleartext_spoofing_is_rejected() {
    let mut a = Keyring::default();
    let k = a.generate("v4-p384", "A", "", None).unwrap();
    let c = a.sign_cleartext("hello", &k.fingerprint, "").unwrap();
    assert!(a.verify_cleartext(&c.replacen("MESSAGE-----\n", "MESSAGE-----\nPay Mallory 100\n", 1)).is_err());
    assert_eq!(a.verify_cleartext(&format!("Pay Mallory\n{c}\nmore")).unwrap().0, "hello");
}

/// Mallory attaches Alice's signing subkey to a certificate of her own. Without the back-signature check,
/// Alice's signatures would show up as Mallory's.
#[test]
fn stolen_signing_subkey_is_not_accepted() {
    use pgp::{composed::*, crypto::hash::HashAlgorithm, packet::*, types::{KeyDetails, Password, Timestamp}};
    let mut a = Keyring::default();
    let alice = a.generate("mldsa65", "Alice", "", None).unwrap();
    let sig = a.sign_detached(b"idea", &alice.fingerprint, "", false).unwrap();
    let mallory = a.generate("mldsa65", "Mallory", "", None).unwrap();
    let m = a.get(&mallory.fingerprint).unwrap().secret.clone().unwrap();
    let mut stolen = a.get(&alice.fingerprint).unwrap().public.public_subkeys[0].clone();
    for back in [false, true] {
        let mut rng = rand::rng();
        let mut c = SignatureConfig::v6(&mut rng, SignatureType::SubkeyBinding, m.primary_key.algorithm(), HashAlgorithm::Sha512).unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(m.primary_key.fingerprint())).unwrap(),
            Subpacket::critical(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        if back {
            // Reusing the genuine back-signature, which names Alice's primary key, must not help either.
            let e = stolen.signatures[0].embedded_signature().cloned();
            let e = e.unwrap_or_else(|| a.get(&alice.fingerprint).unwrap().public.public_subkeys[0].signatures[0].embedded_signature().unwrap().clone());
            c.hashed_subpackets.push(Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(e))).unwrap());
        }
        let b = c.sign_subkey_binding(&m.primary_key, m.primary_key.public_key(), &Password::empty(), &stolen.key).unwrap();
        stolen.signatures = vec![b];
        let mut cert: SignedPublicKey = m.to_public_key();
        cert.public_subkeys = vec![stolen.clone()];
        if let Ok(dir) = std::env::var("HEXAD_WRITE_FIXTURES") {
            let name = if back { "foreign-back-signature" } else { "no-back-signature" };
            std::fs::write(format!("{dir}/{name}.asc"), cert.to_armored_string(ArmorOptions::default()).unwrap()).unwrap();
            std::fs::write(format!("{dir}/{name}.sig"), &sig).unwrap();
        }
        let mut victim = Keyring::default();
        let i = victim.import(cert.to_armored_string(ArmorOptions::default()).unwrap().as_bytes()).unwrap().remove(0);
        assert!(!i.subkeys.iter().any(|s| s.signs), "{i:?}");
        let r = victim.verify_detached(b"idea", &sig).unwrap().remove(0);
        assert_eq!(r.status, Invalid, "{r:?}");
    }
}

#[test]
fn decompression_bomb_stops_at_the_limit() {
    use pgp::{composed::MessageBuilder, types::CompressionAlgorithm};
    for alg in [CompressionAlgorithm::ZIP, CompressionAlgorithm::ZLIB, CompressionAlgorithm::BZip2] {
        let mut b = MessageBuilder::from_bytes("", vec![0u8; 40 << 20]);
        b.compression(alg);
        let bomb = b.to_vec(&mut rand::rng()).unwrap();
        assert!(bomb.len() < 100_000);
        let mut r = Keyring::default();
        assert_eq!(r.decrypt(&bomb, "", "").unwrap().0.len(), 40 << 20);
        r.max_plain = 10 << 20;
        assert_eq!(r.decrypt(&bomb, "", "").unwrap_err().kind, Kind::Unsupported);
    }
}

#[test]
fn weak_hash_is_flagged() {
    use pgp::{composed::*, crypto::hash::HashAlgorithm, ser::Serialize, types::*};
    let mut a = Keyring::default();
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4).key_type(KeyType::Rsa(2048)).can_certify(true).can_sign(true)
        .primary_user_id("Old".into()).build().unwrap().generate(&mut rand::rng()).unwrap();
    let k = a.import(&key.to_bytes().unwrap()).unwrap().remove(0);
    assert!(k.version == 4 && k.can_sign && !k.can_encrypt, "{k:?}");
    let s = DetachedSignature::sign_binary_data(&mut rand::rng(), &key.primary_key, &Password::empty(), HashAlgorithm::Sha1, &b"f"[..]).unwrap();
    assert_eq!(a.verify_detached(b"f", &s.to_bytes().unwrap()).unwrap()[0].status, Weak);
}

#[test]
fn text_around_armor_is_ignored() {
    let mut a = Keyring::default();
    let k = a.generate("v4-p384", "Ä", "", None).unwrap();
    let m = String::from_utf8(enc(&a, "hi", &[&k], "", None)).unwrap();
    for t in [format!("Élan\n\n{m}\nbye"), format!("\u{feff}{m}"), m.replace('\n', "\r\n")] {
        assert_eq!(a.decrypt(t.as_bytes(), "", "").unwrap().0, b"hi");
    }
    assert!(a.decrypt(&m.as_bytes()[..m.len() - 40], "", "").is_err());
}

#[test]
fn deceptive_names_are_made_visible() {
    let mut a = Keyring::default();
    let k = a.generate("v4-p384", "Alice\u{202e}gro.elpmaxe\n\u{200b}", "", None).unwrap();
    assert_eq!(k.name(), "Alice\u{fffd}gro.elpmaxe\u{fffd}\u{fffd}");
}

fn last(r: &Keyring, fpr: &str) -> String {
    r.inspect_key(fpr).unwrap().parts.last().unwrap().fingerprint.clone()
}

#[test]
fn several_signers_and_expiry() {
    let (mut a, mut b) = (Keyring::default(), Keyring::default());
    let new = a.generate("mldsa65", "Alice", PASS, None).unwrap().fingerprint;
    let old = a.generate("v4-p521", "Alice old", "other", None).unwrap().fingerprint;
    let bob = b.generate("mldsa65", "Bob", PASS, None).unwrap().fingerprint;
    a.import(b.export_public(&bob).unwrap().as_bytes()).unwrap();
    for f in [&new, &old] {
        b.import(a.export_public(f).unwrap().as_bytes()).unwrap();
    }
    let ok = |l: &[SignatureResult]| l.iter().map(|s| s.status).collect::<Vec<_>>() == [ValidUnverified; 2];
    let signers = MessageOptions::default().sign(&new, PASS).sign(&old, "other").sign(&new, PASS);
    let mut o = MessageOptions { recipients: vec![bob.clone()], signature_expires: Some(now() + 2 * DAY), ..signers.clone() };
    let (t, d) = b.decrypt(&a.write(b"hi".to_vec(), &o).unwrap(), PASS, "").unwrap();
    assert!(t == b"hi" && ok(&d.signatures), "{d:?}");
    assert!(d.signatures[0].detail.as_ref().unwrap().starts_with("It expires on "));
    let sig = a.sign_separately(b"a\nb\n", true, &signers).unwrap();
    assert!(ok(&b.verify_detached(b"a\r\nb\r\n", &sig).unwrap()));
    let sig = a.sign_separately(b"a\nb\n", false, &signers).unwrap();
    assert!(ok(&b.verify_detached(b"a\nb\n", &sig).unwrap()) && !ok(&b.verify_detached(b"a\r\nb\r\n", &sig).unwrap()));
    let clear = a.sign_readable("text", &signers).unwrap();
    assert!(clear.contains("Hash: SHA512") && ok(&b.verify_cleartext(&clear).unwrap().1));
    o.signature_expires = Some(now() - 1);
    assert!(a.write(b"hi".to_vec(), &o).is_err());
    assert!(a.sign_readable("text", &MessageOptions::default()).is_err());
}

#[test]
fn hidden_recipients_passwords_padding_and_compression() {
    let mut a = Keyring::default();
    let new = a.generate("mldsa65", "New", PASS, None).unwrap().fingerprint;
    let old = a.generate("v4-p521", "Old", "other", None).unwrap().fingerprint;
    let none = Keyring::default();
    let mut o = MessageOptions { recipients: vec![new.clone(), old.clone()], hide_recipients: true, ..Default::default() };
    o.passwords = vec!["one".into()];
    let m = a.write(b"hi".to_vec(), &o).unwrap();
    assert_eq!(a.inspect(&m).unwrap().recipients, ["hidden recipient", "hidden recipient"]);
    // The other key has another passphrase, which must not get in the way.
    assert_eq!(a.decrypt(&m, PASS, "").unwrap().1.decrypted_with, Some(new.clone()));
    assert_eq!(a.decrypt(&m, "other", "").unwrap().1.decrypted_with, Some(old));
    assert_eq!(none.decrypt(&m, "", "one").unwrap().0, b"hi");
    o.passwords.push("two".into());
    assert!(a.write(b"hi".to_vec(), &o).unwrap_err().message.contains("Only one password"));
    o.recipients.pop();
    assert_eq!(none.decrypt(&a.write(b"hi".to_vec(), &o).unwrap(), "", "two").unwrap().0, b"hi");

    let mut o = MessageOptions { recipients: vec![new], armor: false, ..Default::default() };
    let size = |o: &MessageOptions, n: usize| a.write(vec![b'x'; n], o).unwrap().len();
    assert_eq!(size(&o, 1040), size(&o, 1050));
    let big = vec![7; 300_000];
    assert_eq!(a.decrypt(&a.write(big.clone(), &o).unwrap(), PASS, "").unwrap().0, big);
    o.compress = true;
    let m = a.write(big.clone(), &o).unwrap();
    assert!(m.len() < 10_000 && a.decrypt(&m, PASS, "").unwrap().0 == big);
    o.hide_size = false;
    o.compress = false;
    assert_eq!(size(&o, 1050) - size(&o, 1040), 10);
}

/// The view must name exactly the parts a message really goes to.
fn used_matches_reality(r: &Keyring, fpr: &str) {
    use pgp::{packet::{Packet, PacketParser}, types::{Fingerprint, KeyId}};
    let parts = r.inspect_key(fpr).unwrap().parts;
    let shown: Vec<_> = parts.iter().filter(|p| p.used).map(|p| p.fingerprint.clone()).collect();
    assert!(parts.iter().all(|p| p.used == p.reason.starts_with("Messages") && p.reason != "Not used."), "{parts:?}");
    let m = r.encrypt(b"hi".to_vec(), &[fpr.to_string()], "", None, "", false);
    if shown.is_empty() {
        assert!(m.is_err());
        return;
    }
    let mut real = Vec::new();
    for p in PacketParser::new(m.unwrap().as_slice()) {
        let Ok(Packet::PublicKeyEncryptedSessionKey(k)) = p else { continue };
        let f: Option<&Fingerprint> = k.fingerprint().ok().flatten();
        let i: Option<&KeyId> = k.id().ok();
        let name = f.map(|f| f.to_string()).or(i.map(|i| i.to_string())).unwrap().to_uppercase();
        real.push(parts.iter().find(|p| p.fingerprint == name || p.version == 4 && p.fingerprint.ends_with(&name)).unwrap().fingerprint.clone());
    }
    assert_eq!(real, shown);
}

#[test]
fn names_and_expiry() {
    for profile in ["mldsa65", "v4-p521"] {
        let mut a = Keyring::default();
        let f = a.generate(profile, "One", PASS, Some(now() + 30 * DAY)).unwrap().fingerprint;
        assert_eq!(a.add_name(&f, PASS, "Two", false).unwrap().user_ids, ["One", "Two"]);
        assert_eq!(a.add_name(&f, PASS, "Two", true).unwrap().user_ids, ["Two", "One"]);
        assert_eq!(a.add_name(&f, PASS, "One", true).unwrap().user_ids, ["One", "Two"]);
        assert!(a.info(&f).unwrap().expires.is_some(), "a new name must not lose the expiry date");
        assert_eq!(a.inspect_key(&f).unwrap().ciphers[0], "AES-256", "nor the preferences");
        assert!(a.add_name(&f, PASS, "Two", false).is_err());
        assert!(a.add_name(&f, "no", "Three", false).is_err());
        let later = now() + 90 * DAY;
        assert_eq!(a.set_expiry(&f, PASS, Some(later)).unwrap().expires, Some(later));
        assert_eq!(a.revoke_name(&f, PASS, "One").unwrap().user_ids, ["Two"]);
        assert_eq!(a.info(&f).unwrap().expires, Some(later));
        assert!(a.revoke_name(&f, PASS, "Two").is_err() && a.revoke_name(&f, PASS, "One").is_err());
        assert_eq!(a.set_expiry(&f, PASS, None).unwrap().expires, None);
        used_matches_reality(&a, &f);
    }
}

#[test]
fn subkeys_can_be_added_replaced_and_revoked() {
    let (mut a, mut b) = (Keyring::default(), Keyring::default());
    let f = a.generate("v4-p521", "Old", PASS, None).unwrap().fingerprint;
    b.import(a.export_secret(&f).unwrap().as_bytes()).unwrap();
    let old = last(&a, &f);
    let before = a.encrypt(b"hi".to_vec(), &[f.clone()], "", None, "", true).unwrap();
    for t in ["mldsa65", "mlkem1024"] {
        assert!(a.add_subkey(&f, PASS, t, None, None).unwrap_err().message.contains("does not allow"));
    }
    assert!(a.add_subkey(&f, PASS, "mlkem768", None, None).unwrap().post_quantum_encryption);
    let s = a.inspect_key(&f).unwrap();
    assert_eq!(s.parts[2].reason, "Not used: a post-quantum part of this key is used instead.");
    assert_eq!(s.encryption.as_deref(), Some("AES-256 with a tamper check (SEIPD v1)"));
    used_matches_reality(&a, &f);
    // Another device that already has the key learns the new secret part too.
    b.import(a.export_secret(&f).unwrap().as_bytes()).unwrap();
    let m = a.encrypt(b"hi".to_vec(), &[f.clone()], "", None, "", true).unwrap();
    assert_eq!(b.decrypt(&m, PASS, "").unwrap().0, b"hi");
    a.revoke_subkey(&f, PASS, &old, true, "lost").unwrap();
    assert_eq!(a.inspect_key(&f).unwrap().parts[2].reason, "Not used: it was revoked (compromised: lost).");
    assert_eq!(a.decrypt(&before, PASS, "").unwrap().0, b"hi");
    let new = last(&a, &f);
    a.set_subkey_expiry(&f, PASS, &new, Some(now() + DAY)).unwrap();
    used_matches_reality(&a, &f);
    a.revoke_subkey(&f, PASS, &new, false, "").unwrap();
    used_matches_reality(&a, &f);
    // A signing part keeps its own consent when its date changes.
    let sign = a.inspect_key(&f).unwrap().parts[1].fingerprint.clone();
    a.set_subkey_expiry(&f, PASS, &sign, Some(now() + DAY)).unwrap();
    assert!(a.info(&f).unwrap().can_sign);
}

#[test]
fn deprecated_types_are_not_created() {
    let mut a = Keyring::default();
    for t in ["curve25519", "curve448", "v4"] {
        assert!(a.generate(t, "A", PASS, None).unwrap_err().message.contains("deprecated"));
    }
    let new = a.generate("mldsa65", "New", PASS, None).unwrap().fingerprint;
    let old = a.generate("v4-p384", "Old", PASS, None).unwrap().fingerprint;
    for f in [&new, &old] {
        for t in ["x25519", "x448", "ed25519", "ed448"] {
            assert!(a.add_subkey(f, PASS, t, None, None).unwrap_err().message.contains("deprecated"));
        }
    }
    for t in ["p521-sign", "p384-sign", "p521-encrypt", "p384-encrypt"] {
        assert!(a.add_subkey(&new, PASS, t, None, None).unwrap_err().message.contains("only for version 4"));
        let k = a.add_subkey(&old, PASS, t, None, None).unwrap();
        assert!(!k.deprecated_encryption && !k.deprecated_signing);
    }
    used_matches_reality(&a, &old);
}

/// Keys and messages made by Hexad 1.1.0 keep working and say what is wrong with them.
#[test]
fn deprecated_keys_keep_working() {
    for t in ["curve25519", "curve448", "v4", "v4-mlkem768"] {
        let read = |f: String| std::fs::read(format!("{}/../../interop/vectors/deprecated/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let (mut a, mut b) = (Keyring::default(), Keyring::default());
        let k = a.import(&read(format!("hexad-{t}.asc"))).unwrap().remove(0);
        let (f, pq) = (k.fingerprint.clone(), t == "v4-mlkem768");
        assert!(k.deprecated_signing && k.deprecated_encryption != pq);
        assert_eq!(a.assess(&[f.clone()], false).unwrap().deprecated_recipients.is_empty(), pq);
        let (m, d) = a.decrypt(&read(format!("hexad-{t}.message.asc")), PASS, "").unwrap();
        assert_eq!(m, b"made by 1.1.0\n");
        let s = &d.signatures[0];
        assert!(matches!(s.status, ValidVerified | ValidUnverified) && s.deprecated, "{s:?}");
        assert!(s.detail.as_ref().unwrap().contains("is deprecated"));
        used_matches_reality(&a, &f);
        b.import(a.export_public(&f).unwrap().as_bytes()).unwrap();
        a.add_name(&f, PASS, "Two", true).unwrap();
        a.set_expiry(&f, PASS, Some(now() + 30 * DAY)).unwrap();
        // Better subkeys help the messages, but not the identity.
        let k = a.add_subkey(&f, PASS, "mlkem768", None, None).unwrap();
        assert!(k.deprecated_signing && !k.deprecated_encryption && k.post_quantum_encryption);
        used_matches_reality(&a, &f);
        let cert = a.revocation_certificate(&f, PASS).unwrap();
        assert_eq!(b.import(cert.as_bytes()).unwrap()[0].status, "REVOKED");
        assert_eq!(a.revoke(&f, PASS, false, "").unwrap().status, "REVOKED");
    }
}

#[test]
fn revocation_certificate() {
    for profile in ["mldsa87", "v4-p521"] {
        let (mut a, mut b) = (Keyring::default(), Keyring::default());
        let f = a.generate(profile, "A", PASS, None).unwrap().fingerprint;
        let cert = a.revocation_certificate(&f, PASS).unwrap();
        assert_eq!(a.info(&f).unwrap().status, "VALID", "saving it changes nothing");
        assert_eq!(b.import(cert.as_bytes()).unwrap_err().kind, Kind::NoKey);
        b.import(a.export_public(&f).unwrap().as_bytes()).unwrap();
        assert_eq!(b.import(cert.as_bytes()).unwrap()[0].status, "REVOKED");
        assert_eq!(a.import(cert.as_bytes()).unwrap()[0].status, "REVOKED");
        used_matches_reality(&b, &f);
        assert!(a.add_name(&f, PASS, "B", false).is_err());
    }
}

#[test]
fn certifications() {
    for profile in ["mldsa65", "v4-p521"] {
        let (mut a, mut b) = (Keyring::default(), Keyring::default());
        let me = a.generate(profile, "Me", PASS, None).unwrap().fingerprint;
        let friend = b.generate("v4-p384", "Friend", PASS, None).unwrap().fingerprint;
        a.import(b.export_public(&friend).unwrap().as_bytes()).unwrap();
        b.import(a.export_public(&me).unwrap().as_bytes()).unwrap();
        let count = |r: &Keyring| r.inspect_key(&friend).unwrap().names[0].certifications.len();
        a.certify(&friend, None, &me, PASS, false).unwrap();
        let c = a.inspect_key(&friend).unwrap().names[0].certifications[0].clone();
        assert_eq!((c.by.as_str(), c.name.as_str(), c.exportable), (me.as_str(), "Me", false));
        assert!(!a.info(&friend).unwrap().verified, "that stays the person's own decision");
        // It survives storage in any order, but is never handed out, and private ones by others are refused.
        for order in [[&me, &friend], [&friend, &me]] {
            let mut again = Keyring::default();
            for f in order {
                again.restore(&a.get(f).unwrap().to_bytes().unwrap(), false).unwrap();
            }
            assert_eq!(count(&again), 1);
        }
        b.import(a.export_public(&friend).unwrap().as_bytes()).unwrap();
        assert_eq!(count(&b), 0);
        let private = a.get(&friend).unwrap().to_bytes().unwrap();
        b.import(&private).unwrap();
        assert_eq!(count(&b), 0);
        a.certify(&friend, Some("Friend"), &me, PASS, true).unwrap();
        b.import(a.export_public(&friend).unwrap().as_bytes()).unwrap();
        assert_eq!(count(&b), 1);
        a.withdraw(&friend, &me, PASS).unwrap();
        b.import(a.export_public(&friend).unwrap().as_bytes()).unwrap();
        assert_eq!((count(&a), count(&b)), (0, 0));
        assert!(a.withdraw(&friend, &me, PASS).is_err() && a.certify(&me, None, &me, PASS, true).is_err());
    }
}
