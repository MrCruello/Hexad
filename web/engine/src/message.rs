//! Encrypting, decrypting, signing and verifying. Mirrors `core/.../Engine.java`.

use std::{
    borrow::Cow,
    io::{Cursor, Read},
};

use pgp::{
    composed::{
        DecryptionOptions, Deserializable, DetachedSignature, Edata, Esk, Message, MessageBuilder, PlainSessionKey,
        TheRing,
        decrypt_session_key_with_password,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        hash::HashAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{ProtectedDataConfig, Signature, SignatureType, SymEncryptedProtectedDataConfig},
    ser::Serialize,
    types::{DecryptionKey, EskType, KeyDetails, Password, PkeskVersion, SecretParams, SigningKey, StringToKey, Tag},
};

use crate::{
    cleartext,
    error::{Fail, Kind, Res, damaged, fail},
    keys::{self, Key, KeyInfo, Keyring, armor, hash, hex},
    packets,
    policy::{self, Part, SigStatus},
};

/// The most a message may expand to. The browser build keeps everything in memory.
pub const MAX_PLAIN: u64 = if cfg!(target_pointer_width = "32") { 1 << 30 } else { 8 << 30 };
const MAX_DEPTH: usize = 16;

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Safety {
    pub post_quantum: bool,
    pub weak_recipients: Vec<String>,
    pub password_used: bool,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SignatureResult {
    pub status: SigStatus,
    pub signer_fingerprint: Option<String>,
    pub signer_name: String,
    pub created: Option<u64>,
    pub algorithm: Option<String>,
    pub post_quantum: bool,
    pub detail: Option<String>,
}

#[derive(serde::Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct DecryptResult {
    pub encrypted: bool,
    pub post_quantum_encryption: bool,
    pub cipher: Option<String>,
    pub decrypted_with: Option<String>,
    pub file_name: Option<String>,
    pub signatures: Vec<SignatureResult>,
    /// Sentences to show as they are.
    pub warnings: Vec<String>,
}

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageInfo {
    /// ENCRYPTED, SIGNED, CLEARTEXT_SIGNED, DETACHED_SIGNATURE or KEY
    #[serde(rename = "type")]
    pub typ: &'static str,
    pub usable_keys: Vec<KeyInfo>,
    pub recipients: Vec<String>,
    pub password_accepted: bool,
}

impl MessageInfo {
    fn simple(typ: &'static str) -> Self {
        MessageInfo { typ, usable_keys: vec![], recipients: vec![], password_accepted: false }
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Finds the OpenPGP data: the first armored block, or everything if it is binary.
fn locate(data: &[u8]) -> Res<(&[u8], bool)> {
    if keys::is_binary(data) {
        return Ok((data, false));
    }
    match keys::armor_blocks(data).first() {
        Some(b) => Ok((b, true)),
        None if contains(data, "-----BEGIN PGP ") => {
            fail(Kind::Damaged, "The message is cut off: its last line is missing.")
        }
        None => fail(Kind::InvalidInput, "No OpenPGP message was found."),
    }
}

/// `data` is binary.
fn parse(data: &[u8]) -> Res<Message<'_>> {
    Message::from_bytes(packets::message(data)?).map_err(broken)
}

/// The packets of a message or signature, whether it came armored or not.
fn binary(data: &[u8]) -> Res<Cow<'_, [u8]>> {
    let (block, armored) = locate(data)?;
    Ok(if armored { packets::dearmor(block)?.into() } else { block.into() })
}

fn broken(e: impl std::fmt::Display) -> Fail {
    damaged("The message is damaged or was altered, so nothing was decrypted", e)
}

/// One private component key, borrowed from the keyring.
enum Private<'a> {
    Primary(&'a pgp::packet::SecretKey),
    Sub(&'a pgp::packet::SecretSubkey),
}

impl<'a> Private<'a> {
    fn params(&self) -> &'a SecretParams {
        match self {
            Private::Primary(k) => k.secret_params(),
            Private::Sub(k) => k.secret_params(),
        }
    }

    fn signer(&self) -> &'a dyn SigningKey {
        match self {
            Private::Primary(k) => *k,
            Private::Sub(k) => *k,
        }
    }

    fn check(&self, pass: &str) -> Res<()> {
        keys::try_unlock(self.params(), pass, |p| match self {
            Private::Primary(k) => k.unlock(p, |_, _| Ok(())).map(|_| ()),
            Private::Sub(k) => k.unlock(p, |_, _| Ok(())).map(|_| ()),
        })
    }

    fn open(&self, pass: &str, esk: &pgp::packet::PublicKeyEncryptedSessionKey) -> Res<PlainSessionKey> {
        keys::check_secret_cost(self.params())?;
        if self.params().is_encrypted() && pass.is_empty() {
            return fail(Kind::NeedsPassphrase, "This key needs its passphrase.");
        }
        let typ = if esk.version() == PkeskVersion::V6 { EskType::V6 } else { EskType::V3_4 };
        let what = "The message could not be opened with your key";
        let values = esk.values().map_err(|e| damaged(what, e))?;
        let pw = Password::from(pass);
        match self {
            Private::Primary(k) => k.decrypt(&pw, values, typ),
            Private::Sub(k) => k.decrypt(&pw, values, typ),
        }
        .map_err(|_| Fail { kind: Kind::BadPassphrase, message: "Wrong passphrase for this key.".into() })?
        .map_err(|e| damaged(what, e))
    }
}

fn private(key: &Key, part: Part) -> Option<Private<'_>> {
    let s = key.secret.as_ref()?;
    match part {
        Part::Primary => Some(Private::Primary(&s.primary_key)),
        Part::Sub(i) => {
            let f = key.public.public_subkeys[i].key.fingerprint();
            s.secret_subkeys.iter().find(|k| k.key.fingerprint() == f).map(|k| Private::Sub(&k.key))
        }
    }
}

struct Walk {
    out: DecryptResult,
    from_password: bool,
}

impl Keyring {
    // ---- encrypt and sign ----------------------------------------------------------------------------------

    /// Says, before encrypting, whether the result would be post-quantum safe and who prevents it.
    pub fn assess(&self, recipients: &[String], password: bool) -> Res<Safety> {
        let mut weak = Vec::new();
        for r in recipients {
            let k = self.info(r)?;
            if !k.post_quantum_encryption {
                weak.push(k.name());
            }
        }
        Ok(Safety {
            post_quantum: !recipients.is_empty() && weak.is_empty() && !password,
            weak_recipients: weak,
            password_used: password,
        })
    }

    fn signing_key(&self, fpr: &str, pass: &str) -> Res<Private<'_>> {
        let key = self.get(fpr)?;
        if key.secret.is_none() {
            return fail(Kind::NoKey, "You only have the public part of that key.");
        }
        let found = policy::signing_part(&key.public, |p| key.secret_available(p)).and_then(|p| private(key, p));
        let Some(k) = found else {
            return fail(
                Kind::InvalidInput,
                format!(
                    "Cannot sign with {}: the key is expired, revoked, or has no signing key.",
                    key.info(false).name()
                ),
            );
        };
        k.check(pass)?;
        Ok(k)
    }

    /// Encrypts, and signs if `signer` is given. With neither recipients nor password, only signs.
    pub fn encrypt(
        &self,
        data: Vec<u8>,
        recipients: &[String],
        password: &str,
        signer: Option<&str>,
        signer_pass: &str,
        armored: bool,
    ) -> Res<Vec<u8>> {
        if recipients.is_empty() && password.is_empty() && signer.is_none() {
            return fail(Kind::InvalidInput, "Choose a recipient or enter a password.");
        }
        let bad = |e: pgp::errors::Error| damaged("Could not encrypt", e);
        let mut certs: Vec<&Key> = Vec::new();
        for r in recipients {
            let k = self.get(r)?;
            let info = k.info(false);
            if !info.can_encrypt {
                let why = if info.status == "VALID" { "sign-only".into() } else { info.status.to_lowercase() };
                return fail(Kind::InvalidInput, format!("Cannot encrypt to {}: the key is {why}.", info.name()));
            }
            if !certs.iter().any(|c| c.fingerprint() == k.fingerprint()) {
                certs.push(k);
            }
        }
        let signing = signer.map(|s| self.signing_key(s, signer_pass)).transpose()?;
        let mut rng = rand::rng();
        // rPGP never records a file name (signatures do not cover it), so there is none to pass.
        let mut plain = MessageBuilder::from_bytes("", data);
        if let Some(k) = &signing {
            plain.sign(k.signer(), Password::from(signer_pass), hash());
        }

        macro_rules! finish {
            ($b:expr) => {
                if armored {
                    $b.to_armored_string(&mut rng, armor()).map(String::into_bytes).map_err(bad)
                } else {
                    $b.to_vec(&mut rng).map_err(bad)
                }
            };
        }
        macro_rules! recipients {
            ($b:expr) => {
                for c in &certs {
                    for p in policy::encryption_parts(&c.public) {
                        match p {
                            Part::Primary => $b.encrypt_to_key(&mut rng, &c.public.primary_key),
                            Part::Sub(i) => $b.encrypt_to_key(&mut rng, &c.public.public_subkeys[i].key),
                        }
                        .map_err(bad)?;
                    }
                }
            };
        }

        if certs.is_empty() && password.is_empty() {
            return finish!(plain);
        }
        let (aead, cipher) = negotiate(&certs);
        if aead {
            let mut b = plain.seipd_v2(&mut rng, cipher, AeadAlgorithm::Ocb, ChunkSize::C64KiB);
            recipients!(b);
            if !password.is_empty() {
                let s2k = StringToKey::new_argon2(&mut rng, 3, 4, 16);
                b.encrypt_with_password(&mut rng, s2k, &Password::from(password)).map_err(bad)?;
            }
            finish!(b)
        } else {
            let mut b = plain.seipd_v1(&mut rng, cipher);
            recipients!(b);
            if !password.is_empty() {
                // Argon2 needs a version 6 session-key packet, which SEIPD v1 messages cannot carry.
                let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, 0xff);
                b.encrypt_with_password(s2k, &Password::from(password)).map_err(bad)?;
            }
            finish!(b)
        }
    }

    fn sign_over(&self, data: &[u8], text: bool, signer: &str, pass: &str) -> Res<DetachedSignature> {
        let k = self.signing_key(signer, pass)?;
        let pw = Password::from(pass);
        let mut rng = rand::rng();
        macro_rules! sign {
            ($k:expr) => {
                if text {
                    DetachedSignature::sign_text_data(&mut rng, $k, &pw, hash(), data)
                } else {
                    DetachedSignature::sign_binary_data(&mut rng, $k, &pw, hash(), data)
                }
            };
        }
        match k {
            Private::Primary(k) => sign!(k),
            Private::Sub(k) => sign!(k),
        }
        .map_err(|e| damaged("Could not sign", e))
    }

    /// Separate signature for a file, armored or binary.
    pub fn sign_detached(&self, data: &[u8], signer: &str, pass: &str, armored: bool) -> Res<Vec<u8>> {
        let sig = self.sign_over(data, false, signer, pass)?;
        if armored { sig.to_armored_bytes(armor()) } else { sig.to_bytes() }.map_err(|e| damaged("Could not sign", e))
    }

    /// Signs text that stays readable.
    pub fn sign_cleartext(&self, text: &str, signer: &str, pass: &str) -> Res<String> {
        let norm = cleartext::normalize(text);
        let sig = self.sign_over(&cleartext::signed_bytes(&norm), true, signer, pass)?;
        let v6 = sig.signature.version() == pgp::packet::SignatureVersion::V6;
        let armored = sig.to_armored_string(armor()).map_err(|e| damaged("Could not sign", e))?;
        Ok(cleartext::format(&norm, (!v6).then_some("SHA512"), &armored))
    }

    // ---- inspect -------------------------------------------------------------------------------------------

    /// Looks at the start of a message to decide what is needed to open it.
    pub fn inspect(&self, data: &[u8]) -> Res<MessageInfo> {
        let (block, armored) = {
            let head = &data[..data.len().min(8192)];
            if !keys::is_binary(data) {
                if contains(head, cleartext::BEGIN) {
                    return Ok(MessageInfo::simple("CLEARTEXT_SIGNED"));
                }
                if contains(head, "-----BEGIN PGP PUBLIC KEY") || contains(head, "-----BEGIN PGP PRIVATE KEY") {
                    return Ok(MessageInfo::simple("KEY"));
                }
                if contains(head, "-----BEGIN PGP SIGNATURE") {
                    return Ok(MessageInfo::simple("DETACHED_SIGNATURE"));
                }
            }
            locate(data)?
        };
        let not = |e: pgp::errors::Error| damaged("This is not an OpenPGP message, or it is damaged", e);
        if !armored {
            // First byte: new format keeps the type in the low 6 bits, the old format in bits 2 to 5.
            let b = block[0];
            let tag = Tag::from(if b & 0x40 != 0 { b & 0x3f } else { (b >> 2) & 0x0f });
            match tag {
                Tag::PublicKey | Tag::SecretKey => return Ok(MessageInfo::simple("KEY")),
                Tag::Signature if DetachedSignature::from_bytes(Cursor::new(block)).is_ok_and(|s| {
                    s.to_bytes().is_ok_and(|v| v.len() == block.len())
                }) =>
                {
                    return Ok(MessageInfo::simple("DETACHED_SIGNATURE"));
                }
                _ => {}
            }
        }
        let data = binary(data)?;
        let msg = Message::from_bytes(packets::message(&data)?).map_err(not)?;
        let Message::Encrypted { esk, .. } = &msg else {
            return Ok(MessageInfo::simple("SIGNED"));
        };
        let mut info = MessageInfo::simple("ENCRYPTED");
        for e in esk {
            match e {
                Esk::SymKeyEncryptedSessionKey(_) => info.password_accepted = true,
                Esk::PublicKeyEncryptedSessionKey(p) => {
                    let id = match p.version() {
                        PkeskVersion::V6 => p.fingerprint().ok().flatten().map(hex),
                        _ => p.id().ok().filter(|i| !i.is_wildcard()).map(keys::key_id_hex),
                    };
                    info.recipients.push(id.unwrap_or_else(|| "hidden recipient".into()));
                    for (k, _) in self.candidates(p) {
                        let i = self.info(&k.fingerprint())?;
                        if !info.usable_keys.iter().any(|u| u.fingerprint == i.fingerprint) {
                            info.usable_keys.push(i);
                        }
                    }
                }
            }
        }
        Ok(info)
    }

    // ---- decrypt and verify --------------------------------------------------------------------------------

    /// Own secret keys that could open this session key. Expired and revoked ones count.
    fn candidates<'a>(&'a self, esk: &pgp::packet::PublicKeyEncryptedSessionKey) -> Vec<(&'a Key, Private<'a>)> {
        let mut out = Vec::new();
        let algorithm = esk.algorithm().ok();
        for k in &self.keys {
            let Some(s) = &k.secret else { continue };
            if esk.match_identity(&s.primary_key) && Some(s.primary_key.algorithm()) == algorithm {
                out.push((k, Private::Primary(&s.primary_key)));
            }
            for sub in &s.secret_subkeys {
                if esk.match_identity(&sub.key) && Some(sub.key.algorithm()) == algorithm {
                    out.push((k, Private::Sub(&sub.key)));
                }
            }
        }
        out
    }

    /// Decrypts and/or verifies. Nothing is returned unless the whole message was authenticated.
    pub fn decrypt(&self, data: &[u8], key_pass: &str, password: &str) -> Res<(Vec<u8>, DecryptResult)> {
        let data = binary(data)?;
        let mut msg = parse(&data)?;
        let mut w = Walk { out: DecryptResult::default(), from_password: false };
        for _ in 0..MAX_DEPTH {
            msg = match msg {
                Message::Compressed { .. } => msg.decompress().map_err(|e| wrong_password_or(&w, e))?,
                Message::Encrypted { .. } => {
                    if w.out.encrypted {
                        return nested();
                    }
                    self.open(msg, &mut w, key_pass, password)?
                }
                _ => return self.read(msg, w),
            };
        }
        Err(broken("nested too deeply"))
    }

    fn read(&self, mut msg: Message<'_>, mut w: Walk) -> Res<(Vec<u8>, DecryptResult)> {
        if let Message::Signed { reader, .. } = &msg {
            if !matches!(reader.get_ref().map_err(broken)?, Message::Literal { .. }) {
                return nested();
            }
        }
        let mut plain = Vec::new();
        msg.by_ref().take(self.max_plain + 1).read_to_end(&mut plain).map_err(|e| wrong_password_or(&w, e))?;
        if plain.len() as u64 > self.max_plain {
            return fail(Kind::Unsupported, "The message expands to more data than this app can safely handle.");
        }
        let literal = match &msg {
            Message::Signed { reader, .. } => reader.get_ref().map_err(broken)?.literal_data_header(),
            m => m.literal_data_header(),
        };
        w.out.file_name = literal
            .map_err(broken)?
            .map(|h| keys::display_safe(&String::from_utf8_lossy(h.file_name())))
            .filter(|n| !n.is_empty());
        if let Message::Signed { reader, .. } = &msg {
            for i in 0..reader.num_signatures().map_err(broken)? {
                let Some(sig) = reader.signature(i).map_err(broken)? else {
                    return Err(broken("a signature is missing"));
                };
                let who = self.find(sig);
                let checked = who.map(|(k, p)| match p {
                    Part::Primary => msg.verify_nested_explicit(i, &k.public.primary_key).map(|_| ()),
                    Part::Sub(n) => msg.verify_nested_explicit(i, &k.public.public_subkeys[n].key).map(|_| ()),
                });
                w.out.signatures.push(self.judge(sig, who, checked));
            }
        }
        Ok((plain, w.out))
    }

    fn open<'a>(&self, msg: Message<'a>, w: &mut Walk, key_pass: &str, password: &str) -> Res<Message<'a>> {
        let Message::Encrypted { esk, edata, .. } = &msg else { unreachable!("caller checked") };
        let config = match edata {
            Edata::SymEncryptedProtectedData { reader } | Edata::GnupgAeadData { reader } => reader.config().clone(),
            _ => {
                return fail(
                    Kind::Unsupported,
                    "This message has no protection against tampering, so Hexad will not open it.",
                );
            }
        };
        let mut all_pq = !esk.is_empty();
        let mut any_pw = false;
        let mut problem: Option<Fail> = None;
        let mut session = None;
        let mut opener = None;
        for e in esk {
            let Esk::PublicKeyEncryptedSessionKey(p) = e else {
                any_pw = true;
                all_pq = false;
                continue;
            };
            all_pq &= p.algorithm().is_ok_and(policy::is_pq_kem);
            if session.is_some() {
                continue;
            }
            for (k, private) in self.candidates(p) {
                match private.open(key_pass, p) {
                    Ok(s) => {
                        w.out.decrypted_with = Some(k.fingerprint());
                        opener = Some(k);
                        session = Some(s);
                        break;
                    }
                    Err(e) => {
                        // A passphrase problem is what the person can act on, so it wins over other failures.
                        if e.kind != Kind::Damaged || problem.is_none() {
                            problem = Some(e);
                        }
                    }
                }
            }
        }
        if session.is_none() && any_pw && !password.is_empty() {
            for e in esk {
                let Esk::SymKeyEncryptedSessionKey(s) = e else { continue };
                if let Some(Err(e)) = s.s2k().map(keys::check_s2k) {
                    problem = Some(e);
                    continue;
                }
                match decrypt_session_key_with_password(s, &Password::from(password)) {
                    Ok(s) => {
                        w.from_password = true;
                        session = Some(s);
                        break;
                    }
                    Err(_) => problem = Some(wrong_password()),
                }
            }
        }
        let Some(session) = session else {
            if let Some(p) = problem {
                return Err(p);
            }
            return if any_pw {
                fail(Kind::NeedsPassphrase, "This message needs its password.")
            } else {
                fail(Kind::NoKey, "None of your secret keys can open this message.")
            };
        };
        w.out.encrypted = true;
        w.out.post_quantum_encryption = all_pq;
        w.out.cipher = Some(match &config {
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1) => {
                format!("{} (SEIPD v1)", session.sym_algorithm().map_or("unknown cipher".into(), cipher_name))
            }
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, .. }) => {
                format!("{} with AEAD (SEIPD v2)", cipher_name(*sym_alg))
            }
            // GnuPG's own packet (type 20) is authenticated too, although RFC 9580 does not define it.
            ProtectedDataConfig::GnupgAead(c) => format!("{} with AEAD (GnuPG OCB)", cipher_name(c.sym_alg)),
        });
        let used = match &config {
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, aead, .. }) => Some((*sym_alg, Some(*aead))),
            _ => session.sym_algorithm().map(|a| (a, None)),
        };
        if let (Some(k), Some((cipher, mode))) = (opener, used) {
            if !lists(k, cipher, mode) {
                w.out.warnings.push(format!(
                    "The sender used {} in a way your key does not say it accepts.",
                    cipher_name(cipher)
                ));
            }
        }
        let ring = TheRing {
            session_keys: vec![session],
            decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
            ..Default::default()
        };
        msg.decrypt_the_ring(ring, true).map(|(m, _)| m).map_err(|e| wrong_password_or(w, e))
    }

    // ---- signature checking --------------------------------------------------------------------------------

    /// Checks a separate signature over a file.
    pub fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Res<Vec<SignatureResult>> {
        self.verify_over(data, signature, false)
    }

    /// Checks a readable signed text. Only the returned text was covered by the signature.
    pub fn verify_cleartext(&self, message: &str) -> Res<(String, Vec<SignatureResult>)> {
        let c = cleartext::parse(message)?;
        let r = self.verify_over(&cleartext::signed_bytes(&c.text), c.signature.as_bytes(), true)?;
        Ok((c.text, r))
    }

    fn verify_over(&self, data: &[u8], signature: &[u8], text_only: bool) -> Res<Vec<SignatureResult>> {
        let bad = |e: pgp::errors::Error| damaged("The signature could not be read", e);
        let raw = packets::small(&binary(signature)?)?;
        let sigs: Vec<DetachedSignature> =
            DetachedSignature::from_bytes_many(Cursor::new(raw)).map_err(bad)?.collect::<Result<_, _>>().map_err(bad)?;
        if sigs.is_empty() {
            return fail(Kind::Damaged, "The signature could not be read (no signature found).");
        }
        Ok(sigs
            .iter()
            .map(|DetachedSignature { signature: s }| {
                let who = self.find(s);
                let checked = who.map(|(k, p)| {
                    if text_only && s.typ() != Some(SignatureType::Text) {
                        return Err(std::io::Error::other("wrong signature type").into());
                    }
                    match p {
                        Part::Primary => s.verify(&k.public.primary_key, data),
                        Part::Sub(n) => s.verify(&k.public.public_subkeys[n].key, data),
                    }
                });
                self.judge(s, who, checked)
            })
            .collect())
    }

    /// The key a signature names, by fingerprint if it gives one, otherwise by key ID.
    fn find(&self, sig: &Signature) -> Option<(&Key, Part)> {
        let (prints, ids) = (sig.issuer_fingerprint(), sig.issuer_key_id());
        let hit = |k: &dyn KeyDetails| {
            if prints.is_empty() {
                ids.iter().any(|i| !i.is_wildcard() && **i == k.legacy_key_id())
            } else {
                prints.iter().any(|p| **p == k.fingerprint())
            }
        };
        self.keys.iter().find_map(|k| {
            if hit(&k.public.primary_key) {
                return Some((k, Part::Primary));
            }
            k.public.public_subkeys.iter().position(|s| hit(&s.key)).map(|i| (k, Part::Sub(i)))
        })
    }

    fn judge(
        &self,
        sig: &Signature,
        who: Option<(&Key, Part)>,
        checked: Option<pgp::errors::Result<()>>,
    ) -> SignatureResult {
        let algorithm = sig.config().map(|c| c.pub_alg);
        let mut r = SignatureResult {
            status: SigStatus::UnknownKey,
            signer_fingerprint: None,
            signer_name: "unknown signer".into(),
            created: sig.created().map(policy::secs),
            algorithm: algorithm.map(policy::algorithm_name),
            post_quantum: algorithm.is_some_and(policy::is_pq_sig),
            detail: None,
        };
        let (Some((key, part)), Some(checked)) = (who, checked) else {
            let id = sig
                .issuer_fingerprint()
                .first()
                .map(|f| hex(f))
                .or_else(|| sig.issuer_key_id().first().map(|i| keys::key_id_hex(i)));
            if let Some(id) = id {
                r.signer_name = format!("key {id}");
            }
            return r;
        };
        let fpr = key.fingerprint();
        r.signer_name = key.info(false).name();
        (r.status, r.detail) = match checked {
            Err(_) => (SigStatus::Invalid, None),
            Ok(()) => {
                let (s, d) = policy::judge(sig, &key.public, part);
                (s, d.map(String::from))
            }
        };
        if r.status == SigStatus::ValidUnverified && self.verified.contains(&fpr) {
            r.status = SigStatus::ValidVerified;
        }
        r.signer_fingerprint = Some(fpr);
        r
    }
}

fn nested<T>() -> Res<T> {
    fail(Kind::Unsupported, "This message nests encryption or signatures in a way Hexad does not support.")
}

fn wrong_password() -> Fail {
    Fail { kind: Kind::BadPassphrase, message: "Wrong password for this message.".into() }
}

/// With SEIPD v1 a wrong password can yield a random session key that only fails when the data is read.
fn wrong_password_or(w: &Walk, e: impl std::fmt::Display) -> Fail {
    if w.from_password && w.out.cipher.as_deref().is_some_and(|c| c.ends_with("v1)")) {
        wrong_password()
    } else {
        broken(e)
    }
}

fn cipher_name(a: SymmetricKeyAlgorithm) -> String {
    match a {
        SymmetricKeyAlgorithm::AES128 => "AES-128".into(),
        SymmetricKeyAlgorithm::AES192 => "AES-192".into(),
        SymmetricKeyAlgorithm::AES256 => "AES-256".into(),
        SymmetricKeyAlgorithm::Camellia128 => "Camellia-128".into(),
        SymmetricKeyAlgorithm::Camellia192 => "Camellia-192".into(),
        SymmetricKeyAlgorithm::Camellia256 => "Camellia-256".into(),
        SymmetricKeyAlgorithm::Twofish => "Twofish".into(),
        other => format!("cipher {}", u8::from(other)),
    }
}

/// Whether a key says it accepts the encryption a message uses (RFC 9580, section 12.2; RFC 9980, section 7.1).
fn lists(k: &Key, cipher: SymmetricKeyAlgorithm, mode: Option<AeadAlgorithm>) -> bool {
    let c = &k.public;
    let pq = std::iter::once(c.primary_key.algorithm())
        .chain(c.public_subkeys.iter().map(|s| s.key.algorithm()))
        .any(|a| policy::is_pq_kem(a) || policy::is_pq_sig(a));
    let implicit = cipher == SymmetricKeyAlgorithm::AES128 || pq && cipher == SymmetricKeyAlgorithm::AES256;
    let sig = policy::primary_self_sig(c, policy::now());
    match mode {
        Some(m) => {
            implicit && m == AeadAlgorithm::Ocb || sig.is_some_and(|s| s.preferred_aead_algs().contains(&(cipher, m)))
        }
        None => implicit || sig.is_some_and(|s| s.preferred_symmetric_algs().contains(&cipher)),
    }
}

/// AEAD (SEIPDv2) when every recipient supports it, otherwise SEIPDv1; AES-256 whenever they accept it.
fn negotiate(certs: &[&Key]) -> (bool, SymmetricKeyAlgorithm) {
    let mut aead = true;
    let mut aead256 = true;
    let mut aes256 = true;
    // RFC 9980 requires AES-256 support from every implementation of the post-quantum algorithms.
    let all_pq = !certs.is_empty() && certs.iter().all(|c| c.info(false).post_quantum_encryption);
    for c in certs {
        let sig = policy::primary_self_sig(&c.public, policy::now());
        aead &= sig.and_then(|s| s.features()).is_some_and(|f| f.seipd_v2());
        aead256 &= sig.is_some_and(|s| {
            s.preferred_aead_algs().contains(&(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb))
        });
        aes256 &= sig.is_some_and(|s| s.preferred_symmetric_algs().contains(&SymmetricKeyAlgorithm::AES256));
    }
    let strong = all_pq || if aead { aead256 } else { aes256 };
    (aead, if strong { SymmetricKeyAlgorithm::AES256 } else { SymmetricKeyAlgorithm::AES128 })
}
