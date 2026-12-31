//! Encrypting, decrypting, signing and verifying. Mirrors `core/.../Engine.java`.

use std::{
    borrow::Cow,
    io::{Cursor, Read},
    num::NonZero,
};

use pgp::{
    composed::{
        DecryptionOptions, Deserializable, DetachedSignature, Edata, Esk, Message, MessageBuilder, PlainSessionKey,
        SignedPublicKey, SubpacketConfig, TheRing, decrypt_session_key_with_password,
    },
    crypto::{aead::ChunkSize, hash::HashAlgorithm},
    packet::{
        PacketTrait, ProtectedDataConfig, PublicKeyEncryptedSessionKey, Signature, SignatureType, SignatureVersion,
        Subpacket, SubpacketData, SymEncryptedProtectedData, SymEncryptedProtectedDataConfig,
        SymKeyEncryptedSessionKey,
    },
    ser::Serialize,
    types::{
        DecryptionKey, EskType, ExpirationDuration, Fingerprint, KeyDetails, KeyVersion, Password, PkeskVersion,
        SecretParams, SigningKey, StringToKey, Tag, Timestamp,
    },
};
use rand::Rng;

use crate::{
    cleartext,
    error::{Fail, Kind, Res, damaged, fail},
    keys::{self, Key, KeyInfo, Keyring, Raw, armor, hash, hex},
    packets,
    policy::{self, Part, SigStatus},
    suite::{self, Suite, cipher_name},
};

/// The most a message may expand to. The browser build keeps everything in memory.
pub const MAX_PLAIN: u64 = if cfg!(target_pointer_width = "32") { 1 << 30 } else { 8 << 30 };
const MAX_DEPTH: usize = 16;

#[derive(serde::Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Safety {
    pub post_quantum: bool,
    pub weak_recipients: Vec<String>,
    pub deprecated_recipients: Vec<String>,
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
    pub deprecated: bool,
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

/// What to do with a message. With neither recipients nor passwords it is only signed.
/// Mirrors `core/.../MessageOptions.java`.
#[derive(serde::Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct MessageOptions {
    /// Fingerprints of the keys to encrypt to.
    pub recipients: Vec<String>,
    /// Each of these opens the message too.
    pub passwords: Vec<String>,
    pub signers: Vec<Signer>,
    /// Leaves out which keys the message is for.
    pub hide_recipients: bool,
    /// Adds random data so that the size does not give away the exact length. Only possible with SEIPD version 2.
    pub hide_size: bool,
    /// Compresses the content, if every recipient accepts that. The size then says something about the content.
    pub compress: bool,
    /// When the signatures stop being valid.
    pub signature_expires: Option<u64>,
    pub armor: bool,
}

#[derive(serde::Deserialize, Clone, Debug)]
pub struct Signer {
    pub fingerprint: String,
    pub passphrase: String,
}

impl Default for MessageOptions {
    fn default() -> Self {
        MessageOptions {
            recipients: vec![],
            passwords: vec![],
            signers: vec![],
            hide_recipients: false,
            hide_size: true,
            compress: false,
            signature_expires: None,
            armor: true,
        }
    }
}

impl MessageOptions {
    pub fn sign(mut self, fingerprint: &str, passphrase: &str) -> Self {
        self.signers.push(Signer { fingerprint: fingerprint.into(), passphrase: passphrase.into() });
        self
    }
}

/// The size to round up to. Only the few leading bits of it depend on the content, so it gives away very little, and it
/// is at most 12 percent larger ("Padme", from the paper on PURBs).
fn rounded(size: u64) -> u64 {
    if size <= 256 {
        return 256;
    }
    let e = size.ilog2();
    let mask = (1u64 << (e - e.ilog2() - 1)) - 1;
    (size + mask) & !mask
}

/// Where a signature came from, as far as that matters for judging it.
enum Context<'a> {
    Separate,
    Password,
    Key(&'a Key),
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
    /// Fingerprint of the key that opened the message; none if a password did, or it was not encrypted.
    opener: Option<String>,
    from_password: bool,
}

impl Keyring {
    // ---- encrypt and sign ----------------------------------------------------------------------------------

    /// Says, before encrypting, whether the result would be post-quantum safe and who prevents it.
    pub fn assess(&self, recipients: &[String], password: bool) -> Res<Safety> {
        let (mut weak, mut old) = (Vec::new(), Vec::new());
        for r in recipients {
            let k = self.info(r)?;
            if !k.post_quantum_encryption {
                weak.push(k.name());
            }
            if k.deprecated_encryption {
                old.push(k.name());
            }
        }
        Ok(Safety {
            post_quantum: !recipients.is_empty() && weak.is_empty() && !password,
            weak_recipients: weak,
            deprecated_recipients: old,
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

    /// The simple form: at most one password and one signer, and everything else as usual.
    pub fn encrypt(
        &self,
        data: Vec<u8>,
        recipients: &[String],
        password: &str,
        signer: Option<&str>,
        signer_pass: &str,
        armor: bool,
    ) -> Res<Vec<u8>> {
        let mut o = MessageOptions { recipients: recipients.to_vec(), armor, ..Default::default() };
        if !password.is_empty() {
            o.passwords.push(password.into());
        }
        self.write(data, &if let Some(s) = signer { o.sign(s, signer_pass) } else { o })
    }

    pub fn write(&self, data: Vec<u8>, o: &MessageOptions) -> Res<Vec<u8>> {
        let secret = !o.recipients.is_empty() || !o.passwords.is_empty();
        if !secret && o.signers.is_empty() {
            return fail(Kind::InvalidInput, "Choose a recipient or enter a password.");
        }
        let bad = |e: pgp::errors::Error| damaged("Could not encrypt", e);
        let mut certs: Vec<&SignedPublicKey> = Vec::new();
        for r in &o.recipients {
            let k = self.get(r)?;
            let info = k.info(false);
            if !info.can_encrypt {
                let why = if info.status == "VALID" { "sign-only".into() } else { info.status.to_lowercase() };
                return fail(Kind::InvalidInput, format!("Cannot encrypt to {}: the key is {why}.", info.name()));
            }
            if !certs.iter().any(|c| c.primary_key.fingerprint() == k.public.primary_key.fingerprint()) {
                certs.push(&k.public);
            }
        }
        let suite = suite::negotiate(&certs);
        // In the old format a reader cannot tell for sure which password entry is theirs.
        if secret && suite.mode.is_none() && o.passwords.len() > 1 {
            return fail(
                Kind::InvalidInput,
                "Only one password is possible here, because a recipient's key does not support the newer message format.",
            );
        }
        let mut rng = rand::rng();

        // The content: one literal data packet with its signatures around it.
        // rPGP never records a file name (signatures do not cover it), so there is none to pass.
        let mut plain = MessageBuilder::from_bytes("", data);
        // Naming the recipients in the signature keeps them from passing it on as if it were meant for others.
        // It would give hidden ones away, and somebody who only has a password is not among them.
        let bind = o.passwords.is_empty() && !o.hide_recipients;
        let only: Vec<_> = certs.iter().filter(|_| bind).map(|c| c.primary_key.fingerprint()).collect();
        for (k, pass) in self.signers(o)? {
            let sub = subpackets(k.signer(), signature_life(o)?, &only).map_err(bad)?;
            plain.sign_with_subpackets(k.signer(), Password::from(pass), hash(), sub);
        }
        if o.compress {
            plain.compression(suite::compression(&certs));
        }
        if !secret {
            return if o.armor {
                plain.to_armored_string(&mut rng, armor()).map(String::into_bytes)
            } else {
                plain.to_vec(&mut rng)
            }
            .map_err(bad);
        }
        let mut inner = plain.to_vec(&mut rng).map_err(bad)?;
        if o.hide_size && suite.mode.is_some() {
            // One octet for the type and five for the length come before the random data (RFC 9580, section 5.14).
            let size = rounded(inner.len() as u64 + 6) as usize - inner.len() - 6;
            inner.extend([0xd5, 0xff]);
            inner.extend((size as u32).to_be_bytes());
            let start = inner.len();
            inner.resize(start + size, 0);
            rng.fill_bytes(&mut inner[start..]);
        }
        let out = seal(inner, &certs, o, suite, &mut rng).map_err(bad)?;
        if !o.armor {
            return Ok(out);
        }
        let mut text = Vec::with_capacity(out.len() / 47 * 65 + 200);
        pgp::armor::write(&Raw(out), pgp::armor::BlockType::Message, &mut text, None, false).map_err(bad)?;
        Ok(text)
    }

    /// The signing keys, each once, checked to open with their passphrases.
    fn signers<'a>(&'a self, o: &'a MessageOptions) -> Res<Vec<(Private<'a>, &'a str)>> {
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();
        for s in &o.signers {
            if !seen.contains(&s.fingerprint.as_str()) {
                seen.push(&s.fingerprint);
                out.push((self.signing_key(&s.fingerprint, &s.passphrase)?, s.passphrase.as_str()));
            }
        }
        Ok(out)
    }

    fn sign_over(&self, data: &[u8], text: bool, o: &MessageOptions) -> Res<Vec<Signature>> {
        if o.signers.is_empty() {
            return fail(Kind::InvalidInput, "Choose the key to sign with.");
        }
        let life = signature_life(o)?;
        let bad = |e| damaged("Could not sign", e);
        let mut rng = rand::rng();
        let mut out = Vec::new();
        for (k, pass) in self.signers(o)? {
            let pw = Password::from(pass);
            let sub = subpackets(k.signer(), life, &[]).map_err(bad)?;
            macro_rules! sign {
                ($k:expr) => {
                    if text {
                        DetachedSignature::sign_text_data_with_subpackets(&mut rng, $k, &pw, hash(), data, sub)
                    } else {
                        DetachedSignature::sign_binary_data_with_subpackets(&mut rng, $k, &pw, hash(), data, sub)
                    }
                };
            }
            let sig = match k {
                Private::Primary(k) => sign!(k),
                Private::Sub(k) => sign!(k),
            };
            out.push(sig.map_err(bad)?.signature);
        }
        Ok(out)
    }

    /// Separate signature for a file, armored or binary.
    pub fn sign_detached(&self, data: &[u8], signer: &str, pass: &str, armor: bool) -> Res<Vec<u8>> {
        self.sign_separately(data, false, &MessageOptions { armor, ..Default::default() }.sign(signer, pass))
    }

    /// Separate signatures for a file. Those over text stay valid if a program changes the line endings.
    /// Only the signers, the expiry date and the armor of the options matter.
    pub fn sign_separately(&self, data: &[u8], text: bool, o: &MessageOptions) -> Res<Vec<u8>> {
        let sigs = self.sign_over(data, text, o)?;
        if o.armor { armored(&sigs) } else { encoded(&sigs) }.map_err(|e| damaged("Could not sign", e))
    }

    /// Signs text that stays readable.
    pub fn sign_cleartext(&self, text: &str, signer: &str, pass: &str) -> Res<String> {
        self.sign_readable(text, &MessageOptions::default().sign(signer, pass))
    }

    pub fn sign_readable(&self, text: &str, o: &MessageOptions) -> Res<String> {
        let norm = cleartext::normalize(text);
        let sigs = self.sign_over(&cleartext::signed_bytes(&norm), true, o)?;
        let old = sigs.iter().any(|s| s.version() != SignatureVersion::V6);
        let block = armored(&sigs).map_err(|e| damaged("Could not sign", e))?;
        Ok(cleartext::format(&norm, old.then_some("SHA512"), &String::from_utf8_lossy(&block)))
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
        let mut w = Walk { out: DecryptResult::default(), opener: None, from_password: false };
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
            let from = match &w.opener {
                Some(f) => Context::Key(self.get(f)?),
                None if w.out.encrypted => Context::Password,
                None => Context::Separate,
            };
            for i in 0..reader.num_signatures().map_err(broken)? {
                let Some(sig) = reader.signature(i).map_err(broken)? else {
                    return Err(broken("a signature is missing"));
                };
                let who = self.find(sig);
                let checked = who.map(|(k, p)| match p {
                    Part::Primary => msg.verify_nested_explicit(i, &k.public.primary_key).map(|_| ()),
                    Part::Sub(n) => msg.verify_nested_explicit(i, &k.public.public_subkeys[n].key).map(|_| ()),
                });
                w.out.signatures.push(self.judge(sig, who, checked, &from));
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
                        w.opener = Some(k.fingerprint());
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
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, aead, .. }) => {
                Suite { cipher: *sym_alg, mode: Some(*aead) }.describe()
            }
            // GnuPG's own packet (type 20) is authenticated too, although RFC 9580 does not define it.
            ProtectedDataConfig::GnupgAead(c) => format!("{} OCB (GnuPG)", cipher_name(c.sym_alg)),
        });
        let used = match &config {
            ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { sym_alg, aead, .. }) => Some((*sym_alg, Some(*aead))),
            _ => session.sym_algorithm().map(|a| (a, None)),
        };
        if let (Some(k), Some((cipher, mode))) = (opener, used)
            && !suite::accepts(&k.public, cipher, mode)
        {
            w.out.warnings.push(format!(
                "The sender used {} in a way your key does not say it accepts.",
                cipher_name(cipher)
            ));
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
                self.judge(s, who, checked, &Context::Separate)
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
        from: &Context,
    ) -> SignatureResult {
        let algorithm = sig.config().map(|c| c.pub_alg);
        let mut r = SignatureResult {
            status: SigStatus::UnknownKey,
            signer_fingerprint: None,
            signer_name: "unknown signer".into(),
            created: sig.created().map(policy::secs),
            algorithm: algorithm.map(policy::algorithm_name),
            post_quantum: algorithm.is_some_and(policy::is_pq_sig),
            deprecated: false,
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
                let d = d.map(String::from);
                if s == SigStatus::ValidUnverified { in_context(sig, from) } else { (s, d) }
            }
        };
        if r.status == SigStatus::ValidUnverified && self.verified.contains(&fpr) {
            r.status = SigStatus::ValidVerified;
        }
        let old = match part {
            Part::Primary => policy::deprecated(&key.public.primary_key),
            Part::Sub(i) => policy::deprecated(&key.public.public_subkeys[i].key),
        };
        if let (Some(old), SigStatus::ValidUnverified | SigStatus::ValidVerified) = (old, r.status) {
            let before = r.detail.map(|d| d + " ").unwrap_or_default();
            r.deprecated = true;
            r.detail = Some(format!("{before}{old} is deprecated: US agencies advise replacing it quickly."));
        }
        r.signer_fingerprint = Some(fpr);
        r
    }
}

/// What an otherwise valid signature is worth where it was found.
fn in_context(sig: &Signature, from: &Context) -> (SigStatus, Option<String>) {
    let end = policy::created(sig).unwrap_or(0) + policy::sig_lifetime(sig);
    let detail = (policy::sig_lifetime(sig) > 0).then(|| format!("It expires on {}.", policy::day(end)));
    let hashed = || sig.config().into_iter().flat_map(|c| c.hashed_subpackets());
    let only: Vec<&Fingerprint> = hashed()
        .filter_map(|s| match &s.data {
            SubpacketData::IntendedRecipientFingerprint(f) => Some(f),
            _ => None,
        })
        .collect();
    // RFC 9580, section 5.2.3.36: such a signature only counts inside a message encrypted to one of these keys.
    match from {
        _ if only.is_empty() => {}
        Context::Password => {
            let d = "It names the people it was made for. You used a password, so that could not be checked.";
            return (SigStatus::ValidUnverified, Some(d.into()));
        }
        Context::Key(k)
            if only.iter().any(|f| {
                **f == k.public.primary_key.fingerprint()
                    || k.public.public_subkeys.iter().any(|s| **f == s.key.fingerprint())
            }) => {}
        _ => return (SigStatus::OtherRecipient, None),
    }
    (SigStatus::ValidUnverified, detail)
}

fn encoded(sigs: &[Signature]) -> pgp::errors::Result<Vec<u8>> {
    let mut out = Vec::new();
    for s in sigs {
        s.to_writer_with_header(&mut out)?;
    }
    Ok(out)
}

fn armored(sigs: &[Signature]) -> pgp::errors::Result<Vec<u8>> {
    let mut out = Vec::new();
    pgp::armor::write(&Raw(encoded(sigs)?), pgp::armor::BlockType::Signature, &mut out, None, false)?;
    Ok(out)
}

/// Seconds from now until the signatures expire.
fn signature_life(o: &MessageOptions) -> Res<Option<ExpirationDuration>> {
    let Some(e) = o.signature_expires else { return Ok(None) };
    let now = policy::now();
    if e <= now {
        return fail(Kind::InvalidInput, "The signature must expire in the future.");
    }
    match u32::try_from(e - now) {
        Ok(s) => Ok(Some(ExpirationDuration::from_secs(NonZero::new(s).expect("later than now")))),
        Err(_) => fail(Kind::InvalidInput, "The expiry date is too far away."),
    }
}

fn subpackets(
    k: &dyn SigningKey,
    life: Option<ExpirationDuration>,
    only: &[Fingerprint],
) -> pgp::errors::Result<SubpacketConfig> {
    let mut hashed = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(k.fingerprint()))?,
    ];
    if let Some(l) = life {
        hashed.push(Subpacket::critical(SubpacketData::SignatureExpirationTime(l))?);
    }
    for f in only {
        let d = SubpacketData::IntendedRecipientFingerprint(f.clone());
        // Section 5.2.3.36 asks for "critical" in version 6 signatures; GnuPG rejects it in version 4 ones.
        hashed.push(if k.version() == KeyVersion::V6 { Subpacket::critical(d) } else { Subpacket::regular(d) }?);
    }
    let mut unhashed = vec![];
    if k.version() != KeyVersion::V6 {
        unhashed.push(Subpacket::regular(SubpacketData::IssuerKeyId(k.legacy_key_id()))?);
    }
    Ok(SubpacketConfig::UserDefined { hashed, unhashed })
}

/// Encrypts finished packets. rPGP's own builder has no place for padding.
fn seal(
    inner: Vec<u8>,
    certs: &[&SignedPublicKey],
    o: &MessageOptions,
    suite: Suite,
    rng: &mut rand::rngs::ThreadRng,
) -> pgp::errors::Result<Vec<u8>> {
    let cipher = suite.cipher;
    let key = cipher.new_session_key(rng);
    let mut out = Vec::with_capacity(inner.len() + inner.len() / 4096 + 4096 * (certs.len() + 1));
    macro_rules! to {
        ($k:expr) => {
            match suite.mode {
                Some(_) => PublicKeyEncryptedSessionKey::from_session_key_v6(rng, &key, $k, o.hide_recipients),
                None => PublicKeyEncryptedSessionKey::from_session_key_v3(rng, &key, cipher, $k, o.hide_recipients),
            }?
            .to_writer_with_header(&mut out)?
        };
    }
    for c in certs {
        for p in policy::encryption_parts(c) {
            match p {
                Part::Primary => to!(&c.primary_key),
                Part::Sub(i) => to!(&c.public_subkeys[i].key),
            }
        }
    }
    for p in &o.passwords {
        let p = Password::from(p.as_str());
        match suite.mode {
            Some(mode) => {
                let s2k = StringToKey::new_argon2(&mut *rng, 3, 4, 16);
                SymKeyEncryptedSessionKey::encrypt_v6(rng, &p, &key, s2k, cipher, mode)
            }
            // Argon2 needs a version 6 session-key packet, which SEIPD v1 messages cannot carry.
            None => {
                let s2k = StringToKey::new_iterated(&mut *rng, HashAlgorithm::Sha256, 0xff);
                SymKeyEncryptedSessionKey::encrypt_v4(&p, &key, s2k, cipher)
            }
        }?
        .to_writer_with_header(&mut out)?;
    }
    out.extend([0xd2, 0xff]);
    let start = out.len() + 4;
    out.extend([0; 4]);
    if let Some(aead) = suite.mode {
        let mut salt = [0; 32];
        rng.fill_bytes(&mut salt);
        let chunk_size = ChunkSize::C64KiB;
        SymEncryptedProtectedDataConfig::V2 { sym_alg: cipher, aead, chunk_size, salt }.to_writer(&mut out)?;
        SymEncryptedProtectedData::encrypt_seipdv2_stream(cipher, aead, chunk_size, key.as_ref(), salt, &inner[..])?
            .read_to_end(&mut out)?;
    } else {
        SymEncryptedProtectedDataConfig::V1.to_writer(&mut out)?;
        cipher.stream_encryptor(rng, key.as_ref(), &inner[..])?.read_to_end(&mut out)?;
    }
    let len = u32::try_from(out.len() - start)?;
    out[start - 4..start].copy_from_slice(&len.to_be_bytes());
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Someone opens a signed message and encrypts its content, signature included, to someone else.
    #[test]
    fn signatures_are_bound_to_their_recipients() {
        let mut r = Keyring::default();
        let [alice, bob, carol] = ["Alice", "Bob", "Carol"].map(|n| r.generate("v4-p384", n, "", None).unwrap().fingerprint);
        let cert = |f: &str| &r.get(f).unwrap().public;
        let mut plain = MessageBuilder::from_bytes("", b"hi".to_vec());
        let signer = r.signing_key(&alice, "").unwrap();
        let only = [cert(&bob).primary_key.fingerprint()];
        plain.sign_with_subpackets(signer.signer(), Password::empty(), hash(), subpackets(signer.signer(), None, &only).unwrap());
        let inner = plain.to_vec(&mut rand::rng()).unwrap();
        for (to, password, want) in [
            (Some(&bob), "", SigStatus::ValidVerified),
            (Some(&carol), "", SigStatus::OtherRecipient),
            (None, "word", SigStatus::ValidVerified),
        ] {
            let certs: Vec<_> = to.iter().map(|f| cert(f)).collect();
            let o = MessageOptions {
                passwords: [password].iter().filter(|p| !p.is_empty()).map(|p| p.to_string()).collect(),
                ..Default::default()
            };
            let m = seal(inner.clone(), &certs, &o, suite::negotiate(&certs), &mut rand::rng()).unwrap();
            let s = &r.decrypt(&m, "", password).unwrap().1.signatures[0];
            assert_eq!(s.status, want);
            assert_eq!(s.detail.is_some(), !password.is_empty());
        }
    }

    #[test]
    fn rounding() {
        for n in (0..200_000).step_by(37).chain([1 << 30, (1 << 40) + 5]) {
            let r = rounded(n);
            assert!(r >= n && (n < 256 || r as f64 <= n as f64 * 1.12) && rounded(r) == r, "{n} {r}");
        }
    }
}
