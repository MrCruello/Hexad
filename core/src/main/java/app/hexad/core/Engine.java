package app.hexad.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.AEADEncDataPacket;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.SymmetricEncIntegrityPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites;
import org.bouncycastle.bcpg.sig.PreferredAlgorithms;
import org.bouncycastle.openpgp.IntegrityProtectedInputStream;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPOnePassSignature;
import org.bouncycastle.openpgp.PGPOnePassSignatureList;
import org.bouncycastle.openpgp.PGPPBEEncryptedData;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.bouncycastle.openpgp.PGPSessionKey;
import org.bouncycastle.openpgp.PGPSessionKeyEncryptedData;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.api.MessageEncryptionMechanism;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPEncryptionNegotiator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.OpenPGPMessageOutputStream;
import org.bouncycastle.openpgp.api.OpenPGPSignature;
import org.bouncycastle.openpgp.api.SignatureParameters;

/** Encrypt, decrypt, sign and verify. Stateless apart from the keyring it reads. */
public final class Engine {
    private static final int BUF = 1 << 16;
    private static final int MAX_DEPTH = 16;
    private static final long CLOCK_SKEW_MS = 5 * 60_000L;

    /** The most a compressed message may expand to. */
    long maxPlain = Pgp.MAX_DECOMPRESSED;

    private final Keyring ring;

    public Engine(Keyring ring) { this.ring = ring; }

    // ---- encrypt and sign ----------------------------------------------------------------------------------

    /** Says, before encrypting, whether the result would be post-quantum safe and who prevents it. */
    public Safety assess(List<String> recipients, boolean password) throws HexadException {
        List<String> weak = new ArrayList<>();
        for (String r : recipients) {
            KeyInfo k = ring.get(r);
            if (!k.postQuantumEncryption()) weak.add(k.name());
        }
        return new Safety(!recipients.isEmpty() && weak.isEmpty() && !password, weak, password);
    }

    /**
     * Encrypts, and signs if {@code signer} is given. With neither recipients nor password, only signs.
     *
     * @param fileName recorded inside the encrypted message; may be null
     */
    public void encrypt(InputStream in, OutputStream out, List<String> recipients, char[] password,
                        String signer, char[] signerPass, String fileName, boolean armor) throws HexadException {
        boolean usePassword = password != null && password.length > 0;
        if (recipients.isEmpty() && !usePassword && signer == null) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Choose a recipient or enter a password.");
        }
        try {
            OpenPGPMessageGenerator gen = Pgp.API.signAndOrEncryptMessage().setArmored(armor);
            List<OpenPGPCertificate> certs = new ArrayList<>();
            boolean allPq = true;
            for (String r : new LinkedHashSet<>(recipients)) {
                OpenPGPCertificate c = ring.cert(r);
                KeyInfo info = ring.info(c);
                if (!info.canEncrypt()) {
                    throw new HexadException(HexadException.Kind.INVALID_INPUT, "Cannot encrypt to " + info.name()
                        + ": the key is " + (info.status() == KeyInfo.Status.VALID ? "sign-only"
                        : info.status().name().toLowerCase(java.util.Locale.ROOT)) + ".");
                }
                certs.add(c);
                for (OpenPGPComponentKey k : Pgp.encryptionKeys(c)) {
                    gen.addEncryptionCertificate(k);
                    allPq &= Algorithms.isPostQuantumKem(k.getAlgorithm());
                }
            }
            if (usePassword) gen.addEncryptionPassphrase(password.clone());
            MessageEncryptionMechanism how = negotiate(certs, allPq && !certs.isEmpty());
            gen.setPublicKeyBasedEncryptionNegotiator(new OpenPGPEncryptionNegotiator() {
                @Override public MessageEncryptionMechanism negotiateEncryption(OpenPGPMessageGenerator g) { return how; }
            });
            if (signer != null) {
                OpenPGPKey.OpenPGPSecretKey k = signingKey(signer, signerPass);
                gen.addSigningKey(k, Keyring.clonePass(signerPass), sha512());
            }
            if (fileName != null) gen.setFileMetadata(new File(new File(fileName).getName()));
            try (OpenPGPMessageOutputStream pgp = gen.open(out)) {
                copy(in, pgp);
            }
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not encrypt", e);
        }
    }

    /** AEAD (SEIPDv2) when every recipient supports it, otherwise SEIPDv1; AES-256 whenever they accept it. */
    private static MessageEncryptionMechanism negotiate(List<OpenPGPCertificate> certs, boolean allPostQuantum) {
        boolean aead = true;
        boolean aeadAes256 = true;
        boolean aes256 = true;
        for (OpenPGPCertificate c : certs) {
            OpenPGPComponentKey p = c.getPrimaryKey();
            Features f = p.getFeatures();
            aead &= f != null && f.supportsSEIPDv2();
            PreferredAEADCiphersuites suites = p.getAEADCipherSuitePreferences();
            aeadAes256 &= suites != null && Arrays.stream(suites.getAlgorithms()).anyMatch(
                s -> s.getSymmetricAlgorithm() == SymmetricKeyAlgorithmTags.AES_256
                    && s.getAeadAlgorithm() == AEADAlgorithmTags.OCB);
            PreferredAlgorithms sym = p.getSymmetricCipherPreferences();
            aes256 &= sym != null && Arrays.stream(sym.getPreferences())
                .anyMatch(a -> a == SymmetricKeyAlgorithmTags.AES_256);
        }
        // RFC 9980 requires AES-256 support from every implementation of the post-quantum algorithms.
        if (aead) {
            return MessageEncryptionMechanism.aead(aeadAes256 || allPostQuantum
                ? SymmetricKeyAlgorithmTags.AES_256 : SymmetricKeyAlgorithmTags.AES_128, AEADAlgorithmTags.OCB);
        }
        return MessageEncryptionMechanism.integrityProtected(aes256 || allPostQuantum
            ? SymmetricKeyAlgorithmTags.AES_256 : SymmetricKeyAlgorithmTags.AES_128);
    }

    private static SignatureParameters.Callback sha512() {
        return new SignatureParameters.Callback() {
            @Override public SignatureParameters apply(SignatureParameters p) {
                return p.setSignatureHashAlgorithm(HashAlgorithmTags.SHA512);
            }
        };
    }

    private OpenPGPKey.OpenPGPSecretKey signingKey(String fingerprint, char[] pass) throws HexadException {
        OpenPGPKey key = ring.secret(fingerprint);
        KeyInfo info = ring.info(key);
        OpenPGPComponentKey sub = Pgp.signingKey(key);
        if (!info.canSign() || sub == null) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT,
                "Cannot sign with " + info.name() + ": the key is expired, revoked, or has no signing key.");
        }
        OpenPGPKey.OpenPGPSecretKey s = key.getSecretKey(sub);
        Pgp.unlock(s, pass);
        return s;
    }

    /** Separate signature for a file, armored or binary. */
    public byte[] signDetached(InputStream in, String signer, char[] pass, boolean armor) throws HexadException {
        try {
            PGPSignature sig = sign(in, signer, pass, PGPSignature.BINARY_DOCUMENT);
            return armor ? armored(sig).getBytes(StandardCharsets.US_ASCII) : sig.getEncoded();
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not sign", e);
        }
    }

    /** Signs text that stays readable. */
    public String signCleartext(String text, String signer, char[] pass) throws HexadException {
        try {
            String norm = Cleartext.normalize(text);
            PGPSignature sig = sign(new ByteArrayInputStream(Cleartext.signedBytes(norm)), signer, pass,
                PGPSignature.CANONICAL_TEXT_DOCUMENT);
            return Cleartext.format(norm, sig.getVersion() >= 6 ? null : "SHA512", armored(sig));
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not sign", e);
        }
    }

    private PGPSignature sign(InputStream in, String signer, char[] pass, int type)
        throws HexadException, PGPException, IOException {
        OpenPGPKey.OpenPGPSecretKey k = signingKey(signer, pass);
        OpenPGPDetachedSignatureGenerator g = Pgp.API.createDetachedSignature();
        g.addSigningKey(k, Keyring.clonePass(pass), new SignatureParameters.Callback() {
            @Override public SignatureParameters apply(SignatureParameters p) {
                return p.setSignatureType(type).setSignatureHashAlgorithm(HashAlgorithmTags.SHA512);
            }
        });
        List<OpenPGPSignature.OpenPGPDocumentSignature> sigs = g.sign(new BufferedInputStream(in, BUF));
        return sigs.get(0).getSignature();
    }

    private static String armored(PGPSignature sig) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (org.bouncycastle.bcpg.ArmoredOutputStream ao = org.bouncycastle.bcpg.ArmoredOutputStream.builder()
                .clearHeaders().enableCRC(false).build(bo)) {
            sig.encode(ao);
        }
        return bo.toString(StandardCharsets.US_ASCII);
    }

    // ---- inspect -------------------------------------------------------------------------------------------

    /** Looks at the start of a message to decide what is needed to open it. Consumes the stream. */
    public MessageInfo inspect(InputStream in) throws HexadException {
        try {
            BufferedInputStream b = new BufferedInputStream(in, 1 << 16);
            b.mark(1 << 16);
            byte[] head = new byte[8192];
            int got = 0;
            // InputStream.readNBytes does not exist before Android 13.
            for (int n; got < head.length && (n = b.read(head, got, head.length - got)) > 0; ) got += n;
            head = java.util.Arrays.copyOf(head, got);
            b.reset();
            String s = new String(head, StandardCharsets.ISO_8859_1);
            if (s.contains(Cleartext.BEGIN)) return simple(MessageInfo.Type.CLEARTEXT_SIGNED);
            if (s.contains("-----BEGIN PGP PUBLIC KEY") || s.contains("-----BEGIN PGP PRIVATE KEY")) {
                return simple(MessageInfo.Type.KEY);
            }
            PGPObjectFactory f = Pgp.IMPL.pgpObjectFactory(Packets.open(b));
            for (Object o; (o = f.nextObject()) != null; ) {
                if (o instanceof PGPEncryptedDataList) return describe((PGPEncryptedDataList) o);
                if (o instanceof PGPSignatureList && s.contains("-----BEGIN PGP SIGNATURE")) {
                    return simple(MessageInfo.Type.DETACHED_SIGNATURE);
                }
                if (o instanceof PGPSignatureList) {
                    return simple(f.nextObject() == null ? MessageInfo.Type.DETACHED_SIGNATURE
                        : MessageInfo.Type.SIGNED);
                }
                if (o instanceof org.bouncycastle.openpgp.PGPKeyRing) return simple(MessageInfo.Type.KEY);
                return simple(MessageInfo.Type.SIGNED);
            }
        } catch (IOException | RuntimeException e) {
            throw new HexadException(HexadException.Kind.DAMAGED,
                "This is not an OpenPGP message, or it is damaged.", e);
        }
        throw new HexadException(HexadException.Kind.INVALID_INPUT, "No OpenPGP message was found.");
    }

    private static MessageInfo simple(MessageInfo.Type t) { return new MessageInfo(t, List.of(), List.of(), false); }

    private MessageInfo describe(PGPEncryptedDataList list) {
        List<KeyInfo> usable = new ArrayList<>();
        List<String> ids = new ArrayList<>();
        boolean pw = false;
        for (PGPEncryptedData d : list) {
            if (d instanceof PGPPBEEncryptedData) pw = true;
            if (!(d instanceof PGPPublicKeyEncryptedData)) continue;
            KeyIdentifier id = ((PGPPublicKeyEncryptedData) d).getKeyIdentifier();
            ids.add(id.isWildcard() ? "hidden recipient" : id.toString());
            for (Candidate c : candidates(id)) {
                KeyInfo k = ring.info(c.owner);
                if (!usable.contains(k)) usable.add(k);
            }
        }
        return new MessageInfo(MessageInfo.Type.ENCRYPTED, usable, ids, pw);
    }

    // ---- decrypt and verify --------------------------------------------------------------------------------

    private record Candidate(OpenPGPKey owner, OpenPGPKey.OpenPGPSecretKey key) { }

    /** Own secret keys that could open a session key addressed to {@code id}. Expired and revoked ones count. */
    private List<Candidate> candidates(KeyIdentifier id) {
        List<Candidate> out = new ArrayList<>();
        for (OpenPGPCertificate c : ring.all()) {
            if (!(c instanceof OpenPGPKey)) continue;
            for (OpenPGPKey.OpenPGPSecretKey k : ((OpenPGPKey) c).getSecretKeys().values()) {
                if (!k.getPGPPublicKey().isEncryptionKey() || k.getPGPSecretKey().isPrivateKeyEmpty()) continue;
                if (id.isWildcard() || id.matchesExplicit(k.getKeyIdentifier())) {
                    out.add(new Candidate((OpenPGPKey) c, k));
                }
            }
        }
        return out;
    }

    /** Mutable state for one message. */
    private static final class Walk {
        final List<PGPOnePassSignature> ops = new ArrayList<>();
        final List<Signer> opsKeys = new ArrayList<>();
        final List<PGPSignature> prefixed = new ArrayList<>();
        final List<Signer> prefixedKeys = new ArrayList<>();
        final List<PGPSignature> trailing = new ArrayList<>();
        boolean encrypted;
        boolean postQuantum;
        boolean sawLiteral;
        String cipher;
        String decryptedWith;
        String fileName;
        /** Signatures that cannot be checked with the key they name. */
        final Set<Object> unusable = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        final List<String> warnings = new ArrayList<>();
    }

    private record Signer(OpenPGPCertificate cert, OpenPGPComponentKey key) { }

    /**
     * Decrypts and/or verifies. Text is streamed to {@code out} before the end of the message has been
     * authenticated, so callers MUST discard the output if this throws. {@link #decryptFile} does that.
     */
    public DecryptResult decrypt(InputStream in, OutputStream out, char[] keyPass, char[] password)
        throws HexadException {
        Walk w = new Walk();
        try {
            InputStream decoded = Packets.open(new BufferedInputStream(in, BUF));
            walk(Pgp.IMPL.pgpObjectFactory(decoded), out, w, keyPass, password, 0);
            if (!w.sawLiteral) {
                throw new HexadException(HexadException.Kind.INVALID_INPUT, "There is no message in that data.");
            }
            out.flush();
            return new DecryptResult(w.encrypted, w.postQuantum, w.cipher, w.decryptedWith, w.fileName,
                List.copyOf(verify(w)), List.copyOf(w.warnings));
        } catch (HexadException e) {
            throw e;
        } catch (PGPException | IOException | RuntimeException e) {
            throw new HexadException(HexadException.Kind.DAMAGED,
                "The message is damaged or was altered, so nothing was decrypted (" + Pgp.reason(e) + ").", e);
        }
    }

    /** Decrypts to a file that only appears once the whole message has been authenticated. */
    public DecryptResult decryptFile(InputStream in, File target, char[] keyPass, char[] password)
        throws HexadException {
        File tmp = null;
        try {
            tmp = File.createTempFile("hexad", ".part", target.getAbsoluteFile().getParentFile());
            DecryptResult r;
            try (OutputStream out = new java.io.BufferedOutputStream(new java.io.FileOutputStream(tmp), BUF)) {
                r = decrypt(in, out, keyPass, password);
            }
            java.nio.file.Files.move(tmp.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            return r;
        } catch (IOException e) {
            throw Pgp.wrap("Could not write the file", e);
        } finally {
            if (tmp != null) tmp.delete();
        }
    }

    private void walk(PGPObjectFactory f, OutputStream out, Walk w, char[] keyPass, char[] password, int depth)
        throws IOException, PGPException, HexadException {
        if (depth > MAX_DEPTH) throw new PGPException("nested too deeply");
        boolean body = false;
        for (Object o; (o = f.nextObject()) != null; ) {
            if (o instanceof PGPSignatureList) {
                for (PGPSignature s : (PGPSignatureList) o) (body ? w.trailing : w.prefixed).add(s);
                continue;
            }
            // Exactly one body per level: anything extra could be content spliced in by an attacker.
            if (body) throw new PGPException("unexpected data after the message");
            if (o instanceof PGPOnePassSignatureList) {
                for (PGPOnePassSignature s : (PGPOnePassSignatureList) o) w.ops.add(s);
            } else if (o instanceof PGPEncryptedDataList) {
                if (w.encrypted || !w.ops.isEmpty() || !w.prefixed.isEmpty()) {
                    throw new HexadException(HexadException.Kind.UNSUPPORTED,
                        "This message nests encryption in a way Hexad does not support.");
                }
                body = true;
                w.encrypted = true;
                InputStream plain = open((PGPEncryptedDataList) o, w, keyPass, password);
                walk(Pgp.IMPL.pgpObjectFactory(Packets.of(plain)), out, w, keyPass, password, depth + 1);
                drain(plain);
                plain.close();
            } else if (o instanceof PGPCompressedData) {
                body = true;
                InputStream d = ((PGPCompressedData) o).getDataStream(maxPlain);
                walk(Pgp.IMPL.pgpObjectFactory(Packets.of(d)), out, w, keyPass, password, depth + 1);
                drain(d);
            } else if (o instanceof PGPLiteralData) {
                body = true;
                w.sawLiteral = true;
                literal((PGPLiteralData) o, out, w);
            } else {
                throw new HexadException(HexadException.Kind.INVALID_INPUT, "That data is not an encrypted or signed "
                    + "message" + (o instanceof org.bouncycastle.openpgp.PGPKeyRing ? "; it is a key." : "."));
            }
        }
    }

    private void literal(PGPLiteralData lit, OutputStream out, Walk w) throws IOException, PGPException {
        w.fileName = Pgp.displaySafe(lit.getFileName());
        for (PGPOnePassSignature s : w.ops) {
            Signer k = find(List.of(s.getKeyIdentifier()));
            w.opsKeys.add(k);
            if (k != null && !ready(() -> s.init(Pgp.IMPL.pgpContentVerifierBuilderProvider(), k.key.getPGPPublicKey()))) {
                w.unusable.add(s);
            }
        }
        for (PGPSignature s : w.prefixed) {
            Signer k = find(s.getKeyIdentifiers());
            w.prefixedKeys.add(k);
            if (k != null && !ready(() -> s.init(Pgp.IMPL.pgpContentVerifierBuilderProvider(), k.key.getPGPPublicKey()))) {
                w.unusable.add(s);
            }
        }
        InputStream in = lit.getInputStream();
        byte[] buf = new byte[BUF];
        for (int n; (n = in.read(buf)) >= 0; ) {
            out.write(buf, 0, n);
            for (int i = 0; i < w.ops.size(); i++) if (w.opsKeys.get(i) != null && !w.unusable.contains(w.ops.get(i))) w.ops.get(i).update(buf, 0, n);
            for (int i = 0; i < w.prefixed.size(); i++) {
                if (w.prefixedKeys.get(i) != null && !w.unusable.contains(w.prefixed.get(i))) w.prefixed.get(i).update(buf, 0, n);
            }
        }
    }

    private InputStream open(PGPEncryptedDataList list, Walk w, char[] keyPass, char[] password)
        throws PGPException, HexadException, IOException {
        // GnuPG's own OCB packet (type 20) is authenticated too, although RFC 9580 does not define it.
        PGPSessionKeyEncryptedData enc = list.extractSessionKeyEncryptedData();
        boolean gnupgAead = enc.getEncData() instanceof AEADEncDataPacket;
        if (!list.isIntegrityProtected() && !gnupgAead) {
            throw new HexadException(HexadException.Kind.UNSUPPORTED,
                "This message has no protection against tampering, so Hexad will not open it.");
        }
        boolean allPq = true;
        boolean anyPw = false;
        boolean anyKey = false;
        HexadException problem = null;
        PGPSessionKey session = null;
        boolean fromPassword = false;
        OpenPGPKey opener = null;
        for (PGPEncryptedData d : list) {
            if (d instanceof PGPPBEEncryptedData) { allPq = false; anyPw = true; }
            else if (d instanceof PGPPublicKeyEncryptedData) {
                allPq &= Algorithms.isPostQuantumKem(((PGPPublicKeyEncryptedData) d).getAlgorithm());
            }
        }
        for (PGPEncryptedData d : list) {
            if (session != null || !(d instanceof PGPPublicKeyEncryptedData)) continue;
            PGPPublicKeyEncryptedData pk = (PGPPublicKeyEncryptedData) d;
            for (Candidate c : candidates(pk.getKeyIdentifier())) {
                anyKey = true;
                try {
                    OpenPGPKey.OpenPGPPrivateKey priv = Pgp.unlock(c.key, keyPass);
                    session = pk.getSessionKey(Pgp.IMPL.publicKeyDataDecryptorFactory(
                        priv.getKeyPair().getPrivateKey()));
                    if (!complete(session, enc)) {
                        session = null;
                        throw new PGPException("the session key does not suit its cipher");
                    }
                    w.decryptedWith = Keyring.fpr(c.owner);
                    opener = c.owner;
                    break;
                } catch (HexadException e) {
                    problem = e;
                } catch (PGPException | RuntimeException e) {
                    if (problem == null) problem = Pgp.wrap("The message could not be opened with your key", e);
                }
            }
        }
        if (session == null && anyPw && password != null && password.length > 0) {
            for (PGPEncryptedData d : list) {
                if (!(d instanceof PGPPBEEncryptedData)) continue;
                try {
                    session = ((PGPPBEEncryptedData) d).getSessionKey(
                        Pgp.IMPL.pbeDataDecryptorFactory(password.clone()));
                    if (!complete(session, enc)) {
                        session = null;
                        throw new PGPException("the session key does not suit its cipher");
                    }
                    fromPassword = true;
                    break;
                } catch (PGPException | RuntimeException e) {
                    problem = Pgp.tooCostly(e) ? Pgp.costly(e) : new HexadException(
                        HexadException.Kind.BAD_PASSPHRASE, "Wrong password for this message.", e);
                }
            }
        }
        if (session == null) {
            if (problem != null) throw problem;
            if (anyPw) throw new HexadException(HexadException.Kind.NEEDS_PASSPHRASE, "This message needs its password.");
            throw new HexadException(HexadException.Kind.NO_KEY,
                anyKey ? "Your key could not open this message." : "None of your secret keys can open this message.");
        }
        enc = list.extractSessionKeyEncryptedData(fromPassword);
        try {
            InputStream in = enc.getDataStream(Pgp.IMPL.sessionKeyDataDecryptorFactory(session));
            w.cipher = Algorithms.cipher(cipherOf(enc, session)) + (gnupgAead ? " with AEAD (GnuPG OCB)"
                : enc.isAEAD() ? " with AEAD (SEIPD v2)" : " (SEIPD v1)");
            w.postQuantum = allPq;
            if (opener != null && !lists(opener, enc, cipherOf(enc, session))) {
                w.warnings.add("The sender used " + Algorithms.cipher(cipherOf(enc, session))
                    + " in a way your key does not say it accepts.");
            }
            return new IntegrityProtectedInputStream(in, enc);
        } catch (PGPException | RuntimeException e) {
            // With SEIPD v1 a wrong password can yield a random session key that only fails here.
            if (fromPassword) {
                throw new HexadException(HexadException.Kind.BAD_PASSPHRASE, "Wrong password for this message.", e);
            }
            throw e;
        }
    }

    /** SEIPD v2 names its cipher in the packet itself; v1 takes it from the session key. */
    private static int cipherOf(PGPSessionKeyEncryptedData enc, PGPSessionKey session) {
        if (enc.getEncData() instanceof SymmetricEncIntegrityPacket p
            && p.getVersion() == SymmetricEncIntegrityPacket.VERSION_2) {
            return p.getCipherAlgorithm();
        }
        return session.getAlgorithm();
    }

    /** Whether the session key has the length its AES variant needs (RFC 9980, section 4.3.1). */
    private static boolean complete(PGPSessionKey s, PGPSessionKeyEncryptedData enc) {
        int c = cipherOf(enc, s);
        return c < SymmetricKeyAlgorithmTags.AES_128 || c > SymmetricKeyAlgorithmTags.AES_256
            || s.getKey().length == 16 + 8 * (c - SymmetricKeyAlgorithmTags.AES_128);
    }

    /** Whether a key says it accepts the encryption a message uses (RFC 9580, section 12.2; RFC 9980, section 7.1). */
    private static boolean lists(OpenPGPCertificate c, PGPSessionKeyEncryptedData enc, int cipher) {
        OpenPGPComponentKey p = c.getPrimaryKey();
        boolean pq = c.getKeys().stream().anyMatch(k -> Algorithms.isPostQuantum(k.getAlgorithm()));
        boolean implicit = cipher == SymmetricKeyAlgorithmTags.AES_128 || pq && cipher == SymmetricKeyAlgorithmTags.AES_256;
        if (enc.getEncData() instanceof SymmetricEncIntegrityPacket s
            && s.getVersion() == SymmetricEncIntegrityPacket.VERSION_2) {
            if (implicit && s.getAeadAlgorithm() == AEADAlgorithmTags.OCB) return true;
            PreferredAEADCiphersuites suites = p.getAEADCipherSuitePreferences();
            return suites != null && Arrays.stream(suites.getAlgorithms()).anyMatch(
                a -> a.getSymmetricAlgorithm() == cipher && a.getAeadAlgorithm() == s.getAeadAlgorithm());
        }
        PreferredAlgorithms sym = p.getSymmetricCipherPreferences();
        return implicit || sym != null && Arrays.stream(sym.getPreferences()).anyMatch(a -> a == cipher);
    }

    private static void drain(InputStream in) throws IOException {
        byte[] b = new byte[4096];
        while (in.read(b) >= 0) { /* reach the end so the integrity check runs */ }
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] b = new byte[BUF];
        for (int n; (n = in.read(b)) >= 0; ) out.write(b, 0, n);
    }

    // ---- signature checking --------------------------------------------------------------------------------

    /** Checks a separate signature over a file. */
    public List<SignatureResult> verifyDetached(InputStream data, byte[] signature) throws HexadException {
        return verifyOver(data, signature, null);
    }

    public record CleartextResult(String text, List<SignatureResult> signatures) { }

    /** Checks a readable signed text. Only the returned text was covered by the signature. */
    public CleartextResult verifyCleartext(String message) throws HexadException {
        Cleartext c = Cleartext.parse(message);
        return new CleartextResult(c.text, verifyOver(new ByteArrayInputStream(Cleartext.signedBytes(c.text)),
            c.signature.getBytes(StandardCharsets.US_ASCII), PGPSignature.CANONICAL_TEXT_DOCUMENT));
    }

    private List<SignatureResult> verifyOver(InputStream data, byte[] signature, Integer requiredType)
        throws HexadException {
        try {
            List<PGPSignature> sigs = new ArrayList<>();
            PGPObjectFactory f = Pgp.IMPL.pgpObjectFactory(
                Packets.open(new ByteArrayInputStream(signature)));
            for (Object o; (o = f.nextObject()) != null; ) {
                if (o instanceof PGPSignatureList) for (PGPSignature s : (PGPSignatureList) o) sigs.add(s);
                else throw new PGPException("not a signature");
            }
            if (sigs.isEmpty()) throw new PGPException("no signature found");
            List<Signer> keys = new ArrayList<>();
            Set<Integer> unusable = new LinkedHashSet<>();
            for (int i = 0; i < sigs.size(); i++) {
                PGPSignature s = sigs.get(i);
                Signer k = find(s.getKeyIdentifiers());
                keys.add(k);
                if (k != null && !ready(() -> s.init(Pgp.IMPL.pgpContentVerifierBuilderProvider(), k.key.getPGPPublicKey()))) {
                    unusable.add(i);
                }
            }
            byte[] buf = new byte[BUF];
            for (int n; (n = data.read(buf)) >= 0; ) {
                for (int i = 0; i < sigs.size(); i++) if (keys.get(i) != null && !unusable.contains(i)) sigs.get(i).update(buf, 0, n);
            }
            List<SignatureResult> out = new ArrayList<>();
            for (int i = 0; i < sigs.size(); i++) {
                PGPSignature s = sigs.get(i);
                boolean typeOk = !unusable.contains(out.size()) && (requiredType == null || s.getSignatureType() == requiredType);
                out.add(judge(s, keys.get(i), () -> typeOk && s.verify()));
            }
            return out;
        } catch (PGPException | IOException | RuntimeException e) {
            throw new HexadException(HexadException.Kind.DAMAGED, "The signature could not be read ("
                + Pgp.reason(e) + ").", e);
        }
    }

    private interface Setup { void run() throws PGPException; }

    /** False if a signature does not suit its key. Such a signature is invalid but must not stop the others. */
    private static boolean ready(Setup s) {
        try {
            s.run();
            return true;
        } catch (PGPException | RuntimeException e) {
            return false;
        }
    }

    private interface Check { boolean run() throws PGPException; }

    private List<SignatureResult> verify(Walk w) {
        List<SignatureResult> out = new ArrayList<>();
        // One-pass headers nest: the last header matches the first trailing signature.
        Deque<Integer> stack = new ArrayDeque<>();
        for (int i = 0; i < w.ops.size(); i++) stack.push(i);
        for (PGPSignature s : w.trailing) {
            Integer i = stack.poll();
            if (i == null) {
                out.add(judge(s, find(s.getKeyIdentifiers()), () -> false));
                continue;
            }
            PGPOnePassSignature o = w.ops.get(i);
            Signer k = w.opsKeys.get(i);
            out.add(judge(s, k, () -> !w.unusable.contains(o) && o.verify(s)));
        }
        for (int i : stack) {
            out.add(new SignatureResult(SignatureResult.Status.INVALID, null, "unknown signer", null, null, false,
                "The signature is missing."));
        }
        for (int i = 0; i < w.prefixed.size(); i++) {
            PGPSignature s = w.prefixed.get(i);
            out.add(judge(s, w.prefixedKeys.get(i), () -> !w.unusable.contains(s) && s.verify()));
        }
        return out;
    }

    private Signer find(List<KeyIdentifier> ids) {
        for (KeyIdentifier id : ids) {
            if (id.isWildcard()) continue;
            for (OpenPGPCertificate c : ring.all()) {
                for (OpenPGPComponentKey k : c.getKeys()) {
                    if (id.matchesExplicit(k.getKeyIdentifier())) return new Signer(c, k);
                }
            }
        }
        return null;
    }

    private SignatureResult judge(PGPSignature s, Signer signer, Check check) {
        String alg = Algorithms.name(s.getKeyAlgorithm());
        boolean pq = Algorithms.isPostQuantumSignature(s.getKeyAlgorithm());
        Date made = s.getCreationTime();
        if (signer == null) {
            Set<String> ids = new LinkedHashSet<>();
            for (KeyIdentifier id : s.getKeyIdentifiers()) ids.add(id.toString());
            return new SignatureResult(SignatureResult.Status.UNKNOWN_KEY, null,
                ids.isEmpty() ? "unknown signer" : "key " + ids.iterator().next(), made, alg, pq, null);
        }
        String fpr = Keyring.fpr(signer.cert);
        KeyInfo info = ring.info(signer.cert);
        String[] detail = new String[1];
        SignatureResult.Status st;
        try {
            Rules.checking(s);
            st = check.run() ? judgePolicy(s, signer, made, detail) : SignatureResult.Status.INVALID;
        } catch (PGPException | RuntimeException e) {
            st = SignatureResult.Status.INVALID;
            detail[0] = Pgp.reason(e);
        }
        if (st == SignatureResult.Status.VALID_UNVERIFIED && ring.isVerified(fpr)) {
            st = SignatureResult.Status.VALID_VERIFIED;
        }
        return new SignatureResult(st, fpr, info.name(), made, alg, pq, detail[0]);
    }

    /** Rules applied to a signature that is already known to be mathematically correct. */
    private static SignatureResult.Status judgePolicy(PGPSignature s, Signer signer, Date made, String[] detail)
        throws PGPException {
        int keyVersion = signer.key.getVersion();
        boolean pq = Algorithms.isPostQuantumSignature(s.getKeyAlgorithm());
        if (s.getSignatureType() != PGPSignature.BINARY_DOCUMENT
            && s.getSignatureType() != PGPSignature.CANONICAL_TEXT_DOCUMENT) {
            detail[0] = "It is not a signature over a document.";
            return SignatureResult.Status.INVALID;
        }
        if ((keyVersion == 6) != (s.getVersion() == 6) || (pq && s.getVersion() != 6) || !Rules.wellFormed(s)) {
            detail[0] = "The signature version does not match the key.";
            return SignatureResult.Status.INVALID;
        }
        if (made == null || made.getTime() > System.currentTimeMillis() + CLOCK_SKEW_MS) {
            detail[0] = "It is dated in the future.";
            return SignatureResult.Status.INVALID;
        }
        if (made.before(signer.key.getCreationTime())) {
            detail[0] = "It is dated before the key was created.";
            return SignatureResult.Status.INVALID;
        }
        if (!Pgp.POLICY.isAcceptableSignature(s)) {
            return SignatureResult.Status.WEAK;
        }
        if (!Pgp.POLICY.isAcceptableVerificationKey(signer.key.getPGPPublicKey())) return SignatureResult.Status.WEAK;
        if (Pgp.isRevoked(signer.cert.getPrimaryKey(), made) || Pgp.isRevoked(signer.key, made)) {
            return SignatureResult.Status.KEY_REVOKED;
        }
        if (expiredAt(signer, made)) return SignatureResult.Status.KEY_EXPIRED;
        if (!signer.key.isSigningKey(made)) {
            detail[0] = "That key is not allowed to sign documents.";
            return SignatureResult.Status.INVALID;
        }
        long life = s.getHashedSubPackets() == null ? 0 : s.getHashedSubPackets().getSignatureExpirationTime();
        if (life > 0 && made.getTime() + life * 1000 <= System.currentTimeMillis()) {
            return SignatureResult.Status.SIGNATURE_EXPIRED;
        }
        return SignatureResult.Status.VALID_UNVERIFIED;
    }

    private static boolean expiredAt(Signer s, Date at) {
        for (OpenPGPComponentKey k : List.of(s.cert.getPrimaryKey(), s.key)) {
            Date e = k.getKeyExpirationDateAt(new Date());
            if (e != null && !e.after(at)) return true;
        }
        return false;
    }
}
