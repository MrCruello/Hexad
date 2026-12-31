package app.hexad.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.bcpg.AEADEncDataPacket;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SymmetricEncIntegrityPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.IntendedRecipientFingerprint;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.openpgp.IntegrityProtectedInputStream;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPCompressedDataGenerator;
import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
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
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.OpenPGPMessageOutputStream;
import org.bouncycastle.openpgp.api.OpenPGPSignature;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.operator.PBEKeyEncryptionMethodGenerator;
import org.bouncycastle.openpgp.operator.PGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.PublicKeyKeyEncryptionMethodGenerator;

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
        List<String> old = new ArrayList<>();
        for (String r : recipients) {
            KeyInfo k = ring.get(r);
            if (!k.postQuantumEncryption()) weak.add(k.name());
            if (k.deprecatedEncryption()) old.add(k.name());
        }
        return new Safety(!recipients.isEmpty() && weak.isEmpty() && !password, weak, old, password);
    }

    /** The simple form: at most one password and one signer, and everything else as usual. */
    public void encrypt(InputStream in, OutputStream out, List<String> recipients, char[] password,
                        String signer, char[] signerPass, String fileName, boolean armor) throws HexadException {
        MessageOptions o = new MessageOptions().password(password).sign(signer, signerPass);
        o.recipients.addAll(recipients);
        o.fileName = fileName;
        o.armor = armor;
        encrypt(in, out, o);
    }

    public void encrypt(InputStream in, OutputStream out, MessageOptions o) throws HexadException {
        boolean secret = !o.recipients.isEmpty() || !o.passwords.isEmpty();
        if (!secret && o.signers.isEmpty()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Choose a recipient or enter a password.");
        }
        try {
            List<OpenPGPCertificate> certs = new ArrayList<>();
            for (String r : new LinkedHashSet<>(o.recipients)) {
                OpenPGPCertificate c = ring.cert(r);
                KeyInfo info = ring.info(c);
                if (!info.canEncrypt()) {
                    throw new HexadException(HexadException.Kind.INVALID_INPUT, "Cannot encrypt to " + info.name()
                        + ": the key is " + (info.status() == KeyInfo.Status.VALID ? "sign-only"
                        : info.status().name().toLowerCase(java.util.Locale.ROOT)) + ".");
                }
                certs.add(c);
            }
            // The content: one literal data packet with its signatures around it.
            OpenPGPMessageGenerator gen = Pgp.API.signAndOrEncryptMessage().setArmored(false);
            // Naming the recipients in the signature keeps them from passing it on as if it were meant for others.
            // It would give hidden ones away, and somebody who only has a password is not among them.
            boolean bind = !certs.isEmpty() && o.passwords.isEmpty() && !o.hideRecipients;
            addSigners(o.signers, o.signatureLife(), bind ? certs : List.of(), 0, gen::addSigningKey);
            int zip = o.compress ? Suite.compression(certs) : CompressionAlgorithmTags.UNCOMPRESSED;
            if (o.fileName != null) gen.setFileMetadata(new File(new File(o.fileName).getName()));

            OutputStream target = o.armor ? armor(out) : out;
            if (!secret) {
                write(gen, in, target, zip);
            } else {
                Suite suite = Suite.negotiate(certs);
                // In the old format a reader cannot tell for sure which password entry is theirs.
                if (!suite.aead() && o.passwords.size() > 1) {
                    throw new HexadException(HexadException.Kind.INVALID_INPUT, "Only one password is possible here, because "
                        + "a recipient's key does not support the newer message format.");
                }
                try (OutputStream enc = encryptor(certs, o, suite).open(target, new byte[BUF])) {
                    Padding padded = new Padding(enc);
                    // Closing the inner stream only ends its packets.
                    write(gen, in, new FilterOutputStream(padded) {
                        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }
                        @Override public void close() { }
                    }, zip);
                    if (suite.aead() && o.hideSize) padded.finish();
                }
            }
            if (o.armor) target.close();
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not encrypt", e);
        }
    }

    /** Signatures go inside the compressed data. BouncyCastle would put them around it, which fewer programs can read. */
    private static void write(OpenPGPMessageGenerator gen, InputStream in, OutputStream out, int zip)
        throws PGPException, IOException {
        if (zip == CompressionAlgorithmTags.UNCOMPRESSED) {
            try (OpenPGPMessageOutputStream pgp = gen.open(out)) { copy(in, pgp); }
        } else {
            try (OutputStream z = new PGPCompressedDataGenerator(zip).open(out, new byte[BUF])) {
                write(gen, in, z, CompressionAlgorithmTags.UNCOMPRESSED);
            }
        }
    }

    private static PGPEncryptedDataGenerator encryptor(List<OpenPGPCertificate> certs, MessageOptions o, Suite suite)
        throws PGPException {
        PGPDataEncryptorBuilder b = Pgp.IMPL.pgpDataEncryptorBuilder(suite.cipher());
        if (suite.aead()) {
            b.setWithAEAD(suite.mode(), 6);
            b.setUseV6AEAD();
        } else {
            b.setWithIntegrityPacket(true);
        }
        PGPEncryptedDataGenerator g = new PGPEncryptedDataGenerator(b);
        g.setForceSessionKey(true);
        for (OpenPGPCertificate c : certs) {
            for (OpenPGPComponentKey k : Pgp.encryptionKeys(c)) {
                PublicKeyKeyEncryptionMethodGenerator m = Pgp.IMPL.publicKeyKeyEncryptionMethodGenerator(k.getPGPPublicKey());
                m.setUseWildcardRecipient(o.hideRecipients);
                g.addMethod(m);
            }
        }
        for (char[] p : o.passwords) {
            // Argon2 needs a version 6 session-key packet, which SEIPD v1 messages cannot carry.
            PBEKeyEncryptionMethodGenerator m = suite.aead()
                ? Pgp.IMPL.pbeKeyEncryptionMethodGenerator(p.clone(), S2K.Argon2Params.memoryConstrainedParameters())
                : Pgp.IMPL.pbeKeyEncryptionMethodGenerator(p.clone());
            m.setSecureRandom(CryptoServicesRegistrar.getSecureRandom());
            g.addMethod(m);
        }
        return g;
    }

    private interface Adder {
        void add(OpenPGPKey.OpenPGPSecretKey key, char[] pass, SignatureParameters.Callback how)
            throws PGPException;
    }

    /** {@code type} is a signature type, or 0 to leave the usual one. */
    private void addSigners(List<MessageOptions.Signer> signers, long life, List<OpenPGPCertificate> only, int type, Adder to)
        throws HexadException, PGPException {
        Set<String> seen = new HashSet<>();
        for (MessageOptions.Signer s : signers) {
            if (!seen.add(s.fingerprint())) continue;
            OpenPGPKey.OpenPGPSecretKey key = signingKey(s.fingerprint(), s.passphrase());
            // Section 5.2.3.36 asks for "critical" in version 6 signatures; GnuPG rejects it in version 4 ones.
            boolean critical = key.getPGPPublicKey().getVersion() == 6;
            to.add(key, Keyring.clonePass(s.passphrase()), new SignatureParameters.Callback() {
                @Override public SignatureParameters apply(SignatureParameters p) {
                    if (type != 0) p.setSignatureType(type);
                    return p.setSignatureHashAlgorithm(HashAlgorithmTags.SHA512).setHashedSubpacketsFunction(h -> {
                        if (life > 0) h.setSignatureExpirationTime(true, life);
                        for (OpenPGPCertificate c : only) {
                            h.addIntendedRecipientFingerprint(critical, c.getPrimaryKey().getPGPPublicKey());
                        }
                        return h;
                    });
                }
            });
        }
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
        MessageOptions o = new MessageOptions().sign(signer, pass);
        o.armor = armor;
        return signDetached(in, false, o);
    }

    /**
     * Separate signatures for a file. Those over text stay valid if a program changes the line endings.
     * Only the signers, the expiry date and the armor of the options matter.
     */
    public byte[] signDetached(InputStream in, boolean text, MessageOptions o) throws HexadException {
        try {
            byte[] sigs = encoded(sign(in, o, text ? PGPSignature.CANONICAL_TEXT_DOCUMENT : PGPSignature.BINARY_DOCUMENT));
            return o.armor ? armored(sigs).getBytes(StandardCharsets.US_ASCII) : sigs;
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not sign", e);
        }
    }

    /** Signs text that stays readable. */
    public String signCleartext(String text, String signer, char[] pass) throws HexadException {
        return signCleartext(text, new MessageOptions().sign(signer, pass));
    }

    public String signCleartext(String text, MessageOptions o) throws HexadException {
        try {
            String norm = Cleartext.normalize(text);
            List<PGPSignature> sigs = sign(new ByteArrayInputStream(Cleartext.signedBytes(norm)), o,
                PGPSignature.CANONICAL_TEXT_DOCUMENT);
            boolean old = sigs.stream().anyMatch(s -> s.getVersion() < 6);
            return Cleartext.format(norm, old ? "SHA512" : null, armored(encoded(sigs)));
        } catch (PGPException | IOException | RuntimeException e) {
            throw Pgp.wrap("Could not sign", e);
        }
    }

    private List<PGPSignature> sign(InputStream in, MessageOptions o, int type)
        throws HexadException, PGPException, IOException {
        if (o.signers.isEmpty()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Choose the key to sign with.");
        }
        OpenPGPDetachedSignatureGenerator g = Pgp.API.createDetachedSignature();
        addSigners(o.signers, o.signatureLife(), List.of(), type, g::addSigningKey);
        List<PGPSignature> out = new ArrayList<>();
        for (OpenPGPSignature.OpenPGPDocumentSignature s : g.sign(new BufferedInputStream(in, BUF))) out.add(s.getSignature());
        return out;
    }

    private static byte[] encoded(List<PGPSignature> sigs) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        for (PGPSignature s : sigs) s.encode(bo);
        return bo.toByteArray();
    }

    private static ArmoredOutputStream armor(OutputStream out) {
        return ArmoredOutputStream.builder().clearHeaders().enableCRC(false).build(out);
    }

    private static String armored(byte[] data) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ArmoredOutputStream ao = armor(bo)) { ao.write(data); }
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
            for (Candidate c : candidates((PGPPublicKeyEncryptedData) d)) {
                KeyInfo k = ring.info(c.owner);
                if (!usable.contains(k)) usable.add(k);
            }
        }
        return new MessageInfo(MessageInfo.Type.ENCRYPTED, usable, ids, pw);
    }

    // ---- decrypt and verify --------------------------------------------------------------------------------

    private record Candidate(OpenPGPKey owner, OpenPGPKey.OpenPGPSecretKey key) { }

    /** Own secret keys that could open a session key. Expired and revoked ones count. */
    private List<Candidate> candidates(PGPPublicKeyEncryptedData d) {
        KeyIdentifier id = d.getKeyIdentifier();
        List<Candidate> out = new ArrayList<>();
        for (OpenPGPCertificate c : ring.all()) {
            if (!(c instanceof OpenPGPKey)) continue;
            for (OpenPGPKey.OpenPGPSecretKey k : ((OpenPGPKey) c).getSecretKeys().values()) {
                if (!k.getPGPPublicKey().isEncryptionKey() || k.getPGPSecretKey().isPrivateKeyEmpty()) continue;
                if (id.isWildcard() ? k.getPGPPublicKey().getAlgorithm() == d.getAlgorithm()
                    : id.matchesExplicit(k.getKeyIdentifier())) {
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
        /** Whose key opened the message; null if a password did, or it was not encrypted. */
        OpenPGPKey opener;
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
            for (Candidate c : candidates(pk)) {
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
                    w.opener = c.owner;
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
            int mode = modeOf(enc);
            w.cipher = Algorithms.cipher(cipherOf(enc, session)) + (gnupgAead ? " OCB (GnuPG)"
                : mode != 0 ? " " + Algorithms.mode(mode) + " (SEIPD v2)" : " (SEIPD v1)");
            w.postQuantum = allPq;
            if (opener != null && !Suite.accepts(opener, cipherOf(enc, session), mode)) {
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

    /** Key lengths by cipher number. A wrong password mostly gives a number that is not in here. */
    private static final int[] KEY_SIZE = {0, 16, 24, 16, 16, 0, 0, 16, 24, 32, 32, 16, 24, 32};

    /** Whether the session key has the length its cipher needs (RFC 9980, section 4.3.1). */
    private static boolean complete(PGPSessionKey s, PGPSessionKeyEncryptedData enc) {
        int c = cipherOf(enc, s);
        return c > 0 && c < KEY_SIZE.length && s.getKey().length == KEY_SIZE[c];
    }

    /** The AEAD mode of SEIPD version 2, or 0. */
    private static int modeOf(PGPSessionKeyEncryptedData enc) {
        return enc.getEncData() instanceof SymmetricEncIntegrityPacket s
            && s.getVersion() == SymmetricEncIntegrityPacket.VERSION_2 ? s.getAeadAlgorithm() : 0;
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
                out.add(judge(s, keys.get(i), null, () -> typeOk && s.verify()));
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
                out.add(judge(s, find(s.getKeyIdentifiers()), w, () -> false));
                continue;
            }
            PGPOnePassSignature o = w.ops.get(i);
            Signer k = w.opsKeys.get(i);
            out.add(judge(s, k, w, () -> !w.unusable.contains(o) && o.verify(s)));
        }
        for (int i : stack) {
            out.add(new SignatureResult(SignatureResult.Status.INVALID, null, "unknown signer", null, null, false, false,
                "The signature is missing."));
        }
        for (int i = 0; i < w.prefixed.size(); i++) {
            PGPSignature s = w.prefixed.get(i);
            out.add(judge(s, w.prefixedKeys.get(i), w, () -> !w.unusable.contains(s) && s.verify()));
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

    /** {@code w} is the message the signature came in, or null if it is a separate one. */
    private SignatureResult judge(PGPSignature s, Signer signer, Walk w, Check check) {
        String alg = Algorithms.name(s.getKeyAlgorithm());
        boolean pq = Algorithms.isPostQuantumSignature(s.getKeyAlgorithm());
        Date made = s.getCreationTime();
        if (signer == null) {
            Set<String> ids = new LinkedHashSet<>();
            for (KeyIdentifier id : s.getKeyIdentifiers()) ids.add(id.toString());
            return new SignatureResult(SignatureResult.Status.UNKNOWN_KEY, null,
                ids.isEmpty() ? "unknown signer" : "key " + ids.iterator().next(), made, alg, pq, false, null);
        }
        String fpr = Keyring.fpr(signer.cert);
        KeyInfo info = ring.info(signer.cert);
        String[] detail = new String[1];
        SignatureResult.Status st;
        try {
            Rules.checking(s);
            st = check.run() ? judgePolicy(s, signer, made, w, detail) : SignatureResult.Status.INVALID;
        } catch (PGPException | RuntimeException e) {
            st = SignatureResult.Status.INVALID;
            detail[0] = Pgp.reason(e);
        }
        if (st == SignatureResult.Status.VALID_UNVERIFIED && ring.isVerified(fpr)) {
            st = SignatureResult.Status.VALID_VERIFIED;
        }
        String old = st.isValid() ? Algorithms.deprecated(signer.key.getPGPPublicKey()) : null;
        if (old != null) {
            detail[0] = (detail[0] == null ? "" : detail[0] + " ") + old
                + " is deprecated: US agencies advise replacing it quickly.";
        }
        return new SignatureResult(st, fpr, info.name(), made, alg, pq, old != null, detail[0]);
    }

    /** Rules applied to a signature that is already known to be mathematically correct. */
    private static SignatureResult.Status judgePolicy(PGPSignature s, Signer signer, Date made, Walk w,
                                                      String[] detail)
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
        if (life > 0) detail[0] = "It expires on " + new Date(made.getTime() + life * 1000).toInstant().toString().substring(0, 10) + ".";
        IntendedRecipientFingerprint[] only = s.getHashedSubPackets() == null ? new IntendedRecipientFingerprint[0]
            : s.getHashedSubPackets().getIntendedRecipientFingerprints();
        // RFC 9580, section 5.2.3.36: such a signature only counts inside a message encrypted to one of these keys.
        if (only.length > 0) {
            if (w != null && w.encrypted && w.opener == null) {
                detail[0] = "It names the people it was made for. You used a password, so that could not be checked.";
            } else if (w == null || w.opener == null || Arrays.stream(only).noneMatch(r -> w.opener.getKeys().stream()
                .anyMatch(k -> Arrays.equals(k.getPGPPublicKey().getFingerprint(), r.getFingerprint())))) {
                return SignatureResult.Status.OTHER_RECIPIENT;
            }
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
