package app.hexad.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.BCPGObject;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SecretSubkeyPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder;
import org.bouncycastle.util.encoders.Hex;

/**
 * The stored keys. One file per key, plus a list of fingerprints the person has verified.
 * Secret key material is written exactly as OpenPGP protects it: encrypted under the key's passphrase.
 */
public final class Keyring {
    private static final long MAX_IMPORT = 64L << 20;

    private final Path dir;
    private final Map<String, OpenPGPCertificate> keys = new TreeMap<>();
    private final Set<String> verified = new LinkedHashSet<>();
    private final List<String> loadProblems = new ArrayList<>();

    public Keyring(File directory) throws IOException {
        dir = directory.toPath();
        Files.createDirectories(dir);
        restrict(dir, "rwx------");
        load();
    }

    private void load() throws IOException {
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            for (Path p : files.sorted().toArray(Path[]::new)) {
                if (!p.getFileName().toString().endsWith(".pgp")) continue;
                try {
                    OpenPGPCertificate c = Pgp.API.readKeyOrCertificate()
                        .parseCertificateOrKey(Files.readAllBytes(p));
                    keys.put(fpr(c), c);
                } catch (IOException | RuntimeException e) {
                    loadProblems.add(p.getFileName() + ": " + e.getMessage());
                }
            }
        }
        Path v = dir.resolve("verified.txt");
        if (Files.exists(v)) {
            for (String line : Files.readAllLines(v, StandardCharsets.US_ASCII)) {
                if (!line.isBlank()) verified.add(line.trim());
            }
        }
    }

    /** Files that could not be read at start-up. They are left in place, never deleted. */
    public List<String> loadProblems() { return List.copyOf(loadProblems); }

    static String fpr(OpenPGPCertificate c) { return Hex.toHexString(c.getFingerprint()).toUpperCase(Locale.ROOT); }

    static String fpr(PGPPublicKey k) { return Hex.toHexString(k.getFingerprint()).toUpperCase(Locale.ROOT); }

    // ---- reading -------------------------------------------------------------------------------------------

    public synchronized List<KeyInfo> list() {
        List<KeyInfo> out = new ArrayList<>();
        for (OpenPGPCertificate c : keys.values()) out.add(info(c));
        out.sort((a, b) -> a.secret() != b.secret() ? (a.secret() ? -1 : 1)
            : a.name().compareToIgnoreCase(b.name()));
        return out;
    }

    public synchronized KeyInfo get(String fingerprint) throws HexadException { return info(cert(fingerprint)); }

    /** Finds one key by full fingerprint, key ID, or part of a user ID. Ambiguity is an error, never a guess. */
    public synchronized KeyInfo find(String query) throws HexadException {
        String q = query.replace(" ", "").toUpperCase(Locale.ROOT);
        List<KeyInfo> hits = new ArrayList<>();
        for (KeyInfo k : list()) {
            boolean hex = q.length() >= 8 && q.matches("[0-9A-F]+") && k.fingerprint().contains(q);
            boolean uid = k.userIds().stream().anyMatch(
                u -> u.toLowerCase(Locale.ROOT).contains(query.toLowerCase(Locale.ROOT)));
            if (hex || uid) hits.add(k);
        }
        if (hits.isEmpty()) throw new HexadException(HexadException.Kind.NO_KEY, "No key matches \"" + query + "\".");
        if (hits.size() > 1) {
            throw new HexadException(HexadException.Kind.NO_KEY,
                "\"" + query + "\" matches " + hits.size() + " keys. Use the full fingerprint.");
        }
        return hits.get(0);
    }

    synchronized OpenPGPCertificate cert(String fingerprint) throws HexadException {
        OpenPGPCertificate c = keys.get(fingerprint.replace(" ", "").toUpperCase(Locale.ROOT));
        if (c == null) throw new HexadException(HexadException.Kind.NO_KEY, "That key is not in your keyring.");
        return c;
    }

    synchronized OpenPGPKey secret(String fingerprint) throws HexadException {
        OpenPGPCertificate c = cert(fingerprint);
        if (!(c instanceof OpenPGPKey)) {
            throw new HexadException(HexadException.Kind.NO_KEY, "You only have the public part of that key.");
        }
        return (OpenPGPKey) c;
    }

    synchronized Collection<OpenPGPCertificate> all() { return new ArrayList<>(keys.values()); }

    synchronized boolean isVerified(String fpr) { return verified.contains(fpr); }

    synchronized KeyInfo info(OpenPGPCertificate c) {
        return describe(c, verified.contains(fpr(c)));
    }

    static KeyInfo describe(OpenPGPCertificate c, boolean verified) {
        Date now = new Date();
        List<String> uids = new ArrayList<>();
        for (OpenPGPCertificate.OpenPGPUserId u : c.getValidUserIds(now)) uids.add(Pgp.displaySafe(u.getUserId()));
        if (uids.isEmpty()) {
            for (OpenPGPCertificate.OpenPGPUserId u : c.getAllUserIds()) {
                try {
                    if (u.getLatestSelfSignature() != null) uids.add(Pgp.displaySafe(u.getUserId()));
                } catch (RuntimeException ignored) {
                    // A user ID whose binding cannot be evaluated is not shown.
                }
            }
        }
        List<OpenPGPComponentKey> enc = Pgp.encryptionKeys(c);
        OpenPGPComponentKey sign = Pgp.signingKey(c);
        List<KeyInfo.SubkeyInfo> subs = new ArrayList<>();
        for (OpenPGPComponentKey k : c.getSubkeys().values()) {
            boolean s = k.isSigningKey(now);
            boolean e = k.isEncryptionKey(now);
            subs.add(new KeyInfo.SubkeyInfo(fpr(k.getPGPPublicKey()), Algorithms.name(k.getAlgorithm()), s, e,
                Algorithms.isPostQuantum(k.getAlgorithm()), k.isBoundAt(now)));
        }
        Date expires = null;
        try { expires = c.getExpirationTime(); } catch (RuntimeException ignored) { /* none stated */ }
        KeyInfo.Status status;
        if (Pgp.isRevoked(c.getPrimaryKey(), now)) status = KeyInfo.Status.REVOKED;
        else if (expires != null && !expires.after(now)) status = KeyInfo.Status.EXPIRED;
        else if (!c.getPrimaryKey().isBoundAt(now)) status = KeyInfo.Status.INVALID;
        else status = KeyInfo.Status.VALID;
        boolean usable = status == KeyInfo.Status.VALID;
        boolean isSecret = c instanceof OpenPGPKey;
        boolean locked = isSecret && ((OpenPGPKey) c).getSecretKeys().values().stream()
            .allMatch(k -> k.isLocked() || k.getPGPSecretKey().isPrivateKeyEmpty());
        return new KeyInfo(fpr(c), c.getPrimaryKey().getVersion(), List.copyOf(uids),
            Algorithms.name(c.getPrimaryKey().getAlgorithm()), List.copyOf(subs), c.getPrimaryKey().getCreationTime(),
            expires, status, isSecret, locked, usable && !enc.isEmpty(), usable && isSecret && sign != null,
            !enc.isEmpty() && enc.stream().allMatch(k -> Algorithms.isPostQuantumKem(k.getAlgorithm())),
            sign != null && Algorithms.isPostQuantumSignature(sign.getAlgorithm()), verified);
    }

    // ---- changing ------------------------------------------------------------------------------------------

    /** Creates a v6 key. An empty passphrase leaves the secret key unprotected; callers must confirm that. */
    public KeyInfo generate(KeyProfile profile, String userId, char[] passphrase, Date expires)
        throws HexadException {
        if (userId == null || userId.isBlank()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Enter a name or email address for the key.");
        }
        try {
            // Dated two seconds back so that the signature replacing BouncyCastle's own is newer without waiting.
            OpenPGPKeyGenerator g = Pgp.API.generateKey(new Date(System.currentTimeMillis() / 1000 * 1000 - 2000));
            OpenPGPKeyGenerator.WithPrimaryKey k;
            String uid = userId.trim();
            switch (profile) {
                case MLDSA65: k = g.mlDsa65Ed25519MlKem768X25519Key(uid); break;
                case MLDSA87: k = g.mlDsa87Ed448MlKem1024X448Key(uid); break;
                case SLHDSA128S: k = g.slhDsaShake128sMlKem768X25519Key(uid); break;
                case SLHDSA128F: k = g.slhDsaShake128fMlKem768X25519Key(uid); break;
                case SLHDSA256S: k = g.slhDsaShake256sMlKem1024X448Key(uid); break;
                default: k = g.ed25519x25519Key(uid);
            }
            OpenPGPKey key = k.build();
            // Always: BouncyCastle otherwise lets every new key expire after five years.
            key = withExpiry(key, null, expires);
            key = relock(key, null, passphrase);
            put(key);
            setVerified(fpr(key), true);
            return get(fpr(key));
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not create the key", e);
        }
    }

    /** Adds every key found in armored or binary data. Keys already present are merged. */
    public List<KeyInfo> importKeys(InputStream in) throws HexadException {
        byte[] data;
        try {
            data = Pgp.readLimited(in, MAX_IMPORT);
        } catch (IOException e) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Could not read the key data.", e);
        }
        List<KeyInfo> added = new ArrayList<>();
        try {
            for (byte[] block : Pgp.armorBlocks(data)) {
                for (OpenPGPCertificate c : Pgp.API.readKeyOrCertificate()
                        .parseKeysOrCertificates(Packets.open(new ByteArrayInputStream(block)))) {
                    if (c instanceof OpenPGPKey) Rules.checkSecret((OpenPGPKey) c);
                    if (describe(c, false).status() == KeyInfo.Status.INVALID) {
                        throw new HexadException(HexadException.Kind.DAMAGED,
                            "The key " + fpr(c).substring(0, 16) + " has no valid self-signature, so it was not added.");
                    }
                    added.add(put(merge(c)));
                }
            }
        } catch (IOException | PGPException | RuntimeException e) {
            throw new HexadException(HexadException.Kind.DAMAGED, "The key data is damaged or not supported: "
                + Pgp.reason(e), e);
        }
        if (added.isEmpty()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "No OpenPGP key was found in that data.");
        }
        return added;
    }

    private synchronized OpenPGPCertificate merge(OpenPGPCertificate incoming) throws PGPException, IOException {
        OpenPGPCertificate old = keys.get(fpr(incoming));
        if (old == null) return incoming;
        OpenPGPCertificate joined = OpenPGPCertificate.join(publicOf(old), publicOf(incoming));
        // Existing secret material wins, so importing can never swap out a secret key you already hold.
        OpenPGPKey secret = old instanceof OpenPGPKey ? (OpenPGPKey) old
            : incoming instanceof OpenPGPKey ? (OpenPGPKey) incoming : null;
        if (secret == null) return joined;
        PGPPublicKeyRing pub = (PGPPublicKeyRing) joined.getPGPKeyRing();
        return new OpenPGPKey(PGPSecretKeyRing.replacePublicKeys(secret.getPGPSecretKeyRing(), pub), Pgp.IMPL);
    }

    static OpenPGPCertificate publicOf(OpenPGPCertificate c) {
        return new OpenPGPCertificate(c.getPGPPublicKeyRing(), Pgp.IMPL);
    }

    /** Armored public key. */
    public String exportPublic(String fingerprint) throws HexadException {
        try {
            return publicOf(cert(fingerprint)).toAsciiArmoredString();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    /** Armored secret key, still protected by its passphrase. */
    public String exportSecret(String fingerprint) throws HexadException {
        try {
            return secret(fingerprint).toAsciiArmoredString();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    public byte[] exportPublicBinary(String fingerprint) throws HexadException {
        try {
            return publicOf(cert(fingerprint)).getEncoded();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    /** Every key as armored text. Any version of Hexad can restore it with {@link #importKeys}. */
    public String backup() throws HexadException {
        StringBuilder sb = new StringBuilder();
        for (KeyInfo k : list()) {
            sb.append(k.secret() ? exportSecret(k.fingerprint()) : exportPublic(k.fingerprint())).append('\n');
        }
        return sb.toString();
    }

    public synchronized void delete(String fingerprint) throws HexadException {
        String f = fpr(cert(fingerprint));
        try {
            Files.deleteIfExists(dir.resolve(f + ".pgp"));
            keys.remove(f);
            if (verified.remove(f)) saveVerified();
        } catch (IOException e) {
            throw Pgp.wrap("Could not delete the key", e);
        }
    }

    public synchronized void setVerified(String fingerprint, boolean on) throws HexadException {
        String f = fpr(cert(fingerprint));
        if (on ? verified.add(f) : verified.remove(f)) {
            try {
                saveVerified();
            } catch (IOException e) {
                throw Pgp.wrap("Could not save", e);
            }
        }
    }

    /** Changes the passphrase of the primary key and every subkey, re-protecting them with Argon2id and AEAD. */
    public KeyInfo changePassphrase(String fingerprint, char[] oldPass, char[] newPass) throws HexadException {
        OpenPGPKey key = secret(fingerprint);
        checkPassphrase(key, oldPass);
        try {
            return put(relock(key, oldPass, newPass));
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not change the passphrase", e);
        }
    }

    /**
     * Returns a copy with every secret part protected by {@code newPass} using Argon2id and AES-256-OCB, or
     * unprotected if that is empty.
     *
     * <p>The packets are put together here because BouncyCastle 1.87 leaves a SHA-1 checksum inside the AEAD
     * plaintext. RFC 9580, section 5.5.3 has none there, and stricter programs then refuse to open the key.
     */
    private static OpenPGPKey relock(OpenPGPKey key, char[] oldPass, char[] newPass)
        throws PGPException, IOException, HexadException {
        boolean protect = newPass != null && newPass.length > 0;
        PGPSecretKeyRing ring = key.getPGPSecretKeyRing();
        for (OpenPGPKey.OpenPGPSecretKey k : key.getSecretKeys().values()) {
            PGPSecretKey old = k.getPGPSecretKey();
            if (old.isPrivateKeyEmpty()) continue;
            PGPPrivateKey priv = Pgp.unlock(k, oldPass).getKeyPair().getPrivateKey();
            PGPPublicKey pub = old.getPublicKey();
            boolean primary = pub.isMasterKey();
            PGPSecretKey fresh;
            if (protect) {
                PublicKeyPacket pp = pub.getPublicKeyPacket();
                byte[] plain = ((BCPGObject) priv.getPrivateKeyDataPacket()).getEncoded();
                PBESecretKeyEncryptor enc = new BcAEADSecretKeyEncryptorBuilder(AEADAlgorithmTags.OCB,
                    SymmetricKeyAlgorithmTags.AES_256, S2K.Argon2Params.memoryConstrainedParameters())
                    .build(newPass.clone(), pp);
                byte[] locked = enc.encryptKeyData(plain, 0, plain.length);
                java.util.Arrays.fill(plain, (byte) 0);
                SecretKeyPacket sp = primary
                    ? new SecretKeyPacket(pp, enc.getAlgorithm(), enc.getAeadAlgorithm(), SecretKeyPacket.USAGE_AEAD,
                        enc.getS2K(), enc.getCipherIV(), locked)
                    : new SecretSubkeyPacket(pp, enc.getAlgorithm(), enc.getAeadAlgorithm(),
                        SecretKeyPacket.USAGE_AEAD, enc.getS2K(), enc.getCipherIV(), locked);
                fresh = new PGPSecretKey(sp, pub);
            } else {
                fresh = new PGPSecretKey(priv, pub, null, primary, null);
            }
            ring = PGPSecretKeyRing.insertSecretKey(ring, fresh);
        }
        // Reading it back proves that what is about to be stored is well formed.
        return new OpenPGPKey(new PGPSecretKeyRing(ring.getEncoded(), Pgp.IMPL.keyFingerPrintCalculator()), Pgp.IMPL);
    }

    /** Sets or clears ({@code null}) the expiry date. Only v6 keys are supported. */
    public KeyInfo setExpiry(String fingerprint, char[] passphrase, Date expires) throws HexadException {
        OpenPGPKey key = secret(fingerprint);
        checkPassphrase(key, passphrase);
        try {
            return put(withExpiry(key, passphrase, expires));
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not change the expiry date", e);
        }
    }

    private static OpenPGPKey withExpiry(OpenPGPKey key, char[] passphrase, Date expires)
        throws PGPException, HexadException {
        OpenPGPCertificate.OpenPGPPrimaryKey primary = key.getPrimaryKey();
        if (primary.getVersion() != 6) {
            throw new HexadException(HexadException.Kind.UNSUPPORTED, "The expiry date can only be changed on v6 keys.");
        }
        long seconds = expires == null ? 0
            : (expires.getTime() - primary.getCreationTime().getTime()) / 1000;
        if (expires != null && (seconds <= 0 || !expires.after(new Date()))) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The expiry date must be in the future.");
        }
        if (seconds > 0xFFFFFFFFL) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The expiry date is too far away.");
        }
        PGPSignature old = primary.getLatestDirectKeySelfSignature().getSignature();
        // Signature times have one-second resolution; the replacement must sort after the original.
        Date when = new Date(Math.max(System.currentTimeMillis(), old.getCreationTime().getTime() + 1000));
        try {
            // Until that moment passes, the replacement would be ignored as dated in the future.
            for (long left; (left = when.getTime() - System.currentTimeMillis()) >= 0; ) Thread.sleep(left + 1);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Cancelled.");
        }
        return Pgp.API.editKey(key, clonePass(passphrase)).addDirectKeySignature(new SignatureParameters.Callback() {
            @Override public SignatureParameters apply(SignatureParameters p) {
                p.setSignatureCreationTime(when);
                p.setHashedSubpacketsFunction(gen -> {
                    PGPSignatureSubpacketGenerator g = gen;
                    copyPreferences(old, g);
                    g.removePacketsOfType(SignatureSubpacketTags.KEY_EXPIRE_TIME);
                    if (seconds > 0) g.setKeyExpirationTime(true, seconds);
                    return g;
                });
                return p;
            }
        }).done();
    }

    private static void copyPreferences(PGPSignature from, PGPSignatureSubpacketGenerator to) {
        for (org.bouncycastle.bcpg.SignatureSubpacket s : from.getHashedSubPackets().toArray()) {
            switch (s.getType()) {
                case SignatureSubpacketTags.KEY_FLAGS:
                case SignatureSubpacketTags.FEATURES:
                case SignatureSubpacketTags.PREFERRED_SYM_ALGS:
                case SignatureSubpacketTags.PREFERRED_HASH_ALGS:
                case SignatureSubpacketTags.PREFERRED_COMP_ALGS:
                case SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS:
                    to.removePacketsOfType(s.getType());
                    to.addCustomSubpacket(s);
                    break;
                default:
            }
        }
    }

    /** Permanently revokes a key you own. {@code compromised} makes all its past signatures untrusted too. */
    public KeyInfo revoke(String fingerprint, char[] passphrase, boolean compromised, String reason)
        throws HexadException {
        OpenPGPKey key = secret(fingerprint);
        checkPassphrase(key, passphrase);
        byte code = compromised ? RevocationReasonTags.KEY_COMPROMISED : RevocationReasonTags.KEY_RETIRED;
        try {
            return put(Pgp.API.editKey(key, clonePass(passphrase)).revokeKey(new SignatureParameters.Callback() {
                @Override public SignatureParameters apply(SignatureParameters p) {
                    return p.setHashedSubpacketsFunction(g -> {
                        g.setRevocationReason(true, code, reason == null ? "" : reason);
                        return g;
                    });
                }
            }).done());
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not revoke the key", e);
        }
    }

    // ---- helpers -------------------------------------------------------------------------------------------

    static char[] clonePass(char[] p) { return p == null ? null : p.clone(); }

    static void checkPassphrase(OpenPGPKey key, char[] passphrase) throws HexadException {
        OpenPGPKey.OpenPGPSecretKey k = key.getPrimarySecretKey();
        if (k.getPGPSecretKey().isPrivateKeyEmpty()) {
            throw new HexadException(HexadException.Kind.UNSUPPORTED,
                "The primary secret key is not here (it may be on a smart card), so this key cannot be changed.");
        }
        Pgp.unlock(k, passphrase);
    }

    private synchronized KeyInfo put(OpenPGPCertificate c) throws IOException {
        String f = fpr(c);
        writeAtomically(dir.resolve(f + ".pgp"), c.getEncoded());
        keys.put(f, c);
        return info(c);
    }

    private void saveVerified() throws IOException {
        writeAtomically(dir.resolve("verified.txt"),
            (String.join("\n", verified) + "\n").getBytes(StandardCharsets.US_ASCII));
    }

    private void writeAtomically(Path target, byte[] data) throws IOException {
        Path tmp = Files.createTempFile(dir, "w", ".tmp");
        try {
            restrict(tmp, "rw-------");
            try (FileOutputStream out = new FileOutputStream(tmp.toFile())) {
                out.write(data);
                out.getFD().sync();
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void restrict(Path p, String perms) {
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(perms));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows: the user profile's own access rules apply.
        }
    }
}
