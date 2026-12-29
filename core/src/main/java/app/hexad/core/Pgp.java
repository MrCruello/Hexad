package app.hexad.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPApi;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPPolicy;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

/** Shared BouncyCastle set-up. Uses the lightweight API, so no JCA provider is registered. */
final class Pgp {
    /** Decompressed output limit. Stops a small hostile file from filling the disk. */
    static final long MAX_DECOMPRESSED = 8L << 30;

    static final OpenPGPPolicy POLICY = new Rules().setMaximumDecompressedDataSize(MAX_DECOMPRESSED);
    static final OpenPGPImplementation IMPL = Rules.implementation();
    static final OpenPGPApi API;

    static {
        // An attacker chooses the Argon2 cost of a message, so cap it: 2^21 KiB (2 GiB) on a computer, which is
        // RFC 9580's own top recommendation, and less where the heap is small, as on phones.
        long heapKiB = Runtime.getRuntime().maxMemory() >> 10;
        int exp = 21;
        while (exp > 16 && (1L << exp) > heapKiB / 2) exp--;
        setDefault("org.bouncycastle.argon2.max_memory_exp", Integer.toString(exp));
        IMPL.setPolicy(POLICY);
        OpenPGPImplementation.setInstance(IMPL);
        API = new BcOpenPGPApi(IMPL, POLICY);
    }

    private Pgp() { }

    private static void setDefault(String name, String value) {
        if (System.getProperty(name) == null) System.setProperty(name, value);
    }

    /**
     * Subkeys to encrypt to. If a key offers any post-quantum subkey, only those are used: adding a classical
     * one would let a quantum attacker open the message anyway (RFC 9980, section 8.1).
     */
    static List<OpenPGPComponentKey> encryptionKeys(OpenPGPCertificate c) {
        List<OpenPGPComponentKey> pq = new ArrayList<>();
        List<OpenPGPComponentKey> classical = new ArrayList<>();
        for (OpenPGPComponentKey k : c.getEncryptionKeys()) {
            if (!POLICY.isAcceptableEncryptionKey(k.getPGPPublicKey())) continue;
            (Algorithms.isPostQuantumKem(k.getAlgorithm()) ? pq : classical).add(k);
        }
        return pq.isEmpty() ? classical : pq;
    }

    /** The one signing key to use: post-quantum first, then the newest. For own keys, one whose secret is here. */
    static OpenPGPComponentKey signingKey(OpenPGPCertificate c) {
        OpenPGPComponentKey best = null;
        for (OpenPGPComponentKey k : c.getSigningKeys()) {
            if (!POLICY.isAcceptableSigningKey(k.getPGPPublicKey())) continue;
            if (c instanceof OpenPGPKey) {
                OpenPGPKey.OpenPGPSecretKey s = ((OpenPGPKey) c).getSecretKey(k);
                if (s == null || s.getPGPSecretKey().isPrivateKeyEmpty()) continue;
            }
            if (best == null) { best = k; continue; }
            boolean pq = Algorithms.isPostQuantumSignature(k.getAlgorithm());
            boolean bestPq = Algorithms.isPostQuantumSignature(best.getAlgorithm());
            if (pq != bestPq ? pq : k.getCreationTime().after(best.getCreationTime())) best = k;
        }
        return best;
    }

    /**
     * Whether {@code key} was revoked as seen at {@code at}. A compromise ("hard") revocation applies to all
     * times; a retirement applies from its own date.
     */
    static boolean isRevoked(OpenPGPComponentKey key, Date at) {
        PGPPublicKey target = key.getPGPPublicKey();
        PGPPublicKey primary = key.getCertificate().getPrimaryKey().getPGPPublicKey();
        int type = key.isPrimaryKey() ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION;
        for (java.util.Iterator<PGPSignature> it = target.getSignaturesOfType(type); it.hasNext(); ) {
            PGPSignature s = it.next();
            if (!s.isHardRevocation() && s.getCreationTime().after(at)) continue;
            try {
                if (!POLICY.isAcceptableSignature(s)) continue;
                s.init(IMPL.pgpContentVerifierBuilderProvider(), primary);
                Rules.checking(s);
                if (key.isPrimaryKey() ? s.verifyCertification(primary) : s.verifyCertification(primary, target)) {
                    return true;
                }
            } catch (PGPException | RuntimeException ignored) {
                // Not made by this key, so it revokes nothing.
            }
        }
        return false;
    }

    static OpenPGPKey.OpenPGPPrivateKey unlock(OpenPGPKey.OpenPGPSecretKey k, char[] passphrase)
        throws HexadException {
        if (k.isLocked() && (passphrase == null || passphrase.length == 0)) {
            throw new HexadException(HexadException.Kind.NEEDS_PASSPHRASE, "This key needs its passphrase.");
        }
        try {
            OpenPGPKey.OpenPGPPrivateKey p = k.isLocked() ? k.unlock(passphrase.clone()) : k.unlock();
            if (p == null || p.getKeyPair() == null) throw new IllegalStateException("no key");
            return p;
        } catch (Exception e) {
            if (tooCostly(e)) throw costly(e);
            throw new HexadException(HexadException.Kind.BAD_PASSPHRASE, "Wrong passphrase for this key.", e);
        }
    }

    /** True if BouncyCastle refused the password hashing cost, which must not be reported as a wrong password. */
    static boolean tooCostly(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t.getMessage() != null && t.getMessage().contains("out of range")) return true;
        }
        return false;
    }

    static HexadException costly(Throwable e) {
        return new HexadException(HexadException.Kind.UNSUPPORTED,
            "The password protection needs more memory than this device allows.", e);
    }

    static HexadException wrap(String what, Throwable e) {
        if (e instanceof HexadException) return (HexadException) e;
        return new HexadException(HexadException.Kind.DAMAGED, what + ": " + reason(e), e);
    }

    static String reason(Throwable e) {
        String m = e.getMessage();
        return m == null || m.isBlank() ? e.getClass().getSimpleName() : m;
    }

    static byte[] readLimited(InputStream in, long max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1 << 16];
        for (int n; (n = in.read(buf)) >= 0; ) {
            if (out.size() + n > max) throw new IOException("the data is too large");
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /** Splits text into its armored blocks; binary data is returned whole. */
    static List<byte[]> armorBlocks(byte[] data) {
        List<byte[]> out = new ArrayList<>();
        if (data.length > 0 && (data[0] & 0x80) != 0) {
            out.add(data);
            return out;
        }
        String s = new String(data, StandardCharsets.ISO_8859_1);
        int at = 0;
        while ((at = s.indexOf("-----BEGIN PGP ", at)) >= 0) {
            int end = s.indexOf("-----END PGP ", at);
            if (end < 0) break;
            int stop = s.indexOf("-----", end + 13);
            stop = stop < 0 ? s.length() : stop + 5;
            out.add((s.substring(at, stop) + "\n").getBytes(StandardCharsets.ISO_8859_1));
            at = stop;
        }
        return out;
    }

    /** Everything stored about a key. Unlike BouncyCastle's encoding of a public key, it keeps private certifications. */
    static byte[] bytes(OpenPGPCertificate c) throws IOException {
        return c instanceof OpenPGPKey ? c.getEncoded() : c.getPGPPublicKeyRing().getEncoded(false);
    }

    static String armor(byte[] data, String comment) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ArmoredOutputStream.Builder b = ArmoredOutputStream.builder().clearHeaders().enableCRC(false);
        if (comment != null) b.addComment(comment);
        try (ArmoredOutputStream a = b.build(out)) {
            a.write(data);
        }
        return new String(out.toByteArray(), StandardCharsets.US_ASCII);
    }

    /** The text of a name, or null if it is not valid UTF-8 and so cannot be written back unchanged. */
    static String utf8(byte[] b) {
        String s = new String(b, StandardCharsets.UTF_8);
        return java.util.Arrays.equals(s.getBytes(StandardCharsets.UTF_8), b) ? s : null;
    }

    /** Names come from strangers. Control and text-direction characters could make one look like another. */
    static String displaySafe(String s) {
        if (s == null) return null;
        StringBuilder sb = new StringBuilder(s.length());
        s.codePoints().forEach(c -> {
            int t = Character.getType(c);
            boolean bad = t == Character.CONTROL || t == Character.FORMAT || t == Character.LINE_SEPARATOR
                || t == Character.PARAGRAPH_SEPARATOR || t == Character.SURROGATE;
            sb.appendCodePoint(bad ? 0xFFFD : c);
        });
        return sb.toString();
    }
}
