package app.hexad.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.BCPGObject;
import org.bouncycastle.bcpg.ECDHPublicBCPGKey;
import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.IssuerFingerprint;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPDefaultPolicy;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentVerifier;
import org.bouncycastle.openpgp.operator.PGPContentVerifierBuilderProvider;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.util.io.TeeOutputStream;

/** What RFC 9580 and RFC 9980 forbid and BouncyCastle would let pass. {@code policy.rs} has the same rules. */
final class Rules extends OpenPGPDefaultPolicy {
    Rules() {
        // RFC 9580, section 12.4. BouncyCastle lets 2000 bits pass.
        for (int a : new int[] {PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.RSA_ENCRYPT,
            PublicKeyAlgorithmTags.RSA_SIGN}) acceptPublicKeyAlgorithmWithMinimalStrength(a, 2048);
    }

    @Override public boolean isAcceptablePublicKey(PGPPublicKey k) {
        return allowedInVersion(k) && super.isAcceptablePublicKey(k);
    }

    @Override public boolean isAcceptableSignature(PGPSignature s) {
        return super.isAcceptableSignature(s) && wellFormed(s) && hashBits(s.getHashAlgorithm()) >= minHash(s.getKeyAlgorithm());
    }

    /** Which algorithms go with which key version (RFC 9580, sections 9.2 and 11.5.1; RFC 9980, section 4.3). */
    private static boolean allowedInVersion(PGPPublicKey k) {
        int a = k.getAlgorithm();
        if (k.getVersion() != 6) {
            return !Algorithms.isPostQuantum(a) || k.getVersion() == 4 && a == PublicKeyAlgorithmTags.MLKEM768_X25519;
        }
        if (a == PublicKeyAlgorithmTags.EDDSA_LEGACY) return false;
        if (!(k.getPublicKeyPacket().getKey() instanceof ECDHPublicBCPGKey)) return true;
        ECDHPublicBCPGKey e = (ECDHPublicBCPGKey) k.getPublicKeyPacket().getKey();
        int bits = curveBits(e.getCurveOID());
        if (bits == 0) return false;
        int hash = bits == 256 ? HashAlgorithmTags.SHA256 : bits == 384 ? HashAlgorithmTags.SHA384 : HashAlgorithmTags.SHA512;
        int wrap = bits == 256 ? SymmetricKeyAlgorithmTags.AES_128
            : bits == 384 ? SymmetricKeyAlgorithmTags.AES_192 : SymmetricKeyAlgorithmTags.AES_256;
        return e.getHashAlgorithm() == hash && e.getSymmetricKeyAlgorithm() == wrap;
    }

    /** The NIST and Brainpool curves; 0 for any other. */
    private static int curveBits(ASN1ObjectIdentifier oid) {
        switch (oid.getId()) {
            case "1.2.840.10045.3.1.7": case "1.3.36.3.3.2.8.1.1.7": return 256;
            case "1.3.132.0.34": case "1.3.36.3.3.2.8.1.1.11": return 384;
            case "1.3.36.3.3.2.8.1.1.13": return 512;
            case "1.3.132.0.35": return 521;
            default: return 0;
        }
    }

    /** The version named with the issuer's fingerprint has to be the signature's own (section 5.2.3.35). */
    static boolean wellFormed(PGPSignature s) {
        if (s.getHashedSubPackets() == null) return true;
        IssuerFingerprint f = s.getHashedSubPackets().getIssuerFingerprint();
        return f == null || f.getKeyVersion() == s.getVersion();
    }

    static int hashBits(int hash) {
        switch (hash) {
            case HashAlgorithmTags.SHA224: return 224;
            case HashAlgorithmTags.SHA256: case HashAlgorithmTags.SHA3_256: return 256;
            case HashAlgorithmTags.SHA384: return 384;
            case HashAlgorithmTags.SHA512: case HashAlgorithmTags.SHA3_512: return 512;
            default: return 160;
        }
    }

    /** RFC 9580, sections 5.2.3.3 to 5.2.3.5; RFC 9980, sections 5.2.1 and 6.1. */
    private static int minHash(int algorithm) {
        switch (algorithm) {
            case PublicKeyAlgorithmTags.Ed448: return 512;
            case PublicKeyAlgorithmTags.Ed25519: case PublicKeyAlgorithmTags.EDDSA_LEGACY: return 256;
            default: return Algorithms.isPostQuantumSignature(algorithm) ? 256 : 0;
        }
    }

    /** Also covers ECDSA, whose hash must be as long as the curve, which only the key can tell (section 5.2.3.2). */
    static BcOpenPGPImplementation implementation() {
        return new BcOpenPGPImplementation() {
            @Override public PGPContentVerifierBuilderProvider pgpContentVerifierBuilderProvider() {
                PGPContentVerifierBuilderProvider p = super.pgpContentVerifierBuilderProvider();
                return (algorithm, hash) -> key -> {
                    if (!Algorithms.name(key.getAlgorithm()).equals(Algorithms.name(algorithm))) {
                        throw new PGPException("the signature names another algorithm than its key");
                    }
                    int need = algorithm != PublicKeyAlgorithmTags.ECDSA ? minHash(algorithm) : Math.min(512,
                        curveBits(((ECPublicBCPGKey) key.getPublicKeyPacket().getKey()).getCurveOID()));
                    if (hashBits(hash) < need) throw new PGPException("the hash is too short for the key");
                    PGPContentVerifier v = p.get(algorithm, hash).build(key);
                    return key.getVersion() == 6 ? new PrefixVerifier(v, pgpDigestCalculatorProvider().get(hash)) : v;
                };
            }
        };
    }

    /** The last few signatures looked at; a binding signature and the back-signature in it alternate. */
    private static final ThreadLocal<Deque<PGPSignature>> CHECKING = ThreadLocal.withInitial(ArrayDeque::new);

    /** Announces the signature that is about to be verified, because the verifier below only sees its last part. */
    static void checking(PGPSignature s) {
        Deque<PGPSignature> d = CHECKING.get();
        d.addFirst(s);
        if (d.size() > 4) d.removeLast();
    }

    @Override public boolean hasAcceptableSignatureHashAlgorithm(PGPSignature s) {
        checking(s);
        return super.hasAcceptableSignatureHashAlgorithm(s);
    }

    /** Version 6 signatures repeat the start of their hash, and a wrong one makes them invalid (section 5.2.3.6). */
    private static final class PrefixVerifier implements PGPContentVerifier {
        private final PGPContentVerifier inner;
        private final PGPDigestCalculator digest;

        PrefixVerifier(PGPContentVerifier inner, PGPDigestCalculator digest) {
            this.inner = inner;
            this.digest = digest;
        }

        @Override public OutputStream getOutputStream() {
            return new TeeOutputStream(inner.getOutputStream(), digest.getOutputStream());
        }

        @Override public int getHashAlgorithm() { return inner.getHashAlgorithm(); }

        @Override public int getKeyAlgorithm() { return inner.getKeyAlgorithm(); }

        @Override public long getKeyID() { return inner.getKeyID(); }

        @Override public boolean verify(byte[] expected) {
            PGPSignature s = named(expected);
            byte[] d = digest.getDigest();
            return s != null && Arrays.equals(s.getDigestPrefix(), Arrays.copyOf(d, 2)) && inner.verify(expected);
        }

        private static PGPSignature named(byte[] value) {
            try {
                for (PGPSignature s : CHECKING.get()) if (Arrays.equals(s.getSignature(), value)) return s;
            } catch (PGPException e) {
                // Then it cannot be verified either.
            }
            return null;
        }
    }

    static boolean strongS2k(S2K s) { return s.getType() == S2K.ARGON_2 || hashBits(s.getHashAlgorithm()) > 160; }

    /** Section 3.7.2.1 on how secret parts may be locked, and section 5.5.3 on their exact length. */
    static void checkSecret(OpenPGPKey key) throws HexadException {
        for (OpenPGPKey.OpenPGPSecretKey k : key.getSecretKeys().values()) {
            PGPSecretKey s = k.getPGPSecretKey();
            if (s.isPrivateKeyEmpty()) continue;
            int usage = s.getS2KUsage();
            boolean v6 = s.getPublicKey().getVersion() == 6;
            boolean ok = !v6 || usage == SecretKeyPacket.USAGE_NONE || usage == SecretKeyPacket.USAGE_AEAD
                || usage == SecretKeyPacket.USAGE_SHA1;
            ok &= usage == SecretKeyPacket.USAGE_NONE || usage == SecretKeyPacket.USAGE_AEAD || s.getS2K() == null
                || s.getS2K().getType() != S2K.ARGON_2;
            // Section 9.5: no SHA-1 or older hash between passphrase and key.
            ok &= !v6 || s.getS2K() == null || strongS2k(s.getS2K());
            if (ok && v6 && usage == SecretKeyPacket.USAGE_NONE) {
                try {
                    BCPGObject inner = (BCPGObject) Pgp.unlock(k, null).getKeyPair().getPrivateKey().getPrivateKeyDataPacket();
                    SecretKeyPacket raw = (SecretKeyPacket) new BCPGInputStream(new ByteArrayInputStream(s.getEncoded())).readPacket();
                    ok = inner.getEncoded().length == raw.getSecretKeyData().length;
                } catch (IOException e) {
                    ok = false;
                }
            }
            if (!ok) {
                throw new HexadException(HexadException.Kind.DAMAGED,
                    "The secret part of this key is stored in a way the OpenPGP standard forbids, so it was not added.");
            }
        }
    }
}
