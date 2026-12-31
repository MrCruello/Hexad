package app.hexad.core;

import java.util.Collection;
import java.util.List;

import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPPublicKey;

final class Algorithms implements PublicKeyAlgorithmTags {
    private Algorithms() { }

    static boolean isPostQuantumKem(int a) { return a == MLKEM768_X25519 || a == MLKEM1024_X448; }

    static boolean isPostQuantumSignature(int a) { return a >= MLDSA65_Ed25519 && a <= SLHDSA_SHAKE_256s; }

    static boolean isPostQuantum(int a) { return isPostQuantumKem(a) || isPostQuantumSignature(a); }

    /**
     * The name of what US agencies advised on 30 December 2026 to move away from, or null if {@code k} does not rely on
     * it: DSA and prime-field curves other than P-384 and P-521. A curve combined with a post-quantum algorithm does not
     * count, because the other half still protects. {@code policy.rs} has the same rule.
     */
    static String deprecated(PGPPublicKey k) {
        switch (k.getAlgorithm()) {
            case DSA: case ELGAMAL_ENCRYPT: case ELGAMAL_GENERAL:
            case X25519: case X448: case Ed25519: case Ed448: return name(k.getAlgorithm());
            case EDDSA_LEGACY: case ECDH: case ECDSA: break;
            default: return null;
        }
        if (!(k.getPublicKeyPacket().getKey() instanceof ECPublicBCPGKey)) return name(k.getAlgorithm());
        String c = curve(((ECPublicBCPGKey) k.getPublicKeyPacket().getKey()).getCurveOID().getId());
        return c.equals("NIST P-384") || c.equals("NIST P-521") ? null : c;
    }

    /** {@code names} is not empty. */
    static String deprecation(Collection<String> names, boolean own) {
        List<String> l = List.copyOf(names);
        String all = l.size() == 1 ? l.get(0) : String.join(", ", l.subList(0, l.size() - 1)) + " and " + l.get(l.size() - 1);
        return "Deprecated: this key relies on " + all + ". US agencies advised on 30 December 2026 to replace such algorithms "
            + "quickly. " + (own ? "Create a new key, send it to your contacts and keep this one to open old messages."
                : "Ask the owner for a new key.");
    }

    static String name(int a) {
        switch (a) {
            case RSA_GENERAL: case RSA_ENCRYPT: case RSA_SIGN: return "RSA";
            case ELGAMAL_ENCRYPT: case ELGAMAL_GENERAL: return "ElGamal";
            case DSA: return "DSA";
            case ECDH: return "ECDH";
            case ECDSA: return "ECDSA";
            case EDDSA_LEGACY: return "EdDSA (legacy)";
            case X25519: return "X25519";
            case X448: return "X448";
            case Ed25519: return "Ed25519";
            case Ed448: return "Ed448";
            case MLDSA65_Ed25519: return "ML-DSA-65+Ed25519";
            case MLDSA87_Ed448: return "ML-DSA-87+Ed448";
            case SLHDSA_SHAKE_128s: return "SLH-DSA-SHAKE-128s";
            case SLHDSA_SHAKE_128f: return "SLH-DSA-SHAKE-128f";
            case SLHDSA_SHAKE_256s: return "SLH-DSA-SHAKE-256s";
            case MLKEM768_X25519: return "ML-KEM-768+X25519";
            case MLKEM1024_X448: return "ML-KEM-1024+X448";
            default: return "Algorithm " + a;
        }
    }

    static String cipher(int a) {
        switch (a) {
            case SymmetricKeyAlgorithmTags.AES_128: return "AES-128";
            case SymmetricKeyAlgorithmTags.AES_192: return "AES-192";
            case SymmetricKeyAlgorithmTags.AES_256: return "AES-256";
            case SymmetricKeyAlgorithmTags.CAMELLIA_128: return "Camellia-128";
            case SymmetricKeyAlgorithmTags.CAMELLIA_192: return "Camellia-192";
            case SymmetricKeyAlgorithmTags.CAMELLIA_256: return "Camellia-256";
            case SymmetricKeyAlgorithmTags.TWOFISH: return "Twofish";
            default: return "cipher " + a;
        }
    }

    static String mode(int a) { return a == 1 ? "EAX" : a == 2 ? "OCB" : a == 3 ? "GCM" : "mode " + a; }

    static String hash(int a) {
        switch (a) {
            case 1: return "MD5";
            case 2: return "SHA-1";
            case 3: return "RIPEMD-160";
            case 8: return "SHA-256";
            case 9: return "SHA-384";
            case 10: return "SHA-512";
            case 11: return "SHA-224";
            case 12: return "SHA3-256";
            case 14: return "SHA3-512";
            default: return "hash " + a;
        }
    }

    static String curve(String oid) {
        switch (oid) {
            case "1.2.840.10045.3.1.7": return "NIST P-256";
            case "1.3.132.0.34": return "NIST P-384";
            case "1.3.132.0.35": return "NIST P-521";
            case "1.3.36.3.3.2.8.1.1.7": return "Brainpool P256r1";
            case "1.3.36.3.3.2.8.1.1.11": return "Brainpool P384r1";
            case "1.3.36.3.3.2.8.1.1.13": return "Brainpool P512r1";
            case "1.3.6.1.4.1.3029.1.5.1": return "Curve25519";
            case "1.3.6.1.4.1.11591.15.1": return "Ed25519";
            case "1.3.132.0.10": return "secp256k1";
            default: return "curve " + oid;
        }
    }
}
