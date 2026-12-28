package app.hexad.core;

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;

final class Algorithms implements PublicKeyAlgorithmTags {
    private Algorithms() { }

    static boolean isPostQuantumKem(int a) { return a == MLKEM768_X25519 || a == MLKEM1024_X448; }

    static boolean isPostQuantumSignature(int a) { return a >= MLDSA65_Ed25519 && a <= SLHDSA_SHAKE_256s; }

    static boolean isPostQuantum(int a) { return isPostQuantumKem(a) || isPostQuantumSignature(a); }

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
}
