package app.hexad.core;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;

/** What a part of a key can be made of, strongest first within each purpose. */
public enum PartType {
    MLKEM1024("mlkem1024", "ML-KEM-1024 + X448", false, true),
    MLKEM768("mlkem768", "ML-KEM-768 + X25519", false, true),
    X448("x448", "X448", false, false),
    X25519("x25519", "X25519", false, false),
    MLDSA87("mldsa87", "ML-DSA-87 + Ed448", true, true),
    MLDSA65("mldsa65", "ML-DSA-65 + Ed25519", true, true),
    SLHDSA256S("slhdsa256s", "SLH-DSA-SHAKE-256s", true, true),
    SLHDSA128S("slhdsa128s", "SLH-DSA-SHAKE-128s", true, true),
    SLHDSA128F("slhdsa128f", "SLH-DSA-SHAKE-128f", true, true),
    ED448("ed448", "Ed448", true, false),
    ED25519("ed25519", "Ed25519", true, false);

    public final String id;
    public final String label;
    public final boolean signs;
    public final boolean postQuantum;

    PartType(String id, String label, boolean signs, boolean postQuantum) {
        this.id = id;
        this.label = label;
        this.signs = signs;
        this.postQuantum = postQuantum;
    }

    /** ML-KEM-768 is the only post-quantum algorithm allowed in a version 4 key (RFC 9980, section 3.5). */
    public boolean allowedIn(int version) {
        return version == 6 || version == 4 && (this == MLKEM768 || this == X25519 || this == ED25519);
    }

    public static PartType fromId(String id) {
        for (PartType p : values()) if (p.id.equalsIgnoreCase(id)) return p;
        throw new IllegalArgumentException("Unknown subkey type: " + id);
    }

    PGPKeyPair make(PGPKeyPairGenerator g, int version) throws PGPException {
        switch (this) {
            case MLKEM1024: return g.generateMLKEM1024X448KeyPair();
            case MLKEM768: return g.generateMLKEM768X25519KeyPair();
            case X448: return g.generateX448KeyPair();
            // The older forms, because programs that need a version 4 key know only those.
            case X25519: return version == 4 ? g.generateLegacyX25519KeyPair() : g.generateX25519KeyPair();
            case MLDSA87: return g.generateMLDSA87Ed448KeyPair();
            case MLDSA65: return g.generateMLDSA65Ed25519KeyPair();
            case SLHDSA256S: return g.generateSLHDSAShake256sKeyPair();
            case SLHDSA128S: return g.generateSLHDSAShake128sKeyPair();
            case SLHDSA128F: return g.generateSLHDSAShake128fKeyPair();
            case ED448: return g.generateEd448KeyPair();
            default: return version == 4 ? g.generateLegacyEd25519KeyPair() : g.generateEd25519KeyPair();
        }
    }

    @Override public String toString() { return label; }
}
