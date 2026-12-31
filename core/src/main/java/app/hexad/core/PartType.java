package app.hexad.core;

import java.util.List;
import java.util.Locale;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;

/** What a part of a key can be made of, strongest first within each purpose. */
public enum PartType {
    MLKEM1024("mlkem1024", "ML-KEM-1024 + X448", false, true),
    MLKEM768("mlkem768", "ML-KEM-768 + X25519", false, true),
    P521_ENCRYPT("p521-encrypt", "NIST P-521", false, false),
    P384_ENCRYPT("p384-encrypt", "NIST P-384", false, false),
    MLDSA87("mldsa87", "ML-DSA-87 + Ed448", true, true),
    MLDSA65("mldsa65", "ML-DSA-65 + Ed25519", true, true),
    SLHDSA256S("slhdsa256s", "SLH-DSA-SHAKE-256s", true, true),
    SLHDSA128S("slhdsa128s", "SLH-DSA-SHAKE-128s", true, true),
    SLHDSA128F("slhdsa128f", "SLH-DSA-SHAKE-128f", true, true),
    P521_SIGN("p521-sign", "NIST P-521", true, false),
    P384_SIGN("p384-sign", "NIST P-384", true, false);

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

    /**
     * ML-KEM-768 is the only post-quantum algorithm allowed in a version 4 key (RFC 9980, section 3.5). The others are
     * only for programs that know nothing newer, so version 6 keys do not get them.
     */
    public boolean allowedIn(int version) {
        return version == 6 ? postQuantum : version == 4 && (this == MLKEM768 || !postQuantum);
    }

    public static PartType fromId(String id) {
        for (PartType p : values()) if (p.id.equalsIgnoreCase(id)) return p;
        if (List.of("x448", "x25519", "ed448", "ed25519").contains(id.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException(gone(id)
                + "Use a post-quantum type, or for version 4 keys p521-sign, p521-encrypt, p384-sign or p384-encrypt.");
        }
        throw new IllegalArgumentException("Unknown subkey type: " + id);
    }

    static String gone(String id) {
        return id + " is deprecated since the statement of US agencies of 30 December 2026 and is no longer created. ";
    }

    PGPKeyPair make(PGPKeyPairGenerator g) throws PGPException {
        switch (this) {
            case MLKEM1024: return g.generateMLKEM1024X448KeyPair();
            case MLKEM768: return g.generateMLKEM768X25519KeyPair();
            case P521_ENCRYPT: return g.generateNistP521ECDHKeyPair();
            case P384_ENCRYPT: return g.generateNistP384ECDHKeyPair();
            case MLDSA87: return g.generateMLDSA87Ed448KeyPair();
            case MLDSA65: return g.generateMLDSA65Ed25519KeyPair();
            case SLHDSA256S: return g.generateSLHDSAShake256sKeyPair();
            case SLHDSA128S: return g.generateSLHDSAShake128sKeyPair();
            case SLHDSA128F: return g.generateSLHDSAShake128fKeyPair();
            case P521_SIGN: return g.generateNistP521ECDSAKeyPair();
            default: return g.generateNistP384ECDSAKeyPair();
        }
    }

    @Override public String toString() { return label; }
}
