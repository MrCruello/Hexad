package app.hexad.core;

import java.util.List;
import java.util.Locale;

/** Key types offered for creation, strongest first. The last three are for compatibility only. */
public enum KeyProfile {
    MAX("max", "Maximum: SLH-DSA-SHAKE-256s, ML-DSA-87 + Ed448 / ML-KEM-1024 + X448",
        "The strongest. Your identity rests on hash functions alone, everyday signing stays fast. Creating it is slow.",
        6, PartType.SLHDSA256S, PartType.MLDSA87, PartType.MLKEM1024),
    MLDSA87("mldsa87", "ML-DSA-87 + Ed448 / ML-KEM-1024 + X448",
        "Recommended. Post-quantum at the highest security level, and fast.",
        6, PartType.MLDSA87, PartType.MLDSA87, PartType.MLKEM1024),
    SLHDSA256S("slhdsa256s", "SLH-DSA-SHAKE-256s / ML-KEM-1024 + X448",
        "Every signature rests on hash functions alone. Highest level, but signing is very slow.",
        6, PartType.SLHDSA256S, PartType.SLHDSA256S, PartType.MLKEM1024),
    MLDSA65("mldsa65", "ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519",
        "Widest post-quantum compatibility: every RFC 9980 program supports it. One security level lower.",
        6, PartType.MLDSA65, PartType.MLDSA65, PartType.MLKEM768),
    SLHDSA128S("slhdsa128s", "SLH-DSA-SHAKE-128s / ML-KEM-768 + X25519",
        "Hash-based signatures at the lowest level, small variant. Signing is slow.",
        6, PartType.SLHDSA128S, PartType.SLHDSA128S, PartType.MLKEM768),
    SLHDSA128F("slhdsa128f", "SLH-DSA-SHAKE-128f / ML-KEM-768 + X25519",
        "Hash-based signatures at the lowest level, fast variant. Signatures are about 17 KB.",
        6, PartType.SLHDSA128F, PartType.SLHDSA128F, PartType.MLKEM768),
    V4_MLKEM768("v4-mlkem768", "Version 4: NIST P-384 / ML-KEM-768 + X25519",
        "Compatibility. Older key format with post-quantum encryption. Its signatures are not quantum-safe.",
        4, PartType.P384_SIGN, PartType.P384_SIGN, PartType.MLKEM768),
    V4_P521("v4-p521", "Version 4: NIST P-521",
        "Compatibility with older programs such as GnuPG. Not safe against quantum computers. NIST deprecates it from 2029.",
        4, PartType.P521_SIGN, PartType.P521_SIGN, PartType.P521_ENCRYPT),
    V4_P384("v4-p384", "Version 4: NIST P-384",
        "Compatibility like P-521, one level lower but supported by more programs. Not safe against quantum computers.",
        4, PartType.P384_SIGN, PartType.P384_SIGN, PartType.P384_ENCRYPT);

    /** What new keys are unless something else is chosen. */
    public static final KeyProfile DEFAULT = MLDSA87;

    public final String id;
    public final String label;
    public final String description;
    public final int version;
    final PartType primary;
    final PartType signing;
    final PartType encryption;
    /** Both encryption and signatures. */
    public final boolean postQuantum;

    KeyProfile(String id, String label, String description, int version, PartType primary, PartType signing,
               PartType encryption) {
        this.id = id;
        this.label = label;
        this.description = description;
        this.version = version;
        this.primary = primary;
        this.signing = signing;
        this.encryption = encryption;
        this.postQuantum = signing.postQuantum && encryption.postQuantum;
    }

    public boolean compatibility() { return description.startsWith("Compatibility"); }

    public static KeyProfile fromId(String id) {
        for (KeyProfile p : values()) {
            if (p.id.equalsIgnoreCase(id)) return p;
        }
        if (List.of("curve448", "curve25519", "v4").contains(id.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException(PartType.gone(id) + "Use mldsa87, or v4-p521 or v4-p384 for older programs.");
        }
        throw new IllegalArgumentException("Unknown key type: " + id);
    }

    @Override public String toString() { return label; }
}
