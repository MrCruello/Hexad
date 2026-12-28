package app.hexad.core;

/** Key suites offered for generation. All produce OpenPGP v6 keys. */
public enum KeyProfile {
    MLDSA65("mldsa65", "ML-DSA-65 + Ed25519 / ML-KEM-768 + X25519",
        "Recommended. Post-quantum, and the suite every RFC 9980 program must support.", true),
    MLDSA87("mldsa87", "ML-DSA-87 + Ed448 / ML-KEM-1024 + X448",
        "Higher security level. Larger keys and signatures.", true),
    SLHDSA128S("slhdsa128s", "SLH-DSA-SHAKE-128s / ML-KEM-768 + X25519",
        "Hash-based signatures, small variant. Signing is slow.", true),
    SLHDSA128F("slhdsa128f", "SLH-DSA-SHAKE-128f / ML-KEM-768 + X25519",
        "Hash-based signatures, fast variant. Signatures are about 17 KB.", true),
    SLHDSA256S("slhdsa256s", "SLH-DSA-SHAKE-256s / ML-KEM-1024 + X448",
        "Hash-based signatures at the highest level. Signing is very slow.", true),
    CURVE25519("curve25519", "Ed25519 / X25519",
        "Classical v6 key. Small and fast, but not safe against quantum computers.", false);

    public final String id;
    public final String label;
    public final String description;
    public final boolean postQuantum;

    KeyProfile(String id, String label, String description, boolean postQuantum) {
        this.id = id;
        this.label = label;
        this.description = description;
        this.postQuantum = postQuantum;
    }

    public static KeyProfile fromId(String id) {
        for (KeyProfile p : values()) {
            if (p.id.equalsIgnoreCase(id)) return p;
        }
        throw new IllegalArgumentException("Unknown key type: " + id);
    }

    @Override public String toString() { return label; }
}
