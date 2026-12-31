package app.hexad.core;

import java.util.Date;
import java.util.List;

/** Read-only summary of a key for display. */
public record KeyInfo(
    String fingerprint,
    int version,
    List<String> userIds,
    String algorithm,
    List<SubkeyInfo> subkeys,
    Date created,
    Date expires,
    Status status,
    boolean secret,
    boolean passphraseProtected,
    boolean canEncrypt,
    boolean canSign,
    boolean postQuantumEncryption,
    boolean postQuantumSigning,
    /** What others encrypt to relies on an algorithm that US agencies advise replacing. */
    boolean deprecatedEncryption,
    /** The same for its signatures or its identity. */
    boolean deprecatedSigning,
    boolean verified) {

    public enum Status { VALID, EXPIRED, REVOKED, INVALID }

    public record SubkeyInfo(String fingerprint, String algorithm, boolean signs, boolean encrypts,
                             boolean postQuantum, boolean usable) { }

    public String name() { return userIds.isEmpty() ? "Key " + shortId() : userIds.get(0); }

    public String shortId() { return fingerprint.substring(0, Math.min(16, fingerprint.length())); }

    /** Fully post-quantum: both what others encrypt to and what this key signs with. */
    public boolean postQuantum() { return postQuantumEncryption && postQuantumSigning; }

    public boolean deprecated() { return deprecatedEncryption || deprecatedSigning; }

    /** One word for lists of recipients. */
    public String encryptionLabel() { return label(postQuantumEncryption, deprecatedEncryption); }

    /** One word for lists of signing keys. */
    public String signingLabel() { return label(postQuantumSigning, deprecatedSigning); }

    private static String label(boolean pq, boolean old) {
        return pq ? old ? "post-quantum, deprecated" : "post-quantum" : old ? "deprecated" : "classical";
    }

    /** What to say beside a key that should be replaced, or null. */
    public String deprecation() {
        return !deprecated() ? null : "This key relies on an algorithm that US agencies advised on 30 December 2026 to replace "
            + "quickly. Structure shows which part. " + (secret
                ? "Create a new key, send it to your contacts and keep this one to open old messages."
                : "Ask the owner for a new key.");
    }

    /** What to say before signing with this key, or null. */
    public String signingWarning() {
        return !deprecatedSigning ? null : "This key signs with a deprecated algorithm. US agencies advised on 30 December "
            + "2026 to replace it quickly. Create a new key of the recommended type.";
    }

    public String prettyFingerprint() { return pretty(fingerprint); }

    public static String pretty(String fpr) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < fpr.length(); i += 4) {
            if (i > 0) sb.append(' ');
            sb.append(fpr, i, Math.min(i + 4, fpr.length()));
        }
        return sb.toString();
    }

    @Override public String toString() { return name() + "  [" + shortId() + "]"; }
}
