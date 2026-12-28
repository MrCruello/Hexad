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
    boolean verified) {

    public enum Status { VALID, EXPIRED, REVOKED, INVALID }

    public record SubkeyInfo(String fingerprint, String algorithm, boolean signs, boolean encrypts,
                             boolean postQuantum, boolean usable) { }

    public String name() { return userIds.isEmpty() ? "Key " + shortId() : userIds.get(0); }

    public String shortId() { return fingerprint.substring(0, Math.min(16, fingerprint.length())); }

    /** Fully post-quantum: both what others encrypt to and what this key signs with. */
    public boolean postQuantum() { return postQuantumEncryption && postQuantumSigning; }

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
