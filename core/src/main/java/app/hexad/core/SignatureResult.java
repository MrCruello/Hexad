package app.hexad.core;

import java.util.Date;

/** Outcome of checking one signature. Only the two VALID states mean the content is authentic. */
public record SignatureResult(Status status, String signerFingerprint, String signerName, Date created,
                              String algorithm, boolean postQuantum, boolean deprecated, String detail) {
    public enum Status {
        VALID_VERIFIED("Valid signature from a verified key"),
        VALID_UNVERIFIED("Valid signature, but you have not verified this key's fingerprint"),
        UNKNOWN_KEY("Signed by a key you do not have; cannot be checked"),
        KEY_EXPIRED("The signing key had expired when this was signed"),
        KEY_REVOKED("The signing key has been revoked"),
        SIGNATURE_EXPIRED("The signature has expired"),
        OTHER_RECIPIENT("Genuine, but made for other recipients. Someone may have passed it on to you"),
        WEAK("The signature uses an algorithm that is no longer considered safe"),
        INVALID("INVALID signature. The content may have been altered");

        public final String message;

        Status(String message) { this.message = message; }

        public boolean isValid() { return this == VALID_VERIFIED || this == VALID_UNVERIFIED; }
    }

    public String describe() {
        StringBuilder sb = new StringBuilder(status.message).append(": ").append(signerName);
        if (algorithm != null) sb.append(" (").append(algorithm).append(')');
        if (detail != null) sb.append(". ").append(detail);
        return sb.toString();
    }
}
