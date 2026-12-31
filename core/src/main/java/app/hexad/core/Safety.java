package app.hexad.core;

import java.util.List;

/** Whether a message about to be encrypted would resist a future quantum computer. */
public record Safety(boolean postQuantum, List<String> weakRecipients, List<String> deprecatedRecipients,
                     boolean passwordUsed) {
    /** What to say about recipients whose keys should be replaced, or null. */
    public String warning() {
        return deprecatedRecipients.isEmpty() ? null : "Encryption to these keys relies on algorithms that US agencies advised "
            + "on 30 December 2026 to replace quickly: " + String.join(", ", deprecatedRecipients) + ". Ask for new keys.";
    }

    public String describe() {
        if (postQuantum) return "Post-quantum: every recipient key resists quantum attack.";
        if (!weakRecipients.isEmpty()) {
            return "Not post-quantum. These recipients have classical keys: " + String.join(", ", weakRecipients) + ".";
        }
        return "Password encryption. Its strength depends on the password.";
    }
}
