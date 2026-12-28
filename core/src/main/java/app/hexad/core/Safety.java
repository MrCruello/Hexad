package app.hexad.core;

import java.util.List;

/** Whether a message about to be encrypted would resist a future quantum computer. */
public record Safety(boolean postQuantum, List<String> weakRecipients, boolean passwordUsed) {
    public String describe() {
        if (postQuantum) return "Post-quantum: every recipient key resists quantum attack.";
        if (!weakRecipients.isEmpty()) {
            return "Not post-quantum. These recipients have classical keys: " + String.join(", ", weakRecipients) + ".";
        }
        return "Password encryption. Its strength depends on the password.";
    }
}
