package app.hexad.core;

import java.util.List;

/** What can be told about a message without decrypting it. */
public record MessageInfo(Type type, List<KeyInfo> usableKeys, List<String> recipients, boolean passwordAccepted) {
    public enum Type { ENCRYPTED, SIGNED, CLEARTEXT_SIGNED, DETACHED_SIGNATURE, KEY }

    public boolean needsKeyPassphrase() {
        return usableKeys.stream().anyMatch(KeyInfo::passphraseProtected);
    }
}
