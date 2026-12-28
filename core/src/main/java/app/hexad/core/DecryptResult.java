package app.hexad.core;

import java.util.List;

/** What was learned while decrypting and/or verifying. */
public record DecryptResult(boolean encrypted, boolean postQuantumEncryption, String cipher, String decryptedWith,
                            String fileName, List<SignatureResult> signatures) { }
