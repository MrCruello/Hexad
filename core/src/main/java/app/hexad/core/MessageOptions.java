package app.hexad.core;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/** What to do with a message. With neither recipients nor passwords it is only signed. */
public final class MessageOptions {
    public record Signer(String fingerprint, char[] passphrase) { }

    /** Fingerprints of the keys to encrypt to. */
    public final List<String> recipients = new ArrayList<>();
    /** Each of these opens the message too. */
    public final List<char[]> passwords = new ArrayList<>();
    public final List<Signer> signers = new ArrayList<>();
    /** Leaves out which keys the message is for. */
    public boolean hideRecipients;
    /** Adds random data so that the size does not give away the exact length. Only possible with SEIPD version 2. */
    public boolean hideSize = true;
    /** Compresses the content, if every recipient accepts that. The size then says something about the content. */
    public boolean compress;
    /** When the signatures stop being valid; null for never. */
    public Date signatureExpires;
    /** Recorded inside the encrypted message; may be null. */
    public String fileName;
    public boolean armor = true;

    public MessageOptions to(String... fingerprints) {
        recipients.addAll(List.of(fingerprints));
        return this;
    }

    public MessageOptions password(char[] p) {
        if (p != null && p.length > 0) passwords.add(p);
        return this;
    }

    public MessageOptions sign(String fingerprint, char[] passphrase) {
        if (fingerprint != null) signers.add(new Signer(fingerprint, passphrase));
        return this;
    }

    /** Seconds from now until the signatures expire; 0 for never. */
    long signatureLife() throws HexadException {
        if (signatureExpires == null) return 0;
        long s = (signatureExpires.getTime() - System.currentTimeMillis()) / 1000;
        if (s <= 0) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The signature must expire in the future.");
        }
        if (s > 0xffffffffL) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The expiry date is too far away.");
        }
        return s;
    }
}
