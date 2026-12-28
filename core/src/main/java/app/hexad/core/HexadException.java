package app.hexad.core;

/** An error whose message is written to be shown to the person using the app. */
public class HexadException extends Exception {
    public enum Kind { BAD_PASSPHRASE, NO_KEY, NEEDS_PASSPHRASE, DAMAGED, UNSUPPORTED, INVALID_INPUT }

    public final Kind kind;

    public HexadException(Kind kind, String message) { super(message); this.kind = kind; }

    public HexadException(Kind kind, String message, Throwable cause) { super(message, cause); this.kind = kind; }
}
