package app.hexad.core;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/** The cleartext signature framework (RFC 9580, section 7). */
final class Cleartext {
    static final String BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----";
    private static final String SIG = "-----BEGIN PGP SIGNATURE-----";
    private static final String END = "-----END PGP SIGNATURE-----";

    /** Anything else after "Hash:" could pass for signed text (RFC 9580, section 6.2.2.3). */
    private static final Pattern HASH = Pattern.compile("Hash: *[A-Za-z0-9-]+( *, *[A-Za-z0-9-]+)*");

    final String text;
    final String signature;

    private Cleartext(String text, String signature) { this.text = text; this.signature = signature; }

    /** Uses \n line ends and drops trailing blanks, which the signature does not cover. */
    static String normalize(String text) {
        String[] lines = text.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        for (int i = 0; i < lines.length; i++) lines[i] = trimEnd(lines[i]);
        return String.join("\n", lines);
    }

    static byte[] signedBytes(String normalized) {
        return normalized.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
    }

    static String format(String normalized, String hash, String armoredSignature) {
        StringBuilder sb = new StringBuilder(BEGIN).append('\n');
        if (hash != null) sb.append("Hash: ").append(hash).append('\n');
        sb.append('\n');
        for (String l : normalized.split("\n", -1)) {
            sb.append(l.startsWith("-") || l.startsWith("From ") ? "- " : "").append(l).append('\n');
        }
        return sb.append(armoredSignature.trim()).append('\n').toString();
    }

    static Cleartext parse(String message) throws HexadException {
        String[] lines = message.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        int i = 0;
        while (i < lines.length && !trimEnd(lines[i]).equals(BEGIN)) i++;
        if (i == lines.length) throw bad("no signed text was found");
        // Only Hash headers are allowed. Showing anything else as signed would be a spoofing route.
        for (i++; i < lines.length && !trimEnd(lines[i]).isEmpty(); i++) {
            if (!HASH.matcher(trimEnd(lines[i])).matches()) throw bad("unexpected header in the signed text");
        }
        i++;
        StringBuilder text = new StringBuilder();
        boolean first = true;
        for (; i < lines.length && !trimEnd(lines[i]).equals(SIG); i++) {
            String l = lines[i];
            if (l.startsWith("- ")) l = l.substring(2);
            else if (l.startsWith("-")) throw bad("unescaped dash in the signed text");
            if (!first) text.append('\n');
            text.append(trimEnd(l));
            first = false;
        }
        StringBuilder sig = new StringBuilder();
        boolean ended = false;
        for (; i < lines.length && !ended; i++) {
            sig.append(lines[i]).append('\n');
            ended = trimEnd(lines[i]).equals(END);
        }
        if (!ended) throw bad("the signature is cut off");
        return new Cleartext(text.toString(), sig.toString());
    }

    private static String trimEnd(String s) {
        int e = s.length();
        while (e > 0 && (s.charAt(e - 1) == ' ' || s.charAt(e - 1) == '\t')) e--;
        return s.substring(0, e);
    }

    private static HexadException bad(String why) {
        return new HexadException(HexadException.Kind.DAMAGED, "The signed text could not be read: " + why + ".");
    }
}
