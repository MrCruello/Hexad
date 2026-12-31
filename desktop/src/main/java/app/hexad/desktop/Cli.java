package app.hexad.desktop;

import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

import app.hexad.core.DecryptResult;
import app.hexad.core.Engine;
import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.KeyProfile;
import app.hexad.core.KeyStructure;
import app.hexad.core.Keyring;
import app.hexad.core.MessageInfo;
import app.hexad.core.MessageOptions;
import app.hexad.core.PartType;
import app.hexad.core.SignatureResult;

/** The command line. Exit codes: 0 done, 1 a signature is not valid, 2 the command failed. */
final class Cli {
    static final String HELP = """
        Hexad: OpenPGP v6 with post-quantum keys. Start it without arguments for the window.

          generate TYPE "NAME <EMAIL>"       create a key; --expires DATE. TYPE, strongest first:
                                             max, mldsa87 (recommended), slhdsa256s, mldsa65, slhdsa128s, slhdsa128f;
                                             for old programs: v4-mlkem768, and without protection against
                                             quantum computers: v4-p521, v4-p384
          import FILE                        add keys
          list                               show the keyring
          export KEY                         write the public key
          export-secret KEY                  write the secret key (still protected by its passphrase)
          passphrase KEY                     change the passphrase of a secret key
          inspect-key KEY|FILE               show how a key is built and what messages to it would use
          encrypt FILE --to KEY ...          encrypt; --sign KEY also signs; --password also allows a password
          decrypt FILE                       decrypt and check signatures
          sign FILE --sign KEY               write a separate signature
          clearsign FILE --sign KEY          sign text that stays readable
          verify SIGNATURE FILE              check a separate signature
          verify FILE                        check a readable signed text

        Changing keys:
          add-name KEY NAME                  add a name; --main shows it first
          revoke-name KEY NAME               withdraw a name
          add-subkey KEY PART                add a subkey; --expires DATE, --replaces SUBKEY. PART:
                                             mlkem1024, mlkem768 for encryption;
                                             mldsa87, mldsa65, slhdsa256s, slhdsa128s, slhdsa128f for signing;
                                             version 4 keys only: p521-encrypt, p384-encrypt, p521-sign, p384-sign
          revoke-subkey KEY SUBKEY           withdraw a subkey; --compromised, --reason TEXT
          expiry KEY DATE|never              set when the key expires; --subkey SUBKEY for one part only
          revocation-certificate KEY         write a file that revokes the key when it is imported
          revoke KEY                         revoke the key for good; --compromised, --reason TEXT
          certify KEY --sign OWNKEY          state that the names belong to the key; --name NAME for one of them,
                                             --public to share it, --withdraw to take it back

        KEY is a fingerprint or part of a name, as long as it fits only one key. SUBKEY is its full fingerprint,
        as shown by inspect-key. DATE is YYYY-MM-DD.

          --out FILE               write here instead of to the screen
          --binary                 no text armor
          --hide-recipients        do not say in the message which keys it is for
          --compress               compress the content if all recipients accept that
          --no-padding             do not add random data that hides the exact size
          --signature-expires DATE the signature counts only until then
          --text                   for sign: the signature allows for other line endings
          --home DIR               use another keyring folder
          --password               ask for a message password
          --passphrase-file FILE   read the key passphrase from a file instead of asking
          --new-passphrase-file FILE   the new passphrase, for the passphrase command
          --password-file FILE     read the message password from a file instead of asking
        --to, --sign, --passphrase-file and --password-file can be given more than once. Passphrases belong to the
        signers in order; the last one serves for the rest.
        """;

    private final List<String> pos = new ArrayList<>();
    private final List<String> to = new ArrayList<>();
    private File home = defaultHome();
    private char[] keyPass;
    private char[] newPass;
    private char[] password;
    private boolean askPassword;
    private String signer;
    private final List<String> signers = new ArrayList<>();
    private final List<char[]> keyPasses = new ArrayList<>();
    private final MessageOptions options = new MessageOptions();
    private boolean text;
    private File out;
    private boolean binary;
    private Date expires;
    private String reason = "";
    private String replaces;
    private String subkey;
    private String name;
    private boolean compromised;
    private boolean main;
    private boolean shared;
    private boolean withdraw;

    static File defaultHome() {
        String appData = System.getenv("APPDATA");
        if (System.getProperty("os.name", "").startsWith("Windows") && appData != null) {
            return new File(appData, "Hexad");
        }
        return new File(System.getProperty("user.home"), ".hexad");
    }

    static int run(String[] args) {
        PrintStream err = new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true,
            StandardCharsets.UTF_8);
        try {
            Cli c = new Cli();
            c.parse(args);
            return c.execute(err);
        } catch (HexadException e) {
            err.println(e.kind + ": " + e.getMessage());
        } catch (IOException e) {
            err.println("Could not read or write a file: " + e.getMessage());
        } catch (IllegalArgumentException e) {
            err.println(HELP + "\n" + e.getMessage()); // Last, so that it is still on the screen.
        }
        return 2;
    }

    private void parse(String[] a) throws IOException {
        for (int i = 0; i < a.length; i++) {
            switch (a[i]) {
                case "--home" -> home = new File(value(a, ++i));
                case "--to" -> to.add(value(a, ++i));
                case "--sign" -> signers.add(signer = value(a, ++i));
                case "--hide-recipients" -> options.hideRecipients = true;
                case "--compress" -> options.compress = true;
                case "--no-padding" -> options.hideSize = false;
                case "--signature-expires" -> options.signatureExpires = date(value(a, ++i));
                case "--text" -> text = true;
                case "--out" -> out = new File(value(a, ++i));
                case "--passphrase-file" -> keyPasses.add(keyPass = secretFile(value(a, ++i)));
                case "--new-passphrase-file" -> newPass = secretFile(value(a, ++i));
                case "--password-file" -> options.password(password = secretFile(value(a, ++i)));
                case "--password" -> askPassword = true;
                case "--binary" -> binary = true;
                case "--expires" -> expires = date(value(a, ++i));
                case "--reason" -> reason = value(a, ++i);
                case "--replaces" -> replaces = value(a, ++i);
                case "--subkey" -> subkey = value(a, ++i);
                case "--name" -> name = value(a, ++i);
                case "--compromised" -> compromised = true;
                case "--main" -> main = true;
                case "--public" -> shared = true;
                case "--withdraw" -> withdraw = true;
                default -> {
                    if (a[i].startsWith("--")) throw new IllegalArgumentException("Unknown option: " + a[i]);
                    pos.add(a[i]);
                }
            }
        }
    }

    private static String value(String[] a, int i) {
        if (i >= a.length) throw new IllegalArgumentException("Missing value after " + a[i - 1]);
        return a[i];
    }

    /** The start of that day, in UTC so that it means the same everywhere; null for never. */
    private static Date date(String s) {
        if (s.equals("never")) return null;
        try {
            return Date.from(LocalDate.parse(s).atStartOfDay(ZoneOffset.UTC).toInstant());
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Write the date as YYYY-MM-DD, or never.");
        }
    }

    private static char[] secretFile(String f) throws IOException {
        return Files.readString(Path.of(f)).stripTrailing().toCharArray();
    }

    private String arg(int i, String what) {
        if (i >= pos.size()) throw new IllegalArgumentException("Missing " + what + ".");
        return pos.get(i);
    }

    private static char[] ask(String prompt) {
        Console c = System.console();
        return c == null ? null : c.readPassword("%s: ", prompt);
    }

    private static char[] askNew() throws HexadException {
        char[] p = ask("New passphrase");
        if (p != null && !Arrays.equals(p, ask("Repeat it"))) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The passphrases differ.");
        }
        return p;
    }

    private char[] keyPass() {
        if (keyPass == null) keyPass = ask("Key passphrase");
        return keyPass;
    }

    /** Passphrases that were not given in files are asked for one by one. */
    private void addSigners(Keyring ring, PrintStream err) throws HexadException {
        for (int i = 0; i < signers.size(); i++) {
            KeyInfo k = ring.find(signers.get(i));
            if (k.signingWarning() != null) err.println("Warning: " + k.name() + ". " + k.signingWarning());
            char[] p = keyPasses.isEmpty() ? null : keyPasses.get(Math.min(i, keyPasses.size() - 1));
            if (p == null && k.passphraseProtected()) p = ask("Passphrase of " + k.name());
            options.sign(k.fingerprint(), p);
        }
    }

    /** Asks only if the key is locked. */
    private char[] signerPass(Keyring ring) throws HexadException {
        return signer != null && ring.get(signer).passphraseProtected() ? keyPass() : keyPass;
    }

    /** The key named by the first argument. */
    private String key(Keyring ring) throws HexadException { return ring.find(arg(1, "key")).fingerprint(); }

    private char[] pass(Keyring ring, String key) throws HexadException {
        return ring.get(key).passphraseProtected() ? keyPass() : keyPass;
    }

    private String signer() {
        if (signer == null) throw new IllegalArgumentException("Say who signs with --sign KEY.");
        return signer;
    }

    private void write(byte[] b) throws IOException {
        if (out != null) Files.write(out.toPath(), b);
        else { System.out.write(b); System.out.flush(); }
    }

    private int execute(PrintStream err) throws HexadException, IOException {
        String cmd = arg(0, "command");
        if (cmd.equals("help") || cmd.equals("-h")) {
            System.out.print(HELP);
            return 0;
        }
        Keyring ring = new Keyring(home);
        Engine engine = new Engine(ring);
        if (askPassword && password == null) options.password(password = ask("Message password"));
        if (signer != null) signer = ring.find(signer).fingerprint();
        for (String t : to) options.to(ring.find(t).fingerprint());
        options.armor = !binary;
        switch (cmd) {
            case "generate" -> {
                KeyProfile p = KeyProfile.fromId(arg(1, "key type"));
                String uid = arg(2, "name");
                if (keyPass == null) keyPass = askNew();
                if (keyPass == null || keyPass.length == 0) {
                    err.println("Warning: this secret key has no passphrase. Anyone who gets the file can use it.");
                }
                System.out.println(ring.generate(p, uid, keyPass, expires).fingerprint());
            }
            case "passphrase" -> {
                String f = ring.find(arg(1, "key")).fingerprint();
                char[] old = ring.get(f).passphraseProtected() ? keyPass() : null;
                ring.changePassphrase(f, old, newPass == null ? askNew() : newPass);
            }
            case "inspect-key" -> {
                File f = new File(arg(1, "key or file"));
                List<KeyStructure> found;
                if (f.isFile()) {
                    try (InputStream in = new FileInputStream(f)) { found = ring.inspect(in); }
                } else {
                    found = List.of(ring.inspect(key(ring)));
                }
                StringBuilder b = new StringBuilder();
                for (KeyStructure k : found) b.append(b.length() == 0 ? "" : "\n").append(k.describe());
                write(b.toString().getBytes(StandardCharsets.UTF_8));
            }
            case "add-name" -> {
                String k = key(ring), n = arg(2, "name");
                ring.addName(k, pass(ring, k), n, main);
            }
            case "revoke-name" -> {
                String k = key(ring), n = arg(2, "name");
                ring.revokeName(k, pass(ring, k), n);
            }
            case "add-subkey" -> {
                PartType t = PartType.fromId(arg(2, "subkey type"));
                String k = key(ring);
                ring.addSubkey(k, pass(ring, k), t, expires, replaces);
                List<KeyStructure.Part> parts = ring.inspect(k).parts();
                System.out.println(parts.get(parts.size() - 1).fingerprint());
            }
            case "revoke-subkey" -> {
                String k = key(ring), s = arg(2, "subkey");
                ring.revokeSubkey(k, pass(ring, k), s, compromised, reason);
            }
            case "expiry" -> {
                Date d = date(arg(2, "date"));
                String k = key(ring);
                if (subkey == null) ring.setExpiry(k, pass(ring, k), d);
                else ring.setSubkeyExpiry(k, pass(ring, k), subkey, d);
            }
            case "revocation-certificate" -> {
                String k = key(ring);
                write(ring.revocationCertificate(k, pass(ring, k)).getBytes(StandardCharsets.UTF_8));
            }
            case "revoke" -> {
                String k = key(ring);
                ring.revoke(k, pass(ring, k), compromised, reason);
            }
            case "certify" -> {
                String k = key(ring), s = signer();
                if (withdraw) ring.withdraw(k, s, signerPass(ring));
                else ring.certify(k, name, s, signerPass(ring), shared);
            }
            case "import" -> {
                try (InputStream in = new FileInputStream(arg(1, "file"))) {
                    for (KeyInfo k : ring.importKeys(in)) System.out.println(k.fingerprint());
                }
            }
            case "list" -> {
                for (KeyInfo k : ring.list()) {
                    System.out.println(k.fingerprint() + "  " + (k.secret() ? "secret" : "public") + "  "
                        + k.status().name().toLowerCase(java.util.Locale.ROOT) + "  "
                        + (k.postQuantum() ? "post-quantum" : "classical") + (k.deprecated() ? ", deprecated" : "") + "  " + k.name());
                }
            }
            case "export" -> write(ring.exportPublic(ring.find(arg(1, "key")).fingerprint()).getBytes(StandardCharsets.US_ASCII));
            case "export-secret" ->
                write(ring.exportSecret(ring.find(arg(1, "key")).fingerprint()).getBytes(StandardCharsets.US_ASCII));
            case "encrypt" -> {
                File f = new File(arg(1, "file"));
                options.fileName = f.getName();
                addSigners(ring, err);
                String old = engine.assess(options.recipients, !options.passwords.isEmpty()).warning();
                if (old != null) err.println("Warning: " + old);
                // Written beside the target and renamed at the end, so a failure leaves nothing half done.
                Path part = out == null ? null
                    : Files.createTempFile(out.getAbsoluteFile().getParentFile().toPath(), "hexad", ".part");
                try {
                    try (InputStream in = new FileInputStream(f);
                         OutputStream o = part == null ? output() : new java.io.BufferedOutputStream(Files.newOutputStream(part))) {
                        engine.encrypt(in, o, options);
                    }
                    if (part != null) Files.move(part, out.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } finally {
                    if (part != null) Files.deleteIfExists(part);
                }
            }
            case "decrypt" -> { return decrypt(engine, err); }
            case "sign" -> {
                signer();
                addSigners(ring, err);
                try (InputStream in = new FileInputStream(arg(1, "file"))) {
                    write(engine.signDetached(in, text, options));
                }
            }
            case "clearsign" -> {
                signer();
                addSigners(ring, err);
                write(engine.signCleartext(Files.readString(Path.of(arg(1, "file"))), options).getBytes(StandardCharsets.UTF_8));
            }
            case "verify" -> {
                if (pos.size() > 2) {
                    try (InputStream in = new FileInputStream(pos.get(2))) {
                        return report(engine.verifyDetached(in, Files.readAllBytes(Path.of(pos.get(1)))), err);
                    }
                }
                Engine.CleartextResult r = engine.verifyCleartext(Files.readString(Path.of(arg(1, "file"))));
                write(r.text().getBytes(StandardCharsets.UTF_8));
                return report(r.signatures(), err);
            }
            default -> throw new IllegalArgumentException("Unknown command: " + cmd);
        }
        return 0;
    }

    private OutputStream output() throws IOException {
        return out != null ? Files.newOutputStream(out.toPath()) : new java.io.FilterOutputStream(System.out) {
            @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }
            @Override public void close() throws IOException { flush(); }
        };
    }

    private int decrypt(Engine engine, PrintStream err) throws HexadException, IOException {
        File f = new File(arg(1, "file"));
        MessageInfo info;
        try (InputStream in = new FileInputStream(f)) { info = engine.inspect(in); }
        char[] kp = info.needsKeyPassphrase() ? keyPass() : keyPass;
        if (info.usableKeys().isEmpty() && info.passwordAccepted() && password == null) {
            password = ask("Message password");
        }
        DecryptResult r;
        try (InputStream in = new FileInputStream(f)) {
            if (out != null) {
                r = engine.decryptFile(in, out, kp, password);
            } else {
                // Nothing is shown until the whole message has been authenticated.
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                r = engine.decrypt(in, buf, kp, password);
                System.out.write(buf.toByteArray());
                System.out.flush();
            }
        }
        if (r.encrypted()) {
            err.println("Encryption: " + r.cipher() + (r.postQuantumEncryption() ? ", post-quantum" : ", classical"));
        }
        for (String w : r.warnings()) err.println("Warning: " + w);
        if (r.signatures().isEmpty()) {
            err.println("Not signed.");
            return 0;
        }
        return report(r.signatures(), err);
    }

    private static int report(List<SignatureResult> sigs, PrintStream err) {
        boolean ok = !sigs.isEmpty();
        for (SignatureResult s : sigs) {
            err.println(s.describe());
            ok &= s.status().isValid();
        }
        return ok ? 0 : 1;
    }
}
