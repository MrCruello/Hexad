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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import app.hexad.core.DecryptResult;
import app.hexad.core.Engine;
import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.KeyProfile;
import app.hexad.core.Keyring;
import app.hexad.core.MessageInfo;
import app.hexad.core.SignatureResult;

/** The command line. Exit codes: 0 done, 1 a signature is not valid, 2 the command failed. */
final class Cli {
    static final String HELP = """
        Hexad: OpenPGP v6 with post-quantum keys. Start it without arguments for the window.

          generate PROFILE "NAME <EMAIL>"    PROFILE: mldsa65, mldsa87, slhdsa128s, slhdsa128f, slhdsa256s, curve25519
          import FILE                        add keys
          list                               show the keyring
          export FINGERPRINT                 write the public key
          export-secret FINGERPRINT          write the secret key (still protected by its passphrase)
          passphrase FINGERPRINT             change the passphrase of a secret key
          encrypt FILE --to FINGERPRINT ...  encrypt; --sign FINGERPRINT also signs; --password also allows a password
          decrypt FILE                       decrypt and check signatures
          sign FILE --sign FINGERPRINT       write a separate signature
          clearsign FILE --sign FINGERPRINT  sign text that stays readable
          verify SIGNATURE FILE              check a separate signature
          verify FILE                        check a readable signed text

          --out FILE               write here instead of to the screen
          --binary                 no text armor
          --home DIR               use another keyring folder
          --password               ask for a message password
          --passphrase-file FILE   read the key passphrase from a file instead of asking
          --new-passphrase-file FILE   the new passphrase, for the passphrase command
          --password-file FILE     read the message password from a file instead of asking
        """;

    private final List<String> pos = new ArrayList<>();
    private final List<String> to = new ArrayList<>();
    private File home = defaultHome();
    private char[] keyPass;
    private char[] newPass;
    private char[] password;
    private boolean askPassword;
    private String signer;
    private File out;
    private boolean binary;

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
            err.println(e.getMessage() + "\n\n" + HELP);
        }
        return 2;
    }

    private void parse(String[] a) throws IOException {
        for (int i = 0; i < a.length; i++) {
            switch (a[i]) {
                case "--home" -> home = new File(value(a, ++i));
                case "--to" -> to.add(value(a, ++i));
                case "--sign" -> signer = value(a, ++i);
                case "--out" -> out = new File(value(a, ++i));
                case "--passphrase-file" -> keyPass = secretFile(value(a, ++i));
                case "--new-passphrase-file" -> newPass = secretFile(value(a, ++i));
                case "--password-file" -> password = secretFile(value(a, ++i));
                case "--password" -> askPassword = true;
                case "--binary" -> binary = true;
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

    /** Asks only if the key is locked. */
    private char[] signerPass(Keyring ring) throws HexadException {
        return signer != null && ring.get(signer).passphraseProtected() ? keyPass() : keyPass;
    }

    private String signer() {
        if (signer == null) throw new IllegalArgumentException("Say who signs with --sign FINGERPRINT.");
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
        if (askPassword && password == null) password = ask("Message password");
        switch (cmd) {
            case "generate" -> {
                KeyProfile p = KeyProfile.fromId(arg(1, "key type"));
                String uid = arg(2, "name");
                if (keyPass == null) keyPass = askNew();
                if (keyPass == null || keyPass.length == 0) {
                    err.println("Warning: this secret key has no passphrase. Anyone who gets the file can use it.");
                }
                System.out.println(ring.generate(p, uid, keyPass, null).fingerprint());
            }
            case "passphrase" -> {
                String f = arg(1, "fingerprint");
                char[] old = ring.get(f).passphraseProtected() ? keyPass() : null;
                ring.changePassphrase(f, old, newPass == null ? askNew() : newPass);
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
                        + (k.postQuantum() ? "post-quantum" : "classical") + "  " + k.name());
                }
            }
            case "export" -> write(ring.exportPublic(arg(1, "fingerprint")).getBytes(StandardCharsets.US_ASCII));
            case "export-secret" ->
                write(ring.exportSecret(arg(1, "fingerprint")).getBytes(StandardCharsets.US_ASCII));
            case "encrypt" -> {
                File f = new File(arg(1, "file"));
                try (InputStream in = new FileInputStream(f); OutputStream o = output()) {
                    engine.encrypt(in, o, to, password, signer, signerPass(ring), f.getName(), !binary);
                }
            }
            case "decrypt" -> { return decrypt(engine, err); }
            case "sign" -> {
                String s = signer();
                try (InputStream in = new FileInputStream(arg(1, "file"))) {
                    write(engine.signDetached(in, s, signerPass(ring), !binary));
                }
            }
            case "clearsign" -> write(engine.signCleartext(Files.readString(Path.of(arg(1, "file"))), signer(),
                signerPass(ring)).getBytes(StandardCharsets.UTF_8));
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
