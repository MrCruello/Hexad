package app.hexad.desktop;

import java.awt.BorderLayout;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.Timer;

import app.hexad.core.DecryptResult;
import app.hexad.core.Engine;
import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.MessageInfo;
import app.hexad.core.SignatureResult;

/** Decrypts and verifies whatever is pasted or dropped, and says what it needs to do so. */
final class ReadPage extends JPanel implements MainWindow.Page {
    private static final long serialVersionUID = 1L;
    private final transient MainWindow app;
    private final Source source;
    private final Ui.Column need = new Ui.Column();
    private final Ui.Column out = new Ui.Column();
    private final JPasswordField keyPass = Ui.secret();
    private final JPasswordField password = Ui.secret();
    private final JButton act = Ui.mainButton("Decrypt or verify", this::act);
    private final Timer look;
    private transient MessageInfo info;
    private File original;

    ReadPage(MainWindow app) {
        super(new BorderLayout(0, 14));
        this.app = app;
        look = new Timer(200, e -> look());
        look.setRepeats(false);
        source = new Source("Message", false, () -> look.restart());
        source.text.putClientProperty("JTextField.placeholderText", "Paste an encrypted or signed message");
        keyPass.addActionListener(e -> act());
        password.addActionListener(e -> act());
        add(Ui.title("Decrypt or verify"), BorderLayout.NORTH);
        add(Ui.scroll(new Ui.Column().put(source, 1).put(need).put(act).put(out)));
    }

    @Override public void shown() { look.restart(); }

    void open(File f) { source.addFiles(List.of(f)); }

    private InputStream input() throws IOException {
        if (!source.isFiles()) return new ByteArrayInputStream(source.text.getText().getBytes(StandardCharsets.UTF_8));
        if (source.files().isEmpty()) return InputStream.nullInputStream();
        return new BufferedInputStream(new FileInputStream(source.files().get(0)));
    }

    private boolean empty() { return source.isFiles() ? source.files().isEmpty() : source.text.getText().isBlank(); }

    private void look() {
        need.clear();
        out.clear();
        info = null;
        original = null;
        String label = "Decrypt or verify";
        if (!empty()) {
            try (InputStream in = input()) {
                info = app.engine.inspect(in);
                switch (info.type()) {
                    case ENCRYPTED -> {
                        label = "Decrypt";
                        String who = info.usableKeys().stream().filter(KeyInfo::passphraseProtected).map(KeyInfo::name)
                            .collect(Collectors.joining(" or "));
                        if (!who.isEmpty()) need.put(Ui.field("Passphrase of " + who, keyPass));
                        if (info.passwordAccepted()) {
                            need.put(Ui.field(info.usableKeys().isEmpty() ? "Message password"
                                : "Or the message password", password));
                        }
                        if (info.usableKeys().isEmpty() && !info.passwordAccepted()) {
                            need.put(Ui.note(Ui.Tone.BAD, "You cannot open this message", "None of your secret keys "
                                + "match. It was encrypted to: " + String.join(", ", info.recipients()) + "."));
                        }
                    }
                    case DETACHED_SIGNATURE -> {
                        label = "Verify";
                        original = guessOriginal();
                        askOriginal();
                    }
                    case KEY -> label = "Import this key";
                    default -> label = "Verify";
                }
            } catch (HexadException | IOException e) {
                if (source.isFiles()) need.put(Ui.note(Ui.Tone.BAD, Ui.message(e), null));
            }
        }
        act.setText(label);
        Ui.refresh(need);
        Ui.refresh(out);
    }

    /** "report.pdf.sig" most likely belongs to "report.pdf" next to it. */
    private File guessOriginal() {
        if (!source.isFiles()) return null;
        File f = source.files().get(0);
        File o = new File(f.getParentFile(), f.getName().replaceFirst("(?i)\\.(sig|asc)$", ""));
        return !o.equals(f) && o.isFile() ? o : null;
    }

    private void askOriginal() {
        need.clear();
        need.put(Ui.note(Ui.Tone.PLAIN, "This is a separate signature", original == null
            ? "Choose the file it belongs to." : "It will be checked against " + original.getPath()));
        need.put(Ui.row(Ui.button("Choose the signed file…", () -> {
            JFileChooser c = new JFileChooser(original);
            if (c.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
            original = c.getSelectedFile();
            askOriginal();
            Ui.refresh(need);
        })));
    }

    private void act() {
        if (!act.isEnabled()) return;
        if (empty()) { say(Ui.note(Ui.Tone.BAD, "Paste a message or choose a file first.", null)); return; }
        if (look.isRunning() || info == null) {
            look.stop();
            char[] a = keyPass.getPassword(), b = password.getPassword();
            look();
            keyPass.setText(new String(a));
            password.setText(new String(b));
        }
        if (info == null) {
            try (InputStream in = input()) { app.engine.inspect(in); }
            catch (HexadException | IOException e) { say(Ui.note(Ui.Tone.BAD, Ui.message(e), null)); }
            return;
        }
        switch (info.type()) {
            case KEY -> Ui.run(act, out, "Importing…", () -> {
                try (InputStream in = input()) { return app.ring.importKeys(in); }
            }, k -> {
                out.put(Ui.note(Ui.Tone.GOOD, k.size() == 1 ? "Key imported" : k.size() + " keys imported",
                    k.stream().map(KeyInfo::name).collect(Collectors.joining(", "))));
                out.put(Ui.row(Ui.button("Show it in Keys", () -> app.go("Keys"))));
            });
            case CLEARTEXT_SIGNED -> Ui.run(act, out, "Checking…", () -> {
                try (InputStream in = input()) {
                    return app.engine.verifyCleartext(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
            }, (Engine.CleartextResult r) -> {
                signatures(r.signatures(), false);
                out.put(Ui.hint("Only this text was signed:"));
                text(r.text(), "text.txt");
            });
            case DETACHED_SIGNATURE -> {
                if (original == null) {
                    say(Ui.note(Ui.Tone.BAD, "Choose the file this signature belongs to.", null));
                    return;
                }
                Ui.run(act, out, "Checking…", () -> {
                    try (InputStream sig = input();
                         InputStream in = new BufferedInputStream(new FileInputStream(original))) {
                        return app.engine.verifyDetached(in, sig.readNBytes(8 << 20));
                    }
                }, r -> signatures(r, false));
            }
            default -> decrypt();
        }
    }

    private void decrypt() {
        char[] kp = keyPass.getPassword();
        char[] pw = password.getPassword();
        if (source.isFiles()) {
            File f = source.files().get(0);
            String name = f.getName().matches("(?i).*\\.(pgp|gpg|asc)") ? f.getName().substring(0, f.getName().length() - 4)
                : f.getName() + ".decrypted";
            File target = Ui.saveDialog(this, Ui.free(f.getParentFile(), name));
            if (target == null) return;
            Ui.run(act, out, "Decrypting…", () -> {
                try (InputStream in = input()) { return app.engine.decryptFile(in, target, kp, pw); }
            }, r -> {
                clearSecrets();
                result(r);
                out.put(Ui.note(Ui.Tone.PLAIN, "Saved", target.getPath()));
            });
            return;
        }
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        Ui.run(act, out, "Decrypting…", () -> {
            try (InputStream in = input()) { return app.engine.decrypt(in, bo, kp, pw); }
        }, r -> {
            clearSecrets();
            result(r);
            try {
                text(StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bo.toByteArray())).toString(),
                    "message.txt");
            } catch (CharacterCodingException e) {
                out.put(Ui.row(Ui.label("The content is not text."), Ui.button("Save as file…",
                    () -> save(bo.toByteArray(), r.fileName() == null || r.fileName().isEmpty() ? "message.bin"
                        : new File(r.fileName()).getName()))));
            }
        });
    }

    private void clearSecrets() { keyPass.setText(""); password.setText(""); }

    private void result(DecryptResult r) {
        signatures(r.signatures(), r.encrypted());
        for (String w : r.warnings()) out.put(Ui.note(Ui.Tone.WARN, w, null));
        if (r.encrypted()) {
            out.put(Ui.hint("Encrypted with " + r.cipher() + ". "
                + (r.postQuantumEncryption() ? "Post-quantum." : "Not post-quantum.")));
        }
    }

    private void signatures(List<SignatureResult> l, boolean encrypted) {
        if (l.isEmpty()) {
            out.put(Ui.note(Ui.Tone.PLAIN, "Not signed", encrypted
                ? "Anyone who has your public key or the password could have written this."
                : "Nothing shows who wrote this."));
        }
        for (SignatureResult s : l) {
            List<String> parts = new ArrayList<>(List.of(s.signerName()));
            if (s.algorithm() != null) parts.add(s.algorithm() + (s.postQuantum() ? ", post-quantum" : ""));
            if (s.created() != null) {
                parts.add(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(s.created()));
            }
            Ui.Tone t = switch (s.status()) {
                case VALID_VERIFIED -> s.deprecated() ? Ui.Tone.WARN : Ui.Tone.GOOD;
                case VALID_UNVERIFIED, UNKNOWN_KEY -> Ui.Tone.WARN;
                default -> Ui.Tone.BAD;
            };
            out.put(Ui.note(t, s.status().message, String.join("; ", parts)
                + (s.detail() == null ? "" : ". " + s.detail())));
        }
    }

    private void text(String s, String name) {
        JTextArea a = Ui.text(s);
        a.setRows(Math.min(12, Math.max(3, (int) s.lines().count())));
        a.getAccessibleContext().setAccessibleName("Decrypted text");
        a.setMargin(new java.awt.Insets(8, 10, 8, 10));
        a.setCaretPosition(0);
        out.put(new javax.swing.JScrollPane(a));
        out.put(Ui.row(Ui.button("Copy", () -> Ui.copy(s)),
            Ui.button("Save as file…", () -> save(s.getBytes(StandardCharsets.UTF_8), name))));
    }

    private void save(byte[] b, String name) {
        File f = Ui.saveDialog(this, new File(name));
        if (f == null) return;
        try { Files.write(f.toPath(), b); } catch (IOException e) { Ui.problem(this, e); }
    }

    private void say(JPanel note) {
        out.clear();
        out.put(note);
        Ui.refresh(out);
    }
}
