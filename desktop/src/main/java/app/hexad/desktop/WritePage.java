package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.JTextField;

import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.MessageOptions;
import app.hexad.core.Safety;

/** Encrypts and optionally signs; as the "Sign" page it only signs. */
final class WritePage extends JPanel implements MainWindow.Page {
    private static final long serialVersionUID = 1L;
    private final transient MainWindow app;
    private final boolean signOnly;
    private final Source source;
    private final Ui.Column side = new Ui.Column();
    private final Ui.Column people = new Ui.Column();
    private final Ui.Column safety = new Ui.Column();
    private final Ui.Column out = new Ui.Column();
    private final JTextField filter = new JTextField();
    private final JPasswordField password = Ui.secret();
    private final JComboBox<KeyInfo> signer = new JComboBox<>();
    private final JPasswordField signerPass = Ui.secret();
    private final Ui.Column signerOld = new Ui.Column();
    private final JPanel signerPassField = Ui.field("Passphrase of the signing key", signerPass);
    private final JCheckBox armor = new JCheckBox("Save files as text");
    private final JButton act;
    private final MoreOptions more;
    private final Set<String> to = new LinkedHashSet<>();

    WritePage(MainWindow app, boolean signOnly) {
        super(new BorderLayout(0, 14));
        this.app = app;
        this.signOnly = signOnly;
        more = new MoreOptions(signOnly);
        String verb = signOnly ? "Sign" : "Encrypt";
        source = new Source("Text to " + verb.toLowerCase(Locale.ROOT), true, () -> { });
        act = Ui.mainButton(verb, this::act);
        add(Ui.title(verb), BorderLayout.NORTH);

        signer.setRenderer((l, k, i, sel, focus) -> {
            javax.swing.JLabel r = Ui.label(k == null ? (signOnly ? "" : "Do not sign") : k.toString());
            r.setOpaque(i >= 0);
            r.setBorder(javax.swing.BorderFactory.createEmptyBorder(3, 6, 3, 6));
            r.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            r.setForeground(sel && i >= 0 ? l.getSelectionForeground() : l.getForeground());
            return r;
        });
        signer.addActionListener(e -> askSignerPass());
        filter.putClientProperty("JTextField.placeholderText", "Find a key");
        filter.getAccessibleContext().setAccessibleName("Find a key");
        filter.getDocument().addDocumentListener(onChange(this::fillPeople));
        password.getDocument().addDocumentListener(onChange(this::judge));

        Ui.Column left = new Ui.Column();
        left.put(source, 1).put(act).put(out);
        JPanel two = new JPanel(new GridBagLayout());
        two.setOpaque(false);
        GridBagConstraints g = new GridBagConstraints();
        g.fill = GridBagConstraints.BOTH;
        g.weighty = 1;
        g.weightx = 1.4;
        two.add(Ui.scroll(left), g);
        g.weightx = 1;
        g.insets = new Insets(0, 20, 0, 0);
        two.add(Ui.scroll(side), g);
        for (java.awt.Component c : two.getComponents()) c.setPreferredSize(new java.awt.Dimension(10, 10));
        add(two);
    }

    private static javax.swing.event.DocumentListener onChange(Runnable r) {
        return new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { }
        };
    }

    private List<KeyInfo> recipients() {
        return app.ring.list().stream().filter(KeyInfo::canEncrypt).toList();
    }

    @Override public void shown() {
        KeyInfo before = (KeyInfo) signer.getSelectedItem();
        signer.removeAllItems();
        if (!signOnly) signer.addItem(null);
        for (KeyInfo k : app.ring.list()) {
            if (!k.canSign()) continue;
            signer.addItem(k);
            if (before != null && before.fingerprint().equals(k.fingerprint())) signer.setSelectedItem(k);
        }
        boolean canSign = signer.getItemCount() > (signOnly ? 0 : 1);
        List<KeyInfo> all = recipients();
        to.retainAll(all.stream().map(KeyInfo::fingerprint).toList());
        side.clear();
        if (!signOnly) {
            side.put(Ui.bold("Who can open it"));
            if (all.isEmpty()) {
                side.put(Ui.note(Ui.Tone.PLAIN, "No keys to encrypt to yet",
                    "Create your own or import someone else's."));
                side.put(Ui.row(Ui.button("Go to keys", () -> app.go("Keys"))));
            } else {
                if (all.size() > 6) side.put(filter);
                side.put(people);
            }
            side.put(Ui.field("Password (optional)", password));
            side.put(Ui.hint("Also lets anyone with this password open it."));
            side.put(safety);
        }
        if (canSign) {
            side.put(Ui.field("Sign as", signer)).put(signerOld).put(signerPassField);
        } else {
            side.put(Ui.hint("You need a secret key of your own to sign."));
            if (signOnly) side.put(Ui.row(Ui.button("Go to keys", () -> app.go("Keys"))));
        }
        if (signOnly) {
            side.put(Ui.hint("Text stays readable, with the signature underneath. For files you get a separate .sig "
                + "file. Signing does not hide anything."));
            act.setEnabled(canSign);
        } else {
            side.put(armor).put(Ui.hint("Larger, but survives being pasted into a message."));
        }
        if (canSign || !signOnly) side.put(more);
        side.end();
        askSignerPass(); // Filling the list with "Do not sign" first does not count as a selection.
        fillPeople();
        judge();
    }

    private void askSignerPass() {
        KeyInfo k = (KeyInfo) signer.getSelectedItem();
        String old = k == null ? null : k.signingWarning();
        signerOld.clear();
        if (old != null) signerOld.put(Ui.note(Ui.Tone.WARN, "Deprecated", old));
        signerOld.setVisible(old != null);
        signerPassField.setVisible(k != null && k.passphraseProtected());
        more.signers(app.ring.list().stream().filter(KeyInfo::canSign).toList(), k);
        Ui.refresh(side);
    }

    private void fillPeople() {
        String q = filter.getText().toLowerCase(Locale.ROOT);
        people.clear();
        for (KeyInfo k : recipients()) {
            boolean on = to.contains(k.fingerprint());
            if (!on && !(String.join(" ", k.userIds()) + k.fingerprint()).toLowerCase(Locale.ROOT).contains(q)) continue;
            JCheckBox c = Ui.noHtml(new JCheckBox(k.name(), on));
            c.addActionListener(e -> {
                if (c.isSelected()) to.add(k.fingerprint()); else to.remove(k.fingerprint());
                judge();
            });
            JPanel p = new JPanel(new BorderLayout(6, 0));
            p.setOpaque(false);
            p.add(c);
            p.add(new javax.swing.JLabel(new HexIcon(18, k.postQuantumEncryption() ? 2 : 0)), BorderLayout.EAST);
            JTextArea t = Ui.hint(k.shortId() + ", " + k.encryptionLabel()
                + (k.verified() ? "" : ", fingerprint not verified"));
            t.setBorder(javax.swing.BorderFactory.createEmptyBorder(0, 24, 0, 0));
            JButton b = Ui.button("Structure…", () -> structure(k.fingerprint()));
            b.getAccessibleContext().setAccessibleName("Structure of " + k.name());
            b.putClientProperty("JComponent.sizeVariant", "small");
            JPanel below = new JPanel(new BorderLayout(8, 0));
            below.setOpaque(false);
            below.add(t);
            below.add(b, BorderLayout.EAST);
            p.add(below, BorderLayout.SOUTH);
            people.put(p);
        }
        Ui.refresh(side);
    }

    /** On top of the page, so nothing written here is lost. */
    private void structure(String f) {
        new KeyDialogs(this, app.ring).structure(f, to.contains(f) ? "Remove as recipient" : "Add as recipient",
            () -> { if (!to.remove(f)) to.add(f); });
        fillPeople();
        judge();
    }

    private void judge() {
        safety.clear();
        boolean pw = password.getDocument().getLength() > 0;
        if (!to.isEmpty() || pw) {
            try {
                Safety s = app.engine.assess(List.copyOf(to), pw);
                if (s.postQuantum()) {
                    safety.put(Ui.note(Ui.Tone.GOOD, "Post-quantum",
                        "Every recipient key resists attack by a quantum computer."));
                } else if (!s.weakRecipients().isEmpty()) {
                    safety.put(Ui.note(Ui.Tone.WARN, "Not post-quantum", "These recipients have classical keys: "
                        + String.join(", ", s.weakRecipients()) + "."));
                } else {
                    safety.put(Ui.note(Ui.Tone.PLAIN, "Password added", "Anyone who knows or guesses the password can "
                        + "open this, so its strength matters."));
                }
                if (s.warning() != null) safety.put(Ui.note(Ui.Tone.WARN, "Deprecated", s.warning()));
            } catch (HexadException e) {
                safety.put(Ui.note(Ui.Tone.BAD, e.getMessage(), null));
            }
        }
        Ui.refresh(side);
    }

    private void act() {
        KeyInfo k = (KeyInfo) signer.getSelectedItem();
        char[] pass = k != null && k.passphraseProtected() ? signerPass.getPassword() : null;
        char[] word = signOnly ? null : password.getPassword();
        List<String> rec = List.copyOf(to);
        MessageOptions options;
        try {
            options = more.options(rec, word, k, pass);
        } catch (HexadException e) {
            say(Ui.note(Ui.Tone.BAD, e.getMessage(), null));
            return;
        }
        if (!signOnly && rec.isEmpty() && options.passwords.isEmpty()) {
            say(Ui.note(Ui.Tone.BAD, "Choose a recipient or enter a password.", null));
            return;
        }
        String doing = signOnly ? "Signing…" : k == null ? "Encrypting…" : "Signing and encrypting…";
        if (!source.isFiles()) {
            String s = source.text.getText();
            if (s.isEmpty()) {
                say(Ui.note(Ui.Tone.BAD, "There is no text to " + (signOnly ? "sign." : "encrypt."), null));
                return;
            }
            Ui.run(act, out, doing, () -> {
                if (signOnly) return app.engine.signCleartext(s, options);
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                app.engine.encrypt(new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)), bo, options);
                return bo.toString(StandardCharsets.US_ASCII);
            }, r -> {
                JTextArea a = Ui.code(9);
                a.setText(r);
                a.setEditable(false);
                a.setCaretPosition(0);
                a.getAccessibleContext().setAccessibleName("Result");
                out.put(new javax.swing.JScrollPane(a));
                out.put(Ui.row(Ui.button("Copy", () -> Ui.copy(r)), Ui.button("Save as file…", () -> {
                    File f = Ui.saveDialog(this, new File(signOnly ? "signed.txt.asc" : "message.asc"));
                    if (f == null) return;
                    try { Files.writeString(f.toPath(), r); } catch (IOException e) { Ui.problem(this, e); }
                })));
            });
            return;
        }
        List<File> files = source.files();
        if (files.isEmpty()) {
            say(Ui.note(Ui.Tone.BAD, "Choose at least one file.", null));
            return;
        }
        options.armor = armor.isSelected() && !signOnly;
        boolean text = more.text();
        Ui.run(act, out, doing, () -> {
            List<String> made = new ArrayList<>();
            for (File f : files) made.add(one(f, options, text).getPath());
            return made;
        }, made -> out.put(Ui.note(Ui.Tone.GOOD, signOnly ? "Signed. Send each .sig file together with its original."
            : made.size() == 1 ? "Encrypted" : "Encrypted " + made.size() + " files", String.join("\n", made))));
    }

    /** Writes next to the original, never over an existing file, and leaves nothing behind on failure. */
    private File one(File f, MessageOptions o, boolean text) throws IOException, HexadException {
        File target = Ui.free(f.getParentFile(), f.getName() + (signOnly ? ".sig" : o.armor ? ".asc" : ".pgp"));
        boolean ok = false;
        try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
            if (signOnly) {
                Files.write(target.toPath(), app.engine.signDetached(in, text, o));
            } else {
                try (OutputStream to = Files.newOutputStream(target.toPath())) {
                    o.fileName = f.getName();
                    app.engine.encrypt(in, to, o);
                }
            }
            ok = true;
        } finally {
            if (!ok) Files.deleteIfExists(target.toPath());
        }
        return target;
    }

    private void say(JPanel note) {
        out.clear();
        out.put(note);
        Ui.refresh(out);
    }
}
