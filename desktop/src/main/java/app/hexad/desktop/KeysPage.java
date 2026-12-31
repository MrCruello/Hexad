package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.DateFormat;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.UIManager;

import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.KeyProfile;
import app.hexad.core.KeyStructure;

/** The keyring: a list, and everything about the selected key. */
final class KeysPage extends JPanel implements MainWindow.Page {
    private static final long serialVersionUID = 1L;
    private final transient MainWindow app;
    private final DefaultListModel<KeyInfo> model = new DefaultListModel<>();
    private final JList<KeyInfo> list = new JList<>(model);
    private final Ui.Column detail = new Ui.Column();
    private final transient KeyDialogs dialogs;

    KeysPage(MainWindow app) {
        super(new BorderLayout(0, 14));
        this.app = app;
        dialogs = new KeyDialogs(this, app.ring);
        JPanel head = new JPanel(new BorderLayout());
        head.setOpaque(false);
        head.add(Ui.title("Keys"));
        head.add(Ui.row(Ui.mainButton("New key…", this::create), Ui.button("Import…", this::importKeys),
            Ui.button("Back up all…", this::backup)), BorderLayout.EAST);
        add(head, BorderLayout.NORTH);
        list.setFixedCellWidth(120); // Smaller than the pane, so long names end in dots instead of being cut off.
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.getAccessibleContext().setAccessibleName("Keys");
        list.setCellRenderer((l, k, i, sel, focus) -> {
            JPanel p = new JPanel(new BorderLayout(10, 0));
            p.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
            p.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            p.add(new JLabel(new HexIcon(22, HexIcon.of(k, 1).level())), BorderLayout.WEST);
            JPanel t = new JPanel(new GridLayout(2, 1));
            t.setOpaque(false);
            JLabel n = Ui.bold(k.name());
            JLabel d = Ui.label((k.deprecated() ? k.secret() ? "Deprecated, your key, " : "Deprecated, " : k.secret() ? "Your key, " : "")
                + k.shortId() + (k.status() == KeyInfo.Status.VALID
                ? k.verified() ? ", verified" : ", not verified" : ", " + HexIcon.status(k)));
            n.setForeground(sel ? l.getSelectionForeground() : l.getForeground());
            d.setForeground(n.getForeground());
            t.add(n);
            t.add(d);
            p.add(t);
            p.getAccessibleContext().setAccessibleName(n.getText() + ", " + d.getText() + ", " + HexIcon.describe(k));
            return p;
        });
        list.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) detail(); });
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, Ui.scroll(list), Ui.scroll(detail));
        split.setBorder(null);
        split.setDividerLocation(290);
        split.setOpaque(false);
        detail.setBorder(BorderFactory.createEmptyBorder(4, 16, 4, 4));
        add(split);
    }

    @Override public void shown() {
        KeyInfo k = list.getSelectedValue();
        reload(k == null ? null : k.fingerprint());
    }

    private void reload(String select) {
        model.clear();
        app.ring.list().forEach(model::addElement);
        int at = 0;
        for (int i = 0; i < model.size(); i++) if (model.get(i).fingerprint().equals(select)) at = i;
        if (!model.isEmpty()) list.setSelectedIndex(at);
        detail();
    }

    private void detail() {
        detail.clear();
        KeyInfo k = list.getSelectedValue();
        if (k == null) {
            detail.put(Ui.bold("No keys yet"));
            detail.put(Ui.text("Create a key so that others can write to you, then import the public keys of the people "
                + "you want to write to."));
            detail.put(Ui.row(Ui.mainButton("Create my key…", this::create), Ui.button("Import a key…", this::importKeys)));
            detail.end();
            Ui.refresh(detail);
            return;
        }
        JLabel name = Ui.bold(k.name());
        name.putClientProperty("FlatLaf.styleClass", "h2");
        name.setIcon(HexIcon.of(k, 24));
        name.setIconTextGap(10);
        detail.put(name);
        switch (k.status()) {
            case REVOKED -> detail.put(Ui.note(Ui.Tone.BAD, "Revoked",
                "This key was withdrawn by its owner. Do not use it for new messages."));
            case EXPIRED -> detail.put(Ui.note(Ui.Tone.BAD, "Expired", "This key is past its expiry date."));
            case INVALID -> detail.put(Ui.note(Ui.Tone.BAD, "Not usable", "This key has no usable self-signature."));
            default -> { }
        }
        if (k.deprecated()) detail.put(Ui.note(Ui.Tone.WARN, "Deprecated", k.deprecation()));
        detail.put(Ui.bold("Fingerprint")).put(fingerprint(k.fingerprint()));
        if (k.verified()) {
            detail.put(Ui.row(Ui.label("You marked this fingerprint as verified."),
                k.secret() ? null : Ui.button("Undo", () -> verified(k, false))));
        } else {
            detail.put(Ui.hint("Compare every group with the owner, in person or by phone. Then:"));
            detail.put(Ui.row(Ui.button("Mark as verified", () -> verified(k, true))));
        }
        detail.put(facts(k));
        detail.put(Ui.row(Ui.button("Copy public key", () -> attempt(() -> Ui.copy(app.ring.exportPublic(k.fingerprint())))),
            Ui.button("Save public key…", () -> attempt(() -> save(app.ring.exportPublic(k.fingerprint()), file(k, "public")))),
            k.secret() ? Ui.button("Save secret key…", () -> exportSecret(k)) : null,
            Ui.button("Structure…", () -> {
                dialogs.structure(k.fingerprint(), null, null);
                reload(k.fingerprint());
            })));
        if (k.secret()) {
            boolean live = k.status() != KeyInfo.Status.REVOKED;
            detail.put(Ui.row(Ui.button("Change passphrase…", () -> passphrase(k)),
                live ? Ui.button("Change expiry…", () -> expiry(k)) : null,
                live ? Ui.button("Names…", () -> { dialogs.names(k); reload(k.fingerprint()); }) : null,
                live ? Ui.button("Subkeys…", () -> { dialogs.subkeys(k); reload(k.fingerprint()); }) : null,
                live ? Ui.button("Revocation certificate…", () -> certificate(k)) : null,
                live ? Ui.button("Revoke…", () -> revoke(k)) : null));
        }
        detail.put(Ui.row(!k.secret() && k.status() == KeyInfo.Status.VALID && !dialogs.certifiers().isEmpty()
            ? Ui.button("Certify…", () -> { if (dialogs.certify(k)) reload(k.fingerprint()); }) : null,
            Ui.button("Delete…", () -> delete(k))));
        detail.end();
        Ui.refresh(detail);
    }

    private void certificate(KeyInfo k) {
        String text = dialogs.certificate(k);
        if (text != null) attempt(() -> save(text, file(k, "REVOCATION")));
    }

    static JPanel fingerprint(String f) {
        int n = (f.length() + 3) / 4;
        JPanel p = new JPanel(new GridLayout(0, n == 16 ? 8 : 5, 1, 1));
        p.setBackground(UIManager.getColor("Component.borderColor"));
        p.setBorder(BorderFactory.createLineBorder(UIManager.getColor("Component.borderColor")));
        for (int i = 0; i < n; i++) {
            JLabel l = new JLabel(f.substring(i * 4, Math.min(f.length(), i * 4 + 4)), JLabel.CENTER);
            l.setOpaque(true);
            l.setBackground(UIManager.getColor(i % 2 == 0 ? "TextField.background" : "Panel.background"));
            l.setFont(new Font(Font.MONOSPACED, Font.PLAIN, l.getFont().getSize() + 2));
            l.setBorder(BorderFactory.createEmptyBorder(6, 4, 6, 4));
            p.add(l);
        }
        p.getAccessibleContext().setAccessibleName("Fingerprint " + KeyInfo.pretty(f));
        return p;
    }

    private static JComponent facts(KeyInfo k) {
        DateFormat df = DateFormat.getDateInstance(DateFormat.MEDIUM);
        List<String[]> rows = new ArrayList<>();
        if (k.status() == KeyInfo.Status.VALID) rows.add(new String[] {"Safety", HexIcon.describe(k)});
        rows.add(new String[] {"Type", "OpenPGP v" + k.version() + ", " + k.algorithm()});
        for (KeyInfo.SubkeyInfo s : k.subkeys()) {
            boolean on = k.status() == KeyInfo.Status.VALID && s.usable();
            String use = Stream.of(on && s.encrypts() ? "encrypts" : "", on && s.signs() ? "signs" : "").filter(x -> !x.isEmpty())
                .collect(Collectors.joining(", "));
            rows.add(new String[] {"Subkey", s.algorithm() + " (" + (use.isEmpty() ? "not in use" : use) + ")"});
        }
        rows.add(new String[] {"Created", df.format(k.created())});
        rows.add(new String[] {"Expires", k.expires() == null ? "Never" : df.format(k.expires())});
        if (k.secret()) {
            rows.add(new String[] {"Secret key", k.passphraseProtected() ? "Yes, locked with a passphrase"
                : "Yes, WITHOUT a passphrase"});
        }
        for (String u : k.userIds().subList(Math.min(1, k.userIds().size()), k.userIds().size())) {
            rows.add(new String[] {"Also known as", u});
        }
        return table(rows);
    }

    /** Names on the left, wrapping values on the right. */
    static JComponent table(List<String[]> rows) {
        JPanel p = new JPanel(new java.awt.GridBagLayout());
        p.setOpaque(false);
        java.awt.GridBagConstraints g = new java.awt.GridBagConstraints();
        g.anchor = java.awt.GridBagConstraints.FIRST_LINE_START;
        g.fill = java.awt.GridBagConstraints.HORIZONTAL;
        for (String[] r : rows) {
            JLabel a = Ui.label(r[0]);
            a.setForeground(UIManager.getColor("Label.disabledForeground"));
            g.gridx = 0;
            g.weightx = 0;
            g.insets = new java.awt.Insets(2, 0, 2, 18);
            p.add(a, g);
            g.gridx = 1;
            g.weightx = 1;
            JTextArea v = Ui.text(r[1]);
            v.setColumns(1); // The layout gives it the room that is left; asking for more would squeeze the names.
            p.add(v, g);
        }
        return p;
    }

    // ---- actions -------------------------------------------------------------------------------------------

    private void attempt(Ui.Submit s) {
        try { s.run(); } catch (Exception e) { Ui.problem(this, e); }
    }

    private void verified(KeyInfo k, boolean on) {
        attempt(() -> app.ring.setVerified(k.fingerprint(), on));
        reload(k.fingerprint());
    }

    private static String file(KeyInfo k, String what) {
        String n = k.name().split("[<@]")[0].trim().replaceAll("[^\\p{L}\\p{N}]+", "-");
        return (n.isEmpty() ? "key" : n) + "-" + k.fingerprint().substring(0, 8) + "-" + what + ".asc";
    }

    private boolean save(String text, String name) throws IOException {
        File f = Ui.saveDialog(this, new File(System.getProperty("user.home"), name));
        if (f == null) return false;
        Files.write(f.toPath(), text.getBytes(StandardCharsets.UTF_8));
        return true;
    }

    private void exportSecret(KeyInfo k) {
        if (Ui.confirm(this, "Save the secret key", k.passphraseProtected()
                ? "The file stays locked with your passphrase. Keep it private all the same."
                : "This key has no passphrase, so anyone who gets the file can use it.", "Save")) {
            attempt(() -> save(app.ring.exportSecret(k.fingerprint()), file(k, "SECRET")));
        }
    }

    private void backup() {
        if (app.ring.list().stream().anyMatch(k -> k.secret() && !k.passphraseProtected())
            && !Ui.confirm(this, "Backup with an unlocked key", "At least one secret key has no passphrase. Anyone who "
                + "gets the backup file can use it.", "Save anyway")) return;
        attempt(() -> save(app.ring.backup(), "hexad-backup-" + LocalDate.now() + ".asc"));
    }

    static Date date(JTextField f) throws HexadException {
        String s = f.getText().trim();
        if (s.isEmpty()) return null;
        try {
            return Date.from(LocalDate.parse(s).plusDays(1).atStartOfDay(ZoneId.systemDefault()).minusSeconds(1).toInstant());
        } catch (DateTimeParseException e) {
            throw Ui.invalid("Write the expiry date as year-month-day, for example " + LocalDate.now().plusYears(2) + ".");
        }
    }

    static JTextField dateField(Date d) {
        JTextField f = new JTextField(d == null ? "" : d.toInstant().atZone(ZoneId.systemDefault()).toLocalDate().toString());
        f.putClientProperty("JTextField.placeholderText", "Never, or a date such as " + LocalDate.now().plusYears(2));
        return f;
    }

    private void create() {
        JTextField name = new JTextField();
        JTextField mail = new JTextField();
        JComboBox<KeyProfile> type = new JComboBox<>(KeyProfile.values());
        type.setSelectedItem(KeyProfile.DEFAULT);
        JTextArea about = Ui.hint(KeyProfile.DEFAULT.description);
        about.setRows(2);
        type.addActionListener(e -> about.setText(((KeyProfile) type.getSelectedItem()).description));
        Ui.NewPassphrase pass = new Ui.NewPassphrase("Passphrase");
        JTextField until = dateField(null);
        String[] made = new String[1];
        if (Ui.dialog(this, "New key", new Ui.Column().put(Ui.field("Name", name)).put(Ui.field("Email (optional)", mail))
            .put(Ui.field("Type", type)).put(about).put(pass).put(Ui.field("Expiry date (optional)", until)), "Create key", () -> {
                made[0] = app.ring.generate((KeyProfile) type.getSelectedItem(), KeyDialogs.userId(name, mail),
                    pass.get(), date(until)).fingerprint();
            })) reload(made[0]);
    }

    private void importKeys() {
        Source s = new Source("Key text", true, () -> { });
        s.setPreferredSize(new Dimension(520, 280));
        List<KeyInfo> got = new ArrayList<>();
        Ui.Column body = new Ui.Column()
            .put(Ui.hint("Public keys, secret keys, revocation certificates and Hexad backups all work.")).put(s, 1);
        body.put(Ui.row(Ui.button("Check the structure first…", () -> attempt(() -> each(s, in -> {
            for (KeyStructure x : app.ring.inspect(in)) new KeyDialogs(body, app.ring).outside(x);
        })))));
        if (Ui.dialog(this, "Import keys", body, "Import", () -> {
            got.clear();
            each(s, in -> got.addAll(app.ring.importKeys(in)));
        })) reload(got.get(0).fingerprint());
    }

    private interface Reader { void read(InputStream in) throws Exception; }

    private static void each(Source s, Reader r) throws Exception {
        if (s.isFiles() ? s.files().isEmpty() : s.text.getText().isBlank()) throw Ui.invalid("Paste a key or choose a file.");
        if (!s.isFiles()) {
            r.read(new ByteArrayInputStream(s.text.getText().getBytes(StandardCharsets.UTF_8)));
            return;
        }
        for (File f : s.files()) {
            try (InputStream in = new FileInputStream(f)) { r.read(in); }
        }
    }

    private static Ui.Column withPass(KeyInfo k, String label, JPasswordField pass) {
        Ui.Column c = new Ui.Column();
        if (k.passphraseProtected()) c.put(Ui.field(label, pass));
        return c;
    }

    private void passphrase(KeyInfo k) {
        JPasswordField old = Ui.secret();
        Ui.NewPassphrase next = new Ui.NewPassphrase("New passphrase");
        if (Ui.dialog(this, "Change passphrase", withPass(k, "Current passphrase", old).put(next), "Change",
            () -> app.ring.changePassphrase(k.fingerprint(), old.getPassword(), next.get()))) reload(k.fingerprint());
    }

    private void expiry(KeyInfo k) {
        JPasswordField pass = Ui.secret();
        JTextField until = dateField(k.expires());
        if (Ui.dialog(this, "Change expiry", withPass(k, "Passphrase", pass).put(Ui.field("Expiry date", until))
            .put(Ui.hint("Leave empty for no expiry. Send your public key to your contacts again afterwards.")), "Change",
            () -> app.ring.setExpiry(k.fingerprint(), pass.getPassword(), date(until)))) reload(k.fingerprint());
    }

    static JComboBox<String> reasons() {
        return new JComboBox<>(new String[] {"I no longer use it", "Someone else may have the secret key"});
    }

    private void revoke(KeyInfo k) {
        JPasswordField pass = Ui.secret();
        JComboBox<String> why = reasons();
        JTextField note = new JTextField();
        Ui.Column c = new Ui.Column().put(Ui.note(Ui.Tone.WARN, "This cannot be undone", "Nobody will be able to encrypt "
            + "to this key. You can still open old messages. Send the revoked public key to your contacts afterwards."));
        c.put(withPass(k, "Passphrase", pass)).put(Ui.field("Reason", why)).put(Ui.field("Note for others (optional)", note));
        if (Ui.dialog(this, "Revoke this key", c, "Revoke", () -> app.ring.revoke(k.fingerprint(), pass.getPassword(),
            why.getSelectedIndex() == 1, note.getText()))) reload(k.fingerprint());
    }

    private void delete(KeyInfo k) {
        if (!Ui.confirm(this, "Delete this key?", k.name() + "\n\n" + (k.secret() ? "Without a backup, messages encrypted "
            + "to this key can never be opened again." : "You can import it again later."), "Delete")) return;
        attempt(() -> app.ring.delete(k.fingerprint()));
        reload(null);
    }
}
