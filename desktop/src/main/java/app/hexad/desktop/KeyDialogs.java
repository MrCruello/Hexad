package app.hexad.desktop;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.KeyStructure;
import app.hexad.core.Keyring;
import app.hexad.core.PartType;

/** How a key is built, and the dialogs that change its parts. */
final class KeyDialogs {
    private final Component owner;
    private final Keyring ring;

    KeyDialogs(Component owner, Keyring ring) { this.owner = owner; this.ring = ring; }

    // ---- structure ------------------------------------------------------------------------------------------

    /** Shows a key of the keyring. {@code ok} adds or removes it as a recipient; null for only a close button. */
    void structure(String fingerprint, String ok, Runnable choice) {
        try {
            show(ring.inspect(fingerprint), false, ok, choice);
        } catch (HexadException e) {
            Ui.problem(owner, e);
        }
    }

    /** Shows a key that is not in the keyring, for example before importing it. */
    void outside(KeyStructure s) { show(s, true, null, null); }

    private void show(KeyStructure s, boolean outside, String ok, Runnable choice) {
        Ui.Column c = new Ui.Column();
        c.put(Ui.bold(s.name()));
        for (String p : s.problems()) {
            c.put(Ui.note(s.status() == KeyInfo.Status.VALID ? Ui.Tone.WARN : Ui.Tone.BAD, p, null));
        }
        c.put(KeysPage.fingerprint(s.fingerprint()));
        Ui.Column mark = new Ui.Column();
        mark(mark, s.fingerprint(), s.verified(), outside);
        c.put(mark);
        c.put(Ui.bold("Parts"));
        c.put(part(s.parts().get(0), true, ok != null));
        Ui.Column tree = new Ui.Column();
        tree.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createEmptyBorder(0, 10, 0, 0),
            BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 2, 0, 0,
                UIManager.getColor("Component.borderColor")), BorderFactory.createEmptyBorder(0, 12, 0, 0))));
        for (KeyStructure.Name n : s.names()) tree.put(name(n));
        for (KeyStructure.Part p : s.parts().subList(1, s.parts().size())) tree.put(part(p, false, ok != null));
        c.put(tree);
        c.put(Ui.bold("What the key accepts"));
        c.put(KeysPage.table(List.of(new String[] {"Ciphers", list(s.ciphers())},
            new String[] {"Modes", list(s.modes()) + (s.seipdV2() ? "" : " (no support for the newer message format)")},
            new String[] {"Hashes", list(s.hashes())},
            new String[] {"A message gets", s.encryption() == null ? "Nobody can encrypt to this key" : s.encryption()})));
        for (String n : s.notes()) c.put(Ui.hint(n));
        c.end();
        Ui.big(owner, "Key structure", c, ok, choice);
    }

    private void mark(Ui.Column c, String fpr, boolean verified, boolean outside) {
        c.clear();
        if (verified) {
            c.put(Ui.text("You marked this fingerprint as verified."));
        } else if (outside) {
            c.put(Ui.hint("Compare every group with the owner before you trust this key."));
        } else {
            c.put(Ui.hint("Compare every group with the owner, in person or by phone. Then:"));
            c.put(Ui.row(Ui.button("Mark as verified", () -> {
                try {
                    ring.setVerified(fpr, true);
                    mark(c, fpr, true, false);
                    Ui.refresh(c);
                } catch (HexadException e) {
                    Ui.problem(c, e);
                }
            })));
        }
    }

    private static String list(List<String> l) { return l.isEmpty() ? "None listed" : String.join(", ", l); }

    private static JPanel box(boolean strong, String title, String text, Ui.Tone[] tones, String... badges) {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setBackground(UIManager.getColor("TextField.background"));
        Color line = strong ? Ui.accent() : UIManager.getColor("Component.borderColor");
        p.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(line, strong ? 2 : 1),
            BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        List<Component> head = new ArrayList<>(List.of(Ui.bold(title), Ui.label(text)));
        for (int i = 0; i < badges.length; i++) {
            if (badges[i] == null) continue;
            JLabel b = Ui.label(badges[i]);
            b.setOpaque(true);
            b.setBackground(Ui.back(tones[i]));
            b.setForeground(Ui.ink(tones[i]));
            b.setBorder(BorderFactory.createEmptyBorder(1, 7, 1, 7));
            head.add(b);
        }
        p.add(Ui.row(head.toArray(Component[]::new)), BorderLayout.NORTH);
        return p;
    }

    private static JComponent part(KeyStructure.Part x, boolean primary, boolean forMessage) {
        JPanel p = box(x.used(), primary ? "Primary key" : "Subkey", x.algorithm() + ", " + x.size(),
            new Ui.Tone[] {x.postQuantum() ? Ui.Tone.GOOD : Ui.Tone.WARN, Ui.Tone.BAD, Ui.Tone.BAD, Ui.Tone.PLAIN},
            x.postQuantum() ? "post-quantum" : "classical", x.deprecated() ? "deprecated" : null, x.status().equals("VALID") ? null : lower(x.status()),
            x.used() ? forMessage ? "used for this message" : "used for messages" : null);
        DateFormat df = DateFormat.getDateInstance(DateFormat.MEDIUM);
        JTextArea f = Ui.text(KeyInfo.pretty(x.fingerprint()));
        f.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, f.getFont().getSize()));
        p.add(f);
        p.add(KeysPage.table(List.of(new String[] {"Purpose", x.purpose()}, new String[] {"Version", "" + x.version()},
            new String[] {"Created", df.format(x.created())},
            new String[] {"Expires", x.expires() == null ? "Never" : df.format(x.expires())},
            new String[] {"Why", x.reason()}, new String[] {"Check", x.check()})), BorderLayout.SOUTH);
        return p;
    }

    private static JComponent name(KeyStructure.Name n) {
        JPanel p = box(false, "Name", n.text(), new Ui.Tone[] {Ui.Tone.PLAIN, Ui.Tone.BAD}, n.main() ? "main" : null,
            n.status().equals("VALID") ? null : lower(n.status()));
        if (n.certifications().isEmpty()) return p;
        Ui.Column c = new Ui.Column();
        for (KeyStructure.Certification x : n.certifications()) {
            c.put(Ui.hint("Certified by " + x.name() + " (" + x.by().substring(0, 16) + ") on "
                + DateFormat.getDateInstance(DateFormat.MEDIUM).format(x.made()) + (x.exportable() ? "" : ", private")));
        }
        p.add(c);
        return p;
    }

    private static String lower(String s) { return s.toLowerCase(Locale.ROOT); }

    // ---- names and subkeys ----------------------------------------------------------------------------------

    private interface Rows { void fill(Ui.Column c, KeyInfo k, KeyStructure s, Runnable[] next); }

    /** Lists parts of a key; whatever is chosen opens its own dialog, and the list comes back afterwards. */
    private void manage(String title, String fpr, String hint, Rows rows) {
        while (true) {
            Runnable[] next = new Runnable[1];
            Ui.Column c = new Ui.Column().put(Ui.hint(hint));
            try {
                rows.fill(c, ring.get(fpr), ring.inspect(fpr), next);
            } catch (HexadException e) {
                Ui.problem(owner, e);
                return;
            }
            c.end();
            Ui.big(owner, title, c, null, null);
            if (next[0] == null) return;
            next[0].run();
        }
    }

    private static JButton act(String text, Runnable[] next, Runnable job) {
        JButton[] b = new JButton[1];
        b[0] = Ui.button(text, () -> {
            next[0] = job;
            SwingUtilities.getWindowAncestor(b[0]).dispose();
        });
        return b[0];
    }

    private boolean change(String title, KeyInfo k, JComponent body, String ok, java.util.function.Function<char[], Ui.Submit> s) {
        JPasswordField pass = Ui.secret();
        Ui.Column c = new Ui.Column();
        if (k.passphraseProtected()) c.put(Ui.field("Passphrase", pass));
        return Ui.dialog(owner, title, c.put(body), ok, () -> s.apply(pass.getPassword()).run());
    }

    void names(KeyInfo key) {
        String f = key.fingerprint();
        manage("Names", f, "Send your public key to your contacts again after a change.", (c, k, s, next) -> {
            for (KeyStructure.Name n : s.names()) {
                boolean on = n.status().equals("VALID");
                c.put(row(n.text(), n.main() ? "Main name" : on ? "" : lower(n.status()),
                    on && !n.main() ? act("Make main…", next, () -> change("Make this the main name", k, Ui.text(n.text()),
                        "Change", p -> () -> ring.addName(f, p, n.text(), true))) : null,
                    on ? act("Revoke name…", next, () -> change("Revoke this name", k, Ui.note(Ui.Tone.WARN, n.text(),
                        "Others will see that this name no longer belongs to your key."), "Revoke",
                        p -> () -> ring.revokeName(f, p, n.text()))) : null));
            }
            c.put(Ui.row(act("Add a name…", next, () -> {
                JTextField name = new JTextField();
                JTextField mail = new JTextField();
                JCheckBox main = new JCheckBox("Make it the main name");
                change("Add a name", k, new Ui.Column().put(Ui.field("Name", name)).put(Ui.field("Email (optional)", mail))
                    .put(main), "Add", p -> () -> ring.addName(f, p, userId(name, mail), main.isSelected()));
            })));
        });
    }

    static String userId(JTextField name, JTextField mail) throws HexadException {
        String n = name.getText().trim().replaceAll("[<>]", "");
        String m = mail.getText().trim().replaceAll("[<>]", "");
        if (n.isEmpty()) throw Ui.invalid("Enter a name for the key.");
        return m.isEmpty() ? n : n + " <" + m + ">";
    }

    void subkeys(KeyInfo key) {
        String f = key.fingerprint();
        manage("Subkeys", f, "Subkeys do the daily work of signing and encrypting. Send your public key to your contacts "
            + "again after a change.", (c, k, s, next) -> {
                for (KeyStructure.Part x : s.parts().subList(1, s.parts().size())) {
                    boolean on = x.status().equals("VALID");
                    boolean gone = x.status().equals("REVOKED") || x.status().equals("INVALID");
                    String id = x.fingerprint();
                    c.put(row(x.algorithm() + " (" + x.purpose() + ")", KeyInfo.pretty(id.substring(0, 16)) + ", "
                        + lower(x.status()) + (x.expires() == null ? "" : ", expires "
                            + DateFormat.getDateInstance(DateFormat.MEDIUM).format(x.expires())),
                        on ? act("Replace…", next, () -> add(k, x)) : null,
                        gone ? null : act("Change expiry…", next, () -> {
                            JTextField until = KeysPage.dateField(x.expires());
                            change("Change expiry", k, Ui.field("Expiry date", until), "Change",
                                p -> () -> ring.setSubkeyExpiry(f, p, id, KeysPage.date(until)));
                        }),
                        gone ? null : act("Revoke subkey…", next, () -> {
                            JComboBox<String> why = KeysPage.reasons();
                            JTextField note = new JTextField();
                            change("Revoke this subkey", k, new Ui.Column().put(Ui.note(Ui.Tone.WARN, "This cannot be undone",
                                "Nobody will use this subkey for new messages. It still opens old ones."))
                                .put(Ui.field("Reason", why)).put(Ui.field("Note for others (optional)", note)), "Revoke",
                                p -> () -> ring.revokeSubkey(f, p, id, why.getSelectedIndex() == 1, note.getText()));
                        })));
                }
                c.put(Ui.row(act("Add a subkey…", next, () -> add(k, null))));
            });
    }

    private void add(KeyInfo k, KeyStructure.Part old) {
        JComboBox<PartType> type = new JComboBox<>(Stream.of(PartType.values()).filter(t -> t.allowedIn(k.version()))
            .toArray(PartType[]::new));
        type.setRenderer((l, t, i, sel, focus) -> {
            JLabel r = Ui.label(t.label + (t.signs ? " (signs)" : " (encrypts)"));
            r.setOpaque(i >= 0);
            r.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
            r.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            r.setForeground(sel && i >= 0 ? l.getSelectionForeground() : l.getForeground());
            return r;
        });
        JTextField until = KeysPage.dateField(null);
        Ui.Column c = new Ui.Column();
        if (old != null) {
            c.put(Ui.text("The new subkey takes the place of " + old.algorithm() + ", "
                + KeyInfo.pretty(old.fingerprint().substring(0, 16)) + ". The old one is revoked but still opens old messages."));
        }
        c.put(Ui.field("Type", type)).put(Ui.field("Expiry date (optional)", until));
        change(old == null ? "Add a subkey" : "Replace a subkey", k, c, old == null ? "Add" : "Replace", p -> () ->
            ring.addSubkey(k.fingerprint(), p, (PartType) type.getSelectedItem(), KeysPage.date(until),
                old == null ? null : old.fingerprint()));
    }

    private static JPanel row(String title, String sub, Component... actions) {
        JPanel p = new JPanel(new BorderLayout(12, 0));
        p.setOpaque(false);
        Ui.Column t = new Ui.Column();
        t.put(Ui.text(title));
        if (!sub.isEmpty()) t.put(Ui.hint(sub));
        p.add(t);
        p.add(Ui.row(actions), BorderLayout.SOUTH);
        p.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, UIManager.getColor("Component.borderColor")));
        return p;
    }

    // ---- revocation certificate and certification -----------------------------------------------------------

    /** The certificate, or null if cancelled. */
    String certificate(KeyInfo k) {
        String[] made = new String[1];
        Ui.Column c = new Ui.Column().put(Ui.text("With this file you can withdraw your key even if you lose it or forget "
            + "the passphrase: import the file, then send the revoked key to your contacts."))
            .put(Ui.note(Ui.Tone.WARN, "Keep it apart from the key", "Anyone who gets it can withdraw your key."));
        return change("Revocation certificate", k, c, "Save", p -> () -> made[0] = ring.revocationCertificate(k.fingerprint(), p))
            ? made[0] : null;
    }

    /** Own keys that can vouch for others. */
    List<KeyInfo> certifiers() {
        return ring.list().stream().filter(k -> k.secret() && k.status() == KeyInfo.Status.VALID).toList();
    }

    boolean certify(KeyInfo k) {
        JComboBox<KeyInfo> signer = new JComboBox<>(certifiers().toArray(KeyInfo[]::new));
        Ui.plainText(signer);
        List<String> all = new ArrayList<>(List.of("All names"));
        all.addAll(k.userIds());
        JComboBox<String> name = new JComboBox<>(all.toArray(String[]::new));
        Ui.plainText(name);
        JPasswordField pass = Ui.secret();
        JPanel passField = Ui.field("Passphrase", pass);
        JCheckBox open = new JCheckBox("Others may see it");
        JCheckBox undo = new JCheckBox("Withdraw my earlier statement instead");
        undo.addActionListener(e -> { name.setEnabled(!undo.isSelected()); open.setEnabled(!undo.isSelected()); });
        signer.addActionListener(e -> {
            passField.setVisible(((KeyInfo) signer.getSelectedItem()).passphraseProtected());
            SwingUtilities.getWindowAncestor(signer).pack();
        });
        passField.setVisible(((KeyInfo) signer.getSelectedItem()).passphraseProtected());
        Ui.Column c = new Ui.Column().put(Ui.text("You state with your key that this key belongs to the person it names. "
            + "Compare the whole fingerprint first:")).put(KeysPage.fingerprint(k.fingerprint())).put(Ui.field("Name", name))
            .put(Ui.field("Certify as", signer)).put(passField).put(open)
            .put(Ui.hint("Otherwise the statement stays on this computer and is not part of the exported key.")).put(undo);
        return Ui.dialog(owner, "Certify this key", c, "Certify", () -> {
            String by = ((KeyInfo) signer.getSelectedItem()).fingerprint();
            if (undo.isSelected()) ring.withdraw(k.fingerprint(), by, pass.getPassword());
            else ring.certify(k.fingerprint(), name.getSelectedIndex() == 0 ? null : (String) name.getSelectedItem(), by,
                pass.getPassword(), open.isSelected());
        });
    }

    /** Size for the dialogs with long content. */
    static final Dimension BIG = new Dimension(760, 560);
}
