package app.hexad.desktop;

import java.util.ArrayList;
import java.util.List;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;

import app.hexad.core.HexadException;
import app.hexad.core.KeyInfo;
import app.hexad.core.MessageOptions;

/** The rarely needed choices when writing, closed until asked for. */
final class MoreOptions extends Ui.Column {
    private static final long serialVersionUID = 1L;

    private record Other(KeyInfo key, JCheckBox on, JPasswordField pass, JPanel passField) { }

    private final boolean signOnly;
    private final JButton toggle = Ui.button("", this::toggle);
    private final Ui.Column body = new Ui.Column();
    private final Ui.Column others = new Ui.Column();
    private final Ui.Column words = new Ui.Column();
    private final transient List<Other> signers = new ArrayList<>();
    private final List<JPasswordField> passwords = new ArrayList<>();
    private final JTextField expires = KeysPage.dateField(null);
    private final JCheckBox hide = new JCheckBox("Do not say who can open it");
    private final JCheckBox pad = new JCheckBox("Hide the exact size", true);
    private final JCheckBox zip = new JCheckBox("Compress");
    private final JCheckBox text = new JCheckBox("Allow other line endings");

    MoreOptions(boolean signOnly) {
        this.signOnly = signOnly;
        put(Ui.row(toggle)).put(body);
        body.put(others).put(Ui.field("Signature expires (optional)", expires));
        if (signOnly) {
            body.put(text).put(Ui.hint("For text files that mail programs or other systems may convert."));
        } else {
            body.put(words).put(Ui.row(Ui.button("Add another password", this::word)));
            body.put(hide).put(Ui.hint("The message no longer names the keys it is for. Recipients with several keys may "
                + "have to try each."));
            body.put(pad).put(Ui.hint("Adds a little random data. Only for recipients whose key supports the newer "
                + "message format."));
            body.put(zip).put(Ui.hint("Smaller, if every recipient accepts it. The size then says something about the "
                + "content."));
        }
        body.setVisible(true);
        toggle();
    }

    private void toggle() {
        body.setVisible(!body.isVisible());
        toggle.setText(body.isVisible() ? "Fewer options" : "More options");
        Ui.refresh(this);
    }

    private void word() {
        JPasswordField f = Ui.secret();
        passwords.add(f);
        words.put(Ui.field("Password " + (passwords.size() + 1), f));
        Ui.refresh(this);
    }

    /** Offers every key except the one chosen as the main signer. What was ticked stays ticked. */
    void signers(List<KeyInfo> mine, KeyInfo first) {
        List<Other> before = List.copyOf(signers);
        signers.clear();
        others.clear();
        for (KeyInfo k : mine) {
            if (first == null || k.fingerprint().equals(first.fingerprint())) continue;
            Other o = before.stream().filter(x -> x.key.fingerprint().equals(k.fingerprint())).findFirst().orElse(null);
            if (o == null) {
                JCheckBox on = Ui.noHtml(new JCheckBox("Also sign as " + k.name() + (k.deprecatedSigning() ? " (deprecated)" : "")));
                JPasswordField pass = Ui.secret();
                JPanel field = Ui.field("Passphrase of " + k.name(), pass);
                on.addActionListener(e -> { field.setVisible(on.isSelected() && k.passphraseProtected()); Ui.refresh(this); });
                field.setVisible(false);
                o = new Other(k, on, pass, field);
            }
            signers.add(o);
            others.put(o.on).put(o.passField);
        }
        expires.setEnabled(first != null);
        Ui.refresh(this);
    }

    boolean text() { return text.isSelected(); }

    /** Read on the event thread, once per file because each gets its own name. */
    MessageOptions options(List<String> to, char[] word, KeyInfo signer, char[] pass) throws HexadException {
        MessageOptions o = new MessageOptions().to(to.toArray(String[]::new));
        if (!signOnly) {
            o.password(word);
            for (JPasswordField f : passwords) o.password(f.getPassword());
        }
        if (signer != null) {
            o.sign(signer.fingerprint(), pass);
            for (Other x : signers) {
                if (x.on.isSelected()) o.sign(x.key.fingerprint(), x.key.passphraseProtected() ? x.pass.getPassword() : null);
            }
            o.signatureExpires = KeysPage.date(expires);
        }
        o.hideRecipients = hide.isSelected();
        o.hideSize = pad.isSelected();
        o.compress = zip.isSelected();
        return o;
    }
}
