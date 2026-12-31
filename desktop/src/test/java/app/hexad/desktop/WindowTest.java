package app.hexad.desktop;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.GraphicsEnvironment;
import java.awt.Window;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.function.Predicate;

import javax.imageio.ImageIO;
import javax.swing.AbstractButton;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import app.hexad.core.KeyInfo;
import app.hexad.core.Keyring;

/** Operates the real window. Needs a display, for example: xvfb-run gradle :desktop:test */
class WindowTest {
    private static final long WAIT = 20_000;
    @TempDir Path dir;
    private MainWindow w;

    private static <T> T edt(Callable<T> c) throws Exception {
        FutureTask<T> t = new FutureTask<>(c);
        SwingUtilities.invokeLater(t);
        return t.get();
    }

    private static Component find(Container in, Predicate<Component> p) {
        for (Component c : in.getComponents()) {
            if (!c.isVisible()) continue;
            if (p.test(c)) return c;
            if (c instanceof Container k) {
                Component r = find(k, p);
                if (r != null) return r;
            }
        }
        return null;
    }

    /** Finds in the topmost dialog, or in the main window if there is none. */
    private Component look(Predicate<Component> p) throws Exception {
        return edt(() -> {
            Window top = w;
            for (Window x : Window.getWindows()) if (x instanceof JDialog && x.isShowing()) top = x;
            return find(top, p);
        });
    }

    private Component await(String what, Predicate<Component> p) throws Exception {
        long end = System.currentTimeMillis() + WAIT;
        while (System.currentTimeMillis() < end) {
            Component c = look(p);
            if (c != null) return c;
            Thread.sleep(40);
        }
        shot("failure");
        throw new AssertionError("never appeared: " + what);
    }

    private void click(String text) throws Exception {
        AbstractButton b = (AbstractButton) await("button " + text, c -> c instanceof AbstractButton a && a.isEnabled()
            && text.equals(a.getText()));
        SwingUtilities.invokeLater(b::doClick);
        edt(() -> null);
    }

    private void type(String field, String text) throws Exception {
        JTextComponent f = (JTextComponent) await("field " + field, c -> c instanceof JTextComponent
            && field.equals(c.getAccessibleContext().getAccessibleName()));
        edt(() -> { f.setText(text); return null; });
    }

    private String see(String part) throws Exception {
        JTextComponent c = (JTextComponent) await("text " + part, x -> x instanceof JTextComponent t
            && t.getText().contains(part));
        return edt(c::getText);
    }

    private void noDialog() throws Exception {
        long end = System.currentTimeMillis() + WAIT;
        while (edt(() -> { for (Window x : Window.getWindows()) if (x instanceof JDialog && x.isShowing()) return true; return false; })) {
            if (System.currentTimeMillis() > end) { shot("failure"); throw new AssertionError("dialog stayed open"); }
            Thread.sleep(40);
        }
    }

    private void choose(File f) throws Exception {
        JFileChooser c = (JFileChooser) await("file chooser", x -> x instanceof JFileChooser);
        edt(() -> { c.setSelectedFile(f); return null; });
        SwingUtilities.invokeLater(c::approveSelection);
        Thread.sleep(150);
    }

    private void shot(String name) throws Exception {
        String to = System.getProperty("hexad.shots", "");
        if (to.isEmpty()) return;
        Thread.sleep(300);
        edt(() -> {
            Window top = w;
            for (Window x : Window.getWindows()) if (x instanceof JDialog && x.isShowing()) top = x;
            BufferedImage i = new BufferedImage(top.getWidth() * 2, top.getHeight() * 2, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = i.createGraphics();
            g.scale(2, 2);
            top.printAll(g);
            g.dispose();
            return ImageIO.write(i, "png", new File(to, "swing-" + name + ".png"));
        });
    }

    private KeyInfo key(Keyring r, String name) {
        return r.list().stream().filter(k -> k.name().startsWith(name)).findFirst().orElseThrow();
    }

    @Test
    void everythingWorksInTheWindow() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "needs a display");
        Keyring ring = new Keyring(dir.resolve("keys").toFile());
        w = edt(() -> { MainWindow.theme(false); MainWindow m = new MainWindow(ring); m.setVisible(true); return m; });
        shot("1-empty");

        click("Create my key…");
        type("Name", "Alice");
        type("Email (optional)", "alice@example.org");
        click("Create key");
        see("tick \"Use no passphrase\"");
        type("Passphrase", "correct horse");
        type("Repeat it", "wrong");
        click("Create key");
        see("The two passphrases are different.");
        type("Repeat it", "correct horse");
        shot("2-new");
        click("Create key");
        noDialog();
        KeyInfo alice = key(ring, "Alice");
        assertTrue(alice.postQuantum() && alice.passphraseProtected());
        assertEquals(null, alice.expires());

        // A key whose name tries to be markup must show up as plain text.
        Keyring other = new Keyring(dir.resolve("other").toFile());
        KeyInfo eve = other.generate(app.hexad.core.KeyProfile.V4_P384, "<html><b>Bob</b> <bob@example.org>", null, null);
        click("Import…");
        type("Key text", other.exportPublic(eve.fingerprint()));
        click("Import");
        noDialog();
        await("literal name", c -> c instanceof javax.swing.JLabel l && l.getText() != null
            && l.getText().startsWith("<html><b>Bob") && l.getClientProperty("html") == null);
        click("Mark as verified");
        shot("3-keys");
        KeyInfo bob = ring.generate(app.hexad.core.KeyProfile.V4_P521, "Bobby", null, null);
        assertTrue(ring.get(eve.fingerprint()).verified());

        click("Encrypt");
        // The navigation button and the action share the name, so the action is found by being on the page.
        edt(() -> { w.go("Encrypt"); return null; });
        assertEquals(null, look(c -> c instanceof javax.swing.JPasswordField
            && "Passphrase of the signing key".equals(c.getAccessibleContext().getAccessibleName())));
        type("Text to encrypt", "Grüße, 世界");
        click(ring.get(eve.fingerprint()).name());
        see("These recipients have classical keys");
        click(ring.get(eve.fingerprint()).name());
        click("Alice <alice@example.org>");
        see("Every recipient key resists");
        edt(() -> {
            javax.swing.JComboBox<?> c = (javax.swing.JComboBox<?>) find(w, x -> x instanceof javax.swing.JComboBox);
            c.setSelectedIndex(1);
            return null;
        });
        // The structure of a recipient, on top of the page and without losing the text.
        press("Structure of Alice <alice@example.org>");
        await("mark", c -> c instanceof javax.swing.JLabel l && "used for this message".equals(l.getText()));
        see("Messages are encrypted to this part.");
        see("AES-256 OCB (SEIPD v2)");
        shot("4a-structure");
        click("Remove as recipient");
        noDialog();
        assertFalse(((AbstractButton) look(c -> c instanceof javax.swing.JCheckBox b
            && b.getText().equals("Alice <alice@example.org>"))).isSelected());
        press("Structure of Alice <alice@example.org>");
        click("Add as recipient");
        noDialog();
        see("Every recipient key resists");
        assertEquals("Grüße, 世界", see("Grüße"));

        type("Passphrase of the signing key", "nope");
        action("Encrypt");
        see("Wrong passphrase for this key.");
        type("Passphrase of the signing key", "correct horse");
        action("Encrypt");
        String message = see("-----BEGIN PGP MESSAGE-----");
        shot("4-encrypt");

        Keyring reader = new Keyring(dir.resolve("reader").toFile());
        for (KeyInfo k : ring.list()) reader.importKeys(new java.io.ByteArrayInputStream((k.secret()
            ? ring.exportSecret(k.fingerprint()) : ring.exportPublic(k.fingerprint())).getBytes("UTF-8")));
        click("More options");
        click("Also sign as " + bob.name());
        type("Signature expires (optional)", "2090-01-02");
        click("Do not say who can open it");
        click("Compress");
        type("Password (optional)", "one");
        click("Add another password");
        type("Password 2", "two");
        shot("4b-options");
        action("Encrypt");
        app.hexad.core.Engine engine = new app.hexad.core.Engine(reader);
        long end = System.currentTimeMillis() + WAIT;
        while (true) {
            String m = see("-----BEGIN PGP MESSAGE-----");
            if (!m.equals(message)) {
                assertTrue(engine.inspect(new java.io.ByteArrayInputStream(m.getBytes())).recipients().contains("hidden recipient"));
                var o = new java.io.ByteArrayOutputStream();
                var got = engine.decrypt(new java.io.ByteArrayInputStream(m.getBytes()), o, null, "two".toCharArray());
                assertEquals("Grüße, 世界", o.toString(java.nio.charset.StandardCharsets.UTF_8));
                assertEquals(2, got.signatures().stream().filter(x -> x.status().isValid()).count());
                break;
            }
            assertTrue(System.currentTimeMillis() < end);
            Thread.sleep(50);
        }
        click("Do not say who can open it");
        type("Password (optional)", "");
        type("Password 2", "");
        click("Fewer options");

        edt(() -> { w.go("Decrypt"); return null; });
        type("Message", message);
        type("Passphrase of Alice <alice@example.org>", "correct horse");
        action("Decrypt");
        see("Valid signature from a verified key");
        assertEquals("Grüße, 世界", see("Grüße"));
        shot("5-decrypt");

        // Files: encrypt next to the original, then open the result as if it had been double-clicked.
        byte[] data = new byte[2_000_000];
        new java.util.Random(1).nextBytes(data);
        Path f = dir.resolve("photo.bin");
        Files.write(f, data);
        edt(() -> { w.go("Encrypt"); return null; });
        click("Files");
        click("Choose files…");
        chooseMany(f.toFile());
        action("Encrypt");
        see("photo.bin.pgp");
        shot("6-files");
        Path enc = dir.resolve("photo.bin.pgp");
        assertTrue(Files.size(enc) > data.length);
        SwingUtilities.invokeLater(() -> w.open(enc.toFile()));
        type("Passphrase of Alice <alice@example.org>", "correct horse");
        action("Decrypt");
        File back = dir.resolve("back.bin").toFile();
        choose(back);
        see("back.bin");
        assertArrayEquals(data, Files.readAllBytes(back.toPath()));

        byte[] bad = Files.readAllBytes(enc);
        bad[bad.length / 2] ^= 1;
        Path badFile = dir.resolve("bad.pgp");
        Files.write(badFile, bad);
        SwingUtilities.invokeLater(() -> w.open(badFile.toFile()));
        type("Passphrase of Alice <alice@example.org>", "correct horse");
        action("Decrypt");
        choose(dir.resolve("never.bin").toFile());
        see("damaged or was altered");
        try (var l = Files.list(dir)) {
            assertEquals(List.of(), l.filter(p -> p.getFileName().toString().contains("never")).toList());
        }

        // Detached signature; the signed file next to it is found by name.
        edt(() -> { w.go("Sign"); return null; });
        click("Files");
        click("Choose files…");
        chooseMany(f.toFile());
        type("Passphrase of the signing key", "correct horse");
        action("Sign");
        see("Send each .sig file");
        SwingUtilities.invokeLater(() -> w.open(dir.resolve("photo.bin.sig").toFile()));
        see("It will be checked against");
        action("Verify");
        see("Valid signature from a verified key");

        edt(() -> { w.go("Keys"); return null; });
        select("Alice");
        click("Names…");
        click("Add a name…");
        type("Name", "Alice Work");
        type("Passphrase", "wrong");
        click("Add");
        see("Wrong passphrase");
        type("Passphrase", "correct horse");
        click("Add");
        see("Alice Work");
        shot("7a-names");
        click("Close");
        noDialog();
        click("Subkeys…");
        see("ML-KEM-1024+X448 (encrypt)");
        edt(() -> null);
        shot("7b-subkeys");
        shot("7b-subkeys");
        click("Add a subkey…");
        type("Passphrase", "correct horse");
        click("Add");
        await("three subkeys", c -> c instanceof Container k && count(k, "Replace…") == 3);
        click("Close");
        noDialog();
        assertEquals(3, ring.get(alice.fingerprint()).subkeys().size());
        click("Revocation certificate…");
        type("Passphrase", "correct horse");
        click("Save");
        File rev = dir.resolve("rev.asc").toFile();
        choose(rev);
        noDialog();
        assertTrue(Files.readString(rev.toPath()).contains("BEGIN PGP"));
        select("<html><b>Bob");
        click("Certify…");
        type("Passphrase", "correct horse");
        shot("7c-certify");
        click("Certify");
        noDialog();
        assertEquals(1, ring.inspect(eve.fingerprint()).names().get(0).certifications().size());
        click("Structure…");
        see("Certified by ");
        click("Close");
        noDialog();
        click("Import…");
        type("Key text", other.exportPublic(eve.fingerprint()));
        click("Check the structure first…");
        see("You marked this fingerprint");
        click("Close");
        click("Cancel");
        noDialog();
        select("Alice");
        click("Change expiry…");
        type("Passphrase", "correct horse");
        type("Expiry date", "soon");
        click("Change");
        see("Write the expiry date as year-month-day");
        type("Expiry date", "2040-06-01");
        click("Change");
        noDialog();
        assertTrue(ring.get(alice.fingerprint()).expires().toInstant().toString().startsWith("2040-06-0"));
        click("Change passphrase…");
        type("Current passphrase", "correct horse");
        type("New passphrase", "second");
        type("Repeat it", "second");
        click("Change");
        noDialog();
        click("Revoke…");
        shot("7-revoke");
        type("Passphrase", "second");
        click("Revoke");
        noDialog();
        assertEquals(KeyInfo.Status.REVOKED, ring.get(alice.fingerprint()).status());
        click("Dark appearance");
        see("This key was withdrawn");
        shot("8-dark");
        click("Dark appearance");
        click("Delete…");
        click("Delete");
        noDialog();
        assertFalse(ring.list().stream().anyMatch(k -> k.name().startsWith("Alice")));

        // A key made by 1.1.0 is flagged, warns and still works.
        Path old = Path.of("../interop/vectors/deprecated");
        click("Import…");
        type("Key text", Files.readString(old.resolve("hexad-v4.asc")));
        click("Import");
        noDialog();
        select("Old v4");
        see("Create a new key, send it to your contacts");
        shot("9-deprecated");
        click("Structure…");
        await("badge", c -> c instanceof javax.swing.JLabel l && "deprecated".equals(l.getText()));
        see("this key relies on Ed25519 and Curve25519");
        shot("9b-structure");
        click("Close");
        noDialog();
        edt(() -> { w.go("Encrypt"); return null; });
        click("Text");
        click("Old v4");
        see("Encryption to these keys relies on algorithms");
        edt(() -> {
            javax.swing.JComboBox<?> c = (javax.swing.JComboBox<?>) find(w, x -> x instanceof javax.swing.JComboBox);
            for (int i = 0; i < c.getItemCount(); i++) {
                if (c.getItemAt(i) instanceof KeyInfo k && k.name().equals("Old v4")) c.setSelectedIndex(i);
            }
            return null;
        });
        see("This key signs with a deprecated algorithm");
        shot("9c-encrypt");
        edt(() -> { w.go("Decrypt"); return null; });
        click("Text");
        type("Message", Files.readString(old.resolve("hexad-v4.message.asc")));
        type("Passphrase of Old v4", "correct horse");
        action("Decrypt");
        see("Ed25519 is deprecated");
        see("made by 1.1.0");
        shot("9d-decrypt");
        edt(() -> { w.dispose(); return null; });
    }

    private void select(String name) throws Exception {
        edt(() -> {
            javax.swing.JList<?> l = (javax.swing.JList<?>) find(w, c -> c instanceof javax.swing.JList);
            for (int i = 0; i < l.getModel().getSize(); i++) {
                if (((KeyInfo) l.getModel().getElementAt(i)).name().startsWith(name)) l.setSelectedIndex(i);
            }
            return null;
        });
    }

    private void press(String accessibleName) throws Exception {
        AbstractButton b = (AbstractButton) await("button " + accessibleName, c -> c instanceof AbstractButton
            && accessibleName.equals(c.getAccessibleContext().getAccessibleName()));
        SwingUtilities.invokeLater(b::doClick);
        edt(() -> null);
    }

    private static int count(Container in, String button) {
        int n = 0;
        for (Component c : in.getComponents()) {
            if (c instanceof AbstractButton b && button.equals(b.getText())) n++;
            if (c instanceof Container k) n += count(k, button);
        }
        return n;
    }

    /** The page's own button, not the section button of the same name. */
    private void action(String text) throws Exception {
        AbstractButton b = (AbstractButton) await("action " + text, c -> c instanceof javax.swing.JButton a
            && a.isEnabled() && text.equals(a.getText()));
        SwingUtilities.invokeLater(b::doClick);
        edt(() -> null);
    }

    private void chooseMany(File f) throws Exception {
        JFileChooser c = (JFileChooser) await("file chooser", x -> x instanceof JFileChooser);
        edt(() -> { c.setSelectedFiles(new File[] {f}); return null; });
        SwingUtilities.invokeLater(c::approveSelection);
        noDialog();
    }
}
