package app.hexad.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The less common ways to write a message. */
class MessageTest {
    static final long DAY = 86_400_000L;
    static final char[] PA = "alice".toCharArray();
    static final char[] PB = "bob".toCharArray();
    @TempDir File dirA;
    @TempDir File dirB;
    Keyring a, b;
    Engine ea, eb;
    String alice, old, bob;

    @BeforeEach void setUp() throws Exception {
        a = new Keyring(dirA);
        b = new Keyring(dirB);
        ea = new Engine(a);
        eb = new Engine(b);
        alice = a.generate(KeyProfile.MLDSA65, "Alice", PA, null).fingerprint();
        old = a.generate(KeyProfile.V4_P384, "Alice old", PB, null).fingerprint();
        bob = b.generate(KeyProfile.MLDSA65, "Bob", PB, null).fingerprint();
        a.importKeys(in(b.exportPublic(bob)));
        b.importKeys(in(a.exportPublic(alice)));
        b.importKeys(in(a.exportPublic(old)));
    }

    static ByteArrayInputStream in(String s) { return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)); }

    static byte[] write(Engine e, String text, MessageOptions o) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        e.encrypt(in(text), out, o);
        return out.toByteArray();
    }

    static DecryptResult read(Engine e, byte[] m, String want, char[] keyPass, String password) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DecryptResult r = e.decrypt(new ByteArrayInputStream(m), out, keyPass, password == null ? null : password.toCharArray());
        assertEquals(want, out.toString());
        return r;
    }

    static List<SignatureResult.Status> states(List<SignatureResult> l) {
        return l.stream().map(SignatureResult::status).toList();
    }

    static final SignatureResult.Status OK = SignatureResult.Status.VALID_UNVERIFIED;

    @Test void severalSigners() throws Exception {
        MessageOptions o = new MessageOptions().to(bob).sign(alice, PA).sign(old, PB).sign(alice, PA);
        o.signatureExpires = new Date(System.currentTimeMillis() + 2 * DAY);
        DecryptResult r = read(eb, write(ea, "hi", o), "hi", PB, null);
        assertEquals(List.of(OK, OK), states(r.signatures()));
        assertTrue(r.signatures().get(0).detail().startsWith("It expires on "));
        assertEquals(1, r.signatures().stream().filter(SignatureResult::postQuantum).count());

        MessageOptions s = new MessageOptions().sign(alice, PA).sign(old, PB);
        assertEquals(List.of(OK, OK), states(read(eb, write(ea, "hi", s), "hi", null, null).signatures()));
        byte[] sig = ea.signDetached(in("a\nb\n"), true, s);
        assertEquals(List.of(OK, OK), states(eb.verifyDetached(in("a\r\nb\r\n"), sig)));
        assertFalse(eb.verifyDetached(in("a\nB\n"), sig).get(0).status().isValid());
        s.armor = false;
        sig = ea.signDetached(in("a\nb\n"), false, s);
        assertEquals(List.of(OK, OK), states(eb.verifyDetached(in("a\nb\n"), sig)));
        assertFalse(eb.verifyDetached(in("a\r\nb\r\n"), sig).get(0).status().isValid());
        String clear = ea.signCleartext("text", s);
        assertTrue(clear.contains("Hash: SHA512"));
        assertEquals(List.of(OK, OK), states(eb.verifyCleartext(clear).signatures()));
        s.signatureExpires = new Date(System.currentTimeMillis() - DAY);
        assertThrows(HexadException.class, () -> ea.signCleartext("text", s));
        assertThrows(HexadException.class, () -> ea.signCleartext("text", new MessageOptions()));
    }

    @Test void signatureRunsOut() throws Exception {
        MessageOptions s = new MessageOptions().sign(alice, PA);
        s.signatureExpires = new Date(System.currentTimeMillis() + 2500);
        byte[] sig = ea.signDetached(in("x"), false, s);
        Thread.sleep(3000);
        assertEquals(List.of(SignatureResult.Status.SIGNATURE_EXPIRED), states(eb.verifyDetached(in("x"), sig)));
    }

    @Test void hiddenRecipientsAndPasswords() throws Exception {
        MessageOptions o = new MessageOptions().to(bob, old).sign(alice, PA)
            .password("one".toCharArray());
        o.hideRecipients = true;
        byte[] m = write(ea, "hi", o);
        assertEquals(List.of("hidden recipient", "hidden recipient"), ea.inspect(new ByteArrayInputStream(m)).recipients());
        assertEquals(bob, read(eb, m, "hi", PB, null).decryptedWith());
        // Alice's newer key has another passphrase, which must not get in the way.
        assertEquals(old, read(ea, m, "hi", PB, null).decryptedWith());
        Engine none = new Engine(new Keyring(new File(dirA, "none")));
        read(none, m, "hi", null, "one");
        assertThrows(HexadException.class, () -> read(none, m, "hi", null, "three"));

        o.password("two".toCharArray());
        assertTrue(assertThrows(HexadException.class, () -> write(ea, "hi", o)).getMessage().contains("Only one password"));
        MessageOptions modern = new MessageOptions().password("one".toCharArray()).password("two".toCharArray());
        read(none, write(ea, "hi", modern), "hi", null, "two");
    }

    @Test void signaturesAreBoundToTheirRecipients() throws Exception {
        byte[] m = write(ea, "hi", new MessageOptions().to(bob).sign(alice, PA));
        assertEquals(List.of(OK), states(read(eb, m, "hi", PB, null).signatures()));
        // Bob passes the same signed content on to Carol.
        String carol = b.generate(KeyProfile.MLDSA65, "Carol", null, null).fingerprint();
        byte[] passedOn = Forward.to(b, m, PB, carol);
        Keyring c = new Keyring(new File(dirB, "carol"));
        c.importKeys(in(b.exportSecret(carol)));
        c.importKeys(in(a.exportPublic(alice)));
        assertEquals(List.of(SignatureResult.Status.OTHER_RECIPIENT),
            states(read(new Engine(c), passedOn, "hi", null, null).signatures()));
    }

    @Test void sizeIsHidden() throws Exception {
        assertEquals(256, Padding.rounded(1));
        assertEquals(256, Padding.rounded(256));
        for (long n = 257; n < 1L << 40; n += n / 7 + 1) {
            long r = Padding.rounded(n);
            assertTrue(r >= n && r <= n * 1.12 + 1 && Padding.rounded(r) == r, n + " " + r);
        }
        MessageOptions o = new MessageOptions().to(bob);
        o.armor = false;
        int one = write(ea, "x".repeat(1040), o).length;
        assertEquals(one, write(ea, "x".repeat(1050), o).length);
        read(eb, write(ea, "x".repeat(100_000), o), "x".repeat(100_000), PB, null);
        o.hideSize = false;
        assertEquals(10, write(ea, "x".repeat(1050), o).length - write(ea, "x".repeat(1040), o).length);
    }

    @Test void compressionOnlyIfEveryoneAcceptsIt() throws Exception {
        String text = "again and ".repeat(2000);
        MessageOptions o = new MessageOptions().to(bob, alice).sign(alice, PA);
        o.compress = true;
        byte[] m = write(ea, text, o);
        assertTrue(m.length < text.length() / 2, m.length + " octets");
        assertEquals(List.of(OK), states(read(eb, m, text, PB, null).signatures()));
        // This key does not say that it accepts any.
        File plain = new File("../interop/vectors/rfc9980/a.1.2-transferable-public-key.asc");
        o.recipients.add(a.importKeys(new java.io.FileInputStream(plain)).get(0).fingerprint());
        assertTrue(write(ea, text, o).length > text.length());
    }
}
