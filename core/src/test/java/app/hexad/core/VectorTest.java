package app.hexad.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The official sample data from RFC 9980 (post-quantum) and RFC 9580 (v6). */
class VectorTest {
    static final Path DIR = Path.of("../interop/vectors");
    @TempDir File tmp;

    static byte[] vec(String prefix) throws Exception {
        String[] p = prefix.split("/");
        try (DirectoryStream<Path> s = Files.newDirectoryStream(DIR.resolve(p[0]), p[1] + "*.asc")) {
            return Files.readAllBytes(s.iterator().next());
        }
    }

    static ByteArrayInputStream in(byte[] b) { return new ByteArrayInputStream(b); }

    @ParameterizedTest
    @CsvSource({"1,3", "2,3", "2,4", "3,3", "4,3", "5,3"})
    void rfc9980Messages(int set, int msg) throws Exception {
        Keyring r = new Keyring(tmp);
        KeyInfo k = r.importKeys(in(vec("rfc9980/a." + set + ".1"))).get(0);
        assertEquals(KeyInfo.Status.VALID, k.status());
        assertTrue(k.postQuantumEncryption());
        assertEquals(set >= 3, k.postQuantumSigning());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DecryptResult d = new Engine(r).decrypt(in(vec("rfc9980/a." + set + "." + msg)), out, null, null);
        assertEquals("Testing\n", out.toString(StandardCharsets.UTF_8));
        assertTrue(d.encrypted());
        assertTrue(d.postQuantumEncryption());
        assertEquals(1, d.signatures().size());
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, d.signatures().get(0).status(),
            d.signatures().toString());
    }

    @ParameterizedTest
    @CsvSource({"3,4", "4,4", "5,4", "6,3", "7,3"})
    void rfc9980DetachedSignatures(int set, int sig) throws Exception {
        Keyring r = new Keyring(tmp);
        r.importKeys(in(vec("rfc9980/a." + set + ".2")));
        Engine e = new Engine(r);
        byte[] s = vec("rfc9980/a." + set + "." + sig);
        List<SignatureResult> ok = e.verifyDetached(in("Testing\n".getBytes()), s);
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, ok.get(0).status(), ok.toString());
        assertTrue(ok.get(0).postQuantum());
        assertEquals(SignatureResult.Status.INVALID,
            e.verifyDetached(in("Testing!".getBytes()), s).get(0).status());
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3, 4, 5, 6, 7})
    void rfc9980SecretAndPublicAgree(int set) throws Exception {
        Keyring r = new Keyring(tmp);
        KeyInfo pub = r.importKeys(in(vec("rfc9980/a." + set + ".2"))).get(0);
        KeyInfo sec = r.importKeys(in(vec("rfc9980/a." + set + ".1"))).get(0);
        assertFalse(pub.secret());
        assertTrue(sec.secret());
        assertEquals(pub.fingerprint(), sec.fingerprint());
        assertEquals(1, r.list().size());
    }

    @Test void rfc9580Samples() throws Exception {
        Keyring r = new Keyring(tmp);
        Engine e = new Engine(r);
        KeyInfo k = r.importKeys(in(vec("rfc9580/a.4"))).get(0);
        assertEquals("CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9", k.fingerprint());
        String clear = new String(vec("rfc9580/a.6"), StandardCharsets.UTF_8);
        Engine.CleartextResult c = e.verifyCleartext(clear);
        assertTrue(c.signatures().get(0).status().isValid(), c.toString());
        assertTrue(c.text().contains("- tofu"), c.text());
        assertEquals(SignatureResult.Status.INVALID,
            e.verifyCleartext(clear.replace("tofu", "t0fu")).signatures().get(0).status());
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        assertTrue(e.decrypt(in(vec("rfc9580/a.7")), o, null, null).signatures().get(0).status().isValid());
        o.reset();
        assertFalse(e.decrypt(in(vec("rfc9580/a.8.5")), o, null, null).postQuantumEncryption());
        assertEquals("Hello, world!", o.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"a.9.5", "a.10.5", "a.11.5", "a.12.1", "a.12.2", "a.12.3"})
    void rfc9580PasswordMessages(String v) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        new Engine(new Keyring(tmp)).decrypt(in(vec("rfc9580/" + v)), o, null, "password".toCharArray());
        assertEquals("Hello, world!", o.toString());
    }

    @Test void rfc9580LockedKey() throws Exception {
        Keyring r = new Keyring(tmp);
        KeyInfo k = r.importKeys(in(vec("rfc9580/a.5"))).get(0);
        assertTrue(k.passphraseProtected());
        Engine e = new Engine(r);
        HexadException x = assertThrows(HexadException.class,
            () -> e.signCleartext("x", k.fingerprint(), "nope".toCharArray()));
        assertEquals(HexadException.Kind.BAD_PASSPHRASE, x.kind);
        assertNotNull(e.signCleartext("x", k.fingerprint(), "correct horse battery staple".toCharArray()));
    }

    /** Mallory bound Alice's signing subkey to her own certificate; Alice's signature must not become Mallory's. */
    @ParameterizedTest
    @ValueSource(strings = {"no-back-signature", "foreign-back-signature"})
    void stolenSigningSubkeyIsNotAccepted(String name) throws Exception {
        Keyring r = new Keyring(tmp);
        KeyInfo k = r.importKeys(in(Files.readAllBytes(DIR.resolve("hostile/" + name + ".asc")))).get(0);
        assertTrue(k.subkeys().stream().noneMatch(s -> s.signs() && s.usable()), k.toString());
        SignatureResult s = new Engine(r).verifyDetached(in("idea".getBytes()),
            Files.readAllBytes(DIR.resolve("hostile/" + name + ".sig"))).get(0);
        assertEquals(SignatureResult.Status.INVALID, s.status(), s.toString());
    }

    @Test void decompressionBombStopsAtTheLimit() throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        org.bouncycastle.openpgp.PGPCompressedDataGenerator c =
            new org.bouncycastle.openpgp.PGPCompressedDataGenerator(org.bouncycastle.bcpg.CompressionAlgorithmTags.ZIP);
        try (java.io.OutputStream co = c.open(bo);
             java.io.OutputStream lo = new org.bouncycastle.openpgp.PGPLiteralDataGenerator()
                 .open(co, 'b', "", 40L << 20, new java.util.Date())) {
            lo.write(new byte[40 << 20]);
        }
        byte[] bomb = bo.toByteArray();
        assertTrue(bomb.length < 100_000);
        Engine e = new Engine(new Keyring(tmp));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        e.decrypt(in(bomb), out, null, null);
        assertEquals(40 << 20, out.size());
        e.maxPlain = 10 << 20;
        assertThrows(HexadException.class, () -> e.decrypt(in(bomb), new ByteArrayOutputStream(), null, null));
    }
}
