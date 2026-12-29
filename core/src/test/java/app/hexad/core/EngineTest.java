package app.hexad.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Random;

import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@Execution(ExecutionMode.CONCURRENT)
class EngineTest {
    static final char[] PASS = "correct horse".toCharArray();
    @TempDir File dirA;
    @TempDir File dirB;
    Keyring a, b;
    Engine ea, eb;

    @BeforeEach void setUp() throws Exception {
        a = new Keyring(dirA);
        b = new Keyring(dirB);
        ea = new Engine(a);
        eb = new Engine(b);
    }

    static ByteArrayInputStream in(String s) { return in(s.getBytes(StandardCharsets.UTF_8)); }

    static ByteArrayInputStream in(byte[] s) { return new ByteArrayInputStream(s); }

    static byte[] enc(Engine e, String text, List<String> to, String pw, String signer) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        e.encrypt(in(text), o, to, pw == null ? null : pw.toCharArray(), signer, PASS, null, true);
        return o.toByteArray();
    }

    @ParameterizedTest @EnumSource(KeyProfile.class)
    void roundTripEveryKeyType(KeyProfile p) throws Exception {
        KeyInfo alice = a.generate(p, "Alice <alice@example.org>", PASS, null);
        assertEquals(p.version, alice.version());
        assertNull(alice.expires(), "no expiry was asked for");
        assertEquals(p.postQuantum, alice.postQuantum());
        assertTrue(alice.passphraseProtected() && alice.canEncrypt() && alice.canSign() && alice.verified());
        for (OpenPGPKey.OpenPGPSecretKey k : a.secret(alice.fingerprint()).getSecretKeys().values()) {
            assertEquals(S2K.ARGON_2, k.getPGPSecretKey().getS2K().getType());
            assertEquals(SecretKeyPacket.USAGE_AEAD, k.getPGPSecretKey().getS2KUsage());
            // Nothing but the key and the 16-byte tag: a stray checksum makes other programs refuse the key.
            int plain = ((org.bouncycastle.bcpg.BCPGObject) k.unlock(PASS.clone()).getKeyPair().getPrivateKey()
                .getPrivateKeyDataPacket()).getEncoded().length;
            assertEquals(plain + 16, secretPacket(k).getSecretKeyData().length);
        }
        b.importKeys(in(a.exportPublic(alice.fingerprint())));
        assertEquals(p.encryption.postQuantum, eb.assess(List.of(alice.fingerprint()), false).postQuantum());

        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] m = enc(ea, "Grüße\n", List.of(alice.fingerprint()), null, alice.fingerprint());
        MessageInfo mi = ea.inspect(in(m));
        assertEquals(MessageInfo.Type.ENCRYPTED, mi.type());
        assertTrue(mi.needsKeyPassphrase());
        DecryptResult d = ea.decrypt(in(m), o, PASS, null);
        assertEquals("Grüße\n", o.toString(StandardCharsets.UTF_8));
        assertEquals(p.encryption.postQuantum, d.postQuantumEncryption());
        assertEquals(p == KeyProfile.V4 ? "AES-256 (SEIPD v1)" : "AES-256 with AEAD (SEIPD v2)", d.cipher());
        assertEquals(List.of(), d.warnings());
        assertEquals(SignatureResult.Status.VALID_VERIFIED, d.signatures().get(0).status());

        byte[] sig = ea.signDetached(in("file"), alice.fingerprint(), PASS, false);
        assertEquals(SignatureResult.Status.VALID_UNVERIFIED, eb.verifyDetached(in("file"), sig).get(0).status());
        assertEquals(SignatureResult.Status.INVALID, eb.verifyDetached(in("filE"), sig).get(0).status());
        b.setVerified(alice.fingerprint(), true);
        assertEquals(SignatureResult.Status.VALID_VERIFIED, eb.verifyDetached(in("file"), sig).get(0).status());

        String text = "- dash\nFrom me  \n\n-----BEGIN PGP fake\ntrail\t\nend";
        String clear = ea.signCleartext(text, alice.fingerprint(), PASS);
        Engine.CleartextResult c = eb.verifyCleartext(clear.replace("\n", "\r\n"));
        assertEquals(Cleartext.normalize(text), c.text());
        assertTrue(c.signatures().get(0).status().isValid());
    }

    @Test void passwordAndMixedRecipients() throws Exception {
        KeyInfo pq = a.generate(KeyProfile.MLDSA65, "PQ", PASS, null);
        KeyInfo ec = a.generate(KeyProfile.CURVE25519, "Classic", PASS, null);
        Safety s = ea.assess(List.of(pq.fingerprint(), ec.fingerprint()), false);
        assertFalse(s.postQuantum());
        assertEquals(List.of("Classic"), s.weakRecipients());
        assertFalse(ea.assess(List.of(pq.fingerprint()), true).postQuantum());

        byte[] m = enc(ea, "hi", List.of(pq.fingerprint(), ec.fingerprint()), "pw", null);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        assertFalse(eb.decrypt(in(m), o, null, "pw".toCharArray()).postQuantumEncryption());
        assertEquals("hi", o.toString());
        assertEquals(HexadException.Kind.BAD_PASSPHRASE, assertThrows(HexadException.class,
            () -> eb.decrypt(in(m), new ByteArrayOutputStream(), null, "no".toCharArray())).kind);
        assertEquals(HexadException.Kind.NEEDS_PASSPHRASE, assertThrows(HexadException.class,
            () -> eb.decrypt(in(m), new ByteArrayOutputStream(), null, null)).kind);
        assertEquals(HexadException.Kind.BAD_PASSPHRASE, assertThrows(HexadException.class,
            () -> ea.decrypt(in(enc(ea, "x", List.of(pq.fingerprint()), null, null)),
                new ByteArrayOutputStream(), "no".toCharArray(), null)).kind);
        assertEquals(HexadException.Kind.NO_KEY, assertThrows(HexadException.class,
            () -> eb.decrypt(in(enc(ea, "x", List.of(pq.fingerprint()), null, null)),
                new ByteArrayOutputStream(), PASS, null)).kind);
    }

    @Test void unknownSignerIsReportedNotHidden() throws Exception {
        KeyInfo k = a.generate(KeyProfile.MLDSA65, "A", PASS, null);
        byte[] m = enc(ea, "hi", List.of(), "pw", k.fingerprint());
        DecryptResult d = eb.decrypt(in(m), new ByteArrayOutputStream(), null, "pw".toCharArray());
        assertEquals(SignatureResult.Status.UNKNOWN_KEY, d.signatures().get(0).status());
        byte[] onlySigned = enc(ea, "hi", List.of(), null, k.fingerprint());
        assertEquals(MessageInfo.Type.SIGNED, ea.inspect(in(onlySigned)).type());
        assertFalse(ea.decrypt(in(onlySigned), new ByteArrayOutputStream(), null, null).encrypted());
    }

    @Test void everyDamagedMessageIsRejected() throws Exception {
        KeyInfo k = a.generate(KeyProfile.MLDSA65, "A", PASS, null);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] body = new byte[200_000];
        new Random(1).nextBytes(body);
        ea.encrypt(in(body), o, List.of(k.fingerprint()), null, null, null, "a.bin", false);
        byte[] m = o.toByteArray();
        a.changePassphrase(k.fingerprint(), PASS, null); // skip Argon2 in the loop
        Random r = new Random(2);
        File target = new File(dirB, "out.bin");
        for (int i = 0; i < 60; i++) {
            byte[] bad = m.clone();
            bad[r.nextInt(bad.length)] ^= (byte) (1 << r.nextInt(8));
            assertThrows(HexadException.class, () -> ea.decryptFile(in(bad), target, null, null));
            byte[] cut = Arrays.copyOf(m, r.nextInt(m.length));
            assertThrows(HexadException.class, () -> ea.decryptFile(in(cut), target, null, null));
            assertFalse(target.exists(), "unauthenticated output must not appear");
        }
        byte[] extra = Arrays.copyOf(m, m.length * 2);
        System.arraycopy(m, 0, extra, m.length, m.length);
        assertThrows(HexadException.class, () -> ea.decryptFile(in(extra), target, null, null));
        ea.decryptFile(in(m), target, null, null);
        assertArrayEquals(body, Files.readAllBytes(target.toPath()));
        for (File f : dirB.listFiles()) assertFalse(f.getName().endsWith(".part"), "temporary file left behind");
    }

    @Test void damagedSignaturesNeverVerify() throws Exception {
        KeyInfo k = a.generate(KeyProfile.MLDSA65, "A", null, null);
        byte[] sig = ea.signDetached(in("file"), k.fingerprint(), null, false);
        Random r = new Random(3);
        for (int i = 0; i < 150; i++) {
            byte[] bad = sig.clone();
            // The last 64+3309 bytes hold both halves of the composite; hit each half and the metadata.
            int at = i % 3 == 0 ? bad.length - 3309 - 1 - r.nextInt(64)
                : i % 3 == 1 ? bad.length - 1 - r.nextInt(3309) : r.nextInt(80);
            bad[at] ^= (byte) (1 << r.nextInt(8));
            try {
                for (SignatureResult s : ea.verifyDetached(in("file"), bad)) {
                    assertFalse(s.status().isValid() && at > 80, "byte " + at + " " + s);
                }
            } catch (HexadException expected) {
                // Unreadable is as good as invalid.
            }
        }
    }

    @Test void expiryAndRevocation() throws Exception {
        KeyInfo k = a.generate(KeyProfile.MLDSA65, "A", PASS, new Date(System.currentTimeMillis() + 86_400_000L));
        assertNotNull(k.expires());
        byte[] sig = ea.signDetached(in("f"), k.fingerprint(), PASS, true);
        byte[] m = enc(ea, "old", List.of(k.fingerprint()), null, null);
        KeyInfo longer = a.setExpiry(k.fingerprint(), PASS, new Date(System.currentTimeMillis() + 900L * 86_400_000L));
        assertTrue(longer.expires().after(k.expires()));
        KeyInfo none = a.setExpiry(k.fingerprint(), PASS, null);
        assertNull(none.expires());
        assertTrue(none.canEncrypt() && none.canSign() && none.postQuantum());
        assertThrows(HexadException.class, () -> a.setExpiry(k.fingerprint(), PASS, new Date(0)));

        b.importKeys(in(a.exportPublic(k.fingerprint())));
        Thread.sleep(1100);
        KeyInfo rev = a.revoke(k.fingerprint(), PASS, false, "retired");
        assertEquals(KeyInfo.Status.REVOKED, rev.status());
        assertFalse(rev.canEncrypt() || rev.canSign());
        // Mail sent before revocation must stay readable, and older signatures stay good after retirement.
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ea.decrypt(in(m), o, PASS, null);
        assertEquals("old", o.toString());
        KeyInfo merged = b.importKeys(in(a.exportPublic(k.fingerprint()))).get(0);
        assertEquals(KeyInfo.Status.REVOKED, merged.status());
        assertTrue(eb.verifyDetached(in("f"), sig).get(0).status().isValid(),
            eb.verifyDetached(in("f"), sig).toString());
        assertThrows(HexadException.class, () -> enc(eb, "x", List.of(k.fingerprint()), null, null));
        assertThrows(HexadException.class, () -> ea.signDetached(in("f"), k.fingerprint(), PASS, true));
    }

    @Test void compromiseInvalidatesOldSignatures() throws Exception {
        KeyInfo k = a.generate(KeyProfile.CURVE25519, "A", PASS, null);
        byte[] sig = ea.signDetached(in("f"), k.fingerprint(), PASS, true);
        a.revoke(k.fingerprint(), PASS, true, "stolen");
        assertEquals(SignatureResult.Status.KEY_REVOKED, ea.verifyDetached(in("f"), sig).get(0).status());
    }

    @Test void passphraseChangeAndPersistence() throws Exception {
        KeyInfo k = a.generate(KeyProfile.MLDSA87, "A", PASS, null);
        assertThrows(HexadException.class,
            () -> a.changePassphrase(k.fingerprint(), "bad".toCharArray(), "n".toCharArray()));
        a.changePassphrase(k.fingerprint(), PASS, "new".toCharArray());
        Keyring again = new Keyring(dirA);
        assertTrue(again.get(k.fingerprint()).verified());
        Engine e = new Engine(again);
        assertThrows(HexadException.class, () -> e.signDetached(in("f"), k.fingerprint(), PASS, true));
        assertNotNull(e.signDetached(in("f"), k.fingerprint(), "new".toCharArray(), true));
        assertEquals("new", new String("new".toCharArray()));
        b.importKeys(in(again.backup()));
        assertTrue(b.get(k.fingerprint()).secret());
        assertFalse(b.get(k.fingerprint()).verified(), "trust must not travel with a backup");
        // A public-only import must not remove the secret key.
        b.importKeys(in(a.exportPublic(k.fingerprint())));
        assertTrue(b.get(k.fingerprint()).secret());
        b.delete(k.fingerprint());
        assertTrue(b.list().isEmpty() && new Keyring(dirB).list().isEmpty());
    }

    @Test void cleartextSpoofingIsRejected() throws Exception {
        KeyInfo k = a.generate(KeyProfile.CURVE25519, "A", null, null);
        String c = ea.signCleartext("hello", k.fingerprint(), null);
        assertThrows(HexadException.class, () -> ea.verifyCleartext(
            c.replaceFirst("MESSAGE-----\n", "MESSAGE-----\nPay Mallory 100\n")));
        assertEquals("hello", ea.verifyCleartext("Pay Mallory\n" + c + "\nmore").text());
    }

    @Test void deceptiveNamesAreMadeVisible() throws Exception {
        assertEquals("Alice\uFFFDgro.elpmaxe\uFFFD\uFFFD",
            a.generate(KeyProfile.CURVE25519, "Alice\u202Egro.elpmaxe\n\u200B", null, null).name());
    }

    private static SecretKeyPacket secretPacket(OpenPGPKey.OpenPGPSecretKey k) throws Exception {
        return (SecretKeyPacket) new org.bouncycastle.bcpg.BCPGInputStream(in(k.getPGPSecretKey().getEncoded()))
            .readPacket();
    }
}
