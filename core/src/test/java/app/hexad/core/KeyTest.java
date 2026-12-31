package app.hexad.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.TreeSet;

import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Changing keys, certifying them, and describing how they are built. */
@Execution(ExecutionMode.CONCURRENT)
class KeyTest {
    static final char[] PASS = "correct horse".toCharArray();
    static final long DAY = 86_400_000L;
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

    static ByteArrayInputStream in(String s) { return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8)); }

    static byte[] encrypt(Engine e, String to) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        e.encrypt(in("hi"), o, List.of(to), null, null, null, null, false);
        return o.toByteArray();
    }

    static void opens(Engine e, byte[] m) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        e.decrypt(new ByteArrayInputStream(m), o, PASS, null);
        assertEquals("hi", o.toString());
    }

    /** The view must name exactly the parts a message really goes to. */
    static void usedMatchesReality(Keyring r, Engine e, String fpr) throws Exception {
        TreeSet<String> shown = new TreeSet<>();
        for (KeyStructure.Part p : r.inspect(fpr).parts()) {
            if (p.used()) shown.add(p.fingerprint());
            assertEquals(p.used(), p.reason().startsWith("Messages"), p.reason());
            assertFalse(p.reason().equals("Not used."), "no reason given");
        }
        if (shown.isEmpty()) {
            assertThrows(HexadException.class, () -> encrypt(e, fpr));
            assertNull(r.inspect(fpr).encryption());
            return;
        }
        TreeSet<String> real = new TreeSet<>();
        Object o = Pgp.IMPL.pgpObjectFactory(new ByteArrayInputStream(encrypt(e, fpr))).nextObject();
        for (PGPEncryptedData d : (PGPEncryptedDataList) o) {
            for (KeyStructure.Part p : r.inspect(fpr).parts()) {
                if (((PGPPublicKeyEncryptedData) d).getKeyIdentifier().matchesExplicit(
                    new org.bouncycastle.bcpg.KeyIdentifier(p.fingerprint()))) real.add(p.fingerprint());
            }
        }
        assertEquals(real, shown);
    }

    static KeyStructure.Part last(KeyStructure s) { return s.parts().get(s.parts().size() - 1); }

    static HexadException refused(org.junit.jupiter.api.function.Executable x) {
        return assertThrows(HexadException.class, x);
    }

    @ParameterizedTest @EnumSource(KeyProfile.class)
    void structureOfNewKeys(KeyProfile p) throws Exception {
        String f = a.generate(p, "Ann <ann@example.org>", null, null).fingerprint();
        KeyStructure s = a.inspect(f);
        assertEquals(KeyInfo.Status.VALID, s.status());
        assertEquals(3, s.parts().size());
        assertEquals("certify", s.parts().get(0).purpose());
        assertEquals("sign", s.parts().get(1).purpose());
        assertEquals("encrypt", s.parts().get(2).purpose());
        assertTrue(s.parts().stream().allMatch(x -> x.status().equals("VALID") && x.secret() && x.expires() == null
            && x.check().contains("SHA-512")), s.describe());
        assertEquals(!p.encryption.postQuantum ? "AES-256 with a tamper check (SEIPD v1)" : "AES-256 OCB (SEIPD v2)", s.encryption());
        assertEquals(p.encryption.postQuantum, s.problems().isEmpty(), s.problems().toString());
        assertEquals("Ann <ann@example.org>", s.name());
        usedMatchesReality(a, ea, f);
        // The same from a file, without adding it.
        KeyStructure other = b.inspect(in(a.exportPublic(f))).get(0);
        assertEquals(s.parts().get(2).fingerprint(), last(other).fingerprint());
        assertFalse(other.verified() || other.secret());
        assertTrue(b.list().isEmpty());
    }

    @ParameterizedTest @EnumSource(value = KeyProfile.class, names = {"MLDSA65", "V4_P521"})
    void namesAndExpiry(KeyProfile p) throws Exception {
        String f = a.generate(p, "One", PASS, new Date(System.currentTimeMillis() + 30 * DAY)).fingerprint();
        assertNotNull(a.get(f).expires());
        assertEquals(List.of("One", "Two"), a.addName(f, PASS, "Two", false).userIds());
        assertEquals(List.of("Two", "One"), a.addName(f, PASS, "Two", true).userIds());
        assertEquals(List.of("One", "Two"), a.addName(f, PASS, "One", true).userIds());
        assertNotNull(a.get(f).expires(), "a new name must not lose the expiry date");
        assertEquals("AES-256", a.inspect(f).ciphers().get(0), "nor the preferences");
        refused(() -> a.addName(f, PASS, "Two", false));
        refused(() -> a.addName(f, "no".toCharArray(), "Three", false));
        Date later = new Date((System.currentTimeMillis() / 1000 + 90 * 86_400) * 1000);
        assertEquals(later, a.setExpiry(f, PASS, later).expires());
        assertEquals(List.of("Two"), a.revokeName(f, PASS, "One").userIds());
        assertEquals(later, a.get(f).expires());
        refused(() -> a.revokeName(f, PASS, "Two"));
        refused(() -> a.revokeName(f, PASS, "One"));
        assertNull(a.setExpiry(f, PASS, null).expires());
        assertEquals(KeyInfo.Status.VALID, b.importKeys(in(a.exportPublic(f))).get(0).status());
        assertEquals(List.of("Two"), b.get(f).userIds());
        assertEquals("REVOKED", b.inspect(f).names().get(1).status());
        opens(ea, encrypt(eb, f));
    }

    @Test void deprecatedTypesAreNotCreated() throws Exception {
        for (String t : List.of("curve25519", "curve448", "v4")) {
            assertTrue(assertThrows(IllegalArgumentException.class, () -> KeyProfile.fromId(t)).getMessage().contains("deprecated"));
        }
        for (String t : List.of("x25519", "x448", "ed25519", "ed448")) {
            assertTrue(assertThrows(IllegalArgumentException.class, () -> PartType.fromId(t)).getMessage().contains("deprecated"));
        }
        String f = a.generate(KeyProfile.MLDSA65, "New", PASS, null).fingerprint();
        for (PartType t : List.of(PartType.P521_SIGN, PartType.P384_SIGN, PartType.P521_ENCRYPT, PartType.P384_ENCRYPT)) {
            assertTrue(refused(() -> a.addSubkey(f, PASS, t, null, null)).getMessage().contains("only for version 4"));
        }
        String old = a.generate(KeyProfile.V4_P384, "Old", PASS, null).fingerprint();
        for (PartType t : List.of(PartType.P521_SIGN, PartType.P384_SIGN, PartType.P521_ENCRYPT, PartType.P384_ENCRYPT)) {
            assertFalse(a.addSubkey(old, PASS, t, null, null).deprecated());
        }
        opens(ea, encrypt(ea, old));
    }

    /** Keys and messages made by Hexad 1.1.0 keep working and say what is wrong with them. */
    @ParameterizedTest @ValueSource(strings = {"curve25519", "curve448", "v4", "v4-mlkem768"})
    void deprecatedKeysKeepWorking(String type) throws Exception {
        Path dir = VectorTest.DIR.resolve("deprecated");
        KeyInfo k = a.importKeys(in(Files.readString(dir.resolve("hexad-" + type + ".asc")))).get(0);
        String f = k.fingerprint();
        boolean pq = type.equals("v4-mlkem768");
        assertTrue(k.deprecated() && k.deprecatedSigning() && k.signingWarning() != null && k.deprecation().contains("Create a new key"));
        assertEquals(!pq, k.deprecatedEncryption());
        assertEquals(pq ? List.of() : List.of(k.name()), ea.assess(List.of(f), false).deprecatedRecipients());
        assertEquals(pq, ea.assess(List.of(f), false).warning() == null);

        ByteArrayOutputStream o = new ByteArrayOutputStream();
        DecryptResult r = ea.decrypt(in(Files.readString(dir.resolve("hexad-" + type + ".message.asc"))), o, PASS, null);
        assertEquals("made by 1.1.0\n", o.toString());
        SignatureResult s = r.signatures().get(0);
        assertTrue(s.status().isValid() && s.deprecated() && s.detail().contains("is deprecated"), s.toString());
        opens(ea, encrypt(ea, f));

        KeyInfo pub = b.importKeys(in(a.exportPublic(f))).get(0);
        assertTrue(pub.deprecation().endsWith("Ask the owner for a new key."));
        a.addName(f, PASS, "Two", true);
        a.setExpiry(f, PASS, new Date(System.currentTimeMillis() + 30 * DAY));
        // Better subkeys help the messages, but not the identity.
        k = a.addSubkey(f, PASS, PartType.MLKEM768, null, null);
        assertTrue(k.deprecatedSigning() && !k.deprecatedEncryption() && k.postQuantumEncryption(), k.toString());
        assertNull(ea.assess(List.of(f), false).warning());
        opens(ea, encrypt(ea, f));
        b.importKeys(in(a.revocationCertificate(f, PASS)));
        assertEquals(KeyInfo.Status.REVOKED, b.get(f).status());
        assertEquals(KeyInfo.Status.REVOKED, a.revoke(f, PASS, false, "").status());
    }

    @Test void postQuantumPartForAnOldKey() throws Exception {
        String f = a.generate(KeyProfile.V4_P521, "Old", PASS, null).fingerprint();
        byte[] before = encrypt(ea, f);
        assertFalse(a.get(f).postQuantumEncryption());
        for (PartType t : List.of(PartType.MLDSA65, PartType.MLKEM1024)) {
            assertTrue(refused(() -> a.addSubkey(f, PASS, t, null, null)).getMessage().contains("does not allow"));
        }
        KeyInfo k = a.addSubkey(f, PASS, PartType.MLKEM768, null, null);
        assertTrue(k.postQuantumEncryption());
        KeyStructure s = a.inspect(f);
        assertEquals("Not used: a post-quantum part of this key is used instead.", s.parts().get(2).reason());
        assertTrue(last(s).used());
        // AES-256 is implied by the new part (RFC 9980, section 7.1).
        assertEquals("AES-256 with a tamper check (SEIPD v1)", s.encryption());
        usedMatchesReality(a, ea, f);
        opens(ea, before);
        opens(ea, encrypt(ea, f));
        b.importKeys(in(a.exportSecret(f)));
        opens(eb, encrypt(ea, f));
    }

    @Test void subkeysCanBeReplacedRevokedAndDated() throws Exception {
        String f = a.generate(KeyProfile.MLDSA65, "A", PASS, null).fingerprint();
        b.importKeys(in(a.exportSecret(f)));
        String old = last(a.inspect(f)).fingerprint();
        byte[] m = encrypt(ea, f);
        a.addSubkey(f, PASS, PartType.MLKEM1024, new Date(System.currentTimeMillis() + 10 * DAY), old);
        KeyStructure s = a.inspect(f);
        assertEquals("REVOKED", s.parts().get(2).status());
        assertEquals("Not used: it was revoked (replaced).", s.parts().get(2).reason());
        assertTrue(last(s).used() && last(s).expires() != null);
        usedMatchesReality(a, ea, f);
        opens(ea, m);
        // Another device that already has the key learns the new secret part too.
        b.importKeys(in(a.exportSecret(f)));
        opens(eb, encrypt(ea, f));

        assertNull(last(a.inspect(a.setSubkeyExpiry(f, PASS, last(s).fingerprint(), null).fingerprint())).expires());
        String sign = s.parts().get(1).fingerprint();
        a.setSubkeyExpiry(f, PASS, sign, new Date(System.currentTimeMillis() + 5 * DAY));
        assertTrue(a.get(f).canSign(), "the signing part keeps its own consent");
        a.addSubkey(f, PASS, PartType.MLDSA87, null, sign);
        byte[] sig = ea.signDetached(in("x"), f, PASS, false);
        assertEquals("ML-DSA-87+Ed448", ea.verifyDetached(in("x"), sig).get(0).algorithm());
        a.revokeSubkey(f, PASS, last(a.inspect(f)).fingerprint(), true, "stolen");
        assertEquals(SignatureResult.Status.KEY_REVOKED, ea.verifyDetached(in("x"), sig).get(0).status());
        assertFalse(a.get(f).canSign());
        refused(() -> a.revokeSubkey(f, PASS, f, true, ""));
        a.revokeSubkey(f, PASS, a.inspect(f).parts().get(3).fingerprint(), false, "");
        usedMatchesReality(a, ea, f);
        assertTrue(a.inspect(f).problems().toString().contains("Nobody can encrypt"));
    }

    @ParameterizedTest @EnumSource(value = KeyProfile.class, names = {"MLDSA87", "V4_P521"})
    void revocationCertificate(KeyProfile p) throws Exception {
        String f = a.generate(p, "A", PASS, null).fingerprint();
        String cert = a.revocationCertificate(f, PASS);
        assertTrue(cert.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"), cert);
        assertEquals(KeyInfo.Status.VALID, a.get(f).status(), "saving it changes nothing");
        assertEquals(HexadException.Kind.NO_KEY, refused(() -> b.importKeys(in(cert))).kind);
        b.importKeys(in(a.exportPublic(f)));
        assertEquals(KeyInfo.Status.REVOKED, b.importKeys(in(cert)).get(0).status());
        assertEquals("REVOKED", b.inspect(f).parts().get(0).status());
        assertTrue(b.inspect(f).problems().get(0).startsWith("The key was revoked (no reason given"));
        usedMatchesReality(b, eb, f);
        assertEquals(KeyInfo.Status.REVOKED, a.importKeys(in(cert)).get(0).status());
        refused(() -> a.addName(f, PASS, "B", false));
    }

    @ParameterizedTest @EnumSource(value = KeyProfile.class, names = {"MLDSA65", "V4_P521"})
    void certifications(KeyProfile p) throws Exception {
        String me = a.generate(p, "Me", PASS, null).fingerprint();
        String friend = b.generate(KeyProfile.V4_P384, "Friend", PASS, null).fingerprint();
        a.importKeys(in(b.exportPublic(friend)));
        a.certify(friend, null, me, PASS, false);
        KeyStructure.Certification c = a.inspect(friend).names().get(0).certifications().get(0);
        assertEquals(me, c.by());
        assertEquals("Me", c.name());
        assertFalse(c.exportable());
        assertFalse(a.get(friend).verified(), "that stays the person's own decision");
        // It survives a restart and a backup, but is never handed out.
        assertEquals(1, new Keyring(dirA).inspect(friend).names().get(0).certifications().size());
        b.importKeys(in(a.exportPublic(me)));
        b.importKeys(in(a.exportPublic(friend)));
        assertEquals(0, b.inspect(friend).names().get(0).certifications().size());
        String backup = a.backup();
        b.importKeys(in(backup.substring(backup.lastIndexOf("-----BEGIN"))));
        assertEquals(0, b.inspect(friend).names().get(0).certifications().size(), "private ones by others are refused");

        a.certify(friend, "Friend", me, PASS, true);
        assertTrue(a.inspect(friend).names().get(0).certifications().stream().anyMatch(KeyStructure.Certification::exportable));
        b.importKeys(in(a.exportPublic(friend)));
        assertEquals(1, b.inspect(friend).names().get(0).certifications().size());
        a.withdraw(friend, me, PASS);
        assertEquals(0, a.inspect(friend).names().get(0).certifications().size());
        b.importKeys(in(a.exportPublic(friend)));
        assertEquals(0, b.inspect(friend).names().get(0).certifications().size());
        refused(() -> a.withdraw(friend, me, PASS));
        refused(() -> a.certify(me, null, me, PASS, true));
        opens(eb, encrypt(ea, friend));
    }

    @Test void olderKeysAreDescribedToo() throws Exception {
        List<String> seen = new ArrayList<>();
        File dir = new File("../interop/vectors/rfc9980");
        for (File f : dir.listFiles((d, n) -> n.endsWith("-transferable-public-key.asc"))) {
            KeyStructure s = a.inspect(new java.io.FileInputStream(f)).get(0);
            assertEquals(KeyInfo.Status.VALID, s.status(), f + "\n" + s.describe());
            a.importKeys(new java.io.FileInputStream(f));
            usedMatchesReality(a, ea, s.fingerprint());
            seen.add(f.getName());
        }
        assertTrue(seen.size() >= 6, seen.toString());
    }
}
