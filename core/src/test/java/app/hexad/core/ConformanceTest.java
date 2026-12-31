package app.hexad.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

/** Runs interop/vectors/cases.tsv. The browser engine runs the same file; see interop/make_cases.py. */
class ConformanceTest {
    @TempDir File tmp;

    @TestFactory List<DynamicTest> cases() throws Exception {
        List<DynamicTest> out = new ArrayList<>();
        for (String line : Files.readAllLines(VectorTest.DIR.resolve("cases.tsv"))) {
            String[] c = line.split("\t", -1);
            byte[] data = Base64.getDecoder().decode(c[4]);
            byte[] second = Base64.getDecoder().decode(c[5]);
            out.add(DynamicTest.dynamicTest(c[1] + " " + c[2] + ": " + c[0],
                () -> assertEquals(c[3], run(c[2], data, second))));
        }
        return out;
    }

    /** Which algorithms count as deprecated. The browser engine reads the same list. */
    @TestFactory List<DynamicTest> deprecated() throws Exception {
        List<DynamicTest> out = new ArrayList<>();
        for (String line : Files.readAllLines(VectorTest.DIR.resolve("deprecated/expected.tsv"))) {
            String[] c = line.split("\t");
            out.add(DynamicTest.dynamicTest(c[0], () -> assertEquals(c[1], reliesOn(VectorTest.DIR.resolve("deprecated").resolve(c[0])))));
        }
        // Every hybrid and hash-based key of RFC 9980 stands on its post-quantum half.
        for (String f : List.of("a.3.2-transferable-public-key.asc", "a.5.2-transferable-public-key.asc",
                "a.7.2-transferable-public-key.asc")) {
            out.add(DynamicTest.dynamicTest(f, () -> assertEquals("-", reliesOn(VectorTest.DIR.resolve("rfc9980").resolve(f)))));
        }
        return out;
    }

    private String reliesOn(java.nio.file.Path file) throws Exception {
        KeyStructure k = new Keyring(Files.createTempDirectory(tmp.toPath(), "k").toFile())
            .inspect(new ByteArrayInputStream(Files.readAllBytes(file))).get(0);
        if (!k.status().equals(KeyInfo.Status.VALID)) return "refused";
        List<String> l = k.problems().stream().filter(p -> p.startsWith("Deprecated: ")).toList();
        assertEquals(l.isEmpty(), k.parts().stream().noneMatch(p -> p.deprecated() && !p.postQuantum()));
        return l.isEmpty() ? "-" : l.get(0).replaceAll(".*relies on (.*?)\\. US agencies.*", "$1");
    }

    private String run(String op, byte[] data, byte[] second) throws Exception {
        Keyring ring = new Keyring(Files.createTempDirectory(tmp.toPath(), "k").toFile());
        Engine e = new Engine(ring);
        try {
            if (second.length > 0) ring.importKeys(new ByteArrayInputStream(second));
            switch (op) {
                case "decrypt": {
                    ByteArrayOutputStream o = new ByteArrayOutputStream();
                    DecryptResult r = e.decrypt(new ByteArrayInputStream(data), o, null, "pw".toCharArray());
                    assertEquals("hello", o.toString().replace("!", ""));
                    return r.warnings().isEmpty() ? "ok" : "warn";
                }
                case "verify":
                    return valid(e.verifyDetached(new ByteArrayInputStream("hello\nworld\n".getBytes()), data));
                case "clear":
                    return valid(e.verifyCleartext(new String(data, StandardCharsets.UTF_8)).signatures());
                case "cipher": {
                    KeyInfo k = ring.importKeys(new ByteArrayInputStream(data)).get(0);
                    ByteArrayOutputStream o = new ByteArrayOutputStream();
                    e.encrypt(new ByteArrayInputStream("hello".getBytes()), o, List.of(k.fingerprint()), null, null, null, null, true);
                    assertFalse(o.toString().contains("\n="), "own output must have no checksum");
                    DecryptResult r = e.decrypt(new ByteArrayInputStream(o.toByteArray()), new ByteArrayOutputStream(), null, null);
                    return r.warnings().isEmpty() ? r.cipher() : "warned: " + r.warnings();
                }
                default: {
                    KeyInfo k = ring.importKeys(new ByteArrayInputStream(data)).get(0);
                    String s = (k.canEncrypt() ? "E" : "") + (k.canSign() ? "S" : "");
                    return s.isEmpty() ? "-" : s;
                }
            }
        } catch (HexadException x) {
            return op.equals("decrypt") ? "fail" : op.equals("import") ? "-" : "0";
        }
    }

    private static String valid(List<SignatureResult> r) {
        return Long.toString(r.stream().filter(s -> s.status().isValid()).count());
    }
}
