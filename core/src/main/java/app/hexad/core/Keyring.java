package app.hexad.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.encoders.Hex;

/**
 * The stored keys. One file per key, plus a list of fingerprints the person has verified.
 * Secret key material is written exactly as OpenPGP protects it: encrypted under the key's passphrase.
 */
public final class Keyring {
    private static final long MAX_IMPORT = 64L << 20;

    private final Path dir;
    private final Map<String, OpenPGPCertificate> keys = new TreeMap<>();
    private final Set<String> verified = new LinkedHashSet<>();
    private final List<String> loadProblems = new ArrayList<>();

    public Keyring(File directory) throws IOException {
        dir = directory.toPath();
        Files.createDirectories(dir);
        restrict(dir, "rwx------");
        load();
    }

    private void load() throws IOException {
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            for (Path p : files.sorted().toArray(Path[]::new)) {
                if (!p.getFileName().toString().endsWith(".pgp")) continue;
                try {
                    OpenPGPCertificate c = Pgp.API.readKeyOrCertificate()
                        .parseCertificateOrKey(Files.readAllBytes(p));
                    keys.put(fpr(c), c);
                } catch (IOException | RuntimeException e) {
                    loadProblems.add(p.getFileName() + ": " + e.getMessage());
                }
            }
        }
        Path v = dir.resolve("verified.txt");
        if (Files.exists(v)) {
            for (String line : Files.readAllLines(v, StandardCharsets.US_ASCII)) {
                if (!line.isBlank()) verified.add(line.trim());
            }
        }
    }

    /** Files that could not be read at start-up. They are left in place, never deleted. */
    public List<String> loadProblems() { return List.copyOf(loadProblems); }

    static String fpr(OpenPGPCertificate c) { return Hex.toHexString(c.getFingerprint()).toUpperCase(Locale.ROOT); }

    static String fpr(PGPPublicKey k) { return Hex.toHexString(k.getFingerprint()).toUpperCase(Locale.ROOT); }

    // ---- reading -------------------------------------------------------------------------------------------

    public synchronized List<KeyInfo> list() {
        List<KeyInfo> out = new ArrayList<>();
        for (OpenPGPCertificate c : keys.values()) out.add(info(c));
        out.sort((a, b) -> a.secret() != b.secret() ? (a.secret() ? -1 : 1)
            : a.name().compareToIgnoreCase(b.name()));
        return out;
    }

    public synchronized KeyInfo get(String fingerprint) throws HexadException { return info(cert(fingerprint)); }

    /** Finds one key by full fingerprint, key ID, or part of a user ID. Ambiguity is an error, never a guess. */
    public synchronized KeyInfo find(String query) throws HexadException {
        String q = query.replace(" ", "").toUpperCase(Locale.ROOT);
        List<KeyInfo> hits = new ArrayList<>();
        for (KeyInfo k : list()) {
            boolean hex = q.length() >= 8 && q.matches("[0-9A-F]+") && k.fingerprint().contains(q);
            boolean uid = k.userIds().stream().anyMatch(
                u -> u.toLowerCase(Locale.ROOT).contains(query.toLowerCase(Locale.ROOT)));
            if (hex || uid) hits.add(k);
        }
        if (hits.isEmpty()) throw new HexadException(HexadException.Kind.NO_KEY, "No key matches \"" + query + "\".");
        if (hits.size() > 1) {
            throw new HexadException(HexadException.Kind.NO_KEY,
                "\"" + query + "\" matches " + hits.size() + " keys. Use the full fingerprint.");
        }
        return hits.get(0);
    }

    synchronized OpenPGPCertificate cert(String fingerprint) throws HexadException {
        OpenPGPCertificate c = keys.get(fingerprint.replace(" ", "").toUpperCase(Locale.ROOT));
        if (c == null) throw new HexadException(HexadException.Kind.NO_KEY, "That key is not in your keyring.");
        return c;
    }

    synchronized OpenPGPKey secret(String fingerprint) throws HexadException {
        OpenPGPCertificate c = cert(fingerprint);
        if (!(c instanceof OpenPGPKey)) {
            throw new HexadException(HexadException.Kind.NO_KEY, "You only have the public part of that key.");
        }
        return (OpenPGPKey) c;
    }

    synchronized Collection<OpenPGPCertificate> all() { return new ArrayList<>(keys.values()); }

    synchronized boolean isVerified(String fpr) { return verified.contains(fpr); }

    synchronized KeyInfo info(OpenPGPCertificate c) {
        return describe(c, verified.contains(fpr(c)));
    }

    static KeyInfo describe(OpenPGPCertificate c, boolean verified) {
        Date now = new Date();
        List<String> uids = new ArrayList<>();
        List<String> gone = new ArrayList<>();
        for (KeyStructure.Name n : KeyStructure.names(c, List.of(), now, new int[2])) {
            if (n.status().equals("VALID")) uids.add(n.text());
            else if (n.status().equals("REVOKED")) gone.add(n.text());
        }
        if (uids.isEmpty()) uids.addAll(gone);
        List<OpenPGPComponentKey> enc = Pgp.encryptionKeys(c);
        OpenPGPComponentKey sign = Pgp.signingKey(c);
        List<KeyInfo.SubkeyInfo> subs = new ArrayList<>();
        for (OpenPGPComponentKey k : c.getSubkeys().values()) {
            boolean s = k.isSigningKey(now);
            boolean e = k.isEncryptionKey(now);
            subs.add(new KeyInfo.SubkeyInfo(fpr(k.getPGPPublicKey()), Algorithms.name(k.getAlgorithm()), s, e,
                Algorithms.isPostQuantum(k.getAlgorithm()), k.isBoundAt(now)));
        }
        PGPSignature main = SelfSigs.main(c.getPrimaryKey().getPGPPublicKey(), now);
        Date expires = SelfSigs.expiry(c.getPrimaryKey().getPGPPublicKey(), main);
        KeyInfo.Status status = KeyStructure.status(c, now, main);
        boolean usable = status == KeyInfo.Status.VALID;
        boolean isSecret = c instanceof OpenPGPKey;
        boolean locked = isSecret && ((OpenPGPKey) c).getSecretKeys().values().stream()
            .allMatch(k -> k.isLocked() || k.getPGPSecretKey().isPrivateKeyEmpty());
        return new KeyInfo(fpr(c), c.getPrimaryKey().getVersion(), List.copyOf(uids),
            Algorithms.name(c.getPrimaryKey().getAlgorithm()), List.copyOf(subs), c.getPrimaryKey().getCreationTime(),
            expires, status, isSecret, locked, usable && !enc.isEmpty(), usable && isSecret && sign != null,
            !enc.isEmpty() && enc.stream().allMatch(k -> Algorithms.isPostQuantumKem(k.getAlgorithm())),
            sign != null && Algorithms.isPostQuantumSignature(sign.getAlgorithm()),
            enc.stream().anyMatch(k -> Algorithms.deprecated(k.getPGPPublicKey()) != null),
            Algorithms.deprecated(c.getPrimaryKey().getPGPPublicKey()) != null
                || sign != null && Algorithms.deprecated(sign.getPGPPublicKey()) != null, verified);
    }

    // ---- changing ------------------------------------------------------------------------------------------

    /** Creates a key. An empty passphrase leaves the secret key unprotected; callers must confirm that. */
    public KeyInfo generate(KeyProfile profile, String userId, char[] passphrase, Date expires)
        throws HexadException {
        if (userId == null || userId.isBlank()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Enter a name or email address for the key.");
        }
        try {
            OpenPGPKey key = KeyEditor.create(profile, userId.trim(), passphrase, expires);
            put(key);
            setVerified(fpr(key), true);
            return get(fpr(key));
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not create the key", e);
        }
    }

    /** Adds every key found in armored or binary data. Keys already present are merged. */
    public List<KeyInfo> importKeys(InputStream in) throws HexadException {
        List<KeyInfo> added = new ArrayList<>();
        List<byte[]> revocations = new ArrayList<>();
        List<OpenPGPCertificate> found = parse(in, revocations);
        try {
            for (OpenPGPCertificate c : found) {
                if (c instanceof OpenPGPKey) Rules.checkSecret((OpenPGPKey) c);
                if (describe(c, false).status() == KeyInfo.Status.INVALID) {
                    throw new HexadException(HexadException.Kind.DAMAGED,
                        "The key " + fpr(c).substring(0, 16) + " has no valid self-signature, so it was not added.");
                }
            }
            for (OpenPGPCertificate c : found) added.add(put(merge(withoutForeignPrivate(c))));
            for (byte[] r : revocations) added.add(applyRevocation(r));
        } catch (IOException | PGPException | RuntimeException e) {
            throw damaged(e);
        }
        if (added.isEmpty()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "No OpenPGP key was found in that data.");
        }
        return added;
    }

    private static HexadException damaged(Exception e) {
        return new HexadException(HexadException.Kind.DAMAGED, "The key data is damaged or not supported: " + Pgp.reason(e), e);
    }

    private static List<OpenPGPCertificate> parse(InputStream in, List<byte[]> revocations) throws HexadException {
        byte[] data;
        try {
            data = Pgp.readLimited(in, MAX_IMPORT);
        } catch (IOException e) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Could not read the key data.", e);
        }
        List<OpenPGPCertificate> out = new ArrayList<>();
        try {
            for (byte[] block : Pgp.armorBlocks(data)) {
                byte[] raw = Pgp.readLimited(Packets.open(new ByteArrayInputStream(block)), MAX_IMPORT);
                if (isRevocation(raw)) revocations.add(raw);
                else out.addAll(Pgp.API.readKeyOrCertificate().parseKeysOrCertificates(new ByteArrayInputStream(raw)));
            }
        } catch (IOException | RuntimeException e) {
            throw damaged(e);
        }
        return out;
    }

    /** Whether data is nothing but a revocation, with or without the primary key it is for. */
    private static boolean isRevocation(byte[] raw) throws IOException {
        BCPGInputStream in = new BCPGInputStream(new ByteArrayInputStream(raw));
        boolean any = false;
        for (int n = 0, tag; (tag = in.nextPacketTag()) >= 0; n++) {
            if (tag == PacketTags.PUBLIC_KEY && n == 0) {
                in.readPacket();
            } else if (tag == PacketTags.SIGNATURE) {
                if (((SignaturePacket) in.readPacket()).getSignatureType() != PGPSignature.KEY_REVOCATION) return false;
                any = true;
            } else return false;
        }
        return any;
    }

    private synchronized KeyInfo applyRevocation(byte[] raw) throws IOException, PGPException, HexadException {
        BCPGInputStream in = new BCPGInputStream(new ByteArrayInputStream(raw));
        String who = null;
        for (int tag; (tag = in.nextPacketTag()) >= 0; ) {
            if (tag != PacketTags.SIGNATURE) { in.readPacket(); continue; }
            PGPSignature s = new PGPSignature(in);
            for (OpenPGPCertificate c : keys.values()) {
                PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
                if (!SelfSigs.from(s, p)) continue;
                if (!SelfSigs.correct(s, p, x -> x.verifyCertification(p))) {
                    throw new HexadException(HexadException.Kind.DAMAGED, "That revocation was not made by the key it names.");
                }
                return put(withPublic(c, PGPPublicKey.addCertification(p, s)));
            }
            if (!s.getKeyIdentifiers().isEmpty()) who = s.getKeyIdentifiers().get(0).toString();
        }
        throw new HexadException(HexadException.Kind.NO_KEY, "This revokes a key you do not have"
            + (who == null ? "" : " (" + who + ")") + ". Import that key first.");
    }

    /** Private certifications only count here if one of your own keys made them (RFC 9580, section 5.2.3.19). */
    private synchronized OpenPGPCertificate withoutForeignPrivate(OpenPGPCertificate c) {
        return filterPrivate(c, s -> keys.values().stream().anyMatch(
            k -> k instanceof OpenPGPKey && SelfSigs.from(s, k.getPrimaryKey().getPGPPublicKey())));
    }

    private static OpenPGPCertificate filterPrivate(OpenPGPCertificate c, java.util.function.Predicate<PGPSignature> keep) {
        PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
        PGPPublicKey q = p;
        for (byte[] id : SelfSigs.names(p)) {
            for (java.util.Iterator<PGPSignature> it = p.getSignaturesForID(id); it.hasNext(); ) {
                PGPSignature s = it.next();
                if (s.getHashedSubPackets() == null || s.getHashedSubPackets().isExportable() || keep.test(s)) continue;
                PGPPublicKey less = PGPPublicKey.removeCertification(q, id, s);
                if (less != null) q = less;
            }
        }
        return q == p ? c : withPublic(c, q);
    }

    private synchronized OpenPGPCertificate merge(OpenPGPCertificate incoming) throws PGPException, IOException {
        OpenPGPCertificate old = keys.get(fpr(incoming));
        if (old == null) return incoming;
        PGPPublicKeyRing joined = PGPPublicKeyRing.join(old.getPGPPublicKeyRing(), incoming.getPGPPublicKeyRing());
        // Existing secret material wins, so importing can never swap out a secret part you already hold.
        List<PGPSecretKey> secrets = new ArrayList<>();
        List<PGPPublicKey> open = new ArrayList<>();
        for (PGPPublicKey k : joined) {
            PGPSecretKey s = null;
            for (OpenPGPCertificate c : List.of(old, incoming)) {
                if (s == null && c instanceof OpenPGPKey) s = ((OpenPGPKey) c).getPGPSecretKeyRing().getSecretKey(k.getFingerprint());
            }
            if (s == null) open.add(k);
            else secrets.add(PGPSecretKey.replacePublicKey(s, k));
        }
        if (secrets.isEmpty()) return new OpenPGPCertificate(joined, Pgp.IMPL);
        PGPSecretKeyRing ring = new PGPSecretKeyRing(secrets);
        for (PGPPublicKey k : open) ring = PGPSecretKeyRing.insertOrReplacePublicKey(ring, k);
        return new OpenPGPKey(ring, Pgp.IMPL);
    }

    static OpenPGPCertificate publicOf(OpenPGPCertificate c) {
        return new OpenPGPCertificate(c.getPGPPublicKeyRing(), Pgp.IMPL);
    }

    /** Without certifications that are private to this device. */
    private OpenPGPCertificate shared(String fingerprint) throws HexadException {
        return filterPrivate(cert(fingerprint), s -> false);
    }

    /** Armored public key. */
    public String exportPublic(String fingerprint) throws HexadException {
        try {
            return publicOf(shared(fingerprint)).toAsciiArmoredString();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    /** Armored secret key, still protected by its passphrase. */
    public String exportSecret(String fingerprint) throws HexadException {
        try {
            secret(fingerprint);
            return shared(fingerprint).toAsciiArmoredString();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    public byte[] exportPublicBinary(String fingerprint) throws HexadException {
        try {
            return publicOf(shared(fingerprint)).getEncoded();
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the key", e);
        }
    }

    /** Every key as armored text. Any version of Hexad can restore it with {@link #importKeys}. */
    public String backup() throws HexadException {
        StringBuilder sb = new StringBuilder();
        try {
            for (KeyInfo k : list()) sb.append(Pgp.armor(Pgp.bytes(cert(k.fingerprint())), k.name())).append('\n');
        } catch (IOException e) {
            throw Pgp.wrap("Could not export the keys", e);
        }
        return sb.toString();
    }

    public synchronized void delete(String fingerprint) throws HexadException {
        String f = fpr(cert(fingerprint));
        try {
            Files.deleteIfExists(dir.resolve(f + ".pgp"));
            keys.remove(f);
            if (verified.remove(f)) saveVerified();
        } catch (IOException e) {
            throw Pgp.wrap("Could not delete the key", e);
        }
    }

    public synchronized void setVerified(String fingerprint, boolean on) throws HexadException {
        String f = fpr(cert(fingerprint));
        if (on ? verified.add(f) : verified.remove(f)) {
            try {
                saveVerified();
            } catch (IOException e) {
                throw Pgp.wrap("Could not save", e);
            }
        }
    }

    /** Changes the passphrase of the primary key and every subkey, re-protecting them with Argon2id and AEAD. */
    public KeyInfo changePassphrase(String fingerprint, char[] oldPass, char[] newPass) throws HexadException {
        OpenPGPKey key = secret(fingerprint);
        checkPassphrase(key, oldPass);
        try {
            return put(KeyEditor.relock(key, oldPass, newPass));
        } catch (PGPException | IOException e) {
            throw Pgp.wrap("Could not change the passphrase", e);
        }
    }

    private interface Edit { void on(KeyEditor e) throws PGPException, IOException, HexadException; }

    private KeyInfo edit(String fingerprint, char[] passphrase, String failure, Edit edit) throws HexadException {
        KeyEditor e = new KeyEditor(secret(fingerprint), passphrase);
        try {
            edit.on(e);
            return put(e.done());
        } catch (PGPException | IOException | RuntimeException x) {
            throw Pgp.wrap(failure, x);
        }
    }

    /** Only a valid or expired key can be given new names and parts. */
    private void alive(String fingerprint) throws HexadException {
        KeyInfo k = get(fingerprint);
        if (k.status() != KeyInfo.Status.VALID && k.status() != KeyInfo.Status.EXPIRED) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT,
                "This key is " + k.status().name().toLowerCase(Locale.ROOT) + ", so it can no longer be changed.");
        }
    }

    /** Sets or clears ({@code null}) the expiry date. */
    public KeyInfo setExpiry(String fingerprint, char[] passphrase, Date expires) throws HexadException {
        return edit(fingerprint, passphrase, "Could not change the expiry date", e -> e.setExpiry(expires));
    }

    /** Permanently revokes a key you own. {@code compromised} makes all its past signatures untrusted too. */
    public KeyInfo revoke(String fingerprint, char[] passphrase, boolean compromised, String reason)
        throws HexadException {
        return edit(fingerprint, passphrase, "Could not revoke the key", e -> e.add(e.revocation(code(compromised), reason)));
    }

    private static byte code(boolean compromised) {
        return compromised ? RevocationReasonTags.KEY_COMPROMISED : RevocationReasonTags.KEY_RETIRED;
    }

    /**
     * A statement that revokes the key when someone imports it, to be kept in a safe place for the day the key or its
     * passphrase is lost. The key itself is not changed.
     */
    public String revocationCertificate(String fingerprint, char[] passphrase) throws HexadException {
        KeyEditor e = new KeyEditor(secret(fingerprint), passphrase);
        try {
            PGPSignature s = e.revocation(RevocationReasonTags.NO_REASON, "");
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            // RFC 9580, sections 10.1.2 and 10.1.4: the newer form also names the key.
            if (e.primary().getVersion() == 6) bytes.write(e.primary().getPublicKeyPacket().getEncoded());
            s.encode(bytes);
            return Pgp.armor(bytes.toByteArray(), "Importing this revokes the key " + fpr(e.primary()).substring(0, 16)
                + " for good").replace("PGP SIGNATURE", "PGP PUBLIC KEY BLOCK");
        } catch (PGPException | IOException | RuntimeException x) {
            throw Pgp.wrap("Could not create the revocation certificate", x);
        }
    }

    // ---- names, subkeys and certifications ---------------------------------------------------------------------

    /** The stored form of a name that is shown as {@code shown}. */
    private static String realName(PGPPublicKey p, String shown) throws HexadException {
        for (byte[] id : SelfSigs.names(p)) {
            String s = Pgp.utf8(id);
            if (s != null && Pgp.displaySafe(s).equals(shown)) return s;
        }
        throw new HexadException(HexadException.Kind.INVALID_INPUT, "The key has no such name.");
    }

    /** Adds a name to your key. {@code main} makes it the one shown first; with an existing name, it only does that. */
    public KeyInfo addName(String fingerprint, char[] passphrase, String name, boolean main) throws HexadException {
        if (name == null || name.isBlank()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Enter a name or email address.");
        }
        alive(fingerprint);
        if (!main && get(fingerprint).userIds().contains(name.trim())) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The key already has that name.");
        }
        return edit(fingerprint, passphrase, "Could not add the name", e -> e.addName(name.trim(), main));
    }

    public KeyInfo revokeName(String fingerprint, char[] passphrase, String name) throws HexadException {
        alive(fingerprint);
        String real = realName(cert(fingerprint).getPrimaryKey().getPGPPublicKey(), name);
        List<KeyStructure.Name> valid = new ArrayList<>(inspect(fingerprint).names());
        valid.removeIf(n -> !n.status().equals("VALID"));
        if (valid.stream().noneMatch(n -> n.text().equals(name))) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "That name is already revoked.");
        }
        if (valid.size() == 1) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "This is the only name of the key. Add another one first.");
        }
        return edit(fingerprint, passphrase, "Could not revoke the name", e -> e.revokeName(real));
    }

    /** Adds a subkey. {@code replaces} is the fingerprint of one that is retired in the same step, or null. */
    public KeyInfo addSubkey(String fingerprint, char[] passphrase, PartType type, Date expires, String replaces)
        throws HexadException {
        alive(fingerprint);
        return edit(fingerprint, passphrase, "Could not add the subkey", e -> {
            e.addPart(type, new Date(System.currentTimeMillis() / 1000 * 1000), expires);
            if (replaces != null) e.revokePart(replaces, RevocationReasonTags.KEY_SUPERSEDED, "");
        });
    }

    public KeyInfo revokeSubkey(String fingerprint, char[] passphrase, String subkey, boolean compromised, String reason)
        throws HexadException {
        return edit(fingerprint, passphrase, "Could not revoke the subkey",
            e -> e.revokePart(subkey, code(compromised), reason));
    }

    public KeyInfo setSubkeyExpiry(String fingerprint, char[] passphrase, String subkey, Date expires)
        throws HexadException {
        alive(fingerprint);
        return edit(fingerprint, passphrase, "Could not change the expiry date", e -> e.setPartExpiry(subkey, expires));
    }

    /**
     * States with your key {@code signer} that {@code name} (or, if null, every valid name) belongs to the key
     * {@code target}. Unless {@code exportable}, the statement never leaves this device with the key.
     */
    public KeyInfo certify(String target, String name, String signer, char[] passphrase, boolean exportable)
        throws HexadException {
        return certify(target, name, signer, passphrase, exportable, false);
    }

    /** Takes back what {@link #certify} stated. */
    public KeyInfo withdraw(String target, String signer, char[] passphrase) throws HexadException {
        return certify(target, null, signer, passphrase, false, true);
    }

    private KeyInfo certify(String target, String name, String signer, char[] passphrase, boolean exportable,
                            boolean withdraw) throws HexadException {
        OpenPGPCertificate c = cert(target);
        OpenPGPKey mine = secret(signer);
        if (fpr(c).equals(fpr(mine))) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "A key cannot certify itself.");
        }
        KeyInfo by = info(mine);
        KeyStructure s = inspect(target);
        if (by.status() != KeyInfo.Status.VALID || !mine.getPrimaryKey().isCertificationKey()) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Cannot certify with " + by.name() + ".");
        }
        if (!withdraw && s.status() != KeyInfo.Status.VALID) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Only a valid key can be certified.");
        }
        KeyEditor e = new KeyEditor(mine, passphrase);
        try {
            PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
            boolean any = false;
            for (KeyStructure.Name n : s.names()) {
                java.util.Optional<KeyStructure.Certification> old = n.certifications().stream()
                    .filter(x -> x.by().equals(by.fingerprint())).findFirst();
                if (name != null && !name.equals(n.text()) || (withdraw ? old.isEmpty() : !n.status().equals("VALID"))) continue;
                // Withdrawing has to reach whoever got the statement.
                p = e.certify(p, realName(p, n.text()), withdraw ? old.get().exportable() : exportable, withdraw);
                any = true;
            }
            if (!any) {
                throw new HexadException(HexadException.Kind.INVALID_INPUT,
                    withdraw ? "You have not certified that key with this one." : "The key has no such valid name.");
            }
            return put(withPublic(c, p));
        } catch (PGPException | IOException | RuntimeException x) {
            throw Pgp.wrap("Could not certify the key", x);
        }
    }

    private static OpenPGPCertificate withPublic(OpenPGPCertificate c, PGPPublicKey k) {
        if (c instanceof OpenPGPKey) {
            return new OpenPGPKey(PGPSecretKeyRing.insertOrReplacePublicKey(((OpenPGPKey) c).getPGPSecretKeyRing(), k), Pgp.IMPL);
        }
        return new OpenPGPCertificate(PGPPublicKeyRing.insertPublicKey(c.getPGPPublicKeyRing(), k), Pgp.IMPL);
    }

    /** How a stored key is built and how messages to it would be encrypted. */
    public synchronized KeyStructure inspect(String fingerprint) throws HexadException {
        OpenPGPCertificate c = cert(fingerprint);
        return KeyStructure.of(c, verified.contains(fpr(c)), keys.values());
    }

    /** The same for keys in a file, which are not added. */
    public synchronized List<KeyStructure> inspect(InputStream in) throws HexadException {
        List<KeyStructure> out = new ArrayList<>();
        for (OpenPGPCertificate c : parse(in, new ArrayList<>())) out.add(KeyStructure.of(c, verified.contains(fpr(c)), keys.values()));
        if (out.isEmpty()) throw new HexadException(HexadException.Kind.INVALID_INPUT, "No OpenPGP key was found in that data.");
        return out;
    }

    // ---- helpers -------------------------------------------------------------------------------------------

    static char[] clonePass(char[] p) { return p == null ? null : p.clone(); }

    static void checkPassphrase(OpenPGPKey key, char[] passphrase) throws HexadException {
        OpenPGPKey.OpenPGPSecretKey k = key.getPrimarySecretKey();
        if (k.getPGPSecretKey().isPrivateKeyEmpty()) {
            throw new HexadException(HexadException.Kind.UNSUPPORTED,
                "The primary secret key is not here (it may be on a smart card), so this key cannot be changed.");
        }
        Pgp.unlock(k, passphrase);
    }

    private synchronized KeyInfo put(OpenPGPCertificate c) throws IOException {
        String f = fpr(c);
        writeAtomically(dir.resolve(f + ".pgp"), Pgp.bytes(c));
        keys.put(f, c);
        return info(c);
    }

    private void saveVerified() throws IOException {
        writeAtomically(dir.resolve("verified.txt"),
            (String.join("\n", verified) + "\n").getBytes(StandardCharsets.US_ASCII));
    }

    private void writeAtomically(Path target, byte[] data) throws IOException {
        Path tmp = Files.createTempFile(dir, "w", ".tmp");
        try {
            restrict(tmp, "rw-------");
            try (FileOutputStream out = new FileOutputStream(tmp.toFile())) {
                out.write(data);
                out.getFD().sync();
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void restrict(Path p, String perms) {
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(perms));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows: the user profile's own access rules apply.
        }
    }
}
