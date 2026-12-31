package app.hexad.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites;
import org.bouncycastle.bcpg.sig.RevocationReason;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;

/**
 * How a key is built and what Hexad would do with it. {@code structure.rs} describes the same key in the same words.
 * Which parts are {@linkplain Part#used used} comes from the code that encrypts, not from a second opinion here.
 */
public record KeyStructure(
    String fingerprint,
    int version,
    KeyInfo.Status status,
    boolean secret,
    boolean verified,
    List<Name> names,
    List<Part> parts,
    List<String> ciphers,
    List<String> modes,
    List<String> hashes,
    boolean seipdV2,
    /** How a message to this key alone would be encrypted; null if it cannot be. */
    String encryption,
    List<String> problems,
    List<String> notes) {

    /** {@code status} is VALID, REVOKED or INVALID. */
    public record Name(String text, boolean main, String status, List<Certification> certifications) { }

    /** A statement by another key you hold that the name belongs to this key. */
    public record Certification(String by, String name, Date made, boolean exportable) { }

    /** {@code status} is VALID, EXPIRED, REVOKED, INVALID or WEAK. */
    public record Part(String fingerprint, int version, String algorithm, String size, boolean postQuantum,
                       boolean deprecated, Date created, Date expires, boolean certifies, boolean signs, boolean encrypts, String status,
                       boolean secret, boolean used, String reason, String check) {
        public String purpose() {
            List<String> p = new ArrayList<>();
            if (certifies) p.add("certify");
            if (signs) p.add("sign");
            if (encrypts) p.add("encrypt");
            return p.isEmpty() ? "none" : String.join(", ", p);
        }
    }

    public String name() {
        for (Name n : names) if (n.main) return n.text;
        return "Key " + fingerprint.substring(0, 16);
    }

    static KeyStructure of(OpenPGPCertificate c, boolean verified, Collection<OpenPGPCertificate> known) {
        Date now = new Date();
        PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
        PGPSignature main = SelfSigs.main(p, now);
        KeyInfo.Status whole = status(c, now, main);
        List<String> problems = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        switch (whole) {
            case REVOKED: problems.add("The key was revoked" + why(p, PGPSignature.KEY_REVOCATION) + "."); break;
            case EXPIRED: problems.add("The key has expired."); break;
            case INVALID: problems.add("The key has no valid self-signature, or its algorithm is not allowed."); break;
            default:
        }

        List<String> used = new ArrayList<>();
        if (whole == KeyInfo.Status.VALID) {
            for (OpenPGPComponentKey k : Pgp.encryptionKeys(c)) used.add(Keyring.fpr(k.getPGPPublicKey()));
        }
        boolean pqUsed = false;
        Collection<String> old = new LinkedHashSet<>();
        List<Part> parts = new ArrayList<>();
        for (OpenPGPComponentKey k : c.getKeys()) {
            pqUsed |= used.contains(Keyring.fpr(k.getPGPPublicKey())) && Algorithms.isPostQuantumKem(k.getAlgorithm());
        }
        List<OpenPGPComponentKey> all = new ArrayList<>();
        all.add(c.getPrimaryKey());
        all.addAll(c.getSubkeys().values());
        for (OpenPGPComponentKey k : all) {
            Part part = part(c, k, whole, main, used, pqUsed, now);
            parts.add(part);
            // An encryption part that is passed over in favour of a post-quantum one does no harm.
            if (part.deprecated && (k.isPrimaryKey() || part.status.equals("VALID") && (part.signs || part.used))) {
                old.add(Algorithms.deprecated(k.getPGPPublicKey()));
            }
            PGPSignature s = k.isPrimaryKey() ? main : SelfSigs.binding(p, k.getPGPPublicKey(), now);
            if (s != null && Rules.hashBits(s.getHashAlgorithm()) == 160) {
                problems.add("Part " + part.fingerprint.substring(0, 16) + " still relies on the outdated SHA-1 hash.");
            }
        }
        if (whole == KeyInfo.Status.VALID && used.isEmpty()) {
            problems.add("Nobody can encrypt to this key: it has no usable part for encryption.");
        } else if (whole == KeyInfo.Status.VALID && !pqUsed) {
            problems.add("Encryption to this key is not safe against quantum computers.");
        }

        if (!old.isEmpty()) problems.add(Algorithms.deprecation(old, c instanceof OpenPGPKey));
        if (!old.isEmpty() && List.of("Ed448", "X448").containsAll(old)) {
            notes.add("The agencies do not name Curve448, but their wording covers it. NIST accepts Ed448 until the end of 2028.");
        }

        int[] odd = new int[2];
        List<Name> names = names(c, known, now, odd);
        odd[0] += unsound(p);
        if (odd[0] > 0) {
            problems.add(odd[0] == 1 ? "One signature claims to come from this key but does not check out. It is ignored."
                : odd[0] + " signatures claim to come from this key but do not check out. They are ignored.");
        }
        if (names.isEmpty()) notes.add("The key names nobody.");
        if (odd[1] > 0) {
            notes.add(odd[1] == 1 ? "One certification is by a key you do not have."
                : odd[1] + " certifications are by keys you do not have.");
        }
        if (p.getUserAttributes().hasNext()) notes.add("It contains a photo or similar, which Hexad does not show.");
        if (main != null && main.getHashedSubPackets().hasSubpacket(SignatureSubpacketTags.NOTATION_DATA)) {
            notes.add("It contains notations, which Hexad does not use.");
        }
        if (names(p, SignatureSubpacketTags.REVOCATION_KEY)) {
            notes.add("It names another key that may revoke it, which Hexad does not support.");
        }

        List<String> ciphers = new ArrayList<>();
        List<String> modes = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        boolean v2 = false;
        if (main != null) {
            int[] sym = main.getHashedSubPackets().getPreferredSymmetricAlgorithms();
            if (sym != null) for (int a : sym) ciphers.add(Algorithms.cipher(a));
            PreferredAEADCiphersuites aead = main.getHashedSubPackets().getPreferredAEADCiphersuites();
            if (aead != null) {
                for (PreferredAEADCiphersuites.Combination x : aead.getAlgorithms()) {
                    modes.add(Algorithms.cipher(x.getSymmetricAlgorithm()) + " " + Algorithms.mode(x.getAeadAlgorithm()));
                }
            }
            int[] hash = main.getHashedSubPackets().getPreferredHashAlgorithms();
            if (hash != null) for (int a : hash) hashes.add(Algorithms.hash(a));
            Features f = main.getHashedSubPackets().getFeatures();
            v2 = f != null && f.supportsSEIPDv2();
        }
        return new KeyStructure(Keyring.fpr(c), p.getVersion(), whole, c instanceof OpenPGPKey, verified, names, parts,
            ciphers, modes, hashes, v2, used.isEmpty() ? null : Suite.negotiate(List.of(c)).describe(), problems, notes);
    }

    /** VALID, EXPIRED, REVOKED or INVALID for the key as a whole. */
    static KeyInfo.Status status(OpenPGPCertificate c, Date now, PGPSignature main) {
        PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
        if (Pgp.isRevoked(c.getPrimaryKey(), now)) return KeyInfo.Status.REVOKED;
        Date e = SelfSigs.expiry(p, main);
        if (e != null && !e.after(now)) return KeyInfo.Status.EXPIRED;
        return main != null && Pgp.POLICY.isAcceptablePublicKey(p) && c.getPrimaryKey().isBoundAt(now)
            ? KeyInfo.Status.VALID : KeyInfo.Status.INVALID;
    }

    private static Part part(OpenPGPCertificate c, OpenPGPComponentKey k, KeyInfo.Status whole, PGPSignature main,
                             List<String> used, boolean pqUsed, Date now) {
        PGPPublicKey pub = k.getPGPPublicKey();
        String fpr = Keyring.fpr(pub);
        PGPSignature s = k.isPrimaryKey() ? main
            : SelfSigs.binding(c.getPrimaryKey().getPGPPublicKey(), pub, now);
        int flags = s == null ? 0 : s.getHashedSubPackets().getKeyFlags();
        Date expires = SelfSigs.expiry(pub, s);
        String status;
        if (s == null) status = "INVALID";
        else if (Pgp.isRevoked(k, now)) status = "REVOKED";
        else if (expires != null && !expires.after(now)) status = "EXPIRED";
        else if (!Pgp.POLICY.isAcceptablePublicKey(pub)) status = "WEAK";
        else status = "VALID";
        boolean encrypts = (flags & (KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE)) != 0 && pub.isEncryptionKey();
        boolean isUsed = used.contains(fpr);
        String reason;
        if (isUsed) reason = "Messages are encrypted to this part.";
        else if (s == null) reason = "Not used: nothing valid ties it to the key.";
        else if (!encrypts) reason = "Not meant for encryption.";
        else if (status.equals("REVOKED")) {
            reason = "Not used: it was revoked" + why(pub, k.isPrimaryKey() ? PGPSignature.KEY_REVOCATION
                : PGPSignature.SUBKEY_REVOCATION) + ".";
        } else if (status.equals("EXPIRED")) reason = "Not used: it has expired.";
        else if (status.equals("WEAK")) reason = "Not used: its algorithm or size is too weak, or not allowed here.";
        else if (whole != KeyInfo.Status.VALID) reason = "Not used: the key as a whole is not usable.";
        else if (pqUsed) reason = "Not used: a post-quantum part of this key is used instead.";
        else reason = "Not used.";
        String check;
        if (s == null) check = k.isPrimaryKey() ? "No valid self-signature." : "No valid binding to the key.";
        else {
            check = (k.isPrimaryKey() ? "Self-signature" : "Binding") + " valid, made with "
                + Algorithms.hash(s.getHashAlgorithm()) + "."
                + (!k.isPrimaryKey() && SelfSigs.signs(s) ? " Confirmed by the signing part itself." : "");
        }
        boolean secret = false;
        if (c instanceof OpenPGPKey) {
            OpenPGPKey.OpenPGPSecretKey x = ((OpenPGPKey) c).getSecretKey(k);
            secret = x != null && !x.getPGPSecretKey().isPrivateKeyEmpty();
        }
        return new Part(fpr, pub.getVersion(), Algorithms.name(pub.getAlgorithm()), size(pub),
            Algorithms.isPostQuantum(pub.getAlgorithm()), Algorithms.deprecated(pub) != null, pub.getCreationTime(), expires,
            (flags & KeyFlags.CERTIFY_OTHER) != 0, (flags & KeyFlags.SIGN_DATA) != 0, encrypts, status, secret, isUsed,
            reason, check);
    }

    /** How strong an algorithm is, in the terms people compare: key length, curve, or NIST security category. */
    private static String size(PGPPublicKey k) {
        switch (k.getAlgorithm()) {
            case PublicKeyAlgorithmTags.MLKEM1024_X448: case PublicKeyAlgorithmTags.MLDSA87_Ed448:
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s: return "security category 5 of 5";
            case PublicKeyAlgorithmTags.MLKEM768_X25519: case PublicKeyAlgorithmTags.MLDSA65_Ed25519:
                return "security category 3 of 5";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s: case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
                return "security category 1 of 5";
            case PublicKeyAlgorithmTags.X25519: case PublicKeyAlgorithmTags.Ed25519: return "256 bits";
            case PublicKeyAlgorithmTags.X448: return "448 bits";
            case PublicKeyAlgorithmTags.Ed448: return "456 bits";
            default:
        }
        if (k.getPublicKeyPacket().getKey() instanceof ECPublicBCPGKey) {
            return Algorithms.curve(((ECPublicBCPGKey) k.getPublicKeyPacket().getKey()).getCurveOID().getId());
        }
        return k.getBitStrength() + " bits";
    }

    private static String why(PGPPublicKey k, int type) {
        for (Iterator<PGPSignature> it = k.getSignaturesOfType(type); it.hasNext(); ) {
            PGPSignature s = it.next();
            RevocationReason r = s.getHashedSubPackets() == null ? null : s.getHashedSubPackets().getRevocationReason();
            if (r == null) continue;
            String text = Pgp.displaySafe(r.getRevocationDescription()).trim();
            String kind = r.getRevocationReason() == 1 ? "replaced" : r.getRevocationReason() == 2 ? "compromised"
                : r.getRevocationReason() == 3 ? "no longer used" : "no reason given";
            return " (" + kind + (text.isEmpty() ? "" : ": " + text) + ")";
        }
        return "";
    }

    private static boolean names(PGPPublicKey p, int subpacket) {
        for (Iterator<PGPSignature> it = p.getKeySignatures(); it.hasNext(); ) {
            PGPSignature s = it.next();
            if (s.getHashedSubPackets() != null && s.getHashedSubPackets().hasSubpacket(subpacket)) return true;
        }
        return false;
    }

    /** Direct-key signatures that claim to be the key's own but are not. */
    private static int unsound(PGPPublicKey p) {
        int n = 0;
        for (Iterator<PGPSignature> it = p.getKeySignatures(); it.hasNext(); ) {
            PGPSignature s = it.next();
            if (SelfSigs.from(s, p) && !SelfSigs.correct(s, p, x -> x.verifyCertification(p))) n++;
        }
        return n;
    }

    /** {@code odd[0]} counts unsound self-signatures, {@code odd[1]} certifications by unknown keys. */
    static List<Name> names(OpenPGPCertificate c, Collection<OpenPGPCertificate> known, Date now, int[] odd) {
        PGPPublicKey p = c.getPrimaryKey().getPGPPublicKey();
        List<Name> out = new ArrayList<>();
        int main = -1;
        Date best = null;
        for (byte[] id : SelfSigs.names(p)) {
            PGPSignature s = SelfSigs.name(p, id, now);
            String status = s == null ? "INVALID" : SelfSigs.nameRevoked(p, id, s, now) ? "REVOKED" : "VALID";
            if (status.equals("VALID")) {
                boolean flagged = s.getHashedSubPackets().isPrimaryUserID();
                if (flagged && (best == null || s.getCreationTime().after(best))) {
                    best = s.getCreationTime();
                    main = out.size();
                } else if (main < 0) main = out.size();
            }
            List<Certification> certs = new ArrayList<>();
            for (Iterator<PGPSignature> it = p.getSignaturesForID(id); it != null && it.hasNext(); ) {
                PGPSignature x = it.next();
                if (SelfSigs.from(x, p)) {
                    if (!SelfSigs.correct(x, p, y -> y.verifyCertification(id, p))) odd[0]++;
                    continue;
                }
                if (!PGPSignature.isCertification(x.getSignatureType())) continue;
                OpenPGPCertificate by = null;
                for (OpenPGPCertificate o : known) if (SelfSigs.from(x, o.getPrimaryKey().getPGPPublicKey())) by = o;
                if (by == null) { odd[1]++; continue; }
                Certification v = certification(p, id, x, by, now);
                // Of several by the same key, the newest counts.
                if (v == null || certs.stream().anyMatch(o -> o.by.equals(v.by) && o.made.after(v.made))) continue;
                certs.removeIf(o -> o.by.equals(v.by));
                certs.add(v);
            }
            out.add(new Name(Pgp.displaySafe(new String(id, java.nio.charset.StandardCharsets.UTF_8)), false, status, certs));
        }
        if (main >= 0) {
            Name n = out.remove(main);
            out.add(0, new Name(n.text, true, n.status, n.certifications));
        }
        return out;
    }

    /** The certification if it is genuine, in force and not withdrawn since. */
    static Certification certification(PGPPublicKey p, byte[] id, PGPSignature x, OpenPGPCertificate by, Date now) {
        PGPPublicKey signer = by.getPrimaryKey().getPGPPublicKey();
        long life = x.getHashedSubPackets() == null ? 0 : x.getHashedSubPackets().getSignatureExpirationTime();
        if (x.getCreationTime().after(now) || life > 0 && x.getCreationTime().getTime() + life * 1000 <= now.getTime()
            || Pgp.isRevoked(by.getPrimaryKey(), x.getCreationTime())
            || !SelfSigs.correct(x, signer, s -> s.verifyCertification(id, p))) return null;
        for (Iterator<PGPSignature> it = p.getSignaturesForID(id); it.hasNext(); ) {
            PGPSignature r = it.next();
            if (r.getSignatureType() == PGPSignature.CERTIFICATION_REVOCATION
                && !r.getCreationTime().before(x.getCreationTime()) && !r.getCreationTime().after(now)
                && SelfSigs.correct(r, signer, s -> s.verifyCertification(id, p))) return null;
        }
        List<Name> theirs = names(by, List.of(), now, new int[2]);
        String name = !theirs.isEmpty() && theirs.get(0).main ? theirs.get(0).text : "Key " + Keyring.fpr(signer).substring(0, 16);
        return new Certification(Keyring.fpr(signer), name, x.getCreationTime(), x.getHashedSubPackets().isExportable());
    }

    /** The whole description as text, for the command line. */
    public String describe() {
        StringBuilder b = new StringBuilder();
        b.append(KeyInfo.pretty(fingerprint)).append('\n');
        b.append("Version ").append(version).append(", ").append(status.name().toLowerCase(Locale.ROOT))
            .append(verified ? ", verified by you" : ", not verified by you").append(secret ? ", your own key" : "").append('\n');
        for (Name n : names) {
            b.append("Name: ").append(n.text).append(n.main ? " (main)" : "")
                .append(n.status.equals("VALID") ? "" : " (" + n.status.toLowerCase(Locale.ROOT) + ")").append('\n');
            for (Certification x : n.certifications) {
                b.append("  certified by ").append(x.name).append(" [").append(x.by, 0, 16).append("] on ").append(day(x.made))
                    .append(x.exportable ? "" : ", private").append('\n');
            }
        }
        for (Part x : parts) {
            b.append(x == parts.get(0) ? "Primary key" : "Subkey").append(x.used ? " *" : "").append('\n');
            b.append("  ").append(KeyInfo.pretty(x.fingerprint)).append('\n');
            b.append("  ").append(x.algorithm).append(", ").append(x.size).append(", ")
                .append(x.postQuantum ? "post-quantum" : "classical").append(x.deprecated ? ", deprecated" : "").append(", version ").append(x.version).append('\n');
            b.append("  Created ").append(day(x.created)).append(", ")
                .append(x.expires == null ? "never expires" : "expires " + day(x.expires)).append(", ")
                .append(x.status.toLowerCase(Locale.ROOT)).append('\n');
            b.append("  Purpose: ").append(x.purpose()).append(". ").append(x.reason).append('\n');
            b.append("  ").append(x.check).append('\n');
        }
        b.append("Accepts ciphers: ").append(list(ciphers)).append('\n');
        b.append("Accepts AEAD: ").append(list(modes)).append(seipdV2 ? "" : " (SEIPD v2 not supported)").append('\n');
        b.append("Accepts hashes: ").append(list(hashes)).append('\n');
        b.append("Messages: ").append(encryption == null ? "cannot be encrypted to this key" : encryption).append('\n');
        for (String s : problems) b.append("! ").append(s).append('\n');
        for (String s : notes) b.append("- ").append(s).append('\n');
        return b.toString();
    }

    private static String list(List<String> l) { return l.isEmpty() ? "none listed" : l.stream().collect(Collectors.joining(", ")); }

    private static String day(Date d) { return d.toInstant().toString().substring(0, 10); }
}
