package app.hexad.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.function.IntPredicate;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;

/** The signatures that hold a key together: finding the one that counts, and making new ones. */
final class SelfSigs {
    private SelfSigs() { }

    interface Over { boolean verify(PGPSignature s) throws PGPException; }

    interface Fill { void into(PGPSignatureSubpacketGenerator g) throws PGPException, IOException; }

    interface Make { PGPSignature with(PGPSignatureGenerator g) throws PGPException; }

    /** The subpackets of RFC 9580. A critical one outside this list, or a critical notation, voids a signature. */
    private static final int[] KNOWN = {2, 3, 4, 5, 6, 7, 9, 11, 12, 16, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
        33, 34, 35, 39};

    // ---- reading -------------------------------------------------------------------------------------------

    static boolean from(PGPSignature s, PGPPublicKey key) {
        for (KeyIdentifier id : s.getKeyIdentifiers()) if (id.matchesExplicit(key.getKeyIdentifier())) return true;
        return false;
    }

    /** Whether {@code s} is an acceptable signature by {@code by}, leaving its dates aside. */
    static boolean correct(PGPSignature s, PGPPublicKey by, Over over) {
        try {
            if (!from(s, by) || (by.getVersion() == 6) != (s.getVersion() == 6) || s.getHashedSubPackets() == null
                || !Pgp.POLICY.isAcceptableSignature(s)) return false;
            for (int t : s.getHashedSubPackets().getCriticalTags()) {
                if (Arrays.stream(KNOWN).noneMatch(k -> k == t)) return false;
            }
            s.init(Pgp.IMPL.pgpContentVerifierBuilderProvider(), by);
            Rules.checking(s);
            return over.verify(s);
        } catch (PGPException | RuntimeException e) {
            return false;
        }
    }

    private static boolean effective(PGPSignature s, PGPPublicKey target, Date at) {
        Date made = s.getCreationTime();
        long life = s.getHashedSubPackets().getSignatureExpirationTime();
        return !made.after(at) && !made.before(target.getCreationTime())
            && (life == 0 || made.getTime() + life * 1000 > at.getTime());
    }

    private static PGPSignature newest(Iterator<PGPSignature> all, PGPPublicKey primary, PGPPublicKey target, Date at,
                                       IntPredicate type, Over over) {
        PGPSignature best = null;
        while (all != null && all.hasNext()) {
            PGPSignature s = all.next();
            if (!type.test(s.getSignatureType()) || !correct(s, primary, over) || !effective(s, target, at)) continue;
            if (best == null || !s.getCreationTime().before(best.getCreationTime())) best = s;
        }
        return best;
    }

    static PGPSignature direct(PGPPublicKey p, Date at) {
        return newest(p.getKeySignatures(), p, p, at, t -> t == PGPSignature.DIRECT_KEY, s -> s.verifyCertification(p));
    }

    /** The newest confirmation of a name by the key itself, even if the name was revoked later. */
    static PGPSignature name(PGPPublicKey p, byte[] id, Date at) {
        return newest(p.getSignaturesForID(id), p, p, at, PGPSignature::isCertification, s -> s.verifyCertification(id, p));
    }

    static boolean nameRevoked(PGPPublicKey p, byte[] id, PGPSignature confirmed, Date at) {
        PGPSignature r = newest(p.getSignaturesForID(id), p, p, at, t -> t == PGPSignature.CERTIFICATION_REVOCATION,
            s -> s.verifyCertification(id, p));
        return r != null && !r.getCreationTime().before(confirmed.getCreationTime());
    }

    /** The signature that carries expiry, purposes and preferences. Version 6 keys need a direct one. */
    static PGPSignature main(PGPPublicKey p, Date at) {
        PGPSignature best = direct(p, at);
        if (p.getVersion() == 6) return best;
        PGPSignature uid = null;
        for (byte[] id : names(p)) {
            PGPSignature s = name(p, id, at);
            if (s == null || nameRevoked(p, id, s, at)) continue;
            if (uid == null || !s.getCreationTime().before(uid.getCreationTime())) uid = s;
        }
        return best == null || uid != null && !best.getCreationTime().after(uid.getCreationTime()) ? uid : best;
    }

    static List<byte[]> names(PGPPublicKey p) {
        List<byte[]> out = new ArrayList<>();
        p.getRawUserIDs().forEachRemaining(out::add);
        return out;
    }

    /** The newest binding of a subkey. One that allows signing only counts with the subkey's own consent. */
    static PGPSignature binding(PGPPublicKey p, PGPPublicKey sub, Date at) {
        return newest(sub.getSignatures(), p, sub, at, t -> t == PGPSignature.SUBKEY_BINDING,
            s -> s.verifyCertification(p, sub) && (!signs(s) || consent(p, sub, s)));
    }

    static boolean signs(PGPSignature s) { return (s.getHashedSubPackets().getKeyFlags() & KeyFlags.SIGN_DATA) != 0; }

    static boolean consent(PGPPublicKey p, PGPPublicKey sub, PGPSignature binding) throws PGPException {
        PGPSignature b = backSignature(binding);
        return b != null && b.getSignatureType() == PGPSignature.PRIMARYKEY_BINDING
            && correct(b, sub, s -> s.verifyCertification(p, sub));
    }

    static PGPSignature backSignature(PGPSignature binding) throws PGPException {
        for (PGPSignatureList l : new PGPSignatureList[] {binding.getHashedSubPackets().getEmbeddedSignatures(),
            binding.getUnhashedSubPackets().getEmbeddedSignatures()}) {
            if (!l.isEmpty()) return l.get(0);
        }
        return null;
    }

    /** When a key with this self-signature expires, or null. */
    static Date expiry(PGPPublicKey k, PGPSignature s) {
        long life = s == null ? 0 : s.getHashedSubPackets().getKeyExpirationTime();
        return life == 0 ? null : new Date(k.getCreationTime().getTime() + life * 1000);
    }

    // ---- making --------------------------------------------------------------------------------------------

    static PGPSignature make(int type, PGPPrivateKey by, PGPPublicKey byPublic, Date when, Fill fill, Make make)
        throws PGPException {
        PGPSignatureGenerator g = new PGPSignatureGenerator(
            Pgp.IMPL.pgpContentSignerBuilder(byPublic.getAlgorithm(), HashAlgorithmTags.SHA512), byPublic);
        g.init(type, by);
        PGPSignatureSubpacketGenerator h = new PGPSignatureSubpacketGenerator();
        h.setSignatureCreationTime(true, when);
        h.setIssuerFingerprint(false, byPublic);
        try {
            fill.into(h);
        } catch (IOException e) {
            throw new PGPException("could not put the signature together", e);
        }
        g.setHashedSubpackets(h.generate());
        return make.with(g);
    }

    /**
     * A moment later than every given signature. Signature times are whole seconds and the newest one counts, so
     * this may have to wait until that second has come.
     */
    static Date after(Iterator<PGPSignature> old) throws HexadException {
        long t = System.currentTimeMillis() / 1000 * 1000;
        while (old != null && old.hasNext()) {
            long made = old.next().getCreationTime().getTime();
            // One dated in the future is not in force and must not be waited for.
            if (made <= System.currentTimeMillis()) t = Math.max(t, made + 1000);
        }
        try {
            for (long left; (left = t - System.currentTimeMillis()) > 0; ) Thread.sleep(left);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "Cancelled.");
        }
        return new Date(t);
    }

    /** Carries purposes and preferences over to a replacement. */
    static void copy(PGPSignature from, PGPSignatureSubpacketGenerator to, int... more) {
        for (SignatureSubpacket s : from.getHashedSubPackets().toArray()) {
            switch (s.getType()) {
                case SignatureSubpacketTags.KEY_FLAGS:
                case SignatureSubpacketTags.FEATURES:
                case SignatureSubpacketTags.PREFERRED_SYM_ALGS:
                case SignatureSubpacketTags.PREFERRED_HASH_ALGS:
                case SignatureSubpacketTags.PREFERRED_COMP_ALGS:
                case SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS:
                case SignatureSubpacketTags.KEY_SERVER_PREFS:
                case SignatureSubpacketTags.PREFERRED_KEY_SERV:
                    to.addCustomSubpacket(s);
                    break;
                default:
                    if (Arrays.stream(more).anyMatch(t -> t == s.getType())) to.addCustomSubpacket(s);
            }
        }
    }
}
