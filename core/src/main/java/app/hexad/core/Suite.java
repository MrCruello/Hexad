package app.hexad.core;

import java.util.Arrays;
import java.util.Date;
import java.util.List;

import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites;
import org.bouncycastle.bcpg.sig.PreferredAlgorithms;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;

/** The encryption a message will use. {@code aead} means SEIPD version 2, otherwise version 1. */
record Suite(boolean aead, int cipher, int mode) {
    private static final int[] MODES = {AEADAlgorithmTags.OCB, AEADAlgorithmTags.GCM, AEADAlgorithmTags.EAX};

    /**
     * AEAD when every recipient supports it; AES-256 whenever all accept it. The mode is the one they all like best,
     * else OCB, GCM or EAX, whichever all accept.
     */
    static Suite negotiate(List<OpenPGPCertificate> certs) {
        boolean aead = true;
        boolean aes256 = true;
        Integer favourite = null;
        boolean agree = true;
        for (OpenPGPCertificate c : certs) {
            Features f = c.getPrimaryKey().getFeatures();
            aead &= f != null && f.supportsSEIPDv2();
            aes256 &= accepts(c, SymmetricKeyAlgorithmTags.AES_256, 0);
            Integer first = null;
            PreferredAEADCiphersuites s = c.getPrimaryKey().getAEADCipherSuitePreferences();
            if (s != null) {
                for (PreferredAEADCiphersuites.Combination x : s.getAlgorithms()) {
                    int m = x.getAeadAlgorithm();
                    if (first == null && x.getSymmetricAlgorithm() == SymmetricKeyAlgorithmTags.AES_256
                        && (m == MODES[0] || m == MODES[1] || m == MODES[2])) first = m;
                }
            }
            if (first == null) first = AEADAlgorithmTags.OCB;
            agree &= favourite == null || favourite.equals(first);
            favourite = first;
        }
        if (!aead) {
            return new Suite(false, aes256 ? SymmetricKeyAlgorithmTags.AES_256 : SymmetricKeyAlgorithmTags.AES_128, 0);
        }
        if (certs.isEmpty()) return new Suite(true, SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB);
        if (agree && allAccept(certs, favourite)) return new Suite(true, SymmetricKeyAlgorithmTags.AES_256, favourite);
        for (int m : MODES) if (allAccept(certs, m)) return new Suite(true, SymmetricKeyAlgorithmTags.AES_256, m);
        // Every SEIPD v2 program must know this one (RFC 9580, section 5.2.3.15).
        return new Suite(true, SymmetricKeyAlgorithmTags.AES_128, AEADAlgorithmTags.OCB);
    }

    private static boolean allAccept(List<OpenPGPCertificate> certs, int mode) {
        for (OpenPGPCertificate c : certs) if (!accepts(c, SymmetricKeyAlgorithmTags.AES_256, mode)) return false;
        return true;
    }

    /**
     * Whether a key says it accepts a cipher, with an AEAD mode or, if that is 0, in SEIPD version 1. AES-128 is always
     * accepted, and so is AES-256 by keys with a post-quantum part (RFC 9580, sections 5.2.3.14 and 5.2.3.15; RFC 9980,
     * section 7.1).
     */
    static boolean accepts(OpenPGPCertificate c, int cipher, int mode) {
        OpenPGPComponentKey p = c.getPrimaryKey();
        boolean pq = c.getKeys().stream().anyMatch(k -> Algorithms.isPostQuantum(k.getAlgorithm()));
        boolean implicit = cipher == SymmetricKeyAlgorithmTags.AES_128 || pq && cipher == SymmetricKeyAlgorithmTags.AES_256;
        if (mode != 0) {
            if (implicit && mode == AEADAlgorithmTags.OCB) return true;
            PreferredAEADCiphersuites s = p.getAEADCipherSuitePreferences();
            if (s == null) return false;
            for (PreferredAEADCiphersuites.Combination x : s.getAlgorithms()) {
                if (x.getSymmetricAlgorithm() == cipher && x.getAeadAlgorithm() == mode) return true;
            }
            return false;
        }
        if (implicit) return true;
        PreferredAlgorithms s = p.getSymmetricCipherPreferences();
        if (s != null) for (int a : s.getPreferences()) if (a == cipher) return true;
        return false;
    }

    /** The first compression every recipient accepts, or none (RFC 9580, section 12.3.1). */
    static int compression(List<OpenPGPCertificate> certs) {
        for (int a : new int[] {CompressionAlgorithmTags.ZLIB, CompressionAlgorithmTags.ZIP}) {
            boolean all = true;
            for (OpenPGPCertificate c : certs) {
                PGPSignature s = SelfSigs.main(c.getPrimaryKey().getPGPPublicKey(), new Date());
                int[] p = s == null ? null : s.getHashedSubPackets().getPreferredCompressionAlgorithms();
                all &= p != null && Arrays.stream(p).anyMatch(x -> x == a);
            }
            if (all) return a;
        }
        return CompressionAlgorithmTags.UNCOMPRESSED;
    }

    String describe() {
        return Algorithms.cipher(cipher) + (aead ? " " + Algorithms.mode(mode) + " (SEIPD v2)"
            : " with a tamper check (SEIPD v1)");
    }
}
