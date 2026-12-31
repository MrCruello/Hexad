package app.hexad.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.BCPGObject;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.bcpg.SecretSubkeyPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.Features;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.PreferredAEADCiphersuites;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.PGPUserAttributeSubpacketVector;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder;

/** One unlocked key while it is being changed. Every change is a new signature by the primary key. */
final class KeyEditor {
    private PGPSecretKeyRing ring;
    private final PGPPrivateKey secret;
    /** For new parts; null if the key has no passphrase. */
    private final char[] passphrase;

    KeyEditor(OpenPGPKey key, char[] passphrase) throws HexadException {
        OpenPGPKey.OpenPGPSecretKey k = key.getPrimarySecretKey();
        if (k.getPGPSecretKey().isPrivateKeyEmpty()) {
            throw new HexadException(HexadException.Kind.UNSUPPORTED,
                "The primary secret key is not here (it may be on a smart card), so this key cannot be changed.");
        }
        secret = Pgp.unlock(k, passphrase).getKeyPair().getPrivateKey();
        ring = key.getPGPSecretKeyRing();
        this.passphrase = k.isLocked() ? passphrase : null;
    }

    private KeyEditor(PGPSecretKeyRing ring, PGPPrivateKey secret, char[] passphrase) {
        this.ring = ring;
        this.secret = secret;
        this.passphrase = passphrase;
    }

    PGPPublicKey primary() { return ring.getPublicKey(); }

    OpenPGPKey done() throws PGPException, IOException {
        // Reading it back proves that what is about to be stored is well formed.
        return new OpenPGPKey(new PGPSecretKeyRing(ring.getEncoded(), Pgp.IMPL.keyFingerPrintCalculator()), Pgp.IMPL);
    }

    // ---- creating ------------------------------------------------------------------------------------------

    /** Always the same shape: a primary key that only certifies, one signing part and one encryption part. */
    static OpenPGPKey create(KeyProfile p, String name, char[] pass, Date expires)
        throws PGPException, IOException, HexadException {
        Date now = new Date(System.currentTimeMillis() / 1000 * 1000);
        char[] lock = pass != null && pass.length > 0 ? pass : null;
        PGPKeyPair pair = p.primary.make(generator(p.version, now));
        PGPPublicKey pub = pair.getPublicKey();
        PGPSecretKeyRing ring = new PGPSecretKeyRing(List.of(lock(pair.getPrivateKey(), pub, true, lock)));
        KeyEditor e = new KeyEditor(ring, pair.getPrivateKey(), lock);
        long life = life(pub, expires);
        // Programs that need a plain version 4 key do not know SEIPD version 2.
        boolean v2 = p.encryption.postQuantum;
        SelfSigs.Fill main = g -> {
            g.setKeyFlags(true, KeyFlags.CERTIFY_OTHER);
            g.setFeature(false, (byte) (Features.FEATURE_MODIFICATION_DETECTION | (v2 ? Features.FEATURE_SEIPD_V2 : 0)));
            g.setPreferredSymmetricAlgorithms(false,
                new int[] {SymmetricKeyAlgorithmTags.AES_256, SymmetricKeyAlgorithmTags.AES_128});
            g.setPreferredHashAlgorithms(false, new int[] {HashAlgorithmTags.SHA512, HashAlgorithmTags.SHA3_512,
                HashAlgorithmTags.SHA384, HashAlgorithmTags.SHA256});
            g.setPreferredCompressionAlgorithms(false, new int[] {CompressionAlgorithmTags.UNCOMPRESSED,
                CompressionAlgorithmTags.ZLIB, CompressionAlgorithmTags.ZIP});
            if (v2) {
                g.setPreferredAEADCiphersuites(PreferredAEADCiphersuites.builder(false)
                    .addCombination(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB)
                    .addCombination(SymmetricKeyAlgorithmTags.AES_128, AEADAlgorithmTags.OCB));
            }
            if (life > 0) g.setKeyExpirationTime(true, life);
        };
        if (p.version == 6) e.addDirect(now, main);
        e.certifyName(name, now, g -> {
            if (p.version != 6) main.into(g);
            g.setPrimaryUserID(false, true);
        });
        e.addPart(p.signing, now, null);
        e.addPart(p.encryption, now, null);
        return e.done();
    }

    private static PGPKeyPairGenerator generator(int version, Date when) {
        return Pgp.IMPL.pgpKeyPairGeneratorProvider().get(version, when);
    }

    /** Seconds from creation to expiry, or 0 for never. */
    private static long life(PGPPublicKey k, Date expires) throws HexadException {
        if (expires == null) return 0;
        long s = (expires.getTime() - k.getCreationTime().getTime()) / 1000;
        if (s <= 0 || !expires.after(new Date())) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The expiry date must be in the future.");
        }
        if (s > 0xFFFFFFFFL) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, "The expiry date is too far away.");
        }
        return s;
    }

    // ---- the key as a whole ----------------------------------------------------------------------------------

    void setExpiry(Date expires) throws PGPException, IOException, HexadException {
        PGPPublicKey p = primary();
        long life = life(p, expires);
        Date now = new Date();
        PGPSignature old = SelfSigs.main(p, now);
        if (old == null) throw new HexadException(HexadException.Kind.DAMAGED, "The key has no valid self-signature.");
        List<PGPSignature> own = new ArrayList<>();
        p.getKeySignatures().forEachRemaining(own::add);
        for (byte[] id : SelfSigs.names(p)) p.getSignaturesForID(id).forEachRemaining(own::add);
        Date when = SelfSigs.after(own.iterator());
        SelfSigs.Fill expiry = g -> { if (life > 0) g.setKeyExpirationTime(true, life); };
        PGPSignature direct = SelfSigs.direct(p, now);
        if (direct != null) addDirect(when, g -> { SelfSigs.copy(old, g); expiry.into(g); });
        if (p.getVersion() == 6) return;
        // Older keys carry the date with every name.
        for (byte[] id : SelfSigs.names(p)) {
            PGPSignature s = SelfSigs.name(p, id, now);
            String text = Pgp.utf8(id);
            if (s == null || text == null || SelfSigs.nameRevoked(p, id, s, now)) continue;
            certifyName(text, when, g -> {
                SelfSigs.copy(s, g, SignatureSubpacketTags.PRIMARY_USER_ID);
                expiry.into(g);
            });
        }
    }

    private void addDirect(Date when, SelfSigs.Fill fill) throws PGPException, IOException {
        PGPPublicKey p = primary();
        replace(PGPPublicKey.addCertification(p, SelfSigs.make(PGPSignature.DIRECT_KEY, secret, p, when, fill,
            g -> g.generateCertification(p))));
    }

    PGPSignature revocation(byte code, String reason) throws PGPException, HexadException {
        PGPPublicKey p = primary();
        return SelfSigs.make(PGPSignature.KEY_REVOCATION, secret, p, SelfSigs.after(p.getKeySignatures()),
            g -> g.setRevocationReason(true, code, reason == null ? "" : reason), g -> g.generateCertification(p));
    }

    void add(PGPSignature revocation) { replace(PGPPublicKey.addCertification(primary(), revocation)); }

    private void replace(PGPPublicKey k) { ring = PGPSecretKeyRing.insertOrReplacePublicKey(ring, k); }

    // ---- names -----------------------------------------------------------------------------------------------

    private void certifyName(String name, Date when, SelfSigs.Fill fill) throws PGPException {
        PGPPublicKey p = primary();
        replace(PGPPublicKey.addCertification(p, name, SelfSigs.make(PGPSignature.POSITIVE_CERTIFICATION, secret, p,
            when, fill, g -> g.generateCertification(name, p))));
    }

    /** Adds a name, or confirms an existing one again. {@code main} makes it the one shown first. */
    void addName(String name, boolean main) throws PGPException, HexadException {
        PGPPublicKey p = primary();
        PGPSignature prefs = p.getVersion() == 6 ? null : SelfSigs.main(p, new Date());
        List<PGPSignature> old = new ArrayList<>();
        // The newest main name wins, so this has to be newer than every other name.
        for (byte[] id : SelfSigs.names(p)) p.getSignaturesForID(id).forEachRemaining(old::add);
        certifyName(name, SelfSigs.after(old.iterator()), g -> {
            if (prefs != null) SelfSigs.copy(prefs, g, SignatureSubpacketTags.KEY_EXPIRE_TIME);
            if (main) g.setPrimaryUserID(false, true);
        });
    }

    void revokeName(String name) throws PGPException, HexadException {
        PGPPublicKey p = primary();
        byte userIdNotValid = 32;
        replace(PGPPublicKey.addCertification(p, name, SelfSigs.make(PGPSignature.CERTIFICATION_REVOCATION, secret, p,
            SelfSigs.after(p.getSignaturesForID(name)), g -> g.setRevocationReason(true, userIdNotValid, ""),
            g -> g.generateCertification(name, p))));
    }

    // ---- subkeys ---------------------------------------------------------------------------------------------

    void addPart(PartType type, Date when, Date expires) throws PGPException, IOException, HexadException {
        PGPPublicKey p = primary();
        if (!type.allowedIn(p.getVersion())) {
            throw new HexadException(HexadException.Kind.INVALID_INPUT, type.postQuantum
                ? "A version " + p.getVersion() + " key cannot hold " + type.label + ": the OpenPGP standard does not allow it."
                : type.label + " is only for version 4 keys. Use a post-quantum type here.");
        }
        PGPKeyPair pair = type.make(generator(p.getVersion(), when))
            .asSubkey(Pgp.IMPL.keyFingerPrintCalculator());
        PGPPublicKey sub = pair.getPublicKey();
        long life = life(sub, expires);
        PGPSignature consent = !type.signs ? null : SelfSigs.make(PGPSignature.PRIMARYKEY_BINDING, pair.getPrivateKey(),
            sub, when, g -> { }, g -> g.generateCertification(p, sub));
        PGPSignature binding = bind(sub, when, g -> {
            g.setKeyFlags(true, type.signs ? KeyFlags.SIGN_DATA : KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE);
            if (life > 0) g.setKeyExpirationTime(true, life);
            if (consent != null) g.addEmbeddedSignature(true, consent);
        });
        ring = PGPSecretKeyRing.insertSecretKey(ring,
            lock(pair.getPrivateKey(), PGPPublicKey.addCertification(sub, binding), false, passphrase));
    }

    private PGPSignature bind(PGPPublicKey sub, Date when, SelfSigs.Fill fill)
        throws PGPException, IOException, HexadException {
        return SelfSigs.make(PGPSignature.SUBKEY_BINDING, secret, primary(), when, fill,
            g -> g.generateCertification(primary(), sub));
    }

    private PGPPublicKey subkey(String fingerprint) throws HexadException {
        for (Iterator<PGPPublicKey> it = ring.getPublicKeys(); it.hasNext(); ) {
            PGPPublicKey k = it.next();
            if (!k.isMasterKey() && Keyring.fpr(k).equalsIgnoreCase(fingerprint.replace(" ", ""))) return k;
        }
        throw new HexadException(HexadException.Kind.NO_KEY, "This key has no such subkey.");
    }

    void setPartExpiry(String fingerprint, Date expires) throws PGPException, IOException, HexadException {
        PGPPublicKey sub = subkey(fingerprint);
        long life = life(sub, expires);
        PGPSignature old = SelfSigs.binding(primary(), sub, new Date());
        if (old == null) throw new HexadException(HexadException.Kind.DAMAGED, "That subkey is not validly bound to the key.");
        PGPSignature consent = SelfSigs.signs(old) ? SelfSigs.backSignature(old) : null;
        replace(PGPPublicKey.addCertification(sub, bind(sub, SelfSigs.after(sub.getSignatures()), g -> {
            SelfSigs.copy(old, g);
            if (life > 0) g.setKeyExpirationTime(true, life);
            if (consent != null) g.addEmbeddedSignature(true, consent);
        })));
    }

    void revokePart(String fingerprint, byte code, String reason) throws PGPException, HexadException {
        PGPPublicKey sub = subkey(fingerprint);
        PGPPublicKey p = primary();
        replace(PGPPublicKey.addCertification(sub, SelfSigs.make(PGPSignature.SUBKEY_REVOCATION, secret, p,
            SelfSigs.after(sub.getSignatures()), g -> g.setRevocationReason(true, code, reason == null ? "" : reason),
            g -> g.generateCertification(p, sub))));
    }

    // ---- other people's keys -----------------------------------------------------------------------------------

    /** Signs {@code name} on {@code target}, or withdraws an earlier signature on it. */
    PGPPublicKey certify(PGPPublicKey target, String name, boolean exportable, boolean withdraw)
        throws PGPException, HexadException {
        List<PGPSignature> old = new ArrayList<>();
        target.getSignaturesForID(name).forEachRemaining(s -> { if (SelfSigs.from(s, primary())) old.add(s); });
        return PGPPublicKey.addCertification(target, name, SelfSigs.make(
            withdraw ? PGPSignature.CERTIFICATION_REVOCATION : PGPSignature.DEFAULT_CERTIFICATION, secret, primary(),
            SelfSigs.after(old.iterator()), g -> { if (!exportable) g.setExportable(true, false); },
            g -> g.generateCertification(name, target)));
    }

    // ---- locking ---------------------------------------------------------------------------------------------

    /** Returns the key with every secret part locked by {@code newPass}, or open if that is empty. */
    static OpenPGPKey relock(OpenPGPKey key, char[] oldPass, char[] newPass)
        throws PGPException, IOException, HexadException {
        PGPSecretKeyRing ring = key.getPGPSecretKeyRing();
        for (OpenPGPKey.OpenPGPSecretKey k : key.getSecretKeys().values()) {
            PGPSecretKey old = k.getPGPSecretKey();
            if (old.isPrivateKeyEmpty()) continue;
            PGPPublicKey pub = old.getPublicKey();
            ring = PGPSecretKeyRing.insertSecretKey(ring, lock(Pgp.unlock(k, oldPass).getKeyPair().getPrivateKey(), pub,
                pub.isMasterKey(), newPass));
        }
        return new OpenPGPKey(new PGPSecretKeyRing(ring.getEncoded(), Pgp.IMPL.keyFingerPrintCalculator()), Pgp.IMPL);
    }

    /**
     * Protects a secret part with Argon2id and AES-256-OCB.
     *
     * <p>The packet is put together here because BouncyCastle 1.87 leaves a SHA-1 checksum inside the AEAD
     * plaintext. RFC 9580, section 5.5.3 has none there, and stricter programs then refuse to open the key.
     */
    private static PGPSecretKey lock(PGPPrivateKey priv, PGPPublicKey pub, boolean primary, char[] pass)
        throws PGPException, IOException {
        if (pass == null || pass.length == 0) return new PGPSecretKey(priv, pub, null, primary, null);
        PublicKeyPacket pp = pub.getPublicKeyPacket();
        byte[] plain = ((BCPGObject) priv.getPrivateKeyDataPacket()).getEncoded();
        PBESecretKeyEncryptor enc = new BcAEADSecretKeyEncryptorBuilder(AEADAlgorithmTags.OCB,
            SymmetricKeyAlgorithmTags.AES_256, S2K.Argon2Params.memoryConstrainedParameters()).build(pass.clone(), pp);
        byte[] locked = enc.encryptKeyData(plain, 0, plain.length);
        Arrays.fill(plain, (byte) 0);
        SecretKeyPacket sp = primary
            ? new SecretKeyPacket(pp, enc.getAlgorithm(), enc.getAeadAlgorithm(), SecretKeyPacket.USAGE_AEAD,
                enc.getS2K(), enc.getCipherIV(), locked)
            : new SecretSubkeyPacket(pp, enc.getAlgorithm(), enc.getAeadAlgorithm(), SecretKeyPacket.USAGE_AEAD,
                enc.getS2K(), enc.getCipherIV(), locked);
        return new PGPSecretKey(sp, pub);
    }
}
