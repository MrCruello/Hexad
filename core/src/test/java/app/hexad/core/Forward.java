package app.hexad.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;

import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPEncryptedDataList;
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.operator.PGPDataEncryptorBuilder;

/** Opens a message and encrypts what is in it, signature included, to someone else. */
final class Forward {
    static byte[] to(Keyring ring, byte[] message, char[] pass, String other) throws Exception {
        PGPEncryptedDataList l = (PGPEncryptedDataList) Pgp.IMPL.pgpObjectFactory(
            Packets.open(new ByteArrayInputStream(message))).nextObject();
        PGPPublicKeyEncryptedData d = (PGPPublicKeyEncryptedData) l.get(0);
        byte[] inner = null;
        for (KeyInfo k : ring.list()) {
            if (!k.secret()) continue;
            OpenPGPKey.OpenPGPSecretKey s = ring.secret(k.fingerprint()).getSecretKey(d.getKeyIdentifier());
            if (s == null) continue;
            inner = Pgp.readLimited(d.getDataStream(Pgp.IMPL.publicKeyDataDecryptorFactory(
                Pgp.unlock(s, pass).getKeyPair().getPrivateKey())), 1 << 20);
        }
        PGPDataEncryptorBuilder b = Pgp.IMPL.pgpDataEncryptorBuilder(9);
        b.setWithAEAD(2, 6);
        b.setUseV6AEAD();
        PGPEncryptedDataGenerator g = new PGPEncryptedDataGenerator(b);
        for (OpenPGPComponentKey k : Pgp.encryptionKeys(ring.cert(other))) {
            g.addMethod(Pgp.IMPL.publicKeyKeyEncryptionMethodGenerator(k.getPGPPublicKey()));
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (java.io.OutputStream o = g.open(out, new byte[4096])) { o.write(inner); }
        return out.toByteArray();
    }
}
