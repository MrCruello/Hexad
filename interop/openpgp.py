"""A small OpenPGP writer that shares no code with either engine. It can also write data the RFCs forbid.

Only for tests: keys are throwaway and nothing here is constant time. Section numbers are from RFC 9580.
"""
import hashlib, os, struct

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, mldsa, padding, rsa, x25519, x448
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESOCB3
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

T0 = 1_704_067_200  # 2024-01-01, when every key is made
T1 = T0 + 86_400 * 30  # when document signatures are made
AES128, AES192, AES256 = 7, 8, 9
KEYLEN = {7: 16, 8: 24, 9: 32}
EAX, OCB, GCM = 1, 2, 3
NONCE = {EAX: 16, OCB: 15, GCM: 12}
RSA, ELGAMAL, DSA, ECDH, ECDSA, EDDSA_LEGACY, X25519, X448, ED25519, ED448 = 1, 16, 17, 18, 19, 22, 25, 26, 27, 28
SHA1, SHA256, SHA384, SHA512, SHA224, SHA3_256, SHA3_512 = 2, 8, 9, 10, 11, 12, 14
HASH = {SHA1: ("sha1", hashes.SHA1, 0), SHA256: ("sha256", hashes.SHA256, 16), SHA384: ("sha384", hashes.SHA384, 24),
        SHA512: ("sha512", hashes.SHA512, 32), SHA224: ("sha224", hashes.SHA224, 16),
        SHA3_256: ("sha3_256", hashes.SHA3_256, 16), SHA3_512: ("sha3_512", hashes.SHA3_512, 32)}
OID = {"p256": bytes.fromhex("2A8648CE3D030107"), "p384": bytes.fromhex("2B81040022"), "p521": bytes.fromhex("2B81040023"),
       "ed25519legacy": bytes.fromhex("2B06010401DA470F01"), "cv25519legacy": bytes.fromhex("2B060104019755010501")}
CURVE = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1}
be = lambda n, size: n.to_bytes(size, "big")


def length(n):
    return be(n, 1) if n < 192 else be(((n - 192) >> 8) + 192, 1) + be((n - 192) & 255, 1) if n < 8384 else b"\xff" + be(n, 4)


def packet(tag, body, form="new"):
    if form == "old":
        return be(0x80 | tag << 2 | 2, 1) + be(len(body), 4) + body
    if form == "partial":  # 512-octet pieces, then the rest
        out = be(0xC0 | tag, 1)
        while len(body) > 512:
            out, body = out + b"\xe9" + body[:512], body[512:]
        return out + length(len(body)) + body
    return be(0xC0 | tag, 1) + length(len(body)) + body


def mpi(n):
    n = int.from_bytes(n, "big") if isinstance(n, bytes) else n
    return be(n.bit_length(), 2) + be(n, (n.bit_length() + 7) // 8)


def raw(k):
    return k.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def raw_secret(k):
    return k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def sub(typ, data, critical=False):
    return length(len(data) + 1) + be(typ | (0x80 if critical else 0), 1) + data


class Key:
    """A primary key or subkey. `alg` is the algorithm ID; `curve` or `bits` say more where needed."""

    def __init__(self, alg, version=6, curve=None, bits=None, material=None, kdf=None, made=T0):
        self.alg, self.version, self.curve, self.made = alg, version, curve, made
        secret = None
        if material is not None:
            self.private, pub = None, material
        elif alg == ED25519:
            self.private = ed25519.Ed25519PrivateKey.generate()
        elif alg == ED448:
            self.private = ed448.Ed448PrivateKey.generate()
        elif alg == X25519:
            self.private = x25519.X25519PrivateKey.generate()
        elif alg == X448:
            self.private = x448.X448PrivateKey.generate()
        elif alg == 30:  # ML-DSA-65+Ed25519, RFC 9980 section 5
            self.private = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
            pub = raw(self.private[0].public_key()) + self.private[1].public_key().public_bytes_raw()
            secret = raw_secret(self.private[0]) + self.private[1].private_bytes_raw()
        elif alg == RSA:
            self.private = rsa.generate_private_key(65537, bits)
            n = self.private.private_numbers()
            pub = mpi(n.public_numbers.n) + mpi(n.public_numbers.e)
            secret = mpi(n.d) + mpi(n.p) + mpi(n.q) + mpi(pow(n.p, -1, n.q))
        elif alg == DSA:
            self.private = dsa.generate_private_key(bits)
            n = self.private.private_numbers()
            p = n.public_numbers.parameter_numbers
            pub, secret = mpi(p.p) + mpi(p.q) + mpi(p.g) + mpi(n.public_numbers.y), mpi(n.x)
        elif alg == EDDSA_LEGACY:
            self.private = ed25519.Ed25519PrivateKey.generate()
            pub, secret = self._oid() + mpi(b"\x40" + raw(self.private.public_key())), mpi(raw_secret(self.private))
        elif alg == ECDH and curve == "cv25519legacy":
            self.private = x25519.X25519PrivateKey.generate()
            pub = self._oid() + mpi(b"\x40" + raw(self.private.public_key())) + (kdf or b"\x03\x01\x08\x07")
        else:
            self.private = ec.generate_private_key(CURVE[curve]())
            point = self.private.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
            pub = self._oid() + mpi(point) + ((kdf or {"p256": b"\x03\x01\x08\x07", "p384": b"\x03\x01\x09\x08",
                                                        "p521": b"\x03\x01\x0a\x09"}[curve]) if alg == ECDH else b"")
            secret = mpi(self.private.private_numbers().private_value)
        if alg in (ED25519, ED448, X25519, X448) and material is None:
            pub, secret = raw(self.private.public_key()), raw_secret(self.private)
        self.pub, self.secret = pub, secret

    def _oid(self):
        return be(len(OID[self.curve]), 1) + OID[self.curve]

    @property
    def body(self):
        head = be(self.version, 1) + be(self.made, 4) + be(self.alg, 1)
        return head + (be(len(self.pub), 4) if self.version == 6 else b"") + self.pub

    @property
    def hashed(self):  # 5.2.4
        return b"\x9b" + be(len(self.body), 4) + self.body if self.version == 6 else b"\x99" + be(len(self.body), 2) + self.body

    @property
    def fpr(self):
        return hashlib.sha256(self.hashed).digest() if self.version == 6 else hashlib.sha1(self.hashed).digest()

    @property
    def keyid(self):
        return self.fpr[:8] if self.version == 6 else self.fpr[-8:]

    def secret_body(self, tail=None):
        """Unprotected (S2K usage 0). `tail` replaces everything after the public part."""
        if tail is None:
            tail = b"\0" + self.secret + (b"" if self.version == 6 else be(sum(self.secret) % 65536, 2))
        return self.body + tail

    def sign(self, digest, algo):
        h = HASH[algo][1]()
        if self.alg == 30:
            return self.private[0].sign(digest) + self.private[1].sign(digest)
        if self.alg in (ED25519, ED448):
            return self.private.sign(digest)
        if self.alg == EDDSA_LEGACY:
            s = self.private.sign(digest)
            return mpi(s[:32]) + mpi(s[32:])
        if self.alg == RSA:
            return mpi(self.private.sign(digest, padding.PKCS1v15(), Prehashed(h)))
        args = (digest, ec.ECDSA(Prehashed(h))) if self.alg == ECDSA else (digest, Prehashed(h))
        return b"".join(map(mpi, decode_dss_signature(self.private.sign(*args))))


def signature(key, data, typ=0, algo=SHA512, made=T1, extra=b"", unhashed=b"", version=None, salt=None, left=None,
              issuer=True, dated=True, issuer_version=None, alg=None, mangle=lambda s: s):
    """A Signature packet body. Every deviation from the RFC has to be asked for by name."""
    v = version or key.version
    hs = (sub(2, be(made, 4), True) if dated else b"") + extra
    if issuer:
        hs += sub(33, be(issuer_version or key.version, 1) + key.fpr)
    size = 4 if v == 6 else 2
    salt = (os.urandom(HASH[algo][2]) if salt is None else salt) if v == 6 else b""
    head = be(v, 1) + be(typ, 1) + be(alg or key.alg, 1) + be(algo, 1) + be(len(hs), size) + hs
    digest = hashlib.new(HASH[algo][0], salt + data + head + be(v, 1) + b"\xff" + be(len(head), 4)).digest()
    return (head + be(len(unhashed), size) + unhashed + (left or digest[:2]) + (be(len(salt), 1) + salt if v == 6 else b"")
            + mangle(key.sign(digest, algo)))


PREFS = (sub(11, bytes([AES256, AES128])) + sub(21, bytes([SHA512, SHA256])) + sub(30, b"\x09")
         + sub(39, bytes([AES256, OCB, AES128, OCB])))
UID = b"Test <test@example.org>"


def certificate(primary, subkeys=(), flags=0x03, secret=False, prefs=PREFS, direct=None, uid=UID, at=T0, extra=b""):
    """`subkeys` holds (key, flags) or (key, binding packet body or None). `direct` overrides the self-signature body."""
    def put(tag, k):
        return packet(tag[1], k.secret_body()) if secret else packet(tag[0], k.body)
    selfsig = sub(27, bytes([flags]), True) + prefs + extra
    out = put((6, 5), primary)
    if primary.version == 6:
        d = signature(primary, primary.hashed, 0x1F, made=at, extra=selfsig) if direct is None else direct
        out += packet(2, d) if d else b""
    if uid:
        over = primary.hashed + b"\xb4" + be(len(uid), 4) + uid
        out += packet(13, uid) + packet(2, signature(primary, over, 0x13, made=at,
                                                     extra=b"" if primary.version == 6 else selfsig))
    for k, how in subkeys:
        out += put((14, 7), k)
        if isinstance(how, int):
            how = binding(primary, k, how, at)
        if how is not None:
            out += packet(2, how)
    return out


def binding(primary, k, flags, at=T0, extra=b"", back=True, **kw):
    more = sub(27, bytes([flags]), True) + extra
    if flags & 2 and back:
        more += sub(32, signature(k, primary.hashed + k.hashed, 0x19, made=at))
    return signature(primary, primary.hashed + k.hashed, 0x18, made=at, extra=more, **kw)


# ---- encryption ------------------------------------------------------------------------------------------------------

def hkdf(ikm, info, size, salt=None, algo=hashes.SHA256):
    return HKDF(algo(), size, salt, info).derive(ikm)


def _omac(key, t, data):
    c = CMAC(algorithms.AES(key))
    c.update(bytes(15) + bytes([t]) + data)
    return c.finalize()


def aead(mode, key, nonce, data, ad):
    if mode == GCM:
        return AESGCM(key).encrypt(nonce, data, ad)
    if mode == OCB:
        return AESOCB3(key).encrypt(nonce, data, ad)
    n = _omac(key, 0, nonce)
    c = Cipher(algorithms.AES(key), modes.CTR(n)).encryptor().update(data)
    return c + bytes(a ^ b ^ d for a, b, d in zip(n, _omac(key, 1, ad), _omac(key, 2, c)))


def seipd2(session, data, cipher=AES256, mode=OCB, chunk=6, cut=False):  # 5.13.2
    salt, ad = os.urandom(32), bytes([0xD2, 2, cipher, mode, chunk])
    okm = hkdf(session, ad, KEYLEN[cipher] + NONCE[mode] - 8, salt)
    key, iv = okm[:KEYLEN[cipher]], okm[KEYLEN[cipher]:]
    size, out, n = 1 << (min(chunk, 16) + 6), b"", 0
    for i in range(0, len(data), size):
        out += aead(mode, key, iv + be(n, 8), data[i:i + size], ad)
        n += 1
    if not cut:
        out += aead(mode, key, iv + be(n, 8), b"", ad + be(len(data), 8))
    return packet(18, bytes([2, cipher, mode, chunk]) + salt + out)


def cfb(key, data):
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        CFB = modes.CFB
    return Cipher(algorithms.AES(key), CFB(bytes(16))).encryptor().update(data)


def seipd1(session, data, bad=False):  # 5.13.1
    p = os.urandom(16)
    plain = p + p[-2:] + data + b"\xd3\x14"
    mac = hashlib.sha1(plain).digest()
    return packet(18, b"\x01" + cfb(session, plain + (bytes(20) if bad else mac)))


def sed(session, data):  # 5.7, with its resynchronisation step
    p = os.urandom(16)
    first = cfb(session, p + p[-2:])
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        CFB = modes.CFB
    return packet(9, first + Cipher(algorithms.AES(session), CFB(first[2:18])).encryptor().update(data))


def s2k(password, size, algo=SHA256):  # 3.7.1.3
    salt, coded = os.urandom(8), 0x60
    count = (16 + (coded & 15)) << ((coded >> 4) + 6)
    block = salt + password
    out, i = b"", 0
    while len(out) < size:
        out += hashlib.new(HASH[algo][0], bytes(i) + (block * (count // len(block) + 1))[:max(count, len(block))]).digest()
        i += 1
    return out[:size], bytes([3, algo]) + salt + bytes([coded])


def skesk4(password, session, cipher=AES256):  # 5.3.1
    k, spec = s2k(password, KEYLEN[cipher])
    return packet(3, bytes([4, cipher]) + spec + cfb(k, bytes([cipher]) + session))


def skesk6(password, session, cipher=AES256, mode=OCB, spec=None):  # 5.3.2
    k, spec = spec or s2k(password, KEYLEN[cipher])
    nonce, ad = os.urandom(NONCE[mode]), bytes([0xC3, 6, cipher, mode])
    fields = bytes([cipher, mode, len(spec)]) + spec + nonce
    return packet(3, b"\x06" + be(len(fields), 1) + fields + aead(mode, hkdf(k, ad, KEYLEN[cipher]), nonce, session, ad))


def pkesk(key, session, version=None, cipher=AES256, hidden=False):  # 5.1.6, 5.1.7
    v = version or (6 if key.version == 6 else 3)
    cls, info, size, h = ((x25519.X25519PrivateKey, b"OpenPGP X25519", 16, hashes.SHA256) if key.alg == X25519
                          else (x448.X448PrivateKey, b"OpenPGP X448", 32, hashes.SHA512))
    e = cls.generate()
    eph = raw(e.public_key())
    kek = hkdf(eph + key.pub + e.exchange(key.private.public_key()), info, size, algo=h)
    esk = (b"" if v == 6 else be(cipher, 1)) + aes_key_wrap(kek, session)
    if v == 6:
        who = b"\0" if hidden else be(len(key.fpr) + 1, 1) + be(key.version, 1) + key.fpr
    else:
        who = bytes(8) if hidden else key.keyid
    return packet(1, be(v, 1) + who + be(key.alg, 1) + eph + be(len(esk), 1) + esk)


def literal(data, form="new", kind=b"b"):
    return packet(11, kind + b"\0" + be(0, 4) + data, form)


def armor(kind, data, checksum=None, wrap=64, headers=""):
    import base64
    b = base64.b64encode(data).decode()
    lines = "\n".join(b[i:i + wrap] for i in range(0, len(b), wrap))
    return (f"-----BEGIN PGP {kind}-----\n{headers}\n{lines}\n" + (f"={checksum}\n" if checksum else "")
            + f"-----END PGP {kind}-----\n").encode()
