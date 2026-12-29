#!/usr/bin/env python3
"""Writes interop/vectors/cases.tsv, the rule checks both engines run (ConformanceTest.java, tests/conformance.rs).

Columns: name, RFC section, operation, expected result, data, second input (both base64).
  decrypt  data = message, second = secret key or nothing; password "pw". Expected: ok, warn (ok with a warning), fail
  verify   data = signatures over DOC, second = certificate. Expected: how many are valid; the rest must not count
  clear    data = signed text, second = certificate. Expected: the same
  cipher   data = secret key. Expected: how a message encrypted to it is encrypted
  import   data = key. Expected: E and/or S if it can encrypt or sign, "-" if usable for neither or refused
"""
import base64, hashlib, os, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from openpgp import *

PW = b"pw"
DOC = b"hello\nworld\n"
MSG = b"hello"
rows = []


def case(name, section, op, want, data, second=b""):
    rows.append("\t".join([name, section, op, str(want), base64.b64encode(data).decode(), base64.b64encode(second).decode()]))


# ---- messages -------------------------------------------------------------------------------------------------------
S = {c: os.urandom(n) for c, n in KEYLEN.items()}
lit = literal(MSG)
names = {EAX: "eax", OCB: "ocb", GCM: "gcm"}


def pwmsg(inner=lit, before=b"", **kw):
    c, m = kw.get("cipher", AES256), kw.get("mode", OCB)
    return before + skesk6(PW, S[c], c, m) + seipd2(S[c], inner, **kw)


def v1msg(inner=lit, **kw):
    return skesk4(PW, S[AES256]) + seipd1(S[AES256], inner, **kw)


for m in names:
    for c in KEYLEN:
        case(f"aead {names[m]} aes{KEYLEN[c] * 8}", "5.13.2", "decrypt", "ok", pwmsg(cipher=c, mode=m))
for n in range(17):
    case(f"aead chunk size {n}", "5.13.2", "decrypt", "ok", pwmsg(literal(MSG) if n % 2 else lit, chunk=n))
case("aead chunk size 17", "5.13.2", "decrypt", "fail", pwmsg(chunk=17))
case("aead without the final tag", "13.7", "decrypt", "fail", pwmsg(cut=True))
long = literal(MSG + bytes(5000))
case("aead several chunks, final tag missing", "13.7", "decrypt", "fail", pwmsg(long, chunk=0, cut=True))
case("seipd v1", "5.13.1", "decrypt", "ok", v1msg())
case("seipd v1 with wrong hash", "5.13.1", "decrypt", "fail", v1msg(bad=True))
case("encrypted without integrity protection", "13.7", "decrypt", "fail", skesk4(PW, S[AES256]) + sed(S[AES256], lit))

pad = packet(21, os.urandom(37))
case("padding at the end", "5.14", "decrypt", "ok", pwmsg(lit + pad))
case("padding at the start", "5.14", "decrypt", "ok", pwmsg(pad + lit))
case("padding before the message", "5.14", "decrypt", "ok", pwmsg(before=pad))
case("padding after the message", "5.14", "decrypt", "ok", pwmsg() + pad)
esk, body = skesk6(PW, s := S[AES256]), seipd2(S[AES256], lit)
case("padding between session key and content", "5.14", "decrypt", "ok", esk + pad + body)
case("unknown non-critical packet between session key and content", "4.3", "decrypt", "ok", esk + packet(50, b"x") + body)
case("session key of unknown version", "10.3.2.1", "decrypt", "ok", packet(3, b"\x63" + bytes(30)) + packet(1, b"\x63" + bytes(30)) + esk + body)
case("session key of unknown algorithm", "10.3.2.1", "decrypt", "ok", packet(1, b"\x06\0\x63" + bytes(30)) + esk + body)
case("content cut off", "10.3", "decrypt", "fail", (esk + body)[:-20])
case("marker first", "5.8", "decrypt", "ok", packet(10, b"PGP") + pwmsg())
case("marker inside", "5.8", "decrypt", "ok", pwmsg(packet(10, b"PGP") + lit))
case("unknown non-critical packet", "4.3", "decrypt", "ok", pwmsg(packet(45, b"x") + lit))
case("private non-critical packet", "4.3", "decrypt", "ok", pwmsg(packet(61, b"x") + lit))
case("unknown critical packet", "4.3", "decrypt", "fail", pwmsg(packet(30, b"x") + lit))
case("two contents", "10.3", "decrypt", "fail", pwmsg(lit + lit))
case("a key where a message belongs", "10", "decrypt", "fail", pwmsg(packet(6, Key(ED25519).body)))
case("inner packet longer than its container", "10.3.1", "decrypt", "fail", pwmsg(lit[:1] + b"\x7f" + lit[2:]))
case("old packet format", "4.2.2", "decrypt", "ok", pwmsg(literal(MSG, "old")))
big = literal(MSG + b"!" * 3000, "partial")
case("partial lengths", "4.2.1.4", "decrypt", "ok", pwmsg(big))
case("user id inside a message", "10.3", "decrypt", "fail", pwmsg(packet(13, b"x") + lit))
case("v6 password packet that uses sha1", "9.5", "decrypt", "fail", skesk6(PW, S[AES256], spec=s2k(PW, 32, SHA1)) + body)
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
salt = os.urandom(16)
argon = Argon2id(salt=salt, length=32, iterations=1, lanes=4, memory_cost=1 << 15).derive(PW)
case("argon2 password", "3.7.1.4", "decrypt", "ok", skesk6(PW, S[AES256], spec=(argon, b"\x04" + salt + b"\x01\x04\x0f")) + body)
for name, tail in (("no passes", b"\0\x04\x0f"), ("no lanes", b"\x01\0\x0f"), ("too little memory", b"\x01\x04\x03"),
                   ("far too much memory", b"\x01\x04\x1f"), ("impossible memory", b"\x01\x04\x40")):
    case("argon2 with " + name, "3.7.1.4", "decrypt", "fail", skesk6(PW, S[AES256], spec=(argon, b"\x04" + salt + tail)) + body)
case("text literal", "5.9", "decrypt", "ok", pwmsg(literal(MSG, kind=b"u")))
case("only a v4 password packet before seipd v2", "10.3.2.1", "decrypt", "fail", skesk4(PW, S[AES256]) + seipd2(S[AES256], lit))
case("only a v6 password packet before seipd v1", "10.3.2.1", "decrypt", "fail", skesk6(PW, S[AES256]) + seipd1(S[AES256], lit))
case("stray v4 password packet is skipped", "10.3.2.1", "decrypt", "ok", pwmsg(before=skesk4(PW, os.urandom(32))))
case("stray v6 password packet is skipped", "10.3.2.1", "decrypt", "ok", skesk6(PW, os.urandom(32)) + v1msg())
m = pwmsg()
case("armor without checksum", "6.1", "decrypt", "ok", armor("MESSAGE", m))
case("armor with wrong checksum", "6.1", "decrypt", "ok", armor("MESSAGE", m, "AAAA"))
case("armor with malformed checksum", "6.1", "decrypt", "ok", armor("MESSAGE", m, "A*"))
case("armor with blanks and short lines", "6", "decrypt", "ok", armor("MESSAGE", m, wrap=7).replace(b"\n", b" \n", 9))
case("armor with an unknown header", "6.2.2", "decrypt", "ok", armor("MESSAGE", m, headers="Fancy: yes\n"))

# ---- messages to keys -----------------------------------------------------------------------------------------------
prim, enc = Key(ED25519), Key(X25519)
own = certificate(prim, [(enc, 0x0C)], secret=True)
p48, e48 = Key(ED448), Key(X448)
own48 = certificate(p48, [(e48, 0x0C)], secret=True)
p4, e4 = Key(EDDSA_LEGACY, 4, "ed25519legacy"), Key(X25519, 4)
own4 = certificate(p4, [(e4, 0x0C)], secret=True)
s = S[AES256]
case("x25519 v6", "5.1.6", "decrypt", "ok", pkesk(enc, s) + seipd2(s, lit), own)
case("x448 v6", "5.1.7", "decrypt", "ok", pkesk(e48, s) + seipd2(s, lit), own48)
case("x25519 v4 key", "5.1.6", "decrypt", "ok", pkesk(e4, s) + seipd1(s, lit), own4)
case("v4 key with seipd v2", "5.1.2", "decrypt", "ok", pkesk(e4, s, 6) + seipd2(s, lit), own4)
case("hidden recipient", "5.1", "decrypt", "ok", pkesk(enc, s, hidden=True) + seipd2(s, lit), own)
case("hidden recipient, v3 packet", "5.1", "decrypt", "ok", pkesk(e4, s, hidden=True) + seipd1(s, lit), own4)
case("only a v3 key packet before seipd v2", "10.3.2.1", "decrypt", "fail", pkesk(enc, s, 3) + seipd2(s, lit), own)
case("only a v6 key packet before seipd v1", "10.3.2.1", "decrypt", "fail", pkesk(enc, s, 6) + seipd1(s, lit), own)
case("stray v3 key packet is skipped", "10.3.2.1", "decrypt", "ok", pkesk(enc, os.urandom(32), 3) + pkesk(enc, s) + seipd2(s, lit), own)
only128 = PREFS.replace(sub(11, bytes([AES256, AES128])), sub(11, bytes([AES128]))).replace(
    sub(39, bytes([AES256, OCB, AES128, OCB])), sub(39, bytes([AES128, OCB])))
small = certificate(prim, [(enc, 0x0C)], secret=True, prefs=only128)
small4 = certificate(p4, [(e4, 0x0C)], secret=True, prefs=only128)
case("session key shorter than its cipher needs", "RFC 9980 4.3.1", "decrypt", "fail", pkesk(e4, S[AES128], cipher=AES256) + seipd1(S[AES128], lit), own4)
case("cipher the key does not list, v2", "12.2", "decrypt", "warn", pkesk(enc, s) + seipd2(s, lit), small)
case("cipher the key does not list, v1", "12.2", "decrypt", "warn", pkesk(e4, s) + seipd1(s, lit), small4)
case("aes128 is always accepted", "12.2", "decrypt", "ok", pkesk(enc, S[AES128]) + seipd2(S[AES128], lit, cipher=AES128),
     certificate(prim, [(enc, 0x0C)], secret=True, prefs=sub(30, b"\x09")))

# ---- signatures -----------------------------------------------------------------------------------------------------
cert, cert48 = certificate(prim), certificate(p48)
CRLF = DOC.replace(b"\n", b"\r\n")
good = packet(2, signature(prim, DOC))


def sig(name, section, want, k=prim, c=cert, data=DOC, **kw):
    case(name, section, "verify", want, packet(2, signature(k, data, **kw)), c)


for h in (SHA256, SHA384, SHA512, SHA3_256, SHA3_512):
    sig(f"ed25519 with {HASH[h][0]}", "5.2.3.4", 1, algo=h)
sig("ed25519 with sha224", "5.2.3.4", 0, algo=SHA224)
for h, ok in ((SHA512, 1), (SHA3_512, 1), (SHA256, 0), (SHA384, 0), (SHA3_256, 0)):
    sig(f"ed448 with {HASH[h][0]}", "5.2.3.5", ok, p48, cert48, algo=h)
sig("salt of the wrong size", "5.2.3", 0, salt=os.urandom(16))
sig("no salt", "5.2.3", 0, salt=b"")
sig("wrong first two hash octets", "5.2.3.6", 0, left=b"\0\0")
sig("text signature over other line ends", "5.2.4", 1, data=CRLF, typ=1)
sig("binary signature over other line ends", "5.2.4", 0, data=CRLF)
sig("standalone signature", "5.2.1", 0, typ=2, data=b"")
sig("certification used on a document", "5.2.1", 0, typ=0x13)
sig("type 0xFF", "5.2.1.16", 0, typ=0xFF)
sig("v4 signature by a v6 key", "10.3.2.2", 0, version=4)
sig("issuer fingerprint of another version", "5.2.3.35", 0, issuer_version=4)
sig("no creation time", "5.2.3.11", 0, dated=False)
sig("creation time only unhashed", "5.2.3.11", 0, dated=False, unhashed=sub(2, be(T1, 4)))
sig("unknown subpacket", "5.2.3.7", 1, extra=sub(100, b"x"))
sig("unknown critical subpacket", "5.2.3.7", 0, extra=sub(100, b"x", True))
note = b"\0\0\0\0" + be(8, 2) + be(1, 2) + b"a@b.test" + b"x"
sig("made for a recipient, but not in an encrypted message", "5.2.3.36", 0, extra=sub(35, b"\x06" + os.urandom(32), True))
sig("notation", "5.2.3.24", 1, extra=sub(20, note))
sig("critical notation nobody knows", "5.2.3.24", 0, extra=sub(20, note, True))
sig("signature that has expired", "5.2.3.18", 0, extra=sub(3, be(60, 4)))
sig("signature dated before the key", "5.2.3.11", 0, made=T0 - 5)
sig("signature from the future", "5.2.3.11", 0, made=4_000_000_000)
for name, other in (("version", b"\x07" + good[3:].ljust(80)), ("algorithm", None), ("contents", b"\x06\0\x1b\x0a\xff\xff\xff\xff")):
    if other is None:
        other = signature(prim, DOC, alg=99)
    case(f"signature of unknown {name} next to a good one", "5.2.5", "verify", 1, packet(2, other) + good, cert)
    case(f"good signature before one of unknown {name}", "5.2.5", "verify", 1, good + packet(2, other), cert)
case("two good signatures", "3.3", "verify", 2, good + packet(2, signature(p48, DOC)), cert + cert48)
case("padding after a signature", "5.14", "verify", 1, good + pad, cert)

for bits, ok in ((1024, 0), (2040, 0), (2048, 1), (3072, 1)):
    k = Key(RSA, 4, bits=bits)
    sig(f"rsa {bits}", "12.4", ok, k, certificate(k))
    if bits == 2048:
        sig("rsa with sha1", "9.5", 0, k, certificate(k), algo=SHA1)
        sig("v4 signature without issuer key id", "5.2.3.35", 1, k, certificate(k))
k6 = Key(RSA, 6, bits=2048)
sig("rsa v6", "5.2.3.1", 1, k6, certificate(k6))
sig("rsa v6, number with leading zeros", "3.2", 0, k6, certificate(k6), mangle=lambda s: be(2050, 2) + be(int.from_bytes(s[2:], "big"), 257))
k = Key(DSA, 4, bits=2048)
sig("dsa", "12.5", 0, k, certificate(k), algo=SHA256)
for curve, h, ok in (("p256", SHA256, 1), ("p384", SHA384, 1), ("p521", SHA512, 1), ("p384", SHA256, 0), ("p521", SHA384, 0)):
    k = Key(ECDSA, 6, curve)
    sig(f"ecdsa {curve} with {HASH[h][0]}", "5.2.3.2", ok, k, certificate(k), algo=h)

text = "hello\nworld"
csig = armor("SIGNATURE", packet(2, signature(prim, b"hello\r\nworld", 1))).decode()


def clear(headers, s=csig, t=text):
    return f"-----BEGIN PGP SIGNED MESSAGE-----\n{headers}\n{t}\n{s}".encode()


case("signed text", "7.1", "clear", 1, clear(""), cert)
case("wrong but well-formed Hash header", "6.2.2.3", "clear", 1, clear("Hash: SHA256, SHA384\n"), cert)
case("two Hash headers", "7.1", "clear", 1, clear("Hash: SHA256\nHash: SHA512\n"), cert)
case("malformed Hash header", "6.2.2.3", "clear", 0, clear("Hash: SHA256 Pay Mallory\n"), cert)
case("other header", "7.1", "clear", 0, clear("Comment: hi\n"), cert)
case("line that starts with a blank header", "7.1", "clear", 0, clear(" \nHash: SHA512\n"), cert)
case("trailing blanks are not signed", "7.2", "clear", 1, clear("", t="hello \t\nworld  "), cert)

# ---- keys -----------------------------------------------------------------------------------------------------------
def key(name, section, want, data):
    case(name, section, "import", want, data)


key("v6 key", "10.1.1", "ES", own)
key("v6 key, ed448 and x448", "10.1.1", "ES", own48)
key("v4 key", "10.1.3", "ES", own4)
key("v6 key without a user id", "10.1.1", "ES", certificate(prim, [(enc, 12)], secret=True, uid=None))
key("v6 key without direct key signature", "5.2.3.10", "-", certificate(prim, [(enc, 12)], secret=True, direct=b""))
key("padding after a key", "10.1.5", "ES", own + pad)
key("padding inside a key", "5.14", "ES", packet(5, prim.secret_body()) + pad + own[len(packet(5, prim.secret_body())):])
key("unknown non-critical packet inside a key", "10.1", "ES", packet(5, prim.secret_body()) + packet(60, b"x") + own[len(packet(5, prim.secret_body())):])
key("signature of unknown version inside a key", "5.2.5", "ES", own + packet(2, b"\x07" + bytes(60)))
key("signature of unknown algorithm inside a key", "5.2.5", "ES", own + packet(2, signature(prim, b"", 0x18, alg=99)))
key("subkey of unknown algorithm", "10.1.1", "ES", own + packet(7, b"\x06" + be(T0, 4) + b"\x63" + be(4, 4) + bytes(9)) + packet(2, signature(prim, b"", 0x18)))
key("subkey without binding", "10.1.1", "S", certificate(prim, [(enc, None)], secret=True))
key("subkey bound by another key", "10.1.1", "S", certificate(prim, [(enc, binding(Key(ED25519), enc, 12))], secret=True))
key("v4 subkey under a v6 key", "10.1.1", "S", certificate(prim, [(Key(X25519, 4), 12)], secret=True))
key("v6 subkey under a v4 key", "10.1.3", "S", certificate(p4, [(Key(X25519), 12)], secret=True))
key("signing subkey", "5.2.1.8", "S", certificate(prim, [(Key(ED25519), 2)], flags=1, secret=True))
sg = Key(ED25519)
key("signing subkey without back-signature", "5.2.1.8", "-", certificate(prim, [(sg, binding(prim, sg, 2, back=False))], flags=1, secret=True))
key("v4 self-signature on a v6 key", "10.1.1", "-", certificate(prim, secret=True, direct=signature(
    prim, prim.hashed, 0x1F, made=T0, version=4, extra=sub(27, b"\x03") + PREFS)))
r4 = Key(RSA, 4, bits=2048)
over = r4.hashed + b"\xb4" + be(len(UID), 4) + UID
key("recent sha1 self-signature on a v4 key", "9.5", "-", packet(5, r4.secret_body()) + packet(13, UID) + packet(
    2, signature(r4, over, 0x13, algo=SHA1, made=T0, extra=sub(27, b"\x03") + PREFS)))
key("message content inside a key", "10", "-", packet(5, prim.secret_body()) + lit + own[len(packet(5, prim.secret_body())):])
key("primary key that cannot sign", "10.1.5", "-", packet(5, Key(X25519).secret_body()) + packet(13, UID))
key("self-signature with a short hash", "5.2.3.4", "-", certificate(prim, secret=True, direct=signature(
    prim, prim.hashed, 0x1F, algo=SHA224, made=T0, extra=sub(27, b"\x03") + PREFS)))
key("self-signature with unknown critical subpacket", "5.2.3.7", "-", certificate(prim, secret=True, extra=sub(100, b"x", True)))
older = signature(prim, prim.hashed, 0x1F, made=T0, extra=sub(27, b"\x03", True) + PREFS)
newer = signature(prim, prim.hashed, 0x1F, made=T0 + 9, extra=sub(27, b"\x03", True) + PREFS + sub(9, be(60, 4), True))
key("newest self-signature says expired", "5.2.3.10", "-", packet(5, prim.secret_body()) + packet(2, newer) + packet(2, older))
back = signature(prim, prim.hashed, 0x1F, made=T0 + 99, extra=sub(27, b"\x03", True) + PREFS)
key("newest self-signature lifts the expiry", "5.2.3.10", "S", packet(5, prim.secret_body()) + packet(2, back) + packet(2, newer))
rev = signature(prim, prim.hashed, 0x20, extra=sub(29, b"\x03done"))
key("revoked key", "5.2.1.11", "-", packet(5, prim.secret_body()) + packet(2, rev) + packet(2, older))
fake = signature(sg, prim.hashed, 0x20, extra=sub(29, b"\x02"))
key("revocation by a stranger", "5.2.1.11", "S", packet(5, prim.secret_body()) + packet(2, fake) + packet(2, older))
photo = packet(17, sub(1, b"\x10\0\x01\x01" + bytes(12) + b"\xff\xd8\xff\xe0jpeg"))
key("photo id", "5.12", "ES", certificate(p4, secret=True) + photo + packet(2, signature(
    p4, p4.hashed + b"\xd1" + be(len(photo) - 2, 4) + photo[2:], 0x13, made=T0)) + packet(7, e4.secret_body()) + packet(2, binding(p4, e4, 12)))
key("v6 key with ed25519legacy", "5.2.3.3.1", "-", certificate(Key(EDDSA_LEGACY, 6, "ed25519legacy"), secret=True))
cv = Key(ECDH, 6, "cv25519legacy")
cv.secret = mpi(raw_secret(cv.private)[::-1])
key("v6 subkey with curve25519legacy", "9.2", "S", certificate(prim, [(cv, 12)], secret=True))
ecdh = Key(ECDH, 6, "p256")
key("v6 ecdh p256", "11.5.1", "ES", certificate(prim, [(ecdh, 12)], secret=True))
key("v6 ecdh p256 with other kdf parameters", "11.5.1", "S", certificate(prim, [(Key(ECDH, 6, "p256", kdf=b"\x03\x01\x0a\x09"), 12)], secret=True))
r = Key(RSA, 6, bits=2048)
n = r.private.private_numbers().public_numbers
key("v6 rsa", "5.5.2", "S", certificate(r, secret=True))
loose = Key(RSA, 6, material=be(2050, 2) + be(n.n, 257) + mpi(n.e))
loose.private, loose.secret = r.private, r.secret
key("v6 number with leading zeros", "3.2", "-", certificate(loose, secret=True))
key("small rsa subkey", "12.4", "S", certificate(p4, [(Key(RSA, 4, bits=1024), 12)], secret=True))
key("rsa 2040 subkey", "12.4", "S", certificate(p4, [(Key(RSA, 4, bits=2040), 12)], secret=True))
elg = Key(ELGAMAL, 4, material=mpi(n.n) + mpi(5) + mpi(n.n - 7))
elg.secret = mpi(12345678901234567890)
key("elgamal subkey", "12.6", "S", certificate(p4, [(elg, 12)], secret=True))
# Random octets do as post-quantum keys here: only the place they appear in matters.
for name, alg, size, want in (("ml-kem-1024 in a v4 key", 36, 56 + 1568, "S"), ("ml-dsa-65 in a v4 key", 30, 32 + 1952, "S")):
    q = Key(alg, 4, material=os.urandom(size))
    q.secret = os.urandom({36: 56 + 64, 30: 64}[alg])
    key(name, "RFC 9980 4.3", want, certificate(p4, [(q, binding(p4, q, 12 if alg == 36 else 2, back=False))], secret=True))


def locked(usage, body, k=prim):
    return packet(5, k.secret_body(bytes([usage]) + body)) + certificate(k)[len(packet(6, k.body)):]


sum16 = lambda k: be(sum(k.secret) % 65536, 2)
iterated, spec = bytes([3, SHA256]) + bytes(8) + b"\x60", b"\x04" + bytes(16) + b"\x01\x04\x15"
key("v6 secret key, usage 255", "3.7.2.1", "-", locked(255, be(1 + 1 + 11 + 16, 1) + b"\x09" + b"\x0b" + iterated + bytes(16) + bytes(34)))
key("v6 secret key, bare cipher usage", "3.7.2.1", "-", locked(9, b"\x10" + bytes(16) + bytes(34)))
key("v6 secret key locked by way of sha1", "9.5", "-", locked(254, be(1 + 1 + 11 + 16, 1) + b"\x09" + b"\x0b" + iterated.replace(bytes([3, SHA256]), bytes([3, SHA1])) + bytes(16) + bytes(52)))
key("argon2 without aead", "3.7.2.1", "-", locked(254, be(1 + 1 + 20 + 16, 1) + b"\x09" + b"\x14" + spec + bytes(16) + bytes(52)))
key("secret key with extra octets", "5.5.3", "-", packet(5, prim.secret_body(b"\0" + prim.secret + b"extra")) + certificate(prim)[len(packet(6, prim.body)):])

# ---- which encryption a key gets -------------------------------------------------------------------------------------
suites = lambda *a: sub(39, bytes(x for p in a for x in p))
for name, prefs, want in (
        ("lists both", PREFS, "AES-256 OCB (SEIPD v2)"),
        ("lists only aes128", only128, "AES-128 OCB (SEIPD v2)"),
        ("lists no cipher suites", sub(30, b"\x09") + sub(11, bytes([AES256])), "AES-128 OCB (SEIPD v2)"),
        ("lists only unknown cipher suites", sub(30, b"\x09") + suites((99, 99)), "AES-128 OCB (SEIPD v2)"),
        ("prefers gcm", sub(30, b"\x09") + suites((AES256, 3), (AES256, 2)), "AES-256 GCM (SEIPD v2)"),
        ("prefers eax", sub(30, b"\x09") + suites((AES256, 1), (AES128, 2)), "AES-256 EAX (SEIPD v2)"),
        ("no aead, lists aes256", sub(30, b"\x01") + sub(11, bytes([AES256])), "AES-256 (SEIPD v1)"),
        ("no aead, lists aes128", sub(30, b"\x01") + sub(11, bytes([AES128])), "AES-128 (SEIPD v1)"),
        ("no aead, lists only old ciphers", sub(30, b"\x01") + sub(11, bytes([2, 3])), "AES-128 (SEIPD v1)"),
        ("lists nothing at all", b"", "AES-128 (SEIPD v1)")):
    case("recipient " + name, "12.2", "cipher", want, certificate(prim, [(enc, 0x0C)], secret=True, prefs=prefs))

# ---- post-quantum signatures ---------------------------------------------------------------------------------------
pq = Key(30)
for h, ok in ((SHA256, 1), (SHA3_256, 1), (SHA512, 1), (SHA224, 0)):
    sig(f"ml-dsa-65 with {HASH[h][0]}", "RFC 9980 5.3.1", ok, pq, certificate(pq), algo=h)
sig("ml-dsa-65 with a wrong ed25519 half", "RFC 9980 3.2", 0, pq, certificate(pq), mangle=lambda s: bytes([s[0] ^ 1]) + s[1:])
sig("ml-dsa-65 with a wrong ml-dsa half", "RFC 9980 3.2", 0, pq, certificate(pq), mangle=lambda s: s[:-1] + bytes([s[-1] ^ 1]))

out = pathlib.Path(__file__).parent / "vectors/cases.tsv"
out.write_text("\n".join(rows) + "\n")
print(len(rows), "cases,", out.stat().st_size, "bytes")
