# RFC 9580 and RFC 9980 rules in Hexad

Every "MUST" that applies to a program that encrypts, decrypts, signs, verifies and manages keys.

- **Case** names a line in [`vectors/cases.tsv`](vectors/cases.tsv). `ConformanceTest.java` (Windows, Android, JAR) and
  `web/engine/tests/conformance.rs` (HTML) run every line. [`make_cases.py`](make_cases.py) writes the file with its own
  small OpenPGP writer, which shares no code with either engine.
- **Design** means the rule limits what Hexad creates, and Hexad has no code path that could break it.
- **Library** means BouncyCastle and rPGP do it; the RFC's own test vectors and the exchange between the two engines
  (`run.py`) check it.

These are the project's own tests, not an independent audit.

## RFC 9580: reading

| Section | Rule | Checked by |
|---|---|---|
| 3.2 | Numbers in v6 packets have no leading zeros | Case `v6 number with leading zeros`, `rsa v6, number with leading zeros` |
| 3.7.1.4 | Argon2 parameters are in range; absurd memory demands are refused | Case `argon2 with no passes`, `argon2 with no lanes`, `argon2 with too little memory`, `argon2 with impossible memory`, `argon2 with far too much memory` |
| 3.7.2.1, 5.5.3 | v6 secret keys use only AEAD, CFB or no protection | Case `v6 secret key, usage 255`, `v6 secret key, bare cipher usage` |
| 3.7.2.1 | Argon2 only together with AEAD | Case `argon2 without aead` |
| 4.1, 10.3.1 | A packet ends where its container ends | Case `inner packet longer than its container`, `content cut off` |
| 4.2 | Old and new packet formats and partial lengths are read | Case `old packet format`, `partial lengths` |
| 4.3 | Unknown critical packets are refused, unknown non-critical ones ignored | Case `unknown critical packet`, `unknown non-critical packet`, `private non-critical packet`, `unknown non-critical packet inside a key`, `unknown non-critical packet between session key and content` |
| 5.1, 10.3.2.1 | Session keys of the wrong version for the content are discarded | Case `only a v3 key packet before seipd v2`, `only a v6 key packet before seipd v1`, `only a v4 password packet before seipd v2`, `only a v6 password packet before seipd v1`, `stray v3 key packet is skipped`, `stray v4 password packet is skipped`, `stray v6 password packet is skipped` |
| 5.1 | Hidden recipients are tried with every key | Case `hidden recipient`, `hidden recipient, v3 packet` |
| 5.2.1.8, 10.1.5 | Signing subkeys need a back-signature | Case `signing subkey`, `signing subkey without back-signature` |
| 5.2.1.16 | Type 0xFF is never valid; only document types count for documents | Case `type 0xFF`, `standalone signature`, `certification used on a document` |
| 5.2.3 | The salt has the size its hash calls for | Case `salt of the wrong size`, `no salt` |
| 5.2.3.2 | ECDSA hash as long as the curve | Case `ecdsa p256 with sha256`, `ecdsa p384 with sha256`, `ecdsa p521 with sha384`, `ecdsa p521 with sha512` |
| 5.2.3.4 | Ed25519 needs at least 256 bits of hash | Case `ed25519 with sha224`, `ed25519 with sha256`, `self-signature with a short hash` |
| 5.2.3.5 | Ed448 needs at least 512 bits of hash | Case `ed448 with sha256`, `ed448 with sha384`, `ed448 with sha3_256`, `ed448 with sha512` |
| 5.2.3.6 | A v6 signature with wrong first hash octets is refused | Case `wrong first two hash octets` |
| 5.2.3.7 | Unknown critical subpackets and notations make a signature invalid, other unknown ones do not | Case `unknown critical subpacket`, `unknown subpacket`, `critical notation nobody knows`, `notation`, `self-signature with unknown critical subpacket` |
| 5.2.3.10 | The newest valid self-signature counts | Case `newest self-signature says expired`, `newest self-signature lifts the expiry` |
| 5.2.3.10 | v6 keys need a direct key signature | Case `v6 key without direct key signature` |
| 5.2.3.11 | The creation time is there, signed, and plausible | Case `no creation time`, `creation time only unhashed`, `signature dated before the key`, `signature from the future` |
| 5.2.3.18 | Expired signatures do not count | Case `signature that has expired` |
| 5.2.3.35 | The issuer's version matches the signature's | Case `issuer fingerprint of another version` |
| 5.2.4 | Text signatures ignore the kind of line ends, binary ones do not | Case `text signature over other line ends`, `binary signature over other line ends` |
| 5.2.5 | Unreadable signatures are ignored and do not stop the others | Case `signature of unknown version next to a good one`, `good signature before one of unknown algorithm`, `signature of unknown contents next to a good one`, `signature of unknown version inside a key`, `signature of unknown algorithm inside a key` |
| 5.7, 13.7 | Content without tamper protection is refused | Case `encrypted without integrity protection` |
| 5.8, 5.14 | Markers and padding are ignored anywhere | Case `marker first`, `marker inside`, `padding at the start`, `padding at the end`, `padding before the message`, `padding after the message`, `padding between session key and content`, `padding inside a key`, `padding after a key`, `padding after a signature` |
| 5.13.1 | A wrong hash is reported and nothing is released | Case `seipd v1`, `seipd v1 with wrong hash` |
| 5.13.2 | Chunk sizes 0 to 16 and all three AEAD modes with all AES sizes | Case `aead chunk size 0`, `aead chunk size 16`, `aead chunk size 17`, `aead eax aes256`, `aead gcm aes256`, `aead ocb aes128` |
| 6 | Blanks in base64 are ignored | Case `armor with blanks and short lines` |
| 6.1 | The checksum never matters | Case `armor without checksum`, `armor with wrong checksum`, `armor with malformed checksum` |
| 6.2.2.3, 7.1 | Only well-formed Hash headers are allowed in signed text, and their content is ignored | Case `wrong but well-formed Hash header`, `two Hash headers`, `malformed Hash header`, `other header`, `line that starts with a blank header` |
| 7.2 | Dash-escaping is reversed; trailing blanks do not count | Case `trailing blanks are not signed` |
| 9.2, 5.2.3.3.1 | No legacy curves in v6 keys | Case `v6 key with ed25519legacy`, `v6 subkey with curve25519legacy` |
| 9.5 | No recent signature with SHA-1 or older | Case `rsa with sha1`, `recent sha1 self-signature on a v4 key` |
| 9.5 | No v6 secret unlocked by way of SHA-1 or older | Case `v6 secret key locked by way of sha1`, `v6 password packet that uses sha1` |
| 10 | Known packets in the wrong place are refused | Case `a key where a message belongs`, `two contents`, `user id inside a message`, `message content inside a key` |
| 10.1 | Subkeys have the primary key's version and a binding by it | Case `v4 subkey under a v6 key`, `v6 subkey under a v4 key`, `subkey without binding`, `subkey bound by another key`, `subkey of unknown algorithm` |
| 10.1.5 | The primary key can sign | Case `primary key that cannot sign` |
| 10.3.2.2 | v6 keys make v6 signatures | Case `v4 signature by a v6 key`, `v4 self-signature on a v6 key` |
| 11.5.1 | No encryption to v6 ECDH keys with other parameters | Case `v6 ecdh p256`, `v6 ecdh p256 with other kdf parameters` |
| 12.2 | A warning if the sender ignored your key's cipher list | Case `cipher the key does not list, v1`, `cipher the key does not list, v2`, `aes128 is always accepted` |
| 12.4 | No RSA below 2048 bits | Case `rsa 1024`, `rsa 2040`, `rsa 2048`, `rsa 2040 subkey` |
| 12.5, 12.6 | No DSA verification, no encryption to Elgamal | Case `dsa`, `elgamal subkey` |
| 13.7 | A cut-off message is an error | Case `aead without the final tag`, `aead several chunks, final tag missing` |

## RFC 9580: writing

| Section | Rule | How |
|---|---|---|
| 3.7, 5.5.3, 9.5 | Secret keys are locked with Argon2id and AEAD | Design; `run.py` opens each engine's keys in the other |
| 4.2, 5.6, 5.9 | New packet format, no indeterminate lengths, first partial length at least 512 | Library |
| 5.1.1 to 5.3.2, 10.3.2.1 | One matching set of packet versions per message | Library; the cases above refuse anything else, and `run.py` opens each engine's messages in the other |
| 5.2, 10.3.2.2 | v6 keys sign with v6, v4 keys with v4 signatures; never v3 | Library; checked when reading, see above |
| 5.2.3.4, 5.2.3.5, 9.5 | Hexad always signs with SHA-512 | Design |
| 5.7, 13.7 | No content without tamper protection | Design |
| 6.1 | No checksum | Every `cipher` case also looks for one |
| 9.1, 12.4 to 12.8 | No RSA, DSA or Elgamal key creation | Design |
| 9.1, 9.3 to 9.6 | Ed25519, X25519, AES-128, SHA2-256, OCB and uncompressed data are supported | Case `x25519 v6`, `aead ocb aes128`, `ed25519 with sha256` |
| 11.5.1 | No v6 ECDH key creation | Design |
| 12.2 | Only ciphers every recipient accepts | Case `recipient lists only aes128`, `recipient lists no cipher suites`, `recipient no aead, lists only old ciphers`, `recipient lists nothing at all` |
| 12.3 | Compression only if every recipient accepts it | `MessageTest.compressionOnlyIfEveryoneAcceptsIt`; off unless asked for |
| 5.2.3.36, 13.12 | Signatures in encrypted messages name the recipients and do not count for others | `MessageTest.signaturesAreBoundToTheirRecipients`, `signatures_are_bound_to_their_recipients`, case `made for a recipient, but not in an encrypted message` |
| 5.2.4 | The version of a signature decides how a certified key is hashed, also between key versions | `KeyTest.certifications`, `certifications`, `interop/run.py editing` |

## RFC 9980

| Section | Rule | Checked by |
|---|---|---|
| 3.2, 5.2.3 | Both halves of an ML-DSA signature must be valid | Case `ml-dsa-65 with a wrong ed25519 half`, `ml-dsa-65 with a wrong ml-dsa half` |
| 4.2, 5.2.1, 6 | Key combiner and independent component keys | Library; `VectorTest`, `vectors.rs` and `run.py` |
| 4.3.1 | The session key has the length its cipher needs | Case `session key shorter than its cipher needs` |
| 4.3.2, 5.3.2, 6.2.2 | ML-KEM-1024, ML-DSA and SLH-DSA only in v6 keys | Case `ml-kem-1024 in a v4 key`, `ml-dsa-65 in a v4 key` |
| 5.3.1, 6.2.1 | At least 256 bits of hash | Case `ml-dsa-65 with sha224`, `ml-dsa-65 with sha256` (SLH-DSA goes through the same line of code) |
| 7.1 | AES-256 is supported and used for post-quantum recipients | Case `aead ocb aes256` |
| 7.2 | No subkey bindings with SHA-1 or older | Same rule as 9.5 above |

## Where Hexad uses the freedom the RFCs give

- It never opens content without tamper protection, not even with a warning (5.7 allows both).
- It releases nothing from a cut-off message (13.7 allows releasing the checked part).
- It does not create photo IDs, trust levels, notations or timestamp signatures. Keys that contain them can be imported.
- It accepts GnuPG's own OCB packet (type 20) for reading, which is not part of RFC 9580.
