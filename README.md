# Hexad

An offline OpenPGP client with post-quantum cryptography. It creates version 6 keys (RFC 9580) with the
post-quantum algorithms of RFC 9980, and encrypts, decrypts, signs and verifies text and files.

| Version | File | Runs on |
|---|---|---|
| Windows | `Hexad-1.0.0-setup.exe` or `Hexad-1.0.0-portable.zip` | Windows 10 and 11, 64 bit. Java is included. |
| Android | `Hexad-1.0.0.apk` | Android 8 and later |
| Browser | `hexad.html` | A current Firefox, Chrome, Edge or Safari. One file, opened from disk. |
| Java | `hexad.jar` | Any system with Java 17 or later: `java -jar hexad.jar` |

Keys, backups and messages can be exchanged between all four.

## Keys it can create

| Name | Signing | Encryption |
|---|---|---|
| `mldsa65` (default) | ML-DSA-65 + Ed25519 | ML-KEM-768 + X25519 |
| `mldsa87` | ML-DSA-87 + Ed448 | ML-KEM-1024 + X448 |
| `slhdsa128s`, `slhdsa128f` | SLH-DSA-SHAKE-128s / 128f | ML-KEM-768 + X25519 |
| `slhdsa256s` | SLH-DSA-SHAKE-256s | ML-KEM-1024 + X448 |
| `curve25519` | Ed25519 (classical) | X25519 (classical) |

Version 4 keys (RSA, ECC), such as those from GnuPG, can be imported and used, but not created.
A filled hexagon marks a post-quantum key, a half one a partly post-quantum key, an outline a classical key.

## Command line

`java -jar hexad.jar help`, or `hexad-cli help` on Windows, lists all commands. With no arguments the window opens.

```
java -jar hexad.jar generate mldsa65 "Alice <alice@example.org>"
java -jar hexad.jar encrypt report.pdf --to Bob --sign Alice --out report.pdf.pgp
java -jar hexad.jar decrypt report.pdf.pgp --out report.pdf
```

`verify` exits with 0 only if every signature is valid.

## Where keys are kept

| Version | Place |
|---|---|
| Windows | `%APPDATA%\Hexad` |
| Java elsewhere | `~/.hexad` |
| Android | the app's private storage; not included in Android backups |
| Browser | the browser's storage for local files |

Secret keys are locked with the passphrase (Argon2id and AES-256-OCB) unless you choose to have none.
**Make a backup.** Uninstalling the Android app or clearing the browser's data deletes the keys.

## Limits you should know

- **No independent security review.** The cryptography comes from BouncyCastle (Windows, Android, Java) and
  rPGP (browser). The rules around it, such as which keys and signatures count as valid, were written for this
  project. Have it reviewed before relying on it where lives or livelihoods depend on it.
- **Other programs need RFC 9980 support** to use the post-quantum keys. Many OpenPGP programs do not have it yet.
  GnuPG uses its own, incompatible post-quantum format.
- **The browser version keeps whole files in memory.** 500 MB worked in testing at about 20 seconds; 1.5 GB was
  refused with a message. Use another version for larger files.
- **In the browser version all local HTML files may share one storage** (this is so in Chrome). Another HTML file
  opened from disk could then read the stored keys, which stay locked by their passphrase. Do not store keys without
  a passphrase there.
- **The browser version does not record file names** inside encrypted files. It takes the name from the encrypted
  file, so `a.pdf.pgp` becomes `a.pdf`.
- **SLH-DSA signing is slow**, above all `slhdsa256s` in the browser and on phones.
- **Windows shows a SmartScreen warning**, because the programs carry no code signing certificate.

## Building

`./build.sh` puts everything into `dist/` on Linux. It needs:

- all: JDK 21, Gradle 8.14
- browser: Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.131, Node 22
- Windows: Go, NSIS, `zip`, `x86_64-w64-mingw32-windres` and `cpp`
- Android: the Android SDK with platform 36 (`ANDROID_HOME`), Gradle 9.6 (path in `GRADLE9`), and for a signed APK
  `HEXAD_SIGNING`, the path of a properties file with `storeFile`, `storePassword`, `keyAlias` and `keyPassword`

If Maven Central answers with error 429, it limits downloads from your address; wait and run the command again.

An Android update installs over an older one only if it is signed with the same key. Keep that key safe and out of
the repository.

## Tests

| Command | Checks |
|---|---|
| `gradle :core:test` | RFC 9580 and RFC 9980 vectors, engine rules, hostile input (Java) |
| `cargo test` in `web/engine` | the same for the browser engine |
| `python3 interop/run.py` | both engines and GnuPG against each other, every key type |
| `node web/test/e2e.cjs` | the built HTML file in Chromium, against the JAR |
| `xvfb-run gradle :desktop:test` | the desktop window |
| `xvfb-run windows/test.sh` | installer, programs and uninstaller under Wine |
| `android/test.sh` | the Android screens in Robolectric |
| `android/device-test.py` | the dialogs on an emulator; deletes the app's data |

## Layout

`core/` OpenPGP rules on BouncyCastle, used by `desktop/` and `android/`; `web/engine/` the same rules on rPGP;
`web/ui/` the page; `windows/` launcher and installer; `interop/` tests between the engines.

## Included software

| Part | Licence | Used in |
|---|---|---|
| BouncyCastle | Bouncy Castle Licence (MIT style) | Windows, Android, Java |
| FlatLaf | Apache 2.0 | Windows, Java |
| Eclipse Temurin (OpenJDK) | GPL 2 with Classpath Exception; texts in `runtime/legal` | Windows |
| AndroidX, Jetpack Compose, Kotlin | Apache 2.0 | Android |
| rPGP and RustCrypto | MIT or Apache 2.0 | Browser |

Hexad's own source is under the MIT licence, see `LICENSE`. The parts above keep their own licences.
