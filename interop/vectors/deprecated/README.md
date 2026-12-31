Throwaway keys for tests only. Never use them for anything else.

- `hexad-*.asc`: secret keys made by Hexad 1.1.0, of types that later versions no longer create. Passphrase: `correct horse`
- `hexad-*.message.asc`: messages made by 1.1.0, signed by and encrypted to those keys
- `gpg-*.asc`: public keys made by GnuPG 2.4; their secret halves were not kept
- `expected.tsv`: which algorithms each key is flagged for, read by the tests of both engines
