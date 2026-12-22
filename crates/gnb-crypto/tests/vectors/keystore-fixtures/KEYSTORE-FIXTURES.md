# Single-key wallet file fixtures (G3-RESTORE)

**TEST KEYS ONLY. Every password below is published, so every key in these
files is public. Never fund these addresses, never import these files into a
wallet you use, and do not treat a balance at one of them as anyone's
property.**

One file per single-key wallet file version an ObenBlock tool has to open,
and one negative file. They prove that a holder of the Bloch Genesis-3
carry-over opens the same key here, in the command-line tools and in the web
wallet core:

| File | Format | Written by | Password | Key hash (the 40 hex digits after `obb1q`) |
| --- | --- | --- | --- | --- |
| `bloch-cli-keystore-v2.json` | keystore **version 2**, enveloped hybrid keys, address recorded as `bloch1q…` | **the Bloch command-line wallet** (`postern-wallet new`, release build of 2026-08-22), unchanged byte for byte | `Testpassword1!` | `4c2c19d8ea9945bc1c9799a9ea958df76a3e45a6` |
| `keystore-v2-pre-envelope.json` | keystore **version 2**, PRE-ENVELOPE keys (raw 3,745-byte public and 6,337-byte secret key), address recorded as `bloch1q…` | this library's test generator, in the layout of a Bloch build before the suite envelope (2026-07-12) | `Correct-Horse-9-battery` | `a6697d0a50b32bc5a69236d060952af33acbba72` |
| `keystore-v3.json` | keystore **version 3** (network and address authenticated) | this library (`Keypair::to_encrypted_json`, what `gnb-cli newwallet` / `restorewallet`, `gnb-wallet` and the web wallet write) | `Correct-Horse-9-battery` | `dbbbc4513159aefeaabb9571ffff26a1d0bf79c7` |
| `keyfile-v1.json` | keyfile **version 1** (`EncryptedKeyfile`, public key and network authenticated) | this library (`Wallet::save_encrypted`) | `Correct-Horse-9-battery` | `98a2bb01e49382d5a50a93371279b5299476ff32` |
| `keystore-v3-wrong-secret-key.json` | keystore **version 3**, NEGATIVE fixture: the secret key is not the key of the address | this library's test generator | `Correct-Horse-9-battery` | `dbbbc4513159aefeaabb9571ffff26a1d0bf79c7` (address and public key only) |

SHA-256 of the files:

```text
f5684cc1a13491a9f6b1931f8b3d053dcee828b3250469bc706166a4f6f2af52  bloch-cli-keystore-v2.json
4a6801d210850b049747fb2370d891e3907e620b04a737e78c155132421bbd5c  keystore-v2-pre-envelope.json
824b684907ab867ceaec5688094cecfc2c908144fb3314f6618cbcb37e71f2b7  keystore-v3.json
e8db3b349e5a75bec59b4d2b05f2b2ff51af64fed2423df82aacad3ca4d17cfd  keyfile-v1.json
115d8b7041f57ef3fb30a924a8f7da438d0067424a78c4cd0fa92635f0faa234  keystore-v3-wrong-secret-key.json
```

## Which versions Bloch tools wrote

Every Bloch tool that writes a single-key wallet file (`bloch-cli newwallet`,
`postern-wallet new`, and their predecessor before the rename) calls
`Keypair::save_encrypted`, which has stamped **version 2** since the first
commit of the Bloch source (2026-07-08); its reader accepts version 2 only.
A search of every branch of the Bloch protocol repository on 2026-12-22 found
no commit that writes a version-3 keystore or a version-1 simple keystore.
Version 2 has two key encodings: enveloped (suite `b10c0100…`, every build
since 2026-07-12) and pre-envelope (raw keys, builds before that date; the
address then commits to the raw public key).

- **Version 3** is the format of the GnB and ObenBlock tools. No Bloch tool
  writes or reads it. An ObenBlock tool rewrites a version-2 file as version 3
  only when the key is unlocked to spend or sign, and keeps the original
  beside it as `<file>.v2.bak`.
- **Keyfile version 1** is a library format (`Wallet::save_encrypted`) that
  the ObenBlock tools open as a fallback. No Bloch tool was found that writes
  it.

## Provenance

- `bloch-cli-keystore-v2.json` is the fixture `cli-wallet-v2.json` of the
  Bloch wallet's own test suite, copied unchanged (same SHA-256). That suite
  records it as a keystore the Bloch command-line wallet itself wrote
  (`postern-wallet new`, release build, 2026-08-22), kept so that the JSON
  import path is proven against a file the tool wrote and not against a shape
  a test invented; its password is published there on purpose, with the
  warning repeated at the top of this file. It is the only file here that a
  Bloch tool wrote.
- `keystore-v2-pre-envelope.json` is SYNTHETIC: no file written by a Bloch
  build before 2026-07-12 was available. It is this library's version-2
  writer applied to a raw key pair (the older-rule key of the public BIP39
  phrase `abandon` x23 `art`, without the 4-byte envelopes), with the address
  and description fields set as a Bloch file records them. It shows how the
  tools treat that layout; it does not prove that a file from such a build is
  read byte for byte.
- `keystore-v3.json` holds the older-rule key of the public BIP39 phrase
  `abandon` x11 `about` (the key the Bloch wallet derives from it);
  `keyfile-v1.json` holds the BIP39-rule key of the same phrase.
- `keystore-v3-wrong-secret-key.json` is a well-formed keystore whose public
  key and address are those of `keystore-v3.json` and whose secret key is the
  one of `keyfile-v1.json`: a file that opens with its password, shows an
  address, and cannot sign for it. The readers open it (a reader compares the
  address with the public key, not the secret key with the public key);
  `gnb-cli keycheck` answers `stored key matches the address: NO` for it.
- The four files of this library are rewritten by

  ```text
  OBB_WRITE_KEYSTORE_FIXTURES=1 cargo test -p gnb-crypto --lib -- --ignored write_the_keystore_fixtures
  ```

  Salts and nonces are random, so a rewrite changes the bytes and the SHA-256
  values above (update them and the tests that pin them), never the keys.

## Tests that read these files

- `crates/gnb-crypto`: `wallet::audit_2026_10_wallet_fixes::every_keystore_fixture_opens_as_its_key`
  (the library calls behind every tool).
- `crates/gnb-wallet-wasm`: `the_web_core_opens_every_keystore_fixture`.
- `node/tests/keycheck_cli.rs`: the real `gnb-cli keycheck` binary.
- `site/tests/wallet-keystore-fixtures.test.mjs`: the committed web wallet
  core, loaded as the page loads it.
- `scripts/wallet-cross-check.mjs --keystore …` compares with the Bloch web
  wallet core itself.
