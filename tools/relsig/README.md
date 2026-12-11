# relsig

Release co-signatures: a release is accepted only if the owner's minisign
(Ed25519) signature **and** `k` of `n` pinned SLH-DSA-SHAKE-256s signatures
(NIST FIPS 205, security category 5) verify over one canonical manifest of
the release.

The formats, the ceremony, what the scheme protects and what it does not are
in [`docs/RELEASE-SIGNING.md`](../../docs/RELEASE-SIGNING.md).

```
cargo build --release --locked --manifest-path tools/relsig/Cargo.toml
cargo test  --locked --manifest-path tools/relsig/Cargo.toml
cargo deny  --manifest-path tools/relsig/Cargo.toml check --config tools/relsig/deny.toml
```

```
relsig keygen   --out <key-file> [--password-file <file>]
relsig keyset   --project <p> --minisign-pubkey <minisign.pub> --threshold <k>
                --key <label>=<public-key-hex> [--key ...] --out <keyset-file>
relsig manifest --dir <release-dir> --project <p> --release <id> --commit <hex>
                --created <YYYY-MM-DDTHH:MM:SSZ> --out <manifest-file>
relsig sign     --key <key-file> --manifest <file> (--dir <release-dir> | --manifest-only)
                --out <signature-file> [--password-file <file>]
relsig verify   --keyset <file> --dir <release-dir> --manifest <file>
                --minisig <file> --sig <file> [--sig <file> ...] [--release <id>]
```

`verify` exits 0 only if every check holds; every refusal has its own exit
status and a one-line reason on standard error. No option and no environment
variable turns a check off.

## Layout

| Path | What |
| --- | --- |
| `src/manifest.rs` | the canonical manifest: form, strict parser, directory scan and check |
| `src/slh.rs` | SLH-DSA-SHAKE-256s through `fips205` (pinned exactly): context string, hedged signing, verify-after-sign |
| `src/minisign.rs` | minisign verification (legacy and prehashed) on `ed25519-dalek` `verify_strict` |
| `src/keyset.rs` | the pinned key-set file: project, minisign key, SLH-DSA keys, threshold |
| `src/sigfile.rs` | the detached SLH-DSA signature file |
| `src/keyfile.rs` | the encrypted signer key file (Argon2id, AES-256-GCM, whole header authenticated) |
| `src/verify.rs` | the release check, in its fixed order |
| `src/cli.rs`, `src/error.rs` | the command line, the exit statuses |
| `reference/relsig_manifest.py` | independent Python reference of the manifest form |
| `tests/` | NIST ACVP vectors, differential tests against second implementations, fixed vectors, one test per refusal, the launch kit with the real binary |

## A separate workspace

`tools/relsig` has its own `[workspace]`, its own `Cargo.lock` and no
dependency on any crate of the repository around it:

- it is copied as a directory into other repositories, with the lock file
  that pins its whole graph;
- the surrounding workspace keeps its own lock file and feature set (a
  workspace member would unify `fips205`'s `slh_dsa_shake_256s` feature into
  every build of the consensus crates);
- a release verifier must build without the node (RocksDB, libp2p).

## Copying it into another repository

1. Copy `tools/relsig/` whole, with `Cargo.lock`, and
   `docs/RELEASE-SIGNING.md`.
2. Nothing in the crate names a project: the project is an argument
   (`--project`) and a line of the key set. The default context is
   `relsig/v1/<project>`.
3. `tests/launch_kit.rs` drives `deploy/obenblock-launch/obb-launch.sh` when
   that kit is next to the crate and skips, saying so, when it is not. A
   repository with another deploy path needs its own integration and its own
   test of it.
4. Wire `cargo test --locked` and `cargo deny check` for this manifest into
   that repository's CI (here: `.github/workflows/relsig.yml`).

## Tests need

`cargo` only, for everything but: the Python-reference tests (`python3`), the
live `rsign` test (`rsign` on `PATH` or in `~/.cargo/bin`) and the launch-kit
test (`bash`, `python3`, the kit). Each of those prints `SKIPPED …` and
passes when its tool is missing; set `RELSIG_REQUIRE_TOOLS=1` to fail
instead.
