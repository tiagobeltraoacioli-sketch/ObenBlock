# Release signing: Ed25519 (minisign) AND SLH-DSA-SHAKE-256s

A release is accepted only if **both** of these verify against pinned public
keys, over the same canonical manifest of the release:

1. the Ed25519 signature the owner already makes with `minisign`, **and**
2. `k` of `n` SLH-DSA-SHAKE-256s signatures (NIST FIPS 205, stateless
   hash-based, security category 5), `n = k = 1` for a single signer.

An attacker must forge both. The Ed25519 half falls to a large quantum
computer running Shor's algorithm; the hash-based half does not, and it rests
on SHAKE256 alone. The hash-based half is new code; the Ed25519 half has
years of use behind it. Neither is trusted alone.

The tool is `tools/relsig` (binary `relsig`). It is its own Cargo workspace
with its own lock file and no dependency on any crate of this repository, so
the same directory can be copied into another repository.

Decision D6 of the post-quantum hardening round of 2026-12-10.

## What authenticated a release before this

Nothing did. Read on 2026-12-10 at commit `2f26548`:

- `deploy/obenblock-launch/host/release-build.sh` writes `SHA256SUMS` inside
  the release and `<tarball>.sha256` next to the tarball, on the build host.
- `obb-launch.sh build` copies both from the build host over SSH and runs
  `shasum -a 256 -c`: the checksum arrives over the same channel as the file
  it checks.
- `host/install.sh` checks `SHA256SUMS` from inside the release it installs.

These are integrity checks against a damaged copy. A party that can replace
the tarball can replace its checksums. No signature was made or verified
anywhere in the ObenBlock launch kit.

## The objects

| Object | Made by | Size | Secret? |
| --- | --- | --- | --- |
| Manifest | `relsig manifest` | text, about 150 bytes + about 280 per artifact | no |
| minisign signature of the manifest | the owner's `minisign` (or `rsign`) | 4 text lines | no |
| SLH-DSA signature file, one per signer | `relsig sign` | 29,866 bytes | no |
| Key-set file (what a verifier pins) | `relsig keyset` | text, under 8 KiB | no, but its integrity is the root of trust |
| Signer key file | `relsig keygen` | 262 bytes | encrypted secret key |

### Manifest (canonical form, version 1)

The bytes both signatures are made over. ASCII, every line ended by one line
feed (0x0A), no carriage return, no byte outside 0x20..0x7E besides the line
feed, nothing after the last line:

```
relsig manifest v1
project: <project>
release: <release id>
commit: <source commit>
created: <YYYY-MM-DDTHH:MM:SSZ>
artifacts: <N>
<sha256> <sha3-256> <sha512> <size> <name>        (N lines)
end
```

- `project`: 1 to 32 characters of `a-z 0-9 -`, first and last not `-`.
- `release`: 1 to 128 characters of `A-Z a-z 0-9 . _ -`, the first a letter
  or a digit.
- `commit`: the full source commit, 40 or 64 lowercase hexadecimal characters.
- `created`: UTC, exactly `YYYY-MM-DDTHH:MM:SSZ`, a real calendar date from
  1970 on, no leap second. The caller gives it; the tool reads no clock, so
  the same inputs give the same bytes.
- `N`: decimal, 1 to 4,096, no leading zero.
- An artifact line is five fields separated by one space: SHA-256 (64
  lowercase hexadecimal characters), SHA3-256 (64), SHA-512 (128), the size
  in bytes (decimal, no leading zero) and the name.
- A name is the path of a regular file relative to the release directory, 1
  to 255 bytes, components separated by `/`, each component one or more
  characters of `A-Z a-z 0-9 . _ + -` and never `.` or `..`. So: no absolute
  path, no `..`, no empty component, no space, no backslash.
- Artifact lines are in strictly ascending byte order of their names, so no
  name appears twice. Two names that differ only in letter case are refused,
  and so is a name that is also a directory of another name.

There is exactly one byte string per manifest value: the parser accepts a
manifest only if writing the parsed value back gives the same bytes. A
manifest is at most 4 MiB.

Three digests per artifact, from two unrelated designs (SHA-2 and Keccak): a
collision attack on one function does not let two files share a manifest
line.

The directory check (`relsig verify`, `relsig sign --dir`) holds only if the
release directory contains **exactly** the manifest's artifacts: every listed
file present with the listed size and all three digests, and no other file.
A symbolic link, a device, a socket or a FIFO anywhere under the directory is
refused, and so is a file name the manifest form cannot express.

### SLH-DSA signature

- Parameter set **SLH-DSA-SHAKE-256s** (FIPS 205, Table 2: n = 32, h = 64,
  d = 8, h' = 8, a = 14, k = 22, lg w = 4, m = 47). Public key 64 bytes
  (`PK.seed ‖ PK.root`), secret key 128 bytes, signature 29,792 bytes.
- **Pure** signing, FIPS 205 Algorithm 22 (`slh_sign`) and Algorithm 24
  (`slh_verify`). The signed message is

  ```
  M' = 0x00 ‖ len(ctx) (1 byte) ‖ ctx ‖ M
  ```

  where `M` is the manifest's bytes and `ctx` is the ASCII string
  `relsig/v1/<project>`, for example `relsig/v1/obenblock` (19 bytes). No
  pre-hash: the manifest is small and the signature covers it directly.
- The context separates projects and format versions: a signature made for
  `relsig/v1/obenblock` does not verify for `relsig/v1/bloch`, even over the
  same bytes and with the same key. The verifier takes the project from the
  **pinned key set**, never from the manifest.
- **Hedged**: `opt_rand` is 32 fresh bytes from the operating system (FIPS
  205, section 9.2). The signature is valid whatever `opt_rand` is.
- Every signature is verified by the tool before it is written: a signature
  computed with a hardware fault could reveal one-time key material and
  would not verify, so it never leaves the process.
- Implementation: the `fips205` crate, pinned exactly (`=0.4.1`) as
  `crates/gnb-crypto` pins it, only this parameter set compiled.

Signature file, one per signer, exactly 29,866 bytes, integers big-endian:

```
offset  length  field
     0       8  magic "RLSGSIG1"
     8       2  signature algorithm id: 1 = SLH-DSA-SHAKE-256s, pure, context relsig/v1/<project>
    10      64  the signer's public key (PK.seed ‖ PK.root)
    74  29,792  the signature
```

The public key in the file only says which pinned key to check against.
Nothing in the file is trusted. A file of any other length is refused.

### minisign signature

The format of `minisign` (<https://jedisct1.github.io/minisign/>), verified
only; the tool never signs this half.

- Public key: base64 of `"Ed" ‖ key id (8 bytes) ‖ Ed25519 public key (32
  bytes)`, the second line of the `.pub` file.
- Signature file, four lines: an untrusted comment; base64 of `algorithm (2
  bytes) ‖ key id (8) ‖ signature (64)`; `trusted comment: <text>`; base64 of
  the global signature (64).
- Algorithm `ED` (prehashed, the default of current `minisign` and the only
  mode of `rsign`): the signature is Ed25519 over BLAKE2b-512 of the
  manifest. Algorithm `Ed` (legacy): Ed25519 over the manifest. Both are
  accepted.
- The global signature is Ed25519 over `signature ‖ <text>`.

All three checks are made: key id, signature, global signature. Ed25519 is
`ed25519-dalek`'s `verify_strict` (canonical `S`; a small-order key or `R` is
refused), release 3.0.0 on `curve25519-dalek` 5.1.0 (see "Dependencies"
below for why not the 2.x line). The parser accepts what `minisign` and
`rsign` write and nothing looser.

The two algorithm bytes are not covered by either signature. Relabelling one
mode as the other changes the signed bytes from the manifest to its 64-byte
BLAKE2b-512 digest or back; a 64-byte string is never a canonical manifest
(the shortest is 400 bytes and starts with `relsig manifest v1`), so the
relabelled signature authenticates nothing the tool would accept.

Minisign 2 (minisign-verify 0.3.2, published 2026-12-10) adds its own
SLH-DSA-SHA2-128s keys (algorithm `SL`, security category 1). The tool
refuses them with a message of their own: the post-quantum half here is the
category 5 parameter set above, under this tool's context string.

### Key-set file (canonical form, version 1)

Everything a verifier trusts, in one file:

```
relsig keyset v1
project: <project>
minisign: <56 base64 characters: "Ed" ‖ key id ‖ Ed25519 public key>
algorithm: slh-dsa-shake-256s
threshold: <k>
keys: <n>
key: <128 lowercase hexadecimal characters> <label>        (n lines)
end
```

- `1 <= k <= n <= 16`, decimal, no leading zero.
- A key line is the SLH-DSA public key and a label of 1 to 32 characters of
  `a-z 0-9 -` (first and last not `-`). Key lines are in strictly ascending
  order of the key, so no key appears twice; no label appears twice.
- Any other `algorithm` value is refused ("unsupported parameter set").

Both halves are in the file, and the verifier takes nothing else on trust.
That is why no option can drop a half: a key set without a minisign key does
not parse, and there is no flag that replaces the file.

The file is configuration, not a signed object. Its integrity is the
integrity of the place it is pinned in. Its id (SHA3-256 of the file) is
printed by `relsig keyset` and by every accepted verification, so two people
can compare the key sets they pin by reading one value aloud.

### Signer key file (version 1)

Exactly 262 bytes, integers big-endian:

```
offset  length  field
     0       8  magic "RLSGKEY1"
     8       2  signature algorithm id: 1 = SLH-DSA-SHAKE-256s
    10       2  KDF id: 1 = Argon2id, version 0x13 (RFC 9106), 32-byte output
    12       4  Argon2id memory cost in KiB
    16       4  Argon2id time cost (passes)
    20       4  Argon2id parallelism (lanes)
    24      16  Argon2id salt (random per file)
    40       2  AEAD id: 1 = AES-256-GCM, 96-bit nonce, 128-bit tag
    42      12  AEAD nonce (random per file)
    54      64  public key, in clear
   118     144  AES-256-GCM(secret key, 128 bytes) ‖ tag, 16 bytes
```

- AEAD key = Argon2id(password, salt), 32 bytes. New files: 256 MiB, 4
  passes, 4 lanes (the parameters of the wallet key files of this
  repository, `crates/gnb-crypto/src/wallet/encryption.rs`).
- **The associated data is the whole header, bytes 0 to 117.** The wallet
  key file binds its version label, network and public key; here the KDF id
  and parameters, the salt, the AEAD id and the nonce are bound too, so no
  header field can be changed without failing the tag.
- KDF parameters are bounded when a file is opened, before any memory is
  allocated: 64 MiB to 1 GiB, 3 to 16 passes, 1 to 16 lanes.
- After the tag verifies, the secret key must end with the header's public
  key and `PK.root` must be the one recomputed from the seeds. A wrong
  password, a damaged file and a file failing those checks give the same
  message.
- A new password has at least 12 characters, is not one repeated character
  and is not on the wallet's short list of common passwords.
- The file is created with mode 0600 and never overwritten. The secret key
  is never printed and is never written anywhere else.

## Commands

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
relsig version
```

Options are `--name value`, each at most once (`--key` and `--sig` repeat);
an unknown option is an error. No environment variable changes what a
command does. No command overwrites a file. The password comes from the
terminal (asked twice by `keygen`) or from the first line of
`--password-file`, which must not be readable by group or others.

`sign` checks the release directory against the manifest before it signs
(`--dir`). `--manifest-only` signs the manifest bytes without looking at the
files, for a signer who has verified the artifacts by other means; the
choice has to be written out, there is no default.

### What `verify` checks, in order

1. The pinned key-set file parses.
2. The minisign signature is by the pinned Ed25519 key and verifies over the
   manifest bytes exactly as given.
3. Every SLH-DSA signature file given is well formed, is from a pinned key,
   is from a key no other file given is from, and verifies over the same
   bytes under `relsig/v1/<pinned project>`; and there are at least `k`.
4. The manifest, now authenticated twice, parses in canonical form.
5. The manifest's project is the pinned project; its release id is the one
   given with `--release`, when one is given.
6. The release directory holds exactly the manifest's artifacts.

The signatures are checked over the raw manifest bytes **before** the
manifest is parsed. Step 3 is strict: one supplied signature file that is
malformed, unpinned, repeated or invalid refuses the release even when `k`
others are good, so a stale or foreign signature is noticed, not skipped.

On success the tool prints one line and exits 0:

```
relsig: OK project=<p> release=<id> commit=<hex> created=<time> artifacts=<N> minisign=ok(prehashed|legacy) slh-dsa-shake-256s=<m>/<n>[<labels>] threshold=<k> keyset=<id>
```

Otherwise the last line on standard error is `relsig: refused [<class>]:
<reason>` and the exit status is the class:

| Status | Class | Meaning |
| --- | --- | --- |
| 0 | | accepted / done |
| 2 | `usage` | bad command line |
| 3 | `io` | a file could not be read or written |
| 4 | `exists` | an output file exists; nothing is overwritten |
| 10 | `keyset` | the pinned key-set file is missing or malformed |
| 11 | `manifest` | the manifest is missing, too large or not canonical (a name listed twice, `..`, an absolute path, …) |
| 12 | `binding` | validly signed, but for another project or another release |
| 13 | `artifacts` | the files on disk are not exactly the manifest's artifacts |
| 14 | `minisign` | the Ed25519 signature is missing, malformed, from another key or invalid |
| 15 | `slh-dsa-file` | an SLH-DSA signature file is truncated, oversized, not a signature file or of another parameter set |
| 16 | `slh-dsa` | a signature by a key that is not pinned, an invalid signature, one signer twice, or fewer than `k` |
| 17 | `key-file` | the signer key file is malformed or its KDF parameters are out of bounds |
| 18 | `password` | wrong password or corrupted key file; or a new password that is too weak |
| 70 | `internal` | a self-check failed (the new signature did not verify, no randomness); nothing was written |

## Ceremony

Nothing here generates a real key for you: each signer runs `keygen` on
their own machine. Key custody is the owner's decision (see "What this does
not protect").

### One signer (n = k = 1)

Once:

```
relsig keygen --out ~/keys/release-owner.relsigkey
```

It asks for a password twice, writes the encrypted key file and prints the
public key and its fingerprint (SHA3-256 of the public key). Then pin both
halves:

```
relsig keyset --project obenblock --minisign-pubkey ~/keys/minisign.pub --threshold 1 \
  --key owner=<public-key-hex> --out ~/keys/obenblock.keyset
```

Record the printed `keyset-id` somewhere that does not share a disk with the
key set (paper, a password manager). Keep a backup of the key file: a lost
key file or password means a new key and a new key set on every verifier.

For each release:

```
relsig manifest --dir <release-dir> --project obenblock --release <id> \
  --commit <full commit> --created <UTC time> --out manifest
minisign -S -s ~/keys/minisign.key -m manifest -x manifest.minisig -t "obenblock <id>"
relsig sign --key ~/keys/release-owner.relsigkey --manifest manifest --dir <release-dir> --out owner.slhsig
relsig verify --keyset ~/keys/obenblock.keyset --dir <release-dir> --manifest manifest \
  --minisig manifest.minisig --sig owner.slhsig --release <id>
```

Publish `manifest`, `manifest.minisig` and `owner.slhsig` with the release.

### k of n (for example 3 of 5)

1. **Each signer, separately**, on their own machine: `relsig keygen`. They
   send the printed public key and read the fingerprint to the coordinator
   over a second channel (a call, in person). A public key that arrives by
   one channel only is a public key someone in the middle could have
   replaced.
2. The coordinator writes the key set with all five keys and `--threshold 3`
   and sends it to everyone. Every signer and every verifier checks that the
   `keyset-id` they compute (`relsig keyset` prints it; so does every
   accepted `verify`) is the one read aloud.
3. Per release, the coordinator makes the manifest and the minisign
   signature and sends the manifest to the signers. Each signer obtains the
   release artifacts themselves, runs `relsig sign --dir` (which refuses if
   the files are not the manifest's) and returns their 29,866-byte signature
   file. Signers do not need to be online together and no secret is shared:
   the threshold is `k` independent signatures, not a joint key.
4. Any three signature files and the minisign signature make the release
   verifiable. A fourth valid one is fine; an invalid, unpinned or repeated
   one refuses the release.

Changing the signer set or the threshold is a new key-set file, pinned anew
on every verifier. There is no revocation inside the format: a key is
revoked by pinning a key set without it.

The owner asked for native 3-of-5 release signing on 2026-12-05. This gives
3-of-5 for the hash-based half. The Ed25519 half stays one minisign key;
making that half a threshold (FROST producing one ordinary minisign
signature) was proposed and deferred, and is not part of this tool.

## The launch kit (`deploy/obenblock-launch`)

`kit.conf`:

```
RELSIG_KEYSET=""    # the pinned key-set file; empty = no signature check
RELSIG_BIN=""       # the relsig binary; empty = SRC_DIR/tools/relsig/target/release/relsig
```

- **`RELSIG_KEYSET` empty (the default):** `deploy` logs one line,
  `release signatures: no key set pinned (RELSIG_KEYSET is empty in
  kit.conf): <release> is NOT signature-checked, as before`, and runs the
  same remote commands as before this change (compared call by call with the
  previous kit, with `ssh` and `scp` replaced by recorders).
- **`RELSIG_KEYSET` set:** `deploy` first runs `relsig verify` on the
  operator's machine, from a private copy, with `--release <id of the
  tarball>`: the key set, the manifest and signatures from
  `state/dist/<release>.relsig/`, and a directory holding the tarball alone.
  If relsig refuses, or the manifest, the key-set file or the relsig binary
  is missing, the step stops before any host is contacted. Otherwise each
  host checks the uploaded tarball against the SHA-256 **and** SHA-512 of the
  verified manifest (`sha256sum -c`, `sha512sum -c`) before it unpacks
  anything. A pinned key set never falls back to "not checked", and the kit
  has no option that skips the check.

Steps:

```
./obb-launch.sh build
./obb-launch.sh release-manifest     # writes state/dist/<release>.relsig/manifest, prints the signing commands
#   sign: minisign → manifest.minisig; each signer: relsig sign → <label>.slhsig
./obb-launch.sh release-verify       # the check deploy makes, read-only
./obb-launch.sh deploy
```

`release-manifest` signs nothing and holds no key. It takes the commit from
`git rev-parse HEAD` of `SRC_DIR` (or `--commit`) and refuses if it is not
the commit the release id names, if the release is a `-dirty` test build, or
if a manifest already exists.

Keep the key-set file outside `state/` and outside the checkout.

## What this protects against

- A release tarball replaced or altered after it was signed: on the build
  host after the build, in transit, on a mirror, in `state/dist`, on the way
  to a host.
- A forged Ed25519 signature (a quantum attacker, or a stolen minisign key)
  without `k` SLH-DSA keys; `k` stolen or forged SLH-DSA signatures without
  the minisign key.
- A signature moved between projects (the context string), or onto another
  release when the verifier names the release it expects (`--release`; the
  launch kit always does).
- Fewer than `k` signers acting alone, one signer counted twice, a valid
  signature by a key that is not pinned.
- A manifest that tries to write outside the release directory or to hide a
  file: path traversal, absolute paths, duplicate names, names differing
  only in case, files on disk that the manifest does not list.

## What this does not protect against

- **A compromised build.** The signers sign what the build produced. If the
  build host, the compiler, a dependency or the source tree is compromised,
  the release is malicious and validly signed. The manifest names the source
  commit, but nothing here proves the artifacts were built from it: there is
  no reproducible build.
- **Root on a host.** Verification gates what the kit installs. Whoever is
  root on a host can replace the installed files afterwards, or the checks
  themselves. Installed releases are not re-verified at start, and
  `rollback` to the previous installed release is not re-verified.
- **A replaced key-set file, relsig binary or kit** on the operator's
  machine. They are the root of trust; nothing verifies them.
- **Key custody.** Where the key files and passwords live, who holds them
  and how they are backed up is the owner's decision. The key file is
  encrypted at rest (Argon2id and AES-256-GCM); a weak password or a
  keylogger defeats that. `k` signers colluding, or `k` keys stolen together
  with the minisign key, sign anything.
- **Replay of an older release.** An old release with its old valid
  signatures still verifies. The manifest carries a release id and a
  creation time, but only a verifier that names the release it expects
  (`--release`) refuses a different one; there is no "at least as new as"
  rule.
- **A change between the check and the use.** The kit closes the gap between
  the operator's machine and the hosts with the two digests; between
  `relsig verify` and whatever a person does next with the directory there
  is no lock.
- **Denial of service.** An attacker who can drop a bad signature file into
  the bundle makes verification fail. That is the intended direction.
- **Side channels on the signing machine.** See "Not done / not proven".

## Sizes and timings

Sizes are fixed by the formats: public key 64 bytes, secret key 128 bytes,
signature 29,792 bytes, signature file 29,866 bytes, key file 262 bytes.

Timings measured on an Intel Core i9-9880H at 2.30 GHz (8 cores, 16 logical
CPUs), 16 GiB RAM, macOS 26.6.2; release build (`cargo build --release
--locked`, rustc 1.94.1, LTO); 2026-12-11 01:58 UTC; with `python3
tools/relsig/tests/timing.py <binary> 5`. Wall clock of the whole command,
process start included. The machine was shared with other work (load average
3.9 at the start, 5.4 at the end).

| Operation | Median | Min | Max | Runs |
| --- | --- | --- | --- | --- |
| `relsig keygen` (key generation, then Argon2id 256 MiB twice: to seal the key file and to read it back) | 3.212 s | 3.196 s | 3.318 s | 5 |
| `relsig sign --dir` (Argon2id 256 MiB, one signature, its self-verification; four small files) | 6.396 s | 6.387 s | 6.436 s | 5 |
| `relsig verify` of the fixed vector (2 of 3, two SLH-DSA signatures, minisign, four small files) | 0.022 s | 0.022 s | 0.023 s | 20 |
| `relsig manifest` of one 256 MiB file (SHA-256, SHA3-256 and SHA-512 in one pass) | 3.901 s | 3.901 s | 3.904 s | 5 |

- **One signature costs a signer about 6.4 s here.** `keygen` runs Argon2id
  twice in 3.2 s, so about 1.6 s of the 6.4 s is the password derivation and
  about 4.8 s is the SLH-DSA signature with its self-verification (derived
  from the two rows, not measured separately).
- Hashing: 66 MiB/s for the three digests together, single-threaded, so a
  1 GiB release takes about 16 s to hash, in `manifest`, in `sign --dir` and
  in `verify`. This CPU has no SHA instructions.
- These are numbers of a quiet moment. An earlier run of the same script on
  the same machine while other builds and test runs were going (load average
  24) gave
  16.7 s median for `sign` (6.8 to 17.1 s), 0.042 s for `verify` and 26 MiB/s
  for hashing; Python's `hashlib` computing the same three digests of the
  same file at that moment took 7.8 s against the tool's 9.6 s.

**Signing is slow by design of the "s" (small signature) parameter set**:
one signature computes eight Merkle trees of 256 one-time keys each and 22
FORS trees of 16,384 leaves each (d = 8, h' = 8, k = 22, a = 14), a few
million SHAKE256 calls. That is seconds per signature, per signer and per
release; verification is tens of milliseconds. An unoptimized debug build
would be far slower (not measured: `tools/relsig` optimizes its debug
profile from the start, for that reason).

## Evidence

All in `tools/relsig/tests/` (run: `cargo test --locked --manifest-path
tools/relsig/Cargo.toml`). Every key in the tests is a throwaway made inside
the test or from fixed public seeds.

- **NIST ACVP vectors** for SLH-DSA-SHAKE-256s (`acvp_slhdsa_256s.rs`,
  `vectors/acvp-slhdsa-shake256s.json`, provenance and file hashes in
  `vectors/ACVP-SLHDSA-256S-PROVENANCE.md`): key generation (10 cases),
  signature generation (28 cases: pure with context and the internal
  interface, deterministic and with given randomness) and signature
  verification (28 cases, valid and each kind of invalid).
- **Differential test against a second implementation**
  (`slhdsa_differential.rs`): RustCrypto's `slh-dsa` gives the same keys and
  byte-identical signatures for the same inputs, and the two verifiers agree
  on every mutated signature tried.
- **minisign** (`minisign_vectors.rs`): the published vectors of the
  minisign author's verifier in both modes; a signature made by `rsign`; 504
  mutated signatures on which the tool and the author's verifier
  (`minisign-verify`, test-only) must both refuse; a live `rsign` run when
  it is installed.
- **Manifest form** (`manifest_vectors.rs`, `reference/relsig_manifest.py`):
  a fixed vector; an independent Python reference that writes the same bytes
  for random trees and agrees with the Rust parser on accepted and refused
  inputs.
- **A complete signed release** as a fixed vector (`release_vector.rs`,
  `vectors/release-v1/`): artifacts, manifest, key set, minisign signature
  made by `rsign`, two deterministic SLH-DSA signatures; the files' hashes
  and the accepted line are pinned in the test.
- **Every refusal, through the binary** (`release_e2e.rs`): tampered
  artifact; tampered manifest (each half alone refuses it); either signature
  missing; a valid signature by an unpinned key; the same key twice towards
  `k`; a signature for another project's context; truncated and oversized
  signature files; another parameter set; a manifest listing a file twice or
  with path traversal; no option or environment variable that turns a check
  off.
- **The launch kit** (`launch_kit.rs` with the real binary;
  `deploy/obenblock-launch/test_launch_kit.py`, class `ReleaseSignatures`,
  with a stub).
- **What the tool is built from** (`lockfile_guard.rs`; `deny.toml` with
  `cargo deny`; `cargo audit` on `Cargo.lock`): see "Dependencies".

## Dependencies

`tools/relsig/Cargo.lock` is committed and every build uses `--locked`. The
lock file has 88 packages: the tool and 87 from crates.io. 49 of the 87 are
in the dependency graph of the binary on macOS x86-64 (`cargo tree -e
normal`; six of them are compile-time macro crates), the rest belong to the
tests, to build scripts or to other platforms.

| Role | Crate | Release |
| --- | --- | --- |
| SLH-DSA (FIPS 205) | `fips205`, feature `slh_dsa_shake_256s` only | `=0.4.1`, the exact pin of `crates/gnb-crypto` |
| Ed25519 | `ed25519-dalek` on `curve25519-dalek` | 3.0.0 on 5.1.0 |
| SHA-256, SHA-512; SHA3-256; BLAKE2b-512 | `sha2`; `sha3`; `blake2` | 0.10.9; 0.10.9; 0.10.6 |
| Key file | `argon2`; `aes-gcm` | 0.5.3; 0.10.3 |
| Test oracles only | `slh-dsa` (RustCrypto); `minisign-verify` | `=0.2.0-rc.5`; `=0.3.0` |

- **RUSTSEC-2026-0620** (2026-11-29) lists every `curve25519-dalek` from
  1.1.0 to 5.0.0 (wrong scalar multiplication in the AVX-512 backend), fixed
  only in 5.1.0. `ed25519-dalek` 2.x is built on 4.1.3, so the Ed25519 half
  uses `ed25519-dalek` 3.0.0, the major the root workspace also has, and the
  lock file resolves `curve25519-dalek` 5.1.0. `lockfile_guard.rs` fails if
  it ever resolves an older one. No advisory is ignored in `deny.toml`.
- The price is two generations of the RustCrypto hash crates in one binary
  (`digest`, `sha2`, `block-buffer`, `crypto-common`, `cpufeatures`,
  `rand_core`): the older under `fips205`, `argon2`, `aes-gcm` and `blake2`,
  the newer under `ed25519-dalek` 3. The six are listed in `deny.toml` with
  exact versions; any other duplicate fails `cargo deny`. Only byte strings
  pass between the two.
- On 2026-12-10, with cargo-deny 0.20.2 and cargo-audit 0.22.2 against the
  advisory database of that day: `cargo deny --manifest-path
  tools/relsig/Cargo.toml --config tools/relsig/deny.toml check` gives
  "advisories ok, bans ok, licenses ok, sources ok", and `cargo audit --file
  tools/relsig/Cargo.lock` finds nothing.

## Choices made here, for external review

"No home-made primitives" holds: every primitive is a standard one from a
maintained crate (FIPS 205 SLH-DSA, Ed25519, SHA-2, SHA-3, BLAKE2b, Argon2id,
AES-256-GCM). The following constructions and encodings were fixed by this
tool and deserve a second reader:

1. The context string `relsig/v1/<project>` and the rule that it comes from
   the pinned key set.
2. The canonical manifest form, and the rule that the signatures are over
   its exact bytes and are checked before it is parsed.
3. The key-set form, and the strict rule for supplied signatures (any bad
   one refuses).
4. The signature file layout (magic, algorithm id, public key, signature).
5. The key file: Argon2id + AES-256-GCM with the whole header as associated
   data; the KDF bounds (64 MiB/3/1 to 1 GiB/16/16); the password rule.
6. Accepting both minisign modes, with the argument above for why the
   unsigned algorithm bytes do not matter here.
7. The minisign parser is this tool's own (about 200 lines on top of
   `ed25519-dalek` and `blake2`), not the `minisign-verify` crate, which
   implements Ed25519 itself and, from 0.3.2, accepts a second algorithm.
   The crate is the test oracle.
8. Three digests per artifact where one would do.
9. `ed25519-dalek` 3.0.0 for the Ed25519 half, and the six duplicate hash
   crates accepted for it ("Dependencies").

## Not done / not proven

- **No external review.** Nobody but the author has read this code.
- **No real key exists.** Only test fixtures were generated. The ceremony
  above has not been performed; no key set is pinned anywhere; the launch
  kit's default is unsigned, as before.
- **Not run against a real host.** The kit integration was tested with
  recorders in place of `ssh` and `scp`. The remote `sha256sum -c` /
  `sha512sum -c` lines have not run on a server.
- **`relsig` is not shipped in the release and does not run on the hosts.**
  The hosts trust the digests the operator's machine sends over SSH.
  `host/install.sh`, `host/release-build.sh` and `rehearse-regtest.sh` are
  unchanged; the regtest rehearsal does not exercise signatures; the site
  step does not publish the signature bundle.
- **No reproducible build**, so a signature says "the signers accepted
  these bytes", not "these bytes come from that commit".
- **No anti-rollback rule** beyond `--release`.
- **Memory hygiene is partial.** Secret keys are held in zeroizing buffers,
  but memory is not locked (`mlock`), core dumps are not disabled, and the
  copies `fips205` makes on the stack while signing are not wiped. The
  password read from a file or the terminal is zeroized on drop; the
  terminal's own buffers are not ours.
- **No constant-time claim.** `fips205` documents its own; this tool adds
  none and it was not measured. Signing is meant to run on the signer's own
  machine, not as a service.
- **The password prompt is not covered by an automated test** (it opens the
  terminal device); the `--password-file` path is.
- **Legacy-mode minisign** is covered by the published vector and by the
  test signer only; no legacy signature was made here by the C `minisign`
  tool, which is not installed on this machine. Prehashed mode is covered by
  real `rsign` output.
- **`fips205` 0.4.1 and `slh-dsa` 0.2.0-rc.5 are unaudited crates.** The
  evidence is the ACVP vectors and their agreement with each other.
- **Threshold Ed25519** (FROST into one minisign signature) is deferred.
- **ShellCheck was not run on the changed kit scripts on this machine** (it
  is not installed here); `bash -n` was.
- **The CI workflow `.github/workflows/relsig.yml` has never run**: nothing
  was pushed. Its steps were run by hand on one macOS machine, not on the
  Linux runner it names.
- **Only one platform.** Built and tested on macOS (x86-64) only. The launch
  kit runs the tool on the operator's machine; a Linux or ARM build of it
  was not made.
