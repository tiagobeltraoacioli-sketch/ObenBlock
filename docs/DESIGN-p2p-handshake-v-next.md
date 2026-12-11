# P2P handshake version 3: X25519 + ML-KEM-1024 + HQC-256

Design of the next version of the node-to-node security handshake
(`/gnb/pq/3.0.0`, `/obenblock/pq/3.0.0`, `/obenblock-regtest/pq/3.0.0`).
Code: `node/src/transport/handshake_v3.rs` (the handshake),
`node/src/transport/upgrade.rs` (version choice, the version 2 handshake),
`crates/gnb-secret/src/pq.rs` (the key-encapsulation functions),
`node/src/network/chain_separation.rs` (per-chain ids and defaults).
Independent reference: `reference/p2p_handshake_v3.py` and
`reference/p2p_handshake_v3_vectors.json`.

This is transport security between nodes. It is **not a consensus rule**: no
block, transaction or address changes, and a node that keeps the defaults
still completes version 2 handshakes with every node that has only version 2.

## 1. What changes and what does not

| | Version 2 (`/gnb/pq/2.0.0`) | Version 3 (`/gnb/pq/3.0.0`) |
| --- | --- | --- |
| Key exchange | X25519 + ML-KEM-768, ephemeral | X25519 + ML-KEM-1024 + HQC-256 (round-4 revision of 2023-04-30), ephemeral |
| Hard problems behind the session keys | elliptic curve, module lattice | elliptic curve, module lattice, quasi-cyclic codes |
| Transcript hash | SHA3-256 | SHA3-512 |
| Key schedule | HKDF-SHA-256, salt = transcript hash | HKDF-SHA-512, salt = transcript hash |
| Offered versions in the signed transcript | no (a mark in the nonce, section 5.3) | yes, both sides' lists |
| Message encoding | bincode, trailing bytes refused | bincode, exactly one encoding per message |
| Authentication | Ed25519 **and** hybrid ML-DSA-65 ‖ Falcon-1024, both sides | unchanged |
| PQ-key pinning per `PeerId` | `p2p_pq_pins.json` | unchanged, same file, same fingerprints |
| Record layer | ChaCha20-Poly1305, counters | unchanged |

Unchanged on purpose: both signatures, the pin store, the record layer, the
three-message shape, every refusal of version 2 (section 4.3), and the version
2 handshake itself: its messages, transcript and key schedule are byte for
byte what they were. A node restricted to version 2
(`--p2p-max-handshake-version 2`) sends exactly what a release from before
this change sends.

One refusal was added to version 2 (2026-12-11, section 4.6): a responder
refuses an initiator's ML-KEM-768 key that fails the modulus check of FIPS 203
section 7.2. It is not behind any option. No key generator produces such a
key, so no node of an earlier release is refused.

The one wire-visible change for a node that keeps the defaults, besides also
proposing the version 3 protocol id: the last 8 of the 32 bytes of its
version 2 nonce are a fixed mark (section 5.3). Old nodes treat the nonce as
opaque and are unaffected.

## 2. The HQC-256 dependency

### 2.1 Decision

HQC-256 is linked through **`pqcrypto-hqc = "=0.2.2"`** (feature `hqc` of
`crates/gnb-secret`), as a third, additive key-encapsulation mechanism. It is
named everywhere by the revision actually implemented,
**`hqc-submission_2023-04-30`** (`gnb_secret::pq::HQC256_REVISION`), and
handshake version 3 means exactly that revision (the suite string
`X25519+ML-KEM-1024+HQC-256-R4-2023-04-30` is the first item of every
transcript hash). A standardized HQC (FIPS 207) is a different algorithm with
different sizes: it will be a new handshake version with a new protocol id,
never a bump of this pin.

It was accepted because the session keys do not rest on it: the key schedule
holds if any one of the three shared secrets stays secret (section 6), so the
worst a flaw in this HQC revision can do to confidentiality is leave version 3
with X25519 + ML-KEM-1024. What it adds that cannot be argued away is attack
surface (C code parsing peer-supplied keys and ciphertexts) and CPU cost
(section 8); both are stated below.

### 2.2 Evidence

| Question | Finding | Where it comes from |
| --- | --- | --- |
| Exact release | `pqcrypto-hqc` 0.2.2, crates.io archive SHA-256 `41b53d94e26b7e7e625a4bd379b7237987b986e7791e07bee4081d9478c20a0f` | `Cargo.lock`; pinned by `node/tests/supply_chain_lockfile_guard.rs` (`pqcrypto_hqc_is_the_reviewed_release`) |
| HQC revision | PQClean `crypto_kem/hqc-256/clean`; `META.yml` names the upstream `hqc-submission_2023-04-30` (via `SWilson4/package-pqclean` at `9b509aa7`) | the crate archive |
| Sizes of that revision | public key 7,245 (seed 40 ‖ s 7,205), secret key 7,317 (seed 40 ‖ sigma 32 ‖ public key), ciphertext 14,421 (u 7,205 ‖ v 7,200 ‖ salt 16), shared secret 64 bytes; n = 57,637 bits | `api.h`, `parameters.h` of the archive; compile-time assertions in `gnb_secret::pq` |
| Standard status | NIST selected HQC in March 2025. FIPS 207 is not a published final standard (checked 2026-12-10). The specification kept changing after this revision (the HQC site lists version 5.1 of 2026-11-09); an implementation that tracks the later specification (`hqc-kem` 0.1.0-rc.2) has a 7,237-byte public key, a 7,333-byte secret key and a 32-byte shared secret for HQC-256 | NIST announcement; pqc-hqc.org; the `hqc-kem` README |
| Variant | The build script compiles the `clean` directories only (`hqc-128`, `hqc-192`, `hqc-256`); the crate has no `avx2` / `neon` feature, so `clean` is what every platform gets | `build.rs`, `Cargo.toml` of the archive; `scripts/falcon-clean-guard.sh`; `hqc256_only_the_clean_variant_is_linked` |
| Licence | crate `MIT OR Apache-2.0`; the PQClean HQC sources carry `Public Domain` | archive `Cargo.toml`, `clean/LICENSE`; both licences are in the allow list of `deny.toml` |
| Maintenance | **Unmaintained.** RUSTSEC-2026-0168 (2026-06-04): PQClean is being archived, no patched release exists. Same status as `pqcrypto-mlkem` (RUSTSEC-2026-0161), `pqcrypto-mldsa` and `pqcrypto-falcon`, which the node already pins | RustSec advisory database; `deny.toml` ignore entry with its reason |
| CVE-2024-54137 (decapsulation used part of the secret key as public data; wrong secret on malformed ciphertexts) | **Fixed** in the shipped sources (PQClean pull request 578, December 2024; in the crate from 0.2.1) | PQClean `SECURITY.md`; `kem.c` of the archive |
| CVE-2025-48946 (many malformed ciphertexts share one implicit-rejection value; "no concrete attack known", "extra care ... in protocols involving key derivation") | **Present** in this revision: the rejection value is `K(sigma ‖ u ‖ v)`, the salt is not hashed. Neutralized by never using that value (section 2.3) | advisory GHSA-3rxw-4v8q-9gq5; `kem.c`; test `hqc256_decapsulation_rejects_explicitly_and_never_returns_the_rejection_value` |
| Known answers | The first known-answer case built from the archive's C code has the SHA-256 PQClean pins (`e89c520e…2092c4`); production decapsulation reproduces its shared secret | `crates/gnb-secret/tests/vectors/KEM-KAT-PROVENANCE.md`, `tests/kem_kat.rs`, `scripts/pq-kem-kat.sh` |
| Stack use | key generation about 104 KB, encapsulation about 162 KB, decapsulation about 176 KB below the caller (x86-64, `-O3`; painted-stack probe), inside the 256 KiB that `gnb_secret::scrub_stack` clears | measured 2026-12-10 on the machine of section 8 |

### 2.3 How the handshake uses it

- **Single-use keys.** The HQC key pair is generated per handshake by the
  initiator, used for one decapsulation and wiped.
- **Explicit rejection.** `gnb_secret::pq::hqc256_decapsulate` returns an
  error for a ciphertext that is not a valid encapsulation to the key and
  zeroes its output; the handshake aborts (`BadHqcCt`). The implicit-rejection
  value of CVE-2025-48946 never reaches the key schedule. This departs from
  the submission (implicit rejection) and is this design's choice; it is safe
  here because the key is used once and the ciphertext is only decapsulated
  after the responder's two signatures over it verified, so the abort tells an
  attacker nothing a failed first record would not. It would **not** be safe
  for a long-lived HQC key (a decryption-failure oracle).
- **The C functions are called directly, never through the crate's Rust
  wrapper.** Besides keeping secrets in `Copy` arrays (the reason the other
  wrappers are not used either), `pqcrypto_hqc::hqc256::decapsulate` asserts
  that the C function returned 0 (`pqcrypto-hqc` 0.2.2, `src/hqc256.rs`), so
  a ciphertext that fails decapsulation makes it **panic**: a remote peer
  could stop a thread of a node that used it. The unit test
  `hqc256_decapsulation_rejects_explicitly_and_never_returns_the_rejection_value`
  records that behaviour, and `secret_hygiene` fails the build if production
  code names the wrapper's functions.
- **One byte string per value.** A public key or ciphertext with a set bit
  above the 57,637 bits of its vector is refused before the C code runs
  (`hqc256_public_key_is_canonical`, `hqc256_ciphertext_is_canonical`). The C
  code neither checks nor clears those 3 bits. This rule is this design's.
- **Secret memory.** The secret key and the shared secret live in
  `gnb_secret::SecretBytes` (locked where the platform allows, wiped on drop),
  written there directly by the C functions; the stack is scrubbed after each
  call.

### 2.4 Alternatives considered

| Alternative | Why not now |
| --- | --- |
| `hqc-kem` 0.1.0-rc.2 (RustCrypto, pure Rust, "as described in FIPS 207") | A release candidate published 2026-12-09, tracking a specification that is still moving; its HQC-256 is not the revision above (other sizes). The right candidate for the next handshake version once FIPS 207 and a stable release exist. |
| `backbone-hqc`, `lib-q-hqc`, `oqs-native-hqc` | Young single-publisher crates (releases dated July to November 2026; 69 to 1,232 downloads when surveyed on 2026-12-10); no independent review found. |
| `oqs` (liboqs) | liboqs disabled HQC by default from 0.13.0 because of CVE-2025-48946; a large C dependency for one KEM. |
| No code-based KEM: X25519 + ML-KEM-1024 only | The fallback if HQC had been unacceptable. Loses the second post-quantum assumption, which is the point of decision D5. |
| Classic McEliece as a static, pinned identity KEM | A conservative code-based scheme with stable parameters, but its public keys are about 1 MB: unusable as an ephemeral key in every handshake. It would have to be a long-lived key published once and pinned, which changes the identity model (a third identity key per node, a key-distribution step, and no forward secrecy from that component). Recorded as the alternative for a later version if HQC's standardization stalls. |

## 3. Protocol ids and the suite

| Chain | Id of handshake version 2 | Id of handshake version 3 |
| --- | --- | --- |
| GnB mainnet and testnet | `/gnb/pq/2.0.0` | `/gnb/pq/3.0.0` |
| ObenBlock | `/obenblock/pq/1.0.0` | `/obenblock/pq/3.0.0` |
| ObenBlock regtest | `/obenblock-regtest/pq/1.0.0` | `/obenblock-regtest/pq/3.0.0` |

ObenBlock's existing id ends in `1.0.0` (its first transport id) but carries
handshake version 2, the same messages as GnB's; the version byte inside the
messages is what the two sides check. The new ids carry the handshake version
in their name on every chain; there is no `/obenblock/pq/2.0.0`.

The id is negotiated with multistream-select and hashed into the version 3
transcript, so a handshake is bound to its chain and version. Version 3 has
one suite and negotiates nothing inside it:

```
SUITE  = "X25519+ML-KEM-1024+HQC-256-R4-2023-04-30"
DOMAIN = "GNB-P2P-PQ-v3 " ‖ SUITE          (first item of every transcript hash)
```

## 4. Construction

```
INITIATOR                                               RESPONDER
Init { 3, offered_i, mlkem_pk, hqc_pk, x25519_i,
       ed_pk_i, pq_pk_i, nonce_i } ──>
                              th_i = H("init", protocol id, Init)
                              ss_x = X25519(x_r, x25519_i)
                              (ss_m, ct_m) = ML-KEM-1024.Encaps(mlkem_pk)
                              (ss_h, ct_h) = HQC-256.Encaps(hqc_pk)
                              th_r = H("resp", th_i, Resp without signatures)
<── Resp { 3, offered_r, ct_m, ct_h, x25519_r, ed_pk_r, pq_pk_r, nonce_r,
           Ed25519(ctx_r ‖ th_r), PQ(ctx_r ‖ th_r) }
check versions, verify both signatures, check the pin
ss_x; ss_m = Decaps(ct_m); ss_h = Decaps(ct_h)   (explicit HQC rejection)
th_f = H("finish", th_r)
Finish { Ed25519(ctx_i ‖ th_f), PQ(ctx_i ‖ th_f) } ──>
                              verify both signatures, check the pin
keys = HKDF-SHA-512(salt = th_r, ss_m ‖ ss_x ‖ ss_h)      (both sides)
```

### 4.1 Messages and byte layouts

Framing, as in version 2: `u32 big-endian body length ‖ body`. Bodies are
serde + bincode 2 in its standard configuration: a `u8` is one byte, a
`[u8; 32]` is 32 bytes, a byte vector is its length (one byte below 251, else
`0xFB` and a little-endian `u16`) followed by its bytes; fields in the order
below. A body must be the **one** encoding of its message: no trailing bytes,
and re-encoding the decoded message must give the same bytes (bincode itself
accepts a length written in more bytes than needed).

`Init` (12,674 + n bytes, n = entries in `offered`, 1 to 8):

| Field | Encoding | Bytes |
| --- | --- | --- |
| `version` | `03` | 1 |
| `offered` | length byte, then the versions, strictly descending (`02 03 02` by default) | 1 + n |
| `mlkem_pk` | `FB 20 06`, ML-KEM-1024 encapsulation key | 3 + 1,568 |
| `hqc_pk` | `FB 4D 1C`, HQC-256 public key | 3 + 7,245 |
| `x25519_pk` | raw | 32 |
| `ed_pk` | `24`, libp2p Ed25519 public key in protobuf (`08 01 12 20` ‖ 32 bytes) | 1 + 36 |
| `pq_pk` | `FB A5 0E`, enveloped hybrid ML-DSA-65 ‖ Falcon-1024 public key | 3 + 3,749 |
| `nonce` | raw, random | 32 |

`Resp` (19,918 + n + s bytes, s = length of the hybrid signature, at most
4,775 = 4-byte envelope + 3,309 ML-DSA-65 + at most 1,462 Falcon-1024):

| Field | Encoding | Bytes |
| --- | --- | --- |
| `version` | `03` | 1 |
| `offered` | as above | 1 + n |
| `mlkem_ct` | `FB 20 06`, ML-KEM-1024 ciphertext | 3 + 1,568 |
| `hqc_ct` | `FB 55 38`, HQC-256 ciphertext | 3 + 14,421 |
| `x25519_pk` | raw | 32 |
| `ed_pk` | as above | 1 + 36 |
| `pq_pk` | as above | 3 + 3,749 |
| `nonce` | raw, random | 32 |
| `ed_sig` | `40`, Ed25519 signature | 1 + 64 |
| `pq_sig` | `FB` + `u16`, hybrid signature | 3 + s |

`Finish` (68 + s bytes; the layout of version 2's `Finish`): `ed_sig`
(1 + 64), `pq_sig` (3 + s).

Frame limits (body sizes; a frame that announces more is refused before its
body is allocated or read):

| Message | Limit | Derivation |
| --- | --- | --- |
| `Init` | 12,682 | 12,674 + 8 |
| `Resp` | 24,701 | 19,918 + 8 + 4,775 |
| `Finish` | 4,843 | 68 + 4,775 |

These are exact maxima (`INIT_V3_MAX_SIZE`, `RESP_V3_MAX_SIZE`,
`FINISH_V3_MAX_SIZE`, computed in the code from the component sizes and
recomputed by the Python reference); all are below the 32 KiB cap version 2
applies to every handshake frame (compile-time assertion).

### 4.2 Transcript hashes

SHA3-512 over a sequence of items, each written as `u64 little-endian length
‖ bytes` (no field can shift into its neighbour). Every hash starts with the
items `DOMAIN` and a label.

```
th_i = H(DOMAIN, "init",   protocol id, version, offered_i, mlkem_pk, hqc_pk,
         x25519_i, ed_pk_i, pq_pk_i, nonce_i)
th_r = H(DOMAIN, "resp",   th_i, version, offered_r, ct_m, ct_h, x25519_r,
         ed_pk_r, pq_pk_r, nonce_r)
th_f = H(DOMAIN, "finish", th_r)
```

`th_r` therefore covers the suite, the chain and version (protocol id), both
lists of offered versions, every ephemeral public key, both ciphertexts, both
sides' two identity keys and both nonces.

### 4.3 Signatures and checks

Signed messages (each side signs with its Ed25519 key **and** its hybrid
ML-DSA-65 ‖ Falcon-1024 key; both must verify, the hybrid one in the strict
enveloped canonical form):

```
responder signs  "GNB-P2P-PQ-v3 responder signature\0" ‖ th_r
initiator signs  "GNB-P2P-PQ-v3 initiator signature\0" ‖ th_f
```

The two context strings differ from each other and from every other signing
domain of the node (the version 2 handshake signs bare 32-byte hashes; these
messages are 98 bytes), so a signature made here cannot be replayed as
another message, nor a version 2 signature here.

Refusals, in the order a responder applies them to `Init`; nothing before the
gate (section 8.2) costs more than hashing and the X25519 exchange (two scalar
multiplications):

1. frame longer than the limit (before reading it);
2. first byte not `03` (`UnsupportedVersion`); not the one canonical encoding
   (`Deserialize`, `NonCanonical`);
3. `offered` empty, longer than 8, not strictly descending, or without 3
   (`BadVersionList`);
4. ML-KEM-1024 key of the wrong length, or with a coefficient not below
   q = 3,329 (the modulus check of FIPS 203 section 7.2, which PQClean does not
   run) (`BadKemPk`);
5. HQC-256 key of the wrong length or with a set bit above its vector
   (`BadHqcPk`);
6. libp2p key not Ed25519 or not in its canonical 36-byte protobuf encoding
   (libp2p's decoder accepts reordered and repeated fields)
   (`BadIdentityPk`); PQ key not an enveloped hybrid key of 3,749 bytes: the
   legacy raw form and the other suites (ML-DSA only, SLH-DSA ‖ Falcon) are
   refused (`BadPqPk`);
7. the no-downgrade rule of section 5.2 (`Downgrade`, `BadVersionList`);
8. own `PeerId` (`SelfConnection`);
9. low-order X25519 point (`WeakX25519`).

Then, after `Finish`: signature sizes, both signatures over the full
transcript (`BadInitiatorSignature`), and only then the pin
(`Pin`): nothing is pinned for a peer that did not prove both keys.

The initiator applies the same checks to `Resp` (ciphertext sizes and the
HQC ciphertext's unused bits instead of the key checks), then verifies both
signatures (`BadResponderSignature`), then the pin, and only then
decapsulates: ML-KEM-1024 (implicit rejection, as FIPS 203 specifies: a
modified ciphertext yields keys the peer does not have, and the first record
fails) and HQC-256 (explicit rejection, `BadHqcCt`).

Every refusal of version 2 is kept: other handshake versions, a non-hybrid PQ
key, a low-order X25519 point, a wrong-size ML-KEM key, oversized handshake
frames, trailing bytes, self-connections, a PQ key that differs from the
pinned one. Version 3 adds the canonical-encoding refusals and the
version-list rule. The ML-KEM modulus check is made in both versions (section
4.6).

### 4.4 Key schedule

```
IKM   = ss_mlkem (32) ‖ ss_x25519 (32) ‖ ss_hqc (64)            128 bytes
PRK   = HKDF-Extract(salt = th_r (64 bytes), IKM)               HMAC-SHA-512
k_i2r = HKDF-Expand(PRK, "GNB-P2P-PQ-v3 i->r", 32)
k_r2i = HKDF-Expand(PRK, "GNB-P2P-PQ-v3 r->i", 32)
```

HKDF as in RFC 5869. The three secrets have fixed lengths, so the
concatenation is unambiguous. The order keeps version 2's (the secret of the
NIST-approved KEM first, the others appended: the `Z ‖ T` shape of
SP 800-56C revision 2 for a hybrid shared secret) and appends HQC. The
transcript hash as salt is the two-step construction of version 2 and of the
TLS 1.3 hybrid design (concatenated secrets into HKDF-Extract, the transcript
bound in).

**Why HMAC-SHA-512.**

- Version 3 aims at NIST category 5 components (ML-KEM-1024, HQC-256). A
  512-bit extraction output keeps the key schedule from being the narrowest
  part: 256 bits of margin against a generic quantum search of the PRK,
  against 128 for a 256-bit one.
- The 64-byte salt and the 128-byte IKM fit HMAC-SHA-512's 128-byte block (the
  salt is used as the HMAC key as is, not pre-hashed).
- HKDF over HMAC-SHA-2 is the construction with the analysis (Krawczyk 2010,
  RFC 5869, SP 800-56C two-step derivation) and the one version 2 and TLS 1.3
  use. HKDF is not defined over SHA-3 in those documents, and KMAC would be a
  second construction to justify.
- The transcript uses SHA-3 and the key schedule SHA-2: a weakness of one hash
  family does not hit both.

What this does **not** buy: the record layer is ChaCha20-Poly1305 with 256-bit
keys and the peers are authenticated by signatures of category 3 (ML-DSA-65)
and 5 (Falcon-1024); the session is no stronger than those.

### 4.5 Record layer and secret memory

The two keys feed the existing ChaCha20-Poly1305 stream (`KyberStream`)
unchanged. The ephemeral ML-KEM and HQC secret keys, the three shared secrets
and the 128-byte IKM are held in `gnb_secret::SecretBytes`; each ephemeral
key is wiped as soon as it is used; the stack is scrubbed after every KEM
call, the X25519 operation and the HKDF; the stream keys are moved into
wiping owners (test
`v3_secrets_live_in_secret_memory_and_leave_no_stack_residue`).

### 4.6 Input checks on the peer's key-exchange values

RUSTSEC-2026-0585 (2026-12): `pqcrypto-mlkem` wraps PQClean's ML-KEM, which
does not make the input checks FIPS 203 requires: the modulus check on an
encapsulation key (section 7.2) and the hash check on a decapsulation key
(section 7.3). It discloses no key material; an implementation without the
checks can disagree with a conforming one about which keys are valid. The
handshake therefore makes the checks itself, for all three parts:

| Part | Value | Check | Where | Refusal |
| --- | --- | --- | --- | --- |
| ML-KEM-768 (version 2) | peer's encapsulation key | FIPS 203 section 7.2: length 1,184, and every 12-bit coefficient below q = 3,329 (the key equals `ByteEncode12(ByteDecode12(key))`) | `upgrade.rs`, responder, before any other work; again inside `gnb_secret::pq::mlkem768_encapsulate` | `BadKemPk` |
| ML-KEM-1024 (version 3) | peer's encapsulation key | the same, length 1,568 | `handshake_v3.rs` (item 4 of section 4.3), before the gate; again inside `gnb_secret::pq::mlkem1024_encapsulate` | `BadKemPk` |
| ML-KEM, both | peer's ciphertext | FIPS 203 section 7.3, ciphertext type check: length 1,088 or 1,568. FIPS 203 has no other check on a ciphertext (implicit rejection) | initiator, before decapsulation | `BadKemCt` |
| ML-KEM, both | own decapsulation key | FIPS 203 section 7.3, hash check: **nothing to check**. The key is generated by the node for one handshake, written straight into locked memory (`SecretBytes`), used for one decapsulation and wiped. The transport never stores a decapsulation key and never loads one | n/a | n/a |
| HQC-256 | peer's public key | length 7,245; the three bits above the 57,637-bit vector are zero. The round-4 submission defines no input check; this one is this design's (section 2.3) | `handshake_v3.rs` item 5; again inside `gnb_secret::pq::hqc256_encapsulate` | `BadHqcPk` |
| HQC-256 | peer's ciphertext | length 14,421; unused bits zero; and explicit rejection: a ciphertext that is not a valid encapsulation aborts the handshake | initiator; `gnb_secret::pq::hqc256_decapsulate` | `BadHqcCt` |
| X25519, both versions | peer's public value | the all-zero shared secret is refused (the check RFC 7748 section 6.1 describes), which refuses every point of small order in every encoding. A u-coordinate that is not reduced, or has bit 255 set, is accepted and reduced: RFC 7748 section 5 requires that, and X25519 has no key-validity rule beyond it. The exact bytes received are in the signed transcript | `x25519_shared` in both files | `WeakX25519` |

The modulus check is not constant time and need not be: the key is public.

Tests. ML-KEM: NIST's own `encapsulationKeyCheck` vectors (ACVP; ten keys
per parameter set, five valid and five with a coefficient not below q) give
the same verdict through both encapsulation functions
(`kem_kat::mlkem_encapsulation_key_check_matches_nist_acvp`); unit tests of
both functions with a coefficient at the start and at the end of the key set
to q or more (refused) and to 3,328 and 0 (accepted), and twenty generated
keys each; a version 2 handshake refused for such a key
(`sprint_a2_upgrade_tests::kem_key_with_a_coefficient_not_below_q_is_refused`)
and a version 3 one
(`p2p_handshake_v3::responder_refuses_mlkem_keys_of_the_wrong_size_or_encoding`);
honestly generated keys and honest handshakes pass
(`honestly_generated_kem_keys_pass_the_modulus_check`, and every handshake
test with a peer of an earlier release). HQC and X25519: the tests named in
sections 2.3 and 4.3.

## 5. Version negotiation without downgrade

### 5.1 Which version runs

A node offers every version from its minimum to its maximum
(`HandshakeVersions`), highest first. multistream-select makes the dialer
propose its ids in that order and the listener accept the first it knows, so
two nodes that both offer version 3 run version 3, and a node that offers
both still connects to a version 2 node on version 2.

multistream-select is not authenticated. Someone on the path can answer
"not available" for the version 3 id and leave two upgraded nodes negotiating
version 2. The two mechanisms below turn that into a failed connection.

### 5.2 Inside version 3: the lists are signed

`Init.offered` and `Resp.offered` are in `th_r`, under both sides'
signatures. Each side requires (`check_versions`): the peer's list is well
formed, both lists contain the running version, and the running version is
the **highest** version the two lists share. With only versions 2 and 3 a
version 3 handshake always satisfies this; the rule exists so that a later
version 4 can be added the same way: two nodes that both offer 4 and find
themselves in 3 stop (`Downgrade`), and a list altered in transit breaks the
signatures.

### 5.3 Inside version 2: a mark in the nonce

Version 2's messages have no room for a list and must not change. A node that
also offers version 3 writes the 8 bytes `GNBPQv3+` into the last 8 bytes of
its 32-byte version 2 nonce (`V3_CAPABLE_SENTINEL`; the other 24 bytes stay
random). The nonce is inside the version 2 transcript, under both sides'
signatures. This is the mechanism of TLS 1.3's downgrade sentinel
(RFC 8446 section 4.1.3).

- A responder that offers version 3 and reads the mark in `Init` knows the
  initiator offers 3 too, yet version 2 was negotiated: it refuses before
  doing any key work (`Downgrade { running: 2, common: 3 }`).
- An initiator that offers version 3 checks the responder's nonce after
  verifying the responder's signatures and refuses the same way.
- Erasing or changing the mark in transit changes the transcript one side
  signed and the other verifies: the handshake fails at the signature check.
- A node restricted to version 2 writes 32 random bytes and ignores the
  peer's nonce, exactly as before. Its random nonce ends in the mark once in
  2^64 handshakes; that handshake is refused by an upgraded peer and the
  retry succeeds.

So between two nodes that both offer version 3, removing version 3 from the
negotiation makes the connection **fail**; it never falls back silently. The
protection is as strong as version 2's signatures and transcript hash
(Ed25519 and ML-DSA-65 and Falcon-1024 over SHA3-256): an attacker who can
forge those can impersonate a peer outright.

Cost of the mark: the version 2 nonce of an upgraded node has 192 random bits
instead of 256. The nonce only makes transcripts unique (each side also
contributes fresh ephemeral keys); 192 bits are ample for that.

### 5.4 Settings

| Setting | Offers | Use |
| --- | --- | --- |
| `HandshakeVersions::V2_AND_V3` (minimum 2, maximum 3) | 3, then 2 | **Default of every chain** (`ChainProtocols::handshake_versions`): GnB mainnet, GnB testnet, ObenBlock, ObenBlock regtest |
| `--p2p-min-handshake-version 3` (`V3_ONLY`) | 3 | A node, or a network, that no longer accepts version 2 |
| `--p2p-max-handshake-version 2` (`V2_ONLY`) | 2 | Exactly the behaviour before this change (no version 3 id, no mark) |

The node option overrides the chain default; an unimplemented version or a
minimum above the maximum stops the node at start with an error. The chosen
versions are logged at start. A node with minimum 3 does not list the version
2 id at all: a version 2 node gets no handshake from it (multistream-select
finds no common protocol).

Outcome for every pair (dialer in rows, listener in columns; tested as a
matrix in `node/tests/p2p_handshake_negotiation.rs`):

| | old / `V2_ONLY` | `V2_AND_V3` | `V3_ONLY` |
| --- | --- | --- | --- |
| **old / `V2_ONLY`** | 2 | 2 | no connection |
| **`V2_AND_V3`** | 2 | 3 | 3 |
| **`V3_ONLY`** | no connection | 3 | 3 |

### 5.5 What a relaunched ObenBlock should set

A network launched from a build that has version 3 has no version 2 nodes to
keep. Set its chain default to `HandshakeVersions::V3_ONLY` in
`node/src/network/chain_separation.rs` (the `handshake_versions` field of the
ObenBlock entries) before the launch build is cut: version 2 is then never
offered, and the downgrade question of section 5.3 does not arise. Until that
decision is taken the ObenBlock entries keep the same default as GnB
(`V2_AND_V3`), so nothing splits. An operator can get the same per node with
`--p2p-min-handshake-version 3`.

GnB networks stay on `V2_AND_V3`: existing nodes keep connecting.

## 6. Security argument

No formal proof of this protocol exists (section 11). The argument below says
which standard assumptions each property rests on.

### 6.1 The combiner

`PRK = HMAC-SHA-512(key = th_r, ss_m ‖ ss_x ‖ ss_h)`, with `th_r` covering
every public key and ciphertext of the three exchanges. This is the
"concatenate the secrets, bind the ciphertexts, apply a KDF" combiner: its
output is indistinguishable from random if **at least one** of the three
secrets is unpredictable to the attacker, under the assumption that
HMAC-SHA-512 behaves as a random oracle (or as a PRF keyed through any one of
the three fixed-position parts of its message), the assumption behind the
combiner results of Giacon, Heuer and Poettering (PKC 2018), Bindel et al.
(PQCrypto 2019) and the TLS 1.3 hybrid design. A secret the attacker knows, or
even chooses, adds nothing and removes nothing in that model.

Each KEM key pair is used once, and a peer's ciphertexts are only
decapsulated after that peer's signatures over the whole transcript verified.

### 6.2 Confidentiality under each break

"Broken" means the attacker can compute that component's shared secret from
the wire, now or later from a recording.

| Broken | Session keys rest on | Comment |
| --- | --- | --- |
| nothing | all three | |
| X25519 (a quantum computer; recorded traffic) | ML-KEM-1024 or HQC-256 | the case the post-quantum parts exist for; either suffices |
| ML-KEM-1024 (lattice cryptanalysis, or an implementation flaw) | X25519 or HQC-256 | against a quantum attacker: HQC-256 alone |
| HQC-256 (code cryptanalysis, a flaw of this pre-standard revision, or of its implementation's arithmetic) | X25519 or ML-KEM-1024 | exactly version 2's assumptions, with the larger ML-KEM parameter set |
| X25519 and ML-KEM-1024 | HQC-256 alone | the weakest footing: a pre-standard revision, one known-answer case, unmaintained code (section 2.2) |
| X25519 and HQC-256 | ML-KEM-1024 alone | |
| ML-KEM-1024 and HQC-256 | X25519 alone | no protection against a quantum attacker |
| all three | nothing | |

The table is about the mathematics and the correctness of each component's
arithmetic. It does not cover what every component shares: the operating
system's random generator (all ephemeral keys and encapsulation randomness
come from it), memory-safety of the C code (a memory-corruption bug in any
linked KEM can affect the whole process, see section 11), side channels, and
the endpoint itself.

### 6.3 Authentication and active attackers

Unchanged from version 2. To complete a handshake as a given `PeerId` an
attacker must produce an Ed25519 signature and an ML-DSA-65 signature and a
Falcon-1024 signature over the transcript; to do so for a peer whose PQ key
is already pinned, forging Ed25519 is not enough. Signatures protect the
handshake when it happens: a later quantum computer cannot retroactively
impersonate a peer of a recorded session, it can only attack the recording's
confidentiality (section 6.2).

Against an attacker who is active during the handshake, confidentiality is the
weaker of the key exchange and the authentication: with all signature schemes
broken, a man in the middle runs two handshakes and the KEMs do not help.

A man in the middle without the signing keys cannot change any field: every
field of `Init` and `Resp` is in `th_r` (test: one changed byte of every field
in either direction fails the handshake), the session keys depend on `th_r`,
and the initiator's signature covers `th_r` through `th_f`.

### 6.4 Hash functions

- SHA3-512 (transcript): collision and second-preimage resistance bind the
  signatures to the messages.
- HMAC-SHA-512 (key schedule): section 6.1.
- Version 2 keeps SHA3-256 and HMAC-SHA-256; the mark of section 5.3 relies on
  them.

### 6.5 Not provided

Identity hiding (both identity keys travel in clear, as in version 2),
resistance to traffic analysis (message sizes identify the version),
post-compromise security within a session (no rekeying), deniability.

## 7. Sizes

Body sizes in bytes (each frame adds 4). s is the hybrid signature length,
which varies with Falcon-1024's compressed signature.

| Message | Version 2 | Version 3 (default lists) | Version 3 limit |
| --- | --- | --- | --- |
| `Init` | 5,041 | 12,676 | 12,682 |
| `Resp` | 5,012 + s (at most 9,787) | 19,920 + s | 24,701 |
| `Finish` | 68 + s (at most 4,843) | 68 + s | 4,843 |

Measured totals per handshake (three frames, both directions) are in section
8.1. Per connection the dialer of an upgraded node also sends one more
multistream-select proposal line when the listener does not have version 3
(the version 3 id is proposed first and answered "not available"), which is
one extra round trip before a version 2 handshake.

## 8. Cost and denial of service

### 8.1 Measurements

Machine: MacBookPro16,1, Intel Core i9-9880H at 2.30 GHz (8 cores, 16
threads), 16 GB RAM, macOS 26.6.2. The machine was running other builds and
test suites during every measurement (load average between 15 and 50 on 16
logical cores), so the figures are upper estimates. They are CPU times of the
measuring thread, not wall-clock times.

**Whole handshakes** (2026-12-11, `node/tests/p2p_handshake_cost.rs`, 30
handshakes per version between two production upgrades over an in-memory
pipe; each side's polls timed separately with the per-thread CPU clock).
Build: the dev profile with the overrides of
`scripts/p2p-handshake-cost-profile.toml` (opt-level 3 for the node, its two
cryptographic crates and the crates of the primitives, C code included;
debug assertions and overflow checks on, no link-time optimization: a release
build is at least as fast). Command:

```
GNB_HANDSHAKE_COST_ITERATIONS=30 GNB_HANDSHAKE_COST_BUILD="scripts/p2p-handshake-cost-profile.toml" \
  cargo test -p gnb --test p2p_handshake_cost --config scripts/p2p-handshake-cost-profile.toml -- --nocapture
```

CPU time per handshake in milliseconds, smallest / median of the 30:

| Phase | Version 2 | Version 3 |
| --- | --- | --- |
| initiator: key generation and `Init` | 0.31 / 0.34 | 13.33 / 13.53 |
| initiator: from `Resp` to `Finish` (checks, verification, decapsulation, its signatures, key schedule) | 14.52 / 15.14 | 54.32 / 55.10 |
| **responder: from `Init` to `Resp`, before the initiator has proved anything** | **13.93 / 14.49** | **40.75 / 41.33** |
| responder: after `Finish` (verification, key schedule) | 0.54 / 0.54 | 0.72 / 0.73 |
| initiator, whole handshake (sum of medians) | 15.5 | 68.6 |
| responder, whole handshake (sum of medians) | 15.0 | 42.1 |

A version 3 `Init` that is refused before the gate (a low-order X25519 point,
the last of the cheap checks) costs the responder 0.51 / 0.53 ms.

Bytes on the wire, frames with their 4-byte length (medians of the 30; the
hybrid signature varies by a few bytes with Falcon's compression, 4,583 or
4,584 bytes at the median here):

| Frame | Version 2 | Version 3 |
| --- | --- | --- |
| `Init` | 5,045 | 12,680 |
| `Resp` | 9,599 | 24,508 |
| `Finish` | 4,655 | 4,655 |
| handshake | 19,299 | 41,844 |

Version 3 sends about 22.5 KB more per connection (10,133 + 2 s against
32,676 + 2 s bytes for a signature of s bytes).

**The parts** (same run and build; mean of 30 operations, milliseconds):

| Primitive | Key generation | Encapsulation / signing | Decapsulation / verification |
| --- | --- | --- | --- |
| ML-KEM-768 | 0.089 | 0.114 | 0.110 |
| ML-KEM-1024 | 0.132 | 0.143 | 0.163 |
| HQC-256 (`clean`) | 13.03 | 26.62 | 40.59 |
| X25519 (one scalar multiplication) | | 0.104 | |
| Ed25519 | | 0.038 | 0.047 |
| ML-DSA-65 ‖ Falcon-1024 (hybrid identity signature, `clean`) | | 13.93 | 0.413 |

What the figures say. Version 2's cost is one hybrid signature per side
(about 14 ms for ML-DSA-65 and Falcon-1024 together; not split further
here). Version 3 adds HQC-256 on top: its key generation to the initiator's
first message, its encapsulation (about 27 ms) to the responder's work before
authentication, and its decapsulation (about 41 ms) to the initiator.
ML-KEM-1024 costs at most 0.06 ms more per operation than ML-KEM-768. In all:
about 4.4 times the CPU for the initiator and 2.8 times for the responder, on
an event that happens once per connection.

An earlier, separate measurement of HQC-256 alone (the same `clean` C code
compiled by itself with `cc -O3`, 200 iterations, process CPU time, under
heavier load): key generation 14.9 ms, encapsulation 30.6 ms, decapsulation
46.6 ms. The two agree within the effect of the load.

### 8.2 What an unauthenticated peer can make a node do

The limits that existed before and still apply to both versions:

| Limit | Value | Where |
| --- | --- | --- |
| pending inbound connections (not yet upgraded) | `max_peers` (default 50) | `swarm_connection_limits` |
| time to finish the transport upgrade | 10 s | libp2p swarm builder's connection timeout |
| handshake frame size | 32 KiB (version 2); 12,682 / 24,701 / 4,843 bytes (version 3) | checked before the body is read |
| established inbound connections, per peer | `max_peers + 1`, 2 | `swarm_connection_limits` |

There is no accept-rate or per-address limit before authentication, in either
version (finding, section 11).

Version 3 makes the responder's work per `Init` larger: one ML-KEM-1024
encapsulation, one HQC-256 encapsulation and three signatures, all before the
initiator has proved anything: 41 ms of CPU against 14 ms in version 2
(section 8.1), 2.9 times. The node's async runtime has four worker threads
and the handshake's computation runs on them. So version 3 adds a **gate**:
at most 2 inbound version 3 handshakes (1 on a machine with fewer than four
cores) are inside that section at any time, process-wide
(`inbound_work_slots`); the others wait in arrival order. The queue is
bounded by the pending-inbound limit and the wait by the upgrade timeout.
Whatever the number of connections, inbound version 3 handshakes use at most
two cores, and at least two runtime workers stay free for the rest of the
node. Everything that can refuse an `Init` cheaply runs before the gate
(section 4.3, items 1 to 9; 0.5 ms measured).

The bound in numbers, on the machine of section 8.1:

- An unauthenticated peer buys 41 ms of responder CPU with one `Init` of
  12,680 bytes. The `Init` needs no computation by the sender: nothing in it
  is checked against a secret before the responder has done its work, so the
  same bytes can be sent again on every connection. The exchange is not
  symmetric and this design does not make it so (no puzzle, no cookie).
- With the gate, the node completes at most about 48 such responder halves
  per second (2 / 0.041 s) however many are requested, on two cores.
- At most `max_peers` (50) connections wait. If all 50 are an attacker's, an
  honest peer that arrives behind them waits about one second (50 x 41 ms on
  two cores), inside the 10 s upgrade timeout. The pending-inbound limit
  itself can be held full by one address, in either version: that exposure
  existed before and is the finding below.
- The responder answers 12.7 KB with 24.5 KB, over TCP only: the source
  address has completed the TCP handshake, so this is not a reflection
  vector.

For comparison, version 2, which stays ungated: 14 ms per `Init` on up to all
four runtime workers, about 276 per second (4 / 0.0145 s) before the workers
are saturated. Version 3 costs more per connection and is bounded; version 2
costs less and is not.

Test: `inbound_pre_authentication_work_is_bounded` (12 simultaneous inbound
handshakes on 8 worker threads; the number inside the section never exceeds
the bound).

Not gated: version 2's inbound work (unchanged on purpose; one
ML-KEM-768 encapsulation and three signatures per `Init`, the same exposure as
before this change), and the initiator's work (a node chooses when it dials;
it decapsulates only for a responder whose signatures verified).

## 9. Rollout

1. **Ship.** A node built from this branch offers version 3 and version 2.
   Upgraded nodes run version 3 with each other and version 2 with the rest;
   nothing else changes, no flag is needed, no network splits. The pin store
   is shared: a peer pinned under version 2 is the same pinned peer under
   version 3 (the fingerprint is of its PQ identity key).
2. **Observe.** Each node logs the handshake versions it offers at start.
3. **Require.** When a network's nodes are all upgraded, operators raise the
   minimum per node (`--p2p-min-handshake-version 3`), and a later release
   changes the chain default. This is a release decision, not a consensus one;
   a node that requires version 3 simply does not connect to version 2 nodes.
4. **Back out.** `--p2p-max-handshake-version 2` returns a node to the exact
   behaviour before this change.

WebSocket: the node-to-node WebSocket transport uses the same upgrade and
carries version 3 (test `websocket_transport_carries_version_3`). The browser
wallet and the site worker do not speak this handshake at all (they use the
HTTPS RPC), so nothing changes for them.

A standardized HQC, or any change of a component, is a new handshake version
with new ids, added the same way; `check_versions` already handles lists with
more than two versions.

## 10. Choices made here that need outside review

Everything below is a standard primitive used as specified, except these
points, which this design fixes itself:

1. The transcript layout (item order, `u64` length prefixes, the `DOMAIN`,
   label and signature-context strings).
2. The input keying material order `ss_mlkem ‖ ss_x25519 ‖ ss_hqc` and the
   use of the 64-byte transcript hash as HKDF salt.
3. HQC-256 with explicit rejection on a single-use key (section 2.3).
4. The canonical-encoding rules: HQC's 3 unused bits, the libp2p Ed25519
   key's 36-byte protobuf form, strictly descending version lists, bincode
   re-encoding equality. (The ML-KEM modulus check is FIPS 203's.)
5. The version 2 nonce mark `GNBPQv3+` in bytes 24 to 31 (section 5.3).
6. The limits: at most 8 offered versions; 2 (or 1) concurrent inbound
   pre-authentication sections.

## 11. Not done / not proven

- **No formal security proof and no third-party audit** of the protocol or of
  this implementation. Section 6 is an argument from published results on
  combiners, not a proof of this construction.
- **HQC-256 is a pre-standard revision in unmaintained code.** FIPS 207 is not
  final; the linked revision is not wire compatible with the later
  specification. Only its first known-answer case is checked, and that
  against the digest PQClean pins, not against the submitters' own file (their
  archive could not be downloaded). The `clean` code was not reviewed line by
  line, not run under sanitizers or a fuzzer here, and no constant-time
  analysis was made (the submission claims constant time; not verified).
- **Memory safety of linked C code is outside the combiner argument.** A
  memory-corruption bug reachable through a peer-supplied HQC key (responder,
  before authentication) or ciphertext (initiator, after authentication)
  would not be contained by the other two key exchanges. The inputs have
  fixed sizes and are checked before the C code runs; that is a mitigation,
  not a proof.
- **The implicit-rejection flaw (CVE-2025-48946) is avoided, not fixed.** The
  explicit rejection is this design's deviation from the submission and is
  sound only for single-use keys.
- **The measurements of section 8.1 are one run on one loaded laptop**, with
  an optimized dev build, not the release profile; 30 handshakes per version.
  No measurement on the hardware the nodes run on, none on ARM, none of
  memory use, and none of a node under a real flood of `Init` messages: the
  bound of section 8.2 is arithmetic on those figures plus one test of the
  gate's concurrency.
- **The pre-authentication exchange is asymmetric and stays so**: an `Init`
  costs its sender nothing to repeat and the responder 41 ms. The gate bounds
  the total, it does not make the attacker pay.
- **No accept-rate or per-address limit before authentication** exists in
  either version, and version 2's inbound work stays ungated. The handshake's
  public-key work runs on the async runtime's worker threads in both
  versions; moving it to the blocking pool was not done.
- **The downgrade protection of mixed networks rests on version 2's
  signatures** (section 5.3). It ends only when a network requires version 3.
- **Not tested against a real old binary.** The "old node" of the tests is a
  frozen copy of the version 2 logic inside the test suite and a version 2
  only configuration of this build, not a binary of an earlier release.
- **Stratum V2 is out of scope.** The miner channel keeps Noise NX over
  secp256k1 under the owner's recorded exception (decision D7); nothing here
  touches it.
- **Browsers.** There is no browser peer: the wallet speaks HTTPS RPC. Nothing
  was added to let a browser speak version 3.
- **RFC 7748 test values** in the Python reference were confirmed by
  computation (both directions of the exchange agree and the public keys
  match the typed values), not re-read from the RFC text.
