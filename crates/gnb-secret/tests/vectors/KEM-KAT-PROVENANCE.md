# Known answers for the P2P handshake's key-encapsulation mechanisms

Fixtures of `crates/gnb-secret/tests/kem_kat.rs`: ML-KEM-768 (handshake
version 2), ML-KEM-1024 and HQC-256 (handshake version 3). Every expected
value comes from outside this repository; none was produced by the code under
test and then frozen.

## 1. NIST ACVP sample vectors for ML-KEM (FIPS 203)

Source: NIST's [ACVP-Server repository](https://github.com/usnistgov/ACVP-Server),
pinned commit `975de31eb83d87039ec88934fdc47d8c312b892d` (the commit the
ML-DSA and SLH-DSA fixtures of `crates/gnb-crypto/tests/vectors/` use).
Original files, downloaded without transformation:

| File | Bytes | SHA-256 |
|---|---|---|
| `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` | 558,841 | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` |
| `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | 1,465,634 | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` |

`extract-acvp-mlkem.py <dir> <output.json>` checks both digests before it reads
anything and writes `acvp-mlkem-fips203.json` (395,590 bytes, SHA-256
`183a3bea1f70864c178bd3946ce4f99994366dc16a8a58c001ea4d53b271b976`; the test
pins that digest). What the extraction does, and nothing else:

- keeps the `ML-KEM-768` and `ML-KEM-1024` groups (ML-KEM-512 is not used);
- lower-cases hex;
- replaces values that are only compared, never fed back in, by their SHA-256:
  key generation's expected `ek` and `dk`, encapsulation's expected ciphertext
  `c` (this keeps the fixture small; the comparison is still byte-exact);
- drops fields the tests do not read (`deferred`, encapsulation's `dk`,
  decapsulation's `ek`) and the decapsulation-key-check groups (the node never
  imports a decapsulation key);
- fails unless each parameter set has exactly 25 key-generation, 25
  encapsulation, 10 decapsulation and 10 encapsulation-key-check cases.

| Test | What it shows | Entry point |
|---|---|---|
| `mlkem_key_generation_matches_nist_acvp` | `ML-KEM.KeyGen_internal(d, z)`: both keys of 25 seeds per parameter set, byte for byte | PQClean `..._crypto_kem_keypair_derand` |
| `mlkem_encapsulation_matches_nist_acvp` | `ML-KEM.Encaps_internal(ek, m)`: ciphertext and shared secret of 25 cases per parameter set | PQClean `..._crypto_kem_enc_derand` |
| `mlkem_decapsulation_matches_nist_acvp` | `ML-KEM.Decaps`: 5 valid and 5 modified ciphertexts per parameter set (implicit rejection) | production `pq::mlkem768_decapsulate`, `pq::mlkem1024_decapsulate` |
| `mlkem_encapsulation_key_check_matches_nist_acvp` | FIPS 203 section 7.2 modulus check: NIST's verdict on 10 keys per parameter set | production `pq::mlkem_encapsulation_key_is_canonical`, `pq::mlkem1024_encapsulate` |

Boundary. Key generation and encapsulation are checked through PQClean's
derandomized entry points, which live in the same object file as the functions
production calls (the randomized functions draw 64 or 32 bytes and call them);
the tests declare those two symbols themselves because `pqcrypto-mlkem` does
not. The check covers the `clean` C code compiled for the host architecture,
not every architecture. It is not ACVP certification or FIPS validation.

## 2. PQClean's known-answer case for ML-KEM

`mlkem768-kat-count0.rsp` (9,546 bytes) and `mlkem1024-kat-count0.rsp`
(12,810 bytes) are the first case (`count = 0`) of the NIST known-answer
format, produced by PQClean's own harness (`test/crypto_kem/nistkat.c` with
`test/common/nistkatrng.c`, NIST's AES-256 CTR DRBG) built against the `clean`
C sources of the `pqcrypto-mlkem` 0.1.1 archive (crates.io checksum
`eb14d207f3749e8a59a026c22ceaa72d70fff931cfbf4c8d9b08f3fc56dc6e60`). Their
SHA-256 digests equal the `nistkat-sha256` value of PQClean's
`crypto_kem/ml-kem-768/META.yml` and `crypto_kem/ml-kem-1024/META.yml` in the
same archive:

| Fixture | SHA-256 = `nistkat-sha256` |
|---|---|
| `mlkem768-kat-count0.rsp` | `5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3` |
| `mlkem1024-kat-count0.rsp` | `f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6` |

`mlkem_known_answer_case_pinned_by_pqclean` pins both digests and decapsulates
the case through the production functions. `scripts/pq-kem-kat.sh` rebuilds
both files from the sources cargo compiles and compares them with the fixtures
and with `META.yml`.

## 3. HQC-256, round-4 submission of 2023-04-30

**Not the future FIPS 207.** NIST selected HQC in March 2025; the standard is
not published, and the specification has changed since this revision. The
code is PQClean's `crypto_kem/hqc-256/clean` as shipped in `pqcrypto-hqc`
0.2.2 (crates.io checksum
`41b53d94e26b7e7e625a4bd379b7237987b986e7791e07bee4081d9478c20a0f`); its
`META.yml` names the upstream as `hqc-submission_2023-04-30` (via
`SWilson4/package-pqclean` at `9b509aa7`) and the release includes PQClean's
decapsulation fix of 2024-12-10 (CVE-2024-54137).

`hqc256-r4-20230430-kat-count0.rsp` (58,232 bytes, SHA-256
`e89c520e1ac615ecf6923f211569177c536a89bf94bebf85bb263528282092c4`) is the
first known-answer case, produced by PQClean's harness for HQC
(`test/crypto_kem/hqckat.c` with the submission's SHAKE-256 generator
`test/common/hqckatrng.c`) built against the C sources of that archive. The
digest equals `nistkat-sha256` in `crypto_kem/hqc-256/META.yml` of the same
archive, and is the constant `gnb_secret::pq::HQC256_KAT_COUNT0_SHA256`.

`hqc256_known_answer_case_of_the_2023_04_30_submission`:

- pins the fixture's digest;
- decapsulates the case through production `pq::hqc256_decapsulate` and
  compares the 64-byte shared secret (decoding, re-encryption and both hash
  functions of the linked code against the reference answer; any mismatch is
  an explicit error);
- recomputes, with a second SHAKE-256 implementation (RustCrypto `sha3`, not
  PQClean's `fips202.c`), the parts of the answer that are copies of the
  harness's randomness: the case seed, the secret seed (40 bytes), sigma (32),
  the public seed (40) and the salt (16).

Boundary, stated plainly:

- Key generation and encapsulation are **not** replayed by `cargo test`: the
  harness's generator cannot be put under the randomness source of the Rust
  build. `scripts/pq-kem-kat.sh` replays all three operations from the C
  sources and compares the output with the fixture and with `META.yml`.
- The independent source of the expected value is the digest PQClean pins.
  The fixture was **not** compared with the known-answer file of the HQC
  team's own submission package: the package archive could not be downloaded
  when this was written (the link on the HQC site returned 404). PQClean's
  continuous integration compares its builds with that digest; that is the
  evidence relied on, and it is one step removed from the submitters' file.
- One known-answer case, one architecture (the host's), `clean` code only.
- CVE-2025-48946 (the implicit-rejection value of this revision does not
  depend on the ciphertext's salt) is present in the C code.
  `pq::hqc256_decapsulate` never returns that value: a rejected ciphertext is
  an error and the output is zeroed
  (`hqc256_decapsulation_rejects_explicitly_and_never_returns_the_rejection_value`
  in `src/pq.rs`, which also demonstrates the flaw through the wrapper). That
  is sound only for a key used for one decapsulation, which is how the
  handshake uses it (`docs/DESIGN-p2p-handshake-v-next.md`).

## Regenerating

```sh
# ACVP extract (needs the two original files, saved as
# ML-KEM-keyGen-internalProjection.json and ML-KEM-encapDecap-internalProjection.json)
python3 crates/gnb-secret/tests/vectors/extract-acvp-mlkem.py <dir> crates/gnb-secret/tests/vectors/acvp-mlkem-fips203.json

# The three known-answer cases, from the crate sources cargo verified
sh scripts/pq-kem-kat.sh
```
