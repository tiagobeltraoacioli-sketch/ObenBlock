# Official NIST ACVP SLH-DSA-SHAKE-256s vectors (FIPS 205)

Source: NIST's [ACVP-Server repository](https://github.com/usnistgov/ACVP-Server),
pinned commit `975de31eb83d87039ec88934fdc47d8c312b892d`. Original files,
downloaded on 2026-12-10 without transformation:

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` | 75,294 | `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920` |
| `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json` | 38,178,342 | `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba` |
| `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | 30,731,848 | `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792` |

(`internalProjection.json` is NIST's join of `prompt.json` and
`expectedResults.json` for each vector set.) URL form:
`https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/<path>`.

These are the same three files, at the same commit and with the same
digests, as the SLH-DSA-SHAKE-128s fixture of the ObenBlock consensus crate
(`crates/gnb-crypto/tests/vectors/ACVP-SLHDSA-PROVENANCE.md` in the
repository this tool was written in); only the parameter set extracted
differs.

`extract-acvp-slhdsa-256s.py <dir> acvp-slhdsa-shake256s.json` (the three
files saved in `<dir>` as `SLH-DSA-<mode>-internalProjection.json`) checks the
three digests and keeps the SLH-DSA-SHAKE-256s groups with the pure external
or the internal signature interface (relsig never pre-hashes, so the
`preHash` groups, sigGen 30 and 66 and sigVer 30, are left out):

| Mode | Groups (tgId) | Cases |
| --- | --- | --- |
| keyGen | 10 | 10 (tcId 91–100) |
| sigGen | 29 (pure, deterministic; tcId 252–258), 65 (pure, hedged; 564–570), 36 (internal, deterministic; 306–312), 72 (internal, hedged; 618–624) | 28 |
| sigVer | 29 (pure; tcId 393–406), 36 (internal; 491–504) | 28 (4 valid; 8 with a 29,791- or 29,793-byte signature) |

Hex is lower-cased. sigGen's expected signatures are replaced by their SHA-256
(`signatureSha256`, plus `signatureLen`); the test hashes the signature it
produces. sigVer drops the secret keys NIST includes; every set drops the
unused `deferred` and `hashAlg` fields (sigVer keeps NIST's `reason`, shown
when a verdict differs). No expected value is computed by relsig code, and
running the script twice gives the same bytes. Extracted fixture:
`acvp-slhdsa-shake256s.json`, 2,186,432 bytes, SHA-256
`abb26126067c3a2ef737880cc63761c5e99159675e96e3e6c7c67ce31c47a62a`
(pinned by `tests/acvp_slhdsa_256s.rs`).

## What the test proves

`tests/acvp_slhdsa_256s.rs` checks, through the production module
`relsig::slh` and its pinned `fips205 =0.4.1` backend:

- key generation from the three seeds (FIPS 205 Algorithm 18) reproduces all
  10 official key pairs;
- pure signing (Algorithm 22) with the official context (0 to 255 bytes) and
  `opt_rand` (`PK.seed` for the deterministic variant, `additionalRandomness`
  for the hedged one) reproduces all 14 official signatures, each of which
  verifies under its own context and under no other;
- the internal signing function of the backend (Algorithm 19) reproduces the
  14 internal-interface signatures;
- pure verification (Algorithm 24) gives all 14 official verdicts (2 valid,
  12 invalid including the wrong lengths), and the backend's internal
  verification (Algorithm 20) the 14 internal ones.

This is conformance evidence for the one parameter set and the one interface
relsig uses (pure signing with a context), on the build that runs the test
(x86_64 macOS when this was written). It is not ACVP certification or FIPS
validation, and it does not qualify other parameter sets or the pre-hash
interface. Determinism across platforms rests on SLH-DSA being integer-only
hashing (no floating point) and is cross-checked by an independent second
implementation (`tests/slhdsa_differential.rs`, RustCrypto `slh-dsa`).
