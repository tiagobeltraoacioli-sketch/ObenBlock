# Official NIST ACVP SLH-DSA-SHAKE-256s / -256f vectors (FIPS 205), for the WOTS+ and XMSS code of the witness key version 2

ObenBlock does not use SLH-DSA-SHAKE-256. These vectors are here because the
two parameter sets use, on every layer of their hypertree, the WOTS+ and XMSS
of FIPS 205 §5 and §6 with exactly the parameters of `core::hashsig`
(SHAKE256, `n = 32`, `lg_w = 4`, `len = 67`), with trees of height 8 (-256s)
and 4 (-256f). They are the official known answers for that code
(`docs/DESIGN-powit-kes-hash.md` §11).

Source: NIST's [ACVP-Server repository](https://github.com/usnistgov/ACVP-Server),
pinned commit `975de31eb83d87039ec88934fdc47d8c312b892d` (the commit the
ML-DSA and SLH-DSA-SHAKE-128s fixtures use). Original files, downloaded
without transformation; they are the three files `ACVP-SLHDSA-PROVENANCE.md`
names, with the same digests:

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` | 75,294 | `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920` |
| `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json` | 38,178,342 | `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba` |
| `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | 30,731,848 | `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792` |

URL form: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/<path>`.

`extract-acvp-slhdsa-shake256.py <dir> acvp-slhdsa-shake256.json` checks the
three digests and keeps:

| Mode | Groups (tgId) | Cases |
| --- | --- | --- |
| keyGen | 10 (SLH-DSA-SHAKE-256s), 12 (SLH-DSA-SHAKE-256f) | 20, every case of both groups |
| sigVer | 36 (SLH-DSA-SHAKE-256s, internal interface) | 14, every case of the group (2 valid; 2 each of: modified message, modified R, modified SIG_FORS, modified SIG_HT, signature too small, signature too large) |
| sigGen | 18 (SLH-DSA-SHAKE-256f, internal interface, deterministic), 36 (SLH-DSA-SHAKE-256s, internal interface, deterministic) | 5: the first three of group 18, the first two of group 36 |

The internal interface is used because it has no context or pre-hash
wrapper: the message goes straight into `H_msg`. sigGen keeps a few cases
only because one SLH-DSA-SHAKE-256 signature is 29,792 or 49,856 bytes; the
five kept hold 3 × 17 + 2 × 8 = 67 XMSS signatures.

Hex is lower-cased. sigVer drops the secret keys NIST includes; every set
drops the unused `deferred`, `hashAlg` and `additionalRandomness` fields;
`reason` is kept for sigVer as a label. Expected signatures are kept in
full (the tests compare the XMSS signatures inside them byte for byte). No
expected value is computed by ObenBlock code. Extracted fixture:
`acvp-slhdsa-shake256.json`, 1,432,533 bytes, SHA-256
`3c4b48250ec69ba31f43dc1a16c64a40c02991bda07c4a3cc3d6ed44b7019b5b` (pinned by
`tests/acvp_slhdsa_shake256_xmss.rs` and `reference/obb_kes_hash_test.py`).

## What the tests prove

`tests/acvp_slhdsa_shake256_xmss.rs`, with `core::hashsig` as every WOTS+
and XMSS step:

- **keyGen, 20 cases**: `xmss_node(SK.seed, 0, h', PK.seed, ADRS)` at layer
  `d - 1` (FIPS 205 Algorithm 18 line 3) equals the official `PK.root`. This
  runs `wots_pk_gen` for every leaf (256 or 16 per case), the PRF, `F`, `T_l`,
  `H` and the address scheme.
- **sigVer, 14 cases**: SLH-DSA verification (Algorithm 20) with
  `xmss_pk_from_sig` (Algorithm 11, with `wots_pk_from_sig` under it) as
  each of the 8 hypertree layers gives every official verdict. The parts of
  SLH-DSA that are not XMSS (`H_msg`, `fors_pkFromSig`, the hypertree walk)
  are test scaffolding in `tests/hashsig_common/mod.rs`, written from the
  standard; the two valid cases and the `SIGFORS`/`R`/`message` cases show
  the scaffolding is right, the `SIGHT` cases exercise `hashsig` on modified
  XMSS signatures.
- **sigGen, 5 cases**: from the official secret key, `xmss_sign` (Algorithm
  10, with `wots_sign` under it) reproduces each of the 67 XMSS signatures
  inside the official signatures byte for byte, at 17 different layer
  addresses, with 64-bit tree addresses, at both tree heights.

`reference/obb_kes_hash_test.py` runs the same cases through the independent
Python reference (`reference/obb_kes_hash.py`).

## What they do not prove

- Nothing about a tree of height above 8: the witness key uses one tree of
  height `d + 4` (16 at the default depth). The algorithms take the height
  as a parameter; the agreement of the Rust code and the Python reference at
  heights up to 7 on the key layout itself is `tests/kes_hash_vectors.rs`.
- Nothing about ObenBlock's own choices around the primitive (per-epoch
  `SK.seed`, the key commitment, the duty to leaf mapping, the Falcon half):
  those are listed in DESIGN-powit-kes-hash.md §12 and pinned against the
  reference, not against NIST.
- This is not ACVP certification or FIPS validation of anything.
