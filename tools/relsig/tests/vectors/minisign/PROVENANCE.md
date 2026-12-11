# Minisign vectors

relsig verifies minisign signatures and never makes one, so every vector here
was made by another tool.

## `published.pub`, `published-legacy.minisig`, `published-prehashed.minisig`, `published.message`

The public key (key id `E7620F1842B4E81F`) and the two signatures of the
4-byte message `test` (no line end) that the minisign author, Frank Denis,
publishes in his verification crate: `minisign-verify` 0.3.0 (crates.io
checksum `871285dc19d8d0ebe0eef3d0e99a205f2a71363b122632cbbfa4a6c370a960ce`),
`src/lib.rs`, tests `verify` (legacy mode, algorithm `Ed`) and
`verify_prehashed` (prehashed mode, algorithm `ED`), and its README. The
trusted comments hold a tab character, as published.

| File | SHA-256 |
| --- | --- |
| `published.pub` | `d8ca6fc08b3ac208888164b3dee8aab0c1569ac29a74fd03dfd209ffd0ec1efe` |
| `published-legacy.minisig` | `f43d47e05497b52fbd661b5470e94da9c6cb13dd6bd9c178ed87504c6d8010e0` |
| `published-prehashed.minisig` | `b33357ddd83425411e901a3e17d1a7799ff0f202aff3fd52272c127b7cedc40d` |
| `published.message` | `9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08` |

These are the only legacy-mode signatures from a real tool in the tests:
`rsign` signs prehashed only, and the C `minisign` was not installed on the
machine this was written on (docs/RELEASE-SIGNING.md, "Not done / not
proven").

## `../release-v1/minisign.pub`, `../release-v1/manifest.minisig`

Made on 2026-12-10 with `rsign` (rsign2 0.6.7, `cargo install rsign2`) over
the fixed manifest `../release-v1/manifest`:

    rsign generate -W -p minisign.pub -s <scratch>/throwaway.key
    rsign sign -W -s <scratch>/throwaway.key -x manifest.minisig \
        -t "relsig-test v1.0.0-vector" -c "signature from a throwaway rsign key" manifest
    rsign verify -p minisign.pub -x manifest.minisig manifest

The key (key id `16D980CF3D8611D8`) was generated for this vector in a
scratch directory, with `HOME` pointed at that directory, and its secret half
was deleted right after signing. It signs nothing else and must never be
pinned anywhere.

## What the tests prove

`tests/minisign_vectors.rs`: relsig's verifier (`src/minisign.rs`:
`ed25519-dalek` `verify_strict`, BLAKE2b-512 from the `blake2` crate) accepts
all of the above; it accepts a live `rsign` signature when `rsign` is
installed; and on 24 random keys and 504 mutated signatures it gives the same
verdict as `minisign-verify` 0.3.0, which carries its own Ed25519 and BLAKE2b
code. Minisign 2's SLH-DSA-SHA2-128s signatures (algorithm `SL`, supported by
`minisign-verify` from 0.3.2) are refused by relsig with a message of their
own: the post-quantum half of a release is relsig's SLH-DSA-SHAKE-256s.
