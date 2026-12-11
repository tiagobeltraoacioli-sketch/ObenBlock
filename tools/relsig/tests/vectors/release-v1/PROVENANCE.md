# Release vector v1

A complete signed release, fixed byte for byte: four artifacts, their
canonical manifest, a minisign signature, a 2-of-3 key set and two SLH-DSA
signatures. `tests/release_vector.rs` checks that `relsig verify` accepts it
with one exact line, that the key set and both SLH-DSA signatures are
reproduced from the seeds below by this crate and by RustCrypto's `slh-dsa`,
and that every file has the digest listed here.

**Every key of this vector is public** (the SLH-DSA keys come from the seeds
written below; the minisign secret key was deleted, but treat it as public
too). They are test keys. Never pin this key set or any of its keys anywhere.

## Files

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `artifacts/SHA256SUMS` | 240 | `804b0919f74dca35318ba781d942a00c8eea693ac9525cda01df3fab9b02abb1` |
| `artifacts/bin/demo-node` | 4,096 | `05984599f1ce97ef9e0173f7f26552a483c37a144fc59f466c4c0dc3a8313aea` |
| `artifacts/share/empty` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `artifacts/share/notes.txt` | 82 | `1afaa3ddb29c23f1f9030f55381fb3ae0513da24bdb37521cc8524075e9e0070` |
| `manifest` | 1,262 | `1445bc3b3cd361615dca858df60fc85515a635defd146d4dece693e9e989bfcd` |
| `minisign.pub` | 114 | `bf8071ccd6a29a486e11f31ff50fc4cd35afb280557d6437fe190185c2482490` |
| `manifest.minisig` | 289 | `673237e55233acea2f1a557bc6e30d13d78ee4b4ba92ceb7b807642d4a223684` |
| `keyset` | 589 | `990c2c23cb019637cc8759e2c271083a61a6479f664d3979a52ecbd45dec3519` |
| `vector-a.slhsig` | 29,866 | `20880d3e5668986e104f5692cee76b19b4dd8aabd140c1adb30c19c0c1914c3d` |
| `vector-b.slhsig` | 29,866 | `a29ebee383dd7b61c7cc6a18bffa0d9f739735b580d3224473d43d2ed5902fd3` |

The key-set id (SHA3-256 of `keyset`, the value `relsig` prints) is
`370e7e831ad009df5050b71d4b8d969c2057d3fa97129f749f3d9547e823bd0c`.

## Artifacts

Written on 2026-12-10 by this Python 3 recipe (`root` is `artifacts/`):

    bin/demo-node    hashlib.shake_256(b"relsig release vector v1: bin/demo-node").digest(4096)
    share/empty      no bytes
    share/notes.txt  b"This directory is a fixed test vector of relsig.\nIt is not a release of anything.\n"
    SHA256SUMS       "<sha256 hex>  <name>\n" for bin/demo-node, share/empty, share/notes.txt, in that order

`bin/demo-node` is 4,096 pseudo-random bytes, not a program.

## Manifest

Written by the independent Python reference, not by the Rust tool:

    python3 tools/relsig/reference/relsig_manifest.py build --dir artifacts \
        --project relsig-test --release v1.0.0-vector \
        --commit 0123456789abcdef0123456789abcdef01234567 \
        --created 2026-12-10T00:00:00Z > manifest

`tests/manifest_vectors.rs` checks that the Rust tool writes the same bytes
from the same directory. The commit is a placeholder, not a commit of any
repository.

## minisign key and signature

Made on 2026-12-10 with `rsign` (rsign2 0.6.7); the commands and the key id
(`16D980CF3D8611D8`) are in `../minisign/PROVENANCE.md`. The secret key was
generated in a scratch directory and deleted right after signing. The
signature is in prehashed mode (algorithm `ED`).

## SLH-DSA keys, key set and signatures

Three SLH-DSA-SHAKE-256s keys from fixed seeds, by FIPS 205 Algorithm 18
(`slh_keygen_internal(SK.seed, SK.prf, PK.seed)`), for `t` = 1, 2, 3:

    SK.seed = 32 bytes of value t
    SK.prf  = 32 bytes of value t XOR 0x55
    PK.seed = 32 bytes of value t XOR 0xaa

| Label | t | Public key (`PK.seed ‖ PK.root`) | Fingerprint (SHA3-256 of the public key) |
| --- | --- | --- | --- |
| `vector-a` | 1 | `abababababababababababababababababababababababababababababababab2deb4e175ce07f6597ca1abfa37f19e6748b9a3cbbb75d91369372cfc0b17149` | `65aa5255f43883f7ca62efc1b0506fab88b436e970fe13189123143085f08b96` |
| `vector-b` | 2 | `a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8218ac6bc26869959a0301079295864f552bd59c9b85ee69c5194bfdb1ec541ac` | `ae1e29a4d4ba2538e80d1d4d56ba2cbb7a326d2d58db84fb172a587d397d92af` |
| `vector-c` | 3 | `a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9c6168c1401bf7887582fcdf3ef0f25ffc20bf957d662533dd87784a22f5c6e79` | `24e443c7526ab52a72183fd61962ca4d37433fd4eaf253e67e28670328b8e4d1` |

`keyset` pins project `relsig-test`, the minisign key above, threshold 2 and
these three keys (in ascending order of the key bytes: `vector-b`,
`vector-c`, `vector-a`).

`vector-a.slhsig` and `vector-b.slhsig` are the **deterministic** signatures
of `manifest` (FIPS 205 Algorithm 22 with `opt_rand = PK.seed`) under the
context `relsig/v1/relsig-test`, so that they can be reproduced. The tool
itself always signs hedged (fresh `opt_rand`); only the tests sign
deterministically. `vector-c` signs nothing: the vector is 2 of 3.

The three files were written by

    RELSIG_WRITE_VECTORS=1 cargo test --manifest-path tools/relsig/Cargo.toml \
        --test release_vector -- --ignored regenerate_the_vector --nocapture

(2026-12-11 01:01 UTC, `fips205` 0.4.1), which prints the digests and the
accepted line recorded in `tests/release_vector.rs`.

## The accepted line

    relsig: OK project=relsig-test release=v1.0.0-vector commit=0123456789abcdef0123456789abcdef01234567 created=2026-12-10T00:00:00Z artifacts=4 minisign=ok(prehashed) slh-dsa-shake-256s=2/3[vector-b,vector-a] threshold=2 keyset=370e7e831ad009df5050b71d4b8d969c2057d3fa97129f749f3d9547e823bd0c
