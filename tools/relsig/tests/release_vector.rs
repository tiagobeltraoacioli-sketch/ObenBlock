//! The fixed vector of a complete signed release: `vectors/release-v1/`.
//!
//! ```text
//! artifacts/                 four files (one empty, one binary, one nested)
//! manifest                   their canonical manifest (written by the Python reference)
//! minisign.pub               a throwaway minisign key made with rsign
//! manifest.minisig           rsign's prehashed signature of the manifest
//! keyset                     2 of 3: vector-a, vector-b, vector-c
//! vector-a.slhsig            deterministic SLH-DSA-SHAKE-256s signatures
//! vector-b.slhsig            (opt_rand = PK.seed) of the manifest
//! ```
//!
//! The three SLH-DSA keys come from public seeds (`[t; 32]`, `[t ^ 0x55; 32]`,
//! `[t ^ 0xaa; 32]` for t = 1, 2, 3): they are test keys, known to everyone,
//! and must never be pinned anywhere. See vectors/release-v1/PROVENANCE.md.
//!
//! What is checked:
//! * the committed files are accepted by `relsig verify`, with the exact
//!   success line;
//! * the key set and both signature files are reproduced byte for byte from
//!   the seeds by this crate, and the signatures also by RustCrypto's
//!   independent `slh-dsa` crate;
//! * each committed file has the digest written below.
//!
//! `regenerate_the_vector` (ignored; run it with `RELSIG_WRITE_VECTORS=1`)
//! rewrites the key set and the signature files after a deliberate change.

mod common;

use common::{assert_ok, assert_refused, put, relsig, s, Signer256};
use relsig::keyset::Keyset;
use relsig::sigfile::SignatureFile;
use relsig::{hexs, minisign, slh};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const PROJECT: &str = "relsig-test";
const ARTIFACTS: [&str; 4] = ["SHA256SUMS", "bin/demo-node", "share/empty", "share/notes.txt"];

/// SHA-256 of every committed file of the vector.
const DIGESTS: [(&str, &str); 10] = [
    ("artifacts/SHA256SUMS", "804b0919f74dca35318ba781d942a00c8eea693ac9525cda01df3fab9b02abb1"),
    ("artifacts/bin/demo-node", "05984599f1ce97ef9e0173f7f26552a483c37a144fc59f466c4c0dc3a8313aea"),
    ("artifacts/share/empty", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("artifacts/share/notes.txt", "1afaa3ddb29c23f1f9030f55381fb3ae0513da24bdb37521cc8524075e9e0070"),
    ("manifest", "1445bc3b3cd361615dca858df60fc85515a635defd146d4dece693e9e989bfcd"),
    ("manifest.minisig", "673237e55233acea2f1a557bc6e30d13d78ee4b4ba92ceb7b807642d4a223684"),
    ("minisign.pub", "bf8071ccd6a29a486e11f31ff50fc4cd35afb280557d6437fe190185c2482490"),
    ("keyset", "990c2c23cb019637cc8759e2c271083a61a6479f664d3979a52ecbd45dec3519"),
    ("vector-a.slhsig", "20880d3e5668986e104f5692cee76b19b4dd8aabd140c1adb30c19c0c1914c3d"),
    ("vector-b.slhsig", "a29ebee383dd7b61c7cc6a18bffa0d9f739735b580d3224473d43d2ed5902fd3"),
];

/// The success line `relsig verify` prints for the vector.
const ACCEPTED: &str = "relsig: OK project=relsig-test release=v1.0.0-vector commit=0123456789abcdef0123456789abcdef01234567 created=2026-12-10T00:00:00Z artifacts=4 \
                        minisign=ok(prehashed) slh-dsa-shake-256s=2/3[vector-b,vector-a] threshold=2 keyset=370e7e831ad009df5050b71d4b8d969c2057d3fa97129f749f3d9547e823bd0c";

fn vector() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/release-v1")
}

fn read(name: &str) -> Vec<u8> {
    fs::read(vector().join(name)).unwrap_or_else(|e| panic!("vector file {name}: {e}"))
}

fn signers() -> [Signer256; 3] {
    [Signer256::fixed("vector-a", 1), Signer256::fixed("vector-b", 2), Signer256::fixed("vector-c", 3)]
}

fn expected_keyset() -> Vec<u8> {
    let minisign = minisign::PublicKey::from_pub_file(&read("minisign.pub")).unwrap();
    let keys = signers().iter().map(|x| x.pinned()).collect();
    Keyset::build(PROJECT, minisign, 2, keys).unwrap().to_bytes()
}

/// The artifacts copied into a fresh directory (so a stray file next to the
/// committed ones cannot change the result).
fn artifacts_dir(tmp: &Path) -> PathBuf {
    let dir = tmp.join("artifacts");
    for name in ARTIFACTS {
        put(&dir, name, &read(&format!("artifacts/{name}")));
    }
    dir
}

#[test]
fn every_committed_file_has_its_recorded_digest() {
    for (name, digest) in DIGESTS {
        assert_eq!(hexs::encode(&Sha256::digest(read(name))), digest, "vector file {name}");
    }
}

#[test]
fn the_committed_vector_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = artifacts_dir(tmp.path());
    let v = vector();
    let (keyset, manifest, minisig, sig_a, sig_b) = (v.join("keyset"), v.join("manifest"), v.join("manifest.minisig"), v.join("vector-a.slhsig"), v.join("vector-b.slhsig"));
    let args = ["verify", "--keyset", s(&keyset), "--dir", s(&dir), "--manifest", s(&manifest), "--minisig", s(&minisig), "--sig", s(&sig_a), "--sig", s(&sig_b), "--release", "v1.0.0-vector"];
    assert_eq!(assert_ok(&relsig(&args)).trim_end(), ACCEPTED);
    // One signature of the two required; and a changed artifact.
    assert_refused(&relsig(&args[..11]), 16, "slh-dsa", "1 valid SLH-DSA signature(s) from pinned keys, 2 of 3 are required");
    fs::write(dir.join("share/empty"), b"\n").unwrap();
    assert_refused(&relsig(&args), 13, "artifacts", "artifact 'share/empty' is 1 bytes, the manifest says 0");
}

#[test]
fn the_key_set_and_the_signatures_are_reproduced_from_the_seeds() {
    assert!(read("keyset") == expected_keyset(), "the committed key set is not the one of the three seed keys");
    let manifest = read("manifest");
    let context = slh::context(PROJECT).unwrap();
    assert_eq!(context, b"relsig/v1/relsig-test");
    for (signer, file) in signers().iter().zip(["vector-a.slhsig", "vector-b.slhsig"]) {
        let committed = read(file);
        assert!(signer.sign_deterministic(&manifest, PROJECT) == committed, "{file} is not the deterministic signature of the manifest by {}", signer.label);
        let parsed = SignatureFile::parse(&committed).unwrap();
        assert_eq!(parsed.public_key, signer.public);
        assert!(slh::verify(&signer.public, &manifest, &parsed.signature, &context));
        // The independent implementation: the same key from the same seeds,
        // the same signature bytes, and it verifies the committed signature.
        let other = slh_dsa::SigningKey::<slh_dsa::Shake256s>::try_from(&signer.secret[..]).expect("RustCrypto refuses the key");
        assert_eq!(other.as_ref().to_bytes().as_slice(), &signer.public[..]);
        let pk_seed = &signer.public[..slh::N];
        let theirs = other.try_sign_with_context(&manifest, &context, Some(pk_seed)).unwrap().to_bytes().to_vec();
        assert!(theirs == parsed.signature, "{file}: RustCrypto signs differently");
        let signature = slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(&parsed.signature[..]).unwrap();
        assert!(other.as_ref().try_verify_with_context(&manifest, &context, &signature).is_ok());
        assert!(other.as_ref().try_verify_with_context(&manifest, b"relsig/v1/obenblock", &signature).is_err());
    }
}

/// Rewrites `keyset`, `vector-a.slhsig` and `vector-b.slhsig` and prints the
/// values to put in this file. Not part of a normal run.
#[test]
#[ignore = "writes into tests/vectors/release-v1; run with RELSIG_WRITE_VECTORS=1"]
fn regenerate_the_vector() {
    assert_eq!(std::env::var("RELSIG_WRITE_VECTORS").as_deref(), Ok("1"), "set RELSIG_WRITE_VECTORS=1 to rewrite the vector");
    let v = vector();
    let manifest = read("manifest");
    fs::write(v.join("keyset"), expected_keyset()).unwrap();
    for (signer, file) in signers().iter().zip(["vector-a.slhsig", "vector-b.slhsig"]) {
        fs::write(v.join(file), signer.sign_deterministic(&manifest, PROJECT)).unwrap();
    }
    for name in ["keyset", "vector-a.slhsig", "vector-b.slhsig"] {
        println!("(\"{name}\", \"{}\"),", hexs::encode(&Sha256::digest(read(name))));
    }
    for signer in signers() {
        println!("{}: public key {} fingerprint {}", signer.label, hexs::encode(&signer.public), hexs::encode(&slh::fingerprint(&signer.public)));
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = artifacts_dir(tmp.path());
    let out = relsig(&["verify", "--keyset", s(&v.join("keyset")), "--dir", s(&dir), "--manifest", s(&v.join("manifest")), "--minisig", s(&v.join("manifest.minisig")),
                       "--sig", s(&v.join("vector-a.slhsig")), "--sig", s(&v.join("vector-b.slhsig")), "--release", "v1.0.0-vector"]);
    println!("ACCEPTED: {}", assert_ok(&out).trim_end());
}
