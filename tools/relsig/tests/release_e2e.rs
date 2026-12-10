//! End to end through the `relsig` binary: an accepted release, and one test
//! per refusal, each with its exit status and its one-line reason.
//!
//! Every key here is a throwaway: the SLH-DSA keys come from fixed seeds or
//! from the operating system inside the test, the minisign key is the test
//! signer of `tests/common`, and every file lives in the test's own temporary
//! directory.
//!
//! The standard case is a 2-of-3 key set (alice, bob, carol) for the project
//! `obenblock`, a release directory of three files, its canonical manifest, a
//! prehashed minisign signature and one SLH-DSA signature file per signer.
//! mallory has a valid key that is not pinned.

mod common;

use common::{assert_ok, assert_refused, put, relsig, s, MinisignKey, Signer256};
use relsig::keyset::Keyset;
use relsig::manifest::Manifest;
use relsig::sigfile::{self, SignatureFile};
use relsig::{hexs, keyfile, slh};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const PROJECT: &str = "obenblock";
const RELEASE: &str = "362c8a11010c-gd756dda0-c920dd912";

/// Keys and signatures made once for the whole test binary (an SLH-DSA
/// signature takes seconds).
struct Fixture {
    minisign: MinisignKey,
    alice: Signer256,
    bob: Signer256,
    carol: Signer256,
    mallory: Signer256,
    manifest: Vec<u8>,
    minisig: String,
    sig_alice: Vec<u8>,
    sig_bob: Vec<u8>,
    sig_carol: Vec<u8>,
    sig_mallory: Vec<u8>,
    keyset: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = common::manifest_of(&common::make_release_dir(tmp.path()), PROJECT, RELEASE).to_bytes();
        let minisign = MinisignKey::random();
        let (alice, bob, carol, mallory) = (Signer256::fixed("alice", 0xa1), Signer256::fixed("bob", 0xb0), Signer256::random("carol"), Signer256::random("mallory"));
        Fixture {
            minisig: minisign.sign(&manifest, true, &format!("{PROJECT} {RELEASE}")),
            sig_alice: alice.sign(&manifest, PROJECT),
            sig_bob: bob.sign(&manifest, PROJECT),
            sig_carol: carol.sign(&manifest, PROJECT),
            sig_mallory: mallory.sign(&manifest, PROJECT),
            keyset: common::keyset_bytes(PROJECT, &minisign, 2, &[&alice, &bob, &carol]),
            minisign,
            alice,
            bob,
            carol,
            mallory,
            manifest,
        }
    })
}

/// One test's own copy of the standard case, on disk.
struct Case {
    tmp: tempfile::TempDir,
    dir: PathBuf,
    keyset: PathBuf,
    manifest: PathBuf,
    minisig: PathBuf,
    alice: PathBuf,
    bob: PathBuf,
    carol: PathBuf,
    mallory: PathBuf,
}

impl Case {
    fn new() -> Self {
        let f = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let dir = common::make_release_dir(&root);
        Case {
            dir,
            keyset: put(&root, "pinned/release.keyset", &f.keyset),
            manifest: put(&root, "sigs/manifest", &f.manifest),
            minisig: put(&root, "sigs/manifest.minisig", f.minisig.as_bytes()),
            alice: put(&root, "sigs/alice.slhsig", &f.sig_alice),
            bob: put(&root, "sigs/bob.slhsig", &f.sig_bob),
            carol: put(&root, "sigs/carol.slhsig", &f.sig_carol),
            mallory: put(&root, "sigs/mallory.slhsig", &f.sig_mallory),
            tmp,
        }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// `relsig verify` with explicit files; `minisig` and `release` optional.
    fn verify_with(&self, keyset: &Path, manifest: &Path, minisig: Option<&Path>, sigs: &[&Path], release: Option<&str>) -> Output {
        let mut args = vec!["verify", "--keyset", s(keyset), "--dir", s(&self.dir), "--manifest", s(manifest)];
        if let Some(minisig) = minisig {
            args.extend(["--minisig", s(minisig)]);
        }
        for sig in sigs {
            args.extend(["--sig", s(sig)]);
        }
        if let Some(release) = release {
            args.extend(["--release", release]);
        }
        relsig(&args)
    }

    /// `relsig verify` of the standard files with the given signature files.
    fn verify(&self, sigs: &[&Path]) -> Output {
        self.verify_with(&self.keyset, &self.manifest, Some(&self.minisig), sigs, None)
    }
}

/// The labels of `signers` in the order the key set lists them (ascending
/// public key), as the success line prints them.
fn labels_in_keyset_order(signers: &[&str]) -> String {
    let keyset = Keyset::parse(&fixture().keyset).unwrap();
    keyset.keys().iter().map(|k| k.label.as_str()).filter(|l| signers.contains(l)).collect::<Vec<_>>().join(",")
}

#[test]
fn a_good_release_is_accepted_with_k_of_n_signatures() {
    let c = Case::new();
    let keyset_id = hexs::encode(&Keyset::parse(&fixture().keyset).unwrap().id());
    let line = assert_ok(&c.verify(&[&c.alice, &c.bob]));
    assert_eq!(
        line.trim_end(),
        format!(
            "relsig: OK project={PROJECT} release={RELEASE} commit={} created={} artifacts=3 minisign=ok(prehashed) slh-dsa-shake-256s=2/3[{}] threshold=2 keyset={keyset_id}",
            common::COMMIT,
            common::CREATED,
            labels_in_keyset_order(&["alice", "bob"])
        )
    );
    // Any two of the three, in any order; and all three.
    assert_ok(&c.verify(&[&c.carol, &c.alice]));
    assert_ok(&c.verify(&[&c.bob, &c.carol]));
    let all = assert_ok(&c.verify(&[&c.carol, &c.bob, &c.alice]));
    assert!(all.contains(&format!("slh-dsa-shake-256s=3/3[{}] threshold=2", labels_in_keyset_order(&["alice", "bob", "carol"]))), "{all}");
    // The expected release id, when the caller names it.
    assert_ok(&c.verify_with(&c.keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], Some(RELEASE)));
    // A legacy-mode minisign signature (the mode of older minisign releases).
    let legacy = put(c.root(), "sigs/legacy.minisig", fixture().minisign.sign(&fixture().manifest, false, "legacy mode").as_bytes());
    let line = assert_ok(&c.verify_with(&c.keyset, &c.manifest, Some(&legacy), &[&c.alice, &c.bob], None));
    assert!(line.contains("minisign=ok(legacy)"), "{line}");
    // Verification writes nothing and changes nothing.
    assert_eq!(Manifest::parse(&fs::read(&c.manifest).unwrap()).unwrap().to_bytes(), fixture().manifest);
}

#[test]
fn a_tampered_artifact_is_refused() {
    let c = Case::new();
    let sigs: [&Path; 2] = [&c.alice, &c.bob];
    let tarball = c.dir.join("obenblock-release-test.tar.gz");
    let original = fs::read(&tarball).unwrap();
    // One flipped bit, same size.
    let mut flipped = original.clone();
    flipped[10] ^= 0x01;
    fs::write(&tarball, &flipped).unwrap();
    assert_refused(&c.verify(&sigs), 13, "artifacts", "artifact 'obenblock-release-test.tar.gz' does not match the manifest (SHA-256, SHA3-256, SHA-512 differ)");
    // One byte appended, one byte removed.
    let size = original.len();
    fs::write(&tarball, [&original[..], &b"!"[..]].concat()).unwrap();
    assert_refused(&c.verify(&sigs), 13, "artifacts", &format!("is {} bytes, the manifest says {size}", size + 1));
    fs::write(&tarball, &original[..size - 1]).unwrap();
    assert_refused(&c.verify(&sigs), 13, "artifacts", &format!("is {} bytes, the manifest says {size}", size - 1));
    fs::write(&tarball, &original).unwrap();
    assert_ok(&c.verify(&sigs));
    // A file the manifest does not list.
    put(&c.dir, "host/backdoor.sh", b"#!/bin/sh\n");
    assert_refused(&c.verify(&sigs), 13, "artifacts", "file 'host/backdoor.sh' is in the release directory but not in the manifest");
    fs::remove_file(c.dir.join("host/backdoor.sh")).unwrap();
    // A listed file that is missing.
    fs::remove_file(c.dir.join("SHA256SUMS")).unwrap();
    assert_refused(&c.verify(&sigs), 13, "artifacts", "artifact 'SHA256SUMS' is in the manifest but not in the release directory");
    put(&c.dir, "SHA256SUMS", b"0000  obenblock-release-test.tar.gz\n");
    assert_ok(&c.verify(&sigs));
    // A link in place of a file, even to a file with the listed content.
    #[cfg(unix)]
    {
        let outside = put(c.root(), "outside.tar.gz", &original);
        fs::remove_file(&tarball).unwrap();
        std::os::unix::fs::symlink(&outside, &tarball).unwrap();
        assert_refused(&c.verify(&sigs), 13, "artifacts", "'obenblock-release-test.tar.gz' is a symbolic link");
        fs::remove_file(&tarball).unwrap();
        fs::write(&tarball, &original).unwrap();
    }
    // Another directory altogether.
    let other = c.root().join("empty");
    fs::create_dir(&other).unwrap();
    let out = relsig(&["verify", "--keyset", s(&c.keyset), "--dir", s(&other), "--manifest", s(&c.manifest), "--minisig", s(&c.minisig), "--sig", s(&c.alice), "--sig", s(&c.bob)]);
    assert_refused(&out, 13, "artifacts", "holds no file");
    assert_ok(&c.verify(&sigs));
}

/// A manifest edited after signing is refused by the Ed25519 half and,
/// separately, by the hash-based half: forging one of the two is not enough.
#[test]
fn a_tampered_manifest_is_refused_by_each_half_on_its_own() {
    let c = Case::new();
    let f = fixture();
    // The attacker's manifest: the tarball's digests replaced by those of a
    // backdoored tarball of the same size, in canonical form.
    let good = Manifest::parse(&f.manifest).unwrap();
    let mut evil_tarball = fs::read(c.dir.join("obenblock-release-test.tar.gz")).unwrap();
    evil_tarball[3..13].copy_from_slice(b"BACKDOORED");
    let mut artifacts = good.artifacts().to_vec();
    let target = artifacts.iter_mut().find(|a| a.name == "obenblock-release-test.tar.gz").unwrap();
    assert_eq!(evil_tarball.len() as u64, target.size);
    let d = relsig::manifest::hash_bytes(&evil_tarball);
    (target.sha256, target.sha3_256, target.sha512) = (d.sha256, d.sha3_256, d.sha512);
    let evil = Manifest::new(good.project(), good.release(), good.commit(), good.created(), artifacts).unwrap().to_bytes();
    assert_ne!(evil, f.manifest);
    fs::write(c.dir.join("obenblock-release-test.tar.gz"), &evil_tarball).unwrap();
    let evil_manifest = put(c.root(), "evil/manifest", &evil);

    // 1. Nothing re-signed: the Ed25519 half refuses first.
    let out = c.verify_with(&c.keyset, &evil_manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "the minisign signature does not verify for this manifest and the pinned key");

    // 2. The Ed25519 key is the attacker's too (stolen, or broken by a
    //    quantum computer): the minisign half now verifies, and the release
    //    is still refused, by the SLH-DSA half.
    let forged_minisig = put(c.root(), "evil/manifest.minisig", f.minisign.sign(&evil, true, "forged").as_bytes());
    let out = c.verify_with(&c.keyset, &evil_manifest, Some(&forged_minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 16, "slh-dsa", "does not verify for this manifest and the project 'obenblock'");

    // 3. The other way round: k SLH-DSA keys are the attacker's, the Ed25519
    //    key is not. Refused by the minisign half.
    let evil_alice = put(c.root(), "evil/alice.slhsig", &f.alice.sign(&evil, PROJECT));
    let evil_bob = put(c.root(), "evil/bob.slhsig", &f.bob.sign(&evil, PROJECT));
    let out = c.verify_with(&c.keyset, &evil_manifest, Some(&c.minisig), &[&evil_alice, &evil_bob], None);
    assert_refused(&out, 14, "minisign", "the minisign signature does not verify");

    // 4. Only with both halves does the attacker's release pass: the scheme
    //    is exactly "Ed25519 AND k-of-n SLH-DSA".
    assert_ok(&c.verify_with(&c.keyset, &evil_manifest, Some(&forged_minisig), &[&evil_alice, &evil_bob], None));
    // ... and one stolen SLH-DSA key (k = 2) with the stolen Ed25519 key is
    // not enough.
    let out = c.verify_with(&c.keyset, &evil_manifest, Some(&forged_minisig), &[&evil_alice], None);
    assert_refused(&out, 16, "slh-dsa", "1 valid SLH-DSA signature(s) from pinned keys, 2 of 3 are required");
    let out = c.verify_with(&c.keyset, &evil_manifest, Some(&forged_minisig), &[&evil_alice, &c.bob], None);
    assert_refused(&out, 16, "slh-dsa", "the signature of 'bob' does not verify");

    // A single changed character anywhere in the manifest is enough.
    for at in [0, 30, f.manifest.len() / 2, f.manifest.len() - 2] {
        let mut bytes = f.manifest.clone();
        bytes[at] ^= 0x01;
        let edited = put(c.root(), "evil/edited", &bytes);
        let out = c.verify_with(&c.keyset, &edited, Some(&c.minisig), &[&c.alice, &c.bob], None);
        assert_refused(&out, 14, "minisign", "does not verify");
    }
}

#[test]
fn a_missing_signature_is_refused() {
    let c = Case::new();
    // No minisign signature given.
    let out = c.verify_with(&c.keyset, &c.manifest, None, &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "no minisign signature was given (the Ed25519 half is required)");
    // No SLH-DSA signature given.
    let out = c.verify(&[]);
    assert_refused(&out, 16, "slh-dsa", "no SLH-DSA signature was given (2 of 3 pinned keys are required)");
    // Neither.
    let out = c.verify_with(&c.keyset, &c.manifest, None, &[], None);
    assert_refused(&out, 14, "minisign", "no minisign signature was given");
    // Named files that do not exist, or are empty.
    let missing = c.root().join("sigs/missing");
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&missing), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "cannot read the minisign signature");
    let out = c.verify(&[&c.alice, &missing]);
    assert_refused(&out, 15, "slh-dsa-file", "cannot read the SLH-DSA signature file");
    let empty = put(c.root(), "sigs/empty", b"");
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&empty), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "empty line");
    let out = c.verify(&[&c.alice, &empty]);
    assert_refused(&out, 15, "slh-dsa-file", "truncated: 0 bytes");
    // The manifest or the key set missing.
    let out = c.verify_with(&c.keyset, &missing, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 11, "manifest", "cannot read the manifest");
    let out = c.verify_with(&missing, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 10, "keyset", "cannot read the pinned key-set file");
    // One signature of the two required.
    let out = c.verify(&[&c.carol]);
    assert_refused(&out, 16, "slh-dsa", "1 valid SLH-DSA signature(s) from pinned keys, 2 of 3 are required");
}

#[test]
fn a_valid_signature_by_an_unpinned_key_is_refused() {
    let c = Case::new();
    let f = fixture();
    // mallory's signature is a valid SLH-DSA signature of this manifest ...
    let mallory = SignatureFile::parse(&f.sig_mallory).unwrap();
    assert!(slh::verify(&mallory.public_key, &f.manifest, &mallory.signature, &slh::context(PROJECT).unwrap()));
    // ... and her key is not in the key set.
    let fingerprint = hexs::encode(&slh::fingerprint(&f.mallory.public));
    let out = c.verify(&[&c.mallory]);
    assert_refused(&out, 16, "slh-dsa", &format!("signed by a key that is not pinned (fingerprint {fingerprint})"));
    let out = c.verify(&[&c.alice, &c.mallory]);
    assert_refused(&out, 16, "slh-dsa", "not pinned");
    // Strict: even next to k good signatures, an unpinned one refuses.
    let out = c.verify(&[&c.alice, &c.bob, &c.mallory]);
    assert_refused(&out, 16, "slh-dsa", "not pinned");
    // mallory's signature relabelled as alice's (her signature under
    // alice's public key in the file): pinned key, invalid signature.
    let relabelled = put(c.root(), "sigs/relabelled.slhsig", &SignatureFile::encode(&f.alice.public, &mallory.signature).unwrap());
    let out = c.verify(&[&relabelled, &c.bob]);
    assert_refused(&out, 16, "slh-dsa", "the signature of 'alice' does not verify");

    // The Ed25519 half: a valid minisign signature by a key that is not the
    // pinned one, with its own key id, and with the pinned key's id.
    let other = MinisignKey::random();
    let foreign = put(c.root(), "sigs/foreign.minisig", other.sign(&f.manifest, true, "another key").as_bytes());
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&foreign), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "the pinned key is");
    let pinned_id: [u8; 8] = *f.minisign.public_key().key_id();
    let impostor = MinisignKey::from_seed([0x42; 32], pinned_id);
    let same_id = put(c.root(), "sigs/same-id.minisig", impostor.sign(&f.manifest, true, "same key id").as_bytes());
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&same_id), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "the minisign signature does not verify for this manifest and the pinned key");
}

#[test]
fn the_same_key_does_not_count_twice_towards_the_threshold() {
    let c = Case::new();
    let f = fixture();
    // The same file twice.
    let out = c.verify(&[&c.alice, &c.alice]);
    assert_refused(&out, 16, "slh-dsa", "are both from signer 'alice': a signer counts once");
    // Two different signatures by the same key (signing is hedged, so a
    // second signature of the same manifest has other bytes).
    let second = f.alice.sign(&f.manifest, PROJECT);
    assert_ne!(second, f.sig_alice);
    let again = put(c.root(), "sigs/alice-again.slhsig", &second);
    assert_ok(&c.verify(&[&again, &c.bob]));
    let out = c.verify(&[&c.alice, &again]);
    assert_refused(&out, 16, "slh-dsa", "are both from signer 'alice': a signer counts once");
    // Strict: a repeated signer refuses even when k distinct signers signed.
    let out = c.verify(&[&c.alice, &c.bob, &again]);
    assert_refused(&out, 16, "slh-dsa", "a signer counts once");
    // A copy of the file under another name is the same signer.
    let copy = put(c.root(), "sigs/dave.slhsig", &f.sig_alice);
    let out = c.verify(&[&copy, &c.alice]);
    assert_refused(&out, 16, "slh-dsa", "a signer counts once");
    // A key set cannot list one key under two labels either.
    let twice = String::from_utf8(f.keyset.clone()).unwrap();
    let key_line = twice.lines().find(|l| l.ends_with(" alice")).unwrap().to_string();
    let doubled = twice.replace("keys: 3", "keys: 4").replace(&format!("{key_line}\n"), &format!("{key_line}\n{}\n", key_line.replace(" alice", " alice2")));
    let bad_keyset = put(c.root(), "pinned/doubled.keyset", doubled.as_bytes());
    let out = c.verify_with(&bad_keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 10, "keyset", "is listed twice");
}

#[test]
fn a_signature_for_another_project_is_refused() {
    let c = Case::new();
    let f = fixture();
    // The same manifest bytes signed by the pinned keys under another
    // project's context string (relsig/v1/bloch).
    let alice_bloch = put(c.root(), "sigs/alice-bloch.slhsig", &f.alice.sign(&f.manifest, "bloch"));
    let bob_bloch = put(c.root(), "sigs/bob-bloch.slhsig", &f.bob.sign(&f.manifest, "bloch"));
    let out = c.verify(&[&alice_bloch, &bob_bloch]);
    assert_refused(&out, 16, "slh-dsa", "does not verify for this manifest and the project 'obenblock'");
    let out = c.verify(&[&c.alice, &bob_bloch]);
    assert_refused(&out, 16, "slh-dsa", "the signature of 'bob' does not verify");

    // A key set of the same keys pinned for the project bloch: the
    // obenblock signatures are not signatures for it.
    let bloch_keyset = put(c.root(), "pinned/bloch.keyset", &common::keyset_bytes("bloch", &f.minisign, 2, &[&f.alice, &f.bob, &f.carol]));
    let out = c.verify_with(&bloch_keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 16, "slh-dsa", "does not verify for this manifest and the project 'bloch'");
    // With signatures made for bloch over this obenblock manifest, both
    // halves verify, and the manifest's own project line refuses it.
    let out = c.verify_with(&bloch_keyset, &c.manifest, Some(&c.minisig), &[&alice_bloch, &bob_bloch], None);
    assert_refused(&out, 12, "binding", "the manifest is for project 'obenblock', the pinned key set is for 'bloch'");

    // A whole release of another project, correctly signed for that project
    // by the same keys, offered to an installer that pins obenblock.
    let bloch_manifest_bytes = common::manifest_of(&c.dir, "bloch", RELEASE).to_bytes();
    let bloch_manifest = put(c.root(), "bloch/manifest", &bloch_manifest_bytes);
    let bloch_minisig = put(c.root(), "bloch/manifest.minisig", f.minisign.sign(&bloch_manifest_bytes, true, "bloch").as_bytes());
    let bloch_alice = put(c.root(), "bloch/alice.slhsig", &f.alice.sign(&bloch_manifest_bytes, "bloch"));
    let bloch_bob = put(c.root(), "bloch/bob.slhsig", &f.bob.sign(&bloch_manifest_bytes, "bloch"));
    assert_ok(&c.verify_with(&bloch_keyset, &bloch_manifest, Some(&bloch_minisig), &[&bloch_alice, &bloch_bob], None));
    let out = c.verify_with(&c.keyset, &bloch_manifest, Some(&bloch_minisig), &[&bloch_alice, &bloch_bob], None);
    assert_refused(&out, 16, "slh-dsa", "does not verify for this manifest and the project 'obenblock'");

    // Another release of the same project, when the caller names the one it
    // expects (an older, validly signed release offered in place of the new).
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], Some("362c8a11010c-gd756dda0-c00000000"));
    assert_refused(&out, 12, "binding", &format!("the manifest is for release '{RELEASE}', expected '362c8a11010c-gd756dda0-c00000000'"));
}

#[test]
fn a_truncated_or_oversized_signature_file_is_refused() {
    let c = Case::new();
    let f = fixture();
    let try_sig = |bytes: &[u8], needle: &str| {
        let path = put(c.root(), "sigs/case.slhsig", bytes);
        assert_refused(&c.verify(&[&c.bob, &path]), 15, "slh-dsa-file", needle);
    };
    assert_eq!(f.sig_alice.len(), 29_866);
    try_sig(&f.sig_alice[..29_865], "truncated: 29865 bytes, a signature file is 29866");
    try_sig(&f.sig_alice[..74], "truncated: 74 bytes");
    try_sig(&f.sig_alice[..9], "truncated: 9 bytes");
    try_sig(&[&f.sig_alice[..], &[0u8][..]].concat(), "oversized");
    try_sig(&[&f.sig_alice[..], &f.sig_alice[..]].concat(), "oversized");
    try_sig(&vec![0x52u8; 1 << 20], "oversized: more than 29866 bytes");
    try_sig(b"untrusted comment: this is not an SLH-DSA signature file\n", "not a relsig signature file");
    try_sig(&[&b"RLSGSIG2"[..], &f.sig_alice[8..]].concat(), "not a relsig signature file (version 1)");
    // The signature bytes alone, without the header.
    try_sig(&f.sig_alice[sigfile::SIGNATURE_OFFSET..], "not a relsig signature file");
    // A flipped bit inside a file of the right shape is a bad signature, not
    // a bad file.
    let mut flipped = f.sig_alice.clone();
    flipped[20_000] ^= 0x01;
    let path = put(c.root(), "sigs/flipped.slhsig", &flipped);
    assert_refused(&c.verify(&[&path, &c.bob]), 16, "slh-dsa", "the signature of 'alice' does not verify");

    // The other inputs have their limits too.
    let big_minisig = put(c.root(), "sigs/big.minisig", format!("untrusted comment: {}\n", "x".repeat(20_000)).as_bytes());
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&big_minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "oversized");
    let cut_minisig = put(c.root(), "sigs/cut.minisig", &f.minisig.as_bytes()[..f.minisig.len() - 30]);
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&cut_minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "minisign");
    let big_manifest = put(c.root(), "sigs/big-manifest", &vec![b'a'; 4 * 1024 * 1024 + 1]);
    let out = c.verify_with(&c.keyset, &big_manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 11, "manifest", "oversized");
    let big_keyset = put(c.root(), "pinned/big.keyset", &vec![b'a'; 8 * 1024 + 1]);
    let out = c.verify_with(&big_keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 10, "keyset", "oversized");
    // More signature files than a key set can hold keys.
    let many: Vec<&Path> = std::iter::repeat(c.alice.as_path()).take(17).collect();
    assert_refused(&c.verify(&many), 16, "slh-dsa", "17 SLH-DSA signature files given");
}

#[test]
fn a_wrong_parameter_set_is_refused() {
    let c = Case::new();
    let f = fixture();
    let try_sig = |bytes: &[u8], needle: &str| {
        let path = put(c.root(), "sigs/case.slhsig", bytes);
        assert_refused(&c.verify(&[&c.bob, &path]), 15, "slh-dsa-file", needle);
    };
    // Another algorithm id in the header.
    for id in [0u16, 2, 3, 0x0100, 0xffff] {
        let mut other = f.sig_alice.clone();
        other[8..10].copy_from_slice(&id.to_be_bytes());
        try_sig(&other, &format!("wrong parameter set: algorithm id {id} (this tool accepts slh-dsa-shake-256s only, id 1)"));
    }
    // A signature of the length of another parameter set under this header:
    // SLH-DSA-SHAKE-128s (7,856 bytes), SLH-DSA-SHAKE-192s (16,224),
    // SLH-DSA-SHAKE-256f (49,856).
    for (len, needle) in [(7_856, "truncated"), (16_224, "truncated"), (49_856, "oversized")] {
        try_sig(&[&f.sig_alice[..sigfile::SIGNATURE_OFFSET], &vec![0x5a; len][..]].concat(), needle);
    }
    // A key set that names another parameter set.
    let text = String::from_utf8(f.keyset.clone()).unwrap();
    for other in ["slh-dsa-shake-128s", "slh-dsa-shake-256f", "slh-dsa-sha2-256s", "ml-dsa-87", "SLH-DSA-SHAKE-256s", ""] {
        let keyset = put(c.root(), "pinned/other.keyset", text.replace("algorithm: slh-dsa-shake-256s", &format!("algorithm: {other}")).as_bytes());
        let out = c.verify_with(&keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
        assert_refused(&out, 10, "keyset", if other.is_empty() { "pinned key-set file" } else { "unsupported parameter set" });
    }
    // A pinned key of another length (SLH-DSA-SHAKE-128s keys are 32 bytes).
    let key_line = text.lines().find(|l| l.ends_with(" alice")).unwrap();
    let short = text.replace(key_line, &format!("key: {} alice", "ab".repeat(32)));
    let keyset = put(c.root(), "pinned/short.keyset", short.as_bytes());
    let out = c.verify_with(&keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 10, "keyset", "the public key is not 128 lowercase hexadecimal characters");
    // The minisign half: a Minisign 2 SLH-DSA signature or key is not the
    // Ed25519 half.
    let lines: Vec<&str> = f.minisig.lines().collect();
    let mut raw = base64_decode(lines[1]);
    raw[..2].copy_from_slice(b"SL");
    let sl = format!("{}\n{}\n{}\n{}\n", lines[0], base64_encode(&raw), lines[2], lines[3]);
    let sl_minisig = put(c.root(), "sigs/sl.minisig", sl.as_bytes());
    let out = c.verify_with(&c.keyset, &c.manifest, Some(&sl_minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 14, "minisign", "Minisign 2 SLH-DSA signature");
    let minisign_line = text.lines().find(|l| l.starts_with("minisign: ")).unwrap();
    let mut raw = base64_decode(minisign_line.trim_start_matches("minisign: "));
    raw[..2].copy_from_slice(b"SL");
    let keyset = put(c.root(), "pinned/sl.keyset", text.replace(minisign_line, &format!("minisign: {}", base64_encode(&raw))).as_bytes());
    let out = c.verify_with(&keyset, &c.manifest, Some(&c.minisig), &[&c.alice, &c.bob], None);
    assert_refused(&out, 10, "keyset", "Minisign 2 SLH-DSA key");
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(text).unwrap()
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Both halves validly sign bytes that are not a canonical manifest (the
/// signers' own tool would not: `relsig sign` refuses them, checked below).
/// The verifier refuses the manifest itself.
#[test]
fn a_manifest_listing_a_file_twice_or_with_path_traversal_is_refused() {
    let c = Case::new();
    let f = fixture();
    let good = String::from_utf8(f.manifest.clone()).unwrap();
    let lines: Vec<&str> = good.lines().collect();
    let sums_line = lines.iter().find(|l| l.ends_with(" SHA256SUMS")).unwrap().to_string();
    let install_line = lines.iter().find(|l| l.ends_with(" host/install.sh")).unwrap().to_string();
    let cases: Vec<(&str, String, &str)> = vec![
        ("a file listed twice", good.replace("artifacts: 3", "artifacts: 4").replace(&format!("{sums_line}\n"), &format!("{sums_line}\n{sums_line}\n")), "artifact 'SHA256SUMS' is listed twice"),
        (
            "a file listed twice with other digests",
            good.replace("artifacts: 3", "artifacts: 4").replace(&format!("{sums_line}\n"), &format!("{sums_line}\n{}\n", install_line.replace(" host/install.sh", " SHA256SUMS"))),
            "artifact 'SHA256SUMS' is listed twice",
        ),
        ("path traversal", good.replace(" host/install.sh", " host/../../etc/cron.d/x"), "has the path component '..' (path traversal)"),
        ("a leading traversal", good.replace(" SHA256SUMS", " ../SHA256SUMS"), "path traversal"),
        ("an absolute path", good.replace(" SHA256SUMS", " /etc/passwd"), "empty path component (absolute path"),
        ("a current-directory component", good.replace(" host/install.sh", " host/./install.sh"), "has the path component '.'"),
        ("the same name in another letter case", good.replace("artifacts: 3", "artifacts: 4").replace(&format!("{sums_line}\n"), &format!("{sums_line}\n{}\n", sums_line.replace(" SHA256SUMS", " Sha256sums"))), "differ only in letter case"),
        ("windows line ends", good.replace('\n', "\r\n"), "neither printable ASCII nor a line feed"),
        ("data after the end", format!("{good}{sums_line}\n"), "there is data after the 'end' line"),
        ("lines out of order", {
            let mut l = lines.clone();
            l.swap(6, 7);
            l.join("\n") + "\n"
        }, "not in ascending byte order"),
    ];
    // One signer is enough to show it (a signature takes seconds): a key
    // set of alice alone, threshold 1.
    let solo = put(c.root(), "pinned/solo.keyset", &common::keyset_bytes(PROJECT, &f.minisign, 1, &[&f.alice]));
    assert_ok(&c.verify_with(&solo, &c.manifest, Some(&c.minisig), &[&c.alice], None));
    for (what, text, needle) in &cases {
        let bytes = text.as_bytes();
        assert!(Manifest::parse(bytes).is_err(), "{what}");
        let manifest = put(c.root(), "odd/manifest", bytes);
        let minisig = put(c.root(), "odd/manifest.minisig", f.minisign.sign(bytes, true, what).as_bytes());
        // Both signatures are valid signatures of these bytes.
        let alice_file = f.alice.sign_deterministic(bytes, PROJECT);
        let parsed = SignatureFile::parse(&alice_file).unwrap();
        assert!(slh::verify(&parsed.public_key, bytes, &parsed.signature, &slh::context(PROJECT).unwrap()), "{what}");
        assert!(f.minisign.public_key().verify(bytes, &relsig::minisign::Signature::parse(&fs::read(&minisig).unwrap()).unwrap()).is_ok(), "{what}");
        let alice = put(c.root(), "odd/alice.slhsig", &alice_file);
        let out = c.verify_with(&solo, &manifest, Some(&minisig), &[&alice], None);
        let line = assert_refused(&out, 11, "manifest", needle);
        assert!(line.len() < 400, "{what}: one short line: {line}");
        // The signing command refuses to sign it in the first place.
        let out = relsig(&["sign", "--key", s(&c.root().join("no-key-is-read")), "--manifest", s(&manifest), "--manifest-only", "--out", s(&c.root().join("odd/never.slhsig"))]);
        assert_refused(&out, 11, "manifest", needle);
        assert!(!c.root().join("odd/never.slhsig").exists());
    }
    // And `relsig manifest` cannot write one: a release directory with a
    // name outside the rule is refused.
    put(&c.dir, "host/odd name.sh", b"x");
    let out = relsig(&["manifest", "--dir", s(&c.dir), "--project", PROJECT, "--release", RELEASE, "--commit", common::COMMIT, "--created", common::CREATED, "--out", s(&c.root().join("odd/new-manifest"))]);
    assert_refused(&out, 11, "manifest", "has a character outside");
    assert!(!c.root().join("odd/new-manifest").exists());
}

/// `verify` has no switch that weakens it: unknown options are usage errors,
/// required inputs cannot be left out, and no environment variable is read.
#[test]
fn no_option_turns_a_required_check_off() {
    let c = Case::new();
    let base = ["verify", "--keyset", s(&c.keyset), "--dir", s(&c.dir), "--manifest", s(&c.manifest), "--minisig", s(&c.minisig), "--sig", s(&c.alice), "--sig", s(&c.bob)];
    assert_ok(&relsig(&base));
    for extra in [
        &["--no-minisign"][..],
        &["--skip-minisign"],
        &["--no-pq"],
        &["--skip-slh-dsa"],
        &["--insecure"],
        &["--force"],
        &["--allow-unpinned"],
        &["--no-verify"],
        &["--threshold", "1"],
        &["--project", "bloch"],
        &["--keyset", s(&c.keyset)],
        &["--manifest", s(&c.manifest)],
        &["--minisig", s(&c.minisig)],
        &["--dir", s(&c.dir)],
        &["--release"],
        &["extra"],
        &["--sig"],
    ] {
        let args: Vec<&str> = base.iter().copied().chain(extra.iter().copied()).collect();
        let out = relsig(&args);
        assert_refused(&out, 2, "usage", "");
    }
    // Required inputs.
    for missing in ["--keyset", "--dir", "--manifest"] {
        let at = base.iter().position(|a| *a == missing).unwrap();
        let args: Vec<&str> = base.iter().enumerate().filter(|(i, _)| *i != at && *i != at + 1).map(|(_, a)| *a).collect();
        assert_refused(&relsig(&args), 2, "usage", &format!("{missing} is required"));
    }
    // The environment changes nothing: a tampered release stays refused.
    fs::write(c.dir.join("SHA256SUMS"), b"1111  obenblock-release-test.tar.gz\n").unwrap();
    let out = Command::new(common::relsig_bin())
        .args(base)
        .envs([("RELSIG_SKIP_VERIFY", "1"), ("RELSIG_INSECURE", "1"), ("RELSIG_NO_VERIFY", "1"), ("RELSIG_THRESHOLD", "0"), ("RELSIG_KEYSET", "")])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_refused(&out, 13, "artifacts", "does not match the manifest");
    // Usage and help.
    assert_eq!(relsig(&[]).status.code(), Some(2));
    assert_refused(&relsig(&["frobnicate"]), 2, "usage", "unknown command");
    assert!(assert_ok(&relsig(&["help"])).contains("relsig verify"));
    assert!(assert_ok(&relsig(&["version"])).starts_with("relsig 0.1.0 (manifest v1, keyset v1, slh-dsa-shake-256s, context relsig/v1/<project>)"));
}

fn write_password_file(path: &Path, password: &str) {
    fs::write(path, format!("{password}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The whole ceremony of one signer through the command line: keygen,
/// keyset, manifest, sign, verify; and what keygen and sign refuse.
#[test]
fn the_single_signer_ceremony_and_its_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = common::make_release_dir(root);
    let password = "correct horse battery staple";
    let password_file = root.join("password");
    write_password_file(&password_file, password);
    let key = root.join("signer.key");

    // keygen: the key file, and on standard output the public half only.
    let out = relsig(&["keygen", "--out", s(&key), "--password-file", s(&password_file)]);
    let printed = assert_ok(&out);
    let field = |name: &str| printed.lines().find_map(|l| l.strip_prefix(&format!("{name}: "))).unwrap_or_else(|| panic!("no {name} line in {printed}")).to_string();
    assert_eq!(field("algorithm"), "slh-dsa-shake-256s");
    let public: [u8; 64] = hexs::decode_array(&field("public-key")).expect("the public key in hexadecimal");
    assert_eq!(field("fingerprint"), hexs::encode(&slh::fingerprint(&public)));
    assert_eq!(printed.lines().count(), 4, "{printed}");
    let key_bytes = fs::read(&key).unwrap();
    assert_eq!(key_bytes.len(), 262);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // The secret key is in the encrypted file and nowhere in the output.
    let (secret, opened_public) = keyfile::open(&key_bytes, password.as_bytes()).unwrap();
    assert_eq!(opened_public, public);
    let everything = format!("{printed}{}", common::stderr(&out));
    for part in [&secret[..32], &secret[32..64]] {
        assert!(!everything.contains(&hexs::encode(part)) && !everything.contains(&hexs::encode(part).to_uppercase()) && !everything.contains(&base64_encode(part)));
        assert!(!key_bytes.windows(32).any(|w| w == part), "a secret seed is in the key file in clear");
    }
    assert!(!everything.contains(password));
    // New keys use the default Argon2id parameters: 256 MiB, 4 passes, 4 lanes.
    assert_eq!(&key_bytes[12..24], &[262_144u32.to_be_bytes(), 4u32.to_be_bytes(), 4u32.to_be_bytes()].concat()[..]);

    // keygen never overwrites, and refuses weak passwords.
    let out = relsig(&["keygen", "--out", s(&key), "--password-file", s(&password_file)]);
    assert_refused(&out, 4, "exists", "exists; nothing is overwritten");
    assert_eq!(fs::read(&key).unwrap(), key_bytes);
    for (weak, needle) in [("short", "at least 12 characters"), ("password1234", "common passwords"), ("aaaaaaaaaaaaaaaa", "one character repeated")] {
        let weak_file = root.join("weak-password");
        let _ = fs::remove_file(&weak_file);
        write_password_file(&weak_file, weak);
        let out = relsig(&["keygen", "--out", s(&root.join("weak.key")), "--password-file", s(&weak_file)]);
        assert_refused(&out, 18, "password", needle);
        assert!(!root.join("weak.key").exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open_file = root.join("open-password");
        write_password_file(&open_file, password);
        fs::set_permissions(&open_file, fs::Permissions::from_mode(0o644)).unwrap();
        let out = relsig(&["keygen", "--out", s(&root.join("open.key")), "--password-file", s(&open_file)]);
        assert_refused(&out, 3, "io", "readable by group or others");
        assert!(!root.join("open.key").exists());
    }
    // The pinned key set: this one signer, threshold 1, and the minisign key.
    let minisign = MinisignKey::random();
    let minisign_pub = put(root, "minisign.pub", minisign.pub_file().as_bytes());
    let keyset = root.join("release.keyset");
    let key_arg = format!("owner={}", hexs::encode(&public));
    let printed = assert_ok(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&minisign_pub), "--threshold", "1", "--key", &key_arg, "--out", s(&keyset)]));
    assert!(printed.contains("threshold: 1 of 1") && printed.contains(&format!("signer: owner fingerprint {}", hexs::encode(&slh::fingerprint(&public)))), "{printed}");
    let parsed = Keyset::parse(&fs::read(&keyset).unwrap()).unwrap();
    assert_eq!((parsed.project(), parsed.threshold(), parsed.keys().len()), (PROJECT, 1, 1));
    assert!(printed.contains(&format!("keyset-id: {}", hexs::encode(&parsed.id()))));
    assert_refused(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&minisign_pub), "--threshold", "1", "--key", &key_arg, "--out", s(&keyset)]), 4, "exists", "exists");
    assert_refused(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&minisign_pub), "--threshold", "2", "--key", &key_arg, "--out", s(&root.join("k2"))]), 10, "keyset", "threshold 2 is not between 1 and the number of keys (1)");
    assert_refused(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&minisign_pub), "--threshold", "1", "--out", s(&root.join("k0"))]), 10, "keyset", "a key set has 1 to 16 keys, found 0");
    assert_refused(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&minisign_pub), "--threshold", "1", "--key", &key_arg, "--key", &format!("again={}", hexs::encode(&public)), "--out", s(&root.join("k3"))]), 10, "keyset", "is listed twice");
    assert_refused(&relsig(&["keyset", "--project", PROJECT, "--minisign-pubkey", s(&keyset), "--threshold", "1", "--key", &key_arg, "--out", s(&root.join("k4"))]), 10, "keyset", "minisign public key file");

    // The manifest.
    let manifest = root.join("manifest");
    let manifest_args = ["manifest", "--dir", s(&dir), "--project", PROJECT, "--release", RELEASE, "--commit", common::COMMIT, "--created", common::CREATED, "--out", s(&manifest)];
    let printed = assert_ok(&relsig(&manifest_args));
    assert!(printed.contains("artifacts: 3"), "{printed}");
    let manifest_bytes = fs::read(&manifest).unwrap();
    assert_eq!(manifest_bytes, common::manifest_of(&dir, PROJECT, RELEASE).to_bytes());
    assert_refused(&relsig(&manifest_args), 4, "exists", "exists; nothing is overwritten");
    let inside = dir.join("manifest");
    let mut inside_args = manifest_args;
    inside_args[inside_args.len() - 1] = s(&inside);
    assert_refused(&relsig(&inside_args), 2, "usage", "is inside the release directory");
    assert!(!inside.exists());
    let mut bad_commit = manifest_args;
    bad_commit[8] = "2f26548";
    let second_manifest = root.join("m2");
    bad_commit[bad_commit.len() - 1] = s(&second_manifest);
    assert_refused(&relsig(&bad_commit), 11, "manifest", "is not a full commit id");

    // The Ed25519 half is made by the owner's tool (here: the test signer).
    let minisig = put(root, "manifest.minisig", minisign.sign(&manifest_bytes, true, "ceremony").as_bytes());

    // sign: checks the artifacts against the manifest, then signs.
    let sig = root.join("owner.slhsig");
    let sign_args = ["sign", "--key", s(&key), "--manifest", s(&manifest), "--dir", s(&dir), "--out", s(&sig), "--password-file", s(&password_file)];
    // ... a wrong password first.
    let wrong_file = root.join("wrong-password");
    write_password_file(&wrong_file, "correct horse battery stable");
    let mut wrong = sign_args;
    wrong[wrong.len() - 1] = s(&wrong_file);
    assert_refused(&relsig(&wrong), 18, "password", "wrong password, or the key file is corrupted");
    assert!(!sig.exists());
    let out = relsig(&sign_args);
    let printed = assert_ok(&out);
    assert!(printed.contains(&format!("signer-fingerprint: {}", hexs::encode(&slh::fingerprint(&public)))) && printed.contains("context: relsig/v1/obenblock"), "{printed}");
    assert!(common::stderr(&out).contains("the 3 artifact(s) in"), "{}", common::stderr(&out));
    let sig_bytes = fs::read(&sig).unwrap();
    assert_eq!(sig_bytes.len(), 29_866);
    assert_eq!(SignatureFile::parse(&sig_bytes).unwrap().public_key, public);
    assert_refused(&relsig(&sign_args), 4, "exists", "exists; nothing is overwritten");
    assert_eq!(fs::read(&sig).unwrap(), sig_bytes);

    // verify: the release is accepted.
    let verify_args = ["verify", "--keyset", s(&keyset), "--dir", s(&dir), "--manifest", s(&manifest), "--minisig", s(&minisig), "--sig", s(&sig), "--release", RELEASE];
    let line = assert_ok(&relsig(&verify_args));
    assert!(line.contains("slh-dsa-shake-256s=1/1[owner] threshold=1") && line.contains("minisign=ok(prehashed)"), "{line}");

    // What sign refuses.
    let sig2 = root.join("second.slhsig");
    let mut args = sign_args;
    assert_eq!(args[7], "--out");
    args[8] = s(&sig2);
    //   a corrupted key file (one flipped bit in the ciphertext, the public
    //   key or the salt: the tag fails; in the parameters: out of bounds)
    for (at, status, class, needle) in [(200usize, 18, "password", "wrong password, or the key file is corrupted"), (60, 18, "password", "corrupted"), (30, 18, "password", "corrupted"), (12, 17, "key-file", "out of bounds"), (0, 17, "key-file", "not a relsig secret-key file"), (9, 17, "key-file", "unsupported signature algorithm id")] {
        let mut bad = key_bytes.clone();
        bad[at] ^= 0x80;
        let bad_key = put(root, "bad.key", &bad);
        let mut a = args;
        a[2] = s(&bad_key);
        assert_refused(&relsig(&a), status, class, needle);
        assert!(!sig2.exists());
    }
    let short_key = put(root, "short.key", &key_bytes[..261]);
    let mut a = args;
    a[2] = s(&short_key);
    assert_refused(&relsig(&a), 17, "key-file", "262 bytes");
    let mut a = args;
    a[2] = s(&manifest);
    assert_refused(&relsig(&a), 17, "key-file", "oversized");
    //   neither --dir nor --manifest-only; both
    let no_dir: Vec<&str> = args.iter().copied().filter(|x| *x != "--dir" && *x != s(&dir)).collect();
    assert_refused(&relsig(&no_dir), 2, "usage", "give --dir <release-dir>");
    let both: Vec<&str> = args.iter().copied().chain(["--manifest-only"]).collect();
    assert_refused(&relsig(&both), 2, "usage", "not both");
    //   artifacts that are not the manifest's
    fs::write(dir.join("SHA256SUMS"), b"1111  obenblock-release-test.tar.gz\n").unwrap();
    assert_refused(&relsig(&args), 13, "artifacts", "artifact 'SHA256SUMS' does not match the manifest");
    assert!(!sig2.exists());
    //   ... which the installer refuses too
    assert_refused(&relsig(&verify_args), 13, "artifacts", "does not match the manifest");
    //   --manifest-only signs without the artifacts, and says so
    let mut only: Vec<&str> = no_dir.clone();
    only.push("--manifest-only");
    let out = relsig(&only);
    assert_ok(&out);
    assert!(common::stderr(&out).contains("the artifacts were NOT checked by this signer"));
    assert!(sig2.exists());
    //   an output inside the release directory
    let mut a = args;
    let inside_sig = dir.join("owner.slhsig");
    a[8] = s(&inside_sig);
    assert_refused(&relsig(&a), 2, "usage", "is inside the release directory");
}

/// k-of-n with the owner's intended shape, 3 of 5: the key set written by the
/// command line, three signers enough, two not.
#[test]
fn three_of_five() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = common::make_release_dir(root);
    let signers: Vec<Signer256> = (1..=5u8).map(|i| Signer256::fixed(&format!("holder-{i}"), 0x30 + i)).collect();
    let minisign = MinisignKey::random();
    let minisign_pub = put(root, "minisign.pub", minisign.pub_file().as_bytes());
    let keyset = root.join("release.keyset");
    let key_args: Vec<String> = signers.iter().map(|x| format!("{}={}", x.label, hexs::encode(&x.public))).collect();
    let mut args = vec!["keyset", "--project", "bloch", "--minisign-pubkey", s(&minisign_pub), "--threshold", "3", "--out", s(&keyset)];
    for k in &key_args {
        args.extend(["--key", k.as_str()]);
    }
    let printed = assert_ok(&relsig(&args));
    assert!(printed.contains("threshold: 3 of 5"), "{printed}");
    let parsed = Keyset::parse(&fs::read(&keyset).unwrap()).unwrap();
    assert_eq!((parsed.threshold(), parsed.keys().len()), (3, 5));

    let manifest_bytes = common::manifest_of(&dir, "bloch", "v9").to_bytes();
    let manifest = put(root, "manifest", &manifest_bytes);
    let minisig = put(root, "manifest.minisig", minisign.sign(&manifest_bytes, true, "bloch v9").as_bytes());
    let sigs: Vec<PathBuf> = signers.iter().take(4).map(|x| put(root, &format!("{}.slhsig", x.label), &x.sign(&manifest_bytes, "bloch"))).collect();
    let verify = |which: &[usize]| {
        let mut args = vec!["verify", "--keyset", s(&keyset), "--dir", s(&dir), "--manifest", s(&manifest), "--minisig", s(&minisig)];
        for i in which {
            args.extend(["--sig", s(&sigs[*i])]);
        }
        relsig(&args)
    };
    assert!(assert_ok(&verify(&[0, 1, 2])).contains("slh-dsa-shake-256s=3/5["));
    assert!(assert_ok(&verify(&[3, 1, 0])).contains("slh-dsa-shake-256s=3/5["));
    assert!(assert_ok(&verify(&[0, 1, 2, 3])).contains("slh-dsa-shake-256s=4/5["));
    assert_refused(&verify(&[0, 1]), 16, "slh-dsa", "2 valid SLH-DSA signature(s) from pinned keys, 3 of 5 are required");
    assert_refused(&verify(&[2]), 16, "slh-dsa", "1 valid SLH-DSA signature(s) from pinned keys, 3 of 5 are required");
    assert_refused(&verify(&[0, 1, 1]), 16, "slh-dsa", "a signer counts once");
    assert_refused(&verify(&[]), 16, "slh-dsa", "no SLH-DSA signature was given (3 of 5 pinned keys are required)");
}
