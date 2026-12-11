//! Shared helpers of the integration tests.
//!
//! relsig only VERIFIES minisign signatures; signing the Ed25519 half is the
//! owner's tool's job. The tests need that half too, so [`MinisignKey`] is a
//! minisign signer written for tests only (`ed25519-dalek`'s signer, the
//! minisign file format). `tests/minisign_vectors.rs` checks its output
//! against the minisign author's own verifier and its format against
//! signatures made by the real tools.
#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use relsig::keyset::{Keyset, PinnedKey};
use relsig::manifest::Manifest;
use relsig::sigfile::SignatureFile;
use relsig::{minisign, slh};

/// A throwaway minisign (Ed25519) signing key.
pub struct MinisignKey {
    signing: SigningKey,
    key_id: [u8; 8],
}

impl MinisignKey {
    /// The key of `seed` with the given key id.
    pub fn from_seed(seed: [u8; 32], key_id: [u8; 8]) -> Self {
        MinisignKey { signing: SigningKey::from_bytes(&seed), key_id }
    }

    /// A fresh random key.
    pub fn random() -> Self {
        let mut seed = [0u8; 32];
        let mut key_id = [0u8; 8];
        OsRng.fill_bytes(&mut seed);
        OsRng.fill_bytes(&mut key_id);
        Self::from_seed(seed, key_id)
    }

    /// The base64 line of the public key: `"Ed" ‖ key id ‖ public key`.
    pub fn public_line(&self) -> String {
        let mut raw = b"Ed".to_vec();
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(self.signing.verifying_key().as_bytes());
        STANDARD.encode(raw)
    }

    /// The contents of the `.pub` file.
    pub fn pub_file(&self) -> String {
        format!("untrusted comment: minisign public key {}\n{}\n", minisign::key_id_text(&self.key_id), self.public_line())
    }

    /// The pinned form of the public key.
    pub fn public_key(&self) -> minisign::PublicKey {
        minisign::PublicKey::from_base64(&self.public_line()).unwrap()
    }

    /// The contents of a `.minisig` file over `message`: prehashed (`ED`, the
    /// signature is over BLAKE2b-512 of the message) or legacy (`Ed`).
    pub fn sign(&self, message: &[u8], prehashed: bool, trusted_comment: &str) -> String {
        let signature = if prehashed {
            self.signing.sign(&Blake2b512::digest(message))
        } else {
            self.signing.sign(message)
        };
        let mut raw = if prehashed { b"ED".to_vec() } else { b"Ed".to_vec() };
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(&signature.to_bytes());
        let mut global = signature.to_bytes().to_vec();
        global.extend_from_slice(trusted_comment.as_bytes());
        let global = self.signing.sign(&global);
        format!(
            "untrusted comment: signature from a relsig test key\n{}\ntrusted comment: {trusted_comment}\n{}\n",
            STANDARD.encode(raw),
            STANDARD.encode(global.to_bytes())
        )
    }
}

/// A throwaway SLH-DSA signer: a label and a key pair.
pub struct Signer256 {
    pub label: String,
    pub public: slh::PublicKey,
    pub secret: slh::SecretKey,
}

impl Signer256 {
    /// The signer of the three seeds `[tag; 32]`, `[tag ^ 0x55; 32]`,
    /// `[tag ^ 0xaa; 32]` (fixed keys: fast to make, the same in every run).
    pub fn fixed(label: &str, tag: u8) -> Self {
        let (public, secret) = slh::keypair_from_seeds(&[tag; 32], &[tag ^ 0x55; 32], &[tag ^ 0xaa; 32]);
        Signer256 { label: label.into(), public, secret }
    }

    /// A fresh random signer.
    pub fn random(label: &str) -> Self {
        let (public, secret) = slh::generate_keypair().unwrap();
        Signer256 { label: label.into(), public, secret }
    }

    /// The pinned form of this signer's key.
    pub fn pinned(&self) -> PinnedKey {
        PinnedKey { label: self.label.clone(), public_key: self.public }
    }

    /// The bytes of a signature file of this signer over `message` for
    /// `project` (hedged, as the tool signs).
    pub fn sign(&self, message: &[u8], project: &str) -> Vec<u8> {
        let signature = slh::sign(&self.secret, message, &slh::context(project).unwrap()).unwrap();
        SignatureFile::encode(&self.public, &signature).unwrap()
    }

    /// The same with the deterministic variant (`opt_rand = PK.seed`).
    pub fn sign_deterministic(&self, message: &[u8], project: &str) -> Vec<u8> {
        let pk_seed: [u8; slh::N] = self.public[..slh::N].try_into().unwrap();
        let signature = slh::sign_with_randomness(&self.secret, message, &slh::context(project).unwrap(), &pk_seed).unwrap();
        SignatureFile::encode(&self.public, &signature).unwrap()
    }
}

/// A test that needs an external tool that is missing: say so on standard
/// error and let the caller return; with `RELSIG_REQUIRE_TOOLS=1` (the CI
/// job) fail instead, so a skipped test cannot pass for a run one.
pub fn skipped(test: &str, why: &str) {
    if std::env::var_os("RELSIG_REQUIRE_TOOLS").is_some_and(|v| v == "1") {
        panic!("{test}: {why} (RELSIG_REQUIRE_TOOLS=1: not skipped)");
    }
    eprintln!("SKIPPED {test}: {why}");
}

/// The path of the `relsig` binary built for this test run.
pub fn relsig_bin() -> &'static str {
    env!("CARGO_BIN_EXE_relsig")
}

/// Run `relsig` with `args`; standard input is closed (no prompt can block).
pub fn relsig(args: &[&str]) -> Output {
    Command::new(relsig_bin()).args(args).stdin(std::process::Stdio::null()).output().expect("the relsig binary runs")
}

/// Standard output of a run, as text.
pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Standard error of a run, as text.
pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Assert a run was refused with exit status `status`, and that its last
/// line on standard error is the one-line reason of class `class` holding
/// `needle`. Returns that line.
pub fn assert_refused(output: &Output, status: i32, class: &str, needle: &str) -> String {
    let err = stderr(output);
    assert_eq!(output.status.code(), Some(status), "exit status; stdout: {} stderr: {err}", stdout(output));
    let line = err.lines().last().unwrap_or("").to_string();
    assert!(line.starts_with(&format!("relsig: refused [{class}]: ")), "the reason line: {line:?}");
    assert!(line.contains(needle), "{line:?} does not hold {needle:?}");
    assert!(!stdout(output).contains("relsig: OK"), "a refused run printed OK");
    line
}

/// Assert a run succeeded. Returns its standard output.
pub fn assert_ok(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(0), "stdout: {} stderr: {}", stdout(output), stderr(output));
    stdout(output)
}

/// `path` as `&str`.
pub fn s(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// Write `bytes` to `dir/name` and return the path.
pub fn put(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, bytes).unwrap();
    path
}

/// A small release directory at `dir/release` with three files.
pub fn make_release_dir(dir: &Path) -> PathBuf {
    let release = dir.join("release");
    put(&release, "obenblock-release-test.tar.gz", b"\x1f\x8b not really a tarball, only test bytes\n");
    put(&release, "host/install.sh", b"#!/usr/bin/env bash\necho test\n");
    put(&release, "SHA256SUMS", b"0000  obenblock-release-test.tar.gz\n");
    release
}

/// Commit id used by the tests.
pub const COMMIT: &str = "2f26548000000000000000000000000000000001";
/// Creation time used by the tests.
pub const CREATED: &str = "2026-12-10T12:00:00Z";

/// The manifest of `release_dir` for `project` and `release`.
pub fn manifest_of(release_dir: &Path, project: &str, release: &str) -> Manifest {
    Manifest::from_dir(release_dir, project, release, COMMIT, CREATED).unwrap()
}

/// The bytes of a key-set file.
pub fn keyset_bytes(project: &str, minisign: &MinisignKey, threshold: usize, signers: &[&Signer256]) -> Vec<u8> {
    Keyset::build(project, minisign.public_key(), threshold, signers.iter().map(|s| s.pinned()).collect()).unwrap().to_bytes()
}
