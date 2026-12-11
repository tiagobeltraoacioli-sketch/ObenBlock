//! The minisign half against signatures made by the real tools, and against
//! the minisign author's own verifier.
//!
//! * `vectors/minisign/published*`: the public key and the two signatures
//!   (legacy and prehashed) of the message `test` that the minisign author
//!   publishes in his `minisign-verify` crate.
//! * `vectors/release-v1/manifest.minisig`: made with `rsign` (rsign2 0.6.7,
//!   prehashed) from a throwaway key over the fixed manifest vector.
//! * A live run of `rsign`, when it is installed: a key generated in the
//!   test's own temporary directory signs a manifest.
//! * The differential: on random keys, messages and trusted comments, and on
//!   mutations of every signed field, `relsig::minisign` and
//!   `minisign-verify` (a dev-dependency pinned to 0.3.0; it shares no code
//!   with `ed25519-dalek`) accept and refuse the same signatures.
//!
//! Sources and digests: vectors/minisign/PROVENANCE.md.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::MinisignKey;
use relsig::minisign::{PublicKey, Signature};
use std::process::Command;

const PUBLISHED_PUB: &[u8] = include_bytes!("vectors/minisign/published.pub");
const PUBLISHED_LEGACY: &str = include_str!("vectors/minisign/published-legacy.minisig");
const PUBLISHED_PREHASHED: &str = include_str!("vectors/minisign/published-prehashed.minisig");
const PUBLISHED_MESSAGE: &[u8] = include_bytes!("vectors/minisign/published.message");
const RSIGN_PUB: &[u8] = include_bytes!("vectors/release-v1/minisign.pub");
const RSIGN_SIG: &str = include_str!("vectors/release-v1/manifest.minisig");
const RSIGN_MESSAGE: &[u8] = include_bytes!("vectors/release-v1/manifest");

/// relsig's verdict.
fn ours(public_line: &str, message: &[u8], sig_file: &str) -> bool {
    let Ok(pk) = PublicKey::from_base64(public_line) else { return false };
    let Ok(sig) = Signature::parse(sig_file.as_bytes()) else { return false };
    pk.verify(message, &sig).is_ok()
}

/// The verdict of the minisign author's verifier (legacy mode allowed, as
/// relsig allows it).
fn oracle(public_line: &str, message: &[u8], sig_file: &str) -> bool {
    let Ok(pk) = minisign_verify::PublicKey::from_base64(public_line) else { return false };
    let Ok(sig) = minisign_verify::Signature::decode(sig_file) else { return false };
    pk.verify(message, &sig, true).is_ok()
}

fn public_line(pub_file: &[u8]) -> String {
    std::str::from_utf8(pub_file).unwrap().lines().nth(1).unwrap().to_string()
}

#[test]
fn the_published_vectors_verify_in_both_modes() {
    assert_eq!(PUBLISHED_MESSAGE, b"test");
    let line = public_line(PUBLISHED_PUB);
    let pk = PublicKey::from_pub_file(PUBLISHED_PUB).unwrap();
    assert_eq!(pk.to_base64(), line);
    for (file, prehashed) in [(PUBLISHED_LEGACY, false), (PUBLISHED_PREHASHED, true)] {
        let sig = Signature::parse(file.as_bytes()).unwrap();
        assert_eq!(sig.is_prehashed(), prehashed);
        pk.verify(PUBLISHED_MESSAGE, &sig).unwrap();
        assert!(oracle(&line, PUBLISHED_MESSAGE, file));
        assert!(pk.verify(b"Test", &sig).is_err());
        assert!(!oracle(&line, b"Test", file));
    }
}

#[test]
fn the_rsign_vector_verifies() {
    let line = public_line(RSIGN_PUB);
    let pk = PublicKey::from_pub_file(RSIGN_PUB).unwrap();
    let sig = Signature::parse(RSIGN_SIG.as_bytes()).unwrap();
    assert!(sig.is_prehashed(), "rsign signs prehashed only");
    assert_eq!(relsig::minisign::key_id_text(pk.key_id()), "16D980CF3D8611D8");
    assert_eq!(sig.trusted_comment(), "relsig-test v1.0.0-vector");
    pk.verify(RSIGN_MESSAGE, &sig).unwrap();
    assert!(oracle(&line, RSIGN_MESSAGE, RSIGN_SIG));
    // One changed byte of the manifest.
    let mut other = RSIGN_MESSAGE.to_vec();
    other[20] ^= 1;
    assert!(pk.verify(&other, &sig).is_err());
    // The published key did not sign it.
    assert!(PublicKey::from_pub_file(PUBLISHED_PUB).unwrap().verify(RSIGN_MESSAGE, &sig).unwrap_err().contains("the pinned key is"));
}

/// Deterministic test stream (SplitMix64).
struct Stream(u64);
impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn with_raw(line: &str, edit: impl Fn(&mut Vec<u8>)) -> String {
    let mut raw = STANDARD.decode(line).unwrap();
    edit(&mut raw);
    STANDARD.encode(raw)
}

/// The test signer writes what both verifiers accept, in both modes; and on
/// every single-bit change of a signed field, of the key id, of the message
/// or of the public key, both verifiers refuse.
#[test]
fn the_two_verifiers_agree_on_test_signatures_and_their_mutations() {
    let mut s = Stream(0x00ED_2551_9000);
    let mut cases = 0;
    for round in 0..24 {
        let key = MinisignKey::from_seed(s.bytes(32).try_into().unwrap(), s.bytes(8).try_into().unwrap());
        let line = key.public_line();
        let message_len = (s.next() % 4000) as usize;
        let message = s.bytes(message_len);
        let comment = format!("timestamp:{}\tfile:manifest\thashed round {round}", s.next() % 2_000_000_000);
        let prehashed = round % 2 == 0;
        let file = key.sign(&message, prehashed, &comment);
        assert!(ours(&line, &message, &file), "round {round}");
        assert!(oracle(&line, &message, &file), "round {round}: the test signer does not write what minisign-verify accepts");
        let lines: Vec<&str> = file.lines().collect();
        let rebuilt = |sig_line: &str, comment_line: &str, global_line: &str| format!("{}\n{sig_line}\n{comment_line}\n{global_line}\n", lines[0]);
        let mut both_refuse = |what: &str, public: &str, msg: &[u8], sig_file: &str| {
            let (a, b) = (ours(public, msg, sig_file), oracle(public, msg, sig_file));
            assert_eq!(a, b, "round {round}: the verifiers disagree on {what}");
            assert!(!a, "round {round}: {what} was accepted");
            cases += 1;
        };
        // Key id (2..10), signature R (10..42) and S (42..74).
        for at in [2, 9, 10, 25, 41, 42, 60, 73] {
            both_refuse(&format!("signature line byte {at}"), &line, &message, &rebuilt(&with_raw(lines[1], |r| r[at] ^= 1 << (at % 8)), lines[2], lines[3]));
        }
        // Global signature.
        for at in [0, 31, 32, 63] {
            both_refuse(&format!("global signature byte {at}"), &line, &message, &rebuilt(lines[1], lines[2], &with_raw(lines[3], |r| r[at] ^= 0x10)));
        }
        // Trusted comment: changed, extended, emptied.
        both_refuse("a changed trusted comment", &line, &message, &rebuilt(lines[1], &lines[2].replace("file:manifest", "file:manifesu"), lines[3]));
        both_refuse("an extended trusted comment", &line, &message, &rebuilt(lines[1], &format!("{}x", lines[2]), lines[3]));
        both_refuse("an empty trusted comment", &line, &message, &rebuilt(lines[1], "trusted comment: ", lines[3]));
        // The message: one bit, one byte more, one byte less.
        let mut flipped = message.clone();
        if flipped.is_empty() {
            flipped.push(0);
        } else {
            let at = (s.next() as usize) % flipped.len();
            flipped[at] ^= 0x04;
        }
        both_refuse("a changed message", &line, &flipped, &file);
        let mut longer = message.clone();
        longer.push(b'\n');
        both_refuse("a longer message", &line, &longer, &file);
        // The mode relabelled (the algorithm bytes are not signed).
        both_refuse("the other mode's label", &line, &message, &rebuilt(&with_raw(lines[1], |r| r[1] ^= 0x20), lines[2], lines[3]));
        // Another key, and this key under another key id.
        let other = MinisignKey::from_seed(s.bytes(32).try_into().unwrap(), s.bytes(8).try_into().unwrap());
        both_refuse("another key", &other.public_line(), &message, &file);
        both_refuse("another key id on the public key", &with_raw(&line, |r| r[5] ^= 1), &message, &file);
        // The other key's signature with this key's id.
        let foreign = other.sign(&message, prehashed, &comment);
        let foreign_lines: Vec<&str> = foreign.lines().collect();
        let key_id: Vec<u8> = STANDARD.decode(&line).unwrap()[2..10].to_vec();
        let relabelled = with_raw(foreign_lines[1], |r| r[2..10].copy_from_slice(&key_id));
        both_refuse("another key's signature under this key id", &line, &message, &format!("{}\n{relabelled}\n{}\n{}\n", foreign_lines[0], foreign_lines[2], foreign_lines[3]));
    }
    assert_eq!(cases, 24 * 21, "21 refusals per round");
}

fn find_rsign() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).map(|d| d.join("rsign")).collect()).unwrap_or_default();
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(std::path::Path::new(&home).join(".cargo/bin/rsign"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// A live signature: `rsign` generates a throwaway key inside this test's
/// temporary directory (its HOME is pointed there too, so no real key store
/// can be touched), signs a manifest, and relsig verifies it.
#[test]
fn a_live_rsign_signature_verifies() {
    let Some(rsign) = find_rsign() else {
        common::skipped("a_live_rsign_signature_verifies", "rsign is not installed (cargo install rsign2); the committed rsign vector is still checked");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let message = common::manifest_of(&common::make_release_dir(dir), "obenblock", "live-rsign").to_bytes();
    let manifest = common::put(dir, "manifest", &message);
    let run = |args: &[&str]| {
        let out = Command::new(&rsign).args(args).env("HOME", dir).current_dir(dir).stdin(std::process::Stdio::null()).output().unwrap();
        assert!(out.status.success(), "rsign {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["generate", "-W", "-p", "minisign.pub", "-s", "throwaway.key"]);
    run(&["sign", "-W", "-s", "throwaway.key", "-x", "manifest.minisig", "-t", "obenblock live-rsign", common::s(&manifest)]);
    let pk = PublicKey::from_pub_file(&std::fs::read(dir.join("minisign.pub")).unwrap()).unwrap();
    let sig_file = std::fs::read_to_string(dir.join("manifest.minisig")).unwrap();
    let sig = Signature::parse(sig_file.as_bytes()).unwrap();
    assert!(sig.is_prehashed());
    assert_eq!(sig.trusted_comment(), "obenblock live-rsign");
    pk.verify(&message, &sig).unwrap();
    assert!(oracle(&pk.to_base64(), &message, &sig_file));
    let mut other = message.clone();
    *other.last_mut().unwrap() = b' ';
    assert!(pk.verify(&other, &sig).is_err());
}
