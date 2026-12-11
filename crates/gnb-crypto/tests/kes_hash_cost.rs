//! Sizes and measured cost of the witness key version 2 (Falcon-1024 AND a
//! hash-based one-time signature, `core::kes_hash`) against version 1
//! (hybrid ML-DSA-65 ‖ Falcon-1024 leaves, `core::kes`): the numbers of
//! `docs/DESIGN-powit-kes-hash.md` §9 and §11.
//!
//! * `sizes_fit_every_limit` (always run): the wire sizes of a vote, an
//!   exit, a rejoin, PoCI evidence and a certificate entry for both key
//!   versions at the default depth's signature layout, and every limit they
//!   meet.
//! * `verification_stays_within_bound` (always run): a regression bound on
//!   the verification time.
//! * `measure_costs` (`--ignored --nocapture`): prints sizes and timings.
//!   For production numbers build in release: `cargo test --release -p
//!   gnb-crypto --test kes_hash_cost -- --ignored --nocapture` (a dev build
//!   optimizes the hash crates only; the Falcon C code and this crate are
//!   unoptimized there). `KES_HASH_FULL_KEYGEN=1` also generates one whole
//!   key at depth 12.

use std::time::{Duration, Instant};

use gnb_crypto::core::hashsig;
use gnb_crypto::core::kes::{self, KesSigner};
use gnb_crypto::core::kes_hash::{self, KesHashSigner};
use gnb_crypto::core::liveness::MAX_EXITS_PER_BLOCK;
use gnb_crypto::core::powit::poci::{self, PociEvidence, MAX_REJOINS_PER_BLOCK, OBB_MAINNET_POCI, OBB_REGTEST_POCI};
use gnb_crypto::core::powit::{Attestation, Checkpoint, WitnessExit, WitnessRejoin};
use gnb_crypto::core::{ChainId, MAX_BLOCK_SIZE};

const REG: u32 = ChainId::ObenBlockRegtest.to_u32();
const PP: poci::PociParams = OBB_REGTEST_POCI;
/// `node::network::MAX_WIRE_POWIT_ITEM` (the node crate is not a dependency
/// of this one; `node/tests/kes_hash_node.rs` checks the real constant).
const MAX_WIRE_POWIT_ITEM: usize = 40 * 1024;

fn time<T>(n: u32, mut f: impl FnMut() -> T) -> Duration {
    let start = Instant::now();
    for _ in 0..n {
        std::hint::black_box(f());
    }
    start.elapsed() / n
}

fn cp(height: u64, tag: u8) -> Checkpoint {
    Checkpoint { height, hash: [tag; 32] }
}

struct Sizes {
    leaf_pk: usize,
    sig_field: usize,
    vote: usize,
    exit: usize,
    rejoin: usize,
    evidence: usize,
    cert_entry: usize,
}

/// Sizes at depth `d` from objects signed at depth `signed_d`: a deeper key
/// adds 32 bytes per level to each tree's path and nothing else.
fn at_depth(s: &Sizes, signed_d: u8, d: u8, trees: usize) -> Sizes {
    let extra = (d - signed_d) as usize * 32 * trees;
    Sizes {
        leaf_pk: s.leaf_pk, sig_field: s.sig_field + if trees == 2 { (d - signed_d) as usize * 32 } else { 0 },
        vote: s.vote + extra, exit: s.exit + extra, rejoin: s.rejoin + extra, evidence: s.evidence + 2 * extra,
        cert_entry: s.cert_entry + extra,
    }
}

fn sizes_of(vote: &Attestation, other: &Attestation, exit: &WitnessExit, rejoin: &WitnessRejoin) -> Sizes {
    let ev_wire = PociEvidence { config_id: [1; 32], a: vote.clone(), b: other.clone() }.to_wire_bytes();
    let mut sig_wire = Vec::new();
    vote.sig.write_wire(&mut sig_wire);
    Sizes {
        leaf_pk: vote.sig.leaf_pk.len(),
        sig_field: vote.sig.sig.len(),
        vote: vote.to_wire_bytes().len(),
        exit: exit.to_wire_bytes().len(),
        rejoin: rejoin.to_wire_bytes().len(),
        evidence: ev_wire.len(),
        // A certificate lists, per voter, the key (depth byte and root) and
        // the signature.
        cert_entry: 1 + 32 + sig_wire.len(),
    }
}

const D: u8 = 3;

fn v2_objects() -> (KesHashSigner, Attestation, Attestation, WitnessExit, WitnessRejoin) {
    let mut s = KesHashSigner::generate(REG, D, [0x61; 32], |_| {}).unwrap();
    let config = [1u8; 32];
    let a = s.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).unwrap();
    let b = s.sign_vote(REG, &config, cp(0, 0), cp(10, 2)).unwrap();
    let (x, r) = (s.sign_exit(REG).unwrap(), s.sign_rejoin(REG).unwrap());
    (s, a, b, x, r)
}

fn v1_objects() -> (KesSigner, Attestation, Attestation, WitnessExit, WitnessRejoin) {
    let s = KesSigner::generate(D, [0x61; 32], |_| {}).unwrap();
    let config = [1u8; 32];
    let a = Attestation::sign_v3(REG, &config, cp(0, 0), cp(5, 1), &s).unwrap();
    let b = Attestation::sign_v3(REG, &config, cp(0, 0), cp(10, 2), &s).unwrap();
    let (x, r) = (WitnessExit::sign(REG, &s).unwrap(), WitnessRejoin::sign(REG, &s).unwrap());
    (s, a, b, x, r)
}

fn section(s: &Sizes) -> usize {
    OBB_MAINNET_POCI.max_attestations_per_block as usize * s.vote
        + OBB_MAINNET_POCI.max_evidence_per_block as usize * s.evidence
        + MAX_EXITS_PER_BLOCK * s.exit
        + MAX_REJOINS_PER_BLOCK * s.rejoin
}

fn print(label: &str, s: &Sizes) {
    println!("{label}: leaf pk {} B, sig field {} B, vote {} B, exit {} B, rejoin {} B, evidence {} B, certificate entry {} B, \
              full PoWit items of a block {} B",
             s.leaf_pk, s.sig_field, s.vote, s.exit, s.rejoin, s.evidence, s.cert_entry, section(s));
}

#[test]
fn sizes_fit_every_limit() {
    let (_s2, a2, b2, x2, r2) = v2_objects();
    let (_s1, a1, b1, x1, r1) = v1_objects();
    let (small2, small1) = (sizes_of(&a2, &b2, &x2, &r2), sizes_of(&a1, &b1, &x1, &r1));
    // The layout of the version 2 signature field.
    let (falcon_sig, _, sig_xmss) = kes_hash::decode_sig(&a2.sig.sig, D).unwrap();
    assert_eq!(small2.sig_field, 2 + falcon_sig.len() + 32 + sig_xmss.len());
    assert_eq!(sig_xmss.len(), hashsig::WOTS_SIG_LEN + (D as usize + 4) * 32);
    assert_eq!(hashsig::WOTS_SIG_LEN, 2_144);
    assert_eq!(small2.leaf_pk, 1_793);
    assert!(falcon_sig.len() <= gnb_secret::pq::FALCON1024_SIGNATURE_BYTES);

    for d in [12u8, 16] {
        let (v2, v1) = (at_depth(&small2, D, d, 2), at_depth(&small1, D, d, 1));
        print(&format!("version 2, depth {d}"), &v2);
        print(&format!("version 1, depth {d}"), &v1);
        // The KES container's own limits (`kes::KesSignature::read_wire`).
        assert!(v2.leaf_pk <= kes::MAX_LEAF_PK_LEN && v2.sig_field <= kes::MAX_LEAF_SIG_LEN);
        assert!(d <= kes::MAX_DEPTH);
        // One relayed PoWit item (vote, exit, rejoin or evidence).
        for item in [v2.vote, v2.exit, v2.rejoin, v2.evidence] {
            assert!(item <= MAX_WIRE_POWIT_ITEM, "{item}");
        }
        // Every version 2 object is smaller than its version 1 counterpart,
        // so a count limit that holds for version 1 holds for version 2:
        // a block's votes, evidence, exits and rejoins, and a certificate.
        assert!(v2.vote < v1.vote && v2.exit < v1.exit && v2.rejoin < v1.rejoin && v2.evidence < v1.evidence);
        assert!(v2.cert_entry < v1.cert_entry);
        // A block full of version 2 items leaves most of the block to
        // transactions (the template subtracts the section's real bytes).
        assert!(section(&v2) < section(&v1) && section(&v1) < MAX_BLOCK_SIZE / 2);
    }
    // The compile-time bound of `kes_hash` at the deepest key and the longest
    // Falcon signature.
    assert!(kes_hash::sig_len(16, gnb_secret::pq::FALCON1024_SIGNATURE_BYTES) <= kes::MAX_LEAF_SIG_LEN);
}

/// A regression bound, not a benchmark: one version 2 verification is about
/// 520 SHAKE256 calls and one Falcon-1024 verification. Unoptimized Falcon
/// code and this crate's debug build stay far below the bound; a verifier
/// that walked the whole tree would not.
#[test]
fn verification_stays_within_bound() {
    let (_s, a, _, _, _) = v2_objects();
    let config = [1u8; 32];
    let per = time(20, || assert!(a.verify_signature_v3(&PP, &config)));
    assert!(per < Duration::from_millis(250), "one version 2 verification took {per:?}");
}

#[test]
#[ignore = "timing probe: prints sizes and costs (cargo test --release --test kes_hash_cost -- --ignored --nocapture)"]
fn measure_costs() {
    println!("profile: {}", if cfg!(debug_assertions) { "dev (debug assertions on)" } else { "release" });
    let config = [1u8; 32];
    // Key generation: per epoch (one Falcon-1024 key pair, sixteen WOTS+
    // key pairs), measured over a depth-5 key (32 epochs), and its parts.
    let start = Instant::now();
    let mut s2 = KesHashSigner::generate(REG, 5, [0x62; 32], |_| {}).unwrap();
    let per_epoch_v2 = start.elapsed() / 32;
    let start = Instant::now();
    let s1 = KesSigner::generate(5, [0x62; 32], |_| {}).unwrap();
    let per_epoch_v1 = start.elapsed() / 32;
    let sk_seed = kes_hash::xmss_sk_seed(&[0x63; 32]);
    let subtree = time(8, || kes_hash::epoch_subtree_root(&sk_seed, 3, s2.pk_seed()));
    let falcon_keygen = time(8, || kes_hash::falcon_leaf_public(&[0x64; 32]));
    println!("keygen per epoch: version 2 {per_epoch_v2:?} (one-time subtree {subtree:?}, Falcon-1024 keygen {falcon_keygen:?}); \
              version 1 {per_epoch_v1:?}");
    println!("keygen, whole key at depth 12 (4,096 epochs), extrapolated: version 2 {:?} (hash tree {:?}), version 1 {:?}",
             per_epoch_v2 * 4096, subtree * 4096, per_epoch_v1 * 4096);
    if std::env::var("KES_HASH_FULL_KEYGEN").is_ok() {
        let start = Instant::now();
        let full = KesHashSigner::generate(ChainId::ObenBlockMainnet.to_u32(), 12, [0x65; 32], |_| {}).unwrap();
        println!("keygen, whole key at depth 12, measured: {:?} (witness id {})", start.elapsed(),
                 hex::encode(full.public().witness_id()));
        let mut full = full;
        let sign_12 = time(5, || {
            // A fresh slot each time would spend one-time keys; the same
            // vote again reproduces the one-time signature.
            full.sign_vote(ChainId::ObenBlockMainnet.to_u32(), &config, cp(0, 0), cp(60, 1)).unwrap()
        });
        let a = full.sign_vote(ChainId::ObenBlockMainnet.to_u32(), &config, cp(0, 0), cp(60, 1)).unwrap();
        println!("depth 12: sign {sign_12:?}; vote {} B, sig field {} B", a.to_wire_bytes().len(), a.sig.sig.len());
        let _on = gnb_crypto::core::activation_kes_hash::scoped_override(0);
        let verify_12 = time(200, || assert!(a.verify_signature_v3(&OBB_MAINNET_POCI, &config)));
        println!("depth 12: verify {verify_12:?}");
    }

    // Signing and verification (depth 5; the depth adds one hash per level
    // to verification and a recomputation of the upper trees to signing).
    let a2 = s2.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).unwrap();
    let a1 = Attestation::sign_v3(REG, &config, cp(0, 0), cp(5, 1), &s1).unwrap();
    let sign_v2 = time(10, || s2.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).unwrap());
    let sign_v1 = time(10, || Attestation::sign_v3(REG, &config, cp(0, 0), cp(5, 1), &s1).unwrap());
    let verify_v2 = time(200, || assert!(a2.verify_signature_v3(&PP, &config)));
    let verify_v1 = time(200, || assert!(a1.verify_signature_v3(&PP, &config)));
    let msg = poci::attestation_message_v3(REG, &config, &a2.witness, &a2.source, &a2.target);
    let duty = kes_hash::Duty::vote(&PP, 5).unwrap();
    let hash_half = time(200, || kes_hash::verify_hash_half(REG, &a2.witness, duty.epoch, duty.slot, &msg, &a2.sig).unwrap().len());
    println!("sign one vote: version 2 {sign_v2:?}, version 1 {sign_v1:?}");
    println!("verify one vote: version 2 {verify_v2:?} (hash half {hash_half:?}), version 1 {verify_v1:?}; ratio {:.2}",
             verify_v2.as_secs_f64() / verify_v1.as_secs_f64());
    println!("a block's 32 votes: version 2 {:?}, version 1 {:?}", verify_v2 * 32, verify_v1 * 32);

    let (_s2, a, b, x, r) = v2_objects();
    let (_s1, a1, b1, x1, r1) = v1_objects();
    print("version 2, depth 12", &at_depth(&sizes_of(&a, &b, &x, &r), D, 12, 2));
    print("version 1, depth 12", &at_depth(&sizes_of(&a1, &b1, &x1, &r1), D, 12, 1));
}
