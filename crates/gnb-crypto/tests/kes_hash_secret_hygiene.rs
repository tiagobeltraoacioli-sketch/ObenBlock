//! CRY-4 for the witness key version 2 (`core::kes_hash`): key generation,
//! signing, the epoch step and rebuilding a signer from stored state leave no
//! secret in dead stack frames. The technique and the two helpers are those
//! of `tests/secret_hygiene.rs`, which covers version 1 (`core::kes`); that
//! file's source scan (`no_production_code_creates_a_pqcrypto_secret_key`)
//! already walks `core/kes_hash.rs` and `core/hashsig.rs`.
//!
//! What is looked for after each operation:
//!
//! * the root seed and every epoch seed the operation handled;
//! * the hybrid key generation seed of the epoch and the secret parts of
//!   the hybrid ML-DSA-65 ‖ Falcon-1024 secret key it gives;
//! * the epoch's `SK.seed` of the one-time tree;
//! * after signing, the WOTS+ secret values of the one-time key that signed
//!   (`PRF(PK.seed, SK.seed, ADRS)`, FIPS 205 Algorithm 6 line 5) on every
//!   chain whose digit is not 0 (on a chain with digit 0 the signature
//!   itself is that value).

use gnb_crypto::core::hashsig::{self, Adrs, Node};
use gnb_crypto::core::kes_hash::{self, Duty, KesHashSigner};
use gnb_crypto::core::powit::poci::{self, OBB_REGTEST_POCI as PP};
use gnb_crypto::core::powit::Checkpoint;
use gnb_crypto::core::ChainId;
use gnb_crypto::crypto::{self, SecretBytes};
use gnb_secret::test_support::{dead_stack_below_caller, residue, RESIDUE_WINDOW};
use sha3::digest::{ExtendableOutput, Update};
use sha3::Shake256;

const REG: u32 = ChainId::ObenBlockRegtest.to_u32();

/// The secret parts of an enveloped hybrid secret key (as
/// `tests/secret_hygiene.rs`): the ML-DSA-65 key seed `K` and
/// `s1 ‖ s2 ‖ t0`, and the Falcon-1024 `f ‖ g ‖ F`.
fn secret_parts(sk: &[u8]) -> Vec<&[u8]> {
    assert_eq!(sk.len(), crypto::HYBRID_SECRET_KEY_LEN);
    let m = crypto::SUITE_HEADER_LEN;
    let f = m + crypto::MLDSA_SECRET_LEN;
    vec![&sk[m + 32..m + 64], &sk[m + 128..f], &sk[f + 1..]]
}

fn assert_no_residue(stack: &[u8], what: &str, parts: &[&[u8]]) {
    // `residue` skips windows of one repeated byte: a secret made only of
    // such windows could never be found.
    for (p, part) in parts.iter().enumerate() {
        assert!(part.windows(RESIDUE_WINDOW).any(|w| w.iter().any(|&b| b != w[0])),
            "{what}: secret part {p} has no window `residue` can look for (degenerate fixture)");
    }
    let hits: Vec<_> = parts.iter().enumerate()
        .flat_map(|(p, s)| residue(stack, s).into_iter().map(move |h| (p, h)))
        .collect();
    assert!(hits.is_empty(),
        "{what}: {} windows of the secret are in dead stack frames, first (part, (offset, depth)): {:?}",
        hits.len(), &hits[..hits.len().min(8)]);
}

/// The WOTS+ secret value of chain `i` of the one-time key `leaf`:
/// `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 256)`
/// with the `WOTS_PRF` address of that key pair and chain (FIPS 205
/// Algorithm 6 lines 1 to 5, §11.1), computed here from the standard's text.
fn wots_secret(pk_seed: &Node, sk_seed: &Node, leaf: u32, i: u32) -> Node {
    let mut adrs = Adrs::new(0, 0);
    adrs.set_type_and_clear(hashsig::WOTS_PRF);
    adrs.set_key_pair_address(leaf);
    adrs.set_chain_address(i);
    let mut out = [0u8; 32];
    let mut s = Shake256::default();
    s.update(pk_seed);
    s.update(adrs.as_bytes());
    s.update(sk_seed);
    s.finalize_xof_into(&mut out);
    out
}

/// Everything secret an epoch's seed gives: the seed, the hybrid key
/// generation seed, the hybrid secret key, `SK.seed`.
struct EpochSecrets {
    seed: Vec<u8>,
    leaf_seed: Vec<u8>,
    leaf_pk: Vec<u8>,
    leaf_sk: SecretBytes,
    sk_seed: Node,
}

impl EpochSecrets {
    fn of(seed: &[u8]) -> EpochSecrets {
        let leaf_seed = kes_hash::leaf_keygen_seed(seed).to_vec();
        let (leaf_pk, leaf_sk) = crypto::generate_keypair_from_seed_secret(&leaf_seed).unwrap();
        EpochSecrets { seed: seed.to_vec(), leaf_seed, leaf_pk, leaf_sk, sk_seed: *kes_hash::xmss_sk_seed(seed) }
    }

    fn parts(&self) -> Vec<&[u8]> {
        let mut parts = secret_parts(&self.leaf_sk);
        parts.push(&self.seed);
        parts.push(&self.leaf_seed);
        parts.push(&self.sk_seed);
        parts
    }
}

#[test]
fn key_version_2_leaves_no_secret_in_dead_stack() {
    // A root seed with no repeated-byte window.
    let bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(41).wrapping_add(13)).collect();
    let root = SecretBytes::from_slice(&bytes);
    let root_arr: &[u8; 32] = root.as_slice().try_into().unwrap();

    // ── Key generation (depth 1: two epochs) ──────────────────────────────
    gnb_secret::scrub_stack();
    let mut signer = KesHashSigner::generate(REG, 1, root_arr, |_| {}).unwrap();
    let stack = dead_stack_below_caller();
    let seed0 = signer.secret_bytes()[9..41].to_vec();
    assert_eq!(seed0, root.as_slice());
    let seed1 = kes_hash::step(root_arr).to_vec();
    let (e0, e1) = (EpochSecrets::of(&seed0), EpochSecrets::of(&seed1));
    assert_no_residue(&stack, "KesHashSigner::generate, epoch 0", &e0.parts());
    assert_no_residue(&stack, "KesHashSigner::generate, epoch 1", &e1.parts());
    // The fixture is the key: these secrets are the ones the trees commit to.
    assert_eq!(signer.leaves(), &[kes_hash::leaf_hash(&e0.leaf_pk), kes_hash::leaf_hash(&e1.leaf_pk)][..]);
    assert_eq!(signer.subtree_roots()[1], kes_hash::epoch_subtree_root(&e1.sk_seed, 1, signer.pk_seed()));
    let pk_seed = *signer.pk_seed();

    // ── Signing a vote (epoch 0, slot 1) ──────────────────────────────────
    let config = [7u8; 32];
    let (source, target) = (Checkpoint { height: 0, hash: [1; 32] }, Checkpoint { height: 5, hash: [2; 32] });
    gnb_secret::scrub_stack();
    let vote = signer.sign_vote(REG, &config, source, target).unwrap();
    let stack = dead_stack_below_caller();
    assert!(vote.verify_signature_v3(&PP, &config));
    assert_eq!(vote.sig.leaf_pk, e0.leaf_pk, "the derived hybrid key is the one that signed");
    let msg = poci::attestation_message_v3(REG, &config, &vote.witness, &source, &target);
    let leaf = Duty::vote(&PP, 5).unwrap().leaf() as u32;
    assert_eq!(leaf, 1);
    let digits = hashsig::wots_digits(&msg);
    let wots: Vec<Node> = (0..hashsig::LEN as u32).filter(|i| digits[*i as usize] != 0)
        .map(|i| wots_secret(&pk_seed, &e0.sk_seed, leaf, i)).collect();
    assert!(wots.len() > hashsig::LEN / 2, "most chains have a nonzero digit");
    // The secret values are the key's: chain 0, walked to its digit, is the
    // signature's first value.
    {
        let mut a = Adrs::new(0, 0);
        a.set_type_and_clear(hashsig::WOTS_HASH);
        a.set_key_pair_address(leaf);
        a.set_chain_address(0);
        let (_, _, sig_xmss) = kes_hash::decode_sig(&vote.sig.sig, 1).unwrap();
        let start = wots_secret(&pk_seed, &e0.sk_seed, leaf, 0);
        assert_eq!(&hashsig::chain(&start, 0, u32::from(digits[0]), &pk_seed, &a)[..], &sig_xmss[..32]);
    }
    let mut parts = e0.parts();
    parts.extend(wots.iter().map(|w| &w[..]));
    assert_no_residue(&stack, "KesHashSigner::sign_vote", &parts);

    // ── Exit and rejoin (the other two duties) ────────────────────────────
    gnb_secret::scrub_stack();
    let exit = signer.sign_exit(REG).unwrap();
    let rejoin = signer.sign_rejoin(REG).unwrap();
    let stack = dead_stack_below_caller();
    assert!(exit.verify_signature(REG) && rejoin.verify_signature(REG));
    assert_no_residue(&stack, "KesHashSigner::sign_exit / sign_rejoin", &e0.parts());

    // ── The epoch step ────────────────────────────────────────────────────
    gnb_secret::scrub_stack();
    signer.evolve_to(1).unwrap();
    let stack = dead_stack_below_caller();
    assert_eq!(&signer.secret_bytes()[9..41], &seed1[..]);
    // Forward security: the erased seed is nowhere, nor is the new one.
    assert_no_residue(&stack, "KesHashSigner::evolve_to", &[&seed0[..], &seed1[..]]);

    // ── Rebuilding a signer from stored state (a key file being opened) ───
    let state = signer.secret_bytes();
    let (leaves, subtree_roots, public) = (signer.leaves().to_vec(), signer.subtree_roots().to_vec(), signer.public());
    gnb_secret::scrub_stack();
    let reopened = KesHashSigner::from_parts(&state, REG, pk_seed, leaves, subtree_roots, &public);
    let stack = dead_stack_below_caller();
    let reopened = reopened.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((reopened.epoch(), reopened.public()), (1, public));
    assert_no_residue(&stack, "KesHashSigner::from_parts", &e1.parts());
}
