//! Witness key version 2: the signer, the verifier and the gates.
//!
//! Vectors against the independent reference are in
//! `tests/kes_hash_vectors.rs`; the primitive's NIST vectors in
//! `tests/acvp_slhdsa_shake256_xmss.rs`.

use super::*;
use crate::core::activation::NEVER;
use crate::core::powit::poci::{OBB_MAINNET_POCI, OBB_REGTEST_POCI};
use crate::crypto::{self, SuiteRules};

const REG: u32 = ChainId::ObenBlockRegtest.to_u32();
const OBB: u32 = ChainId::ObenBlockMainnet.to_u32();
const PP: PociParams = OBB_REGTEST_POCI;

fn signer(depth: u8, tag: u8) -> KesHashSigner {
    KesHashSigner::generate(REG, depth, [tag; 32], |_| {}).unwrap()
}

fn cp(height: u64, tag: u8) -> Checkpoint {
    Checkpoint { height, hash: [tag; 32] }
}

fn digest(tag: u8) -> [u8; 32] {
    h(&[b"kes-hash test digest", &[tag]])
}

/// A vote for `target` (source: genesis) by `s`, evolved to the target's epoch.
fn vote(s: &mut KesHashSigner, config: &[u8; 32], target: Checkpoint) -> Attestation {
    s.evolve_to(PP.epoch_of(target.height)).unwrap();
    s.sign_vote(REG, config, cp(0, 0), target).unwrap()
}

fn vote_ok(a: &Attestation, config: &[u8; 32]) -> bool {
    a.verify_signature_v3(&PP, config)
}

// ── Key version byte ─────────────────────────────────────────────────────────

#[test]
fn depth_byte_names_the_key_version() {
    let key = |depth| KesPublic { depth, root: [0; 32] };
    for d in 1..=16u8 {
        assert_eq!(key_version(&key(d)), Some(KeyVersion::V1 { depth: d }));
        assert_eq!(key_version(&key(0x80 | d)), Some(KeyVersion::V2 { depth: d }));
        assert_eq!(key_epochs(&key(d)), 1 << d);
        assert_eq!(key_epochs(&key(0x80 | d)), 1 << d);
    }
    // Everything else is no key: depth 0, depth above 16, the unused bits.
    for depth in [0u8, 17, 31, 0x20, 0x2C, 0x40, 0x4C, 0x60, 0x7F, 0x80, 0x91, 0x9F, 0xA1, 0xC1, 0xEC, 0xFF] {
        assert_eq!(key_version(&key(depth)), None, "{depth:#04x}");
        assert_eq!(key_epochs(&key(depth)), 0);
    }
    // Exactly 16 + 16 of the 256 bytes are keys.
    assert_eq!((0..=255u8).filter(|d| key_version(&key(*d)).is_some()).count(), 32);
}

#[test]
fn a_version_1_key_and_a_version_2_key_never_share_an_id_by_construction() {
    // The id hashes the depth byte, which differs in bit 7.
    let root = [9u8; 32];
    let v1 = KesPublic { depth: 2, root };
    let v2 = KesPublic { depth: VERSION_BIT | 2, root };
    assert_ne!(v1.witness_id(), v2.witness_id());
}

// ── Duties and leaves ────────────────────────────────────────────────────────

#[test]
fn duties_map_to_distinct_leaves() {
    for pp in [OBB_MAINNET_POCI, OBB_REGTEST_POCI] {
        assert!(clock_fits(&pp));
        let per_epoch = pp.epoch_len / pp.checkpoint_interval;
        let mut seen = std::collections::HashSet::new();
        for epoch in [0u64, 1, 7, 4095] {
            for k in 0..per_epoch {
                let t = pp.opening(epoch) + k * pp.checkpoint_interval;
                let d = Duty::vote(&pp, t).unwrap();
                assert_eq!((d.epoch, u64::from(d.slot), d.height), (epoch, k, t));
                assert!(u64::from(d.slot) < MAX_VOTE_SLOTS);
                assert!(seen.insert(d.leaf()), "leaf used twice");
                // Between two slots there is no vote, hence no one-time key.
                assert_eq!(Duty::vote(&pp, t + 1), None);
                assert_eq!(Duty::vote(&pp, t + pp.checkpoint_interval - 1), None);
            }
            let (x, r) = (Duty::exit(&pp, epoch).unwrap(), Duty::rejoin(&pp, epoch).unwrap());
            assert_eq!((x.slot, r.slot), (SLOT_EXIT, SLOT_REJOIN));
            assert_eq!((x.height, r.height), (pp.opening(epoch), pp.opening(epoch)));
            assert!(seen.insert(x.leaf()) && seen.insert(r.leaf()));
            assert_eq!(x.leaf() / 16, epoch);
        }
    }
    // Mainnet: 12 votes + exit + rejoin = 14 of an epoch's 16 one-time keys.
    assert_eq!(OBB_MAINNET_POCI.epoch_len / OBB_MAINNET_POCI.checkpoint_interval, 12);
}

#[test]
fn a_clock_with_more_slots_than_one_time_keys_does_not_fit() {
    let mut p = OBB_MAINNET_POCI;
    p.checkpoint_interval = 48; // 15 slots
    assert!(!clock_fits(&p));
    p.checkpoint_interval = 50; // not a whole number of slots
    assert!(!clock_fits(&p));
    p.checkpoint_interval = 0;
    assert!(!clock_fits(&p));
    assert_eq!(Duty::vote(&p, 0), None);
    // On a clock with 15 slots per epoch the fifteenth has no one-time key
    // (slot 14 is the exit's): such a vote does not exist for a version 2
    // key, it is never mapped onto another duty's key.
    p.checkpoint_interval = 48;
    assert_eq!(Duty::vote(&p, 13 * 48).map(|d| d.slot), Some(13));
    assert_eq!(Duty::vote(&p, 14 * 48), None);
    assert_eq!(Duty::vote(&p, 720).map(|d| (d.epoch, d.slot)), Some((1, 0)));
}

#[test]
fn an_epoch_no_key_reaches_is_no_duty_and_never_overflows() {
    // The epoch of an exit or a rejoin comes off the wire as 64 bits.
    assert_eq!(Duty::exit(&PP, u64::MAX), None);
    assert_eq!(Duty::rejoin(&PP, u64::MAX / 2), None);
    assert_eq!(Duty::exit(&PP, 3).map(|d| (d.epoch, d.slot, d.height)), Some((3, SLOT_EXIT, 60)));
    assert_eq!(Duty { epoch: u64::MAX, slot: 15, height: 0 }.leaf(), u64::MAX);
    let mut s2 = signer(1, 30);
    let s1 = KesSigner::generate(1, [30u8; 32], |_| {}).unwrap();
    let (x2, x1) = (s2.sign_exit(REG).unwrap(), WitnessExit::sign(REG, &s1).unwrap());
    let (r2, r1) = (s2.sign_rejoin(REG).unwrap(), WitnessRejoin::sign(REG, &s1).unwrap());
    assert!(x2.verify_signature(REG) && x1.verify_signature(REG) && r2.verify_signature(REG) && r1.verify_signature(REG));
    for epoch in [2u64, 1 << 16, u64::MAX / 20, u64::MAX / 20 + 1, u64::MAX] {
        for x in [&x2, &x1] {
            assert!(!WitnessExit { epoch, ..x.clone() }.verify_signature(REG), "exit, epoch {epoch}");
            assert!(!WitnessExit { epoch, ..x.clone() }.verify_signature(ChainId::Mainnet.to_u32()));
        }
        for r in [&r2, &r1] {
            assert!(!WitnessRejoin { epoch, ..r.clone() }.verify_signature(REG), "rejoin, epoch {epoch}");
        }
    }
    // A vote for the highest heights there are.
    let config = [1u8; 32];
    let v2 = s2.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).unwrap();
    let v1 = Attestation::sign_v3(REG, &config, cp(0, 0), cp(5, 1), &s1).unwrap();
    for height in [u64::MAX, u64::MAX - 1, u64::MAX - u64::MAX % 5] {
        for v in [&v2, &v1] {
            assert!(!vote_ok(&Attestation { target: cp(height, 1), ..v.clone() }, &config), "{height}");
        }
    }
}

// ── Sign and verify ──────────────────────────────────────────────────────────

#[test]
fn every_duty_signs_and_verifies() {
    let mut s = signer(2, 1);
    let public = s.public();
    assert_eq!(key_version(&public), Some(KeyVersion::V2 { depth: 2 }));
    let config = [7u8; 32];
    for epoch in 0..4u64 {
        for k in 0..4u64 {
            let target = cp(epoch * 20 + k * 5, 0x40 + k as u8);
            if target.height == 0 {
                continue;
            }
            let a = vote(&mut s, &config, target);
            assert_eq!(a.witness, public);
            assert_eq!(a.sig.index as u64, epoch);
            assert_eq!(a.sig.leaf_pk.len(), FALCON_PK_LEN);
            assert_eq!(a.sig.path.len(), 2);
            assert!(vote_ok(&a, &config), "epoch {epoch} slot {k}");
            // The wire format is the version 1 one.
            let wire = a.to_wire_bytes();
            let back = Attestation::read_wire(&mut std::io::Cursor::new(&wire[..])).unwrap();
            assert_eq!(back, a);
        }
        let x = s.sign_exit(REG).unwrap();
        assert!(x.verify_signature(REG), "exit of epoch {epoch}");
        let r = s.sign_rejoin(REG).unwrap();
        assert!(r.verify_signature(REG), "rejoin of epoch {epoch}");
        assert_eq!((x.epoch, r.epoch), (epoch, epoch));
    }
}

#[test]
fn signing_a_message_again_reproduces_the_hash_half() {
    let mut s = signer(1, 2);
    let config = [1u8; 32];
    let a = vote(&mut s, &config, cp(5, 1));
    let b = s.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).unwrap();
    let (fa, seed_a, xa) = decode_sig(&a.sig.sig, 1).unwrap();
    let (fb, seed_b, xb) = decode_sig(&b.sig.sig, 1).unwrap();
    assert_eq!((seed_a, xa), (seed_b, xb), "the one-time signature is deterministic");
    assert_ne!(fa, fb, "Falcon signing is randomized");
    assert!(vote_ok(&a, &config) && vote_ok(&b, &config));
    // A second signer of the same state (a restart) reproduces it too.
    let mut again = signer(1, 2);
    let c = vote(&mut again, &config, cp(5, 1));
    assert_eq!(decode_sig(&c.sig.sig, 1).unwrap().2, xa);
}

// ── One-time discipline ──────────────────────────────────────────────────────

#[test]
fn a_one_time_key_refuses_a_second_message() {
    let mut s = signer(1, 3);
    let config = [1u8; 32];
    let first = vote(&mut s, &config, cp(5, 0xA1));
    let duty = Duty::vote(&PP, 5).unwrap();
    assert_eq!(s.signed_digest(&duty), Some(poci::attestation_message_v3(REG, &config, &s.public(), &cp(0, 0), &cp(5, 0xA1))));
    // Same target height, another block: the same one-time key, another message.
    let err = s.sign_vote(REG, &config, cp(0, 0), cp(5, 0xB2)).unwrap_err();
    assert!(err.contains("already signed another message"), "{err}");
    // Another configuration or another source for the same target: refused too.
    assert!(s.sign_vote(REG, &[2u8; 32], cp(0, 0), cp(5, 0xA1)).is_err());
    assert!(s.sign_vote(REG, &config, cp(0, 9), cp(5, 0xA1)).is_err());
    // Fail closed for that key only: the other slots of the epoch still sign.
    assert!(vote_ok(&s.sign_vote(REG, &config, cp(0, 0), cp(10, 0xC3)).unwrap(), &config));
    assert!(s.sign_exit(REG).unwrap().verify_signature(REG));
    // And the first message can be signed again.
    assert_eq!(s.sign_vote(REG, &config, cp(0, 0), cp(5, 0xA1)).unwrap().target, first.target);
}

#[test]
fn the_signer_signs_duties_of_its_own_chain_epoch_and_slots_only() {
    let mut s = signer(1, 4);
    let config = [1u8; 32];
    // Another chain: every message would differ under the same one-time keys.
    assert!(s.sign_vote(OBB, &config, cp(0, 0), cp(60, 1)).unwrap_err().contains("belongs to chain"));
    assert!(s.sign_exit(OBB).is_err() && s.sign_rejoin(OBB).is_err());
    assert!(s.sign_exit(ChainId::Mainnet.to_u32()).is_err());
    // A target that is not a checkpoint slot has no one-time key.
    assert!(s.sign_vote(REG, &config, cp(0, 0), cp(6, 1)).unwrap_err().contains("checkpoint slot"));
    // A target of another epoch than the signer's.
    assert!(s.sign_vote(REG, &config, cp(0, 0), cp(25, 1)).unwrap_err().contains("epoch"));
    s.evolve_to(1).unwrap();
    assert!(s.sign_vote(REG, &config, cp(0, 0), cp(5, 1)).is_err(), "an earlier epoch's leaf is gone");
    // No seventeenth one-time key.
    assert!(s.sign_slot_for_tests(16, &digest(1)).unwrap_err().contains("no one-time key"));
    assert!(s.sign_slot_for_tests(15, &digest(1)).is_ok());
}

#[test]
fn a_key_generated_for_a_chain_without_poci_signs_nothing() {
    let mut s = KesHashSigner::generate(ChainId::Mainnet.to_u32(), 1, [5u8; 32], |_| {}).unwrap();
    assert!(s.sign_exit(ChainId::Mainnet.to_u32()).unwrap_err().contains("no PoCI"));
    assert!(s.sign_vote(ChainId::Mainnet.to_u32(), &[0; 32], cp(0, 0), cp(60, 1)).is_err());
}

// ── Exhaustion and forward security ──────────────────────────────────────────

#[test]
fn an_exhausted_key_refuses_and_nothing_verifies_beyond_it() {
    let mut s = signer(1, 6);
    let config = [1u8; 32];
    let last = vote(&mut s, &config, cp(35, 1)); // epoch 1, the last one
    assert!(vote_ok(&last, &config));
    assert_eq!(s.evolve_to(2).unwrap_err(), "kes: key exhausted; generate a new witness key");
    assert_eq!(s.epoch(), 1, "a refused step changes nothing");
    assert!(s.sign_vote(REG, &config, cp(0, 0), cp(40, 1)).is_err());
    // The same signature presented for an epoch the key does not have.
    let mut beyond = last.clone();
    beyond.target = cp(40, 1);
    beyond.sig.index = 2;
    assert!(!vote_ok(&beyond, &config));
    assert!(!verify(REG, &s.public(), 2, 0, &digest(1), &last.sig));
}

#[test]
fn evolving_erases_the_earlier_epochs() {
    let seed0 = [8u8; 32];
    let mut s = KesHashSigner::generate(REG, 2, seed0, |_| {}).unwrap();
    assert_eq!(&s.secret_bytes()[9..], &seed0[..]);
    assert_eq!(s.secret_bytes()[0], VERSION_BIT | 2);
    let seed1 = step(&seed0);
    let seed2 = step(&seed1);
    s.evolve_to(2).unwrap();
    // The state is depth ‖ epoch ‖ seed_2 and nothing else secret: seed_0
    // and seed_1, from which the earlier Falcon keys and one-time secrets
    // derive, are not in it.
    let state = s.secret_bytes();
    assert_eq!(state.len(), 41);
    assert_eq!(u64::from_le_bytes(state[1..9].try_into().unwrap()), 2);
    assert_eq!(&state[9..], &seed2[..]);
    assert!(s.evolve_to(1).unwrap_err().contains("cannot go back"));
    // The step is one-way: the state of epoch 2 gives epoch 2's secrets,
    // which are not epoch 1's.
    assert_ne!(*xmss_sk_seed(&seed2[..]), *xmss_sk_seed(&seed1[..]));
    assert_ne!(*falcon_keygen_seed(&seed2[..]), *falcon_keygen_seed(&seed1[..]));
    // A state claiming an earlier epoch with the later seed is refused: the
    // seed is checked against the trees.
    let mut rolled = s.secret_bytes().to_vec();
    rolled[1..9].copy_from_slice(&1u64.to_le_bytes());
    let err = KesHashSigner::from_parts(&rolled, REG, *s.pk_seed(), s.falcon_leaves().to_vec(),
                                        s.subtree_roots().to_vec(), &s.public()).err().unwrap();
    assert!(err.contains("not this key's seed"), "{err}");
}

#[test]
fn version_2_seeds_are_separated_from_version_1() {
    // The same 32 bytes as a version 1 and a version 2 root seed give
    // unrelated chains (other tags).
    let seed = [3u8; 32];
    let v1_next: [u8; 32] = Sha3_256::digest([&b"GNB-KES-v1/step"[..], &seed[..]].concat()).into();
    assert_ne!(*step(&seed), v1_next);
}

// ── Forgeries and substitutions ──────────────────────────────────────────────

/// Every part of a signature is bound: a change anywhere is rejected.
#[test]
fn a_forged_or_altered_leaf_is_rejected() {
    let mut s = signer(2, 9);
    let config = [1u8; 32];
    let a = vote(&mut s, &config, cp(25, 1)); // epoch 1, slot 1
    assert!(vote_ok(&a, &config));
    let (falcon_sig, _, sig_xmss) = decode_sig(&a.sig.sig, 2).unwrap();
    let (flen, xlen) = (falcon_sig.len(), sig_xmss.len());
    assert_eq!(xlen, (67 + 6) * 32);
    let offsets = [
        ("falcon length", 0), ("falcon header", 2), ("falcon nonce", 10), ("falcon body", 2 + flen - 1),
        ("PK.seed", 2 + flen), ("PK.seed end", 2 + flen + 31),
        ("first chain", 2 + flen + 32), ("a middle chain", 2 + flen + 32 + 30 * 32 + 7),
        ("a checksum chain", 2 + flen + 32 + 66 * 32), ("AUTH 0", 2 + flen + 32 + 67 * 32),
        ("AUTH 3 (epoch subtree top)", 2 + flen + 32 + 70 * 32), ("AUTH 4 (upper tree)", 2 + flen + 32 + 71 * 32),
        ("AUTH 5 (last)", 2 + flen + 32 + 72 * 32 + 31),
    ];
    for (what, at) in offsets {
        let mut bad = a.clone();
        bad.sig.sig[at] ^= 0x01;
        assert!(!vote_ok(&bad, &config), "{what}");
    }
    // The Falcon public key and its path.
    let mut bad = a.clone();
    bad.sig.leaf_pk[100] ^= 1;
    assert!(!vote_ok(&bad, &config));
    for i in 0..2 {
        let mut bad = a.clone();
        bad.sig.path[i][0] ^= 1;
        assert!(!vote_ok(&bad, &config));
    }
    // Lengths: one byte more or less anywhere is not a signature.
    let mut bad = a.clone();
    bad.sig.sig.push(0);
    assert!(!vote_ok(&bad, &config));
    let mut bad = a.clone();
    bad.sig.sig.pop();
    assert!(!vote_ok(&bad, &config));
    let mut bad = a.clone();
    bad.sig.path.push([0; 32]);
    assert!(!vote_ok(&bad, &config));
    let mut bad = a.clone();
    bad.sig.path.pop();
    assert!(!vote_ok(&bad, &config));
    let mut bad = a.clone();
    bad.sig.leaf_pk.push(0);
    assert!(!vote_ok(&bad, &config));
    let mut bad = a.clone();
    bad.sig.sig.clear();
    assert!(!vote_ok(&bad, &config));
    // A one-time signature made of random bytes.
    let mut forged = a.clone();
    let start = 2 + flen + 32;
    for (i, b) in forged.sig.sig[start..start + 67 * 32].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    assert!(!vote_ok(&forged, &config));
    // A Falcon signature that is valid, but in the padded encoding the
    // canonical rule refuses, is covered by `falcon::verify_canonical`; one
    // that is simply absent:
    let (_, pk_seed, sig_xmss) = decode_sig(&a.sig.sig, 2).unwrap();
    let mut none = a.clone();
    none.sig.sig = encode_sig(&[], &pk_seed, sig_xmss);
    assert!(!vote_ok(&none, &config));
}

/// A vote must be signed by the leaf of its target's epoch and slot: the
/// Falcon leaf of that epoch AND the one-time key of that slot.
#[test]
fn the_leaf_of_another_epoch_or_slot_is_rejected() {
    let mut s = signer(2, 10);
    let config = [1u8; 32];
    let public = s.public();
    let m = digest(1);
    // The same digest signed by slot 1 of epoch 1 and slot 1 of epoch 2.
    s.evolve_to(1).unwrap();
    let e1 = s.sign_slot_for_tests(1, &m).unwrap();
    s.evolve_to(2).unwrap();
    let e2 = s.sign_slot_for_tests(1, &m).unwrap();
    assert!(verify(REG, &public, 1, 1, &m, &e1) && verify(REG, &public, 2, 1, &m, &e2));
    // Presented for the other epoch, or for another slot of its own.
    assert!(!verify(REG, &public, 2, 1, &m, &e1));
    assert!(!verify(REG, &public, 1, 1, &m, &e2));
    for slot in (0..16u8).filter(|s| *s != 1) {
        assert!(!verify(REG, &public, 1, slot, &m, &e1), "slot {slot}");
    }
    // Relabelled: epoch 1's signature with epoch 2's index.
    let mut relabelled = e1.clone();
    relabelled.index = 2;
    assert!(!verify(REG, &public, 2, 1, &m, &relabelled) && !verify(REG, &public, 1, 1, &m, &relabelled));
    // Mixed halves: epoch 2's Falcon leaf with epoch 1's one-time
    // signature, and the reverse. Each half is valid for its own epoch.
    let (f1, seed, x1) = decode_sig(&e1.sig, 2).unwrap();
    let (f2, _, x2) = decode_sig(&e2.sig, 2).unwrap();
    let mixed_a = KesSignature { sig: encode_sig(f2, &seed, x1), ..e2.clone() };
    let mixed_b = KesSignature { sig: encode_sig(f1, &seed, x2), ..e1.clone() };
    for epoch in [1, 2] {
        assert!(!verify(REG, &public, epoch, 1, &m, &mixed_a));
        assert!(!verify(REG, &public, epoch, 1, &m, &mixed_b));
    }
    // Through the consensus entry point: a vote whose target is in epoch 2
    // carrying the signature of epoch 1's leaf.
    let mut t = signer(2, 10);
    let early = vote(&mut t, &config, cp(25, 1));
    let mut late = early.clone();
    late.target = cp(45, 1);
    assert!(vote_ok(&early, &config) && !vote_ok(&late, &config));
}

#[test]
fn a_substituted_authentication_path_is_rejected() {
    let mut s = signer(2, 11);
    let public = s.public();
    let m = digest(2);
    s.evolve_to(1).unwrap();
    let a = s.sign_slot_for_tests(0, &m).unwrap();
    let b = s.sign_slot_for_tests(1, &m).unwrap(); // sibling leaf, same epoch
    let c = s.sign_slot_for_tests(8, &m).unwrap(); // other half of the epoch subtree
    s.evolve_to(3).unwrap();
    let d = s.sign_slot_for_tests(0, &m).unwrap(); // another epoch
    let wots = 67 * 32;
    let (fa, seed, xa) = decode_sig(&a.sig, 2).unwrap();
    for other in [&b, &c, &d] {
        let (_, _, xo) = decode_sig(&other.sig, 2).unwrap();
        // a's one-time signature under the other leaf's whole path.
        let grafted = [&xa[..wots], &xo[wots..]].concat();
        assert!(!verify(REG, &public, 1, 0, &m, &KesSignature { sig: encode_sig(fa, &seed, &grafted), ..a.clone() }));
        // One level of the other path at a time, where the two differ.
        for level in 0..6 {
            let (at, mut one) = (wots + level * 32, xa.to_vec());
            if xa[at..at + 32] == xo[at..at + 32] {
                continue;
            }
            one[at..at + 32].copy_from_slice(&xo[at..at + 32]);
            assert!(!verify(REG, &public, 1, 0, &m, &KesSignature { sig: encode_sig(fa, &seed, &one), ..a.clone() }),
                    "level {level}");
        }
    }
    // The Falcon tree's path of another epoch.
    let swapped = KesSignature { path: d.path.clone(), ..a.clone() };
    assert!(!verify(REG, &public, 1, 0, &m, &swapped));
    // Sanity: the untouched signatures verify.
    assert!(verify(REG, &public, 1, 0, &m, &a) && verify(REG, &public, 1, 1, &m, &b));
    assert!(verify(REG, &public, 1, 8, &m, &c) && verify(REG, &public, 3, 0, &m, &d));
}

#[test]
fn a_signature_does_not_move_between_witnesses() {
    let (mut a, mut b) = (signer(1, 12), signer(1, 13));
    let config = [1u8; 32];
    let va = vote(&mut a, &config, cp(5, 1));
    let vb = vote(&mut b, &config, cp(5, 1));
    assert!(vote_ok(&va, &config) && vote_ok(&vb, &config));
    // a's signature under b's key (the message commits the key, so the
    // digest differs too).
    let mut moved = va.clone();
    moved.witness = b.public();
    assert!(!vote_ok(&moved, &config));
    // Even over one digest, a's signature is not b's.
    let m = digest(3);
    let sa = a.sign_slot_for_tests(2, &m).unwrap();
    let sb = b.sign_slot_for_tests(2, &m).unwrap();
    assert!(verify(REG, &a.public(), 0, 2, &m, &sa) && verify(REG, &b.public(), 0, 2, &m, &sb));
    assert!(!verify(REG, &b.public(), 0, 2, &m, &sa));
    // Nor is any graft of the two: b's PK.seed, b's Falcon half, b's hash half.
    let (fa, seed_a, xa) = decode_sig(&sa.sig, 1).unwrap();
    let (fb, seed_b, xb) = decode_sig(&sb.sig, 1).unwrap();
    for (f, seed, x) in [(fa, seed_b, xa), (fb, seed_a, xa), (fa, seed_a, xb), (fb, seed_b, xa), (fa, seed_b, xb)] {
        let graft = KesSignature { sig: encode_sig(f, &seed, x), ..sa.clone() };
        assert!(!verify(REG, &a.public(), 0, 2, &m, &graft));
        assert!(!verify(REG, &b.public(), 0, 2, &m, &graft));
    }
    let graft = KesSignature { leaf_pk: sb.leaf_pk.clone(), path: sb.path.clone(), ..sa.clone() };
    assert!(!verify(REG, &a.public(), 0, 2, &m, &graft) && !verify(REG, &b.public(), 0, 2, &m, &graft));
}

#[test]
fn a_vote_does_not_move_between_configurations() {
    let mut s = signer(1, 14);
    let (c1, c2) = ([1u8; 32], [2u8; 32]);
    let a = vote(&mut s, &c1, cp(5, 1));
    assert!(vote_ok(&a, &c1));
    assert!(!vote_ok(&a, &c2), "the v3 message names the configuration");
    // As evidence: the same attestation named under another configuration.
    let v1 = poci::PociVote::<poci::Kes>::from_attestation(&a, c1);
    let v2 = poci::PociVote::<poci::Kes>::from_attestation(&a, c2);
    assert!(v1.verify(&PP) && !v2.verify(&PP));
}

#[test]
fn a_signature_does_not_move_between_message_classes() {
    let mut s = signer(1, 15);
    let config = [1u8; 32];
    let public = s.public();
    let v = vote(&mut s, &config, cp(5, 1));
    let x = s.sign_exit(REG).unwrap();
    let r = s.sign_rejoin(REG).unwrap();
    assert!(x.verify_signature(REG) && r.verify_signature(REG));
    // An exit's signature as a rejoin of the same epoch, and the reverse:
    // other message, other one-time key.
    assert!(!WitnessRejoin { witness: public, epoch: 0, sig: x.sig.clone() }.verify_signature(REG));
    assert!(!WitnessExit { witness: public, epoch: 0, sig: r.sig.clone() }.verify_signature(REG));
    // A vote's signature as an exit or a rejoin, an exit's as a vote.
    assert!(!WitnessExit { witness: public, epoch: 0, sig: v.sig.clone() }.verify_signature(REG));
    assert!(!WitnessRejoin { witness: public, epoch: 0, sig: v.sig.clone() }.verify_signature(REG));
    assert!(!vote_ok(&Attestation { sig: x.sig.clone(), ..v.clone() }, &config));
    // The class is bound by the one-time key even for one and the same
    // digest: a signature of `m` by the exit key is not one by the rejoin
    // key or by a vote key.
    let m = digest(4);
    let mut t = signer(1, 16);
    let by_exit_key = t.sign_slot_for_tests(SLOT_EXIT, &m).unwrap();
    assert!(verify(REG, &t.public(), 0, SLOT_EXIT, &m, &by_exit_key));
    assert!(!verify(REG, &t.public(), 0, SLOT_REJOIN, &m, &by_exit_key));
    assert!(!verify(REG, &t.public(), 0, 0, &m, &by_exit_key));
}

#[test]
fn a_key_does_not_move_between_chains() {
    let mut s = signer(1, 17);
    let m = digest(5);
    let sig = s.sign_slot_for_tests(0, &m).unwrap();
    assert!(verify(REG, &s.public(), 0, 0, &m, &sig));
    for chain in [OBB, ChainId::Mainnet.to_u32(), 0] {
        assert!(!verify(chain, &s.public(), 0, 0, &m, &sig), "{chain:#x}");
    }
    // The same seed on the other chain is another key, with other one-time keys.
    let mut other = KesHashSigner::generate(OBB, 1, [17u8; 32], |_| {}).unwrap();
    assert_ne!(other.public(), s.public());
    assert_ne!(other.pk_seed(), s.pk_seed());
    assert_ne!(other.subtree_roots(), s.subtree_roots());
    let sig2 = other.sign_slot_for_tests(0, &m).unwrap();
    assert!(verify(OBB, &other.public(), 0, 0, &m, &sig2) && !verify(REG, &other.public(), 0, 0, &m, &sig2));
    assert_ne!(decode_sig(&sig.sig, 1).unwrap().2, decode_sig(&sig2.sig, 1).unwrap().2);
}

// ── Gates ────────────────────────────────────────────────────────────────────

#[test]
fn the_activation_gate_decides_version_2_and_leaves_version_1_alone() {
    let config = [1u8; 32];
    let mut s2 = signer(1, 18);
    let v2 = vote(&mut s2, &config, cp(15, 1));
    let mut s1 = KesSigner::generate(1, [18u8; 32], |_| {}).unwrap();
    let v1 = Attestation::sign_v3(REG, &config, cp(0, 0), cp(15, 1), &s1).unwrap();
    // Regtest default: active from genesis; version 1 accepted.
    assert!(vote_ok(&v2, &config) && vote_ok(&v1, &config));
    {
        let _never = gate::scoped_override(NEVER);
        assert!(!vote_ok(&v2, &config), "below the gate a version 2 key signs nothing");
        assert!(!s2.sign_exit(REG).unwrap().verify_signature(REG));
        assert!(!s2.sign_rejoin(REG).unwrap().verify_signature(REG));
        assert!(vote_ok(&v1, &config));
    }
    {
        // The gate is read at the duty's height: the vote's target.
        let _at = gate::scoped_override(15);
        assert!(vote_ok(&v2, &config));
        let _later = gate::scoped_override(16);
        assert!(!vote_ok(&v2, &config));
        assert!(vote_ok(&v1, &config));
    }
    {
        // Exits and rejoins: the opening height of their epoch (epoch 1: 20).
        s2.evolve_to(1).unwrap();
        s1.evolve_to(1).unwrap();
        let (x, r) = (s2.sign_exit(REG).unwrap(), s2.sign_rejoin(REG).unwrap());
        let _at = gate::scoped_override(20);
        assert!(x.verify_signature(REG) && r.verify_signature(REG));
        let _later = gate::scoped_override(21);
        assert!(!x.verify_signature(REG) && !r.verify_signature(REG));
        assert!(WitnessExit::sign(REG, &s1).unwrap().verify_signature(REG));
    }
    assert!(vote_ok(&v2, &config));
}

#[test]
fn mainnet_default_refuses_version_2_and_accepts_version_1_as_before() {
    let config = [1u8; 32];
    let pp = OBB_MAINNET_POCI;
    let mut s2 = KesHashSigner::generate(OBB, 1, [19u8; 32], |_| {}).unwrap();
    let v2 = s2.sign_vote(OBB, &config, cp(0, 0), cp(60, 1)).unwrap();
    let s1 = KesSigner::generate(1, [19u8; 32], |_| {}).unwrap();
    let v1 = Attestation::sign_v3(OBB, &config, cp(0, 0), cp(60, 1), &s1).unwrap();
    assert!(!v2.verify_signature_v3(&pp, &config), "mainnet: never, until scheduled");
    assert!(!s2.sign_exit(OBB).unwrap().verify_signature(OBB));
    assert!(v1.verify_signature_v3(&pp, &config));
    assert!(WitnessExit::sign(OBB, &s1).unwrap().verify_signature(OBB));
    assert!(WitnessRejoin::sign(OBB, &s1).unwrap().verify_signature(OBB));
    // Scheduled (override): the same bytes verify.
    let _on = gate::scoped_override(0);
    assert!(v2.verify_signature_v3(&pp, &config));
}

#[test]
fn the_legacy_sunset_refuses_version_1_from_its_height_only() {
    let config = [1u8; 32];
    let mut s1 = KesSigner::generate(1, [20u8; 32], |_| {}).unwrap();
    let early = Attestation::sign_v3(REG, &config, cp(0, 0), cp(15, 1), &s1).unwrap();
    s1.evolve_to(1).unwrap();
    let late = Attestation::sign_v3(REG, &config, cp(0, 0), cp(20, 1), &s1).unwrap();
    let (x, r) = (WitnessExit::sign(REG, &s1).unwrap(), WitnessRejoin::sign(REG, &s1).unwrap());
    let mut s2 = signer(1, 20);
    let v2 = vote(&mut s2, &config, cp(25, 1));
    assert!(vote_ok(&early, &config) && vote_ok(&late, &config) && x.verify_signature(REG) && r.verify_signature(REG));
    {
        let _sunset = gate::scoped_override_sunset(20);
        assert!(vote_ok(&early, &config), "a target below the sunset stays valid (history, evidence)");
        assert!(!vote_ok(&late, &config));
        assert!(!x.verify_signature(REG) && !r.verify_signature(REG));
        assert!(vote_ok(&v2, &config), "the sunset does not touch version 2");
    }
    assert!(vote_ok(&late, &config) && x.verify_signature(REG));
}

#[test]
fn gnb_networks_verify_exits_as_before_and_have_no_version_2() {
    let gnb = ChainId::Mainnet.to_u32();
    let s1 = KesSigner::generate(1, [21u8; 32], |_| {}).unwrap();
    let x = WitnessExit::sign(gnb, &s1).unwrap();
    assert!(x.verify_signature(gnb));
    // Even with both overrides set, a chain without PoCI has no version 2.
    let _on = gate::scoped_override(0);
    let mut s2 = signer(1, 21);
    let forged = WitnessExit { witness: s2.public(), epoch: 0, sig: s2.sign_exit(REG).unwrap().sig };
    assert!(!forged.verify_signature(gnb));
    assert!(x.verify_signature(gnb));
}

#[test]
fn an_invalid_depth_byte_is_no_key_under_any_gate() {
    let _on = gate::scoped_override(0);
    let mut s = signer(1, 22);
    let config = [1u8; 32];
    let a = vote(&mut s, &config, cp(5, 1));
    for depth in [0u8, 17, 0x80, 0x91, 0xA1, 0xC1, 0xFF] {
        let mut bad = a.clone();
        bad.witness.depth = depth;
        assert!(!vote_ok(&bad, &config), "{depth:#04x}");
        let x = WitnessExit { witness: bad.witness, epoch: 0, sig: a.sig.clone() };
        assert!(!x.verify_signature(REG));
    }
    // A version 2 vote for a target that is not a checkpoint slot.
    let mut off = a.clone();
    off.target = cp(6, 1);
    assert!(!vote_ok(&off, &config));
}

// ── Key file ─────────────────────────────────────────────────────────────────

#[test]
fn key_file_round_trip_and_tamper() {
    let mut s = signer(1, 23);
    s.evolve_to(1).unwrap();
    let file = KesHashKeyFile::seal(&s, "pw").unwrap();
    assert_eq!((file.version, file.chain_id, file.epoch_hint), (2, REG, 1));
    let json = serde_json::to_vec_pretty(&file).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("witness-v2.json");
    std::fs::write(&path, &json).unwrap();

    let loaded = WitnessKeyFile::load(&path).unwrap();
    assert!(matches!(loaded, WitnessKeyFile::V2(_)));
    assert_eq!(loaded.public(), s.public());
    assert!(loaded.open("wrong").is_err());
    let WitnessSigner::V2(mut back) = loaded.open("pw").unwrap() else { panic!("version 2") };
    assert_eq!((back.epoch(), back.public(), back.chain_id()), (1, s.public(), REG));
    assert_eq!(&back.secret_bytes()[..], &s.secret_bytes()[..]);
    let config = [1u8; 32];
    assert!(vote_ok(&back.sign_vote(REG, &config, cp(0, 0), cp(25, 1)).unwrap(), &config));

    // The version 1 loader does not read a version 2 file.
    assert!(kes::KesKeyFile::load(&path).is_err());
    // Any public field changed: the trees no longer give the root.
    let tamper = |edit: &dyn Fn(&mut KesHashKeyFile)| {
        let mut f: KesHashKeyFile = serde_json::from_slice(&json).unwrap();
        edit(&mut f);
        f.open("pw").err().expect("refused")
    };
    assert!(tamper(&|f| f.chain_id = OBB).contains("does not match the root"));
    assert!(tamper(&|f| f.pk_seed_hex = hex::encode([1u8; 32])).contains("does not match the root"));
    assert!(tamper(&|f| f.subtree_roots_hex = f.subtree_roots_hex.chars().rev().collect()).contains("kes-hash"));
    assert!(tamper(&|f| f.falcon_leaves_hex.truncate(64)).contains("does not match"));
    assert!(tamper(&|f| f.version = 3).contains("version 3"));
    assert!(tamper(&|f| f.public.depth = 1).contains("not a version 2"));

    // A version 1 file through the same loader.
    let v1 = KesSigner::generate(1, [23u8; 32], |_| {}).unwrap();
    let p1 = dir.path().join("witness-v1.json");
    kes::KesKeyFile::seal(&v1, "pw").unwrap().save(&p1).unwrap();
    let loaded = WitnessKeyFile::load(&p1).unwrap();
    assert!(matches!(loaded, WitnessKeyFile::V1(_)));
    let mut any = loaded.open("pw").unwrap();
    assert_eq!((any.public(), any.epoch()), (v1.public(), 0));
    assert_eq!(any.vote_leaf(&PP, 5), None);
    assert!(vote_ok(&any.sign_vote_v3(REG, &config, cp(0, 0), cp(5, 1)).unwrap(), &config));
    // Sealing a version 1 signer through the wrapper is the version 1 file.
    let sealed: kes::KesKeyFile = serde_json::from_slice(&any.seal_json("pw").unwrap()).unwrap();
    assert_eq!((sealed.version, sealed.public), (1, v1.public()));
}

// ── The Falcon half does not move between signature contexts ─────────────────
//
// One Falcon-1024 key pair F is placed in every context that verifies a
// Falcon signature: a suite 0x0001 hybrid key (legacy raw signing, which is
// also what a version 1 KES leaf verifies, and sighash-v3 bound signing), a
// suite 0x0003 key, and the leaf of a version 2 witness key. A signature F
// makes in one context must verify in no other.

const MLDSA_PK: usize = crypto::MLDSA_PUBKEY_LEN;
const MLDSA_SK: usize = crypto::MLDSA_SECRET_LEN;
const MLDSA_SIG: usize = crypto::MLDSA_SIG_LEN;
const SLH_SIG: usize = crypto::slhdsa::SIGNATURE_LEN;

struct OneFalconKey {
    falcon_pk: Vec<u8>,
    falcon_sk: SecretBytes,
    /// Suite 0x0001: ML-DSA-65 ‖ F.
    hybrid_pk: Vec<u8>,
    hybrid_sk: Vec<u8>,
    /// Suite 0x0003: SLH-DSA-SHAKE-128s ‖ F.
    cons_pk: Vec<u8>,
    cons_sk: SecretBytes,
    /// A version 2 witness key (d = 1) whose Falcon leaf of epoch 0 is F.
    v2: KesPublic,
    v2_pk_seed: Node,
    v2_sk_seed: Node,
    v2_other_leaf: [u8; 32],
}

fn body(enveloped: &[u8], suite: u16) -> &[u8] {
    let (s, b) = crypto::parse_envelope(enveloped).expect("enveloped");
    assert_eq!(s, suite);
    b
}

fn one_falcon_key() -> OneFalconKey {
    // F is the Falcon half of a conservative key generated the usual way.
    let (cons_pk, cons_sk) = crypto::generate_conservative_keypair_from_seed_secret(&[0x33; 32]).unwrap();
    let falcon_pk = body(&cons_pk, 0x0003)[crypto::slhdsa::PUBLIC_KEY_LEN..].to_vec();
    let falcon_sk = SecretBytes::from_slice(&body(&cons_sk, 0x0003)[crypto::slhdsa::SECRET_KEY_LEN..]);
    assert_eq!((falcon_pk.len(), falcon_sk.len()), (crypto::FALCON_PUBKEY_LEN, crypto::FALCON_SECRET_LEN));
    // The same F as the Falcon half of a hybrid key (the ML-DSA half from
    // another hybrid key).
    let (donor_pk, donor_sk) = crypto::generate_keypair_from_seed_secret(&[0x34; 32]).unwrap();
    let hybrid_pk = crypto::wrap_envelope(0x0001, &[&body(&donor_pk, 0x0001)[..MLDSA_PK], &falcon_pk[..]].concat());
    let hybrid_sk = crypto::wrap_envelope(0x0001, &[&body(&donor_sk, 0x0001)[..MLDSA_SK], &falcon_sk[..]].concat());
    // The same F as the epoch-0 Falcon leaf of a version 2 witness key.
    let (v2_pk_seed, v2_sk_seed, v2_other_leaf) = ([0x51u8; 32], [0x52u8; 32], [0xEEu8; 32]);
    let subtrees = [epoch_subtree_root(&v2_sk_seed, 0, &v2_pk_seed), epoch_subtree_root(&v2_sk_seed, 1, &v2_pk_seed)];
    let falcon_root = falcon_root_of(&[falcon_leaf_hash(&falcon_pk), v2_other_leaf]);
    let root = key_root(REG, 1, &falcon_root, &v2_pk_seed, &xmss_root_of(&v2_pk_seed, &subtrees));
    OneFalconKey {
        falcon_pk, falcon_sk, hybrid_pk, hybrid_sk, cons_pk, cons_sk,
        v2: KesPublic { depth: VERSION_BIT | 1, root }, v2_pk_seed, v2_sk_seed, v2_other_leaf,
    }
}

impl OneFalconKey {
    /// A version 2 signature of `m` (epoch 0, slot 0) whose hash half is
    /// valid and whose Falcon half is `falcon_sig`: the verdict is the
    /// Falcon half's.
    fn v2_sig(&self, m: &[u8; 32], falcon_sig: &[u8]) -> KesSignature {
        let sig_xmss = hashsig::xmss_sign(m, &self.v2_sk_seed, 0, &self.v2_pk_seed, &Adrs::new(0, 0), 1 + SLOT_BITS);
        KesSignature { index: 0, leaf_pk: self.falcon_pk.clone(), sig: encode_sig(falcon_sig, &self.v2_pk_seed, &sig_xmss),
                       path: vec![self.v2_other_leaf] }
    }

    fn v2_accepts(&self, m: &[u8; 32], falcon_sig: &[u8]) -> bool {
        verify(REG, &self.v2, 0, 0, m, &self.v2_sig(m, falcon_sig))
    }

    fn falcon(&self, message: &[u8]) -> Vec<u8> {
        crypto::falcon::sign(&self.falcon_sk, message).unwrap()
    }
}

/// `signature` (enveloped, suite `suite`) with its Falcon component replaced.
fn with_falcon_half(signature: &[u8], suite: u16, first_len: usize, falcon_sig: &[u8]) -> Vec<u8> {
    crypto::wrap_envelope(suite, &[&body(signature, suite)[..first_len], falcon_sig].concat())
}

fn falcon_half(signature: &[u8], suite: u16, first_len: usize) -> Vec<u8> {
    body(signature, suite)[first_len..].to_vec()
}

#[test]
fn the_falcon_half_is_not_liftable_in_any_direction() {
    let k = one_falcon_key();
    let m = digest(0x77);

    // Each context accepts its own signature (positive controls), and the
    // splice helper puts a Falcon signature where the verifier reads it: a
    // second valid signature of the right message spliced in still verifies.
    let v2_falcon = k.falcon(&falcon_message(&m));
    assert!(k.v2_accepts(&m, &v2_falcon));

    let legacy = crypto::sign(&k.hybrid_sk, &m).unwrap();
    assert!(crypto::verify(&k.hybrid_pk, &m, &legacy) && crypto::verify_canonical(&k.hybrid_pk, &m, &legacy));
    assert!(crypto::verify_canonical(&k.hybrid_pk, &m, &with_falcon_half(&legacy, 0x0001, MLDSA_SIG, &k.falcon(&m))));

    let bound1 = crypto::sign_bound(&k.hybrid_sk, &m).unwrap();
    assert!(crypto::verify_bound(&k.hybrid_pk, &m, &bound1));
    let own = k.falcon(&crypto::bound_component_message(0x0001, crypto::COMPONENT_FALCON1024, &m));
    assert!(crypto::verify_bound(&k.hybrid_pk, &m, &with_falcon_half(&bound1, 0x0001, MLDSA_SIG, &own)));

    let bound3 = crypto::sign_bound(&k.cons_sk, &m).unwrap();
    assert!(crypto::verify_bound_under(&k.cons_pk, &m, &bound3, SuiteRules::HARDENING2));
    let own = k.falcon(&crypto::bound_component_message(0x0003, crypto::COMPONENT_FALCON1024, &m));
    assert!(crypto::verify_bound_under(&k.cons_pk, &m, &with_falcon_half(&bound3, 0x0003, SLH_SIG, &own),
                                       SuiteRules::HARDENING2));

    // OUT of version 2: its Falcon half over the duty digest `m` ...
    // ... as the Falcon component of a suite 0x0001 legacy signature of `m`
    // (a transaction's pre-v3 sighash; the leaf check of a version 1 KES
    // key, `kes::verify`, is `crypto::verify_canonical` of exactly this):
    let lifted = with_falcon_half(&legacy, 0x0001, MLDSA_SIG, &v2_falcon);
    assert!(!crypto::verify(&k.hybrid_pk, &m, &lifted));
    assert!(!crypto::verify_canonical(&k.hybrid_pk, &m, &lifted));
    // ... of a suite 0x0001 sighash-v3 signature of `m`:
    let lifted = with_falcon_half(&bound1, 0x0001, MLDSA_SIG, &v2_falcon);
    assert!(!crypto::verify_bound(&k.hybrid_pk, &m, &lifted));
    assert!(!crypto::verify_bound_under(&k.hybrid_pk, &m, &lifted, SuiteRules::HARDENING2));
    // ... of a suite 0x0003 signature of `m`:
    let lifted = with_falcon_half(&bound3, 0x0003, SLH_SIG, &v2_falcon);
    assert!(!crypto::verify_bound_under(&k.cons_pk, &m, &lifted, SuiteRules::HARDENING2));

    // INTO version 2: the Falcon component of each of those, over `m`.
    assert!(!k.v2_accepts(&m, &falcon_half(&legacy, 0x0001, MLDSA_SIG)), "suite 0x0001 legacy / version 1 leaf");
    assert!(!k.v2_accepts(&m, &falcon_half(&bound1, 0x0001, MLDSA_SIG)), "suite 0x0001 sighash v3");
    assert!(!k.v2_accepts(&m, &falcon_half(&bound3, 0x0003, SLH_SIG)), "suite 0x0003");
    // And F's plain signature of the bare digest.
    assert!(!k.v2_accepts(&m, &k.falcon(&m)));

    // The halves of version 2 are not interchangeable with a component of
    // another tag either: the component byte is part of the message.
    let mut other_component = falcon_message(&m);
    other_component[DS_SIG.len()] = crypto::COMPONENT_MLDSA65;
    assert!(!k.v2_accepts(&m, &k.falcon(&other_component)));
}

/// What the tag does NOT cover, stated as a test so it cannot be forgotten:
/// suite 0x0001's legacy signer signs whatever bytes it is given, so IF a
/// holder of F were made to sign, as a legacy message, the very 47 bytes
/// version 2 signs, that Falcon component would be a version 2 Falcon half
/// (the same holds between suite 0x0001's legacy signer and suite 0x0003's
/// bound message). No consensus context does: legacy signatures cover
/// 32-byte digests, bound ones messages that start with "GNB-TXSIG-v3",
/// and a version 2 leaf key exists only inside `KesHashSigner`, which signs
/// `falcon_message` and nothing else. The hash half is unaffected.
#[test]
fn the_boundary_of_the_falcon_tag_is_the_legacy_raw_signer() {
    let k = one_falcon_key();
    let m = digest(0x78);
    let raw = crypto::sign(&k.hybrid_sk, &falcon_message(&m)).unwrap();
    assert!(k.v2_accepts(&m, &falcon_half(&raw, 0x0001, MLDSA_SIG)));
    // The version 2 message is neither a 32-byte digest nor a sighash-v3
    // component message of any suite.
    let fm = falcon_message(&m);
    assert_ne!(fm.len(), 32);
    for suite in [0x0001u16, 0x0002, 0x0003, 0x0004] {
        for component in [1u8, 2, 3, 4] {
            assert_ne!(&fm[..12], &crypto::bound_component_message(suite, component, &m)[..12]);
        }
    }
    assert_eq!(&fm[..14], b"OBB-KES-v2/sig");
}
