//! Witness key version 2 (scheme 1: ML-DSA-65 AND Falcon-1024 AND
//! hash-based, `core::kes_hash`) in the PoCI state machine, next to version 1
//! keys (ObenBlock regtest clock: 20-block epochs, slots every 5): quorum
//! counting, votes with one of the three signatures invalid, evidence,
//! exits, and the activation gate.

use std::cell::RefCell;

use super::poci::*;
use super::*;
use crate::core::activation::NEVER;
use crate::core::activation_kes_hash as gate;
use crate::core::kes::KesSigner;
use crate::core::kes_hash::{self, decode_sig, encode_sig, Duty, KesHashSigner, WitnessSigner};
use crate::core::ChainId;

const CHAIN: ChainId = ChainId::ObenBlockRegtest;
const P: PowitParams = OBENBLOCK_REGTEST_PARAMS;
const PP: PociParams = OBB_REGTEST_POCI;
const W: u128 = 1_000;
const BITS: u32 = 0x207F_FFFF;
/// 16 epochs: enough for the launch (epoch 4) and a few epochs after it.
const DEPTH: u8 = 4;

struct Key(RefCell<WitnessSigner>);

impl Key {
    fn v1(seed: u8) -> Key {
        Key(RefCell::new(WitnessSigner::V1(KesSigner::generate(DEPTH, [seed; 32], |_| {}).unwrap())))
    }
    fn v2(seed: u8) -> Key {
        Key(RefCell::new(WitnessSigner::V2(KesHashSigner::generate(PP.chain_id, DEPTH, [seed; 32], |_| {}).unwrap())))
    }
    fn public(&self) -> KesPublic {
        self.0.borrow().public()
    }
    fn id(&self) -> KeyId {
        self.public().witness_id()
    }
    fn evolve(&self, e: u64) {
        let mut s = self.0.borrow_mut();
        if e > s.epoch() {
            s.evolve_to(e).unwrap();
        }
    }
    fn vote(&self, config_id: &[u8; 32], source: Checkpoint, target: Checkpoint) -> Attestation {
        self.evolve(PP.epoch_of(target.height));
        self.0.borrow_mut().sign_vote_v3(PP.chain_id, config_id, source, target).unwrap()
    }
    fn exit(&self, e: u64) -> WitnessExit {
        self.evolve(e);
        self.0.borrow_mut().sign_exit(PP.chain_id).unwrap()
    }
    fn rejoin(&self, e: u64) -> WitnessRejoin {
        self.evolve(e);
        self.0.borrow_mut().sign_rejoin(PP.chain_id).unwrap()
    }
}

fn hash(h: u64) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[..8].copy_from_slice(&h.to_le_bytes());
    x[31] = 0xB1;
    x
}

fn cp(c: u64) -> Checkpoint {
    Checkpoint { height: c, hash: hash(c - 1) }
}

struct Chain(u64);

impl ChainView for Chain {
    fn selected_at(&self, slot: u64) -> Option<[u8; 32]> {
        (slot >= 1 && slot <= self.0).then(|| hash(slot - 1))
    }
}

struct Harness {
    st: PowitState,
    h: u64,
    shares: Vec<KeyId>,
}

impl Harness {
    fn new(keys: &[&Key]) -> Harness {
        Harness { st: PowitState::genesis(0, hash(0)), h: 0, shares: keys.iter().map(|k| k.id()).collect() }
    }

    fn try_full(&self, atts: &[Attestation], ev: &[PociEvidence], exits: &[WitnessExit], rejoins: &[WitnessRejoin])
        -> Result<PowitState, String>
    {
        let h = self.h + 1;
        let sw: Vec<(KeyId, u128)> = self.shares.iter().map(|k| (*k, W)).collect();
        let input = BlockInput { height: h, hash: hash(h), share_work: &sw, attestations: atts, evidence: &[], exits };
        self.st.apply_block(&P, CHAIN, 0, 0, &input, BITS, PociItems { evidence: ev, rejoins }, &Chain(h))
    }

    fn try_block(&self, atts: &[Attestation]) -> Result<PowitState, String> {
        self.try_full(atts, &[], &[], &[])
    }

    fn block(&mut self, atts: &[Attestation]) {
        self.st = self.try_block(atts).unwrap_or_else(|e| panic!("block {}: {e}", self.h + 1));
        self.h += 1;
    }

    fn to(&mut self, h: u64) {
        while self.h < h {
            self.block(&[]);
        }
    }

    /// Up to the block that launches PoCI, then to the next slot to vote for.
    fn launch(&mut self) -> u64 {
        self.to(PP.launch_height());
        assert_eq!(self.config().epoch(), PP.bootstrap_epochs);
        let slot = self.h + PP.checkpoint_interval;
        self.to(slot);
        slot
    }

    fn config(&self) -> std::sync::Arc<Configuration> {
        self.st.poci_config().unwrap().clone()
    }

    fn votes(&self, keys: &[&Key], target: u64) -> Vec<Attestation> {
        let id = self.config().id();
        keys.iter().map(|k| k.vote(&id, self.st.justified, cp(target))).collect()
    }
}

/// Where the ML-DSA-65 signature ends inside the hybrid signature of a
/// version 2 vote: envelope (4) ‖ ML-DSA-65 (3309) ‖ Falcon-1024.
const MLDSA_END: usize = 4 + crate::crypto::MLDSA_SIG_LEN;

/// `a` with one bit of its one-time (WOTS+) signature flipped: the two
/// lattice signatures still verify.
fn bad_hash_part(a: &Attestation) -> Attestation {
    let (l, _, _) = decode_sig(&a.sig.sig, DEPTH).unwrap();
    let at = 2 + l.len() + 32 + 5 * 32;
    let mut bad = a.clone();
    bad.sig.sig[at] ^= 0x10;
    bad
}

/// `a` with its ML-DSA-65 signature replaced by the one this key made over
/// another message: Falcon-1024 and the one-time signature still verify.
fn bad_mldsa_part(a: &Attestation, other: &Attestation) -> Attestation {
    let (l, seed, x) = decode_sig(&a.sig.sig, DEPTH).unwrap();
    let (l_other, _, _) = decode_sig(&other.sig.sig, DEPTH).unwrap();
    let lattice = [&l[..4], &l_other[4..MLDSA_END], &l[MLDSA_END..]].concat();
    let mut bad = a.clone();
    bad.sig.sig = encode_sig(&lattice, &seed, x);
    bad
}

/// `a` with its Falcon-1024 signature replaced by the one this key made
/// over another message: ML-DSA-65 and the one-time signature still verify.
fn bad_falcon_part(a: &Attestation, other: &Attestation) -> Attestation {
    let (l, seed, x) = decode_sig(&a.sig.sig, DEPTH).unwrap();
    let (l_other, _, _) = decode_sig(&other.sig.sig, DEPTH).unwrap();
    let lattice = [&l[..MLDSA_END], &l_other[MLDSA_END..]].concat();
    let mut bad = a.clone();
    bad.sig.sig = encode_sig(&lattice, &seed, x);
    bad
}

/// Which of the three signatures of a version 2 vote verify on their own:
/// (ML-DSA-65, Falcon-1024, hash-based).
fn parts(a: &Attestation, config_id: &[u8; 32]) -> (bool, bool, bool) {
    let msg = attestation_message_v3(PP.chain_id, config_id, &a.witness, &a.source, &a.target);
    let duty = Duty::vote(&PP, a.target.height).expect("a slot");
    let hash_part = kes_hash::verify_hash_half(PP.chain_id, &a.witness, duty.epoch, duty.slot, &msg, &a.sig);
    let (mldsa, falcon) = decode_sig(&a.sig.sig, DEPTH)
        .map(|(l, _, _)| kes_hash::verify_lattice_components(kes_hash::SCHEME_TRIPLE, &a.sig.leaf_pk, &msg, l))
        .unwrap_or((false, false));
    (mldsa, falcon, hash_part.is_some())
}

#[test]
fn both_key_versions_count_towards_one_quorum_and_a_vote_missing_one_signature_counts_nowhere() {
    let keys = [Key::v2(1), Key::v2(2), Key::v1(3), Key::v1(4)];
    let k: Vec<&Key> = keys.iter().collect();
    let mut c = Harness::new(&k);
    let slot = c.launch();
    let id = c.config().id();
    for key in &k {
        assert!(c.config().weight(&key.id()).is_some(), "both versions are members by their share work");
    }
    let votes = c.votes(&k, slot);
    let justified = |st: &PowitState| st.justified == cp(slot);

    // Two of four (the version 1 keys): a valid block, no quorum.
    assert!(!justified(&c.try_block(&votes[2..4]).unwrap()));
    // Two version 1 votes and one version 2 vote: 3/4 > 2/3.
    assert!(justified(&c.try_block(&votes[1..4]).unwrap()));
    // Two version 2 votes and one version 1 vote.
    assert!(justified(&c.try_block(&votes[0..3]).unwrap()));
    // Version 2 keys alone reach no quorum either with two of four.
    assert!(!justified(&c.try_block(&votes[0..2]).unwrap()));

    // A vote whose lattice half verifies (both signatures) and whose hash
    // half does not ...
    let no_hash = bad_hash_part(&votes[1]);
    assert_eq!(parts(&no_hash, &id), (true, true, false));
    // ... and the reverse, one lattice signature at a time (a signature of
    // this key over another message in its place): a valid hash half with
    // a valid Falcon-1024 signature and no valid ML-DSA-65 signature,
    let elsewhere = k[1].vote(&id, c.st.justified, cp(slot + PP.checkpoint_interval));
    let no_mldsa = bad_mldsa_part(&votes[1], &elsewhere);
    assert_eq!(parts(&no_mldsa, &id), (false, true, true));
    // and a valid hash half with a valid ML-DSA-65 signature and no valid
    // Falcon-1024 signature.
    let no_falcon = bad_falcon_part(&votes[1], &elsewhere);
    assert_eq!(parts(&no_falcon, &id), (true, false, true));
    assert_eq!(parts(&votes[1], &id), (true, true, true));
    for bad in [&no_hash, &no_mldsa, &no_falcon] {
        // Not a vote: it does not verify,
        assert!(!bad.verify_signature_v3(&PP, &id));
        // a block carrying it is invalid, so it reaches no tally,
        let err = c.try_block(&[votes[2].clone(), votes[3].clone(), bad.clone()]).unwrap_err();
        assert!(err.contains("invalid attestation signature"), "{err}");
        // and the keys that count for a link do not include it.
        let as_votes: Vec<PociVote<Kes>> = [&votes[2], &votes[3], bad].into_iter()
            .map(|a| PociVote::from_attestation(a, id)).collect();
        let counted = counted_keys(&PP, &c.config(), &as_votes, &c.st.justified, &cp(slot));
        assert_eq!(counted, vec![k[2].id(), k[3].id()]);
        let got: u128 = counted.iter().map(|key| c.config().weight(key).unwrap()).sum();
        assert_eq!(got * 2, c.config().total());
        assert!(!quorum(got, c.config().total()));
    }
    // The same block with the untouched vote justifies.
    assert!(justified(&c.try_block(&[votes[2].clone(), votes[3].clone(), votes[1].clone()]).unwrap()));
    c.block(&votes);
    assert_eq!(c.st.justified, cp(slot));
}

#[test]
fn below_the_gate_a_version_2_vote_makes_a_block_invalid_and_version_1_is_untouched() {
    let keys = [Key::v2(5), Key::v1(6), Key::v1(7), Key::v1(8)];
    let k: Vec<&Key> = keys.iter().collect();
    let mut c = Harness::new(&k);
    let slot = c.launch();
    let votes = c.votes(&k, slot);
    {
        let _off = gate::scoped_override(NEVER);
        let err = c.try_block(&votes[0..1]).unwrap_err();
        assert!(err.contains("invalid attestation signature"), "{err}");
        // The version 1 keys justify as they always did.
        assert_eq!(c.try_block(&votes[1..4]).unwrap().justified, cp(slot));
        // Exits and rejoins of the version 2 key are invalid too.
        let x = k[0].exit(PP.epoch_of(c.h + 1));
        assert!(c.try_full(&[], &[], &[x], &[]).unwrap_err().contains("invalid witness exit signature"));
    }
    {
        // Scheduled above this slot: still invalid for this target.
        let _later = gate::scoped_override(slot + 1);
        assert!(c.try_block(&votes[0..1]).is_err());
        let _at = gate::scoped_override(slot);
        assert!(c.try_block(&votes[0..1]).is_ok());
    }
    // The same states come out with and without the version 2 key's vote
    // being offered below the gate: nothing of it is recorded.
    let with_v1_only = c.try_block(&votes[1..4]).unwrap();
    let _off = gate::scoped_override(NEVER);
    assert_eq!(c.try_block(&votes[1..4]).unwrap().justified, with_v1_only.justified);
}

#[test]
fn reusing_a_one_time_key_is_a_double_vote_and_the_existing_evidence_bans_it() {
    let keys = [Key::v2(9), Key::v2(10), Key::v1(11), Key::v1(12)];
    let k: Vec<&Key> = keys.iter().collect();
    let mut c = Harness::new(&k);
    let slot = c.launch();
    let id = c.config().id();
    let justified = c.st.justified;
    // The key signs its vote; a copy of the same key (a restored backup, a
    // second machine) signs another block at the same target height.
    let copy = Key::v2(9);
    assert_eq!(copy.public(), k[0].public());
    let a = k[0].vote(&id, justified, cp(slot));
    let mut other = cp(slot);
    other.hash[0] ^= 0xFF;
    let b = copy.vote(&id, justified, other);
    // Two different messages under ONE one-time key ...
    let (_, _, xa) = decode_sig(&a.sig.sig, DEPTH).unwrap();
    let (_, _, xb) = decode_sig(&b.sig.sig, DEPTH).unwrap();
    assert_eq!(Duty::vote(&PP, a.target.height).unwrap().leaf(), Duty::vote(&PP, b.target.height).unwrap().leaf());
    assert_ne!(xa[..67 * 32], xb[..67 * 32]);
    assert_eq!(xa[67 * 32..], xb[67 * 32..], "the same leaf: the same authentication path");
    // ... are exactly PoCI's double vote.
    let va = PociVote::<Kes>::from_attestation(&a, id);
    let vb = PociVote::<Kes>::from_attestation(&b, id);
    let cfg = c.config();
    assert_eq!(check_evidence(&PP, &va, &vb, |i| (*i == id).then_some(&*cfg)), Ok(EvidenceKind::Double));

    // Evidence needs all three signatures of both votes: with any one of
    // them broken in one vote it proves nothing, so forged lattice
    // signatures alone cannot frame a version 2 key.
    let elsewhere = copy.vote(&id, justified, cp(slot + PP.checkpoint_interval));
    for bad in [bad_hash_part(&b), bad_mldsa_part(&b, &elsewhere), bad_falcon_part(&b, &elsewhere)] {
        let ev = PociEvidence { config_id: id, a: a.clone(), b: bad };
        let err = c.try_full(&[], &[ev], &[], &[]).unwrap_err();
        assert!(err.contains("signature"), "{err}");
    }
    // Below the gate the pair is no evidence (the votes are not votes).
    {
        let _off = gate::scoped_override(NEVER);
        assert_eq!(check_evidence(&PP, &va, &vb, |i| (*i == id).then_some(&*cfg)), Err(EvidenceReject::Signature));
    }
    // The real pair is accepted and bans the key as any double vote does.
    let ev = PociEvidence { config_id: id, a, b };
    let st = c.try_full(&[], &[ev], &[], &[]).unwrap();
    let bans = &st.poci.as_ref().unwrap().bans[&k[0].id()];
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].included_at, c.h + 2);
}

#[test]
fn a_version_2_exit_is_judged_by_its_own_one_time_key() {
    let keys = [Key::v2(13), Key::v1(14), Key::v1(15), Key::v1(16)];
    let k: Vec<&Key> = keys.iter().collect();
    let mut c = Harness::new(&k);
    c.launch();
    let e = PP.epoch_of(c.h + 1);
    let exit = k[0].exit(e);
    let rejoin = k[0].rejoin(e);
    // The block that carries a key's exit credits that key no share (the
    // existing rule of exits: "share credited to a witness that exited").
    assert!(c.try_full(&[], &[], &[exit.clone()], &[]).unwrap_err().contains("share credited to a witness that exited"));
    c.shares = vec![k[1].id(), k[2].id(), k[3].id()];
    // A rejoin's signature offered as the exit (same key, same epoch).
    let forged = WitnessExit { witness: exit.witness, epoch: e, sig: rejoin.sig.clone() };
    assert!(c.try_full(&[], &[], &[forged], &[]).unwrap_err().contains("invalid witness exit signature"));
    // Below the gate the exit of a version 2 key is no exit.
    {
        let _off = gate::scoped_override(NEVER);
        assert!(c.try_full(&[], &[], &[exit.clone()], &[]).unwrap_err().contains("invalid witness exit signature"));
    }
    let st = c.try_full(&[], &[], &[exit], &[]).unwrap();
    assert_eq!(st.exited.get(&k[0].id()), Some(&(e + 1)));
    // A version 1 exit in the same rules.
    c.shares = vec![k[0].id(), k[2].id(), k[3].id()];
    let st = c.try_full(&[], &[], &[k[1].exit(e)], &[]).unwrap();
    assert_eq!(st.exited.get(&k[1].id()), Some(&(e + 1)));
}
