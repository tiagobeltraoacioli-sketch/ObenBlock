//! Signer protection for witness key version 2 (scheme 1: ML-DSA-65 AND
//! Falcon-1024 AND hash-based one-time signatures;
//! docs/DESIGN-powit-kes-hash.md §6).
//!
//! A version 2 key signs each duty with a one-time key that is a function
//! of the duty (a vote: the target's slot; an exit; a rejoin). A one-time
//! key signs one message, ever. Three layers keep that:
//!
//! 1. the existing vote rules (one vote per target height: the high-water
//!    mark and the record), unchanged;
//! 2. the list of used one-time keys in the vote record, written durably
//!    BEFORE the signature is computed (`VoteGuard::sign_link_one_time`,
//!    `VoteGuard::reserve_leaf`): it covers the one window the vote rules
//!    leave open, a crash between signing and recording the vote;
//! 3. the existing rollback guard and the high-water file beside the key
//!    for a restored or copied record, unchanged.
//!
//! What no local file can show (a full restore of key directory and data
//! directory to a state before a vote the node then never sees again) is
//! stated at the end of `a_restored_record_does_not_free_a_one_time_key`.
//!
//! ObenBlock regtest: epochs of 20 blocks, checkpoint slots every 5; the
//! version 2 gate is active from height 0 there. One chain id per test
//! binary.

use std::cell::{Cell, RefCell};

use gnb::core::kes::{KesKeyFile, KesSigner};
use gnb::core::kes_hash::{self, KesHashKeyFile, KesHashSigner, KeyVersion, WitnessKeyFile, WitnessSigner};
use gnb::core::powit::poci::{self, OBB_REGTEST_POCI as PP};
use gnb::core::powit::{Attestation, Checkpoint, KeyId};
use gnb::core::{self, ChainId};
use gnb::powit;
use gnb::powit_signer::{self, CrashPoint, LeafEntry, ObservedVote, OneTimeLeaf, Signed, VoteGuard};
use tempfile::TempDir;

const PASSWORD: &str = "correct horse battery staple 42";
/// 8 epochs: the votes below are for slot 105 (epoch 5, second slot).
const DEPTH: u8 = 3;
const CFG: [u8; 32] = [0xC1; 32];
/// Leaf of a vote for slot 105: `16 · epoch + slot` = 16 · 5 + 1.
const LEAF_105: u64 = 81;

fn setup() {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest, "one chain id per test binary");
}

fn cp(h: u64, tag: u8) -> Checkpoint {
    Checkpoint { height: h, hash: [tag; 32] }
}

struct Witness {
    dir: TempDir,
    id: KeyId,
    public: gnb::core::kes::KesPublic,
}

impl Witness {
    /// A version 2 key of the regtest chain in its own temporary directory.
    fn new(seed: u8) -> Witness {
        Self::for_chain(seed, PP.chain_id, DEPTH)
    }

    fn for_chain(seed: u8, chain_id: u32, depth: u8) -> Witness {
        setup();
        let signer = KesHashSigner::generate(chain_id, depth, [seed; 32], |_| {}).unwrap();
        let dir = TempDir::new().unwrap();
        KesHashKeyFile::seal(&signer, PASSWORD).unwrap().save(&dir.path().join("witness.key")).unwrap();
        std::fs::write(dir.path().join("pw"), format!("{PASSWORD}\n")).unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        Witness { dir, id: signer.public().witness_id(), public: signer.public() }
    }

    fn key(&self) -> std::path::PathBuf {
        self.dir.path().join("witness.key")
    }
    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }
    fn record(&self) -> std::path::PathBuf {
        powit_signer::record_path(&self.data(), &self.id)
    }
    fn highwater(&self) -> std::path::PathBuf {
        powit_signer::highwater_path(&self.key()).unwrap()
    }
    fn record_v2(&self) -> powit_signer::RecordV2 {
        powit_signer::read_record(&self.record(), &self.id).unwrap().unwrap()
    }
    fn guard(&self) -> VoteGuard {
        VoteGuard::open(self.id, &self.key(), &self.record()).unwrap()
    }
    /// The signer as a process that has just started holds it: read from the
    /// key file, with no memory of anything signed before.
    fn fresh_signer(&self) -> RefCell<WitnessSigner> {
        RefCell::new(WitnessKeyFile::load(&self.key()).unwrap().open(PASSWORD).unwrap())
    }
    /// The one-time key and the digest of the vote `src -> tgt` under `cfg`.
    fn leaf(&self, cfg: &[u8; 32], src: Checkpoint, tgt: Checkpoint) -> OneTimeLeaf {
        OneTimeLeaf {
            leaf: kes_hash::Duty::vote(&PP, tgt.height).expect("a slot").leaf(),
            digest: poci::attestation_message_v3(PP.chain_id, cfg, &self.public, &src, &tgt),
            duty: "vote",
        }
    }
    fn entry(&self, cfg: &[u8; 32], src: Checkpoint, tgt: Checkpoint) -> LeafEntry {
        let l = self.leaf(cfg, src, tgt);
        LeafEntry { leaf: l.leaf, digest: hex::encode(l.digest), duty: "vote".into() }
    }
}

fn sign(s: &RefCell<WitnessSigner>, cfg: &[u8; 32], src: Checkpoint, tgt: Checkpoint) -> Result<Attestation, String> {
    let mut s = s.borrow_mut();
    let e = PP.epoch_of(tgt.height);
    if e > s.epoch() {
        s.evolve_to(e)?;
    }
    s.sign_vote_v3(PP.chain_id, cfg, src, tgt)
}

/// The hash-based half of a version 2 vote: `SIG_XMSS` (the WOTS+ signature
/// and the authentication path).
fn one_time_part(a: &Attestation) -> Vec<u8> {
    kes_hash::decode_sig(&a.sig.sig, DEPTH).expect("a version 2 signature").2.to_vec()
}

fn fresh(s: Signed) -> Attestation {
    match s {
        Signed::Fresh(a) => a,
        other => panic!("expected a new signature, got {other:?}"),
    }
}

// ── 1. Persist before the signature exists ───────────────────────────────────

/// When the signer is asked for the signature, the record on disk already
/// lists the one-time key with the digest it is about to sign.
#[test]
fn the_one_time_key_is_on_disk_before_the_signature_exists() {
    let w = Witness::new(1);
    let s = w.fresh_signer();
    let g = w.guard();
    let (src, tgt) = (cp(100, 1), cp(105, 1));
    let leaf = w.leaf(&CFG, src, tgt);
    assert_eq!(leaf.leaf, LEAF_105);
    assert!(g.leaf_permits(&leaf));
    let on_disk_first = Cell::new(false);
    let att = fresh(g.sign_link_one_time(src, tgt, Some(CFG), Some(leaf), || {
        let rec = w.record_v2();
        on_disk_first.set(rec.leaves == vec![w.entry(&CFG, src, tgt)] && rec.votes.is_empty());
        sign(&s, &CFG, src, tgt)
    }).unwrap());
    assert!(on_disk_first.get(), "the one-time key was recorded before the signer ran, the vote was not yet");
    assert!(matches!(kes_hash::key_version(&att.witness), Some(KeyVersion::V2 { scheme: kes_hash::SCHEME_TRIPLE, depth: DEPTH })));
    assert!(att.verify_signature_v3(&PP, &CFG), "both halves verify");
    let rec = w.record_v2();
    assert_eq!((rec.votes.len(), rec.leaves.clone()), (1, vec![w.entry(&CFG, src, tgt)]));
    assert_eq!(g.leaves(), rec.leaves);

    // A repeat returns the stored vote and signs nothing.
    let called = Cell::new(false);
    let again = g.sign_link_one_time(src, tgt, Some(CFG), Some(leaf), || { called.set(true); sign(&s, &CFG, src, tgt) });
    assert!(matches!(again, Ok(Signed::Stored { att: a, .. }) if a == att));
    assert!(!called.get());
}

// ── 2. The crash window the vote rules leave open ────────────────────────────

/// The signature was computed and the process stopped before the vote was
/// recorded. After the restart the vote rules know nothing of it and would
/// sign another block for the same slot (which is right for a version 1
/// key: its signature never left the process). The one-time key list does
/// know: another message is refused, the same message is signed again and
/// gives the same one-time signature.
#[test]
fn after_a_crash_between_signing_and_recording_the_key_signs_the_same_message_only() {
    let w = Witness::new(2);
    let (src, a, b) = (cp(100, 1), cp(105, 1), cp(105, 2));
    let first: RefCell<Option<Attestation>> = RefCell::new(None);
    {
        let s = w.fresh_signer();
        let g = w.guard();
        g.set_crash_point(Some(CrashPoint::AfterSign), false);
        let err = g.sign_link_one_time(src, a, Some(CFG), Some(w.leaf(&CFG, src, a)), || {
            let x = sign(&s, &CFG, src, a)?;
            *first.borrow_mut() = Some(x.clone());
            Ok(x)
        }).unwrap_err();
        assert!(err.contains("crash point"), "{err}");
        let rec = w.record_v2();
        assert!(rec.votes.is_empty(), "the vote was not recorded");
        assert_eq!(rec.leaves, vec![w.entry(&CFG, src, a)], "the one-time key was");
        assert_eq!(g.highwater().target, 0);
    }
    let first = first.into_inner().expect("the signature was computed");

    // Restart: the signer from the key file, the guard from the files.
    let s = w.fresh_signer();
    let g = w.guard();
    assert_eq!(g.leaves(), vec![w.entry(&CFG, src, a)]);
    assert!(g.permits(&src, &b), "the vote rules alone allow the other block: nothing of the first vote is recorded");
    let other = w.leaf(&CFG, src, b);
    assert!(!g.leaf_permits(&other));
    let called = Cell::new(false);
    let err = g.sign_link_one_time(src, b, Some(CFG), Some(other), || { called.set(true); sign(&s, &CFG, src, b) })
        .unwrap_err();
    assert!(err.contains("already signed another message"), "{err}");
    assert!(!called.get(), "the signer is never asked");
    assert_eq!(g.alert(), None, "this slot is closed; the signer is not halted and its other slots sign");

    // The same link under another configuration is another message.
    let cfg2 = [0xC2; 32];
    let err = g.sign_link_one_time(src, a, Some(cfg2), Some(w.leaf(&cfg2, src, a)), || {
        called.set(true);
        sign(&s, &cfg2, src, a)
    }).unwrap_err();
    assert!(err.contains("already signed another message"), "{err}");
    assert!(!called.get());

    // The same message: signed again, with the same one-time signature.
    let again = fresh(g.sign_link_one_time(src, a, Some(CFG), Some(w.leaf(&CFG, src, a)), || sign(&s, &CFG, src, a))
        .unwrap());
    assert_eq!(one_time_part(&again), one_time_part(&first), "one message per one-time key: the same signature");
    assert!(again.verify_signature_v3(&PP, &CFG) && first.verify_signature_v3(&PP, &CFG));
    assert_eq!(w.record_v2().leaves.len(), 1);
    // Now the vote is recorded and the vote rules refuse the other block too.
    assert!(!g.permits(&src, &b));

    // The next slot has its own one-time key.
    let next = cp(110, 1);
    assert_eq!(w.leaf(&CFG, a, next).leaf, LEAF_105 + 1);
    let v = fresh(g.sign_link_one_time(a, next, Some(CFG), Some(w.leaf(&CFG, a, next)), || sign(&s, &CFG, a, next)).unwrap());
    assert!(v.verify_signature_v3(&PP, &CFG));
    assert_eq!(w.record_v2().leaves.len(), 2);
}

/// Every crash point, then a restart that asks for the other block first
/// and for the same block after: at most one message is ever signed with
/// the slot's one-time key.
#[test]
fn no_crash_point_lets_a_one_time_key_sign_two_messages() {
    for (i, point) in [CrashPoint::BeforeSign, CrashPoint::AfterSign, CrashPoint::AfterRecord, CrashPoint::AfterPersist]
        .into_iter().enumerate()
    {
        let w = Witness::new(10 + i as u8);
        let (src, a, b) = (cp(100, 1), cp(105, 1), cp(105, 2));
        // Every signature the signer computed, released or not.
        let computed: RefCell<Vec<Attestation>> = RefCell::new(Vec::new());
        let ask = |g: &VoteGuard, s: &RefCell<WitnessSigner>, tgt: Checkpoint| {
            g.sign_link_one_time(src, tgt, Some(CFG), Some(w.leaf(&CFG, src, tgt)), || {
                let x = sign(s, &CFG, src, tgt)?;
                computed.borrow_mut().push(x.clone());
                Ok(x)
            })
        };
        {
            let (s, g) = (w.fresh_signer(), w.guard());
            g.set_crash_point(Some(point), false);
            assert!(ask(&g, &s, a).is_err(), "{point:?}");
        }
        let (s, g) = (w.fresh_signer(), w.guard());
        let _ = ask(&g, &s, b);
        let _ = ask(&g, &s, a);
        let _ = ask(&g, &s, b);
        let computed = computed.into_inner();
        let digests: std::collections::BTreeSet<[u8; 32]> = computed.iter()
            .map(|x| poci::attestation_message_v3(PP.chain_id, &CFG, &x.witness, &x.source, &x.target)).collect();
        assert_eq!(digests.len(), 1, "{point:?}: the one-time key of slot 105 signed {} messages", digests.len());
        let parts: std::collections::BTreeSet<Vec<u8>> = computed.iter().map(one_time_part).collect();
        assert_eq!(parts.len(), 1, "{point:?}: one one-time signature");
        match point {
            // Nothing was reserved before the crash: the first request after
            // the restart (the other block) takes the key.
            CrashPoint::BeforeSign => assert_eq!(computed[0].target, b),
            _ => assert!(computed.iter().all(|x| x.target == a), "{point:?}"),
        }
    }
}

// ── 3. Restored and copied state ─────────────────────────────────────────────

/// A record restored from before a vote does not make the slot's one-time
/// key free again: the high-water file beside the key refuses, and with
/// that file restored too, the rollback guard halts the signer as soon as
/// the node sees the vote in its chain or pool.
#[test]
fn a_restored_record_does_not_free_a_one_time_key() {
    let w = Witness::new(3);
    let (src, a, b) = (cp(100, 1), cp(105, 1), cp(105, 2));
    let backup = w.dir.path().join("backup");
    std::fs::create_dir_all(&backup).unwrap();
    let vote_a = {
        let (s, g) = (w.fresh_signer(), w.guard());
        std::fs::copy(w.record(), backup.join("record")).unwrap();
        std::fs::copy(w.highwater(), backup.join("highwater")).unwrap();
        fresh(g.sign_link_one_time(src, a, Some(CFG), Some(w.leaf(&CFG, src, a)), || sign(&s, &CFG, src, a)).unwrap())
    };
    let called = Cell::new(false);

    // (i) The record alone is restored (the data directory of a backup).
    std::fs::copy(backup.join("record"), w.record()).unwrap();
    {
        let (s, g) = (w.fresh_signer(), w.guard());
        assert!(g.leaves().is_empty(), "the restored record lists no one-time key");
        let err = g.sign_link_one_time(src, b, Some(CFG), Some(w.leaf(&CFG, src, b)), || {
            called.set(true);
            sign(&s, &CFG, src, b)
        }).unwrap_err();
        assert!(err.contains("highest heights this key signed"), "{err}");
        assert!(!called.get());
    }

    // (ii) The record and the high-water file are restored. The node sees
    // the released vote (chain state or pool): the rollback guard halts.
    std::fs::copy(backup.join("record"), w.record()).unwrap();
    std::fs::copy(backup.join("highwater"), w.highwater()).unwrap();
    {
        let (s, g) = (w.fresh_signer(), w.guard());
        assert!(g.permits(&src, &b) && g.leaf_permits(&w.leaf(&CFG, src, b)), "the files know nothing");
        assert!(g.observe(&[ObservedVote::of(&vote_a)], false, "chain or pool").is_some());
        let err = g.sign_link_one_time(src, b, Some(CFG), Some(w.leaf(&CFG, src, b)), || {
            called.set(true);
            sign(&s, &CFG, src, b)
        }).unwrap_err();
        assert!(err.contains("PoWit signer halted"), "{err}");
        assert!(!called.get());
        // Halted: an exit or rejoin one-time key is not handed out either.
        let rejoin = OneTimeLeaf { leaf: 16 * 5 + 15, digest: [7; 32], duty: "rejoin" };
        assert!(g.reserve_leaf(&rejoin).unwrap_err().contains("PoWit signer halted"));
    }

    // (iii) The limit, stated: with every file restored and the vote never
    // seen again by this node, nothing local can know. The signer then
    // signs, the two votes are a double vote under the existing PoCI
    // evidence rule (the key is banned), and both still need the two
    // lattice signatures, which one-time key reuse does not weaken
    // (docs/DESIGN-powit-kes-hash.md §6 and §10).
    std::fs::copy(backup.join("record"), w.record()).unwrap();
    std::fs::copy(backup.join("highwater"), w.highwater()).unwrap();
    {
        // The halt of (ii) was written to the restored files' successors;
        // the restore above removed it with them.
        let (s, g) = (w.fresh_signer(), w.guard());
        let second = fresh(g.sign_link_one_time(src, b, Some(CFG), Some(w.leaf(&CFG, src, b)), || sign(&s, &CFG, src, b))
            .unwrap());
        assert!(powit_signer::links_conflict(&vote_a.source, &vote_a.target, &second.source, &second.target),
                "two votes for one target height: evidence");
    }
}

/// A record that lists one one-time key with two messages cannot be read
/// as "used once": the signer refuses to start. So does a malformed digest.
#[test]
fn a_record_listing_a_one_time_key_for_two_messages_refuses_to_start() {
    let w = Witness::new(4);
    drop(w.guard());
    let mut rec = w.record_v2();
    rec.leaves = vec![
        LeafEntry { leaf: LEAF_105, digest: hex::encode([0xAA; 32]), duty: "vote".into() },
        LeafEntry { leaf: LEAF_105, digest: hex::encode([0xBB; 32]), duty: "vote".into() },
    ];
    std::fs::write(w.record(), serde_json::to_vec(&rec).unwrap()).unwrap();
    let err = VoteGuard::open(w.id, &w.key(), &w.record()).err().expect("refuses to start");
    assert!(err.contains("two different messages") && err.contains("refusing to sign"), "{err}");

    rec.leaves = vec![LeafEntry { leaf: LEAF_105, digest: "abcd".into(), duty: "vote".into() }];
    std::fs::write(w.record(), serde_json::to_vec(&rec).unwrap()).unwrap();
    let err = VoteGuard::open(w.id, &w.key(), &w.record()).err().expect("refuses to start");
    assert!(err.contains("malformed digest"), "{err}");

    // The same entry twice is one use.
    rec.leaves = vec![
        LeafEntry { leaf: LEAF_105, digest: hex::encode([0xAA; 32]), duty: "vote".into() },
        LeafEntry { leaf: LEAF_105, digest: hex::encode([0xAA; 32]), duty: "vote".into() },
    ];
    std::fs::write(w.record(), serde_json::to_vec(&rec).unwrap()).unwrap();
    assert_eq!(w.guard().leaves().len(), 1);
}

/// One-time keys another writer put into the record on disk are adopted
/// before the signer halts, and stay used after the operator clears the
/// alert.
#[test]
fn one_time_keys_of_another_writer_halt_the_signer_and_stay_used() {
    let w = Witness::new(5);
    let (s, g) = (w.fresh_signer(), w.guard());
    let (src, a, b) = (cp(100, 1), cp(105, 1), cp(105, 2));
    // Another process with a copy of the key recorded slot 105 for block b.
    let mut rec = w.record_v2();
    rec.leaves.push(w.entry(&CFG, src, b));
    std::fs::write(w.record(), serde_json::to_vec(&rec).unwrap()).unwrap();
    let called = Cell::new(false);
    let ask = |tgt: Checkpoint| {
        g.sign_link_one_time(src, tgt, Some(CFG), Some(w.leaf(&CFG, src, tgt)), || { called.set(true); sign(&s, &CFG, src, tgt) })
    };
    let err = ask(a).unwrap_err();
    assert!(err.contains("PoWit signer halted") && err.contains("did not write"), "{err}");
    assert_eq!(g.leaves(), vec![w.entry(&CFG, src, b)], "adopted");
    assert_eq!(w.record_v2().leaves, vec![w.entry(&CFG, src, b)], "and kept on disk with the alert");
    assert!(w.record_v2().alert.is_some());
    assert!(g.clear_alert().unwrap().is_some());
    let err = ask(a).unwrap_err();
    assert!(err.contains("already signed another message"), "{err}");
    assert!(!called.get());
}

// ── 4. Exit and rejoin one-time keys ─────────────────────────────────────────

/// `reserve_leaf`: once per one-time key and message, on disk when it
/// returns, refused for another message.
#[test]
fn exit_and_rejoin_keys_are_reserved_once() {
    let w = Witness::new(6);
    let g = w.guard();
    let rejoin = OneTimeLeaf { leaf: 16 * 5 + 15, digest: poci::rejoin_message(PP.chain_id, &w.public, 5), duty: "rejoin" };
    g.reserve_leaf(&rejoin).unwrap();
    assert_eq!(w.record_v2().leaves, vec![LeafEntry { leaf: 95, digest: hex::encode(rejoin.digest), duty: "rejoin".into() }]);
    g.reserve_leaf(&rejoin).unwrap();
    assert_eq!(w.record_v2().leaves.len(), 1, "the same message again: nothing new");
    let other = OneTimeLeaf { digest: [9; 32], ..rejoin };
    assert!(g.reserve_leaf(&other).unwrap_err().contains("already signed another message"));
    assert_eq!(g.alert(), None);
    // Kept across a restart.
    drop(g);
    let g = w.guard();
    assert!(g.reserve_leaf(&other).is_err() && g.reserve_leaf(&rejoin).is_ok());
}

// ── 5. Version 1 keys are untouched ──────────────────────────────────────────

/// A version 1 key's record carries no one-time key list: the file has the
/// fields it always had.
#[test]
fn a_version_1_key_keeps_its_record_format() {
    setup();
    let signer = KesSigner::generate(3, [0x21; 32], |_| {}).unwrap();
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("witness.key");
    KesKeyFile::seal(&signer, PASSWORD).unwrap().save(&key).unwrap();
    let id = signer.public().witness_id();
    let record = powit_signer::record_path(dir.path(), &id);
    let s = RefCell::new(WitnessKeyFile::load(&key).unwrap().open(PASSWORD).unwrap());
    assert!(matches!(*s.borrow(), WitnessSigner::V1(_)));
    assert_eq!(s.borrow().vote_leaf(&PP, 105), None, "no one-time state");
    let g = VoteGuard::open(id, &key, &record).unwrap();
    let (src, tgt) = (cp(100, 1), cp(105, 1));
    let att = fresh(g.sign_link(src, tgt, Some(CFG), || sign(&s, &CFG, src, tgt)).unwrap());
    assert!(att.verify_signature_v3(&PP, &CFG));
    assert!(matches!(kes_hash::key_version(&att.witness), Some(KeyVersion::V1 { depth: 3 })));
    assert!(g.leaves().is_empty());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    let mut fields: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["alert", "format", "highwater", "instance", "key_id", "votes"]);
}

// ── 6. The node's duty ───────────────────────────────────────────────────────

/// The duty loads a version 2 key of its own chain and refuses one that was
/// generated for another chain (its root and every one-time key commit to
/// the chain id).
#[test]
fn the_duty_refuses_a_version_2_key_of_another_chain() {
    let w = Witness::new(7);
    let load = |w: &Witness| powit::WitnessDuty::load(&w.key(), &w.dir.path().join("pw"), vec![0x51], &w.data());
    assert!(load(&w).is_ok());
    let other = Witness::for_chain(8, ChainId::ObenBlockMainnet.to_u32(), 1);
    let err = load(&other).err().expect("refused");
    assert!(err.contains("was generated for chain"), "{err}");
}

// ── 7. gnb-cli ───────────────────────────────────────────────────────────────

fn cli(args: &[&str], crash: Option<&str>) -> std::process::Output {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_gnb-cli"));
    cmd.args(["--chain", "obenblock", "--rpc-port", "1"]).args(args)
        .env("GNB_WALLET_PASSWORD", PASSWORD)
        .env_remove(powit_signer::CRASH_ENV);
    if let Some(c) = crash {
        cmd.env(powit_signer::CRASH_ENV, c);
    }
    cmd.output().unwrap()
}

fn attest(key: &std::path::Path, src: Checkpoint, tgt: Checkpoint, crash: Option<&str>) -> std::process::Output {
    cli(&["powitattest", key.to_str().unwrap(), "regtest", &src.height.to_string(), &hex::encode(src.hash),
          &tgt.height.to_string(), &hex::encode(tgt.hash), "0", "--offline", &format!("--config-id={}", hex::encode(CFG))],
        crash)
}

fn released(out: &std::process::Output) -> Option<Attestation> {
    if !out.status.success() {
        return None;
    }
    let bytes = hex::decode(String::from_utf8_lossy(&out.stdout).trim()).ok()?;
    Attestation::read_wire(&mut std::io::Cursor::new(bytes.as_slice())).ok()
}

/// `gnb-cli witnesskeygen --key-version=2` makes a key of the selected
/// chain's network; `powitattest` with it is aborted (SIGABRT, a real
/// crash) between signing and recording, then asked for the other block
/// (refused: the one-time key is spent) and for the same one (signed).
#[test]
fn the_cli_makes_a_version_2_key_and_never_reuses_a_one_time_key_across_a_crash() {
    setup();
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("witness.key");
    let out = cli(&["witnesskeygen", key.to_str().unwrap(), "3", "--key-version=2", "--network=regtest"], None);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Key version:       2"), "{out:?}");
    let file = WitnessKeyFile::load(&key).unwrap();
    let WitnessKeyFile::V2(f) = &file else { panic!("a version 2 key file") };
    assert_eq!((f.chain_id, f.version), (PP.chain_id, kes_hash::KEY_FILE_VERSION));
    assert!(matches!(kes_hash::key_version(&file.public()), Some(KeyVersion::V2 { scheme: kes_hash::SCHEME_TRIPLE, depth: 3 })));
    let id = file.public().witness_id();
    // GnB has no version 2 keys.
    let gnb = std::process::Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
        .args(["witnesskeygen", dir.path().join("gnb.key").to_str().unwrap(), "1", "--key-version=2"])
        .env("GNB_WALLET_PASSWORD", PASSWORD).output().unwrap();
    assert!(!gnb.status.success() && String::from_utf8_lossy(&gnb.stderr).contains("ObenBlock (PoCI) chains only"), "{gnb:?}");

    let (src, a, b) = (cp(100, 1), cp(105, 1), cp(105, 2));
    let crashed = attest(&key, src, a, Some("after_sign"));
    assert!(!crashed.status.success() && crashed.stdout.is_empty(), "aborted before printing: {crashed:?}");
    let record = powit_signer::record_path(dir.path(), &id);
    let rec = powit_signer::read_record(&record, &id).unwrap().expect("the record exists");
    assert!(rec.votes.is_empty(), "the vote was not recorded");
    assert_eq!(rec.leaves.iter().map(|l| l.leaf).collect::<Vec<_>>(), vec![LEAF_105], "the one-time key was");

    let other = attest(&key, src, b, None);
    assert!(!other.status.success(), "{other:?}");
    assert!(String::from_utf8_lossy(&other.stderr).contains("already signed another message"), "{other:?}");
    let same = released(&attest(&key, src, a, None)).expect("the same message is signed");
    assert!(same.verify_signature_v3(&PP, &CFG));
    assert_eq!((same.source, same.target, same.key_id()), (src, a, id));
    assert!(!attest(&key, src, b, None).status.success(), "and the other block stays refused");
    let rec = powit_signer::read_record(&record, &id).unwrap().unwrap();
    assert_eq!((rec.votes.len(), rec.leaves.len()), (1, 1));
}
