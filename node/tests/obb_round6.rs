//! Audit round 6 (docs/security/round-6/README.md) on ObenBlock regtest:
//! the fixes that live in the node, each driven through the code main.rs
//! runs. A node boots from the real regtest genesis and ledger
//! (`genesis_init`), blocks are built by the real template builder with a
//! SHA-256d nonce search, and received blocks go through the ingress core
//! (`gnb::ingress::BlockIngress::handle_block_gated`, what the processor
//! calls for every block a peer sends).
//!
//! * V-1: the proof of work of a received block is judged before its Merkle
//!   root and structure.
//! * D-1: an unrequested block that claims stall relief over stale parents
//!   is dropped; the same block is taken when the node asked for it.
//! * M-3: the supply audit runs as a periodic job and its result is a
//!   metric (`storage::utxo_audit::run_periodic_audit`, what the timer in
//!   main.rs calls).
//!
//! The chain id is process-wide, so every test here selects ObenBlock
//! regtest and boots its own data directory.

mod fix_common;
use fix_common::*;

use std::sync::Arc;

use gnb::coherence::ShieldedPool;
use gnb::consensus::GhostDAG;
use gnb::core::genesis::OBB_REGTEST_GENESIS_HASH;
use gnb::core::pow_scheme::{self, OBB_BLOCK_VERSION, OBB_REGTEST_POW_LIMIT_BITS};
use gnb::core::{self, Block, ChainId};
use gnb::ingress::{self, BlockIngress, BlockOutcome, DropReason, PowCheck, PowGate};
use gnb::mempool::Mempool;
use gnb::rpc::NodeState;
use gnb::storage::Storage;
use gnb::{genesis_init, template, tip};
use parking_lot::RwLock;
use tokio::sync::broadcast;

fn snapshot() -> Vec<u8> {
    let gz = concat!(env!("CARGO_MANIFEST_DIR"), "/../genesis/bloch-g3-carryover.tsv.gz");
    let out = std::process::Command::new("gzip").args(["-dc", gz]).output().expect("gzip");
    assert!(out.status.success(), "gunzip the shipped snapshot");
    out.stdout
}

/// A node on the regtest genesis and its real ledger, as a first boot
/// leaves it.
fn boot(snapshot: &[u8]) -> Node {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest, "one chain id per test binary");
    assert!(pow_scheme::node_sha256d_params().is_some(), "SHA-256d bound to the chain id");
    let tmp = tempfile::TempDir::new().unwrap();
    let store = Arc::new(Storage::open(&tmp.path().join("db")).unwrap());
    let dag = Arc::new(RwLock::new(GhostDAG::with_default_k()));
    assert_eq!(genesis_init::initialise(&store, &dag, snapshot), Ok(OBB_REGTEST_GENESIS_HASH));
    let (tip_tx, _) = broadcast::channel::<tip::TipChanged>(64);
    Node {
        path: tmp.path().join("db"),
        _tmp: tmp,
        dag,
        store,
        mempool: Arc::new(Mempool::new()),
        node_state: Arc::new(RwLock::new(NodeState::default())),
        shielded: Arc::new(RwLock::new(ShieldedPool::new())),
        tip_tx,
    }
}

/// One block on the node's tip, as the built-in miner builds it.
fn mine_one(n: &Node, spk: &[u8], ts: u64) -> Block {
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::miner_coinbase_reserve(spk))
        .expect("template");
    assert_eq!(tmpl.bits, OBB_REGTEST_POW_LIMIT_BITS);
    let cb = tmpl.miner_coinbase(spk.to_vec());
    let mut b = template::assemble_block(&tmpl, cb, ts).expect("template self-check");
    b.header.version = OBB_BLOCK_VERSION;
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
    b
}

fn ctx(n: &Node) -> ingress::AcceptCtx<'_> {
    ingress::AcceptCtx {
        dag: &n.dag, store: &n.store, mempool: &n.mempool, node_state: &n.node_state,
        tip_tx: Some(&n.tip_tx), shielded: &n.shielded,
    }
}

/// The node's proof-of-work gate, evaluated inline and counted.
struct CountingPow(usize);

impl PowGate for CountingPow {
    fn check(&mut self, block: &Block, _hash: &[u8; 32]) -> PowCheck {
        self.0 += 1;
        if block.validate_pow() { PowCheck::Valid } else { PowCheck::Invalid }
    }
}

/// Deliver `b` to the ingress core: `solicited` is the answer to one of the
/// node's own pulls, otherwise gossip nobody asked for.
fn feed(core: &mut BlockIngress, n: &Node, b: &Block, solicited: bool, gate: &mut CountingPow) -> BlockOutcome {
    match core.handle_block_gated(b.clone(), b.block_hash(), b.to_wire_bytes().len(), None, solicited,
                                  std::time::Instant::now(), unix_now(), &ctx(n), gate) {
        ingress::Gated::Done(o) => o,
        ingress::Gated::PowPending(_) => panic!("an inline gate never defers"),
    }
}

/// A transaction that is not in any block's Merkle tree.
fn stray_tx() -> core::Transaction {
    core::Transaction {
        version: 1,
        inputs: vec![core::TxInput { prev_txid: [7; 32], prev_index: 0, script_sig: vec![], sequence: u32::MAX }],
        outputs: vec![core::TxOutput { value: 100_000, script_pubkey: vec![1; 20] }],
        locktime: 0,
    }
}

/// V-1. A peer sends bytes with no proof of work and a body that is not the
/// one the header commits to. The node must refuse them for the proof, which
/// costs one double SHA-256 of 80 bytes, and must not hash the body first:
/// before the fix the Merkle root over the whole body (up to the block size
/// limit) was computed for any bytes a peer cared to send.
#[test]
fn the_proof_of_work_of_a_received_block_is_judged_before_its_body() {
    let bytes = snapshot();
    let n = boot(&bytes);
    let k = key();
    let good = mine_one(&n, &k.spk, unix_now());

    // No proof, and a body the header does not commit to.
    let mut unproven = good.clone();
    unproven.transactions.push(stray_tx());
    while unproven.validate_pow() {
        unproven.header.nonce += 1;
    }
    let mut core = BlockIngress::new().with_minimum_chain_work(0);
    let mut gate = CountingPow(0);
    match feed(&mut core, &n, &unproven, false, &mut gate) {
        BlockOutcome::Invalid(reason) => assert_eq!(reason, "invalid SHA-256d proof of work"),
        other => panic!("unproven bytes must be refused as invalid: {other:?}"),
    }
    assert_eq!(gate.0, 0, "refused before the proof-of-work gate and its budgets");

    // A proven header with a body that is not its own: the structure check
    // still runs, after the proof.
    let mut forged = good.clone();
    forged.transactions.push(stray_tx());
    assert!(forged.validate_pow(), "the proof covers the header only");
    match feed(&mut core, &n, &forged, false, &mut gate) {
        BlockOutcome::Invalid(reason) => assert_eq!(reason, "invalid merkle root"),
        other => panic!("a body that is not the header's must be refused: {other:?}"),
    }

    // The block itself is accepted. It is also the real stall of D-1: the
    // newest block this node holds is the regtest genesis of 2026-10-18, the
    // block is stamped now, and the relief it claims over its parent is the
    // relief the node's own DAG shows.
    match feed(&mut core, &n, &good, false, &mut gate) {
        BlockOutcome::Processed { result, .. } => assert_eq!(result, Ok(good.block_hash())),
        other => panic!("{other:?}"),
    }
    assert_eq!(sel_tip(&n), Some(good.block_hash()));
}

/// D-1. Stall relief makes a block's target easier by its own time minus its
/// parents' latest time. A miner names the genesis (weeks old) as the only
/// parent of a block stamped now, while the node already holds three newer
/// blocks: the stall it claims did not happen. Sent unrequested, the block
/// is dropped before anything is hashed or stored. The same block is taken
/// when the node asked for it (sync, a missing parent), so a node on a
/// minority branch can still be brought to the heavier chain.
#[test]
fn an_unrequested_block_cannot_claim_relief_over_stale_parents() {
    let bytes = snapshot();
    let n = boot(&bytes);
    let k = key();
    let t0 = unix_now();
    for i in 1..=3u64 {
        let b = mine_one(&n, &k.spk, t0 + i);
        assert_eq!(accept(&n, &b), Ok(b.block_hash()), "block {i}");
    }
    let tip = sel_tip(&n).unwrap();
    assert_eq!(n.dag.read().get_block_data(&tip).unwrap().height, 3);

    // The same miner on a second data directory that never saw those blocks.
    let other = boot(&bytes);
    let stale = mine_one(&other, &k.spk, t0 + 5);
    assert_eq!(stale.header.parents, vec![OBB_REGTEST_GENESIS_HASH]);
    assert!(stale.validate_pow() && stale.validate_structure_without_pow().is_ok(), "a valid block in itself");

    let mut core = BlockIngress::new().with_minimum_chain_work(0);
    let mut gate = CountingPow(0);
    let outcome = feed(&mut core, &n, &stale, false, &mut gate);
    assert!(matches!(outcome, BlockOutcome::Dropped(DropReason::UnrequestedStaleRelief)),
            "an unrequested block over stale parents is dropped: {outcome:?}");
    assert_eq!(gate.0, 0, "dropped before its proof of work is evaluated");
    assert!(!n.dag.read().has_block(&stale.block_hash()), "not stored");
    assert_eq!(sel_tip(&n), Some(tip));

    // Requested: judged like any other block, and accepted as a side block.
    match feed(&mut core, &n, &stale, true, &mut gate) {
        BlockOutcome::Processed { result, .. } => assert_eq!(result, Ok(stale.block_hash())),
        other => panic!("a requested block is not subject to the rule: {other:?}"),
    }
    assert!(n.dag.read().has_block(&stale.block_hash()));
    assert_eq!(sel_tip(&n), Some(tip), "one block over the genesis does not outweigh three");
}

/// M-3. The supply audit is a metric of the running node, not only an RPC an
/// operator has to remember to call: -1 before the first run, 1 with the
/// height after a run over a sound set, 0 when the set holds more than the
/// issuance allows, and back to 1 when it is sound again.
#[test]
fn the_supply_audit_is_a_metric() {
    use gnb::storage::utxo_audit::{run_periodic_audit, PERIODIC_AUDIT_FIRST_DELAY_SECS, PERIODIC_AUDIT_INTERVAL_SECS};
    let metrics = Arc::new(gnb::metrics::MetricsState::new("test", "obenblock-regtest"));
    let gauge = |name: &str| metrics.registry.gather().iter().find(|f| f.name() == name)
        .map(|f| f.get_metric()[0].get_gauge().value() as i64);
    assert_eq!(gauge("gnb_supply_audit_ok"), Some(-1), "-1 until the first audit has run");
    assert_eq!(gauge("gnb_supply_audit_height"), Some(0));
    // The process-wide handle the node's setters write to (main.rs installs
    // it the same way). This test binary installs it here only.
    gnb::metrics::install(metrics.clone());
    assert!(Arc::ptr_eq(gnb::metrics::get().expect("installed"), &metrics));
    // Ten minutes after start, then once per epoch (720 blocks of 30 s).
    assert_eq!((PERIODIC_AUDIT_FIRST_DELAY_SECS, PERIODIC_AUDIT_INTERVAL_SECS), (600, 21_600));

    let n = boot(&snapshot());
    let k = key();
    let t0 = core::genesis_block().header.timestamp;
    // The genesis ledger alone, then three connected blocks.
    let at_genesis = run_periodic_audit(&n.store).expect("audit");
    assert!(at_genesis.ok() && at_genesis.height == 0, "{at_genesis:?}");
    assert_eq!((gauge("gnb_supply_audit_ok"), gauge("gnb_supply_audit_height")), (Some(1), Some(0)));
    for i in 1..=3u64 {
        let b = mine_one(&n, &k.spk, t0 + 10 * i);
        accept(&n, &b).expect("accept");
    }
    let sound = run_periodic_audit(&n.store).expect("audit");
    assert!(sound.ok(), "{sound:?}");
    assert_eq!((sound.height, sound.applied_blocks), (3, 3));
    assert_eq!((gauge("gnb_supply_audit_ok"), gauge("gnb_supply_audit_height")), (Some(1), Some(3)));

    // An output no transaction created, worth one unit more than everything
    // the set may still gain: the total is above the issuance.
    let room = sound.unclaimed_sat().expect("within the bound");
    let extra = core::TxOutput { value: u64::try_from(room).unwrap() + 1, script_pubkey: vec![0xEE; 20] };
    n.store.put_utxo(&[0xEE; 32], 0, &extra).unwrap();
    let inflated = run_periodic_audit(&n.store).expect("the audit itself runs");
    assert!(!inflated.ok() && !inflated.supply_ok(), "{inflated:?}");
    assert_eq!(inflated.total_sat, inflated.max_supply_sat() + 1);
    assert_eq!((gauge("gnb_supply_audit_ok"), gauge("gnb_supply_audit_height")), (Some(0), Some(3)),
               "the alert condition: gnb_supply_audit_ok == 0");
    // The audit changed nothing and the node still works: it is a report.
    assert_eq!(sel_tip(&n), Some(sound.best_block.unwrap()));
    assert!(n.store.get_utxo(&[0xEE; 32], 0).unwrap().is_some());

    // Exactly at the bound is sound (the comparison is not strict), and the
    // gauge recovers.
    n.store.put_utxo(&[0xEE; 32], 0, &core::TxOutput { value: u64::try_from(room).unwrap(), ..extra.clone() }).unwrap();
    let at_bound = run_periodic_audit(&n.store).expect("audit");
    assert!(at_bound.supply_ok() && at_bound.unclaimed_sat() == Some(0), "{at_bound:?}");
    assert!(at_bound.ok(), "{at_bound:?}");
    assert_eq!(gauge("gnb_supply_audit_ok"), Some(1));
}
