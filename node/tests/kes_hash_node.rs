//! Witness key version 2 (scheme 1: ML-DSA-65 AND Falcon-1024 AND a
//! hash-based one-time signature; docs/DESIGN-powit-kes-hash.md) through the
//! node: the PoWit pool, the witness duty with its signer record, the block
//! template, block acceptance, the finality certificate and the RPC views.
//!
//! One chain on ObenBlock regtest (epochs of 20 blocks, checkpoint slots
//! every 5, PoCI launch at height 100; the version 2 gate is active from
//! height 0 there), built through the real acceptance pipeline. Four
//! witnesses of equal weight mine one share per key per epoch:
//!
//! * key 0: version 2, held by a `WitnessDuty` (key file, vote record);
//! * key 1: version 2, in memory;
//! * keys 2 and 3: version 1.
//!
//! What it shows, in order:
//!
//! 1. a version 2 vote with ONE of its three signatures invalid (the hash
//!    half; the ML-DSA-65 signature; the Falcon-1024 signature), the other
//!    two valid, is refused by the pool, held nowhere, and a block carrying
//!    it is rejected;
//! 2. below the gate (thread override) a valid version 2 vote is no vote;
//! 3. the duty signs a version 2 vote, with the one-time key of the slot in
//!    the vote record;
//! 4. pool -> template -> header-job block: two votes of four are no quorum;
//!    the third, a version 2 vote, justifies; the next slot's four votes
//!    finalize;
//! 5. `getfinalitycertificate`: the certificate with both key versions
//!    decodes and verifies, and stops verifying when any one of the three
//!    signatures of a version 2 vote in it is altered;
//! 6. `getpowitinfo` names the key versions and the gate;
//! 7. a version 2 exit goes pool -> template -> block; one with a broken
//!    hash half is refused;
//! 8. sizes, against the relay limit of one PoWit item.
//!
//! The chain id and the PoWit pool are process-wide: this binary runs one
//! test, on ObenBlock regtest only.

mod fix_common;
use fix_common::*;

use std::sync::atomic::AtomicBool;

use gnb::consensus::BlockHash;
use gnb::core::activation::NEVER;
use gnb::core::activation_kes_hash as gate;
use gnb::core::kes::KesSigner;
use gnb::core::kes_hash::{self, Duty, KesHashKeyFile, KesHashSigner, KeyVersion, WitnessSigner};
use gnb::core::pow_scheme::{self, OBB_BLOCK_VERSION};
use gnb::core::powit::poci::{self, CertReject, Certificate, Kes, PociEvidence, OBB_REGTEST_POCI as PP};
use gnb::core::powit::{Attestation, ChainView, Checkpoint, KeyId, PowitBody, PowitState, WitnessExit};
use gnb::core::{self, Block, BlockHeader, ChainId, MerkleRoot, Transaction, TxInput};
use gnb::mining::sha256d as job;
use gnb::network::MAX_WIRE_POWIT_ITEM;
use gnb::pow;
use gnb::powit::{self, DagChainView};
use gnb::template;
use tempfile::TempDir;

const EL: u64 = PP.epoch_len;
const IV: u64 = PP.checkpoint_interval;
const N: usize = 4;
/// 16 epochs: the launch is in epoch 5 and the test ends in epoch 5 or 6.
const DEPTH: u8 = 4;
const PASSWORD: &str = "correct horse battery staple 42";
/// Where the ML-DSA-65 signature ends inside the hybrid signature of a
/// version 2 vote: envelope (4) ‖ ML-DSA-65 (3309) ‖ Falcon-1024.
const MLDSA_END: usize = 4 + gnb::crypto::MLDSA_SIG_LEN;

struct Witness {
    /// `None` for key 0: its key is in the duty's key file only.
    signer: Option<WitnessSigner>,
    id: KeyId,
}

impl Witness {
    fn vote(&mut self, config_id: &[u8; 32], source: Checkpoint, target: Checkpoint) -> Attestation {
        let s = self.signer.as_mut().expect("a key held in memory");
        let e = PP.epoch_of(target.height);
        if e > s.epoch() {
            s.evolve_to(e).unwrap();
        }
        s.sign_vote_v3(PP.chain_id, config_id, source, target).unwrap()
    }
}

fn state(n: &Node, h: &BlockHash) -> PowitState {
    powit::load_state(&n.store, h).expect("PoWit state")
}

fn height_of(n: &Node, h: &BlockHash) -> u64 {
    n.dag.read().get_block_data(h).expect("known block").height
}

fn seal(b: &mut Block) {
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
}

/// One block on `parent`: the share of the key whose turn it is (one share
/// per key per epoch), and the given PoWit items.
fn build(n: &Node, parent: BlockHash, ids: &[KeyId], atts: Vec<Attestation>, exits: Vec<WitnessExit>) -> Block {
    let (height, pts) = {
        let d = n.dag.read();
        let pd = d.get_block_data(&parent).expect("parent known");
        (pd.height + 1, pd.timestamp)
    };
    let mut shares = Vec::new();
    if let Some(i) = (0..N).find(|&i| height % EL == 2 + i as u64) {
        let pb = n.store.get_block(&parent).unwrap().expect("parent body");
        let stop = AtomicBool::new(false);
        shares.push(powit::mine_share(&pb, parent, ids[i], &[0x51; 20], height << 16, 1 << 20, &stop)
            .expect("a share at the regtest target"));
    }
    let cb = Transaction {
        version: 1,
        inputs: vec![TxInput { prev_txid: [0; 32], prev_index: u32::MAX, script_sig: format!("t{height}").into_bytes(),
                               sequence: u32::MAX }],
        outputs: Block::coinbase_outputs(height, vec![0xC0; 20], 0, &shares),
        locktime: 0,
    };
    let bits = pow::expected_block_bits(pts, height, pts + 1).unwrap();
    let mut b = Block {
        header: BlockHeader { version: OBB_BLOCK_VERSION, parents: vec![parent], merkle_root: MerkleRoot::ZERO,
                              timestamp: pts + 1, bits, nonce: 0 },
        transactions: vec![cb],
        blue_score: height,
        height,
        shielded_transactions: Vec::new(),
        powit: PowitBody { shares, attestations: atts, exits, ..Default::default() },
    };
    commit_block(&mut b);
    seal(&mut b);
    b
}

/// The node's own block from its template (the PoWit pool's items), as a
/// SHA-256d header job gives it to a miner.
fn mine_template(n: &Node) -> (template::BlockTemplate, Block) {
    let params = pow_scheme::node_sha256d_params().expect("ObenBlock mines SHA-256d");
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE)
        .unwrap();
    let hj = job::header_job(&tmpl, &params, &[0x5A; 20], [1, 2, 3, 4, 5, 6, 7, 8], tmpl.parent_timestamp + 1)
        .expect("header job");
    let mut b = hj.block.clone();
    assert_eq!(b.powit, tmpl.powit);
    seal(&mut b);
    (tmpl, b)
}

/// The open slot a block on `tip` may carry votes for, if any: the newest
/// slot at or below the next height, above the justified checkpoint.
fn open_slot(n: &Node, tip: &BlockHash) -> Option<Checkpoint> {
    let st = powit::load_state(&n.store, tip)?;
    st.poci_config()?;
    let slot = (height_of(n, tip) + 1) / IV * IV;
    if slot <= st.justified.height {
        return None;
    }
    let d = n.dag.read();
    DagChainView { dag: &d, start: Some(*tip) }.selected_at(slot).map(|hash| Checkpoint { height: slot, hash })
}

/// Which of the three signatures of a version 2 vote verify on their own:
/// (ML-DSA-65, Falcon-1024, hash-based).
fn parts(a: &Attestation, config_id: &[u8; 32]) -> (bool, bool, bool) {
    let msg = poci::attestation_message_v3(PP.chain_id, config_id, &a.witness, &a.source, &a.target);
    let duty = Duty::vote(&PP, a.target.height).expect("a slot");
    let hash_part = kes_hash::verify_hash_half(PP.chain_id, &a.witness, duty.epoch, duty.slot, &msg, &a.sig);
    let (mldsa, falcon) = kes_hash::decode_sig(&a.sig.sig, DEPTH)
        .map(|(l, _, _)| kes_hash::verify_lattice_components(kes_hash::SCHEME_TRIPLE, &a.sig.leaf_pk, &msg, l))
        .unwrap_or((false, false));
    (mldsa, falcon, hash_part.is_some())
}

/// Byte offsets inside the `sig` field of a version 2 signature: one in the
/// ML-DSA-65 signature, one in the Falcon-1024 nonce, one in a WOTS+ chain.
fn offsets(sig: &[u8]) -> (usize, usize, usize) {
    let (lattice, _, _) = kes_hash::decode_sig(sig, DEPTH).expect("a version 2 signature");
    (2 + 4 + 1_000, 2 + MLDSA_END + 9, 2 + lattice.len() + 32 + 5 * 32)
}

/// `a` with one bit flipped at `at` of its `sig` field.
fn flipped(a: &Attestation, at: usize) -> Attestation {
    let mut bad = a.clone();
    bad.sig.sig[at] ^= 0x10;
    bad
}

#[test]
fn version_2_witness_keys_vote_justify_finalize_and_exit_through_the_node() {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest, "one chain id per test binary");
    assert!(gate::kes_hash_active_at(PP.chain_id, 0), "regtest: version 2 from height 0");
    assert_eq!(MAX_WIRE_POWIT_ITEM, 40 * 1024, "the limit `gnb-crypto/tests/kes_hash_cost.rs` checks sizes against");

    // ── Keys ──────────────────────────────────────────────────────────────
    // Throwaway keys from fixed seeds, in this test's own temporary directory.
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("witness.key");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(dir.path().join("pw"), format!("{PASSWORD}\n")).unwrap();
    let key0 = KesHashSigner::generate(PP.chain_id, DEPTH, [0xA0; 32], |_| {}).unwrap();
    let public0 = key0.public();
    KesHashKeyFile::seal(&key0, PASSWORD).unwrap().save(&key_path).unwrap();
    drop(key0);
    let key1 = KesHashSigner::generate(PP.chain_id, DEPTH, [0xA1; 32], |_| {}).unwrap();
    let mut ws: Vec<Witness> = vec![
        Witness { signer: None, id: public0.witness_id() },
        Witness { id: key1.public().witness_id(), signer: Some(WitnessSigner::V2(key1)) },
    ];
    for seed in [0xA2u8, 0xA3] {
        let s = KesSigner::generate(DEPTH, [seed; 32], |_| {}).unwrap();
        ws.push(Witness { id: s.public().witness_id(), signer: Some(WitnessSigner::V1(s)) });
    }
    let ids: Vec<KeyId> = ws.iter().map(|w| w.id).collect();
    assert_eq!(kes_hash::key_version(&public0), Some(KeyVersion::V2 { scheme: kes_hash::SCHEME_TRIPLE, depth: DEPTH }));
    assert_eq!(public0.depth, 0xA0 | DEPTH, "1 s s d d d d d with scheme 1");

    // ── The chain up to the first open slot after the launch ──────────────
    let genesis = mk_genesis(unix_now() - 40_000);
    let n = node_with(&genesis, &[]);
    let mut tip = genesis.block_hash();
    // Past the share heights of the epoch (2..=5 after its opening), so the
    // template blocks below skip nobody's share.
    let ready = |n: &Node, tip: &BlockHash| open_slot(n, tip).is_some() && (height_of(n, tip) + 1) % EL > 1 + N as u64;
    while !ready(&n, &tip) {
        let b = build(&n, tip, &ids, Vec::new(), Vec::new());
        tip = accept(&n, &b).unwrap_or_else(|e| panic!("h={}: {e}", b.height));
    }
    let st = state(&n, &tip);
    let cfg = st.poci_config().expect("PoCI launched").clone();
    let cid = cfg.id();
    let total = cfg.total();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(cfg.weight(id).map(|w| w * N as u128), Some(total), "key {i}: a quarter of the weight, by its shares");
    }
    let source = st.justified;
    let target = open_slot(&n, &tip).unwrap();
    let epoch = PP.epoch_of(target.height);
    println!("launch {}, first slot voted {} (epoch {epoch}), justified {}", PP.launch_height(), target.height,
             source.height);

    // ── 1. One invalid signature of three: no vote ────────────────────────
    let good1 = ws[1].vote(&cid, source, target);
    assert!(good1.verify_signature_v3(&PP, &cid));
    assert_eq!(parts(&good1, &cid), (true, true, true));
    let (at_mldsa, at_falcon, at_wots) = offsets(&good1.sig.sig);
    let no_mldsa = flipped(&good1, at_mldsa);
    let no_falcon = flipped(&good1, at_falcon);
    let no_hash = flipped(&good1, at_wots);
    assert_eq!(parts(&no_mldsa, &cid), (false, true, true), "valid hash half, valid Falcon-1024, invalid ML-DSA-65");
    assert_eq!(parts(&no_falcon, &cid), (true, false, true), "valid hash half, valid ML-DSA-65, invalid Falcon-1024");
    assert_eq!(parts(&no_hash, &cid), (true, true, false), "valid lattice half, invalid hash half");
    let vote_k2 = ws[2].vote(&cid, source, target);
    let vote_k3 = ws[3].vote(&cid, source, target);
    let counts_before = powit::pool().counts();
    for (what, bad) in [("ML-DSA-65", &no_mldsa), ("Falcon-1024", &no_falcon), ("hash-based", &no_hash)] {
        assert!(!bad.verify_signature_v3(&PP, &cid), "{what}");
        // The pool: refused. (Under PoCI a signature that fails under the
        // configuration in force is reported as naming another one; the
        // pool cannot tell the two apart.) Nothing is held.
        let err = {
            let d = n.dag.read();
            powit::pool().admit_attestation(bad.clone(), &d, &n.store).unwrap_err()
        };
        assert_eq!(err, powit::POWIT_ATTESTATION_OTHER_CONFIG, "{what}");
        assert_eq!(powit::pool().counts(), counts_before, "{what}: the pool holds nothing of it");
        assert!(powit::pool().votes_of(&ids[1]).0.is_empty(), "{what}");
        // A block: two valid votes and this one is an invalid block, so the
        // vote reaches no tally.
        let b = build(&n, tip, &ids, vec![vote_k2.clone(), vote_k3.clone(), bad.clone()], Vec::new());
        let err = accept(&n, &b).unwrap_err();
        assert!(err.contains("invalid attestation signature"), "{what}: {err}");
        assert_eq!(sel_tip(&n), Some(tip), "{what}: the tip did not move");
    }

    // ── 2. Below the gate a valid version 2 vote is no vote ───────────────
    {
        let _off = gate::scoped_override(NEVER);
        assert!(!good1.verify_signature_v3(&PP, &cid));
        let d = n.dag.read();
        let err = powit::pool().admit_attestation(good1.clone(), &d, &n.store).unwrap_err();
        assert_eq!(err, powit::POWIT_ATTESTATION_OTHER_CONFIG);
        // Version 1 votes are what they were.
        assert!(vote_k2.verify_signature_v3(&PP, &cid));
    }
    assert_eq!(powit::pool().counts(), counts_before);

    // ── 3. The duty signs a version 2 vote; the one-time key is recorded ──
    let duty = powit::WitnessDuty::load(&key_path, &dir.path().join("pw"), vec![0x51], &data_dir).unwrap();
    let att0 = {
        let d = n.dag.read();
        duty.maybe_attest(&d, &n.store).unwrap().expect("the duty votes for the open slot")
    };
    assert_eq!((att0.witness.clone(), att0.source, att0.target), (public0.clone(), source, target));
    assert!(att0.verify_signature_v3(&PP, &cid));
    assert_eq!(parts(&att0, &cid), (true, true, true));
    let vote_duty = Duty::vote(&PP, target.height).unwrap();
    assert_eq!(vote_duty.leaf(), 16 * epoch + (target.height % EL) / IV);
    let leaves = duty.guard().leaves();
    assert_eq!(leaves.len(), 1);
    assert_eq!((leaves[0].leaf, leaves[0].duty.as_str()), (vote_duty.leaf(), "vote"));
    assert_eq!(leaves[0].digest,
               hex::encode(poci::attestation_message_v3(PP.chain_id, &cid, &public0, &source, &target)));
    let record = gnb::powit_signer::read_record(&gnb::powit_signer::record_path(&data_dir, &ids[0]), &ids[0])
        .unwrap().expect("the vote record is on disk");
    assert_eq!(record.leaves, leaves, "the one-time key is in the record file");
    {
        let d = n.dag.read();
        assert!(duty.maybe_attest(&d, &n.store).unwrap().is_none(), "signed once: waits for inclusion");
    }

    // ── 4. Pool -> template -> block: quorum counts both key versions ─────
    {
        let d = n.dag.read();
        powit::pool().admit_attestation(vote_k2.clone(), &d, &n.store).expect("version 1 vote admitted");
        powit::pool().admit_attestation(vote_k3.clone(), &d, &n.store).expect("version 1 vote admitted");
    }
    let (tmpl, b) = mine_template(&n);
    assert_eq!(tmpl.powit.attestations.len(), 2);
    tip = accept(&n, &b).expect("the block with two version 1 votes is accepted");
    let after_two = state(&n, &tip);
    assert_eq!(after_two.justified, source, "two of four: no quorum");
    assert_eq!(after_two.votes.get(&target).map(|v| v.len()), Some(2));

    {
        let d = n.dag.read();
        powit::pool().admit_attestation(att0.clone(), &d, &n.store).expect("the version 2 vote is admitted");
    }
    let (tmpl, b) = mine_template(&n);
    assert_eq!(tmpl.powit.attestations, vec![att0.clone()], "the template carries the version 2 vote");
    let wire = tmpl.powit_wire();
    let vote_wire = att0.to_wire_bytes();
    assert!(wire.windows(vote_wire.len()).any(|w| w == vote_wire.as_slice()), "byte for byte in the section");
    let block_size = b.to_wire_bytes().len();
    tip = accept(&n, &b).expect("the block with the version 2 vote is accepted");
    let after_three = state(&n, &tip);
    assert_eq!(after_three.justified, target, "three of four, one of them a version 2 key: quorum");

    // The next slot: all four vote (key 0 through its duty), the first slot
    // becomes final.
    while open_slot(&n, &tip).is_none() {
        let b = build(&n, tip, &ids, Vec::new(), Vec::new());
        tip = accept(&n, &b).unwrap_or_else(|e| panic!("h={}: {e}", b.height));
    }
    let next = open_slot(&n, &tip).unwrap();
    assert_eq!(next.height, target.height + IV, "the direct child of the justified checkpoint");
    let st = state(&n, &tip);
    let cid2 = st.poci_config().unwrap().id();
    assert_eq!(st.justified, target);
    let att0b = {
        let d = n.dag.read();
        duty.maybe_attest(&d, &n.store).unwrap().expect("the duty votes for the next slot")
    };
    assert_eq!((att0b.source, att0b.target), (target, next));
    assert_eq!(duty.guard().leaves().len(), 2, "one one-time key per vote");
    let votes = vec![att0b.clone(), ws[1].vote(&cid2, target, next), ws[2].vote(&cid2, target, next),
                     ws[3].vote(&cid2, target, next)];
    let b = build(&n, tip, &ids, votes.clone(), Vec::new());
    tip = accept(&n, &b).expect("the block with four votes of both versions is accepted");
    let fin = state(&n, &tip);
    assert_eq!(fin.justified, next);
    assert_eq!(fin.finalized, target, "the first slot is final");

    // ── 5. The finality certificate ───────────────────────────────────────
    let cert_json = {
        let d = n.dag.read();
        powit::certificate::rpc_json(&d, &n.store, None)
    };
    assert!(cert_json.get("error").is_none(), "{cert_json}");
    assert_eq!(cert_json["checkpoint"]["slot"], target.height);
    assert_eq!(cert_json["target"]["slot"], next.height);
    assert_eq!(cert_json["votes"], 4);
    assert_eq!(cert_json["votes_key_version_2"], 2);
    let cert_bytes = hex::decode(cert_json["certificate"].as_str().unwrap()).unwrap();
    assert_eq!(cert_json["size"], cert_bytes.len());
    let cert = Certificate::<Kes>::decode(&cert_bytes).expect("the certificate decodes");
    let cert_cfg = powit::certificate::load_config(&n.store, &cert.config_id).expect("its configuration is kept");
    assert_eq!(cert.verify(&PP, &cert_cfg), Ok(()));
    let v2_votes: Vec<usize> = cert.votes.iter().enumerate()
        .filter(|(_, (p, _))| matches!(kes_hash::key_version(p), Some(KeyVersion::V2 { .. }))).map(|(i, _)| i).collect();
    assert_eq!(v2_votes.len(), 2);
    for &i in &v2_votes {
        let (at_mldsa, at_falcon, at_wots) = offsets(&cert.votes[i].1.sig);
        for (what, at) in [("ML-DSA-65", at_mldsa), ("Falcon-1024", at_falcon), ("hash-based", at_wots)] {
            let mut bad = Certificate::<Kes>::decode(&cert_bytes).unwrap();
            bad.votes[i].1.sig[at] ^= 0x10;
            assert_eq!(bad.verify(&PP, &cert_cfg), Err(CertReject::Signature), "vote {i}: {what}");
            // The altered certificate is what its bytes say (no decode error
            // hides the signature check).
            assert_eq!(Certificate::<Kes>::decode(&bad.encode()).unwrap().verify(&PP, &cert_cfg),
                       Err(CertReject::Signature));
        }
    }
    // Below the gate the same certificate does not verify: its version 2
    // votes are no votes there.
    {
        let _off = gate::scoped_override(NEVER);
        assert_eq!(cert.verify(&PP, &cert_cfg), Err(CertReject::Signature));
    }

    // ── 6. getpowitinfo ───────────────────────────────────────────────────
    let info = {
        let d = n.dag.read();
        powit::info_json(&d, &n.store)
    };
    assert_eq!(info["poci"]["witness_key_versions"], serde_json::json!({
        "admitted_schemes": [1],
        "activation_height": 0,
        "legacy_sunset_height": null,
        "version_2_active": true,
        "version_1_accepted": true,
    }));

    // ── 7. A version 2 exit ───────────────────────────────────────────────
    let exit_epoch = PP.epoch_of(height_of(&n, &tip) + 1);
    let exit = {
        let s = ws[1].signer.as_mut().unwrap();
        if exit_epoch > s.epoch() {
            s.evolve_to(exit_epoch).unwrap();
        }
        s.sign_exit(PP.chain_id).unwrap()
    };
    assert_eq!(exit.epoch, exit_epoch);
    assert!(exit.verify_signature(PP.chain_id));
    let mut bad_exit = exit.clone();
    let (_, _, at_wots) = offsets(&bad_exit.sig.sig);
    bad_exit.sig.sig[at_wots] ^= 0x10;
    {
        let d = n.dag.read();
        assert_eq!(powit::pool().admit_exit(bad_exit, &d, &n.store).unwrap_err(), powit::POWIT_BAD_EXIT_SIGNATURE);
        assert!(powit::pool().exits_snapshot().is_empty());
        powit::pool().admit_exit(exit.clone(), &d, &n.store).expect("the version 2 exit is admitted");
    }
    let (tmpl, b) = mine_template(&n);
    assert_eq!(tmpl.powit.exits, vec![exit.clone()]);
    tip = accept(&n, &b).expect("the block with the version 2 exit is accepted");
    assert!(state(&n, &tip).exited.contains_key(&ids[1]), "key 1 has left");

    // ── 8. Sizes ──────────────────────────────────────────────────────────
    let v1_vote = vote_k2.to_wire_bytes().len();
    let v2_vote = att0.to_wire_bytes().len();
    // Two version 2 votes as evidence would carry them (sizes only: these
    // two are no evidence).
    let evidence = PociEvidence { config_id: cid, a: att0.clone(), b: att0b.clone() }.to_wire_bytes().len();
    let (lattice, _, sig_xmss) = kes_hash::decode_sig(&att0.sig.sig, DEPTH).unwrap();
    let hash_half = 2 + 32 + sig_xmss.len();
    assert_eq!(hash_half, 2 + 32 + 2_144 + (DEPTH as usize + 4) * 32);
    // A version 2 vote is a version 1 vote plus the hash half, up to the few
    // bytes two Falcon-1024 signatures differ by.
    let falcon_slack = 64;
    assert!(v2_vote > v1_vote && v2_vote.abs_diff(v1_vote + hash_half) <= falcon_slack,
            "version 1 {v1_vote}, version 2 {v2_vote}, hash half {hash_half}");
    for item in [v2_vote, evidence, exit.to_wire_bytes().len(), powit::attestation_item(&att0).2.len()] {
        assert!(item <= MAX_WIRE_POWIT_ITEM, "{item}");
    }
    // At depth 16 with the longest lattice signature the evidence still fits.
    let deepest = evidence + 2 * ((16 - DEPTH as usize) * 64 + kes_hash::MAX_LATTICE_SIG_LEN - lattice.len());
    assert!(deepest <= MAX_WIRE_POWIT_ITEM, "{deepest}");
    println!("depth {DEPTH}: version 1 vote {v1_vote} B, version 2 vote {v2_vote} B (hash half {hash_half} B, lattice \
              signature {} B); evidence of two version 2 votes {evidence} B (depth 16, longest signatures: {deepest} B) \
              of {MAX_WIRE_POWIT_ITEM}; block with one version 2 vote {block_size} B; certificate of four votes (two \
              of version 2) {} B", lattice.len(), cert_bytes.len());
}
