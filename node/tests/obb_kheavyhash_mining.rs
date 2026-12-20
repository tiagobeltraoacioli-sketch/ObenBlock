//! ObenBlock kHeavyHash mining (docs/DESIGN-obenblock.md §4): the built-in
//! miner, `getblocktemplate`'s `kheavyhash` object and header jobs, a
//! simulated pool handing `(pre_pow_hash, time, target)` to a nonce-only
//! miner (what a kHeavyHash ASIC is given), the time window under stall
//! relief, and the `submitblock` solution, driven through the real template
//! builder and `accept::accept_block` under a process-wide kHeavyHash scheme
//! (regtest pow limit; `test-pow-limit` pins the expected bits to it) with
//! the hardening and liveness rules from genesis (thread overrides, as
//! ObenBlock has them) and PoWit from height 1 (every block after genesis,
//! as on ObenBlock; a genesis at the PoWit height needs its own stored PoWit
//! state, which belongs to the genesis package).
//!
//! Also checks `reference/obb_job_vectors.json`, which
//! `reference/obb_job_test.py` recomputes from the job fields alone (the
//! computation a pool does). Regenerate with
//! `OBB_JOB_VECTORS_WRITE=1 cargo test --release -p gnb --test obb_kheavyhash_mining`.
//!
//! Setting the scheme is irreversible, so these tests run in their own test
//! process and all set the same scheme.

mod fix_common;
use fix_common::*;

use std::sync::OnceLock;

use gnb::core::pow_scheme::{self, check_kheavyhash_pow, PowScheme, KHeavyParams, OBB_BLOCK_VERSION, OBB_REGTEST_POW_LIMIT_BITS};
use gnb::core::{self, Block, Transaction, TxInput, TxOutput};
use gnb::mining::kheavy::{self as job, HeaderJob};
use gnb::template::{self, BlockTemplate};
use gnb::pow;
use serde_json::{json, Value};

const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../reference/obb_job_vectors.json");

/// The scheme of this process: ObenBlock regtest, PoWit from height 1.
fn obb() -> KHeavyParams {
    static P: OnceLock<KHeavyParams> = OnceLock::new();
    *P.get_or_init(|| {
        let p = KHeavyParams::obenblock_regtest(1_800_000_000);
        core::set_powit_height_override(1).expect("PoWit height settable once");
        pow_scheme::set_node_pow_scheme(PowScheme::KHeavyHash(p)).expect("scheme settable once");
        p
    })
}

fn regtest_target() -> gnb_smh::difficulty::Target {
    gnb_smh::difficulty::bits_to_target(OBB_REGTEST_POW_LIMIT_BITS)
}

type Header = [u8; gnb_smh::obb_pow::POW_HEADER_LEN];

/// Header-job header with a solution's fields.
fn rolled(header: &Header, version: u32, time: u64, nonce: u64) -> Header {
    let mut h = *header;
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[68..76].copy_from_slice(&time.to_le_bytes());
    h[80..88].copy_from_slice(&nonce.to_le_bytes());
    h
}

/// kHeavyHash of an 88-byte header.
fn pow_hash(h: &Header) -> [u8; 32] {
    gnb_smh::obb_pow::PowHeader::from_bytes(h).pow_hash().expect("a matrix exists")
}

fn wins(h: &Header, target: &gnb_smh::difficulty::Target) -> bool {
    gnb_smh::obb_pow::meets_target(&pow_hash(h), target)
}

/// The first nonce from 0 whose header meets the regtest target.
fn solve(header: &Header, version: u32, time: u64) -> u64 {
    let target = regtest_target();
    (0u64..1 << 20).find(|&n| wins(&rolled(header, version, time, n), &target)).expect("regtest target")
}

fn submit(n: &Node, job: &HeaderJob, solution: Value) -> Result<[u8; 32], String> {
    let mut block = Block::from_wire_bytes(&hex::decode(job.to_json()["block"].as_str().unwrap()).unwrap()).unwrap();
    job::apply_submit_solution(&mut block, Some(&solution))?;
    accept(n, &block)
}

#[test]
fn built_in_miner_and_header_jobs_produce_accepted_blocks() {
    let params = obb();
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let fund = ([0x9Eu8; 32], 0u32, out(1_000_000_000, &k.spk));
    let n = node_with(&genesis, std::slice::from_ref(&fund));
    let gh = genesis.block_hash();
    assert_eq!(gh, genesis.header.obb_block_id(), "the block id is SHA-256d of the header");

    // A template with an empty mempool (mined later as a sibling).
    let tmpl_empty = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    assert!(tmpl_empty.hardened && core::powit_active(tmpl_empty.height));
    assert_eq!(tmpl_empty.bits, OBB_REGTEST_POW_LIMIT_BITS);

    // ── Built-in miner on a template with one transaction ─────────────────
    let spend = signed_spend_at(&k, &[(fund.0, 0)], std::slice::from_ref(&fund.2), vec![out(999_000_000, &[0x44; 20])], 1);
    n.mempool.add(spend.clone(), 1_000_000).unwrap();
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    assert_eq!(tmpl.transactions.len(), 1);
    let mut b1 = template::assemble_block(&tmpl, tmpl.miner_coinbase(vec![0xC1; 20]), unix_now()).unwrap();
    assert_eq!(b1.header.version, OBB_BLOCK_VERSION, "the scheme's block version");
    let nonce = pow::mine_header_round(&b1.header, b1.height, 0, 2, None).expect("regtest target");
    b1.header.nonce = nonce;
    assert_eq!(check_kheavyhash_pow(&b1.header, &params), Ok(()));
    let h1 = accept(&n, &b1).expect("self-mined kHeavyHash block is accepted");
    assert_eq!(h1, gnb_smh::obb_pow::block_id(&b1.header.obb_header_bytes()));

    // A sibling of b1 on genesis, mined from the earlier template.
    let mut b1b = template::assemble_block(&tmpl_empty, tmpl_empty.miner_coinbase(vec![0xC2; 20]), unix_now()).unwrap();
    b1b.header.nonce = pow::mine_header_round(&b1b.header, b1b.height, 1 << 40, 1, None).unwrap();
    assert!(b1b.header.nonce >= 1 << 40, "the nonce is 64 bits wide");
    let h1b = accept(&n, &b1b).unwrap();

    // ── Header job on the two tips ────────────────────────────────────────
    let tmpl2 = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    let mut both = vec![h1, h1b];
    both.sort_unstable();
    assert_eq!(tmpl2.parents, both, "templates carry the parents sorted ascending");
    assert_eq!(tmpl2.height, 2);

    let now = unix_now();
    let spk = vec![0x5A; 20];
    let fields = job::template_fields(&tmpl2, Some(&json!([{"header_job": {
        "coinbase_script_pubkey": hex::encode(&spk), "extranonce": "0001020304050607",
    }}])), now).unwrap();
    assert_eq!(fields["version"], json!(OBB_BLOCK_VERSION));
    assert_eq!(fields["version_rolling_mask"], json!("1fffe000"));
    assert_eq!(fields["bits"], json!(format!("{:08x}", OBB_REGTEST_POW_LIMIT_BITS)));
    assert_eq!(fields["mintime"], json!(tmpl2.parent_timestamp));
    assert_eq!(fields["merkle_root_rule"], json!("bitcoin-sha256d"));
    assert_eq!(fields["asert_bits"], fields["bits"], "no stall relief at curtime: the job is not late");
    let commitment = gnb_smh::obb_pow::parents_commitment(&tmpl2.parents);
    assert_eq!(fields["parents_commitment"], json!(hex::encode(commitment)));
    assert_eq!(fields["noncerange"], json!("0000000000000000ffffffffffffffff"));

    let job = job::header_job(&tmpl2, &params, &spk, [0, 1, 2, 3, 4, 5, 6, 7], now).unwrap();
    let jf = &fields["header_job"];
    assert_eq!(jf["header"], json!(hex::encode(job.header)));
    assert_eq!(jf["coinb1"], json!(hex::encode(&job.coinb1)));
    assert_eq!(jf["pre_pow_hash"], json!(hex::encode(job.block.header.obb_pre_pow_hash())));
    assert!(jf.get("stratum").is_none());
    assert_eq!(&job.header[4..36], &commitment);
    // A pool recomputes the root for another extranonce from the job alone.
    let other = [9u8; 8];
    let mut cb = job.coinb1.clone();
    cb.extend_from_slice(&other);
    cb.extend_from_slice(&job.coinb2);
    let root = job::header_merkle_root(&tmpl2, &gnb_smh::obb_pow::sha256d(&cb)).unwrap();
    let other_job = job::header_job(&tmpl2, &params, &spk, other, now).unwrap();
    assert_eq!(root, other_job.block.header.merkle_root);
    // That root is Bitcoin's root of the block's txids (the consensus rule).
    let txids: Vec<[u8; 32]> = other_job.block.transactions.iter().map(Transaction::txid).collect();
    assert_eq!(pow_scheme::bitcoin_merkle_root(&txids), (root, false));

    // Solutions: version inside the BIP 320 mask and a time ahead of the job's.
    let (version, time) = (OBB_BLOCK_VERSION | 0x0000_6000, job.block.header.timestamp + 1);
    let target = regtest_target();
    let losing = (0u64..).find(|&x| !wins(&rolled(&job.header, version, time, x), &target)).unwrap();
    let err = submit(&n, &job, json!({"version": version, "time": time, "nonce": losing})).unwrap_err();
    assert!(err.contains("proof") || err.contains("pow") || err.contains("PoW"), "{err}");
    // `accept_block` itself names the scheme the proof was judged under.
    let mut lb = Block::from_wire_bytes(&hex::decode(job.to_json()["block"].as_str().unwrap()).unwrap()).unwrap();
    job::apply_submit_solution(&mut lb, Some(&json!({"version": version, "time": time, "nonce": losing}))).unwrap();
    let err = gnb::accept::accept_block(&lb, lb.block_hash(), lb.height, &n.dag, &n.store, &n.mempool, &n.node_state,
                                        Some(&n.tip_tx), &n.shielded).unwrap_err();
    assert_eq!(err, "consensus rejection: invalid kHeavyHash proof of work");
    assert_eq!(gnb::ingress::verdict_for_accept_error(&err), gnb::network::GossipVerdict::Reject);
    assert_eq!(gnb::ingress::accept_error_fault(&err), gnb::ingress::BlockFault::ContextFree);
    let bad_version = OBB_BLOCK_VERSION | 0x0000_1000;
    let nonce = solve(&job.header, bad_version, time);
    assert!(submit(&n, &job, json!({"version": bad_version, "time": time, "nonce": nonce})).is_err(),
        "a version outside the BIP 320 mask is invalid");
    assert!(submit(&n, &job, json!({"version": version, "time": time})).is_err());

    let nonce = solve(&job.header, version, time);
    let h2 = submit(&n, &job, json!({"version": version, "time": time, "nonce": nonce})).expect("header-job solution is a valid block");
    assert_eq!(h2, gnb_smh::obb_pow::block_id(&rolled(&job.header, version, time, nonce)));
    assert_eq!(sel_tip(&n), Some(h2));

    // Job requests a pool gets wrong are refused, not silently changed.
    for bad in [
        json!([{"header_job": {"coinbase_script_pubkey": ""}}]),
        json!([{"header_job": {"coinbase_script_pubkey": "00".repeat(65)}}]),
        json!([{"header_job": {"coinbase_script_pubkey": "00".repeat(22)}}]),
        json!([{"header_job": {"coinbase_script_pubkey": "00".repeat(33)}}]),
        json!([{"header_job": {"coinbase_script_pubkey": "00", "extranonce": "00"}}]),
    ] {
        assert!(job::template_fields(&tmpl2, Some(&bad), now).is_err(), "{bad}");
    }
    let mut unsorted = tmpl2.clone();
    unsorted.parents.reverse();
    assert!(job::header_job(&unsorted, &params, &spk, other, now).unwrap_err().contains("header order"));
}

// ── Reference vectors ───────────────────────────────────────────────────────

/// A 33-byte spend-policy output script (tag byte + 32-byte policy hash).
fn policy_spk() -> Vec<u8> {
    let mut s = vec![core::policy::POLICY_TAG];
    s.extend_from_slice(&[0x51; 32]);
    s
}

fn fake_tx(tag: u8, value: u64) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxInput { prev_txid: [tag; 32], prev_index: 0, script_sig: vec![tag; 40], sequence: u32::MAX }],
        outputs: vec![TxOutput { value, script_pubkey: vec![tag; 20] }],
        locktime: 0,
    }
}

/// A synthetic template (no DAG: deterministic) at `height` over `parents`
/// with `n_tx` fake transactions of fee 1,000 each.
fn synthetic_template(height: u64, parents: Vec<[u8; 32]>, n_tx: u8, parent_timestamp: u64) -> BlockTemplate {
    let transactions: Vec<(Transaction, u64)> = (0..n_tx).map(|i| (fake_tx(0x30 + i, 50_000 + i as u64), 1_000)).collect();
    BlockTemplate {
        parents,
        height,
        blue_score: height,
        bits: OBB_REGTEST_POW_LIMIT_BITS,
        parent_timestamp,
        total_fees: 1_000 * n_tx as u64,
        transactions,
        subsidy: core::tokenomics::block_subsidy_sat(height),
        evicted: 0,
        tx_byte_budget: 0,
        activation_height: 0,
        hardened: true,
        powit: Default::default(),
    }
}

fn vector_cases(params: &KHeavyParams) -> Value {
    let _live = core::liveness::scoped_override(0);
    let cases = [
        ("one parent, coinbase only", 1u64, vec![[0x11u8; 32]], 0u8, [0u8; 8], vec![0x76; 20]),
        ("two parents, three transactions", 7, vec![[0x11; 32], [0x22; 32]], 3, [1, 2, 3, 4, 5, 6, 7, 8], vec![0xA9; 20]),
        ("policy script, five transactions", 40, vec![[0x01; 32], [0x80; 32], [0xFE; 32]], 5, [0xFF; 8], policy_spk()),
    ];
    let target = regtest_target();
    let mut out = Vec::new();
    for (name, height, parents, n_tx, extranonce, spk) in cases {
        let time = 1_800_000_000 + height * 30;
        let tmpl = synthetic_template(height, parents.clone(), n_tx, time - 30);
        let j = job::header_job(&tmpl, params, &spk, extranonce, time).unwrap();
        let block_version = params.block_version;
        let mut shares = Vec::new();
        for (version, dt) in [(block_version, 0u64), (block_version | 0x1FFF_E000, 1), (block_version | 0x0000_2000, 7)] {
            for nonce in [0u64, 1, 2, 0xFFFF_FFFF, 1 << 32, u64::MAX] {
                let h = rolled(&j.header, version, time + dt, nonce);
                let ph = gnb_smh::obb_pow::PowHeader::from_bytes(&h);
                shares.push(json!({
                    "version": version, "time": time + dt, "nonce": nonce,
                    "header": hex::encode(h), "block_id": hex::encode(ph.id()),
                    "pre_pow_hash": hex::encode(ph.pre_pow_hash()),
                    "pow_hash": hex::encode(pow_hash(&h)),
                    "meets_target": wins(&h, &target),
                }));
            }
        }
        // The share solution, applied to the job's block, gives that block id.
        let mut b = j.block.clone();
        let last = shares.last().unwrap();
        job::apply_submit_solution(&mut b, Some(&json!({
            "version": last["version"], "time": last["time"], "nonce": last["nonce"],
        }))).unwrap();
        assert_eq!(hex::encode(b.block_hash()), last["block_id"].as_str().unwrap());
        out.push(json!({
            "name": name,
            "height": height,
            "parents": parents.iter().map(hex::encode).collect::<Vec<_>>(),
            "txids": tmpl.transactions.iter().map(|(t, _)| hex::encode(t.txid())).collect::<Vec<_>>(),
            "job": {
                "coinb1": hex::encode(&j.coinb1),
                "coinb2": hex::encode(&j.coinb2),
                "extranonce": hex::encode(j.extranonce),
                "merkle_branch": j.merkle_branch.iter().map(hex::encode).collect::<Vec<_>>(),
                "merkle_root_rule": job::MERKLE_RULE,
                "version": block_version,
                "bits": OBB_REGTEST_POW_LIMIT_BITS,
                "time": time,
            },
            "expect": {
                "coinbase_txid": hex::encode(j.block.transactions[0].txid()),
                "merkle_root": hex::encode(j.block.header.merkle_root.0),
                "header": hex::encode(j.header),
                "block_id": hex::encode(gnb_smh::obb_pow::block_id(&j.header)),
                "pre_pow_hash": hex::encode(j.block.header.obb_pre_pow_hash()),
            },
            "shares": shares,
        }));
    }
    json!({
        "description": "ObenBlock kHeavyHash header jobs (docs/OBENBLOCK-MINING.md). Job fields produced by \
            node/tests/obb_kheavyhash_mining.rs; expect and shares derived from them by reference/obb_job.py \
            and recomputed by reference/obb_job_test.py. Headers are 88 bytes; block_id is SHA-256d(header), \
            pow_hash is kHeavyHash(pre_pow_hash, time, nonce).",
        "extranonce_bytes": job::EXTRANONCE_LEN,
        "merkle_root_rule": job::MERKLE_RULE,
        "coinbase_tag": hex::encode(job::COINBASE_TAG),
        "bip320_mask": gnb_smh::obb_pow::BIP320_VERSION_MASK,
        "cases": out,
    })
}

#[test]
fn header_job_vectors_match_the_reference_file() {
    let params = obb();
    let _act = core::activation::scoped_override(0);
    let got = vector_cases(&params);
    let text = serde_json::to_string_pretty(&got).unwrap() + "\n";
    if std::env::var_os("OBB_JOB_VECTORS_WRITE").is_some() {
        std::fs::write(VECTORS_PATH, &text).unwrap();
    }
    let want = std::fs::read_to_string(VECTORS_PATH).expect("reference/obb_job_vectors.json");
    let want: Value = serde_json::from_str(&want).unwrap();
    assert_eq!(got, want, "header jobs differ from reference/obb_job_vectors.json (regenerate, then rerun the Python check)");
    // Every case has at least one share that wins at the regtest target.
    for c in got["cases"].as_array().unwrap() {
        assert!(c["shares"].as_array().unwrap().iter().any(|s| s["meets_target"] == json!(true)), "{}", c["name"]);
    }
}

// ── A pool and a nonce-only miner ───────────────────────────────────────────

/// What a pool computes for one worker from a header job alone: the
/// worker's coinbase (its own extranonce), the Merkle root up the branch,
/// and the `pre_pow_hash` it hands to the miner with the job's time.
fn pool_worker_job(jf: &Value, extranonce: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hexs = |k: &str| hex::decode(jf[k].as_str().unwrap()).unwrap();
    let mut cb = hexs("coinb1");
    cb.extend_from_slice(extranonce);
    cb.extend_from_slice(&hexs("coinb2"));
    let mut root = gnb_smh::obb_pow::sha256d(&cb);
    for s in jf["merkle_branch"].as_array().unwrap() {
        let mut buf = root.to_vec();
        buf.extend_from_slice(&hex::decode(s.as_str().unwrap()).unwrap());
        root = gnb_smh::obb_pow::sha256d(&buf);
    }
    let header = hexs("header");
    let version = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let commitment: [u8; 32] = header[4..36].try_into().unwrap();
    let bits = u32::from_le_bytes(header[76..80].try_into().unwrap());
    (root, gnb_smh::obb_pow::pre_pow_hash(version, &commitment, &root, bits))
}

/// End to end on regtest: a node cuts a header job over a template with
/// several transactions (a non-trivial merkle branch); a pool derives a
/// worker's `pre_pow_hash` from the job's JSON alone; a miner that knows
/// only `(pre_pow_hash, time, target)` (what a kHeavyHash ASIC is given)
/// searches the 64-bit nonce from a pool-assigned prefix; the pool hands the
/// solution back with `submitblock [block, {version, time, nonce,
/// extranonce}]` and the node accepts exactly the block the miner solved.
#[test]
fn nonce_only_miner_finds_a_block_the_node_accepts() {
    let params = obb();
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 20);
    let k = key();
    let funds: Vec<_> = (0..3u8).map(|i| ([0xA0 + i; 32], 0u32, out(1_000_000_000, &k.spk))).collect();
    let n = node_with(&genesis, &funds);
    for (i, f) in funds.iter().enumerate() {
        let spend = signed_spend_at(&k, &[(f.0, 0)], std::slice::from_ref(&f.2),
                                    vec![out(999_000_000 - i as u64, &[0x44 + i as u8; 20])], 1);
        n.mempool.add(spend, 1_000_000).unwrap();
    }
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    assert_eq!(tmpl.transactions.len(), 3, "coinbase + 3: a two-level branch");
    let now = unix_now();
    let job = job::header_job(&tmpl, &params, &[0x5A; 20], [0; 8], now).unwrap();
    let jf = job.to_json();
    assert_eq!(jf["merkle_branch"].as_array().unwrap().len(), 2);

    // Pool: a coinbase extranonce and a nonce prefix per worker.
    let extranonce = [0xE1, 0xE1, 0x00, 0x07, 0, 0, 0, 1];
    let (root, pre) = pool_worker_job(&jf, &extranonce);
    let time = jf["time"].as_u64().unwrap();
    let target = gnb_smh::difficulty::bits_to_target(job.block.header.bits);
    // Miner: nothing but kHeavyHash over the nonce.
    let prefix = 0xABCDu64 << 48;
    let nonce = (prefix..prefix + (1 << 20))
        .find(|&x| gnb_smh::obb_pow::meets_target(&gnb_smh::kheavyhash::kheavyhash(&pre, time, x).unwrap(), &target))
        .unwrap();

    // The pool's submission: the job's block and the solution.
    let mut block = job.block.clone();
    job::apply_submit_solution(&mut block, Some(&json!({
        "version": OBB_BLOCK_VERSION, "time": time, "nonce": format!("{nonce:016x}"),
        "extranonce": hex::encode(extranonce),
    }))).unwrap();
    assert_eq!(block.header.merkle_root.0, root, "the node rebuilds the pool's root");
    assert_eq!(block.header.obb_pre_pow_hash(), pre, "and the hash the miner was given");
    assert_eq!(block.header.nonce, nonce);
    let id = accept(&n, &block).expect("the miner's solution is a valid ObenBlock block");
    assert_eq!(id, block.header.obb_block_id());
    assert_eq!(sel_tip(&n), Some(id));
    assert_eq!(block_id_root(&n, &id), block.header.merkle_root);

    // A solution whose extranonce does not reach the node (pool forgot it)
    // is the job's own coinbase: another root, not the miner's block.
    let mut wrong = job.block.clone();
    job::apply_submit_solution(&mut wrong, Some(&json!({
        "version": OBB_BLOCK_VERSION, "time": time, "nonce": nonce,
    }))).unwrap();
    assert_ne!(wrong.header.merkle_root, block.header.merkle_root);
    // An extranonce on a block that is not a header job's is refused.
    let mut foreign = genesis.clone();
    assert!(job::apply_submit_solution(&mut foreign, Some(&json!({
        "version": 1, "time": 1, "nonce": 1, "extranonce": "0000000000000000",
    }))).is_err());
}

fn block_id_root(n: &Node, id: &[u8; 32]) -> core::MerkleRoot {
    n.store.get_block(id).unwrap().unwrap().header.merkle_root
}

/// Stall relief (DESIGN-obenblock.md §5.1): `bits` depend on the block's own
/// time in 60-second steps after a 180 s grace. Every job's `[mintime,
/// maxtime]` stays inside one step, so any time stamped in it keeps the
/// job's bits, and the next step starts at `next_bits_time`.
#[test]
fn time_window_never_crosses_a_relief_step() {
    let params = obb();
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let parent = 1_800_000_000u64;
    // A harder ASERT base than the pow limit, so relief steps change bits.
    let mut tmpl = synthetic_template(5, vec![[0x11; 32]], 2, parent);
    tmpl.bits = 0x1d00_ffff;
    let relief = core::liveness::OBENBLOCK_STALL_RELIEF;
    let bits_at = |t: u64| core::liveness::relieve_at(tmpl.bits, parent, tmpl.height, t, 0,
                                                     core::liveness::liveness_activation_height());
    for now in [parent - 5, parent, parent + 30, parent + 239, parent + 240, parent + 299, parent + 300,
                parent + 1_000, parent + 1_799, parent + 36_000] {
        let w = job::time_window(&tmpl, now);
        assert!(w.mintime <= w.curtime && w.curtime <= w.maxtime, "now={now} {w:?}");
        assert!(w.mintime >= parent && w.maxtime <= now.max(parent) + core::MAX_FUTURE_SECS);
        for t in w.mintime..=w.maxtime {
            assert_eq!(bits_at(t), w.bits, "now={now} t={t}");
        }
        let next = w.next_bits_time.unwrap();
        assert_eq!((next - parent - relief.grace_secs as u64) % relief.step_secs as u64, 0);
        assert!(w.maxtime < next);
        // (Far behind, every step is clamped to the pow limit.)
        if w.relief_step > 0 && now < parent + 3_000 {
            assert_ne!(bits_at(w.mintime - 1), w.bits, "the window starts at its step");
        }
        let j = job::header_job(&tmpl, &params, &[0x76; 20], [3; 8], now).unwrap();
        assert_eq!(j.block.header.bits, w.bits);
        assert_eq!(j.block.header.timestamp, w.curtime);
        let f = job::template_fields(&tmpl, None, now).unwrap();
        assert_eq!(f["bits"], json!(format!("{:08x}", w.bits)), "kheavyhash.bits is the job time's");
        assert_eq!(f["asert_bits"], json!("1d00ffff"));
        assert_eq!((f["mintime"].as_u64(), f["maxtime"].as_u64()), (Some(w.mintime), Some(w.maxtime)));
    }
    // Late enough for relief: bits are easier than the ASERT base.
    assert_ne!(job::time_window(&tmpl, parent + 1_000).bits, tmpl.bits);
}

/// The coordinator's finding on obenblock/integration: header jobs hashed
/// the PoWit section without its exits list (`PowitBody::root`) while
/// consensus commits `root_with(exits)` from the liveness activation, so
/// every job failed its self-check. Now the section is committed through
/// the coinbase commitment, from the same block the validator sees: a job
/// over a template whose PoWit section carries an exit is consistent, and
/// dropping the exit breaks the commitment.
#[test]
fn header_jobs_commit_the_powit_section_with_exits() {
    let params = obb();
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let signer = core::kes::KesSigner::generate(4, [7; 32], |_| {}).unwrap();
    let exit = core::powit::WitnessExit::sign(core::ChainId::ObenBlockRegtest.to_u32(), &signer).unwrap();
    let mut tmpl = synthetic_template(3, vec![[0x22; 32]], 1, 1_800_000_000);
    tmpl.powit.exits.push(exit);
    let j = job::header_job(&tmpl, &params, &[0x76; 20], [9; 8], 1_800_000_030).expect("the job's self-check passes");
    let b = &j.block;
    assert_eq!(b.powit.exits.len(), 1);
    assert!(b.validate_merkle());
    assert_eq!(core::block_rules::check_block_hardened_at(b, 0), Ok(()));
    assert_eq!(&b.transactions[0].inputs[0].script_sig[..80], &tmpl.coinbase_commitment().unwrap()[..]);
    // The wire round trip keeps the exit and the verdict.
    let back = Block::from_wire_bytes(&b.to_wire_bytes()).unwrap();
    assert_eq!(back.block_hash(), b.block_hash());
    assert_eq!(core::block_rules::check_block_hardened_at(&back, 0), Ok(()));
    let mut stripped = b.clone();
    stripped.powit.exits.clear();
    assert_eq!(stripped.block_hash(), b.block_hash(), "the section is not in the header");
    assert!(core::block_rules::check_block_hardened_at(&stripped, 0).unwrap_err().starts_with("bad witness commitment"));
}
