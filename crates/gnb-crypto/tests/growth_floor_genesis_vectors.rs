//! The floor of the growth cap as the genesis takes it: the minimum since
//! block 0, at the divisors (64, 64) (docs/DESIGN-obenblock.md §6.3).
//!
//! Every expected value comes from
//! `reference/obb_growth_floor_genesis_vectors.json`, cut by
//! `reference/obb_growth_floor.py --genesis` (rule `since_block_0`): the 16
//! floor cases, the small history step by step, the three jump cases, the
//! five mainnet chains from block 0 and the mainnet launch (the genesis
//! header at the pow limit, block 1 at the launch bits). The histories the
//! file states as a recipe in words are built here from that recipe. The
//! file's table of the three forms (`late_entrant`), its `limits`, and in
//! `mainnet_launch` the entrant tables (`numbers`) and the seconds of
//! `one_late_first_block` are measurements of the reference, checked by the
//! reference's own tests; they are not run here.
//!
//! The last test compares the rule, over random histories with holes, with
//! the floor of each epoch alone (the rule as first built): never above it,
//! never rising, and the budget of a step never larger.

use std::collections::BTreeMap;
use std::sync::Arc;

use gnb_crypto::core::powit::growth_cap::{
    g_min_with, running_minimum, share_work, CapLedger, CapState, EpochMap, StepResult, GROWTH_DIV, G_MIN_DIV,
    G_MIN_FLOOR_START,
};
use gnb_crypto::core::genesis::OBB_MAINNET_GENESIS_BITS;
use gnb_crypto::core::pow_scheme::{OBB_LAUNCH_BITS, OBB_POW_LIMIT_BITS};
use gnb_crypto::core::powit::poci::OBB_MAINNET_POCI;
use gnb_crypto::core::powit::{params_for, BlockInput, ChainView, KeyId, PociItems, PowitState};
use gnb_crypto::core::witness_share::MAX_SHARES_PER_BLOCK;
use gnb_crypto::core::{bits_to_target, target_to_bits, ChainId};
use primitive_types::U256;
use serde_json::{json, Value};

const VECTORS: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/obb_growth_floor_genesis_vectors.json"));

/// The launch bits of the reference's histories (0x1C21518B).
const LAUNCH_BITS: u32 = 471_945_611;
/// One share thread for six hours (the reference's bench figure).
const THREAD_HASHES_PER_EPOCH: u128 = 14_300_000 * 720 * 30;
const EPOCH_LEN: u64 = 720;
const WINDOW: u64 = 112;
/// Share slots of one epoch.
const SLOTS: u128 = 720 * 16;

fn doc() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn u128s(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

fn key(hexs: &str) -> KeyId {
    assert_eq!(hexs.len(), 40);
    let mut k = [0u8; 20];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hexs[2 * i..2 * i + 2], 16).unwrap();
    }
    k
}

fn keys(v: &Value) -> Vec<KeyId> {
    v.as_array().unwrap().iter().map(|k| key(k.as_str().unwrap())).collect()
}

fn kmap(v: &Value) -> EpochMap {
    v.as_object().unwrap().iter().map(|(k, w)| (key(k), u128s(w))).collect()
}

/// Bits whose target is the target of `bits` divided by `2^doublings`
/// (reference `harder`).
fn harder(bits: u32, doublings: u32) -> u32 {
    let t = U256::from_big_endian(&bits_to_target(bits)) >> doublings;
    target_to_bits(&t.to_big_endian())
}

#[derive(Default)]
struct Hist {
    work: BTreeMap<u64, EpochMap>,
    bits: BTreeMap<u64, u32>,
}

fn hist_of(v: &Value) -> Hist {
    Hist {
        work: v["share_work"].as_object().unwrap().iter().map(|(n, m)| (n.parse().unwrap(), kmap(m))).collect(),
        bits: v["first_block_bits"].as_object().unwrap().iter()
            .map(|(n, b)| (n.parse().unwrap(), b.as_u64().unwrap() as u32)).collect(),
    }
}

/// The floor of epoch `n` alone: the rule as first built.
fn as_built(h: &Hist, el: u64, n: u64) -> u128 {
    h.bits.get(&n).map_or(0, |b| g_min_with(el, *b, G_MIN_DIV))
}

fn total(led: &CapLedger) -> u128 {
    led.weights().values().fold(0u128, |a, w| a.saturating_add(*w))
}

/// One row of the file against the step the Rust ran. A field this function
/// does not know fails the test: nothing of a row goes unchecked.
#[allow(clippy::too_many_arguments)]
fn check_row(what: &str, row: &Value, x: u64, r: &StepResult, floor: u128, h: &Hist, el: u64, led: &CapLedger,
             entrant: Option<&KeyId>)
{
    let n = x - 2;
    let o = row.as_object().unwrap();
    for (k, v) in o {
        let s = || v.as_str().unwrap_or_else(|| panic!("{what}: {k} is not a decimal string")).to_string();
        match k.as_str() {
            "x" => assert_eq!(v.as_u64(), Some(x), "{what}: x"),
            "n" => assert_eq!(v.as_u64(), Some(n), "{what}: n"),
            "w" => assert_eq!(r.w.to_string(), s(), "{what}: w"),
            "g" => assert_eq!(r.g.to_string(), s(), "{what}: g"),
            "g_min" => assert_eq!(floor.to_string(), s(), "{what}: g_min"),
            "g_min_as_built" => assert_eq!(as_built(h, el, n).to_string(), s(), "{what}: g_min_as_built"),
            "sum_x" => assert_eq!(r.sum_x.to_string(), s(), "{what}: sum_x"),
            "admitted" => assert_eq!(r.admitted.to_string(), s(), "{what}: admitted"),
            "admitted_new" => assert_eq!(r.admitted_new.to_string(), s(), "{what}: admitted_new"),
            "renewed" => assert_eq!(r.renewed.to_string(), s(), "{what}: renewed"),
            "dropped" => assert_eq!(r.dropped.to_string(), s(), "{what}: dropped"),
            "credit" => assert_eq!(r.credit, kmap(v), "{what}: credit"),
            "weights" => {
                // The file lists the keys of the case, a key without weight as
                // "0"; the ledger holds the keys with weight only.
                let want: EpochMap = kmap(v).into_iter().filter(|(_, w)| *w > 0).collect();
                assert_eq!(r.weights, want, "{what}: weights");
                assert_eq!(led.weights(), want, "{what}: the ledger's weights");
            }
            "total_weight" => assert_eq!(total(led).to_string(), s(), "{what}: total_weight"),
            "entrant_weight" => {
                let e = entrant.expect("a case with an entrant");
                assert_eq!(led.weights().get(e).copied().unwrap_or(0).to_string(), s(), "{what}: entrant_weight");
            }
            "ledger_credits" => {
                let want: BTreeMap<u64, EpochMap> = v.as_object().unwrap().iter()
                    .map(|(m, c)| (m.parse().unwrap(), kmap(c))).collect();
                let got: BTreeMap<u64, EpochMap> = led.credits().iter().map(|(m, c)| (*m, (**c).clone())).collect();
                assert_eq!(got, want, "{what}: ledger_credits");
            }
            "configuration" => {
                let want: Vec<(KeyId, u128)> = v.as_array().unwrap().iter()
                    .map(|e| (key(e[0].as_str().unwrap()), u128s(&e[1]))).collect();
                let got: Vec<(KeyId, u128)> = led.configuration(&|_, _| false).into_iter().collect();
                assert_eq!(got, want, "{what}: configuration");
            }
            "first_block_bits_of_n" => {
                assert_eq!(v.as_u64(), h.bits.get(&n).map(|b| u64::from(*b)), "{what}: first_block_bits_of_n");
            }
            "floor_bits" | "floor_epoch" => {}
            other => panic!("{what}: a field of the file this test does not check: {other}"),
        }
    }
    check_floor_source(what, o.get("floor_epoch"), o.get("floor_bits"), floor, &h.bits, el, n);
}

/// `floor_epoch` and `floor_bits`: the earliest epoch of `0 ..= n` with the
/// lowest share work and its bits; both null when the bits of an epoch are
/// not known (the floor is then 0).
fn check_floor_source(what: &str, epoch: Option<&Value>, fbits: Option<&Value>, floor: u128, bits: &BTreeMap<u64, u32>,
                      el: u64, n: u64)
{
    let (Some(fe), Some(fb)) = (epoch, fbits) else { panic!("{what}: floor_epoch and floor_bits come together") };
    if fe.is_null() || fb.is_null() {
        assert!(fe.is_null() && fb.is_null(), "{what}");
        assert_eq!(floor, 0, "{what}: bits not known give no floor");
        assert!((0..=n).any(|m| !bits.contains_key(&m)), "{what}");
        return;
    }
    let (fe, fb) = (fe.as_u64().unwrap(), fb.as_u64().unwrap() as u32);
    let best = (0..=n).map(|m| (m, bits[&m])).min_by_key(|(_, b)| share_work(*b)).unwrap();
    assert_eq!((fe, fb), best, "{what}: the earliest epoch of lowest share work");
    assert_eq!(g_min_with(el, fb, G_MIN_DIV), floor, "{what}: the floor is the term of that epoch");
}

/// Step from `led` (and the floor that goes with it) to `to`, one epoch at a
/// time, comparing every row the file shows on the way.
#[allow(clippy::too_many_arguments)]
fn run(name: &str, h: &Hist, el: u64, win: u64, led: CapLedger, floor: u128, to: u64, rows: &[&Value],
       entrant: Option<&KeyId>) -> (CapLedger, u128)
{
    let mut by_x: BTreeMap<u64, &Value> = rows.iter().map(|r| (r["x"].as_u64().unwrap(), *r)).collect();
    assert_eq!(by_x.len(), rows.len(), "{name}: one row per x");
    let (mut led, mut floor) = (led, floor);
    for x in led.epoch() + 1..=to {
        let mut got: Option<StepResult> = None;
        let (next, f) = led.advance_traced(x, el, win, GROWTH_DIV, G_MIN_DIV, floor, &|n| h.work.get(&n),
                                           &|n| h.bits.get(&n).copied(), &|_, _| false,
                                           &mut |_, r| got = r.cloned())
            .unwrap();
        assert!(f <= floor, "{name} x={x}: the floor never rises");
        if let Some(row) = by_x.remove(&x) {
            check_row(&format!("{name} x={x}"), row, x, got.as_ref().expect("a step ran"), f, h, el, &next, entrant);
        }
        (led, floor) = (next, f);
    }
    assert!(by_x.is_empty(), "{name}: rows the run did not reach: {:?}", by_x.keys().collect::<Vec<_>>());
    (led, floor)
}

fn all(rows: &Value) -> Vec<&Value> {
    rows.as_array().unwrap().iter().collect()
}

// ── The constants and the state at block 0 ───────────────────────────────────

#[test]
fn constants_and_the_state_before_the_first_step() {
    let d = doc();
    assert_eq!(d["format"], "obenblock-growth-floor-genesis/1");
    assert_eq!(d["floor_rule"], "since_block_0");
    let c = &d["constants"];
    let pp = OBB_MAINNET_POCI;
    assert_eq!(c["epoch_len"].as_u64(), Some(pp.epoch_len));
    assert_eq!(c["window_epochs"].as_u64(), Some(pp.window_epochs));
    assert_eq!((pp.epoch_len, pp.window_epochs), (EPOCH_LEN, WINDOW));
    assert_eq!(c["growth_div"].as_u64(), Some(GROWTH_DIV));
    assert_eq!(c["g_min_div"].as_u64(), Some(G_MIN_DIV));
    assert_eq!((GROWTH_DIV, G_MIN_DIV), (64, 64));
    // The PoCI parameters commit the same pair (it is part of every configuration id).
    assert_eq!((pp.growth_div, pp.g_min_epoch_div), (GROWTH_DIV, G_MIN_DIV));
    assert_eq!(c["max_shares_per_block"].as_u64(), Some(MAX_SHARES_PER_BLOCK as u64));

    // The state before the first step: no epoch yet, 2^128 - 1. Never 0.
    assert_eq!(u128s(&c["state_before_the_first_step"]), G_MIN_FLOOR_START);
    assert_eq!(G_MIN_FLOOR_START, u128::MAX);
    let start = CapState::default();
    assert_eq!((start.g_min_floor, start.ledger.epoch(), start.first_bits.len()), (u128::MAX, 1, 0));

    // The first step (x = 2 credits epoch 0): the floor becomes the term of epoch 0.
    let cases = d["floor"].as_array().unwrap();
    let first = cases.iter().find(|c| c["name"] == "first_epoch").unwrap();
    let bits0 = first["first_block_bits"]["0"].as_u64().unwrap() as u32;
    assert_eq!(bits0, LAUNCH_BITS);
    let g0 = running_minimum(G_MIN_FLOOR_START, EPOCH_LEN, Some(bits0), G_MIN_DIV);
    assert_eq!(g0, u128s(&first["g_min"]));
    assert_eq!(g0, 180 * share_work(bits0), "1/64 of an epoch's 11,520 slots: 180 shares");
    let none = |_: u64| -> Option<&EpochMap> { None };
    let (led, floor) = CapLedger::empty()
        .advance(2, EPOCH_LEN, WINDOW, GROWTH_DIV, G_MIN_DIV, start.g_min_floor, &none, &|n| (n == 0).then_some(bits0),
                 &|_, _| false)
        .unwrap();
    assert_eq!((led.epoch(), floor), (2, u128s(&first["g_min"])));
    // No step, no change: x = 1 credits nothing.
    let (led1, floor1) = CapLedger::from_parts(0, BTreeMap::new(), None)
        .advance(1, EPOCH_LEN, WINDOW, GROWTH_DIV, G_MIN_DIV, G_MIN_FLOOR_START, &none, &|_| Some(bits0), &|_, _| false)
        .unwrap();
    assert_eq!((led1.epoch(), floor1), (1, G_MIN_FLOOR_START));
    // An epoch whose bits are not known gives 0, and 0 stays.
    assert_eq!(running_minimum(g0, EPOCH_LEN, None, G_MIN_DIV), 0);
    assert_eq!(running_minimum(0, EPOCH_LEN, Some(bits0), G_MIN_DIV), 0);
    // A harder epoch changes nothing; an easier one lowers the floor.
    assert_eq!(running_minimum(g0, EPOCH_LEN, Some(harder(bits0, 5)), G_MIN_DIV), g0);
    assert!(running_minimum(g0, EPOCH_LEN, Some(0x207F_FFFF), G_MIN_DIV) < g0);
}

// ── Which block prices epoch 0 on the mainnet ────────────────────────────────

fn block_id(h: u64) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[..8].copy_from_slice(&h.to_le_bytes());
    x
}

struct Tip(u64);

impl ChainView for Tip {
    fn selected_at(&self, height: u64) -> Option<[u8; 32]> {
        (height < self.0).then(|| block_id(height))
    }
}

/// On the mainnet the genesis header and block 1 carry different bits: the
/// genesis is searched at the proof-of-work limit (difficulty 1), block 1
/// carries the launch bits. The bits of epoch 0 are those of BLOCK 1: the
/// genesis block has no PoWit state (it is the origin of the state, built
/// from its height and id alone), so its header bits never reach the cap.
/// The floor after the first cap step is therefore the term of the launch
/// bits, 556,200,231,840 (180 shares of 3,090,001,288), not the term of the
/// proof-of-work limit, 48,319,119,360, which is 11.51 times lower.
#[test]
fn on_the_mainnet_block_1_prices_epoch_0_not_the_genesis_header() {
    /// The mainnet launch bits (ruled 2026-12-23 for 1,648 MH/s; difficulty 11.51).
    const BLOCK_1_BITS: u32 = 0x1C16_3D43;
    assert_eq!(BLOCK_1_BITS, OBB_LAUNCH_BITS);
    let chain = ChainId::ObenBlockMainnet;
    let p = params_for(chain);
    assert_eq!((OBB_MAINNET_GENESIS_BITS, OBB_POW_LIMIT_BITS), (0x1D00_FFFF, 0x1D00_FFFF));
    assert_eq!((share_work(BLOCK_1_BITS), share_work(OBB_MAINNET_GENESIS_BITS)), (3_090_001_288, 268_439_552));

    // The state under block 1 is the genesis state: no bits, no cap state yet.
    let genesis = PowitState::genesis(0, block_id(0));
    assert!(genesis.cap.is_none());
    // Block 1 with the launch bits, then harder blocks of the same epoch:
    // the bits of epoch 0 are block 1's and stay block 1's.
    let mut st = genesis;
    for h in 1..=4u64 {
        let input = BlockInput { height: h, hash: block_id(h), share_work: &[], attestations: &[], evidence: &[],
                                 exits: &[] };
        let bits = if h == 1 { BLOCK_1_BITS } else { harder(BLOCK_1_BITS, h as u32) };
        st = st.apply_block(&p, chain, 0, 0, &input, bits, PociItems::default(), &Tip(h)).unwrap();
        let cap = st.cap.as_ref().unwrap();
        assert_eq!(cap.first_bits.get(&0), Some(&BLOCK_1_BITS), "after block {h}");
        assert_eq!(cap.first_bits.len(), 1);
        assert_eq!(cap.g_min_floor, G_MIN_FLOOR_START, "no cap step has run in epoch 0");
    }
    // The first cap step (x = 2 credits epoch 0) folds those bits into the floor.
    let cap = st.cap.as_ref().unwrap();
    let floor = running_minimum(cap.g_min_floor, EPOCH_LEN, cap.first_bits.get(&0).copied(), G_MIN_DIV);
    assert_eq!(floor, 556_200_231_840);
    assert_eq!(floor, 180 * share_work(BLOCK_1_BITS));
    let (_, through_the_cap) = cap.ledger
        .advance(2, EPOCH_LEN, WINDOW, GROWTH_DIV, G_MIN_DIV, cap.g_min_floor, &|_| -> Option<&EpochMap> { None },
                 &|n| cap.first_bits.get(&n).copied(), &|_, _| false)
        .unwrap();
    assert_eq!(through_the_cap, 556_200_231_840);
    // Had the genesis header priced epoch 0, the floor would be this, for ever.
    let at_the_limit = g_min_with(EPOCH_LEN, OBB_MAINNET_GENESIS_BITS, G_MIN_DIV);
    assert_eq!(at_the_limit, 48_319_119_360);
    assert_eq!(floor * 1000 / at_the_limit, 11_510);
    // And a later epoch whose first block is at the limit would lower it to that.
    assert_eq!(running_minimum(floor, EPOCH_LEN, Some(OBB_POW_LIMIT_BITS), G_MIN_DIV), at_the_limit);
}

/// The section `mainnet_launch` of the file: the genesis header at the
/// proof-of-work limit, block 1 at the launch bits, four keys filling every
/// share slot from block 1. `steps` is the reading the tree has (block 1
/// prices epoch 0, pinned through the state machine by the test above) and
/// the Rust reproduces every row of it. `steps_if_the_genesis_header_were_
/// taken` is the other reading: the Rust gives none of its rows, and gives
/// all of them only when it is fed the header's bits for epoch 0, which the
/// state never records.
#[test]
fn the_mainnet_launch_section() {
    let d = doc();
    let m = &d["mainnet_launch"];
    let (launch, header) = (m["block_1_bits"].as_u64().unwrap() as u32, m["genesis_header_bits"].as_u64().unwrap() as u32);
    assert_eq!((launch, header), (0x1C16_3D43, 0x1D00_FFFF));
    assert_eq!((header, header), (OBB_MAINNET_GENESIS_BITS, OBB_POW_LIMIT_BITS));
    assert_eq!(m["reading"], "block_1");
    assert_eq!(m["first_block_bits_of_epoch_0"].as_u64(), Some(u64::from(launch)));
    assert_eq!(u128s(&m["share_work_of_one_share"]), share_work(launch));
    let (at_launch, at_limit) = (g_min_with(EPOCH_LEN, launch, G_MIN_DIV), g_min_with(EPOCH_LEN, header, G_MIN_DIV));
    assert_eq!((at_launch, at_limit), (556_200_231_840, 48_319_119_360));
    assert_eq!(u128s(&m["g_min_of_epoch_0"]), at_launch);
    assert_eq!(u128s(&m["g_min_of_epoch_0_if_the_genesis_header_were_taken"]), at_limit);
    assert_eq!(m["ratio_per_1000"].as_u64(), Some((1000 * at_launch / at_limit) as u64));
    assert_eq!(m["from"], json!({"epoch": 1, "credits": {}}));

    // One late first block lowers the floor for good: by how much, for the
    // bits the file names (the seconds are the relief rule's, not run here).
    let late = &m["one_late_first_block"];
    assert_eq!((late["launch_bits"].as_u64(), late["pow_limit_bits"].as_u64()),
               (Some(u64::from(launch)), Some(u64::from(header))));
    assert_eq!((u128s(&late["g_min_at_the_launch_bits"]), u128s(&late["g_min_at_the_pow_limit"])), (at_launch, at_limit));
    assert_eq!(late["largest_fall_per_1000"].as_u64(), Some(11_510));
    for case in ["a_block_one_hour_after_its_parent", "a_stamp_at_the_future_limit_alone"] {
        let bits = late[case]["bits"].as_u64().unwrap() as u32;
        let lower = running_minimum(at_launch, EPOCH_LEN, Some(bits), G_MIN_DIV);
        assert!(lower < at_launch && lower > at_limit, "{case}");
        assert_eq!(late[case]["fall_per_1000"].as_u64(), Some((1000 * at_launch / lower) as u64), "{case}");
    }

    // The history: four keys, 2,880 shares each in every epoch, the
    // difficulty constant from block 1.
    let k = keys(&m["keys"]);
    assert_eq!(k.len(), 4);
    let per_key = SLOTS / 4 * share_work(launch);
    assert_eq!(per_key, 8_899_203_709_440);
    assert!(m["history"]["share_work"].as_str().unwrap().ends_with("= 8899203709440 in every epoch"));
    let (rows, other) = (all(&m["steps"]), all(&m["steps_if_the_genesis_header_were_taken"]));
    assert_eq!((rows.len(), other.len()), (16, 16));
    let to = rows.iter().map(|r| r["x"].as_u64().unwrap()).max().unwrap();
    assert_eq!(to, 67);
    let hist = |epoch_0: u32| {
        let mut h = Hist::default();
        for n in 0..=to {
            h.bits.insert(n, if n == 0 { epoch_0 } else { launch });
            h.work.insert(n, k.iter().map(|key| (*key, per_key)).collect());
        }
        h
    };

    // The reading of the tree: every row of `steps`.
    let block_1 = hist(launch);
    let (_, floor) =
        run("mainnet_launch", &block_1, EPOCH_LEN, WINDOW, CapLedger::empty(), G_MIN_FLOOR_START, to, &rows, None);
    assert_eq!(floor, at_launch);
    // ... and not one row of the other reading: at every x the file shows,
    // the budget and the total weight are not the other reading's.
    let (mut led, mut f) = (CapLedger::empty(), G_MIN_FLOOR_START);
    let mut mine: BTreeMap<u64, (u128, u128)> = BTreeMap::new();
    for x in 2..=to {
        let mut got: Option<StepResult> = None;
        let (next, nf) = led
            .advance_traced(x, EPOCH_LEN, WINDOW, GROWTH_DIV, G_MIN_DIV, f, &|n| block_1.work.get(&n),
                            &|n| block_1.bits.get(&n).copied(), &|_, _| false, &mut |_, r| got = r.cloned())
            .unwrap();
        mine.insert(x, (got.expect("a step ran").g, total(&next)));
        (led, f) = (next, nf);
    }
    for r in &other {
        let x = r["x"].as_u64().unwrap();
        let (g, tot) = mine[&x];
        assert_ne!(g, u128s(&r["g"]), "x={x}: the budget of the other reading");
        assert_ne!(tot, u128s(&r["total_weight"]), "x={x}: the total weight of the other reading");
        assert!(g > u128s(&r["g"]) && tot > u128s(&r["total_weight"]), "x={x}: the other reading is the tighter one");
    }
    // The other reading is what the header's bits in epoch 0 would give:
    // the two readings differ in that one entry and in nothing else.
    let (_, floor) = run("mainnet_launch, the genesis header taken", &hist(header), EPOCH_LEN, WINDOW, CapLedger::empty(),
                         G_MIN_FLOOR_START, to, &other, None);
    assert_eq!(floor, at_limit);
}

// ── The 16 floor cases ───────────────────────────────────────────────────────

#[test]
fn every_floor_case() {
    let d = doc();
    let cases = d["floor"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    let (mut zero, mut below) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let el = c["epoch_len"].as_u64().unwrap();
        let n = c["n"].as_u64().unwrap();
        let bits: BTreeMap<u64, u32> = c["first_block_bits"].as_object().unwrap().iter()
            .map(|(m, b)| (m.parse().unwrap(), b.as_u64().unwrap() as u32)).collect();
        assert_eq!(c["range"], json!([0, n]), "{name}: every epoch since block 0");
        let missing: Vec<u64> = (0..=n).filter(|m| !bits.contains_key(m)).collect();
        let want_missing: Vec<u64> = c["epochs_without_bits"].as_array().unwrap().iter()
            .map(|m| m.as_u64().unwrap()).collect();
        assert_eq!(missing, want_missing, "{name}: epochs without bits");
        // The recurrence a node keeps, from the state at block 0.
        let mut floor = G_MIN_FLOOR_START;
        for m in 0..=n {
            let next = running_minimum(floor, el, bits.get(&m).copied(), G_MIN_DIV);
            assert!(next <= floor, "{name}: the floor never rises (epoch {m})");
            floor = next;
        }
        assert_eq!(floor, u128s(&c["g_min"]), "{name}: g_min");
        let built = bits.get(&n).map_or(0, |b| g_min_with(el, *b, G_MIN_DIV));
        assert_eq!(built, u128s(&c["as_built"]), "{name}: the floor of epoch n alone");
        assert!(floor <= built, "{name}: never above the floor of the epoch alone");
        // The window form (not taken): over the weight window of the case, 112 epochs or 3.
        let window_form: Vec<&Value> = c.as_object().unwrap().iter()
            .filter(|(k, _)| k.starts_with("window_form_with_window_")).map(|(_, v)| v).collect();
        assert_eq!(window_form.len(), 1, "{name}");
        assert!(floor <= u128s(window_form[0]), "{name}: never above the window form");
        check_floor_source(name, c.get("floor_epoch"), c.get("floor_bits"), floor, &bits, el, n);
        zero += usize::from(floor == 0);
        below += usize::from(floor < built);
    }
    assert_eq!(zero, 3, "two cases with an unknown epoch and one with malformed bits");
    assert!(below >= 6, "the cases exercise the difference with the rule as first built: {below}");
}

// ── The small history, step by step and in handoffs of every size ────────────

#[test]
fn the_small_history_step_by_step_and_in_one_handoff() {
    let d = doc();
    let c = &d["advance"][0];
    assert_eq!(c["name"], "small_w64_floor64");
    let (el, win) = (c["epoch_len"].as_u64().unwrap(), c["window_epochs"].as_u64().unwrap());
    assert_eq!((c["growth_div"].as_u64(), c["g_min_div"].as_u64()), (Some(GROWTH_DIV), Some(G_MIN_DIV)));
    assert_eq!(c["from"], json!({"epoch": 1, "credits": {}}));
    let h = hist_of(&c["history"]);
    let rows = all(&c["steps"]);
    assert_eq!(rows.len(), 10);
    let (led, floor) = run("small", &h, el, win, CapLedger::empty(), G_MIN_FLOOR_START, 11, &rows, None);
    assert_eq!(floor.to_string(), rows[9]["g_min"].as_str().unwrap());

    // One handoff over the ten epochs gives the last ledger and the same floor.
    assert_eq!(c["one_handoff_from_1_to_11_gives_the_last_ledger"], true);
    let work = |n: u64| h.work.get(&n);
    let bits = |n: u64| h.bits.get(&n).copied();
    let once = CapLedger::empty()
        .advance(11, el, win, GROWTH_DIV, G_MIN_DIV, G_MIN_FLOOR_START, &work, &bits, &|_, _| false).unwrap();
    assert_eq!(once, (led.clone(), floor));
    // And so do handoffs of two to five epochs.
    for size in 2..=5u64 {
        let (mut l, mut f) = (CapLedger::empty(), G_MIN_FLOOR_START);
        while l.epoch() < 11 {
            let to = (l.epoch() + size).min(11);
            (l, f) = l.advance(to, el, win, GROWTH_DIV, G_MIN_DIV, f, &work, &bits, &|_, _| false).unwrap();
        }
        assert_eq!((l, f), (led.clone(), floor), "handoffs of {size} epochs");
    }
    // This history is one where the rule changes the budget.
    let differ = rows.iter().filter(|r| r["g_min"] != r["g_min_as_built"]).count();
    assert!(differ > 3, "{differ}");
}

// ── The three jump cases ─────────────────────────────────────────────────────

/// A network at the launch difficulty has run a full window with six keys; a
/// miner with `2^jump` times its hash rate arrives, mines every epoch and
/// fills its share slots, and the difficulty climbs three doublings per
/// epoch. The floor stays where block 0 put it.
#[test]
fn the_jump_cases() {
    let d = doc();
    let cases = &d["advance"].as_array().unwrap()[1..];
    assert_eq!(cases.len(), 3);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!((c["epoch_len"].as_u64(), c["window_epochs"].as_u64()), (Some(EPOCH_LEN), Some(WINDOW)));
        assert_eq!((c["growth_div"].as_u64(), c["g_min_div"].as_u64()), (Some(GROWTH_DIV), Some(G_MIN_DIV)));
        let launch = c["launch_bits"].as_u64().unwrap() as u32;
        let jump = c["jump_doublings"].as_u64().unwrap();
        let x0 = c["first_step_x"].as_u64().unwrap();
        assert_eq!(x0, WINDOW + 2);
        assert_eq!(c["window_epochs_credited_before"], json!([0, WINDOW - 1]));
        let incumbents = keys(&c["incumbent_keys"]);
        assert_eq!(incumbents.len(), 6);
        let per_key = u128s(&c["incumbent_credit_per_key_and_epoch"]);
        assert_eq!(per_key, u128::from(c["incumbent_shares_per_key_and_epoch"].as_u64().unwrap()) * share_work(launch));
        let entrant = key(c["entrant_key"].as_str().unwrap());

        // The ledger before the arrival, and the history after it.
        let credit: Arc<EpochMap> = Arc::new(incumbents.iter().map(|k| (*k, per_key)).collect());
        let led = CapLedger::from_parts(x0 - 1, (0..WINDOW).map(|n| (n, credit.clone())).collect(), None);
        let mut h = Hist::default();
        for n in 0..x0 + 100 {
            if n < WINDOW {
                h.bits.insert(n, launch);
                h.work.insert(n, (*credit).clone());
            } else {
                let b = harder(launch, jump.min(3 * (n - WINDOW)) as u32);
                h.bits.insert(n, b);
                h.work.insert(n, [(entrant, SLOTS * share_work(b))].into());
            }
        }
        // The floor that goes with that ledger: epochs 0 ..= 111, all at the launch bits.
        let floor0 = (0..WINDOW)
            .fold(G_MIN_FLOOR_START, |f, n| running_minimum(f, EPOCH_LEN, h.bits.get(&n).copied(), G_MIN_DIV));
        assert_eq!(floor0, g_min_with(EPOCH_LEN, launch, G_MIN_DIV));

        let want: Vec<u64> = c["entrant_parts_per_10000_after_epochs_1_to_100"].as_array().unwrap().iter()
            .map(|p| p.as_u64().unwrap()).collect();
        assert_eq!(want.len(), 100);
        let rows = all(&c["steps"]);
        assert!(!rows.is_empty() && rows.iter().all(|r| (x0..x0 + 100).contains(&r["x"].as_u64().unwrap())));
        let (mut led, mut floor) = (led, floor0);
        let (mut third, mut two_thirds) = (None, None);
        for i in 0..100u64 {
            let x = x0 + i;
            let shown: Vec<&Value> = rows.iter().copied().filter(|r| r["x"].as_u64() == Some(x)).collect();
            (led, floor) = run(name, &h, EPOCH_LEN, WINDOW, led, floor, x, &shown, Some(&entrant));
            let (tot, ent) = (total(&led), led.weights().get(&entrant).copied().unwrap_or(0));
            assert_eq!((10_000 * ent / tot) as u64, want[i as usize], "{name}: the entrant's part after {} epochs", i + 1);
            if third.is_none() && 3 * ent > tot {
                third = Some(i + 1);
            }
            if two_thirds.is_none() && 3 * ent > 2 * tot {
                two_thirds = Some(i + 1);
            }
        }
        assert_eq!(third, c["epochs_to_more_than_one_third"].as_u64(), "{name}: more than one third");
        assert_eq!(two_thirds, c["epochs_to_more_than_two_thirds"].as_u64(), "{name}: more than two thirds");
        assert_eq!(floor, floor0, "{name}: the entrant's difficulty never raises the floor");
    }
}

// ── The five mainnet chains from block 0 ─────────────────────────────────────

/// The history of a mainnet case, from the recipe the file states in words,
/// and the epoch its run ends at.
fn mainnet_history(name: &str, k: &[KeyId]) -> (Hist, u64) {
    let sw0 = share_work(LAUNCH_BITS);
    let b1 = harder(LAUNCH_BITS, 3);
    let sw1 = share_work(b1);
    let mut h = Hist::default();
    let to = match name {
        // Six keys, one share thread each, constant bits.
        "launch_six_keys_one_thread" => {
            assert_eq!(k.len(), 6);
            for n in 0..140 {
                h.bits.insert(n, LAUNCH_BITS);
                h.work.insert(n, k.iter().map(|key| (*key, (THREAD_HASHES_PER_EPOCH / sw0) * sw0)).collect());
            }
            130
        }
        // The difficulty climbs for six epochs after the launch; every slot full.
        "first_window_rising_bits" => {
            assert_eq!(k.len(), 6);
            for n in 0..140u64 {
                let b = harder(LAUNCH_BITS, n.min(6) as u32);
                h.bits.insert(n, b);
                h.work.insert(n, k.iter().map(|key| (*key, (SLOTS / 6) * share_work(b))).collect());
            }
            121
        }
        // Three keys at bits three doublings above the launch bits; the first
        // block of epoch 130 alone has the launch bits (the dip) or bits twelve
        // doublings harder (the spike); a fourth key fills every slot from 128.
        "one_epoch_dip" | "one_epoch_spike" => {
            assert_eq!(k.len(), 4);
            let dip = name == "one_epoch_dip";
            let (epochs, to) = if dip { (250, 245) } else { (140, 136) };
            for n in 0..epochs {
                let b = if n != 130 {
                    b1
                } else if dip {
                    LAUNCH_BITS
                } else {
                    harder(b1, 12)
                };
                h.bits.insert(n, b);
                let mut m: EpochMap = k[..3].iter().map(|key| (*key, (THREAD_HASHES_PER_EPOCH / sw1) * sw1)).collect();
                if n >= 128 {
                    m.insert(k[3], SLOTS * share_work(b));
                }
                h.work.insert(n, m);
            }
            to
        }
        // Honest miners fill every slot from block 0, the difficulty rises
        // 2^15 in the first five epochs, a seventh key takes 9/10 of the slots
        // from epoch 112.
        "late_entrant_after_the_first_window" => {
            assert_eq!(k.len(), 7);
            for n in 0..140u64 {
                let b = harder(LAUNCH_BITS, (3 * n).min(15) as u32);
                let sw = share_work(b);
                let mut m: EpochMap = BTreeMap::new();
                if n < 112 {
                    for key in &k[..6] {
                        m.insert(*key, (SLOTS / 6) * sw);
                    }
                } else {
                    for key in &k[..6] {
                        m.insert(*key, (SLOTS / 10 / 6) * sw);
                    }
                    m.insert(k[6], (SLOTS * 9 / 10) * sw);
                }
                h.bits.insert(n, b);
                h.work.insert(n, m);
            }
            140
        }
        other => panic!("a mainnet case this test does not know: {other}"),
    };
    (h, to)
}

#[test]
fn the_mainnet_cases() {
    let d = doc();
    let cases = d["mainnet"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    // The numbers the recipes name.
    let b1 = harder(LAUNCH_BITS, 3);
    assert_eq!((b1, harder(b1, 12)), (470_034_993, 440_574_736));
    let first = &cases[0];
    assert_eq!(u128s(&first["share_work_of_one_share"]), share_work(LAUNCH_BITS));
    assert_eq!(first["slots_per_epoch"].as_u64(), Some(SLOTS as u64));
    assert_eq!(THREAD_HASHES_PER_EPOCH / share_work(LAUNCH_BITS), 149);
    assert_eq!(THREAD_HASHES_PER_EPOCH / share_work(b1), 18);
    assert!(cases[2]["history"]["first_block_bits"].as_str().unwrap().starts_with("470034993 in every epoch but 130"));
    assert!(cases[3]["history"]["first_block_bits"].as_str().unwrap().ends_with("which has 440574736"));

    let launch_floor = g_min_with(EPOCH_LEN, LAUNCH_BITS, G_MIN_DIV);
    let mut seen = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!(c["from"], json!({"epoch": 1, "credits": {}}), "{name}");
        let k = keys(&c["keys"]);
        let (h, to) = mainnet_history(name, &k);
        let rows = all(&c["steps"]);
        let (led, floor) = run(name, &h, EPOCH_LEN, WINDOW, CapLedger::empty(), G_MIN_FLOOR_START, to, &rows, None);
        match name {
            // The floor is the term of epoch 0 for ever: the launch, the
            // rising first window, the late entrant.
            "launch_six_keys_one_thread" | "first_window_rising_bits" | "late_entrant_after_the_first_window" => {
                assert_eq!(floor, launch_floor, "{name}");
            }
            // A dip of one epoch lowers the floor for ever.
            "one_epoch_dip" => {
                assert_eq!(floor, launch_floor, "{name}");
                assert!(launch_floor < g_min_with(EPOCH_LEN, b1, G_MIN_DIV));
            }
            // A spike of one epoch changes nothing.
            "one_epoch_spike" => assert_eq!(floor, g_min_with(EPOCH_LEN, b1, G_MIN_DIV), "{name}"),
            other => panic!("{other}"),
        }
        if let Some(p) = c.get("entrant_parts_per_10000_at_x_140") {
            let ent = led.weights().get(&k[6]).copied().unwrap_or(0);
            assert_eq!((led.epoch(), Some((10_000 * ent / total(&led)) as u64)), (140, p.as_u64()), "{name}");
        }
        seen.push(rows.len());
    }
    assert_eq!(seen, [29, 20, 14, 9, 16]);
}

// ── Random histories ─────────────────────────────────────────────────────────

/// splitmix64: a fixed sequence, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What the ruling asks of the rule, over random histories with holes: the
/// floor is never above the floor of the same epoch alone (the rule as first
/// built), it never rises, the budget of a step never grows because of it,
/// and a handoff over several epochs is the steps in order.
#[test]
fn over_random_histories_the_floor_never_rises_and_never_loosens_the_cap() {
    // Easy, the old Bitcoin limit, the launch bits and harder ones, a
    // saturating share work, malformed bits (share work 0).
    let pool: [u32; 8] =
        [0x207F_FFFF, 0x1D00_FFFF, LAUNCH_BITS, 470_034_993, 440_574_736, 0x1C0E_18A7, 0x0300_0001, 0x1D80_FFFF];
    assert_eq!((share_work(pool[6]), share_work(pool[7])), (u128::MAX, 0));
    let ks: Vec<KeyId> = (1..=4u8).map(|i| [i; 20]).collect();
    let mut rng = Rng(2026_1223);
    let (mut below, mut holes_seen, mut tighter, mut steps) = (0u64, 0u64, 0u64, 0u64);
    for round in 0..240u64 {
        let (el, win) = if round % 2 == 0 { (20, 3) } else { (EPOCH_LEN, WINDOW) };
        let epochs = 3 + rng.below(70);
        let holes = rng.below(10) < 3;
        let mut h = Hist::default();
        for n in 0..epochs {
            if holes && rng.below(12) == 0 {
                holes_seen += 1;
            } else {
                h.bits.insert(n, pool[rng.below(8) as usize]);
            }
            let sw = h.bits.get(&n).map_or(1, |b| share_work(*b)).max(1);
            let shares = [0u128, 1, 7, 300];
            h.work.insert(n, ks.iter().map(|k| (*k, shares[rng.below(4) as usize].saturating_mul(sw))).collect());
        }
        let work = |n: u64| h.work.get(&n);
        let bits = |n: u64| h.bits.get(&n).copied();

        // One epoch at a time, from the state at block 0.
        let (mut led, mut floor) = (CapLedger::empty(), G_MIN_FLOOR_START);
        let mut floors = Vec::new();
        for x in 2..=epochs + 1 {
            let n = x - 2;
            let mut got: Option<StepResult> = None;
            let (next, f) = led.advance_traced(x, el, win, GROWTH_DIV, G_MIN_DIV, floor, &work, &bits, &|_, _| false,
                                               &mut |_, r| got = r.cloned())
                .unwrap();
            let r = got.expect("a step ran");
            let built = as_built(&h, el, n);
            assert!(f <= floor, "round {round} x={x}: the floor rose");
            assert!(f <= built, "round {round} x={x}: above the floor of the epoch alone");
            assert_eq!(f, (0..=n).map(|m| as_built(&h, el, m)).min().unwrap(), "round {round} x={x}: the definition");
            // The budget: max(floor(W / 64), floor). Under the floor of the
            // epoch alone it would be at least as large.
            let from_w = r.w / u128::from(GROWTH_DIV);
            assert_eq!(r.g, from_w.max(f), "round {round} x={x}: the budget");
            assert!(r.g <= from_w.max(built), "round {round} x={x}: the budget grew");
            assert!(r.admitted <= U256::from(r.g), "round {round} x={x}: admitted above the budget");
            below += u64::from(f < built);
            tighter += u64::from(r.g < from_w.max(built));
            steps += 1;
            floors.push(f);
            (led, floor) = (next, f);
        }

        // Handoffs over one to five epochs: the same ledger, the same floor.
        let (mut l2, mut f2) = (CapLedger::empty(), G_MIN_FLOOR_START);
        while l2.epoch() < epochs + 1 {
            let to = (l2.epoch() + 1 + rng.below(5)).min(epochs + 1);
            (l2, f2) = l2.advance(to, el, win, GROWTH_DIV, G_MIN_DIV, f2, &work, &bits, &|_, _| false).unwrap();
            assert_eq!(f2, floors[(to - 2) as usize], "round {round}: the floor after a handoff to {to}");
        }
        assert_eq!((l2, f2), (led, floor), "round {round}: handoffs and single steps agree");
    }
    assert!(steps > 5_000 && below > 1_000 && holes_seen > 20 && tighter > 100,
            "the histories exercised the difference: {steps} steps, {below} below, {holes_seen} holes, {tighter} tighter");
}
