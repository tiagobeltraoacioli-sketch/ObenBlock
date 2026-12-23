//! Growth cap storage beside the PoWit state (ObenBlock,
//! docs/DESIGN-obenblock.md §6.3): the admitted credit per key per window
//! epoch survives a store round trip as content-addressed segments in the
//! per-epoch store (`powit/epoch/<digest>`), each ledger is stored once
//! (`powit/capl/<id>`) however many blocks share it, each block stores only
//! its ledger id and first-block bits (`powit/cap/<block>`), a corrupt
//! ledger row loads nothing, and a GnB state stores no growth cap row.

use std::collections::BTreeMap;

use gnb::core::powit::growth_cap::{CapLedger, CapState, EpochMap, GROWTH_DIV, G_MIN_DIV, G_MIN_FLOOR_START};
use gnb::core::powit::{KeyId, PowitState};
use gnb::storage::Storage;

const EASY_BITS: u32 = 0x207F_FFFF;

fn work(n: u64) -> EpochMap {
    (1..=5u8).map(|i| ([i; 20], 10 * u128::from(i) + u128::from(n))).collect::<BTreeMap<KeyId, u128>>()
}

/// The ledger of `C_to` from block 0 and the floor that goes with it.
fn cap_at(to: u64, bits: &dyn Fn(u64) -> Option<u32>) -> (CapLedger, u128) {
    let hist: BTreeMap<u64, EpochMap> = (0..to).map(|n| (n, work(n))).collect();
    CapLedger::empty()
        .advance(to, 20, 3, GROWTH_DIV, G_MIN_DIV, G_MIN_FLOOR_START, &|n| hist.get(&n), bits, &|_, _| false)
        .unwrap()
}

fn ledger_at(to: u64) -> CapLedger {
    cap_at(to, &|_| Some(EASY_BITS)).0
}

/// What a restart must not lose: a node that stores its state at any epoch
/// and loads it again computes every later handoff as the node that never
/// stopped, from the one stored value of the floor (the easy first epochs
/// that set it are long pruned from `first_bits`).
#[test]
fn the_stored_floor_reproduces_every_handoff_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = Storage::open(&dir.path().join("db")).unwrap();
    // Easy bits in epochs 0 and 1, harder afterwards: the floor since block 0
    // is the easy one for ever; the floor of each epoch alone would be far
    // higher from epoch 2 on.
    const HARD_BITS: u32 = 0x1D00_FFFF;
    let bits = |n: u64| Some(if n < 2 { EASY_BITS } else { HARD_BITS });
    let hist: BTreeMap<u64, EpochMap> = (0..40).map(|n| (n, work(n))).collect();
    let easy = gnb::core::powit::growth_cap::g_min_with(20, EASY_BITS, G_MIN_DIV);
    assert_eq!(easy, 5);
    assert!(gnb::core::powit::growth_cap::g_min_with(20, HARD_BITS, G_MIN_DIV) > 1_000_000 * easy);
    // (Not the epochs 6, 7 and 9 of the test above: a ledger is stored and
    // cached by its id, and that test needs a ledger no one loaded before.)
    for stop in [2u64, 3, 4, 11, 20] {
        let (led, floor) = cap_at(stop, &bits);
        assert_eq!(floor, easy, "the minimum since block 0");
        let mut st = PowitState::genesis(0, [0; 32]);
        // As `CapState::prune` leaves it: the bits from the ledger's epoch - 1 on.
        let first_bits: BTreeMap<u64, u32> = (stop - 1..stop + 1).map(|n| (n, bits(n).unwrap())).collect();
        st.cap = Some(CapState { ledger: led.clone(), first_bits, g_min_floor: floor });
        let id = [stop as u8 + 40; 32];
        gnb::powit::save_state(&store, &id, &st).unwrap();
        let back = gnb::powit::load_state(&store, &id).unwrap().cap.unwrap();
        assert_eq!(back, st.cap.clone().unwrap());
        assert!(!back.first_bits.contains_key(&0), "the first epoch is not in the stored bits");
        for to in stop + 1..stop + 12 {
            // From the reloaded state, with the bits of the epochs after it only.
            let later = |n: u64| (n + 1 >= stop).then(|| bits(n)).flatten();
            let (a, fa) = back.ledger.advance(to, 20, 3, GROWTH_DIV, G_MIN_DIV, back.g_min_floor, &|n| hist.get(&n),
                                              &later, &|_, _| false).unwrap();
            let (b, fb) = cap_at(to, &bits);
            assert_eq!((a.id(), fa), (b.id(), fb), "stop at {stop}, handoff to {to}");
            assert_eq!(fa, easy);
        }
    }
    // The initial state round trips as itself: no epoch yet is 2^128 - 1, not 0.
    let mut st = PowitState::genesis(0, [0; 32]);
    st.cap = Some(CapState::default());
    gnb::powit::save_state(&store, &[9; 32], &st).unwrap();
    assert_eq!(gnb::powit::load_state(&store, &[9; 32]).unwrap().cap.unwrap().g_min_floor, u128::MAX);
}

fn rows(store: &Storage, prefix: &str) -> usize {
    store.scan_meta_prefix(prefix).unwrap().len()
}

#[test]
fn growth_cap_ledger_round_trips_through_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Storage::open(&dir.path().join("db")).unwrap();

    // GnB: no growth cap row.
    let gnb_state = PowitState::genesis(0, [0; 32]);
    gnb::powit::save_state(&store, &[1; 32], &gnb_state).unwrap();
    assert!(gnb::powit::load_state(&store, &[1; 32]).unwrap().cap.is_none());
    assert!(store.get_meta(&format!("powit/cap/{}", hex::encode([1u8; 32]))).unwrap().is_none());

    // Two blocks under one ledger, a third after a handoff.
    let led6 = ledger_at(6);
    assert!(led6.credits().len() >= 3 && led6.report().is_some());
    let mut st = PowitState::genesis(0, [0; 32]);
    st.cap = Some(CapState { ledger: led6.clone(), first_bits: [(5, EASY_BITS), (6, EASY_BITS)].into(),
                             g_min_floor: cap_at(6, &|_| Some(EASY_BITS)).1 });
    gnb::powit::save_state(&store, &[2; 32], &st).unwrap();
    st.cap.as_mut().unwrap().first_bits.insert(7, 0x1D00_FFFF);
    gnb::powit::save_state(&store, &[3; 32], &st).unwrap();
    let ledger_key = format!("powit/capl/{}", hex::encode(led6.id()));
    assert!(store.get_meta(&ledger_key).unwrap().is_some());

    let back2 = gnb::powit::load_state(&store, &[2; 32]).unwrap();
    assert_eq!(back2.cap.as_ref().unwrap().ledger, led6);
    assert_eq!(back2.cap.as_ref().unwrap().first_bits.len(), 2);
    let back3 = gnb::powit::load_state(&store, &[3; 32]).unwrap();
    assert_eq!(back3, st);

    let led7 = ledger_at(7);
    assert_ne!(led7.id(), led6.id());
    st.cap.as_mut().unwrap().ledger = led7.clone();
    gnb::powit::save_state(&store, &[4; 32], &st).unwrap();
    assert_eq!(gnb::powit::load_state(&store, &[4; 32]).unwrap(), st);
    // The earlier blocks still load their own ledger.
    assert_eq!(gnb::powit::load_state(&store, &[2; 32]).unwrap().cap.unwrap().ledger.epoch(), 6);
    assert_eq!(rows(&store, "powit/capl/"), 2, "one row per ledger, not per block");
    assert_eq!(rows(&store, "powit/cap/"), 3);

    // A ledger row that does not match its id loads nothing (a ledger never
    // loaded before, so no in-memory cache answers for it).
    let led9 = ledger_at(9);
    st.cap.as_mut().unwrap().ledger = led9.clone();
    gnb::powit::save_state(&store, &[5; 32], &st).unwrap();
    let k9 = format!("powit/capl/{}", hex::encode(led9.id()));
    let mut b9 = store.get_meta(&k9).unwrap().unwrap();
    let l9 = b9.len() - 1;
    b9[l9] ^= 1;
    let mut b = rocksdb::WriteBatch::default();
    store.stage_meta(&mut b, &k9, &b9).unwrap();
    store.write_batch(b).unwrap();
    assert!(gnb::powit::load_state(&store, &[5; 32]).is_none(), "corrupt ledger row");
}
