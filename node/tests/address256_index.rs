//! The node's per-address indexes and the 256-bit single-key output form
//! (`0x04 ‖ SHA3-256(enveloped public key)`, docs/DESIGN-address-256.md).
//!
//! The history index files a row under the first 20 bytes of the script it
//! touches. Those 20 bytes are not an identity for a 33-byte script: anyone
//! can pay the 20-byte script made of them. The rows, balance and counters of
//! a 256-bit script are therefore filed under the WHOLE script
//! (`storage::indexer`, "Rows of a 256-bit key-hash script"), and these tests
//! show that
//!
//! * a payment to the 20-byte script that shares a 256-bit script's first 20
//!   bytes, or to another 256-bit script that shares them, appears in neither
//!   one's history, count, balance or UTXO list;
//! * every query of a 20-byte address answers as before with such rows
//!   present, the newest-first page included;
//! * disconnecting blocks removes the rows and restores the counters, and the
//!   incremental aggregates equal a recomputation from scratch throughout;
//! * on this process's chain (GnB mainnet) the form is never an output.
//!
//! The chain id of this process is the default (GnB mainnet), where the form
//! is never active; the tests that need it schedule it on their own thread
//! (`scoped_override_address256`).

mod fix_common;
use fix_common::*;

use std::sync::atomic::AtomicBool;

use gnb::accept;
use gnb::consensus::BlockHash;
use gnb::core::address256_activation::scoped_override_address256;
use gnb::core::{activation, key_hash256, tokenomics, Block};
use gnb::storage::aggregates::HolderEntry;
use gnb::storage::indexer::{AddrId, HISTORY_CURSOR_LEN};

fn id(script: &[u8]) -> AddrId {
    AddrId::from_script(script).expect("a 20-byte or 256-bit key-hash script")
}

fn never() -> AtomicBool {
    AtomicBool::new(false)
}

/// A coinbase-only child of `parent` paying the subsidy to `spk`.
fn pays(n: &Node, parent: BlockHash, tag: &str, spk: &[u8]) -> Block {
    let h = n.dag.read().get_block_data(&parent).unwrap().height + 1;
    mk_block(n, vec![parent], vec![coinbase(tag, tokenomics::block_subsidy_sat(h), spk.to_vec())])
}

fn assert_aggregates_exact(n: &Node, what: &str) {
    assert!(n.store.aggregates_ready(), "{what}");
    assert_eq!(n.store.aggregate_snapshot().unwrap(), n.store.recompute_aggregates(&never()).unwrap(), "{what}");
}

/// `(position, txid)` of the rows of `id`, oldest first.
fn rows(n: &Node, id: &AddrId) -> Vec<(u64, [u8; 32])> {
    n.store.query_history_of(id, 0, u64::MAX, 10_000, 0).unwrap().into_iter().map(|e| (e.height, e.txid)).collect()
}

#[test]
fn the_rows_balance_and_counters_of_a_256_bit_script_are_its_own() {
    let _act = activation::scoped_override(0);
    let _a256 = scoped_override_address256(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let n = node_with(&genesis, &[]);
    let gh = genesis.block_hash();

    // S: a 256-bit script. L: the 20-byte script made of S's first 20 bytes.
    // S2: another 256-bit script with the same first 20 bytes.
    let s = key_hash256::script(&[0xAB; 32]);
    let l: [u8; 20] = s[..20].try_into().unwrap();
    let mut h2 = [0xAB; 32];
    h2[19..].fill(0xCD);
    let s2 = key_hash256::script(&h2);
    assert_eq!(s2[..20], l);
    assert_ne!(s2, s);
    let (ids, idl, ids2) = (id(&s), AddrId::KeyHash(l), id(&s2));

    let b1 = pays(&n, gh, "b1", &s);
    accept(&n, &b1).unwrap();
    let b2 = pays(&n, b1.block_hash(), "b2", &l);
    accept(&n, &b2).unwrap();
    let b3 = pays(&n, b2.block_hash(), "b3", &s2);
    accept(&n, &b3).unwrap();
    let b4 = pays(&n, b3.block_hash(), "b4", &s);
    accept(&n, &b4).unwrap();
    assert_eq!(applied_tip(&n), Some(b4.block_hash()));
    let cb = |b: &Block| b.transactions[0].txid();
    let sub = tokenomics::block_subsidy_sat;

    // History: each script sees its own rows only.
    assert_eq!(rows(&n, &ids), vec![(1, cb(&b1)), (4, cb(&b4))]);
    assert_eq!(rows(&n, &idl), vec![(2, cb(&b2))]);
    assert_eq!(rows(&n, &ids2), vec![(3, cb(&b3))]);
    // The 20-byte queries, typed as before, agree.
    let legacy: Vec<_> = n.store.query_address_history(&l, 0, u64::MAX, 10_000, 0).unwrap()
        .into_iter().map(|e| (e.height, e.txid, e.is_incoming(), e.amount)).collect();
    assert_eq!(legacy, vec![(2, cb(&b2), true, sub(2))]);
    assert_eq!(n.store.count_address_history(&l, 0, u64::MAX).unwrap(), 1);
    assert_eq!(n.store.count_address_history_capped(&l, 0, u64::MAX, 1_000, &never()).unwrap(), 1);
    assert_eq!(n.store.address_history_count(&l).unwrap(), Some(1));
    assert_eq!(n.store.balance_at_height_cancellable(&l, u64::MAX, &never()).unwrap(), (sub(2), 1));
    // Counters and range counts.
    assert_eq!(n.store.history_count_of(&ids).unwrap(), Some(2));
    assert_eq!(n.store.history_count_of(&ids2).unwrap(), Some(1));
    assert_eq!(n.store.history_count_of(&idl).unwrap(), Some(1));
    assert_eq!(n.store.count_history_of_capped(&ids, 0, u64::MAX, u64::MAX, &never()).unwrap(), 2);
    assert_eq!(n.store.count_history_of_capped(&ids, 0, 3, u64::MAX, &never()).unwrap(), 1);
    assert_eq!(n.store.count_history_of_capped(&ids, 2, 3, u64::MAX, &never()).unwrap(), 0);
    assert_eq!(n.store.count_history_of_capped(&ids, 0, u64::MAX, 1, &never()).unwrap(), 1);
    assert_eq!(n.store.count_history_of_capped(&ids, 0, u64::MAX, 0, &never()).unwrap(), 0);
    // A height range, with offset and limit.
    let page = n.store.query_history_of(&ids, 0, u64::MAX, 1, 1).unwrap();
    assert_eq!(page.iter().map(|e| e.height).collect::<Vec<_>>(), vec![4]);
    assert!(n.store.query_history_of(&ids, 2, 3, 10, 0).unwrap().is_empty());

    // Newest-first pages. A 20-byte address's page ends before the rows of
    // the 256-bit scripts that share its bytes, from the newest and from any
    // cursor (one that claims the reserved position starts from the newest).
    for cursor in [None, Some([0xFFu8; HISTORY_CURSOR_LEN]), Some({
        let mut c = [0u8; HISTORY_CURSOR_LEN];
        c[..8].fill(0xFF);
        c
    })] {
        let p = n.store.address_history_page(&l, cursor.as_ref(), 0, 10, &never()).unwrap();
        assert_eq!(p.entries.iter().map(|e| (e.height, e.txid)).collect::<Vec<_>>(), vec![(2, cb(&b2))], "{cursor:?}");
        assert_eq!(p.next_cursor, None);
    }
    let p1 = n.store.history_page_of(&ids, None, 0, 1, &never()).unwrap();
    assert_eq!(p1.entries.iter().map(|e| (e.height, e.txid)).collect::<Vec<_>>(), vec![(4, cb(&b4))]);
    let c1 = p1.next_cursor.expect("an older row exists");
    let p2 = n.store.history_page_of(&ids, Some(&c1), 0, 1, &never()).unwrap();
    assert_eq!(p2.entries.iter().map(|e| (e.height, e.txid)).collect::<Vec<_>>(), vec![(1, cb(&b1))]);
    assert_eq!(p2.next_cursor, None);
    let all = n.store.history_page_of(&ids, None, 0, 10, &never()).unwrap();
    assert_eq!(all.entries.iter().map(|e| e.height).collect::<Vec<_>>(), vec![4, 1]);
    assert_eq!(n.store.history_page_of(&ids, None, 1, 10, &never()).unwrap().entries.len(), 1);
    let p = n.store.history_page_of(&ids2, None, 0, 10, &never()).unwrap();
    assert_eq!(p.entries.iter().map(|e| e.height).collect::<Vec<_>>(), vec![3]);

    // Balances, UTXOs, balance at a height.
    assert_eq!(n.store.balance_of(&ids, &never()).unwrap(), (sub(1) + sub(4), 2));
    assert_eq!(n.store.balance_of(&ids2, &never()).unwrap(), (sub(3), 1));
    assert_eq!(n.store.balance_of(&idl, &never()).unwrap(), (sub(2), 1));
    assert_eq!(n.store.address_balance(&l, &never()).unwrap(), (sub(2), 1));
    assert_eq!(n.store.get_balance(&s).unwrap(), (sub(1) + sub(4), 2));
    assert_eq!(n.store.get_balance(&l).unwrap(), (sub(2), 1));
    assert_eq!(n.store.get_utxos_for_address(&s).unwrap().len(), 2);
    assert_eq!(n.store.get_utxos_for_address(&s2).unwrap().len(), 1);
    assert_eq!(n.store.get_utxos_for_address(&l).unwrap().len(), 1);
    assert_eq!(n.store.balance_at_height_of(&ids, 0, &never()).unwrap(), (0, 0));
    assert_eq!(n.store.balance_at_height_of(&ids, 3, &never()).unwrap(), (sub(1), 1));
    assert_eq!(n.store.balance_at_height_of(&ids, 4, &never()).unwrap(), (sub(1) + sub(4), 2));
    assert_eq!(n.store.balance_at_height_of(&idl, 4, &never()).unwrap(), (sub(2), 1));

    // Aggregates: both kinds of holder, one rich-list order, exact.
    assert_aggregates_exact(&n, "four blocks");
    let snap = n.store.aggregate_snapshot().unwrap();
    let s33: [u8; 33] = s.as_slice().try_into().unwrap();
    let s2_33: [u8; 33] = s2.as_slice().try_into().unwrap();
    assert_eq!(snap.holders256.get(&s33), Some(&HolderEntry { balance: sub(1) + sub(4), utxos: 2 }));
    assert_eq!(snap.holders256.get(&s2_33), Some(&HolderEntry { balance: sub(3), utxos: 1 }));
    assert_eq!(snap.holders.get(&l), Some(&HolderEntry { balance: sub(2), utxos: 1 }));
    assert_eq!((snap.history256.get(&s33), snap.history256.get(&s2_33), snap.history.get(&l)),
               (Some(&2), Some(&1), Some(&1)));
    assert_eq!(snap.tiers.iter().map(|t| t.holders).sum::<u64>(), (snap.holders.len() + snap.holders256.len()) as u64);
    let all = n.store.rich_list_page_all(0, 100, &never()).unwrap();
    assert_eq!(all.len(), snap.holders.len() + snap.holders256.len());
    assert_eq!(all[0], (ids, HolderEntry { balance: sub(1) + sub(4), utxos: 2 }), "the largest balance first");
    assert!(all.windows(2).all(|w| w[0].1.balance >= w[1].1.balance));
    assert!(all.contains(&(idl, HolderEntry { balance: sub(2), utxos: 1 })));
    assert!(all.contains(&(ids2, HolderEntry { balance: sub(3), utxos: 1 })));
    // Paging the list of both kinds visits every holder once.
    let mut paged = Vec::new();
    for offset in 0..all.len() {
        paged.extend(n.store.rich_list_page_all(offset, 1, &never()).unwrap());
    }
    assert_eq!(paged, all);
    // The 20-byte list is the 20-byte holders, ranked among themselves.
    let legacy = n.store.rich_list_page(0, 100, &never()).unwrap();
    assert_eq!(legacy, snap.rich_order);
    assert_eq!(legacy.len(), snap.holders.len());
    let mut paged = Vec::new();
    for offset in 0..legacy.len() {
        paged.extend(n.store.rich_list_page(offset, 1, &never()).unwrap());
    }
    assert_eq!(paged, legacy);

    // Disconnect b3 and b4 (operator invalidateblock): their rows go, the
    // counters and holders follow, nothing of b1 and b2 moves.
    accept::invalidate_block(b3.block_hash(), &n.dag, &n.store, &n.mempool, &n.node_state, None, &n.shielded)
        .expect("invalidateblock");
    assert_eq!(applied_tip(&n), Some(b2.block_hash()));
    assert_eq!(rows(&n, &ids), vec![(1, cb(&b1))]);
    assert_eq!(rows(&n, &ids2), vec![]);
    assert_eq!(rows(&n, &idl), vec![(2, cb(&b2))]);
    assert_eq!(n.store.history_count_of(&ids).unwrap(), Some(1));
    assert_eq!(n.store.history_count_of(&ids2).unwrap(), Some(0));
    assert_eq!(n.store.balance_of(&ids, &never()).unwrap(), (sub(1), 1));
    assert_eq!(n.store.balance_of(&ids2, &never()).unwrap(), (0, 0));
    assert_aggregates_exact(&n, "after the disconnect");
    let snap = n.store.aggregate_snapshot().unwrap();
    assert!(!snap.holders256.contains_key(&s2_33) && !snap.history256.contains_key(&s2_33));

    // A rebuild from scratch (start-up after an upgrade) finds the same.
    let before = n.store.aggregate_snapshot().unwrap();
    n.store.rebuild_aggregates(&never()).unwrap();
    assert_eq!(n.store.aggregate_snapshot().unwrap(), before);

    // The UTXO-set audit counts as holders exactly the scripts the
    // aggregates do: with 256-bit coins in the set the two still agree.
    let ledger = gnb::storage::utxo_audit::GenesisLedger { carryover_sat: 0, locked_sat: 0 };
    let audit = n.store.utxo_set_audit(ledger, &never()).unwrap();
    assert!(before.holders256.values().any(|h| h.balance > 0), "a 256-bit coin is in the set");
    assert_eq!(audit.aggregates_ok(), Some(true), "{audit:?}");
}

/// Spending a coin of a 256-bit script writes its `in` row under that script
/// and removes the holder; the disconnect restores both.
#[test]
fn a_spend_of_a_256_bit_coin_is_indexed_under_its_script() {
    let _act = activation::scoped_override(0);
    let _a256 = scoped_override_address256(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s = key_hash256::script_for_public_key(&k.pk).unwrap();
    let ids = id(&s);
    let fund = ([0x7Au8; 32], 0u32, out(1_000_000_000, &s));
    let n = node_with(&genesis, std::slice::from_ref(&fund));
    assert_eq!(n.store.balance_of(&ids, &never()).unwrap(), (1_000_000_000, 1));
    assert_eq!(rows(&n, &ids), vec![], "a ledger coin has no history row");

    // 9 coins to a 20-byte address, the rest (less the fee) back to S.
    let to = [0x44u8; 20];
    let spend = signed_spend_at(&k, &[(fund.0, 0)], std::slice::from_ref(&fund.2),
                                vec![out(900_000_000, &to), out(50_000_000, &s)], 1);
    let gh = genesis.block_hash();
    let b1 = mk_block(&n, vec![gh], vec![
        coinbase("b1", tokenomics::block_subsidy_sat(1), vec![0xC0; 20]),
        spend.clone(),
    ]);
    accept(&n, &b1).expect("a block spending a 256-bit coin with its key");
    let got: Vec<_> = n.store.query_history_of(&ids, 0, u64::MAX, 100, 0).unwrap()
        .into_iter().map(|e| (e.height, e.txid, e.direction_str(), e.amount)).collect();
    // Outputs first (io index below the input marker), then the input.
    assert_eq!(got, vec![(1, spend.txid(), "in", 50_000_000), (1, spend.txid(), "out", 1_000_000_000)]);
    assert_eq!(n.store.history_count_of(&ids).unwrap(), Some(2));
    assert_eq!(n.store.balance_of(&ids, &never()).unwrap(), (50_000_000, 1));
    assert_eq!(n.store.address_balance(&to, &never()).unwrap(), (900_000_000, 1));
    assert_eq!(n.store.address_history_count(&to).unwrap(), Some(1));
    // Nothing is filed under the 20-byte prefix of S.
    let prefix: [u8; 20] = s[..20].try_into().unwrap();
    assert_eq!(n.store.count_address_history(&prefix, 0, u64::MAX).unwrap(), 0);
    assert_eq!(n.store.address_history_count(&prefix).unwrap(), Some(0));
    assert_eq!(n.store.address_history_page(&prefix, None, 0, 10, &never()).unwrap().entries.len(), 0);
    assert_aggregates_exact(&n, "after the spend");

    accept::invalidate_block(b1.block_hash(), &n.dag, &n.store, &n.mempool, &n.node_state, None, &n.shielded)
        .expect("invalidateblock");
    assert_eq!(rows(&n, &ids), vec![]);
    assert_eq!(n.store.history_count_of(&ids).unwrap(), Some(0));
    assert_eq!(n.store.balance_of(&ids, &never()).unwrap(), (1_000_000_000, 1));
    assert_aggregates_exact(&n, "after the disconnect");
}

/// GnB never schedules the form: with every gate at its default a block that
/// pays a 256-bit script is refused at every height, with the bytes the node
/// produced before the form existed.
#[test]
fn on_gnb_the_form_is_never_an_output() {
    let _act = activation::scoped_override(0);
    assert_eq!(gnb::core::address256_activation::address256_activation_height(), activation::NEVER);
    let genesis = mk_genesis(unix_now() - 10_000);
    let n = node_with(&genesis, &[]);
    let s = key_hash256::script(&[0xAB; 32]);
    let bad = pays(&n, genesis.block_hash(), "bad", &s);
    let err = accept(&n, &bad).unwrap_err();
    assert!(err.contains("output 0: unsupported script_pubkey (33 bytes)"), "{err}");
    // The same block with a 20-byte script is fine.
    let good = pays(&n, genesis.block_hash(), "good", &[0xC0; 20]);
    accept(&n, &good).unwrap();
}
