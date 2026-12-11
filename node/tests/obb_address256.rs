//! The 256-bit single-key output form on ObenBlock, end to end through the
//! node (docs/DESIGN-address-256.md): the activation gate at admission, in
//! the template and at block acceptance; who can spend what (the committed
//! key only, no ownership across the 20-byte and the 256-bit form in either
//! direction); the unchanged fee rule (change is an output back to a spent
//! coin's script, so moving from a 20-byte script to the 256-bit script of
//! the same key pays the 1%); coinbase and stratum payouts; and the address
//! methods of the RPC, over HTTP.
//!
//! The chain id is process-wide (ObenBlock regtest, where the form is active
//! from height 0 by default): this file is its own test process. Each test
//! schedules the height it needs on its own thread
//! (`scoped_override_address256`).

mod fix_common;
use fix_common::*;

use std::sync::atomic::AtomicBool;

use gnb::address::{self, AddressFamily, KeyHash256Address, Network};
use gnb::core::address256_activation::{self as a256, scoped_override_address256};
use gnb::core::pow_scheme::OBB_BLOCK_VERSION;
use gnb::core::{self, activation, key_hash256, ChainId, Transaction, TxOutput};
use gnb::mempool::admission::{self, AdmissionError, AdmissionPolicy};
use gnb::storage::indexer::AddrId;
use gnb::stratum::payout;
use gnb::template;
use serde_json::{json, Value};

fn chain() {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest);
    assert_eq!(address::process_family(), AddressFamily::ObenBlock);
}

/// A SHA-256d nonce at the regtest pow limit (about two hashes).
fn mine(b: &mut core::Block) {
    b.header.version = OBB_BLOCK_VERSION;
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
}

/// A block on the node's tip carrying exactly `txs` (`(transaction, fee)`),
/// its coinbase paying `miner_spk`. Nothing here checks the transactions:
/// block acceptance does.
fn block_with(n: &Node, txs: Vec<(Transaction, u64)>, miner_spk: &[u8]) -> core::Block {
    let mut tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE)
        .expect("template");
    tmpl.total_fees = txs.iter().map(|(_, f)| f).sum();
    tmpl.transactions = txs;
    let cb = tmpl.miner_coinbase(miner_spk.to_vec());
    let mut b = template::assemble_block(&tmpl, cb, unix_now()).expect("assemble");
    mine(&mut b);
    b
}

fn next_height(n: &Node) -> u64 {
    let d = n.dag.read();
    admission::pool_next_height(&d, &n.store, &n.mempool)
}

fn admit(n: &Node, tx: &Transaction) -> Result<[u8; 32], AdmissionError> {
    admission::admit(&n.store, &n.mempool, tx.clone(), &AdmissionPolicy::relay(next_height(n)))
}

fn fee_of(tx: &Transaction, spent: &[TxOutput]) -> u64 {
    spent.iter().map(|o| o.value).sum::<u64>() - tx.outputs.iter().map(|o| o.value).sum::<u64>()
}

const MINER: [u8; 20] = [0xC1; 20];
const OLD_RULE: &str = "unsupported script_pubkey (33 bytes)";

/// Below its activation height an output of the form is refused exactly as
/// before the form existed, in a transaction and in a coinbase; from that
/// height it is an output like any other.
#[test]
fn the_output_is_refused_below_its_height_and_valid_from_it() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let _a256 = scoped_override_address256(3);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let fund = ([0x7Au8; 32], 0u32, out(1_000_000_000, &k.spk));
    let n = node_with(&genesis, std::slice::from_ref(&fund));

    // 9 OBB to the 256-bit script of the same key, 1 OBB of fee.
    let pay = signed_spend_at(&k, &[(fund.0, 0)], std::slice::from_ref(&fund.2), vec![out(900_000_000, &s256)], 1);
    let fee = fee_of(&pay, std::slice::from_ref(&fund.2));
    assert!(core::check_min_fee(&pay, fee, std::slice::from_ref(&fund.2)).is_ok());

    // Heights 1 and 2: not relayed (non-standard for now: the form is on
    // this network's schedule), not put in a template, invalid in a block.
    for height in 1..=2u64 {
        assert_eq!(next_height(&n), height);
        match admit(&n, &pay) {
            Err(AdmissionError::NonStandard(m)) => assert!(m.contains(OLD_RULE), "{m}"),
            other => panic!("height {height}: {other:?}"),
        }
        assert_eq!(n.mempool.size(), 0);
        let bad = block_with(&n, vec![(pay.clone(), fee)], &MINER);
        let err = accept(&n, &bad).unwrap_err();
        assert!(err.contains(&format!("output 0: {OLD_RULE}")), "{err}");
        // A coinbase paying the form: refused by the job builders and by
        // block acceptance.
        let e = template::check_external_coinbase_script(&s256, height).unwrap_err();
        assert_eq!(e, "coinbase script_pubkey (33 bytes) is not a supported output \
                       (a 20-byte key hash or a 33-byte spend policy)");
        let bad_cb = block_with(&n, vec![], &s256);
        let err = accept(&n, &bad_cb).unwrap_err();
        assert!(err.contains(OLD_RULE), "{err}");
        assert!(n.store.get_utxo(&fund.0, 0).unwrap().is_some(), "nothing was connected");
        let b = block_with(&n, vec![], &MINER);
        accept(&n, &b).expect("an empty block");
    }

    // Height 3: admitted, in the template, valid in a block.
    assert_eq!(next_height(&n), 3);
    admit(&n, &pay).expect("the form is an output from its activation height");
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    assert_eq!((tmpl.height, tmpl.transactions.len()), (3, 1));
    assert_eq!(template::check_external_coinbase_script(&s256, 3), Ok(()));
    let cb = tmpl.miner_coinbase(s256.clone());
    let mut b3 = template::assemble_block(&tmpl, cb, unix_now()).unwrap();
    mine(&mut b3);
    accept(&n, &b3).expect("a block paying the form in a transaction and in its coinbase");
    assert_eq!(n.store.get_utxo(&pay.txid(), 0).unwrap().map(|o| o.script_pubkey), Some(s256.clone()));
    assert_eq!(n.store.get_utxo(&b3.transactions[0].txid(), 0).unwrap().map(|o| o.script_pubkey), Some(s256.clone()));
    assert_eq!(n.mempool.size(), 0);

    // The node's own indexes know the coin by its whole script.
    let id = AddrId::from_script(&s256).unwrap();
    let cancel = AtomicBool::new(false);
    let (balance, coins) = n.store.balance_of(&id, &cancel).unwrap();
    assert_eq!((balance, coins), (900_000_000 + b3.transactions[0].outputs[0].value, 2));
    assert_eq!(n.store.history_count_of(&id).unwrap(), Some(2));
}

/// Where the form is not on the schedule (every network at the default,
/// ObenBlock mainnet included) the same transaction is what it always was:
/// consensus-invalid.
#[test]
fn where_the_form_is_not_scheduled_nothing_changes() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let _a256 = scoped_override_address256(activation::NEVER);
    assert_eq!(a256::address256_activation_height_for_chain(ChainId::ObenBlockMainnet), activation::NEVER);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let fund = ([0x7Au8; 32], 0u32, out(1_000_000_000, &k.spk));
    let n = node_with(&genesis, std::slice::from_ref(&fund));
    let pay = signed_spend_at(&k, &[(fund.0, 0)], std::slice::from_ref(&fund.2), vec![out(900_000_000, &s256)], 1);
    match admit(&n, &pay) {
        Err(AdmissionError::Rejected(m)) => assert!(m.contains(OLD_RULE), "{m}"),
        other => panic!("{other:?}"),
    }
    let bad = block_with(&n, vec![(pay.clone(), 100_000_000)], &MINER);
    let err = accept(&n, &bad).unwrap_err();
    assert!(err.contains(&format!("output 0: {OLD_RULE}")), "{err}");
    // A stratum worker cannot name a 256-bit address there, and a 20-byte
    // address works as always.
    let a = KeyHash256Address::from_script(&s256, Network::Testnet).unwrap().to_string();
    let refusal = payout::parse_payout_address(&a).unwrap_err();
    let legacy_refusal = address::destination_script_in(&a, address::process_family()).unwrap_err();
    assert_eq!(refusal, format!("{a:?} is not a valid address: {legacy_refusal}"), "the refusal of before");
    let legacy = address::display_hash(&[0x11; 20], Network::Testnet);
    assert_eq!(payout::parse_payout_address(&legacy).unwrap().script_pubkey, vec![0x11; 20]);
}

/// Only the committed key, in its enveloped encoding, spends a coin of the
/// form, and nothing crosses between the 20-byte and the 256-bit form: the
/// coin of a 20-byte script made of a 256-bit script's first bytes is not the
/// key's, and a 256-bit script made from a key's 20-byte hash is not either.
#[test]
fn only_the_committed_key_spends_and_no_ownership_crosses_forms() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let _a256 = scoped_override_address256(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let (k, other) = (key(), key());
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    // The 20-byte script made of the first 20 bytes of k's 256-bit script.
    let squat: Vec<u8> = s256[..20].to_vec();
    // A 256-bit script whose hash starts with k's 20-byte key hash.
    let mut stretched_hash = [0u8; 32];
    stretched_hash[..20].copy_from_slice(&k.spk);
    let stretched = key_hash256::script(&stretched_hash);
    // The 256-bit script holds the whole hash of which k.spk is the start.
    assert_eq!(s256[1..21], k.spk[..]);
    assert_ne!(stretched, s256);

    let own = ([0x70u8; 32], 0u32, out(1_000_000_000, &s256));
    let own2 = ([0x71u8; 32], 0u32, out(1_000_000_000, &s256));
    let squatted = ([0x72u8; 32], 0u32, out(1_000_000_000, &squat));
    let stretch = ([0x73u8; 32], 0u32, out(1_000_000_000, &stretched));
    let legacy = ([0x74u8; 32], 0u32, out(1_000_000_000, &k.spk));
    let n = node_with(&genesis, &[own.clone(), own2.clone(), squatted.clone(), stretch.clone(), legacy.clone()]);
    let to = [0x44u8; 20];
    let spend = |key: &Key, f: &([u8; 32], u32, TxOutput)| {
        signed_spend_at(key, &[(f.0, 0)], std::slice::from_ref(&f.2), vec![out(900_000_000, &to)], 1)
    };
    let refused = |tx: &Transaction, what: &str, why: &str| {
        match admit(&n, tx) {
            Err(AdmissionError::Rejected(m)) => assert!(m.contains(why), "{what}: {m}"),
            other => panic!("{what}: admission said {other:?}"),
        }
        let bad = block_with(&n, vec![(tx.clone(), 100_000_000)], &MINER);
        let err = accept(&n, &bad).unwrap_err();
        assert!(err.contains(why), "{what}: {err}");
    };

    // Another key cannot spend k's 256-bit coin.
    refused(&spend(&other, &own), "another key", "pubkey mismatch at input 0");
    // k does not own the 20-byte script made of its 256-bit script's bytes…
    refused(&spend(&k, &squatted), "the squatted 20-byte script", "pubkey mismatch at input 0");
    // …nor the 256-bit script stretched from its 20-byte hash.
    refused(&spend(&k, &stretch), "the stretched 256-bit script", "pubkey mismatch at input 0");
    // A signature made for the 20-byte coin does not move the 256-bit coin:
    // the digest commits to the script spent.
    let mut replay = spend(&k, &legacy);
    replay.inputs[0].prev_txid = own.0;
    refused(&replay, "a signature for the other form", "invalid signature at input 0");
    // The raw encoding of the key is not the committed key.
    let mut raw = spend(&k, &own);
    let (sig, pk) = Transaction::parse_script_sig(&raw.inputs[0].script_sig).expect("witness");
    assert_eq!(&pk[..4], &[0xB1, 0x0C, 0x01, 0x00]);
    raw.inputs[0].script_sig = Transaction::build_script_sig(&sig, &pk[4..]);
    assert!(matches!(admit(&n, &raw), Err(AdmissionError::Rejected(_) | AdmissionError::NonStandard(_))));
    let bad = block_with(&n, vec![(raw.clone(), 100_000_000)], &MINER);
    assert!(accept(&n, &bad).is_err(), "a raw-key witness does not spend the form");

    // The owner spends both forms of its key, in one block.
    let a = spend(&k, &own);
    let b = spend(&k, &legacy);
    admit(&n, &a).expect("k spends its 256-bit coin");
    admit(&n, &b).expect("k spends its 20-byte coin");
    let blk = block_with(&n, vec![(a.clone(), 100_000_000), (b.clone(), 100_000_000)], &MINER);
    accept(&n, &blk).expect("both spends are valid");
    assert!(n.store.get_utxo(&own.0, 0).unwrap().is_none() && n.store.get_utxo(&legacy.0, 0).unwrap().is_none());
    for f in [&own2, &squatted, &stretch] {
        assert!(n.store.get_utxo(&f.0, 0).unwrap().is_some(), "untouched");
    }
}

/// The fee rule is the one of commit 03d67b4, unchanged: an output is change
/// (exempt from the 1%) only when its script equals the script of a coin the
/// transaction spends. A 256-bit coin returning change to its own script is
/// exempt; moving from the 20-byte script to the 256-bit script of the same
/// key is a payment and pays the 1%.
#[test]
fn the_fee_rule_treats_the_form_as_any_other_script() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let _a256 = scoped_override_address256(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let legacy = ([0x7Au8; 32], 0u32, out(1_000_000_000, &k.spk));
    let legacy2 = ([0x7Bu8; 32], 0u32, out(1_000_000_000, &k.spk));
    let new = ([0x7Cu8; 32], 0u32, out(1_000_000_000, &s256));
    let n = node_with(&genesis, &[legacy.clone(), legacy2.clone(), new.clone()]);

    // 256-bit coin, 5 OBB to someone else, 4.9 OBB back to the same script,
    // 0.1 OBB of fee: the change is exempt, 1% of 5 OBB is due.
    let change_back = signed_spend_at(&k, &[(new.0, 0)], std::slice::from_ref(&new.2),
        vec![out(500_000_000, &[0x45; 20]), out(490_000_000, &s256)], 1);
    assert_eq!(core::paid_to_others_sat(&change_back, std::slice::from_ref(&new.2)), 500_000_000);
    assert_eq!(core::min_fee_of(&change_back, std::slice::from_ref(&new.2)), 5_000_000);
    assert!(core::check_min_fee(&change_back, 10_000_000, std::slice::from_ref(&new.2)).is_ok());

    // 20-byte coin of the same key, everything to its 256-bit script: no
    // output returns to a spent script, so all of it is paid to others.
    // 9.95 OBB moved with 0.05 OBB of fee is below 1% (0.0995 OBB)…
    let cheap = signed_spend_at(&k, &[(legacy.0, 0)], std::slice::from_ref(&legacy.2),
        vec![out(995_000_000, &s256)], 1);
    assert_eq!(core::paid_to_others_sat(&cheap, std::slice::from_ref(&legacy.2)), 995_000_000);
    assert_eq!(core::min_fee_of(&cheap, std::slice::from_ref(&legacy.2)), 9_950_000);
    assert!(core::check_min_fee(&cheap, 5_000_000, std::slice::from_ref(&legacy.2)).is_err());
    // …and 9.9 OBB moved with 0.1 OBB of fee meets it.
    let migrate = signed_spend_at(&k, &[(legacy2.0, 0)], std::slice::from_ref(&legacy2.2),
        vec![out(990_000_000, &s256)], 1);
    assert_eq!(core::min_fee_of(&migrate, std::slice::from_ref(&legacy2.2)), 9_900_000);
    assert!(core::check_min_fee(&migrate, 10_000_000, std::slice::from_ref(&legacy2.2)).is_ok());
    // The other direction is a payment as well.
    let back = signed_spend_at(&k, &[(new.0, 0)], std::slice::from_ref(&new.2), vec![out(995_000_000, &k.spk)], 1);
    assert_eq!(core::paid_to_others_sat(&back, std::slice::from_ref(&new.2)), 995_000_000);

    // Through the node: the cheap move is refused by the pool and makes a
    // block invalid; the other two are mined.
    match admit(&n, &cheap) {
        Err(AdmissionError::Rejected(m)) => assert!(m.contains("below consensus minimum"), "{m}"),
        other => panic!("{other:?}"),
    }
    let bad = block_with(&n, vec![(cheap.clone(), 5_000_000)], &MINER);
    let err = accept(&n, &bad).unwrap_err();
    assert!(err.contains("below consensus minimum"), "{err}");
    admit(&n, &change_back).expect("change to the same 256-bit script is exempt");
    admit(&n, &migrate).expect("1% of the amount moved");
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    assert_eq!(tmpl.transactions.len(), 2);
    assert_eq!(tmpl.total_fees, 20_000_000);
    let cb = tmpl.miner_coinbase(MINER.to_vec());
    let mut b = template::assemble_block(&tmpl, cb, unix_now()).unwrap();
    mine(&mut b);
    accept(&n, &b).expect("both are valid");
}

/// A stratum worker may be paid to a 256-bit address where the form is
/// scheduled; the job builders decide by the height of each job.
#[test]
fn a_stratum_payout_names_a_256_bit_address_where_the_form_is_scheduled() {
    chain();
    let _a256 = scoped_override_address256(5);
    let script = key_hash256::script(&[0x5A; 32]);
    let a = KeyHash256Address::from_script(&script, Network::Testnet).unwrap().to_string();
    assert!(a.starts_with("tobb1r"), "{a}");
    let p = payout::parse_payout_address(&a.to_uppercase()).expect("scheduled: the address parses");
    assert_eq!((p.script_pubkey, p.address), (script.clone(), a.clone()));
    assert!(template::check_external_coinbase_script(&script, 4).is_err());
    assert_eq!(template::check_external_coinbase_script(&script, 5), Ok(()));
    // A mainnet address is not this network's.
    let main = KeyHash256Address::from_script(&script, Network::Mainnet).unwrap().to_string();
    assert!(payout::parse_payout_address(&main).unwrap_err().contains("Mainnet"));
}

// ── RPC, over HTTP ───────────────────────────────────────────────────────────

async fn rpc(port: u16, method: &str, params: Value) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len());
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    s.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no HTTP body: {text}"));
    assert!(head.starts_with("HTTP/1.1 200"), "{method}: {head}");
    let start = body.find('{').unwrap_or_else(|| panic!("{method}: {body}"));
    let end = body.rfind('}').unwrap();
    let v: Value = serde_json::from_str(&body[start..=end]).unwrap_or_else(|e| panic!("{method}: {e}: {body}"));
    v["result"].clone()
}

async fn start_rpc(n: &Node) -> u16 {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel::<gnb::network::NetworkMessage>(8);
    std::mem::forget(outbound_rx);
    let config = gnb::rpc::RpcConfig { port, ..gnb::rpc::RpcConfig::default() };
    tokio::spawn(gnb::rpc::start_rpc_server(
        config, n.node_state.clone(), n.store.clone(), n.mempool.clone(), n.dag.clone(), outbound_tx, None, None,
    ));
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return port;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the RPC server did not start");
}

/// The address methods answer for a 256-bit address by its whole script and
/// show it in its canonical spelling, and the 20-byte address of the same key
/// stays a separate destination.
///
/// The handlers run on the server's blocking threads, which see no
/// thread-scoped override: they read this process's schedule (ObenBlock
/// regtest: height 0). The answers where the form is not scheduled are
/// tested in their own process, `obb_address256_unscheduled.rs`.
#[tokio::test]
async fn rpc_address_methods_know_the_256_bit_address() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let new = ([0x7Cu8; 32], 0u32, out(1_000_000_000, &s256));
    let legacy = ([0x7Au8; 32], 0u32, out(300_000_000, &k.spk));
    let n = node_with(&genesis, &[new.clone(), legacy.clone()]);
    let a256 = KeyHash256Address::from_script(&s256, Network::Testnet).unwrap().to_string();
    let a160 = address::display_hash(&<[u8; 20]>::try_from(k.spk.as_slice()).unwrap(), Network::Testnet);
    let hash_hex = hex::encode(&s256[1..]);
    let port = start_rpc(&n).await;

    {
        assert_eq!(a256::address256_activation_height_for_signer(ChainId::ObenBlockRegtest), 0);
        let _a256 = scoped_override_address256(0);
        // One block: 5 OBB to a 20-byte address, change back to the script.
        let spend = signed_spend_at(&k, &[(new.0, 0)], std::slice::from_ref(&new.2),
            vec![out(500_000_000, &[0x45; 20]), out(490_000_000, &s256)], 1);
        let b = block_with(&n, vec![(spend.clone(), 10_000_000)], &s256);
        accept(&n, &b).expect("block");
        let reward = b.transactions[0].outputs[0].value;
        let balance = (490_000_000 + reward).to_string();
        n.node_state.write().block_count = 1;

        let r = rpc(port, "validateaddress", json!([a256])).await;
        assert_eq!(r["isvalid"], true, "{r}");
        assert_eq!((r["canonical_address"].as_str(), r["bech32m"].as_str()), (Some(&*a256), Some(&*a256)), "{r}");
        assert_eq!((r["kind"].as_str(), r["activation_height"].as_u64(), r["network"].as_str()),
                   (Some("single-key-256"), Some(0), Some("testnet")), "{r}");
        let r = rpc(port, "validateaddressverbose", json!([a256.to_uppercase()])).await;
        assert_eq!((r["valid"].as_bool(), r["hash_hex"].as_str(), r["prefix"].as_str(), r["canonical_address"].as_str()),
                   (Some(true), Some(&*hash_hex), Some("tobb1r"), Some(&*a256)), "{r}");
        // A mainnet address of the same script is not this network's.
        let main = KeyHash256Address::from_script(&s256, Network::Mainnet).unwrap().to_string();
        let r = rpc(port, "validateaddress", json!([main])).await;
        assert_eq!(r["isvalid"], false, "{r}");
        assert!(rpc(port, "getbalance", json!([main])).await["error"].is_string());

        let r = rpc(port, "getbalance", json!([a256.to_uppercase()])).await;
        assert_eq!((r["satoshis"].as_str(), r["utxo_count"].as_u64(), r["address"].as_str()),
                   (Some(&*balance), Some(2), Some(&*a256)), "{r}");
        let r = rpc(port, "getbalance", json!([a160])).await;
        assert_eq!((r["satoshis"].as_str(), r["utxo_count"].as_u64()), (Some("300000000"), Some(1)), "{r}");

        let r = rpc(port, "getutxos", json!([a256])).await;
        assert_eq!((r["utxo_count"].as_u64(), r["satoshis"].as_str(), r["address"].as_str()),
                   (Some(2), Some(&*balance), Some(&*a256)), "{r}");
        for u in r["utxos"].as_array().unwrap() {
            assert_eq!(u["script_pubkey"].as_str(), Some(&*hex::encode(&s256)));
        }
        let r = rpc(port, "getutxos", json!([a160])).await;
        assert_eq!(r["utxo_count"].as_u64(), Some(1), "{r}");

        let r = rpc(port, "getaddresshistory", json!([a256, 25, 0])).await;
        assert_eq!((r["total"].as_u64(), r["balance"].as_str(), r["utxo_count"].as_u64(), r["address"].as_str()),
                   (Some(3), Some(&*balance), Some(2), Some(&*a256)), "{r}");
        assert_eq!(r["items"].as_array().unwrap().len(), 3, "{r}");
        let r = rpc(port, "getaddresshistory", json!([a256, 2, 0])).await;
        let cursor = r["next_cursor"].as_str().expect("a third row").to_string();
        let r = rpc(port, "getaddresshistory", json!([a256, 2, 0, cursor])).await;
        assert_eq!((r["items"].as_array().unwrap().len(), r["next_cursor"].is_null()), (1, true), "{r}");
        let r = rpc(port, "getaddresshistory", json!([a160, 25, 0])).await;
        assert_eq!((r["total"].as_u64(), r["items"].as_array().unwrap().len()), (Some(0), 0), "{r}");

        let r = rpc(port, "listtransactions", json!([a256, 20, 0, 10])).await;
        assert_eq!((r["count"].as_u64(), r["total_available"].as_u64(), r["address"].as_str()),
                   (Some(3), Some(3), Some(&*a256)), "{r}");
        let r = rpc(port, "getaddressbalance_at_height", json!([a256, 1])).await;
        assert_eq!((r["tx_count_up_to_height"].as_u64(), r["address"].as_str()), (Some(3), Some(&*a256)), "{r}");
        let r = rpc(port, "getaddressinfo", json!([a256])).await;
        assert_eq!((r["balance_sats"].as_str(), r["utxo_count"].as_u64(), r["address"].as_str()),
                   (Some(&*balance), Some(2), Some(&*a256)), "{r}");

        let r = rpc(port, "getrichlist", json!([50, 0])).await;
        let items = r["items"].as_array().unwrap_or_else(|| panic!("{r}"));
        let mine_row = items.iter().find(|i| i["address"] == a256.as_str()).unwrap_or_else(|| panic!("{r}"));
        assert_eq!((mine_row["balance"].as_str(), mine_row["utxos"].as_u64()), (Some(&*balance), Some(2)));
        assert!(items.iter().any(|i| i["address"] == a160.as_str()), "{r}");
        assert_eq!(r["holders"].as_u64(), Some(items.len() as u64), "{r}");
        let r = rpc(port, "getaddresscount", json!([])).await;
        assert_eq!(r["addresses_with_balance"].as_u64(), Some(items.len() as u64), "{r}");
        assert!(r["note"].as_str().unwrap().contains("256-bit"), "{r}");

        // The explorer view of the block names the 256-bit outputs.
        let r = rpc(port, "gettransactionfull", json!([hex::encode(spend.txid())])).await;
        let text = r.to_string();
        assert!(text.contains(&format!("\"address\":\"{a256}\"")), "{r}");
    }
}
