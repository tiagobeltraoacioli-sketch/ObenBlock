//! The 256-bit single-key output form where it is NOT on the schedule
//! (docs/DESIGN-address-256.md): the node answers exactly as it did before
//! the form existed. A transaction or a coinbase paying the form is
//! consensus-invalid with the old error, a Stratum worker cannot name a
//! 256-bit address, and to the address methods of the RPC a 256-bit address
//! string is an invalid address.
//!
//! This file is its own test process. The chain is ObenBlock regtest with the
//! form's height moved to "never" for the whole process (what the node's
//! `--address256-height` does), not by a thread-scoped override: the RPC
//! handlers run on the server's blocking threads, and every reader in this
//! process takes the same path as on a network at this release's defaults
//! (ObenBlock mainnet included), where the height is the constant `NEVER`.

mod fix_common;
use fix_common::*;

use gnb::address::{self, AddressFamily, KeyHash256Address, Network};
use gnb::core::address256_activation as a256;
use gnb::core::pow_scheme::OBB_BLOCK_VERSION;
use gnb::core::{self, activation, key_hash256, ChainId, Transaction};
use gnb::mempool::admission::{self, AdmissionError, AdmissionPolicy};
use gnb::stratum::payout;
use gnb::template;
use serde_json::{json, Value};

fn chain() {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest);
    assert_eq!(address::process_family(), AddressFamily::ObenBlock);
    a256::set_regtest_address256_height_override(activation::NEVER).expect("one schedule for this process");
    assert_eq!(a256::address256_activation_height(), activation::NEVER);
    // The same value as the constant of the networks that never scheduled it.
    assert_eq!(a256::address256_activation_height_for_chain(ChainId::ObenBlockMainnet), activation::NEVER);
}

/// A SHA-256d nonce at the regtest pow limit (about two hashes).
fn mine(b: &mut core::Block) {
    b.header.version = OBB_BLOCK_VERSION;
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
}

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

const MINER: [u8; 20] = [0xC1; 20];
const OLD_RULE: &str = "unsupported script_pubkey (33 bytes)";
const OLD_COINBASE_RULE: &str = "coinbase script_pubkey (33 bytes) is not a supported output \
                                 (a 20-byte key hash or a 33-byte spend policy)";

/// With no override on any thread, at every height: the transaction is
/// rejected (not "non-standard for now"), the block and the coinbase are
/// invalid with the error of before, and the job builders and the Stratum
/// payout parser refuse with their old text.
#[test]
fn consensus_mining_and_payouts_refuse_the_form_as_before() {
    chain();
    let _act = activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let fund = ([0x7Au8; 32], 0u32, out(1_000_000_000, &k.spk));
    let n = node_with(&genesis, std::slice::from_ref(&fund));
    let pay = signed_spend_at(&k, &[(fund.0, 0)], std::slice::from_ref(&fund.2), vec![out(900_000_000, &s256)], 1);

    for height in 1..=3u64 {
        let next = {
            let d = n.dag.read();
            admission::pool_next_height(&d, &n.store, &n.mempool)
        };
        assert_eq!(next, height);
        match admission::admit(&n.store, &n.mempool, pay.clone(), &AdmissionPolicy::relay(next)) {
            Err(AdmissionError::Rejected(m)) => assert_eq!(m, format!("output 0: {OLD_RULE}"), "height {height}"),
            other => panic!("height {height}: {other:?}"),
        }
        assert_eq!(n.mempool.size(), 0);
        let bad = block_with(&n, vec![(pay.clone(), 100_000_000)], &MINER);
        let err = accept(&n, &bad).unwrap_err();
        assert!(err.contains(&format!("output 0: {OLD_RULE}")), "{err}");
        let bad_cb = block_with(&n, vec![], &s256);
        let err = accept(&n, &bad_cb).unwrap_err();
        assert!(err.contains(OLD_RULE), "{err}");
        assert!(n.store.get_utxo(&fund.0, 0).unwrap().is_some(), "nothing was connected");
        accept(&n, &block_with(&n, vec![], &MINER)).expect("an empty block");
    }
    for height in [0, 1, 17_500, 1_000_000, u64::MAX - 1] {
        assert_eq!(template::check_external_coinbase_script(&s256, height), Err(OLD_COINBASE_RULE.to_string()));
        assert_eq!(template::check_external_coinbase_script(&[0x11; 20], height), Ok(()));
    }

    // Stratum: a 256-bit address is a string the address parser of before
    // does not read, refused with that parser's own error.
    let a = KeyHash256Address::from_script(&s256, Network::Testnet).unwrap().to_string();
    let refusal = payout::parse_payout_address(&a).unwrap_err();
    let legacy_refusal = address::destination_script_in(&a, address::process_family()).unwrap_err();
    assert_eq!(refusal, format!("{a:?} is not a valid address: {legacy_refusal}"));
    let legacy = address::display_hash(&[0x11; 20], Network::Testnet);
    assert_eq!(payout::parse_payout_address(&legacy).unwrap().script_pubkey, vec![0x11; 20]);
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

/// To every address method a 256-bit address string is an invalid address,
/// the answer the string had before the form existed (an ADDRESS-V2 string of
/// a format version the parser does not know), and a 20-byte address is
/// answered as always.
#[tokio::test]
async fn rpc_address_methods_answer_a_256_bit_address_as_an_invalid_address() {
    chain();
    let genesis = mk_genesis(unix_now() - 10_000);
    let k = key();
    let s256 = key_hash256::script_for_public_key(&k.pk).unwrap();
    let legacy = ([0x7Au8; 32], 0u32, out(300_000_000, &k.spk));
    let n = node_with(&genesis, std::slice::from_ref(&legacy));
    let a256 = KeyHash256Address::from_script(&s256, Network::Testnet).unwrap().to_string();
    let a160 = address::display_hash(&<[u8; 20]>::try_from(k.spk.as_slice()).unwrap(), Network::Testnet);
    let port = start_rpc(&n).await;

    for method in ["getbalance", "getutxos", "getaddresshistory", "listtransactions", "getaddressinfo",
                   "getaddressbalance_at_height"] {
        let r = rpc(port, method, json!([a256])).await;
        assert_eq!(r["error"].as_str(), Some("invalid address"), "{method}: {r}");
        let r = rpc(port, method, json!([a256.to_uppercase()])).await;
        assert_eq!(r["error"].as_str(), Some("invalid address"), "{method}: {r}");
    }
    for (method, field) in [("validateaddress", "isvalid"), ("validateaddressverbose", "valid")] {
        let r = rpc(port, method, json!([a256])).await;
        assert_eq!(r[field], false, "{method}: {r}");
        for absent in ["canonical_address", "bech32m", "kind", "activation_height", "hash_hex"] {
            assert!(r.get(absent).is_none(), "{method}: {r}");
        }
        let r = rpc(port, method, json!([a160])).await;
        assert_eq!(r[field], true, "{method}: {r}");
    }
    // The 20-byte address is unaffected.
    let r = rpc(port, "getbalance", json!([a160])).await;
    assert_eq!((r["satoshis"].as_str(), r["utxo_count"].as_u64(), r["address"].as_str()),
               (Some("300000000"), Some(1), Some(&*a160)), "{r}");
    let r = rpc(port, "getrichlist", json!([50, 0])).await;
    let items = r["items"].as_array().unwrap_or_else(|| panic!("{r}"));
    let row = items.iter().find(|i| i["address"] == a160.as_str()).unwrap_or_else(|| panic!("{r}"));
    assert_eq!((row["balance"].as_str(), row["utxos"].as_u64()), (Some("300000000"), Some(1)), "{r}");
    assert_eq!(r["holders"].as_u64(), Some(items.len() as u64), "{r}");
    let r = rpc(port, "getaddresscount", json!([])).await;
    assert!(r["note"].as_str().unwrap().starts_with("distinct 20-byte addresses"), "{r}");
    assert_eq!(r["addresses_with_balance"].as_u64(), Some(items.len() as u64), "{r}");
}
