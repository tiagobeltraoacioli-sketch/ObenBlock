//! The command-line wallet and the 256-bit single-key address on ObenBlock
//! (docs/DESIGN-address-256.md): one address per key, derived from the public
//! key (no keystore change); payments to and from it, verified with the
//! consensus script check; the unchanged fee rule as the wallet applies it
//! (moving from the legacy address to the 256-bit address of the same key is
//! a payment: 1%); the send flow's choice of source; and the refusals below
//! the activation height and where the form is not scheduled.
//!
//! The process chain is ObenBlock (set once): this file is its own test
//! process. Testnet keys sign for ObenBlock regtest, where the form is
//! active from genesis; mainnet keys for ObenBlock mainnet, where it is not
//! scheduled.

use std::cell::RefCell;

use gnb_crypto::address::{self, Address, AddressFamily, Network};
use gnb_crypto::core::activation::NEVER;
use gnb_crypto::core::address256_activation::scoped_override_address256;
use gnb_crypto::core::chain::{set_process_chain, Chain};
use gnb_crypto::core::sighash::{self, SighashVersion};
use gnb_crypto::core::tokenomics::{min_tx_fee_sat, payment_fee_sat};
use gnb_crypto::core::{self, key_hash256, ChainId, Transaction, TxOutput};
use gnb_crypto::crypto;
use gnb_crypto::wallet::send::{self, ScriptSendRequest, SourceChoice};
use gnb_crypto::wallet::{generate_keypair, BuiltPayment, Keypair, PaymentOptions, SourceForm, TxBuilder, Utxo};
use serde_json::{json, Value};

const SAT: u64 = 100_000_000;

fn obenblock() {
    set_process_chain(Chain::ObenBlock).expect("an ObenBlock process");
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockRegtest);
    assert_eq!(ChainId::for_network(Network::Mainnet), ChainId::ObenBlockMainnet);
    assert_eq!(address::process_family(), AddressFamily::ObenBlock);
}

fn coin(tag: u8, value: u64, script: &[u8]) -> Utxo {
    Utxo { txid: [tag; 32], index: 0, output: TxOutput { value, script_pubkey: script.to_vec() } }
}

fn at(next_block_height: u64) -> PaymentOptions<'static> {
    PaymentOptions { next_block_height: Some(next_block_height), ..PaymentOptions::default() }
}

/// The consensus script check of a regtest block at `height`, the form
/// active from `a256`.
fn verify(tx: &Transaction, spent: &[TxOutput], height: u64, a256: u64) -> Result<SighashVersion, String> {
    sighash::verify_tx_scripts_with(tx, spent, ChainId::ObenBlockRegtest, height, 0, 0, a256)
}

fn spent_of(p: &BuiltPayment, coins: &[Utxo]) -> Vec<TxOutput> {
    p.tx.inputs.iter().map(|i| {
        coins.iter().find(|c| c.txid == i.prev_txid && c.index == i.prev_index).expect("a listed coin").output.clone()
    }).collect()
}

/// A carry-over style key: the keystore holds the raw (pre-envelope) public
/// and secret key, and its legacy address commits to the raw key.
fn raw_keypair() -> Keypair {
    let (pk_env, sk_env) = crypto::generate_keypair();
    let raw_pk = pk_env[4..].to_vec();
    Keypair {
        private_key: sk_env[4..].to_vec().into(),
        address: crypto::address_from_pubkey(&raw_pk, true),
        public_key: raw_pk,
    }
}

#[test]
fn every_key_has_one_256_bit_address_and_the_keystore_does_not_change() {
    obenblock();
    let kp = generate_keypair(true);
    let a = kp.address256().unwrap();
    let text = a.to_string();
    assert!(text.starts_with("tobb1r") && text.len() == 65, "{text}");
    let script = kp.address256_bytes().unwrap();
    assert_eq!(script, a.script_pubkey());
    assert_eq!(script, key_hash256::script_for_public_key(&kp.public_key).unwrap());
    assert_eq!(address::destination_script_any_in(&text, AddressFamily::ObenBlock).unwrap(), (Network::Testnet, script.clone()));
    assert_eq!(address::destination_script_any_in(&text.to_uppercase(), AddressFamily::ObenBlock).unwrap().1, script);
    // The legacy parser does not read it, and GnB has no such address.
    assert!(address::destination_script_in(&text, AddressFamily::ObenBlock).is_err());
    assert!(address::destination_script_any_in(&text, AddressFamily::Gnb).is_err());
    // For a key stored in its enveloped encoding the legacy script is the
    // first 20 bytes of the same hash: the two addresses are linkable, and
    // each is its own destination.
    assert_eq!(kp.address_bytes(), script[1..21]);
    assert_eq!(kp.source_script(SourceForm::Legacy).unwrap(), kp.address_bytes());
    assert_eq!(kp.source_script(SourceForm::KeyHash256).unwrap(), script);

    // A raw key has the 256-bit address of its enveloped encoding (the only
    // encoding that spends the form); its legacy script commits to the raw
    // bytes, so the two do not share a prefix.
    let raw = raw_keypair();
    let mut enveloped = vec![0xB1, 0x0C, 0x01, 0x00];
    enveloped.extend_from_slice(&raw.public_key);
    assert_eq!(raw.address256_bytes().unwrap(), key_hash256::script_for_public_key(&enveloped).unwrap());
    assert_eq!(&*raw.witness_public_key(SourceForm::KeyHash256).unwrap(), &enveloped[..]);
    assert_eq!(&*raw.witness_public_key(SourceForm::Legacy).unwrap(), &raw.public_key[..]);
    assert_ne!(raw.address_bytes(), raw.address256_bytes().unwrap()[1..21]);

    // The keystore: nothing about the 256-bit address is written, and a file
    // written before the form existed (the same v3 format) opens to the same
    // key, legacy address and 256-bit address.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet.json");
    kp.save_encrypted(&path, "correct horse").unwrap();
    let stored = std::fs::read_to_string(&path).unwrap();
    assert!(!stored.contains("tobb1r") && !stored.contains("address256"), "{stored}");
    assert!(!stored.contains(&hex::encode(&script[1..])));
    let v: Value = serde_json::from_str(&stored).unwrap();
    assert_eq!(v["address"].as_str(), Some(&*kp.address), "the bound address stays the legacy string");
    let before = std::fs::read(&path).unwrap();
    let opened = Keypair::load_encrypted(&path, "correct horse").unwrap();
    assert_eq!((opened.address.as_str(), &opened.public_key), (kp.address.as_str(), &kp.public_key));
    assert_eq!(opened.address256().unwrap(), a);
    assert_eq!(std::fs::read(&path).unwrap(), before, "opening and deriving writes nothing");
}

#[test]
fn payments_to_and_from_the_256_bit_address_verify_and_pay_the_unchanged_fee() {
    obenblock();
    let kp = generate_keypair(true);
    let legacy = kp.address_bytes();
    let own256 = kp.address256_bytes().unwrap();
    let other = [0x33u8; 20];

    // Legacy coin -> the key's own 256-bit address: a payment, 1% of it.
    let coins = [coin(1, 100 * SAT, &legacy)];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &own256, Network::Testnet, 50 * SAT, &at(1)).unwrap();
    assert_eq!(p.tx.version, 3);
    assert_eq!((p.tx.outputs[0].value, &p.tx.outputs[0].script_pubkey), (50 * SAT, &own256));
    assert_eq!(p.tx.outputs[1].script_pubkey, legacy, "change returns to the script spent");
    let spent = spent_of(&p, &coins);
    assert_eq!(core::paid_to_others_sat(&p.tx, &spent), (50 * SAT) as u128);
    assert_eq!(p.fee, payment_fee_sat((50 * SAT) as u128));
    assert_eq!(p.fee, SAT / 2, "1% of 50");
    assert_eq!(p.change, 100 * SAT - 50 * SAT - p.fee);
    assert_eq!(verify(&p.tx, &spent, 1, 0), Ok(SighashVersion::V3));
    assert!(core::check_min_fee(&p.tx, p.fee, &spent).is_ok());

    // 256-bit coin -> someone else, change back to the 256-bit script: the
    // change is exempt, 1% of the amount.
    let coins = [coin(2, 100 * SAT, &own256)];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::KeyHash256, &other, Network::Testnet, 10 * SAT, &at(1)).unwrap();
    let spent = spent_of(&p, &coins);
    assert_eq!(p.tx.outputs[1].script_pubkey, own256);
    assert_eq!(core::paid_to_others_sat(&p.tx, &spent), (10 * SAT) as u128);
    assert_eq!(p.fee, SAT / 10);
    assert_eq!(verify(&p.tx, &spent, 1, 0), Ok(SighashVersion::V3));
    let (_, witness_key) = Transaction::parse_script_sig_exact(&p.tx.inputs[0].script_sig).unwrap();
    assert_eq!(witness_key, &kp.public_key[..]);
    // The same transaction is invalid where the form is not active: the coin
    // is then no output kind at all.
    assert!(verify(&p.tx, &spent, 1, 2).is_err());
    assert!(verify(&p.tx, &spent, 1, NEVER).is_err());

    // 256-bit coin -> the same 256-bit script: nothing is paid to others,
    // the fee is the size floor.
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::KeyHash256, &own256, Network::Testnet, 10 * SAT, &at(1)).unwrap();
    let spent = spent_of(&p, &coins);
    assert_eq!(core::paid_to_others_sat(&p.tx, &spent), 0);
    assert!(p.fee < payment_fee_sat((10 * SAT) as u128) && p.fee >= min_tx_fee_sat(p.size), "{}", p.fee);
    assert_eq!(verify(&p.tx, &spent, 1, 0), Ok(SighashVersion::V3));

    // 256-bit coin -> the legacy address of the same key: a payment again.
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::KeyHash256, &legacy, Network::Testnet, 10 * SAT, &at(1)).unwrap();
    assert_eq!(p.fee, SAT / 10);
    assert_eq!(verify(&p.tx, &spent_of(&p, &coins), 1, 0), Ok(SighashVersion::V3));

    // A source's coins must be locked by that source's script: a wallet
    // never signs a coin of the other form as if it were this one.
    let wrong = [coin(3, 100 * SAT, &legacy)];
    assert!(TxBuilder::build_payment_from(&kp, &wrong, SourceForm::KeyHash256, &other, Network::Testnet, SAT, &at(1)).is_err());
    let wrong = [coin(4, 100 * SAT, &own256)];
    assert!(TxBuilder::build_payment_from(&kp, &wrong, SourceForm::Legacy, &other, Network::Testnet, SAT, &at(1)).is_err());
    // The other network's address is refused.
    assert!(TxBuilder::build_payment_from(&kp, &coins, SourceForm::KeyHash256, &other, Network::Mainnet, SAT, &at(1))
        .unwrap_err().contains("network differs"));
    // With the legacy source and a 20-byte destination it is `build_payment`.
    let coins = [coin(5, 100 * SAT, &legacy)];
    let a = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &other, Network::Testnet, SAT, &at(1)).unwrap();
    let b = TxBuilder::build_payment(&kp, &coins, &Address::from_hash(other, Network::Testnet), SAT, &at(1)).unwrap();
    let outputs = |p: &BuiltPayment| p.tx.outputs.iter().map(|o| (o.value, o.script_pubkey.clone())).collect::<Vec<_>>();
    assert_eq!((outputs(&a), a.fee, a.change), (outputs(&b), b.fee, b.change));
}

#[test]
fn a_raw_carry_over_key_spends_its_256_bit_coin_with_the_enveloped_key() {
    obenblock();
    let kp = raw_keypair();
    let own256 = kp.address256_bytes().unwrap();
    let coins = [coin(7, 100 * SAT, &own256)];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::KeyHash256, &[0x33; 20], Network::Testnet, SAT, &at(1)).unwrap();
    let spent = spent_of(&p, &coins);
    let (_, witness_key) = Transaction::parse_script_sig_exact(&p.tx.inputs[0].script_sig).unwrap();
    assert_eq!(witness_key.len(), kp.public_key.len() + 4);
    assert_eq!((&witness_key[..4], &witness_key[4..]), (&[0xB1u8, 0x0C, 0x01, 0x00][..], &kp.public_key[..]));
    assert_eq!(verify(&p.tx, &spent, 1, 0), Ok(SighashVersion::V3));
    // Its legacy coin still spends with the raw key, as always.
    let coins = [coin(8, 100 * SAT, &kp.address_bytes())];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &own256, Network::Testnet, SAT, &at(1)).unwrap();
    let (_, witness_key) = Transaction::parse_script_sig_exact(&p.tx.inputs[0].script_sig).unwrap();
    assert_eq!(witness_key, &kp.public_key[..]);
    assert_eq!(verify(&p.tx, &spent_of(&p, &coins), 1, 0), Ok(SighashVersion::V3));
}

#[test]
fn the_wallet_refuses_the_form_below_its_height_and_where_it_is_not_scheduled() {
    obenblock();
    let kp = generate_keypair(true);
    let legacy = kp.address_bytes();
    let own256 = kp.address256_bytes().unwrap();
    let other = [0x33u8; 20];
    let legacy_coins = [coin(1, 100 * SAT, &legacy)];
    let new_coins = [coin(2, 100 * SAT, &own256)];
    let pay = |source, coins: &[Utxo], to: &[u8], opts: &PaymentOptions<'_>| {
        TxBuilder::build_payment_from(&kp, coins, source, to, Network::Testnet, SAT, opts)
    };
    {
        let _g = scoped_override_address256(100);
        let e = pay(SourceForm::Legacy, &legacy_coins, &own256, &at(99)).unwrap_err();
        assert!(e.contains("valid from block height 100") && e.contains("99"), "{e}");
        let e = pay(SourceForm::KeyHash256, &new_coins, &other, &at(99)).unwrap_err();
        assert!(e.contains("valid from block height 100"), "{e}");
        assert!(pay(SourceForm::Legacy, &legacy_coins, &own256, &at(100)).is_ok());
        assert!(pay(SourceForm::KeyHash256, &new_coins, &other, &at(100)).is_ok());
        // Without the height of the next block nothing is signed.
        let e = pay(SourceForm::Legacy, &legacy_coins, &own256, &PaymentOptions::default()).unwrap_err();
        assert!(e.contains("next block"), "{e}");
        // Legacy payments do not depend on the schedule.
        assert!(pay(SourceForm::Legacy, &legacy_coins, &other, &at(99)).is_ok());
        // The multi-output builder applies the same rule.
        let rows = vec![([1u8; 32].to_vec(), 0u32, legacy_coins[0].output.clone())];
        let outs = vec![TxOutput { value: SAT, script_pubkey: own256.clone() }];
        assert!(TxBuilder::build_outputs(&kp, &rows, outs.clone(), SAT, 99).unwrap_err().contains("valid from block height 100"));
        let tx = TxBuilder::build_outputs(&kp, &rows, outs, SAT, 100).unwrap();
        assert_eq!(verify(&tx, std::slice::from_ref(&legacy_coins[0].output), 100, 100), Ok(SighashVersion::V3));
    }
    {
        let _g = scoped_override_address256(NEVER);
        for h in [1, 1_000_000, u64::MAX - 1] {
            let e = pay(SourceForm::Legacy, &legacy_coins, &own256, &at(h)).unwrap_err();
            assert!(e.contains("not scheduled"), "{e}");
            assert!(pay(SourceForm::KeyHash256, &new_coins, &other, &at(h)).unwrap_err().contains("not scheduled"));
        }
    }
    // ObenBlock mainnet at its default: not scheduled.
    let main = generate_keypair(false);
    let main_coins = [coin(9, 100 * SAT, &main.address_bytes())];
    let e = TxBuilder::build_payment_from(&main, &main_coins, SourceForm::Legacy, &main.address256_bytes().unwrap(),
        Network::Mainnet, SAT, &at(1_000_000)).unwrap_err();
    assert!(e.contains("not scheduled"), "{e}");
    // A script that is not one of the three output forms is refused with
    // the message the wallet always gave.
    for bad in [vec![0x04u8; 32], vec![0x04; 34], vec![0x05; 33], vec![0x00; 21]] {
        let e = pay(SourceForm::Legacy, &legacy_coins, &bad, &at(1)).unwrap_err();
        assert!(e.contains("destination address hash must contain exactly 20 bytes"), "{e}");
    }
}

/// A node that answers `getdaginfo` and lists `coins` per address.
fn node<'a>(
    next_block_height: u64,
    coins: &'a [(String, Vec<Utxo>)],
    calls: &'a RefCell<Vec<String>>,
) -> impl Fn(&str, &Value) -> Result<Value, String> + 'a {
    move |method, params| {
        calls.borrow_mut().push(match method {
            "getutxos" => format!("getutxos {}", params[0].as_str().unwrap_or("?")),
            m => m.to_string(),
        });
        Ok(match method {
            "getdaginfo" => json!({ "tip_height": next_block_height - 1, "next_block_height": next_block_height }),
            "getutxos" => {
                let address = params[0].as_str().unwrap_or_default();
                let rows: Vec<Value> = coins.iter().filter(|(a, _)| a == address).flat_map(|(_, c)| c.iter()).map(|u| json!({
                    "txid": hex::encode(u.txid), "index": u.index, "value": u.output.value.to_string(),
                    "script_pubkey": hex::encode(&u.output.script_pubkey),
                })).collect();
                json!({ "utxos": rows, "truncated": false })
            }
            _ => json!({ "error": "unknown method" }),
        })
    }
}

#[test]
fn the_send_flow_picks_one_source_and_never_mixes_the_two() {
    obenblock();
    let kp = generate_keypair(true);
    let legacy = kp.address_bytes();
    let own256 = kp.address256_bytes().unwrap();
    let a256 = kp.address256().unwrap().to_string();
    let a160 = kp.address.clone();
    let other = [0x33u8; 20];
    let defaults = PaymentOptions::default();
    let request = |source, to: &'static [u8], amount| ScriptSendRequest {
        keypair: &kp, source, to_script: to, to_network: Network::Testnet, amount,
        fee: defaults.fee, fee_policy: defaults.fee_policy, require_verified_inputs: true, utxo_limit: 50,
    };
    let to: &'static [u8] = Box::leak(other.to_vec().into_boxed_slice());
    let to256: &'static [u8] = Box::leak(own256.clone().into_boxed_slice());

    // Both addresses funded: auto spends the 256-bit address, alone.
    let both = vec![(a160.clone(), vec![coin(1, 100 * SAT, &legacy)]), (a256.clone(), vec![coin(2, 100 * SAT, &own256)])];
    let calls = RefCell::new(Vec::new());
    let rpc = node(10, &both, &calls);
    let sent = send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to, SAT)).unwrap();
    assert_eq!((sent.source, sent.from_address.as_str()), (SourceForm::KeyHash256, a256.as_str()));
    assert_eq!(sent.prepared.payment.tx.inputs.iter().map(|i| i.prev_txid).collect::<Vec<_>>(), vec![[2u8; 32]]);
    assert_eq!(calls.borrow().first().map(String::as_str), Some("getdaginfo"), "the height is asked first");
    assert!(!calls.borrow().iter().any(|c| c == &format!("getutxos {a160}")), "the legacy address was not needed");
    // `legacy` and `address256` name the source.
    let sent = send::prepare_send_from(&rpc, &request(SourceChoice::Legacy, to, SAT)).unwrap();
    assert_eq!((sent.source, sent.from_address.as_str()), (SourceForm::Legacy, a160.as_str()));
    assert_eq!(sent.prepared.payment.tx.inputs[0].prev_txid, [1u8; 32]);
    // The amount needs both coins: no single source can pay, and the wallet
    // does not mix them (the change of a mixed spend could be exempt on one
    // script only, and the two addresses would be linked on chain).
    let e = send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to, 150 * SAT)).err().unwrap();
    assert!(e.contains("from the address256 address") && e.contains("from the legacy address"), "{e}");

    // Only the legacy address funded: auto falls back to it; `address256`
    // alone reports its own failure.
    let only_legacy = vec![(a160.clone(), vec![coin(1, 100 * SAT, &legacy)])];
    let calls = RefCell::new(Vec::new());
    let rpc = node(10, &only_legacy, &calls);
    let sent = send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to256, 50 * SAT)).unwrap();
    assert_eq!(sent.source, SourceForm::Legacy);
    let p = &sent.prepared.payment;
    assert_eq!((&p.tx.outputs[0].script_pubkey, p.fee), (&own256, SAT / 2), "migration pays the 1%");
    assert_eq!(verify(&p.tx, std::slice::from_ref(&only_legacy[0].1[0].output), 10, 0), Ok(SighashVersion::V3));
    let e = send::prepare_send_from(&rpc, &request(SourceChoice::KeyHash256, to, SAT)).err().unwrap();
    assert!(e.contains("no UTXOs found") && e.contains(&a256), "{e}");

    // Below the activation height: auto is the legacy address and never asks
    // for the 256-bit one; a 256-bit destination or source is refused before
    // any coin is listed.
    let _g = scoped_override_address256(100);
    let calls = RefCell::new(Vec::new());
    let rpc = node(99, &both, &calls);
    let sent = send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to, SAT)).unwrap();
    assert_eq!(sent.source, SourceForm::Legacy);
    assert!(!calls.borrow().iter().any(|c| c == &format!("getutxos {a256}")));
    let calls = RefCell::new(Vec::new());
    let rpc = node(99, &both, &calls);
    let e = send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to256, SAT)).err().unwrap();
    assert!(e.contains("valid from block height 100"), "{e}");
    let e = send::prepare_send_from(&rpc, &request(SourceChoice::KeyHash256, to, SAT)).err().unwrap();
    assert!(e.contains("valid from block height 100"), "{e}");
    assert_eq!(*calls.borrow(), vec!["getdaginfo".to_string(), "getdaginfo".to_string()]);
    // At the height itself the 256-bit source is used.
    let calls = RefCell::new(Vec::new());
    let rpc = node(100, &both, &calls);
    assert_eq!(send::prepare_send_from(&rpc, &request(SourceChoice::Auto, to, SAT)).unwrap().source, SourceForm::KeyHash256);

    assert_eq!(SourceChoice::parse("AUTO"), Ok(SourceChoice::Auto));
    assert_eq!(SourceChoice::parse("legacy"), Ok(SourceChoice::Legacy));
    assert_eq!(SourceChoice::parse("address256"), Ok(SourceChoice::KeyHash256));
    assert!(SourceChoice::parse("both").is_err());
}
