//! The ObenBlock genesis blocks (`core::genesis`) against
//! `reference/obb_genesis.py` through `reference/obb_genesis_vectors.json`:
//! the coinbase, its txid, the header root and the 80-byte header of the
//! three networks, the regtest proof of work, and the rehearsal solutions
//! of mainnet and of the public test network (the launch search, end to
//! end). No chain is selected in this process, so
//! the blocks are built from the constants alone, as the mining tool does.

use gnb_crypto::core::genesis::{self, chain_genesis, pow_scheme_for};
use gnb_crypto::core::pow_scheme::{check_sha256d_pow, PowScheme, OBB_BLOCK_VERSION};
use gnb_crypto::core::{self, ChainId};
use serde_json::Value;

const VECTORS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/obb_genesis_vectors.json"));

fn hex32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn params(id: ChainId) -> core::pow_scheme::Sha256dParams {
    match pow_scheme_for(id) {
        PowScheme::Sha256d(p) => p,
        PowScheme::GnbSmh => panic!("ObenBlock runs SHA-256d"),
    }
}

/// The template fields both networks share with the reference.
fn check_template(id: ChainId, v: &Value) -> core::Block {
    let g = chain_genesis(id);
    assert_eq!(v["text"].as_str().unwrap(), g.text);
    assert_eq!(v["bits"].as_u64().unwrap() as u32, g.bits);
    let b = g.block_with(OBB_BLOCK_VERSION, 1, 0);
    let cb = &b.transactions[0];
    assert_eq!(hex::encode(cb.to_wire_bytes(true)), v["coinbase_wire_hex"].as_str().unwrap());
    assert_eq!(cb.txid(), hex32(&v["coinbase_txid_hex"]));
    assert_eq!(b.header.merkle_root.0, hex32(&v["merkle_root_hex"]));
    assert_eq!(gnb_smh::sha256d::parents_commitment(&[]), hex32(&v["parents_commitment_hex"]));
    b
}

#[test]
fn genesis_blocks_match_the_reference() {
    let d: Value = serde_json::from_str(VECTORS).unwrap();

    // Regtest: the whole block, mined.
    let r = &d["regtest"];
    check_template(ChainId::ObenBlockRegtest, r);
    let g = chain_genesis(ChainId::ObenBlockRegtest);
    assert_eq!((g.timestamp, u64::from(g.version), g.nonce),
               (r["timestamp"].as_u64().unwrap(), r["version"].as_u64().unwrap(), r["nonce"].as_u64().unwrap()));
    let b = g.block();
    assert_eq!(hex::encode(b.header.sha256d_pow_bytes().unwrap()), r["header_hex"].as_str().unwrap());
    assert_eq!(b.header.sha256d_block_id(), hex32(&r["block_id_hex"]));
    assert_eq!(g.expected_hash, hex32(&r["block_id_hex"]));
    assert_eq!(check_sha256d_pow(&b.header, &params(ChainId::ObenBlockRegtest)), Ok(()));

    // Mainnet: the template, and the rehearsal solution under the mainnet
    // rules (the launch run produces exactly such a header at its own time).
    let m = &d["mainnet"];
    check_template(ChainId::ObenBlockMainnet, m);
    let g = chain_genesis(ChainId::ObenBlockMainnet);
    assert_eq!(m["launched"].as_bool().unwrap(), !g.is_placeholder(),
               "set \"launched\" in reference/obb_genesis.py together with the mainnet constants");
    let rh = &m["rehearsal"];
    let b = g.block_with(rh["version"].as_u64().unwrap() as u32, rh["timestamp"].as_u64().unwrap(), rh["nonce"].as_u64().unwrap());
    assert_eq!(hex::encode(b.header.sha256d_pow_bytes().unwrap()), rh["header_hex"].as_str().unwrap());
    assert_eq!(b.header.sha256d_block_id(), hex32(&rh["block_id_hex"]));
    assert_eq!(check_sha256d_pow(&b.header, &params(ChainId::ObenBlockMainnet)), Ok(()));
    let mut wrong = b.header.clone();
    wrong.nonce += 1;
    assert!(check_sha256d_pow(&wrong, &params(ChainId::ObenBlockMainnet)).is_err(), "difficulty 1: the next nonce fails");
    if g.is_placeholder() {
        assert!(genesis::launch_refusal(ChainId::ObenBlockMainnet).is_some());
        assert_ne!(b.header.sha256d_block_id(), g.expected_hash);
    } else {
        // Launched: the mined genesis itself, as for regtest.
        assert_eq!((g.timestamp, u64::from(g.version), g.nonce),
                   (m["timestamp"].as_u64().unwrap(), m["version"].as_u64().unwrap(), m["nonce"].as_u64().unwrap()));
        let b = g.block();
        assert_eq!(hex::encode(b.header.sha256d_pow_bytes().unwrap()), m["header_hex"].as_str().unwrap());
        assert_eq!(g.expected_hash, hex32(&m["block_id_hex"]));
        assert_eq!(check_sha256d_pow(&b.header, &params(ChainId::ObenBlockMainnet)), Ok(()));
        assert!(genesis::launch_refusal(ChainId::ObenBlockMainnet).is_none());
    }

    // The public test network: its own template (the "testnet" text over
    // mainnet's ledger), and a rehearsal solution under that network's
    // rules. Its genesis is the test network placeholder until it is mined.
    let t = &d["testnet"];
    check_template(ChainId::ObenBlockTestnet, t);
    assert_ne!(t["merkle_root_hex"], m["merkle_root_hex"], "another text, another genesis");
    assert_ne!(t["coinbase_txid_hex"], m["coinbase_txid_hex"]);
    assert_eq!(t["bits"], m["bits"], "the genesis header is at the limit on both");
    let g = chain_genesis(ChainId::ObenBlockTestnet);
    assert_eq!(t["launched"].as_bool().unwrap(), !g.is_placeholder(),
               "set \"launched\" in reference/obb_genesis.py together with the test network constants");
    let rh = &t["rehearsal"];
    let b = g.block_with(rh["version"].as_u64().unwrap() as u32, rh["timestamp"].as_u64().unwrap(), rh["nonce"].as_u64().unwrap());
    assert_eq!(hex::encode(b.header.sha256d_pow_bytes().unwrap()), rh["header_hex"].as_str().unwrap());
    assert_eq!(b.header.sha256d_block_id(), hex32(&rh["block_id_hex"]));
    assert_eq!(check_sha256d_pow(&b.header, &params(ChainId::ObenBlockTestnet)), Ok(()));
    let mut wrong = b.header.clone();
    wrong.nonce += 1;
    assert!(check_sha256d_pow(&wrong, &params(ChainId::ObenBlockTestnet)).is_err(), "difficulty 1: the next nonce fails");
    // The mainnet rehearsal solution is no solution of this template.
    let mr = &m["rehearsal"];
    let cross = g.block_with(mr["version"].as_u64().unwrap() as u32, mr["timestamp"].as_u64().unwrap(), mr["nonce"].as_u64().unwrap());
    assert!(check_sha256d_pow(&cross.header, &params(ChainId::ObenBlockTestnet)).is_err());
    if g.is_placeholder() {
        let why = genesis::launch_refusal(ChainId::ObenBlockTestnet).expect("the test network placeholder is refused");
        assert!(why.contains("--chain obenblock --testnet"), "{why}");
        assert_ne!(b.header.sha256d_block_id(), g.expected_hash);
    } else {
        assert_eq!((g.timestamp, u64::from(g.version), g.nonce),
                   (t["timestamp"].as_u64().unwrap(), t["version"].as_u64().unwrap(), t["nonce"].as_u64().unwrap()));
        let b = g.block();
        assert_eq!(hex::encode(b.header.sha256d_pow_bytes().unwrap()), t["header_hex"].as_str().unwrap());
        assert_eq!(g.expected_hash, hex32(&t["block_id_hex"]));
        assert_eq!(check_sha256d_pow(&b.header, &params(ChainId::ObenBlockTestnet)), Ok(()));
        assert!(genesis::launch_refusal(ChainId::ObenBlockTestnet).is_none());
    }

    // GnB is untouched: the process selected no chain.
    assert_eq!(core::genesis_block().block_hash(), core::GENESIS_EXPECTED_HASH);
    assert_eq!(core::pow_scheme::node_pow_scheme(), PowScheme::GnbSmh);
}

/// The genesis ledger (owner decision, 2026-12-22) against the reference:
/// the three allocations, what the conversion writes, the founder key hash
/// of each network and every founder tranche, each computed on its own side.
#[test]
fn the_genesis_ledger_matches_the_reference() {
    use gnb_crypto::core::{carryover, tokenomics, vesting};
    let d: Value = serde_json::from_str(VECTORS).unwrap();
    let l = &d["ledger"];
    let n = |k: &str| l[k].as_str().unwrap_or_else(|| panic!("ledger.{k}")).parse::<u64>().unwrap();
    assert_eq!(n("max_supply_sat"), tokenomics::MAX_SUPPLY_SAT);
    assert_eq!(n("carryover_allocation_sat"), tokenomics::CARRYOVER_ALLOCATION_SAT);
    assert_eq!(n("founder_allocation_sat"), tokenomics::FOUNDER_ALLOCATION_SAT);
    assert_eq!(n("mining_allocation_sat"), tokenomics::MINING_ALLOCATION_SAT);
    assert_eq!(n("carryover_allocation_sat") + n("founder_allocation_sat") + n("mining_allocation_sat"), n("max_supply_sat"));
    assert_eq!(n("max_supply_sat"), 100_000_000_000_000, "1,000,000 OBB in base units");
    assert_eq!(l["carryover_converted_utxos"].as_u64().unwrap(), carryover::CARRYOVER_CONVERTED_UTXOS);
    assert_eq!(n("carryover_converted_total_sat"), carryover::CARRYOVER_CONVERTED_TOTAL_SAT);
    assert_eq!(l["founder_key_hash"].as_object().unwrap().len(), 3);
    assert_eq!(l["founder_key_hash"]["testnet"], l["founder_key_hash"]["mainnet"],
               "the test network rehearses the mainnet ledger: the same founder key");
    for (name, id) in [("mainnet", ChainId::ObenBlockMainnet), ("regtest", ChainId::ObenBlockRegtest),
                       ("testnet", ChainId::ObenBlockTestnet)] {
        let hash = l["founder_key_hash"][name].as_str().unwrap();
        assert_eq!(hash, hex::encode(vesting::founder_key_hash(id)), "{name}");
        assert!(chain_genesis(id).text.contains(&format!("key hash {hash}.")), "{name}: the text states it");
    }
    let tranches = l["founder_tranches"].as_array().unwrap();
    assert_eq!(tranches.len() as u32, tokenomics::VESTING_TRANCHES);
    let mut sum = 0u64;
    for (i, t) in tranches.iter().enumerate() {
        let k = i as u32 + 1;
        assert_eq!(t["k"].as_u64().unwrap(), u64::from(k));
        let value: u64 = t["value_sat"].as_str().unwrap().parse().unwrap();
        assert_eq!(value, tokenomics::vesting_tranche_value(tokenomics::FOUNDER_ALLOCATION_SAT, k), "tranche {k}");
        assert_eq!(t["unlock_height"].as_u64().unwrap(), tokenomics::vesting_unlock_height(k), "tranche {k}");
        sum += value;
    }
    assert_eq!(sum, tokenomics::FOUNDER_ALLOCATION_SAT, "the tranches sum to exactly 100,000 OBB");
    // The regtest tranches of the code are these values on the regtest key.
    let code = vesting::genesis_tranches_for(ChainId::ObenBlockRegtest).unwrap();
    assert_eq!(code.len(), tranches.len());
    for (c, t) in code.iter().zip(tranches) {
        assert_eq!((c.output.value.to_string(), c.unlock_height), (t["value_sat"].as_str().unwrap().to_string(), t["unlock_height"].as_u64().unwrap()));
    }
    assert!(l.get("team").is_none() && l.get("team_allocation_sat").is_none(), "no team allocation");
}
