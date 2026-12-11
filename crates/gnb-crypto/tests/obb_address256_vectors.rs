//! Vectors of ObenBlock's 256-bit single-key destination (ADDRESS-V2 format
//! version 3), generated independently by the Python reference
//! (`reference/obb_address256.py` -> `reference/obb_address256_vectors.json`,
//! written by `reference/obb_address256_vectors.py`). docs/ADDRESS-V2.md
//! "Format version 3", docs/DESIGN-address-256.md.
use gnb_crypto::address::{
    destination_script, destination_script_any_in, destination_script_in, normalize_address_any_in,
    normalize_legacy_address_in, script_address_in, Address, AddressFamily, KeyHash256Address, Network,
    PolicyAddress,
};
use gnb_crypto::core::key_hash256;
use serde_json::Value;

const VECTORS: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/obb_address256_vectors.json"));

fn family(name: &str) -> AddressFamily {
    match name {
        "gnb" => AddressFamily::Gnb,
        "obenblock" => AddressFamily::ObenBlock,
        other => panic!("unknown family {other}"),
    }
}

fn network(name: &str) -> Network {
    match name {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        other => panic!("unknown network {other}"),
    }
}

fn doc() -> Value {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["format"], "obenblock-address-256-v1");
    doc
}

#[test]
fn every_address_vector_parses_and_displays_as_the_reference_says() {
    let doc = doc();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 178, "{}", cases.len());
    let (mut accepted256, mut other_forms, mut rejected) = (0, 0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let address = c["address"].as_str().unwrap();
        let fam = family(c["family"].as_str().unwrap());
        let got = destination_script_any_in(address, fam);
        assert_eq!(normalize_address_any_in(address, fam), c["display"].as_str().unwrap(), "{name}");
        if !c["valid"].as_bool().unwrap() {
            rejected += 1;
            assert!(got.is_err(), "{name}: accepted {address:?}");
            assert!(KeyHash256Address::parse_in(address, fam).is_err(), "{name}");
            assert!(destination_script_in(address, fam).is_err(), "{name}");
            assert!(Address::parse_in(address, fam).is_err() && PolicyAddress::parse_in(address, fam).is_err(), "{name}");
            continue;
        }
        let net = network(c["network"].as_str().unwrap());
        let script = hex::decode(c["script_hex"].as_str().unwrap()).unwrap();
        assert_eq!(got, Ok((net, script.clone())), "{name}");
        let display = c["display"].as_str().unwrap();
        assert_eq!(destination_script_any_in(display, fam), Ok((net, script.clone())), "{name}");
        assert_eq!(script_address_in(&script, net, fam).as_deref(), script_string(&script, net, fam).as_deref(), "{name}");
        match c["kind"].as_str().unwrap() {
            "single-key-256" => {
                accepted256 += 1;
                assert_eq!(fam, AddressFamily::ObenBlock, "{name}");
                let a = KeyHash256Address::parse_in(address, fam).unwrap();
                assert_eq!((a.network(), a.script_pubkey()), (net, script.clone()), "{name}");
                assert_eq!(a.to_string(), display, "{name}");
                assert_eq!(script.len(), key_hash256::KEY_HASH256_SPK_LEN);
                assert_eq!(script[0], key_hash256::KEY_HASH256_TAG);
                assert!(key_hash256::is_script(&script));
                assert_eq!(KeyHash256Address::from_script(&script, net), Some(a), "{name}");
                assert_eq!(script_address_in(&script, net, fam).as_deref(), Some(display), "{name}");
                // The parsers that predate the form do not read the string,
                // and leave it as it is.
                assert!(destination_script_in(address, fam).is_err(), "{name}");
                assert!(destination_script(address).is_err(), "{name}");
                assert!(Address::parse_in(address, fam).is_err() && PolicyAddress::parse_in(address, fam).is_err(), "{name}");
                assert_eq!(normalize_legacy_address_in(address, fam), address, "{name}");
            }
            kind @ ("single-key" | "policy") => {
                other_forms += 1;
                // Another form built from the same bytes: read exactly as
                // before, and never as the 256-bit form.
                assert_eq!(destination_script_in(address, fam), Ok((net, script.clone())), "{name}");
                assert_eq!(normalize_legacy_address_in(address, fam), display, "{name}");
                assert!(KeyHash256Address::parse_in(address, fam).is_err(), "{name}");
                assert!(!key_hash256::is_script(&script), "{name}");
                assert_eq!(script.len(), if kind == "policy" { 33 } else { 20 }, "{name}");
            }
            other => panic!("{name}: unknown kind {other}"),
        }
    }
    assert_eq!((accepted256, other_forms), (20, 8));
    assert_eq!(accepted256 + other_forms + rejected, cases.len());
}

/// The string of a script by construction, without `script_address_in`.
fn script_string(script: &[u8], net: Network, fam: AddressFamily) -> Option<String> {
    match script.len() {
        20 => Some(Address::from_hash(script.try_into().unwrap(), net).to_string_in(fam)),
        33 if script[0] == 0x02 => PolicyAddress::from_script(script, net).map(|p| p.to_string_in(fam)),
        33 if script[0] == 0x04 && fam == AddressFamily::ObenBlock => {
            Some(KeyHash256Address::from_hash(script[1..].try_into().unwrap(), net).to_string())
        }
        _ => None,
    }
}

#[test]
fn every_key_vector_hashes_to_the_reference_script() {
    let doc = doc();
    let keys = doc["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 8);
    let mut valid = 0;
    for k in keys {
        let name = k["name"].as_str().unwrap();
        let pk = hex::decode(k["public_key_hex"].as_str().unwrap()).unwrap();
        if !k["valid"].as_bool().unwrap() {
            assert_eq!(key_hash256::hash_public_key(&pk), Err(key_hash256::KeyHash256Error::NotAPublicKey), "{name}");
            assert!(key_hash256::script_for_public_key(&pk).is_err(), "{name}");
            assert!(KeyHash256Address::from_public_key(&pk, Network::Mainnet).is_err(), "{name}");
            continue;
        }
        valid += 1;
        let hash = hex::decode(k["hash_hex"].as_str().unwrap()).unwrap();
        let script = hex::decode(k["script_hex"].as_str().unwrap()).unwrap();
        assert_eq!(key_hash256::hash_public_key(&pk).unwrap().to_vec(), hash, "{name}");
        assert_eq!(key_hash256::script_for_public_key(&pk).unwrap(), script, "{name}");
        for (field, net) in [("mainnet", Network::Mainnet), ("testnet", Network::Testnet)] {
            let a = KeyHash256Address::from_public_key(&pk, net).unwrap();
            assert_eq!(a.to_string(), k[field].as_str().unwrap(), "{name}");
            assert_eq!(a.script_pubkey(), script, "{name}");
        }
        // The consensus ownership rule: the enveloped encoding matches the
        // script, the raw one does not, and the legacy 20-byte hash of the
        // bytes as given is what the vector records.
        let enveloped = key_hash256::enveloped_public_key(&pk).unwrap();
        assert!(key_hash256::witness_key_matches(&enveloped, &script), "{name}");
        assert_eq!(key_hash256::witness_key_matches(&pk, &script), pk == *enveloped, "{name}");
        assert_eq!(
            hex::encode(Address::from_pubkey(&pk, Network::Mainnet).hash()),
            k["legacy_hash_hex"].as_str().unwrap(),
            "{name}"
        );
    }
    assert_eq!(valid, 4);
}

#[test]
fn golden_strings_of_the_zero_hash() {
    assert_eq!(
        KeyHash256Address::from_hash([0; 32], Network::Mainnet).to_string(),
        "obb1rqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2apdq3"
    );
    let regtest = KeyHash256Address::from_hash([0; 32], Network::Testnet).to_string();
    assert!(regtest.starts_with("tobb1rq") && regtest.len() == 65, "{regtest}");
}
