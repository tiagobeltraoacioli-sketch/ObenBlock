//! The official NIST ACVP vectors of SLH-DSA-SHAKE-256s and -256f (FIPS 205)
//! against `core::hashsig`, the WOTS+ and XMSS code of the witness key
//! version 2. See vectors/ACVP-SLHDSA-SHAKE256-PROVENANCE.md for the exact
//! source and scope.
//!
//! Both parameter sets use `hashsig`'s parameters (n = 32, lg_w = 4), with
//! XMSS trees of height 8 (-256s) and 4 (-256f) on every hypertree layer:
//!
//! * keyGen (20 cases): `xmss_node` (with `wots_pk_gen` under it) reproduces
//!   every official `PK.root` (Algorithm 18 line 3).
//! * sigVer (14 cases, 2 valid): `xmss_pk_from_sig` (with `wots_pk_from_sig`)
//!   as every XMSS step of SLH-DSA verification gives every official verdict.
//! * sigGen (5 cases): `xmss_sign` (with `wots_sign`) reproduces, from the
//!   official secret key, every one of the 67 XMSS signatures inside the
//!   official signatures, byte for byte.
//!
//! The parts of SLH-DSA that are not XMSS (H_msg, FORS, the hypertree walk)
//! are test scaffolding in `hashsig_common`. `reference/obb_kes_hash_test.py`
//! runs the same cases through the Python reference.

mod hashsig_common;

use gnb_crypto::core::hashsig::{self, Adrs, Node, N};
use hashsig_common::{params, slh_verify_internal, split};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("vectors/acvp-slhdsa-shake256.json");
const FIXTURE_SHA256: &str = "3c4b48250ec69ba31f43dc1a16c64a40c02991bda07c4a3cc3d6ed44b7019b5b";

fn cases(mode: &str) -> Vec<Value> {
    assert_eq!(hex::encode(Sha256::digest(FIXTURE)), FIXTURE_SHA256, "the vendored ACVP fixture was edited");
    let v: Value = serde_json::from_slice(FIXTURE).unwrap();
    assert_eq!(v["source"], "usnistgov/ACVP-Server@975de31eb83d87039ec88934fdc47d8c312b892d");
    v[mode].as_array().unwrap().clone()
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

fn node(b: &[u8]) -> Node {
    b.try_into().unwrap()
}

#[test]
fn keygen_xmss_node_reproduces_every_official_root() {
    let cases = cases("keyGen");
    assert_eq!(cases.len(), 20);
    let mut per_set = std::collections::BTreeMap::new();
    for c in &cases {
        let p = params(c["parameterSet"].as_str().unwrap());
        let (sk_seed, pk_seed, pk) = (bytes(c, "skSeed"), bytes(c, "pkSeed"), bytes(c, "pk"));
        assert_eq!(&pk[..N], &pk_seed[..]);
        // Algorithm 18: ADRS.setLayerAddress(d - 1); PK.root <- xmss_node(SK.seed, 0, h', PK.seed, ADRS).
        let root = hashsig::xmss_node(&node(&sk_seed), 0, p.hp, &node(&pk_seed), &Adrs::new(p.d - 1, 0));
        assert_eq!(&root[..], &pk[N..], "tcId {}", c["tcId"]);
        *per_set.entry(p.name).or_insert(0) += 1;
    }
    assert_eq!(per_set.into_iter().collect::<Vec<_>>(), vec![("SLH-DSA-SHAKE-256f", 10), ("SLH-DSA-SHAKE-256s", 10)]);
}

#[test]
fn sigver_xmss_pk_from_sig_gives_every_official_verdict() {
    let cases = cases("sigVer");
    assert_eq!(cases.len(), 14);
    let (mut valid, mut modified_ht) = (0, 0);
    for c in &cases {
        let p = params(c["parameterSet"].as_str().unwrap());
        let got = slh_verify_internal(&p, &bytes(c, "message"), &bytes(c, "signature"), &bytes(c, "pk"));
        assert_eq!(got, c["testPassed"].as_bool().unwrap(), "tcId {}: {}", c["tcId"], c["reason"]);
        valid += usize::from(got);
        modified_ht += usize::from(c["reason"].as_str().unwrap().contains("SIGHT"));
    }
    // Two valid signatures; two whose hypertree (XMSS) part NIST modified.
    assert_eq!((valid, modified_ht), (2, 2));
}

#[test]
fn siggen_xmss_sign_reproduces_every_xmss_signature_of_the_official_signatures() {
    let cases = cases("sigGen");
    assert_eq!(cases.len(), 5);
    let mut layers = 0;
    for c in &cases {
        let p = params(c["parameterSet"].as_str().unwrap());
        let (sk, pk, m, sig) = (bytes(c, "sk"), bytes(c, "pk"), bytes(c, "message"), bytes(c, "signature"));
        // SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
        assert_eq!(&sk[2 * N..], &pk[..]);
        let (sk_seed, pk_seed) = (node(&sk[..N]), node(&pk[..N]));
        let (mut msg, hypertree) = split(&p, &m, &sig, &pk).expect("official length");
        for l in &hypertree {
            let ours = hashsig::xmss_sign(&msg, &sk_seed, l.leaf, &pk_seed, &l.adrs(), p.hp);
            assert_eq!(&ours[..], l.sig, "tcId {} layer {}", c["tcId"], l.layer);
            let root = hashsig::xmss_node(&sk_seed, 0, p.hp, &pk_seed, &l.adrs());
            assert_eq!(hashsig::xmss_pk_from_sig(l.leaf, l.sig, &msg, &pk_seed, &l.adrs(), p.hp), Some(root));
            msg = root;
            layers += 1;
        }
        assert_eq!(&msg[..], &pk[N..], "the top tree's root is PK.root");
        assert!(slh_verify_internal(&p, &m, &sig, &pk));
    }
    assert_eq!(layers, 3 * 17 + 2 * 8);
}
