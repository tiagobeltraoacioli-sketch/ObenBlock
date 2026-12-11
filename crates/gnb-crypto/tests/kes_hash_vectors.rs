//! `core::hashsig` and `core::kes_hash` against the independent Python
//! reference (`reference/obb_kes_hash.py` -> `reference/kes_hash_vectors.json`),
//! which is written from the text of FIPS 205 and checks itself against the
//! NIST ACVP vectors (`reference/obb_kes_hash_test.py`).
//!
//! Every byte of the witness key version 2 (scheme 1) except the lattice
//! key pairs and signatures is pinned here: WOTS+ and XMSS, the seed chain,
//! the per-epoch one-time keys, both trees, the key byte with its scheme,
//! the key commitment, the witness id, the duty -> leaf mapping, what each
//! lattice component signs and the signature layout. The reference has no
//! lattice code; its vectors put fixture bytes (in the suite 0x0001
//! envelope) where a hybrid public key or signature goes.

use gnb_crypto::core::hashsig::{self, Adrs, Node};
use gnb_crypto::core::kes::{KesPublic, KesSignature};
use gnb_crypto::core::kes_hash::{self, Duty};
use gnb_crypto::core::powit::poci::PociParams;
use gnb_crypto::core::ChainId;
use serde_json::Value;
use sha3::digest::{ExtendableOutput, Update};
use sha3::{Digest, Sha3_256, Shake256};

const VECTORS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/kes_hash_vectors.json"));

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn node(v: &Value) -> Node {
    hx(v).try_into().unwrap()
}

fn nodes(v: &Value) -> Vec<Node> {
    v.as_array().unwrap().iter().map(node).collect()
}

fn adrs(c: &Value) -> Adrs {
    Adrs::new(c["layer"].as_u64().unwrap() as u32, u128::from_str_radix(c["tree"].as_str().unwrap(), 16).unwrap())
}

/// The reference's fixture bytes: SHAKE256(label), where the label in the
/// vectors file already starts with "obb-kes-hash fixture/".
fn fixture(label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = Shake256::default();
    s.update(label.as_bytes());
    s.finalize_xof_into(&mut out);
    out
}

#[test]
fn parameters_are_the_reference_s() {
    let p = &vectors()["parameters"];
    assert_eq!(p["n"], hashsig::N);
    assert_eq!(p["lg_w"], hashsig::LG_W);
    assert_eq!((p["len1"].as_u64(), p["len2"].as_u64(), p["len"].as_u64()),
               (Some(hashsig::LEN1 as u64), Some(hashsig::LEN2 as u64), Some(hashsig::LEN as u64)));
    assert_eq!(p["slot_bits"], kes_hash::SLOT_BITS);
    assert_eq!((p["slot_exit"].as_u64(), p["slot_rejoin"].as_u64()),
               (Some(kes_hash::SLOT_EXIT as u64), Some(kes_hash::SLOT_REJOIN as u64)));
    assert_eq!(p["max_vote_slots"], kes_hash::MAX_VOTE_SLOTS);
    assert_eq!(p["version_bit"], kes_hash::VERSION_BIT);
    assert_eq!(p["scheme_shift"], kes_hash::SCHEME_SHIFT);
    assert_eq!(p["scheme_triple"], kes_hash::SCHEME_TRIPLE);
    assert_eq!(p["component_mldsa65"], kes_hash::COMPONENT_MLDSA65);
    assert_eq!(p["component_falcon1024"], kes_hash::COMPONENT_FALCON1024);
    assert_eq!(p["component_message_prefix"].as_str().unwrap().as_bytes(), kes_hash::DS_SIG);
    assert_eq!(p["leaf_pk_len"], kes_hash::LEAF_PK_LEN);
}

#[test]
fn wots_vectors() {
    let v = vectors();
    let cases = v["primitive"]["wots"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let (sk_seed, pk_seed, m) = (node(&c["sk_seed"]), node(&c["pk_seed"]), node(&c["message"]));
        let mut a = adrs(c);
        a.set_type_and_clear(hashsig::WOTS_HASH);
        a.set_key_pair_address(c["key_pair"].as_u64().unwrap() as u32);
        let digits: Vec<u64> = c["digits"].as_array().unwrap().iter().map(|d| d.as_u64().unwrap()).collect();
        assert_eq!(hashsig::wots_digits(&m).iter().map(|d| u64::from(*d)).collect::<Vec<_>>(), digits);
        let pk = hashsig::wots_pk_gen(&sk_seed, &pk_seed, &a);
        assert_eq!(pk, node(&c["pk"]));
        let sig = hashsig::wots_sign(&m, &sk_seed, &pk_seed, &a);
        assert_eq!(&sig[..], &hx(&c["sig"])[..]);
        assert_eq!(hashsig::wots_pk_from_sig(&sig, &m, &pk_seed, &a), pk);
    }
}

#[test]
fn xmss_vectors() {
    let v = vectors();
    let cases = v["primitive"]["xmss"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let (sk_seed, pk_seed, m) = (node(&c["sk_seed"]), node(&c["pk_seed"]), node(&c["message"]));
        let (a, hp, idx) = (adrs(c), c["height"].as_u64().unwrap() as u32, c["index"].as_u64().unwrap() as u32);
        let root = hashsig::xmss_node(&sk_seed, 0, hp, &pk_seed, &a);
        assert_eq!(root, node(&c["root"]));
        let sig = hashsig::xmss_sign(&m, &sk_seed, idx, &pk_seed, &a, hp);
        assert_eq!(sig, hx(&c["sig"]));
        assert_eq!(hashsig::xmss_pk_from_sig(idx, &sig, &m, &pk_seed, &a, hp), Some(root));
        assert_eq!(hashsig::xmss_pk_from_sig(idx ^ 1, &sig, &m, &pk_seed, &a, hp),
                   Some(node(&c["root_from_sig_at_index_xor_1"])));
    }
}

#[test]
fn key_vectors() {
    let v = vectors();
    let keys = v["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    let mut signatures = 0;
    for k in keys {
        let chain_id = k["chain_id"].as_u64().unwrap() as u32;
        let scheme = k["scheme"].as_u64().unwrap() as u8;
        assert_eq!(scheme, kes_hash::SCHEME_TRIPLE);
        let d = k["d"].as_u64().unwrap() as u8;
        let epochs = 1usize << d;
        let seed0 = node(&k["seed0"]);

        // The forward-secure chain and what each seed gives.
        let seeds = nodes(&k["seeds"]);
        assert_eq!((seeds.len(), seeds[0]), (epochs, seed0));
        for e in 1..epochs {
            assert_eq!(*kes_hash::step(&seeds[e - 1]), seeds[e], "seed {e}");
        }
        let leaf_seeds = nodes(&k["leaf_keygen_seeds"]);
        let sk_seeds = nodes(&k["xmss_sk_seeds"]);
        for e in 0..epochs {
            assert_eq!(*kes_hash::leaf_keygen_seed(&seeds[e]), leaf_seeds[e]);
            assert_eq!(*kes_hash::xmss_sk_seed(&seeds[e]), sk_seeds[e]);
        }
        let pk_seed = kes_hash::pk_seed_of(chain_id, scheme, d, &seed0);
        assert_eq!(pk_seed, node(&k["pk_seed"]));
        // The scheme is part of PK.seed.
        assert_ne!(kes_hash::pk_seed_of(chain_id, kes_hash::SCHEME_RESERVED_LEAN, d, &seed0), pk_seed);

        // The one-time tree.
        let subtree_roots = nodes(&k["subtree_roots"]);
        for e in 0..epochs {
            assert_eq!(kes_hash::epoch_subtree_root(&sk_seeds[e], e as u32, &pk_seed), subtree_roots[e], "epoch {e}");
        }
        let xmss_root = kes_hash::xmss_root_of(&pk_seed, &subtree_roots);
        assert_eq!(xmss_root, node(&k["xmss_root"]));

        // The leaf tree, over the reference's fixture public keys: the
        // suite 0x0001 envelope followed by fixture bytes.
        let label = k["leaf_pk_fixture_label"].as_str().unwrap();
        let leaf_pks: Vec<Vec<u8>> = (0..epochs)
            .map(|e| [&[0xB1u8, 0x0C, 0x01, 0x00][..],
                      &fixture(&label.replace("<epoch>", &e.to_string()), kes_hash::LEAF_PK_LEN - 4)].concat())
            .collect();
        let leaf_hashes = nodes(&k["leaf_hashes"]);
        for e in 0..epochs {
            assert_eq!(leaf_pks[e].len(), kes_hash::LEAF_PK_LEN);
            assert_eq!(hex::encode(Sha3_256::digest(&leaf_pks[e])), k["leaf_pks_sha3"][e].as_str().unwrap());
            assert_eq!(kes_hash::leaf_hash(&leaf_pks[e]), leaf_hashes[e]);
        }
        let leaf_root = kes_hash::leaf_root_of(&leaf_hashes);
        assert_eq!(leaf_root, node(&k["leaf_root"]));

        // The key and its id.
        let root = kes_hash::key_root(chain_id, scheme, d, &leaf_root, &pk_seed, &xmss_root);
        assert_eq!(root, node(&k["root"]));
        let public = KesPublic { depth: k["depth_byte"].as_u64().unwrap() as u8, root };
        assert_eq!(public.depth, kes_hash::key_byte(scheme, d));
        assert_eq!(public.depth, kes_hash::VERSION_BIT | (scheme << kes_hash::SCHEME_SHIFT) | d);
        assert_eq!(kes_hash::key_version(&public), Some(kes_hash::KeyVersion::V2 { scheme, depth: d }));
        assert_eq!(&public.witness_id()[..], &hx(&k["witness_id"])[..]);

        // Signatures: the hash half, the paths, the layout, and the
        // verification of everything but the lattice signatures.
        for s in k["signatures"].as_array().unwrap() {
            let (epoch, slot) = (s["epoch"].as_u64().unwrap(), s["slot"].as_u64().unwrap() as u8);
            let m = node(&s["message"]);
            assert_eq!(s["leaf"].as_u64().unwrap(), Duty { epoch, slot, height: 0 }.leaf());
            assert_eq!(&kes_hash::component_message(scheme, kes_hash::COMPONENT_MLDSA65, &m)[..],
                       &hx(&s["mldsa65_message"])[..]);
            assert_eq!(&kes_hash::component_message(scheme, kes_hash::COMPONENT_FALCON1024, &m)[..],
                       &hx(&s["falcon1024_message"])[..]);
            let sig_xmss = kes_hash::xmss_sign_epoch(&m, &sk_seeds[epoch as usize], epoch, slot, &pk_seed, &subtree_roots);
            assert_eq!(sig_xmss, hx(&s["sig_xmss"]), "epoch {epoch} slot {slot}");
            let path = kes_hash::leaf_path_of(&leaf_hashes, epoch);
            assert_eq!(path, nodes(&s["leaf_path"]));
            let placeholder = hx(&s["placeholder_lattice_sig"]);
            let blob = kes_hash::encode_sig(&placeholder, &pk_seed, &sig_xmss);
            assert_eq!(blob.len() as u64, s["blob_len"].as_u64().unwrap());
            assert_eq!(hex::encode(Sha3_256::digest(&blob)), s["blob_sha3"].as_str().unwrap());
            assert_eq!(blob.len(), kes_hash::sig_len(d, placeholder.len()));
            let sig = KesSignature { index: epoch as u32, leaf_pk: leaf_pks[epoch as usize].clone(), sig: blob, path };
            assert_eq!(kes_hash::verify_hash_half(chain_id, &public, epoch, slot, &m, &sig), Some(&placeholder[..]));
            assert_eq!(kes_hash::verify_hash_half(chain_id, &public, epoch, slot ^ 1, &m, &sig), None);
            assert_eq!(kes_hash::verify_hash_half(chain_id ^ 3, &public, epoch, slot, &m, &sig), None);
            // The placeholder is not a lattice signature: neither
            // component verifies and the whole verification rejects.
            assert_eq!(kes_hash::verify_lattice_components(scheme, &sig.leaf_pk, &m, &placeholder), (false, false));
            assert!(!kes_hash::verify(chain_id, &public, epoch, slot, &m, &sig));
            signatures += 1;
        }
    }
    assert_eq!(signatures, 10);
}

#[test]
fn duty_vectors() {
    let v = vectors();
    let cases = v["duties"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    for c in cases {
        let chain = ChainId::from_u32(c["chain_id"].as_u64().unwrap() as u32).unwrap();
        let pp = PociParams::for_chain(chain).unwrap();
        let t = c["target_height"].as_u64().unwrap();
        if c["leaf"].is_null() {
            assert!(!pp.is_slot(t), "the reference has no vote for height {t}");
            assert_eq!(Duty::vote(&pp, t), None);
            continue;
        }
        assert!(pp.is_slot(t));
        let duty = Duty::vote(&pp, t).expect("a checkpoint slot");
        assert_eq!((Some(duty.epoch), Some(u64::from(duty.slot)), Some(duty.leaf()), duty.height),
                   (c["epoch"].as_u64(), c["slot"].as_u64(), c["leaf"].as_u64(), t));
    }
}
