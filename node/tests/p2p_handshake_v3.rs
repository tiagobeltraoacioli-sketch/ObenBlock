//! Handshake version 3 (`/gnb/pq/3.0.0`: X25519 + ML-KEM-1024 + HQC-256):
//! sessions, interoperability with an independent implementation, every
//! refusal on both sides, tampering, and the bound on pre-authentication
//! work.
//!
//! The independent peer and the crafted messages come from
//! `p2p_handshake_common::reference`, written from
//! `docs/DESIGN-p2p-handshake-v-next.md`. Version negotiation and downgrade
//! are in `p2p_handshake_negotiation.rs`; the transcript and key-schedule
//! vectors of the Python reference are unit tests of
//! `transport::handshake_v3`.

mod p2p_handshake_common;

use futures::executor::block_on;
use futures::future::{join, join3};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use gnb::transport::handshake_v3::{
    self as v3, InitV3, RespV3, FINISH_V3_MAX_SIZE, HQC256_CT_SIZE, HQC256_PK_SIZE, INIT_V3_MAX_SIZE, MLKEM1024_CT_SIZE,
    MLKEM1024_PK_SIZE, RESP_V3_MAX_SIZE,
};
use gnb::transport::identity::PqIdentity;
use gnb::transport::stream::KyberStream;
use gnb::transport::upgrade::{Finish, HandshakeVersions, PqUpgradeError};
use gnb::transport::{RxStream, TxStream};
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::identity;
use p2p_handshake_common::*;

const BOTH: HandshakeVersions = HandshakeVersions::V2_AND_V3;

/// Production dialer and production listener over `a` / `b`, version 3.
fn run(i: &Node, r: &Node, a: PipeEnd, b: PipeEnd) -> (Session<PipeEnd>, Session<PipeEnd>) {
    block_on(join(i.cfg.clone().upgrade_outbound(a, V3_ID), r.cfg.clone().upgrade_inbound(b, V3_ID)))
}

fn err<T>(r: Result<T, PqUpgradeError>) -> PqUpgradeError {
    match r {
        Ok(_) => panic!("the handshake must be refused"),
        Err(e) => e,
    }
}

// ── Sessions ─────────────────────────────────────────────────────────────────

#[test]
fn version_3_handshake_succeeds_and_carries_data_both_ways() {
    let (i, r) = (node(BOTH), node(BOTH));
    let (a, b) = duplex();
    let (ri, rr) = run(&i, &r, a, b);
    let (seen_by_i, mut si) = ri.expect("initiator");
    let (seen_by_r, mut sr) = rr.expect("responder");
    assert_eq!((seen_by_i, seen_by_r), (r.peer_id, i.peer_id));
    block_on(exchange(&mut si, &mut sr));
    block_on(exchange(&mut sr, &mut si));
    // Both sides pinned each other's PQ key, as in version 2.
    assert_eq!(i.pins.pinned(&r.peer_id), Some(r.pq.fingerprint()));
    assert_eq!(r.pins.pinned(&i.peer_id), Some(i.pq.fingerprint()));
}

/// A node that requires version 3 runs the same handshake (its list of
/// offered versions is `[3]`), with a node that offers both and with
/// another that requires it.
#[test]
fn version_3_handshake_between_every_pair_of_settings_that_offer_it() {
    use HandshakeVersions as V;
    for (vi, vr) in [(V::V3_ONLY, V::V3_ONLY), (V::V3_ONLY, V::V2_AND_V3), (V::V2_AND_V3, V::V3_ONLY)] {
        let (i, r) = (node(vi), node(vr));
        let (a, b) = duplex();
        let (ri, rr) = run(&i, &r, a, b);
        let ((_, mut si), (_, mut sr)) = (ri.expect("initiator"), rr.expect("responder"));
        block_on(exchange(&mut si, &mut sr));
    }
}

/// The production dialer completes a session with the independent listener
/// and data flows both ways: the two implementations agree on every byte of
/// the transcript (each verified the other's signatures over it) and on
/// both session keys.
#[test]
fn production_initiator_agrees_with_the_independent_responder() {
    let (i, r) = (node(BOTH), node(BOTH));
    let (a, b) = duplex();
    let (ri, rr) = block_on(join(i.cfg.clone().upgrade_outbound(a, V3_ID), reference::respond(&r, V3_ID, &[3, 2], b)));
    let (seen_by_i, mut si) = ri.expect("production initiator");
    let (seen_by_r, mut sr) = rr.expect("independent responder");
    assert_eq!((seen_by_i, seen_by_r), (r.peer_id, i.peer_id));
    block_on(exchange(&mut si, &mut sr));
    block_on(exchange(&mut sr, &mut si));
}

#[test]
fn independent_initiator_agrees_with_the_production_responder() {
    let (i, r) = (node(BOTH), node(BOTH));
    let (a, b) = duplex();
    let (ri, rr) = block_on(join(reference::initiate(&i, V3_ID, &[3, 2], a), r.cfg.clone().upgrade_inbound(b, V3_ID)));
    let (seen_by_i, mut si) = ri.expect("independent initiator");
    let (seen_by_r, mut sr) = rr.expect("production responder");
    assert_eq!((seen_by_i, seen_by_r), (r.peer_id, i.peer_id));
    block_on(exchange(&mut si, &mut sr));
    block_on(exchange(&mut sr, &mut si));
}

/// Bytes on the wire: the Init of a node offering `[3, 2]` is exactly
/// 12,676 bytes plus the 4-byte length; Resp and Finish vary only with the
/// length of the two Falcon-1024 signatures and stay within their limits.
#[test]
fn message_sizes_on_the_wire_are_the_documented_ones() {
    let (i, r) = (node(BOTH), node(BOTH));
    let (a, b) = duplex();
    let (from_i, from_r) = (a.tap.clone(), b.tap.clone());
    let (ri, rr) = run(&i, &r, a, b);
    ri.expect("initiator");
    rr.expect("responder");
    let (from_i, from_r) = (from_i.lock().unwrap().clone(), from_r.lock().unwrap().clone());

    let init_len = u32::from_be_bytes(from_i[..4].try_into().unwrap()) as usize;
    assert_eq!(init_len, 12_676, "Init body");
    assert_eq!(init_len, INIT_V3_MAX_SIZE as usize - 6, "two of at most eight offered versions");
    let finish = &from_i[4 + init_len..];
    let finish_len = u32::from_be_bytes(finish[..4].try_into().unwrap()) as usize;
    assert_eq!(finish.len(), 4 + finish_len, "the initiator sends exactly Init and Finish");
    let resp_len = u32::from_be_bytes(from_r[..4].try_into().unwrap()) as usize;
    assert_eq!(from_r.len(), 4 + resp_len, "the responder sends exactly Resp");

    // Fixed parts: everything but the Falcon-1024 signature (at most 1,462
    // bytes, compressed) inside the hybrid signature.
    let resp: RespV3 = decode(&from_r[4..]);
    let fin: Finish = decode(&finish[4..]);
    assert_eq!(resp_len, 24_701 - 6 - (4_775 - resp.pq_sig.len()));
    assert_eq!(finish_len, 4_843 - (4_775 - fin.pq_sig.len()));
    assert!(resp_len <= RESP_V3_MAX_SIZE as usize && finish_len <= FINISH_V3_MAX_SIZE as usize);
    for sig in [&resp.pq_sig, &fin.pq_sig] {
        assert!((4 + 3_309 + 1_000..=4_775).contains(&sig.len()), "hybrid signature of {} bytes", sig.len());
    }
    assert_eq!((resp.mlkem_ct.len(), resp.hqc_ct.len()), (MLKEM1024_CT_SIZE, HQC256_CT_SIZE));
    assert_eq!((resp.mlkem_ct.len(), resp.hqc_ct.len()), (1_568, 14_421));
    let init: InitV3 = decode(&from_i[4..4 + init_len]);
    assert_eq!((init.mlkem_pk.len(), init.hqc_pk.len()), (1_568, 7_245));
    assert_eq!((init.version, init.offered.as_slice(), resp.version, resp.offered.as_slice()), (3, &[3u8, 2][..], 3, &[3u8, 2][..]));
    // Every real message passes the stateless checks (what the fuzz target calls).
    v3::parse_init(&from_i[4..4 + init_len]).expect("a real Init parses");
    v3::parse_resp(&from_r[4..]).expect("a real Resp parses");
    v3::parse_finish(&finish[4..]).expect("a real Finish parses");
}

#[test]
fn independent_sessions_use_independent_keys() {
    // Same plaintext, two sessions between the same nodes: different bytes
    // on the wire (fresh X25519, ML-KEM and HQC keys per session).
    let (i, r) = (node(BOTH), node(BOTH));
    let mut wires = Vec::new();
    for _ in 0..2 {
        let (a, b) = duplex();
        let tap = a.tap.clone();
        let (ri, rr) = run(&i, &r, a, b);
        let ((_, mut si), _sr) = (ri.unwrap(), rr.unwrap());
        let before = tap.lock().unwrap().len();
        block_on(async {
            si.write_all(b"same plaintext").await.unwrap();
            si.flush().await.unwrap();
        });
        wires.push(tap.lock().unwrap()[before..].to_vec());
    }
    assert!(!wires[0].is_empty());
    assert_ne!(wires[0], wires[1]);
}

// ── Responder refusals ───────────────────────────────────────────────────────

/// Run only the production responder against pre-written initiator bytes.
fn respond_to(r: &Node, bytes: Vec<u8>) -> PqUpgradeError {
    let (mut attacker, victim) = duplex();
    block_on(attacker.write_all(&bytes)).unwrap();
    drop(attacker); // the responder sees EOF after the crafted bytes
    err(block_on(r.cfg.clone().upgrade_inbound(victim, V3_ID)))
}

/// A correct Init from a fresh identity, changed by `change`, sent to a
/// fresh responder: the responder's refusal.
fn refused_init(change: impl FnOnce(&mut InitV3)) -> PqUpgradeError {
    let (attacker, r) = (node(BOTH), node(BOTH));
    let (mut init, _) = reference::init(&attacker, &[3, 2]);
    change(&mut init);
    respond_to(&r, frame(&init))
}

#[test]
fn unchanged_crafted_init_is_answered() {
    // The baseline of every refusal test below: without a change the
    // responder accepts the Init and answers (it then fails only because no
    // Finish follows).
    let e = refused_init(|_| {});
    assert!(matches!(e, PqUpgradeError::Io(_)), "expected EOF while waiting for Finish, got {e}");
}

#[test]
fn responder_refuses_every_other_version_byte() {
    for v in [0u8, 1, 2, 4, 255] {
        let e = refused_init(|m| m.version = v);
        assert!(matches!(e, PqUpgradeError::UnsupportedVersion(got) if got == v), "version {v}: {e}");
    }
}

#[test]
fn responder_refuses_malformed_lists_of_offered_versions() {
    let lists: [&[u8]; 7] = [&[], &[2, 3], &[3, 3], &[3, 2, 2], &[2], &[4], &[4, 2]];
    for list in lists {
        let e = refused_init(|m| m.offered = list.to_vec());
        assert!(matches!(e, PqUpgradeError::BadVersionList), "list {list:?}: {e}");
    }
    // A list of nine versions (one more than the most a list may hold) does
    // not fit in any Init: the frame is one byte over the exact limit and is
    // refused by its announced length, before its body is read. (The
    // initiator's side of this rule, where the larger Resp limit leaves
    // room, is `initiator_refuses_other_versions_and_malformed_lists`; the
    // rule itself is `offered_lists_have_one_encoding`.)
    let e = refused_init(|m| m.offered = vec![10, 9, 8, 7, 6, 5, 4, 3, 2]);
    assert!(matches!(e, PqUpgradeError::MessageTooLarge { got: 12_683, max: 12_682 }), "nine versions: {e}");
    assert!(!v3::offered_list_is_canonical(&[10, 9, 8, 7, 6, 5, 4, 3, 2]));
    // Well-formed lists that hold version 3 are accepted, whatever else
    // they hold (a later node offering versions this one does not know).
    for list in [&[3u8][..], &[3, 2], &[4, 3], &[9, 8, 7, 6, 5, 4, 3, 2], &[255, 3, 0]] {
        let e = refused_init(|m| m.offered = list.to_vec());
        assert!(matches!(e, PqUpgradeError::Io(_)), "list {list:?} must be accepted: {e}");
    }
}

#[test]
fn responder_refuses_mlkem_keys_of_the_wrong_size_or_encoding() {
    assert!(matches!(refused_init(|m| { m.mlkem_pk.pop(); }), PqUpgradeError::BadKemPk));
    assert!(matches!(refused_init(|m| m.mlkem_pk.push(0)), PqUpgradeError::BadKemPk));
    assert!(matches!(refused_init(|m| m.mlkem_pk.clear()), PqUpgradeError::BadKemPk));
    // An ML-KEM-768 key (version 2's) is not a version 3 key.
    assert!(matches!(refused_init(|m| m.mlkem_pk.truncate(1184)), PqUpgradeError::BadKemPk));
    // FIPS 203 section 7.2, modulus check: a coefficient of 3,329 (= q) or
    // more is not a canonical encoding. First coefficient = byte 0 and the
    // low half of byte 1; last coefficient of the last polynomial = high
    // half of byte 1,534 and byte 1,535.
    assert!(matches!(
        refused_init(|m| {
            m.mlkem_pk[0] = 0x01;
            m.mlkem_pk[1] = (m.mlkem_pk[1] & 0xF0) | 0x0D; // 0xD01 = 3,329
        }),
        PqUpgradeError::BadKemPk
    ));
    assert!(matches!(
        refused_init(|m| {
            m.mlkem_pk[1534] |= 0xF0;
            m.mlkem_pk[1535] = 0xFF; // 0xFFF = 4,095
        }),
        PqUpgradeError::BadKemPk
    ));
    // The largest canonical coefficient, 3,328, is a valid encoding.
    let e = refused_init(|m| {
        m.mlkem_pk[0] = 0x00;
        m.mlkem_pk[1] = (m.mlkem_pk[1] & 0xF0) | 0x0D; // 0xD00 = 3,328
    });
    assert!(matches!(e, PqUpgradeError::Io(_)), "3,328 is canonical: {e}");
}

#[test]
fn responder_refuses_hqc_keys_of_the_wrong_size_or_encoding() {
    assert!(matches!(refused_init(|m| { m.hqc_pk.pop(); }), PqUpgradeError::BadHqcPk));
    assert!(matches!(refused_init(|m| m.hqc_pk.push(0)), PqUpgradeError::BadHqcPk));
    assert!(matches!(refused_init(|m| m.hqc_pk.clear()), PqUpgradeError::BadHqcPk));
    // The vector s has 57,637 bits: the top three bits of its last byte
    // (the last byte of the key) are not part of it and must be zero.
    for bit in [0x20u8, 0x40, 0x80] {
        let e = refused_init(|m| m.hqc_pk[HQC256_PK_SIZE - 1] |= bit);
        assert!(matches!(e, PqUpgradeError::BadHqcPk), "unused bit {bit:#x}: {e}");
    }
    // The two KEM keys are not interchangeable.
    let e = refused_init(|m| std::mem::swap(&mut m.mlkem_pk, &mut m.hqc_pk));
    assert!(matches!(e, PqUpgradeError::BadKemPk), "{e}");
}

#[test]
fn responder_refuses_low_order_x25519_points() {
    let points = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for p in points {
        let point: [u8; 32] = hex::decode(p).unwrap().try_into().unwrap();
        let e = refused_init(|m| m.x25519_pk = point);
        assert!(matches!(e, PqUpgradeError::WeakX25519), "{p}: {e}");
    }
}

#[test]
fn responder_refuses_identity_keys_that_are_not_one_canonical_ed25519_key() {
    let key = identity::Keypair::generate_ed25519().public();
    let canonical = key.encode_protobuf();
    assert_eq!(canonical.len(), 36);
    assert_eq!(&canonical[..4], &[0x08, 0x01, 0x12, 0x20]);
    let raw = &canonical[4..];

    // Other encodings of the SAME key. libp2p's decoder takes the first
    // three (fields in the other order, an unknown field after them, the
    // key type written in two bytes); version 3 takes none of them.
    let swapped = [&[0x12, 0x20][..], raw, &[0x08, 0x01]].concat();
    let extra_field = [&canonical[..], &[0x18, 0x00]].concat();
    let long_varint = [&[0x08, 0x81, 0x00, 0x12, 0x20][..], raw].concat();
    assert_eq!(
        identity::PublicKey::try_decode_protobuf(&swapped).ok(),
        Some(key.clone()),
        "premise: libp2p decodes a key whose fields are in the other order"
    );
    for (name, encoding) in [("fields swapped", &swapped), ("unknown field", &extra_field), ("long varint", &long_varint)] {
        let e = refused_init(|m| m.ed_pk = encoding.clone());
        assert!(matches!(e, PqUpgradeError::BadIdentityPk(_)), "{name}: {e}");
    }
    // Not a key at all, an empty key, a key type this build does not have
    // (RSA = 0, secp256k1 = 2, ECDSA = 3), a key of the wrong length.
    let garbage = vec![0xFFu8; 36];
    let empty = Vec::new();
    let short = [&[0x08, 0x01, 0x12, 0x1F][..], &raw[..31]].concat();
    let mut others = vec![("garbage", garbage), ("empty", empty), ("31-byte key", short)];
    for ty in [0u8, 2, 3] {
        others.push(("another key type", [&[0x08, ty, 0x12, 0x20][..], raw].concat()));
    }
    for (name, encoding) in others {
        let e = refused_init(|m| m.ed_pk = encoding.clone());
        assert!(matches!(e, PqUpgradeError::BadIdentityPk(_)), "{name}: {e}");
    }
}

#[test]
fn responder_refuses_pq_keys_that_are_not_the_enveloped_hybrid_key() {
    // The Falcon half missing (ML-DSA-65 only).
    assert!(matches!(refused_init(|m| m.pq_pk.truncate(m.pq_pk.len() - 1793)), PqUpgradeError::BadPqPk));
    // The legacy form without the 4-byte suite envelope: version 2 lets it
    // through to signature verification (which refuses it); version 3
    // refuses it at once.
    assert!(matches!(refused_init(|m| { m.pq_pk.drain(..4); }), PqUpgradeError::BadPqPk));
    // Another suite in the envelope (0x0002 = ML-DSA-65 only, 0x0003 = the
    // conservative suite), a wrong magic, one byte more or less.
    assert!(matches!(refused_init(|m| m.pq_pk[2] = 0x02), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_init(|m| m.pq_pk[2] = 0x03), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_init(|m| m.pq_pk[0] ^= 0x01), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_init(|m| m.pq_pk.push(0)), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_init(|m| { m.pq_pk.pop(); }), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_init(|m| m.pq_pk.clear()), PqUpgradeError::BadPqPk));
}

#[test]
fn responder_refuses_oversized_frames_before_reading_them() {
    let r = node(BOTH);
    // Announced lengths only: nothing follows, so a responder that tried to
    // read the body would report EOF instead.
    for len in [INIT_V3_MAX_SIZE + 1, 32 * 1024, 32 * 1024 + 1, 64 * 1024 * 1024, u32::MAX] {
        let e = respond_to(&r, len.to_be_bytes().to_vec());
        assert!(
            matches!(e, PqUpgradeError::MessageTooLarge { got, max } if got == len && max == INIT_V3_MAX_SIZE),
            "announced {len}: {e}"
        );
    }
    // The limit itself is read (and then fails on the missing body).
    let e = respond_to(&r, INIT_V3_MAX_SIZE.to_be_bytes().to_vec());
    assert!(matches!(e, PqUpgradeError::Io(_)), "{e}");
    assert_eq!(INIT_V3_MAX_SIZE, 12_682);
}

#[test]
fn responder_refuses_other_encodings_of_a_valid_init() {
    let (attacker, r) = (node(BOTH), node(BOTH));
    let (init, _) = reference::init(&attacker, &[3, 2]);
    let body = bincode::serde::encode_to_vec(&init, bincode::config::standard()).unwrap();
    assert_eq!(&body[..4], &[3, 2, 3, 2], "version, list length, list");

    // The list length (2) written as 0xFB + u16: bincode decodes it to the
    // same message; version 3 requires the one canonical encoding.
    let mut long_len = vec![3u8, 0xFB, 0x02, 0x00];
    long_len.extend_from_slice(&body[2..]);
    assert!(v3::decode_canonical::<InitV3>(&body).is_ok());
    assert!(matches!(v3::decode_canonical::<InitV3>(&long_len), Err(PqUpgradeError::NonCanonical)));
    assert!(matches!(respond_to(&r, frame_body(&long_len)), PqUpgradeError::NonCanonical));

    // A trailing byte, a truncated body, an empty body.
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(matches!(respond_to(&r, frame_body(&trailing)), PqUpgradeError::Deserialize(_)));
    assert!(matches!(respond_to(&r, frame_body(&body[..body.len() - 1])), PqUpgradeError::Deserialize(_)));
    assert!(matches!(respond_to(&r, frame_body(&[])), PqUpgradeError::Deserialize(_)));

    // A version 2 Init sent on the version 3 protocol.
    let v2_init = gnb::transport::upgrade::Init {
        version: 2,
        mlkem_pk: vec![0u8; 1184],
        x25519_pk: init.x25519_pk,
        ed_pk: init.ed_pk.clone(),
        pq_pk: init.pq_pk.clone(),
        nonce: init.nonce,
    };
    assert!(matches!(respond_to(&r, frame(&v2_init)), PqUpgradeError::UnsupportedVersion(2)));
}

#[test]
fn a_node_cannot_connect_to_itself() {
    let n = node(BOTH);
    let (a, b) = duplex();
    let (ri, rr) = run(&n, &n, a, b);
    assert!(ri.is_err());
    assert!(matches!(err(rr), PqUpgradeError::SelfConnection));
    // ... and the dialer refuses a responder that presents its own identity.
    let e = refused_resp(&n, |responder, init, th_i| {
        let _ = responder;
        let (mut resp, _) = reference::resp_unsigned(&n, init, &[3, 2]);
        reference::sign_resp(&n, th_i, &mut resp);
        resp
    });
    assert!(matches!(e, PqUpgradeError::SelfConnection), "{e}");
}

/// Run the production responder `r` against an independent initiator whose
/// Finish is built by `finish(initiator, th_r)`: the responder's result.
fn responder_given_finish(r: &Node, protocol_id: &'static str, finish: impl FnOnce(&Node, &[u8; 64]) -> Vec<u8>) -> Session<PipeEnd> {
    let i = node(BOTH);
    let (mut a, b) = duplex();
    let script = async {
        let (init, _) = reference::init(&i, &[3, 2]);
        let th_i = reference::th_init(protocol_id, &init);
        a.write_all(&frame(&init)).await.unwrap();
        let resp: RespV3 = decode(&read_frame(&mut a).await.expect("the responder answers"));
        let th_r = reference::th_resp(&th_i, &resp);
        a.write_all(&finish(&i, &th_r)).await.unwrap();
        drop(a);
    };
    block_on(join(r.cfg.clone().upgrade_inbound(b, V3_ID), script)).0
}

#[test]
fn responder_refuses_every_wrong_finish() {
    let r = node(BOTH);
    // Baseline: the correct Finish is accepted.
    responder_given_finish(&r, V3_ID, |i, th_r| frame(&reference::finish(i, th_r))).expect("a correct Finish");

    let bad = |name: &str, build: &dyn Fn(&Node, &[u8; 64]) -> Vec<u8>| {
        let e = err(responder_given_finish(&r, V3_ID, |i, th_r| build(i, th_r)));
        assert!(matches!(e, PqUpgradeError::BadInitiatorSignature), "{name}: {e}");
    };
    bad("Ed25519 signature changed", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.ed_sig[10] ^= 0x01;
        frame(&f)
    });
    bad("ML-DSA part changed", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.pq_sig[100] ^= 0x01;
        frame(&f)
    });
    bad("Falcon part changed", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        let at = 4 + 3309 + 100;
        f.pq_sig[at] ^= 0x01;
        frame(&f)
    });
    // Signatures of the right keys over the wrong message.
    let sign = |i: &Node, msg: &[u8]| frame(&Finish { ed_sig: i.kp.sign(msg).unwrap(), pq_sig: i.pq.sign(msg).unwrap() });
    bad("signed without the context (the version 2 shape)", &|i, th_r| sign(i, &reference::th_finish(th_r)));
    bad("signed th_r instead of th_f", &|i, th_r| sign(i, &reference::signed(reference::CONTEXT_INITIATOR, th_r)));
    bad("signed with the responder's context", &|i, th_r| {
        sign(i, &reference::signed(reference::CONTEXT_RESPONDER, &reference::th_finish(th_r)))
    });
    bad("another identity signs", &|_, th_r| frame(&reference::finish(&node(BOTH), th_r)));
    // Sizes no version 3 signer produces.
    bad("Ed25519 signature of 63 bytes", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.ed_sig.pop();
        frame(&f)
    });
    bad("empty PQ signature", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.pq_sig.clear();
        frame(&f)
    });
    bad("PQ signature shorter than any the suite produces, zero-padded to the maximum", &|i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.pq_sig.resize(4775, 0);
        frame(&f)
    });

    // Frames. A PQ signature one byte over the maximum makes the Finish one
    // byte longer than any Finish can be: refused by its length.
    let e = err(responder_given_finish(&r, V3_ID, |i, th_r| {
        let mut f = reference::finish(i, th_r);
        f.pq_sig.resize(4776, 0);
        frame(&f)
    }));
    assert!(matches!(e, PqUpgradeError::MessageTooLarge { got: 4844, max: 4843 }), "{e}");
    let e = err(responder_given_finish(&r, V3_ID, |_, _| (FINISH_V3_MAX_SIZE + 1).to_be_bytes().to_vec()));
    assert!(matches!(e, PqUpgradeError::MessageTooLarge { max, .. } if max == FINISH_V3_MAX_SIZE), "{e}");
    let e = err(responder_given_finish(&r, V3_ID, |i, th_r| {
        let mut body = bincode::serde::encode_to_vec(reference::finish(i, th_r), bincode::config::standard()).unwrap();
        body.push(0);
        frame_body(&body)
    }));
    assert!(matches!(e, PqUpgradeError::Deserialize(_)), "{e}");
    let e = err(responder_given_finish(&r, V3_ID, |i, th_r| {
        // The Ed25519 signature length (64) written as 0xFB + u16.
        let body = bincode::serde::encode_to_vec(reference::finish(i, th_r), bincode::config::standard()).unwrap();
        assert_eq!(body[0], 64);
        frame_body(&[&[0xFB, 64, 0][..], &body[1..]].concat())
    }));
    assert!(matches!(e, PqUpgradeError::NonCanonical), "{e}");
}

/// The negotiated protocol id is part of the transcript: an initiator that
/// believes it is on another chain's protocol produces a Finish the
/// responder refuses (and could not verify the responder's signature
/// either), although every message is otherwise identical.
#[test]
fn the_transcript_binds_the_protocol_id() {
    let r = node(BOTH);
    for other in ["/obenblock/pq/3.0.0", "/obenblock-regtest/pq/3.0.0", "/gnb/pq/2.0.0", "/gnb/pq/3.0.1"] {
        let e = err(responder_given_finish(&r, other, |i, th_r| frame(&reference::finish(i, th_r))));
        assert!(matches!(e, PqUpgradeError::BadInitiatorSignature), "{other}: {e}");
    }
    // The initiator's side of the same fact.
    let i = node(BOTH);
    let e = refused_resp(&i, |responder, init, _| {
        let th_i = reference::th_init("/obenblock/pq/3.0.0", init);
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        reference::sign_resp(responder, &th_i, &mut resp);
        resp
    });
    assert!(matches!(e, PqUpgradeError::BadResponderSignature), "{e}");
}

// ── Initiator refusals ───────────────────────────────────────────────────────

/// Run the production initiator `i` against a scripted responder that reads
/// the Init and answers with the bytes `answer(responder, init, th_i)`.
fn initiator_given(i: &Node, answer: impl FnOnce(&Node, &InitV3, &[u8; 64]) -> Vec<u8>) -> Session<PipeEnd> {
    let responder = node(BOTH);
    let (a, mut b) = duplex();
    let script = async {
        let init: InitV3 = decode(&read_frame(&mut b).await.expect("the initiator sends Init"));
        let th_i = reference::th_init(V3_ID, &init);
        b.write_all(&answer(&responder, &init, &th_i)).await.unwrap();
        drop(b);
    };
    block_on(join(i.cfg.clone().upgrade_outbound(a, V3_ID), script)).0
}

/// The initiator's refusal of the Resp `build(responder, init, th_i)`.
fn refused_resp(i: &Node, build: impl FnOnce(&Node, &InitV3, &[u8; 64]) -> RespV3) -> PqUpgradeError {
    err(initiator_given(i, |responder, init, th_i| frame(&build(responder, init, th_i))))
}

/// A correct Resp changed by `before` and then signed, then changed by
/// `after`: what a responder holding its own keys can send (`before`) and
/// what anyone on the path can do to it (`after`).
fn refused_changed_resp(before: impl FnOnce(&mut RespV3), after: impl FnOnce(&mut RespV3)) -> PqUpgradeError {
    refused_resp(&node(BOTH), |responder, init, th_i| {
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        before(&mut resp);
        reference::sign_resp(responder, th_i, &mut resp);
        after(&mut resp);
        resp
    })
}

#[test]
fn unchanged_crafted_resp_is_accepted() {
    // The baseline of the refusal tests below.
    let i = node(BOTH);
    initiator_given(&i, |responder, init, th_i| {
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        reference::sign_resp(responder, th_i, &mut resp);
        frame(&resp)
    })
    .expect("a correct Resp");
}

#[test]
fn initiator_refuses_other_versions_and_malformed_lists() {
    for v in [0u8, 1, 2, 4, 255] {
        let e = refused_changed_resp(|m| m.version = v, |_| {});
        assert!(matches!(e, PqUpgradeError::UnsupportedVersion(got) if got == v), "version {v}: {e}");
    }
    let lists: [&[u8]; 8] = [&[], &[2, 3], &[3, 3], &[3, 2, 2], &[2], &[4], &[4, 2], &[10, 9, 8, 7, 6, 5, 4, 3, 2]];
    for list in lists {
        let e = refused_changed_resp(|m| m.offered = list.to_vec(), |_| {});
        assert!(matches!(e, PqUpgradeError::BadVersionList), "list {list:?}: {e}");
    }
}

#[test]
fn initiator_refuses_ciphertexts_of_the_wrong_size_or_encoding() {
    assert!(matches!(refused_changed_resp(|m| { m.mlkem_ct.pop(); }, |_| {}), PqUpgradeError::BadKemCt));
    assert!(matches!(refused_changed_resp(|m| m.mlkem_ct.push(0), |_| {}), PqUpgradeError::BadKemCt));
    assert!(matches!(refused_changed_resp(|m| m.mlkem_ct.truncate(1088), |_| {}), PqUpgradeError::BadKemCt));
    assert!(matches!(refused_changed_resp(|m| { m.hqc_ct.pop(); }, |_| {}), PqUpgradeError::BadHqcCt));
    assert!(matches!(refused_changed_resp(|m| m.hqc_ct.push(0), |_| {}), PqUpgradeError::BadHqcCt));
    assert!(matches!(refused_changed_resp(|m| m.hqc_ct.clear(), |_| {}), PqUpgradeError::BadHqcCt));
    // The vector u has 57,637 bits: the top three bits of its last byte
    // (byte 7,204 of the ciphertext) must be zero.
    for bit in [0x20u8, 0x40, 0x80] {
        let e = refused_changed_resp(|m| m.hqc_ct[7204] |= bit, |_| {});
        assert!(matches!(e, PqUpgradeError::BadHqcCt), "unused bit {bit:#x}: {e}");
    }
}

/// A responder that signs a transcript holding an HQC ciphertext it changed
/// (u, v or the salt): decapsulation REJECTS it, explicitly; the initiator
/// gets no session, and no rejection value enters the key schedule.
#[test]
fn initiator_refuses_an_hqc_ciphertext_that_does_not_decapsulate() {
    for (name, at) in [("u", 100usize), ("v", 7205 + 100), ("salt", HQC256_CT_SIZE - 1)] {
        let e = refused_changed_resp(|m| m.hqc_ct[at] ^= 0x01, |_| {});
        assert!(matches!(e, PqUpgradeError::BadHqcCt), "{name}: {e}");
    }
    // A ciphertext for another key.
    let e = refused_resp(&node(BOTH), |responder, init, th_i| {
        let (other, _) = reference::init(responder, &[3, 2]);
        let (stranger, _) = reference::resp_unsigned(responder, &other, &[3, 2]);
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        resp.hqc_ct = stranger.hqc_ct;
        reference::sign_resp(responder, th_i, &mut resp);
        resp
    });
    assert!(matches!(e, PqUpgradeError::BadHqcCt), "{e}");
}

/// ML-KEM rejects implicitly (FIPS 203): a responder that signs a changed
/// ML-KEM ciphertext gets a handshake that completes on the initiator's
/// side with keys the responder does not have. Nothing it then sends is
/// accepted.
#[test]
fn a_changed_mlkem_ciphertext_gives_keys_the_responder_does_not_share() {
    let i = node(BOTH);
    let responder = node(BOTH);
    let (a, mut b) = duplex();
    let script = async {
        let init: InitV3 = decode(&read_frame(&mut b).await.unwrap());
        let th_i = reference::th_init(V3_ID, &init);
        let (mut resp, secrets) = reference::resp_unsigned(&responder, &init, &[3, 2]);
        resp.mlkem_ct[5] ^= 0x01;
        let th_r = reference::sign_resp(&responder, &th_i, &mut resp);
        b.write_all(&frame(&resp)).await.unwrap();
        let _finish = read_frame(&mut b).await.unwrap();
        let (i2r, r2i) = reference::keys(&secrets.ss_mlkem, &secrets.ss_x25519, &secrets.ss_hqc, &th_r);
        KyberStream::new(b, TxStream::new(r2i), RxStream::new(i2r))
    };
    let (ri, mut sr) = block_on(join(i.cfg.clone().upgrade_outbound(a, V3_ID), script));
    let (_, mut si) = ri.expect("implicit rejection: the initiator cannot tell");
    block_on(async {
        sr.write_all(b"from a responder with other keys").await.unwrap();
        sr.flush().await.unwrap();
        let mut buf = [0u8; 32];
        assert!(si.read_exact(&mut buf).await.is_err(), "the record must not authenticate");
    });
}

#[test]
fn initiator_refuses_low_order_x25519_points() {
    for point in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let e = refused_changed_resp(|m| m.x25519_pk = point, |_| {});
        assert!(matches!(e, PqUpgradeError::WeakX25519), "{e}");
    }
}

#[test]
fn initiator_refuses_identity_keys_of_the_wrong_form() {
    let e = refused_changed_resp(|m| m.ed_pk = [&[0x12, 0x20][..], &m.ed_pk[4..], &[0x08, 0x01]].concat(), |_| {});
    assert!(matches!(e, PqUpgradeError::BadIdentityPk(_)), "{e}");
    let e = refused_changed_resp(|m| m.ed_pk = vec![0xFF; 36], |_| {});
    assert!(matches!(e, PqUpgradeError::BadIdentityPk(_)), "{e}");
    assert!(matches!(refused_changed_resp(|m| m.pq_pk.truncate(m.pq_pk.len() - 1793), |_| {}), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_changed_resp(|m| { m.pq_pk.drain(..4); }, |_| {}), PqUpgradeError::BadPqPk));
    assert!(matches!(refused_changed_resp(|m| m.pq_pk[2] = 0x03, |_| {}), PqUpgradeError::BadPqPk));
}

#[test]
fn initiator_refuses_every_wrong_responder_signature() {
    let bad = |name: &str, e: PqUpgradeError| {
        assert!(matches!(e, PqUpgradeError::BadResponderSignature), "{name}: {e}");
    };
    bad("Ed25519 signature changed", refused_changed_resp(|_| {}, |m| m.ed_sig[10] ^= 0x01));
    bad("ML-DSA part changed", refused_changed_resp(|_| {}, |m| m.pq_sig[100] ^= 0x01));
    bad("Falcon part changed", refused_changed_resp(|_| {}, |m| m.pq_sig[4 + 3309 + 100] ^= 0x01));
    bad("Ed25519 signature of 63 bytes", refused_changed_resp(|_| {}, |m| { m.ed_sig.pop(); }));
    bad("empty PQ signature", refused_changed_resp(|_| {}, |m| m.pq_sig.clear()));
    bad("PQ signature over the maximum", refused_changed_resp(|_| {}, |m| m.pq_sig.resize(4776, 0)));
    // A field changed after signing (anyone on the path can do this).
    bad("nonce changed", refused_changed_resp(|_| {}, |m| m.nonce[0] ^= 0x01));
    bad("list of versions changed", refused_changed_resp(|_| {}, |m| m.offered = vec![3]));
    bad("ML-KEM ciphertext changed", refused_changed_resp(|_| {}, |m| m.mlkem_ct[0] ^= 0x01));
    bad("HQC ciphertext changed", refused_changed_resp(|_| {}, |m| m.hqc_ct[0] ^= 0x01));
    bad("X25519 key changed", refused_changed_resp(|_| {}, |m| m.x25519_pk[0] ^= 0x01));
    // Signatures of the right keys over the wrong message.
    let signed_over = |message: &dyn Fn(&[u8; 64], &[u8; 64]) -> Vec<u8>| {
        refused_resp(&node(BOTH), |responder, init, th_i| {
            let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
            let th_r = reference::th_resp(th_i, &resp);
            let msg = message(th_i, &th_r);
            resp.ed_sig = responder.kp.sign(&msg).unwrap();
            resp.pq_sig = responder.pq.sign(&msg).unwrap();
            resp
        })
    };
    bad("signed without the context (the version 2 shape)", signed_over(&|_, th_r| th_r.to_vec()));
    bad("signed with the initiator's context", signed_over(&|_, th_r| reference::signed(reference::CONTEXT_INITIATOR, th_r)));
    bad("signed th_i instead of th_r", signed_over(&|th_i, _| reference::signed(reference::CONTEXT_RESPONDER, th_i)));
    bad("signed th_f", signed_over(&|_, th_r| reference::signed(reference::CONTEXT_RESPONDER, &reference::th_finish(th_r))));
    // Another identity's PQ key signs for this PeerId.
    bad(
        "the PQ signature of another key",
        refused_resp(&node(BOTH), |responder, init, th_i| {
            let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
            let th_r = reference::th_resp(th_i, &resp);
            let msg = reference::signed(reference::CONTEXT_RESPONDER, &th_r);
            resp.ed_sig = responder.kp.sign(&msg).unwrap();
            resp.pq_sig = PqIdentity::generate().unwrap().sign(&msg).unwrap();
            resp
        }),
    );
}

#[test]
fn initiator_refuses_oversized_and_non_canonical_responses() {
    let i = node(BOTH);
    for len in [RESP_V3_MAX_SIZE + 1, 32 * 1024, 64 * 1024 * 1024] {
        let e = err(initiator_given(&i, |_, _, _| len.to_be_bytes().to_vec()));
        assert!(
            matches!(e, PqUpgradeError::MessageTooLarge { got, max } if got == len && max == RESP_V3_MAX_SIZE),
            "announced {len}: {e}"
        );
    }
    assert_eq!(RESP_V3_MAX_SIZE, 24_701);
    let signed_body = |responder: &Node, init: &InitV3, th_i: &[u8; 64]| {
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        reference::sign_resp(responder, th_i, &mut resp);
        bincode::serde::encode_to_vec(&resp, bincode::config::standard()).unwrap()
    };
    let e = err(initiator_given(&i, |r, init, th_i| {
        let mut body = signed_body(r, init, th_i);
        body.push(0);
        frame_body(&body)
    }));
    assert!(matches!(e, PqUpgradeError::Deserialize(_)), "{e}");
    let e = err(initiator_given(&i, |r, init, th_i| {
        let body = signed_body(r, init, th_i);
        frame_body(&[&[3u8, 0xFB, 0x02, 0x00][..], &body[2..]].concat())
    }));
    assert!(matches!(e, PqUpgradeError::NonCanonical), "{e}");
}

// ── Pins ─────────────────────────────────────────────────────────────────────

#[test]
fn known_peer_presenting_a_different_pq_key_is_refused_by_both_sides() {
    // The initiator knows `r` under its PeerId with ANOTHER PQ key: what an
    // attacker able to forge Ed25519 (but not the pinned PQ key) looks like.
    let (i, r) = (node(BOTH), node(BOTH));
    let other = PqIdentity::generate().unwrap();
    i.pins.check_and_pin(&r.peer_id, other.fingerprint()).unwrap();
    let (a, b) = duplex();
    let (ri, _) = run(&i, &r, a, b);
    assert!(matches!(err(ri), PqUpgradeError::Pin(_)));
    assert_eq!(i.pins.pinned(&r.peer_id), Some(other.fingerprint()), "a refused key never replaces the pin");

    let (i, r) = (node(BOTH), node(BOTH));
    r.pins.check_and_pin(&i.peer_id, other.fingerprint()).unwrap();
    let (a, b) = duplex();
    let (_, rr) = run(&i, &r, a, b);
    assert!(matches!(err(rr), PqUpgradeError::Pin(_)));
    assert_eq!(r.pins.pinned(&i.peer_id), Some(other.fingerprint()));
}

/// Nothing is pinned for a peer whose signatures do not verify: the pin is
/// taken only after authentication, as in version 2.
#[test]
fn nothing_is_pinned_before_the_signatures_verify() {
    let i = node(BOTH);
    let mut responder_id = None;
    let e = err(initiator_given(&i, |responder, init, th_i| {
        responder_id = Some(responder.peer_id);
        let (mut resp, _) = reference::resp_unsigned(responder, init, &[3, 2]);
        reference::sign_resp(responder, th_i, &mut resp);
        resp.pq_sig[50] ^= 0x01;
        frame(&resp)
    }));
    assert!(matches!(e, PqUpgradeError::BadResponderSignature));
    assert_eq!(i.pins.pinned(&responder_id.unwrap()), None);

    let r = node(BOTH);
    let mut initiator_id = None;
    let e = err(responder_given_finish(&r, V3_ID, |i, th_r| {
        initiator_id = Some(i.peer_id);
        let mut f = reference::finish(i, th_r);
        f.ed_sig[0] ^= 0x01;
        frame(&f)
    }));
    assert!(matches!(e, PqUpgradeError::BadInitiatorSignature));
    assert_eq!(r.pins.pinned(&initiator_id.unwrap()), None);
}

// ── Tampering ────────────────────────────────────────────────────────────────

/// Offsets (in the initiator's byte stream, 4-byte frame lengths included)
/// of one byte in every field of Init and Finish, for a node offering
/// `[3, 2]`. The frame lengths themselves are left alone: a changed length
/// makes the reader wait for bytes that never come, which the swarm's
/// upgrade timeout ends, not the handshake.
fn initiator_offsets() -> Vec<(&'static str, usize)> {
    let init = 4; // start of the Init body
    let finish = init + 12_676 + 4; // start of the Finish body
    vec![
        ("version", init),
        ("list length", init + 1),
        ("list[0]", init + 2),
        ("list[1]", init + 3),
        ("ML-KEM key length", init + 5),
        ("ML-KEM key, first byte", init + 7),
        ("ML-KEM key, middle", init + 800),
        ("ML-KEM key, rho", init + 7 + 1567),
        ("HQC key length", init + 1576),
        ("HQC key, seed", init + 1578),
        ("HQC key, middle", init + 5000),
        ("HQC key, last byte", init + 8822),
        ("X25519 key, first byte", init + 8823),
        ("X25519 key, last byte", init + 8854),
        ("Ed25519 key length", init + 8855),
        ("Ed25519 key, type", init + 8857),
        ("Ed25519 key, point", init + 8870),
        ("PQ key length", init + 8893),
        ("PQ key, envelope", init + 8895),
        ("PQ key, ML-DSA part", init + 9500),
        ("PQ key, Falcon part", init + 12_000),
        ("nonce, first byte", init + 12_644),
        ("nonce, last byte", init + 12_675),
        ("Finish: Ed25519 signature length", finish),
        ("Finish: Ed25519 signature", finish + 20),
        ("Finish: PQ signature length", finish + 66),
        ("Finish: PQ signature envelope", finish + 68),
        ("Finish: ML-DSA part", finish + 1000),
        ("Finish: Falcon part", finish + 68 + 4 + 3309 + 300),
    ]
}

#[test]
fn tampering_with_any_initiator_field_breaks_the_handshake() {
    let (i, r) = (node(BOTH), node(BOTH));
    for (field, at) in initiator_offsets() {
        let (a, b) = duplex();
        let (ri, rr) = run(&i, &r, a.flipping(at), b);
        assert!(rr.is_err(), "the responder accepted an initiator with a changed {field} (offset {at})");
        // A change in Init also stops the initiator (the responder's
        // signature is over what the responder received); a change in
        // Finish reaches only the responder.
        if at < 4 + 12_676 {
            assert!(ri.is_err(), "the initiator completed although its {field} was changed (offset {at})");
        }
    }
    // The same nodes still complete an untouched handshake.
    let (a, b) = duplex();
    let (ri, rr) = run(&i, &r, a, b);
    assert!(ri.is_ok() && rr.is_ok());
}

#[test]
fn tampering_with_any_responder_field_breaks_the_handshake() {
    let (i, r) = (node(BOTH), node(BOTH));
    let resp = 4; // start of the Resp body
    let offsets = [
        ("version", resp),
        ("list length", resp + 1),
        ("list[0]", resp + 2),
        ("list[1]", resp + 3),
        ("ML-KEM ciphertext length", resp + 5),
        ("ML-KEM ciphertext, first byte", resp + 7),
        ("ML-KEM ciphertext, last byte", resp + 1574),
        ("HQC ciphertext length", resp + 1576),
        ("HQC ciphertext, u", resp + 1578),
        ("HQC ciphertext, v", resp + 1578 + 7205 + 50),
        ("HQC ciphertext, salt", resp + 1578 + 14_420),
        ("X25519 key", resp + 15_999),
        ("Ed25519 key length", resp + 16_031),
        ("Ed25519 key, point", resp + 16_040),
        ("PQ key length", resp + 16_069),
        ("PQ key, envelope", resp + 16_071),
        ("PQ key, ML-DSA part", resp + 17_000),
        ("PQ key, Falcon part", resp + 19_000),
        ("nonce, first byte", resp + 19_820),
        ("nonce, last byte", resp + 19_851),
        ("Ed25519 signature length", resp + 19_852),
        ("Ed25519 signature", resp + 19_860),
        ("PQ signature length", resp + 19_918),
        ("PQ signature, ML-DSA part", resp + 21_000),
        ("PQ signature, Falcon part", resp + 19_920 + 4 + 3309 + 300),
    ];
    for (field, at) in offsets {
        let (a, b) = duplex();
        let (ri, _rr) = run(&i, &r, a, b.flipping(at));
        assert!(ri.is_err(), "the initiator accepted a responder with a changed {field} (offset {at})");
    }
    let (a, b) = duplex();
    let (ri, rr) = run(&i, &r, a, b);
    assert!(ri.is_ok() && rr.is_ok());
}

/// Someone between two nodes rewrites a list of offered versions into
/// another WELL-FORMED list (re-encoding the message): no session comes
/// out, in either direction, whatever the rewrite. Both lists are under
/// both signatures.
#[test]
fn rewriting_a_list_of_offered_versions_in_transit_breaks_the_handshake() {
    fn encode<T: serde::Serialize>(m: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(m, bincode::config::standard()).unwrap()
    }
    let (i, r) = (node(BOTH), node(BOTH));
    for list in [&[3u8][..], &[4, 3, 2], &[4, 3], &[3, 1]] {
        // In the initiator's Init.
        let (a, to_i) = duplex();
        let (to_r, b) = duplex();
        let (ri, rr, ()) = block_on(join3(
            i.cfg.clone().upgrade_outbound(a, V3_ID),
            r.cfg.clone().upgrade_inbound(b, V3_ID),
            man_in_the_middle(to_i, to_r, |n, body| {
                if n != 0 {
                    return body;
                }
                let mut init: InitV3 = decode(&body);
                init.offered = list.to_vec();
                encode(&init)
            }),
        ));
        assert!(ri.is_err() && rr.is_err(), "Init list rewritten to {list:?}");
        // In the responder's Resp.
        let (a, to_i) = duplex();
        let (to_r, b) = duplex();
        let (ri, rr, ()) = block_on(join3(
            i.cfg.clone().upgrade_outbound(a, V3_ID),
            r.cfg.clone().upgrade_inbound(b, V3_ID),
            man_in_the_middle(to_i, to_r, |n, body| {
                if n != 1 {
                    return body;
                }
                let mut resp: RespV3 = decode(&body);
                resp.offered = list.to_vec();
                encode(&resp)
            }),
        ));
        assert!(ri.is_err() && rr.is_err(), "Resp list rewritten to {list:?}");
    }
    // The relay itself is transparent.
    let (a, to_i) = duplex();
    let (to_r, b) = duplex();
    let (ri, rr, ()) = block_on(join3(
        i.cfg.clone().upgrade_outbound(a, V3_ID),
        r.cfg.clone().upgrade_inbound(b, V3_ID),
        man_in_the_middle(to_i, to_r, |_, body| body),
    ));
    assert!(ri.is_ok() && rr.is_ok());
}

// ── Stateless checks (the fuzz target's entry points) ────────────────────────

#[test]
fn parse_functions_refuse_what_the_handshake_refuses() {
    let n = node(BOTH);
    let encode = |m: &InitV3| bincode::serde::encode_to_vec(m, bincode::config::standard()).unwrap();
    let (init, _) = reference::init(&n, &[3, 2]);
    let (parsed, ed) = v3::parse_init(&encode(&init)).expect("a correct Init");
    assert_eq!(parsed, init);
    assert_eq!(ed.to_peer_id(), n.peer_id);
    assert_eq!((init.mlkem_pk.len(), init.hqc_pk.len()), (MLKEM1024_PK_SIZE, HQC256_PK_SIZE));

    let refused = |change: &dyn Fn(&mut InitV3)| {
        let mut m = init.clone();
        change(&mut m);
        v3::parse_init(&encode(&m)).expect_err("must be refused")
    };
    assert!(matches!(refused(&|m| m.version = 2), PqUpgradeError::UnsupportedVersion(2)));
    assert!(matches!(refused(&|m| m.offered = vec![2, 3]), PqUpgradeError::BadVersionList));
    assert!(matches!(refused(&|m| m.offered = vec![2]), PqUpgradeError::BadVersionList));
    assert!(matches!(refused(&|m| { m.mlkem_pk.pop(); }), PqUpgradeError::BadKemPk));
    assert!(matches!(refused(&|m| { m.mlkem_pk[0] = 0xFF; m.mlkem_pk[1] |= 0x0F; }), PqUpgradeError::BadKemPk));
    assert!(matches!(refused(&|m| { m.hqc_pk.pop(); }), PqUpgradeError::BadHqcPk));
    assert!(matches!(refused(&|m| m.hqc_pk[HQC256_PK_SIZE - 1] |= 0x80), PqUpgradeError::BadHqcPk));
    assert!(matches!(refused(&|m| m.ed_pk.push(0)), PqUpgradeError::BadIdentityPk(_)));
    assert!(matches!(refused(&|m| { m.pq_pk.pop(); }), PqUpgradeError::BadPqPk));
    // Size: a body over the limit is refused whatever it holds.
    let e = v3::parse_init(&vec![3u8; INIT_V3_MAX_SIZE as usize + 1]).expect_err("too large");
    assert!(matches!(e, PqUpgradeError::MessageTooLarge { .. }));
    assert!(matches!(v3::parse_init(&[]), Err(PqUpgradeError::Deserialize(_))));
    assert!(matches!(v3::parse_resp(&[]), Err(PqUpgradeError::Deserialize(_))));
    assert!(matches!(v3::parse_finish(&[]), Err(PqUpgradeError::Deserialize(_))));
    // Messages are not interchangeable.
    assert!(v3::parse_resp(&encode(&init)).is_err());
    assert!(v3::parse_finish(&encode(&init)).is_err());
}

// ── The bound on pre-authentication work ─────────────────────────────────────

/// Twelve unauthenticated peers each send a valid Init at the same moment
/// to a node whose runtime has eight worker threads. The public-key work
/// their Inits ask for (ML-KEM-1024 and HQC-256 encapsulation and the
/// responder's three signatures, about 41 ms of CPU each) never runs for
/// more than `inbound_work_slots()` of them at a time; without the gate up
/// to eight would run at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn inbound_pre_authentication_work_is_bounded() {
    const PEERS: usize = 12;
    let r = node(BOTH);
    let attacker = node(BOTH);
    let (_, total_before) = v3::inbound_work_stats();
    let mut tasks = Vec::new();
    for _ in 0..PEERS {
        // Each peer: its own ephemeral keys (a fresh, valid Init), then silence.
        let (init, _) = reference::init(&attacker, &[3, 2]);
        let (mut a, b) = duplex();
        a.write_all(&frame(&init)).await.unwrap();
        drop(a);
        tasks.push(tokio::spawn(r.cfg.clone().upgrade_inbound(b, V3_ID)));
    }
    for t in tasks {
        let e = err(t.await.expect("task"));
        assert!(matches!(e, PqUpgradeError::Io(_)), "each Init is answered, then the peer is gone: {e}");
    }
    let (peak, total) = v3::inbound_work_stats();
    let slots = v3::inbound_work_slots();
    assert!(total - total_before >= PEERS, "every Init reached the gated work");
    assert!(peak >= 1 && peak <= slots, "{peak} handshakes were in the gated section at once; the bound is {slots}");
    assert!(slots == 1 || slots == 2);
}
