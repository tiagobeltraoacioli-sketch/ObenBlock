//! Handshake version negotiation: which version two nodes run for every
//! pair of settings, what a node from before version 3 sees, that nobody
//! between two upgraded nodes can push them down to version 2, that the PQ
//! key pins are one store for both versions, and that the libp2p WebSocket
//! transport carries version 3 like TCP does.
//!
//! "Old" below is the frozen version 2 peer of `p2p_handshake_common::old`:
//! the handshake of every release before version 3, kept in the tests so
//! that compatibility is measured against what those releases do, not
//! against today's code.

mod p2p_handshake_common;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::executor::block_on;
use futures::future::{join, join3};
use futures::io::{AsyncRead, AsyncWrite};
use futures::StreamExt;
use gnb::network::yamux_config;
use gnb::transport::identity::{PeerPins, PqIdentity};
use gnb::transport::stream::KyberStream;
use gnb::transport::upgrade::{
    nonce_offers_v3, HandshakeVersions, Init, PqConfig, PqUpgradeError, Resp, PQ_PROTOCOL_ID, V3_CAPABLE_SENTINEL,
};
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use libp2p::swarm::SwarmEvent;
use libp2p::{identity, tcp, Multiaddr, PeerId, SwarmBuilder};
use p2p_handshake_common::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use HandshakeVersions as V;

fn ids(cfg: &PqConfig) -> Vec<&'static str> {
    cfg.protocol_info().collect()
}

// ── What each setting offers ─────────────────────────────────────────────────

#[test]
fn each_setting_lists_its_protocol_ids_highest_version_first() {
    assert_eq!((V2_ID, V3_ID), ("/gnb/pq/2.0.0", "/gnb/pq/3.0.0"));
    assert_eq!(PQ_PROTOCOL_ID, V2_ID);
    assert_eq!(gnb::transport::handshake_v3::PQ_PROTOCOL_ID_V3, V3_ID);
    assert_eq!(ids(&node(V::V2_ONLY).cfg), [V2_ID]);
    assert_eq!(ids(&node(V::V2_AND_V3).cfg), [V3_ID, V2_ID]);
    assert_eq!(ids(&node(V::V3_ONLY).cfg), [V3_ID]);

    // `PqConfig::new` alone is a version 2 only node: exactly the one id
    // every release before version 3 lists.
    let kp = identity::Keypair::generate_ed25519();
    let plain = PqConfig::new(&kp, Arc::new(PqIdentity::generate().unwrap()), Arc::new(PeerPins::in_memory()));
    assert_eq!(plain.versions(), V::V2_ONLY);
    assert_eq!(ids(&plain), ["/gnb/pq/2.0.0"]);

    // Another chain: its own id for each version.
    let obb = plain.clone().with_protocol_id("/obenblock/pq/1.0.0").with_handshake_versions("/obenblock/pq/3.0.0", V::V2_AND_V3);
    assert_eq!(ids(&obb), ["/obenblock/pq/3.0.0", "/obenblock/pq/1.0.0"]);
    let obb_v3 = plain.clone().with_protocol_id("/obenblock/pq/1.0.0").with_handshake_versions("/obenblock/pq/3.0.0", V::V3_ONLY);
    assert_eq!(ids(&obb_v3), ["/obenblock/pq/3.0.0"]);
}

#[test]
fn handshake_versions_are_validated() {
    assert_eq!(V::new(2, 2), Ok(V::V2_ONLY));
    assert_eq!(V::new(2, 3), Ok(V::V2_AND_V3));
    assert_eq!(V::new(3, 3), Ok(V::V3_ONLY));
    assert!(V::new(3, 2).unwrap_err().contains("above the maximum"));
    for (min, max) in [(0u8, 3u8), (1, 3), (2, 4), (4, 4), (2, 255), (1, 1)] {
        assert!(V::new(min, max).unwrap_err().contains("not implemented"), "{min}..{max}");
    }
    assert_eq!((V::OLDEST, V::NEWEST), (2, 3));
    assert_eq!((V::V2_AND_V3.min(), V::V2_AND_V3.max()), (2, 3));
    assert_eq!(V::V2_ONLY.offered(), [2]);
    assert_eq!(V::V2_AND_V3.offered(), [3, 2]);
    assert_eq!(V::V3_ONLY.offered(), [3]);
    assert!(V::V2_AND_V3.offers(2) && V::V2_AND_V3.offers(3) && !V::V2_AND_V3.offers(4) && !V::V2_AND_V3.offers(1));
    assert!(!V::V3_ONLY.offers(2) && !V::V2_ONLY.offers(3));
}

#[test]
fn a_protocol_id_the_node_does_not_list_is_refused() {
    let refused = |cfg: &PqConfig, id: &'static str| {
        let (a, b) = duplex();
        let out = block_on(cfg.clone().upgrade_outbound(a, id)).map(|_| ());
        let inb = block_on(cfg.clone().upgrade_inbound(b, id)).map(|_| ());
        assert!(matches!(out, Err(PqUpgradeError::NotOffered(ref got)) if got == id), "outbound {id}: {out:?}");
        assert!(matches!(inb, Err(PqUpgradeError::NotOffered(ref got)) if got == id), "inbound {id}: {inb:?}");
    };
    // Below the minimum, above the maximum, another chain, nonsense.
    refused(&node(V::V3_ONLY).cfg, V2_ID);
    refused(&node(V::V2_ONLY).cfg, V3_ID);
    for cfg in [node(V::V2_ONLY).cfg, node(V::V2_AND_V3).cfg, node(V::V3_ONLY).cfg] {
        refused(&cfg, "/obenblock/pq/3.0.0");
        refused(&cfg, "/obenblock/pq/1.0.0");
        refused(&cfg, "/gnb/pq/4.0.0");
        refused(&cfg, "");
    }
    // One id for both versions is not a configuration that can run.
    let n = node(V::V2_AND_V3);
    let same = n.cfg.clone().with_handshake_versions(V2_ID, V::V2_AND_V3);
    refused(&same, V2_ID);
}

// ── The matrix ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// A release before version 3 (the frozen peer).
    Old,
    /// This build, with a setting.
    New(HandshakeVersions),
}

fn listed(kind: Kind, n: &Node) -> Vec<&'static str> {
    match kind {
        Kind::Old => vec![V2_ID],
        Kind::New(_) => ids(&n.cfg),
    }
}

/// What multistream-select settles on: the first protocol of the dialer's
/// list that the listener lists too (the swarm tests below run the real
/// negotiation).
fn negotiate(dialer: &[&'static str], listener: &[&'static str]) -> Option<&'static str> {
    dialer.iter().copied().find(|p| listener.contains(p))
}

fn make(kind: Kind) -> Node {
    match kind {
        Kind::Old => node(V::V2_ONLY), // only its identities are used
        Kind::New(v) => node(v),
    }
}

type AnySession = Result<(PeerId, KyberStream<PipeEnd>), String>;

/// One connection attempt from `i` to `r`: the negotiated protocol and both
/// results, or `None` when the two lists share no protocol.
fn connect(ki: Kind, i: &Node, kr: Kind, r: &Node) -> Option<(&'static str, AnySession, AnySession, Vec<u8>, Vec<u8>)> {
    let id = negotiate(&listed(ki, i), &listed(kr, r))?;
    let (a, b) = duplex();
    let (tap_i, tap_r) = (a.tap.clone(), b.tap.clone());
    let dial = async {
        match ki {
            Kind::Old => old::initiate(i, a, None).await,
            Kind::New(_) => i.cfg.clone().upgrade_outbound(a, id).await.map_err(|e| e.to_string()),
        }
    };
    let listen = async {
        match kr {
            Kind::Old => old::respond(r, b, None).await,
            Kind::New(_) => r.cfg.clone().upgrade_inbound(b, id).await.map_err(|e| e.to_string()),
        }
    };
    let (ri, rr) = block_on(join(dial, listen));
    let (wire_i, wire_r) = (tap_i.lock().unwrap().clone(), tap_r.lock().unwrap().clone());
    Some((id, ri, rr, wire_i, wire_r))
}

/// old↔old, new↔new and old↔new for every setting of the minimum and
/// maximum version: the version that runs (the first byte of the Init on
/// the wire), or no connection at all when the lists share no protocol.
#[test]
fn every_pair_of_settings_runs_the_expected_version_or_does_not_connect() {
    use Kind::{New, Old};
    let (v2, both, v3) = (New(V::V2_ONLY), New(V::V2_AND_V3), New(V::V3_ONLY));
    let table: [(Kind, Kind, Option<u8>); 16] = [
        // Releases before version 3 among themselves, and with this build.
        (Old, Old, Some(2)),
        (Old, v2, Some(2)),
        (Old, both, Some(2)),
        (Old, v3, None),
        (v2, Old, Some(2)),
        (both, Old, Some(2)),
        (v3, Old, None),
        // This build with itself.
        (v2, v2, Some(2)),
        (v2, both, Some(2)),
        (both, v2, Some(2)),
        (both, both, Some(3)),
        (both, v3, Some(3)),
        (v3, both, Some(3)),
        (v3, v3, Some(3)),
        (v2, v3, None),
        (v3, v2, None),
    ];
    for (ki, kr, expected) in table {
        let (i, r) = (make(ki), make(kr));
        let outcome = connect(ki, &i, kr, &r);
        let Some(version) = expected else {
            assert!(outcome.is_none(), "{ki:?} -> {kr:?}: the lists must share no protocol");
            continue;
        };
        let (id, ri, rr, wire_i, _) = outcome.unwrap_or_else(|| panic!("{ki:?} -> {kr:?}: no common protocol"));
        assert_eq!(id, if version == 3 { V3_ID } else { V2_ID }, "{ki:?} -> {kr:?}");
        assert_eq!(wire_i[4], version, "{ki:?} -> {kr:?}: version byte of the Init on the wire");
        let (seen_by_i, mut si) = ri.unwrap_or_else(|e| panic!("{ki:?} -> {kr:?}: initiator: {e}"));
        let (seen_by_r, mut sr) = rr.unwrap_or_else(|e| panic!("{ki:?} -> {kr:?}: responder: {e}"));
        assert_eq!((seen_by_i, seen_by_r), (r.peer_id, i.peer_id));
        block_on(exchange(&mut si, &mut sr));
        block_on(exchange(&mut sr, &mut si));
        // This build pins the peer's PQ key whatever the version.
        if ki != Old {
            assert_eq!(i.pins.pinned(&r.peer_id), Some(r.pq.fingerprint()), "{ki:?} -> {kr:?}");
        }
        if kr != Old {
            assert_eq!(r.pins.pinned(&i.peer_id), Some(i.pq.fingerprint()), "{ki:?} -> {kr:?}");
        }
    }
}

// ── What a version 2 handshake of this build looks like ──────────────────────

fn v2_nonces(wire_i: &[u8], wire_r: &[u8]) -> ([u8; 32], [u8; 32]) {
    let init_len = u32::from_be_bytes(wire_i[..4].try_into().unwrap()) as usize;
    let init: Init = decode(&wire_i[4..4 + init_len]);
    let resp_len = u32::from_be_bytes(wire_r[..4].try_into().unwrap()) as usize;
    let resp: Resp = decode(&wire_r[4..4 + resp_len]);
    (init.nonce, resp.nonce)
}

/// A node that offers version 2 only writes what it always wrote: 32 random
/// nonce bytes, messages of the same sizes. A node that also offers version
/// 3 marks the last 8 bytes of its version 2 nonce and keeps 24 random
/// ones; nothing else in its version 2 messages differs.
#[test]
fn version_2_messages_differ_only_in_the_mark_of_a_node_that_offers_version_3() {
    let old_sizes = {
        let (i, r) = (make(Kind::Old), make(Kind::Old));
        let (_, ri, rr, wi, wr) = connect(Kind::Old, &i, Kind::Old, &r).unwrap();
        assert!(ri.is_ok() && rr.is_ok());
        let (ni, nr) = v2_nonces(&wi, &wr);
        assert!(!nonce_offers_v3(&ni) && !nonce_offers_v3(&nr));
        (u32::from_be_bytes(wi[..4].try_into().unwrap()), 5041)
    };
    assert_eq!(old_sizes.0, old_sizes.1, "version 2 Init body: 5,041 bytes");

    // Version 2 only (what `PqConfig::new` gives): no mark, same Init size.
    let (i, r) = (node(V::V2_ONLY), node(V::V2_ONLY));
    let (_, ri, rr, wi, wr) = connect(Kind::New(V::V2_ONLY), &i, Kind::New(V::V2_ONLY), &r).unwrap();
    assert!(ri.is_ok() && rr.is_ok());
    let (ni, nr) = v2_nonces(&wi, &wr);
    assert!(!nonce_offers_v3(&ni) && !nonce_offers_v3(&nr), "a version 2 only node does not write the mark");
    assert_eq!(u32::from_be_bytes(wi[..4].try_into().unwrap()), 5041);

    // Versions 2 and 3, talking to old peers: marked, the rest random.
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (i, r) = (node(V::V2_AND_V3), make(Kind::Old));
        let (_, ri, rr, wi, wr) = connect(Kind::New(V::V2_AND_V3), &i, Kind::Old, &r).unwrap();
        assert!(ri.is_ok() && rr.is_ok());
        let (ni, nr) = v2_nonces(&wi, &wr);
        assert_eq!(&ni[24..], &V3_CAPABLE_SENTINEL, "initiator's mark");
        assert_eq!(&ni[24..], b"GNBPQv3+");
        assert!(nonce_offers_v3(&ni) && !nonce_offers_v3(&nr));
        assert_eq!(u32::from_be_bytes(wi[..4].try_into().unwrap()), 5041, "same Init size");
        seen.push(ni[..24].to_vec());

        let (i, r) = (make(Kind::Old), node(V::V2_AND_V3));
        let (_, ri, rr, wi, wr) = connect(Kind::Old, &i, Kind::New(V::V2_AND_V3), &r).unwrap();
        assert!(ri.is_ok() && rr.is_ok());
        let (ni, nr) = v2_nonces(&wi, &wr);
        assert!(!nonce_offers_v3(&ni) && nonce_offers_v3(&nr), "responder's mark");
        seen.push(nr[..24].to_vec());
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 4, "the 24 unmarked bytes are fresh every time");
}

// ── Downgrade attempts ───────────────────────────────────────────────────────

fn run_v2(i: &Node, r: &Node, a: PipeEnd, b: PipeEnd) -> (Session<PipeEnd>, Session<PipeEnd>) {
    block_on(join(i.cfg.clone().upgrade_outbound(a, V2_ID), r.cfg.clone().upgrade_inbound(b, V2_ID)))
}

fn is_downgrade<T>(r: &Result<T, PqUpgradeError>) -> bool {
    matches!(r, Err(PqUpgradeError::Downgrade { running: 2, common: 3 }))
}

/// Two nodes that both offer version 3 find themselves in version 2: this
/// is what removing version 3 from the (unauthenticated) multistream
/// negotiation produces. The handshake fails; it does not fall back.
#[test]
fn two_nodes_that_offer_version_3_refuse_to_run_version_2() {
    let (i, r) = (node(V::V2_AND_V3), node(V::V2_AND_V3));
    let (a, b) = duplex();
    let tap_r = b.tap.clone();
    let (ri, rr) = run_v2(&i, &r, a, b);
    assert!(is_downgrade(&rr), "the responder sees the initiator's mark and stops");
    assert!(ri.is_err(), "no session on the initiator either");
    assert!(tap_r.lock().unwrap().is_empty(), "the responder refused before answering (no key exchange, no signature)");
    assert_eq!((i.pins.pinned(&r.peer_id), r.pins.pinned(&i.peer_id)), (None, None));
    // The same two nodes on version 3: fine.
    let (a, b) = duplex();
    let (ri, rr) = block_on(join(i.cfg.clone().upgrade_outbound(a, V3_ID), r.cfg.clone().upgrade_inbound(b, V3_ID)));
    assert!(ri.is_ok() && rr.is_ok());
}

/// The mark is refused before anything else is looked at: an Init that
/// carries it AND is otherwise malformed gets the downgrade refusal.
#[test]
fn the_responder_checks_the_mark_before_doing_any_work() {
    let r = node(V::V2_AND_V3);
    let attacker = node(V::V2_ONLY);
    let mut nonce = [7u8; 32];
    nonce[24..].copy_from_slice(&V3_CAPABLE_SENTINEL);
    let init = Init {
        version: 2,
        mlkem_pk: vec![0u8; 5], // wrong size
        x25519_pk: [0u8; 32],   // low order
        ed_pk: attacker.kp.public().encode_protobuf(),
        pq_pk: attacker.pq.public_key().to_vec(),
        nonce,
    };
    let (mut a, b) = duplex();
    block_on(futures::io::AsyncWriteExt::write_all(&mut a, &frame(&init))).unwrap();
    drop(a);
    assert!(is_downgrade(&block_on(r.cfg.clone().upgrade_inbound(b, V2_ID))));
    // A version 2 only responder does not look at the nonce: it reports the
    // malformed key, as it always did.
    let r = node(V::V2_ONLY);
    let (mut a, b) = duplex();
    block_on(futures::io::AsyncWriteExt::write_all(&mut a, &frame(&init))).unwrap();
    drop(a);
    assert!(matches!(block_on(r.cfg.clone().upgrade_inbound(b, V2_ID)), Err(PqUpgradeError::BadKemPk)));
}

/// Someone removes version 3 from the negotiation AND rewrites the marks so
/// that neither node sees the other's: the nonces are under both
/// signatures, so the handshake fails at signature verification. Every way
/// of hiding the marks ends without a session.
#[test]
fn erasing_the_marks_in_transit_breaks_the_signatures() {
    fn encode<T: serde::Serialize>(m: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(m, bincode::config::standard()).unwrap()
    }
    let erase_init = |body: Vec<u8>| {
        let mut init: Init = decode(&body);
        assert!(nonce_offers_v3(&init.nonce), "the initiator marked its nonce");
        init.nonce[24..].copy_from_slice(&[0x55; 8]);
        encode(&init)
    };
    let erase_resp = |body: Vec<u8>| {
        let mut resp: Resp = decode(&body);
        assert!(nonce_offers_v3(&resp.nonce), "the responder marked its nonce");
        resp.nonce[24..].copy_from_slice(&[0x55; 8]);
        encode(&resp)
    };
    for (name, erase_in_init, erase_in_resp) in [("Init only", true, false), ("Init and Resp", true, true)] {
        let (i, r) = (node(V::V2_AND_V3), node(V::V2_AND_V3));
        let (a, to_i) = duplex();
        let (to_r, b) = duplex();
        let (ri, rr, ()) = block_on(join3(
            i.cfg.clone().upgrade_outbound(a, V2_ID),
            r.cfg.clone().upgrade_inbound(b, V2_ID),
            man_in_the_middle(to_i, to_r, |n, body| match n {
                0 if erase_in_init => erase_init(body),
                1 if erase_in_resp => erase_resp(body),
                _ => body,
            }),
        ));
        assert!(
            matches!(ri, Err(PqUpgradeError::BadResponderSignature)),
            "{name}: the initiator signed and expects its own nonce"
        );
        assert!(rr.is_err(), "{name}: no session on the responder");
        assert_eq!((i.pins.pinned(&r.peer_id), r.pins.pinned(&i.peer_id)), (None, None), "{name}");
    }
    // Resp only: the responder has already refused the marked Init, so
    // there is no Resp to rewrite; shown with a responder that does not
    // check (the frozen peer writing the mark): the INITIATOR's check.
    let (i, r) = (node(V::V2_AND_V3), make(Kind::Old));
    let mut marked = [9u8; 32];
    marked[24..].copy_from_slice(&V3_CAPABLE_SENTINEL);
    let (a, b) = duplex();
    let (ri, _) = block_on(join(i.cfg.clone().upgrade_outbound(a, V2_ID), old::respond(&r, b, Some(marked))));
    assert!(is_downgrade(&ri), "the initiator sees the responder's mark, after verifying its signatures");
    assert_eq!(i.pins.pinned(&r.peer_id), None, "nothing is pinned for a refused handshake");
}

/// One changed bit in any of the 8 mark bytes of the Init (so that the
/// responder no longer sees a mark) never yields a session.
#[test]
fn flipping_any_bit_of_the_mark_in_transit_never_yields_a_session() {
    let (i, r) = (node(V::V2_AND_V3), node(V::V2_AND_V3));
    // Version 2 Init: 4-byte length, then 5,041 bytes ending with the nonce.
    let mark = 4 + 5041 - 8;
    for at in mark..mark + 8 {
        let (a, b) = duplex();
        let (ri, rr) = run_v2(&i, &r, a.flipping(at), b);
        assert!(ri.is_err() && rr.is_err(), "mark byte {} changed in transit", at - mark);
    }
}

/// The mark only matters between two nodes that offer version 3: with a
/// node that offers version 2 only (in either role, this build or an old
/// release), a marked nonce is an ordinary nonce.
#[test]
fn the_mark_is_ignored_unless_both_sides_offer_version_3() {
    let mut marked = [3u8; 32];
    marked[24..].copy_from_slice(&V3_CAPABLE_SENTINEL);
    // An old initiator whose random nonce happens to end with the mark
    // (once in 2^64), to a version 2 only node: accepted.
    let (i, r) = (make(Kind::Old), node(V::V2_ONLY));
    let (a, b) = duplex();
    let (ri, rr) = block_on(join(old::initiate(&i, a, Some(marked)), r.cfg.clone().upgrade_inbound(b, V2_ID)));
    assert!(ri.is_ok() && rr.is_ok());
    // ... to a node that offers version 3 as well: refused (the price of
    // the mark; the peer retries with a fresh nonce).
    let (i, r) = (make(Kind::Old), node(V::V2_AND_V3));
    let (a, b) = duplex();
    let (_, rr) = block_on(join(old::initiate(&i, a, Some(marked)), r.cfg.clone().upgrade_inbound(b, V2_ID)));
    assert!(is_downgrade(&rr));
    // A version 2 only initiator with a responder that marks its nonce.
    let (i, r) = (node(V::V2_ONLY), make(Kind::Old));
    let (a, b) = duplex();
    let (ri, rr) = block_on(join(i.cfg.clone().upgrade_outbound(a, V2_ID), old::respond(&r, b, Some(marked))));
    assert!(ri.is_ok() && rr.is_ok());
    // Maximum version 2 on one side of two builds that have version 3: the
    // operator turned version 3 off there; version 2 runs.
    for (vi, vr) in [(V::V2_ONLY, V::V2_AND_V3), (V::V2_AND_V3, V::V2_ONLY)] {
        let (i, r) = (node(vi), node(vr));
        let (a, b) = duplex();
        let (ri, rr) = run_v2(&i, &r, a, b);
        assert!(ri.is_ok() && rr.is_ok(), "{vi:?} -> {vr:?}");
    }
}

// ── Pins ─────────────────────────────────────────────────────────────────────

/// The pin store is one for both versions: a key pinned in a version 2
/// handshake protects the peer in version 3 and the reverse, and an
/// upgrade from version 2 to version 3 keeps every pin (the fingerprint is
/// of the same PQ identity key).
#[test]
fn pins_taken_in_one_version_hold_in_the_other() {
    // Before the upgrade: two version 2 only nodes meet and pin each other.
    let (a2, b2) = (node(V::V2_ONLY), node(V::V2_ONLY));
    let (x, y) = duplex();
    let (ri, rr) = run_v2(&a2, &b2, x, y);
    assert!(ri.is_ok() && rr.is_ok());
    let pinned = (a2.pins.pinned(&b2.peer_id), b2.pins.pinned(&a2.peer_id));
    assert_eq!(pinned, (Some(b2.pq.fingerprint()), Some(a2.pq.fingerprint())));

    // Both upgrade (same identities, same pin stores) and now run version 3.
    let (a3, b3) = (reconfigured(&a2, V::V2_AND_V3), reconfigured(&b2, V::V2_AND_V3));
    let (x, y) = duplex();
    let (ri, rr) = block_on(join(a3.cfg.clone().upgrade_outbound(x, V3_ID), b3.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(ri.is_ok() && rr.is_ok(), "known peers keep connecting after the upgrade");
    assert_eq!((a3.pins.pinned(&b3.peer_id), b3.pins.pinned(&a3.peer_id)), pinned, "pins unchanged");

    // Someone with B's libp2p key but another PQ key (an Ed25519 forgery):
    // refused in version 3 by the pin taken in version 2, in both roles.
    let forged = node_with(b2.kp.clone(), Arc::new(PqIdentity::generate().unwrap()), V::V2_AND_V3);
    let (x, y) = duplex();
    let (ri, _) = block_on(join(a3.cfg.clone().upgrade_outbound(x, V3_ID), forged.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(matches!(ri, Err(PqUpgradeError::Pin(_))), "dialing the forged peer on version 3");
    let (x, y) = duplex();
    let (_, rr) = block_on(join(forged.cfg.clone().upgrade_outbound(x, V3_ID), a3.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(matches!(rr, Err(PqUpgradeError::Pin(_))), "the forged peer dialing in on version 3");
    assert_eq!(a3.pins.pinned(&b3.peer_id), pinned.0, "a refused key never replaces the pin");

    // The reverse: pinned first in version 3, then a different key on
    // version 2 (to a node that still accepts version 2 from old peers).
    let (c, d) = (node(V::V2_AND_V3), node(V::V2_AND_V3));
    let (x, y) = duplex();
    let (ri, rr) = block_on(join(c.cfg.clone().upgrade_outbound(x, V3_ID), d.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(ri.is_ok() && rr.is_ok());
    let forged_old = node_with(d.kp.clone(), Arc::new(PqIdentity::generate().unwrap()), V::V2_ONLY);
    let (x, y) = duplex();
    let (_, rr) = block_on(join(old::initiate(&forged_old, x, None), c.cfg.clone().upgrade_inbound(y, V2_ID)));
    assert!(matches!(rr, Err(PqUpgradeError::Pin(_))), "the forged peer dialing in on version 2");
    let (x, y) = duplex();
    let (ri, _) = block_on(join(c.cfg.clone().upgrade_outbound(x, V2_ID), old::respond(&forged_old, y, None)));
    assert!(matches!(ri, Err(PqUpgradeError::Pin(_))), "dialing the forged peer on version 2");
}

/// The same with the pin file on disk: pins written by a version 2
/// handshake are read back by a restarted node and enforced in version 3.
#[test]
fn pins_on_disk_survive_the_upgrade_to_version_3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pq_peer_pins");
    let (kp, pq) = (identity::Keypair::generate_ed25519(), Arc::new(PqIdentity::generate().unwrap()));
    let peer = node(V::V2_ONLY);

    // First run: a version 2 only node pins `peer`.
    let pins = Arc::new(PeerPins::load(&path).unwrap());
    let before = PqConfig::new(&kp, pq.clone(), pins.clone());
    let (x, y) = duplex();
    let (ri, rr) = block_on(join(before.clone().upgrade_outbound(x, V2_ID), peer.cfg.clone().upgrade_inbound(y, V2_ID)));
    assert!(ri.is_ok() && rr.is_ok());
    assert_eq!(pins.pinned(&peer.peer_id), Some(peer.pq.fingerprint()));
    drop((before, pins, ri, rr));

    // Restart with versions 2 and 3: the pin is read from the file.
    let pins = Arc::new(PeerPins::load(&path).unwrap());
    assert_eq!(pins.pinned(&peer.peer_id), Some(peer.pq.fingerprint()), "the pin file is version-independent");
    let after = PqConfig::new(&kp, pq, pins.clone()).with_handshake_versions(V3_ID, V::V2_AND_V3);
    let peer3 = reconfigured(&peer, V::V2_AND_V3);
    let (x, y) = duplex();
    let (ri, rr) = block_on(join(after.clone().upgrade_outbound(x, V3_ID), peer3.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(ri.is_ok() && rr.is_ok(), "the pinned peer connects on version 3");
    let forged = node_with(peer.kp.clone(), Arc::new(PqIdentity::generate().unwrap()), V::V2_AND_V3);
    let (x, y) = duplex();
    let (ri, _) = block_on(join(after.clone().upgrade_outbound(x, V3_ID), forged.cfg.clone().upgrade_inbound(y, V3_ID)));
    assert!(matches!(ri, Err(PqUpgradeError::Pin(_))));
}

// ── Real swarms: multistream-select, TCP and WebSocket ───────────────────────

/// The security upgrade of a release before version 3, for a real swarm:
/// one protocol id, the frozen handshake.
#[derive(Clone)]
struct FrozenV2 {
    kp: identity::Keypair,
    pq: Arc<PqIdentity>,
}

impl UpgradeInfo for FrozenV2 {
    type Info = &'static str;
    type InfoIter = std::iter::Once<&'static str>;
    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(V2_ID)
    }
}

type FrozenFuture<T> = Pin<Box<dyn Future<Output = Result<(PeerId, KyberStream<T>), std::io::Error>> + Send>>;

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> InboundConnectionUpgrade<T> for FrozenV2 {
    type Output = (PeerId, KyberStream<T>);
    type Error = std::io::Error;
    type Future = FrozenFuture<T>;
    fn upgrade_inbound(self, socket: T, _: Self::Info) -> Self::Future {
        Box::pin(async move { old::respond_as(&self.kp, &self.pq, socket, None).await.map_err(std::io::Error::other) })
    }
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> OutboundConnectionUpgrade<T> for FrozenV2 {
    type Output = (PeerId, KyberStream<T>);
    type Error = std::io::Error;
    type Future = FrozenFuture<T>;
    fn upgrade_outbound(self, socket: T, _: Self::Info) -> Self::Future {
        Box::pin(async move { old::initiate_as(&self.kp, &self.pq, socket, None).await.map_err(std::io::Error::other) })
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Event {
    Established(PeerId),
    OutgoingError(String),
    IncomingError(String),
}

/// A running swarm with a behaviour that does nothing: only the transport
/// and its security upgrade are under test.
struct Live {
    peer_id: PeerId,
    tcp: Multiaddr,
    ws: Option<Multiaddr>,
    events: Arc<Mutex<Vec<Event>>>,
    dial: tokio::sync::mpsc::UnboundedSender<Multiaddr>,
    _task: tokio::task::JoinHandle<()>,
}

impl Live {
    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    fn established(&self) -> Vec<PeerId> {
        self.events().into_iter().filter_map(|e| if let Event::Established(p) = e { Some(p) } else { None }).collect()
    }

    /// Wait (at most 30 s) until an event satisfies `pred`.
    async fn wait_for(&self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..1500 {
            if let Some(e) = self.events().into_iter().find(|e| pred(e)) {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for {what}; events: {:?}", self.events());
    }
}

macro_rules! run_swarm {
    ($swarm:expr, $with_ws:expr) => {{
        let mut swarm = $swarm;
        let peer_id = *swarm.local_peer_id();
        swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).expect("listen tcp");
        if $with_ws {
            swarm.listen_on("/ip4/127.0.0.1/tcp/0/ws".parse().unwrap()).expect("listen ws");
        }
        let (mut tcp_addr, mut ws_addr) = (None, None);
        while tcp_addr.is_none() || ($with_ws && ws_addr.is_none()) {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                if address.to_string().ends_with("/ws") {
                    ws_addr = Some(address);
                } else {
                    tcp_addr = Some(address);
                }
            }
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let (dial, mut dial_rx) = tokio::sync::mpsc::unbounded_channel::<Multiaddr>();
        let log = events.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(addr) = dial_rx.recv() => {
                        if let Err(e) = swarm.dial(addr) {
                            log.lock().unwrap().push(Event::OutgoingError(format!("{e:?}")));
                        }
                    }
                    event = swarm.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => log.lock().unwrap().push(Event::Established(peer_id)),
                        SwarmEvent::OutgoingConnectionError { error, .. } => log.lock().unwrap().push(Event::OutgoingError(format!("{error:?}"))),
                        SwarmEvent::IncomingConnectionError { error, .. } => log.lock().unwrap().push(Event::IncomingError(format!("{error:?}"))),
                        _ => {}
                    },
                }
            }
        });
        Live { peer_id, tcp: tcp_addr.unwrap(), ws: ws_addr, events, dial, _task: task }
    }};
}

/// A swarm of this build offering `versions`, on TCP and (if asked) the
/// libp2p WebSocket transport, built the way `NetworkNode` builds its own.
async fn new_swarm(versions: HandshakeVersions, with_ws: bool) -> Live {
    let pq = Arc::new(PqIdentity::generate().expect("PQ identity"));
    let pins = Arc::new(PeerPins::in_memory());
    let (pq_ws, pins_ws) = (pq.clone(), pins.clone());
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keys: &identity::Keypair| -> Result<PqConfig, std::convert::Infallible> {
                Ok(PqConfig::new(keys, pq, pins).with_handshake_versions(V3_ID, versions))
            },
            yamux_config,
        )
        .expect("tcp")
        .with_websocket(
            move |keys: &identity::Keypair| -> Result<PqConfig, std::convert::Infallible> {
                Ok(PqConfig::new(keys, pq_ws, pins_ws).with_handshake_versions(V3_ID, versions))
            },
            yamux_config,
        )
        .await
        .expect("websocket")
        .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    run_swarm!(swarm, with_ws)
}

/// A swarm of a release before version 3 (TCP).
async fn old_swarm() -> Live {
    let pq = Arc::new(PqIdentity::generate().expect("PQ identity"));
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keys: &identity::Keypair| -> Result<FrozenV2, std::convert::Infallible> { Ok(FrozenV2 { kp: keys.clone(), pq }) },
            yamux_config,
        )
        .expect("tcp")
        .with_behaviour(|_| libp2p::swarm::dummy::Behaviour)
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    run_swarm!(swarm, false)
}

/// Someone on the path between a dialer and `target`: relays everything,
/// records the first bytes of each direction, and (with `strip`) removes
/// one protocol from the multistream-select negotiation by answering "na"
/// to it in the listener's name, which is all it takes because that
/// negotiation is not authenticated.
struct OnPath {
    addr: Multiaddr,
    from_dialer: Arc<Mutex<Vec<u8>>>,
    from_listener: Arc<Mutex<Vec<u8>>>,
    _task: tokio::task::JoinHandle<()>,
}

const RECORDED: usize = 2048;

fn record(log: &Mutex<Vec<u8>>, bytes: &[u8]) {
    let mut log = log.lock().unwrap();
    let room = RECORDED.saturating_sub(log.len());
    log.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn position(haystack: &[u8], needle: &str) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle.as_bytes())
}

fn tcp_target(addr: &Multiaddr) -> std::net::SocketAddr {
    use libp2p::multiaddr::Protocol;
    let mut port = None;
    for p in addr.iter() {
        if let Protocol::Tcp(n) = p {
            port = Some(n);
        }
    }
    std::net::SocketAddr::from(([127, 0, 0, 1], port.expect("a tcp address")))
}

async fn on_path(target: &Multiaddr, strip: Option<&'static str>) -> OnPath {
    let target_addr = tcp_target(target);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let suffix = if target.to_string().ends_with("/ws") { "/ws" } else { "" };
    let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}{suffix}").parse().unwrap();
    let (from_dialer, from_listener) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (log_d, log_l) = (from_dialer.clone(), from_listener.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((dialer, _)) = listener.accept().await else { return };
            let Ok(server) = tokio::net::TcpStream::connect(target_addr).await else { continue };
            let (log_d, log_l) = (log_d.clone(), log_l.clone());
            tokio::spawn(async move {
                let (mut dr, dw) = dialer.into_split();
                let (mut lr, mut lw) = server.into_split();
                let dw = Arc::new(tokio::sync::Mutex::new(dw));
                let header_passed = Arc::new(tokio::sync::Notify::new());

                let listener_to_dialer = {
                    let (dw, header_passed) = (dw.clone(), header_passed.clone());
                    async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        loop {
                            let n = match lr.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            record(&log_l, &buf[..n]);
                            if dw.lock().await.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            header_passed.notify_one();
                        }
                        let _ = dw.lock().await.shutdown().await;
                    }
                };

                let dialer_to_listener = async move {
                    if let Some(id) = strip {
                        // multistream-select messages: one length byte, then
                        // the text with its newline. Forward the header,
                        // answer "na" to `id` ourselves, forward the next
                        // proposal and then stop interfering.
                        loop {
                            let mut len = [0u8; 1];
                            if dr.read_exact(&mut len).await.is_err() {
                                break;
                            }
                            let mut msg = vec![0u8; len[0] as usize];
                            if dr.read_exact(&mut msg).await.is_err() {
                                break;
                            }
                            record(&log_d, &len);
                            record(&log_d, &msg);
                            if msg == format!("{id}\n").as_bytes() {
                                header_passed.notified().await;
                                if dw.lock().await.write_all(b"\x03na\n").await.is_err() {
                                    break;
                                }
                                continue;
                            }
                            if lw.write_all(&len).await.is_err() || lw.write_all(&msg).await.is_err() {
                                break;
                            }
                            if msg != b"/multistream/1.0.0\n" {
                                break;
                            }
                        }
                    }
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let n = match dr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        record(&log_d, &buf[..n]);
                        if lw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = lw.shutdown().await;
                };
                tokio::join!(listener_to_dialer, dialer_to_listener);
            });
        }
    });
    OnPath { addr, from_dialer, from_listener, _task: task }
}

impl OnPath {
    fn from_dialer(&self) -> Vec<u8> {
        self.from_dialer.lock().unwrap().clone()
    }
    fn from_listener(&self) -> Vec<u8> {
        self.from_listener.lock().unwrap().clone()
    }
}

const V3_LINE: &str = "/gnb/pq/3.0.0\n";
const V2_LINE: &str = "/gnb/pq/2.0.0\n";

/// Two nodes of this build with default settings, real TCP, real
/// multistream-select: the dialer proposes version 3 first, the listener
/// confirms it, the connection is established.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarms_of_this_build_negotiate_version_3_over_tcp() {
    let (d, l) = (new_swarm(V::V2_AND_V3, false).await, new_swarm(V::V2_AND_V3, false).await);
    let path = on_path(&l.tcp, None).await;
    d.dial.send(path.addr.clone()).unwrap();
    d.wait_for("the dialer's connection", |e| *e == Event::Established(l.peer_id)).await;
    l.wait_for("the listener's connection", |e| *e == Event::Established(d.peer_id)).await;
    let (sent, answered) = (path.from_dialer(), path.from_listener());
    assert!(contains(&sent, V3_LINE), "the dialer proposes version 3");
    assert!(!contains(&sent, V2_LINE), "version 2 is never proposed: the first proposal was accepted");
    assert!(contains(&answered, V3_LINE) && !contains(&answered, V2_LINE), "the listener confirms version 3");
    assert!(!contains(&answered, "\x03na\n"));
}

/// The same two nodes with someone on the path who answers "na" to version
/// 3: the dialer falls back to proposing version 2, the listener's
/// multistream accepts it, and the HANDSHAKE refuses: no connection on
/// either side, and the listener names the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stripping_version_3_from_the_negotiation_makes_the_connection_fail() {
    let (d, l) = (new_swarm(V::V2_AND_V3, false).await, new_swarm(V::V2_AND_V3, false).await);
    let path = on_path(&l.tcp, Some("/gnb/pq/3.0.0")).await;
    d.dial.send(path.addr.clone()).unwrap();
    let refused = l.wait_for("the listener's refusal", |e| matches!(e, Event::IncomingError(_))).await;
    d.wait_for("the dialer's failure", |e| matches!(e, Event::OutgoingError(_))).await;
    let Event::IncomingError(reason) = refused else { unreachable!() };
    assert!(reason.contains("Downgrade"), "the listener refused for another reason: {reason}");

    // The attack did what it set out to do at the negotiation level ...
    let (sent, answered) = (path.from_dialer(), path.from_listener());
    let (p3, p2) = (position(&sent, V3_LINE).expect("version 3 proposed"), position(&sent, V2_LINE).expect("then version 2"));
    assert!(p3 < p2, "version 3 was proposed first");
    assert!(contains(&answered, V2_LINE) && !contains(&answered, V3_LINE), "the listener only ever saw version 2");
    // ... and neither node has a connection.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(d.established().is_empty() && l.established().is_empty(), "{:?} {:?}", d.events(), l.events());

    // Control: the same on-path relay without the "na" lets them connect.
    let clean = on_path(&l.tcp, None).await;
    d.dial.send(clean.addr.clone()).unwrap();
    d.wait_for("the control connection", |e| *e == Event::Established(l.peer_id)).await;
}

/// This build and a release before version 3, both directions, real
/// multistream-select: the old node answers "na" to version 3 (or proposes
/// only version 2) and version 2 runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarms_of_this_build_and_of_an_old_release_connect_on_version_2() {
    // New dials old.
    let (d, l) = (new_swarm(V::V2_AND_V3, false).await, old_swarm().await);
    let path = on_path(&l.tcp, None).await;
    d.dial.send(path.addr.clone()).unwrap();
    d.wait_for("new -> old, dialer", |e| *e == Event::Established(l.peer_id)).await;
    l.wait_for("new -> old, listener", |e| *e == Event::Established(d.peer_id)).await;
    let (sent, answered) = (path.from_dialer(), path.from_listener());
    let (p3, p2) = (position(&sent, V3_LINE).expect("version 3 proposed"), position(&sent, V2_LINE).expect("then version 2"));
    assert!(p3 < p2);
    let (na, ok) = (position(&answered, "\x03na\n").expect("the old node refuses version 3"), position(&answered, V2_LINE).expect("and confirms version 2"));
    assert!(na < ok && !contains(&answered, V3_LINE));

    // Old dials new.
    let (d, l) = (old_swarm().await, new_swarm(V::V2_AND_V3, false).await);
    let path = on_path(&l.tcp, None).await;
    d.dial.send(path.addr.clone()).unwrap();
    d.wait_for("old -> new, dialer", |e| *e == Event::Established(l.peer_id)).await;
    l.wait_for("old -> new, listener", |e| *e == Event::Established(d.peer_id)).await;
    let (sent, answered) = (path.from_dialer(), path.from_listener());
    assert!(contains(&sent, V2_LINE) && !contains(&sent, V3_LINE), "an old node proposes only version 2");
    assert!(contains(&answered, V2_LINE) && !contains(&answered, "\x03na\n"));
}

/// A node whose minimum is version 3 and a release before version 3 do not
/// connect, in either direction: multistream-select finds no protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_requires_version_3_does_not_connect_to_an_old_release() {
    // The node that requires version 3 dials.
    let (d, l) = (new_swarm(V::V3_ONLY, false).await, old_swarm().await);
    let path = on_path(&l.tcp, None).await;
    d.dial.send(path.addr.clone()).unwrap();
    d.wait_for("v3-only -> old, dialer failure", |e| matches!(e, Event::OutgoingError(_))).await;
    let sent = path.from_dialer();
    assert!(contains(&sent, V3_LINE) && !contains(&sent, V2_LINE), "version 2 is not proposed at all");
    assert!(contains(&path.from_listener(), "\x03na\n"));

    // The old node dials.
    let (d2, l2) = (old_swarm().await, new_swarm(V::V3_ONLY, false).await);
    let path = on_path(&l2.tcp, None).await;
    d2.dial.send(path.addr.clone()).unwrap();
    d2.wait_for("old -> v3-only, dialer failure", |e| matches!(e, Event::OutgoingError(_))).await;
    assert!(contains(&path.from_listener(), "\x03na\n") && !contains(&path.from_listener(), V2_LINE));

    tokio::time::sleep(Duration::from_millis(300)).await;
    for s in [&d, &l, &d2, &l2] {
        assert!(s.established().is_empty(), "{:?}", s.events());
    }
    // Two nodes that require version 3 connect.
    let (d, l) = (new_swarm(V::V3_ONLY, false).await, new_swarm(V::V3_ONLY, false).await);
    d.dial.send(l.tcp.clone()).unwrap();
    d.wait_for("v3-only -> v3-only", |e| *e == Event::Established(l.peer_id)).await;
}

/// The libp2p WebSocket transport (the node's opt-in `/ws` listener) uses
/// the same security upgrade: two nodes of this build run version 3 over
/// it, and a node that requires version 3 works over it too. (The browser
/// wallet does not speak this protocol at all; it uses HTTPS RPC.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_transport_carries_version_3() {
    for (vd, vl) in [(V::V2_AND_V3, V::V2_AND_V3), (V::V3_ONLY, V::V2_AND_V3), (V::V2_AND_V3, V::V3_ONLY)] {
        let (d, l) = (new_swarm(vd, false).await, new_swarm(vl, true).await);
        let ws = l.ws.clone().expect("a /ws listen address");
        assert!(ws.to_string().ends_with("/ws"));
        let path = on_path(&ws, None).await;
        d.dial.send(path.addr.clone()).unwrap();
        d.wait_for("the dialer's WebSocket connection", |e| *e == Event::Established(l.peer_id)).await;
        l.wait_for("the listener's WebSocket connection", |e| *e == Event::Established(d.peer_id)).await;
        // Server-to-client WebSocket frames are not masked (RFC 6455
        // section 5.1): the confirmed protocol is readable on the path.
        let answered = path.from_listener();
        assert!(contains(&answered, "HTTP/1.1 101"), "a WebSocket upgrade");
        assert!(contains(&answered, V3_LINE) && !contains(&answered, V2_LINE), "{vd:?} -> {vl:?}: version 3 over WebSocket");
    }
    // A version 2 only dialer over WebSocket to a default node: version 2,
    // as before.
    let (d, l) = (new_swarm(V::V2_ONLY, false).await, new_swarm(V::V2_AND_V3, true).await);
    let path = on_path(&l.ws.clone().unwrap(), None).await;
    d.dial.send(path.addr.clone()).unwrap();
    d.wait_for("version 2 over WebSocket", |e| *e == Event::Established(l.peer_id)).await;
    let answered = path.from_listener();
    assert!(contains(&answered, V2_LINE) && !contains(&answered, V3_LINE));
}
