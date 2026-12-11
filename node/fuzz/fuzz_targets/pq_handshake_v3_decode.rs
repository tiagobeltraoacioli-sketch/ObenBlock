#![no_main]
//! The three `/gnb/pq/3.0.0` handshake messages are decoded from bytes a
//! not-yet-authenticated peer controls (`transport::handshake_v3::
//! {parse_init, parse_resp, parse_finish}`): they must reject, never panic,
//! and whatever they accept is the ONE encoding of a message whose every
//! field has the size and form the handshake relies on. The transcript
//! hashes and the version rule run on accepted messages too.
//!
//! Keep the body equal to `check` in
//! `node/tests/pq_handshake_v3_seed_corpus.rs` (the stable floor over the
//! committed corpus).
use gnb::transport::handshake_v3::{self as v3, InitV3, RespV3};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = bincode::config::standard();
    if let Ok((init, ed)) = v3::parse_init(data) {
        assert!(data.len() <= v3::INIT_V3_MAX_SIZE as usize);
        assert_eq!(bincode::serde::encode_to_vec(&init, cfg).unwrap(), data, "Init: one encoding");
        assert!(v3::offered_list_is_canonical(&init.offered) && init.offered.contains(&v3::PQ_HANDSHAKE_VERSION_3));
        assert_eq!((init.mlkem_pk.len(), init.hqc_pk.len()), (v3::MLKEM1024_PK_SIZE, v3::HQC256_PK_SIZE));
        assert_eq!((init.ed_pk.len(), init.pq_pk.len()), (v3::ED25519_PK_PROTOBUF_SIZE, v3::PQ_PK_SIZE));
        assert_eq!(ed.encode_protobuf(), init.ed_pk, "Init: canonical libp2p key");
        let _ = v3::th_init(v3::PQ_PROTOCOL_ID_V3, &init);
        let _ = v3::check_versions(&[3, 2], &init.offered, v3::PQ_HANDSHAKE_VERSION_3);
    }
    if let Ok((resp, ed)) = v3::parse_resp(data) {
        assert!(data.len() <= v3::RESP_V3_MAX_SIZE as usize);
        assert_eq!(bincode::serde::encode_to_vec(&resp, cfg).unwrap(), data, "Resp: one encoding");
        assert!(v3::offered_list_is_canonical(&resp.offered) && resp.offered.contains(&v3::PQ_HANDSHAKE_VERSION_3));
        assert_eq!((resp.mlkem_ct.len(), resp.hqc_ct.len()), (v3::MLKEM1024_CT_SIZE, v3::HQC256_CT_SIZE));
        assert_eq!((resp.ed_pk.len(), resp.pq_pk.len()), (v3::ED25519_PK_PROTOBUF_SIZE, v3::PQ_PK_SIZE));
        assert_eq!(ed.encode_protobuf(), resp.ed_pk, "Resp: canonical libp2p key");
        assert!(resp.ed_sig.len() == v3::ED25519_SIG_SIZE && (1..=v3::PQ_SIG_MAX_SIZE).contains(&resp.pq_sig.len()));
        let _ = v3::th_finish(&v3::th_resp(&[0u8; v3::TRANSCRIPT_HASH_SIZE], &resp));
        let _ = v3::check_versions(&[3, 2], &resp.offered, v3::PQ_HANDSHAKE_VERSION_3);
    }
    if let Ok(fin) = v3::parse_finish(data) {
        assert!(data.len() <= v3::FINISH_V3_MAX_SIZE as usize);
        assert_eq!(bincode::serde::encode_to_vec(&fin, cfg).unwrap(), data, "Finish: one encoding");
        assert!(fin.ed_sig.len() == v3::ED25519_SIG_SIZE && (1..=v3::PQ_SIG_MAX_SIZE).contains(&fin.pq_sig.len()));
    }
    // The plain decoders, without the size bound and the checks above.
    let _ = bincode::serde::decode_from_slice::<InitV3, _>(data, cfg);
    let _ = bincode::serde::decode_from_slice::<RespV3, _>(data, cfg);
});
