//! The committed seed corpus of the `pq_handshake_v3_decode` fuzz target
//! (`node/fuzz/fuzz_targets/pq_handshake_v3_decode.rs`), kept meaningful on
//! stable:
//!
//! * the seeds are regenerated here, byte for byte, from fixed inputs
//!   (`GNB_WRITE_FUZZ_SEEDS=1 cargo test -p gnb --test pq_handshake_v3_seed_corpus`
//!   rewrites them);
//! * each seed gets the verdict it was built for (accepted, or refused for
//!   its own reason);
//! * the target's body runs over the whole corpus directory without a panic.
//!
//! Its own file, like `descriptor_seed_corpus.rs`, so the shared generator
//! `fuzz_seed_corpus.rs` is not touched.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use gnb::transport::handshake_v3::{self as v3, InitV3, RespV3};
use gnb::transport::upgrade::{Finish, PqUpgradeError};
use sha3::digest::{ExtendableOutput, Update, XofReader};

const TARGET: &str = "pq_handshake_v3_decode";

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus").join(TARGET)
}

/// `SHAKE-256("GNB-P2P-PQ-v3 fuzz seed " ‖ label)[..len]`.
fn filler(label: &str, len: usize) -> Vec<u8> {
    let mut xof = sha3::Shake256::default();
    xof.update(b"GNB-P2P-PQ-v3 fuzz seed ");
    xof.update(label.as_bytes());
    let mut out = vec![0u8; len];
    xof.finalize_xof().read(&mut out);
    out
}

/// A byte string with the form of an ML-KEM-1024 encapsulation key: 1,024
/// coefficients below q = 3,329 (12 bits each), then a 32-byte seed.
fn mlkem_key(label: &str) -> Vec<u8> {
    let mut k = filler(label, v3::MLKEM1024_PK_SIZE);
    for c in k[..v3::MLKEM1024_PK_SIZE - 32].chunks_exact_mut(3) {
        let lo = (u16::from(c[0]) | (u16::from(c[1] & 0x0F) << 8)) % 3329;
        let hi = (u16::from(c[1] >> 4) | (u16::from(c[2]) << 4)) % 3329;
        c[0] = lo as u8;
        c[1] = (lo >> 8) as u8 | ((hi & 0x0F) as u8) << 4;
        c[2] = (hi >> 4) as u8;
    }
    assert!(gnb_secret::pq::mlkem_encapsulation_key_is_canonical(&k));
    k
}

/// A byte string with the form of an HQC-256 public key (the 3 bits above
/// its 57,637-bit vector clear).
fn hqc_key(label: &str) -> Vec<u8> {
    let mut k = filler(label, v3::HQC256_PK_SIZE);
    k[v3::HQC256_PK_SIZE - 1] &= 0x1F;
    k
}

/// A byte string with the form of an HQC-256 ciphertext (u is its first
/// 7,205 bytes).
fn hqc_ciphertext(label: &str) -> Vec<u8> {
    let mut c = filler(label, v3::HQC256_CT_SIZE);
    c[7204] &= 0x1F;
    c
}

fn arr32(label: &str) -> [u8; 32] {
    filler(label, 32).try_into().unwrap()
}

/// The canonical protobuf encoding of a fixed libp2p Ed25519 public key.
fn ed_key(seed: u8) -> Vec<u8> {
    libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public().encode_protobuf()
}

/// A fixed enveloped hybrid ML-DSA-65 ‖ Falcon-1024 public key.
fn pq_key(seed: u8) -> Vec<u8> {
    gnb::crypto::generate_keypair_from_seed(&[seed; 64]).expect("seeded keygen").0
}

fn encode<T: serde::Serialize>(m: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(m, bincode::config::standard()).unwrap()
}

/// What a seed is for.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Init,
    Resp,
    Finish,
    Refused(&'static str),
}

/// The seeds, in file order, with the verdict each was built for.
fn seeds() -> Vec<(Vec<u8>, Verdict)> {
    let pq_i = pq_key(0x51);
    let pq_r = pq_key(0x52);
    let init = |offered: &[u8]| InitV3 {
        version: 3,
        offered: offered.to_vec(),
        mlkem_pk: mlkem_key("init/mlkem_pk"),
        hqc_pk: hqc_key("init/hqc_pk"),
        x25519_pk: arr32("init/x25519_pk"),
        ed_pk: ed_key(0x11),
        pq_pk: pq_i.clone(),
        nonce: arr32("init/nonce"),
    };
    let resp = || RespV3 {
        version: 3,
        offered: vec![3, 2],
        mlkem_ct: filler("resp/mlkem_ct", v3::MLKEM1024_CT_SIZE),
        hqc_ct: hqc_ciphertext("resp/hqc_ct"),
        x25519_pk: arr32("resp/x25519_pk"),
        ed_pk: ed_key(0x12),
        pq_pk: pq_r.clone(),
        nonce: arr32("resp/nonce"),
        ed_sig: filler("resp/ed_sig", v3::ED25519_SIG_SIZE),
        // The longest hybrid signature: the Resp is then as long as allowed
        // for a two-entry list.
        pq_sig: filler("resp/pq_sig", v3::PQ_SIG_MAX_SIZE),
    };
    let default_init = encode(&init(&[3, 2]));

    // The same Init with the length of `offered` written in three bytes
    // (0xFB, then a u16) instead of one: bincode decodes it, version 3
    // refuses it.
    let mut non_minimal = vec![default_init[0], 0xFB, 0x02, 0x00];
    non_minimal.extend_from_slice(&default_init[2..]);

    // The first ML-KEM coefficient set to q = 3,329 = 0xD01.
    let mut bad_modulus = init(&[3, 2]);
    bad_modulus.mlkem_pk[0] = 0x01;
    bad_modulus.mlkem_pk[1] = (bad_modulus.mlkem_pk[1] & 0xF0) | 0x0D;

    // A bit above the 57,637 bits of the HQC ciphertext's vector u.
    let mut bad_hqc_ct = resp();
    bad_hqc_ct.hqc_ct[7204] |= 0x80;

    // A version 2 message on the version 3 id: the first byte says so.
    let mut version_2 = vec![2u8];
    version_2.extend_from_slice(&filler("version 2 body", 64));

    vec![
        (default_init.clone(), Verdict::Init),
        (encode(&resp()), Verdict::Resp),
        (
            encode(&Finish { ed_sig: filler("finish/ed_sig", v3::ED25519_SIG_SIZE), pq_sig: filler("finish/pq_sig", 4_700) }),
            Verdict::Finish,
        ),
        (encode(&init(&[3])), Verdict::Init),
        (encode(&init(&[8, 7, 6, 5, 4, 3, 2, 1])), Verdict::Init),
        (default_init[..default_init.len() / 2].to_vec(), Verdict::Refused("truncated")),
        (non_minimal, Verdict::Refused("non-canonical length")),
        (encode(&bad_modulus), Verdict::Refused("ML-KEM coefficient not below q")),
        (encode(&bad_hqc_ct), Verdict::Refused("HQC ciphertext bit above its vector")),
        (version_2, Verdict::Refused("version 2")),
    ]
}

/// The body of the fuzz target (keep the two equal).
fn check(data: &[u8]) {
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
}

/// With `GNB_WRITE_FUZZ_SEEDS` set, (re)write every generated seed into the
/// corpus directory; returns whether it did. One writer at a time: the tests
/// of this file run in parallel and two of them read the directory.
fn write_seeds_if_asked(list: &[(Vec<u8>, Verdict)]) -> bool {
    static ONE_WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if std::env::var_os("GNB_WRITE_FUZZ_SEEDS").is_none() {
        return false;
    }
    let _guard = ONE_WRITER.lock().unwrap_or_else(|e| e.into_inner());
    let dir = corpus_dir();
    fs::create_dir_all(&dir).unwrap();
    for (i, (seed, _)) in list.iter().enumerate() {
        fs::write(dir.join(format!("seed_{i:04}_{}", seed.len())), seed).unwrap();
    }
    true
}

#[test]
fn committed_seeds_are_reproducible() {
    let dir = corpus_dir();
    let list = seeds();
    let written = write_seeds_if_asked(&list);
    for (i, (seed, _)) in list.iter().enumerate() {
        let path = dir.join(format!("seed_{i:04}_{}", seed.len()));
        let on_disk = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e} (GNB_WRITE_FUZZ_SEEDS=1 regenerates)", path.display()));
        assert_eq!(&on_disk, seed, "{} differs from its generator (just written: {written})", path.display());
    }
    // Corpus budget, as for every target: below 200 KB committed.
    let files: Vec<_> = fs::read_dir(&dir).expect("committed corpus").flatten().collect();
    let total: u64 = files.iter().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum();
    assert!(total < 200_000, "{TARGET} corpus is {total} bytes");
    assert!(files.len() >= list.len(), "every generated seed is committed");
}

#[test]
fn every_seed_gets_the_verdict_it_was_built_for() {
    let list = seeds();
    // The two largest messages a peer can send are in the corpus.
    assert_eq!(list[1].0.len(), v3::RESP_V3_MAX_SIZE as usize - 6, "Resp: longest signature, two-entry list");
    assert_eq!(list[4].0.len(), v3::INIT_V3_MAX_SIZE as usize, "Init: eight offered versions");
    for (i, (seed, verdict)) in list.iter().enumerate() {
        let (init, resp, fin) = (v3::parse_init(seed), v3::parse_resp(seed), v3::parse_finish(seed));
        let got = match (init.is_ok(), resp.is_ok(), fin.is_ok()) {
            (true, false, false) => Verdict::Init,
            (false, true, false) => Verdict::Resp,
            (false, false, true) => Verdict::Finish,
            (false, false, false) => Verdict::Refused("refused"),
            other => panic!("seed {i} is accepted as more than one message: {other:?}"),
        };
        match verdict {
            Verdict::Refused(why) => {
                assert_eq!(got, Verdict::Refused("refused"), "seed {i} ({why})");
                let (init_err, resp_err) = (init.err().unwrap(), resp.err().unwrap());
                match *why {
                    "truncated" => assert!(matches!(init_err, PqUpgradeError::Deserialize(_)), "{init_err:?}"),
                    "non-canonical length" => assert!(matches!(init_err, PqUpgradeError::NonCanonical), "{init_err:?}"),
                    "ML-KEM coefficient not below q" => assert!(matches!(init_err, PqUpgradeError::BadKemPk), "{init_err:?}"),
                    "HQC ciphertext bit above its vector" => assert!(matches!(resp_err, PqUpgradeError::BadHqcCt), "{resp_err:?}"),
                    "version 2" => {
                        assert!(matches!(init_err, PqUpgradeError::UnsupportedVersion(2)), "{init_err:?}");
                        assert!(matches!(resp_err, PqUpgradeError::UnsupportedVersion(2)), "{resp_err:?}");
                    }
                    other => panic!("unknown reason {other}"),
                }
            }
            accepted => assert_eq!(&got, accepted, "seed {i}"),
        }
    }
}

#[test]
fn corpus_floor_pq_handshake_v3_decode() {
    let list = seeds();
    write_seeds_if_asked(&list);
    let mut inputs: Vec<(String, Vec<u8>)> = list.into_iter().map(|(s, _)| ("generated".to_string(), s)).collect();
    for e in fs::read_dir(corpus_dir()).expect("committed corpus").flatten() {
        inputs.push((e.file_name().to_string_lossy().into_owned(), fs::read(e.path()).unwrap()));
    }
    assert!(inputs.len() >= 20, "generated and committed seeds");
    for (name, data) in inputs {
        let r = catch_unwind(AssertUnwindSafe(|| check(&data)));
        assert!(r.is_ok(), "{TARGET}/{name}: the target's body panicked");
    }
}
