//! Known answers for the key-encapsulation mechanisms of the node's P2P
//! handshake, as linked: ML-KEM-768 (handshake version 2), ML-KEM-1024 and
//! HQC-256 in its revision of 2023-04-30 (version 3). Sources, digests and
//! what each test does and does not show: `vectors/KEM-KAT-PROVENANCE.md`.
//!
//! * ML-KEM: NIST's ACVP sample vectors for FIPS 203 (an implementation
//!   independent of PQClean) for key generation, encapsulation,
//!   decapsulation and the encapsulation-key check, and the first
//!   known-answer case PQClean pins for each parameter set.
//! * HQC-256: the first known-answer case of the submission package, which
//!   is what PQClean pins (`META.yml`, `nistkat-sha256`). The fixture was
//!   produced by PQClean's own harness built against the C code of
//!   `pqcrypto-hqc` 0.2.2 (`scripts/pq-kem-kat.sh` rebuilds it).
//!
//! The file is empty unless gnb-secret is built with both KEM features
//! (`cargo test -p gnb-secret --features mlkem,hqc`; a workspace test run
//! enables them through the node).
#![cfg(all(feature = "mlkem", feature = "hqc"))]

use std::ffi::c_int;

use gnb_secret::pq::{self, PqError};
use gnb_secret::SecretBytes;
use serde_json::Value;
use sha2::{Digest, Sha256};

const ACVP: &[u8] = include_bytes!("vectors/acvp-mlkem-fips203.json");
const ACVP_SHA256: &str = "183a3bea1f70864c178bd3946ce4f99994366dc16a8a58c001ea4d53b271b976";
const MLKEM768_KAT: &[u8] = include_bytes!("vectors/mlkem768-kat-count0.rsp");
const MLKEM1024_KAT: &[u8] = include_bytes!("vectors/mlkem1024-kat-count0.rsp");
const HQC256_KAT: &[u8] = include_bytes!("vectors/hqc256-r4-20230430-kat-count0.rsp");
/// `nistkat-sha256` of PQClean's `crypto_kem/ml-kem-768/META.yml` and
/// `crypto_kem/ml-kem-1024/META.yml` as shipped in pqcrypto-mlkem 0.1.1.
const MLKEM768_KAT_SHA256: &str = "5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3";
const MLKEM1024_KAT_SHA256: &str = "f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6";

// The derandomized entry points of FIPS 203 (ML-KEM.KeyGen_internal and
// ML-KEM.Encaps_internal). PQClean compiles them into the same object as
// the functions gnb-secret calls; `pqcrypto-mlkem` does not declare them.
// Tests only: production code never chooses the randomness.
extern "C" {
    fn PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
    fn PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> c_int;
    fn PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
    fn PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> c_int;
}

/// One ML-KEM parameter set: its sizes and the functions under test.
struct MlKem {
    name: &'static str,
    pk: usize,
    sk: usize,
    ct: usize,
    keypair_derand: unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> c_int,
    enc_derand: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8) -> c_int,
    decapsulate: fn(&[u8], &[u8], &mut [u8]) -> Result<(), PqError>,
}

const MLKEM: [MlKem; 2] = [
    MlKem {
        name: "ML-KEM-768",
        pk: pq::MLKEM768_PUBLIC_KEY_BYTES,
        sk: pq::MLKEM768_SECRET_KEY_BYTES,
        ct: pq::MLKEM768_CIPHERTEXT_BYTES,
        keypair_derand: PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand,
        enc_derand: PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand,
        decapsulate: pq::mlkem768_decapsulate,
    },
    MlKem {
        name: "ML-KEM-1024",
        pk: pq::MLKEM1024_PUBLIC_KEY_BYTES,
        sk: pq::MLKEM1024_SECRET_KEY_BYTES,
        ct: pq::MLKEM1024_CIPHERTEXT_BYTES,
        keypair_derand: PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand,
        enc_derand: PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc_derand,
        decapsulate: pq::mlkem1024_decapsulate,
    },
];

fn acvp() -> Value {
    assert_eq!(hex::encode(Sha256::digest(ACVP)), ACVP_SHA256, "the reviewed ACVP extract");
    let doc: Value = serde_json::from_slice(ACVP).unwrap();
    assert_eq!(doc["revision"], "FIPS203");
    doc
}

fn cases(doc: &Value, set: &str, function: &str, expected: usize) -> Vec<Value> {
    let list = doc["parameterSets"][set][function].as_array().unwrap().clone();
    assert_eq!(list.len(), expected, "{set} {function}");
    list
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap_or_else(|| panic!("field {field}"))).unwrap()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// FIPS 203 ML-KEM.KeyGen_internal(d, z): the encapsulation and
/// decapsulation keys NIST's implementation derives from 25 seeds per
/// parameter set, byte for byte (compared by digest).
#[test]
fn mlkem_key_generation_matches_nist_acvp() {
    let doc = acvp();
    for kem in &MLKEM {
        for case in cases(&doc, kem.name, "keyGen", 25) {
            let mut coins = bytes(&case, "d");
            coins.extend_from_slice(&bytes(&case, "z"));
            assert_eq!(coins.len(), 64);
            let mut pk = vec![0u8; kem.pk];
            let mut sk = vec![0u8; kem.sk];
            // SAFETY: `pk` and `sk` are exclusively borrowed buffers of the
            // lengths PQClean writes; `coins` is readable for 64 bytes.
            let rc = unsafe { (kem.keypair_derand)(pk.as_mut_ptr(), sk.as_mut_ptr(), coins.as_ptr()) };
            assert_eq!(rc, 0);
            assert_eq!(sha256_hex(&pk), case["ekSha256"].as_str().unwrap(), "{} tcId {} ek", kem.name, case["tcId"]);
            assert_eq!(sha256_hex(&sk), case["dkSha256"].as_str().unwrap(), "{} tcId {} dk", kem.name, case["tcId"]);
            assert!(pq::mlkem_encapsulation_key_is_canonical(&pk));
        }
    }
}

/// FIPS 203 ML-KEM.Encaps_internal(ek, m): ciphertext (by digest) and
/// shared secret of 25 cases per parameter set.
#[test]
fn mlkem_encapsulation_matches_nist_acvp() {
    let doc = acvp();
    for kem in &MLKEM {
        for case in cases(&doc, kem.name, "encapsulation", 25) {
            let (ek, m) = (bytes(&case, "ek"), bytes(&case, "m"));
            assert_eq!((ek.len(), m.len()), (kem.pk, 32));
            let mut ct = vec![0u8; kem.ct];
            let mut ss = [0u8; 32];
            // SAFETY: `ct` and `ss` are exclusively borrowed buffers of the
            // lengths PQClean writes; `ek` is readable for the public-key
            // length and `m` for 32 bytes.
            let rc = unsafe { (kem.enc_derand)(ct.as_mut_ptr(), ss.as_mut_ptr(), ek.as_ptr(), m.as_ptr()) };
            assert_eq!(rc, 0);
            assert_eq!(sha256_hex(&ct), case["cSha256"].as_str().unwrap(), "{} tcId {} c", kem.name, case["tcId"]);
            assert_eq!(ss.to_vec(), bytes(&case, "k"), "{} tcId {} k", kem.name, case["tcId"]);
        }
    }
}

/// FIPS 203 ML-KEM.Decaps through the production functions
/// (`pq::mlkem768_decapsulate`, `pq::mlkem1024_decapsulate`), on secret
/// buffers: five valid ciphertexts and five modified ones per parameter set
/// (implicit rejection: NIST's expected value is the rejection secret).
#[test]
fn mlkem_decapsulation_matches_nist_acvp() {
    let doc = acvp();
    for kem in &MLKEM {
        let list = cases(&doc, kem.name, "decapsulation", 10);
        assert_eq!(list.iter().filter(|c| c["reason"] == "modified ciphertext").count(), 5);
        assert_eq!(list.iter().filter(|c| c["reason"] == "valid decapsulation").count(), 5);
        for case in list {
            let dk = SecretBytes::from_vec(bytes(&case, "dk"));
            let c = bytes(&case, "c");
            assert_eq!((dk.len(), c.len()), (kem.sk, kem.ct));
            let mut ss = SecretBytes::zeroed(32);
            (kem.decapsulate)(&dk, &c, &mut ss).unwrap();
            assert_eq!(ss.as_slice(), bytes(&case, "k").as_slice(), "{} tcId {} ({})", kem.name, case["tcId"], case["reason"]);
        }
    }
}

/// FIPS 203 section 7.2, encapsulation-key check: `pq::
/// mlkem_encapsulation_key_is_canonical` gives NIST's verdict on ten keys
/// per parameter set (five with a coefficient that is not below q), and the
/// encapsulation functions of both handshake versions (ML-KEM-768 in version
/// 2, ML-KEM-1024 in version 3) refuse the five bad ones of their parameter
/// set and accept the other five.
#[test]
fn mlkem_encapsulation_key_check_matches_nist_acvp() {
    let doc = acvp();
    for kem in &MLKEM {
        let list = cases(&doc, kem.name, "encapsulationKeyCheck", 10);
        assert_eq!(list.iter().filter(|c| c["testPassed"] == true).count(), 5);
        for case in list {
            let ek = bytes(&case, "ek");
            assert_eq!(ek.len(), kem.pk);
            let expected = case["testPassed"].as_bool().unwrap();
            assert_eq!(
                pq::mlkem_encapsulation_key_is_canonical(&ek),
                expected,
                "{} tcId {} ({})",
                kem.name,
                case["tcId"],
                case["reason"]
            );
            let mut ct = vec![0u8; kem.ct];
            let mut ss = SecretBytes::zeroed(32);
            let (verdict, what) = match kem.name {
                "ML-KEM-768" => (pq::mlkem768_encapsulate(&ek, &mut ct, &mut ss), "ML-KEM-768 public key"),
                "ML-KEM-1024" => (pq::mlkem1024_encapsulate(&ek, &mut ct, &mut ss), "ML-KEM-1024 public key"),
                other => panic!("no encapsulation function for {other}"),
            };
            if expected {
                assert_eq!(verdict, Ok(()), "{} tcId {}", kem.name, case["tcId"]);
            } else {
                assert_eq!(verdict, Err(PqError::BadEncoding { what }), "{} tcId {}", kem.name, case["tcId"]);
                assert!(ss.iter().all(|b| *b == 0) && ct.iter().all(|b| *b == 0), "nothing was computed");
            }
        }
    }
}

/// The six `name = HEX` lines of a NIST known-answer response.
struct Kat {
    seed: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn parse_kat(text: &[u8]) -> Kat {
    let text = std::str::from_utf8(text).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0], "count = 0");
    let field = |i: usize, name: &str| {
        let (key, value) = lines[i].split_once(" = ").unwrap();
        assert_eq!(key, name);
        hex::decode(value).unwrap()
    };
    Kat { seed: field(1, "seed"), pk: field(2, "pk"), sk: field(3, "sk"), ct: field(4, "ct"), ss: field(5, "ss") }
}

/// PQClean's known-answer case of each ML-KEM parameter set (the digest its
/// `META.yml` pins, which its CI compares with NIST's reference output):
/// the fixture has that digest, and the production decapsulation turns its
/// ciphertext and secret key into its shared secret.
#[test]
fn mlkem_known_answer_case_pinned_by_pqclean() {
    for (kem, text, digest) in [(&MLKEM[0], MLKEM768_KAT, MLKEM768_KAT_SHA256), (&MLKEM[1], MLKEM1024_KAT, MLKEM1024_KAT_SHA256)] {
        assert_eq!(sha256_hex(text), digest, "{} fixture", kem.name);
        let kat = parse_kat(text);
        assert_eq!((kat.seed.len(), kat.pk.len(), kat.sk.len(), kat.ct.len(), kat.ss.len()), (48, kem.pk, kem.sk, kem.ct, 32));
        let sk = SecretBytes::from_vec(kat.sk);
        let mut ss = SecretBytes::zeroed(32);
        (kem.decapsulate)(&sk, &kat.ct, &mut ss).unwrap();
        assert_eq!(ss.as_slice(), kat.ss.as_slice(), "{}", kem.name);
        // dk = dk_pke (384 k) || ek || H(ek) || z.
        let dk_pke = kem.pk - 32;
        assert_eq!(&sk[dk_pke..dk_pke + kem.pk], kat.pk.as_slice());
        assert!(pq::mlkem_encapsulation_key_is_canonical(&kat.pk));
        // A changed ciphertext yields another secret (implicit rejection).
        let mut bad = kat.ct.clone();
        bad[0] ^= 1;
        let mut other = SecretBytes::zeroed(32);
        (kem.decapsulate)(&sk, &bad, &mut other).unwrap();
        assert_ne!(other.as_slice(), kat.ss.as_slice());
    }
}

/// The first known-answer case of `hqc-submission_2023-04-30` for HQC-256,
/// the digest PQClean pins for the code `pqcrypto-hqc` 0.2.2 ships.
///
/// * The fixture has exactly that digest (`pq::HQC256_KAT_COUNT0_SHA256`).
/// * The production decapsulation turns its ciphertext and secret key into
///   its 64-byte shared secret (this exercises decoding, the re-encryption
///   and both hash functions of the linked code against the reference
///   answer; a mismatch anywhere is an explicit error).
/// * The parts of the answer that are copies of the harness's randomness are
///   recomputed with a second SHAKE-256 (RustCrypto `sha3`, not PQClean's
///   `fips202.c`): the harness draws SHAKE-256(seed || 0x01), and key
///   generation takes the secret seed (40 bytes), sigma (32) and the public
///   seed (40) from it, encapsulation the message (32) and the salt (16).
///
/// Key generation and encapsulation themselves cannot be replayed here (the
/// harness's generator cannot be put under the Rust wrappers' randomness
/// source); `scripts/pq-kem-kat.sh` rebuilds the whole case from the C
/// sources and compares digests.
#[test]
fn hqc256_known_answer_case_of_the_2023_04_30_submission() {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    assert_eq!(sha256_hex(HQC256_KAT), pq::HQC256_KAT_COUNT0_SHA256, "HQC-256 fixture");
    let kat = parse_kat(HQC256_KAT);
    assert_eq!(
        (kat.seed.len(), kat.pk.len(), kat.sk.len(), kat.ct.len(), kat.ss.len()),
        (48, pq::HQC256_PUBLIC_KEY_BYTES, pq::HQC256_SECRET_KEY_BYTES, pq::HQC256_CIPHERTEXT_BYTES, pq::HQC256_SHARED_SECRET_BYTES)
    );
    assert!(pq::hqc256_public_key_is_canonical(&kat.pk) && pq::hqc256_ciphertext_is_canonical(&kat.ct));

    let sk = SecretBytes::from_vec(kat.sk);
    let mut ss = SecretBytes::zeroed(pq::HQC256_SHARED_SECRET_BYTES);
    pq::hqc256_decapsulate(&sk, &kat.ct, &mut ss).unwrap();
    assert_eq!(ss.as_slice(), kat.ss.as_slice());
    assert_eq!(&sk[72..], kat.pk.as_slice(), "sk = seed || sigma || pk");

    let mut xof = sha3::Shake256::default();
    xof.update(&kat.seed);
    xof.update(&[1u8]);
    let mut stream = [0u8; 160];
    xof.finalize_xof().read(&mut stream);
    // The case's seed is itself the first 48 bytes the harness draws from
    // its fixed entropy input 00 01 .. 2f.
    let entropy: Vec<u8> = (0u8..48).collect();
    let mut first = sha3::Shake256::default();
    first.update(&entropy);
    first.update(&[1u8]);
    let mut seed = [0u8; 48];
    first.finalize_xof().read(&mut seed);
    assert_eq!(kat.seed, seed, "seed of case 0");
    assert_eq!(&sk[..40], &stream[..40], "secret seed");
    assert_eq!(&sk[40..72], &stream[40..72], "sigma");
    assert_eq!(&kat.pk[..40], &stream[72..112], "public seed");
    assert_eq!(&kat.ct[kat.ct.len() - 16..], &stream[144..160], "salt");

    // The reference ciphertext with one bit changed is refused.
    let mut bad = kat.ct.clone();
    bad[100] ^= 0x10;
    assert_eq!(
        pq::hqc256_decapsulate(&sk, &bad, &mut ss),
        Err(PqError::Failed { what: "HQC-256 decapsulation", code: -1 })
    );
    assert!(ss.iter().all(|b| *b == 0));
}

fn binary_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Only PQClean's `clean` HQC-256 is linked (the same tripwire gnb-crypto
/// has for Falcon-1024 and ML-DSA-65): `pqcrypto-hqc` 0.2.2 builds nothing
/// else; a later release that adds an AVX2 or AArch64 variant, enabled
/// anywhere in the workspace, fails here. `scripts/falcon-clean-guard.sh`
/// checks the feature graph as well.
#[test]
fn hqc256_only_the_clean_variant_is_linked() {
    let exe = std::env::current_exe().expect("current_exe");
    let image = std::fs::read(&exe).expect("read test executable");
    // Assembled at run time, so the needles are not literals of this binary.
    let symbol = |variant: &str| format!("PQCLEAN_{}{}_{}_crypto_kem", "HQC", "256", variant);
    let clean = symbol("CLEAN");
    assert!(
        binary_contains(&image, clean.as_bytes()),
        "control failed: `{clean}` not found in {}: symbol names are not observable in this binary, so the guard cannot run",
        exe.display()
    );
    for other in [symbol("AVX2"), symbol("AARCH64"), symbol("NEON")] {
        assert!(!binary_contains(&image, other.as_bytes()), "`{other}` is linked: only the clean HQC-256 may be");
    }
}
