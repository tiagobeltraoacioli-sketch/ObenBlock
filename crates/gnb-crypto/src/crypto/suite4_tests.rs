//! Suite 0x0004 (cold: SLH-DSA-SHAKE-256s AND Falcon-1024): layout, the
//! activation gate, the AND composition and its bindings in every direction,
//! canonical encodings, seeded derivation, secret hygiene.
//!
//! A cold signature takes seconds in a test build, so the tests share one
//! seeded key and one seeded signature ([`fixture`]) and make as few others
//! as their claims need.

use super::*;
use crate::core::activation::NEVER;

const C: SuiteRules = SuiteRules::COLD;
const H: SuiteRules = SuiteRules::HARDENING2;
const L: SuiteRules = SuiteRules::LEGACY;

/// The digest the shared fixture signs.
const DIGEST: [u8; 32] = [0x5A; 32];

const SLH_PK: usize = slhdsa::shake256s::PUBLIC_KEY_LEN;
const SLH_SK: usize = slhdsa::shake256s::SECRET_KEY_LEN;
const SLH_SIG: usize = slhdsa::shake256s::SIGNATURE_LEN;
/// Where the Falcon half of a cold signature starts.
const SPLIT: usize = SUITE_HEADER_LEN + SLH_SIG;

/// One seeded cold key pair and its seeded bound signature over [`DIGEST`]
/// (deterministic: the SLH-DSA `opt_rand` and the Falcon nonce come from the
/// seeded scope). A throwaway test key; the secret is kept as plain bytes so
/// the wipe test's accounting is not disturbed by a long-lived secret buffer.
struct Fixture {
    pk: Vec<u8>,
    sk: Vec<u8>,
    sig: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: std::sync::OnceLock<Fixture> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (pk, sk) = generate_cold_keypair_from_seed_secret(&[0x42; 32]).unwrap();
        let sig = pqcrypto_internals::with_seeded_rng_scope(&[0x43; 32], || sign_bound(&sk, &DIGEST)).unwrap();
        Fixture { pk, sk: sk.to_vec(), sig }
    })
}

/// A cold signature body from its two halves.
fn cold_sig(slh_half: &[u8], falcon_half: &[u8]) -> Vec<u8> {
    let mut body = slh_half.to_vec();
    body.extend_from_slice(falcon_half);
    wrap_envelope(SUITE_COLD, &body)
}

fn relabel(bytes: &[u8], suite: u16) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[2..4].copy_from_slice(&suite.to_le_bytes());
    out
}

#[test]
fn layout_lengths_and_suite_rules() {
    assert_eq!(SUITE_SLHDSA256S_FALCON1024, 4);
    assert_eq!(SUITE_COLD, 4);
    assert_eq!(SUITE_CONSERVATIVE, 3, "SUITE_CONSERVATIVE keeps meaning suite 0x0003");
    assert_eq!((SLH_PK, SLH_SK, SLH_SIG), (64, 128, 29_792));
    assert_eq!(COLD_PUBLIC_KEY_LEN, 1_861);
    assert_eq!(COLD_SECRET_KEY_LEN, 2_437);
    assert_eq!(COLD_MAX_SIGNATURE_LEN, 31_258);
    assert_eq!(COLD_PUBLIC_KEY_LEN, 4 + 64 + FALCON_PUBKEY_LEN);
    assert_eq!(COLD_SECRET_KEY_LEN, 4 + 128 + FALCON_SECRET_LEN);
    assert_eq!(max_signature_len_for_suite(4), Some(31_258));
    assert_eq!(max_signature_len_for_suite(3), Some(9_322));
    assert_eq!(max_signature_len_for_suite(1), Some(max_signature_len()));
    assert_eq!(max_signature_len_for_suite(2), Some(3_313));
    assert_eq!(max_signature_len_for_suite(5), None);
    assert_eq!(COMPONENT_SLHDSA_SHAKE256S, 0x04);
    assert_eq!((COMPONENT_MLDSA65, COMPONENT_FALCON1024, COMPONENT_SLHDSA_SHAKE128S), (1, 2, 3));
    // The key encodings of the four suites have pairwise distinct lengths
    // (length classifies a key before its envelope is read).
    let lens = [HYBRID_PUBLIC_KEY_LEN, legacy_hybrid_pubkey_len(), SUITE_HEADER_LEN + MLDSA_PUBKEY_LEN,
                CONSERVATIVE_PUBLIC_KEY_LEN, COLD_PUBLIC_KEY_LEN];
    for i in 0..lens.len() {
        for j in i + 1..lens.len() {
            assert_ne!(lens[i], lens[j]);
        }
    }

    // The three rule sets and their cache tags (0 and 1 are the tags of the
    // releases before suite 0x0004).
    assert!(!L.conservative_suite() && !L.cold_suite());
    assert!(H.conservative_suite() && !H.cold_suite());
    assert!(C.conservative_suite() && C.cold_suite());
    assert_eq!((L.tag(), H.tag(), C.tag()), (0, 1, 3));
    assert_eq!(SuiteRules::WIDEST, C);

    // `at_gates`: the suite needs BOTH heights, inclusive.
    assert_eq!(SuiteRules::at_gates(99, 100, 200), L);
    assert_eq!(SuiteRules::at_gates(100, 100, 200), H);
    assert_eq!(SuiteRules::at_gates(199, 100, 200), H);
    assert_eq!(SuiteRules::at_gates(200, 100, 200), C);
    assert_eq!(SuiteRules::at_gates(0, 0, 0), C);
    assert_eq!(SuiteRules::at_gates(u64::MAX - 1, 0, NEVER), H);
    assert_eq!(SuiteRules::at_gates(u64::MAX - 1, NEVER, 0), L, "never without the second hardening rules");
    // A suite-0x0004 height BELOW the second hardening height opens nothing early.
    assert_eq!(SuiteRules::at_gates(50, 100, 10), L);
    assert_eq!(SuiteRules::at_gates(99, 100, 10), L);
    assert_eq!(SuiteRules::at_gates(100, 100, 10), C);
    // With the suite never scheduled `at_gates` is `at`, at every height.
    for h2 in [0, 1, 100, NEVER] {
        for height in [0, 1, 99, 100, 101, u64::MAX - 1, u64::MAX] {
            assert_eq!(SuiteRules::at_gates(height, h2, NEVER), SuiteRules::at(height, h2));
            assert!(!SuiteRules::at(height, h2).cold_suite());
        }
    }

    // Producers: refuse below, allow at/after; never through the two-height form.
    let cold = KeySuite::Cold;
    assert_eq!(cold.id(), 4);
    assert_eq!(cold.name(), "cold");
    assert_eq!(KeySuite::ALL.map(KeySuite::id), [1, 3, 4]);
    for (text, suite) in [("cold", cold), ("COLD", cold), ("0x0004", cold), ("4", cold),
                          ("conservative", KeySuite::Conservative), ("0x0003", KeySuite::Conservative),
                          ("hybrid", KeySuite::Hybrid), ("0x0001", KeySuite::Hybrid)] {
        assert_eq!(KeySuite::parse(text), Ok(suite), "{text}");
    }
    for text in ["0x0002", "2", "5", "0x0005", "slh", ""] {
        assert!(KeySuite::parse(text).is_err(), "{text}");
    }
    assert!(cold.check_allowed_at_gates(199, 100, 200).unwrap_err().contains("height 200"));
    assert!(cold.check_allowed_at_gates(200, 100, 200).is_ok());
    assert!(cold.check_allowed_at_gates(99, 100, 10).unwrap_err().contains("height 100"));
    assert!(cold.check_allowed_at_gates(100, 100, 10).is_ok());
    let err = cold.check_allowed_at_gates(5, 0, NEVER).unwrap_err();
    assert!(err.contains("suite 0x0004 is not scheduled"), "{err}");
    let err = cold.check_allowed_at_gates(5, NEVER, 0).unwrap_err();
    assert!(err.contains("second hardening upgrade is not scheduled"), "{err}");
    assert!(cold.check_allowed_at(u64::MAX - 1, 0).is_err(), "the two-height form never allows suite 0x0004");
    // The other suites answer through the new form exactly as through the old.
    for (height, h2) in [(99, 100), (100, 100), (5, NEVER), (0, 0)] {
        for s4 in [0, 50, NEVER] {
            assert_eq!(KeySuite::Conservative.check_allowed_at_gates(height, h2, s4),
                       KeySuite::Conservative.check_allowed_at(height, h2));
            assert_eq!(KeySuite::Hybrid.check_allowed_at_gates(height, h2, s4), Ok(()));
        }
    }

    // Producers size fees by the key's exact length.
    assert_eq!(max_signature_len_for_public_key_len(COLD_PUBLIC_KEY_LEN), 31_258);
    assert_eq!(max_signature_len_for_public_key_len(COLD_PUBLIC_KEY_LEN + 1), max_signature_len());
    assert_eq!(max_signature_len_for_public_key_len(COLD_PUBLIC_KEY_LEN - 1), max_signature_len());
    assert_eq!(max_signature_len_for_public_key_len(CONSERVATIVE_PUBLIC_KEY_LEN), 9_322);
    assert_eq!(max_signature_len_for_public_key_len(HYBRID_PUBLIC_KEY_LEN), max_signature_len());
}

/// The schedule the producers read: every chain of this build except
/// ObenBlock regtest refuses a cold key (GnB never schedules the suite,
/// ObenBlock mainnet not yet).
#[test]
fn the_build_schedules_suite4_on_regtest_only() {
    use crate::core::ChainId;
    for chain in [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet] {
        let err = KeySuite::Cold.check_scheduled_on(chain).unwrap_err();
        assert!(err.contains("not scheduled"), "{chain:?}: {err}");
        assert!(KeySuite::Cold.check_allowed_on(u64::MAX - 1, chain).is_err());
        assert!(KeySuite::Hybrid.check_scheduled_on(chain).is_ok());
    }
    assert!(KeySuite::Cold.check_scheduled_on(ChainId::ObenBlockRegtest).is_ok());
    assert!(KeySuite::Cold.check_allowed_on(0, ChainId::ObenBlockRegtest).is_ok());
    // The conservative suite is unaffected: where hardening 2 is scheduled.
    assert!(KeySuite::Conservative.check_scheduled_on(ChainId::Mainnet).is_err());
    for chain in [ChainId::Testnet, ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest] {
        assert!(KeySuite::Conservative.check_scheduled_on(chain).is_ok(), "{chain:?}");
    }
    // A scheduled height: refused below with the height, allowed from it.
    let _g = crate::core::activation_suite4::scoped_override(700);
    assert!(KeySuite::Cold.check_scheduled_on(ChainId::ObenBlockMainnet).is_ok());
    assert!(KeySuite::Cold.check_allowed_on(699, ChainId::ObenBlockMainnet).unwrap_err().contains("height 700"));
    assert!(KeySuite::Cold.check_allowed_on(700, ChainId::ObenBlockMainnet).is_ok());
    // GnB mainnet still has no second hardening height: never.
    assert!(KeySuite::Cold.check_scheduled_on(ChainId::Mainnet).is_err());
}

/// A wallet signs only with a key of an exact encoding: an envelope naming
/// suite 0x0004 with a body of another length is not a cold key.
#[test]
fn key_suite_of_public_key_requires_the_exact_encoding() {
    let pk = &fixture().pk;
    assert_eq!(KeySuite::of_public_key(pk), Some(KeySuite::Cold));
    assert!(is_cold_public_key(pk) && !is_conservative_public_key(pk) && !is_hybrid_public_key(pk));
    assert_eq!(KeySuite::of_public_key(&pk[..pk.len() - 1]), None);
    let mut long = pk.clone();
    long.push(0);
    assert_eq!(KeySuite::of_public_key(&long), None);
    assert_eq!(KeySuite::of_public_key(&pk[SUITE_HEADER_LEN..]), None, "no raw form");
    assert_eq!(KeySuite::of_public_key(&wrap_envelope(SUITE_COLD, &[7u8; 100])), None);
    // A conservative-length body under the cold label, and the reverse.
    assert_eq!(KeySuite::of_public_key(&wrap_envelope(SUITE_COLD, &[7u8; CONSERVATIVE_PUBLIC_KEY_LEN - 4])), None);
    assert_eq!(KeySuite::of_public_key(&wrap_envelope(SUITE_CONSERVATIVE, &[7u8; COLD_PUBLIC_KEY_LEN - 4])), None);
    assert_eq!(KeySuite::of_public_key(&relabel(pk, SUITE_CONSERVATIVE)), None);
    assert_eq!(KeySuite::of_public_key(&relabel(pk, SUITE_MLDSA65_FALCON1024)), None);
}

/// Golden vectors (docs/CONSENSUS.md, "Suite 0x0004"): the key from seed
/// `0x42 × 32` and its seeded bound signature are byte-stable (SLH-DSA is
/// integer hashing, Falcon the `clean` variant).
#[test]
fn golden_seeded_key_and_bound_signature_are_byte_stable() {
    let Fixture { pk, sk, sig } = fixture();
    assert_eq!(pk[..4], [0xB1, 0x0C, 0x04, 0x00]);
    assert_eq!(sk[..4], [0xB1, 0x0C, 0x04, 0x00]);
    assert_eq!(sig[..4], [0xB1, 0x0C, 0x04, 0x00]);
    assert_eq!((pk.len(), sk.len()), (COLD_PUBLIC_KEY_LEN, COLD_SECRET_KEY_LEN));
    assert!(sig.len() > SPLIT && sig.len() <= COLD_MAX_SIGNATURE_LEN);
    // The SLH-DSA secret key (SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root) ends
    // with the SLH-DSA public key.
    assert_eq!(&sk[4 + 64..4 + 128], &pk[4..4 + 64]);
    let h = |b: &[u8]| hex::encode(Sha3_256::digest(b));
    // Shown when the test fails: the values a reviewed change would pin.
    println!("cold golden values: pk {} sig {} slh_pk {}", h(pk), h(sig), hex::encode(&pk[4..68]));
    assert_eq!(h(pk), GOLDEN_COLD_PK_SHA3, "seeded cold public key moved");
    assert_eq!(h(sig), GOLDEN_COLD_SIG_SHA3, "seeded cold bound signature moved");
    assert_eq!(hex::encode(&pk[4..68]), GOLDEN_COLD_SLH_PK);
    assert!(verify_bound_under(pk, &DIGEST, sig, C));
    // The suites of earlier releases are where they were: the same seed
    // still gives the conservative key of `conservative_suite_tests`.
    let (cpk, _) = generate_conservative_keypair_from_seed_secret(&[0x42; 32]).unwrap();
    assert_eq!(h(&cpk), super::conservative_suite_tests::GOLDEN_CONSERVATIVE_PK_SHA3);
}

const GOLDEN_COLD_PK_SHA3: &str = "1cbbc86d060a905a8104976f81f601772e645858af5a419b8d2278203df0eaff";
const GOLDEN_COLD_SIG_SHA3: &str = "f8405c53f3d8e786d20a628a2f5306a49548c924c78fb9349fd1cc3cc26716f1";
const GOLDEN_COLD_SLH_PK: &str = "2eb5be81812d000662f13d6e8e674aaa124c7cef31abe66e9cefec86013b65b0deda1e89b21a81edc2cd2569636f5cce1cf440cba2051a389ca21b1d4ac25e94";

/// One seed, three suites, three independent keys: the derivations hash
/// different domain tags and share no SLH-DSA seed and no Falcon key.
#[test]
fn seeded_derivations_share_no_key_material() {
    let seed = [0x42u8; 32];
    let (kpk, ksk) = (fixture().pk.clone(), fixture().sk.clone());
    let (cpk, csk) = generate_conservative_keypair_from_seed_secret(&seed).unwrap();
    let (hpk, hsk) = generate_keypair_from_seed_secret(&seed).unwrap();
    // The derived seeds differ from each other and from the wallet seed.
    assert_ne!(*cold_seed(&seed), *conservative_seed(&seed));
    assert_ne!(*cold_seed(&seed), seed);
    assert_eq!(*cold_seed(&seed), {
        let mut h = Sha3_256::new();
        h.update(b"GNB-SUITE-0004/keygen-v1");
        h.update(seed);
        <[u8; 32]>::from(h.finalize())
    }, "the derivation is SHA3-256(tag ‖ seed[..32])");
    // Falcon: three different public and secret keys.
    let falcon_pks = [&kpk[4 + SLH_PK..], &cpk[4 + slhdsa::PUBLIC_KEY_LEN..], &hpk[4 + MLDSA_PUBKEY_LEN..]];
    let falcon_sks = [&ksk[4 + SLH_SK..], &csk[4 + slhdsa::SECRET_KEY_LEN..], &hsk[4 + MLDSA_SECRET_LEN..]];
    for i in 0..3 {
        assert_eq!(falcon_pks[i].len(), FALCON_PUBKEY_LEN);
        assert_eq!(falcon_sks[i].len(), FALCON_SECRET_LEN);
        for j in i + 1..3 {
            assert_ne!(falcon_pks[i], falcon_pks[j], "Falcon public keys {i} and {j}");
            assert_ne!(falcon_sks[i], falcon_sks[j], "Falcon secret keys {i} and {j}");
        }
    }
    // SLH-DSA: SK.seed, SK.prf, PK.seed and PK.root of the cold key (32
    // bytes each) against those of the conservative key (16 bytes each): no
    // conservative value is a prefix of the cold one.
    for part in 0..4 {
        let cold_part = &ksk[4 + 32 * part..4 + 32 * (part + 1)];
        let cons_part = &csk[4 + 16 * part..4 + 16 * (part + 1)];
        assert_ne!(&cold_part[..16], cons_part, "SLH-DSA secret key part {part}");
    }
    // Deterministic, seed-separating, and only the first 32 bytes matter
    // (as for the other suites).
    let (again, again_sk) = generate_cold_keypair_from_seed_secret(&seed).unwrap();
    assert_eq!((&again, again_sk.to_vec()), (&kpk, ksk.clone()));
    let mut long = seed.to_vec();
    long.extend_from_slice(&[0xEE; 32]);
    assert_eq!(generate_cold_keypair_from_seed_secret(&long).unwrap().0, kpk);
    let (other, _) = generate_cold_keypair_from_seed_secret(&[0x41; 32]).unwrap();
    assert_ne!(other, kpk);
    assert_ne!(&other[4..4 + SLH_PK], &kpk[4..4 + SLH_PK]);
    assert_ne!(&other[4 + SLH_PK..], &kpk[4 + SLH_PK..]);
    assert!(matches!(generate_cold_keypair_from_seed_secret(&[0x42; 31]), Err(CryptoError::InvalidKey(_))));
    // The suite-generic entry points reach the same derivation.
    let (generic, _) = generate_keypair_from_seed_for_suite_secret(KeySuite::Cold, &seed).unwrap();
    assert_eq!(generic, kpk);
    // A random key is a well-formed cold key that signs and verifies.
    let (rpk, _rsk) = generate_keypair_for_suite_secret(KeySuite::Cold).unwrap();
    assert!(is_cold_public_key(&rpk));
    assert_ne!(rpk, kpk);
}

#[test]
fn valid_from_the_suite4_height_only_and_never_through_the_unbound_verifiers() {
    let Fixture { pk, sk, sig } = fixture();
    assert!(verify_bound_under(pk, &DIGEST, sig, C));
    // Below the suite's height, under either earlier rule set: refused.
    assert!(!verify_bound_under(pk, &DIGEST, sig, H));
    assert!(!verify_bound_under(pk, &DIGEST, sig, L));
    assert!(!verify_bound(pk, &DIGEST, sig));
    assert!(!is_canonical_signature_encoding(sig));
    assert!(!is_canonical_signature_encoding_under(sig, H));
    assert!(is_canonical_signature_encoding_under(sig, C));
    assert_eq!(public_key_suite(pk), None);
    assert_eq!(public_key_suite_under(pk, L), None);
    assert_eq!(public_key_suite_under(pk, H), None);
    assert_eq!(public_key_suite_under(pk, C), Some(SUITE_COLD));
    // No unbound verifier knows the suite (sighash v2, messages, KES, ...).
    assert!(!verify(pk, &DIGEST, sig));
    assert!(!verify_canonical(pk, &DIGEST, sig));
    assert!(!verify_enveloped(pk, &DIGEST, sig));
    assert!(!verify_enveloped_canonical(pk, &DIGEST, sig));
    // The unbound signer refuses the suite, naming it.
    match sign(sk, b"message") {
        Err(CryptoError::InvalidKey(m)) => assert!(m.contains("0x0004"), "{m}"),
        other => panic!("the unbound signer accepted a cold key: {:?}", other.map(|s| s.len())),
    }
    // Another digest, another key.
    assert!(!verify_bound_under(pk, &[0x22; 32], sig, C));
    let (other, other_sk) = generate_cold_keypair_from_seed_secret(&[0x44; 32]).unwrap();
    assert!(!verify_bound_under(&other, &DIGEST, sig, C));
    // The checked bound signer: works for the key's own secret (one cold
    // signature), refuses a secret of another key.
    assert!(matches!(sign_bound_checked(&other_sk, pk, &DIGEST), Err(CryptoError::SignFailed(_))));
    let checked = sign_bound_checked(&other_sk, &other, &DIGEST).unwrap();
    assert!(verify_bound_under(&other, &DIGEST, &checked, C));
    assert!(!verify_bound_under(&other, &DIGEST, &checked, H));
    // Policy keys: hybrid at every height, conservative from hardening 2,
    // cold from the suite's height.
    assert!(!is_policy_key_under(pk, L) && !is_policy_key_under(pk, H) && is_policy_key_under(pk, C));
    let (hpk, _) = generate_keypair_from_seed_secret(&[0x45; 32]).unwrap();
    assert!(is_policy_key_under(&hpk, L) && is_policy_key_under(&hpk, H) && is_policy_key_under(&hpk, C));
    let (cpk, _) = generate_conservative_keypair_from_seed_secret(&[0x45; 32]).unwrap();
    assert!(!is_policy_key_under(&cpk, L) && is_policy_key_under(&cpk, H) && is_policy_key_under(&cpk, C));
}

/// Below the gate a suite-0x0004 key or signature gets EXACTLY the verdict
/// of an unknown suite: for the genuine cold objects and for several
/// malformations of them, every suite-aware function answers the same for
/// the bytes labelled 0x0004 as for the same bytes labelled 0x0005 or
/// 0xFFFF (suites no release knows), under both earlier rule sets.
#[test]
fn below_the_gate_suite4_is_refused_exactly_like_an_unknown_suite() {
    let Fixture { pk, sig, .. } = fixture();
    let keys: Vec<Vec<u8>> = vec![
        pk.clone(),
        pk[..pk.len() - 1].to_vec(),
        { let mut k = pk.clone(); k.push(0); k },
        wrap_envelope(SUITE_COLD, &[]),
        wrap_envelope(SUITE_COLD, &[9u8; CONSERVATIVE_PUBLIC_KEY_LEN - 4]),
        wrap_envelope(SUITE_COLD, &[9u8; HYBRID_PUBLIC_KEY_LEN - 4]),
    ];
    let sigs: Vec<Vec<u8>> = vec![
        sig.clone(),
        sig[..sig.len() - 1].to_vec(),
        sig[..SPLIT].to_vec(),
        wrap_envelope(SUITE_COLD, &[]),
        wrap_envelope(SUITE_COLD, &[9u8; 3_309 + 700]),
        wrap_envelope(SUITE_COLD, &[9u8; slhdsa::SIGNATURE_LEN + 700]),
    ];
    let mut compared = 0;
    for rules in [L, H] {
        for unknown in [0x0005u16, 0xFFFF, 0x0000] {
            for k in &keys {
                let u = relabel(k, unknown);
                assert_eq!(public_key_suite_under(k, rules), None);
                assert_eq!(public_key_suite_under(k, rules), public_key_suite_under(&u, rules));
                assert_eq!(is_policy_key_under(k, rules), is_policy_key_under(&u, rules));
                assert!(!is_policy_key_under(k, rules));
                assert_eq!(KeySuite::of_public_key(&u), None);
                for s in &sigs {
                    let us = relabel(s, unknown);
                    assert!(!is_canonical_signature_encoding_under(s, rules));
                    assert_eq!(is_canonical_signature_encoding_under(s, rules),
                               is_canonical_signature_encoding_under(&us, rules));
                    assert!(!verify_bound_under(k, &DIGEST, s, rules));
                    assert_eq!(verify_bound_under(k, &DIGEST, s, rules), verify_bound_under(&u, &DIGEST, &us, rules));
                    // Mixed labels too (a cold key with an unknown-suite
                    // signature, and the reverse).
                    assert!(!verify_bound_under(k, &DIGEST, &us, rules));
                    assert!(!verify_bound_under(&u, &DIGEST, s, rules));
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, 2 * 3 * 6 * 6);
    // And no SLH-DSA-SHAKE-256s verification ran for any of it.
    SLHDSA256S_VERIFICATION_CALLS.with(|n| n.set(0));
    assert!(!verify_bound_under(pk, &DIGEST, sig, H));
    assert!(!verify_bound_under(pk, &DIGEST, sig, L));
    assert_eq!(SLHDSA256S_VERIFICATION_CALLS.with(|n| n.get()), 0);
    // Under the open gate an unknown suite is still unknown.
    for unknown in [0x0005u16, 0xFFFF, 0x0000] {
        assert!(!verify_bound_under(&relabel(pk, unknown), &DIGEST, &relabel(sig, unknown), C));
        assert_eq!(public_key_suite_under(&relabel(pk, unknown), C), None);
        assert!(!is_canonical_signature_encoding_under(&relabel(sig, unknown), C));
    }
}

/// The open gate changes nothing for the suites of earlier releases: over a
/// corpus of hybrid (enveloped and raw key), ML-DSA-only and conservative
/// keys and signatures (valid, tampered, crossed), every suite-aware
/// function answers under `COLD` exactly what it answers under
/// `HARDENING2`. This is also why tooling may read under `WIDEST`.
#[test]
fn the_open_gate_changes_no_verdict_of_another_suite() {
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
    let digest = [0x71u8; 32];
    let (hpk, hsk) = generate_keypair_from_seed_secret(&[0x51; 32]).unwrap();
    let hsig = sign_bound(&hsk, &digest).unwrap();
    let (cpk, csk) = generate_conservative_keypair_from_seed_secret(&[0x52; 32]).unwrap();
    let csig = sign_bound(&csk, &digest).unwrap();
    let (mpk, msk) = pqcrypto_mldsa::mldsa65::keypair();
    let mpk = wrap_envelope(SUITE_MLDSA65_ONLY, mpk.as_bytes());
    let msig = wrap_envelope(SUITE_MLDSA65_ONLY, pqcrypto_mldsa::mldsa65::detached_sign(
        &bound_component_message(SUITE_MLDSA65_ONLY, COMPONENT_MLDSA65, &digest), &msk).as_bytes());
    let tamper = |s: &[u8]| { let mut t = s.to_vec(); let i = t.len() / 2; t[i] ^= 1; t };
    let keys: Vec<Vec<u8>> = vec![
        hpk.clone(), hpk[SUITE_HEADER_LEN..].to_vec(), cpk.clone(), mpk.clone(),
        relabel(&hpk, SUITE_CONSERVATIVE), relabel(&cpk, SUITE_MLDSA65_FALCON1024), tamper(&hpk), tamper(&cpk),
    ];
    let sigs: Vec<Vec<u8>> = vec![
        hsig.clone(), csig.clone(), msig.clone(), tamper(&hsig), tamper(&csig), tamper(&msig),
        relabel(&hsig, SUITE_CONSERVATIVE), relabel(&csig, SUITE_MLDSA65_FALCON1024),
        hsig[..hsig.len() - 1].to_vec(), { let mut s = csig.clone(); s.push(0); s }, Vec::new(),
    ];
    let mut accepted = 0;
    for k in &keys {
        assert_eq!(public_key_suite_under(k, C), public_key_suite_under(k, H));
        assert_eq!(is_policy_key_under(k, C), is_policy_key_under(k, H));
        for s in &sigs {
            assert_eq!(is_canonical_signature_encoding_under(s, C), is_canonical_signature_encoding_under(s, H));
            for d in [digest, [0x72u8; 32]] {
                let (under_c, under_h) = (verify_bound_under(k, &d, s, C), verify_bound_under(k, &d, s, H));
                assert_eq!(under_c, under_h);
                accepted += usize::from(under_c);
            }
        }
    }
    // The corpus has real accepts: hybrid (two key encodings), conservative, ML-DSA-only.
    assert_eq!(accepted, 4);
}

/// The AND composition: both halves must verify, each over its own message.
#[test]
fn both_components_must_verify_each_over_its_own_message() {
    let Fixture { pk, sk, sig } = fixture();
    let ssk = &sk[SUITE_HEADER_LEN..SUITE_HEADER_LEN + SLH_SK];
    let fsk = &sk[SUITE_HEADER_LEN + SLH_SK..];
    let (slh_half, falcon_half) = (&sig[SUITE_HEADER_LEN..SPLIT], &sig[SPLIT..]);
    let slh_msg = bound_component_message(SUITE_COLD, COMPONENT_SLHDSA_SHAKE256S, &DIGEST);
    let falcon_msg = bound_component_message(SUITE_COLD, COMPONENT_FALCON1024, &DIGEST);
    // The halves are exactly the two component signatures.
    assert!(slhdsa::shake256s::verify(&pk[4..4 + SLH_PK], &slh_msg, slh_half));
    assert!(falcon::verify_canonical(&pk[4 + SLH_PK..], &falcon_msg, falcon_half));
    // Tampering either component fails (in each part of the SLH-DSA
    // signature: R, FORS, the hypertree).
    for at in [0, 31, 32, 5_000, 10_591, 10_592, 20_000, SLH_SIG - 1] {
        let mut s = sig.clone();
        s[SUITE_HEADER_LEN + at] ^= 1;
        assert!(is_canonical_signature_encoding_under(&s, C));
        assert!(!verify_bound_under(pk, &DIGEST, &s, C), "SLH-DSA half tampered at {at}");
    }
    let mut s = sig.clone();
    s[SPLIT + 1] ^= 1; // the Falcon nonce
    assert!(!verify_bound_under(pk, &DIGEST, &s, C), "Falcon half tampered");
    // Either half alone is not enough: a valid half next to a half that is
    // valid for ANOTHER digest (a second seeded signature by the same key).
    let other_digest = [0x5Bu8; 32];
    let other = pqcrypto_internals::with_seeded_rng_scope(&[0x44; 32], || sign_bound(sk, &other_digest)).unwrap();
    assert!(verify_bound_under(pk, &other_digest, &other, C));
    let (other_slh, other_falcon) = (&other[SUITE_HEADER_LEN..SPLIT], &other[SPLIT..]);
    for (what, spliced) in [
        ("SLH-DSA of digest A with Falcon of digest B", cold_sig(slh_half, other_falcon)),
        ("SLH-DSA of digest B with Falcon of digest A", cold_sig(other_slh, falcon_half)),
    ] {
        assert!(is_canonical_signature_encoding_under(&spliced, C), "{what}");
        assert!(!verify_bound_under(pk, &DIGEST, &spliced, C), "{what}");
        assert!(!verify_bound_under(pk, &other_digest, &spliced, C), "{what}");
    }
    // A signature whose components signed the digest verbatim (the unbound
    // binding) does not verify.
    let falcon_unbound = falcon::sign(fsk, &DIGEST).unwrap();
    let slh_unbound = slhdsa::shake256s::sign(ssk, &DIGEST).unwrap();
    for (what, forged) in [
        ("both unbound", cold_sig(&slh_unbound, &falcon_unbound)),
        ("SLH-DSA unbound", cold_sig(&slh_unbound, falcon_half)),
        ("Falcon unbound", cold_sig(slh_half, &falcon_unbound)),
    ] {
        assert!(is_canonical_signature_encoding_under(&forged, C), "{what}");
        assert!(!verify_bound_under(pk, &DIGEST, &forged, C), "{what}");
    }
    // Swapped component messages (SLH-DSA over the Falcon message and the
    // reverse) fail.
    let slh_swapped = slhdsa::shake256s::sign(ssk, &falcon_msg).unwrap();
    let falcon_swapped = falcon::sign(fsk, &slh_msg).unwrap();
    assert!(!verify_bound_under(pk, &DIGEST, &cold_sig(&slh_swapped, &falcon_swapped), C));
    assert!(!verify_bound_under(pk, &DIGEST, &cold_sig(&slh_swapped, falcon_half), C));
    // The SLH-DSA half over the message of the OTHER SLH-DSA component id
    // (0x03, SHAKE-128s) under this suite, or of suite 0x0003: refused.
    for (what, msg) in [
        ("component 0x03 under suite 4", bound_component_message(SUITE_COLD, COMPONENT_SLHDSA_SHAKE128S, &DIGEST)),
        ("component 0x04 under suite 3", bound_component_message(SUITE_CONSERVATIVE, COMPONENT_SLHDSA_SHAKE256S, &DIGEST)),
    ] {
        let half = slhdsa::shake256s::sign(ssk, &msg).unwrap();
        assert!(slhdsa::shake256s::verify(&pk[4..4 + SLH_PK], &msg, &half), "control: {what}");
        assert!(!verify_bound_under(pk, &DIGEST, &cold_sig(&half, falcon_half), C), "{what}");
    }
    // The component messages are distinct per suite and component.
    let msgs = [
        bound_component_message(1, COMPONENT_MLDSA65, &DIGEST),
        bound_component_message(1, COMPONENT_FALCON1024, &DIGEST),
        bound_component_message(2, COMPONENT_MLDSA65, &DIGEST),
        bound_component_message(3, COMPONENT_FALCON1024, &DIGEST),
        bound_component_message(3, COMPONENT_SLHDSA_SHAKE128S, &DIGEST),
        bound_component_message(4, COMPONENT_FALCON1024, &DIGEST),
        bound_component_message(4, COMPONENT_SLHDSA_SHAKE256S, &DIGEST),
        bound_component_message(4, COMPONENT_SLHDSA_SHAKE128S, &DIGEST),
        bound_component_message(3, COMPONENT_SLHDSA_SHAKE256S, &DIGEST),
    ];
    for i in 0..msgs.len() {
        assert_eq!(msgs[i].len(), 47);
        for j in i + 1..msgs.len() {
            assert_ne!(msgs[i], msgs[j]);
        }
    }
    assert_eq!(&slh_msg[..12], b"GNB-TXSIG-v3");
    assert_eq!(slh_msg[12..15], [0x04, 0x00, 0x04]);
    assert_eq!(falcon_msg[12..15], [0x04, 0x00, 0x02]);
    assert_eq!(slh_msg[15..], DIGEST);
}

/// One Falcon-1024 key placed in a hybrid key, a conservative key AND a
/// cold key (a coordinator who copies a participant's Falcon key into keys
/// of other suites): a Falcon half made for one suite never fills the slot
/// of another, in every direction, because each component message names its
/// suite. The honest signature of each suite verifies (controls).
#[test]
fn a_shared_falcon_key_signature_does_not_cross_suites() {
    let digest = [0x41u8; 32];
    let (hpk, hsk) = generate_keypair_from_seed_secret(&[0x46; 32]).unwrap();
    let falcon_pk = &hpk[SUITE_HEADER_LEN + MLDSA_PUBKEY_LEN..];
    let falcon_sk = &hsk[SUITE_HEADER_LEN + MLDSA_SECRET_LEN..];
    let (slh128_pk, slh128_sk) = slhdsa::keypair_secret().unwrap();
    let (slh256_pk, slh256_sk) = slhdsa::shake256s::keypair_secret().unwrap();
    let key = |suite: u16, slh_pk: &[u8]| {
        let mut body = slh_pk.to_vec();
        body.extend_from_slice(falcon_pk);
        wrap_envelope(suite, &body)
    };
    let cpk3 = key(SUITE_CONSERVATIVE, &slh128_pk);
    let cpk4 = key(SUITE_COLD, &slh256_pk);
    assert!(is_conservative_public_key(&cpk3) && is_cold_public_key(&cpk4));
    let falcon_for = |suite: u16| falcon::sign(falcon_sk, &bound_component_message(suite, COMPONENT_FALCON1024, &digest)).unwrap();
    // The honest signature of each suite.
    let sig1 = sign_bound(&hsk, &digest).unwrap();
    let (mldsa_half, falcon1) = (&sig1[SUITE_HEADER_LEN..SUITE_HEADER_LEN + MLDSA_SIG_LEN], &sig1[SUITE_HEADER_LEN + MLDSA_SIG_LEN..]);
    let slh128_half = slhdsa::sign(&slh128_sk, &bound_component_message(3, COMPONENT_SLHDSA_SHAKE128S, &digest)).unwrap();
    let slh256_half = slhdsa::shake256s::sign(&slh256_sk, &bound_component_message(4, COMPONENT_SLHDSA_SHAKE256S, &digest)).unwrap();
    let (falcon3, falcon4) = (falcon_for(3), falcon_for(4));
    let join = |suite: u16, first: &[u8], falcon_half: &[u8]| {
        let mut body = first.to_vec();
        body.extend_from_slice(falcon_half);
        wrap_envelope(suite, &body)
    };
    let sig3 = join(3, &slh128_half, &falcon3);
    let sig4 = join(4, &slh256_half, &falcon4);
    assert!(verify_bound_under(&hpk, &digest, &sig1, C), "control: hybrid");
    assert!(verify_bound_under(&cpk3, &digest, &sig3, C), "control: conservative");
    assert!(verify_bound_under(&cpk4, &digest, &sig4, C), "control: cold");
    // INTO suite 4: the Falcon half of a suite-1 or suite-3 signature next
    // to a valid SLH-DSA-SHAKE-256s half.
    for (what, falcon_half) in [("suite 1", falcon1), ("suite 3", &falcon3[..])] {
        let forged = join(4, &slh256_half, falcon_half);
        assert!(is_canonical_signature_encoding_under(&forged, C), "{what}");
        assert!(!verify_bound_under(&cpk4, &digest, &forged, C), "a {what} Falcon component replayed into suite 4");
    }
    // OUT OF suite 4: its Falcon half next to a valid ML-DSA half (suite 1)
    // or a valid SLH-DSA-SHAKE-128s half (suite 3).
    let forged1 = join(1, mldsa_half, &falcon4);
    assert!(is_canonical_signature_encoding_under(&forged1, C));
    assert!(!verify_bound_under(&hpk, &digest, &forged1, C), "a suite-4 Falcon component replayed into suite 1");
    assert!(!verify_bound(&hpk, &digest, &forged1));
    let forged3 = join(3, &slh128_half, &falcon4);
    assert!(is_canonical_signature_encoding_under(&forged3, C));
    assert!(!verify_bound_under(&cpk3, &digest, &forged3, C), "a suite-4 Falcon component replayed into suite 3");
    assert!(!verify_bound_under(&cpk3, &digest, &forged3, H));
    // Between suites 1 and 3 nothing changed (the earlier test's claim, here
    // under the open gate).
    assert!(!verify_bound_under(&cpk3, &digest, &join(3, &slh128_half, falcon1), C));
    assert!(!verify_bound_under(&hpk, &digest, &join(1, mldsa_half, &falcon3), C));
    // Whole signatures never verify under a key of another suite, nor
    // relabelled.
    let all = [(&hpk, &sig1), (&cpk3, &sig3), (&cpk4, &sig4)];
    for (i, (k, _)) in all.iter().enumerate() {
        for (j, (_, s)) in all.iter().enumerate() {
            assert_eq!(verify_bound_under(k, &digest, s, C), i == j, "key {i}, signature {j}");
            for label in [1u16, 3, 4] {
                let relabelled = relabel(s, label);
                if &relabelled != *s {
                    assert!(!verify_bound_under(k, &digest, &relabelled, C), "key {i}, signature {j} as suite {label}");
                }
            }
        }
    }
}

/// The SLH-DSA half never crosses parameter sets: a SHAKE-256s signature
/// or key is not accepted where SHAKE-128s is expected, nor the reverse, at
/// the suite level (lengths and labels) and at the primitive level.
#[test]
fn the_slh_dsa_half_never_crosses_parameter_sets() {
    let Fixture { pk, sig, .. } = fixture();
    let digest = DIGEST;
    let (cpk, csk) = generate_conservative_keypair_from_seed_secret(&[0x42; 32]).unwrap();
    let csig = sign_bound(&csk, &digest).unwrap();
    assert!(verify_bound_under(&cpk, &digest, &csig, C), "control");
    let slh256_half = &sig[SUITE_HEADER_LEN..SPLIT];
    let slh128_half = &csig[SUITE_HEADER_LEN..SUITE_HEADER_LEN + slhdsa::SIGNATURE_LEN];
    let slh256_pk = &pk[4..4 + SLH_PK];
    let slh128_pk = &cpk[4..4 + slhdsa::PUBLIC_KEY_LEN];
    // Primitive level: neither verifier accepts the other set's signature
    // or key, whole or cut to its own lengths.
    let m4 = bound_component_message(4, COMPONENT_SLHDSA_SHAKE256S, &digest);
    let m3 = bound_component_message(3, COMPONENT_SLHDSA_SHAKE128S, &digest);
    assert!(!slhdsa::verify(slh128_pk, &m4, slh256_half));
    assert!(!slhdsa::verify(slh128_pk, &m4, &slh256_half[..slhdsa::SIGNATURE_LEN]));
    assert!(!slhdsa::verify(&slh256_pk[..32], &m4, &slh256_half[..slhdsa::SIGNATURE_LEN]));
    assert!(!slhdsa::verify(&slh256_pk[32..], &m4, &slh256_half[..slhdsa::SIGNATURE_LEN]));
    assert!(!slhdsa::verify(slh256_pk, &m4, slh256_half));
    assert!(!slhdsa::shake256s::verify(slh256_pk, &m3, slh128_half));
    assert!(!slhdsa::shake256s::verify(slh128_pk, &m3, slh128_half));
    let doubled_pk = [slh128_pk, slh128_pk].concat();
    let mut padded_sig = slh128_half.to_vec();
    padded_sig.resize(SLH_SIG, 0);
    assert!(!slhdsa::shake256s::verify(&doubled_pk, &m3, &padded_sig));
    assert!(!slhdsa::shake256s::verify(&doubled_pk, &m4, &padded_sig));
    // Suite level: a cold signature under the conservative key, a
    // conservative signature under the cold key, each also relabelled.
    for rules in [C, H, L] {
        assert!(!verify_bound_under(&cpk, &digest, sig, rules));
        assert!(!verify_bound_under(&cpk, &digest, &relabel(sig, 3), rules));
        assert!(!verify_bound_under(pk, &digest, &csig, rules));
        assert!(!verify_bound_under(pk, &digest, &relabel(&csig, 4), rules));
        assert!(!verify_bound_under(&relabel(pk, 3), &digest, &relabel(sig, 3), rules));
        assert!(!verify_bound_under(&relabel(&cpk, 4), &digest, &relabel(&csig, 4), rules));
    }
    // The relabelled forms are not even well-formed: lengths classify.
    assert!(!is_canonical_signature_encoding_under(&relabel(&csig, 4), C), "a 128s-sized body under label 4");
    assert_eq!(public_key_suite_under(&relabel(pk, 3), C), None);
    assert_eq!(public_key_suite_under(&relabel(&cpk, 4), C), None);
    // A cold key whose SLH-DSA slot holds a doubled SHAKE-128s key, with a
    // signature whose SLH-DSA slot holds the SHAKE-128s signature padded to
    // 29,792 bytes and a VALID suite-4 Falcon half: well-formed, refused.
    let falcon_pk = &cpk[4 + slhdsa::PUBLIC_KEY_LEN..];
    let falcon_sk = &csk[4 + slhdsa::SECRET_KEY_LEN..];
    let mut body = doubled_pk.clone();
    body.extend_from_slice(falcon_pk);
    let franken_pk = wrap_envelope(SUITE_COLD, &body);
    assert!(is_cold_public_key(&franken_pk));
    let falcon4 = falcon::sign(falcon_sk, &bound_component_message(4, COMPONENT_FALCON1024, &digest)).unwrap();
    let franken_sig = cold_sig(&padded_sig, &falcon4);
    assert!(is_canonical_signature_encoding_under(&franken_sig, C));
    SLHDSA256S_VERIFICATION_CALLS.with(|n| n.set(0));
    assert!(!verify_bound_under(&franken_pk, &digest, &franken_sig, C));
    assert_eq!(SLHDSA256S_VERIFICATION_CALLS.with(|n| n.get()), 1, "the Falcon half held; the SLH-DSA half decided");
}

/// Canonical encodings: exact lengths, compact Falcon, nothing after it.
#[test]
fn malformed_oversized_and_trailing_byte_encodings_are_refused() {
    let Fixture { pk, sig, .. } = fixture();
    let bad_sigs: Vec<(&str, Vec<u8>)> = vec![
        ("trailing byte", { let mut s = sig.clone(); s.push(0); s }),
        ("one byte short", sig[..sig.len() - 1].to_vec()),
        ("SLH-DSA half one byte short", { let mut s = sig[..SPLIT - 1].to_vec(); s.extend_from_slice(&sig[SPLIT..]); s }),
        ("SLH-DSA half one byte long", { let mut s = sig[..SPLIT].to_vec(); s.push(0); s.extend_from_slice(&sig[SPLIT..]); s }),
        ("no Falcon half", sig[..SPLIT].to_vec()),
        ("Falcon half only", wrap_envelope(SUITE_COLD, &sig[SPLIT..])),
        ("header only", sig[..SUITE_HEADER_LEN].to_vec()),
        ("empty", Vec::new()),
        ("Falcon half zero-padded to 1,280", { let mut s = sig.clone(); s.resize(SPLIT + falcon::padded_signature_len(), 0); s }),
        ("oversized", { let mut s = sig.clone(); s.resize(COLD_MAX_SIGNATURE_LEN + 1, 0); s }),
        ("relabelled 0x0001", relabel(sig, 1)),
        ("relabelled 0x0002", relabel(sig, 2)),
        ("relabelled 0x0003", relabel(sig, 3)),
        ("relabelled 0x0005", relabel(sig, 5)),
        ("wrong magic", { let mut s = sig.clone(); s[0] ^= 1; s }),
        ("no envelope", sig[SUITE_HEADER_LEN..].to_vec()),
        ("halves swapped", { let mut b = sig[SPLIT..].to_vec(); b.extend_from_slice(&sig[SUITE_HEADER_LEN..SPLIT]); wrap_envelope(SUITE_COLD, &b) }),
    ];
    for (what, s) in &bad_sigs {
        if s == sig {
            continue; // a compact half of exactly 1,280 bytes cannot be padded
        }
        assert!(!is_canonical_signature_encoding_under(s, C), "{what}");
        assert!(!verify_bound_under(pk, &DIGEST, s, C), "{what}");
    }
    let bad_keys: Vec<(&str, Vec<u8>)> = vec![
        ("trailing byte", { let mut k = pk.clone(); k.push(0); k }),
        ("one byte short", pk[..pk.len() - 1].to_vec()),
        ("no envelope (raw body)", pk[SUITE_HEADER_LEN..].to_vec()),
        ("relabelled 0x0001", relabel(pk, 1)),
        ("relabelled 0x0003", relabel(pk, 3)),
        ("relabelled 0x0005", relabel(pk, 5)),
        ("wrong magic", { let mut k = pk.clone(); k[1] ^= 1; k }),
        ("empty", Vec::new()),
    ];
    for (what, k) in &bad_keys {
        assert!(!is_cold_public_key(k), "{what}");
        assert_ne!(public_key_suite_under(k, C), Some(SUITE_COLD), "{what}");
        assert!(!verify_bound_under(k, &DIGEST, sig, C), "{what}");
        assert!(!is_policy_key_under(k, C), "{what}");
    }
    // A well-formed key with a damaged component is a well-formed key that
    // verifies nothing.
    for at in [4, 4 + 31, 4 + 32, 4 + 63, 4 + 64, pk.len() - 1] {
        let mut k = pk.clone();
        k[at] ^= 1;
        assert!(is_cold_public_key(&k));
        assert!(!verify_bound_under(&k, &DIGEST, sig, C), "key byte {at}");
    }
    assert!(verify_bound_under(pk, &DIGEST, sig, C), "control");
}

/// The signer refuses secret keys that are not exactly the enveloped cold
/// secret key.
#[test]
fn sign_bound_refuses_misshapen_cold_secret_keys() {
    let sk = &fixture().sk;
    let digest = [0x33u8; 32];
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("one byte short", sk[..sk.len() - 1].to_vec()),
        ("one byte long", { let mut s = sk.clone(); s.push(0); s }),
        ("no envelope", sk[SUITE_HEADER_LEN..].to_vec()),
        ("header only", sk[..SUITE_HEADER_LEN].to_vec()),
        ("relabelled 0x0003", relabel(sk, 3)),
        ("relabelled 0x0001", relabel(sk, 1)),
        ("relabelled 0x0005", relabel(sk, 5)),
        ("a conservative-sized body", wrap_envelope(SUITE_COLD, &[7u8; CONSERVATIVE_SECRET_KEY_LEN - 4])),
    ];
    for (what, s) in &bad {
        assert!(sign_bound(s, &digest).is_err(), "{what}");
    }
    // An SLH-DSA secret key that fails the FIPS 205 consistency check
    // (PK.root does not belong to SK.seed) is refused before signing.
    let mut inconsistent = sk.clone();
    inconsistent[SUITE_HEADER_LEN + SLH_SK - 1] ^= 1;
    assert!(sign_bound(&inconsistent, &digest).is_err());
}

#[test]
fn fuzz_cold_verification_never_panics() {
    let Fixture { pk, sig, .. } = fixture();
    let mut x = 0x5EED_0004_u64;
    let mut next = || { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as usize };
    for _ in 0..300 {
        let mut s = sig.clone();
        let mut k = pk.clone();
        match next() % 5 {
            0 => { let i = next() % s.len(); s[i] ^= (next() % 255 + 1) as u8; }
            1 => s.truncate(next() % (s.len() + 1)),
            2 => { let i = next() % k.len(); k[i] ^= (next() % 255 + 1) as u8; }
            3 => s.extend((0..next() % 64).map(|i| i as u8)),
            // A random SLH-DSA half behind the VALID Falcon half: the
            // expensive verifier runs on attacker bytes.
            _ => { for b in &mut s[SUITE_HEADER_LEN..SPLIT] { *b = next() as u8; } }
        }
        let rules = [C, H, L][next() % 3];
        let r = std::panic::catch_unwind(|| verify_bound_under(&k, &DIGEST, &s, rules));
        assert!(r.is_ok(), "verify_bound_under panicked");
        if s != *sig || k != *pk || rules != C {
            assert_eq!(r.ok(), Some(false), "a mutated object verified");
        }
    }
}

/// Cost order (the relay prices a cold signature by its SLH-DSA half): the
/// Falcon half is verified FIRST, and the SLH-DSA-SHAKE-256s verifier runs
/// only for a signature whose Falcon half is the key's own signature of this
/// digest.
#[test]
fn the_expensive_half_runs_only_after_the_falcon_half_verifies() {
    let Fixture { pk, sig, .. } = fixture();
    let calls = || SLHDSA256S_VERIFICATION_CALLS.with(|n| n.get());
    let reset = || SLHDSA256S_VERIFICATION_CALLS.with(|n| n.set(0));
    reset();
    assert!(verify_bound_under(pk, &DIGEST, sig, C));
    assert_eq!(calls(), 1);
    // Garbage SLH-DSA half, valid Falcon half: one (failing) verification.
    reset();
    let mut s = sig.clone();
    for b in &mut s[SUITE_HEADER_LEN..SPLIT] { *b = 0xA5; }
    assert!(!verify_bound_under(pk, &DIGEST, &s, C));
    assert_eq!(calls(), 1);
    // Anything that fails before or at the Falcon half: none.
    reset();
    let mut bad_falcon = sig.clone();
    bad_falcon[SPLIT + 1] ^= 1;
    assert!(!verify_bound_under(pk, &DIGEST, &bad_falcon, C));
    assert!(!verify_bound_under(pk, &[0x00; 32], sig, C), "another digest");
    let (other, _) = generate_cold_keypair_from_seed_secret(&[0x47; 32]).unwrap();
    assert!(!verify_bound_under(&other, &DIGEST, sig, C), "another key");
    assert!(!verify_bound_under(pk, &DIGEST, &sig[..sig.len() - 1], C));
    assert!(!verify_bound_under(pk, &DIGEST, sig, H), "closed gate");
    assert_eq!(calls(), 0);
    // And the conservative suite's counter is its own.
    SLHDSA_VERIFICATION_CALLS.with(|n| n.set(0));
    assert!(verify_bound_under(pk, &DIGEST, sig, C));
    assert_eq!(SLHDSA_VERIFICATION_CALLS.with(|n| n.get()), 0);
}

/// CRY-4: the cold secret key is secret memory and wiped on drop.
#[test]
fn cold_secret_key_is_wiped_on_drop() {
    let q = gnb_secret::test_support::Quarantine::start();
    let (pk, sk) = generate_cold_keypair_secret().unwrap();
    assert!(is_cold_public_key(&pk));
    assert_eq!(sk.len(), COLD_SECRET_KEY_LEN);
    drop(sk);
    assert!(q.all_released_zeroed(), "a dropped cold secret key left bytes behind");
}
