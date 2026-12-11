//! Suite 0x0004: the official NIST ACVP SLH-DSA-SHAKE-256s vectors (FIPS 205)
//! against the cold suite's SLH-DSA component (`crypto::slhdsa::shake256s`,
//! the pinned `fips205` crate). See vectors/ACVP-SLHDSA-PROVENANCE.md for the
//! exact source and scope. The SHAKE-128s counterpart is `acvp_slhdsa.rs`.
//!
//! * keyGen (10 cases): `shake256s::keypair_from_seeds_into` (FIPS 205
//!   Algorithm 18) reproduces every official key pair, byte for byte.
//! * sigGen, pure external interface (14 cases, deterministic and hedged,
//!   with contexts): `shake256s::sign_with_context_and_randomness`
//!   (Algorithm 22) reproduces every official signature (compared by
//!   SHA-256), and `shake256s::verify_with_context` accepts it.
//! * sigGen, internal interface (14 cases): the dependency's
//!   `slh_sign_internal` (Algorithm 19) reproduces every official signature.
//! * sigVer, pure external interface (14 cases, 2 valid): the production
//!   verifier gives every official verdict, wrong lengths included.
//! * sigVer, internal interface (14 cases): the dependency's
//!   `slh_verify_internal` gives every official verdict.
//!
//! The consensus verifier is `shake256s::verify` (empty context). The
//! official empty-context signatures (sigGen tcId 256 and 569) are checked
//! through it; every positive with a non-empty context must be REJECTED by it
//! (the context is bound), and so must the one official empty-context
//! negative (sigVer tcId 393, a modified FORS signature). Unlike the
//! SHAKE-128s set, NIST's two valid pure sigVer cases of this parameter set
//! (tcId 399 and 405) both carry a context, so no sigVer positive reaches the
//! empty-context verifier; the sigGen signatures do.

use gnb_crypto::crypto::slhdsa::shake256s as slhdsa;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("vectors/acvp-slhdsa-shake256s.json");
const FIXTURE_SHA256: &str = "ab19a4be8b2b8ce9bb542c0a5d857e925d1191a81b2358f93c93bb39709419f3";

fn fixture() -> Value {
    assert_eq!(hex::encode(Sha256::digest(FIXTURE)), FIXTURE_SHA256, "the vendored ACVP fixture was edited");
    let v: Value = serde_json::from_slice(FIXTURE).unwrap();
    assert_eq!(v["parameterSet"], "SLH-DSA-SHAKE-256s");
    assert_eq!(v["source"], "usnistgov/ACVP-Server@975de31eb83d87039ec88934fdc47d8c312b892d");
    v
}

fn cases(mode: &str) -> Vec<Value> {
    fixture()[mode].as_array().unwrap().clone()
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap_or("")).unwrap()
}

#[test]
fn keygen_reproduces_every_official_key_pair() {
    let cases = cases("keyGen");
    assert_eq!(cases.len(), 10);
    for case in cases {
        let mut pk = [0u8; slhdsa::PUBLIC_KEY_LEN];
        let mut sk = [0u8; slhdsa::SECRET_KEY_LEN];
        slhdsa::keypair_from_seeds_into(
            &bytes(&case, "skSeed"), &bytes(&case, "skPrf"), &bytes(&case, "pkSeed"), &mut pk, &mut sk,
        ).unwrap();
        assert_eq!(pk.to_vec(), bytes(&case, "pk"), "ACVP keyGen tcId {} (pk)", case["tcId"]);
        assert_eq!(sk.to_vec(), bytes(&case, "sk"), "ACVP keyGen tcId {} (sk)", case["tcId"]);
    }
}

#[test]
fn pure_signing_reproduces_every_official_signature() {
    let pure: Vec<Value> = cases("sigGen").into_iter()
        .filter(|c| c["signatureInterface"] == "external" && c["preHash"] == "pure").collect();
    assert_eq!(pure.len(), 14);
    let mut empty_context = Vec::new();
    for case in pure {
        let (sk, pk) = (bytes(&case, "sk"), bytes(&case, "pk"));
        let (msg, ctx) = (bytes(&case, "message"), bytes(&case, "context"));
        let opt_rand = if case["deterministic"] == true {
            pk[..slhdsa::N].to_vec() // FIPS 205: the deterministic variant signs with PK.seed
        } else {
            bytes(&case, "additionalRandomness")
        };
        assert_eq!(opt_rand.len(), 32);
        let sig = slhdsa::sign_with_context_and_randomness(&sk, &msg, &ctx, &opt_rand).unwrap();
        assert_eq!(sig.len(), case["signatureLen"].as_u64().unwrap() as usize);
        assert_eq!(sig.len(), 29_792);
        assert_eq!(hex::encode(Sha256::digest(&sig)), case["signatureSha256"].as_str().unwrap(),
            "ACVP sigGen tcId {}", case["tcId"]);
        assert!(slhdsa::verify_with_context(&pk, &msg, &sig, &ctx), "tcId {}", case["tcId"]);
        if ctx.is_empty() {
            empty_context.push(case["tcId"].as_u64().unwrap());
            assert!(slhdsa::verify(&pk, &msg, &sig), "consensus verifier, tcId {}", case["tcId"]);
        } else {
            assert!(!slhdsa::verify(&pk, &msg, &sig), "the empty-context verifier must reject tcId {}", case["tcId"]);
        }
    }
    assert_eq!(empty_context, [256, 569], "tcId 256 (deterministic) and 569 (hedged)");
}

/// A rand_core 0.6 RNG that yields one fixed buffer (the vector's
/// `additionalRandomness`).
struct Fixed(Vec<u8>);
impl rand_core_06::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 { unimplemented!() }
    fn next_u64(&mut self) -> u64 { unimplemented!() }
    fn fill_bytes(&mut self, dest: &mut [u8]) { self.try_fill_bytes(dest).unwrap() }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}
impl rand_core_06::CryptoRng for Fixed {}

#[test]
#[allow(deprecated)] // fips205 exposes the internal interface only for these NIST vectors
fn internal_signing_reproduces_every_official_signature() {
    use fips205::slh_dsa_shake_256s::PrivateKey;
    use fips205::traits::{SerDes, Signer};
    let internal: Vec<Value> = cases("sigGen").into_iter()
        .filter(|c| c["signatureInterface"] == "internal").collect();
    assert_eq!(internal.len(), 14);
    for case in internal {
        let sk = PrivateKey::try_from_bytes(&bytes(&case, "sk").try_into().unwrap()).unwrap();
        let hedged = case["deterministic"] == false;
        let mut rng = Fixed(if hedged { bytes(&case, "additionalRandomness") } else { vec![0; 32] });
        let sig = sk._test_only_raw_sign(&mut rng, &bytes(&case, "message"), hedged).unwrap();
        assert_eq!(hex::encode(Sha256::digest(sig)), case["signatureSha256"].as_str().unwrap(),
            "ACVP internal sigGen tcId {}", case["tcId"]);
    }
}

#[test]
fn pure_verification_gives_every_official_verdict() {
    let pure: Vec<Value> = cases("sigVer").into_iter()
        .filter(|c| c["signatureInterface"] == "external" && c["preHash"] == "pure").collect();
    assert_eq!(pure.len(), 14);
    assert_eq!(pure.iter().filter(|c| c["testPassed"] == true).count(), 2);
    let (mut wrong_length, mut empty_context) = (0, Vec::new());
    for case in pure {
        let (pk, msg, sig, ctx) = (bytes(&case, "pk"), bytes(&case, "message"), bytes(&case, "signature"), bytes(&case, "context"));
        let expected = case["testPassed"].as_bool().unwrap();
        if sig.len() != slhdsa::SIGNATURE_LEN {
            wrong_length += 1;
            assert!(!expected);
        }
        assert_eq!(slhdsa::verify_with_context(&pk, &msg, &sig, &ctx), expected, "ACVP sigVer tcId {}", case["tcId"]);
        if ctx.is_empty() {
            empty_context.push((case["tcId"].as_u64().unwrap(), expected));
            assert_eq!(slhdsa::verify(&pk, &msg, &sig), expected, "consensus verifier, tcId {}", case["tcId"]);
        } else {
            assert!(!slhdsa::verify(&pk, &msg, &sig), "the empty-context verifier must reject tcId {}", case["tcId"]);
        }
    }
    assert_eq!(wrong_length, 4, "two 29,793-byte and two 29,791-byte signatures");
    assert_eq!(empty_context, [(393, false)], "the one empty-context case of this set is a negative");
}

#[test]
#[allow(deprecated)]
fn internal_verification_gives_every_official_verdict() {
    use fips205::slh_dsa_shake_256s::{PublicKey, SIG_LEN};
    use fips205::traits::{SerDes, Verifier};
    let internal: Vec<Value> = cases("sigVer").into_iter()
        .filter(|c| c["signatureInterface"] == "internal").collect();
    assert_eq!(internal.len(), 14);
    let (mut valid, mut wrong_length) = (0, 0);
    for case in internal {
        let pk = PublicKey::try_from_bytes(&bytes(&case, "pk").try_into().unwrap()).unwrap();
        let sig = bytes(&case, "signature");
        let verdict = match <[u8; SIG_LEN]>::try_from(sig.as_slice()) {
            Ok(sig) => pk._test_only_raw_verify(&bytes(&case, "message"), &sig).unwrap(),
            Err(_) => {
                wrong_length += 1;
                false // FIPS 205 Algorithm 20, step 1: a wrong length is invalid
            }
        };
        valid += usize::from(verdict);
        assert_eq!(verdict, case["testPassed"].as_bool().unwrap(), "ACVP internal sigVer tcId {}", case["tcId"]);
    }
    assert_eq!((valid, wrong_length), (2, 4), "tcId 491 and 504 are valid; four have a wrong length");
}

/// The SHAKE-128s verifier refuses every official SHAKE-256s object and the
/// SHAKE-256s verifier every official SHAKE-128s one (wrong lengths, before
/// any hashing): the two parameter sets cannot be confused at this layer.
#[test]
fn official_objects_of_one_parameter_set_never_verify_under_the_other() {
    use gnb_crypto::crypto::slhdsa as small;
    let other: Value = serde_json::from_slice(include_bytes!("vectors/acvp-slhdsa-shake128s.json")).unwrap();
    assert_eq!(other["parameterSet"], "SLH-DSA-SHAKE-128s");
    let pure = |v: &[Value]| -> Vec<Value> {
        v.iter().filter(|c| c["signatureInterface"] == "external" && c["testPassed"] == true).cloned().collect()
    };
    let big_valid = pure(&cases("sigVer"));
    let small_valid = pure(other["sigVer"].as_array().unwrap());
    assert_eq!((big_valid.len(), small_valid.len()), (2, 2));
    for b in &big_valid {
        let (pk, msg, sig, ctx) = (bytes(b, "pk"), bytes(b, "message"), bytes(b, "signature"), bytes(b, "context"));
        assert!(slhdsa::verify_with_context(&pk, &msg, &sig, &ctx), "control");
        assert!(!small::verify_with_context(&pk, &msg, &sig, &ctx));
        assert!(!small::verify_with_context(&pk[..small::PUBLIC_KEY_LEN], &msg, &sig[..small::SIGNATURE_LEN], &ctx));
        for s in &small_valid {
            let (spk, ssig) = (bytes(s, "pk"), bytes(s, "signature"));
            assert!(!slhdsa::verify_with_context(&spk, &msg, &sig, &ctx));
            assert!(!slhdsa::verify_with_context(&pk, &msg, &ssig, &ctx));
            assert!(!small::verify_with_context(&spk, &msg, &sig, &ctx));
        }
    }
    for s in &small_valid {
        let (pk, msg, sig, ctx) = (bytes(s, "pk"), bytes(s, "message"), bytes(s, "signature"), bytes(s, "context"));
        assert!(small::verify_with_context(&pk, &msg, &sig, &ctx), "control");
        assert!(!slhdsa::verify_with_context(&pk, &msg, &sig, &ctx));
    }
}
