#![no_main]
//! Policy witnesses are canonical: anything the strict decoder accepts must
//! re-encode to exactly the same bytes (one witness byte string per signature
//! set), and decoding must never panic.
//!
//! P5-S: the same under the rules of the second hardening height
//! (conservative suite-0x0003 keys, 10 KiB signatures), which only widen
//! what decodes: whatever decodes under the earlier rules decodes to the same
//! value under them.
//!
//! Suite 0x0004: the same under the cold rules (cold suite-0x0004 keys,
//! 32 KiB signatures). The witness cap is not raised for them: the decoder
//! refuses a witness above it, so every accepted witness still fits the wire
//! format's `script_sig` cap (at most three cold signatures).
use libfuzzer_sys::fuzz_target;
use gnb::core::policy::{PolicyWitness, SpendPolicy};
use gnb::crypto::SuiteRules;

fuzz_target!(|data: &[u8]| {
    let legacy = PolicyWitness::decode(data);
    let hardening2 = PolicyWitness::decode_under(data, SuiteRules::HARDENING2);
    if let Ok(w) = &legacy {
        assert_eq!(w.encode(), data, "accepted witness must be canonical");
        assert!(w.encode().len() <= gnb::core::MAX_SCRIPT_SIG_LEN, "the decoder cap covers every witness");
        assert_eq!(hardening2.as_ref().ok(), Some(w), "the second hardening rules only widen decoding");
    }
    if let Ok(w) = &hardening2 {
        assert_eq!(w.encode(), data, "accepted witness must be canonical");
        assert!(w.encode().len() <= gnb::core::MAX_SCRIPT_SIG_LEN, "the decoder cap covers every witness");
    }
    let cold = PolicyWitness::decode_under(data, SuiteRules::COLD);
    if let Ok(w) = &hardening2 {
        assert_eq!(cold.as_ref().ok(), Some(w), "the cold rules only widen decoding");
    }
    if let Ok(w) = &cold {
        assert_eq!(w.encode(), data, "accepted witness must be canonical");
        assert!(w.encode().len() <= gnb::core::MAX_SCRIPT_SIG_LEN, "the decoder cap covers every witness");
        // Any suite-0x0004 signature is longer than its fixed SLH-DSA half.
        let cold_len = gnb::crypto::SUITE_HEADER_LEN + gnb::crypto::slhdsa::shake256s::SIGNATURE_LEN;
        let cold_signatures = w.signatures.iter().filter(|(_, s)| s.len() > cold_len).count();
        assert!(cold_signatures <= 3, "a witness holds at most three cold-sized signatures");
        if hardening2.is_err() {
            assert!(w.policy.pubkeys.iter().any(|k| gnb::crypto::is_cold_public_key(k)),
                "only a policy with a cold key is newly decodable");
        }
    }
    let legacy = SpendPolicy::decode(data);
    let hardening2 = SpendPolicy::decode_under(data, SuiteRules::HARDENING2);
    if let Ok(p) = &legacy {
        assert_eq!(p.encode(), data, "accepted policy must be canonical");
        assert_eq!(hardening2.as_ref().ok(), Some(p), "the second hardening rules only widen decoding");
    }
    if let Ok(p) = &hardening2 {
        assert_eq!(p.encode(), data, "accepted policy must be canonical");
    }
    let cold = SpendPolicy::decode_under(data, SuiteRules::COLD);
    if let Ok(p) = &hardening2 {
        assert_eq!(cold.as_ref().ok(), Some(p), "the cold rules only widen decoding");
    }
    if let Ok(p) = &cold {
        assert_eq!(p.encode(), data, "accepted policy must be canonical");
        if hardening2.is_err() {
            assert!(p.pubkeys.iter().any(|k| gnb::crypto::is_cold_public_key(k)),
                "only a policy with a cold key is newly decodable");
        }
    }
});
