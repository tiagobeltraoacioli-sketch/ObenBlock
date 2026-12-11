//! Suite 0x0004 (cold: SLH-DSA-SHAKE-256s AND Falcon-1024): its measured
//! cost against suites 0x0001 and 0x0003, and every size limit a 31 kB
//! signature meets. The numbers of `docs/CONSENSUS.md` ("Suite 0x0004",
//! "Cost"), `docs/DESIGN-suite-0004.md` and the relay token price
//! (`node/src/mempool/relay.rs`, `COLD_VERIFY_TOKENS`) come from here.
//!
//! `measure_suite4_costs` prints the timings: medians of 21 runs (101 for
//! verification). Run it in a release build for production numbers:
//!
//! ```text
//! cargo test --release -p gnb-crypto --test suite4_cost -- --ignored --nocapture
//! ```
//!
//! (a dev build optimizes only some crypto packages and overstates the
//! hybrid verification about threefold). The tests that are not ignored
//! pin the size arithmetic to the constants of the code and bound the
//! verification time, so a regression fails CI instead of slowing block
//! validation unnoticed.

use std::time::{Duration, Instant};

use gnb_crypto::core::chain::Chain;
use gnb_crypto::core::{self, policy, tokenomics, Transaction, TxInput, TxOutput};
use gnb_crypto::crypto::{self, KeySuite, SuiteRules};

/// `(median, min, max)` of `n` timed runs of `f`.
fn timed<T>(n: usize, mut f: impl FnMut() -> T) -> (Duration, Duration, Duration) {
    let mut runs: Vec<Duration> = (0..n)
        .map(|_| {
            let start = Instant::now();
            std::hint::black_box(f());
            start.elapsed()
        })
        .collect();
    runs.sort();
    (runs[n / 2], runs[0], runs[n - 1])
}

/// Shortest canonical compact Falcon-1024 signature: one header byte, a
/// 40-byte nonce, and 1,024 coefficients of at least 9 bits each (sign, 7
/// low bits, a 1-bit unary terminator): 1 + 40 + 1,152 = 1,193 bytes. No
/// key, honest or not, has a shorter one: the encoding has no other form.
const FALCON_MIN_SIGNATURE_LEN: usize = 1 + 40 + (1024 * 9) / 8;

/// Longest and shortest cold signature.
const COLD_SIG_MAX: usize = crypto::COLD_MAX_SIGNATURE_LEN;
const COLD_SIG_MIN: usize = crypto::SUITE_HEADER_LEN + crypto::slhdsa::shake256s::SIGNATURE_LEN + FALCON_MIN_SIGNATURE_LEN;

/// A one-input transaction whose input carries a key-hash witness of a
/// `sig_len`-byte signature and a `pk_len`-byte key, with `outputs` key-hash
/// outputs. Only its size is used.
fn sized_tx(inputs: usize, sig_len: usize, pk_len: usize, outputs: usize) -> Transaction {
    Transaction {
        version: 3,
        inputs: (0..inputs)
            .map(|i| TxInput {
                prev_txid: [i as u8; 32],
                prev_index: 0,
                script_sig: Transaction::build_script_sig(&vec![0u8; sig_len], &vec![0u8; pk_len]),
                sequence: u32::MAX,
            })
            .collect(),
        outputs: (0..outputs).map(|_| TxOutput { value: 1_000_000, script_pubkey: vec![7u8; 20] }).collect(),
        locktime: 0,
    }
}

/// Bytes one more cold key-hash input adds to a transaction.
fn cold_input_bytes(sig_len: usize) -> usize {
    let pk = crypto::COLD_PUBLIC_KEY_LEN;
    sized_tx(2, sig_len, pk, 1).wire_size(true) - sized_tx(1, sig_len, pk, 1).wire_size(true)
}

/// Sizes and every limit a cold signature meets, from the code's constants.
#[test]
fn the_limits_a_cold_signature_meets() {
    assert_eq!((crypto::COLD_PUBLIC_KEY_LEN, crypto::COLD_SECRET_KEY_LEN), (1_861, 2_437));
    assert_eq!((COLD_SIG_MIN, COLD_SIG_MAX), (30_989, 31_258));
    assert_eq!(FALCON_MIN_SIGNATURE_LEN, 1_193);
    // One cold key-hash input: 32 (txid) + 4 (index) + 3 (length varint) +
    // 8 + signature + key (the witness) + 4 (sequence).
    assert_eq!(cold_input_bytes(COLD_SIG_MAX), 33_170);
    assert_eq!(cold_input_bytes(COLD_SIG_MIN), 32_901);
    // A one-input, two-output payment: at most 33,238 bytes.
    let payment = sized_tx(1, COLD_SIG_MAX, crypto::COLD_PUBLIC_KEY_LEN, 2).wire_size(true);
    assert_eq!(payment, 33_238);

    // The wire parser's script_sig cap (a format constant) holds a cold
    // key-hash witness three times over; nothing in the wire format moves.
    let witness = 8 + COLD_SIG_MAX + crypto::COLD_PUBLIC_KEY_LEN;
    assert_eq!(witness, 33_127);
    assert_eq!(core::MAX_SCRIPT_SIG_LEN, 114_834);
    assert!(witness <= core::MAX_SCRIPT_SIG_LEN);

    // Standardness (mempool `MAX_TX_SIZE`, the wallet's
    // `MAX_STANDARD_TX_BYTES`, 400 KiB): twelve cold inputs, never thirteen.
    let standard = gnb_crypto::wallet::payment::MAX_STANDARD_TX_BYTES;
    assert_eq!(standard, 400 * 1024);
    assert!(sized_tx(12, COLD_SIG_MAX, crypto::COLD_PUBLIC_KEY_LEN, 2).wire_size(true) <= standard);
    assert!(sized_tx(13, COLD_SIG_MIN, crypto::COLD_PUBLIC_KEY_LEN, 1).wire_size(true) > standard);

    // The block size rule (1,000,000 bytes for the whole block): at most 30
    // cold inputs however they are grouped, 32 cold signatures in any form.
    assert_eq!(core::MAX_BLOCK_SIZE, 1_000_000);
    assert_eq!(core::MAX_BLOCK_SIZE / cold_input_bytes(COLD_SIG_MIN), 30);
    assert_eq!(core::MAX_BLOCK_SIZE / COLD_SIG_MIN, 32);
    // A block template (`MAX_TEMPLATE_TX_BYTES`, the block limit less the
    // header and coinbase reserve): 29 one-input payments of typical size.
    let typical = sized_tx(1, COLD_SIG_MAX - 190, crypto::COLD_PUBLIC_KEY_LEN, 2).wire_size(true);
    assert_eq!(core::MAX_TEMPLATE_TX_BYTES / typical, 29);

    // A policy witness (`policy::MAX_POLICY_WITNESS_LEN`): three cold
    // signatures, never four (`core::policy` tests state the rule).
    assert!(3 * (5 + COLD_SIG_MAX) < policy::MAX_POLICY_WITNESS_LEN);
    assert!(4 * (5 + COLD_SIG_MIN) > policy::MAX_POLICY_WITNESS_LEN);

    // Size comparison with the other suites (signature + key per input).
    let hybrid = crypto::max_signature_len() + crypto::HYBRID_PUBLIC_KEY_LEN;
    let conservative = crypto::CONSERVATIVE_MAX_SIGNATURE_LEN + crypto::CONSERVATIVE_PUBLIC_KEY_LEN;
    let cold = COLD_SIG_MAX + crypto::COLD_PUBLIC_KEY_LEN;
    assert_eq!((hybrid, conservative, cold), (8_524, 11_151, 33_119));
}

/// The fee rules are NOT changed by suite 0x0004; this states how they price
/// it. The size floor (2,000 base units per 1,000 bytes, both chains) of a
/// one-input cold payment is at most 66,476 base units; on ObenBlock the
/// minimum is the larger of that and 1% of the amount sent to others, so the
/// size of the signature sets the fee only for payments below about 0.0665
/// OBB. A payment back to the spent script (change) is exempt from the 1%
/// as for every suite; with a hash-based half the reuse that exemption
/// implies is no longer a quantum exposure (docs/DESIGN-suite-0004.md).
#[test]
fn the_fee_rules_price_a_cold_input_by_its_size() {
    assert_eq!(tokenomics::MIN_FEE_RATE_SAT_PER_KB, 2_000);
    assert_eq!(tokenomics::PAYMENT_FEE_BPS, 100);
    let size = sized_tx(1, COLD_SIG_MAX, crypto::COLD_PUBLIC_KEY_LEN, 2).wire_size(true);
    let floor = tokenomics::min_tx_fee_sat(size);
    assert_eq!((size, floor), (33_238, 66_476));
    for chain in [Chain::Gnb, Chain::ObenBlock] {
        assert_eq!(tokenomics::min_tx_fee_on(chain, size, 0), floor, "nothing paid to others: the size floor");
    }
    // ObenBlock: 1% of the amount, once that exceeds the size floor.
    let crossover = floor as u128 * 100;
    assert_eq!(crossover, 6_647_600, "0.066476 OBB");
    assert_eq!(tokenomics::min_tx_fee_on(Chain::ObenBlock, size, crossover), floor);
    assert_eq!(tokenomics::min_tx_fee_on(Chain::ObenBlock, size, crossover + 100), floor + 1);
    assert_eq!(tokenomics::min_tx_fee_on(Chain::ObenBlock, size, 100_000_000), 1_000_000, "1 OBB pays 0.01 OBB");
    assert_eq!(tokenomics::min_tx_fee_on(Chain::Gnb, size, 100_000_000), floor);
    // The same payment with a hybrid or a conservative key, for comparison.
    let hybrid = sized_tx(1, crypto::max_signature_len(), crypto::HYBRID_PUBLIC_KEY_LEN, 2).wire_size(true);
    let conservative = sized_tx(1, crypto::CONSERVATIVE_MAX_SIGNATURE_LEN, crypto::CONSERVATIVE_PUBLIC_KEY_LEN, 2).wire_size(true);
    assert_eq!((tokenomics::min_tx_fee_sat(hybrid), tokenomics::min_tx_fee_sat(conservative)), (17_286, 22_540));
}

/// A cold verification is two Falcon-sized hashes and about 4,400 SHAKE-256
/// calls: milliseconds. A build in which it takes a large fraction of a
/// second (an unoptimized verifier) must not reach a release unnoticed. The
/// bound is loose (a shared CI machine, a test profile).
#[test]
fn a_cold_verification_stays_cheap() {
    let digest = [0x5Au8; 32];
    let (pk, sk) = crypto::generate_cold_keypair_from_seed_secret(&[0x11; 32]).unwrap();
    let sig = crypto::sign_bound(&sk, &digest).unwrap();
    assert!(sig.len() >= COLD_SIG_MIN && sig.len() <= COLD_SIG_MAX, "{}", sig.len());
    let (median, _, _) = timed(9, || assert!(crypto::verify_bound_under(&pk, &digest, &sig, SuiteRules::COLD)));
    assert!(median < Duration::from_millis(250), "one cold verification took {median:?}");
    // A refusal below the gate costs no signature mathematics at all.
    let (closed, _, _) = timed(9, || assert!(!crypto::verify_bound_under(&pk, &digest, &sig, SuiteRules::HARDENING2)));
    assert!(closed < median, "closed gate {closed:?}, open gate {median:?}");
}

#[test]
#[ignore = "timing probe: prints the per-suite costs (cargo test --release --test suite4_cost -- --ignored --nocapture)"]
fn measure_suite4_costs() {
    const RUNS: usize = 21;
    const VERIFY_RUNS: usize = 101;
    let digest = [0x5Au8; 32];
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let show = |(median, min, max): (Duration, Duration, Duration)| {
        format!("{:.3} ms (min {:.3}, max {:.3})", ms(median), ms(min), ms(max))
    };
    println!("medians of {RUNS} runs (verification: {VERIFY_RUNS}); one thread");
    let mut verify_median = Vec::new();
    for (suite, rules) in [(KeySuite::Hybrid, SuiteRules::HARDENING2), (KeySuite::Conservative, SuiteRules::HARDENING2),
                           (KeySuite::Cold, SuiteRules::COLD)] {
        let (pk, sk) = crypto::generate_keypair_from_seed_for_suite_secret(suite, &[0x11; 32]).unwrap();
        let sig = crypto::sign_bound(&sk, &digest).unwrap();
        let keygen = timed(RUNS, || crypto::generate_keypair_for_suite_secret(suite).unwrap());
        let sign = timed(RUNS, || crypto::sign_bound(&sk, &digest).unwrap());
        let verify = timed(VERIFY_RUNS, || assert!(crypto::verify_bound_under(&pk, &digest, &sig, rules)));
        println!("suite 0x{:04x} {:<12} pk {} B, sk {} B, sig {} B (max {})",
            suite.id(), suite.name(), pk.len(), sk.len(), sig.len(), crypto::max_signature_len_for_suite(suite.id()).unwrap());
        println!("    keygen {}", show(keygen));
        println!("    sign   {}", show(sign));
        println!("    verify {}", show(verify));
        verify_median.push(verify.0);
    }
    let (hybrid, conservative, cold) = (verify_median[0], verify_median[1], verify_median[2]);
    println!("verify ratio conservative / hybrid: {:.2}", conservative.as_secs_f64() / hybrid.as_secs_f64());
    println!("verify ratio cold / hybrid:         {:.2}", cold.as_secs_f64() / hybrid.as_secs_f64());
    println!("verify ratio cold / conservative:   {:.2}", cold.as_secs_f64() / conservative.as_secs_f64());

    // A full block of cold inputs: the most the size rule admits, verified
    // one after another on one thread (every signature valid: the worst
    // case, both halves run to the end).
    let (pk, sk) = crypto::generate_keypair_from_seed_for_suite_secret(KeySuite::Cold, &[0x12; 32]).unwrap();
    let sig = crypto::sign_bound(&sk, &digest).unwrap();
    let per_block = core::MAX_BLOCK_SIZE / cold_input_bytes(COLD_SIG_MIN);
    let block = timed(RUNS, || {
        for _ in 0..per_block {
            assert!(crypto::verify_bound_under(&pk, &digest, &sig, SuiteRules::COLD));
        }
    });
    println!("a full block: {per_block} cold inputs ({} bytes each at least), verified in {}",
        cold_input_bytes(COLD_SIG_MIN), show(block));
    // The same block size filled with hybrid or conservative inputs, by the
    // same arithmetic, for the comparison the DoS bound needs.
    for (suite, rules) in [(KeySuite::Hybrid, SuiteRules::HARDENING2), (KeySuite::Conservative, SuiteRules::HARDENING2)] {
        let (pk, sk) = crypto::generate_keypair_from_seed_for_suite_secret(suite, &[0x12; 32]).unwrap();
        let sig = crypto::sign_bound(&sk, &digest).unwrap();
        let min_sig = crypto::max_signature_len_for_suite(suite.id()).unwrap() - (1_462 - FALCON_MIN_SIGNATURE_LEN);
        let input = sized_tx(2, min_sig, pk.len(), 1).wire_size(true) - sized_tx(1, min_sig, pk.len(), 1).wire_size(true);
        let per_block = core::MAX_BLOCK_SIZE / input;
        let block = timed(RUNS, || {
            for _ in 0..per_block {
                assert!(crypto::verify_bound_under(&pk, &digest, &sig, rules));
            }
        });
        println!("a full block: {per_block} {} inputs ({input} bytes each at least), verified in {}",
            suite.name(), show(block));
    }
}
