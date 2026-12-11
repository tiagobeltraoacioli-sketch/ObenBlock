//! What the post-quantum handshake costs, versions 2 and 3: bytes on the
//! wire (asserted) and CPU time per side and per phase (printed; the figures
//! of `docs/DESIGN-p2p-handshake-v-next.md`, section 8, come from this file).
//!
//! The two sides are polled by hand on one thread and the thread's CPU clock
//! is read around every poll, so each side's time is its own computation:
//! no scheduler, no waiting, no other thread. The responder's time before the
//! initiator has sent `Finish` is the work an UNAUTHENTICATED peer can ask
//! for with one `Init`.
//!
//! The measurement (the overrides of `scripts/p2p-handshake-cost-profile.toml`
//! optimize the node and the crates of the primitives; the plain dev profile
//! leaves them, and the C code of the pqcrypto crates, unoptimized):
//!
//! ```text
//! GNB_HANDSHAKE_COST_ITERATIONS=30 \
//! GNB_HANDSHAKE_COST_BUILD="scripts/p2p-handshake-cost-profile.toml" \
//! cargo test -p gnb --test p2p_handshake_cost \
//!     --config scripts/p2p-handshake-cost-profile.toml -- --nocapture
//! ```
//!
//! Without the first variable every row is measured 3 times (the run is then
//! a functional check of the sizes). The second is printed with the table: a
//! test cannot see which optimization overrides cargo was given. Times depend
//! on the machine and the build and are never asserted.

#![cfg(unix)]

mod p2p_handshake_common;

use std::task::{Context, Poll};
use std::time::Duration;

use futures::executor::block_on;
use futures::io::AsyncWriteExt;
use gnb::transport::handshake_v3::{FINISH_V3_MAX_SIZE, RESP_V3_MAX_SIZE};
use gnb::transport::upgrade::{HandshakeVersions, PqUpgradeError};
use gnb_secret::pq;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use p2p_handshake_common::*;

/// CPU time this thread has used.
fn thread_cpu() -> Duration {
    // SAFETY: `timespec` is plain integers; all-zero is a valid value.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `ts` is a valid, exclusively borrowed `timespec`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// The tests of this file run one at a time: they read a process-wide
/// counter and should not compete for the processor with each other.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn iterations() -> usize {
    std::env::var("GNB_HANDSHAKE_COST_ITERATIONS").ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0).unwrap_or(3)
}

/// What the build was, as far as a test can tell: whether debug assertions
/// are on, and what the person running the measurement states in
/// `GNB_HANDSHAKE_COST_BUILD` (optimization overrides given to cargo are not
/// visible from inside the test, so the table must not guess them).
fn profile() -> String {
    let assertions = if cfg!(debug_assertions) { "debug assertions on" } else { "debug assertions off" };
    match std::env::var("GNB_HANDSHAKE_COST_BUILD") {
        Ok(stated) if !stated.is_empty() => format!("{assertions}; build stated by the caller: {stated}"),
        _ if cfg!(debug_assertions) => {
            format!("{assertions}; plain dev profile unless overridden: the node and most dependencies unoptimized")
        }
        _ => format!("{assertions}; release profile"),
    }
}

/// CPU time of `f`, per call, over `n` calls.
fn per_call(n: usize, mut f: impl FnMut()) -> Duration {
    let start = thread_cpu();
    for _ in 0..n {
        f();
    }
    (thread_cpu() - start) / n as u32
}

fn ms(d: Duration) -> String {
    format!("{:8.3}", d.as_secs_f64() * 1000.0)
}

/// Smallest and median value of a sample.
fn min_median(mut v: Vec<Duration>) -> (Duration, Duration) {
    v.sort();
    (v[0], v[v.len() / 2])
}

/// One complete handshake.
struct Handshake {
    /// Initiator, first poll: ephemeral key generation and `Init`.
    initiator_init: Duration,
    /// Initiator, after `Resp` arrived: checks, both signature
    /// verifications, decapsulations, its own signatures, key schedule.
    initiator_finish: Duration,
    /// Responder, before the initiator proved anything: everything from
    /// reading `Init` to writing `Resp`.
    responder_before_authentication: Duration,
    /// Responder, after `Finish`: signature verification, key schedule.
    responder_after_finish: Duration,
    /// Frame sizes (4-byte length included).
    init_frame: usize,
    resp_frame: usize,
    finish_frame: usize,
}

/// The frames in `bytes` (`u32 BE length ‖ body`, one after another).
fn frame_sizes(bytes: &[u8]) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        sizes.push(4 + len);
        at += 4 + len;
    }
    assert_eq!(at, bytes.len(), "whole frames only");
    sizes
}

/// Run one handshake between `i` and `r` under the protocol id `id`,
/// polling both sides on this thread and timing every poll.
fn handshake(i: &Node, r: &Node, id: &'static str) -> Handshake {
    let (a, b) = duplex();
    let (sent_by_initiator, sent_by_responder) = (a.tap.clone(), b.tap.clone());
    let mut fi = i.cfg.clone().upgrade_outbound(a, id);
    let mut fr = r.cfg.clone().upgrade_inbound(b, id);
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let (mut ri, mut rr) = (None, None);
    let mut m = Handshake {
        initiator_init: Duration::ZERO,
        initiator_finish: Duration::ZERO,
        responder_before_authentication: Duration::ZERO,
        responder_after_finish: Duration::ZERO,
        init_frame: 0,
        resp_frame: 0,
        finish_frame: 0,
    };
    let mut initiator_polls = 0;
    for _ in 0..1000 {
        if ri.is_none() {
            let start = thread_cpu();
            let p = fi.as_mut().poll(&mut cx);
            let spent = thread_cpu() - start;
            if initiator_polls == 0 {
                m.initiator_init += spent;
            } else {
                m.initiator_finish += spent;
            }
            initiator_polls += 1;
            if let Poll::Ready(out) = p {
                ri = Some(out);
            }
        }
        if rr.is_none() {
            // Until the initiator is done it has not sent `Finish`: the
            // responder's time is pre-authentication work.
            let before_finish = ri.is_none();
            let start = thread_cpu();
            let p = fr.as_mut().poll(&mut cx);
            let spent = thread_cpu() - start;
            if before_finish {
                m.responder_before_authentication += spent;
            } else {
                m.responder_after_finish += spent;
            }
            if let Poll::Ready(out) = p {
                rr = Some(out);
            }
        }
        if ri.is_some() && rr.is_some() {
            break;
        }
    }
    let (seen_by_i, _si) = ri.expect("initiator finished").expect("initiator");
    let (seen_by_r, _sr) = rr.expect("responder finished").expect("responder");
    assert_eq!((seen_by_i, seen_by_r), (r.peer_id, i.peer_id));
    let from_i = frame_sizes(&sent_by_initiator.lock().unwrap());
    let from_r = frame_sizes(&sent_by_responder.lock().unwrap());
    assert_eq!((from_i.len(), from_r.len()), (2, 1), "Init and Finish one way, Resp the other");
    (m.init_frame, m.finish_frame, m.resp_frame) = (from_i[0], from_i[1], from_r[0]);
    m
}

/// Length of the hybrid ML-DSA-65 ‖ Falcon-1024 signature: a 4-byte
/// envelope, 3,309 bytes of ML-DSA-65 and a Falcon-1024 signature of
/// variable length (at most 1,462).
const PQ_SIG_RANGE: std::ops::RangeInclusive<usize> = 4 + 3309 + 1000..=4 + 3309 + 1462;

#[test]
fn handshake_sizes_and_cpu_time_of_both_versions() {
    let _alone = alone();
    let n = iterations();
    println!();
    println!("handshake cost: {n} handshakes per version, {}", profile());
    println!("CPU time in ms per handshake, smallest / median of the sample");
    println!(
        "{:<9} {:>23} {:>23} {:>23} {:>23}   {:>6} {:>6} {:>6} {:>7}",
        "version",
        "initiator: Init",
        "initiator: after Resp",
        "responder: before auth",
        "responder: after Finish",
        "Init",
        "Resp",
        "Finish",
        "total"
    );
    let mut pre_auth = Vec::new();
    for (name, versions, id) in [("2", HandshakeVersions::V2_ONLY, V2_ID), ("3", HandshakeVersions::V2_AND_V3, V3_ID)] {
        let (i, r) = (node(versions), node(versions));
        let runs: Vec<Handshake> = (0..n).map(|_| handshake(&i, &r, id)).collect();
        let column = |f: fn(&Handshake) -> Duration| {
            let (min, median) = min_median(runs.iter().map(f).collect());
            format!("{} /{}", ms(min), ms(median))
        };
        let bytes = |f: fn(&Handshake) -> usize| {
            let mut v: Vec<usize> = runs.iter().map(f).collect();
            v.sort_unstable();
            v[v.len() / 2]
        };
        println!(
            "{:<9} {:>23} {:>23} {:>23} {:>23}   {:>6} {:>6} {:>6} {:>7}",
            name,
            column(|h| h.initiator_init),
            column(|h| h.initiator_finish),
            column(|h| h.responder_before_authentication),
            column(|h| h.responder_after_finish),
            bytes(|h| h.init_frame),
            bytes(|h| h.resp_frame),
            bytes(|h| h.finish_frame),
            bytes(|h| h.init_frame + h.resp_frame + h.finish_frame),
        );
        pre_auth.push(min_median(runs.iter().map(|h| h.responder_before_authentication).collect()));

        // Sizes: the fixed part of every message is exact; only the hybrid
        // signature varies.
        for h in &runs {
            let (init_body, resp_fixed) = if name == "2" { (5_041, 5_012) } else { (12_676, 19_920) };
            assert_eq!(h.init_frame, 4 + init_body, "version {name} Init");
            let resp_sig = h.resp_frame - 4 - resp_fixed;
            let finish_sig = h.finish_frame - 4 - 68;
            assert!(PQ_SIG_RANGE.contains(&resp_sig), "version {name} Resp: signature of {resp_sig} bytes");
            assert!(PQ_SIG_RANGE.contains(&finish_sig), "version {name} Finish: signature of {finish_sig} bytes");
            if name == "3" {
                assert!(h.resp_frame - 4 <= RESP_V3_MAX_SIZE as usize && h.finish_frame - 4 <= FINISH_V3_MAX_SIZE as usize);
            }
            assert!(h.responder_before_authentication > Duration::ZERO, "the CPU clock advances");
        }
    }
    println!(
        "pre-authentication CPU per Init, version 3 / version 2 (smallest): {:.1}x",
        pre_auth[1].0.as_secs_f64() / pre_auth[0].0.as_secs_f64()
    );
}

/// An `Init` the responder refuses before the gate costs it a decode, a hash
/// and the X25519 exchange: no encapsulation, no signature.
#[test]
fn a_refused_init_costs_no_public_key_work() {
    let _alone = alone();
    let n = iterations();
    let (i, r) = (node(HandshakeVersions::V2_AND_V3), node(HandshakeVersions::V2_AND_V3));
    let mut refused = Vec::new();
    let (_, entered_before) = gnb::transport::handshake_v3::inbound_work_stats();
    for _ in 0..n {
        let (mut init, _) = reference::init(&i, &[3, 2]);
        init.x25519_pk = [0u8; 32]; // a low-order point: the last check before the gate
        let (mut a, b) = duplex();
        block_on(a.write_all(&frame(&init))).unwrap();
        drop(a);
        let mut fr = r.cfg.clone().upgrade_inbound(b, V3_ID);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let start = thread_cpu();
        let out = fr.as_mut().poll(&mut cx);
        refused.push(thread_cpu() - start);
        match out {
            Poll::Ready(Err(PqUpgradeError::WeakX25519)) => {}
            Poll::Ready(Err(e)) => panic!("expected WeakX25519, got {e:?}"),
            Poll::Ready(Ok(_)) => panic!("a low-order point must be refused"),
            Poll::Pending => panic!("the responder must answer at once"),
        }
    }
    let (_, entered_after) = gnb::transport::handshake_v3::inbound_work_stats();
    assert_eq!(entered_after, entered_before, "a refused Init never reaches the gated section");
    let (min, median) = min_median(refused);
    println!();
    println!("version 3 Init refused before the gate ({n} runs, {}): {} /{} ms of CPU (smallest / median)", profile(), ms(min), ms(median));
}

/// The parts: CPU time per operation of each key-encapsulation mechanism as
/// the handshake calls it (`gnb_secret::pq`), of X25519 and of the two
/// signatures.
#[test]
fn cpu_time_of_the_parts() {
    let _alone = alone();
    let n = iterations().max(3);
    println!();
    println!("parts: CPU time in ms per operation, mean of {n} ({})", profile());

    let mut pk = vec![0u8; pq::MLKEM768_PUBLIC_KEY_BYTES];
    let mut sk = vec![0u8; pq::MLKEM768_SECRET_KEY_BYTES];
    let mut ct = vec![0u8; pq::MLKEM768_CIPHERTEXT_BYTES];
    let (mut ss, mut ss2) = ([0u8; 32], [0u8; 32]);
    let keygen = per_call(n, || pq::mlkem768_keypair(&mut pk, &mut sk).unwrap());
    let enc = per_call(n, || pq::mlkem768_encapsulate(&pk, &mut ct, &mut ss).unwrap());
    let dec = per_call(n, || pq::mlkem768_decapsulate(&sk, &ct, &mut ss2).unwrap());
    assert_eq!(ss, ss2);
    println!("ML-KEM-768    keygen {}  encapsulate {}  decapsulate {}", ms(keygen), ms(enc), ms(dec));

    let mut pk = vec![0u8; pq::MLKEM1024_PUBLIC_KEY_BYTES];
    let mut sk = vec![0u8; pq::MLKEM1024_SECRET_KEY_BYTES];
    let mut ct = vec![0u8; pq::MLKEM1024_CIPHERTEXT_BYTES];
    let keygen = per_call(n, || pq::mlkem1024_keypair(&mut pk, &mut sk).unwrap());
    let enc = per_call(n, || pq::mlkem1024_encapsulate(&pk, &mut ct, &mut ss).unwrap());
    let dec = per_call(n, || pq::mlkem1024_decapsulate(&sk, &ct, &mut ss2).unwrap());
    assert_eq!(ss, ss2);
    println!("ML-KEM-1024   keygen {}  encapsulate {}  decapsulate {}", ms(keygen), ms(enc), ms(dec));

    let mut pk = vec![0u8; pq::HQC256_PUBLIC_KEY_BYTES];
    let mut sk = vec![0u8; pq::HQC256_SECRET_KEY_BYTES];
    let mut ct = vec![0u8; pq::HQC256_CIPHERTEXT_BYTES];
    let (mut hs, mut hs2) = ([0u8; 64], [0u8; 64]);
    let keygen = per_call(n, || pq::hqc256_keypair(&mut pk, &mut sk).unwrap());
    let enc = per_call(n, || pq::hqc256_encapsulate(&pk, &mut ct, &mut hs).unwrap());
    let dec = per_call(n, || pq::hqc256_decapsulate(&sk, &ct, &mut hs2).unwrap());
    assert_eq!(hs, hs2);
    println!("HQC-256       keygen {}  encapsulate {}  decapsulate {}", ms(keygen), ms(enc), ms(dec));

    let x_sk = x25519_dalek::StaticSecret::from([7u8; 32]);
    let x_pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9u8; 32]));
    let x = per_call(n * 10, || {
        std::hint::black_box(x_sk.diffie_hellman(&x_pk));
    });
    println!("X25519        one scalar multiplication {}", ms(x));

    let node = node(HandshakeVersions::V2_AND_V3);
    let msg = [0x5Au8; 98];
    let mut ed_sig = Vec::new();
    let mut pq_sig = Vec::new();
    let sign_ed = per_call(n, || ed_sig = node.kp.sign(&msg).unwrap());
    let sign_pq = per_call(n, || pq_sig = node.pq.sign(&msg).unwrap());
    let ed_pk = node.kp.public();
    let verify_ed = per_call(n, || assert!(ed_pk.verify(&msg, &ed_sig)));
    let verify_pq = per_call(n, || assert!(gnb::crypto::verify_enveloped_canonical(node.pq.public_key(), &msg, &pq_sig)));
    println!("Ed25519       sign {}  verify {}", ms(sign_ed), ms(verify_ed));
    println!("ML-DSA-65 ‖ Falcon-1024 (hybrid)  sign {}  verify {}", ms(sign_pq), ms(verify_pq));
}
