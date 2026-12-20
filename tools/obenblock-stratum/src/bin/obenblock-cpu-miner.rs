//! obenblock-cpu-miner: a multi-threaded kHeavyHash CPU miner that speaks
//! the Kaspa stratum dialect (docs/obip/obip-0015.md), the way kHeavyHash
//! ASIC firmware does. It is the test miner of `obenblock-stratum` and a
//! development tool: a CPU does hundreds of kH/s per core, mainnet starts
//! at 1 TH/s.
//!
//! ```text
//! obenblock-cpu-miner -o stratum+tcp://HOST:5555 -u <obb1 address>[.<worker>] [-p x] [-t THREADS]
//!                     [--agent NAME] [--full-nonce] [--share-pause-ms MS] [--once]
//! obenblock-cpu-miner --bench SECS [-t THREADS]
//! ```
//!
//! * `mining.subscribe [agent]`, `mining.authorize [user, password]`. The
//!   agent string selects the firmware family the server treats the miner
//!   as: `--agent IceRiverMiner-test` asks for the single-string job form,
//!   `--agent GodMiner-test` for Bitmain's subscribe answer. The miner
//!   itself understands every form, whatever its agent: both
//!   `mining.notify` forms ([`obenblock_stratum::dialect::NotifiedJob`]),
//!   the extranonce in the subscribe answer or in `mining.set_extranonce` /
//!   `set_extranonce`, and `mining.set_difficulty`.
//! * A job is `(pre_pow_hash, timestamp)`. The kHeavyHash matrix is computed
//!   once per job; each thread searches its own residue class of the nonce
//!   bits under the server's prefix (thread i of T takes i, i + T, …).
//! * A nonce whose hash is below the share target (`2^224 / difficulty`) is
//!   submitted as `mining.submit [user, job_id, nonce]`: the miner's part of
//!   the nonce (`16 - 2 × prefix bytes` hex digits), or the whole 16-digit
//!   nonce with `--full-nonce` (what some ASIC firmware sends). The miner
//!   never sees the block target: the server keeps the share difficulty at
//!   or below the network's.
//! * It suggests a starting difficulty of about one share per 3 s
//!   (`mining.suggest_difficulty`, an extension `obenblock-stratum`
//!   honours within its difficulty floor) and reconnects forever
//!   (`--once`: exits when the connection ends).
//! * `--share-pause-ms MS`: after a share, every thread pauses that long.
//!   On a chain where about every hash is a block (regtest) this paces the
//!   chain. Without the flag a pause of 100 ms applies when the difficulty
//!   is under 2^-20 (fewer than 4096 hashes per share).
//! * `--bench SECS` measures kHeavyHash on `-t` threads and exits.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use obenblock_stratum::dialect::NotifiedJob;
use obenblock_stratum::validator::{difficulty_to_target, meets_share_target, PowState, Target};
use serde_json::{json, Value};

/// Seconds per share the miner aims its suggested difficulty at.
const SHARE_SECS: f64 = 3.0;
/// Nonces between two looks at the shared work.
const CHUNK: u64 = 1 << 10;
/// Below this difficulty a share costs so few hashes that an unpaced miner
/// would flood the server.
const FLOOD_DIFFICULTY: f64 = 1.0 / 1_048_576.0;

struct Work {
    job: NotifiedJob,
    state: PowState,
    target: Target,
    /// The server's nonce prefix, in the high bits, and the number of bits
    /// left to the miner.
    prefix: u64,
    miner_bits: u32,
    /// Hex digits of the miner's part.
    miner_digits: usize,
    difficulty: f64,
}

struct Shared {
    work: Mutex<Option<Arc<Work>>>,
    hashes: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    submit_id: AtomicU64,
    stop: AtomicBool,
    /// No thread hashes before this instant (set after a share).
    resume_at: Mutex<Option<Instant>>,
}

struct Args {
    url: String,
    user: String,
    pass: String,
    agent: String,
    threads: usize,
    once: bool,
    full_nonce: bool,
    bench: Option<f64>,
    share_pause: Option<Duration>,
}

fn usage() -> ! {
    eprintln!("usage: obenblock-cpu-miner -o stratum+tcp://HOST:PORT -u <obb1 address>[.<worker>] [-p x] [-t THREADS] \
               [--agent NAME] [--full-nonce] [--share-pause-ms MS] [--once]\n       obenblock-cpu-miner --bench SECS [-t THREADS]");
    std::process::exit(2);
}

fn parse_args() -> Args {
    let a: Vec<String> = std::env::args().collect();
    let mut args = Args {
        url: String::new(),
        user: String::new(),
        pass: "x".into(),
        agent: format!("obenblock-cpu-miner/{}", env!("CARGO_PKG_VERSION")),
        threads: thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
        once: false,
        full_nonce: false,
        bench: None,
        share_pause: None,
    };
    let mut i = 1;
    while i < a.len() {
        let val = || a.get(i + 1).cloned().unwrap_or_else(|| usage());
        match a[i].as_str() {
            "-o" | "--url" => { args.url = val(); i += 2; }
            "-u" | "--user" => { args.user = val(); i += 2; }
            "-p" | "--pass" => { args.pass = val(); i += 2; }
            "-t" | "--threads" => { args.threads = val().parse().unwrap_or_else(|_| usage()); i += 2; }
            "--agent" => { args.agent = val(); i += 2; }
            "--bench" => { args.bench = Some(val().parse().unwrap_or_else(|_| usage())); i += 2; }
            "--share-pause-ms" => {
                args.share_pause = Some(Duration::from_millis(val().parse().unwrap_or_else(|_| usage())));
                i += 2;
            }
            "--full-nonce" => { args.full_nonce = true; i += 1; }
            // Exit instead of reconnecting when the connection ends (tests).
            "--once" => { args.once = true; i += 1; }
            "-h" | "--help" => usage(),
            other => { eprintln!("unknown argument {other}"); usage() }
        }
    }
    if args.threads == 0 || (args.bench.is_none() && (args.url.is_empty() || args.user.is_empty())) {
        usage();
    }
    args
}

/// kHeavyHash rate of one thread, hashes per second.
fn measure(secs: f64) -> f64 {
    let state = PowState::new(&[0x5a; 32], 1_800_000_000).expect("a matrix");
    let t0 = Instant::now();
    let (mut n, mut acc) = (0u64, 0u8);
    while t0.elapsed().as_secs_f64() < secs {
        for _ in 0..256 {
            acc ^= state.pow_hash(n)[0];
            n += 1;
        }
    }
    std::hint::black_box(acc);
    n as f64 / t0.elapsed().as_secs_f64()
}

fn bench(args: &Args, secs: f64) {
    let rates: Vec<f64> = (0..args.threads)
        .map(|_| thread::spawn(move || measure(secs)))
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let total: f64 = rates.iter().sum();
    println!("kHeavyHash {} threads: {:.1} kH/s total, {:.1} kH/s per thread ({secs:.1} s)", args.threads, total / 1e3,
             total / 1e3 / args.threads as f64);
}

fn mine_lane(lane: u64, stride: u64, shared: Arc<Shared>, submit: mpsc::Sender<String>, user: String, full_nonce: bool,
             share_pause: Option<Duration>) {
    // The position in the lane survives a re-sent identical job: the same
    // (pre_pow_hash, timestamp) must not be searched twice.
    let mut at: (Option<([u8; 32], u64)>, u64) = (None, 0);
    while !shared.stop.load(Ordering::Relaxed) {
        let paused = shared.resume_at.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|t| Instant::now() < t);
        let work = shared.work.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(w) = work.filter(|_| !paused) else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let key = (w.job.pre_pow_hash, w.job.timestamp);
        if at.0 != Some(key) {
            at = (Some(key), 0);
        }
        let mask = if w.miner_bits >= 64 { u64::MAX } else { (1u64 << w.miner_bits) - 1 };
        for _ in 0..CHUNK {
            let part = at.1.wrapping_mul(stride).wrapping_add(lane) & mask;
            at.1 = at.1.wrapping_add(1);
            let nonce = w.prefix | part;
            if !meets_share_target(&w.state.pow_hash(nonce), &w.target) {
                continue;
            }
            let nonce_hex = if full_nonce { format!("{nonce:016x}") } else { format!("{part:0width$x}", width = w.miner_digits) };
            let id = shared.submit_id.fetch_add(1, Ordering::Relaxed);
            let line = json!({"id": id, "method": "mining.submit", "params": [user, w.job.job_id, nonce_hex]});
            let _ = submit.send(line.to_string());
            let pause = share_pause.unwrap_or(if w.difficulty < FLOOD_DIFFICULTY { Duration::from_millis(100) } else { Duration::ZERO });
            if !pause.is_zero() {
                *shared.resume_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + pause);
                break;
            }
        }
        shared.hashes.fetch_add(CHUNK, Ordering::Relaxed);
    }
}

/// The nonce prefix a server announced: `(prefix in the high bits, bits left
/// to the miner, hex digits of the miner's part)`.
fn prefix_of(extranonce_hex: &str) -> Result<(u64, u32, usize), String> {
    let bytes = extranonce_hex.len() / 2;
    if !extranonce_hex.len().is_multiple_of(2) || bytes > 7 || !extranonce_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("unusable extranonce {extranonce_hex:?}"));
    }
    if bytes == 0 {
        return Ok((0, 64, 16));
    }
    let v = u64::from_str_radix(extranonce_hex, 16).map_err(|e| e.to_string())?;
    let miner_bits = 64 - 8 * bytes as u32;
    Ok((v << miner_bits, miner_bits, 16 - 2 * bytes))
}

/// One connection, until it ends.
fn session(args: &Args, shared: &Arc<Shared>, writer: &Arc<Mutex<Option<TcpStream>>>, suggested: f64)
    -> Result<(), String>
{
    let addr = args.url.trim_start_matches("stratum+tcp://").trim_start_matches("tcp://").trim_end_matches('/');
    let stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let mut wr = stream.try_clone().map_err(|e| e.to_string())?;
    *writer.lock().unwrap_or_else(|e| e.into_inner()) = Some(stream.try_clone().map_err(|e| e.to_string())?);
    let mut send = |v: Value| -> Result<(), String> {
        wr.write_all(format!("{v}\n").as_bytes()).map_err(|e| e.to_string())
    };
    send(json!({"id": 1, "method": "mining.subscribe", "params": [args.agent, "EthereumStratum/1.0.0"]}))?;
    send(json!({"id": 2, "method": "mining.suggest_difficulty", "params": [suggested]}))?;
    send(json!({"id": 3, "method": "mining.authorize", "params": [args.user, args.pass]}))?;
    eprintln!("[miner] connected to {addr} as {:?}", args.agent);

    let mut rd = BufReader::new(stream);
    let mut extranonce = String::new();
    let mut share_diff: Option<f64> = None;
    let mut last_job: Option<NotifiedJob> = None;
    let mut line = String::new();
    // (Re)publish the current job under the current extranonce and difficulty.
    let publish = |job: &NotifiedJob, extranonce: &str, diff: f64| -> Result<(), String> {
        let (prefix, miner_bits, miner_digits) = prefix_of(extranonce)?;
        let state = PowState::new(&job.pre_pow_hash, job.timestamp).ok_or("a zero pre_pow_hash")?;
        *shared.work.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Work {
            job: job.clone(), state, target: difficulty_to_target(diff), prefix, miner_bits, miner_digits, difficulty: diff,
        }));
        Ok(())
    };
    loop {
        line.clear();
        match rd.read_line(&mut line) {
            Ok(0) => return Err("server closed the connection".into()),
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else { continue };
        match v.get("method").and_then(Value::as_str) {
            Some("mining.set_difficulty") => {
                if let Some(d) = v["params"][0].as_f64().filter(|d| d.is_finite() && *d > 0.0) {
                    share_diff = Some(d);
                    // Applies to the job in hand too (the reference bridge judges it so).
                    if let Some(job) = &last_job {
                        publish(job, &extranonce, d)?;
                    }
                }
            }
            Some("mining.set_extranonce") | Some("set_extranonce") => {
                if let Some(e) = v["params"][0].as_str() {
                    extranonce = e.to_string();
                    eprintln!("[miner] nonce prefix {extranonce:?}");
                    if let (Some(job), Some(d)) = (&last_job, share_diff) {
                        publish(job, &extranonce, d)?;
                    }
                }
            }
            Some("mining.notify") => match NotifiedJob::parse(&v["params"]) {
                Ok(job) => {
                    let Some(d) = share_diff else {
                        eprintln!("[miner] job {} before any difficulty: waiting", job.job_id);
                        last_job = Some(job);
                        continue;
                    };
                    eprintln!("[miner] job {} time {} difficulty {d}", job.job_id, job.timestamp);
                    publish(&job, &extranonce, d)?;
                    last_job = Some(job);
                }
                Err(e) => eprintln!("[miner] unusable job: {e}"),
            },
            Some(_) => {}
            None => match v.get("id").and_then(Value::as_u64) {
                Some(1) => {
                    // Bitmain form: [null, extranonce, miner bytes].
                    if let (Some(Value::Null), Some(e)) = (v["result"].get(0), v["result"].get(1).and_then(Value::as_str)) {
                        extranonce = e.to_string();
                        eprintln!("[miner] nonce prefix {extranonce:?} (from the subscribe answer)");
                    }
                }
                Some(3) => {
                    if v["result"] != json!(true) {
                        return Err(format!("authorization refused: {}", v["error"]));
                    }
                }
                Some(n) if n >= 100 => {
                    if v["result"] == json!(true) {
                        shared.accepted.fetch_add(1, Ordering::Relaxed);
                    } else {
                        shared.rejected.fetch_add(1, Ordering::Relaxed);
                        eprintln!("[miner] share rejected: {}", v["error"]);
                    }
                }
                _ => {}
            },
        }
    }
}

fn main() {
    let args = parse_args();
    if let Some(secs) = args.bench {
        bench(&args, secs);
        return;
    }
    let rate = measure(0.3) * args.threads as f64;
    let suggested = (rate * SHARE_SECS / 4_294_967_296.0).max(1e-12);
    eprintln!("[miner] {} threads, about {:.1} kH/s, suggesting difficulty {suggested:.3e}", args.threads, rate / 1e3);
    let shared = Arc::new(Shared {
        work: Mutex::new(None),
        hashes: AtomicU64::new(0),
        accepted: AtomicU64::new(0),
        rejected: AtomicU64::new(0),
        submit_id: AtomicU64::new(100),
        stop: AtomicBool::new(false),
        resume_at: Mutex::new(None),
    });
    let writer: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
    let (subtx, subrx) = mpsc::channel::<String>();
    {
        let writer = writer.clone();
        thread::spawn(move || {
            for line in subrx {
                if let Some(s) = writer.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                    let _ = s.write_all(format!("{line}\n").as_bytes());
                }
            }
        });
    }
    for lane in 0..args.threads {
        let (shared, subtx, user) = (shared.clone(), subtx.clone(), args.user.clone());
        let (stride, full, pause) = (args.threads as u64, args.full_nonce, args.share_pause);
        thread::spawn(move || mine_lane(lane as u64, stride, shared, subtx, user, full, pause));
    }
    {
        let shared = shared.clone();
        thread::spawn(move || {
            let mut last = (Instant::now(), 0u64);
            loop {
                thread::sleep(Duration::from_secs(30));
                let h = shared.hashes.load(Ordering::Relaxed);
                let dt = last.0.elapsed().as_secs_f64();
                eprintln!("[miner] {:.1} kH/s, shares accepted {} rejected {}", (h - last.1) as f64 / dt / 1e3,
                          shared.accepted.load(Ordering::Relaxed), shared.rejected.load(Ordering::Relaxed));
                last = (Instant::now(), h);
            }
        });
    }
    loop {
        let r = session(&args, &shared, &writer, suggested);
        *shared.work.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *writer.lock().unwrap_or_else(|e| e.into_inner()) = None;
        match r {
            Ok(()) => {}
            Err(e) => eprintln!("[miner] {e}"),
        }
        if args.once {
            shared.stop.store(true, Ordering::Relaxed);
            std::process::exit(1);
        }
        thread::sleep(Duration::from_secs(5));
    }
}
