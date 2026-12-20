//! The whole stratum path against a mock node (no node binary needed): the
//! mock answers `getdaginfo` and `getblocktemplate` (a kHeavyHash header job
//! built from the node's job vectors for the requested script and
//! extranonce, at the current time) and judges `submitblock` the way the
//! node does: it writes the solution's version, time and nonce into the
//! header of the job the block belongs to and checks
//! `kHeavyHash(pre_pow_hash, time, nonce) <= target(bits)` with
//! `gnb_smh::obb_pow::verify_header`. `obenblock-cpu-miner` connects to the
//! real bridge over TCP in each firmware family's dialect; the tests check
//! that blocks reach `submitblock`, that every one is valid, and what the
//! bridge put on the wire.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obenblock_stratum::server::StratumServer;
use obenblock_stratum::types::{Network, Payout, PayoutMode, StratumConfig};
use obenblock_stratum::validator::{PowHeader, POW_HEADER_LEN};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// One `submitblock` the mock received and what it made of it.
#[derive(Clone, Debug)]
struct Submitted {
    header: PowHeader,
    valid: bool,
    /// The script the job's coinbase pays.
    script: Vec<u8>,
}

#[derive(Default)]
struct Mock {
    /// Issued jobs: block hex -> (header with nonce 0, extranonce hex, script).
    issued: HashMap<String, ([u8; POW_HEADER_LEN], String, Vec<u8>)>,
    submitted: Vec<Submitted>,
    /// Scripts header jobs were requested for.
    scripts: Vec<Vec<u8>>,
}

type Shared = Arc<Mutex<Mock>>;

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn answer(mock: &Shared, req: &Value) -> Value {
    match req["method"].as_str().unwrap() {
        "getdaginfo" => json!({"tips": ["11"], "tip_height": 0}),
        "getblocktemplate" => {
            let hj = &req["params"][0]["header_job"];
            let script = hex::decode(hj["coinbase_script_pubkey"].as_str().expect("a script")).unwrap();
            let en: [u8; 8] = hex::decode(hj["extranonce"].as_str().expect("an extranonce")).unwrap().try_into().unwrap();
            let t = obenblock_stratum::fixtures::template_for(0, Some(unix_now()), Some(&script), Some(en));
            let job = &t["kheavyhash"]["header_job"];
            let header: [u8; POW_HEADER_LEN] = hex::decode(job["header"].as_str().unwrap()).unwrap().try_into().unwrap();
            let mut m = mock.lock().unwrap();
            m.issued.insert(job["block"].as_str().unwrap().to_string(), (header, hex::encode(en), script.clone()));
            if !m.scripts.contains(&script) {
                m.scripts.push(script);
            }
            t
        }
        "submitblock" => {
            let mut m = mock.lock().unwrap();
            let Some((header, en, script)) = m.issued.get(req["params"][0].as_str().unwrap()).cloned() else {
                return json!({"error": "rejected: not a block of an issued job"});
            };
            let sol = &req["params"][1];
            // The node's rules for the solution object (docs/OBENBLOCK-MINING.md §3.4).
            if sol.as_object().is_none_or(|o| o.keys().any(|k| !matches!(k.as_str(), "version" | "time" | "nonce" | "extranonce"))) {
                return json!({"error": "solution: unknown field"});
            }
            if sol["extranonce"].as_str() != Some(en.as_str()) {
                return json!({"error": "rejected: another extranonce than the job's (another Merkle root)"});
            }
            let mut h = PowHeader::from_bytes(&header);
            let (Some(version), Some(time), Some(nonce)) = (sol["version"].as_u64(), sol["time"].as_u64(), sol["nonce"].as_u64())
            else {
                return json!({"error": "solution: version, time and nonce are required integers"});
            };
            h.version = version as u32;
            h.time = time;
            h.nonce = nonce;
            // The pre-pow hash covers the version: a changed one is another job.
            let valid = h.version == PowHeader::from_bytes(&header).version
                && gnb_smh::obb_pow::verify_header(&h.to_bytes());
            m.submitted.push(Submitted { header: h, valid, script });
            if valid {
                let mut id = h.id();
                id.reverse();
                json!({"accepted": true, "hash": hex::encode(id)})
            } else {
                json!({"error": "rejected: bad proof of work"})
            }
        }
        other => json!({"error": format!("unknown {other}")}),
    }
}

async fn serve_mock(listener: TcpListener, mock: Shared) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else { return };
        let mock = mock.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            let body = loop {
                let n = s.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break buf[end + 4..end + 4 + len].to_vec();
                }
            };
            let req: Value = serde_json::from_slice(&body).unwrap();
            let out = json!({"jsonrpc": "2.0", "id": req["id"], "result": answer(&mock, &req)}).to_string();
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                               out.len());
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        });
    }
}

fn main_address(hash: [u8; 20]) -> String {
    let check = Sha3_256::digest(Sha3_256::digest(hash));
    format!("obb1q{}{}", hex::encode(hash), hex::encode(&check[..4]))
}

const POOL_HASH: [u8; 20] = [0x50; 20];

struct Rig {
    mock: Shared,
    stratum: std::net::SocketAddr,
    metrics: Arc<obenblock_stratum::types::Metrics>,
}

/// A mock node and a bridge on it. The vector job has the regtest pow limit
/// (network difficulty 2^-31), so the share difficulty floor is set there:
/// the bridge announces 2^-31 and about every share is a block.
async fn rig(mode: PayoutMode, nonce_prefix_len: usize) -> Rig {
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let mock: Shared = Arc::new(Mutex::new(Mock::default()));
    tokio::spawn(serve_mock(rpc_listener, mock.clone()));
    let cfg = StratumConfig {
        listen_addr: "127.0.0.1:0".into(),
        metrics_addr: String::new(),
        rpc_addr: rpc_addr.to_string(),
        network: Network::Mainnet,
        payout: Payout { address: main_address(POOL_HASH), script_pubkey: POOL_HASH.to_vec() },
        payout_mode: mode,
        nonce_prefix_len,
        poll_interval: Duration::from_millis(100),
        refresh_interval: Duration::from_secs(2),
        vardiff_initial: 2f64.powi(-31),
        vardiff_min: 2f64.powi(-31),
        ..StratumConfig::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum = listener.local_addr().unwrap();
    let server = StratumServer::new(cfg);
    let metrics = server.metrics();
    tokio::spawn(server.run_on(listener, std::future::pending()));
    Rig { mock, stratum, metrics }
}

struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cpu_miner(rig: &Rig, user: &str, extra: &[&str]) -> Killed {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_obenblock-cpu-miner"));
    cmd.args(["-o", &format!("stratum+tcp://{}", rig.stratum), "-u", user, "-t", "2", "--once", "--share-pause-ms", "150"])
        .args(extra)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    Killed(cmd.spawn().unwrap())
}

/// Wait until the mock saw `n` blocks; every one must be valid.
async fn wait_blocks(rig: &Rig, n: usize) -> Vec<Submitted> {
    let t0 = Instant::now();
    loop {
        let got = rig.mock.lock().unwrap().submitted.clone();
        if got.len() >= n {
            assert!(got.iter().all(|s| s.valid), "the node refused a block: {got:?}");
            return got;
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "only {} blocks submitted; {:?}", got.len(), rig.metrics.snapshot());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn distinct(blocks: &[Submitted]) {
    let mut ids: Vec<_> = blocks.iter().map(|b| b.header.id()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), blocks.len(), "no block is submitted twice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cpu_miner_blocks_reach_submitblock_and_are_valid() {
    let rig = rig(PayoutMode::Pool, 2).await;
    let _miner = cpu_miner(&rig, &format!("{}.t", main_address([0x11; 20])), &[]);
    let blocks = wait_blocks(&rig, 3).await;
    distinct(&blocks);
    for b in &blocks {
        assert_eq!(b.script, POOL_HASH.to_vec(), "pool mode: every block pays the configured address");
        assert!(unix_now().abs_diff(b.header.time) < 120, "the job's own time, never re-stamped");
    }
    // One connection: every nonce carries its two-byte prefix.
    let prefixes: Vec<u64> = blocks.iter().map(|b| b.header.nonce >> 48).collect();
    assert!(prefixes.iter().all(|p| *p == prefixes[0]), "{prefixes:x?}");
    assert_eq!(rig.mock.lock().unwrap().scripts, vec![POOL_HASH.to_vec()]);
    let s = rig.metrics.snapshot();
    assert!(s.blocks_found >= 3 && s.shares_accepted >= 3, "{s:?}");
    // The node accepted them (blocks_accepted trails submitblock's answer).
    let t0 = Instant::now();
    while rig.metrics.snapshot().blocks_accepted < 3 {
        assert!(t0.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rig.metrics.snapshot().blocks_rejected, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iceriver_form_with_full_nonces_mines_blocks() {
    // The single-string job, and the whole 16-digit nonce in the submit.
    let rig = rig(PayoutMode::Pool, 2).await;
    let _miner = cpu_miner(&rig, &main_address([0x12; 20]), &["--agent", "IceRiverMiner-cpu-test", "--full-nonce"]);
    distinct(&wait_blocks(&rig, 3).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bitmain_form_mines_blocks() {
    // The extranonce arrives in the subscribe answer; three-byte prefix.
    let rig = rig(PayoutMode::Pool, 3).await;
    let _miner = cpu_miner(&rig, &main_address([0x13; 20]), &["--agent", "GodMiner-cpu-test"]);
    let blocks = wait_blocks(&rig, 3).await;
    distinct(&blocks);
    let prefixes: Vec<u64> = blocks.iter().map(|b| b.header.nonce >> 40).collect();
    assert!(prefixes.iter().all(|p| *p == prefixes[0]), "{prefixes:x?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_extranonce_mines_blocks() {
    let rig = rig(PayoutMode::Pool, 0).await;
    let _miner = cpu_miner(&rig, &main_address([0x14; 20]), &[]);
    distinct(&wait_blocks(&rig, 2).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miner_mode_pays_each_miner_its_own_address() {
    let rig = rig(PayoutMode::Miner, 2).await;
    let (a, b) = ([0xA1u8; 20], [0xB2u8; 20]);
    let _ma = cpu_miner(&rig, &format!("{}.a", main_address(a)), &[]);
    let _mb = cpu_miner(&rig, &format!("{}.b", main_address(b)), &["--agent", "BzMiner-cpu-test"]);
    let t0 = Instant::now();
    loop {
        let got = rig.mock.lock().unwrap().submitted.clone();
        assert!(got.iter().all(|s| s.valid), "{got:?}");
        let paid = |h: [u8; 20]| got.iter().filter(|s| s.script == h.to_vec()).count();
        if paid(a) >= 2 && paid(b) >= 2 {
            assert_eq!(paid(POOL_HASH), 0, "nobody mines to the configured address here");
            distinct(&got);
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(90), "blocks so far: a {} b {}; {:?}", paid(a), paid(b), rig.metrics.snapshot());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let scripts = rig.mock.lock().unwrap().scripts.clone();
    assert!(scripts.contains(&a.to_vec()) && scripts.contains(&b.to_vec()), "one header job per payout script");
}

/// A scripted client (no miner code): the exact lines the bridge writes to a
/// Bitmain agent and to an IceRiver agent, and the errors of bad submits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wire_is_the_reference_dialect() {
    let rig = rig(PayoutMode::Pool, 2).await;
    let user = main_address([0x21; 20]);

    async fn read(rd: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(20), rd.read_line(&mut line)).await.expect("a line in time").unwrap();
        line.trim_end().to_string()
    }

    // Bitmain.
    let (rd, mut wr) = TcpStream::connect(rig.stratum).await.unwrap().into_split();
    let mut rd = BufReader::new(rd);
    wr.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"GodMiner/2.0.0\"]}\n").await.unwrap();
    let sub = read(&mut rd).await;
    let subv: Value = serde_json::from_str(&sub).unwrap();
    let en = subv["result"][1].as_str().expect("the extranonce in the subscribe answer").to_string();
    assert_eq!(sub, format!(r#"{{"id":1,"result":[null,"{en}",6],"error":null}}"#));
    assert_eq!(en.len(), 4);
    wr.write_all(format!("{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{user}.rig\",\"x\"]}}\n").as_bytes()).await.unwrap();
    assert_eq!(read(&mut rd).await, r#"{"id":2,"result":true,"error":null}"#);
    assert_eq!(read(&mut rd).await, format!(r#"{{"id":null,"jsonrpc":"2.0","method":"mining.set_extranonce","params":["{en}",6]}}"#));
    let diff: Value = serde_json::from_str(&read(&mut rd).await).unwrap();
    assert_eq!(diff["method"], "mining.set_difficulty");
    assert_eq!(diff["params"][0].as_f64(), Some(2f64.powi(-31)));
    let notify: Value = serde_json::from_str(&read(&mut rd).await).unwrap();
    assert_eq!((notify["method"].as_str(), notify["params"][0].as_str(), notify["id"].as_u64()), (Some("mining.notify"), Some("1"), Some(1)));
    let words: Vec<u64> = notify["params"][1].as_array().expect("four words").iter().map(|w| w.as_u64().unwrap()).collect();
    assert_eq!(words.len(), 4);
    let time = notify["params"][2].as_u64().expect("the timestamp");
    // The words are the pre_pow_hash of the job the mock issued, little-endian.
    let mut pre = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        pre[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    let issued: Vec<PowHeader> = rig.mock.lock().unwrap().issued.values().map(|(h, ..)| PowHeader::from_bytes(h)).collect();
    assert!(issued.iter().any(|h| h.pre_pow_hash() == pre && h.time == time), "the job is the node's");

    // A nonce found from the wire data alone, submitted as the miner's part.
    let state = gnb_smh::kheavyhash::State::new(&pre, time).unwrap();
    let prefix = u64::from_str_radix(&en, 16).unwrap() << 48;
    let target = obenblock_stratum::validator::difficulty_to_target(2f64.powi(-31));
    let good = (0u64..).find(|n| obenblock_stratum::validator::meets_share_target(&state.pow_hash(prefix | n), &target)).unwrap();
    let bad = (0u64..).find(|n| state.pow_hash(prefix | n)[31] >= 0x80).unwrap();
    // The bridge may send a refreshed job at any moment: skip notifications.
    async fn answer_to(rd: &mut BufReader<tokio::net::tcp::OwnedReadHalf>, id: u64) -> String {
        loop {
            let l = read(rd).await;
            let v: Value = serde_json::from_str(&l).unwrap();
            if v.get("method").is_none() && v["id"].as_u64() == Some(id) {
                return l;
            }
        }
    }
    let submit = |id: u64, job: &str, nonce: String| format!("{{\"id\":{id},\"method\":\"mining.submit\",\"params\":[\"{user}.rig\",\"{job}\",\"{nonce}\"]}}\n");
    wr.write_all(submit(10, "1", format!("{bad:x}")).as_bytes()).await.unwrap();
    assert_eq!(answer_to(&mut rd, 10).await, r#"{"id":10,"result":null,"error":[23,"Invalid difficulty",null]}"#);
    wr.write_all(submit(11, "1", format!("0x{good:012x}")).as_bytes()).await.unwrap();
    assert_eq!(answer_to(&mut rd, 11).await, r#"{"id":11,"result":true,"error":null}"#);
    wr.write_all(submit(12, "1", format!("{:016x}", prefix | good)).as_bytes()).await.unwrap();
    assert_eq!(answer_to(&mut rd, 12).await, r#"{"id":12,"result":null,"error":[22,"Duplicate share submitted",null]}"#);
    wr.write_all(submit(13, "4000000000", "1".into()).as_bytes()).await.unwrap();
    assert_eq!(answer_to(&mut rd, 13).await, r#"{"id":13,"result":null,"error":[21,"Job not found",null]}"#);
    wr.write_all(submit(14, "1", "xyz".into()).as_bytes()).await.unwrap();
    assert_eq!(answer_to(&mut rd, 14).await, r#"{"id":14,"result":null,"error":[20,"Unknown problem",null]}"#);
    let blocks = wait_blocks(&rig, 1).await;
    assert_eq!(blocks[0].header.nonce, prefix | good, "the block the node got is the nonce the miner found");
    assert_eq!(blocks[0].header.time, time);

    // IceRiver: the default subscribe answer and the single-string job.
    let (rd, mut wr) = TcpStream::connect(rig.stratum).await.unwrap().into_split();
    let mut rd = BufReader::new(rd);
    wr.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"IceRiverMiner-v1.1\",\"EthereumStratum/1.0.0\"]}\n").await.unwrap();
    assert_eq!(read(&mut rd).await, r#"{"id":1,"result":[true,"EthereumStratum/1.0.0"],"error":null}"#);
    wr.write_all(format!("{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{user}\",\"x\"]}}\n").as_bytes()).await.unwrap();
    assert_eq!(read(&mut rd).await, r#"{"id":2,"result":true,"error":null}"#);
    let se: Value = serde_json::from_str(&read(&mut rd).await).unwrap();
    assert_eq!(se["method"], "mining.set_extranonce");
    let en2 = se["params"][0].as_str().unwrap().to_string();
    assert_eq!(se["params"], json!([en2]));
    assert_ne!(en2, en, "another connection, another prefix");
    assert_eq!(serde_json::from_str::<Value>(&read(&mut rd).await).unwrap()["method"], "mining.set_difficulty");
    let notify: Value = serde_json::from_str(&read(&mut rd).await).unwrap();
    let big = notify["params"][1].as_str().expect("one hex string");
    assert_eq!(notify["params"].as_array().unwrap().len(), 2);
    assert_eq!(big.len(), 80);
    let raw = hex::decode(big).unwrap();
    let time = u64::from_le_bytes(raw[32..].try_into().unwrap());
    let issued: Vec<PowHeader> = rig.mock.lock().unwrap().issued.values().map(|(h, ..)| PowHeader::from_bytes(h)).collect();
    assert!(issued.iter().any(|h| h.pre_pow_hash()[..] == raw[..32] && h.time == time));
}
