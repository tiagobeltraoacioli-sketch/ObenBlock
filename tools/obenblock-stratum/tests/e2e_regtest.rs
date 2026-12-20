//! End to end on ObenBlock regtest: a real node (`gnb --chain obenblock
//! --regtest`, fresh data directory), this bridge, and two kinds of miners
//! connected to it: `obenblock-cpu-miner` (the default job form: four
//! words and a timestamp), then a device written here from the wire
//! protocol alone (an `IceRiverMiner` agent: the single-string job, the
//! extranonce from `mining.set_extranonce`, the target from
//! `mining.set_difficulty`; kHeavyHash from the consensus crate, no code of
//! this crate). Both find blocks through stratum, the bridge submits them
//! with their solution object, and the node accepts them: its block count
//! grows by every one of them and the coinbase outputs pay the configured
//! address.
//!
//! Needs the node binary, built from the repository root (not part of this
//! workspace):
//!
//! ```text
//! cargo build -p gnb --bin gnb
//! cargo test --manifest-path tools/obenblock-stratum/Cargo.toml -- --ignored
//! ```
//!
//! `OBB_NODE_BIN` names the binary; without it the test takes
//! `<repo>/target/release/gnb`, else `<repo>/target/debug/gnb`.

use std::net::TcpListener as StdListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use obenblock_stratum::rpc::RpcClient;
use obenblock_stratum::server::StratumServer;
use obenblock_stratum::types::{Network, Payout, StratumConfig};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

const API_KEY: &str = "3f9c2a7e5b1d48c6a0e7f2b9d4c18e56";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repository root")
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A regtest (testnet-slot) single-key address for `hash`:
/// `obb1t ‖ hex(hash ‖ SHA3(SHA3(hash))[:4])`.
fn regtest_address(hash: [u8; 20]) -> String {
    let check = Sha3_256::digest(Sha3_256::digest(hash));
    format!("obb1t{}{}", hex::encode(hash), hex::encode(&check[..4]))
}

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn node_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("node.log")).unwrap_or_default()
        .lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
}

async fn block_count(rpc: &RpcClient) -> Option<u64> {
    rpc.call("getblockcount", json!([])).await.ok().and_then(|v| v.as_u64())
}

async fn tip_height(rpc: &RpcClient) -> Option<u64> {
    rpc.call("getdaginfo", json!([])).await.ok().and_then(|v| v.get("tip_height").and_then(Value::as_u64))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the node binary: cargo build -p gnb --bin gnb (see the module docs)"]
async fn cpu_miner_mines_regtest_blocks_through_stratum() {
    let _ = env_logger::builder().is_test(true).filter_level(log::LevelFilter::Info).try_init();
    let root = repo_root();
    let node_bin = std::env::var("OBB_NODE_BIN").map(PathBuf::from).unwrap_or_else(|_| {
        let release = root.join("target/release/gnb");
        if release.exists() { release } else { root.join("target/debug/gnb") }
    });
    assert!(node_bin.exists(), "node binary {} missing: cargo build -p gnb --bin gnb", node_bin.display());

    let tmp = tempfile::tempdir().unwrap();
    let snapshot = tmp.path().join("bloch-g3-carryover.tsv");
    let out = Command::new("gzip").arg("-dc").arg(root.join("genesis/bloch-g3-carryover.tsv.gz")).output().unwrap();
    assert!(out.status.success(), "gunzip the carry-over snapshot");
    std::fs::write(&snapshot, &out.stdout).unwrap();

    let (rpc_port, p2p_port) = (free_port(), free_port());
    let log = std::fs::File::create(tmp.path().join("node.log")).unwrap();
    let node = Command::new(&node_bin)
        .args(["--chain", "obenblock", "--regtest", "--no-default-dns-seed"])
        .arg("--data-dir").arg(tmp.path().join("data"))
        .arg("--carryover-snapshot").arg(&snapshot)
        .args(["--rpc-port", &rpc_port.to_string(), "--rpc-api-key", API_KEY])
        .args(["--listen", &format!("/ip4/127.0.0.1/tcp/{p2p_port}")])
        .env("RUST_LOG", "info")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("start the node");
    let mut node = Killed(node);

    let rpc = RpcClient::new(format!("127.0.0.1:{rpc_port}"), Some(API_KEY.into()));
    let t0 = Instant::now();
    let start_height = loop {
        if let Some(h) = tip_height(&rpc).await {
            break h;
        }
        if node_log(tmp.path()).contains("refusing to start the RPC") {
            panic!("node RPC refused to start:\n{}", node_log(tmp.path()));
        }
        if let Ok(Some(status)) = node.0.try_wait() {
            panic!("node exited ({status}):\n{}", node_log(tmp.path()));
        }
        assert!(t0.elapsed() < Duration::from_secs(300), "node RPC not up:\n{}", node_log(tmp.path()));
        tokio::time::sleep(Duration::from_millis(500)).await;
    };

    let start_count = block_count(&rpc).await.expect("getblockcount");
    let hash = [0x42u8; 20];
    let address = regtest_address(hash);
    let cfg = StratumConfig {
        listen_addr: "127.0.0.1:0".into(),
        metrics_addr: String::new(),
        rpc_addr: format!("127.0.0.1:{rpc_port}"),
        rpc_api_key: Some(API_KEY.into()),
        network: Network::Regtest,
        payout: Payout { address: address.clone(), script_pubkey: hash.to_vec() },
        poll_interval: Duration::from_millis(200),
        refresh_interval: Duration::from_secs(10),
        // The regtest pow limit is difficulty 2^-31: the floor goes there, so
        // the network difficulty caps the share difficulty and about every
        // share is a block.
        vardiff_initial: 2f64.powi(-31),
        vardiff_min: 2f64.powi(-31),
        ..StratumConfig::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum_addr = listener.local_addr().unwrap();
    let server = StratumServer::new(cfg);
    let metrics = server.metrics();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(server.run_on(listener, async { let _ = stop_rx.await; }));

    let miner = Command::new(env!("CARGO_BIN_EXE_obenblock-cpu-miner"))
        .args(["-o", &format!("stratum+tcp://{stratum_addr}"), "-u", &format!("{address}.e2e"), "-t", "2", "--once", "--share-pause-ms", "300"])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start the CPU miner");
    let _miner = Killed(miner);

    // Five blocks through stratum.
    let want = 5u64;
    let t1 = Instant::now();
    loop {
        let accepted = metrics.blocks_accepted.load(Ordering::Relaxed);
        if accepted >= want {
            break;
        }
        assert!(t1.elapsed() < Duration::from_secs(240),
                "only {accepted} blocks accepted (rejected {}, shares {}):\n{}",
                metrics.blocks_rejected.load(Ordering::Relaxed), metrics.shares_accepted.load(Ordering::Relaxed),
                node_log(tmp.path()));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(metrics.blocks_rejected.load(Ordering::Relaxed), 0, "the node refused a block:\n{}", node_log(tmp.path()));
    let s = metrics.snapshot();
    assert!(s.shares_accepted >= want);
    drop(_miner);

    // A device of the single-string job form: three more blocks, accepted.
    let before = metrics.blocks_accepted.load(Ordering::Relaxed);
    let user = format!("{address}.device");
    let addr = stratum_addr.to_string();
    let device = tokio::task::spawn_blocking(move || wire_device(&addr, &user, 3, Duration::from_secs(120)));
    let submitted = device.await.unwrap().unwrap_or_else(|e| panic!("device: {e}\n{}", node_log(tmp.path())));
    assert_eq!(submitted, 3);
    let t4 = Instant::now();
    while metrics.blocks_accepted.load(Ordering::Relaxed) < before + 3 {
        assert!(t4.elapsed() < Duration::from_secs(30), "device blocks not accepted (rejected {}):\n{}",
                metrics.blocks_rejected.load(Ordering::Relaxed), node_log(tmp.path()));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(metrics.blocks_rejected.load(Ordering::Relaxed), 0, "the node refused a block:\n{}", node_log(tmp.path()));
    let want = want + 3;

    // The node holds every one of them. (Blocks found on the same parents
    // by the CPU miner are DAG siblings at one height, so the block count,
    // not the tip height, grows by `want`; the device's blocks each build
    // on the previous one.)
    let t2 = Instant::now();
    loop {
        let n = block_count(&rpc).await.unwrap_or(0);
        let h = tip_height(&rpc).await.unwrap_or(0);
        if n >= start_count + want && h >= start_height + 3 {
            break;
        }
        assert!(t2.elapsed() < Duration::from_secs(30),
                "block count {n} (started at {start_count}), tip height {h} (started at {start_height})");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Their coinbases pay the configured address (the node's view).
    let t3 = Instant::now();
    loop {
        let info = rpc.call("getaddressinfo", json!([address])).await.unwrap_or(Value::Null);
        let utxos = info.get("utxo_count").and_then(Value::as_u64).unwrap_or(0);
        if utxos >= 1 {
            break;
        }
        assert!(t3.elapsed() < Duration::from_secs(30), "no output to {address}: {info}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let _ = stop_tx.send(());
    let _ = server_task.await;
}

/// A device that knows the wire protocol only, as an IceRiver unit speaks
/// it: `mining.subscribe` with its agent string, `mining.authorize`, the
/// nonce prefix from `mining.set_extranonce`, the share target from
/// `mining.set_difficulty` (difficulty 1 = 2^224), and for every
/// `mining.notify` 80 hex digits: the 32 bytes of the pre-pow hash, then
/// the timestamp as a little-endian u64. It scans the nonces under its
/// prefix, submits the first one whose kHeavyHash is under the share target
/// (its own part only, without the prefix), and waits for the next job.
/// Returns how many submissions were accepted.
fn wire_device(addr: &str, user: &str, blocks: usize, limit: Duration) -> Result<usize, String> {
    use std::io::{BufRead, BufReader, Write};
    let deadline = Instant::now() + limit;
    let stream = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut wr = stream.try_clone().unwrap();
    let mut send = |v: Value| wr.write_all(format!("{v}\n").as_bytes()).map_err(|e| e.to_string());
    send(json!({"id": 1, "method": "mining.subscribe", "params": ["IceRiverMiner-v1.1", "EthereumStratum/1.0.0"]}))?;
    send(json!({"id": 2, "method": "mining.authorize", "params": [user, "x"]}))?;
    let mut rd = BufReader::new(stream);
    let (mut extranonce, mut difficulty) = (String::new(), None::<f64>);
    let (mut counter, mut pending, mut accepted) = (0u64, 0usize, 0usize);
    let (mut latest, mut mined): (Option<Value>, Value) = (None, Value::Null);
    let mut line = String::new();
    while accepted < blocks {
        if Instant::now() > deadline {
            return Err(format!("only {accepted} block shares accepted"));
        }
        line.clear();
        match rd.read_line(&mut line) {
            Ok(0) => return Err("server closed the connection".into()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.to_string()),
        }
        let v: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
        match (v["id"].as_u64(), v["method"].as_str()) {
            (Some(1), None) if v["result"] != json!([true, "EthereumStratum/1.0.0"]) => return Err(format!("subscribe: {v}")),
            (Some(2), None) if v["result"] != json!(true) => return Err(format!("authorize: {v}")),
            (Some(id), None) if id >= 100 => {
                if v["result"] == json!(true) {
                    accepted += 1;
                } else {
                    return Err(format!("block share rejected: {v}"));
                }
                pending -= 1;
            }
            (_, Some("mining.set_extranonce")) => extranonce = v["params"][0].as_str().ok_or("extranonce")?.to_string(),
            (_, Some("mining.set_difficulty")) => difficulty = Some(v["params"][0].as_f64().ok_or("difficulty")?),
            (_, Some("mining.notify")) => latest = Some(v["params"].clone()),
            _ => {}
        }
        // One block share in flight; then the newest job not mined yet.
        if pending == 0 && accepted < blocks {
            if let (Some(p), Some(diff)) = (latest.as_ref().filter(|p| p[1] != mined), difficulty) {
                mined = p[1].clone();
                let raw = hex::decode(p[1].as_str().ok_or("a single-string job")?).map_err(|e| e.to_string())?;
                if raw.len() != 40 {
                    return Err(format!("job of {} bytes", raw.len()));
                }
                let pre: [u8; 32] = raw[..32].try_into().unwrap();
                let time = u64::from_le_bytes(raw[32..].try_into().unwrap());
                let state = gnb_smh::kheavyhash::State::new(&pre, time).ok_or("kHeavyHash state")?;
                let free_bits = 64 - 4 * extranonce.len() as u32;
                let prefix = if extranonce.is_empty() { 0 } else { u64::from_str_radix(&extranonce, 16).unwrap() << free_bits };
                // The pow hash is a little-endian number; as a float it is
                // compared with 2^224 / difficulty.
                let limit = 2f64.powi(224) / diff;
                let part = (0u64..).find(|n| {
                    let h = state.pow_hash(prefix | n);
                    h.iter().rev().fold(0f64, |acc, b| acc * 256.0 + f64::from(*b)) < limit
                }).unwrap();
                counter += 1;
                pending += 1;
                send(json!({"id": 100 + counter, "method": "mining.submit", "params": [user, p[0], format!("{part:x}")]}))?;
            }
        }
    }
    Ok(accepted)
}
