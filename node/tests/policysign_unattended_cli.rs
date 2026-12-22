//! `gnb-cli policysign` as a bridge signer runs it: against its own node,
//! with no terminal, through the real binary.
//!
//! Three things are held here:
//!
//! 1. The node names its network in its chain's own words. An ObenBlock
//!    regtest node answers `getnetworkinfo` with `"network": "regtest"`, and
//!    `policysign` must read that through the chains' table
//!    (`core::chain::network_named`) and sign a regtest spend. Before this
//!    test it parsed the answer as an address network ("mainnet" or
//!    "testnet") and refused every ObenBlock regtest node with "unknown
//!    network", so no release of a bridge vault could be co-signed there.
//! 2. The key password is taken from `GNB_WALLET_PASSWORD_FILE` or
//!    `GNB_WALLET_PASSWORD`, the unattended forms `keycheck` and `pubkey`
//!    take, when one of them is set; otherwise from the terminal as before.
//! 3. Nothing else moved: without `--yes` and without a terminal nothing is
//!    signed, a node of another network or another chain id is refused
//!    before the wallet is opened, and a refused spend is left byte for byte.
//!
//! The node is a local fixture that answers the four calls the command
//! makes with what a node answers; the keys are made here and thrown away.
//! The same path on three real regtest nodes is the launch kit's local
//! rehearsal (`tools/ponte/ensaio_gnb.sh`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const PASSWORD: &str = "Correct-Horse-9-battery";
const OBB_REGTEST: &[&str] = &["--chain", "obenblock", "--regtest"];
const GNB_TESTNET: &[&str] = &["--testnet"];

/// A node, as far as `policysign` and `policysend` can tell: one reply per
/// method, every call recorded with its parameters.
struct Node {
    endpoint: String,
    replies: Arc<Mutex<BTreeMap<String, Value>>>,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Node {
    fn new(replies: &[(&str, Value)]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let replies: Arc<Mutex<BTreeMap<String, Value>>> =
            Arc::new(Mutex::new(replies.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (answers, seen, stopping) = (replies.clone(), calls.clone(), stop.clone());
        let worker = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // Accepted sockets inherit O_NONBLOCK on macOS.
                        stream.set_nonblocking(false).unwrap();
                        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        let mut bytes = Vec::new();
                        let mut buf = [0u8; 16 * 1024];
                        let request = loop {
                            let n = stream.read(&mut buf).unwrap();
                            assert!(n > 0 && bytes.len() < 4 * 1024 * 1024);
                            bytes.extend_from_slice(&buf[..n]);
                            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                                let header = String::from_utf8_lossy(&bytes[..end]).into_owned();
                                let len: usize = header
                                    .lines()
                                    .find_map(|l| {
                                        l.split_once(':')
                                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                            .map(|(_, v)| v.trim().parse().unwrap())
                                    })
                                    .unwrap();
                                if bytes.len() >= end + 4 + len {
                                    break serde_json::from_slice::<Value>(&bytes[end + 4..end + 4 + len]).unwrap();
                                }
                            }
                        };
                        let method = request["method"].as_str().unwrap().to_owned();
                        seen.lock().unwrap().push((method.clone(), request["params"].clone()));
                        let result = answers
                            .lock()
                            .unwrap()
                            .get(&method)
                            .cloned()
                            .unwrap_or_else(|| json!({"error": format!("the fixture has no answer for {method}")}));
                        let response = json!({"jsonrpc":"2.0", "id":request["id"], "result":result}).to_string();
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response.len(),
                            response
                        )
                        .unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) => panic!("fixture accept: {e}"),
                }
            }
        });
        Node { endpoint, replies, calls, stop, worker: Some(worker) }
    }

    fn set(&self, method: &str, reply: Value) {
        self.replies.lock().unwrap().insert(method.to_owned(), reply);
    }

    fn methods(&self) -> Vec<String> {
        self.calls.lock().unwrap().iter().map(|(m, _)| m.clone()).collect()
    }

    fn forget_calls(&self) {
        self.calls.lock().unwrap().clear();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.worker.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

/// How the key password reaches the command.
enum Pass<'a> {
    None,
    File(&'a Path),
    Env(&'a str),
}

/// Run the real `gnb-cli` with no terminal at all: standard input is closed
/// and the process is its own session, so a password prompt fails at once
/// and a confirmation question reads end of input.
fn cli(args: &[&str], pass: Pass) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gnb-cli"));
    cmd.args(args)
        .env_remove("GNB_RPC_API_KEY")
        .env_remove("GNB_WALLET_PASSWORD")
        .env_remove("GNB_WALLET_PASSWORD_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match pass {
        Pass::None => {}
        Pass::File(p) => {
            cmd.env("GNB_WALLET_PASSWORD_FILE", p);
        }
        Pass::Env(p) => {
            cmd.env("GNB_WALLET_PASSWORD", p);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                extern "C" {
                    fn setsid() -> i32;
                }
                if setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn().unwrap();
    // Opening a keystore is a deliberate slow key derivation in a debug build.
    let deadline = Instant::now() + Duration::from_secs(300);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("gnb-cli {args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn text(out: &Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn with<'a>(chain: &[&'a str], rest: &[&'a str]) -> Vec<&'a str> {
    chain.iter().chain(rest.iter()).copied().collect()
}

/// Throwaway keys of the test address family, each in a keystore of its own.
struct Keys {
    dir: tempfile::TempDir,
    keys: Vec<gnb::wallet::Keypair>,
    password_file: PathBuf,
}

impl Keys {
    fn new(n: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<_> = (0..n).map(|_| gnb::wallet::generate_keypair(true)).collect();
        for (i, k) in keys.iter().enumerate() {
            k.save_encrypted(&dir.path().join(format!("key{i}.json")), PASSWORD).unwrap();
        }
        let password_file = dir.path().join("password.txt");
        std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
        Keys { dir, keys, password_file }
    }

    fn store(&self, i: usize) -> String {
        self.dir.path().join(format!("key{i}.json")).to_str().unwrap().to_owned()
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_owned()
    }
}

fn count_signatures(spend_json: &str) -> usize {
    gnb::wallet::policy_spend::PolicySpend::from_json(spend_json).unwrap().signers().len()
}

// ── ObenBlock regtest: the release of a bridge vault ───────────────────────

const NEXT_HEIGHT: u64 = 300;
const VAULT_COIN: u64 = 400_000;
const BURN: u64 = 100_000;

/// What an ObenBlock regtest node answers (`node/src/rpc/mod.rs`,
/// `network_identity_json` and `getnetworkinfo`): the network is "regtest".
fn obenblock_regtest_identity() -> Value {
    json!({"chain":"obenblock", "network":"regtest", "chain_id":"0x4f420002", "hardening_activation_height":0})
}

/// A 2-of-3 vault made by `vaultcreate`, one coin in it, and the unsigned
/// release `vaultrelease` builds for a burn: the files of the bridge path.
struct Release {
    keys: Keys,
    spend: String,
    unsigned: String,
    node: Node,
}

impl Release {
    fn new() -> Self {
        let keys = Keys::new(4);
        let vault = keys.path("vault.json");
        let pk = |i: usize| hex::encode(&keys.keys[i].public_key);
        let (p0, p1, p2, p3) = (pk(0), pk(1), pk(2), pk(3));
        let made = cli(
            &with(OBB_REGTEST, &["vaultcreate", &vault, "--release", "2", &p0, &p1, &p2, "--recovery", "1", &p3, "--older", "10"]),
            Pass::None,
        );
        assert!(made.status.success(), "vaultcreate: {}", text(&made));

        // The recipient as this chain writes it (obb1t…): keycheck prints it.
        let checked = cli(&with(OBB_REGTEST, &["keycheck", &keys.store(3)]), Pass::File(&keys.password_file));
        assert!(checked.status.success(), "keycheck: {}", text(&checked));
        let recipient = String::from_utf8_lossy(&checked.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("address:").map(|a| a.trim().to_owned()))
            .expect("keycheck prints the address");
        assert!(recipient.starts_with("obb1t"), "{recipient}");

        let spend = keys.path("release.json");
        let coin_txid = hex::encode([0x51u8; 32]);
        let built = cli(
            &with(
                OBB_REGTEST,
                &[
                    "vaultrelease",
                    &vault,
                    &hex::encode([0xB7u8; 32]),
                    &recipient,
                    &BURN.to_string(),
                    "--utxo",
                    &format!("{coin_txid}:0:{VAULT_COIN}"),
                    "--out",
                    &spend,
                    "--next-height",
                    &NEXT_HEIGHT.to_string(),
                ],
            ),
            Pass::None,
        );
        assert!(built.status.success(), "vaultrelease: {}", text(&built));
        let unsigned = std::fs::read_to_string(&spend).unwrap();
        let parsed = gnb::wallet::policy_spend::PolicySpend::from_json(&unsigned).unwrap();
        assert_eq!(parsed.tx.version, 3, "ObenBlock is on the hardened rules from its first block");
        assert_eq!(parsed.signers().len(), 0);
        let script = hex::encode(parsed.locking_script());

        let tip = hex::encode([5u8; 32]);
        let node = Node::new(&[
            ("getnetworkinfo", obenblock_regtest_identity()),
            ("getdaginfo", json!({"next_block_height":NEXT_HEIGHT, "tip":tip})),
            (
                "getutxos",
                json!({"truncated":false, "next_block_height":NEXT_HEIGHT, "tip":tip, "utxos":[{
                    "txid":coin_txid, "index":0, "value":VAULT_COIN.to_string(), "script_pubkey":script,
                    "spent_in_mempool":false, "confirmations_at_next_block":8
                }]}),
            ),
            ("sendrawtransaction", json!({"txid":hex::encode([0x77u8; 32])})),
        ]);
        Release { keys, spend, unsigned, node }
    }

    fn sign(&self, chain: &[&str], key: usize, extra: &[&str], pass: Pass) -> Output {
        let store = self.keys.store(key);
        let mut args = with(chain, &["--rpc-url", &self.node.endpoint, "policysign", &self.spend, &store]);
        args.extend_from_slice(extra);
        cli(&args, pass)
    }

    fn assert_refused_before_the_wallet(&self, out: &Output, why: &str) {
        let said = text(out);
        assert!(!out.status.success(), "must be refused: {said}");
        assert!(said.contains(why), "expected {why:?} in: {said}");
        assert_eq!(std::fs::read_to_string(&self.spend).unwrap(), self.unsigned, "a refused spend stays unchanged");
        assert_eq!(self.node.methods(), ["getnetworkinfo"], "refused at the first answer: {said}");
        assert!(!said.contains("Wallet password") && !said.contains("Failed to read password"), "the wallet was reached: {said}");
        self.node.forget_calls();
    }
}

#[test]
fn an_obenblock_regtest_node_is_named_regtest_and_two_signers_cosign_a_vault_release() {
    let r = Release::new();

    // Signer 0: the password comes from a file.
    let first = r.sign(OBB_REGTEST, 0, &["--yes"], Pass::File(&r.keys.password_file));
    assert!(first.status.success(), "policysign against a node that says \"regtest\": {}", text(&first));
    assert!(String::from_utf8_lossy(&first.stdout).contains("1 of 2 signatures present"), "{}", text(&first));
    assert_eq!(r.node.methods(), ["getnetworkinfo", "getdaginfo", "getutxos", "getdaginfo"]);
    assert_eq!(count_signatures(&std::fs::read_to_string(&r.spend).unwrap()), 1);

    // Signer 2: the password comes from the environment.
    let second = r.sign(OBB_REGTEST, 2, &["--yes"], Pass::Env(PASSWORD));
    assert!(second.status.success(), "{}", text(&second));
    assert!(String::from_utf8_lossy(&second.stdout).contains("2 of 2 signatures present"), "{}", text(&second));
    assert_eq!(count_signatures(&std::fs::read_to_string(&r.spend).unwrap()), 2);

    // The signed release is a transaction the same binary sends.
    r.node.forget_calls();
    let sent = cli(&with(OBB_REGTEST, &["--rpc-url", &r.node.endpoint, "policysend", &r.spend]), Pass::None);
    assert!(sent.status.success() && String::from_utf8_lossy(&sent.stdout).contains("Broadcast OK"), "{}", text(&sent));
    let calls = r.node.calls.lock().unwrap();
    let (method, params) = calls.last().expect("one call");
    assert_eq!(method, "sendrawtransaction");
    let raw = params[0].as_str().expect("the transaction in hex");
    assert!(raw.starts_with("03000000"), "a version 3 transaction: {}", &raw[..16.min(raw.len())]);
}

#[test]
fn a_node_of_another_network_or_chain_is_refused_before_the_wallet_is_opened() {
    let r = Release::new();
    let pass = || Pass::File(&r.keys.password_file);

    // An ObenBlock mainnet node: a known name, another network.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "network":"mainnet", "chain_id":"0x4f420001", "hardening_activation_height":0}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "node network differs from the spend network");

    // A name no chain has.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "network":"signet", "chain_id":"0x4f420002", "hardening_activation_height":0}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "unknown network");

    // The right name under another chain id.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "network":"regtest", "chain_id":"0x4f420001", "hardening_activation_height":0}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "node chain id differs");

    // A chain id that is not a number.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "network":"regtest", "chain_id":"regtest", "hardening_activation_height":0}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "malformed chain id");

    // No network at all.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "chain_id":"0x4f420002", "hardening_activation_height":0}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "node did not report its network");

    // A GnB command line against an ObenBlock regtest node: "regtest" is not
    // a GnB network, whatever the address family of the spend.
    r.node.set("getnetworkinfo", obenblock_regtest_identity());
    r.assert_refused_before_the_wallet(&r.sign(GNB_TESTNET, 0, &["--yes"], pass()), "unknown network");

    // Another activation height than this signer's rules.
    r.node.set("getnetworkinfo", json!({"chain":"obenblock", "network":"regtest", "chain_id":"0x4f420002", "hardening_activation_height":17500}));
    r.assert_refused_before_the_wallet(&r.sign(OBB_REGTEST, 0, &["--yes"], pass()), "node hardening activation differs");
}

// ── GnB testnet: the password forms alone ──────────────────────────────────

/// A 1-of-2 policy spend on GnB testnet and a node that answers for it:
/// here the network name was never in the way, so each test below is about
/// the password and the confirmation only.
struct Plain {
    keys: Keys,
    spend: String,
    unsigned: String,
    node: Node,
}

impl Plain {
    fn new() -> Self {
        use gnb::core::{Transaction, TxInput, TxOutput};
        let keys = Keys::new(2);
        let policy =
            gnb::core::policy::SpendPolicy::new(1, keys.keys.iter().map(|k| k.public_key.clone()).collect(), 0, 0).unwrap();
        let previous = Transaction {
            version: 1,
            inputs: vec![TxInput { prev_txid: [3; 32], prev_index: 0, script_sig: Vec::new(), sequence: u32::MAX }],
            outputs: vec![TxOutput { value: 10_000_000, script_pubkey: policy.script_pubkey() }],
            locktime: 0,
        };
        let txid = hex::encode(previous.txid());
        let activation = gnb::core::activation::hardening_activation_height_for_signer(gnb::core::ChainId::Testnet);
        let height = if activation > u64::MAX - 2_000 { 1_000 } else { activation + 1_000 };
        let mut spend = gnb::wallet::policy_spend::PolicySpend::new(
            gnb::address::Network::Testnet,
            policy,
            &[(previous.txid(), 0, 10_000_000)],
            vec![8; 20],
            1_000_000,
            50_000,
            0,
        )
        .unwrap();
        spend.target_height(height).unwrap();
        let tip = hex::encode([5u8; 32]);
        let node = Node::new(&[
            ("getnetworkinfo", json!({"chain":"gnb", "network":"testnet", "chain_id":"0x474e0002", "hardening_activation_height":activation})),
            ("getdaginfo", json!({"next_block_height":height, "tip":tip})),
            (
                "getutxos",
                json!({"truncated":false, "next_block_height":height, "tip":tip, "utxos":[{
                    "txid":txid, "index":0, "value":"10000000", "script_pubkey":hex::encode(spend.locking_script()),
                    "spent_in_mempool":false, "confirmations_at_next_block":height - 100
                }]}),
            ),
            ("getrawtransaction", json!({"txid":txid, "hex":hex::encode(previous.to_wire_bytes(true)), "in_mempool":false})),
            ("gettransaction", json!({"txid":txid, "block_height":100, "block_hash":hex::encode([4u8; 32])})),
        ]);
        let unsigned = spend.to_json().unwrap();
        let path = keys.path("spend.json");
        std::fs::write(&path, &unsigned).unwrap();
        Plain { keys, spend: path, unsigned, node }
    }

    fn sign(&self, extra: &[&str], pass: Pass) -> Output {
        let store = self.keys.store(0);
        let mut args = with(GNB_TESTNET, &["--rpc-url", &self.node.endpoint, "policysign", &self.spend, &store]);
        args.extend_from_slice(extra);
        cli(&args, pass)
    }

    fn unchanged(&self) -> bool {
        std::fs::read_to_string(&self.spend).unwrap() == self.unsigned
    }
}

#[test]
fn policysign_takes_the_password_from_a_file_with_no_terminal() {
    let p = Plain::new();
    let out = p.sign(&["--yes"], Pass::File(&p.keys.password_file));
    assert!(out.status.success(), "GNB_WALLET_PASSWORD_FILE must open the key: {}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 of 1 signatures present"), "{}", text(&out));
    assert_eq!(count_signatures(&std::fs::read_to_string(&p.spend).unwrap()), 1);
}

#[test]
fn policysign_takes_the_password_from_the_environment_with_no_terminal() {
    let p = Plain::new();
    let out = p.sign(&["--yes"], Pass::Env(PASSWORD));
    assert!(out.status.success(), "GNB_WALLET_PASSWORD must open the key: {}", text(&out));
    assert_eq!(count_signatures(&std::fs::read_to_string(&p.spend).unwrap()), 1);
}

#[test]
fn a_wrong_or_missing_password_signs_nothing() {
    let p = Plain::new();
    let wrong = p.sign(&["--yes"], Pass::Env("Not-The-Password-77"));
    assert!(!wrong.status.success() && p.unchanged(), "{}", text(&wrong));
    assert!(text(&wrong).contains("Failed to load wallet"), "{}", text(&wrong));

    // Neither form set and no terminal: the prompt has nowhere to read from.
    let none = p.sign(&["--yes"], Pass::None);
    assert!(!none.status.success() && p.unchanged(), "{}", text(&none));
    assert!(text(&none).contains("Failed to read password"), "{}", text(&none));

    // A password file that does not exist is an error, not a prompt.
    let missing = p.keys.path("no-such-file.txt");
    let absent = p.sign(&["--yes"], Pass::File(Path::new(&missing)));
    assert!(!absent.status.success() && p.unchanged(), "{}", text(&absent));
    assert!(text(&absent).contains("GNB_WALLET_PASSWORD_FILE"), "{}", text(&absent));
}

#[test]
fn without_yes_and_without_a_terminal_nothing_is_signed() {
    let p = Plain::new();
    // The password is available, the review is printed, the question reads
    // end of input: the answer is no, and the key is never opened.
    let out = p.sign(&[], Pass::File(&p.keys.password_file));
    let said = text(&out);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("Sign this policy spend?") && said.contains("not signed"), "{said}");
    assert!(p.unchanged(), "a spend nobody confirmed stays unchanged");
    assert!(said.contains("Fee:"), "the review is shown before the question: {said}");
}
