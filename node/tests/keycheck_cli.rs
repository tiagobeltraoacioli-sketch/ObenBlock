//! G3-RESTORE: `gnb-cli keycheck <wallet.json>` through the real binary.
//!
//! The command is the offline check an owner runs on a single-key wallet
//! file before funds are assigned to its key: it opens the file with its
//! password and prints exactly two lines, the address as the chain shows it
//! and whether the stored key matches it. It writes nothing and contacts no
//! node.
//!
//! The files are the fixtures of
//! `crates/gnb-crypto/tests/vectors/keystore-fixtures` (KEYSTORE-FIXTURES.md
//! there: TEST KEYS with published passwords, one of them a file the Bloch
//! command-line wallet wrote). Each run works on a scratch copy; the
//! password reaches the command through `GNB_WALLET_PASSWORD_FILE`, the
//! unattended form of the prompt (the prompt itself reads the terminal and
//! cannot be driven from a test).

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const OBB_MAINNET: &[&str] = &["--chain", "obenblock", "--mainnet"];
const OBB_NO_NETWORK: &[&str] = &["--chain", "obenblock"];
const OBB_REGTEST: &[&str] = &["--chain", "obenblock", "--regtest"];
const GNB_MAINNET: &[&str] = &["--mainnet"];
const OWN_PASSWORD: &str = "Correct-Horse-9-battery";

/// (file, password, the 40 hex digits of the key hash)
const GOOD: [(&str, &str, &str); 4] = [
    ("bloch-cli-keystore-v2.json", "Testpassword1!", "4c2c19d8ea9945bc1c9799a9ea958df76a3e45a6"),
    ("keystore-v2-pre-envelope.json", OWN_PASSWORD, "a6697d0a50b32bc5a69236d060952af33acbba72"),
    ("keystore-v3.json", OWN_PASSWORD, "dbbbc4513159aefeaabb9571ffff26a1d0bf79c7"),
    ("keyfile-v1.json", OWN_PASSWORD, "98a2bb01e49382d5a50a93371279b5299476ff32"),
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/gnb-crypto/tests/vectors/keystore-fixtures").join(name)
}

/// A scratch directory holding a copy of `name` and a password file.
struct Scratch {
    dir: tempfile::TempDir,
    wallet: PathBuf,
    original: Vec<u8>,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let original = std::fs::read(fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let wallet = dir.path().join(name);
        std::fs::write(&wallet, &original).unwrap();
        Scratch { dir, wallet, original }
    }

    /// Run `keycheck` on the copy. The node address points at a port
    /// nothing listens on: the command never uses it.
    fn keycheck(&self, chain: &[&str], password: &str) -> Output {
        let password_file = self.dir.path().join("password.txt");
        std::fs::write(&password_file, format!("{password}\n")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
            .args(chain).args(["--rpc-host", "127.0.0.1", "--rpc-port", "1"])
            .args(["keycheck", self.wallet.to_str().unwrap()])
            .env_remove("GNB_RPC_API_KEY").env_remove("GNB_WALLET_PASSWORD")
            .env("GNB_WALLET_PASSWORD_FILE", &password_file)
            .stdin(Stdio::null())
            .output().expect("run offline CLI");
        std::fs::remove_file(&password_file).unwrap();
        out
    }

    /// Nothing was written: the wallet file has its bytes and is alone.
    fn assert_untouched(&self, what: &str) {
        assert_eq!(std::fs::read(&self.wallet).unwrap(), self.original, "{what}: the wallet file changed");
        let names: Vec<String> = std::fs::read_dir(self.dir.path()).unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec![self.wallet.file_name().unwrap().to_string_lossy().into_owned()],
            "{what}: a file was written beside the wallet");
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The owner's case: every single-key wallet file version (the Bloch-made
/// keystore v2 first) prints the `obb1q` address of its key and "yes", exit
/// code 0, two lines and nothing else, no file written or changed (a
/// version-2 file is NOT rewritten as version 3 and gets no `.v2.bak`).
#[test]
fn keycheck_prints_the_address_and_yes_for_every_wallet_file_version() {
    for (name, password, key_hash) in GOOD {
        let scratch = Scratch::new(name);
        let out = scratch.keycheck(OBB_MAINNET, password);
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{name}: exactly two lines: {text}");
        let address = lines[0].strip_prefix("address: ").unwrap_or_else(|| panic!("{name}: {text}"));
        assert!(address.starts_with(&format!("obb1q{key_hash}")), "{name}: {address}");
        assert_eq!(address.len(), "obb1q".len() + 40 + 8, "{name}: key hash and checksum: {address}");
        assert_eq!(lines[1], "stored key matches the address: yes", "{name}");
        // No key material: nothing as long as a key appears anywhere.
        for stream in [&text, &stderr(&out)] {
            assert!(stream.split_whitespace().all(|word| word.len() < 100), "{name}: a long value was printed");
        }
        scratch.assert_untouched(name);
    }
}

/// The same file on the GnB chain shows the same key hash in the `gnb1q`
/// form: the address line follows the chain the command was run for.
#[test]
fn keycheck_shows_the_address_form_of_the_chain() {
    let (name, password, key_hash) = GOOD[0];
    let scratch = Scratch::new(name);
    let out = scratch.keycheck(GNB_MAINNET, password);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with(&format!("address: gnb1q{key_hash}")), "{text}");
    assert!(text.ends_with("stored key matches the address: yes\n"), "{text}");
    scratch.assert_untouched(name);
}

/// A file whose secret key is not the key of its address opens with its
/// password and shows an address; the answer is NO and the exit code is 1.
#[test]
fn keycheck_says_no_when_the_secret_key_is_not_the_key_of_the_address() {
    let name = "keystore-v3-wrong-secret-key.json";
    let scratch = Scratch::new(name);
    let out = scratch.keycheck(OBB_MAINNET, OWN_PASSWORD);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("address: obb1qdbbbc4513159aefeaabb9571ffff26a1d0bf79c7"), "{text}");
    assert_eq!(lines[1], "stored key matches the address: NO");
    scratch.assert_untouched(name);
}

/// Refusals print no address and no "yes", fail, and write nothing: a wrong
/// password (every version), a version-2 file without a stated network or
/// for the other network, a version-3 file and a keyfile for the other
/// network.
#[test]
fn keycheck_refuses_a_wrong_password_and_a_wrong_or_missing_network() {
    let refused = |name: &str, chain: &[&str], password: &str, needle: &str| {
        let scratch = Scratch::new(name);
        let out = scratch.keycheck(chain, password);
        let (text, e) = (stdout(&out), stderr(&out));
        assert!(!out.status.success(), "{name} {chain:?}: must be refused: {text}");
        assert!(text.is_empty(), "{name} {chain:?}: nothing on standard output: {text}");
        assert!(e.contains(needle), "{name} {chain:?}: expected `{needle}` in: {e}");
        scratch.assert_untouched(name);
    };
    for (name, password, _) in GOOD {
        refused(name, OBB_MAINNET, &format!("{password}x"), "Failed to load wallet");
        refused(name, OBB_REGTEST, password, "");
    }
    // Keystore v2 authenticates no network: it must be stated.
    for (name, password, _) in &GOOD[..2] {
        refused(name, OBB_NO_NETWORK, password, "--mainnet or --testnet");
    }
    // Keystore v3 and keyfile v1 state their own: no flag needed.
    for (name, password, key_hash) in &GOOD[2..] {
        let scratch = Scratch::new(name);
        let out = scratch.keycheck(OBB_NO_NETWORK, password);
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        assert!(stdout(&out).starts_with(&format!("address: obb1q{key_hash}")), "{name}");
        scratch.assert_untouched(name);
    }
}

/// What is not a single-key wallet file is refused with no address: an HD
/// wallet file (several keys, phrase and password), plain JSON, no file.
#[test]
fn keycheck_refuses_what_is_not_a_single_key_wallet_file() {
    let (mut wallet, phrase) = gnb::hd_wallet::HdWallet::create(OWN_PASSWORD, None, false).unwrap();
    drop(phrase);
    wallet.new_address("second").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let hd = dir.path().join("hd-wallet.json");
    wallet.save(&hd).unwrap();
    let plain = dir.path().join("plain.json");
    std::fs::write(&plain, "{\"hello\": 1}").unwrap();
    let missing = dir.path().join("missing.json");
    let password_file = dir.path().join("password.txt");
    std::fs::write(&password_file, format!("{OWN_PASSWORD}\n")).unwrap();
    for path in [&hd, &plain, &missing] {
        let before = std::fs::read(path).ok();
        let out = Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
            .args(OBB_MAINNET).args(["keycheck", path.to_str().unwrap()])
            .env_remove("GNB_RPC_API_KEY").env_remove("GNB_WALLET_PASSWORD")
            .env("GNB_WALLET_PASSWORD_FILE", &password_file)
            .stdin(Stdio::null())
            .output().expect("run offline CLI");
        assert!(!out.status.success(), "{}: must be refused", path.display());
        assert!(stdout(&out).is_empty(), "{}: {}", path.display(), stdout(&out));
        assert!(stderr(&out).contains("Failed to load wallet"), "{}: {}", path.display(), stderr(&out));
        assert_eq!(std::fs::read(path).ok(), before, "{}", path.display());
    }
    let mut names: Vec<String> = std::fs::read_dir(dir.path()).unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["hd-wallet.json", "password.txt", "plain.json"]);

    // The command needs its file argument.
    let out = Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
        .args(OBB_MAINNET).arg("keycheck").stdin(Stdio::null()).output().unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("keycheck <wallet.json>"), "{}", stderr(&out));
}
