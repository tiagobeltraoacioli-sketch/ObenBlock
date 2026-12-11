//! The ObenBlock launch kit's deploy step, run for real with the `relsig`
//! binary of this build and real signatures (throwaway keys made here).
//!
//! `deploy/obenblock-launch/obb-launch.sh deploy` is started with a
//! `kit.conf` that pins a key set; `ssh` and `scp` are fakes on `PATH` that
//! record their arguments, so nothing leaves this machine and the test can
//! tell whether a host would have been contacted. The kit's own tests
//! (`deploy/obenblock-launch/test_launch_kit.py`, class `ReleaseSignatures`)
//! cover the same step with a stub in place of `relsig`; this test proves the
//! two fit together.
//!
//! Skipped, loudly, when the kit is not next to this crate (the tool copied
//! into another repository) or when `bash` or `python3` is missing.

mod common;

use common::{put, relsig_bin, s, MinisignKey, Signer256};
use relsig::hexs;
use relsig::manifest::{hash_bytes, Manifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PROJECT: &str = "obenblock";
/// A release id in the kit's form: 12 hex digits of the commit, the genesis
/// tag, the content digest.
const RELEASE: &str = "0123456789ab-g065ff1bb-c1a2b3c4d";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
/// The public payout address of `kit.conf.example` (the deploy step checks
/// that the configured owner address is a valid mainnet address).
const OWNER: &str = "obb1q52273b58c1032291d562f582c413bbf05efabcdd0df82055";

const FAKE_REMOTE: &str = "#!/bin/sh\n\
# Stands in for ssh and scp: records one line per call, hosts see nothing.\n\
printf '%s %s\\n' \"$(basename \"$0\")\" \"$(printf '%s ' \"$@\" | tr '\\n' ' ')\" >> \"$KIT_TEST_REMOTE_LOG\"\n\
echo 'fake remote: ok'\n";

fn tool_runs(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

struct Kit {
    script: PathBuf,
    root: PathBuf,
    conf: PathBuf,
    remote_log: PathBuf,
}

impl Kit {
    fn run(&self, args: &[&str]) -> Output {
        let path = format!("{}:{}", s(&self.root.join("bin")), std::env::var("PATH").unwrap());
        Command::new("bash")
            .arg(&self.script)
            .args(args)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &self.root)
            .env("KIT_CONF", &self.conf)
            .env("KIT_TEST_REMOTE_LOG", &self.remote_log)
            .stdin(Stdio::null())
            .output()
            .expect("bash runs the kit")
    }

    /// The recorded ssh and scp calls, one per line.
    fn remote_calls(&self) -> Vec<String> {
        fs::read_to_string(&self.remote_log).map(|t| t.lines().map(str::to_string).collect()).unwrap_or_default()
    }

    fn write_conf(&self, keyset: &str) {
        let text = format!(
            "OWNER_ADDRESS=\"{OWNER}\"\nHOSTS=\"10.0.0.1 10.0.0.2\"\nKEY_HOSTS=\"10.0.0.1 10.0.0.2\"\nPW_HOSTS=\"\"\nSSH_USER=\"ubuntu\"\nSSH_KEY=\"{root}/id_test\"\nSRC_DIR=\"{src}\"\nSTATE_DIR=\"{root}/state\"\nRELSIG_KEYSET=\"{keyset}\"\nRELSIG_BIN=\"{bin}\"\n",
            root = s(&self.root),
            src = s(&self.script.parent().unwrap().join("../..").canonicalize().unwrap()),
            bin = relsig_bin(),
        );
        fs::write(&self.conf, text).unwrap();
    }
}

/// The kit refused: exit status 2, the given text on standard error, and no
/// ssh or scp call beyond the `calls` already recorded.
fn assert_kit_refused(kit: &Kit, output: &Output, needle: &str, calls: usize) {
    let err = common::stderr(output);
    assert_eq!(output.status.code(), Some(2), "the kit's exit status; stderr: {err}");
    assert!(err.contains(needle), "stderr does not hold {needle:?}: {err}");
    assert!(err.contains("nothing was installed"), "{err}");
    assert_eq!(kit.remote_calls().len(), calls, "a refused release reached a host: {:?}", kit.remote_calls());
}

#[test]
fn the_launch_kit_installs_only_a_release_that_relsig_accepts() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/obenblock-launch/obb-launch.sh");
    if !script.is_file() {
        // Not an error even with RELSIG_REQUIRE_TOOLS: the tool was copied
        // into a repository without this kit.
        eprintln!("SKIPPED the_launch_kit_installs_only_a_release_that_relsig_accepts: no launch kit at {}", script.display());
        return;
    }
    for tool in ["bash", "python3"] {
        if !tool_runs(tool) {
            common::skipped("the_launch_kit_installs_only_a_release_that_relsig_accepts", &format!("{tool} is not installed"));
            return;
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    for tool in ["ssh", "scp"] {
        let path = put(&root, &format!("bin/{tool}"), FAKE_REMOTE.as_bytes());
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let kit = Kit { script, conf: root.join("kit.conf"), remote_log: root.join("remote.log"), root: root.clone() };
    let name = format!("obenblock-release-{RELEASE}");
    let tarball_bytes: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let tarball = put(&root, &format!("state/dist/{name}.tar.gz"), &tarball_bytes);
    let bundle = root.join(format!("state/dist/{name}.relsig"));

    // Throwaway keys: a 2-of-3 key set for the project.
    let minisign = MinisignKey::random();
    let (alice, bob, carol, mallory) = (Signer256::fixed("alice", 0x31), Signer256::fixed("bob", 0x32), Signer256::fixed("carol", 0x33), Signer256::fixed("mallory", 0x34));
    let keyset = put(&root, "pinned/obenblock.keyset", &common::keyset_bytes(PROJECT, &minisign, 2, &[&alice, &bob, &carol]));
    kit.write_conf(s(&keyset));

    // The manifest step: the real tool writes the canonical manifest of the
    // tarball; the step signs nothing.
    let out = kit.run(&["release-manifest", "--commit", COMMIT]);
    assert_eq!(out.status.code(), Some(0), "{}", common::stderr(&out));
    let manifest_bytes = fs::read(bundle.join("manifest")).unwrap();
    let manifest = Manifest::parse(&manifest_bytes).unwrap();
    assert_eq!((manifest.project(), manifest.release(), manifest.commit()), (PROJECT, RELEASE, COMMIT));
    assert_eq!(manifest.artifacts().len(), 1);
    assert_eq!(manifest.artifacts()[0].name, format!("{name}.tar.gz"));
    let digests = hash_bytes(&tarball_bytes);
    assert_eq!(manifest.artifacts()[0].sha256, digests.sha256);
    assert!(!bundle.join("manifest.minisig").exists() && fs::read_dir(&bundle).unwrap().count() == 2, "only the manifest and artifacts/");

    // No signature at all: refused before any host.
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "relsig: refused [minisign]: no minisign signature was given", 0);

    // The Ed25519 half alone: refused.
    put(&bundle, "manifest.minisig", minisign.sign(&manifest_bytes, true, &format!("{PROJECT} {RELEASE}")).as_bytes());
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "relsig: refused [slh-dsa]: no SLH-DSA signature was given (2 of 3 pinned keys are required)", 0);

    // One of the two required signers: refused.
    put(&bundle, "alice.slhsig", &alice.sign(&manifest_bytes, PROJECT));
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "relsig: refused [slh-dsa]: 1 valid SLH-DSA signature(s) from pinned keys, 2 of 3 are required", 0);

    // The same signer twice does not make two.
    fs::copy(bundle.join("alice.slhsig"), bundle.join("alice-again.slhsig")).unwrap();
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "are both from signer 'alice': a signer counts once", 0);
    fs::remove_file(bundle.join("alice-again.slhsig")).unwrap();

    // A valid signature by a key that is not pinned.
    put(&bundle, "mallory.slhsig", &mallory.sign(&manifest_bytes, PROJECT));
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "signed by a key that is not pinned", 0);
    fs::remove_file(bundle.join("mallory.slhsig")).unwrap();

    // Both halves and two pinned signers: accepted, by release-verify (which
    // contacts no host) and by deploy.
    put(&bundle, "bob.slhsig", &bob.sign(&manifest_bytes, PROJECT));
    let out = kit.run(&["release-verify"]);
    assert_eq!(out.status.code(), Some(0), "{}", common::stderr(&out));
    let accepted = format!("relsig: OK project={PROJECT} release={RELEASE} commit={COMMIT}");
    assert!(common::stderr(&out).contains(&accepted), "{}", common::stderr(&out));
    // The signers are listed in the order of the key set (ascending key bytes).
    let mut signed = [&alice, &bob];
    signed.sort_by(|a, b| a.public.cmp(&b.public));
    let labels = signed.iter().map(|x| x.label.as_str()).collect::<Vec<_>>().join(",");
    assert!(common::stderr(&out).contains(&format!("minisign=ok(prehashed) slh-dsa-shake-256s=2/3[{labels}] threshold=2")), "{}", common::stderr(&out));
    assert_eq!(kit.remote_calls().len(), 0, "release-verify is read-only");

    let out = kit.run(&["deploy"]);
    assert_eq!(out.status.code(), Some(0), "{}", common::stderr(&out));
    let calls = kit.remote_calls();
    assert_eq!(calls.len(), 10, "five calls for each of the two hosts: {calls:?}");
    let precheck = format!(
        "cd /tmp/obenblock-kit && echo '{}  {name}.tar.gz' | sha256sum -c --quiet - && echo '{}  {name}.tar.gz' | sha512sum -c --quiet - && tar -xzf {name}.tar.gz && sudo bash {name}/host/install.sh",
        hexs::encode(&digests.sha256),
        hexs::encode(&digests.sha512)
    );
    assert_eq!(calls.iter().filter(|c| c.starts_with("ssh ") && c.contains(&precheck)).count(), 2, "each host checks the signed digests before unpacking: {calls:?}");
    assert_eq!(calls.iter().filter(|c| c.starts_with("scp ") && c.contains(&format!("{} ubuntu@", s(&tarball)))).count(), 2);
    assert!(!fs::read_dir(root.join("state/dist")).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".relsig-check")), "the scratch copy is removed");

    // The tarball changed after it was signed (same size): refused, and no
    // further call reaches a host.
    let mut tampered = tarball_bytes.clone();
    tampered[1234] ^= 0x01;
    fs::write(&tarball, &tampered).unwrap();
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, &format!("relsig: refused [artifacts]: artifact '{name}.tar.gz' does not match the manifest"), 10);
    fs::write(&tarball, &tarball_bytes).unwrap();

    // The manifest changed after it was signed (another commit): both
    // signature halves cover it; the Ed25519 half is checked first.
    let other = String::from_utf8(manifest_bytes.clone()).unwrap().replace(COMMIT, &COMMIT.replace('0', "1"));
    fs::write(bundle.join("manifest"), other).unwrap();
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "relsig: refused [minisign]: the minisign signature does not verify for this manifest and the pinned key", 10);
    fs::write(bundle.join("manifest"), &manifest_bytes).unwrap();

    // A key set for another project does not accept this release.
    let other_keyset = put(&root, "pinned/other.keyset", &common::keyset_bytes("bloch", &minisign, 2, &[&alice, &bob, &carol]));
    kit.write_conf(s(&other_keyset));
    let out = kit.run(&["deploy"]);
    assert_kit_refused(&kit, &out, "relsig: refused [slh-dsa]:", 10);

    // With no key set pinned the kit says so in one line and installs the
    // release as it always did: no digest check in the remote command.
    kit.write_conf("");
    let out = kit.run(&["deploy"]);
    assert_eq!(out.status.code(), Some(0), "{}", common::stderr(&out));
    let err = common::stderr(&out);
    assert_eq!(err.lines().filter(|l| l.contains("release signatures")).count(), 1, "{err}");
    assert!(err.contains(&format!("no key set pinned (RELSIG_KEYSET is empty in kit.conf): {name} is NOT signature-checked, as before")), "{err}");
    let calls = kit.remote_calls();
    assert_eq!(calls.len(), 20);
    let plain = format!("cd /tmp/obenblock-kit && tar -xzf {name}.tar.gz && sudo bash {name}/host/install.sh");
    assert_eq!(calls[10..].iter().filter(|c| c.contains(&plain)).count(), 2, "{calls:?}");
    assert!(calls[10..].iter().all(|c| !c.contains("sha256sum") && !c.contains("sha512sum")));
}
