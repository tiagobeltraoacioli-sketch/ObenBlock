#!/usr/bin/env python3
"""Tests of the ObenBlock launch kit (deploy/obenblock-launch).

Run: python3 deploy/obenblock-launch/test_launch_kit.py
Linux with bash, sha256sum, systemd-analyze and shellcheck runs everything;
elsewhere the tests that need a missing tool are skipped.
"""
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

KIT = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(KIT))
sys.path.insert(0, os.path.join(KIT, "lib"))
sys.path.insert(0, os.path.join(REPO, "deploy"))
sys.path.insert(0, os.path.join(REPO, "reference"))

import apply_genesis  # noqa: E402
import site_launch  # noqa: E402,F401
import first_blocks  # noqa: E402
import obb_address  # noqa: E402
import test_deploy_files  # noqa: E402  (REQUIRED, parse_unit, MAX_EXPOSURE)

# A mining log's constants in the form gnb-mine-genesis prints them. Not a
# mined solution (the kHeavyHash mainnet genesis is mined at launch, and
# apply_genesis.py does not check the proof; reference/obb_genesis.py does):
# a 64-bit nonce, and a block id that is a SHA-256d digest of the header, so
# without leading zeros.
REHEARSAL = {"timestamp": 1_792_281_600, "version": 0x20000000, "nonce": 9_876_543_210_987,
             "display": "c3a1f9db8f81e92e293fae6032d359f731c1c7afebcaca1b75f47bfc32bc0d17"}
UNITS = ["obenblock-node.service", "obenblock-explorer-api.service"]
# The optional kHeavyHash stratum bridge for ASICs (ASIC_BRIDGE, default off).
BRIDGE_UNIT = "obenblock-kheavy-bridge.service"
# What the SHA-256d kit shipped for Stratum (the node's V1/V2 servers, the CPU
# miner through V1, the external job server). kHeavyHash has none of it.
RETIRED_FILES = ["host/obenblock-cpu-miner.service", "host/obenblock-stratum.service",
                 "host/obenblock-miner-launch", "host/obenblock-stratum-launch"]
# Node flags that are gone: passing one is a usage error of the new binary.
STRATUM_FLAG = re.compile(r"--stratum(-[a-z0-9-]+)?\b")
FIREWALL_UNITS = ["obenblock-explorer-firewall.service", "obenblock-explorer-firewall-reapply.service",
                  "obenblock-explorer-firewall-reapply.timer"]
SH_SCRIPTS = ["host/obenblock-launch"]
# The owner's GnB miner key and its ObenBlock form (kit.conf.example).
OWNER_GNB = "gnb1q52273b58c1032291d562f582c413bbf05efabcdd0df82055"
OWNER_OBB = "obb1q52273b58c1032291d562f582c413bbf05efabcdd0df82055"
BASH_SCRIPTS = ["obb-launch.sh", "lib/common.sh", "host/install.sh", "host/rollback.sh",
                "host/genesis-build.sh", "host/release-build.sh", "host/explorer-tls.sh", "rehearse-regtest.sh"]
OWNER = obb_address.key_string("obenblock", "mainnet", hashlib.sha3_256(b"kit test owner").digest()[:20])
REG_OWNER = obb_address.key_string("obenblock", "testnet", hashlib.sha3_256(b"kit test owner").digest()[:20])


def mine_log(c=REHEARSAL):
    raw = bytes.fromhex(c["display"])[::-1]
    arr = ", ".join("0x%02x" % b for b in raw)
    return ("ObenBlock mainnet genesis search (kHeavyHash)\n\nFound in 9.8 s. Paste into ...:\n\n"
            f"pub const OBB_MAINNET_GENESIS_TIMESTAMP: u64 = {c['timestamp']};\n"
            f"pub const OBB_MAINNET_GENESIS_VERSION: u32 = 0x{c['version']:08X};\n"
            f"pub const OBB_MAINNET_GENESIS_NONCE: u64 = {c['nonce']};\n"
            f"pub const OBB_MAINNET_GENESIS_HASH: [u8; 32] = [\n    {arr},\n];\n\n"
            f"genesis block id (raw digest): {raw.hex()}\n"
            f"genesis block id (display order, reversed): {c['display']}\n")


def rd(path):
    with open(path, errors="replace") as fh:
        return fh.read()


def wr(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def have(tool):
    return shutil.which(tool) is not None


def copy_genesis_files(dst):
    for rel in (apply_genesis.GENESIS_RS, apply_genesis.REFERENCE_PY, apply_genesis.DOC_MD):
        os.makedirs(os.path.join(dst, os.path.dirname(rel)), exist_ok=True)
        shutil.copy(os.path.join(REPO, rel), os.path.join(dst, rel))


class ApplyGenesis(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        copy_genesis_files(self.tmp)
        with open(os.path.join(self.tmp, "mine.log"), "w") as fh:
            fh.write(mine_log())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_the_repository_is_still_the_placeholder(self):
        self.assertEqual(apply_genesis.status(apply_genesis.Path(REPO)), "placeholder",
                         "the mainnet genesis must only be written at launch")

    def test_apply_writes_every_constant_and_refuses_a_second_time(self):
        from pathlib import Path
        src = Path(self.tmp)
        c = apply_genesis.parse_log(mine_log())
        self.assertEqual(apply_genesis.apply(src, c), [])
        rs = (src / apply_genesis.GENESIS_RS).read_text()
        self.assertIn("pub const OBB_MAINNET_GENESIS_TIMESTAMP: u64 = 1792281600;", rs)
        self.assertIn("pub const OBB_MAINNET_GENESIS_VERSION: u32 = 0x20000000;", rs)
        self.assertIn("pub const OBB_MAINNET_GENESIS_NONCE: u64 = 9876543210987;", rs)
        self.assertNotIn("LAUNCH PLACEHOLDER", rs)
        raw = bytes.fromhex(REHEARSAL["display"])[::-1].hex()
        self.assertEqual(apply_genesis.status(src), f"launched 1792281600 {REHEARSAL['display']} {raw}")
        py = (src / apply_genesis.REFERENCE_PY).read_text()
        self.assertIn('"timestamp": 1792281600, "version": 0x20000000, "nonce": 9876543210987', py)
        doc = (src / apply_genesis.DOC_MD).read_text()
        self.assertIn(REHEARSAL["display"], doc)
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.apply(src, c)

    def test_bad_logs_are_refused(self):
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log("Found in 1 s\n")
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(dict(REHEARSAL, display="00" * 32)))  # the placeholder id
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(dict(REHEARSAL, nonce=2 ** 64)))
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(dict(REHEARSAL, timestamp=0)))
        # The block id is not the proof-of-work hash: no leading zeros asked,
        # and a 64-bit nonce is in range.
        self.assertEqual(apply_genesis.parse_log(mine_log(dict(REHEARSAL, nonce=2 ** 64 - 1)))["nonce"], 2 ** 64 - 1)
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(dict(REHEARSAL, version=0x40000000)))
        text = mine_log().replace(REHEARSAL["display"], "ab" * 32)
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(text)  # raw and display ids disagree


class Address(unittest.TestCase):
    def run_check(self, addr, net):
        return subprocess.run([sys.executable, "-I", os.path.join(KIT, "lib/check_address.py"),
                               os.path.join(REPO, "reference"), addr, net], capture_output=True, text=True).returncode

    def test_owner_address_check(self):
        self.assertEqual(self.run_check(OWNER, "mainnet"), 0)
        self.assertEqual(self.run_check(REG_OWNER, "regtest"), 0)
        self.assertNotEqual(self.run_check(REG_OWNER, "mainnet"), 0)
        self.assertNotEqual(self.run_check(OWNER, "regtest"), 0)
        self.assertNotEqual(self.run_check("gnb1q" + OWNER[5:], "mainnet"), 0, "GnB notation refused")
        self.assertNotEqual(self.run_check(OWNER[:-1] + ("0" if OWNER[-1] != "0" else "1"), "mainnet"), 0, "checksum")

    def test_owner_is_the_gnb_miner_key_in_obb_form(self):
        self.assertEqual(obb_address.normalize(OWNER_GNB, "obenblock"), OWNER_OBB)
        self.assertEqual(obb_address.decode(OWNER_GNB, "obenblock")[:3], obb_address.decode(OWNER_OBB, "obenblock")[:3])
        self.assertEqual(self.run_check(OWNER_OBB, "mainnet"), 0)
        conf = rd(os.path.join(KIT, "kit.conf.example"))
        self.assertIn(f'OWNER_ADDRESS="{OWNER_OBB}"', conf)
        self.assertIn(f'OWNER_ADDRESS_GNB="{OWNER_GNB}"', conf)


class Launchers(unittest.TestCase):
    def launch(self, script="host/obenblock-launch", **env):
        base = {"PATH": os.environ["PATH"], "OBB_LAUNCH_PRINT": "1", "OBB_CARRYOVER": __file__}
        base.update(env)
        return subprocess.run(["sh", os.path.join(KIT, script)], env=base, capture_output=True, text=True)

    def mainnet_env(self, **over):
        env = {"OBB_PAYOUT_ADDRESS": OWNER, "OBB_PEERS": "/ip4/209.250.236.240/tcp/18110 /ip4/152.236.5.112/tcp/18110",
               "OBB_RPC_KEY_FILE": "/etc/obenblock/rpc.key", "OBB_NODE_MINE": "on", "OBB_MINE_THREADS": "30",
               "OBB_WITNESS": "on", "OBB_WITNESS_KEY": __file__, "OBB_WITNESS_PASSWORD_FILE": "/etc/obenblock/witness.pw",
               "OBB_WITNESS_PAYOUT": OWNER, "OBB_SHARE_THREADS": "1", "OBB_METRICS": "on"}
        env.update(over)
        return env

    def test_mainnet_arguments(self):
        p = self.launch(**self.mainnet_env())
        self.assertEqual(p.returncode, 0, p.stderr)
        args = p.stdout.split()
        self.assertEqual(args[0], "/opt/obenblock/current/obenblock")
        self.assertEqual(args[1:3], ["--chain", "obenblock"])
        self.assertNotIn("--regtest", args)
        joined = " ".join(args)
        self.assertIn("--listen /ip4/0.0.0.0/tcp/18110 --rpc-port 18210 --archive", joined)
        self.assertIn("--rpc-api-key-file /etc/obenblock/rpc.key", joined)
        self.assertIn(f"--miner-address {OWNER} --mine --mine-threads 30", joined)
        self.assertIn(f"--witness-key {__file__} --witness-password-file /etc/obenblock/witness.pw --witness-payout {OWNER} --share-threads 1", joined)
        self.assertIn("--metrics --metrics-addr 127.0.0.1 --metrics-port 18310", joined)
        self.assertIn("--peer /ip4/209.250.236.240/tcp/18110 --peer /ip4/152.236.5.112/tcp/18110", joined)
        self.assertIn("--no-default-dns-seed", args)
        self.assertNotIn("--rpc-public", args)

    def test_no_stratum_flag_reaches_the_node(self):
        # The kHeavyHash node has no Stratum server: every --stratum* flag is a
        # usage error, so the launcher must never emit one, whatever the env.
        for env in (self.mainnet_env(), self.mainnet_env(OBB_NODE_MINE="off"),
                    self.mainnet_env(OBB_STRATUM="off", OBB_STRATUM_V2="off", OBB_STRATUM_V1_PORT="3333",
                                     OBB_STRATUM_V2_KEY="/var/lib/obenblock/stratum-v2-authority.json")):
            p = self.launch(**env)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIsNone(STRATUM_FLAG.search(p.stdout), p.stdout)
        # An env file of the SHA-256d kit that still turns a server on is
        # refused (exit 64: systemd does not restart it), never half-started.
        for env in ({"OBB_STRATUM": "on"}, {"OBB_STRATUM_V2": "on"}, {"OBB_STRATUM": "on", "OBB_STRATUM_V2": "on"}):
            with self.subTest(env=env):
                p = self.launch(**self.mainnet_env(**env))
                self.assertEqual(p.returncode, 64, p.stdout + p.stderr)
                self.assertIn("no Stratum server", p.stderr)
                self.assertEqual(p.stdout, "")

    def test_the_launcher_passes_only_flags_the_node_has(self):
        # Every option the launcher can emit is declared by the node's clap
        # struct (node/src/main.rs: a field `foo_bar` is `--foo-bar`).
        main_rs = rd(os.path.join(REPO, "node/src/main.rs"))
        cli = main_rs[main_rs.index("struct Cli {"):]
        cli = cli[:cli.index("\n}\n")]
        known = {"--" + f.replace("_", "-") for f in re.findall(r"(?:^|\])\s+(?:pub )?([a-z][a-z0-9_]*):\s", cli, re.M)}
        self.assertIn("--mine-threads", known)
        emitted = set(re.findall(r"(?<![A-Za-z0-9])--[a-z][a-z0-9-]*", "\n".join(
            l for l in rd(os.path.join(KIT, "host/obenblock-launch")).splitlines() if not l.lstrip().startswith("#"))))
        self.assertTrue({"--mine", "--miner-address", "--witness-key", "--peer"} <= emitted, emitted)
        self.assertEqual(emitted - known, set(), "flags the node does not have")
        self.assertFalse({f for f in known if f.startswith("--stratum")}, "the node has Stratum flags again: review the kit")

    def test_node_mine_threads(self):
        # auto = logical CPUs - 2 (what the SHA-256d miner unit used), at least 1.
        p = self.launch(**self.mainnet_env(OBB_MINE_THREADS="auto"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"--mine --mine-threads {max(1, os.cpu_count() - 2)} ", p.stdout)
        p = self.launch(**self.mainnet_env(OBB_NODE_MINE="off"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("--mine ", p.stdout)
        self.assertNotIn("--mine-threads", p.stdout)
        self.assertIn(f"--miner-address {OWNER}", p.stdout)

    def test_regtest_and_overrides(self):
        p = self.launch(OBB_NETWORK="regtest", OBB_PAYOUT_ADDRESS=REG_OWNER, OBB_NODE_MINE="on", OBB_MINE_THREADS="1",
                        OBB_P2P_PORT="28111", OBB_RPC_PORT="28211",
                        OBB_LISTEN_IP="127.0.0.1", OBB_DNS_SEED="default")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("--chain obenblock --regtest", p.stdout)
        self.assertIn("--listen /ip4/127.0.0.1/tcp/28111 --rpc-port 28211", p.stdout)
        self.assertIn(f"--miner-address {REG_OWNER} --mine --mine-threads 1", p.stdout)
        self.assertNotIn("--stratum", p.stdout)
        self.assertNotIn("--no-default-dns-seed", p.stdout)

    def test_injection_is_refused(self):
        for env in ({"OBB_PEERS": "/ip4/1.2.3.4/tcp/1;rm"}, {"OBB_PEERS": "--rpc-public"},
                    {"OBB_PAYOUT_ADDRESS": "obb1q --rpc-public"}, {"OBB_NODE_MINE": "on", "OBB_MINE_THREADS": "4 --rpc-public"},
                    {"OBB_NODE_MINE": "maybe"}, {"OBB_NODE_MINE": "on", "OBB_MINE_THREADS": "0"},
                    {"OBB_NODE_MINE": "on", "OBB_PAYOUT_ADDRESS": ""}, {"OBB_LISTEN_IP": "0.0.0.0 --rpc-public"},
                    {"OBB_STRATUM": "on --rpc-public"},
                    {"OBB_WITNESS": "on"}, {"OBB_WITNESS": "on", "OBB_WITNESS_KEY": "/nonexistent/k.json",
                                            "OBB_WITNESS_PASSWORD_FILE": "/etc/pw"},
                    {"OBB_NETWORK": "testnet"}, {"OBB_DNS_SEED": "evil.example"}):
            with self.subTest(env=env):
                base = {"OBB_PAYOUT_ADDRESS": OWNER}
                base.update(env)
                p = self.launch(**base)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertNotIn("/opt/obenblock/current/obenblock ", p.stdout)


class NoStratum(unittest.TestCase):
    """The kit starts, checks, advertises and rolls back no Stratum endpoint
    of the SHA-256d releases, and none at all unless ASIC_BRIDGE is on (the
    kHeavyHash bridge: class AsicBridge)."""

    def test_retired_files_are_gone(self):
        for f in RETIRED_FILES:
            self.assertFalse(os.path.exists(os.path.join(KIT, f)), f)
        self.assertEqual(sorted(f for f in os.listdir(os.path.join(KIT, "host")) if f.endswith(".service")), sorted(UNITS + [BRIDGE_UNIT]))

    def test_no_script_passes_or_installs_stratum(self):
        for path in BASH_SCRIPTS + SH_SCRIPTS + ["host/status.py", "lib/verify_summary.py", "lib/site_launch.py"]:
            for i, line in enumerate(rd(os.path.join(KIT, path)).splitlines(), 1):
                code = line.split("#", 1)[0] if not path.endswith(".py") else line
                where = f"{path}:{i}: {line.strip()}"
                # No listener, URL, port or key of a Stratum server anywhere.
                self.assertNotRegex(code, r"stratum2?\+tcp://|stratum-v2-authority|:333[345]\b|\b333[345]/tcp", where)
                self.assertNotRegex(code, r"OBB_STRATUM_(V1_PORT|V2_PORT|V2_KEY|EXEC|ARGS)|STRATUM_PROXY_PORT|STRATUM_V[12]_PORT", where)
                # A --stratum flag only where it is refused or checked absent.
                if STRATUM_FLAG.search(code):
                    self.assertRegex(code, r"die |grep -q|refuse|timeout 30|echo ", where)
                # The SHA-256d units are never installed, enabled or started,
                # and tools/obenblock-stratum is built only as the kHeavyHash
                # bridge (release-build.sh --with-bridge: class AsicBridge).
                if "obenblock-kheavy-bridge" not in code and "--bin obenblock-stratum" not in code:
                    self.assertNotRegex(code, r"(cargo|install|enable|start|restart)\b.*(obenblock-cpu-miner|obenblock-stratum|tools/obenblock-stratum)", where)

    def test_release_build_has_no_stratum_software(self):
        text = rd(os.path.join(KIT, "host/release-build.sh"))
        self.assertEqual(text.count("--manifest-path"), 1, "only the main workspace and, on request, the bridge are built")
        self.assertNotIn("--features", text.replace("--features gnb-crypto/wallet-cli", ""), "no stratum-v2 feature")
        self.assertIn('echo "pow=kheavyhash"', text)
        self.assertIn('echo "stratum=none', text)
        self.assertIn("--test obb_kheavyhash_mining", rd(os.path.join(KIT, "host/genesis-build.sh")))
        self.assertNotIn("sha256d_mining", rd(os.path.join(KIT, "host/genesis-build.sh")))
        for f in ("rehearse-regtest.sh", "host/genesis-build.sh", "host/release-build.sh"):
            self.assertNotIn("stratum_e2e", rd(os.path.join(KIT, f)), f)

    def test_rollback_restarts_only_current_units(self):
        text = rd(os.path.join(KIT, "host/rollback.sh"))
        m = re.search(r'^UNITS="([^"]*)"', text, re.M)
        self.assertNotRegex(m.group(1), r"stratum|cpu-miner")
        restart = re.search(r"for u in (obenblock-node\.service[^;]*); do\n", text)
        self.assertEqual(restart.group(1).split(), ["obenblock-node.service", "obenblock-explorer-api.service", BRIDGE_UNIT])
        # The units of the SHA-256d kit are still stopped and removed if found.
        self.assertIn('RETIRED_UNITS="obenblock-cpu-miner.service obenblock-stratum.service"', text)
        self.assertIn("for u in $RETIRED_UNITS $UNITS; do", text)

    def test_status_reports_no_stratum(self):
        text = rd(os.path.join(KIT, "host/status.py"))
        for gone in ("--stratum", "stratum_v2", "gnb_stratum", "--v2-key", "miner_processes", "3333"):
            self.assertNotIn(gone, text)
        self.assertIn('"cpu_ticks": cpu_ticks(pid)', text)
        p = subprocess.run([sys.executable, os.path.join(KIT, "host/status.py"), "--no-units", "--rpc-port", "1",
                            "--metrics-port", "1", "--sample-secs", "0", "--proc-name", "no-such-node",
                            "--bridge-env", "/nonexistent/kheavy-bridge.env"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        st = json.loads(p.stdout.split("OBB-STATUS ", 1)[1])
        self.assertFalse([k for k in st if "stratum" in k or "miner" in k], st.keys())
        self.assertEqual(st["node_processes"], [])
        self.assertFalse(st["rpc_ok"])
        self.assertIsNone(st["asic_bridge"], "no bridge env file: the bridge is not installed")

    def test_kit_conf(self):
        conf = rd(os.path.join(KIT, "kit.conf.example"))
        self.assertIn('NODE_MINE="on"', conf)
        self.assertIn('MINER_THREADS="auto"', conf)
        self.assertNotRegex(conf, r"(?m)^STRATUM|^MINER_LABEL")
        self.assertIn("obip-0015", conf)
        common = rd(os.path.join(KIT, "lib/common.sh"))
        self.assertIn("NODE_MINE=${NODE_MINE:-on}", common)
        self.assertNotIn("STRATUM_V1_PORT", common)

    def test_docs_do_not_advertise_stratum(self):
        for doc in ("README.md", "LAUNCH-RUNBOOK.md"):
            text = rd(os.path.join(KIT, doc))
            self.assertNotRegex(text, r"stratum2?\+tcp://|\b333[345]\b|--stratum-|0x19009d69|1 EH/s|obenblock-cpu-miner\.service", doc)
            self.assertIn("kHeavyHash", text, doc)
            self.assertIn("obip-0015", text, doc)
        self.assertIn("0x1b0961eb", rd(os.path.join(KIT, "LAUNCH-RUNBOOK.md")))


@unittest.skipUnless(have("bash") and have("sha256sum"), "needs bash and sha256sum (Linux)")
class AsicBridge(unittest.TestCase):
    """The optional kHeavyHash stratum bridge (tools/obenblock-stratum):
    off by default, and when on, installed with a stated firewall source."""

    def release(self, root, rid, bridge=True):
        rel = InstallStaged.make_release(self, root, rid)
        shutil.copy(os.path.join(KIT, "host", BRIDGE_UNIT), os.path.join(rel, "units", BRIDGE_UNIT))
        if bridge:
            wr(os.path.join(rel, "obenblock-kheavy-bridge"), "#!/bin/sh\n")
            os.chmod(os.path.join(rel, "obenblock-kheavy-bridge"), 0o755)
        subprocess.run("find . -type f ! -name SHA256SUMS | sed 's|^./||' | sort | xargs sha256sum > SHA256SUMS",
                       shell=True, cwd=rel, check=True)
        return rel

    def install(self, rel, stage, *extra):
        return InstallStaged.install(self, rel, stage, "--witness", "off", *extra)

    def test_off_by_default_everywhere(self):
        conf = rd(os.path.join(KIT, "kit.conf.example"))
        self.assertIn('ASIC_BRIDGE="off"', conf)
        self.assertIn('ASIC_BRIDGE_ALLOW=""', conf)
        self.assertRegex(conf, r"NOT TESTED ON ASIC HARDWARE")
        self.assertIn("ASIC_BRIDGE=${ASIC_BRIDGE:-off}", rd(os.path.join(KIT, "lib/common.sh")))
        self.assertIn("ASIC_BRIDGE=off ", rd(os.path.join(KIT, "host/install.sh")))
        build = rd(os.path.join(KIT, "host/release-build.sh"))
        # Built and shipped only inside the --with-bridge branches.
        block = re.search(r"if \[ \$BRIDGE -eq 1 \]; then\n(.*?)\nfi\n", build, re.S).group(1)
        self.assertIn("--manifest-path tools/obenblock-stratum/Cargo.toml --bin obenblock-stratum", block)
        self.assertIn("--locked", block)
        for line in build.splitlines():
            if "kheavy-bridge" in line and not line.lstrip().startswith("#") and line not in block:
                self.assertRegex(line, r"\$BRIDGE -eq 0 \]|^\s+echo \"stratum=", line)
        launch = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertIn('$([ "$ASIC_BRIDGE" = on ] && echo --with-bridge)', launch)
        self.assertIn("--asic-bridge $ASIC_BRIDGE --asic-bridge-port $ASIC_BRIDGE_PORT --asic-bridge-allow '$ASIC_BRIDGE_ALLOW'", launch)
        self.assertIn('--asic-bridge "$ASIC_BRIDGE"', launch)
        # Started only where install.sh enabled it.
        self.assertIn("if systemctl is-enabled --quiet obenblock-kheavy-bridge 2>/dev/null; then sudo systemctl start obenblock-kheavy-bridge", launch)

    def test_kit_conf_needs_an_allow_list(self):
        common = os.path.join(KIT, "lib/common.sh")
        tmp = tempfile.mkdtemp()
        try:
            os.mkdir(os.path.join(tmp, "src"))

            def load(extra):
                wr(os.path.join(tmp, "kit.conf"), 'HOSTS="192.0.2.1"\nSRC_DIR="%s"\nSTATE_DIR="%s"\n%s\n' % (os.path.join(tmp, "src"), os.path.join(tmp, "state"), extra))
                return subprocess.run(["bash", "-c", f'KIT_DIR="{KIT}"; KIT_CONF="{tmp}/kit.conf"; . "{common}"; kit_load_conf; '
                                       'echo "bridge=$ASIC_BRIDGE port=$ASIC_BRIDGE_PORT allow=$ASIC_BRIDGE_ALLOW"'],
                                      capture_output=True, text=True)
            p = load("")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("bridge=off port=5555 allow=\n", p.stdout)
            p = load('ASIC_BRIDGE="on"')
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("ASIC_BRIDGE_ALLOW", p.stderr)
            p = load('ASIC_BRIDGE="on"\nASIC_BRIDGE_ALLOW="10.0.0.0/8 192.0.2.7"')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("bridge=on port=5555 allow=10.0.0.0/8 192.0.2.7\n", p.stdout)
            self.assertIn("not been tested on ASIC hardware", p.stderr)
            for bad in ('ASIC_BRIDGE="yes"', 'ASIC_BRIDGE="on"\nASIC_BRIDGE_ALLOW="10.0.0.1; id"',
                        'ASIC_BRIDGE="on"\nASIC_BRIDGE_ALLOW="any"\nASIC_BRIDGE_PORT="55x"'):
                with self.subTest(bad=bad):
                    self.assertNotEqual(load(bad).returncode, 0)
        finally:
            shutil.rmtree(tmp)

    def test_staged_install_on_then_off(self):
        tmp = tempfile.mkdtemp()
        try:
            stage = os.path.join(tmp, "stage")
            rel = self.release(tmp, "bbb-g1-c1")
            env = os.path.join(stage, "etc/obenblock/kheavy-bridge.env")
            unit = os.path.join(stage, "etc/systemd/system", BRIDGE_UNIT)
            # Default: nothing of the bridge is installed.
            p = self.install(rel, stage)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertFalse(os.path.exists(env) or os.path.exists(unit))
            p = self.install(rel, stage, "--asic-bridge", "on", "--asic-bridge-allow", "10.0.0.0/8 192.0.2.7")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("not tested on ASIC hardware", p.stdout)
            self.assertEqual(rd(env).splitlines(), [
                f"OBB_STRATUM_PAYOUT_ADDRESS={OWNER}", "OBB_STRATUM_PAYOUT_MODE=pool", "OBB_STRATUM_NETWORK=mainnet",
                "OBB_STRATUM_LISTEN=0.0.0.0:5555", "OBB_STRATUM_METRICS=127.0.0.1:18312", "OBB_STRATUM_RPC=127.0.0.1:18210",
                "OBB_STRATUM_RPC_API_KEY_FILE=/etc/obenblock/rpc.key"])
            self.assertEqual(os.stat(env).st_mode & 0o777, 0o600)
            self.assertEqual(rd(unit), rd(os.path.join(KIT, "host", BRIDGE_UNIT)))
            # The node's env file is the same with and without the bridge.
            self.assertNotIn("STRATUM", rd(os.path.join(stage, "etc/obenblock/obenblock.env")))
            # Off again: the unit and its env file are removed.
            p = self.install(rel, stage, "--asic-bridge", "off")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("removed " + BRIDGE_UNIT, p.stdout)
            self.assertFalse(os.path.exists(env) or os.path.exists(unit))
        finally:
            shutil.rmtree(tmp)

    def test_refusals(self):
        tmp = tempfile.mkdtemp()
        try:
            stage = os.path.join(tmp, "stage")
            rel = self.release(tmp, "bbb-g1-c2")
            for bad, text in ((("--asic-bridge", "on"), "--asic-bridge-allow"),
                              (("--asic-bridge", "on", "--asic-bridge-allow", "10.0.0.1;id"), "not an address"),
                              (("--asic-bridge", "on", "--asic-bridge-allow", "/etc"), "not an address"),
                              (("--asic-bridge", "on", "--asic-bridge-allow", "any", "--asic-bridge-port", "18210"), "is a port of the node"),
                              (("--asic-bridge", "on", "--asic-bridge-allow", "any", "--asic-bridge-port", "80"), "1024..65535"),
                              (("--asic-bridge", "maybe"), "on or off")):
                with self.subTest(bad=bad):
                    p = self.install(rel, stage, *bad)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn(text, p.stderr)
            # A release built without --with-bridge cannot be installed with it.
            p = self.install(self.release(tmp, "bbb-g1-c3", bridge=False), stage, "--asic-bridge", "on", "--asic-bridge-allow", "any")
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("has no obenblock-kheavy-bridge", p.stderr)
        finally:
            shutil.rmtree(tmp)

    def test_unit(self):
        svc = test_deploy_files.parse_unit(os.path.join(KIT, "host", BRIDGE_UNIT))["Service"]
        self.assertEqual(svc["User"][-1], "obenblock-bridge")
        self.assertEqual(svc["SupplementaryGroups"][-1], "obenblock-rpc", "it reads the node's RPC key and nothing else")
        self.assertEqual(svc["ExecStart"][-1], "/opt/obenblock/current/obenblock-kheavy-bridge")
        self.assertEqual(svc["EnvironmentFile"][-1], "/etc/obenblock/kheavy-bridge.env")
        install = rd(os.path.join(KIT, "host/install.sh"))
        self.assertIn("comment 'ObenBlock ASIC bridge'", install)
        # Its ufw comment is not the one whose rules install.sh retires.
        self.assertNotIn("ObenBlock stratum", "ObenBlock ASIC bridge")
        rollback = rd(os.path.join(KIT, "host/rollback.sh"))
        self.assertRegex(rollback, r'(?m)^UNITS="obenblock-kheavy-bridge\.service ')

    def test_verify(self):
        v = Verify()
        bridge = {"unit": {"active": "active", "enabled": "enabled"}, "port": 5555, "payout": OWNER, "listening": True,
                  "metrics": {"templates_total": 12.0, "blocks_rejected_total": 0.0, "workers_authorized": 3.0,
                              "rpc_failures_total": 0.0}}
        ufw = ["Status: active", "5555/tcp ALLOW 10.0.0.0/8 # ObenBlock ASIC bridge"]
        run = lambda extra=(), **over: v.run_verify([("h", v.status(**over))], "--no-peer-check", *extra)  # noqa: E731
        on = ("--asic-bridge", "on")
        p = run(on, asic_bridge=bridge, ufw=ufw)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertNotIn("ASIC bridge", p.stdout)
        # Expected but missing, stopped, deaf, firewalled off, or refused by the node.
        for over, text in (({}, "the ASIC bridge is not installed"),
                           ({"asic_bridge": dict(bridge, unit={"active": "failed", "enabled": "enabled"}), "ufw": ufw}, "obenblock-kheavy-bridge is failed"),
                           ({"asic_bridge": dict(bridge, listening=False), "ufw": ufw}, "nothing listens on its stratum port 5555"),
                           ({"asic_bridge": bridge, "ufw": ["Status: active"]}, "no ufw rule opens port 5555"),
                           ({"asic_bridge": dict(bridge, metrics=dict(bridge["metrics"], templates_total=0.0)), "ufw": ufw}, "built no job from the node"),
                           ({"asic_bridge": dict(bridge, metrics=dict(bridge["metrics"], blocks_rejected_total=2.0)), "ufw": ufw}, "the node refused 2 block(s)")):
            with self.subTest(text=text):
                p = run(on, **over)
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn(text, p.stdout)
        p = run(on, asic_bridge=dict(bridge, metrics=dict(bridge["metrics"], workers_authorized=0.0)), ufw=ufw)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("WARN h: ASIC bridge: no miner is connected", p.stdout)
        # Not expected (ASIC_BRIDGE off, the default) but running: a FAIL.
        p = run(asic_bridge=bridge, ufw=ufw)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("obenblock-kheavy-bridge is active but ASIC_BRIDGE is off", p.stdout)
        p = run(asic_bridge=None)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_status_reads_the_bridge(self):
        tmp = tempfile.mkdtemp()
        try:
            env = os.path.join(tmp, "kheavy-bridge.env")
            wr(env, f"OBB_STRATUM_PAYOUT_ADDRESS={OWNER}\nOBB_STRATUM_LISTEN=0.0.0.0:1\nOBB_STRATUM_METRICS=127.0.0.1:1\n")
            p = subprocess.run([sys.executable, os.path.join(KIT, "host/status.py"), "--no-units", "--rpc-port", "1",
                                "--metrics-port", "1", "--sample-secs", "0", "--proc-name", "no-such-node", "--bridge-env", env],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            b = json.loads(p.stdout.split("OBB-STATUS ", 1)[1])["asic_bridge"]
            self.assertEqual((b["port"], b["payout"], b["listening"], b["metrics"]), (1, OWNER, False, None))
            self.assertIn("ASIC bridge: unit ", p.stdout)
        finally:
            shutil.rmtree(tmp)


@unittest.skipUnless(have("bash") and have("sha256sum"), "needs bash and sha256sum (Linux)")
class InstallStaged(unittest.TestCase):
    def make_release(self, root, rid, genesis="ab" * 32, extra=""):
        rel = os.path.join(root, "obenblock-release-" + rid)
        os.makedirs(os.path.join(rel, "units"))
        os.makedirs(os.path.join(rel, "share"))
        for u in UNITS:
            shutil.copy(os.path.join(KIT, "host", u), os.path.join(rel, "units", u))
        with gzip.open(os.path.join(rel, "share", "bloch-g3-carryover.tsv.gz"), "wb") as fh:
            fh.write(b"snapshot\n")
        shutil.copy(os.path.join(REPO, "deploy/explorer-api/cloudflare-ips-v4.txt"), os.path.join(rel, "share"))
        os.makedirs(os.path.join(rel, "host"))
        shutil.copy(os.path.join(REPO, "deploy/explorer-api/firewall-cloudflare.sh"), os.path.join(rel, "host"))
        for u in FIREWALL_UNITS:
            shutil.copy(os.path.join(REPO, "deploy/explorer-api", u), os.path.join(rel, "units", u))
        for name in ("obenblock", "obenblock-launch"):
            wr(os.path.join(rel, name), "#!/bin/sh\n" + extra)
            os.chmod(os.path.join(rel, name), 0o755)
        # A fake witnesskeygen: writes its last argument, prints the id line.
        wr(os.path.join(rel, "obenblock-cli"), '#!/bin/sh\nfor a; do last=$a; done\n'
           '[ -n "$GNB_WALLET_PASSWORD" ] || exit 1\necho kes > "$last"\necho "Witness id:        00aa11bb"\n')
        os.chmod(os.path.join(rel, "obenblock-cli"), 0o755)
        with open(os.path.join(rel, "RELEASE"), "w") as fh:
            fh.write(f"id={rid}\ngenesis={genesis}\n")
        subprocess.run("find . -type f ! -name SHA256SUMS | sed 's|^./||' | sort | xargs sha256sum > SHA256SUMS",
                       shell=True, cwd=rel, check=True)
        return rel

    def install(self, rel, stage, *extra, owner=OWNER):
        return subprocess.run(["bash", os.path.join(KIT, "host/install.sh"), "--release", rel, "--owner", owner,
                               "--peers", "/ip4/209.250.236.240/tcp/18110 /ip4/152.236.5.112/tcp/18110",
                               "--root", stage, *extra],
                              capture_output=True, text=True)

    def test_staged_install_and_upgrade(self):
        tmp = tempfile.mkdtemp()
        try:
            stage = os.path.join(tmp, "stage")
            r1 = self.make_release(tmp, "aaa-g1-c1")
            p = self.install(r1, stage, "--explorer", "letsencrypt")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("witness id 00aa11bb", p.stdout)
            etc = os.path.join(stage, "etc/obenblock")
            env = rd(os.path.join(etc, "obenblock.env"))
            for line in (f"OBB_PAYOUT_ADDRESS={OWNER}", 'OBB_PEERS="/ip4/209.250.236.240/tcp/18110 /ip4/152.236.5.112/tcp/18110"',
                         "OBB_NETWORK=mainnet", "OBB_NODE_MINE=on", "OBB_MINE_THREADS=auto", "OBB_WITNESS=on",
                         "OBB_WITNESS_KEY=/var/lib/obenblock/witness/witness-key.json",
                         "OBB_WITNESS_PASSWORD_FILE=credential:witness.pw", f"OBB_WITNESS_PAYOUT={OWNER}", "OBB_METRICS=on"):
                self.assertIn(line + "\n", env)
            self.assertNotIn("STRATUM", env, "no Stratum setting is written")
            self.assertEqual(os.stat(os.path.join(etc, "obenblock.env")).st_mode & 0o777, 0o600)
            # The env file install.sh wrote makes the launcher start a mining
            # node, with no flag the kHeavyHash binary lacks.
            launch_env = dict(line.split("=", 1) for line in env.splitlines())
            launch_env = {k: v.strip('"') for k, v in launch_env.items()}
            launch_env.update(PATH=os.environ["PATH"], OBB_LAUNCH_PRINT="1", OBB_CARRYOVER=__file__,
                              OBB_WITNESS_KEY=__file__, CREDENTIALS_DIRECTORY="/run/credentials/obenblock-node.service")
            cmd = subprocess.run(["sh", os.path.join(KIT, "host/obenblock-launch")], env=launch_env,
                                 capture_output=True, text=True)
            self.assertEqual(cmd.returncode, 0, cmd.stderr)
            self.assertIn(f"--miner-address {OWNER} --mine --mine-threads {max(1, os.cpu_count() - 2)} ", cmd.stdout)
            self.assertIsNone(STRATUM_FLAG.search(cmd.stdout), cmd.stdout)
            self.assertEqual(os.stat(os.path.join(etc, "witness.pw")).st_mode & 0o777, 0o600)
            self.assertEqual(rd(os.path.join(stage, "var/lib/obenblock/witness/witness-key.json")), "kes\n")
            self.assertIn("LoadCredential=witness.pw:/etc/obenblock/witness.pw",
                          rd(os.path.join(stage, "etc/systemd/system/obenblock-node.service.d/witness.conf")))
            for gone in ("miner.env", "stratum.env"):
                self.assertFalse(os.path.exists(os.path.join(etc, gone)), gone)
            self.assertEqual(os.stat(os.path.join(etc, "rpc.key")).st_mode & 0o777, 0o640)
            self.assertRegex(rd(os.path.join(etc, "rpc.key")), r"^[0-9a-f]{64}$")
            api_env = rd(os.path.join(etc, "explorer-api.env"))
            self.assertIn("OBB_API_PORT=2087", api_env)
            self.assertIn("OBB_API_AUTH=hmac+static\n", api_env)
            dropin = rd(os.path.join(stage, "etc/systemd/system/obenblock-explorer-api.service.d/firewall.conf"))
            self.assertIn("Requires=obenblock-explorer-firewall.service", dropin)
            self.assertIn("ExecStartPre=+/usr/sbin/nft list table inet gnb_explorer", dropin)
            for u in FIREWALL_UNITS:
                self.assertTrue(os.path.exists(os.path.join(stage, "etc/systemd/system", u)), u)
            self.assertTrue(os.path.exists(os.path.join(stage, "opt/obenblock/bin/firewall-cloudflare.sh")))
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/current")), "releases/aaa-g1-c1")
            self.assertEqual(rd(os.path.join(stage, "opt/obenblock/share/bloch-g3-carryover.tsv")), "snapshot\n")
            for u in ("obenblock-node.service", "obenblock-explorer-api.service"):
                self.assertTrue(os.path.exists(os.path.join(stage, "etc/systemd/system", u)), u)
            for u in ("obenblock-cpu-miner.service", "obenblock-stratum.service"):
                self.assertFalse(os.path.exists(os.path.join(stage, "etc/systemd/system", u)), u)
            key1 = rd(os.path.join(etc, "rpc.key"))
            pw1 = rd(os.path.join(etc, "witness.pw"))
            # Upgrade: previous recorded, keys kept, the witness key not regenerated.
            # It also retires what the SHA-256d kit left on the host: the CPU
            # miner and job server units and their env files.
            for u in ("obenblock-cpu-miner.service", "obenblock-stratum.service"):
                wr(os.path.join(stage, "etc/systemd/system", u), "[Service]\n")
            for f in ("miner.env", "stratum.env"):
                wr(os.path.join(etc, f), "OBB_MINER_URL=stratum+tcp://127.0.0.1:3333\n")
            r2 = self.make_release(tmp, "bbb-g1-c2")
            p = self.install(r2, stage, "--explorer", "none", "--node-mine", "off", "--miner-threads", "8")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("retired obenblock-cpu-miner.service", p.stdout)
            for u in ("obenblock-cpu-miner.service", "obenblock-stratum.service"):
                self.assertFalse(os.path.exists(os.path.join(stage, "etc/systemd/system", u)), u)
            for f in ("miner.env", "stratum.env"):
                self.assertFalse(os.path.exists(os.path.join(etc, f)), f)
            self.assertIn("OBB_NODE_MINE=off\nOBB_MINE_THREADS=8\n", rd(os.path.join(etc, "obenblock.env")))
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/current")), "releases/bbb-g1-c2")
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/previous")), "releases/aaa-g1-c1")
            self.assertEqual(rd(os.path.join(etc, "rpc.key")), key1)
            self.assertEqual(rd(os.path.join(etc, "witness.pw")), pw1)
            self.assertIn("OBB_API_BIND=127.0.0.1", rd(os.path.join(etc, "explorer-api.env")))
            self.assertTrue(os.path.exists(os.path.join(stage, "etc/systemd/system/obenblock-explorer-api.service.d/loopback.conf")))
            self.assertFalse(os.path.exists(os.path.join(stage, "etc/systemd/system/obenblock-explorer-api.service.d/firewall.conf")))
            # Same id, other contents: refused, never silently kept.
            r3 = self.make_release(os.path.join(tmp, "again"), "bbb-g1-c2", extra="# rebuilt\n")
            p = self.install(r3, stage)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("already installed with other contents", p.stderr)
            # Witness off removes the credential drop-in.
            p = self.install(r2, stage, "--witness", "off")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("OBB_WITNESS=off\n", rd(os.path.join(etc, "obenblock.env")))
            self.assertFalse(os.path.exists(os.path.join(stage, "etc/systemd/system/obenblock-node.service.d/witness.conf")))
        finally:
            shutil.rmtree(tmp)

    def test_refusals(self):
        tmp = tempfile.mkdtemp()
        try:
            stage = os.path.join(tmp, "stage")
            rel = self.make_release(tmp, "ccc-g1")
            self.assertNotEqual(self.install(rel, stage, owner=REG_OWNER).returncode, 0, "regtest owner on mainnet")
            self.assertNotEqual(self.install(rel, stage, owner="gnb1q" + OWNER[5:]).returncode, 0)
            for bad in (("--miner-threads", "4;id"), ("--miner-threads", "0"), ("--node-mine", "maybe"),
                        ("--witness", "maybe"), ("--share-threads", "1x")):
                with self.subTest(bad=bad):
                    self.assertNotEqual(self.install(rel, stage, *bad).returncode, 0)
            # The Stratum options of the SHA-256d kit are refused by name.
            for gone in (("--stratum-v1-port", "3333"), ("--stratum-v2-port", "3334"), ("--stratum-proxy", "on"),
                         ("--stratum-proxy-port", "3335"), ("--miner-label", "cpu-1")):
                with self.subTest(gone=gone):
                    p = self.install(rel, stage, *gone)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn("is gone", p.stderr)
            nog = self.make_release(tmp, "ddd-nogenesis", genesis="none")
            p = self.install(nog, stage)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("no mainnet genesis", p.stderr)
            nolauncher = self.make_release(tmp, "fff-g1")
            os.remove(os.path.join(nolauncher, "obenblock-launch"))
            subprocess.run("grep -v ' obenblock-launch$' SHA256SUMS > S && mv S SHA256SUMS", shell=True, cwd=nolauncher, check=True)
            self.assertIn("has no obenblock-launch", self.install(nolauncher, stage).stderr)
            with open(os.path.join(rel, "obenblock"), "a") as fh:
                fh.write("tampered\n")
            p = self.install(rel, stage)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("checksums", p.stderr)
        finally:
            shutil.rmtree(tmp)


class Units(unittest.TestCase):
    def service(self, name):
        return test_deploy_files.parse_unit(os.path.join(KIT, "host", name))["Service"]

    def test_sandbox_directives(self):
        for name in UNITS + [BRIDGE_UNIT]:
            svc = self.service(name)
            for key, want in test_deploy_files.REQUIRED.items():
                with self.subTest(unit=name, directive=key):
                    self.assertEqual(svc.get(key, [None])[-1], want)
            self.assertIn("@system-service", svc.get("SystemCallFilter", []))
            families = set(" ".join(svc.get("RestrictAddressFamilies", [])).split())
            self.assertLessEqual(families, test_deploy_files.ALLOWED_FAMILIES)

    def test_separate_unprivileged_users(self):
        users = {n: self.service(n)["User"][-1] for n in UNITS + [BRIDGE_UNIT]}
        self.assertEqual(users["obenblock-node.service"], "obenblock")
        self.assertEqual(len(set(users.values())), len(UNITS) + 1, users)
        for n in UNITS + [BRIDGE_UNIT]:
            self.assertEqual(self.service(n)["Group"][-1], users[n])
        self.assertNotIn("gnb", users.values())

    def test_node_unit_describes_what_it_runs(self):
        text = rd(os.path.join(KIT, "host/obenblock-node.service"))
        self.assertIn("Description=ObenBlock node (kHeavyHash, PoWit/PoCI)\n", text)
        self.assertNotRegex(text, r"SHA-256d|333[34]|stratum-v2")
        self.assertEqual(self.service("obenblock-node.service")["ExecStart"][-1], "/opt/obenblock/current/obenblock-launch")

    def test_no_foreign_unit_is_named(self):
        for path in BASH_SCRIPTS + SH_SCRIPTS:
            text = rd(os.path.join(KIT, path))
            for line in text.splitlines():
                if re.search(r"systemctl\s+(stop|disable|restart|start|mask|kill)\b", line):
                    self.assertNotRegex(line, r"gnb-node|bloch", f"{path}: {line}")

    def test_acme_hooks_are_scoped(self):
        text = rd(os.path.join(KIT, "host/explorer-tls.sh"))
        self.assertIn('--pre-hook "$hooks/pre.sh"', text)
        self.assertNotIn("ufw --force delete allow 80/tcp", text, "never deletes another service's 80/tcp rule")
        self.assertNotRegex(text, r"> \"?/etc/letsencrypt/renewal-hooks", "no host-wide hooks")

    def test_secrets_never_synced(self):
        common = rd(os.path.join(KIT, "lib/common.sh"))
        self.assertIn("--exclude /deploy/obenblock-launch/state", common)
        self.assertIn('rsync -az --delete "${KIT_SRC_EXCLUDES[@]}"', common)
        self.assertIn('rsync -a "${KIT_SRC_EXCLUDES[@]}"', rd(os.path.join(KIT, "obb-launch.sh")))

    @unittest.skipUnless(have("systemd-analyze"), "systemd-analyze not installed")
    def test_systemd_analyze(self):
        paths = [os.path.join(KIT, "host", u) for u in UNITS + [BRIDGE_UNIT]]
        p = subprocess.run(["systemd-analyze", "verify", "--man=no", *paths], capture_output=True, text=True, timeout=60)
        problems = [l for l in (p.stdout + p.stderr).splitlines()
                    if l.strip() and "is not executable: No such file or directory" not in l
                    and "Failed to resolve" not in l and "No such file or directory" not in l]
        self.assertEqual(problems, [], "\n".join(problems))
        for path in paths:
            p = subprocess.run(["systemd-analyze", "security", "--offline=true", "--no-pager", path],
                               capture_output=True, text=True, timeout=60)
            m = re.search(r"Overall exposure level for \S+: (\d+\.\d+)", p.stdout + p.stderr)
            if m is None:
                self.skipTest("systemd-analyze security --offline unsupported")
            self.assertLessEqual(float(m.group(1)), test_deploy_files.MAX_EXPOSURE, f"{path}: {m.group(1)}")


class Scripts(unittest.TestCase):
    def test_posix_launchers_parse(self):
        for s in SH_SCRIPTS:
            path = os.path.join(KIT, s)
            self.assertEqual(rd(path).splitlines()[0], "#!/bin/sh")
            p = subprocess.run(["sh", "-n", path], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_bash_scripts_parse(self):
        for s in BASH_SCRIPTS:
            p = subprocess.run(["bash", "-n", os.path.join(KIT, s)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, f"{s}: {p.stderr}")

    @unittest.skipUnless(have("shellcheck"), "shellcheck not installed")
    def test_shellcheck(self):
        p = subprocess.run(["shellcheck", "-S", "warning", *[os.path.join(KIT, s) for s in BASH_SCRIPTS + SH_SCRIPTS]],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_english_only(self):
        pt = re.compile(r"\b(senha|não|servidor|usuário|chave|aguarde|erro)\b", re.I)
        for root, _, files in os.walk(KIT):
            for f in files:
                if f == "test_launch_kit.py" or "/state" in root:
                    continue
                if f.endswith((".sh", ".py", ".md", ".service", ".exp", ".example")) or f in ("obenblock-launch",):
                    path = os.path.join(root, f)
                    for i, line in enumerate(rd(path).splitlines(), 1):
                        if "senha:" in line or "gnb-servidor-teste-152.txt" in line:
                            continue  # the password file's own name and field
                        self.assertIsNone(pt.search(line), f"{path}:{i}: {line.strip()}")


class Verify(unittest.TestCase):
    HOSTS = ["136.244.93.186", "209.250.236.240", "152.236.5.112"]

    def status(self, me="136.244.93.186", tip=4000, **over):
        others = [h for h in self.HOSTS if h != me]
        st = {"nproc": 32, "release_dir": "/opt/obenblock/releases/r1",
              "units": {u: {"active": "active", "enabled": "enabled"}
                        for u in ("obenblock-node", "obenblock-explorer-api")},
              "retired_units": {u: {"active": "inactive", "enabled": "not-found"}
                                for u in ("obenblock-cpu-miner", "obenblock-stratum")},
              "gnb_node": {"active": "inactive"}, "gnb_processes": 0,
              "node_processes": [{"pid": 1, "threads": 60, "exe": "/opt/obenblock/releases/r1/obenblock", "mine": True,
                                  "mine_threads": "30", "cpu_cores_busy": 29.5, "witness": True,
                                  "rpc_key": True, "rpc_public": False}],
              "metrics": {"powit_signer_halted": 0.0},
              "listening": ["0.0.0.0:18110", "127.0.0.1:18210"],
              "rpc_ok": True, "network": {"chain_id": "0x4f420001", "peers": 2, "syncing": False, "behind_by": 0},
              "peer_list": [f"/ip4/{o}/tcp/18110" for o in others],
              "genesis": "aa" * 32, "tip": {"tip_height": tip}, "tip_later": tip + 1, "sample_secs": 15,
              "hashes": {str(h): f"{h:064x}" for h in range(tip - 29, tip + 1)},
              "finality": {"pin_height": 3900, "pin_hash": "f" * 64},
              "powit": {"tip_height": tip, "params": {"epoch_len": 720, "checkpoint_interval": 60},
                        "poci": {"active": True, "launch_height": 3600}, "pool": {"shares": 0}},
              "witness": [{"key": "ab" * 20, "weight": "100", "votes_in_chain": 4, "last_vote_target": tip - 60,
                           "halted": False}],
              "hashrate": "1 GH/s"}
        st.update(over)
        return "some line\nOBB-STATUS " + json.dumps(st) + "\n"

    def node(self, **over):
        """A status whose one node process has these fields changed."""
        st = json.loads(self.status().split("OBB-STATUS ")[1])
        st["node_processes"][0].update(over)
        return "OBB-STATUS " + json.dumps(st)

    def run_verify(self, statuses, *extra):
        tmp = tempfile.mkdtemp()
        try:
            args = []
            for label, s in statuses:
                path = os.path.join(tmp, label)
                wr(path, s)
                args.append(f"{label}={path}")
            return subprocess.run([sys.executable, os.path.join(KIT, "lib/verify_summary.py"), *extra, *args],
                                  capture_output=True, text=True)
        finally:
            shutil.rmtree(tmp)

    def three(self, **over_by_host):
        return [(h, self.status(h, **over_by_host.get(h.split(".")[0], {}))) for h in self.HOSTS]

    def test_ok(self):
        p = self.run_verify(self.three(), "--genesis", "aa" * 32)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("RESULT OK", p.stdout)
        self.assertNotRegex(p.stdout, r"(?i)stratum", "no Stratum line, check or warning")
        self.assertRegex(p.stdout, r"136\.244\.93\.186\s+1\s+30\s+2\s+4000")

    def assert_fails(self, statuses, text, *extra):
        p = self.run_verify(statuses, *extra)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn(text, p.stdout)

    def test_split_and_sync(self):
        forked = {str(h): f"{h + 7:064x}" for h in range(3971, 4001)}
        self.assert_fails(self.three(**{"152": {"hashes": forked}}), "CHAIN SPLIT: block ids at height 4000")
        self.assert_fails(self.three(**{"152": {"finality": {"pin_height": 3900, "pin_hash": "e" * 64}}}),
                          "different finalized checkpoints at height 3900")
        self.assert_fails(self.three(**{"152": {"tip": 3950}}),
                          "tips more than 29 blocks apart")
        self.assert_fails(self.three(**{"209": {"peer_list": ["/ip4/203.0.113.7/tcp/18110", "/ip4/198.51.100.2/tcp/18110"]}}),
                          "136.244.93.186 is not among its peers")
        self.assert_fails(self.three(**{"136": {"network": {"chain_id": "0x4f420001", "peers": 2, "syncing": True}}}),
                          "syncing=True")

    def test_process_and_release(self):
        two = self.status(node_processes=[{"pid": 1, "exe": "/opt/obenblock/releases/r1/obenblock"}] * 2)
        self.assert_fails([("136.244.93.186", two)], "2 node processes", "--no-peer-check")
        old = self.status(node_processes=[dict(json.loads(self.status().split("OBB-STATUS ")[1])["node_processes"][0],
                                               exe="/opt/obenblock/releases/r0/obenblock")])
        self.assert_fails([("136.244.93.186", old)], "not the installed release", "--no-peer-check")
        # The node's own miner is the only one: off, wrong threads, not hashing.
        self.assert_fails([("h", self.node(mine=False))], "runs without --mine", "--no-peer-check")
        self.assert_fails([("h", self.node(mine_threads="8"))], "miner threads 8 (--mine-threads), expected 30",
                          "--no-peer-check")
        self.assert_fails([("h", self.node(cpu_cores_busy=0.1))], "not hashing", "--no-peer-check")
        p = self.run_verify([("h", self.node(mine_threads="8", cpu_cores_busy=7.9))], "--no-peer-check", "--miner-threads", "8")
        self.assertEqual(p.returncode, 0, p.stdout)
        # The plan says no mining on the hosts.
        self.assert_fails([("h", self.status())], "expected no miner on this host", "--no-peer-check", "--node-mine", "off")
        p = self.run_verify([("h", self.node(mine=False, mine_threads=None))], "--no-peer-check", "--node-mine", "off")
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_no_stratum_is_expected(self):
        # A host that listens on no Stratum port and reports no session is OK
        # (the SHA-256d kit failed here); a status with the old fields too.
        p = self.run_verify([("h", self.status(listening=["0.0.0.0:18110"], metrics={}))], "--no-peer-check")
        self.assertEqual(p.returncode, 0, p.stdout)
        # A leftover unit of the SHA-256d kit that still runs is a FAIL.
        left = {"obenblock-cpu-miner": {"active": "active", "enabled": "enabled"},
                "obenblock-stratum": {"active": "inactive", "enabled": "disabled"}}
        p = self.run_verify([("h", self.status(retired_units=left))], "--no-peer-check")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("obenblock-cpu-miner is active", p.stdout)
        self.assertNotIn("obenblock-stratum is", p.stdout)

    def test_rehearsal_options(self):
        # --no-hashing-check: at the regtest pow limit the miner threads idle.
        idle = [("h", self.node(cpu_cores_busy=0.1))]
        p = self.run_verify(idle, "--no-peer-check", "--no-hashing-check")
        self.assertEqual(p.returncode, 0, p.stdout)
        # --miner-hosts: the other hosts' nodes must not mine, the named ones must.
        p = self.run_verify([("n2", self.node(mine=False))], "--no-peer-check", "--miner-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assert_fails([("n2", self.status())], "expected no miner on this host", "--no-peer-check", "--miner-hosts", "n1,")
        self.assert_fails([("n1", self.node(mine=False))], "runs without --mine",
                          "--no-peer-check", "--miner-hosts", "n1,")
        # --min-finalized.
        self.assert_fails([("h", self.status(finality={"pin_height": 79, "pin_hash": "e" * 64}))],
                          "finalized height 79, expected at least 140", "--no-peer-check", "--min-finalized", "140")

    def test_witness(self):
        self.assert_fails([("h", self.status(witness=[]))], "no PoWit signer", "--no-peer-check")
        self.assert_fails([("h", self.status(witness=[{"key": "ab" * 20, "weight": None, "votes_in_chain": 3}]))],
                          "not in the PoCI configuration in force", "--no-peer-check")
        self.assert_fails([("h", self.status(witness=[{"key": "ab" * 20, "weight": "1", "votes_in_chain": 0}]))],
                          "no vote included", "--no-peer-check")
        self.assert_fails([("h", self.status(powit={"tip_height": 4000, "params": {"epoch_len": 720, "checkpoint_interval": 60},
                                                    "poci": {"active": False, "launch_height": 3600}}))],
                          "PoCI not active", "--no-peer-check")
        # In the bootstrap epochs no vote is expected yet.
        boot = self.status(tip=500, powit={"tip_height": 500, "params": {"epoch_len": 720, "checkpoint_interval": 60},
                                           "poci": {"active": False, "launch_height": 3600}},
                           witness=[{"key": "ab" * 20, "weight": "5", "votes_in_chain": 0}], finality={})
        p = self.run_verify([("h", boot)], "--no-peer-check")
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_warnings(self):
        p = self.run_verify([(h, s) for h, s in self.three(**{"136": {"gnb_node": {"active": "active"}, "tip_later": 4000}})])
        self.assertEqual(p.returncode, 0, "a running GnB node and a still tip are warnings: " + p.stdout)
        self.assertIn("GnB gnb-node is active", p.stdout)
        self.assertIn("the tip did not move", p.stdout)
        p = self.run_verify([("h", "nothing\n")])
        self.assertIn("no status", p.stdout)


class SiteLaunch(unittest.TestCase):
    def run_site(self, *args):
        return subprocess.run([sys.executable, os.path.join(KIT, "lib/site_launch.py"), "--site", os.path.join(REPO, "site"),
                               *args], capture_output=True, text=True)

    def test_launch_json_fills_every_page_key(self):
        import site_launch
        keys = site_launch.page_keys(os.path.join(REPO, "site"))
        self.assertTrue({"GENESIS_HASH", "SEED_NODES", "LAUNCH_TIME", "RELEASE", "FAQ_LIVE"} <= keys, keys)
        self.assertNotIn("STRATUM_ENDPOINT", keys, "the pages publish no Stratum endpoint at launch")
        out = os.path.join(tempfile.mkdtemp(), "launch.json")
        self.addCleanup(shutil.rmtree, os.path.dirname(out))
        p = self.run_site("--genesis-hash", REHEARSAL["display"], "--launch-ts", "1792281600",
                          "--seeds", " ".join(Verify.HOSTS), "--release", "abc-gbc-c1", "--release-sha256", "cd" * 32,
                          "--out", out)
        self.assertEqual(p.returncode, 0, p.stderr)
        values = json.loads(rd(out))
        self.assertEqual(set(values), keys)
        self.assertEqual(values["GENESIS_HASH"], REHEARSAL["display"])
        self.assertIn("209.250.236.240:18110", values["SEED_NODES"])
        self.assertIn("2026-10-18 00:00:00 UTC", values["LAUNCH_TIME"])
        self.assertIn("0x1b0961eb", values["GENESIS_TARGET"])
        self.assertIn("kHeavyHash", values["GENESIS_TARGET"])
        # Nothing filled into the pages names a Stratum URL, port or key; the
        # launch answer says what mining needs instead.
        for k, v in values.items():
            self.assertNotRegex(v, r"stratum2?\+tcp|:333[345]\b|stratum endpoints", k)
        self.assertIn("getblocktemplate and submitblock", values["FAQ_LIVE"])
        self.assertIn("kHeavyHash (Kaspa-dialect) stratum bridge, which is not shipped yet", values["FAQ_LIVE"])

    def test_stratum_arguments_are_gone_and_bad_values_refused(self):
        base = ["--genesis-hash", REHEARSAL["display"], "--launch-ts", "1792281600", "--seeds", "136.244.93.186",
                "--release", "x", "--release-sha256", "cd" * 32]
        self.assertEqual(self.run_site(*base).returncode, 0)
        key = "9bXk3pQpYc5r3JqvW1o2x8k7ZtV6sN4mH2gF1dE9cB8aA7zY6xW5"
        for gone in (["--stratum", f"136.244.93.186={key}"], ["--v1-port", "3333"], ["--v2-port", "3334"]):
            with self.subTest(gone=gone):
                p = self.run_site(*base, *gone)
                self.assertEqual(p.returncode, 2, "argparse refuses the removed option")
                self.assertIn("unrecognized arguments", p.stderr)
        self.assertNotEqual(self.run_site(*base[:1], "00" * 32, *base[2:]).returncode, 0, "the placeholder id")
        self.assertNotEqual(self.run_site(*base[:5], "not-an-ip", *base[6:]).returncode, 0)


class TimingModel(unittest.TestCase):
    def test_on_schedule_at_the_launch_hashrate_and_slower_below(self):
        first_blocks.random.seed(7)
        at_target = first_blocks.simulate(1e12, 0, 60, (1, 100))
        self.assertLess(at_target[1], 120)
        self.assertTrue(40 * 60 < at_target[100] < 65 * 60, at_target)
        low = first_blocks.simulate(1e9, 0, 60, (1,))
        self.assertTrue(30 * 60 < low[1] < 4 * 3600, low)  # stall relief: hours, not 11 days
        self.assertGreater(first_blocks.simulate(1e8, 0, 60, (1,))[1], low[1])


if __name__ == "__main__":
    unittest.main()
