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
import apply_founder_key  # noqa: E402
import genesis_blockers  # noqa: E402
import site_launch  # noqa: E402,F401
import first_blocks  # noqa: E402
import obb_address  # noqa: E402
import test_deploy_files  # noqa: E402  (REQUIRED, parse_unit, MAX_EXPOSURE)

# The documented rehearsal solution (reference/obb_genesis_vectors.json
# mainnet.rehearsal: Bitcoin's header Merkle root and the body commitment).
REHEARSAL = {"timestamp": 1_792_281_600, "version": 0x20002000, "nonce": 3_296_446_213,
             "display": "00000000de9ea0164eb18a9de90088dff8fb4768788ead781036195918b27a13"}
UNITS = ["obenblock-node.service", "obenblock-cpu-miner.service", "obenblock-explorer-api.service",
         "obenblock-stratum.service"]
FIREWALL_UNITS = ["obenblock-explorer-firewall.service", "obenblock-explorer-firewall-reapply.service",
                  "obenblock-explorer-firewall-reapply.timer"]
SH_SCRIPTS = ["host/obenblock-launch", "host/obenblock-miner-launch", "host/obenblock-stratum-launch"]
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
    return ("ObenBlock mainnet genesis search (SHA-256d)\n\nFound in 9.8 s. Paste into ...:\n\n"
            f"pub const OBB_MAINNET_GENESIS_TIMESTAMP: u64 = {c['timestamp']};\n"
            f"pub const OBB_MAINNET_GENESIS_VERSION: u32 = 0x{c['version']:08X};\n"
            f"pub const OBB_MAINNET_GENESIS_NONCE: u64 = {c['nonce']};\n"
            f"pub const OBB_MAINNET_GENESIS_HASH: [u8; 32] = [\n    {arr},\n];\n\n"
            f"genesis block id (raw digest): {raw.hex()}\n"
            f"genesis block id (Bitcoin display order): {c['display']}\n")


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
        # The rehearsal header has a rolled version (BIP 320 bits): the
        # base version has no solution for the text of 2026-12-22.
        self.assertEqual(REHEARSAL["version"], 0x20002000)
        self.assertIn("pub const OBB_MAINNET_GENESIS_VERSION: u32 = 0x20002000;", rs)
        self.assertIn("pub const OBB_MAINNET_GENESIS_NONCE: u64 = 3296446213;", rs)
        self.assertNotIn("LAUNCH PLACEHOLDER", rs)
        raw = bytes.fromhex(REHEARSAL["display"])[::-1].hex()
        self.assertEqual(apply_genesis.status(src), f"launched 1792281600 {REHEARSAL['display']} {raw}")
        py = (src / apply_genesis.REFERENCE_PY).read_text()
        self.assertIn('"timestamp": 1792281600, "version": 0x20002000, "nonce": 3296446213', py)
        doc = (src / apply_genesis.DOC_MD).read_text()
        self.assertIn(REHEARSAL["display"], doc)
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.apply(src, c)

    def test_bad_logs_are_refused(self):
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log("Found in 1 s\n")
        bad = dict(REHEARSAL, display="1" + REHEARSAL["display"][1:])
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(bad))  # not difficulty 1
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(mine_log(dict(REHEARSAL, version=0x40000000)))
        text = mine_log().replace(REHEARSAL["display"], "00000000" + "ab" * 28)
        with self.assertRaises(apply_genesis.Refused):
            apply_genesis.parse_log(text)  # raw and display ids disagree


def founder_src(dst, key_hash=None):
    """A scratch tree with the two files lib/apply_founder_key.py reads, as
    the repository has them; with `key_hash`, pinned to that key hash
    instead of the owner's (a test key)."""
    for rel in (apply_founder_key.VESTING_RS, apply_founder_key.VESTING_JSON):
        os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
        shutil.copy(os.path.join(REPO, rel), os.path.join(dst, rel))
    wr(os.path.join(dst, apply_founder_key.VESTING_JSON), apply_founder_key.PENDING_FILE)
    if key_hash is not None:
        path = os.path.join(dst, apply_founder_key.VESTING_RS)
        text, n = re.subn(r"(pub const OBB_MAINNET_FOUNDER_KEY_HASH: \[u8; 20\] = \[).*?(\];)",
                          lambda m: m.group(1) + ", ".join("0x%02x" % b for b in key_hash) + m.group(2),
                          rd(path), flags=re.S)
        assert n == 1
        wr(path, text)
    return apply_founder_key.Path(dst)


class RehearsalVector(unittest.TestCase):
    def test_the_kit_rehearsal_is_the_reference_rehearsal(self):
        v = json.loads(rd(os.path.join(REPO, "reference/obb_genesis_vectors.json")))["mainnet"]["rehearsal"]
        self.assertEqual((v["timestamp"], v["version"], v["nonce"], v["block_id_display_hex"]),
                         (REHEARSAL["timestamp"], REHEARSAL["version"], REHEARSAL["nonce"], REHEARSAL["display"]))
        for script in ("obb-launch.sh", "rehearse-regtest.sh"):
            text = rd(os.path.join(KIT, script))
            self.assertIn("REHEARSAL_GENESIS=%s\n" % REHEARSAL["display"], text, script)
            self.assertIn("REHEARSAL_TS=%d\n" % REHEARSAL["timestamp"], text, script)
        self.assertIn(REHEARSAL["display"], rd(os.path.join(KIT, "LAUNCH-RUNBOOK.md")))
        self.assertIn(REHEARSAL["display"], rd(os.path.join(REPO, "docs/OBENBLOCK-GENESIS.md")))


class ApplyFounderKey(unittest.TestCase):
    """The founder public key of the genesis ledger (docs/OBENBLOCK-GENESIS.md,
    "Founder key"): pinned by key hash, written once, and only that key."""
    OWNER_HASH = "e986db5149cff7499b282a048272a09aff0af4ff"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="obb-kit-founder-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def key_file(self, key, name="key.hex"):
        path = os.path.join(self.tmp, name)
        wr(path, key.hex() + "\n")
        return path

    def test_the_repository_pins_the_owner_key(self):
        repo = apply_founder_key.Path(REPO)
        pinned = apply_founder_key.pinned_key_hash(repo)
        self.assertEqual(pinned.hex(), self.OWNER_HASH)
        # The address the owner gave, in its ObenBlock form (checksum included).
        self.assertEqual(obb_address.key_string("obenblock", "mainnet", pinned),
                         "obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073")
        # Pending until the owner supplies the key; once set, it is that key.
        self.assertIn(apply_founder_key.status(repo), ("pending " + self.OWNER_HASH, "set " + self.OWNER_HASH))
        # The genesis text states the same key hash.
        genesis = rd(os.path.join(REPO, apply_genesis.GENESIS_RS))
        self.assertIn('obb_genesis_text!("mainnet", "%s")' % self.OWNER_HASH, genesis)

    def test_the_real_tree_refuses_every_key_but_the_owners(self):
        src = founder_src(os.path.join(self.tmp, "src"))
        self.assertEqual(apply_founder_key.status(src), "pending " + self.OWNER_HASH)
        before = (src / apply_founder_key.VESTING_JSON).read_text()
        for key in (os.urandom(3745), apply_founder_key.ENVELOPE + os.urandom(3745)):
            with self.assertRaises(apply_founder_key.Refused) as e:
                apply_founder_key.set_key(src, key)
            self.assertIn("it is not the founder key", str(e.exception))
        self.assertEqual((src / apply_founder_key.VESTING_JSON).read_text(), before)
        self.assertEqual(apply_founder_key.status(src), "pending " + self.OWNER_HASH)

    def test_the_tree_holds_the_owner_key_and_takes_no_other(self):
        # Since 2026-12-22 the key is written: the public key that the
        # owner's own transfer on the Bloch L1 published (raw hybrid key).
        repo = apply_founder_key.Path(REPO)
        self.assertEqual(apply_founder_key.status(repo), "set " + self.OWNER_HASH)
        key = apply_founder_key.current(repo)
        self.assertEqual(len(key), 3745)
        self.assertEqual(hashlib.sha3_256(key).hexdigest(), "e986db5149cff7499b282a048272a09aff0af4ff40179cf4d9c1a6899987dbd5")
        self.assertEqual(apply_founder_key.check(repo, key).hex(), self.OWNER_HASH)
        real = rd(os.path.join(REPO, apply_founder_key.VESTING_JSON))
        self.assertEqual(real, '{\n  "founder": "%s"\n}\n' % key.hex(), "the form the tool writes")
        # On a copy of the tree's key file: a second set is refused, of the
        # same key ("already set") and of any other key, and nothing changes.
        src = founder_src(os.path.join(self.tmp, "src"))
        wr(str(src / apply_founder_key.VESTING_JSON), real)
        self.assertEqual(apply_founder_key.status(src), "set " + self.OWNER_HASH)
        with self.assertRaises(apply_founder_key.Refused) as e:
            apply_founder_key.set_key(src, key)
        self.assertIn("already set", str(e.exception))
        for other in (os.urandom(3745), apply_founder_key.ENVELOPE + key):
            with self.assertRaises(apply_founder_key.Refused) as e:
                apply_founder_key.set_key(src, other)
            self.assertIn("it is not the founder key", str(e.exception))
        self.assertEqual((src / apply_founder_key.VESTING_JSON).read_text(), real)
        tool = os.path.join(KIT, "lib/apply_founder_key.py")
        run = lambda *a: subprocess.run([sys.executable, "-I", tool, *a], capture_output=True, text=True)  # noqa: E731
        self.assertEqual(run("status", str(src)).stdout.strip(), "set " + self.OWNER_HASH)
        again = run("set", str(src), self.key_file(key, "again.hex"))
        self.assertEqual((again.returncode, again.stdout), (1, ""))
        self.assertIn("already set", again.stderr)

    def test_set_writes_the_pinned_key_once(self):
        key = os.urandom(3745)  # a raw hybrid key by length; only its hash matters here
        key_hash = hashlib.sha3_256(key).digest()[:20]
        src = founder_src(os.path.join(self.tmp, "src"), key_hash)
        self.assertEqual(apply_founder_key.status(src), "pending " + key_hash.hex())
        with self.assertRaises(apply_founder_key.Refused):
            apply_founder_key.set_key(src, os.urandom(3745))
        self.assertEqual(apply_founder_key.set_key(src, key), key_hash)
        self.assertEqual(apply_founder_key.status(src), "set " + key_hash.hex())
        self.assertEqual(json.loads((src / apply_founder_key.VESTING_JSON).read_text()), {"founder": key.hex()})
        with self.assertRaises(apply_founder_key.Refused) as e:
            apply_founder_key.set_key(src, key)
        self.assertIn("already set", str(e.exception))
        # A key file that no longer matches the pinned hash is reported, not trusted.
        wr(str(src / apply_founder_key.VESTING_JSON), '{\n  "founder": "%s"\n}\n' % os.urandom(3745).hex())
        with self.assertRaises(apply_founder_key.Refused):
            apply_founder_key.status(src)
        # The former format (a team section) is not a key file.
        wr(str(src / apply_founder_key.VESTING_JSON), json.dumps({"founder": key.hex(), "team": {"threshold": 2, "pubkeys": []}}))
        with self.assertRaises(apply_founder_key.Refused):
            apply_founder_key.status(src)

    def test_bad_key_files_are_refused(self):
        good = os.urandom(3745)
        self.assertEqual(apply_founder_key.read_key(self.key_file(good)), good)
        self.assertEqual(apply_founder_key.read_key(self.key_file(apply_founder_key.ENVELOPE + good, "env.hex")),
                         apply_founder_key.ENVELOPE + good)
        for name, text in (("two.hex", good.hex() + " " + good.hex()), ("nothex.hex", "zz" * 3745),
                           ("short.hex", good[:100].hex()), ("header.hex", (b"\x00" * 4 + good).hex()), ("empty.hex", "")):
            path = os.path.join(self.tmp, name)
            wr(path, text)
            with self.assertRaises(apply_founder_key.Refused, msg=name):
                apply_founder_key.read_key(path)

    def test_command_line(self):
        tool = os.path.join(KIT, "lib/apply_founder_key.py")
        key = os.urandom(3745)
        key_hash = hashlib.sha3_256(key).digest()[:20]
        src = str(founder_src(os.path.join(self.tmp, "src"), key_hash))
        run = lambda *a: subprocess.run([sys.executable, "-I", tool, *a], capture_output=True, text=True)  # noqa: E731
        self.assertEqual(run("status", src).stdout.strip(), "pending " + key_hash.hex())
        bad = run("set", src, self.key_file(os.urandom(3745), "bad.hex"))
        self.assertEqual((bad.returncode, bad.stdout), (1, ""))
        self.assertIn("refused", bad.stderr)
        self.assertEqual(run("check", self.key_file(key), src).returncode, 0)
        self.assertEqual(run("status", src).stdout.strip(), "pending " + key_hash.hex(), "check writes nothing")
        ok = run("set", src, self.key_file(key))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(run("status", src).stdout.strip(), "set " + key_hash.hex())
        self.assertEqual(run("set", src, self.key_file(key)).returncode, 1)
        self.assertEqual(run().returncode, 64)

    def test_the_steps_refuse_a_pending_key(self):
        # The genesis is not mined, and no launch release is built, while the
        # key is pending; only the rehearsal passes.
        genesis = rd(os.path.join(KIT, "host/genesis-build.sh"))
        self.assertIn('founder=$(python3 -I "$KIT/lib/apply_founder_key.py" status "$SRC")', genesis)
        self.assertRegex(genesis, r'pending\\ \*\)\n    \[ -n "\$REHEARSAL" \] \|\| die ')
        self.assertIn("--timestamp \"$TS\" $REHEARSAL", genesis)
        release = rd(os.path.join(KIT, "host/release-build.sh"))
        self.assertRegex(release, r'pending\\ \*\)\n    \[ -n "\$ALLOW" \] \|\| \[ -n "\$ALLOW_PENDING" \] \|\| die ')
        launch = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertIn("founder-key) step_founder_key", launch)
        self.assertEqual(launch.count('apply_founder_key.py" status'), 4)
        self.assertEqual(launch.count("the founder public key of the genesis ledger is not set in SRC_DIR"), 2)
        rehearse = rd(os.path.join(KIT, "rehearse-regtest.sh"))
        self.assertIn('"$REHEARSAL_TS" --rehearsal', rehearse)
        self.assertIn("mainnet boot: NOT RUN (founder public key pending", rehearse)
        # The kit never asks for, reads or copies a keystore or a password.
        tool = rd(os.path.join(KIT, "lib/apply_founder_key.py"))
        for word in ("getpass", "GNB_WALLET_PASSWORD", "secret_key", "decrypt"):
            self.assertNotIn(word, tool)


class GenesisBlockers(unittest.TestCase):
    """The successor of the founder-key latch: while the source lists an open
    blocker of the mainnet genesis, the genesis step stops on this machine,
    before any host is contacted, and the host script stops before the
    search. ssh, scp and rsync are stand-ins that record their arguments."""
    # Empty since 2026-12-23: the last two entries were closed on the owner's
    # order to launch (docs/OBENBLOCK-GENESIS.md, "Open blockers").
    NAMES = []

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for tool in ("ssh", "scp", "rsync"):
            wr(os.path.join(self.bin, tool), FAKE_REMOTE)
            os.chmod(os.path.join(self.bin, tool), 0o755)
        self.remote_log = os.path.join(self.tmp, "remote.log")
        # A scratch tree with what the genesis step reads on this machine:
        # the placeholder genesis and the founder key, set, as the
        # repository has them.
        self.src = os.path.join(self.tmp, "src")
        copy_genesis_files(self.src)
        for rel in (apply_founder_key.VESTING_RS, apply_founder_key.VESTING_JSON):
            os.makedirs(os.path.dirname(os.path.join(self.src, rel)), exist_ok=True)
            shutil.copy(os.path.join(REPO, rel), os.path.join(self.src, rel))
        self.assertEqual(apply_genesis.status(apply_genesis.Path(self.src)), "placeholder")
        self.assertTrue(apply_founder_key.status(apply_founder_key.Path(self.src)).startswith("set "))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def rs(self):
        return os.path.join(self.src, genesis_blockers.GENESIS_RS)

    def empty_the_list(self):
        text, n = genesis_blockers.LIST.subn(
            "pub const OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker] = &[\n];", rd(self.rs()))
        self.assertEqual(n, 1)
        wr(self.rs(), text)

    def genesis_step(self, *args, answer=""):
        conf = os.path.join(self.tmp, "kit.conf")
        wr(conf, "\n".join([
            f'OWNER_ADDRESS="{OWNER}"', 'HOSTS="10.0.0.1"', 'KEY_HOSTS="10.0.0.1"', 'PW_HOSTS=""', 'BUILD_HOST="10.0.0.1"',
            'SSH_USER="ubuntu"', f'SSH_KEY="{self.tmp}/id_test"', f'SRC_DIR="{self.src}"',
            f'STATE_DIR="{self.tmp}/state"', 'LAUNCH_TS="1792281600"', ""]))
        env = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "HOME": self.tmp, "KIT_CONF": conf,
               "KIT_TEST_REMOTE_LOG": self.remote_log}
        return subprocess.run(["bash", os.path.join(KIT, "obb-launch.sh"), "genesis", *args], env=env,
                              input=answer, capture_output=True, text=True, timeout=120)

    def test_the_tree_lists_its_open_blockers(self):
        entries = genesis_blockers.blockers(REPO)
        self.assertEqual([n for n, _ in entries], self.NAMES)
        self.assertEqual(genesis_blockers.status(REPO), "none")
        for name, reason in entries:
            self.assertTrue(20 <= len(reason) <= 160 and "\n" not in reason, name)
        # The same names, in the same order, as the two Rust tests pin.
        pin = re.search(r"const OPEN_MAINNET_GENESIS_BLOCKERS: \[&str; (\d+)\] = \[(.*?)\];",
                        rd(os.path.join(REPO, "node/tests/obb_founder_vesting.rs")), re.S)
        self.assertEqual((int(pin.group(1)), re.findall(r'"([a-z0-9-]+)"', pin.group(2))), (0, self.NAMES))
        unit = re.search(r"fn the_open_blockers_of_the_mainnet_genesis_are_these\(\) \{.*?assert_eq!\(names, \[(.*?)\]\);",
                         rd(os.path.join(REPO, genesis_blockers.GENESIS_RS)), re.S)
        self.assertEqual(re.findall(r'"([a-z0-9-]+)"', unit.group(1)), self.NAMES)
        # The document's table has one row per entry, in order.
        doc = rd(os.path.join(REPO, apply_genesis.DOC_MD))
        table = doc[doc.index("## Open blockers"):doc.index("## Rules from height 0")]
        self.assertEqual(re.findall(r"^\| `([a-z0-9-]+)` \| ", table, re.M), self.NAMES)
        for name, reason in entries:
            self.assertIn(f"| `{name}` | {reason.replace('keycheck', '`keycheck`')} |", table)

    def test_a_list_that_cannot_be_read_is_refused_not_taken_as_empty(self):
        self.empty_the_list()
        self.assertEqual(genesis_blockers.status(self.src), "none")
        good = rd(os.path.join(REPO, genesis_blockers.GENESIS_RS))
        entry = 'GenesisBlocker { name: "x-one", reason: "a reason of one line that says what is missing" },'
        head = "pub const OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker] = &["
        cases = {
            "the list is gone": good.replace("OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker]", "OTHER: &[GenesisBlocker]"),
            "the list is there twice": good + "\n" + head + "\n];\n",
            "an entry in another form": good.replace(head, head + '\n    blocker("x-one", "why"),', 1),
            "an entry listed twice": good.replace(head, head + "\n    " + entry + "\n    " + entry, 1),
        }
        for name, text in cases.items():
            self.assertNotEqual(text, good, name)
            wr(self.rs(), text)
            with self.assertRaises(genesis_blockers.Refused, msg=name):
                genesis_blockers.status(self.src)
        os.remove(self.rs())
        with self.assertRaises(genesis_blockers.Refused):
            genesis_blockers.status(self.src)
        # One entry in the tree's own form is read.
        wr(self.rs(), good.replace(head, head + "\n    " + entry, 1))
        self.assertEqual(genesis_blockers.status(self.src), "open 1: x-one")
        tool = os.path.join(KIT, "lib/genesis_blockers.py")
        run = lambda *a: subprocess.run([sys.executable, "-I", tool, *a], capture_output=True, text=True)  # noqa: E731
        self.assertEqual(run("status", self.src).stdout.strip(), "open 1: x-one")
        missing = run("status", os.path.join(self.tmp, "nowhere"))
        self.assertEqual((missing.returncode, missing.stdout), (2, ""))
        self.assertIn("refused", missing.stderr)
        self.assertEqual(run().returncode, 64)

    def test_the_genesis_step_stops_while_a_blocker_is_open(self):
        # The key is set and the genesis is the placeholder: before the
        # successor latch this went on to the "Type MINE" prompt. The list
        # of the tree is empty since 2026-12-23, so the stop is shown on the
        # scratch tree with two entries written in the tree's own form.
        good = rd(self.rs())
        self.assertEqual(genesis_blockers.status(self.src), "none")
        head = "pub const OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker] = &["
        names = ["x-one", "x-two"]
        listed = good.replace(head, head + "".join(
            f'\n    GenesisBlocker {{\n        name: "{n}",\n        reason: "a reason of one line that says what is missing",\n    }},'
            for n in names), 1)
        self.assertNotEqual(listed, good)
        wr(self.rs(), listed)
        for args in ((), ("--yes",)):
            out = self.genesis_step(*args)
            self.assertEqual(out.returncode, 2, out.stderr)
            self.assertIn("the mainnet genesis has open blockers in SRC_DIR (open 2: x-one, x-two)", out.stderr)
            self.assertIn("'genesis --rehearsal' runs", out.stderr)
            self.assertNotIn("Type MINE", out.stdout)
            self.assertNotIn("MAINNET genesis at", out.stderr)
            self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")
        # A list the kit cannot read stops the step as well.
        wr(self.rs(), good.replace("OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker]", "OTHER: &[GenesisBlocker]"))
        out = self.genesis_step("--yes")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn("the open blockers of the mainnet genesis cannot be read from SRC_DIR", out.stderr)
        self.assertFalse(os.path.exists(self.remote_log))
        # With the list empty in the source, as the tree has it, the step is
        # where it was before: at the owner's confirmation, which is not
        # given here.
        wr(self.rs(), good)
        self.assertEqual(genesis_blockers.status(self.src), "none")
        out = self.genesis_step(answer="no\n")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertNotIn("open blockers", out.stderr)
        self.assertIn("MAINNET genesis at 1792281600", out.stderr)
        self.assertIn("Type MINE to mine the real mainnet genesis", out.stdout)
        self.assertIn("not confirmed", out.stderr)
        self.assertFalse(os.path.exists(self.remote_log))

    def test_the_host_script_stops_before_the_search(self):
        genesis = rd(os.path.join(KIT, "host/genesis-build.sh"))
        check = genesis.index('blockers=$(python3 -I "$KIT/lib/genesis_blockers.py" status "$SRC")')
        self.assertLess(genesis.index('founder=$(python3 -I "$KIT/lib/apply_founder_key.py" status "$SRC")'), check)
        self.assertLess(check, genesis.index("cargo build -q --release -p gnb --bin gnb-mine-genesis"))
        self.assertRegex(genesis, r'open\\ \*\)\n    \[ -n "\$REHEARSAL" \] \|\| die "the mainnet genesis has open blockers')
        self.assertIn('*) die "unexpected blocker state: $blockers" ;;', genesis)
        # The reader is shipped with the kit (push_kit copies lib/) and
        # reads only: no network, no write.
        tool = rd(os.path.join(KIT, "lib/genesis_blockers.py"))
        for word in ("open(", "write", "socket", "urllib", "subprocess"):
            self.assertNotIn(word, tool)
        launch = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertEqual(launch.count('genesis_blockers.py" status'), 1)
        self.assertLess(launch.index('genesis_blockers.py" status'), launch.index("Type MINE to mine the real mainnet genesis"))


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
        env = {"OBB_PAYOUT_ADDRESS": OWNER, "OBB_PEERS": "/ip4/192.0.2.3/tcp/18110 /ip4/192.0.2.2/tcp/18110",
               "OBB_RPC_KEY_FILE": "/etc/obenblock/rpc.key", "OBB_STRATUM": "on", "OBB_STRATUM_V1_PORT": "3333",
               "OBB_STRATUM_V2": "on", "OBB_STRATUM_V2_PORT": "3334",
               "OBB_STRATUM_V2_KEY": "/var/lib/obenblock/stratum-v2-authority.json", "OBB_NODE_MINE": "off",
               "OBB_WITNESS": "on", "OBB_WITNESS_KEY": __file__, "OBB_WITNESS_PASSWORD_FILE": "/etc/obenblock/witness.pw",
               "OBB_WITNESS_PAYOUT": OWNER, "OBB_SHARE_THREADS": "1", "OBB_METRICS": "on"}
        env.update(over)
        return env

    def test_testnet_arguments(self):
        # The public test network: its own flag and ports; everything else
        # as mainnet. A closed Stratum binds the loopback.
        peers = "/ip4/45.77.67.52/tcp/18112 /ip4/80.240.16.185/tcp/18112"
        p = self.launch(**self.mainnet_env(OBB_NETWORK="testnet", OBB_PAYOUT_ADDRESS=REG_OWNER, OBB_WITNESS_PAYOUT=REG_OWNER,
                                           OBB_PEERS=peers, OBB_STRATUM_IP="127.0.0.1"))
        self.assertEqual(p.returncode, 0, p.stderr)
        args = p.stdout.split()
        self.assertEqual(args[1:4], ["--chain", "obenblock", "--testnet"])
        self.assertNotIn("--regtest", args)
        opt = {a: args[i + 1] for i, a in enumerate(args[:-1]) if a.startswith("--")}
        self.assertEqual(opt["--listen"], "/ip4/0.0.0.0/tcp/18112")
        self.assertEqual(opt["--rpc-port"], "18212")
        self.assertEqual(opt["--stratum-addr"], "127.0.0.1:3333")
        self.assertEqual(opt["--stratum-v2-addr"], "127.0.0.1:3334")
        self.assertIn("18312", " ".join(args), "the metrics port of the test network")
        for peer in peers.split():
            self.assertIn(peer, args)
        m = self.launch(**self.mainnet_env()).stdout.split()
        self.assertNotIn("--testnet", m)
        self.assertNotIn("18112", " ".join(m))
        bad = self.launch(**self.mainnet_env(OBB_NETWORK="signet"))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("mainnet, regtest or testnet", bad.stderr)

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
        self.assertIn("--stratum --stratum-addr 0.0.0.0:3333 --stratum-max-sessions 1024 --stratum-max-sessions-per-ip 256", joined)
        self.assertIn("--stratum-v2 --stratum-v2-addr 0.0.0.0:3334 --stratum-v2-key /var/lib/obenblock/stratum-v2-authority.json "
                      "--stratum-v2-max-sessions 1024 --stratum-v2-max-sessions-per-ip 64", joined)
        self.assertIn(f"--stratum-payout {OWNER} --miner-address {OWNER}", joined)
        self.assertIn(f"--witness-key {__file__} --witness-password-file /etc/obenblock/witness.pw --witness-payout {OWNER} --share-threads 1", joined)
        self.assertIn("--metrics --metrics-addr 127.0.0.1 --metrics-port 18310", joined)
        self.assertNotIn("--mine", args, "the CPU miner unit mines, not the node")
        self.assertIn("--peer /ip4/192.0.2.3/tcp/18110 --peer /ip4/192.0.2.2/tcp/18110", joined)
        self.assertIn("--no-default-dns-seed", args)
        self.assertNotIn("--rpc-public", args)

    def test_node_mine_when_asked(self):
        p = self.launch(**self.mainnet_env(OBB_NODE_MINE="on", OBB_MINE_THREADS="auto"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"--mine --mine-threads {max(1, os.cpu_count() - 1)}", p.stdout)

    def test_regtest_and_overrides(self):
        p = self.launch(OBB_NETWORK="regtest", OBB_PAYOUT_ADDRESS=REG_OWNER, OBB_STRATUM="on", OBB_STRATUM_V1_PORT="28331",
                        OBB_STRATUM_IP="127.0.0.1", OBB_P2P_PORT="28111", OBB_RPC_PORT="28211",
                        OBB_LISTEN_IP="127.0.0.1", OBB_DNS_SEED="default")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("--chain obenblock --regtest", p.stdout)
        self.assertIn("--listen /ip4/127.0.0.1/tcp/28111 --rpc-port 28211", p.stdout)
        self.assertIn("--stratum --stratum-addr 127.0.0.1:28331", p.stdout)
        self.assertNotIn("--stratum-v2", p.stdout)
        self.assertNotIn("--no-default-dns-seed", p.stdout)

    def test_injection_is_refused(self):
        for env in ({"OBB_PEERS": "/ip4/1.2.3.4/tcp/1;rm"}, {"OBB_PEERS": "--rpc-public"},
                    {"OBB_PAYOUT_ADDRESS": "obb1q --rpc-public"}, {"OBB_NODE_MINE": "on", "OBB_MINE_THREADS": "4 --rpc-public"},
                    {"OBB_NODE_MINE": "maybe"}, {"OBB_STRATUM": "on", "OBB_STRATUM_V1_PORT": "3333 --rpc-public"},
                    {"OBB_STRATUM_V2": "on", "OBB_STRATUM_V2_KEY": "relative.json"},
                    {"OBB_STRATUM_V2": "on", "OBB_STRATUM_V2_KEY": "/x/$(id).json"},
                    {"OBB_STRATUM": "on", "OBB_PAYOUT_ADDRESS": ""}, {"OBB_STRATUM_IP": "0.0.0.0 --rpc-public"}, {"OBB_STRATUM": "on", "OBB_STRATUM_MAX_PER_IP": "9 --rpc-public"},
                    {"OBB_WITNESS": "on"}, {"OBB_WITNESS": "on", "OBB_WITNESS_KEY": "/nonexistent/k.json",
                                            "OBB_WITNESS_PASSWORD_FILE": "/etc/pw"},
                    {"OBB_NETWORK": "signet"}, {"OBB_DNS_SEED": "evil.example"}):
            with self.subTest(env=env):
                base = {"OBB_PAYOUT_ADDRESS": OWNER}
                base.update(env)
                p = self.launch(**base)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertNotIn("/opt/obenblock/current/obenblock ", p.stdout)

    def miner(self, **env):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        exe = os.path.join(tmp, "obenblock-cpu-miner")
        wr(exe, "#!/bin/sh\n")
        os.chmod(exe, 0o755)
        return self.launch("host/obenblock-miner-launch", OBB_RELEASE_DIR=tmp, **env)

    def test_miner_launcher(self):
        p = self.miner(OBB_MINER_URL="stratum+tcp://127.0.0.1:3333", OBB_MINER_USER=f"{OWNER}.cpu-192-0-2-1",
                       OBB_MINER_THREADS="auto")
        self.assertEqual(p.returncode, 0, p.stderr)
        t = max(1, os.cpu_count() - 2)
        self.assertTrue(p.stdout.endswith(f"-o stratum+tcp://127.0.0.1:3333 -u {OWNER}.cpu-192-0-2-1 -p d={t * 0.03:.4f} "
                                          f"-t {t}\n"), p.stdout)
        p = self.miner(OBB_MINER_USER=f"{OWNER}.x", OBB_MINER_THREADS="3", OBB_MINER_KERNEL="avx512", OBB_MINER_START_DIFF="2.5")
        self.assertIn("-p d=2.5 -t 3 --kernel avx512", p.stdout)
        for env in ({"OBB_MINER_USER": ""}, {"OBB_MINER_USER": "rig1"}, {"OBB_MINER_USER": f"{OWNER} -t 99"},
                    {"OBB_MINER_USER": OWNER, "OBB_MINER_URL": "stratum+tcp://203.0.113.9:3333"},
                    {"OBB_MINER_USER": OWNER, "OBB_MINER_THREADS": "0"}, {"OBB_MINER_USER": OWNER, "OBB_MINER_THREADS": "2;id"},
                    {"OBB_MINER_USER": OWNER, "OBB_MINER_KERNEL": "fast"}, {"OBB_MINER_USER": OWNER, "OBB_MINER_START_DIFF": "1 -t 9"}):
            with self.subTest(env=env):
                self.assertEqual(self.miner(**env).returncode, 64)
        self.assertEqual(self.launch("host/obenblock-miner-launch", OBB_RELEASE_DIR="/nonexistent",
                                     OBB_MINER_USER=OWNER).returncode, 64)

    def test_stratum_launcher_refuses_until_configured(self):
        tmp = tempfile.mkdtemp()
        try:
            exe = os.path.join(tmp, "obenblock-stratum")
            with open(exe, "w") as fh:
                fh.write("#!/bin/sh\necho stratum \"$@\" \"$OBB_STRATUM_LISTEN\"\n")
            os.chmod(exe, 0o755)
            run = lambda **e: subprocess.run(["sh", os.path.join(KIT, "host/obenblock-stratum-launch")],
                                             env={"PATH": os.environ["PATH"], "OBB_RELEASE_DIR": tmp, **e},
                                             capture_output=True, text=True)
            p = run(OBB_STRATUM_EXEC="obenblock-stratum", OBB_STRATUM_ARGS="LAUNCH-PLACEHOLDER fill")
            self.assertEqual(p.returncode, 64)
            self.assertEqual(run(OBB_STRATUM_EXEC="../bin/sh", OBB_STRATUM_ARGS="").returncode, 64)
            self.assertEqual(run(OBB_STRATUM_EXEC="missing", OBB_STRATUM_ARGS="").returncode, 64)
            self.assertEqual(run(OBB_STRATUM_EXEC="obenblock-stratum", OBB_STRATUM_ARGS="--x $(id)").returncode, 64)
            p = run(OBB_STRATUM_EXEC="obenblock-stratum", OBB_STRATUM_ARGS="--listen 0.0.0.0:3335",
                    OBB_STRATUM_LISTEN="0.0.0.0:3335")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout.strip(), "stratum --listen 0.0.0.0:3335 0.0.0.0:3335")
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
        for name in ("obenblock", "obenblock-launch", "obenblock-cpu-miner", "obenblock-stratum", "obenblock-miner-launch"):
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
                               "--peers", "/ip4/192.0.2.3/tcp/18110 /ip4/192.0.2.2/tcp/18110",
                               "--miner-label", "cpu-192-0-2-1", "--root", stage, *extra],
                              capture_output=True, text=True)

    def test_testnet_needs_its_own_genesis_and_a_test_address(self):
        # The public test network has the refusals mainnet has: a release
        # without that network's mined genesis is not installed.
        tmp = tempfile.mkdtemp()
        try:
            stage = os.path.join(tmp, "stage")
            rel = self.make_release(tmp, "aaa-g1-c1")           # a mainnet genesis only
            p = self.install(rel, stage, "--network", "testnet", owner=REG_OWNER)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("has no testnet genesis (built from the test network launch placeholder)", p.stderr)
            self.assertFalse(os.path.exists(os.path.join(stage, "etc/obenblock/obenblock.env")))
            # A mainnet address is refused on the test network, and the reverse.
            p = self.install(rel, stage, "--network", "testnet")
            self.assertEqual(p.returncode, 2)
            self.assertIn("--owner must be a test network address", p.stderr)
            p = self.install(rel, stage, owner=REG_OWNER)
            self.assertEqual(p.returncode, 2)
            self.assertIn("not a mainnet address", p.stderr)
            p = self.install(rel, stage, "--network", "signet")
            self.assertIn("--network must be mainnet, regtest or testnet", p.stderr)
            # With that network's genesis in RELEASE it is staged as testnet.
            with open(os.path.join(rel, "RELEASE"), "a") as fh:
                fh.write("genesis_testnet=" + "cd" * 32 + "\n")
            subprocess.run("find . -type f ! -name SHA256SUMS | sed 's|^./||' | sort | xargs sha256sum > SHA256SUMS",
                           shell=True, cwd=rel, check=True)
            p = self.install(rel, stage, "--network", "testnet", owner=REG_OWNER)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = rd(os.path.join(stage, "etc/obenblock/obenblock.env"))
            self.assertIn("OBB_NETWORK=testnet\n", env)
            self.assertIn(f"OBB_PAYOUT_ADDRESS={REG_OWNER}\n", env)
            self.assertIn("network=testnet\n", rd(os.path.join(stage, "etc/obenblock/roles")))
            with open(os.path.join(rel, "RELEASE"), "a") as fh:
                fh.write("")
        finally:
            shutil.rmtree(tmp)

    def test_stratum_closed_and_miner_off_on_a_host(self):
        tmp = tempfile.mkdtemp()
        try:
            rel = self.make_release(tmp, "aaa-g1-c1")
            # Default: as before, Stratum on every interface, miner on.
            open_stage = os.path.join(tmp, "open")
            p = self.install(rel, open_stage)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = rd(os.path.join(open_stage, "etc/obenblock/obenblock.env"))
            self.assertNotIn("OBB_STRATUM_IP", env)
            self.assertEqual(rd(os.path.join(open_stage, "etc/obenblock/roles")),
                             "network=mainnet\nstratum_public=on\nminer=on\n")
            # A witness host: Stratum on the loopback only; the miner still
            # reaches it there.
            closed = os.path.join(tmp, "closed")
            p = self.install(rel, closed, "--stratum-public", "off")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = rd(os.path.join(closed, "etc/obenblock/obenblock.env"))
            self.assertIn("OBB_STRATUM_IP=127.0.0.1\n", env)
            self.assertIn("OBB_STRATUM=on\n", env)
            self.assertIn("OBB_MINER_URL=stratum+tcp://127.0.0.1:3333\n", rd(os.path.join(closed, "etc/obenblock/miner.env")))
            self.assertIn("stratum_public=off\n", rd(os.path.join(closed, "etc/obenblock/roles")))
            # The launcher turns that environment into loopback binds.
            lenv = {"PATH": os.environ["PATH"], "OBB_LAUNCH_PRINT": "1", "OBB_CARRYOVER": __file__}
            for line in env.splitlines():
                k, _, v = line.partition("=")
                if k in ("OBB_STRATUM_IP", "OBB_STRATUM", "OBB_STRATUM_V2", "OBB_STRATUM_V1_PORT", "OBB_STRATUM_V2_PORT",
                         "OBB_PAYOUT_ADDRESS", "OBB_NETWORK"):
                    lenv[k] = v.strip('"')
            args = subprocess.run(["sh", os.path.join(KIT, "host/obenblock-launch")], env=lenv, capture_output=True,
                                  text=True).stdout.split()
            self.assertIn("127.0.0.1:3333", args)
            self.assertIn("127.0.0.1:3334", args)
            self.assertNotIn("0.0.0.0:3333", args)
            # The proxy for outside miners makes no sense on a closed host.
            p = self.install(rel, os.path.join(tmp, "x"), "--stratum-public", "off", "--stratum-proxy", "on")
            self.assertEqual(p.returncode, 2)
            self.assertIn("--stratum-proxy on needs --stratum-public on", p.stderr)
            # The front host: miner unit installed, switched off.
            front = os.path.join(tmp, "front")
            p = self.install(rel, front, "--miner", "off")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("miner=off\n", rd(os.path.join(front, "etc/obenblock/roles")))
            self.assertTrue(os.path.exists(os.path.join(front, "etc/systemd/system/obenblock-cpu-miner.service")))
            for bad in (("--miner", "maybe"), ("--stratum-public", "yes")):
                p = self.install(rel, os.path.join(tmp, "y"), *bad)
                self.assertEqual(p.returncode, 2, bad)
            # What the live install does with the two switches (ufw and
            # systemctl do not run in a staged install): read from the script.
            sh = rd(os.path.join(KIT, "host/install.sh"))
            self.assertRegex(sh, r'if \[ "\$STRATUM_PUBLIC" = on \]; then\n    ufw allow "\$V1_PORT/tcp"[^\n]*\n    ufw allow "\$V2_PORT/tcp"')
            self.assertIn('ufw delete allow "$V1_PORT/tcp"', sh)
            self.assertIn('ufw delete allow "$V2_PORT/tcp"', sh)
            self.assertEqual(sh.count('ufw allow "$V1_PORT/tcp"'), 1)
            self.assertIn("systemctl disable --now obenblock-cpu-miner.service", sh)
            self.assertRegex(sh, r'if \[ "\$MINER" = on \]; then\n  systemctl enable obenblock-cpu-miner.service')
            self.assertEqual(sh.count("systemctl enable obenblock-node.service obenblock-cpu-miner.service"), 0)
        finally:
            shutil.rmtree(tmp)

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
            for line in (f"OBB_PAYOUT_ADDRESS={OWNER}", 'OBB_PEERS="/ip4/192.0.2.3/tcp/18110 /ip4/192.0.2.2/tcp/18110"',
                         "OBB_NETWORK=mainnet", "OBB_STRATUM=on", "OBB_STRATUM_V1_PORT=3333", "OBB_STRATUM_V2=on",
                         "OBB_STRATUM_V2_PORT=3334", "OBB_NODE_MINE=off", "OBB_WITNESS=on",
                         "OBB_WITNESS_KEY=/var/lib/obenblock/witness/witness-key.json",
                         "OBB_WITNESS_PASSWORD_FILE=credential:witness.pw", f"OBB_WITNESS_PAYOUT={OWNER}", "OBB_METRICS=on"):
                self.assertIn(line + "\n", env)
            self.assertEqual(os.stat(os.path.join(etc, "obenblock.env")).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(os.path.join(etc, "witness.pw")).st_mode & 0o777, 0o600)
            self.assertEqual(rd(os.path.join(stage, "var/lib/obenblock/witness/witness-key.json")), "kes\n")
            self.assertIn("LoadCredential=witness.pw:/etc/obenblock/witness.pw",
                          rd(os.path.join(stage, "etc/systemd/system/obenblock-node.service.d/witness.conf")))
            miner = rd(os.path.join(etc, "miner.env"))
            self.assertIn("OBB_MINER_URL=stratum+tcp://127.0.0.1:3333\n", miner)
            self.assertIn(f"OBB_MINER_USER={OWNER}.cpu-192-0-2-1\n", miner)
            self.assertIn("OBB_MINER_THREADS=auto\n", miner)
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
            self.assertFalse(os.path.exists(os.path.join(etc, "stratum.env")), "the external proxy is opt-in")
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/current")), "releases/aaa-g1-c1")
            self.assertEqual(rd(os.path.join(stage, "opt/obenblock/share/bloch-g3-carryover.tsv")), "snapshot\n")
            for u in ("obenblock-node.service", "obenblock-cpu-miner.service", "obenblock-explorer-api.service"):
                self.assertTrue(os.path.exists(os.path.join(stage, "etc/systemd/system", u)), u)
            self.assertFalse(os.path.exists(os.path.join(stage, "etc/systemd/system/obenblock-stratum.service")))
            key1 = rd(os.path.join(etc, "rpc.key"))
            pw1 = rd(os.path.join(etc, "witness.pw"))
            # Upgrade: previous recorded, keys kept, the witness key not regenerated.
            r2 = self.make_release(tmp, "bbb-g1-c2")
            p = self.install(r2, stage, "--explorer", "none", "--stratum-proxy", "on")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/current")), "releases/bbb-g1-c2")
            self.assertEqual(os.readlink(os.path.join(stage, "opt/obenblock/previous")), "releases/aaa-g1-c1")
            self.assertEqual(rd(os.path.join(etc, "rpc.key")), key1)
            self.assertEqual(rd(os.path.join(etc, "witness.pw")), pw1)
            self.assertIn("OBB_API_BIND=127.0.0.1", rd(os.path.join(etc, "explorer-api.env")))
            self.assertIn("OBB_STRATUM_LISTEN=0.0.0.0:3335\n", rd(os.path.join(etc, "stratum.env")))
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
            for bad in (("--miner-threads", "4;id"), ("--miner-label", "a b"), ("--miner-label", "x" * 25),
                        ("--stratum-v2-port", "3333"), ("--witness", "maybe"), ("--share-threads", "1x"),
                        ("--stratum-proxy", "on", "--stratum-proxy-port", "3334")):
                with self.subTest(bad=bad):
                    self.assertNotEqual(self.install(rel, stage, *bad).returncode, 0)
            nog = self.make_release(tmp, "ddd-nogenesis", genesis="none")
            p = self.install(nog, stage)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("no mainnet genesis", p.stderr)
            nominer = self.make_release(tmp, "fff-g1")
            os.remove(os.path.join(nominer, "obenblock-cpu-miner"))
            self.assertIn("no obenblock-cpu-miner", self.install(nominer, stage).stderr)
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
        for name in UNITS:
            svc = self.service(name)
            for key, want in test_deploy_files.REQUIRED.items():
                with self.subTest(unit=name, directive=key):
                    self.assertEqual(svc.get(key, [None])[-1], want)
            self.assertIn("@system-service", svc.get("SystemCallFilter", []))
            families = set(" ".join(svc.get("RestrictAddressFamilies", [])).split())
            self.assertLessEqual(families, test_deploy_files.ALLOWED_FAMILIES)

    def test_separate_unprivileged_users(self):
        users = {n: self.service(n)["User"][-1] for n in UNITS}
        self.assertEqual(users["obenblock-node.service"], "obenblock")
        self.assertEqual(users["obenblock-cpu-miner.service"], "obenblock-miner")
        self.assertEqual(len(set(users.values())), len(UNITS), users)
        for n in UNITS:
            self.assertEqual(self.service(n)["Group"][-1], users[n])
        self.assertNotIn("gnb", users.values())

    def test_miner_is_loopback_only_and_low_priority(self):
        svc = self.service("obenblock-cpu-miner.service")
        self.assertEqual(svc["IPAddressDeny"][-1], "any")
        self.assertEqual(svc["IPAddressAllow"][-1], "localhost")
        self.assertEqual(svc["Nice"][-1], "19")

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
        paths = [os.path.join(KIT, "host", u) for u in UNITS]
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
                if f.endswith((".sh", ".py", ".md", ".service", ".exp", ".example")) or f in ("obenblock-launch", "obenblock-miner-launch", "obenblock-stratum-launch"):
                    path = os.path.join(root, f)
                    for i, line in enumerate(rd(path).splitlines(), 1):
                        if "senha:" in line:
                            continue  # the field of a password file (lib/pw-ssh.exp)
                        self.assertIsNone(pt.search(line), f"{path}:{i}: {line.strip()}")


class Verify(unittest.TestCase):
    HOSTS = ["192.0.2.1", "192.0.2.3", "192.0.2.2"]

    def status(self, me="192.0.2.1", tip=4000, **over):
        others = [h for h in self.HOSTS if h != me]
        st = {"nproc": 32, "release_dir": "/opt/obenblock/releases/r1",
              "units": {u: {"active": "active", "enabled": "enabled"}
                        for u in ("obenblock-node", "obenblock-cpu-miner", "obenblock-explorer-api")},
              "gnb_node": {"active": "inactive"}, "gnb_processes": 0,
              "node_processes": [{"pid": 1, "threads": 60, "exe": "/opt/obenblock/releases/r1/obenblock", "mine": False,
                                  "stratum": "0.0.0.0:3333", "stratum_v2": "0.0.0.0:3334", "witness": True,
                                  "rpc_key": True, "rpc_public": False}],
              "miner_processes": [{"pid": 2, "threads": "30", "exe": "/opt/obenblock/releases/r1/obenblock-cpu-miner",
                                   "cpu_cores_busy": 29.5}],
              "metrics": {"stratum_sessions_active.v1": 1.0, "stratum_blocks_found_total.v1": 3.0},
              "stratum_v2_key": {"public_b58": "9bXk3pQpYc5r3JqvW1o2x8k7ZtV6sN4mH2gF1dE9cB8aA7zY6xW5"},
              "listening": ["0.0.0.0:3333", "0.0.0.0:3334", "0.0.0.0:18110"], "stratum_ports": [3333, 3334],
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
        # Keyed by the last octet of the documentation addresses.
        return [(h, self.status(h, **over_by_host.get(h.split(".")[-1], {}))) for h in self.HOSTS]

    def test_ok(self):
        p = self.run_verify(self.three(), "--genesis", "aa" * 32)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("STRATUM 192.0.2.1 v1=0.0.0.0:3333 v2=0.0.0.0:3334 key=9bXk", p.stdout)

    def assert_fails(self, statuses, text, *extra):
        p = self.run_verify(statuses, *extra)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn(text, p.stdout)

    def test_split_and_sync(self):
        forked = {str(h): f"{h + 7:064x}" for h in range(3971, 4001)}
        self.assert_fails(self.three(**{"2": {"hashes": forked}}), "CHAIN SPLIT: block ids at height 4000")
        self.assert_fails(self.three(**{"2": {"finality": {"pin_height": 3900, "pin_hash": "e" * 64}}}),
                          "different finalized checkpoints at height 3900")
        self.assert_fails(self.three(**{"2": {"tip": 3950}}),
                          "tips more than 29 blocks apart")
        self.assert_fails(self.three(**{"3": {"peer_list": ["/ip4/203.0.113.7/tcp/18110", "/ip4/198.51.100.2/tcp/18110"]}}),
                          "192.0.2.1 is not among its peers")
        self.assert_fails(self.three(**{"1": {"network": {"chain_id": "0x4f420001", "peers": 2, "syncing": True}}}),
                          "syncing=True")

    def test_process_and_release(self):
        two = self.status(node_processes=[{"pid": 1, "exe": "/opt/obenblock/releases/r1/obenblock"}] * 2)
        self.assert_fails([("192.0.2.1", two)], "2 node processes", "--no-peer-check")
        old = self.status(node_processes=[dict(json.loads(self.status().split("OBB-STATUS ")[1])["node_processes"][0],
                                               exe="/opt/obenblock/releases/r0/obenblock")])
        self.assert_fails([("192.0.2.1", old)], "not the installed release", "--no-peer-check")
        self.assert_fails([("h", self.status(miner_processes=[]))], "0 obenblock-cpu-miner processes", "--no-peer-check")
        self.assert_fails([("h", self.status(miner_processes=[{"pid": 2, "threads": "8"}]))], "threads 8, expected 30",
                          "--no-peer-check")
        self.assert_fails([("h", self.status(miner_processes=[{"pid": 2, "threads": "30", "cpu_cores_busy": 0.1}]))],
                          "not hashing", "--no-peer-check")
        self.assert_fails([("h", self.status(metrics={"stratum_sessions_active.v1": 0.0}))], "no Stratum V1 session",
                          "--no-peer-check")
        self.assert_fails([("h", self.status(listening=["0.0.0.0:3333"]))], "nothing listens on :3334", "--no-peer-check")
        st = json.loads(self.status().split("OBB-STATUS ")[1])
        st["node_processes"][0]["mine"] = True
        self.assert_fails([("h", "OBB-STATUS " + json.dumps(st))], "runs --mine as well", "--no-peer-check")

    def test_rehearsal_options(self):
        # --paced-miner: a miner that pauses after each block is not "not hashing".
        idle = [("h", self.status(miner_processes=[{"pid": 2, "threads": "30", "cpu_cores_busy": 0.1}]))]
        p = self.run_verify(idle, "--no-peer-check", "--paced-miner")
        self.assertEqual(p.returncode, 0, p.stdout)
        # A host whose CPU miner is off by the layout (MINER_OFF_HOSTS): its
        # unit is installed, disabled and stopped, and that is not a failure;
        # a unit that runs there, or would start at the next boot, is.
        off = {u: {"active": "active", "enabled": "enabled"} for u in ("obenblock-node", "obenblock-explorer-api")}
        off["obenblock-cpu-miner"] = {"active": "inactive", "enabled": "disabled"}
        front = self.status(miner_processes=[], units=off)
        p = self.run_verify([("n2", front)], "--no-peer-check", "--miner-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assert_fails([("n2", front)], "obenblock-cpu-miner is inactive", "--no-peer-check")
        boots = dict(off, **{"obenblock-cpu-miner": {"active": "inactive", "enabled": "enabled"}})
        self.assert_fails([("n2", self.status(miner_processes=[], units=boots))],
                          "obenblock-cpu-miner is enabled at boot, expected off on this host", "--no-peer-check", "--miner-hosts", "n1,")
        # A host that holds no witness key by the layout (WITNESS_OFF_HOSTS):
        # a node without the duty there is right, a node with it is a failure,
        # and its witness state is not asked for.
        no_duty = json.loads(self.status().split("OBB-STATUS ", 1)[1])["node_processes"]
        no_duty[0]["witness"] = False
        no_key = self.status(witness=[], node_processes=no_duty)
        p = self.run_verify([("n2", no_key)], "--no-peer-check", "--witness-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assert_fails([("n2", no_key)], "the node runs without the PoWit witness duty", "--no-peer-check")
        self.assert_fails([("n2", self.status())], "the layout says this host holds no witness key",
                          "--no-peer-check", "--witness-hosts", "n1,")
        p = self.run_verify([("n1", self.status())], "--no-peer-check", "--witness-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        runs = dict(off, **{"obenblock-cpu-miner": {"active": "active", "enabled": "disabled"}})
        self.assert_fails([("n2", self.status(miner_processes=[], units=runs))],
                          "obenblock-cpu-miner is active, expected off on this host", "--no-peer-check", "--miner-hosts", "n1,")
        # A host whose Stratum is closed by the layout (not in
        # --stratum-public-hosts): the servers listen on the loopback only.
        closed = self.status(listening=["127.0.0.1:3333", "127.0.0.1:3334", "0.0.0.0:18110"])
        p = self.run_verify([("n2", closed)], "--no-peer-check", "--stratum-public-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assert_fails([("n2", self.status())], "stratum V1 listens on 0.0.0.0:3333, expected 127.0.0.1 only",
                          "--no-peer-check", "--stratum-public-hosts", "n1,")
        self.assert_fails([("n2", self.status(listening=["127.0.0.1:3333", "[::]:3334", "0.0.0.0:18110"]))],
                          "stratum V2 listens on [::]:3334, expected 127.0.0.1 only",
                          "--no-peer-check", "--stratum-public-hosts", "n1,")
        # An open host that listens on the loopback only serves no outside miner.
        self.assert_fails([("n1", closed)], "stratum V1 listens on 127.0.0.1 only, expected an outside address",
                          "--no-peer-check", "--stratum-public-hosts", "n1,")
        # --miner-hosts: the other hosts must run no miner, the named ones one.
        # (Since the unit check follows the layout, the status of a host
        # without a miner says so for its unit too: `front` above. With the
        # units not read, as in the regtest rehearsal, the default status.)
        p = self.run_verify([("n2", self.status(miner_processes=[]))], "--no-peer-check", "--no-units", "--miner-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        p = self.run_verify([("n2", front)], "--no-peer-check", "--miner-hosts", "n1,")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assert_fails([("n2", self.status())], "expected none on this host", "--no-peer-check", "--miner-hosts", "n1,")
        self.assert_fails([("n1", self.status(miner_processes=[]))], "0 obenblock-cpu-miner processes",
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
        p = self.run_verify([(h, s) for h, s in self.three(**{"1": {"gnb_node": {"active": "active"}, "tip_later": 4000}})])
        self.assertEqual(p.returncode, 0, "a running GnB node and a still tip are warnings: " + p.stdout)
        self.assertIn("GnB gnb-node is active", p.stdout)
        self.assertIn("the tip did not move", p.stdout)
        p = self.run_verify([("h", "nothing\n")])
        self.assertIn("no status", p.stdout)


class SiteLaunch(unittest.TestCase):
    def test_launch_json_fills_every_page_key(self):
        import site_launch
        keys = site_launch.page_keys(os.path.join(REPO, "site"))
        self.assertTrue({"GENESIS_HASH", "STRATUM_ENDPOINT", "SEED_NODES", "LAUNCH_TIME", "RELEASE"} <= keys, keys)
        out = os.path.join(tempfile.mkdtemp(), "launch.json")
        self.addCleanup(shutil.rmtree, os.path.dirname(out))
        key = "9bXk3pQpYc5r3JqvW1o2x8k7ZtV6sN4mH2gF1dE9cB8aA7zY6xW5"
        p = subprocess.run([sys.executable, os.path.join(KIT, "lib/site_launch.py"), "--site", os.path.join(REPO, "site"),
                            "--genesis-hash", REHEARSAL["display"], "--launch-ts", "1792281600",
                            "--seeds", " ".join(Verify.HOSTS), "--stratum", " ".join(f"{h}={key}" for h in Verify.HOSTS),
                            "--release", "abc-gbc-c1", "--release-sha256", "cd" * 32, "--out", out],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        values = json.loads(rd(out))
        self.assertEqual(set(values), keys)
        self.assertEqual(values["GENESIS_HASH"], REHEARSAL["display"])
        self.assertIn("stratum+tcp://192.0.2.1:3333", values["STRATUM_ENDPOINT"])
        self.assertIn(f"stratum2+tcp://192.0.2.2:3334/{key}", values["STRATUM_ENDPOINT"])
        self.assertIn("192.0.2.3:18110", values["SEED_NODES"])
        self.assertIn("2026-10-18 00:00:00 UTC", values["LAUNCH_TIME"])
        bad = subprocess.run([sys.executable, os.path.join(KIT, "lib/site_launch.py"), "--site", os.path.join(REPO, "site"),
                              "--genesis-hash", REHEARSAL["display"], "--launch-ts", "1", "--seeds", "192.0.2.1",
                              "--stratum", "", "--release", "x", "--release-sha256", "cd" * 32], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0, "a missing V2 key is refused")


FAKE_REMOTE = r"""#!/usr/bin/env python3
# Stands in for ssh and scp in the kit tests: records its arguments.
import json, os, sys
with open(os.environ["KIT_TEST_REMOTE_LOG"], "a") as fh:
    fh.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + "\n")
print("fake remote: ok")
"""

STUB_RELSIG = r"""#!/usr/bin/env python3
# Stands in for the relsig binary in the kit tests: records its arguments and
# what the release directory held, then accepts or refuses as told. The real
# binary is driven through the kit by tools/relsig/tests/launch_kit.rs.
import json, os, sys
args = sys.argv[1:]
opt = {args[i]: args[i + 1] for i in range(1, len(args) - 1) if args[i].startswith("--")}
rec = {"args": args, "dir": sorted(os.listdir(opt["--dir"])) if "--dir" in opt else None,
       "sigs": [args[i + 1] for i in range(1, len(args) - 1) if args[i] == "--sig"]}
for key in ("--keyset", "--manifest", "--minisig"):
    if key in opt:
        with open(opt[key], "rb") as fh:
            rec[key] = fh.read().decode()
with open(os.environ["KIT_TEST_RELSIG_LOG"], "a") as fh:
    fh.write(json.dumps(rec) + "\n")
mode = os.environ.get("KIT_TEST_RELSIG_MODE", "accept")
if args[0] == "manifest":
    if mode != "accept":
        sys.exit("relsig: refused [io]: stub refusal")
    with open(opt["--out"], "x") as fh:
        fh.write("stub manifest of %s\n" % opt["--release"])
    sys.exit(0)
if mode != "accept":
    print("relsig: refused [slh-dsa]: 0 valid SLH-DSA signature(s) from pinned keys, 1 of 1 are required", file=sys.stderr)
    sys.exit(16)
print("relsig: OK project=obenblock release=%s stub" % opt["--release"])
"""


class ReleaseSignatures(unittest.TestCase):
    """The release signature gate of the deploy step (docs/RELEASE-SIGNING.md).

    ssh and scp are fakes that record their arguments; nothing leaves this
    machine. These tests use a stub in place of relsig (they prove what the
    kit does with its answer); tools/relsig/tests/launch_kit.rs runs the same
    step with the real binary and real signatures.
    """
    COMMIT = "0123456789ab" + "cdef" * 7
    ID = "0123456789ab-g065ff1bb-c1a2b3c4d"
    NAME = "obenblock-release-" + ID
    HOSTS = ["10.0.0.1", "10.0.0.2"]

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for tool in ("ssh", "scp"):
            wr(os.path.join(self.bin, tool), FAKE_REMOTE)
            os.chmod(os.path.join(self.bin, tool), 0o755)
        self.stub = os.path.join(self.tmp, "relsig-stub")
        wr(self.stub, STUB_RELSIG)
        os.chmod(self.stub, 0o755)
        self.state = os.path.join(self.tmp, "state")
        self.dist = os.path.join(self.state, "dist")
        os.makedirs(self.dist)
        self.tarball = os.path.join(self.dist, self.NAME + ".tar.gz")
        with open(self.tarball, "wb") as fh:
            fh.write(gzip.compress(b"kit test release " + self.ID.encode(), mtime=0))
        self.bundle = os.path.join(self.dist, self.NAME + ".relsig")
        self.keyset = os.path.join(self.tmp, "pinned.keyset")
        self.remote_log = os.path.join(self.tmp, "remote.log")
        self.relsig_log = os.path.join(self.tmp, "relsig.log")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def conf(self, keyset="", relsig_bin=""):
        path = os.path.join(self.tmp, "kit.conf")
        wr(path, "\n".join([
            f'OWNER_ADDRESS="{OWNER}"', f'HOSTS="{" ".join(self.HOSTS)}"', f'KEY_HOSTS="{" ".join(self.HOSTS)}"',
            'PW_HOSTS=""', 'SSH_USER="ubuntu"', f'SSH_KEY="{self.tmp}/id_test"', f'SRC_DIR="{REPO}"',
            f'STATE_DIR="{self.state}"', f'RELSIG_KEYSET="{keyset}"', f'RELSIG_BIN="{relsig_bin}"', ""]))
        return path

    def kit(self, conf, *args, mode="accept"):
        env = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "HOME": self.tmp, "KIT_CONF": conf,
               "KIT_TEST_REMOTE_LOG": self.remote_log, "KIT_TEST_RELSIG_LOG": self.relsig_log,
               "KIT_TEST_RELSIG_MODE": mode}
        return subprocess.run(["bash", os.path.join(KIT, "obb-launch.sh"), *args], env=env, capture_output=True,
                              text=True, timeout=120)

    def log(self, path):
        if not os.path.exists(path):
            return []
        return [json.loads(line) for line in rd(path).splitlines()]

    def manifest_text(self, name=None, data=None):
        """A manifest in the canonical form of tools/relsig for the tarball."""
        if data is None:
            with open(self.tarball, "rb") as fh:
                data = fh.read()
        line = " ".join([hashlib.sha256(data).hexdigest(), hashlib.sha3_256(data).hexdigest(),
                         hashlib.sha512(data).hexdigest(), str(len(data)), name or self.NAME + ".tar.gz"])
        return (f"relsig manifest v1\nproject: obenblock\nrelease: {self.ID}\ncommit: {self.COMMIT}\n"
                f"created: 2026-12-10T00:00:00Z\nartifacts: 1\n{line}\nend\n")

    def write_bundle(self, signers=("owner",), minisig=True):
        os.makedirs(self.bundle)
        wr(os.path.join(self.bundle, "manifest"), self.manifest_text())
        if minisig:
            wr(os.path.join(self.bundle, "manifest.minisig"), "stub minisig\n")
        for label in signers:
            wr(os.path.join(self.bundle, label + ".slhsig"), "stub signature of " + label)
        wr(self.keyset, "stub key set\n")

    def install_command(self, host, precheck=""):
        """The remote install command of the deploy step, written out here so
        that a change to it must be made twice."""
        peers = " ".join(f"/ip4/{h}/tcp/18110" for h in self.HOSTS if h != host)
        n = self.NAME
        # Before anything else on the host: a listener on a port of another
        # system stops the install (exit 43), and nothing is unpacked.
        guard = "".join(f"if sudo ss -ltnH 'sport = :{p}' 2>/dev/null | grep -q .; then "
                        f"echo 'OTHER-SYSTEM port {p} has a listener on this host' >&2; exit 43; fi; " for p in (19100, 19200))
        return (f"{guard}cd /tmp/obenblock-kit && {precheck}tar -xzf {n}.tar.gz && sudo bash {n}/host/install.sh "
                f"--release /tmp/obenblock-kit/{n} --owner {OWNER} --peers '{peers}' "
                f"--miner-label cpu-{host.replace('.', '-')} --miner-threads auto --stratum-v1-port 3333 "
                "--stratum-v2-port 3334 --witness on --share-threads 1 --node-mine off --stratum-proxy off "
                # Since the network value and the roles per host: three
                # arguments more, at their defaults (mainnet, every host
                # does everything), which change nothing on the host.
                "--stratum-proxy-port 3335 --network mainnet --stratum-public on --miner on "
                "--explorer letsencrypt --explorer-port 2087 "
                "--explorer-key /tmp/obenblock-kit/explorer-api.key --explorer-auth hmac+static --dns-seed none; "
                "rc=$?; rm -f /tmp/obenblock-kit/explorer-api.key; exit $rc")

    def assert_deployed(self, precheck=""):
        """Every host got the five calls of a deploy, with this install command."""
        calls = self.log(self.remote_log)
        self.assertEqual(len(calls), 5 * len(self.HOSTS), calls)
        ssh_head = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-i",
                    self.tmp + "/id_test"]
        scp_head = ["scp", "-q"] + ssh_head[1:]
        for i, host in enumerate(self.HOSTS):
            c = calls[5 * i:5 * i + 5]
            to = "ubuntu@" + host
            self.assertEqual(c[0], ssh_head + [to, "rm -rf /tmp/obenblock-kit && mkdir -m 700 /tmp/obenblock-kit"])
            self.assertEqual(c[1], scp_head + [self.tarball, to + ":/tmp/obenblock-kit/"])
            self.assertEqual(c[2], scp_head + [os.path.join(self.state, "secrets/explorer-api.key"),
                                               to + ":/tmp/obenblock-kit/explorer-api.key"])
            self.assertEqual(c[3], ssh_head + [to, self.install_command(host, precheck)])
            self.assertEqual(c[4][:-1], ssh_head + [to])
            self.assertIn("systemctl is-active --quiet obenblock-node", c[4][-1])

    def assert_nothing_left(self):
        self.assertEqual([f for f in os.listdir(self.dist) if f.startswith(".relsig-check")], [],
                         "the scratch copy is removed")

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_no_key_pinned_behaves_as_before_and_says_so_in_one_line(self):
        self.write_bundle()  # a bundle that is present is not looked at either
        p = self.kit(self.conf(keyset="", relsig_bin=self.stub), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        said = [line for line in p.stderr.splitlines() if "release signatures" in line]
        self.assertEqual(len(said), 1, p.stderr)
        self.assertIn("no key set pinned (RELSIG_KEYSET is empty in kit.conf)", said[0])
        self.assertIn(f"{self.NAME} is NOT signature-checked, as before", said[0])
        self.assert_deployed(precheck="")
        self.assertEqual(self.log(self.relsig_log), [], "relsig is not run without a pinned key set")
        self.assert_nothing_left()
        # The same holds when the variables are absent from an older kit.conf.
        os.remove(self.remote_log)
        conf = self.conf()
        wr(conf, "".join(line + "\n" for line in rd(conf).splitlines() if not line.startswith("RELSIG_")))
        p = self.kit(conf, "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len([line for line in p.stderr.splitlines() if "release signatures" in line]), 1)
        self.assert_deployed(precheck="")

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_a_refused_release_reaches_no_host(self):
        self.write_bundle()
        p = self.kit(self.conf(self.keyset, self.stub), "deploy", mode="refuse")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("relsig: refused [slh-dsa]: 0 valid SLH-DSA signature(s)", p.stderr)
        self.assertIn(f"release signatures: relsig refused {self.NAME} (exit 16; 1 SLH-DSA signature file(s)", p.stderr)
        self.assertIn("nothing was installed", p.stderr)
        self.assertEqual(self.log(self.remote_log), [], "no ssh and no scp after a refusal")
        self.assertEqual(len(self.log(self.relsig_log)), 1)
        self.assert_nothing_left()
        # release-verify makes the same check and fails the same way.
        p = self.kit(self.conf(self.keyset, self.stub), "release-verify", mode="refuse")
        self.assertEqual(p.returncode, 2)
        self.assertIn("relsig refused", p.stderr)
        self.assertEqual(self.log(self.remote_log), [])

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_a_pinned_key_set_never_falls_back_to_unchecked(self):
        # No manifest for this release.
        wr(self.keyset, "stub key set\n")
        p = self.kit(self.conf(self.keyset, self.stub), "deploy")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(f"no manifest in {self.bundle}", p.stderr)
        # The pinned key-set file is missing.
        self.write_bundle()
        os.remove(self.keyset)
        p = self.kit(self.conf(self.keyset, self.stub), "deploy")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(f"the pinned key set RELSIG_KEYSET={self.keyset} does not exist", p.stderr)
        # No relsig binary.
        wr(self.keyset, "stub key set\n")
        p = self.kit(self.conf(self.keyset, os.path.join(self.tmp, "absent-relsig")), "deploy")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("no relsig binary at", p.stderr)
        # relsig accepts, but its manifest does not list this tarball (it
        # cannot happen with the real tool, which checks the directory).
        wr(os.path.join(self.bundle, "manifest"), self.manifest_text(name="another-file.tar.gz"))
        p = self.kit(self.conf(self.keyset, self.stub), "deploy")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(f"the verified manifest does not list {self.NAME}.tar.gz", p.stderr)
        self.assertEqual(self.log(self.remote_log), [], "none of the four reached a host")
        self.assert_nothing_left()

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_an_accepted_release_is_installed_with_the_signed_digests(self):
        self.write_bundle(signers=("alice", "bruno", "carla"))
        p = self.kit(self.conf(self.keyset, self.stub), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(self.tarball, "rb") as fh:
            data = fh.read()
        precheck = (f"echo '{hashlib.sha256(data).hexdigest()}  {self.NAME}.tar.gz' | sha256sum -c --quiet - && "
                    f"echo '{hashlib.sha512(data).hexdigest()}  {self.NAME}.tar.gz' | sha512sum -c --quiet - && ")
        self.assert_deployed(precheck=precheck)
        self.assertIn(f"release signatures: relsig: OK project=obenblock release={self.ID}", p.stderr)
        self.assertNotIn("NOT signature-checked", p.stderr)
        (rec,) = self.log(self.relsig_log)
        a = rec["args"]
        scratch = os.path.dirname(a[a.index("--keyset") + 1])
        self.assertTrue(os.path.basename(scratch).startswith(".relsig-check."), scratch)
        self.assertEqual(os.path.dirname(scratch), self.dist)
        self.assertEqual(a, ["verify", "--keyset", scratch + "/keyset", "--dir", scratch + "/release",
                             "--manifest", scratch + "/manifest", "--release", self.ID,
                             "--minisig", scratch + "/manifest.minisig",
                             "--sig", scratch + "/sigs/alice.slhsig", "--sig", scratch + "/sigs/bruno.slhsig",
                             "--sig", scratch + "/sigs/carla.slhsig"])
        self.assertEqual(rec["dir"], [self.NAME + ".tar.gz"], "the tarball alone is in the checked directory")
        self.assertEqual(rec["--keyset"], "stub key set\n")
        self.assertEqual(rec["--manifest"], self.manifest_text())
        self.assert_nothing_left()

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_a_missing_half_is_left_for_relsig_to_refuse(self):
        # The kit passes what is in the bundle and nothing else: it has no
        # option that tells relsig to go without a half.
        self.write_bundle(signers=(), minisig=False)
        p = self.kit(self.conf(self.keyset, self.stub), "release-verify")
        self.assertEqual(p.returncode, 0, p.stderr)
        (rec,) = self.log(self.relsig_log)
        self.assertNotIn("--minisig", rec["args"])
        self.assertNotIn("--sig", rec["args"])
        self.assertEqual(rec["args"][0], "verify")
        kit_text = rd(os.path.join(KIT, "obb-launch.sh")) + rd(os.path.join(KIT, "lib/common.sh"))
        for word in ("--skip", "--no-verify", "--insecure", "--allow-unsigned", "RELSIG_SKIP", "RELSIG_OPTIONAL"):
            self.assertNotIn(word, kit_text)
        self.assertEqual(self.log(self.remote_log), [], "release-verify is read-only")

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_release_verify_needs_a_pinned_key_set(self):
        p = self.kit(self.conf(), "release-verify")
        self.assertEqual(p.returncode, 2)
        self.assertIn("no key set is pinned", p.stderr)

    @unittest.skipUnless(have("bash"), "bash not installed")
    def test_release_manifest_step(self):
        conf = self.conf(relsig_bin=self.stub)
        p = self.kit(conf, "release-manifest", "--commit", self.COMMIT)
        self.assertEqual(p.returncode, 0, p.stderr)
        (rec,) = self.log(self.relsig_log)
        a = rec["args"]
        self.assertEqual(a[:9], ["manifest", "--dir", self.bundle + "/artifacts", "--project", "obenblock",
                                 "--release", self.ID, "--commit", self.COMMIT])
        self.assertEqual(a[9], "--created")
        self.assertRegex(a[10], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(a[11:], ["--out", self.bundle + "/manifest"])
        self.assertEqual(rec["dir"], [self.NAME + ".tar.gz"])
        self.assertIn("this step signs nothing and holds no key", p.stdout)
        self.assertIn(f"-x {self.bundle}/manifest.minisig", p.stdout)
        self.assertIn(f"sign --key <signer key file> --manifest {self.bundle}/manifest", p.stdout)
        self.assertEqual(self.log(self.remote_log), [], "no host is contacted")
        # A manifest is written once.
        p = self.kit(conf, "release-manifest", "--commit", self.COMMIT)
        self.assertEqual(p.returncode, 2)
        self.assertIn("a manifest is written once", p.stderr)
        # The commit must be the one the release id names.
        shutil.rmtree(self.bundle)
        p = self.kit(conf, "release-manifest", "--commit", "f" * 40)
        self.assertEqual(p.returncode, 2)
        self.assertIn("was built from commit 0123456789ab, not from " + "f" * 40, p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.bundle, "manifest")))
        p = self.kit(conf, "release-manifest", "--bogus")
        self.assertEqual(p.returncode, 2)
        # A dirty test build is not signed.
        os.rename(self.tarball, os.path.join(self.dist, "obenblock-release-0123456789ab-dirty-g065ff1bb-c1a2b3c4d.tar.gz"))
        p = self.kit(conf, "release-manifest", "--commit", self.COMMIT)
        self.assertEqual(p.returncode, 2)
        self.assertIn("is a dirty test build", p.stderr)
        self.assertEqual(len(self.log(self.relsig_log)), 1, "relsig ran once, for the first manifest only")

    def test_configuration_example_pins_nothing(self):
        conf = rd(os.path.join(KIT, "kit.conf.example"))
        self.assertIn('\nRELSIG_KEYSET=""\n', conf)
        self.assertIn('\nRELSIG_BIN=""\n', conf)
        usage = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertIn("obb-launch.sh release-manifest", usage)
        self.assertIn("obb-launch.sh release-verify", usage)


class HostRoles(unittest.TestCase):
    """The network value and the roles per host, through the real
    obb-launch.sh: ssh and scp are stand-ins that record their arguments, so
    nothing leaves this machine. The layout is the six-host one: five
    witness hosts and one front host."""
    HOSTS = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]
    FRONT = "10.0.0.6"
    ID = "0123456789ab-g065ff1bb-c1a2b3c4d"

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for tool in ("ssh", "scp"):
            wr(os.path.join(self.bin, tool), FAKE_REMOTE)
            os.chmod(os.path.join(self.bin, tool), 0o755)
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(os.path.join(self.state, "dist"))
        self.tarball = os.path.join(self.state, "dist", "obenblock-release-" + self.ID + ".tar.gz")
        with open(self.tarball, "wb") as fh:
            fh.write(gzip.compress(b"kit test release", mtime=0))
        wr(self.tarball + ".sha256", "cd" * 32 + "  " + os.path.basename(self.tarball) + "\n")
        self.remote_log = os.path.join(self.tmp, "remote.log")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def conf(self, *lines, owner=OWNER):
        path = os.path.join(self.tmp, "kit.conf")
        wr(path, "\n".join([
            f'OWNER_ADDRESS="{owner}"', f'HOSTS="{" ".join(self.HOSTS)}"', f'KEY_HOSTS="{" ".join(self.HOSTS)}"',
            'PW_HOSTS=""', 'SSH_USER="ubuntu"', f'SSH_KEY="{self.tmp}/id_test"', f'SRC_DIR="{REPO}"',
            f'STATE_DIR="{self.state}"', 'RELSIG_KEYSET=""', *lines, ""]))
        return path

    def kit(self, conf, *args):
        # No node on the path: the site step then stops after writing its files.
        env = {"PATH": self.bin + os.pathsep + "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": self.tmp, "KIT_CONF": conf,
               "KIT_TEST_REMOTE_LOG": self.remote_log}
        return subprocess.run(["bash", os.path.join(KIT, "obb-launch.sh"), *args], env=env, capture_output=True,
                              text=True, timeout=120, stdin=subprocess.DEVNULL)

    def installs(self):
        """host -> the install.sh command line the deploy step sent to it."""
        out = {}
        for line in rd(self.remote_log).splitlines():
            argv = json.loads(line)
            if argv[0] == "ssh" and "host/install.sh" in argv[-1]:
                host = argv[-2].split("@")[1]
                cmd = argv[-1]
                opts = dict(re.findall(r"(--[a-z0-9-]+) ('[^']*'|\S+)", cmd[cmd.index("host/install.sh"):]))
                out[host] = {k: v.strip("'") for k, v in opts.items()}
        return out

    ROLES = ['STRATUM_PUBLIC_HOSTS="10.0.0.6"', 'MINER_OFF_HOSTS="10.0.0.6"', 'EXPLORER_HOSTS="10.0.0.6"']

    def test_default_is_mainnet_and_every_host_does_everything(self):
        p = self.kit(self.conf(), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        got = self.installs()
        self.assertEqual(sorted(got), self.HOSTS)
        for h, o in got.items():
            self.assertEqual((o["--network"], o["--stratum-public"], o["--miner"], o["--explorer"]),
                             ("mainnet", "on", "on", "letsencrypt"), h)
            peers = o["--peers"].split()
            self.assertEqual(peers, [f"/ip4/{x}/tcp/18110" for x in self.HOSTS if x != h])

    def test_the_six_host_layout_on_the_test_network(self):
        conf = self.conf('NETWORK="testnet"', *self.ROLES, owner=REG_OWNER)
        p = self.kit(conf, "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        got = self.installs()
        self.assertEqual(sorted(got), self.HOSTS)
        for h, o in got.items():
            front = h == self.FRONT
            self.assertEqual(o["--network"], "testnet", h)
            # Stratum closed on the five witness hosts, open on the front.
            self.assertEqual(o["--stratum-public"], "on" if front else "off", h)
            # The miner unit off on one host: the front.
            self.assertEqual(o["--miner"], "off" if front else "on", h)
            # One explorer host.
            self.assertEqual(o["--explorer"], "letsencrypt" if front else "none", h)
            self.assertEqual(o["--owner"], REG_OWNER)
            self.assertEqual(o["--peers"].split(), [f"/ip4/{x}/tcp/18112" for x in self.HOSTS if x != h])
        # The readiness loop asks the test network's RPC port.
        text = rd(self.remote_log)
        self.assertIn("http://127.0.0.1:18212/", text)
        self.assertNotIn("18210", text)
        self.assertNotIn("18110", text)

    def test_verify_is_told_the_roles(self):
        # What the verify step hands to verify_summary.py for a layout, read
        # through the kit's own helpers (lib/common.sh) and its verify step.
        def helpers(*lines):
            conf = self.conf(*lines)
            script = ('KIT_DIR="%s"; . "$KIT_DIR/lib/common.sh"; kit_load_conf; '
                      'for h in $HOSTS; do printf "%%s %%s %%s %%s\\n" "$h" "$(kit_stratum_public "$h")" "$(kit_miner "$h")" "$(kit_explorer_for "$h")"; done; '
                      'printf "miners=%%s\\n" "$(kit_miner_hosts)"; '
                      'for h in $HOSTS; do printf "witness %%s %%s\\n" "$h" "$(kit_witness "$h")"; done; '
                      'printf "witnesses=%%s\\n" "$(kit_witness_hosts)"') % KIT
            p = subprocess.run(["bash", "-c", script], env={"PATH": os.environ["PATH"], "KIT_CONF": conf, "HOME": self.tmp},
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.stdout.splitlines()
        out = helpers()
        self.assertEqual(out[:6], [f"{h} on on letsencrypt" for h in self.HOSTS])
        self.assertEqual(out[6], "miners=" + ",".join(self.HOSTS))
        out = helpers(*self.ROLES)
        self.assertEqual(out[:5], [f"{h} off on none" for h in self.HOSTS[:5]])
        self.assertEqual(out[5], "10.0.0.6 on off letsencrypt")
        self.assertEqual(out[6], "miners=" + ",".join(self.HOSTS[:5]))
        # The witness duty: every host unless WITNESS_OFF_HOSTS names it, and
        # nowhere with WITNESS="off".
        self.assertEqual(out[7:13], [f"witness {h} on" for h in self.HOSTS])
        self.assertEqual(out[13], "witnesses=" + ",".join(self.HOSTS))
        out = helpers(*self.ROLES, 'WITNESS_OFF_HOSTS="10.0.0.5 10.0.0.6"')
        self.assertEqual(out[7:13], [f"witness {h} {'off' if h in ('10.0.0.5', '10.0.0.6') else 'on'}" for h in self.HOSTS])
        self.assertEqual(out[13], "witnesses=" + ",".join(self.HOSTS[:4]))
        out = helpers('WITNESS="off"')
        self.assertEqual(out[7:13], [f"witness {h} off" for h in self.HOSTS])
        sh = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertIn('[ -z "$MINER_OFF_HOSTS" ] || miner_hosts=$(kit_miner_hosts)', sh)
        self.assertIn('${miner_hosts:+--miner-hosts "$miner_hosts"} ${stratum_hosts:+--stratum-public-hosts "$stratum_hosts"}', sh)
        self.assertIn('[ -z "$WITNESS_OFF_HOSTS" ] || witness_hosts=$(kit_witness_hosts)', sh)
        self.assertIn('--witness "$WITNESS" ${witness_hosts:+--witness-hosts "$witness_hosts"}', sh)
        self.assertIn('--witness $(kit_witness "$h") --share-threads', sh)
        self.assertIn('--rpc-port $KIT_RPC_PORT --metrics-port $KIT_METRICS_PORT', sh)
        self.assertIn('verify_summary.py" --network "$NETWORK"', sh)

    def test_the_network_and_the_roles_are_checked(self):
        for lines, owner, says in (
                (['NETWORK="regtest"'], OWNER, "NETWORK in kit.conf must be mainnet or testnet"),
                (['NETWORK="testnet"'], OWNER, "is not a valid ObenBlock testnet address"),
                ([], REG_OWNER, "is not a valid ObenBlock mainnet address"),
                (['MINER_OFF_HOSTS="10.9.9.9"'], OWNER, "is not in HOSTS"),
                (['EXPLORER_HOSTS="10.0.0.6 10.9.9.9"'], OWNER, "is not in HOSTS"),
                (['STRATUM_PUBLIC_HOSTS="example.org"'], OWNER, "is not in HOSTS"),
                (['WITNESS_OFF_HOSTS="10.0.0.6 10.9.9.9"'], OWNER, "is not in HOSTS")):
            p = self.kit(self.conf(*lines, owner=owner), "deploy")
            self.assertEqual(p.returncode, 2, (lines, p.stderr))
            self.assertIn(says, p.stderr)
            self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")

    def test_the_test_network_has_mainnets_refusals(self):
        # Its genesis is the launch placeholder: nothing is mined by the kit,
        # no release is built for it, and (InstallStaged) no host installs a
        # release without that network's genesis.
        conf = self.conf('NETWORK="testnet"', 'BUILD_HOST="10.0.0.1"', owner=REG_OWNER)
        for args, says in ((("genesis",), "the genesis step is mainnet's"),
                           (("genesis", "--rehearsal"), "the genesis step is mainnet's"),
                           (("build", "--allow-dirty"), "TEST NETWORK GENESIS PLACEHOLDER")):
            p = self.kit(conf, *args)
            self.assertEqual(p.returncode, 2, (args, p.stderr))
            self.assertIn(says, p.stderr)
            self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")
        src = rd(os.path.join(REPO, "crates/gnb-crypto/src/core/genesis.rs"))
        self.assertIn("pub const OBB_TESTNET_GENESIS_TIMESTAMP: u64 = 0;\n", src, "the test network genesis is not mined")

    def site(self, *lines, owner=OWNER, conf=None):
        wr(os.path.join(self.state, "genesis-rehearsal.env"),
           f'GENESIS_HASH={REHEARSAL["display"]}\nGENESIS_HASH_RAW={bytes.fromhex(REHEARSAL["display"])[::-1].hex()}\n'
           f'GENESIS_TIMESTAMP={REHEARSAL["timestamp"]}\n')
        p = self.kit(conf or self.conf(*lines, owner=owner), "site", "--rehearsal")
        self.assertEqual(p.returncode, 0, p.stderr)
        out = os.path.join(self.state, "site-rehearsal")
        return rd(os.path.join(out, "wrangler.toml")), json.loads(rd(os.path.join(out, "launch.json"))), p

    def var(self, toml, name):
        m = re.search(r'^%s\s*=\s*"([^"]*)"' % name, toml, re.M)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_the_site_step_with_one_explorer_origin(self):
        # Before: every host was written as an explorer origin and as a
        # Stratum endpoint.
        toml, values, _ = self.site()
        self.assertEqual(self.var(toml, "OBB_FALLBACK_ORIGINS").count("https://"), 6)
        self.assertEqual(self.var(toml, "OBB_CHAIN_ID"), "0x4f420001")
        self.assertEqual(values["STRATUM_ENDPOINT"].count("stratum+tcp://"), 6)
        self.assertIn("10.0.0.1:18110", values["SEED_NODES"])
        # The layout: one explorer origin (the front host), one published
        # Stratum host, every host still a seed node.
        toml, values, p = self.site(*self.ROLES, 'EXPLORER_NAMES="10.0.0.6=api.obenblock.xyz"')
        self.assertEqual(self.var(toml, "OBB_ORIGINS"), "https://api.obenblock.xyz:2087")
        self.assertEqual(self.var(toml, "OBB_FALLBACK_ORIGINS"), "https://10-0-0-6.sslip.io:2087")
        self.assertEqual(values["STRATUM_ENDPOINT"].count("stratum+tcp://"), 1)
        self.assertIn("stratum+tcp://10.0.0.6:3333", values["STRATUM_ENDPOINT"])
        for h in self.HOSTS:
            self.assertIn(h + ":18110", values["SEED_NODES"])
            if h != self.FRONT:
                self.assertNotIn(h.replace(".", "-"), toml)
                self.assertNotIn(h + ":3333", values["STRATUM_ENDPOINT"])
        # On the test network: its chain id and its P2P port.
        toml, values, p = self.site('NETWORK="testnet"', *self.ROLES, owner=REG_OWNER)
        self.assertEqual(self.var(toml, "OBB_CHAIN_ID"), "0x4f420003")
        self.assertEqual(self.var(toml, "OBB_FALLBACK_ORIGINS"), "https://10-0-0-6.sslip.io:2087")
        self.assertIn("10.0.0.2:18112", values["SEED_NODES"])
        self.assertNotIn("18110", values["SEED_NODES"])
        self.assertIn("the site tree is the mainnet site", p.stderr)
        # No explorer host or no open Stratum: nothing to publish.
        for line, says in (('EXPLORER_HOSTS=""', "EXPLORER_HOSTS is empty"), ('STRATUM_PUBLIC_HOSTS=""', "STRATUM_PUBLIC_HOSTS is empty")):
            q = self.kit(self.conf(line), "site", "--rehearsal")
            self.assertEqual(q.returncode, 2, q.stderr)
            self.assertIn(says, q.stderr)


    # ── The mainnet layout of the example configuration ──────────────────

    LAUNCH_HOSTS = ["45.77.142.123", "140.82.35.231", "45.77.67.52", "80.240.16.185", "199.247.22.8", "45.77.67.251"]
    FRONTS = ["199.247.22.8", "45.77.67.251"]

    def example(self, name):
        m = re.search(r'^%s="([^"]*)"$' % name, rd(os.path.join(KIT, "kit.conf.example")), re.M)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_the_example_is_the_six_host_mainnet_layout(self):
        self.assertEqual(self.example("HOSTS").split(), self.LAUNCH_HOSTS)
        self.assertEqual(self.example("KEY_HOSTS").split(), self.LAUNCH_HOSTS)
        self.assertEqual((self.example("PW_HOSTS"), self.example("PW_FILE"), self.example("NETWORK")), ("", "", "mainnet"))
        self.assertEqual(self.example("BUILD_HOST"), self.LAUNCH_HOSTS[0])
        self.assertEqual(self.example("SSH_KEY"), "LAUNCH-PLACEHOLDER")
        for name in ("STRATUM_PUBLIC_HOSTS", "MINER_OFF_HOSTS", "EXPLORER_HOSTS", "WITNESS_OFF_HOSTS"):
            self.assertEqual(self.example(name).split(), self.FRONTS, name)
        self.assertEqual([e.split("=")[0] for e in self.example("EXPLORER_NAMES").split()], self.FRONTS)
        self.assertEqual(self.example("WITNESS"), "on")
        # The deploy step with the example's own lines (hosts and roles).
        roles = [f'{n}="{self.example(n)}"' for n in ("STRATUM_PUBLIC_HOSTS", "MINER_OFF_HOSTS", "EXPLORER_HOSTS",
                                                      "WITNESS_OFF_HOSTS", "EXPLORER_NAMES", "BUILD_HOST")]
        conf = self.conf(*roles)
        wr(conf, rd(conf).replace(f'HOSTS="{" ".join(self.HOSTS)}"', f'HOSTS="{self.example("HOSTS")}"'))
        p = self.kit(conf, "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        got = self.installs()
        self.assertEqual(sorted(got), sorted(self.LAUNCH_HOSTS))
        for h, o in got.items():
            front = h in self.FRONTS
            self.assertEqual(o["--network"], "mainnet", h)
            # Four hosts mine and hold a witness key, Stratum on 127.0.0.1.
            # Two fronts: Stratum and the explorer open, no miner, no key.
            self.assertEqual((o["--witness"], o["--miner"], o["--stratum-public"], o["--explorer"]),
                             ("off", "off", "on", "letsencrypt") if front else ("on", "on", "off", "none"), h)
            # Every node dials the other five on the P2P port.
            self.assertEqual(o["--peers"].split(), [f"/ip4/{x}/tcp/18110" for x in self.LAUNCH_HOSTS if x != h])
        # Every host is a seed node; the two fronts are the only origins and
        # the only published Stratum hosts.
        toml, values, _ = self.site(conf=conf)
        for h in self.LAUNCH_HOSTS:
            self.assertIn(h + ":18110", values["SEED_NODES"])
            self.assertEqual(h + ":3333" in values["STRATUM_ENDPOINT"], h in self.FRONTS, h)
        self.assertEqual(self.var(toml, "OBB_ORIGINS"), "https://node1.obenblock.xyz:2087,https://node2.obenblock.xyz:2087")
        # Nothing of a node's RPC or metrics is opened by the installer: the
        # firewall rules it writes are P2P, Stratum (public hosts) and the
        # explorer port for Cloudflare's ranges.
        install = rd(os.path.join(KIT, "host/install.sh"))
        self.assertEqual(re.findall(r'ufw allow (?:proto tcp from "\$cidr" to any port )?"?\$([A-Z0-9_]+)', install),
                         ["P2P", "V1_PORT", "V2_PORT", "PROXY_PORT", "EXPLORER_PORT"])
        launcher = rd(os.path.join(KIT, "host/obenblock-launch"))
        self.assertNotIn("--rpc-public", launcher.replace("--rpc-public is never set", ""))
        self.assertIn("--metrics --metrics-addr 127.0.0.1", launcher)

    # ── Other systems: their hosts and their ports ───────────────────────

    @staticmethod
    def quad(*octets):
        return ".".join(str(o) for o in octets)

    def other_hosts(self):
        """Hosts of other production systems, built here so that this file
        does not name them either."""
        return [self.quad(136, 244, 93, 186), self.quad(199, 247, 22, 164), self.quad(139, 180, 173, 231),
                self.quad(139, 180, 166, 5)]

    def test_a_host_of_another_system_is_refused_in_every_setting(self):
        says = "is a host of another production system and is never touched by this kit"
        for bad in self.other_hosts():
            padded = ".".join(o.zfill(3) for o in bad.split("."))
            for lines in ([f'BUILD_HOST="{bad}"'], [f'PW_HOSTS="{bad}"'], [f'EXPLORER_NAMES="{bad}=api.obenblock.xyz"'],
                          [f'KEY_HOSTS="10.0.0.1 {bad}"'], [f'BUILD_HOST="{padded}"'], [f'BUILD_HOST="ubuntu@{bad}"']):
                for step in ("preflight", "deploy", "start", "verify", "status"):
                    p = self.kit(self.conf(*lines), step)
                    self.assertEqual(p.returncode, 2, (lines, step, p.stderr))
                    self.assertIn(says, p.stderr, (lines, step))
                    self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")
            # As one of HOSTS (the last line of a configuration wins).
            for hosts in (f"{bad} 10.0.0.2", f"10.0.0.1 10.0.0.2 {bad}", padded):
                p = self.kit(self.conf(f'HOSTS="{hosts}"', f'KEY_HOSTS="{hosts}"'), "deploy")
                self.assertEqual(p.returncode, 2, (hosts, p.stderr))
                self.assertIn(says, p.stderr)
                self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")
        # The list is exactly these four, kept as digests.
        common = rd(os.path.join(KIT, "lib/common.sh"))
        m = re.search(r'^KIT_REFUSED_HOST_DIGESTS="([0-9a-f ]+)"$', common, re.M)
        self.assertEqual(sorted(m.group(1).split()), sorted(hashlib.sha256(h.encode()).hexdigest() for h in self.other_hosts()))
        # A neighbour of a refused address is an ordinary host.
        p = self.kit(self.conf(f'BUILD_HOST="{self.quad(136, 244, 93, 187)}"'), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_ports_of_another_system_are_never_bound(self):
        for port in ("19100", "19200", "019100"):
            for name in ("STRATUM_V1_PORT", "STRATUM_V2_PORT", "STRATUM_PROXY_PORT", "EXPLORER_PORT"):
                for step in ("preflight", "deploy"):
                    p = self.kit(self.conf(f'{name}="{port}"'), step)
                    self.assertEqual(p.returncode, 2, (name, port, step, p.stderr))
                    self.assertIn(f"refused: {name}={int(port)}. Ports 19100 and 19200 belong to another system", p.stderr)
                    self.assertFalse(os.path.exists(self.remote_log), "no host is contacted")
        p = self.kit(self.conf('EXPLORER_PORT="2087; id"'), "deploy")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("EXPLORER_PORT in kit.conf must be a port number", p.stderr)
        # The neighbours are ordinary ports.
        p = self.kit(self.conf('STRATUM_V1_PORT="19101"', 'STRATUM_V2_PORT="19199"'), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        # The kit's own fixed ports are none of them, on either network.
        common = rd(os.path.join(KIT, "lib/common.sh"))
        self.assertIn('KIT_REFUSED_PORTS="19100 19200"', common)
        self.assertNotIn("19100", re.sub(r"(?m)^\s*#.*$|KIT_REFUSED_PORTS=.*$|Ports 19100 and 19200.*$", "", common))
        # Before anything is installed, a host with a listener on one of
        # them is left as it is: the guard is the first thing deploy runs.
        os.remove(self.remote_log)
        p = self.kit(self.conf(), "deploy")
        self.assertEqual(p.returncode, 0, p.stderr)
        cmds = [json.loads(line)[-1] for line in rd(self.remote_log).splitlines() if "host/install.sh" in line]
        self.assertEqual(len(cmds), 6)
        for cmd in cmds:
            for port in ("19100", "19200"):
                guard = f"if sudo ss -ltnH 'sport = :{port}' 2>/dev/null | grep -q .; then echo 'OTHER-SYSTEM port {port} has a listener on this host' >&2; exit 43; fi; "
                self.assertIn(guard, cmd)
                self.assertLess(cmd.index(guard), cmd.index("tar -xzf"))
        sh = rd(os.path.join(KIT, "obb-launch.sh"))
        self.assertIn('[ -z "$other" ] || kit_die "refused: another system listens on port 19100 or 19200 on [$other]', sh)

    def test_the_installer_refuses_the_ports_itself(self):
        # host/install.sh is also run by hand: the same refusal on the host.
        rel = os.path.join(self.tmp, "rel")
        os.mkdir(rel)
        wr(os.path.join(rel, "RELEASE"), "id=r1\ngenesis=" + "ab" * 32 + "\n")
        for opt in ("--stratum-v1-port", "--stratum-v2-port", "--stratum-proxy-port", "--explorer-port"):
            for port in ("19100", "19200", "019200"):
                p = subprocess.run(["bash", os.path.join(KIT, "host/install.sh"), "--release", rel, "--owner", OWNER,
                                    "--peers", "/ip4/192.0.2.3/tcp/18110", "--miner-label", "cpu-192-0-2-1",
                                    "--root", os.path.join(self.tmp, "stage"), opt, port], capture_output=True, text=True)
                self.assertNotEqual(p.returncode, 0, (opt, port))
                self.assertIn("ports 19100 and 19200 belong to another system and are never bound by ObenBlock", p.stderr + p.stdout)
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "stage")), "nothing is staged")

    def test_no_other_system_and_no_local_path_is_named_under_deploy(self):
        retired = [self.quad(209, 250, 236, 240), self.quad(152, 236, 5, 112)]
        banned = []
        for h in self.other_hosts() + retired:
            banned += [h, h.replace(".", "-")]
        banned.append("/" + "Users" + "/")
        files = [os.path.join(REPO, "docs/LAUNCH.md")]
        for root, dirs, names in os.walk(os.path.join(REPO, "deploy")):
            # The operator's own state and configuration are never shipped
            # (KIT_SRC_EXCLUDES) and are not part of the tree.
            dirs[:] = [d for d in dirs if d not in ("state", "__pycache__")]
            files += [os.path.join(root, n) for n in names if n != "kit.conf"]
        self.assertGreater(len(files), 60)
        for path in files:
            with open(path, "rb") as fh:
                data = fh.read()
            for b in banned:
                self.assertNotIn(b.encode(), data, f"{os.path.relpath(path, REPO)} names {b[:4]}...")


class TimingModel(unittest.TestCase):
    # The work of the bits of the launch of 2026-10-26, 0x19009d69 (the rule
    # at 1 EH/s): the cases written against them keep their numbers.
    OLD_LAUNCH_WORK = 30_000_392_575_492_696_099

    def test_on_schedule_at_the_launch_hashrate_and_slower_below(self):
        first_blocks.random.seed(7)
        at_target = first_blocks.simulate(1e18, 0, 60, (1, 100), self.OLD_LAUNCH_WORK)
        self.assertLess(at_target[1], 120)
        self.assertTrue(40 * 60 < at_target[100] < 65 * 60, at_target)
        low = first_blocks.simulate(1e15, 0, 60, (1,), self.OLD_LAUNCH_WORK)
        self.assertTrue(30 * 60 < low[1] < 4 * 3600, low)  # stall relief: hours, not 11 days
        self.assertGreater(first_blocks.simulate(1e14, 0, 60, (1,), self.OLD_LAUNCH_WORK)[1], low[1])
        # The ruled launch bits (2026-12-23), the model's default: sized for
        # the 1,648 MH/s of the four mining hosts. On schedule at that rate,
        # and one host alone (412 MH/s) finds block 1 within minutes.
        first_blocks.random.seed(7)
        at_launch = first_blocks.simulate(1.648e9, 0, 60, (1, 100))
        self.assertLess(at_launch[1], 120)
        self.assertTrue(40 * 60 < at_launch[100] < 65 * 60, at_launch)
        self.assertLess(first_blocks.simulate(412e6, 0, 60, (1,))[1], 5 * 60)

    def test_launch_bits_follow_the_consensus_rule(self):
        # core::pow_scheme: OBB_LAUNCH_BITS is the rule at the 1,648 MH/s
        # measured on the launch hosts (ruled 2026-12-23), and its work is
        # the constant the model starts from.
        self.assertEqual(first_blocks.bits_for_rate(1_648_000_000), 0x1C163D43)
        self.assertEqual((first_blocks.LAUNCH_BITS, first_blocks.LAUNCH_WORK), (0x1C163D43, 49_440_020_609))
        self.assertEqual(first_blocks.work_of_bits(0x1C163D43), first_blocks.LAUNCH_WORK)
        # The bits of the launch of 2026-10-26: the same rule at 1 EH/s.
        self.assertEqual(first_blocks.bits_for_rate(1e18), 0x19009D69)
        self.assertEqual(first_blocks.work_of_bits(0x19009D69), self.OLD_LAUNCH_WORK)
        self.assertEqual(first_blocks.work_of_bits(0x1D00FFFF), first_blocks.LIMIT_WORK)
        # Never easier than the pow limit (difficulty 1, 143 MH/s at 30 s).
        for rate in (1, 1e6, 143e6):
            self.assertEqual(first_blocks.bits_for_rate(rate), 0x1D00FFFF, rate)
        # Bits sized for a rate carry that rate's work, within the 2^-15 of
        # the compact encoding, and are canonical (encode what they decode).
        for rate in (144e6, 1.1e9, 1.648e9, 2.6e9, 3e9, 6e9, 1e14, 25e15):
            bits = first_blocks.bits_for_rate(rate)
            self.assertEqual(first_blocks.target_to_bits(first_blocks.bits_to_target(bits)), bits)
            work = first_blocks.work_of_bits(bits)
            self.assertTrue(rate * 30 <= work < rate * 30 * (1 + 2 ** -14), (rate, work))
        self.assertEqual(first_blocks.subsidy_sat(5760), 8_561_643)
        self.assertEqual(first_blocks.subsidy_sat(1), 8_561_643 // 5760)

    def test_the_test_network_launch_bits_are_its_stated_hashrate(self):
        # core::pow_scheme: the public test network has its own launch bits,
        # the consensus rule at 1.1 GH/s (the lower estimate of the hosts'
        # CPU miners; changeable until that network's genesis is mined).
        # Mainnet's are its own: the rule at the 1,648 MH/s of its hosts.
        src = rd(os.path.join(REPO, "crates/gnb-crypto/src/core/pow_scheme.rs"))
        const = lambda name, ty: re.search(  # noqa: E731
            r"pub const %s: %s = ([0-9A-Fa-fx_]+);" % (name, ty), src)
        rate = int(const("TESTNET_LAUNCH_HASHRATE_HPS", "u128").group(1).replace("_", ""), 0)
        bits = int(const("OBB_TESTNET_LAUNCH_BITS", "u32").group(1).replace("_", ""), 0)
        self.assertEqual((rate, bits), (1_100_000_000, 0x1C21518B))
        self.assertEqual(first_blocks.bits_for_rate(rate), bits)
        main_rate = int(const("LAUNCH_HASHRATE_HPS", "u128").group(1).replace("_", ""), 0)
        main_bits = int(const("OBB_LAUNCH_BITS", "u32").group(1).replace("_", ""), 0)
        self.assertEqual((main_rate, main_bits), (1_648_000_000, 0x1C163D43))
        self.assertEqual(first_blocks.bits_for_rate(main_rate), main_bits)
        self.assertEqual(first_blocks.LAUNCH_BITS, main_bits)
        # Harder than difficulty 1, easier than mainnet's launch bits (1.1
        # against 1.648 GH/s).
        work = first_blocks.work_of_bits(bits)
        self.assertTrue(first_blocks.LIMIT_WORK < work < first_blocks.LAUNCH_WORK)
        self.assertTrue(rate * 30 <= work < rate * 30 * (1 + 2 ** -14), work)
        # With the stated hashrate present, block 1 comes within a minute
        # and the first 60-block slot in about half an hour; with the bits
        # of the launch of 2026-10-26 (1 EH/s) the same hashrate waits for
        # hours, with mainnet's ruled bits less than two minutes.
        first_blocks.random.seed(5)
        m = first_blocks.simulate(rate, 0, 40, (1, 60), work)
        self.assertLess(m[1], 60)
        self.assertTrue(22 * 60 < m[60] < 40 * 60, m)
        self.assertGreater(first_blocks.simulate(rate, 0, 40, (1,), self.OLD_LAUNCH_WORK)[1], 5 * 3600)
        self.assertLess(first_blocks.simulate(rate, 0, 40, (1,))[1], 120)

    def test_bits_sized_for_the_hashrate_present_start_on_schedule(self):
        # The 10-26 launch: 1 EH/s bits against CPU hashrate, block 1 after
        # hours. With bits sized for the hashrate that is there: seconds,
        # the first 60-block slot in about half an hour, block 3,600 (the
        # PoCI launch height) in about 30 hours.
        first_blocks.random.seed(11)
        rate = 2.6e9
        work = first_blocks.work_of_bits(first_blocks.bits_for_rate(rate))
        self.assertGreater(first_blocks.simulate(rate, 0, 40, (1,), self.OLD_LAUNCH_WORK)[1], 5 * 3600)
        m = first_blocks.simulate(rate, 0, 40, (1, 60, 3600), work)
        self.assertLess(m[1], 60)
        self.assertTrue(22 * 60 < m[60] < 40 * 60, m)
        self.assertTrue(29 * 3600 < m[3600] < 31 * 3600, m)
        # Half the hashrate the bits assume: block 1 still within minutes.
        self.assertLess(first_blocks.simulate(rate / 2, 0, 40, (1,), work)[1], 180)
        # The ruled mainnet bits at the measured 1,648 MH/s (the model's
        # default since 2026-12-23): block 1 in seconds, the first 60-block
        # slot in about half an hour, block 2,160 at 18 h, block 3,600 (the
        # PoCI launch height) at 30 h; half the rate, block 1 within minutes.
        first_blocks.random.seed(23)
        m = first_blocks.simulate(1.648e9, 0, 40, (1, 60, 2160, 3600))
        self.assertLess(m[1], 60)
        self.assertTrue(22 * 60 < m[60] < 40 * 60, m)
        self.assertTrue(17.5 * 3600 < m[2160] < 18.5 * 3600, m)
        self.assertTrue(29 * 3600 < m[3600] < 31 * 3600, m)
        self.assertLess(first_blocks.simulate(0.824e9, 0, 40, (1,))[1], 180)

    def test_a_machine_joining_costs_240_blocks_per_doubling(self):
        # ASERT is anchored at the genesis: each doubling of difficulty is
        # 240 blocks ahead of the 30 s schedule, whatever the jump; the
        # time back to within a factor two is about one half-life (2 h).
        first_blocks.random.seed(5)
        for doublings, runs in ((15, 4), (27, 2)):
            r = first_blocks.shift(3e9, 3e9, 3e9 * 2 ** doublings, runs)
            ahead = r["blocks"] - r["schedule_blocks"]
            want = 240 * (doublings - 1)
            self.assertTrue(0.97 * want < ahead < 1.03 * want, (doublings, r))
            self.assertTrue(1.8 * 3600 < r["secs"] < 2.2 * 3600, (doublings, r))
            self.assertFalse(r["at_limit"])
            # The subsidy of the blocks ahead of schedule, at the full rate.
            extra = r["coins_sat"] - r["schedule_coins_sat"]
            self.assertTrue(0.97 * want * 8_561_643 < extra < 1.03 * want * 8_561_643, (doublings, r))

    def test_machines_leaving_wait_for_the_stall_relief(self):
        first_blocks.random.seed(3)
        down = first_blocks.shift(3e9, 3e9 * 2 ** 15, 3e9, 12)
        # First block after hours (the relief doubles the target every 30
        # minutes), and about 28 hours of lateness (14 half-lives) until
        # ASERT itself is back within a factor two.
        self.assertTrue(2 * 3600 < down["first"] < 6 * 3600, down)
        self.assertTrue(26 * 3600 < down["secs"] < 36 * 3600, down)
        self.assertLess(down["blocks"], 0.15 * down["schedule_blocks"], down)
        # ASERT alone: the first block alone takes days.
        # (in step with 2^15 times the launch rate, the parent of block
        # 5,760 is stamped 15 half-lives ahead of the 30 s schedule; the
        # mean wait at ASERT's own target is 30 s x 2^15, 11.4 days).
        first_blocks.random.seed(3)
        launch = first_blocks.work_of_bits(first_blocks.bits_for_rate(3e9))
        parent = 30 * 5759 - 15 * 7200.0
        waits = sorted(first_blocks.next_block(3e9, parent, 5760, parent, 0.0, launch, False) - parent for _ in range(41))
        self.assertTrue(4 * 86400 < waits[20] < 12 * 86400, waits[20])
        # Below the limit's 72 MH/s (difficulty 1 in 60 s) the chain stays slow.
        low = first_blocks.shift(3e9, 3e9, 20e6, 6)
        self.assertTrue(low["at_limit"], low)


if __name__ == "__main__":
    unittest.main()
