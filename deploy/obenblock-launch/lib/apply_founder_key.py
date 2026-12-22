#!/usr/bin/env python3
"""Write the founder public key of ObenBlock mainnet into the source tree.

The founder allocation of the mainnet genesis ledger (100,000 OBB, locked:
1-year cliff, then 36 monthly tranches) is spendable by one key, the owner's
existing key. The tree pins that key by its 20-byte key hash
(OBB_MAINNET_FOUNDER_KEY_HASH in crates/gnb-crypto/src/core/vesting.rs, also
stated in the genesis text). A timelocked output needs the full public key,
which only the keystore's owner can print:

    gnb-cli --chain obenblock --mainnet pubkey <keystore.json>          (asks for the password; prints hex)

Until the key is written, crates/gnb-crypto/genesis/vesting.json holds
FOUNDER-PUBLIC-KEY-PENDING, the node refuses to start ObenBlock mainnet and
gnb-mine-genesis refuses to mine its genesis.

    apply_founder_key.py status <src>
        "pending <key hash>" or "set <key hash>"; exit 0.
    apply_founder_key.py check <pubkey-hex-file> <src>
        Whether the key in the file is the founder key (it hashes to the
        pinned key hash); writes nothing.
    apply_founder_key.py set <src> <pubkey-hex-file>
        Check the key and replace the pending value. Refused when the key
        does not hash to the pinned key hash, when the file is not one hex
        string of a hybrid public key, and when a key is already set.

The tool never reads a keystore, a password or a secret key: its input is
the public key the owner printed. It only edits text it recognises exactly.
Python 3.9 or later, standard library only.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

VESTING_RS = "crates/gnb-crypto/src/core/vesting.rs"
VESTING_JSON = "crates/gnb-crypto/genesis/vesting.json"
PENDING = "FOUNDER-PUBLIC-KEY-PENDING"
PENDING_FILE = '{\n  "founder": "%s"\n}\n' % PENDING
# A hybrid ML-DSA-65 + Falcon-1024 public key: raw (a Bloch Genesis-3
# keystore) or enveloped (the 4-byte suite header first).
KEY_LENGTHS = (3745, 3749)
ENVELOPE = bytes.fromhex("b10c0100")


class Refused(Exception):
    pass


def pinned_key_hash(src):
    """OBB_MAINNET_FOUNDER_KEY_HASH as the Rust source states it."""
    text = (src / VESTING_RS).read_text()
    m = re.search(r"pub const OBB_MAINNET_FOUNDER_KEY_HASH: \[u8; 20\] = \[(.*?)\];", text, re.S)
    if not m:
        raise Refused(f"{VESTING_RS}: OBB_MAINNET_FOUNDER_KEY_HASH not found")
    raw = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
    if len(raw) != 20:
        raise Refused(f"{VESTING_RS}: OBB_MAINNET_FOUNDER_KEY_HASH is not 20 bytes")
    return raw


def key_hash(key):
    """The 20-byte key hash of a public key: SHA3-256(key)[..20]."""
    return hashlib.sha3_256(key).digest()[:20]


def current(src):
    """The founder value of the key file: PENDING or the key bytes."""
    path = src / VESTING_JSON
    try:
        doc = json.loads(path.read_text())
    except ValueError as e:
        raise Refused(f"{VESTING_JSON}: not JSON ({e})")
    if not isinstance(doc, dict) or set(doc) != {"founder"} or not isinstance(doc["founder"], str):
        raise Refused(f'{VESTING_JSON}: expected exactly {{"founder": "<hex>"}}')
    if doc["founder"] == PENDING:
        return PENDING
    try:
        return bytes.fromhex(doc["founder"])
    except ValueError:
        raise Refused(f"{VESTING_JSON}: the founder value is neither {PENDING} nor hex")


def read_key(path):
    """The public key in a file holding one hex string (what gnb-cli pubkey prints)."""
    words = Path(path).read_text().split()
    if len(words) != 1:
        raise Refused("the key file must hold one hex string and nothing else")
    try:
        key = bytes.fromhex(words[0])
    except ValueError:
        raise Refused("the key file is not hex")
    if len(key) not in KEY_LENGTHS:
        raise Refused("a hybrid public key is %s bytes; the file holds %d" % (" or ".join(map(str, KEY_LENGTHS)), len(key)))
    if len(key) == 3749 and key[:4] != ENVELOPE:
        raise Refused("a 3749-byte key must start with the suite header b10c0100")
    return key


def check(src, key):
    want = pinned_key_hash(src)
    got = key_hash(key)
    if got != want:
        raise Refused("the key hashes to %s, not to the founder key hash %s: it is not the founder key"
                      % (got.hex(), want.hex()))
    return want


def status(src):
    want = pinned_key_hash(src)
    cur = current(src)
    if cur == PENDING:
        return "pending %s" % want.hex()
    if key_hash(cur) != want:
        raise Refused("%s holds a key that hashes to %s, not to the founder key hash %s"
                      % (VESTING_JSON, key_hash(cur).hex(), want.hex()))
    return "set %s" % want.hex()


def set_key(src, key):
    want = check(src, key)
    path = src / VESTING_JSON
    if path.read_text() != PENDING_FILE:
        if current(src) != PENDING:
            raise Refused(f"{VESTING_JSON}: a founder key is already set")
        raise Refused(f"{VESTING_JSON}: the pending file changed; update this tool")
    path.write_text('{\n  "founder": "%s"\n}\n' % key.hex())
    return want


def main(argv):
    try:
        if len(argv) == 3 and argv[1] == "status":
            print(status(Path(argv[2])))
            return 0
        if len(argv) == 4 and argv[1] == "check":
            want = check(Path(argv[3]), read_key(argv[2]))
            print("the key hashes to the founder key hash %s" % want.hex())
            return 0
        if len(argv) == 4 and argv[1] == "set":
            want = set_key(Path(argv[2]), read_key(argv[3]))
            print("founder public key written (key hash %s); rebuild, then mine the genesis" % want.hex())
            return 0
    except Refused as e:
        print("apply_founder_key.py: refused:", e, file=sys.stderr)
        return 1
    except OSError as e:
        print("apply_founder_key.py: refused:", e, file=sys.stderr)
        return 1
    print(__doc__.strip(), file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
