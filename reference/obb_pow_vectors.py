"""Generate obb_pow_vectors.json from the reference (obb_pow.py).

Deterministic: the "random" cases come from SHAKE-256 of a fixed label, so the
file is reproducible byte for byte. `--check` compares the regenerated JSON
bytes with the file without writing (CI).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import gnb_difficulty as d
import kheavyhash as kh
import obb_pow as o

VECTOR_FILE = Path(__file__).with_name("obb_pow_vectors.json")
GENESIS_TIME = 1_800_000_000          # an example anchor time (O6c fixes the real one)
FULL_SUBSIDY = 107_020_547            # tokenomics::INITIAL_SUBSIDY_SAT


class Rng:
    def __init__(self, label: bytes):
        self.label = label
        self.i = 0

    def bytes(self, n: int) -> bytes:
        self.i += 1
        return hashlib.shake_256(self.label + self.i.to_bytes(8, "little")).digest(n)

    def below(self, n: int) -> int:
        return int.from_bytes(self.bytes(40), "little") % n


KASPA_CASES = 6   # known answers of Kaspa's own code copied into the vectors


def kheavyhash_cases():
    """Kaspa's known answers (crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json,
    produced by Kaspa's code), then full ObenBlock headers."""
    rng = Rng(b"obb-pow-vectors/kheavyhash")
    kaspa = [{"pre_pow_hash_hex": c["pre_pow_hash"].hex(), "timestamp": c["timestamp"], "nonce": c["nonce"],
              "pow_hash_hex": kh.kheavyhash(c["pre_pow_hash"], c["timestamp"], c["nonce"]).hex()}
             for c in kh.kaspa_vectors()[:KASPA_CASES]]
    for c, k in zip(kaspa, kh.kaspa_vectors()):
        assert c["pow_hash_hex"] == k["pow_hash"].hex()
    headers = []
    fields = [
        ("regtest-limit", o.BLOCK_VERSION, GENESIS_TIME, o.REGTEST_POW_LIMIT_BITS, 0),
        ("regtest-limit-nonce-1", o.BLOCK_VERSION, GENESIS_TIME, o.REGTEST_POW_LIMIT_BITS, 1),
        ("free-version-bits", o.BLOCK_VERSION | o.BIP320_VERSION_MASK, GENESIS_TIME + 30, o.REGTEST_POW_LIMIT_BITS, 2),
        ("mainnet-limit", o.BLOCK_VERSION, GENESIS_TIME, o.POW_LIMIT_BITS, 3),
        ("launch-bits", o.BLOCK_VERSION, GENESIS_TIME, o.LAUNCH_BITS, 4),
        ("time-above-u32", o.BLOCK_VERSION, (1 << 32) + 5, o.REGTEST_POW_LIMIT_BITS, 5),
        ("nonce-above-u32", o.BLOCK_VERSION, GENESIS_TIME, o.REGTEST_POW_LIMIT_BITS, (1 << 32) + 6),
        ("max-time-and-nonce", o.BLOCK_VERSION, o.U64_MAX, o.REGTEST_POW_LIMIT_BITS, o.U64_MAX),
        ("bits-malformed", o.BLOCK_VERSION, GENESIS_TIME, 0x0080_0001, 7),
    ]
    for name, version, time, bits, nonce in fields:
        commitment, root = rng.bytes(32), rng.bytes(32)
        h = o.pow_header(version, commitment, root, time, bits, nonce)
        assert len(h) == o.POW_HEADER_LEN and o.parse_header(h)["nonce"] == nonce
        headers.append({"name": name, "header_hex": h.hex(), "block_id_hex": o.header_id(h).hex(),
                        "pre_pow_hash_hex": o.header_pre_pow_hash(h).hex(),
                        "pow_hash_hex": o.header_pow_hash(h).hex(), "valid": o.verify_header(h)})
    return {"kaspa": kaspa, "headers": headers}


def parent_cases():
    rng = Rng(b"obb-pow-vectors/parents")
    lists = [[], [bytes(32)], [b"\x01" * 32, b"\x02" * 32], [b"\x02" * 32, b"\x01" * 32],
             [b"\x05" * 32, b"\x05" * 32]]
    for n in (3, 10):
        lists.append(sorted(rng.bytes(32) for _ in range(n)))
    lists.append([i.to_bytes(32, "big") for i in range(257)])
    return [{"parents": [p.hex() for p in ps], "commitment_hex": o.parents_commitment(ps).hex(),
             "check": o.check_parents(ps)} for ps in lists]


def work_cases():
    rng = Rng(b"obb-pow-vectors/work")
    targets = [0, 1, 2, (1 << 128) - 1, 1 << 128, (1 << 128) + 1, 1 << 192, (1 << 255), (1 << 256) - 1,
               d.bits_to_target(o.POW_LIMIT_BITS), d.bits_to_target(o.REGTEST_POW_LIMIT_BITS),
               d.bits_to_target(o.LAUNCH_BITS)]
    for _ in range(40):
        bits = rng.below(257)
        targets.append(rng.below(1 << bits) if bits else 0)
    return [{"target_hex": t.to_bytes(32, "big").hex(), "work": str(o.work(t))} for t in targets]


def launch_cases():
    cases = [(1, 30), (2, 30), (7, 30), (1 << 32, 1), (10 ** 12, 30), (10 ** 15, 30), (10 ** 18, 30), (0, 30), (1, 1),
             (1 << 127, 2), (1 << 127, 3)]
    return [{"hashrate": str(r), "spacing": s, "target_hex": o.target_for_hashes(r, s).to_bytes(32, "big").hex()}
            for r, s in cases]


def mine(h: dict, limit_bits: int) -> dict:
    h = dict(h)
    while o.check_header(h, limit_bits) == "InsufficientWork":
        h["nonce"] += 1
    return h


def header_json(h: dict) -> dict:
    """Timestamp and nonce are u64 (JSON integers up to 2^64 - 1)."""
    return {"version": h["version"], "parents": [p.hex() for p in h["parents"]],
            "merkle_root_hex": h["merkle_root"].hex(), "timestamp": h["timestamp"], "bits": h["bits"],
            "nonce": h["nonce"]}


def header_cases():
    rng = Rng(b"obb-pow-vectors/headers")
    out = []
    for i in range(8):
        parents = sorted({rng.bytes(32) for _ in range(1 + rng.below(4))})
        base = {"version": o.BLOCK_VERSION | (rng.below(1 << 16) << 13 if i % 2 else 0),
                "parents": parents, "merkle_root": rng.bytes(32),
                "timestamp": GENESIS_TIME + rng.below(1 << 20), "bits": o.REGTEST_POW_LIMIT_BITS, "nonce": 0}
        good = mine(base, o.REGTEST_POW_LIMIT_BITS)
        variants = [("mined", good)]
        if i == 0:
            variants += [
                ("nonce-above-u32", mine(dict(good, nonce=1 << 32), o.REGTEST_POW_LIMIT_BITS)),
                ("nonce-u64-max", dict(good, nonce=o.U64_MAX)),
                ("time-above-u32", mine(dict(good, timestamp=1 << 32, nonce=0), o.REGTEST_POW_LIMIT_BITS)),
                ("nonce-plus-one", dict(good, nonce=good["nonce"] + 1)),
                ("version-bit-12", dict(good, version=good["version"] | 0x1000)),
                ("version-bit-30", dict(good, version=good["version"] | 0x40000000)),
                ("parents-reversed", dict(good, parents=good["parents"][::-1])),
                ("parents-duplicate", dict(good, parents=[good["parents"][0]] * 2)),
                ("bits-non-canonical", dict(good, bits=0x2100_7FFF)),
                ("bits-malformed", dict(good, bits=0x0080_0001)),
                ("bits-above-limit", dict(good, bits=0x2100_FFFF)),
                ("genesis-no-parents", mine(dict(base, parents=[]), o.REGTEST_POW_LIMIT_BITS)),
            ]
        for name, h in variants:
            pow_hash = o.block_pow_hash(h)
            out.append({"name": f"{i}-{name}", "header": header_json(h), "header_hex": o.header_bytes(h).hex(),
                        "block_id_hex": o.block_id(h).hex(),
                        "pre_pow_hash_hex": o.block_pre_pow_hash(h).hex(), "pow_hash_hex": pow_hash.hex(),
                        "check_regtest": o.check_header(h, o.REGTEST_POW_LIMIT_BITS),
                        "check_mainnet": o.check_header(h, o.POW_LIMIT_BITS)})
    return out


def expected_bits_cases():
    rng = Rng(b"obb-pow-vectors/asert")
    cases = [(GENESIS_TIME, 1), (GENESIS_TIME + 30 * 99, 100), (GENESIS_TIME + 7200, 1),
             (GENESIS_TIME - 7200, 1), (GENESIS_TIME + 10_000_000, 1), (GENESIS_TIME, 5_760),
             (GENESIS_TIME + 30 * 5_759 + 600, 5_760)]
    for _ in range(30):
        h = 1 + rng.below(100_000)
        cases.append((GENESIS_TIME + 30 * (h - 1) + rng.below(40_000) - 20_000, h))
    out = []
    for net, gbits, lbits in (("mainnet", o.LAUNCH_BITS, o.POW_LIMIT_BITS),
                              ("regtest", o.REGTEST_POW_LIMIT_BITS, o.REGTEST_POW_LIMIT_BITS)):
        for pt, h in cases:
            out.append({"network": net, "parent_time": pt, "height": h,
                        "bits": o.expected_bits(pt, h, GENESIS_TIME, gbits, lbits)})
    return out


def generate():
    return {
        "description": "ObenBlock kHeavyHash PoW vectors from reference/obb_pow.py (docs/DESIGN-obenblock.md §4). "
                       "Headers are 88 bytes; block_id is SHA-256d(header), pow_hash is "
                       "kHeavyHash(pre_pow_hash, time, nonce), the value compared with the target. "
                       "Targets are 32-byte big-endian hex, ids and hashes raw digest hex (ids are displayed "
                       "reversed), work decimal strings, time and nonce u64 integers.",
        "constants": {
            "pow_header_len": o.POW_HEADER_LEN, "prepow_tag": o.PREPOW_TAG.decode(),
            "parents_tag": o.PARENTS_TAG.decode(), "pow_limit_bits": o.POW_LIMIT_BITS, "regtest_pow_limit_bits": o.REGTEST_POW_LIMIT_BITS,
            "launch_hashrate_hps": str(o.LAUNCH_HASHRATE_HPS), "launch_bits": o.LAUNCH_BITS,
            "block_version": o.BLOCK_VERSION, "bip320_mask": o.BIP320_VERSION_MASK,
            "max_parents": o.MAX_PARENTS, "slow_start_blocks": o.SLOW_START_BLOCKS,
            "genesis_time": GENESIS_TIME, "full_subsidy_sat": FULL_SUBSIDY,
            "slow_start_withheld_sat": sum(FULL_SUBSIDY - o.slow_start_subsidy(FULL_SUBSIDY, h)
                                           for h in range(1, o.SLOW_START_BLOCKS)),
        },
        "kheavyhash": kheavyhash_cases(),
        "parents": parent_cases(),
        "work": work_cases(),
        "target_for_hashes": launch_cases(),
        "headers": header_cases(),
        "expected_bits": expected_bits_cases(),
        "slow_start": [{"height": h, "subsidy_sat": o.slow_start_subsidy(FULL_SUBSIDY, h)}
                       for h in (0, 1, 2, 2_879, 2_880, 5_759, 5_760, 5_761, 10 ** 9)],
    }


def serialized() -> bytes:
    return (json.dumps(generate(), indent=1) + "\n").encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    contents = serialized()
    if args.check:
        if VECTOR_FILE.read_bytes() != contents:
            raise SystemExit("obb_pow vectors differ; regenerate and review")
    else:
        VECTOR_FILE.write_bytes(contents)
    print(f"obb_pow vectors ok; sha256={hashlib.sha256(contents).hexdigest()}")


if __name__ == "__main__":
    main()
