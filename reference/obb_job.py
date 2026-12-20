"""ObenBlock header jobs -- executable reference for a job server (a pool).

docs/OBENBLOCK-MINING.md. ObenBlock's header root is Bitcoin's transaction
Merkle root (docs/CONSENSUS.md, reference/obb_merkle.py), so a pool varies its
work units through the coinbase extranonce and rebuilds the root from the
coinbase split and the Merkle branch, without the transactions:

    coinbase      = coinb1 || extranonce || coinb2          (extranonce: 8 bytes)
    coinbase_txid = SHA-256d(coinbase)
    merkle_root   = fold over merkle_branch: cur = coinbase_txid;
                    cur = SHA-256d(cur || sibling) for each sibling, bottom-up
    header        = u32le(version) || parents_commitment || merkle_root
                    || u64le(time) || u32le(bits) || u64le(nonce)            88 bytes
    pre_pow_hash  = SHA-256d("OBB-PREPOW-v1" || u32le(version) || parents_commitment
                             || merkle_root || u32le(bits))
    block_id      = SHA-256d(header)

The proof is Kaspa's kHeavyHash over (pre_pow_hash, time, nonce), the three
values a Kaspa miner works on (reference/obb_pow.py): the pool hands a miner
the job's pre_pow_hash and time, the miner rolls the 64-bit nonce and never
sees the header. A new extranonce or version (bits 13 to 28 are free) is a new
pre_pow_hash. The time must stay in the job's [mintime, maxtime] (the window
in which the job's bits are the consensus bits, stall relief).

A nonce is a block when le256(kHeavyHash(pre_pow_hash, time, nonce)) is at
most target(bits); it goes back to the node with
`submitblock [job.block, {"version", "time", "nonce"[, "extranonce"]}]`
(time and nonce are u64). There is no Bitcoin `mining.notify` object:
Bitcoin Stratum firmware (SHA-256d) cannot mine this chain.

`node/src/mining/kheavy.rs` must reproduce `obb_job_vectors.json`
(node/tests/obb_kheavyhash_mining.rs). The node fixes the job fields of each
case (name, height, parents, txids, job); everything else in the file
(`expect`, `shares`) is derived from them by `derive_case` below, and
`obb_job_test.py` recomputes it.

    python3 reference/obb_job.py --check   # the derived fields are what this file derives
    python3 reference/obb_job.py --write   # rewrite them from the job fields
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import gnb_difficulty as d
import obb_merkle as om
import obb_pow

VECTOR_FILE = Path(__file__).with_name("obb_job_vectors.json")
EXTRANONCE_LEN = 8
MERKLE_RULE = "bitcoin-sha256d"
DESCRIPTION = ("ObenBlock kHeavyHash header jobs (docs/OBENBLOCK-MINING.md). Job fields produced by "
               "node/tests/obb_kheavyhash_mining.rs; expect and shares derived from them by reference/obb_job.py "
               "and recomputed by reference/obb_job_test.py. Headers are 88 bytes; block_id is SHA-256d(header), "
               "pow_hash is kHeavyHash(pre_pow_hash, time, nonce).")
# The solutions every case lists: (version bits on top of the job's, seconds
# after the job's time) x nonce.
SHARE_VERSIONS = ((0, 0), (obb_pow.BIP320_VERSION_MASK, 1), (0x0000_2000, 7))
SHARE_NONCES = (0, 1, 2, 0xFFFF_FFFF, 1 << 32, obb_pow.U64_MAX)


def coinbase_txid(coinb1: bytes, extranonce: bytes, coinb2: bytes) -> bytes:
    assert len(extranonce) == EXTRANONCE_LEN
    return obb_pow.sha256d(coinb1 + extranonce + coinb2)


def merkle_root(cb_txid: bytes, branch: list[bytes]) -> bytes:
    return om.fold_branch(cb_txid, branch)


def job_root(job: dict, extranonce: bytes) -> bytes:
    assert job["merkle_root_rule"] == MERKLE_RULE
    txid = coinbase_txid(bytes.fromhex(job["coinb1"]), extranonce, bytes.fromhex(job["coinb2"]))
    return merkle_root(txid, [bytes.fromhex(b) for b in job["merkle_branch"]])


def job_header(job: dict, parents: list[bytes], extranonce: bytes, version: int, time: int, nonce: int) -> bytes:
    """The 88-byte header of `job` (vector / RPC field names) for one solution."""
    return obb_pow.pow_header(version, obb_pow.parents_commitment(parents), job_root(job, extranonce), time,
                              job["bits"], nonce)


def job_pre_pow_hash(job: dict, parents: list[bytes], extranonce: bytes, version: int) -> bytes:
    """What the pool hands a miner (with the time): no time, no nonce."""
    return obb_pow.pre_pow_hash(version, obb_pow.parents_commitment(parents), job_root(job, extranonce), job["bits"])


def solution(job: dict, parents: list[bytes], extranonce: bytes, version: int, time: int, nonce: int) -> dict:
    h = job_header(job, parents, extranonce, version, time, nonce)
    pow_hash = obb_pow.header_pow_hash(h)
    return {"version": version, "time": time, "nonce": nonce, "header": h.hex(),
            "block_id": obb_pow.header_id(h).hex(),
            "pre_pow_hash": job_pre_pow_hash(job, parents, extranonce, version).hex(),
            "pow_hash": pow_hash.hex(),
            "meets_target": obb_pow.meets_target(pow_hash, d.bits_to_target(job["bits"]))}


def derive_case(case: dict) -> dict:
    """`case` with `expect` and `shares` recomputed from its job fields."""
    job = case["job"]
    parents = [bytes.fromhex(p) for p in case["parents"]]
    en = bytes.fromhex(job["extranonce"])
    txid = coinbase_txid(bytes.fromhex(job["coinb1"]), en, bytes.fromhex(job["coinb2"]))
    header = job_header(job, parents, en, job["version"], job["time"], 0)
    out = {k: case[k] for k in ("name", "height", "parents", "txids", "job")}
    out["expect"] = {"coinbase_txid": txid.hex(), "merkle_root": job_root(job, en).hex(), "header": header.hex(),
                     "block_id": obb_pow.header_id(header).hex(),
                     "pre_pow_hash": job_pre_pow_hash(job, parents, en, job["version"]).hex()}
    out["shares"] = [solution(job, parents, en, job["version"] | vbits, job["time"] + dt, nonce)
                     for vbits, dt in SHARE_VERSIONS for nonce in SHARE_NONCES]
    return out


def derive(doc: dict) -> dict:
    out = {k: doc[k] for k in ("extranonce_bytes", "merkle_root_rule", "coinbase_tag", "bip320_mask")}
    out["description"] = DESCRIPTION
    out["cases"] = [derive_case(c) for c in doc["cases"]]
    return out


def render(doc: dict) -> str:
    """serde_json's pretty form of the node's test: sorted keys, two spaces."""
    return json.dumps(derive(doc), indent=2, sort_keys=True) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    args = ap.parse_args()
    text = VECTOR_FILE.read_text()
    want = render(json.loads(text))
    if args.write:
        VECTOR_FILE.write_text(want)
        print(f"wrote {VECTOR_FILE.name}")
        return 0
    if text != want:
        print(f"FAIL: {VECTOR_FILE.name} differs from what its job fields derive (run --write, then the node test)")
        return 1
    print(f"{VECTOR_FILE.name}: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
