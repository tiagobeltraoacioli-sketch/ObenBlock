"""ObenBlock kHeavyHash proof of work -- executable reference specification.

docs/DESIGN-obenblock.md §4. This file is the normative definition of the
88-byte header, the block id, the pre-pow hash, the proof check, chain work,
the pow limits, the launch bits and the slow-start subsidy.
`crates/gnb-smh/src/obb_pow.rs` and
`crates/gnb-crypto/src/core/pow_scheme.rs` must reproduce
`obb_pow_vectors.json` exactly (`crates/gnb-smh/tests/vectors_obb_pow.rs`,
`crates/gnb-crypto/tests/obb_pow_vectors.rs`). kHeavyHash is `kheavyhash.py`
(Kaspa's function, checked against Kaspa's own outputs). Compact bits and
ASERT are GnB's, from `gnb_difficulty.py`, with ObenBlock's anchor and pow
limit.

    pow_header = u32le(version) || parents_commitment || merkle_root
               || u64le(time) || u32le(bits) || u64le(nonce)                88 bytes
    parents_commitment = SHA-256d("OBB-PARENTS-v1" || u32le(n) || parent_0 || ... )
    block_id     = SHA-256d(pow_header)
    pre_pow_hash = SHA-256d("OBB-PREPOW-v1" || u32le(version) || parents_commitment
                            || merkle_root || u32le(bits))
    pow_hash     = kHeavyHash(pre_pow_hash, time, nonce)
    valid       <=> le256(pow_hash) <= target(bits)
    work         = floor(2^256 / (target + 1)), saturating at 2^128 - 1; work(0) = 0

As on Kaspa, the block id and the proof-of-work hash are different values:
the id is SHA-256d of every header field; the proof is Kaspa's kHeavyHash
over the three values a Kaspa miner works on (a 32-byte pre-pow hash, the
64-bit time, the 64-bit nonce). SHA-256d stays the hash of the id and of
every commitment inside the header.

A header is valid iff, in this order: version & ~0x1fffe000 == block version
(bits 13 to 28 are the miner's); its parents are strictly ascending and at
most 256; bits is canonical; target <= pow limit; the proof-of-work hash
meets the target. Time and nonce are full u64 fields, so every header has
exactly one 88-byte form. The expected bits are ASERT (30 s, 2 h) anchored at
the genesis block (height 0, genesis bits, genesis timestamp), clamped to the
pow limit, at every height.
"""

from __future__ import annotations

import hashlib

import gnb_difficulty as d
import kheavyhash as kh

POW_HEADER_LEN = 88
PARENTS_TAG = b"OBB-PARENTS-v1"
PREPOW_TAG = b"OBB-PREPOW-v1"
POW_LIMIT_BITS = 0x1D00FFFF            # mainnet: 2^32 hashes per block
REGTEST_POW_LIMIT_BITS = 0x207FFFFF    # regtest: about two hashes per block
BIP320_VERSION_MASK = 0x1FFFE000
BLOCK_VERSION = 0x20000000
MAX_PARENTS = 256
TARGET_SPACING = d.TARGET_SPACING
HALFLIFE = d.HALFLIFE
LAUNCH_HASHRATE_HPS = 10 ** 12          # 1 TH/s of kHeavyHash
SLOW_START_BLOCKS = 5_760
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def parents_commitment(parents: list[bytes]) -> bytes:
    return sha256d(PARENTS_TAG + len(parents).to_bytes(4, "little") + b"".join(parents))


def check_parents(parents: list[bytes], max_parents: int = MAX_PARENTS) -> str | None:
    """None if canonical, else TooMany / Duplicate / NotSorted."""
    if len(parents) > max_parents:
        return "TooMany"
    for a, b in zip(parents, parents[1:]):
        if a == b:
            return "Duplicate"
        if a > b:
            return "NotSorted"
    return None


def pow_header(version: int, commitment: bytes, merkle_root: bytes, time: int, bits: int, nonce: int) -> bytes:
    assert len(commitment) == 32 and len(merkle_root) == 32
    return (version.to_bytes(4, "little") + commitment + merkle_root + time.to_bytes(8, "little")
            + bits.to_bytes(4, "little") + nonce.to_bytes(8, "little"))


def parse_header(header88: bytes) -> dict:
    """The six fields of a serialized header (every 88-byte string is one)."""
    assert len(header88) == POW_HEADER_LEN
    return {"version": int.from_bytes(header88[0:4], "little"), "parents_commitment": header88[4:36],
            "merkle_root": header88[36:68], "time": int.from_bytes(header88[68:76], "little"),
            "bits": int.from_bytes(header88[76:80], "little"), "nonce": int.from_bytes(header88[80:88], "little")}


def pre_pow_hash(version: int, commitment: bytes, merkle_root: bytes, bits: int) -> bytes:
    """What a miner receives: every header field but the time and the nonce."""
    assert len(commitment) == 32 and len(merkle_root) == 32
    return sha256d(PREPOW_TAG + version.to_bytes(4, "little") + commitment + merkle_root + bits.to_bytes(4, "little"))


def header_id(header88: bytes) -> bytes:
    """Block id: SHA-256d of the 88 bytes. Not the proof-of-work hash."""
    assert len(header88) == POW_HEADER_LEN
    return sha256d(header88)


def header_pre_pow_hash(header88: bytes) -> bytes:
    f = parse_header(header88)
    return pre_pow_hash(f["version"], f["parents_commitment"], f["merkle_root"], f["bits"])


def header_pow_hash(header88: bytes) -> bytes | None:
    """kHeavyHash(pre_pow_hash, time, nonce) of a serialized header; None
    only for an all-zero pre_pow_hash (no proof exists; never valid)."""
    f = parse_header(header88)
    return kh.kheavyhash(header_pre_pow_hash(header88), f["time"], f["nonce"])


def meets_target(pow_hash: bytes | None, target: int) -> bool:
    return pow_hash is not None and target != 0 and int.from_bytes(pow_hash, "little") <= target


def verify_header(header88: bytes) -> bool:
    """The proof of one serialized header against its own bits field (any
    well-formed encoding; canonical bits and the pow limit are check_header's)."""
    bits = int.from_bytes(header88[76:80], "little")
    try:
        target = d.bits_to_target(bits)
    except d.BitsError:
        return False
    return meets_target(header_pow_hash(header88), target)


def version_ok(version: int, block_version: int = BLOCK_VERSION) -> bool:
    return block_version & BIP320_VERSION_MASK == 0 and version & ~BIP320_VERSION_MASK & U32_MAX == block_version


def work(target: int) -> int:
    if target == 0:
        return 0
    return min((1 << 256) // (target + 1), U128_MAX)


def work_from_bits(bits: int) -> int:
    return work(d.bits_to_target_or_zero(bits))


def target_for_hashes(hashrate: int, spacing: int) -> int:
    h = hashrate * spacing
    if h > U128_MAX:
        return 1
    if h <= 1:
        return (1 << 256) - 1
    return max((1 << 256) // h - 1, 1)


LAUNCH_BITS = d.target_to_bits(target_for_hashes(LAUNCH_HASHRATE_HPS, TARGET_SPACING))


def header_bytes(h: dict) -> bytes:
    """The 88 bytes of a DAG header dict (version, parents, merkle_root, timestamp, bits, nonce)."""
    return pow_header(h["version"], parents_commitment(h["parents"]), h["merkle_root"],
                      h["timestamp"], h["bits"], h["nonce"])


def block_id(h: dict) -> bytes:
    """Block id of a DAG header dict: SHA-256d of its 88 bytes."""
    return sha256d(header_bytes(h))


def block_pre_pow_hash(h: dict) -> bytes:
    return pre_pow_hash(h["version"], parents_commitment(h["parents"]), h["merkle_root"], h["bits"])


def block_pow_hash(h: dict) -> bytes | None:
    return kh.kheavyhash(block_pre_pow_hash(h), h["timestamp"], h["nonce"])


def check_header(h: dict, pow_limit_bits: int, block_version: int = BLOCK_VERSION) -> str | None:
    """None if the header passes every proof-of-work rule, else the first
    failing rule (the Rust `PowHeaderError` variant name)."""
    if not version_ok(h["version"], block_version):
        return "Version"
    p = check_parents(h["parents"])
    if p is not None:
        return "Parents:" + p
    if not d.is_canonical_bits(h["bits"]):
        return "BitsNotCanonical"
    target = d.bits_to_target(h["bits"])
    if target > d.bits_to_target(pow_limit_bits):
        return "AbovePowLimit"
    if not meets_target(block_pow_hash(h), target):
        return "InsufficientWork"
    return None


def expected_bits(parent_time: int, height: int, genesis_time: int,
                  genesis_bits: int = LAUNCH_BITS, pow_limit_bits: int = POW_LIMIT_BITS) -> int:
    return d.asert_next_bits(parent_time, height, anchor_height=0, anchor_bits=genesis_bits,
                             anchor_time=genesis_time, pow_limit_bits=pow_limit_bits)


def slow_start_subsidy(full: int, height: int) -> int:
    return full if height >= SLOW_START_BLOCKS else full * height // SLOW_START_BLOCKS
