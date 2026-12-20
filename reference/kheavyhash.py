"""kHeavyHash, Kaspa's proof-of-work function -- executable reference.

ObenBlock's proof of work (`obb_pow.py`) is this function over the three
values a Kaspa miner works on: a 32-byte `pre_pow_hash`, a 64-bit time and a
64-bit nonce. `crates/gnb-smh/src/kheavyhash.rs` must agree with it; both are
checked against outputs of Kaspa's own code
(`crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json`; run this file).

    kheavyhash(pre, time, nonce):
      h1    = cSHAKE256(pre || u64le(time) || 0^32 || u64le(nonce),
                        N = "", S = "ProofOfWorkHash")[0..32]
      M     = matrix(pre)                             64 x 64, entries 0..15
      v     = the 64 nibbles of h1, high nibble first
      p[i]  = (sum_j M[i][j] * v[j]) >> 10            0..14
      h2[i] = h1[i] XOR ((p[2i] << 4) | p[2i+1])      32 bytes
      out   = cSHAKE256(h2, N = "", S = "HeavyHash")[0..32]

    matrix(seed): xoshiro256++ seeded with the four little-endian u64 words of
      seed; each row takes four outputs, sixteen 4-bit entries per output, low
      nibble first; the whole matrix is redrawn until its rank is 64.

The rank is Kaspa's: Gauss-Jordan elimination in IEEE-754 double precision
with threshold 1e-9, in exactly the order of operations below (Python floats
are IEEE doubles). It decides which draw is the matrix, so it is consensus
data and must not be replaced by an exact rank.

The all-zero seed is the fixed point of xoshiro256++ (every draw is the zero
matrix, the search never ends): it has no matrix and `kheavyhash` returns
None for it, which never validates.

Standard library only: hashlib has no cSHAKE, so Keccak-f[1600] and cSHAKE256
(NIST SP 800-185) are written out here.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path

MASK64 = (1 << 64) - 1
RATE = 136  # cSHAKE256: capacity 512
POW_DOMAIN = b"ProofOfWorkHash"
HEAVY_DOMAIN = b"HeavyHash"
KASPA_VECTORS = Path(__file__).resolve().parent.parent / "crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json"

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# Rotation offsets and the lane each lane moves to (rho and pi), lane index x + 5y.
_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
_PI = [(i // 5) + 5 * ((2 * (i % 5) + 3 * (i // 5)) % 5) for i in range(25)]


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64 if n else x


def keccak_f1600(a: list[int]) -> list[int]:
    """Keccak-f[1600] on 25 lanes (index x + 5y)."""
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        dd = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ dd[i % 5] for i in range(25)]
        b = [0] * 25
        for i in range(25):
            b[_PI[i]] = _rotl(a[i], _ROT[i])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & MASK64 & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
             for i in range(25)]
        a[0] ^= rc
    return a


def _left_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, "big")


def _encode_string(s: bytes) -> bytes:
    return _left_encode(8 * len(s)) + s


def _bytepad(x: bytes, w: int) -> bytes:
    z = _left_encode(w) + x
    return z + bytes(-len(z) % w)


def _absorb(state: list[int], block: bytes) -> list[int]:
    for i in range(RATE // 8):
        state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
    return keccak_f1600(state)


@functools.lru_cache(maxsize=None)
def _prefix_state(name: bytes, custom: bytes) -> tuple[int, ...]:
    state = [0] * 25
    prefix = _bytepad(_encode_string(name) + _encode_string(custom), RATE)
    for off in range(0, len(prefix), RATE):
        state = _absorb(state, prefix[off:off + RATE])
    return tuple(state)


def cshake256(data: bytes, out_len: int, name: bytes = b"", custom: bytes = b"") -> bytes:
    """cSHAKE256(X = data, L = 8 * out_len, N = name, S = custom), SP 800-185.
    With N and S both empty it is SHAKE256 (suffix 0x1f instead of 0x04)."""
    if name or custom:
        state, suffix = list(_prefix_state(name, custom)), 0x04
    else:
        state, suffix = [0] * 25, 0x1F
    tail = len(data) % RATE
    for off in range(0, len(data) - tail, RATE):
        state = _absorb(state, data[off:off + RATE])
    last = bytearray(data[len(data) - tail:] + bytes(RATE - tail))
    last[tail] ^= suffix
    last[RATE - 1] ^= 0x80
    state = _absorb(state, bytes(last))
    out = b""
    while True:
        out += b"".join(w.to_bytes(8, "little") for w in state[:RATE // 8])
        if len(out) >= out_len:
            return out[:out_len]
        state = keccak_f1600(state)


class Xoshiro256PlusPlus:
    def __init__(self, seed: bytes):
        assert len(seed) == 32
        self.s = [int.from_bytes(seed[8 * k:8 * k + 8], "little") for k in range(4)]

    def next(self) -> int:
        s = self.s
        res = (s[0] + _rotl((s[0] + s[3]) & MASK64, 23)) & MASK64
        t = (s[1] << 17) & MASK64
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = _rotl(s[3], 45)
        return res


def _draw(gen: Xoshiro256PlusPlus) -> list[list[int]]:
    m = []
    for _ in range(64):
        row = []
        for _ in range(4):
            val = gen.next()
            row.extend((val >> (4 * shift)) & 0x0F for shift in range(16))
        m.append(row)
    return m


def rank(m: list[list[int]]) -> int:
    """Kaspa's float rank (normative; see the module text)."""
    eps = 1e-9
    a = [[float(e) for e in row] for row in m]
    rank_ = 0
    selected = [False] * 64
    for i in range(64):
        j = 0
        while j < 64:
            if not selected[j] and abs(a[j][i]) > eps:
                break
            j += 1
        if j != 64:
            rank_ += 1
            selected[j] = True
            aj = a[j]
            pivot = aj[i]
            for p in range(i + 1, 64):
                aj[p] /= pivot
            for k in range(64):
                ak = a[k]
                f = ak[i]
                if k != j and abs(f) > eps:
                    for p in range(i + 1, 64):
                        ak[p] -= aj[p] * f
    return rank_


@functools.lru_cache(maxsize=1024)
def matrix(pre_pow_hash: bytes) -> tuple[tuple[int, ...], ...] | None:
    """The first full-rank draw of the seed's stream; None for the zero seed."""
    if pre_pow_hash == bytes(32):
        return None
    gen = Xoshiro256PlusPlus(pre_pow_hash)
    while True:
        m = _draw(gen)
        if rank(m) == 64:
            return tuple(tuple(r) for r in m)


def heavy_hash(m, h1: bytes) -> bytes:
    v = []
    for b in h1:
        v += [b >> 4, b & 0x0F]
    h2 = bytearray(32)
    for i in range(32):
        s1 = sum(e * x for e, x in zip(m[2 * i], v))
        s2 = sum(e * x for e, x in zip(m[2 * i + 1], v))
        h2[i] = h1[i] ^ (((s1 >> 10) << 4) | (s2 >> 10))
    return cshake256(bytes(h2), 32, custom=HEAVY_DOMAIN)


def kheavyhash(pre_pow_hash: bytes, timestamp: int, nonce: int) -> bytes | None:
    """kHeavyHash(pre_pow_hash, timestamp, nonce) as 32 raw bytes (compared as
    a little-endian integer); None for the all-zero pre_pow_hash."""
    assert len(pre_pow_hash) == 32 and 0 <= timestamp <= MASK64 and 0 <= nonce <= MASK64
    m = matrix(pre_pow_hash)
    if m is None:
        return None
    h1 = cshake256(pre_pow_hash + timestamp.to_bytes(8, "little") + bytes(32) + nonce.to_bytes(8, "little"),
                   32, custom=POW_DOMAIN)
    return heavy_hash(m, h1)


def kaspa_vectors() -> list[dict]:
    """The known answers produced by Kaspa's code, as dicts of
    pre_pow_hash / timestamp / nonce / pow_hash (bytes and ints)."""
    doc = json.loads(KASPA_VECTORS.read_text())
    cases = doc["cases"] if isinstance(doc, dict) else doc
    out = []
    for c in cases:
        out.append({"pre_pow_hash": bytes.fromhex(c["pre_pow_hash"]), "timestamp": int(c["timestamp"]),
                    "nonce": int(c["nonce"]), "pow_hash": bytes.fromhex(c["pow_hash"])})
    return out


def self_test() -> int:
    import hashlib

    # The sponge against hashlib where hashlib has the function (SHAKE256).
    for n in (0, 1, 32, 80, 135, 136, 137, 272, 500):
        msg = bytes((7 * i + n) & 0xFF for i in range(n))
        assert cshake256(msg, 96) == hashlib.shake_256(msg).digest(96), n
    # cSHAKE256 sample #3 of NIST SP 800-185.
    assert cshake256(bytes.fromhex("00010203"), 64, custom=b"Email Signature").hex() == (
        "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1"
        "64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c")
    assert kheavyhash(bytes(32), 1, 0) is None
    vectors = kaspa_vectors()
    for c in vectors:
        got = kheavyhash(c["pre_pow_hash"], c["timestamp"], c["nonce"])
        assert got == c["pow_hash"], (c, got.hex())
    return len(vectors)


if __name__ == "__main__":
    print(f"kheavyhash ok: {self_test()} Kaspa known answers reproduced")
