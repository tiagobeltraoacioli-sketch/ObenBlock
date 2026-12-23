"""ObenBlock fee base (rule R0) -- executable reference.

docs/MONETARY-POLICY.md, "Fees". ObenBlock only: GnB's minimum fee has no
value part (gnb_validity.py: the size rule alone). Integer arithmetic only.
The Rust implementation (`core::fee_base`, `core::min_fee_at_size`) must
reproduce `obb_fee_base_vectors.json` exactly
(crates/gnb-crypto/tests/obb_fee_base_vectors.rs).

    python3 reference/obb_fee_base.py            # regenerate obb_fee_base_vectors.json
    python3 reference/obb_fee_base.py --check    # CI: the file is what this generates
    python3 reference/obb_fee_base_test.py -v    # the reference's own tests

The rule. A transaction spends coins (script, value) and creates outputs
(script, value). With in(s) the sum of the spent coins whose script is s and
out(s) the sum of the outputs to s,

    fee_base  = sum over every script s with an output of max(0, out(s) - in(s))
    size_fee  = max(10,000, ceil(size_bytes * 2,000 / 1,000))
    value_fee = min(ceil(fee_base * 100 / 10,000), 2^64 - 1)
    min_fee   = max(size_fee, value_fee)

Scripts are compared byte for byte; the order of inputs and outputs does not
matter. Identity: fee_base = (sum over scripts of max(0, in(s) - out(s))) -
fee, where fee = sum of inputs - sum of outputs.

The rule it replaced (2026-12-22, on no launched chain) is kept here as
`fee_base_before_r0`, to state the difference and as the mutant the tests
must tell apart: an output counted unless its script was the script of ANY
spent coin, whatever that coin was worth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

MIN_TX_FEE_SAT = 10_000
MIN_FEE_RATE_SAT_PER_KB = 2_000
PAYMENT_FEE_BPS = 100
U64_MAX = 2**64 - 1
OBB = 100_000_000
DUST = 546

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "obb_fee_base_vectors.json")


def fee_base(spent, outputs) -> int:
    """R0. `spent` and `outputs` are lists of (script: bytes, value: int)."""
    out: dict = {}
    for script, value in outputs:
        out[script] = out.get(script, 0) + value
    put_in = dict.fromkeys(out, 0)
    for script, value in spent:
        if script in put_in:
            put_in[script] += value
    return sum(max(0, out[s] - put_in[s]) for s in out)


def fee_base_before_r0(spent, outputs) -> int:
    """The rule R0 replaced: every output whose script no spent coin has."""
    spent_scripts = {script for script, _ in spent}
    return sum(value for script, value in outputs if script not in spent_scripts)


def size_fee(size_bytes: int) -> int:
    return max(MIN_TX_FEE_SAT, -(-size_bytes * MIN_FEE_RATE_SAT_PER_KB // 1000))


def value_fee(base: int) -> int:
    return min(-(-base * PAYMENT_FEE_BPS // 10_000), U64_MAX)


def min_fee(size_bytes: int, spent, outputs) -> int:
    return max(size_fee(size_bytes), value_fee(fee_base(spent, outputs)))


# ── Named vectors ────────────────────────────────────────────────────────────

def S(tag: int, length: int = 20) -> bytes:
    return bytes([tag]) * length


A, B, C, D, H, PAYEE = S(0x41), S(0x42), S(0x43), S(0x44), S(0x48), S(0x33)
TYPICAL_SIZE = 8_600

NAMED = [
    ("ordinary_payment",
     "10 OBB paid from an address holding 100, the change back to the paying address: 0.1 OBB",
     [(A, 100 * OBB)], [(PAYEE, 10 * OBB), (A, 90 * OBB - 10_000_000)]),
    ("dust_input_trick",
     "the payee adds 546 base units of its own script; before R0 the base was 0 and the size fee enough",
     [(A, 15 * OBB), (B, DUST)], [(B, 10 * OBB + DUST), (A, 5 * OBB - 10_000_000)]),
    ("two_parties_on_the_net",
     "A puts in 10 and gets 4; B puts in 5 and gets 10.94: B gains 5.94",
     [(A, 10 * OBB), (B, 5 * OBB)], [(A, 4 * OBB), (B, 1_094_000_000)]),
    ("third_party_fee_input",
     "a sponsor's coin and its change leave the base at the payment",
     [(A, 20 * OBB), (C, 1 * OBB)], [(PAYEE, 10 * OBB), (A, 10 * OBB), (C, 1 * OBB - 10_000_000)]),
    ("consolidation_of_one_script",
     "three coins of one script into one: nothing is sent to others",
     [(A, 1 * OBB), (A, 2 * OBB), (A, 3 * OBB)], [(A, 6 * OBB - 60_000)]),
    ("merge_of_two_own_scripts",
     "1 OBB moved into the address that holds 10: 1% of what moves",
     [(A, 1 * OBB), (B, 10 * OBB)], [(B, 11 * OBB - 990_100)]),
    ("exchange_sweep",
     "300 OBB of deposits into the hot wallet, which adds a dust coin of its own",
     [(A, 100 * OBB), (B, 100 * OBB), (C, 100 * OBB), (H, DUST)], [(H, 300 * OBB + DUST - 297_029_703)]),
    ("key_rotation",
     "100 OBB to a new key that adds a dust coin of its own",
     [(A, 100 * OBB), (B, DUST)], [(B, 100 * OBB + DUST - 99_009_901)]),
    ("careless_change",
     "10 OBB paid from addresses holding 1 and 100, the change sent to the one that held 1",
     [(A, 1 * OBB), (B, 100 * OBB)], [(PAYEE, 10 * OBB), (A, 91 * OBB - 99_009_901)]),
    ("careful_change",
     "the same payment, each address getting back no more than it put in",
     [(A, 1 * OBB), (B, 100 * OBB)], [(PAYEE, 10 * OBB), (A, 1 * OBB), (B, 90 * OBB - 10_000_000)]),
    ("fresh_change_address",
     "the change of a 10 OBB payment sent to a new address: 1% of the change as well",
     [(A, 100 * OBB)], [(PAYEE, 10 * OBB), (D, 90 * OBB - 99_009_901)]),
    ("largest_values",
     "three outputs of 2^64 - 1 with nothing spent: the base needs more than 64 bits and is exact",
     [], [(A, U64_MAX), (A, U64_MAX), (A, U64_MAX)]),
    ("largest_values_on_both_sides",
     "two coins of 2^64 - 1 against three outputs of 2^64 - 1 to the same script",
     [(A, U64_MAX), (A, U64_MAX)], [(A, U64_MAX), (A, U64_MAX), (A, U64_MAX)]),
]


def named_vectors() -> list:
    rows = []
    for name, note, spent, outputs in NAMED:
        rows.append({
            "name": name,
            "note": note,
            "spent": [[s.hex(), str(v)] for s, v in spent],
            "outputs": [[s.hex(), str(v)] for s, v in outputs],
            "size_bytes": TYPICAL_SIZE,
            "fee_base": str(fee_base(spent, outputs)),
            "fee_base_before_r0": str(fee_base_before_r0(spent, outputs)),
            "min_fee": str(min_fee(TYPICAL_SIZE, spent, outputs)),
        })
    return rows


# ── The exhaustive small domain ──────────────────────────────────────────────

SMALL_SCRIPTS = 3
SMALL_VALUES = 5       # values 0 to 4
SMALL_MAX_COINS = 3    # per side


def multisets(items: int, max_size: int):
    """Every multiset of at most `max_size` items out of `items`, as
    non-decreasing tuples: by size, then lexicographic."""
    def rec(size, start, prefix):
        if size == 0:
            yield prefix
            return
        for i in range(start, items):
            yield from rec(size - 1, i, prefix + (i,))
    for size in range(max_size + 1):
        yield from rec(size, 0, ())


def small_coin(item: int):
    """Item i of the small domain: script i // 5 (one byte), value i % 5."""
    return (bytes([0x41 + item // SMALL_VALUES]), item % SMALL_VALUES)


def exhaustive() -> dict:
    """Every pair (spent multiset, output multiset) of the small domain:
    three scripts, values 0 to 4, at most three coins a side. The digest is
    SHA-256 over the bases, each as 16 bytes little endian, spent outer
    loop, outputs inner loop."""
    sides = [[small_coin(i) for i in m] for m in multisets(SMALL_SCRIPTS * SMALL_VALUES, SMALL_MAX_COINS)]
    h = hashlib.sha256()
    count = differs = 0
    for spent in sides:
        for outputs in sides:
            base = fee_base(spent, outputs)
            h.update(base.to_bytes(16, "little"))
            differs += base != fee_base_before_r0(spent, outputs)
            count += 1
    return {
        "scripts": SMALL_SCRIPTS,
        "values": "0 to 4",
        "max_coins_per_side": SMALL_MAX_COINS,
        "order": "multisets as non-decreasing tuples of item = script * 5 + value, by size then lexicographic; "
                 "spent outer loop, outputs inner loop",
        "count": count,
        "differs_from_the_rule_before_r0": differs,
        "sha256_of_bases_u128_le": h.hexdigest(),
    }


# ── Generated transactions ───────────────────────────────────────────────────

class Xorshift:
    """xorshift64*, the generator the Rust test uses."""

    def __init__(self, seed: int):
        self.s = seed

    def next(self) -> int:
        s = self.s
        s ^= s >> 12
        s ^= (s << 25) & U64_MAX
        s ^= s >> 27
        self.s = s
        return (s * 0x2545F4914F6CDD1D) & U64_MAX


RANDOM_SEED = 0x0BB0_FEE0_BA5E_2026
RANDOM_COUNT = 200_000


def random_tx(rng: Xorshift):
    """Up to four spent coins and one to four outputs over four scripts; a
    value is a 64-bit draw shifted right by 0 to 63 bits."""
    def coin():
        script = bytes([0x41 + rng.next() % 4]) * 20
        shift = rng.next() % 64
        return (script, rng.next() >> shift)
    spent = [coin() for _ in range(rng.next() % 5)]
    outputs = [coin() for _ in range(1 + rng.next() % 4)]
    return spent, outputs


def generated() -> dict:
    rng = Xorshift(RANDOM_SEED)
    h = hashlib.sha256()
    differs = 0
    for _ in range(RANDOM_COUNT):
        spent, outputs = random_tx(rng)
        base = fee_base(spent, outputs)
        h.update(base.to_bytes(16, "little"))
        differs += base != fee_base_before_r0(spent, outputs)
    return {
        "generator": "xorshift64* (shifts 12, 25, 27; multiplier 0x2545F4914F6CDD1D)",
        "seed": hex(RANDOM_SEED),
        "count": RANDOM_COUNT,
        "differs_from_the_rule_before_r0": differs,
        "sha256_of_bases_u128_le": h.hexdigest(),
    }


def generate() -> dict:
    return {
        "rule": "R0: fee_base = sum over every script s with an output of max(0, out(s) - in(s))",
        "constants": {
            "min_tx_fee_sat": MIN_TX_FEE_SAT,
            "min_fee_rate_sat_per_kb": MIN_FEE_RATE_SAT_PER_KB,
            "payment_fee_bps": PAYMENT_FEE_BPS,
        },
        "named": named_vectors(),
        "exhaustive": exhaustive(),
        "generated": generated(),
    }


def encoded() -> bytes:
    return (json.dumps(generate(), indent=1) + "\n").encode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if obb_fee_base_vectors.json differs")
    args = parser.parse_args()
    data = encoded()
    if args.check:
        with open(VECTORS, "rb") as f:
            if f.read() != data:
                sys.exit("obb_fee_base_vectors.json is not what reference/obb_fee_base.py generates")
        print("obb_fee_base_vectors.json: up to date")
        return
    with open(VECTORS, "wb") as f:
        f.write(data)
    print(f"wrote {VECTORS}")


if __name__ == "__main__":
    main()
