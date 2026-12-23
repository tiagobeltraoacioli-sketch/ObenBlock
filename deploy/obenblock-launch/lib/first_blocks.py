#!/usr/bin/env python3
"""When do the first ObenBlock mainnet blocks come, for a given hashrate?

    first_blocks.py [--start-delay SECONDS] [--runs N] [--launch-rate RATE]
                    [--marks 1,60,720,3600] [HASHRATE ...]
    first_blocks.py --launch-rate RATE --shift BEFORE:AFTER [--shift ...]
                    [--no-relief] [--at-height N] [--runs N]

HASHRATE in hashes per second, with an optional k/M/G/T/P/E suffix
(default: a table from 412 MH/s, one launch host, to 100 TH/s).
--start-delay is how long after the genesis timestamp the hashrate starts.
--launch-rate is the hashrate the launch bits are sized for (default: the
1,648 MH/s of the code, 0x1c163d43); the bits follow the consensus rule
target_to_bits(floor(2^256 / (rate * 30)) - 1), capped at the pow limit.
--shift BEFORE:AFTER: a chain in step with BEFORE (30 s blocks) whose
hashrate becomes AFTER at once, machines joining or leaving. Printed, as
medians: the time of the first block after the change, and the blocks and
the time until the expected block time at the tip is back within a factor
two of 30 s (15 s to 60 s), with the blocks and the subsidy issued in that
window next to what the 30 s schedule issues in the same time. --no-relief
shows ASERT alone (not what the chain does: the stall relief is consensus).
The model has no network delay: when blocks come faster than they travel,
the block COUNTS stand (ASERT fixes them: 240 blocks ahead of the schedule
per doubling of difficulty) and the times of the first doublings are lower
bounds.

Model (docs/DESIGN-obenblock.md §4.2 and §5.1; consensus code in
crates/gnb-smh/src/stall_relief.rs and the ASERT of gnb_smh::difficulty):
  * ASERT anchored at the genesis with the launch bits 0x1c163d43 (1,648 MH/s,
    the four mining hosts of the launch as measured; difficulty 11.51):
    target(h) = launch * 2^((parent_time - T - 30 (h - 1)) / 7200);
  * stall relief: once a block is 180 s later than its parent its target
    doubles every 1,800 s of lateness, in 60 s steps;
  * both capped at the pow limit 0x1d00ffff (difficulty 1).
The block time a miner stamps is the moment it finds the block (a stratum
proxy and the CPU miner use the current time). Monte Carlo over --runs runs;
medians are printed. The fixed-point details of the consensus code change
the numbers by well under one percent. Standard library only.
"""
import argparse
import math
import random
import statistics

T_BLOCK, HALFLIFE = 30, 7200
GRACE, STEP, RELIEF_HALFLIFE = 180, 60, 1800
LAUNCH_BITS, POW_LIMIT_BITS = 0x1C163D43, 0x1D00FFFF
LAUNCH_WORK = 49_440_020_609                  # sha256d_block_work(0x1c163d43)
LIMIT_WORK = 2 ** 256 // (0xFFFF * 2 ** (8 * (0x1D - 3)) + 1)  # difficulty 1, about 2^32
# Subsidy (core::tokenomics): 720,000 OBB over two first halving intervals,
# under the slow start floor(full * min(h, 5,760) / 5,760).
INITIAL_SUBSIDY_SAT = 720_000 * 10 ** 8 // (2 * 4 * 365 * 2880)
SLOW_START_BLOCKS = 5760
SUFFIX = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18}


def parse_rate(s):
    unit = s[-1] if s[-1] in SUFFIX and not s[-1].isdigit() else ""
    return float(s[:-1] if unit else s) * SUFFIX[unit]


def human(h):
    for u in ("E", "P", "T", "G", "M", "k"):
        if h >= SUFFIX[u]:
            return f"{h / SUFFIX[u]:g} {u}H/s"
    return f"{h:g} H/s"


def dur(s):
    if s < 120:
        return f"{s:.0f} s"
    if s < 7200:
        return f"{s / 60:.0f} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} d"


def bits_to_target(bits):
    exp, mant = bits >> 24, bits & 0x007FFFFF
    return mant >> 8 * (3 - exp) if exp <= 3 else mant << 8 * (exp - 3)


def target_to_bits(target):
    """Bitcoin's compact encoding, mantissa rounded down."""
    size = (target.bit_length() + 7) // 8
    mant = target << 8 * (3 - size) if size <= 3 else target >> 8 * (size - 3)
    if mant & 0x00800000:
        mant >>= 8
        size += 1
    return size << 24 | mant


def work_of_bits(bits):
    return 2 ** 256 // (bits_to_target(bits) + 1)


def bits_for_rate(rate):
    """Genesis bits for `rate` hashes per second at 30 s blocks: the rule of
    core::pow_scheme (target_for_hashes, then the compact encoding), capped
    at the pow limit."""
    hashes = int(rate) * T_BLOCK
    if hashes <= 1:
        return POW_LIMIT_BITS
    bits = target_to_bits(2 ** 256 // hashes - 1)
    return bits if bits_to_target(bits) < bits_to_target(POW_LIMIT_BITS) else POW_LIMIT_BITS


def subsidy_sat(height):
    return INITIAL_SUBSIDY_SAT * min(height, SLOW_START_BLOCKS) // SLOW_START_BLOCKS if height > 0 else 0


def expected_hashes(parent_time, height, now, genesis_time, launch_work=LAUNCH_WORK, relief=True):
    """Work (expected hashes) of a block found at `now` on a parent at height-1."""
    asert = (parent_time - genesis_time - T_BLOCK * (height - 1)) / HALFLIFE
    late = max(0.0, now - parent_time - GRACE)
    eased = math.floor(late / STEP) * STEP / RELIEF_HALFLIFE if relief else 0.0
    return max(LIMIT_WORK, launch_work / 2 ** max(-1000.0, min(1000.0, asert + eased)))


def next_block(rate, parent_time, height, start, genesis_time, launch_work=LAUNCH_WORK, relief=True):
    """Sample the time of the next block (piecewise constant hazard)."""
    need = random.expovariate(1.0)
    t = max(start, parent_time)
    if not relief:
        return t + need * expected_hashes(parent_time, height, parent_time, genesis_time, launch_work, False) / rate
    # Step k covers lateness [k*STEP, (k+1)*STEP) after the grace; k = -1 is
    # the grace period. The hazard is constant inside a step.
    late = t - parent_time - GRACE
    k = -1 if late < 0 else int(late // STEP)
    while True:
        nxt = parent_time + GRACE + (k + 1) * STEP
        span = max(nxt - t, 0.0)
        lam = rate / expected_hashes(parent_time, height, parent_time + GRACE + max(k, 0) * STEP + (0 if k >= 0 else -1), genesis_time, launch_work)
        if lam * span >= need:
            return t + need / lam
        need -= lam * span
        t, k = nxt, k + 1


def simulate(rate, delay, runs, marks, launch_work=LAUNCH_WORK):
    out = {m: [] for m in marks}
    for _ in range(runs):
        parent, h = 0.0, 0
        while h < max(marks):
            h += 1
            parent = next_block(rate, parent, h, delay, 0.0, launch_work)
            if h in out:
                out[h].append(parent)
    return {m: statistics.median(v) for m, v in out.items()}


def shift(launch_rate, before, after, runs, at_height=SLOW_START_BLOCKS, relief=True, max_blocks=100_000):
    """A chain in step with `before` (30 s blocks) whose hashrate becomes
    `after` at once. Medians over `runs` of: the time of the first block
    after the change; the blocks and the seconds until the expected block
    time at the tip (ASERT, no relief) is back between 15 s and 60 s; the
    subsidy of those blocks; and what the 30 s schedule gives in the same
    time. `at_limit` says the chain ended on the pow limit instead (the
    hashrate left is below the limit's 143 MH/s: blocks stay slow)."""
    launch_work = work_of_bits(bits_for_rate(launch_rate))
    # In step with `before`: ASERT exponent log2(launch / work), so the
    # parent of the next block is stamped that many half-lives off schedule.
    e0 = math.log2(launch_work / max(LIMIT_WORK, before * T_BLOCK))
    parent0 = T_BLOCK * (at_height - 1) + e0 * HALFLIFE
    rows = []
    for _ in range(runs):
        parent, h, first, coins, at_limit = parent0, at_height - 1, None, 0, False
        while h - (at_height - 1) < max_blocks:
            work = expected_hashes(parent, h + 1, parent, 0.0, launch_work, False)
            if T_BLOCK / 2 <= work / after <= 2 * T_BLOCK:
                break
            if work <= LIMIT_WORK and work / after > 2 * T_BLOCK:
                at_limit = True
                break
            h += 1
            parent = next_block(after, parent, h, parent0, 0.0, launch_work, relief)
            coins += subsidy_sat(h)
            first = first if first is not None else parent - parent0
        blocks, secs = h - (at_height - 1), parent - parent0
        rows.append((first or 0.0, blocks, secs, coins, at_limit))
    med = lambda i: statistics.median(r[i] for r in rows)
    secs = med(2)
    return {"first": med(0), "blocks": med(1), "secs": secs, "coins_sat": med(3),
            "schedule_blocks": secs / T_BLOCK, "schedule_coins_sat": secs / T_BLOCK * subsidy_sat(at_height),
            "at_limit": any(r[4] for r in rows), "launch_bits": bits_for_rate(launch_rate)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start-delay", type=float, default=0.0)
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--launch-rate", default=None)
    ap.add_argument("--marks", default="1,10,100,1000")
    ap.add_argument("--shift", action="append", default=[], metavar="BEFORE:AFTER")
    ap.add_argument("--no-relief", action="store_true")
    ap.add_argument("--at-height", type=int, default=SLOW_START_BLOCKS)
    ap.add_argument("rates", nargs="*")
    a = ap.parse_args()
    launch_rate = parse_rate(a.launch_rate) if a.launch_rate else None
    launch_bits = bits_for_rate(launch_rate) if launch_rate else LAUNCH_BITS
    launch_work = work_of_bits(launch_bits)
    if a.shift:
        if launch_rate is None:
            ap.error("--shift needs --launch-rate")
        obb = lambda sat: "%.2f OBB" % (sat / 1e8)
        print("launch bits 0x%08x (sized for %s); stall relief %s; subsidy as at height %d"
              % (launch_bits, human(launch_rate), "off (ASERT alone)" if a.no_relief else "on", a.at_height))
        for spec in a.shift:
            before, after = (parse_rate(x) for x in spec.split(":"))
            r = shift(launch_rate, before, after, a.runs, a.at_height, not a.no_relief)
            end = "still on the pow limit (block time stays above 60 s)" if r["at_limit"] else "block time back within 15 s to 60 s"
            print("%s -> %s (x 2^%.1f): first block after %s; %s after %d blocks and %s; issued %s; the 30 s schedule gives %d blocks and %s in that time"
                  % (human(before), human(after), math.log2(after / before), dur(r["first"]), end, r["blocks"],
                     dur(r["secs"]), obb(r["coins_sat"]), r["schedule_blocks"], obb(r["schedule_coins_sat"])))
        return
    rates = [parse_rate(r) for r in a.rates] or [412e6, 824e6, 1.648e9, 3.296e9, 16.48e9, 1e12, 1e14]
    marks = tuple(int(m) for m in a.marks.split(","))
    if launch_rate:
        print("launch bits 0x%08x (sized for %s)" % (launch_bits, human(launch_rate)))
    print("%-12s " % "hashrate" + " ".join("%-10s" % ("block %d" % k) for k in marks) + " (median times after the genesis timestamp)")
    for r in rates:
        m = simulate(r, a.start_delay, a.runs, marks, launch_work)
        print("%-12s " % human(r) + " ".join("%-10s" % dur(m[k]) for k in marks))


if __name__ == "__main__":
    main()
