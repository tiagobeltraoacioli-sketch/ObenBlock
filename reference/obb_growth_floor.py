"""The floor of the growth cap, taken over the weight window -- executable
reference of ONE change to the base rule of reference/obb_growth_cap.py.

    python3 -I reference/obb_growth_floor.py            # regenerate obb_growth_floor_vectors.json
    python3 -I reference/obb_growth_floor.py --check    # the file is what this generates
    python3 -I reference/obb_growth_floor.py --limits   # what the rule does not fix, as a table
    python3 -I reference/obb_growth_floor.py --genesis  # regenerate obb_growth_floor_genesis_vectors.json (64, 64)
    python3 -I reference/obb_growth_floor.py --genesis --check
    python3 -I reference/obb_growth_floor_test.py -v

It needs obb_growth_cap.py and gnb_difficulty.py beside it and nothing else:
no fast tier, no new key format. It stands on the finality layer as it is.

THE RULE AS BUILT (obb_growth_cap.advance; Rust growth_cap.rs,
CapLedger::advance_traced). The step that builds C_x credits epoch n = x - 2
under the budget G = max(floor(W / growth_div), G_min(n)), and

    G_min(n) = floor(epoch_len * 16 * share_work(b_n) / g_min_div)

with b_n the bits of the first block of epoch n: THE EPOCH BEING CREDITED.
A miner that raises the difficulty raises its own floor. W was earned at the
old bits; the floor is priced at the new ones.

THE RULE (one line changes):

    G_min(n) = min over m in max(0, n - window_epochs + 1) ..= n of
               floor(epoch_len * 16 * share_work(b_m) / g_min_div)

saturating at 2^128 - 1 exactly as before, and 0 when the first-block bits
of any epoch of that range are not known to the state. The range is the
weight window of C_x: the `window_epochs` epochs that end at n, fewer while
the chain is younger. b_m is what it was: the bits of the first block of
epoch m on the selected chain that has a PoWit state (for m = 0 the block at
height 1). Everything else of the cap is untouched: W, renewal first, the
pro-rata cut, the credits, the exclusions, the 256-bit intermediates.

share_work is monotonic in the target and the division is a floor of a
monotonic expression, so the minimum of the floors is the floor at the bits
of lowest share work (`floor_bits`). Two different bits with one share work
give one G_min: only the value is consensus.

For every history, G_min under this rule is at most G_min as built (the
range contains n). The budget never grows by the change: nothing that the
cap refuses today is admitted by it.

What the state must keep: the first-block bits of the last `window_epochs`
epochs below the ledger's epoch, where today it keeps two
(CapState::prune). The next step, x = ledger.epoch + 1, reads the epochs
ledger.epoch - window_epochs ..= ledger.epoch - 1.

THE GENESIS FORM (ruled 2026-12-22). The window form above has a defect of
its own, measured here (`late_entrant`, tests `TheFirstWindow`): it holds
honest weight down for `window_epochs` after a rise of the difficulty, and
when the easy epochs leave the range the floor jumps to the difficulty of
the day, several times W in one step. The genesis takes the form that never
rises:

    G_min(n) = min over m in 0 ..= n of floor(epoch_len * 16 * share_work(b_m) / g_min_div)
             = min(G_min(n - 1), floor(epoch_len * 16 * share_work(b_n) / g_min_div))

with G_min(-1) = 2^128 - 1 (no epoch yet). One value of state, the running
minimum; `first_bits` and its pruning stay as built. It is at most the
window form, which is at most the rule as built, for every history. An epoch
whose bits are not known gives 0, as built, and the minimum is 0 from then
on. rule = "since_block_0" below; `obb_growth_floor_genesis_vectors.json` is
cut under it at the genesis constants (64, 64).

The constants are the second half and are a decision, not a repair:
growth_div (64 as built) and g_min_div (8 as built). Both are fields of the
PoCI parameters and so of every configuration id. `limits()` gives the
numbers for the four combinations of 64 or 128 with 8 or 64.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gnb_difficulty as gd  # noqa: E402
import obb_growth_cap as gcap  # noqa: E402

try:                                # only the limits of the genesis form read the stall relief
    import obb_liveness as live  # noqa: E402
except ImportError:                 # pragma: no cover
    live = None

VECTOR_FILE = Path(__file__).with_name("obb_growth_floor_vectors.json")
FORMAT = "obenblock-growth-floor/1"

AS_BUILT = (64, 8)                 # growth_div, g_min_div at 4054995
RECOMMENDED = (128, 64)            # docs/DESIGN-obenblock-confirmations.md section 5.1
GENESIS = (64, 64)                 # ruled for the genesis on 2026-12-22: growth divisor as built, floor divisor 64
GENESIS_VECTOR_FILE = Path(__file__).with_name("obb_growth_floor_genesis_vectors.json")
GENESIS_FORMAT = "obenblock-growth-floor-genesis/1"
CONSTANTS = ((64, 8), (64, 64), (128, 8), (128, 64))


# ── The rule ─────────────────────────────────────────────────────────────────

def floor_range(n: int, window_epochs: int) -> range:
    """The epochs whose first blocks price G_min(n): the weight window that ends at n."""
    return range(max(0, n - window_epochs + 1), n + 1)


def floor_bits(first_block_bits: dict, n: int, window_epochs: int):
    """(epoch, bits) with the lowest share work among the first blocks of
    `floor_range`; the earliest epoch on a tie (the value of G_min does not
    depend on the tie). None when the bits of an epoch of the range are not
    known: G_min(n) is then 0."""
    best = None
    for m in floor_range(n, window_epochs):
        if m not in first_block_bits:
            return None
        w = gcap.share_work(first_block_bits[m])
        if best is None or w < best[0]:
            best = (w, m, first_block_bits[m])
    return None if best is None else (best[1], best[2])


def g_min_value(epoch_len: int, bits: int, g_min_div: int) -> int:
    """obb_growth_cap.g_min with the divisor as an argument (Rust: g_min_with)."""
    return min(epoch_len * gcap.MAX_SHARES_PER_BLOCK * gcap.share_work(bits) // g_min_div, gcap.U128_MAX)


def g_min_window(epoch_len: int, first_block_bits: dict, n: int, window_epochs: int, g_min_div: int) -> int:
    """THE RULE: G_min(n) over the weight window."""
    fb = floor_bits(first_block_bits, n, window_epochs)
    return 0 if fb is None else g_min_value(epoch_len, fb[1], g_min_div)


def g_min_since_block_0(epoch_len: int, first_block_bits: dict, n: int, g_min_div: int) -> int:
    """THE RULE FOR THE GENESIS (2026-12-22, after the first window was measured): the minimum over
    every epoch 0 ..= n, not over the last `window_epochs`. As a recurrence, which is how a node keeps
    it: G_min(n) = min(G_min(n - 1), floor(epoch_len * 16 * share_work(b_n) / g_min_div)), one value
    of state. The floor never rises: see `late_entrant` for what a floor that rises 112 epochs after
    the difficulty does."""
    return g_min_window(epoch_len, first_block_bits, n, n + 1, g_min_div)


def g_min_by(rule: str, epoch_len: int, first_block_bits: dict, n: int, window_epochs: int, g_min_div: int) -> int:
    if rule == "window":
        return g_min_window(epoch_len, first_block_bits, n, window_epochs, g_min_div)
    if rule == "since_block_0":
        return g_min_since_block_0(epoch_len, first_block_bits, n, g_min_div)
    assert rule == "as_built", rule
    return g_min_as_built(epoch_len, first_block_bits, n, g_min_div)


def running_minimum(state: int, epoch_len: int, bits_of_n, g_min_div: int) -> int:
    """The genesis form as a node keeps it. `state` is G_min(n - 1), 2^128 - 1
    before the first step; `bits_of_n` the first-block bits of the epoch this
    step credits, None when the state does not know them. Returns G_min(n):
    the budget's floor of this step and the state for the next."""
    here = 0 if bits_of_n is None else g_min_value(epoch_len, bits_of_n, g_min_div)
    return min(state, here)


def g_min_as_built(epoch_len: int, first_block_bits: dict, n: int, g_min_div: int) -> int:
    """The rule at 4054995: the bits of epoch n alone (0 when not known, as the Rust has it)."""
    return g_min_value(epoch_len, first_block_bits[n], g_min_div) if n in first_block_bits else 0


@contextlib.contextmanager
def _growth_div(div: int):
    """obb_growth_cap.cap_step reads its divisor from the module; this sets it for one call."""
    saved = gcap.GROWTH_DIV
    gcap.GROWTH_DIV = div
    try:
        yield
    finally:
        gcap.GROWTH_DIV = saved


def advance(ledger: dict, history: dict, to_epoch: int, exclusions=(), params=gcap.PARAMS["obenblock"],
            growth_div: int = AS_BUILT[0], g_min_div: int = AS_BUILT[1], rule: str = "window"):
    """obb_growth_cap.advance with the one line changed (rule = "window") or
    as it is (rule = "as_built"), and the two constants as arguments.
    Returns (new ledger, [per-step reports]); a report is None for x < 2."""
    x0 = ledger["epoch"]
    if to_epoch < x0:
        raise ValueError("the window only moves forward")
    credits = {n: dict(m) for n, m in ledger["credits"].items()}
    weights = gcap.ledger_weights(ledger)
    reports = []
    for x in range(x0 + 1, to_epoch + 1):
        n = x - 2
        o = x - 2 - params["window_epochs"]
        prev_ex = gcap.excluded_at(exclusions, x - 1)
        w_total = 0
        for k, w in weights.items():
            if k not in prev_ex:
                w_total = gcap.sat_add(w_total, w)
        if n < 0:
            reports.append(None)
            continue
        expiring = credits.pop(o, {}) if o >= 0 else {}
        bits = history["first_block_bits"]
        gm = g_min_by(rule, params["epoch_len"], bits, n, params["window_epochs"], g_min_div)        # THE LINE
        with _growth_div(growth_div):
            r = gcap.cap_step(weights, history["share_work"].get(n, {}), expiring, gm, w_total,
                              gcap.excluded_at(exclusions, x))
        if r.credit:
            credits[n] = r.credit
        weights = r.weights
        reports.append(r)
    return {"epoch": to_epoch, "credits": credits}, reports


# ── The reproduction of 2026-12-22, on the normative cap with real bits ──────
# OB-RELAUNCH-INTEGRATION-repro/growth_cap_after_a_hashrate_jump.py: a network launched at CPU difficulty
# has run a full window with six witness keys; a miner with 2^jump times its hashrate joins; the
# difficulty climbs three doublings per epoch, so the first block of the j-th epoch after the arrival is
# 2^min(jump, 3j) harder; the entrant mines those epochs and fills their share slots; the incumbents add
# nothing (their shares are priced out; a miner that leaves their shares out gives the same history).

LAUNCH_BITS = 0x1C21518B                                    # 1.10 GH/s at 30 s a block; assumed before the mainnet bits were ruled (MAINNET_LAUNCH_BITS)
HARDER_LAUNCH_BITS = 0x1C0E18A7                             # 2.36 times harder: one share thread finds 63 shares per epoch, not 149
THREAD_HASHES_PER_EPOCH = 14_300_000 * 720 * 30             # one share thread for six hours (the runbook's bench figure)


def harder(bits: int, doublings: int) -> int:
    return gd.target_to_bits(gd.bits_to_target(bits) >> doublings)


def jump_history(jump: int, incumbents_full: bool, epochs: int, launch_bits: int = LAUNCH_BITS,
                 params=gcap.PARAMS["obenblock"], follow_bits: bool = True):
    """(ledger of the epoch before the arrival, history, entrant key, first step)."""
    win, epoch_len = params["window_epochs"], params["epoch_len"]
    sw0 = gcap.share_work(launch_bits)
    honest = [gcap.key("incumbent", i) for i in range(6)]
    entrant = gcap.key("entrant", 0)
    slots = epoch_len * gcap.MAX_SHARES_PER_BLOCK
    per_key = slots * sw0 // len(honest) if incumbents_full else (THREAD_HASHES_PER_EPOCH // sw0) * sw0
    x0 = win + 2
    led = {"epoch": x0 - 1, "credits": {n: {h: per_key for h in honest} for n in range(win)}}
    hist = {"share_work": {}, "first_block_bits": {}}
    for n in range(x0 + epochs):
        j = n - win
        if j < 0:
            hist["first_block_bits"][n], hist["share_work"][n] = launch_bits, {h: per_key for h in honest}
        else:
            b = harder(launch_bits, min(jump, 3 * j)) if follow_bits else launch_bits
            hist["first_block_bits"][n], hist["share_work"][n] = b, {entrant: slots * gcap.share_work(b)}
    return led, hist, entrant, x0


def jump_run(jump: int, incumbents_full: bool, rule: str, growth_div: int, g_min_div: int, epochs: int = 100,
             launch_bits: int = LAUNCH_BITS, follow_bits: bool = True) -> dict:
    """The entrant's part of the weight after each epoch (parts per 10,000)
    and the first epoch with more than 1/3 and more than 2/3 of it."""
    led, hist, entrant, x0 = jump_history(jump, incumbents_full, epochs, launch_bits, follow_bits=follow_bits)
    parts, third, two_thirds, steps = [], None, None, []
    for x in range(x0, x0 + epochs):
        led, (r,) = advance(led, hist, x, (), gcap.PARAMS["obenblock"], growth_div, g_min_div, rule)
        w = gcap.ledger_weights(led)
        tot, ent = sum(w.values()), w.get(entrant, 0)
        parts.append(10_000 * ent // tot)
        steps.append((x, r, ent, tot))
        if third is None and 3 * ent > tot:
            third = x - x0 + 1
        if two_thirds is None and 3 * ent > 2 * tot:
            two_thirds = x - x0 + 1
    return {"parts_per_10000": parts, "third": third, "two_thirds": two_thirds, "steps": steps, "history": hist}


# ── After the first window ───────────────────────────────────────────────────
# The history the window form had not been measured on: honest miners from block 0, every share slot
# full, the difficulty rising right after the launch (three doublings per epoch, `rise` in all), and an
# entrant that takes q_num/q_den of the slots from epoch `arrive` on.

def late_entrant_history(rise: int, arrive: int, q_num: int, q_den: int, epochs: int, launch_bits: int = 0x1C21518B,
                         params=gcap.PARAMS["obenblock"]):
    """(empty ledger at epoch 1, history, the six honest keys, the entrant)."""
    slots = params["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    six = [gcap.key("late", i) for i in range(6)]
    ent = gcap.key("late-entrant", 0)
    bits = {n: harder(launch_bits, min(rise, 3 * n)) for n in range(epochs + 2)}
    work = {}
    for n in range(epochs + 2):
        sw = gcap.share_work(bits[n])
        if n < arrive:
            work[n] = {h: (slots // 6) * sw for h in six}
        else:
            work[n] = {h: (slots * (q_den - q_num) // q_den // 6) * sw for h in six}
            work[n][ent] = (slots * q_num // q_den) * sw
    return {"epoch": 1, "credits": {}}, {"share_work": work, "first_block_bits": bits}, six, ent


def late_entrant(rise: int, arrive: int, q_num: int, q_den: int, rule: str, growth_div: int = 64,
                 g_min_div: int = 64, epochs: int = 260) -> dict:
    """Epochs from `arrive` until the entrant holds more than 1/3 and more
    than 2/3 of the weight, and the largest budget of one step from then on
    as a part of the weight W it is added to (per 1000)."""
    led, hist, _six, ent = late_entrant_history(rise, arrive, q_num, q_den, epochs)
    third = two = None
    worst = e = tot = 0
    for x in range(2, epochs + 1):
        led, (r,) = advance(led, hist, x, (), gcap.PARAMS["obenblock"], growth_div, g_min_div, rule)
        w = gcap.ledger_weights(led)
        tot, e = sum(w.values()), w.get(ent, 0)
        n = x - 2
        if n >= arrive:
            if r.w:
                worst = max(worst, 1000 * r.g // r.w)
            if third is None and 3 * e > tot:
                third = n - arrive + 1
            if two is None and 3 * e > 2 * tot:
                two = n - arrive + 1
    return {"third": third, "two_thirds": two, "largest_budget_per_1000_of_w": worst, "entrant": e, "total": tot}


def late_entrant_table() -> list:
    out = []
    for rise in (3, 6, 15):
        for arrive in (20, 105, 112, 130):
            for q in ((9, 10), (2, 3)):
                row = {"rise_doublings": rise, "entrant_from_epoch": arrive, "entrant_slots": f"{q[0]}/{q[1]}"}
                for rule in ("as_built", "window", "since_block_0"):
                    r = late_entrant(rise, arrive, q[0], q[1], rule)
                    row[rule] = [r["third"], r["two_thirds"]]
                    row[rule + "_largest_budget_per_1000_of_w"] = r["largest_budget_per_1000_of_w"]
                out.append(row)
    return out


# ── The limits of the genesis form, in numbers ───────────────────────────────

def launch_run(fill_num: int, fill_den: int, rule: str = "since_block_0", epochs: int = 700, dip_epoch=None,
               dip_bits=None, launch_bits: int = 0x1C21518B, growth_div: int = 64, g_min_div: int = 64,
               nkeys: int = 6) -> dict:
    """Six honest keys from block 0 that fill fill_num/fill_den of the share
    slots between them, constant bits (but `dip_bits` in the first block of
    `dip_epoch`). Their steady weight is 112 epochs of that work. Returns the
    number of epochs credited when they first hold half of it and all of it,
    and the part of the work of the first 112 epochs that C_113 holds."""
    big = gcap.PARAMS["obenblock"]
    slots = big["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    six = [gcap.key("launch", i) for i in range(nkeys)]
    sw = gcap.share_work(launch_bits)
    per_key = (slots * fill_num // fill_den // nkeys) * sw
    steady = big["window_epochs"] * nkeys * per_key
    bits = {n: (dip_bits if n == dip_epoch else launch_bits) for n in range(epochs + 1)}
    hist = {"share_work": {n: {k: per_key for k in six} for n in range(epochs + 1)}, "first_block_bits": bits}
    led = {"epoch": 1, "credits": {}}
    half = whole = None
    at_113 = None
    for x in range(2, epochs + 1):
        led, _ = advance(led, hist, x, (), big, growth_div, g_min_div, rule)
        tot = sum(gcap.ledger_weights(led).values())
        if half is None and 2 * tot >= steady:
            half = x - 1
        if whole is None and tot >= steady:
            whole = x - 1
            break
        if x == big["window_epochs"] + 1:
            at_113 = 1000 * tot // steady
    return {"epochs_to_half_of_the_steady_weight": half, "epochs_to_the_steady_weight": whole,
            "first_window_credited_per_1000": at_113}


def launch_entrant(times: int, arrive: int, fill_den: int, rule: str = "since_block_0", epochs: int = 200,
                   launch_bits: int = 0x1C21518B, growth_div: int = 64, g_min_div: int = 64, nkeys: int = 6,
                   epoch_0_bits=None) -> list:
    """Six honest keys fill 1/fill_den of the slots from block 0; an entrant
    with `times` their hashrate arrives at epoch `arrive` (it finds `times`
    shares for each of theirs; when the slots do not hold them all, the slots
    are shared in that proportion). Constant bits. [epochs to more than 1/3,
    to more than 2/3]."""
    big = gcap.PARAMS["obenblock"]
    slots = big["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    six = [gcap.key("launch", i) for i in range(nkeys)]
    ent = gcap.key("launch-entrant", 0)
    sw = gcap.share_work(launch_bits)
    honest = slots // fill_den
    work = {}
    for n in range(epochs + 1):
        if n < arrive:
            work[n] = {k: (honest // nkeys) * sw for k in six}
        elif honest * (times + 1) <= slots:
            work[n] = {**{k: (honest // nkeys) * sw for k in six}, ent: honest * times * sw}
        else:
            work[n] = {**{k: (slots // (times + 1) // nkeys) * sw for k in six}, ent: (slots * times // (times + 1)) * sw}
    hist = {"share_work": work, "first_block_bits": {n: launch_bits for n in range(epochs + 1)}}
    if epoch_0_bits is not None:
        hist["first_block_bits"][0] = epoch_0_bits
    led = {"epoch": 1, "credits": {}}
    third = two = None
    for x in range(2, epochs + 1):
        led, _ = advance(led, hist, x, (), big, growth_div, g_min_div, rule)
        w = gcap.ledger_weights(led)
        tot, e = sum(w.values()), w.get(ent, 0)
        n = x - 2
        if n >= arrive:
            if third is None and 3 * e > tot:
                third = n - arrive + 1
            if two is None and 3 * e > 2 * tot:
                two = n - arrive + 1
    return [third, two]


def stall_relief_limit(launch_bits: int = 0x1C21518B) -> dict:
    """How far one late first block of an epoch can lower the floor for ever.
    The stall relief (obb_liveness.relieved_bits: after 180 s without a block
    the target doubles every 1800 s, in steps of 60 s) is clamped to the
    proof-of-work limit, so the floor never falls below the floor at the
    limit's bits."""
    pow_bits = live.OBB_POW_LIMIT_BITS
    at_launch, at_limit = g_min_value(720, launch_bits, 64), g_min_value(720, pow_bits, 64)
    late = live.GRACE_SECS
    while live.relieved_bits(launch_bits, 0, late, pow_bits) != pow_bits:
        late += live.STEP_SECS
    stamp = live.relieved_bits(launch_bits, 0, live.TARGET_SPACING + live.MAX_FUTURE_SECS, pow_bits)
    hour = live.relieved_bits(launch_bits, 0, 3600, pow_bits)
    return {"launch_bits": launch_bits, "pow_limit_bits": pow_bits,
            "g_min_at_the_launch_bits": str(at_launch), "g_min_at_the_pow_limit": str(at_limit),
            "largest_fall_per_1000": 1000 * at_launch // at_limit,
            "seconds_after_its_parent_for_the_whole_fall": late,
            "a_block_one_hour_after_its_parent": {"bits": hour, "fall_per_1000": 1000 * at_launch // g_min_value(720, hour, 64)},
            "a_stamp_at_the_future_limit_alone": {"seconds_after_its_parent": live.TARGET_SPACING + live.MAX_FUTURE_SECS,
                                                  "bits": stamp,
                                                  "fall_per_1000": 1000 * at_launch // g_min_value(720, stamp, 64)}}


def looser_search(cases: int = 400, seed: int = 20261222) -> dict:
    """(d) States in which the genesis form admits a larger part of the
    weight in one step than the window form does in the same history, each
    rule on its own ledger. Random histories on the small parameters (epoch
    20, window 3): bits from four levels, three keys with random work.
    Counted: steps where budget / W is larger under since_block_0; how many
    of those are steps where the floor is its budget (W below growth_div
    floors); how many of the rest are the rounding of floor(W / growth_div)
    on both sides (both budgets are the cap's, and W differs). Also checked
    on every step: the budget and W under since_block_0 are never above
    those under the window form."""
    import random
    rnd = random.Random(seed)
    small = gcap.PARAMS["small"]
    levels = [EASY, POW_LIMIT, harder(POW_LIMIT, 3), harder(POW_LIMIT, 6)]
    keys = [gcap.key("search", i) for i in range(3)]
    steps = looser = looser_floor_bound = rounding = 0
    example = None
    for c in range(cases):
        epochs = rnd.randint(6, 30)
        bits = {n: rnd.choice(levels) for n in range(epochs)}
        work = {}
        for n in range(epochs):
            sw = gcap.share_work(bits[n])
            work[n] = {k: rnd.choice((0, 0, 1, 5, 40, 320)) * sw for k in keys if rnd.random() < 0.8}
        hist = {"share_work": work, "first_block_bits": bits}
        la, lb = gcap.empty_ledger(), gcap.empty_ledger()
        for x in range(2, epochs + 1):
            la, (ra,) = advance(la, hist, x, (), small, 64, 64, "window")
            lb, (rb,) = advance(lb, hist, x, (), small, 64, 64, "since_block_0")
            steps += 1
            assert rb.g <= ra.g and rb.w <= ra.w, (c, x)
            if rb.w and ra.w and rb.g * ra.w > ra.g * rb.w:
                looser += 1
                gm = g_min_since_block_0(small["epoch_len"], bits, x - 2, 64)
                if rb.g == gm and rb.w < 64 * gm:
                    looser_floor_bound += 1
                elif rb.g == rb.w // 64 and ra.g == ra.w // 64:
                    rounding += 1
                elif example is None:
                    example = {"case": c, "x": x}
    return {"histories": cases, "steps": steps, "steps_where_since_block_0_admits_a_larger_part_of_w": looser,
            "of_which_its_floor_is_the_budget": looser_floor_bound,
            "of_which_both_budgets_are_floor_of_w_over_64_and_differ_by_rounding": rounding, "any_other": example}


def censor_prune(growth_div: int = 64, floor_div: int = 64) -> dict:
    """(c) A miner of every block that keeps out the shares of the honest
    witnesses, and the same miner that also keeps out the votes of just under
    a third at a time so that the pruning of the tree removes them (the model
    of OB-BASE-RULE-FIXES 2.4, constant difficulty: the floor does not move,
    so the genesis form changes nothing in it). Steps to more than 1/3, 2/3."""
    window, prune_after, n, c = 112, 4, 336, 10**6

    def run(prune: bool, whole_budget: bool):
        honest, alive, miner = [window * c] * n, [True] * n, 0
        victims, since, third, two = [], None, None, None
        for j in range(1, 201):
            total = sum(honest) + miner
            if prune and victims and j - since >= prune_after:
                v = sum(honest[i] for i in victims)
                if 3 * (total - v) > 2 * total:
                    for i in victims:
                        honest[i], alive[i] = 0, False
                    victims, since = [], None
            g = max(total // growth_div, n * c // floor_div)
            miner += g if whole_budget else min(n * c, g)
            honest = [max(0, w - c) if a else 0 for w, a in zip(honest, alive)]
            total = sum(honest) + miner
            if prune and not victims:
                acc, pick = 0, []
                for i in range(n):
                    if alive[i] and honest[i] > 0 and 3 * (acc + honest[i]) < total:
                        acc += honest[i]
                        pick.append(i)
                victims, since = pick, j
            if third is None and 3 * miner > total:
                third = j
            if two is None and 3 * miner > 2 * total:
                two = j
        return [third, two]
    return {"shares_kept_out_work_above_the_budget": run(False, True),
            "shares_and_votes_kept_out_work_above_the_budget": run(True, True),
            "shares_kept_out_difficulty_unmoved": run(False, False),
            "shares_and_votes_kept_out_difficulty_unmoved": run(True, False)}


def genesis_limits() -> dict:
    """What the genesis form (running minimum since block 0, constants
    (64, 64)) does not fix. Epochs are six hours."""
    pow_bits = live.OBB_POW_LIMIT_BITS
    row = next(r for r in limits() if (r["growth_div"], r["g_min_div"]) == GENESIS)
    jumps = {}
    for label, full in (("one_thread", False), ("slots_full", True)):
        r = jump_run(15, full, "since_block_0", *GENESIS, epochs=160)
        jumps[f"cpu_{label}_since_block_0"] = [r["third"], r["two_thirds"]]
    r = jump_run(15, False, "since_block_0", *GENESIS, epochs=160, launch_bits=HARDER_LAUNCH_BITS)
    jumps["cpu_one_thread_since_block_0_at_harder_launch_bits"] = [r["third"], r["two_thirds"]]
    dips = []
    for fill in ((1, 1), (1, 16)):
        for dip in (None, 1, 8, 32):
            lr = launch_run(fill[0], fill[1], dip_epoch=dip, dip_bits=pow_bits)
            dips.append({"slots_filled": f"{fill[0]}/{fill[1]}", "first_block_at_the_pow_limit_in_epoch": dip, **lr})
    return {
        "a_one_late_first_block": {**stall_relief_limit(), "cost_at_the_launch": dips},
        "b_the_launch": {"every_slot_filled": launch_run(1, 1), "one_sixteenth_of_the_slots_filled": launch_run(1, 16),
                         "one_share_thread_per_key": launch_run(149 * 6, 720 * 16)},
        "c_entrants": {
            "cap_alone_incumbents_renew": row["cap_alone_incumbents_renew"],
            "cap_alone_incumbents_add_nothing": row["cap_alone_incumbents_add_nothing"],
            "cpu_one_thread_as_built": row["cpu_one_thread_as_built"], "cpu_slots_full_as_built": row["cpu_slots_full_as_built"],
            **jumps,
            "after_a_rise_of_2^15_entrant_with_9/10_of_the_slots_from_epoch_112": {
                rule: [late_entrant(15, 112, 9, 10, rule)[k] for k in ("third", "two_thirds")]
                for rule in ("as_built", "window", "since_block_0")},
            "at_the_launch_entrant_with_9_times_the_honest_hashrate_from_epoch_5": {
                "every_slot_filled": launch_entrant(9, 5, 1), "one_sixteenth_of_the_slots_filled": launch_entrant(9, 5, 16)},
            "censoring_miner": censor_prune(*GENESIS)},
        "d_looser_than_the_window_form": looser_search(),
    }


# ── What the rule does not fix ───────────────────────────────────────────────

def cap_alone(growth_div: int, num: int, den: int, incumbents_renew: bool, window: int = 112) -> int | None:
    """The cap without its floor: epochs until an entrant that is admitted
    the whole budget floor(W / growth_div) every epoch holds strictly more
    than num/den of W. incumbents_renew: the incumbents keep mining shares
    and renew what expires; otherwise they add nothing (their shares are
    priced out by the difficulty, or the miner leaves them out) and their
    weight expires over the window."""
    h0 = window * 10**12
    a = 0
    for t in range(1, 40 * window):
        h = h0 if incumbents_renew else h0 * max(0, window - (t - 1)) // window
        a += (h + a) // growth_div
        h_now = h0 if incumbents_renew else h0 * max(0, window - t) // window
        if den * a > num * (a + h_now):
            return t
    return None


def limits() -> list:
    """Epochs (6 hours each) until one entrant holds more than 1/3 and more
    than 2/3 of the finality weight, for the four pairs of constants.
    `cap_alone_*`: the cap without any floor. `cpu_*`: the reproduction on
    the normative cap with real bits (launch bits 0x1c21518b, six witness
    keys, a jump of 2^15), the incumbents with one share thread each or with
    every slot full; as built, and with the floor over the window."""
    out = []
    for gdiv, mdiv in CONSTANTS:
        row = {"growth_div": gdiv, "g_min_div": mdiv,
               "cap_alone_incumbents_renew": [cap_alone(gdiv, 1, 3, True), cap_alone(gdiv, 2, 3, True)],
               "cap_alone_incumbents_add_nothing": [cap_alone(gdiv, 1, 3, False), cap_alone(gdiv, 2, 3, False)]}
        for label, full in (("one_thread", False), ("slots_full", True)):
            for rule in ("as_built", "window"):
                r = jump_run(15, full, rule, gdiv, mdiv, epochs=160)
                row[f"cpu_{label}_{rule}"] = [r["third"], r["two_thirds"]]
        r = jump_run(15, False, "window", gdiv, mdiv, epochs=160, launch_bits=HARDER_LAUNCH_BITS)
        row["cpu_one_thread_window_at_harder_launch_bits"] = [r["third"], r["two_thirds"]]
        out.append(row)
    return out


def limits_md(rows: list) -> str:
    cell = lambda v: "%s, %s" % tuple("never" if x is None else str(x) for x in v)  # noqa: E731
    head = ("| W / | floor 1/ | cap alone, incumbents renew | cap alone, incumbents add nothing | CPU network, one thread each: "
            "as built | with the rule | the same at launch bits 0x1c0e18a7, with the rule | CPU network, slots full: as built | "
            "with the rule |")
    lines = [head, "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        lines.append("| %d | %d | %s | %s | %s | %s | %s | %s | %s |" % (
            r["growth_div"], r["g_min_div"], cell(r["cap_alone_incumbents_renew"]),
            cell(r["cap_alone_incumbents_add_nothing"]), cell(r["cpu_one_thread_as_built"]),
            cell(r["cpu_one_thread_window"]), cell(r["cpu_one_thread_window_at_harder_launch_bits"]),
            cell(r["cpu_slots_full_as_built"]), cell(r["cpu_slots_full_window"])))
    return "\n".join(lines)


# ── Vectors ──────────────────────────────────────────────────────────────────

EASY = gcap.EASY_BITS              # share work 1
POW_LIMIT = gcap.POW_LIMIT_BITS
MALFORMED = 0x1D80FFFF             # the sign bit of the compact form: share work 0
SATURATING = 0x03000001            # share work 2^128 - 1


FLOOR_CASE_BITS: dict = {}          # name -> the whole recipe of first-block bits (floor_cases fills it)


def floor_cases() -> list:
    """One G_min each: the range, the youngest chain, a jump, a fall, a dip, the edges of the window, bits that are missing."""
    b0 = LAUNCH_BITS
    cases = [
        ("first_epoch", 720, 112, {0: b0}, 0),
        ("young_chain_rising", 720, 112, {m: harder(b0, m) for m in range(6)}, 5),
        ("full_window_constant", 720, 112, {m: b0 for m in range(200)}, 150),
        ("jump_inside_the_window", 720, 112, {m: (b0 if m < 112 else harder(b0, min(15, 3 * (m - 111)))) for m in range(130)}, 120),
        ("old_bits_in_the_last_epoch_of_the_range", 720, 112, {m: (b0 if m <= 10 else harder(b0, 9)) for m in range(130)}, 121),
        ("old_bits_one_epoch_outside_the_range", 720, 112, {m: (b0 if m <= 10 else harder(b0, 9)) for m in range(130)}, 122),
        ("falling_difficulty_the_newest_is_lowest", 720, 112, {m: (harder(b0, 9) if m < 120 else b0) for m in range(130)}, 125),
        ("a_dip_of_one_epoch_holds", 720, 112, {m: (b0 if m == 40 else harder(b0, 3)) for m in range(160)}, 151),
        ("a_dip_of_one_epoch_has_left", 720, 112, {m: (b0 if m == 40 else harder(b0, 3)) for m in range(160)}, 152),
        ("bits_of_one_epoch_not_known", 720, 112, {m: b0 for m in range(130) if m != 77}, 125),
        ("the_unknown_epoch_is_outside_the_range", 720, 112, {m: b0 for m in range(250) if m != 77}, 189),
        ("malformed_bits_in_the_window", 720, 112, {m: (MALFORMED if m == 50 else b0) for m in range(130)}, 125),
        ("saturation", 720, 112, {m: SATURATING for m in range(4)}, 3),
        ("small_window_edge_in", 20, 3, {0: EASY, 1: POW_LIMIT, 2: POW_LIMIT, 3: POW_LIMIT}, 2),
        ("small_window_edge_out", 20, 3, {0: EASY, 1: POW_LIMIT, 2: POW_LIMIT, 3: POW_LIMIT}, 3),
        ("pow_limit_and_easy", 20, 3, {0: POW_LIMIT, 1: EASY, 2: POW_LIMIT}, 2),
    ]
    out = []
    for name, epoch_len, win, bits, n in cases:
        FLOOR_CASE_BITS[name] = bits
        fb = floor_bits(bits, n, win)
        rng = floor_range(n, win)
        row = {"name": name, "epoch_len": epoch_len, "window_epochs": win, "n": n,
               "range": [rng.start, rng.stop - 1],
               "first_block_bits": {str(m): b for m, b in sorted(bits.items()) if rng.start <= m <= n},
               "floor_epoch": None if fb is None else fb[0], "floor_bits": None if fb is None else fb[1]}
        for mdiv in (8, 64):
            row[f"g_min_div_{mdiv}"] = str(g_min_window(epoch_len, bits, n, win, mdiv))
            row[f"as_built_div_{mdiv}"] = str(g_min_as_built(epoch_len, bits, n, mdiv))
        out.append(row)
    return out


def _small_history() -> tuple:
    """Three keys on the small parameters (epoch 20, window 3), bits that
    rise, fall and rise again: every step has another floor epoch."""
    a, b, c = (gcap.key("floor", i) for i in range(3))
    bits = {0: EASY, 1: EASY, 2: POW_LIMIT, 3: POW_LIMIT, 4: harder(POW_LIMIT, 4), 5: harder(POW_LIMIT, 4),
            6: POW_LIMIT, 7: harder(POW_LIMIT, 2), 8: harder(POW_LIMIT, 2), 9: harder(POW_LIMIT, 2)}
    sw = {n: gcap.share_work(bits[n]) for n in bits}
    work = {0: {a: 40}, 1: {a: 40, b: 3}, 2: {a: 2 * sw[2], c: 300 * sw[2]}, 3: {b: 5 * sw[3], c: 320 * sw[3]},
            4: {c: 320 * sw[4]}, 5: {a: sw[5], c: 320 * sw[5]}, 6: {a: 7 * sw[6], b: 9 * sw[6]},
            7: {a: 3 * sw[7], b: 3 * sw[7], c: 100 * sw[7]}, 8: {c: 320 * sw[8]}, 9: {a: sw[9]}}
    return (a, b, c), {"share_work": work, "first_block_bits": bits}


def _report_json(x: int, r, hist: dict, params: dict, mdiv: int, rule: str = "window") -> dict:
    n = x - 2
    fb = floor_bits(hist["first_block_bits"], n, n + 1 if rule == "since_block_0" else params["window_epochs"])
    return {"x": x, "n": n, "floor_epoch": None if fb is None else fb[0], "floor_bits": None if fb is None else fb[1],
            "g_min": str(g_min_by(rule, params["epoch_len"], hist["first_block_bits"], n, params["window_epochs"], mdiv)),
            "g_min_as_built": str(g_min_as_built(params["epoch_len"], hist["first_block_bits"], n, mdiv)),
            **gcap.step_json(r)}


def advance_cases(pairs=(AS_BUILT, RECOMMENDED), rule: str = "window") -> list:
    """Whole handoffs. `small_*`: the small parameters, every credit shown,
    one step at a time and one handoff over several epochs (the same
    ledger). `jump_*`: the reproduction, the first twelve steps and the
    epochs to one third and two thirds."""
    out = []
    small = gcap.PARAMS["small"]
    _keys, hist = _small_history()
    hist_json = {"share_work": {str(n): gcap.kmap(m) for n, m in sorted(hist["share_work"].items())},
                 "first_block_bits": {str(n): b for n, b in sorted(hist["first_block_bits"].items())}}
    for gdiv, mdiv in pairs:
        led, steps = gcap.empty_ledger(), []
        for x in range(2, 12):
            led, (r,) = advance(led, hist, x, (), small, gdiv, mdiv, rule)
            steps.append({**_report_json(x, r, hist, small, mdiv, rule),
                          "ledger_credits": {str(n): gcap.kmap(m) for n, m in sorted(led["credits"].items())},
                          "configuration": [[k, str(w)] for k, w in gcap.configuration(led)]})
        at_once, _ = advance(gcap.empty_ledger(), hist, 11, (), small, gdiv, mdiv, rule)
        assert at_once == led, "a handoff over several epochs is the steps in order"
        mid, _ = advance(gcap.empty_ledger(), hist, 6, (), small, gdiv, mdiv, rule)
        skip, _ = advance(mid, hist, 11, (), small, gdiv, mdiv, rule)
        assert skip == led
        out.append({"name": f"small_w{gdiv}_floor{mdiv}", "params": "small", "epoch_len": small["epoch_len"],
                    "window_epochs": small["window_epochs"], "growth_div": gdiv, "g_min_div": mdiv,
                    "history": hist_json, "from": {"epoch": 1, "credits": {}}, "steps": steps,
                    "one_handoff_from_1_to_11_gives_the_last_ledger": True})
    big = gcap.PARAMS["obenblock"]
    for gdiv, mdiv in pairs:
        for jump, full in ((15, False), (15, True), (27, True)):
            r = jump_run(jump, full, rule, gdiv, mdiv, epochs=100)
            built = jump_run(jump, full, "as_built", gdiv, mdiv, epochs=100)
            hist2 = r["history"]
            sw0 = gcap.share_work(LAUNCH_BITS)
            led0, _h, entrant, x0 = jump_history(jump, full, 100)
            per_key = next(iter(led0["credits"][0].values()))
            steps = []
            for x, rep, ent, tot in r["steps"][:12]:
                j = _report_json(x, rep, hist2, big, mdiv, rule)
                steps.append({k: j[k] for k in ("x", "n", "floor_epoch", "floor_bits", "g_min", "g_min_as_built", "w", "g",
                                                "sum_x", "admitted")}
                             | {"first_block_bits_of_n": hist2["first_block_bits"][x - 2],
                                "entrant_weight": str(ent), "total_weight": str(tot)})
            out.append({"name": f"jump_2^{jump}_{'slots_full' if full else 'one_thread'}_w{gdiv}_floor{mdiv}",
                        "params": "obenblock", "epoch_len": big["epoch_len"], "window_epochs": big["window_epochs"],
                        "growth_div": gdiv, "g_min_div": mdiv, "launch_bits": LAUNCH_BITS, "jump_doublings": jump,
                        "incumbent_keys": [gcap.key("incumbent", i).hex() for i in range(6)], "entrant_key": entrant.hex(),
                        "incumbent_credit_per_key_and_epoch": str(per_key),
                        "incumbent_shares_per_key_and_epoch": per_key // sw0,
                        "window_epochs_credited_before": [0, big["window_epochs"] - 1], "first_step_x": x0,
                        "entrant_work_of_epoch_n": "720 * 16 * share_work(first-block bits of n)",
                        "first_block_bits_from_the_arrival": "launch bits made harder by min(jump, 3 * j) doublings, "
                                                             "j = n - 112 = 0, 1, 2, ...",
                        "steps": steps,
                        "entrant_parts_per_10000_after_epochs_1_to_100": r["parts_per_10000"],
                        "epochs_to_more_than_one_third": r["third"], "epochs_to_more_than_two_thirds": r["two_thirds"],
                        "as_built_epochs_to_more_than_one_third": built["third"],
                        "as_built_epochs_to_more_than_two_thirds": built["two_thirds"]})
    return out


# ── The genesis constants (64, 64) on the mainnet parameters ─────────────────

def _run_steps(hist: dict, first_x: int, last_x: int, show, ledger=None, exclusions=(), keys=(), rule="since_block_0") -> list:
    """Every step from the ledger (empty at epoch 1 by default) to last_x,
    one at a time; the rows of the steps in `show` (a set of x)."""
    big = gcap.PARAMS["obenblock"]
    led = ledger or {"epoch": 1, "credits": {}}
    rows = []
    for x in range(first_x, last_x + 1):
        led, (r,) = advance(led, hist, x, exclusions, big, *GENESIS, rule)
        if x in show:
            j = _report_json(x, r, hist, big, GENESIS[1], rule)
            w = gcap.ledger_weights(led)
            row = {k: j[k] for k in ("x", "n", "floor_epoch", "floor_bits", "g_min", "g_min_as_built", "w", "g", "sum_x",
                                     "admitted", "dropped")}
            row["first_block_bits_of_n"] = hist["first_block_bits"].get(x - 2)
            row["total_weight"] = str(sum(w.values()))
            row["weights"] = {k.hex(): str(w.get(k, 0)) for k in keys}
            rows.append(row)
    at_once, _ = advance(ledger or {"epoch": 1, "credits": {}}, hist, last_x, exclusions, big, *GENESIS, rule)
    assert at_once == led, "a handoff over several epochs is the steps in order"
    return rows


def genesis_cases() -> list:
    """Whole chains from block 0 on the mainnet parameters at (64, 64): what
    the review of the Rust asks about by name. Every history is a recipe (the
    file would hold megabytes otherwise); the rows are steps of the cap."""
    big = gcap.PARAMS["obenblock"]
    slots = big["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    sw0 = gcap.share_work(LAUNCH_BITS)
    six = [gcap.key("genesis", i) for i in range(6)]
    late = gcap.key("genesis-entrant", 0)
    thread = THREAD_HASHES_PER_EPOCH // sw0                    # shares one thread finds in an epoch at the launch bits
    out = []

    # 1. The launch with little weight: six keys, one share thread each, constant bits.
    hist = {"share_work": {n: {k: thread * sw0 for k in six} for n in range(140)},
            "first_block_bits": {n: LAUNCH_BITS for n in range(140)}}
    show = set(range(2, 21)) | {40, 60, 80, 100, 112, 113, 114, 115, 116, 130}
    out.append({"name": "launch_six_keys_one_thread", "keys": [k.hex() for k in six],
                "history": {"first_block_bits": f"{LAUNCH_BITS} in every epoch",
                            "share_work": f"each key {thread} * share_work({LAUNCH_BITS}) = {thread * sw0} in every epoch"},
                "share_work_of_one_share": str(sw0), "slots_per_epoch": slots,
                "from": {"epoch": 1, "credits": {}}, "steps": _run_steps(hist, 2, 130, show, keys=six)})

    # 2. The first window: the difficulty climbs for six epochs after the launch. The floor stays at
    #    epoch 0 for ever (under the window form it left at n = 112 and doubled five steps running).
    bits = {n: harder(LAUNCH_BITS, min(n, 6)) for n in range(140)}
    hist = {"share_work": {n: {k: (slots // 6) * gcap.share_work(bits[n]) for k in six} for n in range(140)},
            "first_block_bits": bits}
    show = set(range(2, 10)) | set(range(110, 122))
    out.append({"name": "first_window_rising_bits", "keys": [k.hex() for k in six],
                "history": {"first_block_bits": f"{LAUNCH_BITS} made harder by min(n, 6) doublings in epoch n",
                            "share_work": f"each key {slots // 6} * share_work(first-block bits of n): every slot full"},
                "from": {"epoch": 1, "credits": {}}, "steps": _run_steps(hist, 2, 121, show, keys=six)})

    # 3. A dip of one epoch: the chain starts at bits three doublings above the launch bits (three keys,
    #    one thread each); the first block of epoch 130 alone has the launch bits. An entrant that fills
    #    every slot arrives at epoch 128. The floor falls at n = 130 and does not come back.
    b1 = harder(LAUNCH_BITS, 3)
    sw1 = gcap.share_work(b1)
    bits = {n: (LAUNCH_BITS if n == 130 else b1) for n in range(250)}
    work = {}
    for n in range(250):
        work[n] = {k: (THREAD_HASHES_PER_EPOCH // sw1) * sw1 for k in six[:3]}
        if n >= 128:
            work[n][late] = slots * gcap.share_work(bits[n])
    hist = {"share_work": work, "first_block_bits": bits}
    show = set(range(128, 136)) | {200, 241, 242, 243, 244, 245}
    out.append({"name": "one_epoch_dip", "keys": [k.hex() for k in six[:3]] + [late.hex()],
                "history": {"first_block_bits": f"{b1} in every epoch but 130, which has {LAUNCH_BITS}",
                            "share_work": f"three keys {THREAD_HASHES_PER_EPOCH // sw1} * share_work({b1}) each in every "
                                          f"epoch; from epoch 128 the fourth key {slots} * share_work(first-block bits of n)"},
                "from": {"epoch": 1, "credits": {}}, "steps": _run_steps(hist, 2, 245, show, keys=six[:3] + [late])})

    # 4. A spike of one epoch (the first block of one epoch has harder bits): the floor does not move.
    bits = {n: (harder(b1, 12) if n == 130 else b1) for n in range(140)}
    work = {n: {k: (THREAD_HASHES_PER_EPOCH // sw1) * sw1 for k in six[:3]} for n in range(140)}
    for n in range(128, 140):
        work[n][late] = slots * gcap.share_work(bits[n])
    hist = {"share_work": work, "first_block_bits": bits}
    out.append({"name": "one_epoch_spike", "keys": [k.hex() for k in six[:3]] + [late.hex()],
                "history": {"first_block_bits": f"{b1} in every epoch but 130, which has {harder(b1, 12)}",
                            "share_work": "as one_epoch_dip"},
                "from": {"epoch": 1, "credits": {}}, "steps": _run_steps(hist, 2, 136, set(range(128, 137)), keys=six[:3] + [late])})

    # 5. After the first window: honest miners fill every slot from block 0, the difficulty rises 2^15
    #    in the first five epochs, an entrant takes 9/10 of the slots from epoch 112.
    _led, hist, keys6, ent = late_entrant_history(15, 112, 9, 10, 140)
    r = late_entrant(15, 112, 9, 10, "since_block_0", *GENESIS, epochs=140)
    out.append({"name": "late_entrant_after_the_first_window", "keys": [k.hex() for k in keys6] + [ent.hex()],
                "history": {"first_block_bits": f"{LAUNCH_BITS} made harder by min(15, 3 * n) doublings in epoch n",
                            "share_work": f"epochs 0 to 111: six keys {slots // 6} * share_work(first-block bits of n) each; "
                                          f"from 112: the six keys {slots // 10 // 6} * share_work each, the seventh key "
                                          f"{slots * 9 // 10} * share_work"},
                "from": {"epoch": 1, "credits": {}},
                "steps": _run_steps(hist, 2, 140, set(range(110, 126)), keys=keys6 + [ent]),
                "entrant_parts_per_10000_at_x_140": 10_000 * r["entrant"] // r["total"]})
    return out


MAINNET_LAUNCH_BITS = 0x1C163D43            # OBB_LAUNCH_BITS, ruled 2026-12-23: the bits of block 1 and the difficulty anchor
MAINNET_GENESIS_HEADER_BITS = 0x1D00FFFF    # OBB_MAINNET_GENESIS_BITS: the header at height 0 carries the proof-of-work limit
MAINNET_LAUNCH_KEYS = 4                     # the mainnet launch runs four witness keys


def steady_entrant(arrive: int, q_num: int, q_den: int, epoch_0_bits=None, launch_bits: int = MAINNET_LAUNCH_BITS,
                   nkeys: int = MAINNET_LAUNCH_KEYS, epochs: int | None = None) -> list:
    """Constant difficulty, the launch keys fill every slot from block 0; an
    entrant takes q of the slots from epoch `arrive`. [epochs to more than
    1/3, to more than 2/3] under the genesis form."""
    big = gcap.PARAMS["obenblock"]
    slots = big["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    epochs = arrive + 160 if epochs is None else epochs
    keys = [gcap.key("launch", i) for i in range(nkeys)]
    ent = gcap.key("launch-entrant", 0)
    sw = gcap.share_work(launch_bits)
    work = {}
    for n in range(epochs + 1):
        if n < arrive:
            work[n] = {k: (slots // nkeys) * sw for k in keys}
        else:
            work[n] = {**{k: (slots * (q_den - q_num) // q_den // nkeys) * sw for k in keys}, ent: (slots * q_num // q_den) * sw}
    bits = {n: launch_bits for n in range(epochs + 1)}
    if epoch_0_bits is not None:
        bits[0] = epoch_0_bits
    hist = {"share_work": work, "first_block_bits": bits}
    led = {"epoch": 1, "credits": {}}
    third = two = None
    for x in range(2, epochs + 1):
        led, _ = advance(led, hist, x, (), big, *GENESIS, "since_block_0")
        n = x - 2
        if n >= arrive:
            w = gcap.ledger_weights(led)
            tot, e = sum(w.values()), w.get(ent, 0)
            if third is None and 3 * e > tot:
                third = n - arrive + 1
            if two is None and 3 * e > 2 * tot:
                two = n - arrive + 1
                break
    return [third, two]


def mainnet_launch_case() -> dict:
    """Epoch 0 of mainnet. The header at height 0 carries the proof-of-work
    limit; block 1 carries the launch bits.

    WHAT THE REFERENCE TAKES. `first_block_bits[n]` is what the tree records
    for epoch n today: the bits of the first block of the epoch that the
    PoWit rules apply. The genesis block is not applied (it stores no state;
    a child of the genesis builds on PowitState::genesis), so the entry of
    epoch 0 is written by the block at height 1: the launch bits. `steps` is
    that reading and is what the Rust must give. `steps_if_the_genesis_header
    _were_taken` is the other reading, given so that a review can tell which
    of the two an implementation took: the floor is then the floor at the
    proof-of-work limit from the first step on and for ever.

    Four keys, every share slot filled (2,880 each per epoch), the difficulty
    constant from block 1."""
    big = gcap.PARAMS["obenblock"]
    slots = big["epoch_len"] * gcap.MAX_SHARES_PER_BLOCK
    L, H, K = MAINNET_LAUNCH_BITS, MAINNET_GENESIS_HEADER_BITS, MAINNET_LAUNCH_KEYS
    four = [gcap.key("mainnet", i) for i in range(K)]
    sw = gcap.share_work(L)
    work = {n: {k: (slots // K) * sw for k in four} for n in range(70)}
    show = set(range(2, 14)) | {64, 65, 66, 67}
    readings = {}
    for name, b0 in (("block_1", L), ("genesis_header", H)):
        hist = {"share_work": work, "first_block_bits": {n: (b0 if n == 0 else L) for n in range(70)}}
        readings[name] = _run_steps(hist, 2, 67, show, keys=four)

    def numbers(b0):
        run = launch_run(1, 1, launch_bits=L, dip_epoch=None if b0 is None else 0, dip_bits=b0, nkeys=K, epochs=900)
        return {**run,
                "entrant_with_9_times_the_launch_hash_rate_from_epoch_5": launch_entrant(9, 5, 1, launch_bits=L, nkeys=K, epoch_0_bits=b0),
                "entrant_with_99_times_the_launch_hash_rate_from_epoch_5": launch_entrant(99, 5, 1, launch_bits=L, nkeys=K, epoch_0_bits=b0),
                "entrant_with_9/10_of_the_slots_from_epoch": {
                    str(a): steady_entrant(a, 9, 10, b0) for a in (5, 20, 64, 112, 300, 450, 520, 700)},
                "entrant_with_every_slot_from_epoch": {str(a): steady_entrant(a, 1, 1, b0) for a in (5, 112, 450, 700)}}
    return {
        "genesis_header_bits": H, "block_1_bits": L, "keys": [k.hex() for k in four],
        "first_block_bits_of_epoch_0": L, "reading": "block_1",
        "why": "the entry of epoch 0 is written by the first block the PoWit rules apply; the genesis block is not applied",
        "history": {"first_block_bits": f"{L} in every epoch (reading block_1); {H} in epoch 0 and {L} after it (reading genesis_header)",
                    "share_work": f"each key {slots // K} * share_work({L}) = {(slots // K) * sw} in every epoch"},
        "share_work_of_one_share": str(sw),
        "g_min_of_epoch_0": str(g_min_value(720, L, GENESIS[1])),
        "g_min_of_epoch_0_if_the_genesis_header_were_taken": str(g_min_value(720, H, GENESIS[1])),
        "ratio_per_1000": 1000 * g_min_value(720, L, GENESIS[1]) // g_min_value(720, H, GENESIS[1]),
        "from": {"epoch": 1, "credits": {}},
        "steps": readings["block_1"], "steps_if_the_genesis_header_were_taken": readings["genesis_header"],
        "one_late_first_block": stall_relief_limit(L),
        "numbers": {"block_1": numbers(None), "genesis_header": numbers(H)},
    }


def genesis_floor_cases() -> list:
    """The floor cases under the genesis form at divisor 64: the range is
    0 ..= n whatever window the case names, and every epoch of the recipe up
    to n is in the file. `running` is the state after each epoch from 0."""
    out = []
    for row in floor_cases():
        full, n, epoch_len = FLOOR_CASE_BITS[row["name"]], row["n"], row["epoch_len"]
        fb = floor_bits(full, n, n + 1)
        state, known = gcap.U128_MAX, True
        for m in range(n + 1):
            state = running_minimum(state, epoch_len, full.get(m), 64)
        assert state == g_min_since_block_0(epoch_len, full, n, 64), row["name"]
        out.append({"name": row["name"], "epoch_len": epoch_len, "n": n, "range": [0, n],
                    "first_block_bits": {str(m): b for m, b in sorted(full.items()) if m <= n},
                    "epochs_without_bits": [m for m in range(n + 1) if m not in full],
                    "floor_epoch": None if fb is None else fb[0], "floor_bits": None if fb is None else fb[1],
                    "g_min": str(state), "as_built": str(g_min_as_built(epoch_len, full, n, 64)),
                    "window_form_with_window_%d" % row["window_epochs"]: row["g_min_div_64"]})
    return out


def generate_genesis() -> dict:
    return {"format": GENESIS_FORMAT, "floor_rule": "since_block_0",
            "constants": {"growth_div": GENESIS[0], "g_min_div": GENESIS[1], "epoch_len": 720, "window_epochs": 112,
                          "max_shares_per_block": 16, "state_before_the_first_step": str(gcap.U128_MAX)},
            "rule": "G_min(n) = min(G_min(n - 1), floor(epoch_len * 16 * share_work(first-block bits of n) / g_min_div)), "
                    "G_min(-1) = 2^128 - 1; the floor of n is 0 when its bits are not known; one value of state",
            "floor": genesis_floor_cases(),
            "advance": advance_cases((GENESIS,), "since_block_0"), "mainnet": genesis_cases(),
            "late_entrant": late_entrant_table(),
            "limits": genesis_limits(), "mainnet_launch": mainnet_launch_case()}


def generate() -> dict:
    return {"format": FORMAT,
            "rule": "G_min(n) = min over m in max(0, n - window_epochs + 1) ..= n of "
                    "floor(epoch_len * 16 * share_work(first-block bits of m) / g_min_div), saturating at 2^128 - 1; "
                    "0 when the bits of an epoch of the range are not known",
            "floor": floor_cases(), "advance": advance_cases(), "limits": limits()}


def serialized(v: dict) -> bytes:
    return (json.dumps(v, indent=1, sort_keys=True) + "\n").encode()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if the vector file differs")
    ap.add_argument("--limits", action="store_true", help="print the table of what the rule does not fix")
    ap.add_argument("--genesis", action="store_true", help="the vectors at the genesis constants (64, 64)")
    args = ap.parse_args()
    if args.limits:
        print(limits_md(limits()))
        return
    target = GENESIS_VECTOR_FILE if args.genesis else VECTOR_FILE
    data = serialized(generate_genesis() if args.genesis else generate())
    if args.check:
        if not target.exists() or target.read_bytes() != data:
            print(f"{target.name} differs from what this generates", file=sys.stderr)
            sys.exit(1)
        print(f"{target.name}: ok")
        return
    target.write_bytes(data)
    v = json.loads(data)
    print(f"{target.name}: {len(v['floor'])} floor, {len(v['advance'])} advance, "
          + (f"{len(v['mainnet'])} mainnet, the mainnet launch, " if args.genesis else "")
          + f"{len(v['limits'])} limits; sha256={hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
