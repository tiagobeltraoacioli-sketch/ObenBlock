"""Tests of the growth cap's floor (reference/obb_growth_floor.py): the window form of the first
report, its defect, and the form the genesis takes (the running minimum since block 0).

    python3 -I reference/obb_growth_floor_test.py -v

The first class fails on the rule as built: it is the reproduction of
2026-12-22 (OB-RELAUNCH-INTEGRATION-repro/growth_cap_after_a_hashrate_jump.py)
with its own assertions turned round.
"""
from __future__ import annotations

import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import obb_growth_cap as gcap  # noqa: E402
import obb_growth_floor as f  # noqa: E402

BIG = gcap.PARAMS["obenblock"]
SMALL = gcap.PARAMS["small"]
B0 = f.LAUNCH_BITS


class TheReproduction(unittest.TestCase):
    RUNS = ((15, False), (15, True), (27, True))                # the three runs of the reproduction

    def test_as_built_the_entrant_holds_two_thirds_within_six_epochs(self):
        # The reproduction's own assertion: 4, 6 and 6 epochs at most.
        for (jump, full), most in zip(self.RUNS, (4, 6, 6)):
            r = f.jump_run(jump, full, "as_built", *f.AS_BUILT, epochs=12)
            self.assertIsNotNone(r["two_thirds"])
            self.assertLessEqual(r["two_thirds"], most, (jump, full))
        # ... and as built means as the normative reference computes it, not as this file does.
        led, hist, entrant, x0 = f.jump_history(15, True, 12)
        for x in range(x0, x0 + 5):
            led, _ = gcap.advance(led, hist, x, (), BIG)
        w = gcap.ledger_weights(led)
        self.assertGreater(3 * w[entrant], 2 * sum(w.values()))

    def test_with_the_floor_over_the_window_the_reproduction_stops(self):
        for jump, full in self.RUNS:
            r = f.jump_run(jump, full, "window", *f.AS_BUILT, epochs=100)
            self.assertGreaterEqual(r["third"], 24, (jump, full))
            self.assertGreaterEqual(r["two_thirds"], 54, (jump, full))
            self.assertLess(r["parts_per_10000"][5], 1000, "under a tenth after the six epochs that took two thirds")

    def test_the_size_of_the_jump_no_longer_matters(self):
        for consts in (f.AS_BUILT, f.RECOMMENDED):
            a = f.jump_run(15, True, "window", *consts, epochs=100)
            b = f.jump_run(27, True, "window", *consts, epochs=100)
            self.assertEqual(a["parts_per_10000"], b["parts_per_10000"])
            c = f.jump_run(15, True, "as_built", *consts, epochs=12)
            d = f.jump_run(27, True, "as_built", *consts, epochs=12)
            self.assertNotEqual(c["parts_per_10000"], d["parts_per_10000"], "as built the floor follows the jump")

    def test_what_is_left_is_the_cap_and_not_the_control_of_the_reproduction(self):
        # The control keeps the bits still: its entrant brings what an epoch holds at the old bits. With real
        # bits the entrant's work is worth more than any budget, so it is admitted the whole budget each epoch.
        control = f.jump_run(15, True, "as_built", *f.AS_BUILT, epochs=40, follow_bits=False)
        self.assertIsNone(control["two_thirds"])
        ruled = f.jump_run(15, True, "window", *f.AS_BUILT, epochs=100)
        x, first, _ent, _tot = ruled["steps"][0]
        self.assertLess(first.admitted, first.g, "its first epoch is still at the launch bits: one epoch's capacity")
        for x, r, _ent, _tot in ruled["steps"][1:40]:
            self.assertEqual(r.admitted, r.g, x)
            self.assertEqual(r.g, r.w // 64, "the floor is not the budget when every slot was full")
        self.assertEqual((ruled["third"], ruled["two_thirds"]), (24, 55))

    def test_the_floor_is_the_budget_of_a_network_whose_slots_are_nearly_empty(self):
        # One share thread per incumbent: 149 shares of 11,520 per epoch. W/128 is 782 shares, the floor of
        # one eighth is 1,440: the floor decides, and the constant, not the rule, is what is then wrong.
        r8 = f.jump_run(15, False, "window", 128, 8, epochs=100)
        r64 = f.jump_run(15, False, "window", 128, 64, epochs=100)
        self.assertEqual((r8["third"], r8["two_thirds"]), (27, 63))
        self.assertEqual((r64["third"], r64["two_thirds"]), (42, 80))
        x, r, _e, _t = r8["steps"][0]
        self.assertGreater(r.g, r.w // 128)
        x, r, _e, _t = r64["steps"][0]
        self.assertEqual(r.g, r.w // 128)


class TheRule(unittest.TestCase):
    def test_the_range_is_the_weight_window_that_ends_at_n(self):
        self.assertEqual(list(f.floor_range(0, 112)), [0])
        self.assertEqual(list(f.floor_range(5, 112)), [0, 1, 2, 3, 4, 5])
        self.assertEqual((f.floor_range(111, 112).start, len(f.floor_range(111, 112))), (0, 112))
        self.assertEqual((f.floor_range(112, 112).start, len(f.floor_range(112, 112))), (1, 112))
        self.assertEqual(list(f.floor_range(7, 3)), [5, 6, 7])
        # It is the window of the credits of C_x, x = n + 2: n in max(0, x - 1 - window) ..= x - 2.
        for x in (2, 3, 50, 113, 114, 115, 400):
            n = x - 2
            self.assertEqual(list(f.floor_range(n, 112)), list(range(max(0, x - 1 - 112), x - 1)))

    def test_the_lowest_share_work_of_the_range(self):
        bits = {m: (B0 if m <= 10 else f.harder(B0, 9)) for m in range(130)}
        self.assertEqual(f.floor_bits(bits, 121, 112), (10, B0))                  # epoch 10 is the oldest of the range
        self.assertEqual(f.floor_bits(bits, 122, 112), (11, f.harder(B0, 9)))     # and has left it
        self.assertEqual(f.g_min_window(720, bits, 121, 112, 8), 720 * 16 * gcap.share_work(B0) // 8)
        self.assertEqual(f.g_min_window(720, bits, 122, 112, 8), 720 * 16 * gcap.share_work(f.harder(B0, 9)) // 8)
        # A fall: the newest is the lowest, the rule is then the rule as built.
        fall = {m: (f.harder(B0, 9) if m < 120 else B0) for m in range(130)}
        self.assertEqual(f.g_min_window(720, fall, 125, 112, 8), f.g_min_as_built(720, fall, 125, 8))

    def test_never_above_the_floor_as_built(self):
        # The change can only lower a budget: nothing the cap refuses today is admitted by it.
        rng = random.Random(20261223)
        pool = [B0, f.harder(B0, 1), f.harder(B0, 7), f.harder(B0, 20), f.POW_LIMIT, f.EASY, f.MALFORMED, f.SATURATING]
        lower = 0
        for _ in range(3000):
            win = rng.choice((1, 2, 3, 7, 112))
            n = rng.randrange(0, 300)
            bits = {m: rng.choice(pool) for m in range(n + 1)}
            for div in (1, 8, 64):
                a, b = f.g_min_window(720, bits, n, win, div), f.g_min_as_built(720, bits, n, div)
                self.assertLessEqual(a, b)
                lower += a < b
                self.assertEqual(a, min(f.g_min_value(720, bits[m], div) for m in f.floor_range(n, win)))
        self.assertGreater(lower, 1000)
        self.assertEqual(f.g_min_window(720, {5: B0}, 5, 1, 8), f.g_min_as_built(720, {5: B0}, 5, 8), "a window of one epoch is the rule as built")

    def test_bits_that_are_not_known_or_malformed_give_no_floor(self):
        bits = {m: B0 for m in range(130) if m != 77}
        self.assertIsNone(f.floor_bits(bits, 125, 112))
        self.assertEqual(f.g_min_window(720, bits, 125, 112, 8), 0)
        self.assertEqual(f.g_min_window(720, bits, 76, 112, 8), 720 * 16 * gcap.share_work(B0) // 8, "epoch 77 is above the range")
        self.assertEqual(f.g_min_window(720, {**bits, 189: B0, **{m: B0 for m in range(130, 189)}}, 189, 112, 8),
                         720 * 16 * gcap.share_work(B0) // 8, "and here below it")
        self.assertEqual(f.g_min_window(720, {}, 0, 112, 8), 0)
        bad = {m: (f.MALFORMED if m == 50 else B0) for m in range(130)}
        self.assertEqual(f.g_min_window(720, bad, 125, 112, 8), 0)
        self.assertEqual(f.g_min_as_built(720, bits, 77, 8), 0, "as built: unknown bits of n give 0 too (Rust: map_or(0))")

    def test_saturation_and_the_divisor(self):
        sat = {m: f.SATURATING for m in range(4)}
        self.assertEqual(f.g_min_window(720, sat, 3, 112, 8), gcap.U128_MAX)
        self.assertEqual(f.g_min_window(720, sat, 3, 112, 64), gcap.U128_MAX)
        self.assertEqual(f.g_min_value(720, B0, 8), gcap.g_min(720, B0), "the normative g_min at its own divisor")
        self.assertEqual(f.g_min_value(720, f.EASY, 8), 1440)
        self.assertEqual(f.g_min_value(720, f.EASY, 64), 180)
        self.assertEqual(f.g_min_value(20, f.EASY, 64), 5)

    def test_a_dip_holds_the_floor_for_one_window(self):
        # What the rule costs: the bits fall across one epoch boundary and come back; the floor stays at the
        # dip until that epoch leaves the window, 112 epochs later.
        bits = {m: (B0 if m == 40 else f.harder(B0, 3)) for m in range(160)}
        low, high = f.g_min_value(720, B0, 8), f.g_min_value(720, f.harder(B0, 3), 8)
        self.assertEqual(high // low, 8)
        self.assertEqual([f.g_min_window(720, bits, n, 112, 8) for n in (39, 40, 41, 151, 152)], [high, low, low, low, high])
        self.assertEqual([f.g_min_as_built(720, bits, n, 8) for n in (39, 40, 41, 151, 152)], [high, low, high, high, high])


class TheCapAroundIt(unittest.TestCase):
    def test_nothing_else_of_the_cap_changes(self):
        # On a history whose first-block bits never move the rule is the rule as built, ledger for ledger.
        # Every sequence of the existing vector file is such a history: that file stays as it is.
        vec = json.loads((Path(__file__).with_name("obb_growth_cap_vectors.json")).read_text())
        seen = 0
        for seq in vec["sequences"]:
            params = gcap.PARAMS[seq["params"]]
            hist = {"share_work": {int(n): {bytes.fromhex(k): int(w) for k, w in m.items()}
                                   for n, m in seq["history"]["share_work"].items()},
                    "first_block_bits": {int(n): b for n, b in seq["history"]["first_block_bits"].items()}}
            self.assertEqual(len(set(hist["first_block_bits"].values())), 1, seq["name"])
            excl = [(bytes.fromhex(k), lo, hi) for k, lo, hi in seq["exclusions"]]
            a = b = gcap.empty_ledger()
            for h in seq["handoffs"]:
                a, _ = gcap.advance(a, hist, h["to_epoch"], excl, params)
                b, _ = f.advance(b, hist, h["to_epoch"], excl, params, *f.AS_BUILT, rule="window")
                self.assertEqual(a, b, (seq["name"], h["to_epoch"]))
                self.assertEqual([[k, str(w)] for k, w in gcap.configuration(b, excl)], h["configuration"])
                seen += 1
        self.assertGreater(seen, 15)

    def test_as_built_is_the_normative_advance(self):
        led, hist, _entrant, x0 = f.jump_history(15, False, 8)
        a = b = led
        for x in range(x0, x0 + 8):
            a, ra = gcap.advance(a, hist, x, (), BIG)
            b, rb = f.advance(b, hist, x, (), BIG, *f.AS_BUILT, rule="as_built")
            self.assertEqual(a, b)
            self.assertEqual((ra[0].g, ra[0].admitted), (rb[0].g, rb[0].admitted))

    def test_the_rule_is_the_normative_advance_on_the_bits_of_the_floor(self):
        # A second path to the same ledgers: leave obb_growth_cap.advance alone and hand it, for every epoch,
        # the bits the rule picks.
        _keys, hist = f._small_history()
        picked = {n: f.floor_bits(hist["first_block_bits"], n, SMALL["window_epochs"])[1] for n in hist["first_block_bits"]}
        a = b = gcap.empty_ledger()
        differs = 0
        for x in range(2, 12):
            a, _ = gcap.advance(a, {"share_work": hist["share_work"], "first_block_bits": picked}, x, (), SMALL)
            b, _ = f.advance(b, hist, x, (), SMALL, *f.AS_BUILT, rule="window")
            self.assertEqual(a, b, x)
            c, _ = gcap.advance(gcap.empty_ledger(), hist, x, (), SMALL)
            differs += c != b
        self.assertGreater(differs, 3, "the small history is one where the rule changes the ledger")

    def test_a_handoff_over_several_epochs_is_the_steps_in_order(self):
        _keys, hist = f._small_history()
        for consts in (f.AS_BUILT, f.RECOMMENDED):
            step = gcap.empty_ledger()
            for x in range(2, 12):
                step, _ = f.advance(step, hist, x, (), SMALL, *consts)
            once, reports = f.advance(gcap.empty_ledger(), hist, 11, (), SMALL, *consts)
            self.assertEqual(once, step)
            self.assertEqual(len(reports), 10)
        self.assertEqual(f.advance({"epoch": 0, "credits": {}}, hist, 1, (), SMALL)[1], [None], "no epoch enters before x = 2")
        with self.assertRaises(ValueError):
            f.advance({"epoch": 5, "credits": {}}, hist, 4, (), SMALL)

    def test_an_exclusion_is_what_it_was(self):
        a, b, c = (gcap.key("floor", i) for i in range(3))
        _keys, hist = f._small_history()
        excl = [(c, 4, 7)]
        led = gcap.empty_ledger()
        for x in range(2, 9):
            led, (r,) = f.advance(led, hist, x, excl, SMALL, *f.AS_BUILT)
            if 4 <= x < 7:
                self.assertNotIn(c, r.credit)
                self.assertNotIn(c.hex(), dict(gcap.configuration(led, excl)))


def random_bits(rnd: random.Random, epochs: int, holes: bool = False) -> dict:
    """First-block bits that rise, fall and repeat; with `holes`, an epoch now and then is not known."""
    levels = [f.EASY, f.POW_LIMIT, B0, f.HARDER_LAUNCH_BITS] + [f.harder(B0, d) for d in (1, 3, 7, 15, 27)]
    bits, cur = {}, rnd.choice(levels)
    for m in range(epochs):
        if rnd.random() < 0.35:
            cur = rnd.choice(levels)
        if not (holes and rnd.random() < 0.03):
            bits[m] = cur
    return bits


class TheFirstWindow(unittest.TestCase):
    """The defect of the window form (found 2026-12-22 while the vectors at (64, 64) were cut), and the
    form the genesis takes on the same histories. Honest miners fill every slot from block 0, the
    difficulty rises right after the launch, an entrant takes 9/10 of the slots from epoch 112."""

    def test_the_window_form_reopens_the_launch_when_the_easy_epochs_leave_the_range(self):
        r = f.late_entrant(15, 112, 9, 10, "window")
        self.assertEqual((r["third"], r["two_thirds"]), (3, 3), "one third and two thirds after three epochs")
        self.assertGreater(r["largest_budget_per_1000_of_w"], 6000, "one step admits more than six times W")
        r = f.late_entrant(6, 112, 9, 10, "window")
        self.assertEqual((r["third"], r["two_thirds"]), (3, 7))

    def test_as_built_that_history_was_the_cap_alone(self):
        r = f.late_entrant(15, 112, 9, 10, "as_built")
        self.assertEqual((r["third"], r["two_thirds"]), (30, 85))

    def test_the_genesis_form_never_brings_the_floor_back(self):
        for rise, want in ((15, (30, 88)), (6, (30, 88)), (3, (30, 87))):
            r = f.late_entrant(rise, 112, 9, 10, "since_block_0")
            self.assertEqual((r["third"], r["two_thirds"]), want, rise)
            self.assertEqual(r["largest_budget_per_1000_of_w"], 1000 // 64, "no step admits more than W / 64")
        for arrive in (105, 112, 130):
            self.assertEqual(f.late_entrant(15, arrive, 2, 3, "since_block_0")["two_thirds"], None,
                             "two thirds of the slots never give more than two thirds of the weight")

    def test_the_reproduction_of_12_22_stays_stopped(self):
        got = [f.jump_run(j, full, "since_block_0", 64, 64, epochs=100) for j, full in ((15, False), (15, True), (27, True))]
        self.assertEqual([(r["third"], r["two_thirds"]) for r in got], [(24, 54), (24, 55), (24, 55)])
        win = [f.jump_run(j, full, "window", 64, 64, epochs=100) for j, full in ((15, False), (15, True), (27, True))]
        self.assertEqual([r["parts_per_10000"] for r in got], [r["parts_per_10000"] for r in win],
                         "inside the first window after the jump the two forms are one")

    def test_in_the_first_window_of_a_chain_the_two_forms_are_one(self):
        rnd = random.Random(112)
        for _ in range(60):
            bits = random_bits(rnd, 112)
            for n in range(112):
                self.assertEqual(f.g_min_since_block_0(720, bits, n, 64), f.g_min_window(720, bits, n, 112, 64))


class TheGenesisForm(unittest.TestCase):
    """G_min(n) = min(G_min(n - 1), floor(epoch_len * 16 * share_work(b_n) / g_min_div)): the two
    properties the ruling asks for over random histories, and what a node must keep."""

    def test_never_above_the_floor_as_built_at_the_same_epoch(self):
        rnd = random.Random(20261222)
        seen_below = 0
        for _ in range(300):
            epochs = rnd.randint(1, 260)
            bits = random_bits(rnd, epochs, holes=rnd.random() < 0.3)
            for div in (8, 64):
                for n in range(epochs):
                    new, built = f.g_min_since_block_0(720, bits, n, div), f.g_min_as_built(720, bits, n, div)
                    self.assertLessEqual(new, built, (n, div))
                    self.assertLessEqual(new, f.g_min_window(720, bits, n, 112, div), "nor above the window form")
                    seen_below += new < built
        self.assertGreater(seen_below, 1000, "the histories did exercise the difference")

    def test_it_never_rises(self):
        rnd = random.Random(64)
        for _ in range(300):
            epochs = rnd.randint(2, 260)
            bits = random_bits(rnd, epochs, holes=rnd.random() < 0.3)
            prev = gcap.U128_MAX
            for n in range(epochs):
                now = f.g_min_since_block_0(720, bits, n, 64)
                self.assertLessEqual(now, prev, n)
                prev = now

    def test_the_budget_of_a_step_never_grows_by_the_change(self):
        # the same ledger, the same history: only the floor differs, and the budget is max(W / 64, floor)
        rnd = random.Random(8)
        keys = [gcap.key("budget", i) for i in range(3)]
        for _ in range(80):
            epochs = rnd.randint(4, 40)
            bits = random_bits(rnd, epochs)
            work = {n: {k: rnd.choice((0, 1, 7, 300)) * gcap.share_work(bits[n]) for k in keys} for n in range(epochs)}
            hist = {"share_work": work, "first_block_bits": bits}
            led = gcap.empty_ledger()
            for x in range(2, epochs + 1):
                _l, (built,) = f.advance(led, hist, x, (), SMALL, 64, 64, "as_built")
                led, (new,) = f.advance(led, hist, x, (), SMALL, 64, 64, "since_block_0")
                self.assertLessEqual(new.g, built.g)
                self.assertLessEqual(new.admitted, built.admitted)

    def test_the_running_minimum_is_the_definition(self):
        rnd = random.Random(1)
        for _ in range(200):
            epochs = rnd.randint(1, 200)
            bits = random_bits(rnd, epochs, holes=rnd.random() < 0.5)
            state = gcap.U128_MAX
            for n in range(epochs):
                state = f.running_minimum(state, 720, bits.get(n), 64)
                want = min((f.g_min_value(720, bits[m], 64) if m in bits else 0) for m in range(n + 1))
                self.assertEqual(state, want)
                self.assertEqual(state, f.g_min_since_block_0(720, bits, n, 64))

    def test_the_state_before_the_first_step_and_the_first_step(self):
        self.assertEqual(f.running_minimum(gcap.U128_MAX, 720, B0, 64), f.g_min_value(720, B0, 64))
        self.assertEqual(f.running_minimum(gcap.U128_MAX, 720, f.SATURATING, 64), gcap.U128_MAX, "saturation is a value like any other")
        self.assertEqual(f.g_min_value(720, B0, 64), 720 * 16 * gcap.share_work(B0) // 64)
        self.assertEqual(f.g_min_value(720, B0, 64), 180 * gcap.share_work(B0), "1/64 of an epoch's slots: 180 shares")

    def test_an_epoch_without_bits_is_zero_from_then_on(self):
        bits = {m: B0 for m in range(40) if m != 17}
        self.assertEqual([f.g_min_since_block_0(720, bits, n, 64) > 0 for n in (0, 16, 17, 18, 39)], [True, True, False, False, False])
        self.assertEqual(f.running_minimum(f.g_min_value(720, B0, 64), 720, None, 64), 0)
        bad = {m: (f.MALFORMED if m == 5 else B0) for m in range(9)}
        self.assertEqual(f.g_min_since_block_0(720, bad, 8, 64), 0, "malformed bits have share work 0")

    def test_one_value_of_state_carries_a_node_through_every_handoff(self):
        # A node keeps the running minimum (one value) and, as today, the bits of the epoch a step
        # credits. Each step: fold the bits of n into the minimum, then the normative cap step under
        # that floor. One epoch at a time or several in one handoff, the ledger is the definition's.
        rnd = random.Random(3)
        keys = [gcap.key("node", i) for i in range(3)]
        for _ in range(40):
            epochs = rnd.randint(6, 40)
            bits = random_bits(rnd, epochs)
            work = {n: {k: rnd.choice((0, 1, 7, 300)) * gcap.share_work(bits[n]) for k in keys} for n in range(epochs)}
            hist = {"share_work": work, "first_block_bits": bits}
            whole, _ = f.advance(gcap.empty_ledger(), hist, epochs, (), SMALL, 64, 64, "since_block_0")
            led, state = gcap.empty_ledger(), gcap.U128_MAX
            x = led["epoch"]
            while x < epochs:
                to = min(epochs, x + rnd.randint(1, 4))                       # a handoff over one to four epochs
                for y in range(x + 1, to + 1):
                    n = y - 2
                    if n >= 0:
                        state = f.running_minimum(state, SMALL["epoch_len"], bits[n], 64)
                        # the normative step, its floor priced at bits whose floor is the state
                        fb = f.floor_bits(bits, n, n + 1)
                        self.assertEqual(f.g_min_value(SMALL["epoch_len"], fb[1], 64), state)
                        led, (r,) = f.advance(led, {"share_work": work, "first_block_bits": {n: fb[1]}}, y, (), SMALL, 64, 64,
                                              "as_built")
                        self.assertEqual(r.g, max(r.w // 64, state))
                    else:
                        led, _ = f.advance(led, hist, y, (), SMALL, 64, 64, "since_block_0")
                x = to
            self.assertEqual(led, whole)

    def test_a_dip_holds_for_ever_and_a_spike_changes_nothing(self):
        b1 = f.harder(B0, 3)
        dip = {m: (B0 if m == 130 else b1) for m in range(400)}
        self.assertEqual(f.g_min_since_block_0(720, dip, 129, 64), f.g_min_value(720, b1, 64))
        for n in (130, 241, 242, 399):
            self.assertEqual(f.g_min_since_block_0(720, dip, n, 64), f.g_min_value(720, B0, 64), n)
        self.assertEqual(f.g_min_window(720, dip, 242, 112, 64), f.g_min_value(720, b1, 64), "the window form came back here")
        spike = {m: (f.harder(b1, 12) if m == 130 else b1) for m in range(140)}
        self.assertEqual({f.g_min_since_block_0(720, spike, n, 64) for n in range(140)}, {f.g_min_value(720, b1, 64)})


class GenesisVectors(unittest.TestCase):
    """obb_growth_floor_genesis_vectors.json: the genesis form at (64, 64)."""

    @classmethod
    def setUpClass(cls):
        cls.v = json.loads(f.GENESIS_VECTOR_FILE.read_text())

    def test_file_is_current(self):
        self.assertEqual(f.GENESIS_VECTOR_FILE.read_bytes(), f.serialized(f.generate_genesis()))
        self.assertEqual((self.v["format"], self.v["floor_rule"]), ("obenblock-growth-floor-genesis/1", "since_block_0"))
        self.assertEqual((self.v["constants"]["growth_div"], self.v["constants"]["g_min_div"]), (64, 64))

    def test_every_floor_case_from_its_own_fields(self):
        self.assertEqual(len(self.v["floor"]), 16)
        for c in self.v["floor"]:
            bits = {int(m): b for m, b in c["first_block_bits"].items()}
            state = int(self.v["constants"]["state_before_the_first_step"])
            for m in range(c["n"] + 1):
                self.assertEqual(m in bits, m not in c["epochs_without_bits"], c["name"])
                state = f.running_minimum(state, c["epoch_len"], bits.get(m), 64)
            self.assertEqual(int(c["g_min"]), state, c["name"])
            self.assertLessEqual(state, int(c["as_built"]), c["name"])
            self.assertEqual(c["range"], [0, c["n"]])
        by = {c["name"]: c for c in self.v["floor"]}
        self.assertEqual(by["the_unknown_epoch_is_outside_the_range"]["g_min"], "0", "there is no outside any more")
        self.assertNotEqual(by["the_unknown_epoch_is_outside_the_range"]["window_form_with_window_112"], "0")
        self.assertEqual(by["old_bits_one_epoch_outside_the_range"]["floor_epoch"], 0)
        self.assertEqual(by["a_dip_of_one_epoch_has_left"]["floor_epoch"], 40, "a dip does not leave")

    def test_the_advance_cases(self):
        names = [a["name"] for a in self.v["advance"]]
        self.assertEqual(names, ["small_w64_floor64", "jump_2^15_one_thread_w64_floor64", "jump_2^15_slots_full_w64_floor64",
                                 "jump_2^27_slots_full_w64_floor64"])
        small = self.v["advance"][0]
        hist = {"share_work": {int(n): {bytes.fromhex(k): int(w) for k, w in m.items()} for n, m in small["history"]["share_work"].items()},
                "first_block_bits": {int(n): b for n, b in small["history"]["first_block_bits"].items()}}
        led, state = gcap.empty_ledger(), gcap.U128_MAX
        for st in small["steps"]:
            state = f.running_minimum(state, small["epoch_len"], hist["first_block_bits"][st["n"]], 64)
            self.assertEqual(int(st["g_min"]), state)
            led, (r,) = f.advance(led, hist, st["x"], (), SMALL, 64, 64, "since_block_0")
            self.assertEqual(gcap.step_json(r)["weights"], st["weights"])
            self.assertEqual(int(st["g"]), max(int(st["w"]) // 64, state))
        floors = [int(st["g_min"]) for st in small["steps"]]
        self.assertEqual(floors, sorted(floors, reverse=True))
        for a in self.v["advance"][1:]:
            self.assertEqual((a["epochs_to_more_than_one_third"], a["as_built_epochs_to_more_than_one_third"] <= 5), (24, True))

    def test_the_mainnet_cases(self):
        m = {c["name"]: c for c in self.v["mainnet"]}
        self.assertEqual(sorted(m), ["first_window_rising_bits", "late_entrant_after_the_first_window", "launch_six_keys_one_thread",
                                     "one_epoch_dip", "one_epoch_spike"])
        launch = m["launch_six_keys_one_thread"]["steps"]
        f0 = 180 * gcap.share_work(B0)
        self.assertEqual({int(s["g_min"]) for s in launch}, {f0})
        self.assertEqual([int(s["admitted"]) for s in launch[:19]], [f0] * 19, "the launch: one floor per epoch, pro rata")
        rising = m["first_window_rising_bits"]["steps"]
        self.assertEqual({(s["floor_epoch"], int(s["g_min"])) for s in rising}, {(0, f0)}, "epoch 0 prices the floor for ever")
        for s in rising:
            if s["x"] >= 66:
                self.assertEqual(int(s["g"]), int(s["w"]) // 64)
        dip = {s["x"]: s for s in m["one_epoch_dip"]["steps"]}
        self.assertEqual((dip[131]["floor_epoch"], dip[132]["floor_epoch"], dip[245]["floor_epoch"]), (0, 130, 130))
        spike = m["one_epoch_spike"]["steps"]
        self.assertEqual(len({s["g_min"] for s in spike}), 1)
        late = m["late_entrant_after_the_first_window"]
        for s in late["steps"]:
            self.assertEqual(int(s["g"]), int(s["w"]) // 64, s["x"])
        self.assertLess(late["entrant_parts_per_10000_at_x_140"], 3334)

    def test_the_mainnet_launch_block_1_prices_epoch_0(self):
        # The header at height 0 carries the proof-of-work limit, block 1 the launch bits. The entry of
        # epoch 0 is block 1's (the genesis block is not applied): the Rust test
        # on_the_mainnet_block_1_prices_epoch_0_not_the_genesis_header pins the same three numbers.
        m = self.v["mainnet_launch"]
        self.assertEqual((m["genesis_header_bits"], m["block_1_bits"], m["first_block_bits_of_epoch_0"], m["reading"]),
                         (0x1D00FFFF, 0x1C163D43, 0x1C163D43, "block_1"))
        self.assertEqual(m["share_work_of_one_share"], "3090001288")
        self.assertEqual(gcap.share_work(0x1C163D43), 3090001288)
        self.assertEqual(f.running_minimum(gcap.U128_MAX, 720, 0x1C163D43, 64), 556200231840)
        self.assertEqual(556200231840, 180 * 3090001288)
        self.assertEqual(m["g_min_of_epoch_0"], "556200231840")
        self.assertEqual(m["g_min_of_epoch_0_if_the_genesis_header_were_taken"], "48319119360")
        self.assertEqual(m["ratio_per_1000"], 11510)
        self.assertEqual({(s["floor_epoch"], s["g_min"]) for s in m["steps"]}, {(0, "556200231840")})
        self.assertEqual({(s["floor_epoch"], s["g_min"]) for s in m["steps_if_the_genesis_header_were_taken"]}, {(0, "48319119360")})
        first = m["steps"][0]
        self.assertEqual((first["x"], first["n"], first["g"], first["admitted"], first["total_weight"]),
                         (2, 0, "556200231840", "556200231840", "556200231840"))
        self.assertEqual(set(first["weights"].values()), {str(556200231840 // 4)}, "four keys, 45 shares' work each")
        by_x = {s["x"]: s for s in m["steps"]}
        self.assertEqual(int(by_x[65]["g"]), 556200231840, "W is 63 floors: the floor is still the budget")
        self.assertEqual(int(by_x[66]["g"]), int(by_x[66]["w"]) // 64, "W is 64 floors: from here W / 64")
        self.assertEqual(int(by_x[67]["g"]), int(by_x[67]["w"]) // 64)
        # the same steps under the other reading, in floors of that reading: nothing but the scale differs
        for a, b in zip(m["steps"], m["steps_if_the_genesis_header_were_taken"]):
            self.assertEqual(int(a["total_weight"]) // 556200231840, int(b["total_weight"]) // 48319119360, a["x"])
        late = m["one_late_first_block"]
        self.assertEqual((late["largest_fall_per_1000"], late["seconds_after_its_parent_for_the_whole_fall"]), (11510, 6540))
        self.assertEqual(late["a_stamp_at_the_future_limit_alone"]["fall_per_1000"], 1175)
        n1, n0 = m["numbers"]["block_1"], m["numbers"]["genesis_header"]
        self.assertEqual((n1["epochs_to_half_of_the_steady_weight"], n1["epochs_to_the_steady_weight"]), (324, 433))
        self.assertEqual((n0["epochs_to_half_of_the_steady_weight"], n0["epochs_to_the_steady_weight"]), (482, 590))
        for n in (n1, n0):
            self.assertEqual(n["entrant_with_9_times_the_launch_hash_rate_from_epoch_5"], [3, 15])
            self.assertEqual(n["entrant_with_99_times_the_launch_hash_rate_from_epoch_5"], [3, 11])
            self.assertEqual(n["entrant_with_every_slot_from_epoch"]["112"], [24, 57])
            self.assertEqual(n["entrant_with_9/10_of_the_slots_from_epoch"]["700"], [42, 83])

    def test_the_table_of_the_three_forms(self):
        rows = {(r["rise_doublings"], r["entrant_from_epoch"], r["entrant_slots"]): r for r in self.v["late_entrant"]}
        self.assertEqual(len(rows), 24)
        self.assertEqual(rows[(15, 112, "9/10")]["window"], [3, 3])
        self.assertEqual(rows[(15, 112, "9/10")]["as_built"], [30, 85])
        self.assertEqual(rows[(15, 112, "9/10")]["since_block_0"], [30, 88])
        for r in rows.values():
            if r["entrant_from_epoch"] >= 105:
                self.assertEqual(r["since_block_0_largest_budget_per_1000_of_w"], 15, "W / 64 and no more, in every row")
                self.assertGreaterEqual(r["since_block_0"][0], 30)
            else:
                self.assertEqual(r["since_block_0"], r["window"], "an entrant inside the first window: the two forms are one")

    def test_the_limits_written_down_before_the_genesis(self):
        lim = self.v["limits"]
        a = lim["a_one_late_first_block"]
        self.assertEqual((a["largest_fall_per_1000"], a["seconds_after_its_parent_for_the_whole_fall"]), (7683, 5520))
        self.assertEqual(a["a_stamp_at_the_future_limit_alone"]["fall_per_1000"], 1175)
        self.assertEqual(a["a_block_one_hour_after_its_parent"]["fall_per_1000"], 3732)
        cost = {(c["slots_filled"], c["first_block_at_the_pow_limit_in_epoch"]): c for c in a["cost_at_the_launch"]}
        self.assertEqual(cost[("1/1", None)]["epochs_to_half_of_the_steady_weight"], 324)
        for c in a["cost_at_the_launch"]:
            base = cost[(c["slots_filled"], None)]
            self.assertGreaterEqual(c["epochs_to_half_of_the_steady_weight"], base["epochs_to_half_of_the_steady_weight"])
        b = lim["b_the_launch"]
        self.assertEqual((b["every_slot_filled"]["epochs_to_half_of_the_steady_weight"],
                          b["every_slot_filled"]["epochs_to_the_steady_weight"]), (324, 433))
        self.assertEqual((b["one_sixteenth_of_the_slots_filled"]["epochs_to_half_of_the_steady_weight"],
                          b["one_sixteenth_of_the_slots_filled"]["epochs_to_the_steady_weight"]), (146, 247))
        c = lim["c_entrants"]
        self.assertEqual((c["cpu_one_thread_since_block_0"], c["cpu_slots_full_since_block_0"],
                          c["cpu_one_thread_since_block_0_at_harder_launch_bits"]), ([24, 54], [24, 55], [24, 54]))
        self.assertEqual((c["cap_alone_incumbents_renew"], c["cap_alone_incumbents_add_nothing"]), ([27, 71], [24, 54]))
        self.assertEqual(c["after_a_rise_of_2^15_entrant_with_9/10_of_the_slots_from_epoch_112"],
                         {"as_built": [30, 85], "window": [3, 3], "since_block_0": [30, 88]})
        self.assertEqual(c["at_the_launch_entrant_with_9_times_the_honest_hashrate_from_epoch_5"],
                         {"every_slot_filled": [3, 15], "one_sixteenth_of_the_slots_filled": [3, 15]})
        self.assertEqual(c["censoring_miner"]["shares_and_votes_kept_out_work_above_the_budget"], [13, 17])
        self.assertEqual(c["censoring_miner"]["shares_kept_out_work_above_the_budget"], [24, 54])
        d = lim["d_looser_than_the_window_form"]
        self.assertIsNone(d["any_other"])
        self.assertEqual(d["steps_where_since_block_0_admits_a_larger_part_of_w"],
                         d["of_which_its_floor_is_the_budget"] + d["of_which_both_budgets_are_floor_of_w_over_64_and_differ_by_rounding"])


class Vectors(unittest.TestCase):
    def test_file_is_current(self):
        self.assertEqual(f.VECTOR_FILE.read_bytes(), f.serialized(f.generate()))

    def test_every_floor_case_from_its_own_fields(self):
        v = json.loads(f.VECTOR_FILE.read_text())
        self.assertEqual(v["format"], "obenblock-growth-floor/1")
        self.assertEqual(len(v["floor"]), 16)
        for c in v["floor"]:
            bits = {int(m): b for m, b in c["first_block_bits"].items()}
            lo, hi = c["range"]
            self.assertEqual((lo, hi), (max(0, c["n"] - c["window_epochs"] + 1), c["n"]), c["name"])
            for div in (8, 64):
                want = min((f.g_min_value(c["epoch_len"], bits[m], div) if m in bits else 0) for m in range(lo, hi + 1))
                self.assertEqual(int(c[f"g_min_div_{div}"]), want, c["name"])
                self.assertLessEqual(want, int(c[f"as_built_div_{div}"]), c["name"])
            if c["floor_bits"] is not None:
                self.assertEqual(bits[c["floor_epoch"]], c["floor_bits"])
        names = {c["name"]: c for c in v["floor"]}
        self.assertEqual(names["bits_of_one_epoch_not_known"]["g_min_div_8"], "0")
        self.assertEqual(names["malformed_bits_in_the_window"]["g_min_div_8"], "0")
        self.assertNotEqual(names["jump_inside_the_window"]["g_min_div_8"], names["jump_inside_the_window"]["as_built_div_8"])

    def test_the_advance_cases(self):
        v = json.loads(f.VECTOR_FILE.read_text())
        self.assertEqual(len(v["advance"]), 8)
        by = {c["name"]: c for c in v["advance"]}
        small = by["small_w64_floor8"]
        hist = {"share_work": {int(n): {bytes.fromhex(k): int(w) for k, w in m.items()} for n, m in small["history"]["share_work"].items()},
                "first_block_bits": {int(n): b for n, b in small["history"]["first_block_bits"].items()}}
        led = gcap.empty_ledger()
        floors = set()
        for st in small["steps"]:
            led, (r,) = f.advance(led, hist, st["x"], (), SMALL, 64, 8)
            self.assertEqual(gcap.step_json(r)["weights"], st["weights"])
            self.assertEqual({str(n): gcap.kmap(m) for n, m in sorted(led["credits"].items())}, st["ledger_credits"])
            self.assertEqual(str(r.g), st["g"])
            floors.add(st["floor_epoch"])
            self.assertLessEqual(int(st["g_min"]), int(st["g_min_as_built"]))
        self.assertGreater(len(floors), 4, "the floor epoch moves through the history")
        for name, third, two in (("jump_2^15_one_thread_w64_floor8", 24, 54), ("jump_2^15_slots_full_w64_floor8", 24, 55),
                                 ("jump_2^27_slots_full_w64_floor8", 24, 55), ("jump_2^15_one_thread_w128_floor64", 42, 80),
                                 ("jump_2^15_slots_full_w128_floor64", 42, 80), ("jump_2^27_slots_full_w128_floor64", 42, 80)):
            c = by[name]
            self.assertEqual((c["epochs_to_more_than_one_third"], c["epochs_to_more_than_two_thirds"]), (third, two), name)
            self.assertLessEqual(c["as_built_epochs_to_more_than_two_thirds"], 6, name)
            self.assertEqual(len(c["steps"]), 12)
            self.assertTrue(all(st["floor_bits"] == f.LAUNCH_BITS for st in c["steps"]), "the floor stays at the launch bits")
            self.assertEqual(len(c["entrant_parts_per_10000_after_epochs_1_to_100"]), 100)


class WhatItDoesNotFix(unittest.TestCase):
    def test_the_numbers(self):
        rows = {(r["growth_div"], r["g_min_div"]): r for r in f.limits()}
        self.assertEqual(sorted(rows), [(64, 8), (64, 64), (128, 8), (128, 64)])
        built, rec = rows[(64, 8)], rows[(128, 64)]
        # As built, with either pair of constants: two thirds within six epochs.
        for r in rows.values():
            self.assertLessEqual(r["cpu_one_thread_as_built"][1], 5)
            self.assertLessEqual(r["cpu_slots_full_as_built"][1], 6)
        # With the rule, the constants of the tree: 24 epochs (6 days) and 54 to 55 (13.5 days) ...
        self.assertEqual((built["cpu_one_thread_window"], built["cpu_slots_full_window"]), ([24, 54], [24, 55]))
        # ... and 13 and 39 where a share thread finds 63 shares an epoch instead of 149: the floor of 1/8 is the budget.
        self.assertEqual(built["cpu_one_thread_window_at_harder_launch_bits"], [13, 39])
        # With the rule and W/128, floor 1/64: 42 epochs (10.5 days) and 80 (20 days) in every case.
        for k in ("cpu_one_thread_window", "cpu_slots_full_window", "cpu_one_thread_window_at_harder_launch_bits",
                  "cap_alone_incumbents_add_nothing"):
            self.assertEqual(rec[k], [42, 80], k)
        # W/128 with the floor of 1/8 kept: the floor is the budget of a network with nearly empty slots.
        self.assertEqual(rows[(128, 8)]["cpu_one_thread_window"], [27, 63])
        self.assertEqual(rows[(128, 8)]["cpu_one_thread_window_at_harder_launch_bits"], [13, 39])
        # The cap alone: incumbents that keep their shares coming, and incumbents that add nothing.
        self.assertEqual((built["cap_alone_incumbents_renew"], built["cap_alone_incumbents_add_nothing"]), ([27, 71], [24, 54]))
        self.assertEqual((rec["cap_alone_incumbents_renew"], rec["cap_alone_incumbents_add_nothing"]), ([53, 142], [42, 80]))

    def test_the_same_figures_as_the_design_document(self):
        try:
            import obb_confirm_reference as c
        except ImportError:                                    # this file stands without the confirmations reference
            self.skipTest("obb_confirm_reference.py is not beside this file")
        self.assertEqual((c.epochs_to_share(128, 1, 3, True), c.epochs_to_share(128, 2, 3, True)), (42, 80))
        self.assertEqual((c.epochs_to_share(64, 1, 3, True), c.epochs_to_share(64, 2, 3, True)), (24, 54))
        self.assertEqual((c.epochs_to_share(128, 1, 3, False), c.epochs_to_share(64, 1, 3, False)), (53, 27))
        for full in (False, True):
            a = c.jump_run(f.LAUNCH_BITS, 15, full, "window", 128, 64)
            b = f.jump_run(15, full, "window", 128, 64, epochs=100)
            self.assertEqual(a["entrant_parts_per_10000"], b["parts_per_10000"])
            a = c.jump_run(f.LAUNCH_BITS, 15, full, "epoch", 64, 8)
            b = f.jump_run(15, full, "as_built", 64, 8, epochs=100)
            self.assertEqual(a["entrant_parts_per_10000"], b["parts_per_10000"])
        self.assertEqual(c.window_floor_bits({m: (B0 if m < 3 else f.harder(B0, 4)) for m in range(9)}, 8),
                         f.floor_bits({m: (B0 if m < 3 else f.harder(B0, 4)) for m in range(9)}, 8, 112)[1])


if __name__ == "__main__":
    unittest.main()
