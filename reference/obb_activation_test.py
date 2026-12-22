# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests of the ObenBlock activation reference (reference/obb_activation.py):
the rules of docs/DESIGN-obenblock-activation.md, independently of any Rust
implementation.

    python3 reference/obb_activation_test.py -v

Class `ReviewB` holds, part by part, the checks of the independent review
of 2026-12-22 (`REVIEW-B-work/activation_boundaries.py`), written against
the reference as it is now: what the review found correct still holds, and
each finding shows the corrected behaviour.
"""
from __future__ import annotations

import itertools
import json
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import obb_activation as r  # noqa: E402
import obb_growth_cap as g  # noqa: E402

P = r.PARAMS["mainnet"]
SP = r.PARAMS["small"]
N = r.window_blocks(P)
WT = 9_000_000
A = r.Deployment(18, "example-a", 4, 8, 1)
TA = r.signal_tag(P, A)
ONE, THREE, NINE = r.demo_tag("one"), r.demo_tag("three"), r.demo_tag("nine")
YES, NO = r.sig(ONE), r.NO_SIGNAL
MERGE_DEPTH = 360          # docs/CONSENSUS.md, "Mergeset size and merge depth"


def t(tag, my, wy, ok=True, n=N, wt=WT):
    return r.tally_for(tag, my, n, wy, wt, ok)


PASS, MINERS_ONLY, WITNESS_ONLY, NOT_FINAL, NOTHING = (
    t(TA, N, WT), t(TA, N, 0), t(TA, 0, WT), t(TA, N, WT, ok=False), t(TA, 0, 0))


def err(fn, *args, **kw):
    try:
        fn(*args, **kw)
        return None
    except r.ActivationError as e:
        return e.args[0]


class Heights(unittest.TestCase):
    def test_mainnet_numbers(self):
        self.assertEqual(N, 40_320)                                   # 14 days of 30 s blocks
        self.assertEqual(r.window_first_height(P, 4), 224 * 720)      # the quiet time: 56 days
        self.assertEqual(r.cutoff_height(P, 0), 57 * 720)
        self.assertEqual(r.decision_height(P, 0), 58 * 720)
        self.assertEqual(r.decision_height(P, 1) - r.decision_height(P, 0), N)

    def test_windows_tile_the_chain(self):
        for name, p in r.PARAMS.items():
            for w in range(0, 6):
                self.assertEqual(r.window_end_height(p, w), r.window_first_height(p, w + 1), name)
                self.assertEqual(r.window_end_height(p, w) - r.window_first_height(p, w), r.window_blocks(p))
                self.assertEqual(list(r.window_epochs(p, w))[0], r.epoch_of(p, r.window_first_height(p, w)))
                # The decision of a window is an epoch opening inside the next window, after the cutoff.
                d = r.decision_height(p, w)
                self.assertEqual(d % p["epoch_len"], 0)
                self.assertLess(r.window_end_height(p, w), r.cutoff_height(p, w))
                self.assertLess(r.cutoff_height(p, w), d)
                self.assertLess(d, r.window_end_height(p, w + 1))

    def test_last_decided_window_is_the_inverse_of_decision_height(self):
        for name, p in r.PARAMS.items():
            self.assertEqual(r.last_decided_window(p, 0), -1)
            for w in range(0, 9):
                d = r.decision_height(p, w)
                self.assertEqual(r.last_decided_window(p, d), w, name)
                self.assertEqual(r.last_decided_window(p, d - 1), w - 1, name)
                self.assertEqual(r.last_decided_window(p, d + r.window_blocks(p) - 1), w, name)

    def test_what_the_tally_reads_lies_below_the_cutoff(self):
        # Statements are valid only in a block of their own epoch, so every statement for a window is
        # below the window's end. A block of the window is merged, if ever, within MERGE_DEPTH of blue
        # score; on mainnet the cutoff is a whole epoch (720 blocks) above the window's end.
        for w in (0, 3):
            last_epoch = list(r.window_epochs(P, w))[-1]
            self.assertEqual(r.opening(P, last_epoch + 1), r.window_end_height(P, w))
            self.assertLess(r.window_end_height(P, w), r.cutoff_height(P, w))
            self.assertGreaterEqual(r.cutoff_height(P, w) - r.window_end_height(P, w), MERGE_DEPTH)
        # The short clocks have epochs shorter than the merge depth: a block merged above the cutoff is
        # simply not counted there (the tally stays a function of the chain below the cutoff).
        self.assertLess(r.PARAMS["regtest"]["epoch_len"], MERGE_DEPTH)

    def test_params_are_checked(self):
        for change, want in (({"settle_epochs": 1}, "params-settle"), ({"settle_epochs": 56}, "params-settle-period"),
                             ({"min_delay_periods": 0}, "params-delay"), ({"quiet_periods": 0}, "params-quiet"),
                             ({"epoch_len": 0}, "params-zero"), ({"min_life_periods": 53}, "params-life")):
            self.assertEqual(err(r.check_params, dict(P, **change)), want)


class Thresholds(unittest.TestCase):
    def test_miner_threshold_is_strictly_more_than_half(self):
        self.assertFalse(t(THREE, N // 2, WT).passes(THREE))
        self.assertTrue(t(THREE, N // 2 + 1, WT).passes(THREE))

    def test_witness_threshold_is_strictly_more_than_two_thirds(self):
        self.assertFalse(t(THREE, N, 2 * WT // 3).passes(THREE))
        self.assertTrue(t(THREE, N, 2 * WT // 3 + 1).passes(THREE))
        # Not divisible by three: 2/3 of 10 is 6.67, so 7 passes and 6 does not.
        self.assertFalse(t(THREE, N, 6, wt=10).passes(THREE))
        self.assertTrue(t(THREE, N, 7, wt=10).passes(THREE))

    def test_it_is_the_poci_quorum(self):
        # `poci::quorum`: 3 got > 2 total.
        for total in (1, 2, 3, 4, 100, 2**100 + 7):
            for got in {0, total // 3, 2 * total // 3, 2 * total // 3 + 1, total}:
                self.assertEqual(t(TA, N, got, wt=total).passes(TA), 3 * got > 2 * total)

    def test_neither_side_alone_and_never_without_finality(self):
        self.assertFalse(MINERS_ONLY.passes(TA))
        self.assertFalse(WITNESS_ONLY.passes(TA))
        self.assertFalse(NOT_FINAL.passes(TA))
        self.assertTrue(PASS.passes(TA))

    def test_no_witness_weight_means_no_pass(self):
        self.assertFalse(t(TA, N, 0, wt=0).passes(TA))

    def test_tags_are_independent(self):
        tl = r.Tally({ONE: N}, N, {ONE: WT, THREE: WT}, WT, True)
        self.assertEqual(tl.passing_tags(), [ONE])
        self.assertFalse(tl.passes(THREE))            # witnesses only
        self.assertFalse(tl.passes(NINE))             # never named
        for bad in (b"", bytes(16), bytes(15) + b"\x01" * 2, "one"):
            self.assertEqual(err(tl.passes, bad), "tag-shape")

    def test_malformed_tallies_are_refused(self):
        for bad in (r.Tally({ONE: N + 1}, N, {}, WT, True), r.Tally({}, N, {ONE: WT + 1}, WT, True),
                    r.Tally({}, -1, {}, WT, True), r.Tally({}, N, {}, -1, True), r.Tally({bytes(16): 0}, N, {}, WT, True),
                    r.Tally({}, N, {b"short": 0}, WT, True), r.Tally({ONE: True}, N, {}, WT, True),
                    r.Tally({}, 1 << 64, {}, WT, True)):
            with self.assertRaises(r.ActivationError):
                r.check_tally(bad)


class SignalField(unittest.TestCase):
    """A signal names deployments (review finding A-4)."""

    def test_every_value_of_the_field_is_valid(self):
        rng = random.Random(7)
        for field in [bytes(32), b"\xff" * 32] + [bytes(rng.randrange(256) for _ in range(32)) for _ in range(200)]:
            self.assertEqual(r.check_signal(field), field)
            self.assertLessEqual(len(r.signal_tags(field)), r.SIGNAL_SLOTS)
        for bad in (bytes(31), bytes(33), bytes(4), 0, 1, "00" * 32, None):
            self.assertEqual(err(r.check_signal, bad), "signal-width")

    def test_what_a_field_names(self):
        lo, hi = sorted((ONE, THREE))
        self.assertEqual(r.signal_tags(r.NO_SIGNAL), frozenset())
        self.assertEqual(r.signal_tags(lo + hi), {ONE, THREE})
        self.assertEqual(r.signal_tags(hi + lo), {ONE, THREE})                 # order means nothing
        self.assertEqual(r.signal_tags(ONE + ONE), {ONE})                      # a repeated slot names once
        self.assertEqual(r.signal_tags(r.EMPTY_SLOT + ONE), {ONE})
        self.assertEqual(r.signal_tags(b"\xff" * 32), {b"\xff" * 16})          # all ones names ONE tag, not everything

    def test_what_a_node_writes(self):
        lo, hi = sorted((ONE, THREE))
        self.assertEqual(r.encode_signal([]), r.NO_SIGNAL)
        self.assertEqual(r.encode_signal([ONE]), ONE + r.EMPTY_SLOT)
        self.assertEqual(r.encode_signal([hi, lo]), lo + hi)
        self.assertEqual(r.encode_signal([ONE, ONE]), ONE + r.EMPTY_SLOT)
        self.assertEqual(err(r.encode_signal, [ONE, THREE, NINE]), "signal-slots")
        self.assertEqual(err(r.encode_signal, [r.EMPTY_SLOT]), "tag-shape")
        self.assertEqual((r.SIGNAL_SLOTS, r.SIGNAL_TAG_BYTES, r.SIGNAL_BYTES), (2, 16, 32))

    def test_a_tag_is_the_first_sixteen_bytes_of_the_deployment_id(self):
        self.assertEqual(TA, r.deployment_id(P, A)[:16])
        self.assertEqual(len(TA), 16)
        # Every field of the definition moves the tag, and so does the chain.
        tags = {TA, r.signal_tag(P, r.Deployment(19, "example-a", 4, 8, 1)), r.signal_tag(P, r.Deployment(18, "example-b", 4, 8, 1)),
                r.signal_tag(P, r.Deployment(18, "example-a", 5, 9, 1)), r.signal_tag(P, r.Deployment(18, "example-a", 4, 9, 1)),
                r.signal_tag(P, r.Deployment(18, "example-a", 4, 8, 2)),
                r.signal_tag(dict(P, chain_id=r.CHAIN_OBB_REGTEST), A)}
        self.assertEqual(len(tags), 7)
        self.assertEqual(err(r.check_tags_distinct, [ONE, THREE, ONE]), "table-tag")
        r.check_tags_distinct([ONE, THREE, NINE])


class WitnessSignals(unittest.TestCase):
    def yes(self, statements, config=None, epoch=6, tag=ONE):
        config = {"a": 40, "b": 30, "c": 30} if config is None else config
        return r.witness_epoch_yes(SP, epoch, config, statements).get(tag, 0)

    def s(self, key, signal, off=0, epoch=6):
        return r.Statement(key, signal, r.opening(SP, epoch) + off)

    def test_weight_of_the_configuration(self):
        self.assertEqual(self.yes([self.s("a", YES), self.s("b", YES), self.s("c", NO)]), 70)
        self.assertEqual(self.yes([]), 0)

    def test_every_statement_of_the_epoch_must_agree(self):
        self.assertEqual(self.yes([self.s("a", YES), self.s("a", YES, 3)]), 40)
        self.assertEqual(self.yes([self.s("a", YES), self.s("a", NO, 3)]), 0)
        self.assertEqual(self.yes([self.s("a", NO), self.s("a", YES, 3)]), 0)
        # Order of inclusion does not matter.
        both, three = r.sig(ONE, THREE), r.sig(THREE)
        sts = [self.s("a", YES), self.s("a", both, 1), self.s("b", YES, 2), self.s("b", three, 4), self.s("c", both, 5)]
        want = (self.yes(sts, tag=ONE), self.yes(sts, tag=THREE))
        self.assertEqual(want, (70, 30))
        for perm in itertools.permutations(sts):
            self.assertEqual((self.yes(list(perm), tag=ONE), self.yes(list(perm), tag=THREE)), want)

    def test_a_repeated_statement_adds_nothing(self):
        self.assertEqual(self.yes([self.s("a", YES)] * 5), 40)

    def test_keys_outside_the_configuration_and_statements_outside_the_epoch(self):
        self.assertEqual(self.yes([self.s("zz", YES)]), 0)
        nxt = r.opening(SP, 7)
        self.assertEqual(self.yes([r.Statement("a", YES, nxt)]), 0)             # the next epoch: not counted
        self.assertEqual(self.yes([r.Statement("a", YES, nxt - 1)]), 40)        # the epoch's last block
        self.assertEqual(self.yes([r.Statement("a", YES, r.opening(SP, 6) - 1)]), 0)
        # A statement that is not counted cannot spoil the counted one either.
        self.assertEqual(self.yes([self.s("a", YES), r.Statement("a", NO, nxt)]), 40)

    def test_bad_inputs(self):
        for cfg in ({"a": 0}, {"a": -1}, {"a": True}, {"a": 1.5}):
            self.assertEqual(err(self.yes, [], config=cfg), "config-weight")
        for bad in (-1, 1, True, 1.0, bytes(4), bytes(33)):
            self.assertEqual(err(self.yes, [self.s("a", bad)]), "signal-width")

    def test_window_tally_from_blocks_and_statements(self):
        for case in r.SMALL_WINDOW_CASES:
            p, w, blocks, epochs, fin = r._small_window(case)
            tl = r.tally_window(p, w, blocks, epochs, fin)
            self.assertEqual(tl.miner_total, len(blocks), case)
            self.assertGreaterEqual(tl.miner_total, 18, case)
            self.assertEqual(tl.witness_total, sum(sum(c.values()) for c, _ in epochs), case)
            # Recount by hand, a different way: per tag, per epoch, per key.
            for tag in (ONE, THREE):
                names = lambda field: any(field[i:i + 16] == tag for i in (0, 16))   # noqa: E731
                self.assertEqual(tl.miner_yes.get(tag, 0), sum(1 for b in blocks if names(b)), case)
                want = 0
                for e, (cfg, sts) in zip(r.window_epochs(p, w), epochs):
                    for key, wgt in cfg.items():
                        mine = [x for x in sts if x.key == key and x.included_height // p["epoch_len"] == e]
                        if mine and all(names(x.signal) for x in mine):
                            want += wgt
                self.assertEqual(tl.witness_yes.get(tag, 0), want, case)
        expect = {"passes": [ONE], "nine of eighteen blocks": [], "merged blue blocks count: ten of twenty": [],
                  "merged blue blocks count: twelve of twenty": [ONE],
                  "two statements of one witness in an epoch that disagree": [],
                  "a statement included in the next epoch is not counted": [],
                  "a statement in the last block of its epoch is counted": [ONE],
                  "a statement included below its epoch is not counted": [],
                  "a key outside the configuration is ignored": [], "finalized checkpoint one slot short": [],
                  "configurations change between epochs": [ONE], "two deployments in one window": sorted([ONE, THREE]),
                  "tags in any order, and one tag twice": [ONE], "weights of 2^128 - 1": [ONE],
                  "weights of 2^128 - 1, silent in one epoch of three": []}
        self.assertEqual(sorted(expect), sorted(r.SMALL_WINDOW_CASES))
        for case, tags in expect.items():
            self.assertEqual(r.tally_window(*r._small_window(case)).passing_tags(), tags, case)

    def test_window_shape_is_checked(self):
        p, w, blocks, epochs, fin = r._small_window("passes")
        for args in ((p, w, blocks[:-1], epochs, fin), (p, w, [], epochs, fin), (p, w, blocks, epochs[:-1], fin),
                     (p, -1, blocks, epochs, fin), (p, w, [bytes(4)] + blocks[1:], epochs, fin)):
            with self.assertRaises(r.ActivationError):
                r.tally_window(*args)


class DerivedConfiguration(unittest.TestCase):
    """Which configuration the tally reads (review finding A-1): the one PoCI
    derives for the epoch, in force or not."""

    def run_case(self, case):
        p, w, blocks, rows, derived, in_force = r._config_case(case)
        cut = r.cutoff_height(p, w)
        return r.tally_window(p, w, blocks, derived, cut), r.tally_window(p, w, blocks, in_force, cut), rows

    def test_a_handoff_in_the_middle_of_an_epoch(self):
        rule, in_force, rows = self.run_case("a handoff in the middle of each epoch")
        self.assertEqual((rule.witness_yes[ONE], rule.witness_total, rule.passes(ONE)), (100, 120, True))
        # The reading the review showed two implementations could take instead gives another outcome.
        self.assertEqual((in_force.witness_yes[ONE], in_force.witness_total, in_force.passes(ONE)), (60, 100, False))
        # Where a statement sits relative to the handoff does not enter the tally: only its epoch does.
        e, derived, _, handoff, sts = rows[1]
        self.assertTrue(any(x.included_height < handoff for x in sts) and any(x.included_height > handoff for x in sts))
        moved = [r.Statement(x.key, x.signal, r.opening(SP, e)) for x in sts]
        self.assertEqual(r.witness_epoch_yes(SP, e, derived, moved), r.witness_epoch_yes(SP, e, derived, sts))

    def test_an_epoch_whose_handoff_never_happened(self):
        rule, in_force, rows = self.run_case("an epoch whose handoff never happened")
        e, derived, was_in_force, handoff, sts = rows[1]
        self.assertIsNone(handoff)
        self.assertIn("c", derived)
        self.assertNotIn("c", was_in_force)
        self.assertNotIn("c", {x.key for x in sts})            # it could not state: no configuration in force had it
        # The derived configuration is counted all the same: c's weight is in the total and counts against.
        self.assertEqual((rule.witness_yes[ONE], rule.witness_total, rule.passes(ONE)), (130, 200, False))
        self.assertEqual((in_force.witness_yes[ONE], in_force.witness_total, in_force.passes(ONE)), (60, 60, True))

    def test_the_vectors_pin_both_cases(self):
        doc = json.loads(r.VECTOR_FILE.read_text())
        by = {c["label"]: c for c in doc["configurations"]}
        self.assertEqual(sorted(by), sorted(r.CONFIG_CASES))
        self.assertEqual([by[c]["passes"] for c in r.CONFIG_CASES], [True, False])
        self.assertEqual([by[c]["not_the_rule_in_force_at_opening"]["would_pass"] for c in r.CONFIG_CASES], [False, True])
        self.assertIsNone(by["an epoch whose handoff never happened"]["epochs"][1]["handoff_height"])
        self.assertIsNotNone(by["a handoff in the middle of each epoch"]["epochs"][1]["handoff_height"])


class Widths(unittest.TestCase):
    """Sums of u128 weights over a window (review finding A-7)."""

    def test_sums_and_products_above_128_bits_are_exact(self):
        big = r.U128_MAX
        tl = r.tally_window(*r._small_window("weights of 2^128 - 1"))
        self.assertEqual(tl.witness_total, 3 * big)
        self.assertGreater(tl.witness_total, 1 << 128)
        self.assertEqual(tl.passing_tags(), [ONE])
        # A wrapping u128 would read the total as 2^128 - 3 and the same yes as far above it.
        self.assertEqual((3 * big) % (1 << 128), (1 << 128) - 3)
        two_of_three = r.tally_window(*r._small_window("weights of 2^128 - 1, silent in one epoch of three"))
        self.assertEqual((two_of_three.witness_yes[ONE], two_of_three.witness_total), (2 * big, 3 * big))
        self.assertFalse(two_of_three.passes(ONE))             # exactly two thirds
        # The mainnet window: 56 totals of 2^128 - 1, and the products of the test.
        total = 56 * big
        self.assertEqual(total.bit_length(), 134)
        self.assertEqual((3 * total).bit_length(), 136)
        self.assertFalse(r.witnesses_pass(2 * total // 3, total))
        self.assertTrue(r.witnesses_pass(2 * total // 3 + 1, total))

    def test_bounds(self):
        yes = lambda cfg: r.witness_epoch_yes(SP, 6, cfg, [])   # noqa: E731
        self.assertEqual(yes({"a": r.U128_MAX}), {})
        self.assertEqual(err(yes, {"a": r.U128_MAX + 1}), "config-weight")
        self.assertEqual(err(yes, {"a": r.U128_MAX, "b": 1}), "config-total")           # the total of one configuration is a u128
        self.assertEqual(err(r.witnesses_pass, 0, r.U256_MAX // 3 + 1), "tally-witness")  # 3 * total must fit 256 bits
        self.assertFalse(r.witnesses_pass(0, r.U256_MAX // 3))
        self.assertEqual(err(r.miners_pass, 0, r.U64_MAX + 1), "tally-miner")
        self.assertLess(3 * 56 * r.U128_MAX, r.U256_MAX)                                # every window fits with room
        doc = json.loads(r.VECTOR_FILE.read_text())
        wide = [c for c in doc["thresholds"] if int(c["witness_total"]) > r.U128_MAX]
        self.assertEqual([c["passes"] for c in wide], [False, True, True])


def oracle(d, passes):
    """The state machine written a second time, from the prose of the
    design: `passes[w]` says whether window w passes for the deployment.
    Returns the state name in force from each decision."""
    out, lock = [], None
    for w in range(len(passes)):
        if lock is None and d.start <= w < d.timeout and passes[w]:
            lock = w
        if lock is not None:
            out.append("active" if w - lock >= d.delay else "locked_in")
        elif w >= d.timeout - 1:
            out.append("failed")
        elif w >= d.start - 2:
            out.append("started")
        else:
            out.append("defined")
    return out


class StateMachine(unittest.TestCase):
    def run_marks(self, d, marks):
        tag = r.signal_tag(P, d)
        table = {"P": PASS, "m": MINERS_ONLY, "w": WITNESS_ONLY, "f": NOT_FINAL, ".": NOTHING}
        tallies = [r.tally_for(tag, x.miner_yes[TA], x.miner_total, x.witness_yes[TA], x.witness_total, x.final_ok)
                   for x in (table[c] for c in marks)]
        return r.states(P, d, tallies), tallies

    def names(self, d, marks):
        return [s.name for s in self.run_marks(d, marks)[0]]

    def test_the_ordinary_path(self):
        self.assertEqual(self.names(A, "....P....."),
                         ["defined", "defined", "started", "started", "locked_in", "active", "active", "active",
                          "active", "active"])
        self.assertEqual(r.initial_state(A).name, "defined")

    def test_failure_at_the_timeout(self):
        self.assertEqual(self.names(A, ".........."),
                         ["defined", "defined", "started", "started", "started", "started", "started", "failed",
                          "failed", "failed"])

    def test_hash_alone_witnesses_alone_or_no_finality_never_lock_in(self):
        for marks in ("mmmmmmmmmm", "wwwwwwwwww", "ffffffffff", "mwfmwfmwfm"):
            self.assertNotIn("locked_in", self.names(A, marks), marks)
            self.assertEqual(self.names(A, marks)[-1], "failed", marks)

    def test_the_last_counting_window_can_lock_in(self):
        names = self.names(A, ".......P..")
        self.assertEqual(names[6:], ["started", "locked_in", "active", "active"])

    def test_windows_outside_the_life_do_not_count(self):
        self.assertEqual(self.names(A, "PPPP......")[-1], "failed")
        self.assertEqual(self.names(A, "........PP")[-1], "failed")

    def test_lock_in_cannot_be_undone_and_active_is_terminal(self):
        for tail in (".....", "mwf..", "PPPPP"):
            self.assertEqual(self.names(A, "....P" + tail)[4:], ["locked_in"] + ["active"] * 5, tail)

    def test_the_delay(self):
        for delay in (1, 2, 3, 26):
            d = r.Deployment(18, "example-a", 4, 8, delay)
            sts, _ = self.run_marks(d, "....P" + "." * 30)
            first_active = next(w for w, s in enumerate(sts) if s.name == "active")
            self.assertEqual(first_active, 4 + delay)
            self.assertEqual(r.activation_height(P, d, 4), r.decision_height(P, 4 + delay))
            self.assertEqual(r.activation_height(P, d, 4) - r.decision_height(P, 4), delay * N)
            self.assertEqual(r.activation_height(P, d, 4) % P["epoch_len"], 0)

    def test_state_at_a_height(self):
        sts, tallies = self.run_marks(A, "....P.....")
        self.assertEqual(r.state_at(P, A, tallies, 0).name, "defined")
        for w, s in enumerate(sts):
            dh = r.decision_height(P, w)
            self.assertEqual(r.state_at(P, A, tallies, dh), s)
            self.assertEqual(r.state_at(P, A, tallies, dh + N - 1), s)
            if w:
                self.assertEqual(r.state_at(P, A, tallies, dh - 1), sts[w - 1])
        act = r.activation_height(P, A, 4)
        self.assertFalse(r.is_active(P, A, tallies, act - 1))
        self.assertTrue(r.is_active(P, A, tallies, act))
        with self.assertRaises(r.ActivationError):
            r.state_at(P, A, tallies[:3], r.decision_height(P, 5))

    def test_started_is_announced_before_the_first_counting_window_begins(self):
        for start in range(4, 12):
            d = r.Deployment(18, "example-a", start, start + 4, 1)
            sts, _ = self.run_marks(d, "." * (start + 6))
            first_started = next(w for w, s in enumerate(sts) if s.name == "started")
            self.assertEqual(first_started, start - 2)
            self.assertLess(r.decision_height(P, first_started), r.window_first_height(P, start))
        # On the short clocks a deployment may count from window 1: it is started from genesis.
        d = r.Deployment(18, "example-a", 1, 5, 1)
        self.assertEqual(r.initial_state(d).name, "started")

    def test_against_the_second_implementation_exhaustively(self):
        # Every pass/fail pattern over 9 windows, for several deployments.
        for d in (r.Deployment(18, "x", 4, 8, 1), r.Deployment(18, "x", 4, 8, 2), r.Deployment(18, "x", 5, 9, 1),
                  r.Deployment(18, "x", 4, 9, 3)):
            tag = r.signal_tag(P, d)
            yes, no = t(tag, N, WT), t(tag, 0, 0)
            for bits in itertools.product((False, True), repeat=9):
                tallies = [yes if b else no for b in bits]
                self.assertEqual([s.name for s in r.states(P, d, tallies)], oracle(d, bits), (d, bits))

    def test_random_timelines_keep_the_invariants(self):
        rng = random.Random(20261222)
        for _ in range(3_000):
            start = rng.randrange(4, 12)
            d = r.Deployment(18, "x", start, start + rng.randrange(4, 10), rng.randrange(1, 5))
            tag = r.signal_tag(P, d)
            kinds = [t(tag, N, WT), t(tag, N, 0), t(tag, 0, WT), t(tag, N, WT, ok=False), t(tag, 0, 0)]
            tallies = [rng.choice(kinds) for _ in range(rng.randrange(1, 30))]
            sts = r.states(P, d, tallies)
            self.assertEqual([s.name for s in sts], oracle(d, [x is kinds[0] for x in tallies]))
            lock = next((s.lock_window for s in sts if s.lock_window is not None), None)
            for w, s in enumerate(sts):
                prev = sts[w - 1].name if w else r.initial_state(d).name
                # Terminal states stay; nothing moves backwards.
                self.assertLessEqual(order(prev), order(s.name))
                if prev in ("active", "failed"):
                    self.assertEqual(s.name, prev)
                if s.name in ("locked_in", "active"):
                    self.assertIsNotNone(lock)
                    self.assertTrue(d.start <= lock < d.timeout)
                    self.assertTrue(tallies[lock].passes(tag))          # both thresholds, and final
                    self.assertEqual(s.name == "active", w >= lock + d.delay)
                if s.name == "failed":
                    self.assertFalse(any(tallies[x].passes(tag) for x in range(d.start, min(d.timeout, w + 1))))

    def test_bad_calls(self):
        with self.assertRaises(r.ActivationError):
            r.next_state(P, A, r.State("nonsense"), 0, NOTHING)
        with self.assertRaises(r.ActivationError):
            r.next_state(P, A, r.State("defined"), -1, NOTHING)


def order(name):
    return {"defined": 0, "started": 1, "locked_in": 2, "failed": 2, "active": 3}[name]


class Deployments(unittest.TestCase):
    def test_bounds(self):
        r.check_deployment(P, A)
        for d, want in ((r.Deployment(1, "x", 4, 8, 1), "deployment-obip"), (r.Deployment(18, "x", 3, 8, 1), "deployment-quiet"),
                        (r.Deployment(18, "x", 4, 7, 1), "deployment-life"), (r.Deployment(18, "x", 4, 57, 1), "deployment-life"),
                        (r.Deployment(18, "x", 4, 8, 0), "deployment-delay"), (r.Deployment(18, "x", 4, 8, 27), "deployment-delay"),
                        (r.Deployment(18, "X", 4, 8, 1), "deployment-name"), (r.Deployment(18, "é", 4, 8, 1), "deployment-name"),
                        (r.Deployment(18, 7, 4, 8, 1), "deployment-name"), (r.Deployment(18, "x", True, 8, 1), "deployment-type")):
            self.assertEqual(err(r.check_deployment, P, d), want, d)

    def test_the_quiet_time_is_two_share_windows(self):
        # No window counts before epoch 224 = 2 x the 112-epoch share window (obb_growth_cap PARAMS).
        self.assertEqual(P["quiet_periods"] * P["period_epochs"], 2 * g.PARAMS["obenblock"]["window_epochs"])

    def test_the_earliest_possible_activation(self):
        first = r.Deployment(18, "x", P["quiet_periods"], P["quiet_periods"] + 4, 1)
        h = r.activation_height(P, first, first.start)
        self.assertEqual(h, (6 * 56 + 2) * 720)                 # epoch 338
        self.assertEqual(h * 30 / 86_400, 84.5)                 # days after genesis at 30 s blocks

    def test_every_field_changes_the_id(self):
        base = r.deployment_id(P, A)
        for other in (r.Deployment(19, "example-a", 4, 8, 1), r.Deployment(18, "example-b", 4, 8, 1),
                      r.Deployment(18, "example-a", 5, 9, 1), r.Deployment(18, "example-a", 4, 9, 1),
                      r.Deployment(18, "example-a", 4, 8, 2)):
            self.assertNotEqual(r.deployment_id(P, other), base, other)
        self.assertNotEqual(r.deployment_id(dict(P, chain_id=r.CHAIN_OBB_REGTEST), A), base)
        self.assertEqual(len(base), 32)

    def test_table(self):
        b = r.Deployment(19, "example-b", 4, 8, 1)
        r.check_table(P, [A, b])                                            # two may count together
        for tab, want in (([A, b, r.Deployment(20, "example-c", 7, 11, 1)], "table-slots"),
                          ([A, b, r.Deployment(20, "example-c", 4, 8, 1)], "table-slots"),
                          ([A, r.Deployment(19, "example-a", 9, 13, 1)], "table-name"),
                          ([A, r.Deployment(18, "x", 3, 8, 1)], "deployment-quiet")):
            self.assertEqual(err(r.check_table, P, tab), want)
        r.check_table(P, [A, b, r.Deployment(20, "example-c", 8, 12, 1)])   # [start, timeout) is half open
        r.check_table(P, [A, b, r.Deployment(20, "example-c", 8, 12, 1), r.Deployment(21, "example-d", 8, 12, 1)])
        r.check_table(P, [])

    def test_rules_id(self):
        b = r.Deployment(19, "example-b", 5, 9, 1)
        self.assertEqual(r.rules_id(P, [A, b]), r.rules_id(P, [b, A]))
        ids = {r.rules_id(P, []), r.rules_id(P, [A]), r.rules_id(P, [b]), r.rules_id(P, [A, b]),
               r.rules_id(r.PARAMS["regtest"], [])}
        self.assertEqual(len(ids), 5)
        with self.assertRaises(r.ActivationError):
            r.rules_id(P, [A, A])

    def test_rules_id_changes_exactly_at_activation(self):
        tallies = [NOTHING] * 4 + [PASS] + [NOTHING] * 4
        act = r.activation_height(P, A, 4)
        empty, with_a = r.rules_id(P, []), r.rules_id(P, [A])
        for h in (0, r.decision_height(P, 4), act - 1):                    # locked in is not yet in force
            self.assertEqual(r.rules_id_at(P, [A], tallies, h), empty)
        for h in (act, act + 1, act + N):
            self.assertEqual(r.rules_id_at(P, [A], tallies, h), with_a)
        # A node whose table lacks the deployment keeps the old id.
        self.assertEqual(r.rules_id_at(P, [], tallies, act), empty)

    def test_signals_are_opt_in_and_unknown_tags_are_seen(self):
        b = r.Deployment(19, "example-b", 5, 9, 1)
        tb = r.signal_tag(P, b)
        tallies = [NOTHING] * 5 + [PASS] + [NOTHING] * 4
        sig = lambda h, names=(): r.signal_for(P, [A, b], tallies, h, names)   # noqa: E731
        both = ["example-a", "example-b"]
        for h in (0, r.window_first_height(P, 4), r.window_first_height(P, 5), r.decision_height(P, 5)):
            self.assertEqual(sig(h), r.NO_SIGNAL)                            # no opt-in, no signal, anywhere
        self.assertEqual(sig(r.window_first_height(P, 3), both), r.NO_SIGNAL)
        self.assertEqual(sig(r.window_first_height(P, 4), both), r.sig(TA))
        self.assertEqual(sig(r.window_first_height(P, 5), both), r.sig(TA, tb))
        self.assertEqual(sig(r.window_first_height(P, 5), ["example-b"]), r.sig(tb))
        self.assertEqual(sig(r.decision_height(P, 5), both), r.sig(tb))      # example-a is locked in: nothing to signal
        self.assertEqual(sig(r.window_first_height(P, 9), both), r.NO_SIGNAL)
        self.assertEqual(err(sig, 0, ["example-z"]), "signal-unknown-name")
        seen = r.Tally({TA: N, NINE: N}, N, {TA: WT, NINE: WT}, WT, True)
        self.assertEqual(r.unknown_tags(P, [A, b], 5, seen), [NINE])
        self.assertEqual(r.unknown_tags(P, [], 5, seen), sorted([TA, NINE]))
        self.assertEqual(r.unknown_tags(P, [A, b], 2, seen), [])             # below the quiet time nothing can count


class Capture(unittest.TestCase):
    """Output of a MODEL, not a property of the chain: `flood_scenario` of
    the growth-cap reference (the cap of W / 64 per epoch, the 112-epoch
    share window), in which the entrant includes the honest shares and the
    floor `G_min` does not follow the entrant's own difficulty. The review
    of 2026-12-22 (N-1, A-6) shows that neither holds for a miner that
    controls the selected chain or brings more than about 93% of the hash.
    The design's section 9.1 no longer rests on these figures; they stay
    pinned so that a change of the model is noticed."""

    @classmethod
    def setUpClass(cls):
        cls.traces = {k: g.flood_scenario(k, epochs=260)[0] for k in (1, 2, 9)}

    @staticmethod
    def first(trace, num, den):
        return next((i + 1 for i, (_, tot, att, _, _) in enumerate(trace) if den * att > num * tot), None)

    @staticmethod
    def first_window(trace, period):
        """The first epoch offset s (1-based) such that the attacker's summed
        weight over epochs s .. s+period-1 is strictly above two thirds of
        the summed total: the earliest window it could carry alone, if the
        window happened to begin exactly there."""
        for s in range(0, len(trace) - period + 1):
            att = sum(x[2] for x in trace[s:s + period])
            tot = sum(x[1] for x in trace[s:s + period])
            if 3 * att > 2 * tot:
                return s + 1
        return None

    def test_model_half_of_the_hash_including_honest_shares(self):
        tr = self.traces[1]                                         # as much hash as everyone else together
        self.assertIsNone(self.first(tr, 2, 3))
        self.assertIsNone(self.first(tr, 1, 2))
        self.assertIsNone(self.first_window(tr, P["period_epochs"]))
        self.assertEqual(self.first(tr, 1, 3), 57)                  # one third (a veto) after 57 epochs

    def test_model_two_thirds_of_the_hash_including_honest_shares(self):
        tr = self.traces[2]                                         # twice everyone else: exactly 2/3 in the limit
        self.assertIsNone(self.first(tr, 2, 3))
        self.assertIsNone(self.first_window(tr, P["period_epochs"]))

    def test_model_nine_tenths_of_the_hash_without_the_floor(self):
        tr = self.traces[9]
        self.assertEqual(self.first(tr, 1, 3), 27)
        self.assertEqual(self.first(tr, 2, 3), 71)
        self.assertEqual(g.epochs_to_grow(3), 71)                   # the bound of the cap alone
        s = self.first_window(tr, P["period_epochs"])
        self.assertEqual(s, 42)                                     # the sum over a window: late surplus pays for the early deficit
        decision = s - 1 + P["period_epochs"] + P["settle_epochs"]
        self.assertEqual(decision, 99)

    def test_what_holds_whatever_the_weights_do(self):
        # From the mechanism alone: a party that arrives with every majority at once still needs one
        # whole window and the settling time before a lock-in, and the delay before the activation.
        self.assertEqual(P["period_epochs"] + P["settle_epochs"], 58)                  # epochs: 14.5 days
        self.assertEqual((58 + P["min_delay_periods"] * P["period_epochs"]) * 6 / 24, 28.5)   # days to an activation


class Vectors(unittest.TestCase):
    def test_file_is_what_the_reference_generates(self):
        self.assertEqual(r.VECTOR_FILE.read_bytes(), r.serialized())

    def test_vectors_hold_what_the_tests_expect(self):
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertEqual(doc["format"], "obb-activation-vectors-v2")
        by = {c["label"]: c["passes"] for c in doc["thresholds"]}
        self.assertEqual(sum(by.values()), 4)
        self.assertTrue(by["both one above the edge"] and by["both everything"])
        for c in doc["timelines"]:
            p = r.PARAMS[c["params"]]
            d = r.Deployment(**c["deployment"])
            tag = bytes.fromhex(c["tag"])
            self.assertEqual(tag, r.signal_tag(p, d))
            tallies = [r.tally_for(tag, x["miner_yes"], x["miner_total"], int(x["witness_yes"]),
                                   int(x["witness_total"]), x["final_ok"]) for x in c["windows"]]
            self.assertEqual([s.name for s in r.states(p, d, tallies)], [x["state"] for x in c["windows"]], c["label"])
            self.assertEqual([x["state"] for x in c["windows"]], oracle(d, [x["marks"] == "P" for x in c["windows"]]))
            locked = [x for x in c["windows"] if x["state"] == "locked_in"]
            self.assertEqual(c["activation_height"] is not None, bool(locked), c["label"])
        hash_only = next(c for c in doc["timelines"] if c["label"].startswith("hash alone"))
        self.assertEqual(hash_only["windows"][-1]["state"], "failed")
        self.assertIsNone(hash_only["activation_height"])
        self.assertEqual(doc["deployments"]["rules_ids"][2]["rules_id"], doc["deployments"]["rules_ids"][3]["rules_id"])
        for f in doc["fields"]["fields"]:
            self.assertEqual(sorted(x.hex() for x in r.signal_tags(bytes.fromhex(f["field"]))), f["names"], f["label"])
        for d in doc["deployments"]["valid"]:
            self.assertEqual(d["tag"], d["id"][:32])


class ReviewB(unittest.TestCase):
    """`REVIEW-B-work/activation_boundaries.py`, part by part."""

    M, S = P, SP
    dep = r.Deployment(18, "example-a", 4, 8, 1)
    tag = r.signal_tag(P, dep)
    none = r.tally_for(tag, 0, N, 0, WT)
    yes = r.tally_for(tag, N, N, WT, WT)

    def test_part_01_window_edges(self):
        M, dep, none, yes = self.M, self.dep, self.none, self.yes
        self.assertEqual(r.window_first_height(M, 4), 224 * 720)
        self.assertEqual(r.cutoff_height(M, 4), 281 * 720)
        self.assertEqual(r.decision_height(M, 4), 282 * 720)
        for w in (0, 4, 5):
            d = r.decision_height(M, w)
            self.assertEqual((r.last_decided_window(M, d - 1), r.last_decided_window(M, d)), (w - 1, w))
        tl = [none] * 4 + [yes] + [none] * 6
        self.assertEqual(r.activation_height(M, dep, 4), 338 * 720)
        self.assertEqual(r.state_at(M, dep, tl, 338 * 720 - 1).name, r.LOCKED_IN)
        self.assertEqual(r.state_at(M, dep, tl, 338 * 720).name, r.ACTIVE)
        self.assertEqual(r.activation_height(M, dep, 4) % 720, 0)
        # A pass in window 3, before the quiet time ends, does not lock in.
        self.assertEqual(r.states(M, dep, [none] * 3 + [yes] + [none] * 6)[3].name, r.STARTED)

    def test_part_02_exact_thresholds(self):
        tag = self.tag
        for total in (1, 2, 3, 40_320, 40_321):
            half = total // 2
            self.assertEqual((r.tally_for(tag, half, total, 3, 3).passes(tag),
                              r.tally_for(tag, half + 1, total, 3, 3).passes(tag)), (False, True), total)
        for total in (3, 6, 7, 2**64 + 1, 3 * 2**126, 2**128 - 1):
            two = 2 * total // 3
            self.assertEqual((r.tally_for(tag, 1, 1, two, total).passes(tag),
                              r.tally_for(tag, 1, 1, two + 1, total).passes(tag)), (False, True), total)
        self.assertIs(r.tally_for(tag, 1, 1, 0, 0).passes(tag), False)

    def test_part_03_empty_set_one_witness_and_wide_sums(self):
        S = self.S
        blocks = [YES] * r.window_blocks(S)
        e0, e1, e2 = list(r.window_epochs(S, 2))
        cut = r.cutoff_height(S, 2)
        s = lambda k, e: r.Statement(k, YES, r.opening(S, e))   # noqa: E731
        tl = r.tally_window(S, 2, blocks, [({}, []), ({}, []), ({}, [])], cut)
        self.assertEqual((tl.witness_total, tl.passing_tags()), (0, []))
        tl = r.tally_window(S, 2, blocks, [({"a": 1}, [s("a", e)]) for e in (e0, e1, e2)], cut)
        self.assertEqual(tl.passing_tags(), [ONE])
        tl = r.tally_window(S, 2, blocks, [({"a": 1}, [s("a", e0)]), ({"a": 1}, [s("a", e1)]), ({"a": 1}, [])], cut)
        self.assertEqual(tl.passing_tags(), [])                # exactly two thirds
        # The finding: nothing pinned the width. Now the bound of each input is stated and checked, the
        # sums are exact above 128 bits, and vectors hold them (class Widths).
        big = 2**128 - 1
        tl = r.tally_window(S, 2, blocks, [({"a": big}, [s("a", e)]) for e in (e0, e1, e2)], cut)
        self.assertEqual(tl.witness_total, 3 * big)
        self.assertEqual(tl.passing_tags(), [ONE])
        self.assertEqual(err(r.tally_window, S, 2, blocks, [({"a": big + 1}, [])] * 3, cut), "config-weight")
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertIn("weights of 2^128 - 1", [c["label"] for c in doc["windows"]])
        self.assertTrue(any("256-bit" in n for n in doc["notes"]))

    def test_part_04_every_field_value(self):
        S = self.S
        self.assertEqual((r.check_signal(bytes(32)), r.check_signal(b"\xff" * 32)), (bytes(32), b"\xff" * 32))
        self.assertEqual([err(r.check_signal, x) for x in (2**32, -1, True, bytes(4))], ["signal-width"] * 4)
        e0, e1, e2 = list(r.window_epochs(S, 2))
        ones = b"\xff" * 32
        tl = r.tally_window(S, 2, [ones] * r.window_blocks(S),
                            [({"a": 5}, [r.Statement("a", ones, r.opening(S, e))]) for e in (e0, e1, e2)], r.cutoff_height(S, 2))
        # The finding: all ones locked in every deployment at once. A field now names at most two
        # deployments, and all ones names one tag that no definition has.
        self.assertEqual(tl.passing_tags(), [b"\xff" * 16])
        self.assertFalse(tl.passes(self.tag))
        self.assertNotIn(b"\xff" * 16, {r.signal_tag(P, d) for d in (self.dep, A)})

    def test_part_05_configuration_change_in_a_window(self):
        # The finding: the text did not say which configuration. It does now (the derived one), and the
        # vector holds the review's own numbers for both readings.
        p, w, blocks, rows, derived, in_force = r._config_case("a handoff in the middle of each epoch")
        cut = r.cutoff_height(p, w)
        rule, other = r.tally_window(p, w, blocks, derived, cut), r.tally_window(p, w, blocks, in_force, cut)
        self.assertEqual((rule.witness_yes[ONE], rule.witness_total, rule.passes(ONE)), (100, 120, True))
        self.assertEqual((other.witness_yes[ONE], other.witness_total, other.passes(ONE)), (60, 100, False))
        self.assertIn("DERIVES", r.tally_window.__doc__)

    def test_part_06_what_is_counted_for_a_witness(self):
        S = self.S
        e0 = list(r.window_epochs(S, 2))[0]
        cfg = {"a": 40, "b": 30, "c": 30}
        yes = lambda sts: r.witness_epoch_yes(S, e0, cfg, sts).get(ONE, 0)   # noqa: E731
        # The finding: a message for epoch e0 found in a block of epoch e0 + 1 was counted. Not any more.
        self.assertEqual(yes([r.Statement("a", YES, r.opening(S, e0 + 1) + 1)]), 0)
        self.assertEqual(yes([r.Statement("a", YES, r.opening(S, e0 + 1))]), 0)
        self.assertEqual(yes([r.Statement("a", YES, r.opening(S, e0 + 1) - 1)]), 40)
        self.assertEqual(yes([r.Statement("a", YES, r.opening(S, e0) - 1)]), 0)
        self.assertEqual(yes([r.Statement("a", YES, r.opening(S, e0)), r.Statement("a", NO, r.opening(S, e0) + 1)]), 0)
        self.assertEqual(err(r.witness_epoch_yes, S, e0, {"a": 0}, []), "config-weight")

    def test_part_07_final_ok_reads_a_slot(self):
        S = self.S
        e0, e1, e2 = list(r.window_epochs(S, 2))
        cut = r.cutoff_height(S, 2)
        cfg = {"a": 40, "b": 30, "c": 30}
        ep = [(cfg, [r.Statement("a", YES, r.opening(S, e)), r.Statement("b", YES, r.opening(S, e))]) for e in (e0, e1, e2)]
        blocks = [YES] * r.window_blocks(S)
        self.assertEqual((r.tally_window(S, 2, blocks, ep, cut).final_ok, r.tally_window(S, 2, blocks, ep, cut - 1).final_ok),
                         (True, False))
        # The finding: the argument was called a height. It is a slot, the text says so, and the block
        # that slot `cut` names is at height cut - 1: passing that height is the error the name invited.
        import inspect
        self.assertIn("finalized_slot", inspect.signature(r.tally_window).parameters)
        self.assertNotIn("finalized_height", inspect.signature(r.tally_window).parameters)
        height_of_the_block_the_cutoff_slot_names = cut - 1
        self.assertFalse(r.tally_window(S, 2, blocks, ep, height_of_the_block_the_cutoff_slot_names).final_ok)

    def test_part_09_a_definition_written_after_the_signals(self):
        M, dep = self.M, self.dep
        # A tag passes in window 5 while no table reads it.
        unk = r.Tally({NINE: N}, N, {NINE: WT}, WT, True)
        hist = [self.none] * 5 + [unk] + [self.none] * 4
        self.assertEqual(r.unknown_tags(M, [dep], 5, unk), [NINE])
        # The finding: a table that later gained a definition on the same bit read the old signals as
        # its own lock-in. A definition now answers only to its own tag, and its tag is a hash of it.
        late = r.Deployment(40, "written-later", 4, 8, 1)
        self.assertNotEqual(r.signal_tag(M, late), NINE)
        self.assertEqual([s.name for s in r.states(M, late, hist)][4:8], ["started", "started", "started", "failed"])
        self.assertEqual(r.rules_id_at(M, [dep, late], hist, r.decision_height(M, 9)), r.rules_id(M, []))
        # No choice of the free fields reaches a given tag short of a second preimage of 128 bits.
        for i in range(2_000):
            self.assertNotEqual(r.signal_tag(M, r.Deployment(40 + i % 7, "written-later-%d" % i, 4 + i % 3, 8 + i % 3 + i % 5, 1)), NINE)

    def test_part_10_two_definitions_never_share_a_signal(self):
        M = self.M
        d1, d2 = r.Deployment(30, "change-x", 4, 8, 1), r.Deployment(31, "change-y", 4, 8, 1)
        t1, t2 = r.signal_tag(M, d1), r.signal_tag(M, d2)
        self.assertNotEqual(t1, t2)
        for_x = r.tally_for(t1, N, N, WT, WT)                   # everyone signals for change-x
        tl = [self.none] * 4 + [for_x] + [self.none] * 4
        # The finding: both locked in on the same signals. Now only the one that was named does.
        self.assertEqual(r.states(M, d1, tl)[4].name, r.LOCKED_IN)
        self.assertEqual([s.name for s in r.states(M, d2, tl)][4:8], ["started", "started", "started", "failed"])
        h = r.activation_height(M, d1, 4)
        self.assertEqual(r.rules_id_at(M, [d1, d2], tl, h), r.rules_id(M, [d1]))
        r.check_table(M, [d1, d2])                              # they may sit in one table: each has its own tag
        self.assertEqual(err(r.check_table, M, [d1, d2, r.Deployment(32, "change-z", 4, 8, 1)]), "table-slots")

    def test_part_11_no_signal_without_the_operator(self):
        M, dep, none, yes = self.M, self.dep, self.none, self.yes
        tl = [none] * 4 + [yes] + [none] * 6
        tab = [dep]
        inside = r.window_first_height(M, 4)
        # The finding: a node that installed a release signalled for everything in its table. Now it
        # signals nothing until its operator names the deployment.
        self.assertEqual(r.signal_for(M, tab, tl, inside), r.NO_SIGNAL)
        self.assertEqual(r.signal_for(M, tab, tl, inside, ["example-a"]), r.sig(self.tag))
        self.assertEqual(r.signal_for(M, tab, tl, r.window_first_height(M, 3), ["example-a"]), r.NO_SIGNAL)
        self.assertEqual(r.signal_for(M, tab, tl, r.decision_height(M, 4), ["example-a"]), r.NO_SIGNAL)
        # Still signalling between the end of the passing window and its decision (two epochs of window 5).
        self.assertEqual(r.signal_for(M, tab, tl, r.decision_height(M, 4) - 1, ["example-a"]), r.sig(self.tag))
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertEqual({p["signal_no_opt_in"] for p in doc["signals"][0]["probes"]}, {r.NO_SIGNAL.hex()})

    def test_part_12_shape_checks(self):
        S = self.S
        p, w, blocks, ep, cut = r._small_window("passes")
        self.assertEqual(err(r.tally_window, S, 2, blocks[:-1], ep, cut), "window-blocks")
        self.assertEqual(r.tally_window(S, 2, blocks + [NO] * 10_000, ep, cut).miner_total, 10_018)
        self.assertEqual([err(r.check_deployment, P, r.Deployment(18, "x", 4, 7, 1)),
                          err(r.check_deployment, P, r.Deployment(18, "x", 4, 57, 1))], ["deployment-life"] * 2)
        self.assertIsNone(err(r.check_deployment, P, r.Deployment(18, "x", 4, 8, 1)))


if __name__ == "__main__":
    unittest.main()
