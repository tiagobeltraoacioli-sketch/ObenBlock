# SPDX-License-Identifier: AGPL-3.0-or-later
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

import hashlib
import inspect
import itertools
import json
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import obb_activation as r  # noqa: E402
import obb_growth_cap as g  # noqa: E402

P = r.PARAMS["mainnet"]
SP = r.PARAMS["small"]
N = r.window_blocks(P)
L = P["epoch_len"]
WT = 9_000_000
SPEC = r.DEMO_SPEC         # every deployment names what it specifies; the examples share one demo text
A = r.Deployment(18, "example-a", 4, 8, 1, SPEC)
TA = r.signal_tag(P, A)
ONE, THREE, NINE = r.demo_tag("one"), r.demo_tag("three"), r.demo_tag("nine")
YES, NO = r.sig(ONE), r.NO_SIGNAL
MERGE_DEPTH = 360          # docs/CONSENSUS.md, "Mergeset size and merge depth"
FIRM_GRID = 60             # docs/DESIGN-obenblock-poci.md: firm checkpoints sit on slots that are multiples of 60


def t(tag, my, wy, n=N, wt=WT):
    return r.tally_for(tag, my, n, wy, wt)


PASS, MINERS_ONLY, WITNESS_ONLY, NOTHING = t(TA, N, WT), t(TA, N, 0), t(TA, 0, WT), t(TA, 0, 0)


def D(w, p=P):
    return r.decision_height(p, w)


def err(fn, *args, **kw):
    try:
        fn(*args, **kw)
        return None
    except r.ActivationError as e:
        return e.args[0]


def steady(p, upto_slot, lag=70, grid=FIRM_GRID, first=FIRM_GRID):
    """Finality that follows the chain: the checkpoint of slot s is final in
    the state of the block at height s + lag, for every grid slot up to
    `upto_slot`."""
    return [(s + lag, s) for s in range(first, upto_slot + 1, grid)]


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
                # The decision point of a window is an epoch opening inside the next window, after the cutoff.
                d = r.decision_height(p, w)
                self.assertEqual(d % p["epoch_len"], 0)
                self.assertLess(r.window_end_height(p, w), r.cutoff_height(p, w))
                self.assertLess(r.cutoff_height(p, w), d)
                self.assertLess(d, r.window_end_height(p, w + 1))

    def test_last_due_window_is_the_inverse_of_decision_height(self):
        for name, p in r.PARAMS.items():
            self.assertEqual(r.last_due_window(p, 0), -1)
            for w in range(0, 9):
                d = r.decision_height(p, w)
                self.assertEqual(r.last_due_window(p, d), w, name)
                self.assertEqual(r.last_due_window(p, d - 1), w - 1, name)
                self.assertEqual(r.last_due_window(p, d + r.window_blocks(p) - 1), w, name)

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

    def test_the_first_epoch_opening_at_or_above_a_height(self):
        for h, want in ((0, 0), (1, 1), (719, 1), (720, 1), (721, 2), (1440, 2), (1441, 3)):
            self.assertEqual(r.ceil_epoch(P, h), want)
            self.assertGreaterEqual(r.opening(P, r.ceil_epoch(P, h)), h)
            self.assertLess(r.opening(P, r.ceil_epoch(P, h)) - h, L)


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
        self.assertTrue(PASS.passes(TA))
        # A tally changes a state only when its window is decided, and a window is decided only when
        # its cutoff is final. Without finality, eight windows in which everybody signals change nothing.
        self.assertEqual(r.decide(P, [PASS] * 8, []), [])
        short = [(r.cutoff_height(P, 7) + 5, r.cutoff_height(P, 0) - 1)]
        self.assertEqual(r.decide(P, [PASS] * 8, short), [])
        self.assertEqual(r.state_at(P, A, [], 10**9).name, "defined")

    def test_no_witness_weight_means_no_pass(self):
        self.assertFalse(t(TA, N, 0, wt=0).passes(TA))

    def test_tags_are_independent(self):
        tl = r.Tally({ONE: N}, N, {ONE: WT, THREE: WT}, WT)
        self.assertEqual(tl.passing_tags(), [ONE])
        self.assertFalse(tl.passes(THREE))            # witnesses only
        self.assertFalse(tl.passes(NINE))             # never named
        for bad in (b"", bytes(32), bytes(31) + b"\x01" * 2, bytes(16), ONE[:16], ONE[:31], "one"):
            self.assertEqual(err(tl.passes, bad), "tag-shape")

    def test_malformed_tallies_are_refused(self):
        for bad in (r.Tally({ONE: N + 1}, N, {}, WT), r.Tally({}, N, {ONE: WT + 1}, WT),
                    r.Tally({}, -1, {}, WT), r.Tally({}, N, {}, -1), r.Tally({bytes(32): 0}, N, {}, WT),
                    r.Tally({bytes(16): 0}, N, {}, WT), r.Tally({ONE[:16]: 0}, N, {}, WT),
                    r.Tally({}, N, {b"short": 0}, WT), r.Tally({ONE: True}, N, {}, WT),
                    r.Tally({}, 1 << 64, {}, WT)):
            with self.assertRaises(r.ActivationError):
                r.check_tally(bad)


class SignalField(unittest.TestCase):
    """A signal names deployments (review finding A-4)."""

    def test_every_value_of_the_field_is_valid(self):
        rng = random.Random(7)
        for field in [bytes(64), b"\xff" * 64] + [bytes(rng.randrange(256) for _ in range(64)) for _ in range(200)]:
            self.assertEqual(r.check_signal(field), field)
            self.assertLessEqual(len(r.signal_tags(field)), r.SIGNAL_SLOTS)
        for bad in (bytes(63), bytes(65), bytes(32), b"\xff" * 32, bytes(31), bytes(33), bytes(4), 0, 1, "00" * 64,
                    "00" * 32, None):
            self.assertEqual(err(r.check_signal, bad), "signal-width")

    def test_what_a_field_names(self):
        lo, hi = sorted((ONE, THREE))
        self.assertEqual(r.signal_tags(r.NO_SIGNAL), frozenset())
        self.assertEqual(r.signal_tags(lo + hi), {ONE, THREE})
        self.assertEqual(r.signal_tags(hi + lo), {ONE, THREE})                 # order means nothing
        self.assertEqual(r.signal_tags(ONE + ONE), {ONE})                      # a repeated slot names once
        self.assertEqual(r.signal_tags(r.EMPTY_SLOT + ONE), {ONE})
        self.assertEqual(r.signal_tags(b"\xff" * 64), {b"\xff" * 32})          # all ones names ONE tag, not everything

    def test_what_a_node_writes(self):
        lo, hi = sorted((ONE, THREE))
        self.assertEqual(r.encode_signal([]), r.NO_SIGNAL)
        self.assertEqual(r.encode_signal([ONE]), ONE + r.EMPTY_SLOT)
        self.assertEqual(r.encode_signal([hi, lo]), lo + hi)
        self.assertEqual(r.encode_signal([ONE, ONE]), ONE + r.EMPTY_SLOT)
        self.assertEqual(err(r.encode_signal, [ONE, THREE, NINE]), "signal-slots")
        self.assertEqual(err(r.encode_signal, [r.EMPTY_SLOT]), "tag-shape")
        self.assertEqual((r.SIGNAL_SLOTS, r.SIGNAL_TAG_BYTES, r.SIGNAL_BYTES), (2, 32, 64))

    def test_a_tag_is_the_whole_deployment_id(self):
        self.assertEqual(TA, r.deployment_id(P, A))
        self.assertEqual(len(TA), 32)
        # Every field of the definition moves the tag, and so does the chain.
        tags = {TA, r.signal_tag(P, r.Deployment(19, "example-a", 4, 8, 1, SPEC)), r.signal_tag(P, r.Deployment(18, "example-b", 4, 8, 1, SPEC)),
                r.signal_tag(P, r.Deployment(18, "example-a", 5, 9, 1, SPEC)), r.signal_tag(P, r.Deployment(18, "example-a", 4, 9, 1, SPEC)),
                r.signal_tag(P, r.Deployment(18, "example-a", 4, 8, 2, SPEC)),
                r.signal_tag(P, r.Deployment(18, "example-a", 4, 8, 1, r.demo_spec("another text"))),
                r.signal_tag(dict(P, chain_id=r.CHAIN_OBB_REGTEST), A)}
        self.assertEqual(len(tags), 8)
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

    def test_leaving_statements_out_never_adds_weight(self):
        # With one statement per key and epoch (the rule of the genesis format), a chain that includes
        # fewer statements never counts more weight for any tag: leaving statements out cannot help a pass.
        rng = random.Random(11)
        cfg = {"a": 40, "b": 30, "c": 20, "d": 10}
        fields = [NO, YES, r.sig(THREE), r.sig(ONE, THREE)]
        for _ in range(300):
            sts = [self.s(k, rng.choice(fields), rng.randrange(6)) for k in cfg if rng.random() < 0.8]
            full = r.witness_epoch_yes(SP, 6, cfg, sts)
            part = r.witness_epoch_yes(SP, 6, cfg, [x for x in sts if rng.random() < 0.6])
            for tag in (ONE, THREE):
                self.assertLessEqual(part.get(tag, 0), full.get(tag, 0))
        # The same for blocks: a chain with fewer signalling blocks counts fewer.
        self.assertFalse(r.miners_pass(9, 18))
        self.assertTrue(r.miners_pass(10, 18))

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
        for bad in (-1, 1, True, 1.0, bytes(4), bytes(33), bytes(32), bytes(63), bytes(65)):
            self.assertEqual(err(self.yes, [self.s("a", bad)]), "signal-width")

    def test_window_tally_from_blocks_and_statements(self):
        for case in r.SMALL_WINDOW_CASES:
            p, w, blocks, epochs = r._small_window(case)
            tl = r.tally_window(p, w, blocks, epochs)
            self.assertEqual(tl.miner_total, len(blocks), case)
            self.assertGreaterEqual(tl.miner_total, 18, case)
            self.assertEqual(tl.witness_total, sum(sum(c.values()) for c, _ in epochs), case)
            # Recount by hand, a different way: per tag, per epoch, per key.
            for tag in (ONE, THREE):
                names = lambda field: any(field[i:i + 32] == tag for i in (0, 32))   # noqa: E731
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
                  "a key outside the configuration is ignored": [],
                  "configurations change between epochs": [ONE], "two deployments in one window": sorted([ONE, THREE]),
                  "tags in any order, and one tag twice": [ONE], "weights of 2^128 - 1": [ONE],
                  "weights of 2^128 - 1, silent in one epoch of three": []}
        self.assertEqual(sorted(expect), sorted(r.SMALL_WINDOW_CASES))
        for case, tags in expect.items():
            self.assertEqual(r.tally_window(*r._small_window(case)).passing_tags(), tags, case)

    def test_window_shape_is_checked(self):
        p, w, blocks, epochs = r._small_window("passes")
        for args in ((p, w, blocks[:-1], epochs), (p, w, [], epochs), (p, w, blocks, epochs[:-1]),
                     (p, -1, blocks, epochs), (p, w, [bytes(4)] + blocks[1:], epochs)):
            with self.assertRaises(r.ActivationError):
                r.tally_window(*args)


class DerivedConfiguration(unittest.TestCase):
    """Which configuration the tally reads (review finding A-1): the one PoCI
    derives for the epoch, in force or not."""

    def run_case(self, case):
        p, w, blocks, rows, derived, in_force = r._config_case(case)
        return r.tally_window(p, w, blocks, derived), r.tally_window(p, w, blocks, in_force), rows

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
    design, for windows that are all decided on time: `passes[w]` says
    whether window w passes for the deployment. Returns the state name in
    force from each decision."""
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


def late_oracle(p, d, passes, heights):
    """The same, for windows decided at `heights[w]` (on time or late): the
    name in force at each decision, the lock window and the activation
    height. Written from the prose: the first counting window that passes
    locks in when it is decided; the rules apply from the first epoch
    opening at or above that decision plus `delay` windows; the deployment
    fails when its last counting window is decided without a pass."""
    names, lock, act = [], None, None
    for w, h in enumerate(heights):
        if lock is None and d.start <= w < d.timeout and passes[w]:
            lock = w
            first_opening = -(-h // p["epoch_len"]) * p["epoch_len"]
            act = first_opening + d.delay * p["period_epochs"] * p["epoch_len"]
        if lock is not None:
            names.append("active" if h >= act else "locked_in")
        elif w >= d.timeout - 1:
            names.append("failed")
        elif w >= d.start - 2:
            names.append("started")
        else:
            names.append("defined")
    return names, lock, act


class StateMachine(unittest.TestCase):
    def run_marks(self, d, marks):
        tag = r.signal_tag(P, d)
        table = {"P": (N, WT), "m": (N, 0), "w": (0, WT), ".": (0, 0)}
        decided = r.on_time(P, [t(tag, *table[c]) for c in marks])
        return r.states(P, d, decided), decided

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
        for marks in ("mmmmmmmmmm", "wwwwwwwwww", "mwmwmwmwmw"):
            self.assertNotIn("locked_in", self.names(A, marks), marks)
            self.assertEqual(self.names(A, marks)[-1], "failed", marks)
        # Everybody signals in every counting window and finality stops one checkpoint below the first
        # counting window's cutoff: that window is never decided, so nothing locks in (and nothing fails).
        c4 = r.cutoff_height(P, 4)
        decided = r.decide(P, [PASS] * 10, steady(P, c4 - FIRM_GRID))
        self.assertEqual(len(decided), 4)
        self.assertEqual([s.name for s in r.states(P, A, decided)], ["defined", "defined", "started", "started"])
        self.assertEqual(r.state_at(P, A, decided, D(40)).name, "started")

    def test_the_last_counting_window_can_lock_in(self):
        names = self.names(A, ".......P..")
        self.assertEqual(names[6:], ["started", "locked_in", "active", "active"])

    def test_windows_outside_the_life_do_not_count(self):
        self.assertEqual(self.names(A, "PPPP......")[-1], "failed")
        self.assertEqual(self.names(A, "........PP")[-1], "failed")

    def test_lock_in_cannot_be_undone_and_active_is_terminal(self):
        for tail in (".....", "mw...", "PPPPP"):
            self.assertEqual(self.names(A, "....P" + tail)[4:], ["locked_in"] + ["active"] * 5, tail)

    def test_the_delay(self):
        for delay in (1, 2, 3, 26):
            d = r.Deployment(18, "example-a", 4, 8, delay, SPEC)
            sts, _ = self.run_marks(d, "....P" + "." * 30)
            first_active = next(w for w, s in enumerate(sts) if s.name == "active")
            self.assertEqual(first_active, 4 + delay)
            self.assertEqual(sts[4], r.State("locked_in", 4, D(4)))
            self.assertEqual(r.activation_height(P, d, D(4)), D(4 + delay))
            self.assertEqual(r.activation_height(P, d, D(4)) - D(4), delay * N)
            self.assertEqual(r.activation_height(P, d, D(4)) % P["epoch_len"], 0)

    def test_state_at_a_height(self):
        sts, decided = self.run_marks(A, "....P.....")
        self.assertEqual(r.state_at(P, A, decided, 0).name, "defined")
        for w, s in enumerate(sts):
            dh = D(w)
            self.assertEqual(r.state_at(P, A, decided, dh), s)
            self.assertEqual(r.state_at(P, A, decided, dh + N - 1), s)
            if w:
                self.assertEqual(r.state_at(P, A, decided, dh - 1), sts[w - 1])
        act = r.activation_height(P, A, D(4))
        self.assertFalse(r.is_active(P, A, decided, act - 1))
        self.assertTrue(r.is_active(P, A, decided, act))
        # A chain on which only three windows are decided: the state is the one after the third decision,
        # however high the block.
        self.assertEqual(r.state_at(P, A, decided[:3], D(5)).name, "started")
        self.assertEqual(r.state_at(P, A, decided[:2], D(5)).name, "defined")

    def test_started_is_announced_before_the_first_counting_window_begins(self):
        for start in range(4, 12):
            d = r.Deployment(18, "example-a", start, start + 4, 1, SPEC)
            sts, _ = self.run_marks(d, "." * (start + 6))
            first_started = next(w for w, s in enumerate(sts) if s.name == "started")
            self.assertEqual(first_started, start - 2)
            self.assertLess(D(first_started), r.window_first_height(P, start))
        # On the short clocks a deployment may count from window 1: it is started from genesis.
        d = r.Deployment(18, "example-a", 1, 5, 1, SPEC)
        self.assertEqual(r.initial_state(d).name, "started")

    def test_against_the_second_implementation_exhaustively(self):
        # Every pass/fail pattern over 9 windows, for several deployments.
        for d in (r.Deployment(18, "x", 4, 8, 1, SPEC), r.Deployment(18, "x", 4, 8, 2, SPEC), r.Deployment(18, "x", 5, 9, 1, SPEC),
                  r.Deployment(18, "x", 4, 9, 3, SPEC)):
            tag = r.signal_tag(P, d)
            yes, no = t(tag, N, WT), t(tag, 0, 0)
            for bits in itertools.product((False, True), repeat=9):
                decided = r.on_time(P, [yes if b else no for b in bits])
                self.assertEqual([s.name for s in r.states(P, d, decided)], oracle(d, bits), (d, bits))

    def test_random_timelines_keep_the_invariants(self):
        rng = random.Random(20261222)
        for _ in range(3_000):
            start = rng.randrange(4, 12)
            d = r.Deployment(18, "x", start, start + rng.randrange(4, 10), rng.randrange(1, 5), SPEC)
            tag = r.signal_tag(P, d)
            kinds = [t(tag, N, WT), t(tag, N, 0), t(tag, 0, WT), t(tag, 0, 0)]
            tallies = [rng.choice(kinds) for _ in range(rng.randrange(1, 30))]
            decided = r.on_time(P, tallies)
            sts = r.states(P, d, decided)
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
                    self.assertTrue(tallies[lock].passes(tag))          # both thresholds
                    self.assertEqual(s.name == "active", w >= lock + d.delay)
                if s.name == "failed":
                    self.assertFalse(any(tallies[x].passes(tag) for x in range(d.start, min(d.timeout, w + 1))))

    def test_bad_calls(self):
        with self.assertRaises(r.ActivationError):
            r.next_state(P, A, r.State("nonsense"), 0, r.Decided(D(0), NOTHING))
        with self.assertRaises(r.ActivationError):
            r.next_state(P, A, r.State("defined"), -1, r.Decided(D(0), NOTHING))


def order(name):
    return {"defined": 0, "started": 1, "locked_in": 2, "failed": 2, "active": 3}[name]


class LateDecisions(unittest.TestCase):
    """A stalled window is decided late, not dropped (review finding A-3)."""

    def test_when_a_window_is_decided(self):
        c4, d4 = r.cutoff_height(P, 4), D(4)
        for steps, want in (
                ([(c4 + 130, c4)], d4),                 # final in time: decided at the decision point
                ([(d4 - 1, c4)], d4),                   # final in the state of the parent of the block at D_w
                ([(d4, c4)], d4 + 1),                   # final in the state of the block at D_w: one block late
                ([(d4 + 5_000, c4)], d4 + 5_001),
                ([(c4 + 130, c4 + 60)], d4),            # a checkpoint above the cutoff makes the cutoff final
                ([(c4 + 130, c4 - 1)], None),           # one slot short
                ([(c4 + 130, c4 - 60)], None),
                ([], None)):
            self.assertEqual(r.decided_height(P, 4, steps), want, steps)
        # Slot c names the block at height c - 1: a checkpoint ON the cutoff slot makes every block below
        # the cutoff final. The height of that last block is one less, and is not enough as a slot.
        self.assertTrue(r.final_ok(P, 4, c4))
        self.assertFalse(r.final_ok(P, 4, c4 - 1))
        for bad in (-1, True, 1.0, None):
            self.assertEqual(err(r.final_ok, P, 4, bad), "finality-slot")
        for bad in ([(5, 5), (5, 6)], [(5, 5), (6, 5)], [(6, 5), (5, 6)], [(5, 5.0)], [(-1, 0)]):
            self.assertEqual(err(r.decided_height, P, 4, bad), "finality-order")

    def test_against_a_walk_over_every_block(self):
        # A second way to find the decided height: give every block of a chain the finalized slot of
        # its state and walk the heights. Small clock, random finality with stalls.
        rng = random.Random(3)
        top = 40 * SP["epoch_len"]
        for _ in range(300):
            slot_at, steps, cur, stalled_until = [], [], 0, 0
            for h in range(top + 1):
                if h >= stalled_until and rng.random() < 0.02:
                    stalled_until = h + rng.randrange(1, 60)
                if h >= stalled_until and cur < h and rng.random() < 0.4:
                    cur = rng.randrange(cur + 1, h + 1)         # never above the block's own height
                    steps.append((h, cur))
                slot_at.append(cur)
            got = []
            for w in range(0, 10):
                cut, dp = r.cutoff_height(SP, w), r.decision_height(SP, w)
                self.assertLessEqual(dp, top)
                want = next((h for h in range(dp, top + 2) if slot_at[h - 1] >= cut), None)
                self.assertEqual(r.decided_height(SP, w, steps), want, (w, steps))
                got.append(want)
            # Windows are decided in order, and the list of decisions ends at the first undecided window.
            done = list(itertools.takewhile(lambda x: x is not None, got))
            self.assertTrue(all(x is None for x in got[len(done):]))
            self.assertEqual(done, sorted(done))
            decided = r.decide(SP, [r.Tally({}, 18, {}, 0)] * 10, steps)
            self.assertEqual([x.height for x in decided], done)

    def test_a_window_whose_cutoff_becomes_final_late_still_counts(self):
        # The last counting window passes; finality is one checkpoint short at its decision point and
        # resumes three epochs later.
        c7, d7 = r.cutoff_height(P, 7), D(7)
        resume = d7 + 3 * L + 7
        steps = (steady(P, c7 - FIRM_GRID) + [(resume, c7 + 3 * L)]
                 + steady(P, r.cutoff_height(P, 9), first=c7 + 3 * L + FIRM_GRID, lag=700))
        tallies = [NOTHING] * 7 + [PASS] + [NOTHING] * 2
        decided = r.decide(P, tallies, steps)
        self.assertEqual([x.height - D(w) for w, x in enumerate(decided)], [0] * 7 + [3 * L + 8, 0, 0])
        sts = r.states(P, A, decided)
        self.assertEqual([s.name for s in sts][6:], ["started", "locked_in", "locked_in", "active"])
        self.assertEqual(sts[7], r.State("locked_in", 7, resume + 1))
        # Active from the first epoch opening at or above the decision, plus the delay: four epochs
        # later than a decision on time would have given.
        act = r.activation_height(P, A, resume + 1)
        self.assertEqual(act, D(8) + 4 * L)
        self.assertEqual((r.state_at(P, A, decided, act - 1).name, r.state_at(P, A, decided, act).name),
                         ("locked_in", "active"))
        # Until the late decision the deployment is neither failed nor locked in.
        self.assertEqual(r.state_at(P, A, decided, resume).name, "started")
        self.assertEqual(r.state_at(P, A, decided, resume + 1).name, "locked_in")

    def test_the_timeout_counts_decided_windows(self):
        # Nobody signals. The deployment fails when its last counting window (7) is decided, not when the
        # chain reaches the height at which that would ordinarily happen.
        late_by = 5 * N + 123
        decided = [r.Decided(D(w), NOTHING) for w in range(7)] + [r.Decided(D(7) + late_by, NOTHING)]
        self.assertEqual(r.state_at(P, A, decided, D(7)).name, "started")
        self.assertEqual(r.state_at(P, A, decided, D(7) + late_by - 1).name, "started")
        self.assertEqual(r.state_at(P, A, decided, D(7) + late_by).name, "failed")
        # Never decided: never failed, never locked in.
        self.assertEqual(r.state_at(P, A, decided[:7], D(500)).name, "started")
        # A pass in a window after the life stays outside the life, however the decisions fall.
        both = decided + [r.Decided(D(7) + late_by, PASS)]
        self.assertEqual([s.name for s in r.states(P, A, both)][7:], ["failed", "failed"])

    def test_windows_decided_at_one_block_are_decided_in_order(self):
        # Finality resumes above the cutoffs of windows 6, 7 and 8 at once.
        back = D(8) + 900
        steps = steady(P, r.cutoff_height(P, 6) - FIRM_GRID) + [(back, r.cutoff_height(P, 8) + FIRM_GRID)]
        for marks, want in ((".......P.", ["started", "locked_in", "locked_in"]),    # the last counting window passes
                            ("......PP.", ["locked_in", "locked_in", "locked_in"]),  # the first pass is the lock-in
                            ("........P", ["started", "failed", "failed"]),          # a pass after the life: failed first
                            (".........", ["started", "failed", "failed"])):
            tallies = [PASS if c == "P" else NOTHING for c in marks]
            decided = r.decide(P, tallies, steps)
            self.assertEqual([x.height for x in decided][6:], [back + 1] * 3, marks)
            sts = r.states(P, A, decided)
            self.assertEqual([s.name for s in sts][6:], want, marks)
            lock = [s.lock_window for s in sts if s.lock_window is not None]
            self.assertEqual(lock[:1], [marks.index("P")] if "locked_in" in want else [])

    def test_the_activation_height_of_a_late_lock_in(self):
        for delay in (1, 2, 26):
            d = r.Deployment(18, "example-a", 4, 8, delay, SPEC)
            base = D(4)
            for late, epochs_later in ((0, 0), (1, 1), (L - 1, 1), (L, 1), (L + 1, 2), (N, 56), (N + 1, 57)):
                h = r.activation_height(P, d, base + late)
                self.assertEqual(h, D(4 + delay) + epochs_later * L, (delay, late))
                self.assertEqual(h % L, 0)
                # Never sooner than `delay` whole windows after the decision, never an epoch more than that.
                self.assertGreaterEqual(h - (base + late), delay * N)
                self.assertLess(h - (base + late), delay * N + L)
            # A later decision never gives an earlier activation.
            hs = [r.activation_height(P, d, base + x) for x in range(0, 3 * L, 37)]
            self.assertEqual(hs, sorted(hs))

    def test_random_late_timelines_against_the_second_implementation(self):
        rng = random.Random(1222)
        for _ in range(2_000):
            start = rng.randrange(4, 10)
            d = r.Deployment(18, "x", start, start + rng.randrange(4, 8), rng.randrange(1, 4), SPEC)
            tag = r.signal_tag(P, d)
            yes, no = t(tag, N, WT), t(tag, 0, 0)
            passes = [rng.random() < 0.25 for _ in range(rng.randrange(1, 22))]
            heights, prev = [], 0
            for w in range(len(passes)):
                late = rng.choice((0, 0, 0, 1, L, rng.randrange(0, 3 * N)))
                prev = max(prev, D(w) + late)
                heights.append(prev)
            decided = [r.Decided(h, yes if ok else no) for h, ok in zip(heights, passes)]
            names, lock, act = late_oracle(P, d, passes, heights)
            sts = r.states(P, d, decided)
            self.assertEqual([s.name for s in sts], names)
            got_lock = next((s for s in sts if s.lock_window is not None), None)
            self.assertEqual(None if got_lock is None else got_lock.lock_window, lock)
            if lock is not None:
                self.assertEqual(r.activation_height(P, d, got_lock.lock_height), act)
                self.assertEqual((r.is_active(P, d, decided, act - 1), r.is_active(P, d, decided, act)), (False, True))
            # The same windows decided on time: the same window locks in, or the deployment fails all the
            # same. Lateness moves heights and nothing else.
            on = r.states(P, d, r.on_time(P, [x.tally for x in decided]))
            self.assertEqual(next((s.lock_window for s in on if s.lock_window is not None), None), lock)
            self.assertEqual("failed" in [s.name for s in on], "failed" in names)

    def test_stalling_cannot_choose_what_is_counted(self):
        # 1. The tally of a window has no input but the window's own content: no finality, no height of
        #    decision, nothing a staller controls.
        self.assertEqual(list(inspect.signature(r.tally_window).parameters), ["p", "w", "block_signals", "epochs"])
        self.assertEqual(list(r.Tally.__dataclass_fields__), ["miner_yes", "miner_total", "witness_yes", "witness_total"])
        # 2. Nothing at or above the window's end, so nothing at or above the cutoff, enters it: statements
        #    placed there (for the window's epochs or for later ones) change nothing.
        p, w, blocks, epochs = r._small_window("nine of eighteen blocks")
        base = r.tally_window(p, w, blocks, epochs)
        rng = random.Random(5)
        end, cut = r.window_end_height(p, w), r.cutoff_height(p, w)
        self.assertLess(end, cut)
        for _ in range(200):
            extra = [r.Statement(rng.choice("abc"), YES, rng.randrange(end, cut + 100)) for _ in range(rng.randrange(1, 6))]
            stuffed = [(cfg, list(sts) + extra) for cfg, sts in epochs]
            self.assertEqual(r.tally_window(p, w, blocks, stuffed), base)
        # 3. The decision needs that same cutoff final, so what is counted is final when it is counted,
        #    however late: the finalized slot is at or above the cutoff at every decided height.
        c7 = r.cutoff_height(P, 7)
        steps = steady(P, c7 - FIRM_GRID) + [(D(9) + 11, c7)]
        h = r.decided_height(P, 7, steps)
        self.assertEqual(h, D(9) + 12)
        self.assertTrue(r.final_ok(P, 7, [s for at, s in steps if at <= h - 1][-1]))
        self.assertFalse(r.final_ok(P, 7, [s for at, s in steps if at <= h - 2][-1]))
        # 4. So a staller moves the height of a decision and nothing else: with the same window contents,
        #    every schedule of late decisions locks in the same window or fails the same deployment.
        for marks in (".....P....", "....w.m.P.", "......mP..", ".........."):
            tallies = [{"P": PASS, "m": MINERS_ONLY, "w": WITNESS_ONLY, ".": NOTHING}[c] for c in marks]
            outcomes = set()
            for _ in range(60):
                heights, prev = [], 0
                for x in range(len(marks)):
                    prev = max(prev, D(x) + rng.choice((0, 0, 1, rng.randrange(0, 4 * N))))
                    heights.append(prev)
                sts = r.states(P, A, [r.Decided(hh, x) for hh, x in zip(heights, tallies)])
                outcomes.add((next((s.lock_window for s in sts if s.lock_window is not None), None), sts[-1].name == "failed"))
            self.assertEqual(len(outcomes), 1, marks)

    def test_bad_decision_lists_are_refused(self):
        ok = r.on_time(P, [NOTHING] * 3)
        r.check_decided(P, ok)
        for bad in ([r.Decided(D(0) - 1, NOTHING)],                                   # below its decision point
                    ok[:1] + [r.Decided(D(1) - 1, NOTHING)],
                    [r.Decided(D(2), NOTHING), r.Decided(D(1), NOTHING)],             # going back
                    [r.Decided(float(D(0)), NOTHING)],
                    [r.Decided(D(0), r.Tally({ONE: N + 1}, N, {}, WT))]):
            with self.assertRaises(r.ActivationError):
                r.check_decided(P, bad)
        self.assertEqual(err(r.states, P, A, [r.Decided(D(0) - 1, NOTHING)]), "decided-order")


class Deployments(unittest.TestCase):
    def test_bounds(self):
        r.check_deployment(P, A)
        for d, want in ((r.Deployment(1, "x", 4, 8, 1, SPEC), "deployment-obip"), (r.Deployment(18, "x", 3, 8, 1, SPEC), "deployment-quiet"),
                        (r.Deployment(18, "x", 4, 7, 1, SPEC), "deployment-life"), (r.Deployment(18, "x", 4, 57, 1, SPEC), "deployment-life"),
                        (r.Deployment(18, "x", 4, 8, 0, SPEC), "deployment-delay"), (r.Deployment(18, "x", 4, 8, 27, SPEC), "deployment-delay"),
                        (r.Deployment(18, "X", 4, 8, 1, SPEC), "deployment-name"), (r.Deployment(18, "é", 4, 8, 1, SPEC), "deployment-name"),
                        (r.Deployment(18, 7, 4, 8, 1, SPEC), "deployment-name"), (r.Deployment(18, "x", True, 8, 1, SPEC), "deployment-type")):
            self.assertEqual(err(r.check_deployment, P, d), want, d)

    def test_the_quiet_time_is_two_share_windows(self):
        # No window counts before epoch 224 = 2 x the 112-epoch share window (obb_growth_cap PARAMS).
        self.assertEqual(P["quiet_periods"] * P["period_epochs"], 2 * g.PARAMS["obenblock"]["window_epochs"])

    def test_the_earliest_possible_activation(self):
        first = r.Deployment(18, "x", P["quiet_periods"], P["quiet_periods"] + 4, 1, SPEC)
        h = r.activation_height(P, first, D(first.start))
        self.assertEqual(h, (6 * 56 + 2) * 720)                 # epoch 338
        self.assertEqual(h * 30 / 86_400, 84.5)                 # days after genesis at 30 s blocks
        self.assertEqual(h, r.earliest_activation_height(P, D(first.start)))

    def test_every_field_changes_the_id(self):
        base = r.deployment_id(P, A)
        for other in (r.Deployment(19, "example-a", 4, 8, 1, SPEC), r.Deployment(18, "example-b", 4, 8, 1, SPEC),
                      r.Deployment(18, "example-a", 5, 9, 1, SPEC), r.Deployment(18, "example-a", 4, 9, 1, SPEC),
                      r.Deployment(18, "example-a", 4, 8, 2, SPEC),
                      r.Deployment(18, "example-a", 4, 8, 1, r.demo_spec("another text"))):
            self.assertNotEqual(r.deployment_id(P, other), base, other)
        self.assertNotEqual(r.deployment_id(dict(P, chain_id=r.CHAIN_OBB_REGTEST), A), base)
        self.assertEqual(len(base), 32)

    def test_table(self):
        b = r.Deployment(19, "example-b", 4, 8, 1, SPEC)
        r.check_table(P, [A, b])                                            # two may count together
        for tab, want in (([A, b, r.Deployment(20, "example-c", 7, 11, 1, SPEC)], "table-slots"),
                          ([A, b, r.Deployment(20, "example-c", 4, 8, 1, SPEC)], "table-slots"),
                          ([A, r.Deployment(19, "example-a", 9, 13, 1, SPEC)], "table-name"),
                          ([A, r.Deployment(18, "x", 3, 8, 1, SPEC)], "deployment-quiet")):
            self.assertEqual(err(r.check_table, P, tab), want)
        r.check_table(P, [A, b, r.Deployment(20, "example-c", 8, 12, 1, SPEC)])   # [start, timeout) is half open
        r.check_table(P, [A, b, r.Deployment(20, "example-c", 8, 12, 1, SPEC), r.Deployment(21, "example-d", 8, 12, 1, SPEC)])
        r.check_table(P, [])

    def test_rules_id(self):
        b = r.Deployment(19, "example-b", 5, 9, 1, SPEC)
        self.assertEqual(r.rules_id(P, [A, b]), r.rules_id(P, [b, A]))
        ids = {r.rules_id(P, []), r.rules_id(P, [A]), r.rules_id(P, [b]), r.rules_id(P, [A, b]),
               r.rules_id(r.PARAMS["regtest"], [])}
        self.assertEqual(len(ids), 5)
        with self.assertRaises(r.ActivationError):
            r.rules_id(P, [A, A])

    def test_rules_id_changes_exactly_at_activation(self):
        decided = r.on_time(P, [NOTHING] * 4 + [PASS] + [NOTHING] * 4)
        act = r.activation_height(P, A, D(4))
        empty, with_a = r.rules_id(P, []), r.rules_id(P, [A])
        for h in (0, D(4), act - 1):                                       # locked in is not yet in force
            self.assertEqual(r.rules_id_at(P, [A], decided, h), empty)
        for h in (act, act + 1, act + N):
            self.assertEqual(r.rules_id_at(P, [A], decided, h), with_a)
        # A node whose table lacks the deployment keeps the old id.
        self.assertEqual(r.rules_id_at(P, [], decided, act), empty)

    def test_signals_are_opt_in_and_unknown_tags_are_seen(self):
        b = r.Deployment(19, "example-b", 5, 9, 1, SPEC)
        tb = r.signal_tag(P, b)
        decided = r.on_time(P, [NOTHING] * 5 + [PASS] + [NOTHING] * 4)
        sig = lambda h, names=(): r.signal_for(P, [A, b], decided, h, names)   # noqa: E731
        both = ["example-a", "example-b"]
        for h in (0, r.window_first_height(P, 4), r.window_first_height(P, 5), D(5)):
            self.assertEqual(sig(h), r.NO_SIGNAL)                            # no opt-in, no signal, anywhere
        self.assertEqual(sig(r.window_first_height(P, 3), both), r.NO_SIGNAL)
        self.assertEqual(sig(r.window_first_height(P, 4), both), r.sig(TA))
        self.assertEqual(sig(r.window_first_height(P, 5), both), r.sig(TA, tb))
        self.assertEqual(sig(r.window_first_height(P, 5), ["example-b"]), r.sig(tb))
        self.assertEqual(sig(D(5), both), r.sig(tb))                         # example-a is locked in: nothing to signal
        self.assertEqual(sig(r.window_first_height(P, 9), both), r.NO_SIGNAL)
        self.assertEqual(err(sig, 0, ["example-z"]), "signal-unknown-name")
        seen = r.Tally({TA: N, NINE: N}, N, {TA: WT, NINE: WT}, WT)
        at5 = r.on_time(P, [NOTHING] * 5 + [seen])
        self.assertEqual([(w, tag) for w, tag, _ in r.unknown_passes(P, [A, b], at5)], [(5, NINE)])
        self.assertEqual([(w, tag) for w, tag, _ in r.unknown_passes(P, [], at5)], [(5, x) for x in sorted([TA, NINE])])
        at2 = r.on_time(P, [NOTHING] * 2 + [seen])
        self.assertEqual(r.unknown_passes(P, [A, b], at2), [])               # below the quiet time nothing can count


class RuleSetAndVotes(unittest.TestCase):
    """What blocks commit to and votes sign (review finding A-2): the rule
    set is in what a vote signs, not in the configuration id."""

    decided = r.on_time(P, [NOTHING] * 4 + [PASS] + [NOTHING] * 4)
    H = r.activation_height(P, A, D(4))
    old_cfg, new_cfg = r.demo_config_id("epoch-337"), r.demo_config_id("epoch-338")

    def vid(self, table, cfg, slot):
        return r.vote_config_id_at(P, table, self.decided, cfg, slot)

    def test_the_preimage(self):
        cfg, rules = self.old_cfg, r.rules_id(P, [A])
        th = hashlib.sha256(b"OBB/activation/vote-config").digest()
        want = hashlib.sha256(th + th + cfg + rules).digest()
        self.assertEqual(r.vote_config_id(cfg, rules), want)
        self.assertEqual(len(th + th + cfg + rules), 128)
        self.assertEqual(r.TAG_VOTE_CONFIG, b"OBB/activation/vote-config")
        # Both halves move it, and the order is fixed.
        self.assertEqual(len({want, r.vote_config_id(self.new_cfg, rules), r.vote_config_id(cfg, r.rules_id(P, [])),
                              r.vote_config_id(rules, cfg)}), 4)
        for bad in ((cfg[:31], rules), (cfg, rules + b"\x00"), ("x" * 32, rules), (cfg, None)):
            self.assertEqual(err(r.vote_config_id, *bad), "vote-config-width")

    def test_a_target_names_the_block_below_its_slot(self):
        self.assertEqual([r.target_height(s) for s in (1, 60, self.H, self.H + 10)], [0, 59, self.H - 1, self.H + 9])
        for bad in (0, -1, True, 1.5):
            self.assertEqual(err(r.target_height, bad), "target-slot")

    def test_the_rule_set_of_a_vote_changes_exactly_at_the_activation_height(self):
        H = self.H
        self.assertEqual(H, 338 * 720)
        before, after = r.vote_config_id(self.old_cfg, r.rules_id(P, [])), r.vote_config_id(self.old_cfg, r.rules_id(P, [A]))
        self.assertNotEqual(before, after)
        # One configuration in force across the activation (the handoff has not happened yet): every
        # target that names a block below H is signed under the old rule set, every target that names a
        # block at or above H under the new one. Slot H names block H - 1, the last block of the old rules.
        for slot in range(H - 130, H + 131):
            self.assertEqual(self.vid([A], self.old_cfg, slot), before if slot <= H else after, slot)
        # On the grids: the last old-rules target is slot H itself; the first new-rules targets are
        # H + 10 (confirmations) and H + 60 (firm).
        self.assertEqual((H % 10, H % 60), (0, 0))
        self.assertEqual([self.vid([A], self.old_cfg, s) == after for s in (H, H + 10, H + 60)], [False, True, True])

    def test_whatever_the_handoff_does(self):
        H = self.H
        # The handoff to the next configuration may come 61 blocks after the activation, a thousand
        # blocks after it, or (finality stalled) never. Wherever it falls, votes of a node with the
        # deployment and of a node without it are the same up to slot H and differ above it.
        for handoff_slot in (H + 61, H + 1_000, None):
            for slot in list(range(H - 70, H + 131)) + [H + 999, H + 1_000, H + 1_001, H + 5_000]:
                cfg = self.new_cfg if handoff_slot is not None and slot >= handoff_slot else self.old_cfg
                same = self.vid([A], cfg, slot) == self.vid([], cfg, slot)
                self.assertEqual(same, slot <= H, (handoff_slot, slot))
        # The configuration id is the same for both kinds of node the whole time: it does not carry the
        # rule set, so a change of configuration and a change of rules are two separate events.
        self.assertNotEqual(self.vid([A], self.old_cfg, H + 60), self.vid([A], self.new_cfg, H + 60))
        self.assertNotEqual(self.vid([A], self.old_cfg, H), self.vid([A], self.new_cfg, H))

    def test_a_block_commits_the_rule_set_of_its_own_height(self):
        H = self.H
        old, new = r.rules_id(P, []), r.rules_id(P, [A])
        self.assertEqual([r.rules_id_at(P, [A], self.decided, h) for h in (H - 1, H, H + 1)], [old, new, new])
        self.assertEqual([r.rules_id_at(P, [], self.decided, h) for h in (H - 1, H, H + 1)], [old, old, old])
        # A lock-in decided late moves the height at which blocks and votes change, together.
        late = [r.Decided(x.height + (1 if w >= 4 else 0), x.tally) for w, x in enumerate(self.decided)]
        H2 = r.activation_height(P, A, D(4) + 1)
        self.assertEqual(H2, H + L)
        self.assertEqual([r.rules_id_at(P, [A], late, h) for h in (H, H2 - 1, H2)], [old, old, new])
        self.assertEqual([r.vote_config_id_at(P, [A], late, self.old_cfg, s) == r.vote_config_id(self.old_cfg, new)
                          for s in (H + 60, H2, H2 + 10)], [False, False, True])

    def test_the_vectors_pin_it(self):
        v = json.loads(r.VECTOR_FILE.read_text())["votes"]
        self.assertEqual(v["activation_height"], self.H)
        self.assertEqual([b["rules_id"] == b["rules_id_of_a_node_without_the_deployment"] for b in v["blocks"]],
                         [True, False, False])
        same = [x["vote_config_id"] == x["vote_config_id_of_a_node_without_the_deployment"] for x in v["votes"]]
        self.assertEqual(same, [True, True, False, False, False])
        self.assertEqual([x["target_slot"] - self.H for x in v["votes"]], [-60, 0, 10, 60, 60])
        for x in v["votes"]:
            self.assertEqual(x["target_height"], x["target_slot"] - 1)
            self.assertEqual(r.vote_config_id(bytes.fromhex(x["config_id"]), bytes.fromhex(x["rules_id"])).hex(),
                             x["vote_config_id"])
        # The last two: one target, two configurations, one rule set.
        self.assertEqual(v["votes"][3]["rules_id"], v["votes"][4]["rules_id"])
        self.assertNotEqual(v["votes"][3]["vote_config_id"], v["votes"][4]["vote_config_id"])


class Halt(unittest.TestCase):
    """The node rule for a change it cannot read (review finding A-2)."""

    X = r.Deployment(30, "unknown-to-the-node", 4, 8, 1, SPEC)
    TX = r.signal_tag(P, X)

    def at(self, w, tally, late=0, length=8):
        return [r.Decided(D(i) + (late if i >= w else 0), tally if i == w else NOTHING) for i in range(length)]

    def test_an_unknown_pass_halts_at_the_earliest_height_it_could_activate(self):
        decided = self.at(5, t(self.TX, N, WT))
        halt = r.halt_height(P, [A], decided)
        self.assertEqual(halt, D(5) + N)                                    # the decision plus one window
        self.assertEqual(halt, r.earliest_activation_height(P, D(5)))
        self.assertEqual([r.accepts_height(P, [A], decided, h) for h in (D(5), halt - 1, halt, halt + 1, halt + 10 * N)],
                         [True, True, False, False, False])
        self.assertEqual(r.unknown_passes(P, [A], decided), [(5, self.TX, halt)])
        # Decided late: the halt moves with the decision, to the first epoch opening at or above it
        # plus one window.
        self.assertEqual(r.halt_height(P, [A], self.at(5, t(self.TX, N, WT), late=1)), D(5) + N + L)
        self.assertEqual(r.halt_height(P, [A], self.at(5, t(self.TX, N, WT), late=L)), D(5) + N + L)

    def test_the_halt_is_never_above_the_height_at_which_the_change_applies(self):
        # Whatever the unknown definition is, the node stops at or below the first block of its rules.
        rng = random.Random(9)
        for delay in range(1, 27):
            for _ in range(20):
                start = rng.randrange(4, 9)
                x = r.Deployment(30, "x", start, start + rng.randrange(4, 9), delay, SPEC)
                tx = r.signal_tag(P, x)
                k = rng.randrange(x.start, x.timeout)
                late = rng.choice((0, 1, L - 1, L, rng.randrange(0, 2 * N)))
                decided = self.at(k, t(tx, N, WT), late=late, length=k + 2)
                real = r.activation_height(P, x, decided[k].height)
                self.assertTrue(r.is_active(P, x, decided, real))
                halt = r.halt_height(P, [A], decided)
                self.assertLessEqual(halt, real)
                self.assertEqual(halt == real, delay == P["min_delay_periods"])
                # And it is a whole window after the decision at the least: time to act.
                self.assertGreaterEqual(halt - decided[k].height, N)

    def test_one_majority_alone_halts_nobody(self):
        for tally in (t(self.TX, N, 0), t(self.TX, 0, WT), t(self.TX, N // 2, WT), t(self.TX, N, 2 * WT // 3)):
            self.assertIsNone(r.halt_height(P, [A], self.at(5, tally)))
        # Nor does a pass that is not decided: finality is part of it.
        undecided = self.at(5, t(self.TX, N, WT))[:5]
        self.assertIsNone(r.halt_height(P, [A], undecided))

    def test_what_the_node_knows_does_not_halt_it(self):
        both = r.Tally({TA: N, self.TX: N}, N, {TA: WT, self.TX: WT}, WT)
        self.assertIsNone(r.halt_height(P, [A, self.X], self.at(5, both)))
        self.assertEqual(r.halt_height(P, [A], self.at(5, both)), D(5) + N)
        self.assertEqual(r.halt_height(P, [], self.at(5, both)), D(5) + N)
        # A known tag that passes outside its own life is read by its definition (it does not count) and
        # is not a reason to stop.
        late_def = r.Deployment(31, "starts-later", 9, 13, 1, SPEC)
        self.assertIsNone(r.halt_height(P, [late_def], self.at(5, t(r.signal_tag(P, late_def), N, WT))))
        # Below the quiet time no definition can count a window: no halt.
        self.assertIsNone(r.halt_height(P, [], self.at(3, both)))
        self.assertEqual(r.halt_height(P, [], self.at(4, both)), D(4) + N)

    def test_the_operator_acts(self):
        both = r.Tally({self.TX: N, NINE: N}, N, {self.TX: WT, NINE: WT}, WT)
        decided = self.at(5, both)
        halt = D(5) + N
        self.assertEqual(r.halt_height(P, [A], decided), halt)
        # Acknowledging one of two tags is not enough; each is named.
        self.assertEqual(r.halt_height(P, [A], decided, [NINE]), halt)
        self.assertIsNone(r.halt_height(P, [A], decided, [NINE, self.TX]))
        self.assertTrue(r.accepts_height(P, [A], decided, halt + 5, [NINE, self.TX]))
        # Installing software that has the deployment: the tag is read by its definition, the node
        # follows the change, and only the other tag is left to answer for.
        self.assertEqual(r.halt_height(P, [A, self.X], decided), halt)
        self.assertIsNone(r.halt_height(P, [A, self.X], decided, [NINE]))
        self.assertTrue(r.is_active(P, self.X, decided, r.activation_height(P, self.X, D(5))))
        # An acknowledgement covers the tag it names. Another unknown tag later halts again.
        again = decided + [r.Decided(D(8), t(THREE, N, WT))]
        self.assertEqual(r.halt_height(P, [A], again, [NINE, self.TX]), D(8) + N)
        self.assertEqual(err(r.halt_height, P, [A], decided, [bytes(16)]), "tag-shape")
        for bad in (bytes(32), NINE[:16], NINE[:31], NINE + b"\x00"):     # the empty slot; a prefix is not a tag
            self.assertEqual(err(r.halt_height, P, [A], decided, [bad]), "tag-shape", bad)

    def test_the_first_unknown_pass_sets_the_height(self):
        decided = [r.Decided(D(w), t(self.TX, N, WT) if w in (5, 7) else NOTHING) for w in range(9)]
        self.assertEqual([h for _, _, h in r.unknown_passes(P, [A], decided)], [D(5) + N, D(7) + N])
        self.assertEqual(r.halt_height(P, [A], decided), D(5) + N)

    def test_the_vectors_pin_it(self):
        cases = json.loads(r.VECTOR_FILE.read_text())["halt"]
        by = {c["label"]: c for c in cases}
        self.assertEqual(len(by), 7)
        self.assertEqual([c["halt_height"] for c in cases], [283_680, 283_680, 284_400, None, 283_680, None, None])
        for c in cases:
            if c["halt_height"] is not None:
                self.assertEqual(c["accepts"], {str(c["halt_height"] - 1): True, str(c["halt_height"]): False})
        self.assertEqual(len(by["a node without example-a: its tag and an unknown tag pass window 5"]["unknown_passes"]), 2)
        self.assertEqual(by["the same tags pass in window 2, below the quiet time: no definition can count it"]["unknown_passes"], [])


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


class SpecHash(unittest.TestCase):
    """The id of a deployment binds what it specifies (coordinator's decision of 2026-12-22, on the point the
    revision had left open): a mandatory 32-byte `spec_hash` in the id."""

    @classmethod
    def setUpClass(cls):
        _, cls.block2 = r.demo_params_block()
        _, cls.block3 = r.demo_params_block(threshold=3)
        cls.a = r.Deployment(18, "example-a", 4, 8, 1, r.spec_hash_params(cls.block2))
        cls.b = r.Deployment(18, "example-a", 4, 8, 1, r.spec_hash_params(cls.block3))
        cls.ta, cls.tb = r.signal_tag(P, cls.a), r.signal_tag(P, cls.b)

    def small_twins(self):
        a = r.Deployment(18, "example-a", 2, 6, 1, r.spec_hash_params(self.block2))
        b = r.Deployment(18, "example-a", 2, 6, 1, r.spec_hash_params(self.block3))
        return a, b, r.signal_tag(SP, a), r.signal_tag(SP, b)

    def window(self, block_signals, statement_signals, w=2):
        """A window of the small clock: 18 selected-chain blocks; three witnesses (40, 30, 30) with one
        statement each in every epoch."""
        cfg = {"a": 40, "b": 30, "c": 30}
        epochs = [(cfg, [r.Statement(k, s, r.opening(SP, e) + 1) for k, s in zip(cfg, statement_signals)])
                  for e in r.window_epochs(SP, w)]
        return r.tally_window(SP, w, block_signals, epochs)

    def test_the_spec_hash_is_mandatory(self):
        with self.assertRaises(TypeError):
            r.Deployment(18, "example-a", 4, 8, 1)              # no default: a definition cannot be written without it
        self.assertEqual(r.SPEC_HASH_BYTES, 32)
        for bad in (None, "", "00" * 32, 7, b"", SPEC[:31], SPEC + b"\x00", bytes(32)):
            d = r.Deployment(18, "example-a", 4, 8, 1, bad)
            for fn in (r.check_deployment, r.deployment_id, r.signal_tag):
                self.assertEqual(err(fn, P, d), "deployment-spec", (bad, fn))
            self.assertEqual(err(r.check_table, P, [d]), "deployment-spec", bad)
            self.assertEqual(err(r.rules_id, P, [d]), "deployment-spec", bad)
            self.assertEqual(err(r.unknown_passes, P, [d], []), "deployment-spec", bad)
        self.assertIsNone(err(r.check_deployment, P, self.a))

    def test_the_id_is_the_stated_message(self):
        name = b"example-a"
        msg = (r.u32(P["chain_id"]) + r.u32(18) + r.u64(4) + r.u64(8) + r.u64(1) + r.u8(len(name)) + name
               + self.a.spec_hash)
        self.assertEqual(len(msg), 4 + 4 + 8 + 8 + 8 + 1 + len(name) + 32)
        tag = hashlib.sha256(b"OBB/activation/deployment").digest()
        self.assertEqual(r.deployment_id(P, self.a), hashlib.sha256(tag + tag + msg).digest())
        self.assertEqual(self.ta, r.deployment_id(P, self.a))
        # The widths: the id did not move; the tag and the field did, by the later decision (class FullTag).
        self.assertEqual((len(r.deployment_id(P, self.a)), len(self.ta), r.SIGNAL_SLOTS, r.SIGNAL_BYTES), (32, 32, 2, 64))
        self.assertEqual(len(r.rules_id(P, [self.a])), 32)
        # rules_id: the same message as before, over ids that now bind the specification.
        self.assertEqual(r.rules_id(P, [self.a]),
                         r.tagged(b"OBB/activation/rules", r.u32(P["chain_id"]) + r.u32(1) + r.deployment_id(P, self.a)))
        cfg = r.demo_config_id("any")
        self.assertEqual(r.vote_config_id(cfg, r.rules_id(P, [self.a])),
                         r.tagged(b"OBB/activation/vote-config", cfg + r.rules_id(P, [self.a])))

    def test_two_deployments_that_differ_only_in_spec_hash(self):
        a, b = self.a, self.b
        self.assertEqual((a.obip, a.name, a.start, a.timeout, a.delay), (b.obip, b.name, b.start, b.timeout, b.delay))
        self.assertNotEqual(a.spec_hash, b.spec_hash)
        self.assertNotEqual(r.deployment_id(P, a), r.deployment_id(P, b))
        self.assertNotEqual(self.ta, self.tb)
        self.assertEqual(len({r.rules_id(P, []), r.rules_id(P, [a]), r.rules_id(P, [b])}), 3)
        cfg = r.demo_config_id("one configuration")
        self.assertNotEqual(r.vote_config_id(cfg, r.rules_id(P, [a])), r.vote_config_id(cfg, r.rules_id(P, [b])))
        # One bit of the specification is enough, wherever it is.
        tags, rules = {self.ta}, {r.rules_id(P, [a])}
        for i in range(256):
            flipped = bytearray(a.spec_hash)
            flipped[i // 8] ^= 1 << (i % 8)
            d = r.Deployment(18, "example-a", 4, 8, 1, bytes(flipped))
            tags.add(r.signal_tag(P, d))
            rules.add(r.rules_id(P, [d]))
        self.assertEqual((len(tags), len(rules)), (257, 257))
        # A node enforces one definition of a name: a table cannot hold both.
        self.assertEqual(err(r.check_table, P, [a, b]), "table-name")
        self.assertEqual(err(r.rules_id_at, P, [a, b], [], 0), "table-name")

    def test_signals_for_one_never_count_for_the_other(self):
        a, b, ta, tb = self.small_twins()
        sa, sb = r.sig(ta), r.sig(tb)
        # Every block and every unit of weight names a: a passes, and b has counted nothing.
        all_a = self.window([sa] * 18, [sa, sa, sa])
        self.assertEqual(all_a.passing_tags(), [ta])
        self.assertTrue(all_a.passes(ta))
        self.assertFalse(all_a.passes(tb))
        self.assertEqual((all_a.miner_yes.get(tb, 0), all_a.witness_yes.get(tb, 0)), (0, 0))
        # Half of the network on each definition: together they are everyone, and neither passes.
        split = self.window([sa] * 9 + [sb] * 9, [sa, sb, sb])
        self.assertEqual((split.miner_yes[ta], split.miner_yes[tb], split.miner_total), (9, 9, 18))
        self.assertEqual((split.witness_yes[ta], split.witness_yes[tb], split.witness_total), (120, 180, 300))
        self.assertEqual(split.passing_tags(), [])
        # Miners on one definition and witnesses on the other: both majorities, no pass.
        crossed = self.window([sa] * 18, [sb, sb, sb])
        self.assertEqual(crossed.passing_tags(), [])
        # A block or a statement that names both counts for both: two tags, never a shared one.
        both = self.window([r.sig(ta, tb)] * 18, [r.sig(ta, tb)] * 3)
        self.assertEqual(both.passing_tags(), sorted([ta, tb]))
        # The state machine reads only the tag of its own definition.
        none = self.window([NO] * 18, [NO, NO, NO])
        decided = r.on_time(SP, [none, none, all_a, none, none, none, none])
        self.assertEqual([s.name for s in r.states(SP, a, decided)][2], r.LOCKED_IN)
        self.assertNotIn(r.LOCKED_IN, [s.name for s in r.states(SP, b, decided)])
        far = r.decision_height(SP, 6)
        self.assertEqual((r.state_at(SP, a, decided, far).name, r.state_at(SP, b, decided, far).name),
                         (r.ACTIVE, r.FAILED))
        # And the other way round, with nothing else changed.
        all_b = self.window([sb] * 18, [sb, sb, sb])
        decided = r.on_time(SP, [none, none, all_b, none, none, none, none])
        self.assertEqual((r.state_at(SP, a, decided, far).name, r.state_at(SP, b, decided, far).name),
                         (r.FAILED, r.ACTIVE))

    def test_a_node_that_has_it_under_another_spec_hash_treats_it_as_a_rule_it_does_not_know(self):
        a, b, ta, tb = self.a, self.b, self.ta, self.tb
        nothing = t(ta, 0, 0)
        decided = r.on_time(P, [nothing] * 4 + [t(ta, N, WT)] + [nothing] * 4)      # window 4 passes for a
        act = r.activation_height(P, a, D(4))
        # The node that has definition a follows the change.
        self.assertIsNone(r.halt_height(P, [a], decided))
        self.assertEqual(r.rules_id_at(P, [a], decided, act), r.rules_id(P, [a]))
        # The node that has definition b: the tag that passed is the tag of no entry of its table.
        halt = r.earliest_activation_height(P, D(4))
        self.assertEqual(r.unknown_passes(P, [b], decided), [(4, ta, halt)])
        self.assertEqual(r.halt_height(P, [b], decided), halt)
        self.assertLessEqual(halt, act)
        self.assertTrue(r.accepts_height(P, [b], decided, halt - 1))
        for h in (halt, halt + 1, act, act + N):
            self.assertFalse(r.accepts_height(P, [b], decided, h), h)
        # Exactly what a node with no definition of that name does.
        self.assertEqual(r.unknown_passes(P, [], decided), r.unknown_passes(P, [b], decided))
        self.assertEqual(r.halt_height(P, [], decided), halt)
        # Its own definition counted nothing and is not locked in.
        self.assertEqual(r.state_at(P, b, decided, act).name, r.STARTED)
        # Acknowledging its own tag lifts nothing; acknowledging the tag that passed lets it go on, under ITS
        # rule set, which is not the network's: the operator's stated choice, never a default.
        self.assertFalse(r.accepts_height(P, [b], decided, halt, [tb]))
        self.assertTrue(r.accepts_height(P, [b], decided, act + N, [ta]))
        self.assertEqual(r.rules_id_at(P, [b], decided, act), r.rules_id(P, []))
        self.assertNotEqual(r.rules_id_at(P, [b], decided, act), r.rules_id_at(P, [a], decided, act))
        cfg = r.demo_config_id("in force at the activation")
        self.assertEqual(r.vote_config_id_at(P, [a], decided, cfg, act), r.vote_config_id_at(P, [b], decided, cfg, act))
        for slot in (act + 1, act + 10, act + 60):
            self.assertNotEqual(r.vote_config_id_at(P, [a], decided, cfg, slot),
                                r.vote_config_id_at(P, [b], decided, cfg, slot), slot)
        # Installing the definition that passed is the other way out.
        self.assertTrue(r.accepts_height(P, [a], decided, act + N))

    def test_spec_hash_of_parameters_and_of_a_text(self):
        block = self.block2

        def tagged(tag, msg):
            return hashlib.sha256(hashlib.sha256(tag).digest() * 2 + msg).digest()

        self.assertEqual(r.spec_hash_params(block), tagged(b"OBB/activation/spec/params", block))
        text = b"# OBIP-99: an example\n\nThe rule.\n"
        self.assertEqual(r.spec_hash_text(text), tagged(b"OBB/activation/spec/text", text))
        # The two kinds never meet: the same bytes give two hashes.
        self.assertNotEqual(r.spec_hash_params(block), r.spec_hash_text(block))
        # A parameters block starts with the version of its encoding, 1 to 255.
        for bad in (b"", b"\x00", b"\x00" + block[1:], None, "01"):
            self.assertEqual(err(r.spec_hash_params, bad), "spec-version", bad)
        self.assertNotEqual(r.spec_hash_params(b"\x02" + block[1:]), r.spec_hash_params(block))
        for bad in (b"", None, "text"):
            self.assertEqual(err(r.spec_hash_text, bad), "spec-text", bad)
        # The bytes as stored: a line ending, a final newline or a byte order mark is another text.
        variants = {r.spec_hash_text(x) for x in (text, text + b"\n", text.replace(b"\n", b"\r\n"),
                                                  b"\xef\xbb\xbf" + text, text.rstrip())}
        self.assertEqual(len(variants), 5)
        # One parameter moved (the threshold of the example: 2 and 3) is another specification.
        self.assertNotEqual(r.spec_hash_params(self.block2), r.spec_hash_params(self.block3))
        self.assertEqual((self.block2[:-1], self.block2[-1], self.block3[-1]), (self.block3[:-1], 2, 3))

    def test_the_framing_has_one_encoding_for_one_value(self):
        keys = [hashlib.sha256(b"k%d" % i).digest() for i in range(4)]
        # A set does not depend on the order it is given in; an item twice is not a set.
        for perm in itertools.permutations(keys):
            self.assertEqual(r.f_set(list(perm)), r.f_set(keys))
        self.assertEqual(r.f_set(keys), b"\x04\x00" + b"".join(sorted(keys)))
        self.assertEqual(err(r.f_set, keys + keys[:1]), "spec-duplicate")
        # A list keeps its order, and the order is part of the value.
        self.assertNotEqual(r.f_list(keys), r.f_list(keys[::-1]))
        self.assertEqual(r.f_list([]), b"\x00\x00")
        # Lengths: two splits of the same bytes are two values.
        self.assertNotEqual(r.f_var(b"ab") + r.f_var(b"c"), r.f_var(b"a") + r.f_var(b"bc"))
        self.assertEqual((r.f_var(b""), r.f_var(b"abc"), r.f_var(b"abc", 4)),
                         (b"\x00\x00", b"\x03\x00abc", b"\x03\x00\x00\x00abc"))
        # Integers: the stated width, little-endian, in range.
        self.assertEqual(r.f_uint(1_000_000, 8), bytes.fromhex("40420f0000000000"))
        self.assertEqual(r.f_uint(2**128 - 1, 16), b"\xff" * 16)
        for v, width in ((-1, 1), (256, 1), (2**64, 8), (1, 3), (True, 1), (1.0, 8), (None, 4)):
            self.assertEqual(err(r.f_uint, v, width), "spec-field", (v, width))
        self.assertEqual(err(r.f_fixed, b"abc", 4), "spec-field")
        self.assertEqual(err(r.f_var, "abc"), "spec-field")
        self.assertEqual(err(r.f_var, b"x" * 65536), "spec-field")
        # The block: the version first, 1 to 255, then every field in the stated order.
        fields = [r.f_uint(7, 8), r.f_var(b"script"), r.f_set(keys), r.f_uint(2, 1)]
        block = r.params_block(1, fields)
        self.assertEqual(block, b"\x01" + b"".join(fields))
        for bad in (0, 256, -1, True, None):
            self.assertEqual(err(r.params_block, bad, fields), "spec-version", bad)
        # Another value, one item less, another order, one field less, another version: another hash.
        others = [r.params_block(1, [r.f_uint(8, 8)] + fields[1:]),
                  r.params_block(1, fields[:1] + [r.f_var(b"scripT")] + fields[2:]),
                  r.params_block(1, fields[:2] + [r.f_set(keys[:3])] + fields[3:]),
                  r.params_block(1, fields[:3] + [r.f_uint(3, 1)]),
                  r.params_block(1, fields[:3]), r.params_block(1, fields[::-1]), r.params_block(2, fields)]
        self.assertEqual(len({r.spec_hash_params(x) for x in [block] + others}), 8)
        # The worked example of the vectors is that framing.
        rows, example = r.demo_params_block()
        self.assertEqual(example, b"\x01" + b"".join(bytes.fromhex(x["encoded"]) for x in rows))
        self.assertEqual([x["name"] for x in rows], ["limit", "vault_script", "attestor_keys", "threshold"])

    def test_an_opt_in_does_not_move_to_another_definition(self):
        a, b, ta, tb = self.a, self.b, self.ta, self.tb
        h = r.window_first_height(P, 4)
        pins = [("example-a", ta)]                                # the operator opted in to definition a
        self.assertEqual(r.pinned_opt_ins(P, [a], pins), (["example-a"], []))
        self.assertEqual(r.signal_for(P, [a], [], h, ["example-a"]), r.sig(ta))
        # The software now carries the same name with another parameter: no signal, and the pin is reported.
        names, moved = r.pinned_opt_ins(P, [b], pins)
        self.assertEqual((names, moved), ([], [("example-a", ta)]))
        self.assertEqual(r.signal_for(P, [b], [], h, names), NO)
        # By name alone the signal would have moved to the new definition: what the pin exists to prevent.
        self.assertEqual(r.signal_for(P, [b], [], h, ["example-a"]), r.sig(tb))
        # The same for a changed date, and for a name the software no longer has.
        later = r.Deployment(18, "example-a", 5, 9, 1, a.spec_hash)
        self.assertEqual(r.pinned_opt_ins(P, [later], pins), ([], [("example-a", ta)]))
        self.assertEqual(r.pinned_opt_ins(P, [], pins), ([], [("example-a", ta)]))
        # Two pins, one of them still good; a pin twice counts once.
        c = r.Deployment(19, "example-c", 4, 8, 1, SPEC)
        tc = r.signal_tag(P, c)
        self.assertEqual(r.pinned_opt_ins(P, [b, c], [("example-a", ta), ("example-c", tc), ("example-c", tc)]),
                         (["example-c"], [("example-a", ta)]))
        self.assertEqual(r.pinned_opt_ins(P, [a], []), ([], []))
        for bad in (ta[:15], ta[:16], ta[:31], ta + b"\x00", r.EMPTY_SLOT, None):
            self.assertEqual(err(r.pinned_opt_ins, P, [a], [("example-a", bad)]), "tag-shape", bad)


class FullTag(unittest.TestCase):
    """The tag of a deployment is its whole id (coordinator's decision of 2026-12-22): a 16-byte tag left about
    2^64 tries to whoever writes both definitions of a pair. The signal field is two 32-byte tags."""

    @classmethod
    def setUpClass(cls):
        cls.near16 = TA[:16] + r.tagged(r.TAG_TEST, b"another second half")[:16]
        cls.near31 = TA[:31] + bytes([TA[31] ^ 1])

    @staticmethod
    def random_definition(rng, p):
        name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789-") for _ in range(rng.randint(1, 32)))
        start = rng.randint(p["quiet_periods"], 10_000)
        timeout = start + rng.randint(p["min_life_periods"], p["max_life_periods"])
        delay = rng.randint(p["min_delay_periods"], p["max_delay_periods"])
        spec = bytes(rng.randrange(256) for _ in range(32)) or b"\x01" * 32
        return r.Deployment(rng.randint(2, 2**32 - 1), name, start, timeout, delay, spec)

    @staticmethod
    def small_tally(block_signals, statement_signals, w=2):
        cfg = {"a": 40, "b": 30, "c": 30}
        epochs = [(cfg, [r.Statement(k, s, r.opening(SP, e) + 1) for k, s in zip(cfg, statement_signals)])
                  for e in r.window_epochs(SP, w)]
        return r.tally_window(SP, w, block_signals, epochs)

    def test_a_tag_is_the_whole_id_and_a_field_is_two_tags(self):
        self.assertEqual((r.SIGNAL_SLOTS, r.SIGNAL_TAG_BYTES, r.SIGNAL_BYTES), (2, 32, 64))
        self.assertEqual((len(r.EMPTY_SLOT), len(r.NO_SIGNAL), len(TA), len(ONE)), (32, 64, 32, 32))
        self.assertEqual(TA, r.deployment_id(P, A))
        self.assertEqual(r.sig(TA), TA + bytes(32))
        self.assertEqual(len(r.sig(TA, ONE)), 64)
        self.assertEqual(r.signal_tags(r.sig(TA, ONE)), {TA, ONE})
        # Still two deployments at most in a field, and so in a window of a table.
        self.assertEqual(err(r.encode_signal, [ONE, THREE, NINE]), "signal-slots")
        three = [r.Deployment(30 + i, "change-%d" % i, 4, 8, 1, SPEC) for i in range(3)]
        self.assertIsNone(err(r.check_table, P, three[:2]))
        self.assertEqual(err(r.check_table, P, three), "table-slots")

    def test_two_definitions_share_a_tag_only_if_the_hash_collides(self):
        # BY CONSTRUCTION, in three steps that the loop checks on 400 random definitions on two chains:
        # (1) the tag is the id, with no truncation; (2) the id is the tagged SHA-256 of the message;
        # (3) the message can be read back, so it decides the chain and the definition: two different
        # definitions, or one definition on two chains, have two different messages. Their tags are then equal
        # only if SHA-256 gives one digest for two inputs. Nothing shorter than the digest is compared anywhere.
        rng = random.Random(43)
        prefix = hashlib.sha256(b"OBB/activation/deployment").digest() * 2
        by_message = {}
        for i in range(400):
            p = P if i % 2 else dict(P, chain_id=r.CHAIN_OBB_REGTEST)
            d = self.random_definition(rng, p)
            msg = r.deployment_message(p, d)
            self.assertEqual(r.parse_deployment_message(msg), (p["chain_id"], d))                    # (3)
            self.assertEqual(r.deployment_id(p, d), hashlib.sha256(prefix + msg).digest())           # (2)
            self.assertEqual(r.signal_tag(p, d), r.deployment_id(p, d))                              # (1)
            self.assertEqual(by_message.setdefault(msg, (p["chain_id"], d)), (p["chain_id"], d))
        self.assertEqual(len(by_message), 400)
        self.assertEqual(len({r.tagged(r.TAG_DEPLOYMENT, m) for m in by_message}), 400)
        # A byte cannot move between the name and the field after it: the name carries its length.
        d1 = r.Deployment(18, "ab", 4, 8, 1, b"c" + SPEC[:31])
        d2 = r.Deployment(18, "abc", 4, 8, 1, SPEC[:31] + b"c")
        m1, m2 = r.deployment_message(P, d1), r.deployment_message(P, d2)
        self.assertNotEqual(m1, m2)
        self.assertEqual((r.parse_deployment_message(m1)[1], r.parse_deployment_message(m2)[1]), (d1, d2))
        # The message has no second reading: cut, extended, or with another name length, it is no message.
        msg = r.deployment_message(P, A)
        self.assertEqual(len(msg), 33 + len(A.name) + 32)
        for bad in (msg[:-1], msg + b"\x00", msg[:32], b"", None, "00" * len(msg),
                    msg[:32] + bytes([msg[32] + 1]) + msg[33:], msg[:32] + bytes([msg[32] - 1]) + msg[33:]):
            self.assertEqual(err(r.parse_deployment_message, bad), "deployment-message")

    def test_a_prefix_match_counts_for_nothing(self):
        halt = r.earliest_activation_height(P, D(4))
        for near in (self.near16, self.near31, TA[:16] + bytes(16), bytes(16) + TA[16:]):
            self.assertNotEqual(near, TA)
            nothing = t(near, 0, 0)
            decided = r.on_time(P, [nothing] * 4 + [t(near, N, WT)] + [nothing] * 4)
            # The window passes for that tag and not for the deployment's.
            self.assertTrue(decided[4].tally.passes(near))
            self.assertFalse(decided[4].tally.passes(TA))
            # The deployment never locks in on it, and fails when its windows are over.
            self.assertNotIn(r.LOCKED_IN, [s.name for s in r.states(P, A, decided)])
            self.assertEqual(r.state_at(P, A, decided, D(9)).name, r.FAILED)
            # To a node that has the deployment it is a tag of no entry of its table: the halt rule.
            self.assertEqual(r.unknown_passes(P, [A], decided), [(4, near, halt)])
            self.assertTrue(r.accepts_height(P, [A], decided, halt - 1))
            self.assertFalse(r.accepts_height(P, [A], decided, halt))
            # Acknowledging the deployment's own tag lifts nothing, and a prefix is not a tag at all.
            self.assertFalse(r.accepts_height(P, [A], decided, halt, [TA]))
            self.assertEqual(err(r.accepts_height, P, [A], decided, halt, [near[:16]]), "tag-shape")
            self.assertTrue(r.accepts_height(P, [A], decided, halt, [near]))
            # An opt-in recorded with it is an opt-in to nothing this node has.
            self.assertEqual(r.pinned_opt_ins(P, [A], [("example-a", near)]), ([], [("example-a", near)]))
            # Two tags with a common prefix are two tags.
            self.assertIsNone(err(r.check_tags_distinct, [TA, near]))
            self.assertEqual(r.signal_tags(r.sig(TA, near)), {TA, near})
        # The same on real windows of blocks and statements (the small clock).
        a = r.Deployment(18, "example-a", 2, 6, 1, SPEC)
        ta = r.signal_tag(SP, a)
        for near in (ta[:16] + self.near16[16:], ta[:31] + bytes([ta[31] ^ 0x80])):
            tl = self.small_tally([r.sig(near)] * 18, [r.sig(near)] * 3)
            self.assertEqual(tl.passing_tags(), [near])
            self.assertFalse(tl.passes(ta))
            self.assertEqual((tl.miner_yes.get(ta, 0), tl.witness_yes.get(ta, 0)), (0, 0))
            none = self.small_tally([NO] * 18, [NO] * 3)
            decided = r.on_time(SP, [none, none, tl, none, none, none, none])
            self.assertNotIn(r.LOCKED_IN, [s.name for s in r.states(SP, a, decided)])
        # A field in the layout before (two 16-byte tags) is not a field; padded to 64 bytes, its slots are read
        # as what they are, 32-byte tags, and name neither deployment.
        other = r.signal_tag(SP, r.Deployment(19, "example-b", 2, 6, 1, SPEC))
        old_field = ta[:16] + other[:16]
        self.assertEqual(err(r.check_signal, old_field), "signal-width")
        self.assertEqual(err(r.encode_signal, [ta[:16]]), "tag-shape")
        padded = old_field + bytes(32)
        self.assertEqual(r.signal_tags(padded), {old_field})
        tl = self.small_tally([padded] * 18, [padded] * 3)
        self.assertEqual(tl.passing_tags(), [old_field])
        self.assertFalse(tl.passes(ta) or tl.passes(other))

    def test_two_definitions_whose_ids_share_a_prefix_are_two_deployments(self):
        # What the 16-byte tag left open: one author prepares two definitions whose ids agree in the first 16
        # bytes (about 2^64 tries), publishes one, and ships software with the other. Such a pair cannot be
        # computed here, so the id function is replaced by one that gives the pair a common prefix; everything
        # else is the reference as it is. With the whole id as the tag the pair is two deployments.
        _, block2 = r.demo_params_block()
        _, block3 = r.demo_params_block(threshold=3)
        a = r.Deployment(18, "example-a", 4, 8, 1, r.spec_hash_params(block2))
        b = r.Deployment(18, "example-a", 4, 8, 1, r.spec_hash_params(block3))
        real = r.deployment_id
        self.assertNotEqual(real(P, a)[31], real(P, b)[31])
        for shared in (16, 31):
            prefix = real(P, a)[:shared]

            def forged(p, d, shared=shared, prefix=prefix):
                h = real(p, d)
                return prefix + h[shared:] if d.name == "example-a" else h

            with mock.patch.object(r, "deployment_id", forged):
                ia, ib = r.deployment_id(P, a), r.deployment_id(P, b)
                self.assertEqual(ia[:shared], ib[:shared])           # the premise: a tag of 16 bytes would be one tag
                self.assertNotEqual(ia, ib)
                ta, tb = r.signal_tag(P, a), r.signal_tag(P, b)
                self.assertEqual((ta, tb), (ia, ib))
                self.assertIsNone(err(r.check_tags_distinct, [ta, tb]))
                nothing = t(ta, 0, 0)
                decided = r.on_time(P, [nothing] * 4 + [t(ta, N, WT)] + [nothing] * 4)   # the network locks a in
                act = r.activation_height(P, a, D(4))
                halt = r.earliest_activation_height(P, D(4))
                self.assertTrue(r.is_active(P, a, decided, act))
                # The node that carries the twin does not read the lock-in as its own.
                self.assertEqual(r.state_at(P, b, decided, act).name, r.STARTED)
                self.assertFalse(r.is_active(P, b, decided, act))
                # It sees a tag of no entry of its table, and stops before the change can be in force.
                self.assertEqual(r.unknown_passes(P, [b], decided), [(4, ta, halt)])
                self.assertLessEqual(halt, act)
                self.assertTrue(r.accepts_height(P, [b], decided, halt - 1))
                for h in (halt, act, act + N):
                    self.assertFalse(r.accepts_height(P, [b], decided, h), h)
                self.assertFalse(r.accepts_height(P, [b], decided, halt, [tb]))
                self.assertNotEqual(r.rules_id(P, [a]), r.rules_id(P, [b]))
                # And an opt-in given for the published definition gives the twin no signal.
                names, moved = r.pinned_opt_ins(P, [b], [("example-a", ta)])
                self.assertEqual((names, moved), ([], [("example-a", ta)]))
                self.assertEqual(r.signal_for(P, [b], [], r.window_first_height(P, 4), names), NO)
        self.assertIs(r.deployment_id, real)

    def test_the_opt_in_names_the_whole_tag(self):
        s = r.opt_in_string(P, A)
        self.assertEqual(s, "example-a:" + TA.hex())
        self.assertEqual(len(s), len("example-a:") + 64)
        self.assertEqual(r.parse_opt_in(s), ("example-a", TA))
        names, moved = r.pinned_opt_ins(P, [A], [r.parse_opt_in(s)])
        self.assertEqual((names, moved), (["example-a"], []))
        self.assertEqual(r.signal_for(P, [A], [], r.window_first_height(P, 4), names), r.sig(TA))
        h = TA.hex()
        for bad in ("example-a", "example-a:", "example-a:" + h[:32], "example-a:" + h[:63], "example-a:" + h + "0",
                    "example-a:" + h.upper(), "example-a:" + "g" * 64, "example-a:" + r.eye_word(TA),
                    "example-a:0x" + h[2:], "example-a: " + h[1:], ":" + h, s + ":", "example-a:" + "00" * 32,
                    " " + s, "Example-a:" + h, "x" * 33 + ":" + h, h, "", None, 7, s.encode()):
            self.assertEqual(err(r.parse_opt_in, bad), "opt-in-form", bad)
        # A well-formed string whose tag agrees with the node's in the first 16 bytes, or in 31: it parses, and
        # it is an opt-in to nothing this node has. The node compares 32 bytes.
        for near in (self.near16, self.near31):
            pin = r.parse_opt_in("example-a:" + near.hex())
            self.assertEqual(pin, ("example-a", near))
            self.assertEqual(r.pinned_opt_ins(P, [A], [pin]), ([], [("example-a", near)]))
        # Every definition has one string, and the string gives back its tag.
        rng = random.Random(47)
        for _ in range(100):
            d = self.random_definition(rng, P)
            self.assertEqual(r.parse_opt_in(r.opt_in_string(P, d)), (d.name, r.signal_tag(P, d)))

    def test_the_word_for_the_eye_is_never_a_matcher(self):
        self.assertEqual(r.proquint(bytes.fromhex("7f000001")), "lusab-babad")   # the encoding's published example
        self.assertEqual((r.proquint(b"\x00\x00"), r.proquint(b"\xff\xff")), ("babab", "zuzuz"))
        for bad in (b"", b"\x00", b"\x00" * 3, "ab", None):
            self.assertEqual(err(r.proquint, bad), "proquint-width")
        word = r.eye_word(TA)
        self.assertEqual(word, r.proquint(r.tagged(b"OBB/activation/eye", TA)[:4]))
        cvcvc = "[bdfghjklmnprstvz][aiou][bdfghjklmnprstvz][aiou][bdfghjklmnprstvz]"
        self.assertRegex(word, "^%s-%s$" % (cvcvc, cvcvc))
        self.assertNotEqual(word, r.proquint(TA[:4]))                            # no part of the tag itself
        # For the eye: a tag with one bit wrong does not show the right word.
        words = {word}
        for i in range(256):
            wrong = bytearray(TA)
            wrong[i // 8] ^= 1 << (i % 8)
            words.add(r.eye_word(bytes(wrong)))
        self.assertEqual(len(words), 257)
        # Not a security value: two different tags with one word are found in a moment (32 bits).
        seen, pair = {}, None
        for i in range(400_000):
            tag = r.demo_tag("eye %d" % i)
            w = r.eye_word(tag)
            if w in seen:
                pair = (seen[w], tag)
                break
            seen[w] = tag
        self.assertIsNotNone(pair)
        x, y = pair
        self.assertNotEqual(x, y)
        self.assertEqual(r.eye_word(x), r.eye_word(y))
        # The reference never confuses them: they are two tags wherever tags are compared.
        self.assertIsNone(err(r.check_tags_distinct, [x, y]))
        self.assertEqual(r.signal_tags(r.sig(x, y)), {x, y})
        tl = t(x, N, WT)
        self.assertTrue(tl.passes(x))
        self.assertFalse(tl.passes(y))
        decided = r.on_time(P, [t(x, 0, 0)] * 4 + [tl])
        self.assertFalse(r.accepts_height(P, [], decided, r.earliest_activation_height(P, D(4)), [y]))
        self.assertTrue(r.accepts_height(P, [], decided, r.earliest_activation_height(P, D(4)), [x]))
        # No function takes the word: as a tag it has the wrong shape, as an opt-in the wrong form.
        self.assertEqual(err(r.check_tag, word.encode()), "tag-shape")
        self.assertEqual(err(r.eye_word, TA[:16]), "tag-shape")
        self.assertEqual(err(r.parse_opt_in, "example-a:" + word), "opt-in-form")
        self.assertEqual(err(r.pinned_opt_ins, P, [A], [("example-a", word.encode())]), "tag-shape")
        self.assertEqual(err(r.halt_height, P, [A], decided, [word.encode()]), "tag-shape")

    def test_the_sizes_that_follow(self):
        self.assertEqual(r.sizes(), {
            "signal_bytes": 64, "signal_offset": 192, "coinbase_commitment_bytes": 256,
            "ledger_extension_bytes": 176, "miner_bytes_offset": 256, "min_script_sig_bytes": 256,
            "max_miner_bytes": 618, "header_job_script_sig_bytes": 269,
            "header_job_script_sig_length_prefix_bytes": 3, "header_job_coinb1_bytes": 305,
            "statement_signal_bytes": 64})
        before, now = r.sizes(32), r.sizes(64)
        self.assertEqual({k: now[k] - before[k] for k in now}, {
            "signal_bytes": 32, "signal_offset": 0, "coinbase_commitment_bytes": 32, "ledger_extension_bytes": 32,
            "miner_bytes_offset": 32, "min_script_sig_bytes": 32, "max_miner_bytes": -32,
            "header_job_script_sig_bytes": 32, "header_job_script_sig_length_prefix_bytes": 2,
            "header_job_coinb1_bytes": 34, "statement_signal_bytes": 32})
        self.assertEqual((before["coinbase_commitment_bytes"], r.sizes(4)["coinbase_commitment_bytes"]), (224, 196))
        # The arithmetic is the node's: its own test pins 794 miner bytes after the 80-byte commitment of the
        # code today, and 874 with no commitment (node/src/template.rs on obenblock/relaunch-20261222,
        # external_coinbase_max_extra_is_tight_against_the_reserve).
        self.assertEqual((r.max_miner_bytes(80), r.max_miner_bytes(0)), (794, 874))
        for commitment in (0, 80, 196, 224, 256):
            e = r.max_miner_bytes(commitment)
            self.assertLessEqual(r.widest_coinbase_bytes(commitment + e), r.COINBASE_RESERVE_BYTES)
            self.assertGreater(r.widest_coinbase_bytes(commitment + e + 1), r.COINBASE_RESERVE_BYTES)
        self.assertEqual(r.max_miner_bytes(950), 0)
        self.assertEqual(r.max_miner_bytes(80, 1_000_000), r.MAX_SCRIPT_SIG_BYTES - 80)
        # What the node's own header job appends fits many times over, and so does the node's own miner tag.
        self.assertLess(r.HEADER_JOB_EXTRA_BYTES, now["max_miner_bytes"])
        self.assertLess(len("gnb:h%d:%016x" % (2**64 - 1, 2**64 - 1)), now["max_miner_bytes"])
        # The cap of a script_sig, and the genesis coinbase (the commitment and its 417-byte text).
        self.assertEqual(r.MAX_SCRIPT_SIG_BYTES, 114_834)
        self.assertLess(256 + 417, r.MAX_SCRIPT_SIG_BYTES)
        # The length prefix: 269 bytes need the three-byte form, which 237 did not.
        self.assertEqual([r.compact_size_len(n) for n in (0, 237, 252, 253, 269, 65535, 65536)], [1, 1, 1, 3, 3, 3, 5])


class Vectors(unittest.TestCase):
    def test_file_is_what_the_reference_generates(self):
        self.assertEqual(r.VECTOR_FILE.read_bytes(), r.serialized())

    def test_vectors_hold_what_the_tests_expect(self):
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertEqual(doc["format"], "obb-activation-vectors-v5")
        by = {c["label"]: c["passes"] for c in doc["thresholds"]}
        self.assertEqual(sum(by.values()), 4)
        self.assertTrue(by["both one above the edge"] and by["both everything"])
        for c in doc["timelines"]:
            p = r.PARAMS[c["params"]]
            d = r.dep_from_json(c["deployment"])
            tag = bytes.fromhex(c["tag"])
            self.assertEqual(tag, r.signal_tag(p, d))
            decided = [r.Decided(x["decided_height"], r.tally_for(tag, x["miner_yes"], x["miner_total"],
                                                                   int(x["witness_yes"]), int(x["witness_total"])))
                       for x in c["windows"]]
            names = [x["state"] for x in c["windows"]]
            self.assertEqual([s.name for s in r.states(p, d, decided)], names, c["label"])
            passes = [x["marks"] == "P" for x in c["windows"]]
            want, lock, act = late_oracle(p, d, passes, [x["decided_height"] for x in c["windows"]])
            self.assertEqual((names, c["activation_height"]), (want, act), c["label"])
            if all(x["decided_height"] == x["decision_point"] for x in c["windows"]):
                self.assertEqual(names, oracle(d, passes), c["label"])
            self.assertEqual(c["state_long_after"],
                             "active" if lock is not None else ("failed" if "failed" in names else names[-1]))
        hash_only = next(c for c in doc["timelines"] if c["label"].startswith("hash alone"))
        self.assertEqual(hash_only["windows"][-1]["state"], "failed")
        self.assertIsNone(hash_only["activation_height"])
        self.assertEqual(doc["deployments"]["rules_ids"][2]["rules_id"], doc["deployments"]["rules_ids"][3]["rules_id"])
        for f in doc["fields"]["fields"]:
            self.assertEqual(sorted(x.hex() for x in r.signal_tags(bytes.fromhex(f["field"]))), f["names"], f["label"])
        for d in doc["deployments"]["valid"]:
            self.assertEqual(d["tag"], d["id"])
            self.assertEqual(len(d["tag"]), 64)

    def test_late_decisions_in_the_vectors(self):
        doc = json.loads(r.VECTOR_FILE.read_text())
        for c in doc["decisions"]:
            p = r.PARAMS[c["params"]]
            steps = [tuple(s) for s in c["finality"]]
            for x in c["windows"]:
                self.assertEqual(r.decided_height(p, x["window"], steps), x["decided_height"], c["label"])
                self.assertEqual((x["cutoff_height"], x["decision_point"]),
                                 (r.cutoff_height(p, x["window"]), r.decision_height(p, x["window"])))
        got = {c["label"]: [None if x["decided_height"] is None else x["decided_height"] - x["decision_point"]
                            for x in c["windows"]] for c in doc["decisions"]}
        self.assertEqual(got["final in the state of the last block below the decision point"], [0, None])
        self.assertEqual(got["final in the state of the block at the decision point: one block late"], [1, None])
        self.assertEqual(got["one checkpoint short at the decision point, final three epochs later"], [3 * 720 + 8, None])
        self.assertEqual(got["finality never reaches the cutoff: not decided, not dropped"], [None, None])
        self.assertEqual(got["a checkpoint one slot below the cutoff does not decide the window"], [None, None])
        self.assertEqual(got["finality resumes above two cutoffs at once: both windows decided at one block"], [N + 901, 901])
        late = {c["label"]: c for c in doc["timelines"] if c["label"].startswith(("the passing window is decided one block",
                                                                                 "the last counting window passes and is decided",
                                                                                 "finality stalls"))}
        self.assertEqual(len(late), 4)
        on_time = next(c for c in doc["timelines"] if c["label"].startswith("defined, started, locked in"))
        one_late = late["the passing window is decided one block late: active one epoch later than on time"]
        self.assertEqual(one_late["activation_height"], on_time["activation_height"] + 720)
        last = late["the last counting window passes and is decided two windows late: locked in, not failed"]
        self.assertEqual([x["state"] for x in last["windows"]][7], "locked_in")
        stalled = late["finality stalls for good after a passing window: nothing is decided, nothing locks in, nothing fails"]
        self.assertEqual((stalled["undecided_marks"], stalled["activation_height"], stalled["state_long_after"]),
                         ("PPPP..", None, "started"))
        held = late["finality stalls after the lock-in: the activation height does not move"]
        self.assertEqual((held["activation_height"], held["state_long_after"]), (on_time["activation_height"], "active"))

    def test_the_spec_section(self):
        whole = json.loads(r.VECTOR_FILE.read_text())
        doc = whole["spec"]
        ex = doc["params_example"]
        block = bytes.fromhex(ex["block"])
        self.assertEqual(block, bytes([ex["version"]]) + b"".join(bytes.fromhex(f["encoded"]) for f in ex["fields"]))
        self.assertEqual(r.spec_hash_params(block).hex(), ex["spec_hash"])
        self.assertEqual(r.spec_hash_text(bytes.fromhex(doc["text_example"]["bytes"])).hex(), doc["text_example"]["spec_hash"])
        self.assertNotEqual(doc["same_bytes_two_kinds"]["as_params"], doc["same_bytes_two_kinds"]["as_text"])
        tw = doc["twins"]
        p = r.PARAMS[tw["params"]]
        a, b = r.dep_from_json(tw["a"]["deployment"]), r.dep_from_json(tw["b"]["deployment"])
        rest = lambda j: {k: v for k, v in j.items() if k != "spec_hash"}   # noqa: E731
        self.assertEqual(rest(tw["a"]["deployment"]), rest(tw["b"]["deployment"]))
        for d, row in ((a, tw["a"]), (b, tw["b"])):
            self.assertEqual((r.deployment_id(p, d).hex(), r.signal_tag(p, d).hex(), r.rules_id(p, [d]).hex()),
                             (row["id"], row["tag"], row["rules_id_when_active"]))
        for key in ("id", "tag", "rules_id_when_active"):
            self.assertNotEqual(tw["a"][key], tw["b"][key], key)
        self.assertEqual(tw["state_long_after"], {"node with a": "active", "node with b": "failed"})
        na, nb = tw["node_with_a"], tw["node_with_b"]
        self.assertEqual(nb["unknown_passes"], [{"window": 4, "tag": tw["a"]["tag"], "halt_height": nb["halt_height"]}])
        self.assertEqual((nb["accepts_below_the_halt"], nb["accepts_at_the_halt"],
                          nb["accepts_at_the_halt_after_acknowledging"]), (True, False, True))
        self.assertIsNone(na["halt_height"])
        self.assertLessEqual(nb["halt_height"], na["activation_height"])
        self.assertEqual((na["rules_id_at_activation"], nb["rules_id_at_activation"]),
                         (tw["a"]["rules_id_when_active"], r.rules_id(p, []).hex()))
        pin = tw["opt_in_recorded_for_a"]
        self.assertEqual(pin["node with a"], {"signals_for": ["example-a"], "moved": [],
                                              "signal_in_window_4": r.sig(bytes.fromhex(tw["a"]["tag"])).hex()})
        self.assertEqual(pin["node with b"], {"signals_for": [], "moved": [pin["pin"]],
                                              "signal_in_window_4": r.NO_SIGNAL.hex()})
        # Every deployment written anywhere in the file carries its specification.
        found = []

        def walk(x):
            if isinstance(x, dict):
                if {"obip", "name", "start", "timeout", "delay"} <= set(x):
                    found.append(x)
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)

        walk(whole)
        self.assertGreater(len(found), 40)
        for j in found:
            self.assertIn("spec_hash", j)
            self.assertEqual(len(j["spec_hash"]) % 2, 0)
        self.assertEqual(sum(1 for j in found if len(j["spec_hash"]) != 64 or j["spec_hash"] == "00" * 32), 3)

    def test_the_tags_section(self):
        whole = json.loads(r.VECTOR_FILE.read_text())
        doc = whole["tags"]
        p = r.PARAMS[doc["params"]]
        d = r.dep_from_json(doc["deployment"])
        self.assertEqual(r.deployment_message(p, d).hex(), doc["message"])
        self.assertEqual((r.deployment_id(p, d).hex(), r.signal_tag(p, d).hex()), (doc["id"], doc["tag"]))
        self.assertEqual((doc["id"], len(doc["tag"])), (doc["tag"], 64))
        self.assertEqual(doc["opt_in"], d.name + ":" + doc["tag"])
        self.assertEqual(r.parse_opt_in(doc["opt_in"]), (d.name, bytes.fromhex(doc["tag"])))
        self.assertEqual(r.eye_word(bytes.fromhex(doc["tag"])), doc["eye_word"])
        self.assertEqual(doc["proquint_check"], {"bytes": "7f000001", "words": "lusab-babad"})
        own = doc["everything_names_the_tag"]
        self.assertEqual((own["tag"], own["state_of_the_deployment_long_after"], own["unknown_passes"],
                          own["halt_height"], own["opt_in_with_this_tag_signals_for"]),
                         (doc["tag"], "active", [], None, [d.name]))
        for key, shared in (("everything_names_a_tag_with_the_same_first_16_bytes", 32),
                            ("everything_names_a_tag_with_the_same_first_31_bytes", 62)):
            c = doc[key]
            self.assertEqual(c["tag"][:shared], doc["tag"][:shared], key)
            self.assertNotEqual(c["tag"], doc["tag"], key)
            self.assertEqual(c["state_of_the_deployment_long_after"], "failed", key)
            self.assertIsNotNone(c["halt_height"], key)
            self.assertEqual(c["unknown_passes"], [{"window": 4, "tag": c["tag"], "halt_height": c["halt_height"]}], key)
            self.assertEqual(c["opt_in_with_this_tag_signals_for"], [], key)
        self.assertEqual(len(doc["opt_in_refused"]), 9)
        for c in doc["opt_in_refused"]:
            self.assertEqual((c["error"], err(r.parse_opt_in, c["text"])), ("opt-in-form", "opt-in-form"), c["label"])
        sz = doc["sizes"]
        self.assertEqual((sz["now_two_32_byte_tags"], sz["at_99f91b2_two_16_byte_tags"],
                          sz["with_the_4_byte_signal_of_the_first_version"]), (r.sizes(64), r.sizes(32), r.sizes(4)))
        self.assertEqual(sz["now_two_32_byte_tags"], r.sizes())
        self.assertEqual(whole["constants"]["signal_tag_bytes"], 32)
        self.assertEqual(whole["constants"]["signal_bytes"], 64)
        # Everywhere in the file: a value under "tag" is 32 bytes, a signal field 64, and no value of the
        # former widths is left where a tag or a field is meant.
        tags, fields, sixteen = [], [], []

        def walk(x, key=""):
            if isinstance(x, dict):
                for k, v in x.items():
                    if key in ("miner_yes", "witness_yes"):      # a tally is keyed by tag
                        tags.append(k)
                    walk(v, k)
            elif isinstance(x, list):
                for v in x:
                    walk(v, key)
            elif isinstance(x, str):
                if key in ("tag", "tags", "names", "passing_tags", "acknowledged"):
                    tags.append(x)
                elif key in ("field", "signal", "block_signals") or key.startswith("signal_"):
                    fields.append(x)
                if len(x) == 32 and all(c in "0123456789abcdef" for c in x):
                    sixteen.append(x)

        walk(whole)
        self.assertGreater(len(tags), 100)
        self.assertGreater(len(fields), 400)
        self.assertEqual({len(x) for x in tags}, {64})
        self.assertEqual({len(x) for x in fields}, {128})
        self.assertEqual(sixteen, [])


class ReviewB(unittest.TestCase):
    """`REVIEW-B-work/activation_boundaries.py`, part by part."""

    M, S = P, SP
    dep = r.Deployment(18, "example-a", 4, 8, 1, SPEC)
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
            self.assertEqual((r.last_due_window(M, d - 1), r.last_due_window(M, d)), (w - 1, w))
        tl = r.on_time(M, [none] * 4 + [yes] + [none] * 6)
        self.assertEqual(r.activation_height(M, dep, r.decision_height(M, 4)), 338 * 720)
        self.assertEqual(r.state_at(M, dep, tl, 338 * 720 - 1).name, r.LOCKED_IN)
        self.assertEqual(r.state_at(M, dep, tl, 338 * 720).name, r.ACTIVE)
        self.assertEqual(r.activation_height(M, dep, r.decision_height(M, 4)) % 720, 0)
        # A pass in window 3, before the quiet time ends, does not lock in.
        self.assertEqual(r.states(M, dep, r.on_time(M, [none] * 3 + [yes] + [none] * 6))[3].name, r.STARTED)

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
        s = lambda k, e: r.Statement(k, YES, r.opening(S, e))   # noqa: E731
        tl = r.tally_window(S, 2, blocks, [({}, []), ({}, []), ({}, [])])
        self.assertEqual((tl.witness_total, tl.passing_tags()), (0, []))
        tl = r.tally_window(S, 2, blocks, [({"a": 1}, [s("a", e)]) for e in (e0, e1, e2)])
        self.assertEqual(tl.passing_tags(), [ONE])
        tl = r.tally_window(S, 2, blocks, [({"a": 1}, [s("a", e0)]), ({"a": 1}, [s("a", e1)]), ({"a": 1}, [])])
        self.assertEqual(tl.passing_tags(), [])                # exactly two thirds
        # The finding: nothing pinned the width. Now the bound of each input is stated and checked, the
        # sums are exact above 128 bits, and vectors hold them (class Widths).
        big = 2**128 - 1
        tl = r.tally_window(S, 2, blocks, [({"a": big}, [s("a", e)]) for e in (e0, e1, e2)])
        self.assertEqual(tl.witness_total, 3 * big)
        self.assertEqual(tl.passing_tags(), [ONE])
        self.assertEqual(err(r.tally_window, S, 2, blocks, [({"a": big + 1}, [])] * 3), "config-weight")
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertIn("weights of 2^128 - 1", [c["label"] for c in doc["windows"]])
        self.assertTrue(any("256-bit" in n for n in doc["notes"]))

    def test_part_04_every_field_value(self):
        S = self.S
        self.assertEqual((r.check_signal(bytes(64)), r.check_signal(b"\xff" * 64)), (bytes(64), b"\xff" * 64))
        self.assertEqual([err(r.check_signal, x) for x in (2**32, -1, True, bytes(4), bytes(32))], ["signal-width"] * 5)
        e0, e1, e2 = list(r.window_epochs(S, 2))
        ones = b"\xff" * 64
        tl = r.tally_window(S, 2, [ones] * r.window_blocks(S),
                            [({"a": 5}, [r.Statement("a", ones, r.opening(S, e))]) for e in (e0, e1, e2)])
        # The finding: all ones locked in every deployment at once. A field now names at most two
        # deployments, and all ones names one tag that no definition has.
        self.assertEqual(tl.passing_tags(), [b"\xff" * 32])
        self.assertFalse(tl.passes(self.tag))
        self.assertNotIn(b"\xff" * 32, {r.signal_tag(P, d) for d in (self.dep, A)})

    def test_part_05_configuration_change_in_a_window(self):
        # The finding: the text did not say which configuration. It does now (the derived one), and the
        # vector holds the review's own numbers for both readings.
        p, w, blocks, rows, derived, in_force = r._config_case("a handoff in the middle of each epoch")
        rule, other = r.tally_window(p, w, blocks, derived), r.tally_window(p, w, blocks, in_force)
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

    def test_part_07_finality_reads_a_slot(self):
        S = self.S
        cut = r.cutoff_height(S, 2)
        self.assertEqual((r.final_ok(S, 2, cut), r.final_ok(S, 2, cut - 1)), (True, False))
        # The finding: the argument was called a height. It is a slot, the text says so, and the block
        # that slot `cut` names is at height cut - 1: passing that height is the error the name invited.
        self.assertEqual(list(inspect.signature(r.final_ok).parameters), ["p", "w", "finalized_slot"])
        height_of_the_block_the_cutoff_slot_names = cut - 1
        self.assertFalse(r.final_ok(S, 2, height_of_the_block_the_cutoff_slot_names))
        self.assertIn("SLOT", r.final_ok.__doc__)
        d2 = r.decision_height(S, 2)
        self.assertEqual((r.decided_height(S, 2, [(cut + 1, cut)]), r.decided_height(S, 2, [(cut + 1, cut - 1)])), (d2, None))

    def test_part_08_lock_in_timeout_and_the_last_counting_window(self):
        M, dep, none, yes = self.M, self.dep, self.none, self.yes
        d7 = r.decision_height(M, 7)
        last = r.on_time(M, [none] * 7 + [yes] + [none] * 3)
        after = r.on_time(M, [none] * 8 + [yes] + [none] * 3)
        self.assertEqual(r.states(M, dep, last)[7], r.State(r.LOCKED_IN, 7, d7))        # pass in window timeout - 1
        self.assertEqual(r.states(M, dep, after)[8].name, r.FAILED)                     # pass in window timeout
        nine = r.states(M, dep, r.on_time(M, [none] * 9))
        self.assertEqual((nine[6].name, nine[7].name), (r.STARTED, r.FAILED))           # failed at D_(timeout-1)
        # The finding: both thresholds pass in the last window, finality is one checkpoint short at D_7,
        # and the deployment was "failed for good". Now the window waits for its cutoff to be final and
        # then counts: locked in, late.
        c7 = r.cutoff_height(M, 7)
        one_short = steady(M, c7 - FIRM_GRID)
        self.assertEqual(one_short[-1][1], c7 - 60)
        stalled = r.decide(M, [none] * 7 + [yes, yes], one_short)
        self.assertEqual(len(stalled), 7)                                                # window 7: not decided, not failed
        self.assertEqual(r.state_at(M, dep, stalled, d7 + 10 * N).name, r.STARTED)
        resumed = one_short + [(d7 + 500, c7), (d7 + 560, c7 + 1200)] + steady(M, r.cutoff_height(M, 8), first=c7 + 1260)
        decided = r.decide(M, [none] * 7 + [yes, yes], resumed)
        self.assertEqual([s.name for s in r.states(M, dep, decided)][7:], [r.LOCKED_IN, r.LOCKED_IN])
        self.assertEqual(decided[7].height, d7 + 501)
        self.assertEqual(r.activation_height(M, dep, decided[7].height), r.decision_height(M, 8) + 720)

    def test_part_09_a_definition_written_after_the_signals(self):
        M, dep = self.M, self.dep
        # A tag passes in window 5 while no table reads it.
        unk = r.Tally({NINE: N}, N, {NINE: WT}, WT)
        hist = r.on_time(M, [self.none] * 5 + [unk] + [self.none] * 4)
        self.assertEqual([(w, x) for w, x, _ in r.unknown_passes(M, [dep], hist)], [(5, NINE)])
        # The finding: a table that later gained a definition on the same bit read the old signals as
        # its own lock-in. A definition now answers only to its own tag, and its tag is a hash of it.
        late = r.Deployment(40, "written-later", 4, 8, 1, SPEC)
        self.assertNotEqual(r.signal_tag(M, late), NINE)
        self.assertEqual([s.name for s in r.states(M, late, hist)][4:8], ["started", "started", "started", "failed"])
        self.assertEqual(r.rules_id_at(M, [dep, late], hist, r.decision_height(M, 9)), r.rules_id(M, []))
        # No choice of the free fields reaches a given tag short of a second preimage of 128 bits.
        for i in range(2_000):
            self.assertNotEqual(r.signal_tag(M, r.Deployment(40 + i % 7, "written-later-%d" % i, 4 + i % 3, 8 + i % 3 + i % 5, 1, SPEC)), NINE)
        # The finding also said: "every node warns, nothing changes". Every node now stops, by rule, one
        # window after the decision, until its operator has answered for the tag.
        self.assertEqual(r.halt_height(M, [dep], hist), r.decision_height(M, 5) + N)
        self.assertEqual(r.halt_height(M, [dep, late], hist), r.decision_height(M, 5) + N)   # the late definition is not it
        self.assertIsNone(r.halt_height(M, [dep], hist, [NINE]))

    def test_part_10_two_definitions_never_share_a_signal(self):
        M = self.M
        d1, d2 = r.Deployment(30, "change-x", 4, 8, 1, SPEC), r.Deployment(31, "change-y", 4, 8, 1, SPEC)
        t1, t2 = r.signal_tag(M, d1), r.signal_tag(M, d2)
        self.assertNotEqual(t1, t2)
        for_x = r.tally_for(t1, N, N, WT, WT)                   # everyone signals for change-x
        tl = r.on_time(M, [self.none] * 4 + [for_x] + [self.none] * 4)
        # The finding: both locked in on the same signals. Now only the one that was named does.
        self.assertEqual(r.states(M, d1, tl)[4].name, r.LOCKED_IN)
        self.assertEqual([s.name for s in r.states(M, d2, tl)][4:8], ["started", "started", "started", "failed"])
        h = r.activation_height(M, d1, r.decision_height(M, 4))
        self.assertEqual(r.rules_id_at(M, [d1, d2], tl, h), r.rules_id(M, [d1]))
        r.check_table(M, [d1, d2])                              # they may sit in one table: each has its own tag
        self.assertEqual(err(r.check_table, M, [d1, d2, r.Deployment(32, "change-z", 4, 8, 1, SPEC)]), "table-slots")
        # A node whose table has change-y in place of change-x does not follow the lock-in of change-x
        # in silence: the tag is unknown to it and it stops.
        self.assertEqual(r.halt_height(M, [d2], tl), r.decision_height(M, 4) + N)

    def test_part_11_no_signal_without_the_operator(self):
        M, dep, none, yes = self.M, self.dep, self.none, self.yes
        tl = r.on_time(M, [none] * 4 + [yes] + [none] * 6)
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
        p, w, blocks, ep = r._small_window("passes")
        self.assertEqual(err(r.tally_window, S, 2, blocks[:-1], ep), "window-blocks")
        self.assertEqual(r.tally_window(S, 2, blocks + [NO] * 10_000, ep).miner_total, 10_018)
        self.assertEqual([err(r.check_deployment, P, r.Deployment(18, "x", 4, 7, 1, SPEC)),
                          err(r.check_deployment, P, r.Deployment(18, "x", 4, 57, 1, SPEC))], ["deployment-life"] * 2)
        self.assertIsNone(err(r.check_deployment, P, r.Deployment(18, "x", 4, 8, 1, SPEC)))


if __name__ == "__main__":
    unittest.main()
