# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests of the ObenBlock activation reference (reference/obb_activation.py):
the rules of docs/DESIGN-obenblock-activation.md, independently of any Rust
implementation.

    python3 reference/obb_activation_test.py -v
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
N = r.window_blocks(P)
WT = 9_000_000
A = r.Deployment(18, "example-a", 0, 4, 8, 1)


def t(bit, my, wy, ok=True, n=N, wt=WT):
    return r.tally_for_bit(bit, my, n, wy, wt, ok)


PASS, MINERS_ONLY, WITNESS_ONLY, NOT_FINAL, NOTHING = (
    t(0, N, WT), t(0, N, 0), t(0, 0, WT), t(0, N, WT, ok=False), t(0, 0, 0))


class Heights(unittest.TestCase):
    def test_mainnet_numbers(self):
        self.assertEqual(N, 40_320)                                   # 14 days of 30 s blocks
        self.assertEqual(r.window_first_height(P, 4), 224 * 720)      # the quiet time: 56 days
        self.assertEqual(r.vote_cutoff_height(P, 0), 57 * 720)
        self.assertEqual(r.decision_height(P, 0), 58 * 720)
        self.assertEqual(r.decision_height(P, 1) - r.decision_height(P, 0), N)

    def test_windows_tile_the_chain(self):
        for name, p in r.PARAMS.items():
            for w in range(0, 6):
                self.assertEqual(r.window_end_height(p, w), r.window_first_height(p, w + 1), name)
                self.assertEqual(r.window_end_height(p, w) - r.window_first_height(p, w), r.window_blocks(p))
                self.assertEqual(list(r.window_epochs(p, w))[0], r.epoch_of(p, r.window_first_height(p, w)))
                # The decision of a window is an epoch opening inside the next window, after the vote cutoff.
                d = r.decision_height(p, w)
                self.assertEqual(d % p["epoch_len"], 0)
                self.assertLess(r.window_end_height(p, w), r.vote_cutoff_height(p, w))
                self.assertLess(r.vote_cutoff_height(p, w), d)
                self.assertLess(d, r.window_end_height(p, w + 1))

    def test_last_decided_window_is_the_inverse_of_decision_height(self):
        for name, p in r.PARAMS.items():
            self.assertEqual(r.last_decided_window(p, 0), -1)
            for w in range(0, 9):
                d = r.decision_height(p, w)
                self.assertEqual(r.last_decided_window(p, d), w, name)
                self.assertEqual(r.last_decided_window(p, d - 1), w - 1, name)
                self.assertEqual(r.last_decided_window(p, d + r.window_blocks(p) - 1), w, name)

    def test_late_votes_fit_below_the_cutoff(self):
        # PoCI at the base (docs/DESIGN-obenblock-poci.md): a vote is included at most vote_ttl blocks
        # above its target, and targets are checkpoint slots. With vote_ttl = epoch_len every vote for a
        # target of epoch e is included below opening(e + 2): below the cutoff of e's window.
        for epoch_len, interval, ttl in ((720, 60, 720), (20, 5, 20)):
            p = dict(P, epoch_len=epoch_len)
            for w in (0, 3):
                last_epoch = list(r.window_epochs(p, w))[-1]
                last_slot = r.opening(p, last_epoch) + epoch_len - interval
                self.assertLess(last_slot + ttl, r.vote_cutoff_height(p, w))

    def test_params_are_checked(self):
        for change, err in (({"settle_epochs": 1}, "params-settle"), ({"settle_epochs": 56}, "params-settle-period"),
                            ({"min_delay_periods": 0}, "params-delay"), ({"quiet_periods": 0}, "params-quiet"),
                            ({"epoch_len": 0}, "params-zero"), ({"min_life_periods": 53}, "params-life")):
            with self.assertRaises(r.ActivationError) as cm:
                r.check_params(dict(P, **change))
            self.assertEqual(cm.exception.args[0], err)


class Thresholds(unittest.TestCase):
    def test_miner_threshold_is_strictly_more_than_half(self):
        self.assertFalse(t(3, N // 2, WT).passes(3))
        self.assertTrue(t(3, N // 2 + 1, WT).passes(3))

    def test_witness_threshold_is_strictly_more_than_two_thirds(self):
        self.assertFalse(t(3, N, 2 * WT // 3).passes(3))
        self.assertTrue(t(3, N, 2 * WT // 3 + 1).passes(3))
        # Not divisible by three: 2/3 of 10 is 6.67, so 7 passes and 6 does not.
        self.assertFalse(t(3, N, 6, wt=10).passes(3))
        self.assertTrue(t(3, N, 7, wt=10).passes(3))

    def test_it_is_the_poci_quorum(self):
        # `poci::quorum`: 3 got > 2 total.
        for total in (1, 2, 3, 4, 100, 2**100 + 7):
            for got in {0, total // 3, 2 * total // 3, 2 * total // 3 + 1, total}:
                self.assertEqual(t(0, N, got, wt=total).passes(0), 3 * got > 2 * total)

    def test_neither_side_alone_and_never_without_finality(self):
        self.assertFalse(MINERS_ONLY.passes(0))
        self.assertFalse(WITNESS_ONLY.passes(0))
        self.assertFalse(NOT_FINAL.passes(0))
        self.assertTrue(PASS.passes(0))

    def test_no_witness_weight_means_no_pass(self):
        self.assertFalse(t(0, N, 0, wt=0).passes(0))

    def test_bits_are_independent(self):
        tl = r.Tally(tuple(N if b == 4 else 0 for b in range(32)), N, tuple(WT if b in (4, 6) else 0 for b in range(32)),
                     WT, True)
        self.assertEqual(tl.passing_bits(), [4])
        for b in (-1, 32):
            with self.assertRaises(r.ActivationError):
                tl.passes(b)

    def test_malformed_tallies_are_refused(self):
        for bad in (r.Tally((0,) * 31, N, (0,) * 32, WT, True), r.Tally((N + 1,) + (0,) * 31, N, (0,) * 32, WT, True),
                    r.Tally((0,) * 32, N, (WT + 1,) + (0,) * 31, WT, True), r.Tally((0,) * 32, -1, (0,) * 32, WT, True)):
            with self.assertRaises(r.ActivationError):
                r.check_tally(bad)


class WitnessSignals(unittest.TestCase):
    SP = r.PARAMS["small"]

    def yes(self, votes, config=None, epoch=6, cutoff=None, bit=0):
        config = {"a": 40, "b": 30, "c": 30} if config is None else config
        cutoff = r.opening(self.SP, epoch + 2) if cutoff is None else cutoff
        return r.witness_epoch_yes(self.SP, epoch, config, votes, cutoff)[bit]

    def v(self, key, signal, off=0, epoch=6):
        return r.Vote(key, signal, r.opening(self.SP, epoch) + off)

    def test_weight_of_the_configuration(self):
        self.assertEqual(self.yes([self.v("a", 1), self.v("b", 1), self.v("c", 0)]), 70)
        self.assertEqual(self.yes([]), 0)

    def test_every_vote_of_the_epoch_must_agree(self):
        self.assertEqual(self.yes([self.v("a", 1), self.v("a", 1, 3)]), 40)
        self.assertEqual(self.yes([self.v("a", 1), self.v("a", 0, 3)]), 0)
        self.assertEqual(self.yes([self.v("a", 0), self.v("a", 1, 3)]), 0)
        # Order of inclusion does not matter.
        votes = [self.v("a", 1), self.v("a", 3, 1), self.v("b", 1, 2), self.v("b", 2, 4), self.v("c", 3, 5)]
        want = (self.yes(votes, bit=0), self.yes(votes, bit=1))
        self.assertEqual(want, (70, 30))
        for perm in itertools.permutations(votes):
            self.assertEqual((self.yes(list(perm), bit=0), self.yes(list(perm), bit=1)), want)

    def test_a_repeated_vote_adds_nothing(self):
        self.assertEqual(self.yes([self.v("a", 1)] * 5), 40)

    def test_keys_outside_the_configuration_and_votes_outside_the_range(self):
        self.assertEqual(self.yes([self.v("zz", 1)]), 0)
        cut = r.opening(self.SP, 8)
        self.assertEqual(self.yes([r.Vote("a", 1, cut)]), 0)
        self.assertEqual(self.yes([r.Vote("a", 1, cut - 1)]), 40)
        self.assertEqual(self.yes([r.Vote("a", 1, r.opening(self.SP, 6) - 1)]), 0)
        # A vote that is not counted cannot spoil the counted ones either.
        self.assertEqual(self.yes([self.v("a", 1), r.Vote("a", 0, cut)]), 40)

    def test_bad_inputs(self):
        for cfg in ({"a": 0}, {"a": -1}, {"a": True}):
            with self.assertRaises(r.ActivationError):
                self.yes([], config=cfg)
        for sig in (-1, 1 << 32, True, 1.0):
            with self.assertRaises(r.ActivationError):
                self.yes([self.v("a", sig)])

    def test_window_tally_from_blocks_and_votes(self):
        for case in r.SMALL_WINDOW_CASES:
            p, w, blocks, epochs, fin = r._small_window(case)
            tl = r.tally_window(p, w, blocks, epochs, fin)
            self.assertEqual(tl.miner_total, len(blocks), case)
            self.assertGreaterEqual(tl.miner_total, 18, case)
            self.assertEqual(tl.witness_total, sum(sum(c.values()) for c, _ in epochs), case)
            # Recount by hand, a different way: per bit, per epoch, per key.
            for bit in range(3):
                self.assertEqual(tl.miner_yes[bit], sum(1 for s in blocks if s >> bit & 1), case)
                want = 0
                for e, (cfg, votes) in zip(r.window_epochs(p, w), epochs):
                    for key, wgt in cfg.items():
                        mine = [v for v in votes if v.key == key
                                and r.opening(p, e) <= v.included_height < r.vote_cutoff_height(p, w)]
                        if mine and all(v.signal >> bit & 1 for v in mine):
                            want += wgt
                self.assertEqual(tl.witness_yes[bit], want, case)
        expect = {"passes": [0], "nine of eighteen blocks": [], "merged blue blocks count: ten of twenty": [],
                  "merged blue blocks count: twelve of twenty": [0], "one witness changes its signal inside an epoch": [],
                  "a vote included at the cutoff is not counted": [], "a vote included in the settling epoch is counted": [0],
                  "a key outside the configuration is ignored": [], "finalized checkpoint one block short": [],
                  "configurations change between epochs": [0], "two bits in one window": [0, 2]}
        self.assertEqual(sorted(expect), sorted(r.SMALL_WINDOW_CASES))
        for case, bits in expect.items():
            self.assertEqual(r.tally_window(*r._small_window(case)).passing_bits(), bits, case)

    def test_window_shape_is_checked(self):
        p, w, blocks, epochs, fin = r._small_window("passes")
        for args in ((p, w, blocks[:-1], epochs, fin), (p, w, [], epochs, fin), (p, w, blocks, epochs[:-1], fin),
                     (p, -1, blocks, epochs, fin), (p, w, [1 << 32] + blocks[1:], epochs, fin)):
            with self.assertRaises(r.ActivationError):
                r.tally_window(*args)


def oracle(d, passes):
    """The state machine written a second time, from the prose of the
    design: `passes[w]` says whether window w passes for the deployment's
    bit. Returns the state name in force from each decision."""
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
        table = {"P": PASS, "m": MINERS_ONLY, "w": WITNESS_ONLY, "f": NOT_FINAL, ".": NOTHING}
        tallies = [r.tally_for_bit(d.bit, x.miner_yes[0], x.miner_total, x.witness_yes[0], x.witness_total, x.final_ok)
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
            d = r.Deployment(18, "example-a", 0, 4, 8, delay)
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
            d = r.Deployment(18, "example-a", 0, start, start + 4, 1)
            sts, _ = self.run_marks(d, "." * (start + 6))
            first_started = next(w for w, s in enumerate(sts) if s.name == "started")
            self.assertEqual(first_started, start - 2)
            self.assertLess(r.decision_height(P, first_started), r.window_first_height(P, start))
        # On the short clocks a deployment may count from window 1: it is started from genesis.
        d = r.Deployment(18, "example-a", 0, 1, 5, 1)
        self.assertEqual(r.initial_state(d).name, "started")

    def test_against_the_second_implementation_exhaustively(self):
        # Every pass/fail pattern over 9 windows, for several deployments.
        for d in (r.Deployment(18, "x", 0, 4, 8, 1), r.Deployment(18, "x", 0, 4, 8, 2), r.Deployment(18, "x", 0, 5, 9, 1),
                  r.Deployment(18, "x", 0, 4, 9, 3)):
            for bits in itertools.product((False, True), repeat=9):
                tallies = [PASS if b else NOTHING for b in bits]
                self.assertEqual([s.name for s in r.states(P, d, tallies)], oracle(d, bits), (d, bits))

    def test_random_timelines_keep_the_invariants(self):
        rng = random.Random(20261222)
        kinds = [PASS, MINERS_ONLY, WITNESS_ONLY, NOT_FINAL, NOTHING]
        for _ in range(3_000):
            start = rng.randrange(4, 12)
            d = r.Deployment(18, "x", 0, start, start + rng.randrange(4, 10), rng.randrange(1, 5))
            tallies = [rng.choice(kinds) for _ in range(rng.randrange(1, 30))]
            sts = r.states(P, d, tallies)
            self.assertEqual([s.name for s in sts], oracle(d, [x is PASS for x in tallies]))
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
                    self.assertTrue(tallies[lock].passes(0))            # both thresholds, and final
                    self.assertEqual(s.name == "active", w >= lock + d.delay)
                if s.name == "failed":
                    self.assertFalse(any(tallies[x].passes(0) for x in range(d.start, min(d.timeout, w + 1))))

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
        for d, err in ((r.Deployment(1, "x", 0, 4, 8, 1), "deployment-obip"), (r.Deployment(18, "x", 32, 4, 8, 1), "bit-range"),
                       (r.Deployment(18, "x", 0, 3, 8, 1), "deployment-quiet"), (r.Deployment(18, "x", 0, 4, 7, 1), "deployment-life"),
                       (r.Deployment(18, "x", 0, 4, 57, 1), "deployment-life"), (r.Deployment(18, "x", 0, 4, 8, 0), "deployment-delay"),
                       (r.Deployment(18, "x", 0, 4, 8, 27), "deployment-delay"), (r.Deployment(18, "X", 0, 4, 8, 1), "deployment-name"),
                       (r.Deployment(18, "é", 0, 4, 8, 1), "deployment-name"), (r.Deployment(18, "x", True, 4, 8, 1), "deployment-type")):
            with self.assertRaises(r.ActivationError) as cm:
                r.check_deployment(P, d)
            self.assertEqual(cm.exception.args[0], err, d)

    def test_the_quiet_time_is_two_share_windows(self):
        # No window counts before epoch 224 = 2 x the 112-epoch share window (obb_growth_cap PARAMS).
        self.assertEqual(P["quiet_periods"] * P["period_epochs"], 2 * g.PARAMS["obenblock"]["window_epochs"])

    def test_the_earliest_possible_activation(self):
        first = r.Deployment(18, "x", 0, P["quiet_periods"], P["quiet_periods"] + 4, 1)
        h = r.activation_height(P, first, first.start)
        self.assertEqual(h, (6 * 56 + 2) * 720)                 # epoch 338
        self.assertEqual(h * 30 / 86_400, 84.5)                 # days after genesis at 30 s blocks

    def test_every_field_changes_the_id(self):
        base = r.deployment_id(P, A)
        for other in (r.Deployment(19, "example-a", 0, 4, 8, 1), r.Deployment(18, "example-b", 0, 4, 8, 1),
                      r.Deployment(18, "example-a", 1, 4, 8, 1), r.Deployment(18, "example-a", 0, 5, 9, 1),
                      r.Deployment(18, "example-a", 0, 4, 9, 1), r.Deployment(18, "example-a", 0, 4, 8, 2)):
            self.assertNotEqual(r.deployment_id(P, other), base, other)
        self.assertNotEqual(r.deployment_id(dict(P, chain_id=r.CHAIN_OBB_REGTEST), A), base)
        self.assertEqual(len(base), 32)

    def test_table(self):
        b = r.Deployment(19, "example-b", 0, 9, 13, 1)
        r.check_table(P, [A, b])
        for tab, err in (([A, r.Deployment(19, "example-b", 0, 8, 12, 1)], "table-bit-overlap"),
                         ([A, r.Deployment(19, "example-b", 0, 6, 10, 1)], "table-bit-overlap"),
                         ([A, r.Deployment(19, "example-a", 1, 4, 8, 1)], "table-name"),
                         ([A, r.Deployment(18, "x", 0, 3, 8, 1)], "deployment-quiet")):
            with self.assertRaises(r.ActivationError) as cm:
                r.check_table(P, tab)
            self.assertEqual(cm.exception.args[0], err)
        r.check_table(P, [A, r.Deployment(19, "example-b", 1, 4, 8, 1)])   # other bits overlap freely
        r.check_table(P, [])

    def test_rules_id(self):
        b = r.Deployment(19, "example-b", 7, 5, 9, 1)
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
        # A node whose table lacks the deployment keeps the old id: its votes and the network's no longer add up.
        self.assertEqual(r.rules_id_at(P, [], tallies, act), empty)

    def test_default_signal_and_unknown_bits(self):
        b = r.Deployment(19, "example-b", 7, 5, 9, 1)
        tallies = [NOTHING] * 5 + [PASS] + [NOTHING] * 4
        sig = lambda h, declined=(): r.default_signal(P, [A, b], tallies, h, declined)
        self.assertEqual(sig(r.window_first_height(P, 3)), 0)
        self.assertEqual(sig(r.window_first_height(P, 4)), 0b1)
        self.assertEqual(sig(r.window_first_height(P, 5)), 0b1000_0001)
        self.assertEqual(sig(r.window_first_height(P, 5), ["example-a"]), 0b1000_0000)
        self.assertEqual(sig(r.decision_height(P, 5)), 0b1000_0000)          # example-a is locked in: its bit is free
        self.assertEqual(sig(r.window_first_height(P, 9)), 0)
        both = r.Tally(tuple(N if x in (0, 9) else 0 for x in range(32)), N, tuple(WT if x in (0, 9) else 0 for x in range(32)),
                       WT, True)
        self.assertEqual(r.unknown_bits(P, [A, b], 5, both), [9])
        self.assertEqual(r.unknown_bits(P, [A, b], 2, both), [0, 9])
        self.assertEqual(r.unknown_bits(P, [], 5, both), [0, 9])


class Capture(unittest.TestCase):
    """What a renter of hash power can and cannot reach, with the witness
    weights of the growth-cap reference (reference/obb_growth_cap.py, the cap
    of W / 64 per epoch and the 112-epoch share window of the base)."""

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

    def test_half_of_the_hash_never_reaches_two_thirds_of_the_weight(self):
        tr = self.traces[1]                                         # as much hash as everyone else together
        self.assertIsNone(self.first(tr, 2, 3))
        self.assertIsNone(self.first(tr, 1, 2))
        self.assertIsNone(self.first_window(tr, P["period_epochs"]))
        self.assertEqual(self.first(tr, 1, 3), 57)                  # but one third (a veto) after 57 epochs

    def test_two_thirds_of_the_hash_is_not_enough_either(self):
        tr = self.traces[2]                                         # twice everyone else: exactly 2/3 in the limit
        self.assertIsNone(self.first(tr, 2, 3))
        self.assertIsNone(self.first_window(tr, P["period_epochs"]))

    def test_nine_tenths_of_the_hash_needs_weeks(self):
        tr = self.traces[9]
        self.assertEqual(self.first(tr, 1, 3), 27)                  # one third: 6.75 days
        self.assertEqual(self.first(tr, 2, 3), 71)                  # two thirds: 17.75 days
        self.assertEqual(g.epochs_to_grow(3), 71)                   # the bound of the cap alone
        s = self.first_window(tr, P["period_epochs"])
        self.assertEqual(s, 42)                                     # the sum over a window: late surplus pays for the early deficit
        # Earliest lock-in decision: that window, then the two settling epochs; activation one window later.
        decision = s - 1 + P["period_epochs"] + P["settle_epochs"]
        self.assertEqual(decision, 99)                              # epochs of sustained rental before lock-in: 24.75 days
        self.assertEqual((decision + P["min_delay_periods"] * P["period_epochs"]) * 6 / 24, 38.75)   # days to activation


class Vectors(unittest.TestCase):
    def test_file_is_what_the_reference_generates(self):
        self.assertEqual(r.VECTOR_FILE.read_bytes(), r.serialized())

    def test_vectors_hold_what_the_tests_expect(self):
        doc = json.loads(r.VECTOR_FILE.read_text())
        self.assertEqual(doc["format"], "obb-activation-vectors-v1")
        by = {c["label"]: c["passes"] for c in doc["thresholds"]}
        self.assertEqual(sum(by.values()), 2)
        self.assertTrue(by["both one above the edge"] and by["both everything"])
        for c in doc["timelines"]:
            p = r.PARAMS[c["params"]]
            d = r.Deployment(**c["deployment"])
            tallies = [r.tally_for_bit(d.bit, x["miner_yes"], x["miner_total"], int(x["witness_yes"]),
                                       int(x["witness_total"]), x["final_ok"]) for x in c["windows"]]
            self.assertEqual([s.name for s in r.states(p, d, tallies)], [x["state"] for x in c["windows"]], c["label"])
            self.assertEqual([x["state"] for x in c["windows"]], oracle(d, [x["marks"] == "P" for x in c["windows"]]))
            locked = [x for x in c["windows"] if x["state"] == "locked_in"]
            self.assertEqual(c["activation_height"] is not None, bool(locked), c["label"])
        hash_only = next(c for c in doc["timelines"] if c["label"].startswith("hash alone"))
        self.assertEqual(hash_only["windows"][-1]["state"], "failed")
        self.assertIsNone(hash_only["activation_height"])
        self.assertEqual(doc["deployments"]["rules_ids"][2]["rules_id"], doc["deployments"]["rules_ids"][3]["rules_id"])


if __name__ == "__main__":
    unittest.main()
