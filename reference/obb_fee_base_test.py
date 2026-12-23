"""Tests of the ObenBlock fee-base reference (reference/obb_fee_base.py):
rule R0 of docs/MONETARY-POLICY.md, the rows of costs it states, and the
difference from the rule it replaced.

    python3 reference/obb_fee_base_test.py -v
"""
from __future__ import annotations

import unittest

import obb_fee_base as f

OBB = f.OBB
A, B, C, PAYEE = f.A, f.B, f.C, f.PAYEE


def named(name):
    for n, _, spent, outputs in f.NAMED:
        if n == name:
            return spent, outputs
    raise KeyError(name)


class Rule(unittest.TestCase):
    def test_rows_of_the_cost_table(self):
        self.assertEqual(f.min_fee(f.TYPICAL_SIZE, *named("ordinary_payment")), 10_000_000)
        self.assertEqual(f.fee_base(*named("dust_input_trick")), 10 * OBB)
        self.assertEqual(f.fee_base_before_r0(*named("dust_input_trick")), 0, "the hole R0 closes")
        self.assertEqual(f.fee_base(*named("two_parties_on_the_net")), 594_000_000)
        self.assertEqual(f.fee_base(*named("third_party_fee_input")), 10 * OBB)
        self.assertEqual(f.fee_base(*named("consolidation_of_one_script")), 0)
        self.assertEqual(f.min_fee(f.TYPICAL_SIZE, *named("consolidation_of_one_script")), 17_200)
        self.assertEqual(f.fee_base(*named("careful_change")), 10 * OBB)

    def test_fees_taken_from_the_amount_moved_are_the_smallest_that_pass(self):
        """The fee of each of these rows is the smallest one the rule
        accepts when it is taken from the value moved."""
        for name, fee in [("merge_of_two_own_scripts", 990_100), ("exchange_sweep", 297_029_703),
                          ("key_rotation", 99_009_901), ("careless_change", 99_009_901),
                          ("fresh_change_address", 99_009_901)]:
            spent, outputs = named(name)
            paid = sum(v for _, v in spent) - sum(v for _, v in outputs)
            self.assertEqual(paid, fee, name)
            self.assertLessEqual(f.min_fee(f.TYPICAL_SIZE, spent, outputs), fee, name)
            # One base unit less of fee is one more unit moved: refused.
            last_script, last_value = outputs[-1]
            cheaper = outputs[:-1] + [(last_script, last_value + 1)]
            self.assertGreater(f.min_fee(f.TYPICAL_SIZE, spent, cheaper), fee - 1, name)

    def test_careless_change_costs_ten_times_the_careful_one(self):
        self.assertEqual(f.min_fee(f.TYPICAL_SIZE, *named("careless_change")), 99_009_901)
        self.assertEqual(f.min_fee(f.TYPICAL_SIZE, *named("careful_change")), 10_000_000)

    def test_largest_values(self):
        spent, outputs = named("largest_values")
        self.assertEqual(f.fee_base(spent, outputs), 3 * f.U64_MAX)
        self.assertEqual(f.min_fee(f.TYPICAL_SIZE, spent, outputs), 553_402_322_211_286_549)
        self.assertEqual(f.fee_base(*named("largest_values_on_both_sides")), f.U64_MAX)
        self.assertEqual(f.value_fee(2**128 - 1), f.U64_MAX, "saturates")

    def test_rounding_and_the_size_floor(self):
        self.assertEqual(f.value_fee(0), 0)
        self.assertEqual(f.value_fee(1), 1, "rounds up")
        self.assertEqual(f.value_fee(100), 1)
        self.assertEqual(f.value_fee(101), 2)
        self.assertEqual(f.size_fee(0), 10_000)
        self.assertEqual(f.size_fee(5_000), 10_000)
        self.assertEqual(f.size_fee(5_001), 10_002)
        self.assertEqual(f.size_fee(8_600), 17_200)
        edge = f.size_fee(8_600) * 100
        self.assertEqual(f.min_fee(8_600, [], [(PAYEE, edge)]), 17_200)
        self.assertEqual(f.min_fee(8_600, [], [(PAYEE, edge + 1)]), 17_201)


class Properties(unittest.TestCase):
    def cases(self, count):
        rng = f.Xorshift(0x5EED_0F_7E575)
        for _ in range(count):
            yield f.random_tx(rng)

    def test_the_base_is_losses_minus_fee(self):
        for spent, outputs in self.cases(20_000):
            total_in, total_out = sum(v for _, v in spent), sum(v for _, v in outputs)
            scripts = {s for s, _ in spent} | {s for s, _ in outputs}
            losses = 0
            for s in scripts:
                i = sum(v for t, v in spent if t == s)
                o = sum(v for t, v in outputs if t == s)
                losses += max(0, i - o)
            self.assertEqual(f.fee_base(spent, outputs), losses - (total_in - total_out))

    def test_order_does_not_matter(self):
        for spent, outputs in self.cases(5_000):
            self.assertEqual(f.fee_base(spent, outputs), f.fee_base(spent[::-1], outputs[::-1]))

    def test_never_below_the_rule_before_and_equal_when_no_spent_script_gains(self):
        differs = 0
        for spent, outputs in self.cases(20_000):
            new, old = f.fee_base(spent, outputs), f.fee_base_before_r0(spent, outputs)
            self.assertGreaterEqual(new, old)
            gains = any(
                sum(v for t, v in outputs if t == s) > sum(v for t, v in spent if t == s)
                for s in {s for s, _ in spent})
            self.assertEqual(new != old, gains)
            differs += new != old
        self.assertGreater(differs, 1_000, "the generator reaches the difference")

    def test_the_rule_before_r0_is_told_apart(self):
        """A mutant of this reference with the earlier rule does not
        reproduce the vectors: the named rows, the small domain and the
        generated transactions all differ."""
        rows = {r["name"]: r for r in f.named_vectors()}
        moved = [n for n, r in rows.items() if r["fee_base"] != r["fee_base_before_r0"]]
        self.assertEqual(sorted(moved), sorted([
            "dust_input_trick", "two_parties_on_the_net", "merge_of_two_own_scripts", "exchange_sweep",
            "key_rotation", "careless_change", "largest_values_on_both_sides"]))
        self.assertGreater(f.exhaustive()["differs_from_the_rule_before_r0"], 0)


class Vectors(unittest.TestCase):
    def test_the_small_domain_is_what_it_says(self):
        sides = list(f.multisets(15, 3))
        self.assertEqual(len(sides), 1 + 15 + 120 + 680)
        self.assertEqual(sides[0], ())
        self.assertEqual(sides[1], (0,))
        self.assertEqual(sides[-1], (14, 14, 14))
        self.assertEqual(f.small_coin(7), (b"B", 2))

    def test_the_generator_is_xorshift64_star(self):
        rng = f.Xorshift(1)
        first = rng.next()
        self.assertEqual(first, (0x2000001 ^ (0x2000001 >> 27)) * 0x2545F4914F6CDD1D & f.U64_MAX)


if __name__ == "__main__":
    unittest.main()
