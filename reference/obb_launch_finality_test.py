"""Tests of the launch runs (reference/obb_launch_finality.py): the numbers
the report quotes for the mainnet launch (four witness keys, launch bits
0x1c163d43), on short runs.

    python3 -I reference/obb_launch_finality_test.py -v

The long runs (60 stop epochs, 131 epochs) are the file's own report and are
not repeated here.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import obb_growth_floor as f  # noqa: E402
import obb_launch_finality as lf  # noqa: E402


class EqualKeys(unittest.TestCase):
    def test_the_quorum_of_four_and_of_six(self):
        want = {3: (3, 0, 3), 4: (3, 1, 2), 5: (4, 1, 3), 6: (5, 1, 4), 7: (5, 2, 3)}
        for n, (quorum, survives, both) in want.items():
            e = lf.equal_keys(n)
            self.assertEqual((e["a_quorum_needs"], e["stopped_keys_finality_survives"],
                              e["keys_signing_both_sides_for_two_conflicting_quorums"]), (quorum, survives, both), n)


class TheLaunch(unittest.TestCase):
    def test_the_values_of_the_mainnet(self):
        p = lf.parameters()
        self.assertEqual((p["bits"], p["floor_per_epoch"], p["launch_height"], p["launch_checkpoint"]),
                         (0x1C163D43, "556200231840", 3600, 2880))
        self.assertEqual((p["floor_rule"], p["growth_div"], p["g_min_div"]), ("since_block_0", 64, 64))
        self.assertEqual(f.MAINNET_LAUNCH_KEYS, 4)

    def test_finality_starts_at_the_launch_height(self):
        for n, each in ((4, 417150173880), (6, 278100115920)):
            res = lf.from_block_0(n, 9)
            s = lf.summary(res)
            self.assertEqual(sorted(res["configs"][4].values()), [each] * n)
            self.assertEqual(sum(res["configs"][4].values()), 3 * 556200231840, "three floors, whatever the keys")
            self.assertEqual(s["rounds"], s["rounds_with_a_quorum"])
            self.assertEqual((s["first_finalized_after_the_launch"], s["first_round_without_a_quorum"]), (2880, None))
            self.assertTrue(s["every_epoch_handed_off"])

    def test_the_size_of_the_total_plays_no_part(self):
        s = lf.summary(lf.from_block_0(4, 9, 1))
        self.assertEqual((s["rounds"], s["first_round_without_a_quorum"]), (s["rounds_with_a_quorum"], None))

    def test_nobody_with_a_share_in_epochs_0_to_2_and_finality_never_starts(self):
        e = lf.empty_bootstrap(4)
        self.assertEqual((e["entries_of_c4"], e["rounds_with_a_quorum"], e["first_finalized_after_the_launch"]), (0, 0, None))
        self.assertEqual((e["rounds"], e["last_finalized"], e["configurations_entered"]), (96, 2880, [4, 4]))

    def test_one_key_alone_at_first(self):
        want = {4: {1: ([5000, 4375, 4000, 3571, 3181, 2894], None, 10),
                    2: ([7500, 6250, 5500, 4642, 3863, 3289], 4, 19),
                    3: ([10000, 8125, 7000, 5714, 4545, 3684], 6, 28)},
                6: {3: ([10000, 7916, 6666, 5238, 3939, 2982], 5, 16)}}
        for n, rows in want.items():
            for h, (parts, alone, needed) in rows.items():
                r = lf.head_start(n, h)
                self.assertEqual((r["key_0_part_per_10000_at_c4_c5_c6_c8_c12_c20"],
                                  r["last_configuration_where_key_0_alone_is_a_quorum"],
                                  r["last_configuration_where_the_others_are_no_quorum_without_key_0"]),
                                 (parts, alone, needed), (n, h))


class StoppedKeys(unittest.TestCase):
    def test_one_of_four_stops_and_finality_goes_on_at_three_quarters(self):
        r = lf.stops(4, 5, 8, late=False)
        self.assertEqual((r["stop_epochs_with_a_round_without_a_quorum"], r["lowest_voting_part_per_10000"]), ([], 7500))
        self.assertEqual(r["epochs_until_the_stopped_key_leaves_the_configuration"], [4, 5])

    def test_two_of_four_stop_and_finality_stalls(self):
        r = lf.stops(4, 5, 8, who=(0, 1), late=False)
        self.assertEqual((r["stop_epochs_with_a_round_without_a_quorum"], r["lowest_voting_part_per_10000"]), ([5, 8, 4], 5000))
        # a fifth key in the configuration does not help four; a seventh helps six from epoch 13 on
        self.assertEqual(lf.stops(4, 14, 15, who=(0, 1))["stop_epochs_with_a_round_without_a_quorum"], [14, 15, 2])
        self.assertEqual(lf.stops(6, 12, 14, who=(0, 1))["stop_epochs_with_a_round_without_a_quorum"], [12, 12, 1])

    def test_finality_resumes_when_one_returns_and_nothing_is_lost(self):
        r = lf.stall_and_return(4, 6, 9)
        self.assertEqual((r["rounds_without_a_quorum"], r["finalized_height_during_the_stall"]), (36, [4200]))
        self.assertEqual((r["finality_resumes_at_target"], r["finalized_height_then"]), (6540, 6480))
        self.assertEqual((r["epoch_boundaries_walked_by_that_finalization"], r["its_keys"]), (4, [0, 1, 2, 3]))
        self.assertFalse(r["returned_key_pruned_by_the_walk"])
        self.assertEqual(r["returned_key_weight_there_per_10000_of_the_chain_that_never_stalled"], 10000)
        self.assertEqual(r["rounds_without_a_quorum_after_the_resume"], 0)

    def test_after_a_long_stall_the_walk_prunes_the_returned_key_for_one_epoch(self):
        r = lf.stall_and_return(4, 6, 12)
        self.assertEqual((r["rounds_without_a_quorum"], r["epoch_boundaries_walked_by_that_finalization"]), (72, 7))
        self.assertTrue(r["returned_key_pruned_by_the_walk"])
        self.assertEqual((r["its_keys"], r["returned_key_back_in_configuration"], r["its_keys_"]), ([2, 3], 13, [0, 2, 3]))
        self.assertEqual(r["returned_key_weight_there_per_10000_of_the_chain_that_never_stalled"], 10000)
        self.assertEqual(r["rounds_without_a_quorum_after_the_resume"], 0)
        self.assertEqual(lf.shortest_pruning_stall(4, 6), 6)
        self.assertEqual(lf.shortest_pruning_stall(6, 6), 4)
        # only the signers were down: nobody is pruned
        k = lf.stall_and_return(4, 6, 12, keeps_mining=True)
        self.assertFalse(k["returned_key_pruned_by_the_walk"])
        self.assertEqual(k["its_keys"], [0, 1, 2, 3])

    def test_after_one_is_pruned_four_need_all_three_and_six_do_not(self):
        four, six = lf.second_stop(4, 6, 14), lf.second_stop(6, 6, 14)
        self.assertEqual((four["keys_of_the_configuration_at_the_second_stop"], four["first_round_without_a_quorum"]),
                         ([1, 2, 3], 10080))
        self.assertEqual((six["keys_of_the_configuration_at_the_second_stop"], six["first_round_without_a_quorum"]),
                         ([1, 2, 3, 4, 5], None))


class ALateKey(unittest.TestCase):
    def test_a_fifth_key_from_epoch_10_holds_its_part_of_the_shares(self):
        res = lf.late_key(4, 33)
        c = res["configs"]
        self.assertEqual(min(e for e, cfg in c.items() if 4 in cfg), 12)
        self.assertEqual([lf.part(c[e], 4) for e in (12, 13, 16, 20, 24, 32)], [181, 333, 666, 947, 1130, 1354])
        for e in (12, 16, 20, 32):                          # its part of the shares mined in the epochs C_e counts
            lo, hi = 0, e - 2
            mine = sum(lf.late_shares(4, 4, x) for x in range(lo, hi + 1))
            every = sum(lf.late_shares(4, i, x) for i in range(5) for x in range(lo, hi + 1))
            self.assertEqual(lf.part(c[e], 4), 10000 * mine // every, e)
        s = lf.summary(res)
        self.assertEqual((s["rounds"], s["first_round_without_a_quorum"]), (s["rounds_with_a_quorum"], None))


if __name__ == "__main__":
    unittest.main()
