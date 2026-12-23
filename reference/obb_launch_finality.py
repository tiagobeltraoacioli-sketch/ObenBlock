"""The launch under the genesis floor: does finality start at the launch
height and keep going, what do stopped keys do, and does a key that joins
late ever decide a quorum?

    python3 -I reference/obb_launch_finality.py [4] [6]    # print the runs as JSON (about three minutes per number of keys)

Two references joined and nothing added to either: the base rule of
poci_reference.py (launch, votes, quorum 3 got > 2 total, handoff, absence
pruning) and the growth cap with the floor the genesis takes
(obb_growth_floor.advance, rule "since_block_0", constants (64, 64)), as
poci_reference.GrowthCapProvider joins the base rule and the cap as built.

A run is a fixed history on mainnet parameters (epoch 720, a checkpoint every
60 blocks, 16 share slots per block, launch at 3,600): who has how many
shares in each epoch, who votes for each checkpoint. Every checkpoint from
2,940 on is put to the vote under the configuration in force, in order.
`n` is the number of launch keys (the mainnet launch runs four; six is kept
for the comparison); a late key, where there is one, is key number n.

The model is the reference's: one honest node, votes counted in the round of
their checkpoint. It says nothing about the node's signer, its mempool or the
network between the hosts.
"""
from __future__ import annotations

import json
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import obb_growth_cap as gcap  # noqa: E402
import obb_growth_floor as f  # noqa: E402
import poci_reference as poci  # noqa: E402

P = poci.PARAMS["mainnet"]
L, I = P["epoch_len"], P["checkpoint_interval"]
SLOTS = L * gcap.MAX_SHARES_PER_BLOCK                       # 11,520 share slots per epoch
BOOT = poci.checkpoint_opening(P, P["bootstrap_epochs"])    # 2,880: the checkpoint the launch finalizes
LAUNCH = poci.launch_height(P)                              # 3,600


class FloorProvider:
    """poci_reference.GrowthCapProvider with the cap step of obb_growth_floor
    in place of obb_growth_cap.advance."""

    def __init__(self, history: dict, rule: str = "since_block_0", growth_div: int = 64, g_min_div: int = 64):
        self.history, self.rule, self.divs = history, rule, (growth_div, g_min_div)
        self.ledger = gcap.empty_ledger()
        self.chain = None
        self.keys = sorted({k for m in history["share_work"].values() for k in m})

    def __call__(self, e: int, fin=None) -> dict:
        excl = []
        if self.chain is not None:
            for y in range(self.ledger["epoch"], e + 1):
                excl += [(k, y, y + 1) for k in self.keys if self.chain.excluded_at(k, y)]
        self.ledger, _ = f.advance(self.ledger, self.history, e, excl, gcap.PARAMS["obenblock"], *self.divs, self.rule)
        return gcap.ledger_weights(self.ledger)


def run(nkeys: int, shares, votes, last_epoch: int, bits: int = f.MAINNET_LAUNCH_BITS, rule: str = "since_block_0",
        growth_div: int = 64, g_min_div: int = 64, rejoin=()) -> dict:
    """shares(i, n): the shares key i has in the blocks of epoch n.
    votes(i, t): whether key i votes for the checkpoint at height t.
    rejoin: the keys that send a rejoin as soon as they vote and find
    themselves pruned (the block after the round's votes carries it).
    Returns the rounds (one per checkpoint) and the configurations."""
    keys = [poci.vkey("launch", i) for i in range(nkeys)]
    index = {k.key_id: i for i, k in enumerate(keys)}
    sw = gcap.share_work(bits)
    work = {}
    for n in range(last_epoch + 1):
        row = {keys[i].key_id: shares(i, n) * sw for i in range(nkeys) if shares(i, n) > 0}
        if row:
            work[n] = row
    prov = FloorProvider({"share_work": work, "first_block_bits": {n: bits for n in range(last_epoch + 1)}},
                         rule, growth_div, g_min_div)
    ch = poci.PociChain("mainnet", prov, poci.cp_hash)
    prov.chain = ch
    ch.launch()
    configs = {ch.config.epoch: {index[k]: w for k, w in ch.config.entries}}
    rounds, sent = [], []
    for t in range(BOOT + I, last_epoch * L + 1, I):
        tgt = ch.cp(t)
        voters = [k for i, k in enumerate(keys) if votes(i, t)]
        before = ch.config.epoch
        r = ch.votes(tgt, poci._vote_set(ch, voters, tgt), max(t + 1, LAUNCH + (t - BOOT) // I))
        rounds.append({"target": t, "config_epoch_before": before, "config_epoch_after": ch.config.epoch,
                       "weight": r["weight"], "total": r["total"], "quorum": r["quorum"], "finalized": r["finalized"],
                       "handoff": r["handoff"], "finalized_height": ch.finalized[0], "justified_height": ch.justified[0]})
        if ch.config.epoch not in configs:
            for c in ch.history:
                configs.setdefault(c.epoch, {index[k]: w for k, w in c.entries})
        for i in rejoin:
            pr = ch.pruned.get(keys[i].key_id)
            if votes(i, t) and pr is not None and pr.until is None and keys[i].key_id not in ch.rejoins:
                e = poci.epoch_of(P, t + 2)
                sent.append({"key": i, "height": t + 2, "pruned_from": pr.start,
                             "result": ch.rejoin(t + 2, e, poci.sign_rejoin(P["chain_id"], keys[i], e))})
    return {"rounds": rounds, "configs": configs, "rejoins": sent}


def summary(res: dict) -> dict:
    """What a run did, in few numbers."""
    rounds = res["rounds"]
    low = min(rounds, key=lambda r: Fraction(r["weight"], r["total"]) if r["total"] else Fraction(0))
    stalled = [r["target"] for r in rounds if not r["quorum"]]
    return {"rounds": len(rounds), "rounds_with_a_quorum": len(rounds) - len(stalled),
            "first_round_without_a_quorum": stalled[0] if stalled else None,
            "first_finalized_after_the_launch": next((r["finalized_height"] for r in rounds if r["finalized"]), None),
            "last_finalized": rounds[-1]["finalized_height"], "last_target": rounds[-1]["target"],
            "configurations_entered": [min(res["configs"]), max(res["configs"])],
            "every_epoch_handed_off": sorted(res["configs"]) == list(range(min(res["configs"]), max(res["configs"]) + 1)),
            "lowest_voting_part_per_10000": 10000 * low["weight"] // low["total"] if low["total"] else 0,
            "lowest_at_target": low["target"]}


def part(cfg: dict, i: int) -> int:
    """Key i's part of a configuration, per 10,000."""
    return 10000 * cfg.get(i, 0) // sum(cfg.values())


# ── Equal keys: what the quorum means in keys ────────────────────────────────

def equal_keys(n: int) -> dict:
    """n keys of equal weight under poci_reference.quorum: the keys a quorum
    needs, the stopped keys finality survives, and the keys that must sign
    both sides of a split for two conflicting quorums (the honest rest
    divided between the sides as suits them)."""
    need = next(k for k in range(1, n + 1) if poci.quorum(k, n))
    both = next(c for c in range(0, n + 1)
                if any(poci.quorum(a + c, n) and poci.quorum(n - c - a + c, n) for a in range(0, n - c + 1)))
    return {"keys": n, "a_quorum_needs": need, "stopped_keys_finality_survives": n - need,
            "one_key_per_10000": 10000 // n, "keys_signing_both_sides_for_two_conflicting_quorums": both}


# ── The runs ─────────────────────────────────────────────────────────────────

def from_block_0(n: int, last_epoch: int = 131, per_key: int | None = None) -> dict:
    """n keys with equal shares from block 0 (every slot filled unless
    `per_key` says otherwise), every one votes."""
    return run(n, lambda i, e: SLOTS // n if per_key is None else per_key, lambda i, t: True, last_epoch)


def late_shares(n: int, i: int, e: int, joins: int = 10, late_part: Fraction = None) -> int:
    """Every slot filled; from epoch `joins` key number n has `late_part` of
    the hash rate (default 1 / (n + 1): one more machine like the others)
    and the n launch keys share the rest."""
    late_part = Fraction(1, n + 1) if late_part is None else late_part
    if i < n:
        return SLOTS // n if e < joins else int(SLOTS * (1 - late_part) / n)
    return int(SLOTS * late_part) if e >= joins else 0


def late_key(n: int, last_epoch: int = 131, joins: int = 10, late_part: Fraction = None) -> dict:
    return run(n + 1, lambda i, e: late_shares(n, i, e, joins, late_part), lambda i, t: True, last_epoch)


def stop(n: int, s: int, who=(0,), late: bool = True, late_votes: bool = True, keeps_mining: bool = False,
         last_epoch: int = 70, joins: int = 10, back=(), r: int | None = None, late_part: Fraction = None,
         rejoin=(), then=None) -> dict:
    """The launch keys of `who` stop with the first block of epoch s: no vote
    for a checkpoint at or above it, and (unless `keeps_mining`) no share
    from then on. The keys of `back` return with the first block of epoch r.
    With `late`, the late key of `late_key`. `then` = (key, epoch): one more
    key stops at that epoch."""
    def away(i, e):
        if then is not None and i == then[0] and e >= then[1]:
            return True
        return i in who and e >= s and not (i in back and r is not None and e >= r)

    def shares(i, e):
        if away(i, e) and not keeps_mining:
            return 0
        return late_shares(n, i, e, joins, late_part) if late else (SLOTS // n if i < n else 0)

    def votes(i, t):
        if i < n:
            return not away(i, t // L)
        return late_votes
    return run(n + 1 if late else n, shares, votes, last_epoch, rejoin=rejoin)


def stops(n: int, first: int = 5, last: int = 64, **kw) -> dict:
    """`stop` for every epoch of [first, last]: the runs in which finality
    stalls and the lowest voting part met in any round of any run."""
    stalled, lowest, pruned = [], None, {}
    for s in range(first, last + 1):
        res = stop(n, s, **kw)
        sm = summary(res)
        if sm["first_round_without_a_quorum"] is not None:
            stalled.append(s)
        if lowest is None or sm["lowest_voting_part_per_10000"] < lowest[0]:
            lowest = (sm["lowest_voting_part_per_10000"], s, sm["lowest_at_target"])
        who = kw.get("who", (0,))
        gone = [e for e, c in sorted(res["configs"].items()) if e > s and who[0] not in c]
        pruned[s] = gone[0] - s if gone else None
    return {"stop_epochs": [first, last], "runs": last - first + 1,
            "stop_epochs_with_a_round_without_a_quorum": [stalled[0], stalled[-1], len(stalled)] if stalled else [],
            "lowest_voting_part_per_10000": lowest[0], "in_the_run_that_stops_at": lowest[1], "at_target": lowest[2],
            "epochs_until_the_stopped_key_leaves_the_configuration": sorted(set(pruned.values()), key=lambda v: (v is None, v or 0))}


def stall_and_return(n: int, s: int, r: int, who=(0, 1), back=(0,), late: bool = False, after: int = 8,
                     keeps_mining: bool = False) -> dict:
    """The keys of `who` stop at epoch s (votes, and shares unless
    `keeps_mining`) and those of `back` return at epoch r and send a rejoin
    if they find themselves pruned. What the stall holds, when finality
    resumes, how many epoch boundaries the first finalization walks, who is
    in the configuration after it, and what the returned key holds at the
    end against the chain on which the same shares were mined and nobody
    ever stopped voting."""
    res = stop(n, s, who=who, late=late, back=back, r=r, last_epoch=r + after, rejoin=back, keeps_mining=keeps_mining)
    rounds = res["rounds"]
    dead = [x for x in rounds if not x["quorum"]]
    if not dead:
        return {"keys": n, "late_key": late, "stop_at_epoch": s, "stopped": list(who), "return_at_epoch": r,
                "returned": list(back), "stopped_keys_keep_mining": keeps_mining, "rounds_without_a_quorum": 0}
    first_back = next(x for x in rounds if x["target"] >= r * L and x["quorum"])
    resume = next(x for x in rounds if x["target"] >= r * L and x["finalized"])
    held = {x["finalized_height"] for x in dead}

    def shares(i, e):                                       # the same shares, every key voting all the time
        gone = i in who and e >= s and not (i in back and e >= r) and not keeps_mining
        if gone:
            return 0
        return late_shares(n, i, e) if late else (SLOTS // n if i < n else 0)
    never = run(n + 1 if late else n, shares, lambda i, t: True, r + after)
    x = resume["config_epoch_after"]
    last = max(res["configs"])
    k = back[0]
    back_in = [e for e in sorted(res["configs"]) if e >= x and k in res["configs"][e]]
    return {"keys": n, "late_key": late, "stop_at_epoch": s, "stopped": list(who), "return_at_epoch": r, "returned": list(back),
            "stopped_keys_keep_mining": keeps_mining,
            "rounds_without_a_quorum": len(dead), "first_and_last_of_them": [dead[0]["target"], dead[-1]["target"]],
            "finalized_height_during_the_stall": sorted(held),
            "first_quorum_after_the_return_at_target": first_back["target"],
            "finality_resumes_at_target": resume["target"], "finalized_height_then": resume["finalized_height"],
            "epoch_boundaries_walked_by_that_finalization": x - resume["config_epoch_before"],
            "configuration_after_it": x, "its_keys": sorted(res["configs"][x]),
            "every_epoch_has_its_configuration": sorted(res["configs"]) == list(range(4, last + 1)),
            "rounds_without_a_quorum_after_the_resume": sum(1 for y in rounds if y["target"] > resume["target"] and not y["quorum"]),
            "returned_key_pruned_by_the_walk": k not in res["configs"][x],
            "rejoins": res["rejoins"],
            "returned_key_back_in_configuration": back_in[0] if back_in else None,
            "last_configuration": last, "its_keys_": sorted(res["configs"][last]),
            "returned_key_weight_there_per_10000_of_the_chain_that_never_stalled":
                10000 * res["configs"][last].get(k, 0) // never["configs"][last][k]}


def second_stop(n: int, s1: int, s2: int, last_epoch: int | None = None) -> dict:
    """Key 0 stops at epoch s1 and stays away; key 1 stops at epoch s2. No late key."""
    res = stop(n, s1, who=(0,), late=False, then=(1, s2), last_epoch=last_epoch or s2 + 6)
    sm = summary(res)
    before = max(e for e in res["configs"] if e <= s2)
    return {"keys": n, "first_stop_at_epoch": s1, "second_stop_at_epoch": s2,
            "keys_of_the_configuration_at_the_second_stop": sorted(res["configs"][before]),
            "first_round_without_a_quorum": sm["first_round_without_a_quorum"],
            "rounds_without_a_quorum": sm["rounds"] - sm["rounds_with_a_quorum"],
            "last_finalized": sm["last_finalized"], "last_target": sm["last_target"]}


def shortest_pruning_stall(n: int, s: int, longest: int = 60):
    """Two of n stop at epoch s (votes and shares) and one returns after m
    epochs: the smallest m for which the walk prunes the returned key."""
    for m in range(1, longest + 1):
        if stall_and_return(n, s, s + m, after=1)["returned_key_pruned_by_the_walk"]:
            return m
    return None


def head_start(n: int, h: int, last_epoch: int = 40) -> dict:
    """Key 0 alone has shares in epochs 0 .. h - 1; the other n - 1 start at
    epoch h. Every slot is filled by whoever mines. Key 0's part of each
    configuration."""
    res = run(n, lambda i, e: (SLOTS if e < h else SLOTS // n) if i == 0 else (SLOTS // n if e >= h else 0),
              lambda i, t: True, last_epoch)
    cfgs = sorted(res["configs"].items())
    parts = {e: part(c, 0) for e, c in cfgs}
    alone = [e for e, c in cfgs if poci.quorum(c.get(0, 0), sum(c.values()))]
    veto = [e for e, c in cfgs if not poci.quorum(sum(c.values()) - c.get(0, 0), sum(c.values()))]
    return {"keys": n, "others_start_at_epoch": h,
            "key_0_part_per_10000_at_c4_c5_c6_c8_c12_c20": [parts[e] for e in (4, 5, 6, 8, 12, 20)],
            "last_configuration_where_key_0_alone_is_a_quorum": max(alone, default=None),
            "last_configuration_where_the_others_are_no_quorum_without_key_0": max(veto, default=None)}


def empty_bootstrap(n: int, last_epoch: int = 12) -> dict:
    """Nobody has a share in epochs 0 to 2; all n mine from epoch 3 and vote."""
    res = run(n, lambda i, e: SLOTS // n if e >= 3 else 0, lambda i, t: True, last_epoch)
    return {"keys": n, "entries_of_c4": len(res["configs"][4]), **summary(res)}


def launch_report(n: int) -> dict:
    """Everything for n launch keys."""
    base = from_block_0(n)
    c = base["configs"]
    late = late_key(n)
    lc = late["configs"]
    floor = f.g_min_value(L, f.MAINNET_LAUNCH_BITS, 64)
    at = (12, 13, 16, 20, 24, 32, 48, 64, 65, 80, 112, 130)

    def mined(x):                                           # the late key's part of the shares of the epochs C_x counts
        lo, hi = max(0, x - 1 - P["window_epochs"]), x - 2
        mine = sum(late_shares(n, n, e) for e in range(lo, hi + 1))
        return 10000 * mine // sum(sum(late_shares(n, i, e) for i in range(n + 1)) for e in range(lo, hi + 1))
    return {
        "equal_keys": equal_keys(n),
        "from_block_0_every_slot_filled": {
            **summary(base),
            "c4_weights": [str(w) for _i, w in sorted(c[4].items())], "c4_total": str(sum(c[4].values())),
            "c4_total_in_floors": str(Fraction(sum(c[4].values()), floor)),
            "total_in_floors_at_c5_c16_c64_c66_c113_c130": [float(Fraction(sum(c[e].values()), floor)) for e in (5, 16, 64, 66, 113, 130)]},
        "from_block_0_one_sixteenth_of_the_slots": summary(from_block_0(n, 70, SLOTS // 16 // n)),
        "from_block_0_one_share_each_per_epoch": summary(from_block_0(n, 70, 1)),
        "a_late_key_from_epoch_10": {
            **summary(late), "its_part_of_the_hash_rate": f"1/{n + 1}",
            "first_configuration_with_it": min(e for e, cfg in lc.items() if n in cfg),
            "its_part_per_10000": {str(e): part(lc[e], n) for e in at},
            "its_part_of_the_shares_mined_in_those_epochs_per_10000": {str(e): mined(e) for e in at},
            "proportional_part_per_10000": 10000 // (n + 1)},
        "one_launch_key_stops": {
            "no_late_key": stops(n, late=False),
            "late_key_votes": stops(n),
            "late_key_in_the_configuration_but_silent": stops(n, late_votes=False),
            "late_key_votes_and_the_stopped_key_keeps_mining": stops(n, keeps_mining=True)},
        "two_launch_keys_stop": {
            "no_late_key": stops(n, who=(0, 1), late=False),
            "late_key_votes": stops(n, who=(0, 1))},
        "two_stop_and_one_returns": [stall_and_return(n, s, r) for s, r in ((6, 7), (6, 9), (6, 12), (6, 16), (20, 24), (20, 40), (60, 66))]
        + [stall_and_return(n, 6, 16, keeps_mining=True), stall_and_return(n, 20, 40, keeps_mining=True),
           stall_and_return(n, 20, 30, late=True)],
        "shortest_stall_whose_walk_prunes_the_returned_key": {str(s0): shortest_pruning_stall(n, s0) for s0 in (6, 20, 40, 60)},
        "one_stops_for_good_then_another_stops": [second_stop(n, 6, 14), second_stop(n, 20, 40)],
        "one_key_starts_alone": [head_start(n, h) for h in (1, 2, 3)],
        "nobody_has_a_share_in_epochs_0_to_2": empty_bootstrap(n),
    }


def parameters() -> dict:
    return {"epoch_len": L, "checkpoint_interval": I, "launch_checkpoint": BOOT, "launch_height": LAUNCH,
            "floor_rule": "since_block_0", "growth_div": 64, "g_min_div": 64, "bits": f.MAINNET_LAUNCH_BITS,
            "floor_per_epoch": str(f.g_min_value(L, f.MAINNET_LAUNCH_BITS, 64))}


def report(keys=(4, 6)) -> dict:
    out = {"parameters": parameters(), "equal_keys": [equal_keys(n) for n in (3, 4, 5, 6, 7)]}
    for n in keys:
        out[f"{n}_launch_keys"] = launch_report(n)
    return out


if __name__ == "__main__":
    print(json.dumps(report(tuple(int(a) for a in sys.argv[1:]) or (4, 6)), indent=1))
