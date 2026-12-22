# SPDX-License-Identifier: MIT OR Apache-2.0
"""ObenBlock activation of consensus changes -- executable reference.

docs/DESIGN-obenblock-activation.md (owner principle of 2026-12-22: changes
after genesis only through OBIPs activated by the network; no party changes
a rule alone). Written from the specification with integer arithmetic only.
An implementation must reproduce `obb_activation_vectors.json` exactly.

    python3 reference/obb_activation.py            # regenerate obb_activation_vectors.json
    python3 reference/obb_activation.py --check    # CI: the file is what this generates
    python3 reference/obb_activation_test.py -v    # the reference's own tests

The rule in one paragraph. Time is cut into windows of `period_epochs`
epochs. A deployment (one consensus change, defined by a consensus OBIP)
names a signal bit, the first window that counts (`start`), the first
window that no longer counts (`timeout`) and a delay. Window w counts for it
when `start <= w < timeout`. The window passes for the bit when BOTH hold
over that same window:

    miners     2 * (blue blocks of the window whose coinbase signal has the bit)
                 > (blue blocks of the window)
    witnesses  3 * (sum over the window's epochs of the weight of the witnesses of that
                    epoch's configuration that signalled the bit in what they signed)
                 > 2 * (sum over the window's epochs of that configuration's total weight)

and the whole tally is below a finalized checkpoint when it is read
(`final_ok`). A passing window locks the deployment in; it becomes active
`delay` windows later, at an epoch opening. A deployment that reaches its
timeout without a passing window has failed. Nothing else changes a state:
no key, no height written in a release, no vote of anyone else.

What is deliberately NOT here: any way to activate with hash power alone,
any way to activate with witness weight alone, any forced activation at the
timeout, any privileged signer.

Heights. `height` is a block's DAG height (its selected parent's height + 1,
docs/CONSENSUS.md), so a selected chain has exactly one block per height and
`period_epochs * epoch_len` of them in a window. `opening(e) = e * epoch_len`
is the first height of epoch e.

Blocks counted. The blue blocks of a window are the selected-chain blocks
with a height in the window and the blocks with a height in the window that
the selected chain merged as blue (GHOSTDAG), as seen from the selected-chain
block at height D_w - 1. Counting only the selected chain would let a miner
that withholds blocks to win the selection count for more than its work.

    window w                epochs  w*P ..= (w+1)*P - 1
    vote cutoff of w        opening((w+1)*P + 1)        votes for the window's epochs count when
                                                        included below this height
    decision height D_w     opening((w+1)*P + settle)   the state changes here (settle >= 2)
    final_ok(w)             at D_w, the finalized checkpoint of the state of the selected-chain
                            block at height D_w - 1 is at or above the vote cutoff of w
"""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

VECTOR_FILE = Path(__file__).resolve().parent / "obb_activation_vectors.json"

# ── Constants of the mechanism (fixed at genesis) ────────────────────────────

SIGNAL_BITS = 32
"""Width of the signal field (coinbase commitment and witness vote)."""

MINER_NUM, MINER_DEN = 1, 2
"""Strictly more than half of the window's selected-chain blocks."""

WITNESS_NUM, WITNESS_DEN = 2, 3
"""Strictly more than two thirds of the witness weight: the PoCI quorum."""

BIT_GAP_PERIODS = 1
"""Two deployments on one bit: the later starts at least this many windows
after the earlier one's timeout."""

CHAIN_OBB_MAINNET = 0x4F42_0001
CHAIN_OBB_REGTEST = 0x4F42_0002

PARAMS: Dict[str, Dict[str, int]] = {
    # 30 s blocks, 720 per epoch (6 h). A window is 14 days; the first
    # window that may count opens at epoch 224 (56 days = two share windows).
    "mainnet": {"chain_id": CHAIN_OBB_MAINNET, "epoch_len": 720, "period_epochs": 56, "settle_epochs": 2,
                "quiet_periods": 4, "min_delay_periods": 1, "max_delay_periods": 26,
                "min_life_periods": 4, "max_life_periods": 52},
    # The short test clock: 20-block epochs, windows of 4 epochs.
    "regtest": {"chain_id": CHAIN_OBB_REGTEST, "epoch_len": 20, "period_epochs": 4, "settle_epochs": 2,
                "quiet_periods": 1, "min_delay_periods": 1, "max_delay_periods": 26,
                "min_life_periods": 4, "max_life_periods": 52},
    # For vectors that spell out every block and vote.
    "small": {"chain_id": CHAIN_OBB_REGTEST, "epoch_len": 6, "period_epochs": 3, "settle_epochs": 2,
              "quiet_periods": 1, "min_delay_periods": 1, "max_delay_periods": 26,
              "min_life_periods": 4, "max_life_periods": 52},
}
"""`chain_id` is the chain's own id (`ChainId::to_u32`, as reference/poci_reference.py);
`small` borrows regtest's and exists only for the spelled-out vectors."""

DEFINED, STARTED, LOCKED_IN, ACTIVE, FAILED = "defined", "started", "locked_in", "active", "failed"
STATES = (DEFINED, STARTED, LOCKED_IN, ACTIVE, FAILED)

TAG_DEPLOYMENT = b"OBB/activation/deployment"
TAG_RULES = b"OBB/activation/rules"


class ActivationError(ValueError):
    """An input that the rules refuse; `args[0]` is a short stable name."""


def check_params(p: Dict[str, int]) -> None:
    if p["epoch_len"] <= 0 or p["period_epochs"] <= 0:
        raise ActivationError("params-zero")
    # One epoch for late votes, one for the checkpoint above them to become final.
    if p["settle_epochs"] < 2:
        raise ActivationError("params-settle")
    # The decision of a window falls inside the next window.
    if p["settle_epochs"] >= p["period_epochs"]:
        raise ActivationError("params-settle-period")
    if not 1 <= p["min_delay_periods"] <= p["max_delay_periods"]:
        raise ActivationError("params-delay")
    if not 1 <= p["min_life_periods"] <= p["max_life_periods"]:
        raise ActivationError("params-life")
    if p["quiet_periods"] < 1:
        raise ActivationError("params-quiet")


for _p in PARAMS.values():
    check_params(_p)

# ── Hashing (the repository's tagged hash) ───────────────────────────────────


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged(tag: bytes, msg: bytes) -> bytes:
    """SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ msg), as `poci::tagged`."""
    t = sha256(tag)
    return sha256(t + t + msg)


def u8(v: int) -> bytes:
    return v.to_bytes(1, "little")


def u32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def u64(v: int) -> bytes:
    return v.to_bytes(8, "little")


# ── Heights ──────────────────────────────────────────────────────────────────


def opening(p: Dict[str, int], epoch: int) -> int:
    """First height of `epoch`."""
    return epoch * p["epoch_len"]


def epoch_of(p: Dict[str, int], height: int) -> int:
    return height // p["epoch_len"]


def window_of_epoch(p: Dict[str, int], epoch: int) -> int:
    return epoch // p["period_epochs"]


def window_epochs(p: Dict[str, int], w: int) -> range:
    return range(w * p["period_epochs"], (w + 1) * p["period_epochs"])


def window_first_height(p: Dict[str, int], w: int) -> int:
    return opening(p, w * p["period_epochs"])


def window_end_height(p: Dict[str, int], w: int) -> int:
    """First height after window `w`."""
    return opening(p, (w + 1) * p["period_epochs"])


def window_blocks(p: Dict[str, int]) -> int:
    return p["period_epochs"] * p["epoch_len"]


def vote_cutoff_height(p: Dict[str, int], w: int) -> int:
    """Votes for the epochs of window `w` count when included below this height."""
    return opening(p, (w + 1) * p["period_epochs"] + 1)


def decision_height(p: Dict[str, int], w: int) -> int:
    """The height at which the tally of window `w` changes states."""
    return opening(p, (w + 1) * p["period_epochs"] + p["settle_epochs"])


def last_decided_window(p: Dict[str, int], height: int) -> int:
    """The largest w with `decision_height(w) <= height`; -1 when there is none."""
    e = epoch_of(p, height) - p["settle_epochs"]
    if e < p["period_epochs"]:
        return -1
    return e // p["period_epochs"] - 1


# ── Signals ──────────────────────────────────────────────────────────────────


def check_signal(signal: int) -> int:
    if not isinstance(signal, int) or isinstance(signal, bool) or not 0 <= signal < (1 << SIGNAL_BITS):
        raise ActivationError("signal-range")
    return signal


def has_bit(signal: int, bit: int) -> bool:
    return (signal >> bit) & 1 == 1


def bits_of(signal: int) -> List[int]:
    return [b for b in range(SIGNAL_BITS) if has_bit(signal, b)]


@dataclass(frozen=True)
class Vote:
    """One included signed signal message of a witness, as far as the tally
    reads it: the epoch statement of the confirmations design (one per
    witness and epoch, `activation_signal`), or a PoCI vote where there is
    no statement. `key` is the witness key id, `signal` the signed signal
    field, `included_height` the height of the block that carries it. Its
    epoch (the statement's epoch, the vote's target epoch) is the epoch
    entry it is listed under."""
    key: str
    signal: int
    included_height: int


def witness_epoch_yes(p: Dict[str, int], epoch: int, config: Dict[str, int], votes: Iterable[Vote],
                      cutoff: int) -> List[int]:
    """Per bit, the weight of the witnesses of `config` that signalled it in
    `epoch`: a witness counts for a bit when at least one of its votes for
    this epoch is counted and EVERY counted vote of it for this epoch has
    the bit. A vote is counted when its signer is in the configuration and
    it was included at or above the epoch's opening and below `cutoff`."""
    for k, wgt in config.items():
        if not isinstance(wgt, int) or isinstance(wgt, bool) or wgt <= 0:
            raise ActivationError("config-weight")
    seen: Dict[str, int] = {}  # key -> AND of the signals of its counted votes
    for v in votes:
        check_signal(v.signal)
        if v.key not in config:
            continue
        if not opening(p, epoch) <= v.included_height < cutoff:
            continue
        seen[v.key] = seen.get(v.key, (1 << SIGNAL_BITS) - 1) & v.signal
    yes = [0] * SIGNAL_BITS
    for k, agreed in seen.items():
        for b in bits_of(agreed):
            yes[b] += config[k]
    return yes


@dataclass(frozen=True)
class Tally:
    """The numbers of one window, per bit."""
    miner_yes: Tuple[int, ...]
    miner_total: int
    witness_yes: Tuple[int, ...]
    witness_total: int
    final_ok: bool

    def passes(self, bit: int) -> bool:
        if not 0 <= bit < SIGNAL_BITS:
            raise ActivationError("bit-range")
        return (self.final_ok
                and MINER_DEN * self.miner_yes[bit] > MINER_NUM * self.miner_total
                and WITNESS_DEN * self.witness_yes[bit] > WITNESS_NUM * self.witness_total)

    def passing_bits(self) -> List[int]:
        return [b for b in range(SIGNAL_BITS) if self.passes(b)]


def check_tally(t: Tally) -> Tally:
    if len(t.miner_yes) != SIGNAL_BITS or len(t.witness_yes) != SIGNAL_BITS:
        raise ActivationError("tally-width")
    if t.miner_total < 0 or t.witness_total < 0:
        raise ActivationError("tally-total")
    if any(not 0 <= y <= t.miner_total for y in t.miner_yes):
        raise ActivationError("tally-miner")
    if any(not 0 <= y <= t.witness_total for y in t.witness_yes):
        raise ActivationError("tally-witness")
    return t


def tally_for_bit(bit: int, miner_yes: int, miner_total: int, witness_yes: int, witness_total: int,
                  final_ok: bool = True) -> Tally:
    """A tally with numbers on one bit only (timelines, tests)."""
    m, w = [0] * SIGNAL_BITS, [0] * SIGNAL_BITS
    m[bit], w[bit] = miner_yes, witness_yes
    return check_tally(Tally(tuple(m), miner_total, tuple(w), witness_total, final_ok))


EMPTY_TALLY_KEY = "empty"


def tally_window(p: Dict[str, int], w: int, block_signals: Sequence[int],
                 epochs: Sequence[Tuple[Dict[str, int], Sequence[Vote]]], finalized_height: int) -> Tally:
    """The tally of window `w` from what a chain contains.

    `block_signals`: the coinbase signal of every blue block of the window
    (selected-chain blocks and the blocks merged as blue), in any order; the
    selected chain alone contributes `window_blocks(p)`, so never fewer.
    `epochs`: for each epoch of the window, in order, its configuration
    (key id -> weight; empty before the witness layer is in force) and the
    included votes whose target lies in that epoch.
    `finalized_height`: the height of the finalized checkpoint in the state
    of the selected-chain block at height `decision_height(p, w) - 1`.
    """
    if w < 0:
        raise ActivationError("window-range")
    if len(block_signals) < window_blocks(p):
        raise ActivationError("window-blocks")
    if len(epochs) != p["period_epochs"]:
        raise ActivationError("window-epochs")
    miner = [0] * SIGNAL_BITS
    for s in block_signals:
        for b in bits_of(check_signal(s)):
            miner[b] += 1
    cutoff = vote_cutoff_height(p, w)
    wit, total = [0] * SIGNAL_BITS, 0
    for e, (config, votes) in zip(window_epochs(p, w), epochs):
        yes = witness_epoch_yes(p, e, config, votes, cutoff)
        total += sum(config.values())
        wit = [a + b for a, b in zip(wit, yes)]
    return check_tally(Tally(tuple(miner), len(block_signals), tuple(wit), total, finalized_height >= cutoff))


# ── Deployments ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Deployment:
    obip: int      # the OBIP that specifies the change
    name: str      # lower-case ASCII, digits and '-', 1 to 32 bytes
    bit: int       # 0 ..= 31
    start: int     # first window that counts
    timeout: int   # first window that no longer counts
    delay: int     # windows between the lock-in decision and activation


def check_deployment(p: Dict[str, int], d: Deployment) -> Deployment:
    for v in (d.obip, d.bit, d.start, d.timeout, d.delay):
        if not isinstance(v, int) or isinstance(v, bool):
            raise ActivationError("deployment-type")
    if d.obip < 2 or d.obip >= 1 << 32:  # OBIP-1 is the process itself
        raise ActivationError("deployment-obip")
    if not 0 <= d.bit < SIGNAL_BITS:
        raise ActivationError("bit-range")
    name = d.name.encode("ascii", "strict") if d.name.isascii() else b""
    if not 1 <= len(name) <= 32 or any(c not in b"abcdefghijklmnopqrstuvwxyz0123456789-" for c in name):
        raise ActivationError("deployment-name")
    if d.start < p["quiet_periods"]:
        raise ActivationError("deployment-quiet")
    if not p["min_life_periods"] <= d.timeout - d.start <= p["max_life_periods"]:
        raise ActivationError("deployment-life")
    if not p["min_delay_periods"] <= d.delay <= p["max_delay_periods"]:
        raise ActivationError("deployment-delay")
    if d.timeout + d.delay >= 1 << 32:
        raise ActivationError("deployment-range")
    return d


def deployment_id(p: Dict[str, int], d: Deployment) -> bytes:
    """What identifies a deployment: every field that changes its behaviour."""
    check_deployment(p, d)
    name = d.name.encode("ascii")
    return tagged(TAG_DEPLOYMENT, u32(p["chain_id"]) + u32(d.obip) + u8(d.bit) + u64(d.start) + u64(d.timeout)
                  + u64(d.delay) + u8(len(name)) + name)


def check_table(p: Dict[str, int], table: Sequence[Deployment]) -> None:
    """A node's deployment table: valid entries, distinct names, and no two
    entries reading one bit in overlapping or adjacent windows. One OBIP may
    appear twice (a second attempt after a failure, under another name)."""
    for d in table:
        check_deployment(p, d)
    if len({d.name for d in table}) != len(table):
        raise ActivationError("table-name")
    if len({deployment_id(p, d) for d in table}) != len(table):
        raise ActivationError("table-duplicate")
    by_bit: Dict[int, List[Deployment]] = {}
    for d in table:
        by_bit.setdefault(d.bit, []).append(d)
    for ds in by_bit.values():
        ds.sort(key=lambda d: (d.start, d.timeout))
        for a, b in zip(ds, ds[1:]):
            if a.timeout + BIT_GAP_PERIODS > b.start:
                raise ActivationError("table-bit-overlap")


# ── State machine ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class State:
    name: str
    lock_window: Optional[int] = None  # set from LOCKED_IN on


def initial_state(d: Deployment) -> State:
    """The state below the first decision height (no window decided)."""
    return _open_state(d, -1)


def _open_state(d: Deployment, w: int) -> State:
    # After the decision of window w with no lock-in: the next window to be
    # decided is w + 1, the next to BEGIN is w + 2.
    if w + 1 >= d.timeout:
        return State(FAILED)
    if w + 2 >= d.start:
        return State(STARTED)
    return State(DEFINED)


def next_state(p: Dict[str, int], d: Deployment, prev: State, w: int, tally: Tally) -> State:
    """The state in force from `decision_height(p, w)`, given the state
    before it and the tally of window `w`."""
    if prev.name not in STATES or w < 0:
        raise ActivationError("state-input")
    if prev.name in (ACTIVE, FAILED):
        return prev
    if prev.name == LOCKED_IN:
        assert prev.lock_window is not None
        return State(ACTIVE, prev.lock_window) if w >= prev.lock_window + d.delay else prev
    # Lock-in is checked before the timeout: the last counting window can lock in.
    if d.start <= w < d.timeout and check_tally(tally).passes(d.bit):
        return State(LOCKED_IN, w)
    return _open_state(d, w)


def states(p: Dict[str, int], d: Deployment, tallies: Sequence[Tally]) -> List[State]:
    """`result[w]` is the state in force from `decision_height(p, w)`."""
    check_deployment(p, d)
    out, s = [], initial_state(d)
    for w, t in enumerate(tallies):
        s = next_state(p, d, s, w, t)
        out.append(s)
    return out


def state_at(p: Dict[str, int], d: Deployment, tallies: Sequence[Tally], height: int) -> State:
    """The state that applies to a block at `height`, on the chain whose
    decided windows have these tallies (`tallies[w]` for every decided w)."""
    last = last_decided_window(p, height)
    if last >= len(tallies):
        raise ActivationError("tallies-short")
    if last < 0:
        check_deployment(p, d)
        return initial_state(d)
    return states(p, d, tallies[:last + 1])[last]


def activation_height(p: Dict[str, int], d: Deployment, lock_window: int) -> int:
    """The first height at which the deployment's rules apply: an epoch opening."""
    return decision_height(p, lock_window + d.delay)


def is_active(p: Dict[str, int], d: Deployment, tallies: Sequence[Tally], height: int) -> bool:
    return state_at(p, d, tallies, height).name == ACTIVE


# ── What a block and a vote commit to ────────────────────────────────────────


def rules_id(p: Dict[str, int], active: Iterable[Deployment]) -> bytes:
    """The identifier of the rule set in force: the chain and the sorted
    ids of the ACTIVE deployments. The configuration id that witness votes
    name commits to it, so votes cast under different rule sets never add up."""
    ids = sorted(deployment_id(p, d) for d in active)
    if len(set(ids)) != len(ids):
        raise ActivationError("rules-duplicate")
    return tagged(TAG_RULES, u32(p["chain_id"]) + u32(len(ids)) + b"".join(ids))


def rules_id_at(p: Dict[str, int], table: Sequence[Deployment], tallies: Sequence[Tally], height: int) -> bytes:
    check_table(p, table)
    return rules_id(p, [d for d in table if is_active(p, d, tallies, height)])


def default_signal(p: Dict[str, int], table: Sequence[Deployment], tallies: Sequence[Tally], height: int,
                   declined: Iterable[str] = ()) -> int:
    """The signal a block template or a vote at `height` carries by default:
    the bit of every deployment this software implements whose window at
    that height counts and that is neither locked in, active nor failed,
    minus the ones the operator declined by name. A local choice: no rule
    reads how a signal was chosen."""
    check_table(p, table)
    declined = set(declined)
    w = window_of_epoch(p, epoch_of(p, height))
    out = 0
    for d in table:
        if d.name in declined or not d.start <= w < d.timeout:
            continue
        if state_at(p, d, tallies, height).name in (DEFINED, STARTED):
            out |= 1 << d.bit
    return out


def unknown_bits(p: Dict[str, int], table: Sequence[Deployment], w: int, tally: Tally) -> List[int]:
    """Bits that pass in window `w` and that no deployment of `table` reads
    in that window. A node reports them: software it does not run may have
    locked a change in. It changes no state and refuses no block."""
    known = {d.bit for d in table if d.start <= w < d.timeout}
    return [b for b in check_tally(tally).passing_bits() if b not in known]


# ── Vectors ──────────────────────────────────────────────────────────────────


def _dep_json(d: Deployment) -> dict:
    return {"obip": d.obip, "name": d.name, "bit": d.bit, "start": d.start, "timeout": d.timeout, "delay": d.delay}


def _state_json(s: State) -> dict:
    return {"state": s.name, "lock_window": s.lock_window}


def height_cases() -> list:
    out = []
    for net in ("mainnet", "regtest", "small"):
        p = PARAMS[net]
        rows = []
        for w in (0, 1, 4, 5, 30):
            rows.append({"window": w, "first_height": window_first_height(p, w),
                         "end_height": window_end_height(p, w), "vote_cutoff_height": vote_cutoff_height(p, w),
                         "decision_height": decision_height(p, w)})
        probes = []
        for h in (0, decision_height(p, 0) - 1, decision_height(p, 0), decision_height(p, 1) - 1,
                  decision_height(p, 1), decision_height(p, 7) + 3):
            probes.append({"height": h, "last_decided_window": last_decided_window(p, h)})
        out.append({"params": net, "window_blocks": window_blocks(p), "windows": rows, "probes": probes})
    return out


def threshold_cases() -> list:
    """The edges of both thresholds and of `final_ok`, on bit 5."""
    out = []
    n, wt = 40_320, 9_000_000
    for label, my, wy, ok in [
        ("both one above the edge", n // 2 + 1, 2 * wt // 3 + 1, True),
        ("miners exactly half", n // 2, wt, True),
        ("witnesses exactly two thirds", n, 2 * wt // 3, True),
        ("hash alone: every block, no witness weight", n, 0, True),
        ("witnesses alone: all weight, no block", 0, wt, True),
        ("both pass, tally not below a finalized checkpoint", n, wt, False),
        ("both everything", n, wt, True),
        ("nothing", 0, 0, True),
    ]:
        t = tally_for_bit(5, my, n, wy, wt, ok)
        out.append({"label": label, "bit": 5, "miner_yes": my, "miner_total": n, "witness_yes": str(wy),
                    "witness_total": str(wt), "final_ok": ok, "passes": t.passes(5)})
    # No witness configuration at all (the epochs before the witness layer is in force).
    t = tally_for_bit(5, n, n, 0, 0, True)
    out.append({"label": "no witness weight exists", "bit": 5, "miner_yes": n, "miner_total": n,
                "witness_yes": "0", "witness_total": "0", "final_ok": True, "passes": t.passes(5)})
    return out


def _small_window(case: str):
    """Spelled-out windows on the `small` parameters (3 epochs of 6 blocks:
    18 selected-chain blocks)."""
    p, w = PARAMS["small"], 2
    first, cut = window_first_height(p, w), vote_cutoff_height(p, w)
    e0, e1, e2 = list(window_epochs(p, w))
    cfg = {"a": 40, "b": 30, "c": 30}
    blocks = [0b1] * 10 + [0] * 8
    full = lambda e: [Vote("a", 1, opening(p, e) + 1), Vote("b", 1, opening(p, e) + 2), Vote("c", 0, opening(p, e) + 2)]
    epochs = [(cfg, full(e0)), (cfg, full(e1)), (cfg, full(e2))]
    fin = cut
    if case == "passes":
        pass
    elif case == "nine of eighteen blocks":
        blocks = [0b1] * 9 + [0] * 9
    elif case == "merged blue blocks count: ten of twenty":
        blocks = [0b1] * 10 + [0] * 8 + [0, 0]
    elif case == "merged blue blocks count: twelve of twenty":
        blocks = [0b1] * 10 + [0] * 8 + [1, 1]
    elif case == "one witness changes its signal inside an epoch":
        # a signals in one vote and not in another vote of the same epoch: it does not count there.
        epochs[1] = (cfg, full(e1) + [Vote("a", 0, opening(p, e1) + 4)])
    elif case == "a vote included at the cutoff is not counted":
        epochs[2] = (cfg, [Vote("a", 1, cut), Vote("b", 1, opening(p, e2) + 1)])
    elif case == "a vote included in the settling epoch is counted":
        epochs[2] = (cfg, [Vote("a", 1, cut - 1), Vote("b", 1, opening(p, e2) + 1)])
    elif case == "a key outside the configuration is ignored":
        epochs = [(cfg, full(e) + [Vote("zz", 1, opening(p, e) + 1)]) for e in (e0, e1, e2)]
        epochs[0] = (cfg, [Vote("zz", 1, opening(p, e0) + 1), Vote("b", 1, opening(p, e0) + 1)])
    elif case == "finalized checkpoint one block short":
        fin = cut - 1
    elif case == "configurations change between epochs":
        epochs = [({"a": 10, "b": 10}, [Vote("a", 1, opening(p, e0))]),
                  ({"a": 10, "b": 10, "c": 40}, [Vote("c", 1, opening(p, e1)), Vote("a", 1, opening(p, e1))]),
                  ({"c": 40}, [Vote("c", 1, opening(p, e2))])]
    elif case == "two bits in one window":
        blocks = [0b101] * 10 + [0b100] * 8
        epochs = [(cfg, [Vote("a", 0b101, opening(p, e)), Vote("b", 0b101, opening(p, e)), Vote("c", 0b100, opening(p, e))])
                  for e in (e0, e1, e2)]
    else:
        raise KeyError(case)
    assert first == opening(p, e0)
    return p, w, blocks, epochs, fin


SMALL_WINDOW_CASES = ["passes", "nine of eighteen blocks", "merged blue blocks count: ten of twenty",
                      "merged blue blocks count: twelve of twenty", "one witness changes its signal inside an epoch",
                      "a vote included at the cutoff is not counted", "a vote included in the settling epoch is counted",
                      "a key outside the configuration is ignored", "finalized checkpoint one block short",
                      "configurations change between epochs", "two bits in one window"]


def window_cases() -> list:
    out = []
    for case in SMALL_WINDOW_CASES:
        p, w, blocks, epochs, fin = _small_window(case)
        t = tally_window(p, w, blocks, epochs, fin)
        out.append({
            "label": case, "params": "small", "window": w, "block_signals": blocks,
            "epochs": [{"epoch": e, "config": cfg,
                        "votes": [{"key": v.key, "signal": v.signal, "included_height": v.included_height} for v in votes]}
                       for e, (cfg, votes) in zip(window_epochs(p, w), epochs)],
            "finalized_height": fin,
            "tally": {"miner_yes": [t.miner_yes[b] for b in range(3)], "miner_total": t.miner_total,
                      "witness_yes": [t.witness_yes[b] for b in range(3)], "witness_total": t.witness_total,
                      "final_ok": t.final_ok},
            "passing_bits": t.passing_bits(),
        })
    return out


def deployment_cases() -> dict:
    p = PARAMS["mainnet"]
    good = [Deployment(18, "example-a", 0, 4, 8, 1), Deployment(19, "example-b", 31, 10, 62, 26),
            Deployment(20, "example-c", 0, 9, 13, 2)]
    bad = [
        (Deployment(1, "process", 0, 4, 8, 1), "deployment-obip"),
        (Deployment(18, "x", 32, 4, 8, 1), "bit-range"),
        (Deployment(18, "x", -1, 4, 8, 1), "bit-range"),
        (Deployment(18, "", 0, 4, 8, 1), "deployment-name"),
        (Deployment(18, "Upper", 0, 4, 8, 1), "deployment-name"),
        (Deployment(18, "a" * 33, 0, 4, 8, 1), "deployment-name"),
        (Deployment(18, "x", 0, 3, 8, 1), "deployment-quiet"),
        (Deployment(18, "x", 0, 4, 7, 1), "deployment-life"),
        (Deployment(18, "x", 0, 4, 57, 1), "deployment-life"),
        (Deployment(18, "x", 0, 4, 8, 0), "deployment-delay"),
        (Deployment(18, "x", 0, 4, 8, 27), "deployment-delay"),
    ]
    rows = []
    for d, want in bad:
        try:
            check_deployment(p, d)
            got = None
        except ActivationError as e:
            got = e.args[0]
        assert got == want, (d, got, want)
        rows.append({"deployment": _dep_json(d), "error": want})
    tables = []
    for label, tab, want in [
        ("three entries, bit 0 reused after a gap", good, None),
        ("same bit, second starts at the first one's timeout", [good[0], Deployment(21, "z", 0, 8, 12, 1)], "table-bit-overlap"),
        ("same bit, one window of gap", [good[0], Deployment(21, "z", 0, 9, 13, 1)], None),
        ("same name twice", [good[0], Deployment(21, "example-a", 3, 4, 8, 1)], "table-name"),
    ]:
        try:
            check_table(p, tab)
            got = None
        except ActivationError as e:
            got = e.args[0]
        assert got == want, (label, got, want)
        tables.append({"label": label, "table": [_dep_json(d) for d in tab], "error": want})
    return {
        "params": "mainnet",
        "valid": [{"deployment": _dep_json(d), "id": deployment_id(p, d).hex()} for d in good],
        "invalid": rows,
        "tables": tables,
        "rules_ids": [
            {"active": [], "rules_id": rules_id(p, []).hex()},
            {"active": ["example-a"], "rules_id": rules_id(p, good[:1]).hex()},
            {"active": ["example-a", "example-b"], "rules_id": rules_id(p, good[:2]).hex()},
            {"active": ["example-b", "example-a"], "rules_id": rules_id(p, [good[1], good[0]]).hex()},
        ],
        "rules_id_other_chain_empty": {"params": "regtest", "rules_id": rules_id(PARAMS["regtest"], []).hex()},
    }


def _timeline(label: str, d: Deployment, marks: str, net: str = "mainnet") -> dict:
    """`marks[w]`: P both thresholds pass; m miners only; w witnesses only;
    f both pass but the tally is not final; . neither."""
    p = PARAMS[net]
    n, wt = window_blocks(p), 9_000_000
    spec = {"P": (n, wt, True), "m": (n, 2 * wt // 3, True), "w": (n // 2, wt, True), "f": (n, wt, False),
            ".": (0, 0, True)}
    tallies = [tally_for_bit(d.bit, spec[c][0], n, spec[c][1], wt, spec[c][2]) for c in marks]
    sts = states(p, d, tallies)
    lock = next((s.lock_window for s in sts if s.lock_window is not None), None)
    return {
        "label": label, "params": net, "deployment": _dep_json(d), "initial": _state_json(initial_state(d)),
        "windows": [{"window": w, "marks": c, "miner_yes": spec[c][0], "miner_total": n, "witness_yes": str(spec[c][1]),
                     "witness_total": str(wt), "final_ok": spec[c][2], "decision_height": decision_height(p, w),
                     "state": s.name, "lock_window": s.lock_window}
                    for w, (c, s) in enumerate(zip(marks, sts))],
        "activation_height": None if lock is None else activation_height(p, d, lock),
    }


def timeline_cases() -> list:
    a = Deployment(18, "example-a", 0, 4, 8, 1)
    slow = Deployment(19, "example-b", 7, 4, 8, 3)
    return [
        _timeline("defined, started, locked in at the first counting window, active one window later", a, "....P....."),
        _timeline("signals before the start do not count", a, "PPPP......"),
        _timeline("hash alone for the whole life: failed", a, "....mmmm.."),
        _timeline("witnesses alone for the whole life: failed", a, "....wwww.."),
        _timeline("both pass but never below a finalized checkpoint: failed", a, "....ffff.."),
        _timeline("locks in at the last counting window", a, "....mw.P.."),
        _timeline("a pass after the timeout does not count", a, "........PP"),
        _timeline("nothing ever signals: failed at the timeout", a, ".........."),
        _timeline("a delay of three windows", slow, ".....P......"),
        _timeline("after lock-in, later passing windows change nothing", a, "....PPPPPP"),
        _timeline("after lock-in, silence does not undo it", a, "....P" + "mwf.."),
        _timeline("regtest clock", Deployment(18, "example-a", 2, 1, 5, 1), ".P....", "regtest"),
    ]


def signal_cases() -> list:
    p = PARAMS["mainnet"]
    table = [Deployment(18, "example-a", 0, 4, 8, 1), Deployment(19, "example-b", 7, 5, 9, 1)]
    n, wt = window_blocks(p), 9_000_000
    none = tally_for_bit(0, 0, n, 0, wt)
    a_pass = tally_for_bit(0, n, n, wt, wt)
    tallies = [none] * 5 + [a_pass] + [none] * 4      # example-a locks in at window 5
    out = []
    for h in (window_first_height(p, 3), window_first_height(p, 4), window_first_height(p, 5),
              decision_height(p, 5) - 1, decision_height(p, 5), decision_height(p, 6), window_first_height(p, 9)):
        out.append({"height": h, "window_of_height": window_of_epoch(p, epoch_of(p, h)),
                    "default_signal": default_signal(p, table, tallies, h),
                    "default_signal_declining_example_b": default_signal(p, table, tallies, h, ["example-b"]),
                    "states": {d.name: state_at(p, d, tallies, h).name for d in table},
                    "rules_id": rules_id_at(p, table, tallies, h).hex()})
    unknown = Tally(tuple(n if b in (0, 9) else 0 for b in range(SIGNAL_BITS)), n,
                    tuple(wt if b in (0, 9) else 0 for b in range(SIGNAL_BITS)), wt, True)
    return [{"params": "mainnet", "table": [_dep_json(d) for d in table], "lock_in_window_of_example_a": 5,
             "probes": out,
             "unknown_bits": [{"window": 5, "passing_bits": unknown.passing_bits(),
                               "unknown": unknown_bits(p, table, 5, unknown)},
                              {"window": 2, "passing_bits": unknown.passing_bits(),
                               "unknown": unknown_bits(p, table, 2, unknown)}]}]


def generate() -> dict:
    return {
        "format": "obb-activation-vectors-v1",
        "description": "ObenBlock activation of consensus changes (docs/DESIGN-obenblock-activation.md; "
                       "reference/obb_activation.py)",
        "constants": {"signal_bits": SIGNAL_BITS, "miner_num": MINER_NUM, "miner_den": MINER_DEN,
                      "witness_num": WITNESS_NUM, "witness_den": WITNESS_DEN, "bit_gap_periods": BIT_GAP_PERIODS,
                      "tag_deployment": TAG_DEPLOYMENT.decode(), "tag_rules": TAG_RULES.decode(), "params": PARAMS},
        "notes": ["witness weights are decimal strings (u128 in the implementation)",
                  "timeline marks: P both pass, m miners only, w witnesses only, f both but not final, . neither"],
        "heights": height_cases(),
        "thresholds": threshold_cases(),
        "windows": window_cases(),
        "deployments": deployment_cases(),
        "timelines": timeline_cases(),
        "signals": signal_cases(),
    }


def serialized() -> bytes:
    return (json.dumps(generate(), indent=1) + "\n").encode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if obb_activation_vectors.json differs")
    args = parser.parse_args()
    contents = serialized()
    if args.check:
        if not VECTOR_FILE.exists() or VECTOR_FILE.read_bytes() != contents:
            raise SystemExit("activation vectors differ from the reference; regenerate and review")
    else:
        VECTOR_FILE.write_bytes(contents)
    doc = json.loads(contents)
    print(f"{len(doc['thresholds'])} thresholds, {len(doc['windows'])} windows, "
          f"{len(doc['deployments']['valid']) + len(doc['deployments']['invalid'])} deployments, "
          f"{len(doc['timelines'])} timelines; sha256={hashlib.sha256(contents).hexdigest()}")


if __name__ == "__main__":
    main()
