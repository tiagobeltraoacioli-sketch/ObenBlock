# SPDX-License-Identifier: AGPL-3.0-or-later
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
names the first window that counts (`start`), the first window that no
longer counts (`timeout`) and a delay; its id commits to all of them. A
signal NAMES deployments: the 64-byte signal field of a coinbase commitment,
and of the statement a witness signs once per epoch, holds up to two 32-byte
tags, each a whole deployment id (no truncation: two definitions answer to
the same signal only if the hash itself collides). Window w counts for a
deployment when `start <= w < timeout`. The window passes for it when BOTH
hold over that same window:

    miners     2 * (blue blocks of the window whose coinbase signal names it)
                 > (blue blocks of the window)
    witnesses  3 * (sum over the window's epochs e of the weight in C_e of the witnesses
                    whose statement for e names it)
                 > 2 * (sum over the window's epochs e of total(C_e))

C_e is the configuration PoCI derives for epoch e, whether or not it ever
entered into force. A window is DECIDED when everything its tally reads is
below a finalized checkpoint: at its decision point if the cutoff is final
by then, otherwise at the first block after it becomes final. A window is
never dropped for a stall, and nothing is decided without finality. A
passing window locks the deployment in; it becomes active `delay` windows
after the decision, at an epoch opening. A deployment whose last counting
window is decided without a pass has failed. Nothing else changes a state:
no key, no height written in a release, no vote of anyone else.

What the id binds. A deployment carries a mandatory 32-byte `spec_hash`:
for a proposal with deployment parameters, the tagged hash of the canonical
byte encoding of its "Deployment parameters" block; for a proposal without
parameters, the tagged hash of the bytes of the proposal file at the
revision the deployment table names. It is part of the id, so two
definitions that differ in one parameter, or in the text, have different
ids, different signal tags and different rule-set ids: signals for one
never count for the other, and a node that has the other one sees a change
it cannot read.

What activation does. `rules_id` names the rule set in force at a height
(the chain and the ids of the active deployments). Every block commits to
the `rules_id` of its own height, and every vote of either tier signs
`vote_config_id = H(config_id, rules_id of the block its target names)`.
The configuration id itself does not contain it: the rule set changes at
the activation height on every chain, whatever the handoff of
configurations does.

A change the node cannot read. A node counts every tag, known or not. If a
tag that no deployment of its table has passes a decided window, the node
refuses every block at or above the earliest height that change could
activate, until its operator installs software that knows it or says in so
many words that the node goes on without it.

What is deliberately NOT here: any way to activate with hash power alone,
any way to activate with witness weight alone, any forced activation at the
timeout, any privileged signer, any signal given by software that its
operator did not ask for (the default is no signal).

Heights. `height` is a block's DAG height (its selected parent's height + 1,
docs/CONSENSUS.md), so a selected chain has exactly one block per height and
`period_epochs * epoch_len` of them in a window. `opening(e) = e * epoch_len`
is the first height of epoch e. A checkpoint is a SLOT: slot c names the
selected-chain block at height c - 1.

Blocks counted. The blue blocks of a window are the selected-chain blocks
with a height in the window and the blocks with a height in the window that
the selected chain merged as blue (GHOSTDAG) below the cutoff.

Statements counted. A statement for epoch e counts when the chain includes
it in a block of epoch e (the confirmations design allows no other place)
and its signer is an entry of C_e.

    window w                epochs  w*P ..= (w+1)*P - 1
    cutoff of w             opening((w+1)*P + 1)        everything the tally reads is in the past
                                                        of the selected-chain block at cutoff - 1
    decision point D_w      opening((w+1)*P + settle)   the earliest height at which w is decided
    decided height of w     the first h >= D_w such that the state of the selected-chain block
                            at h - 1 holds a finalized checkpoint whose slot is at or above the
                            cutoff of w; the decision applies to the block at h and above
    activation height       opening(ceil(h / epoch_len) + delay * P) for a lock-in decided at h:
                            D_(w + delay) when the decision is on time

Widths. Block counts fit u64. A weight and the total of one configuration
fit u128 (PoCI). The sums over a window and the products of the threshold
test do not: the implementation computes the witness side with 256-bit
integers.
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

SIGNAL_SLOTS = 2
"""Deployments one block, or one statement, can name."""

SIGNAL_TAG_BYTES = 32
"""A deployment is named by its whole id. A 16-byte prefix (the width until
2026-12-22) left about 2^64 tries to whoever writes both definitions of a
pair; with the whole tagged hash, two definitions that answer to one signal
are a collision of SHA-256 itself. Nothing shorter is compared anywhere."""

SIGNAL_BYTES = SIGNAL_SLOTS * SIGNAL_TAG_BYTES
"""Width of the signal field (coinbase commitment and epoch statement)."""

EMPTY_SLOT = bytes(SIGNAL_TAG_BYTES)
NO_SIGNAL = bytes(SIGNAL_BYTES)

U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1
U256_MAX = (1 << 256) - 1

MINER_NUM, MINER_DEN = 1, 2
"""Strictly more than half of the window's blue blocks."""

WITNESS_NUM, WITNESS_DEN = 2, 3
"""Strictly more than two thirds of the witness weight: the PoCI quorum."""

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
TAG_VOTE_CONFIG = b"OBB/activation/vote-config"
TAG_TEST = b"OBB/activation/test-tag"
TAG_SPEC_PARAMS = b"OBB/activation/spec/params"
TAG_SPEC_TEXT = b"OBB/activation/spec/text"
TAG_EYE = b"OBB/activation/eye"
SPEC_HASH_BYTES = 32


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


# ── What a deployment's id binds: the specification hash ─────────────────────
#
# A proposal that carries parameters (a key, a script, a limit, a table)
# defines the byte encoding of its "Deployment parameters" block. The framing
# rules are the same for every proposal:
#
#   block = u8(version) ‖ field_1 ‖ ... ‖ field_n
#
#   - the version of the encoding comes first, 1 to 255; another encoding is
#     another version, and so another hash;
#   - the fields come in the order the proposal lists them, every one of them
#     always present: there is no optional field, and "no value" is a value
#     the proposal spells out (a zero, an empty string, an empty list);
#   - an integer has the width the proposal states, little-endian;
#   - a byte string of fixed width is its bytes; one of variable length is
#     its length (u16 unless the proposal states u32) and then its bytes;
#   - a list is its count and then its items in the order that the proposal
#     gives a meaning to; a set is its count and then its items in ascending
#     byte order, and an item twice is not a set;
#   - nothing else: no padding, no trailing byte, no text outside ASCII. One
#     value has one encoding, and a decoder refuses every other.
#
# The functions below are that framing. What the fields ARE is each
# proposal's own section, with its own test vector.


def f_uint(v: int, width: int) -> bytes:
    """An unsigned integer of the stated width in bytes, little-endian."""
    if width not in (1, 2, 4, 8, 16, 32) or isinstance(v, bool) or not isinstance(v, int) \
            or not 0 <= v < 1 << (8 * width):
        raise ActivationError("spec-field")
    return v.to_bytes(width, "little")


def f_fixed(b: bytes, n: int) -> bytes:
    """A byte string whose width the proposal fixes: the bytes, no length."""
    if not isinstance(b, (bytes, bytearray)) or len(b) != n:
        raise ActivationError("spec-field")
    return bytes(b)


def f_var(b: bytes, len_width: int = 2) -> bytes:
    """A byte string of variable length: its length, then its bytes."""
    if not isinstance(b, (bytes, bytearray)):
        raise ActivationError("spec-field")
    return f_uint(len(b), len_width) + bytes(b)


def f_list(items: Sequence[bytes], count_width: int = 2) -> bytes:
    """A list whose order has a meaning: the count, then the encoded items
    in the order given."""
    return f_uint(len(items), count_width) + b"".join(f_fixed(x, len(x)) for x in items)


def f_set(items: Sequence[bytes], count_width: int = 2) -> bytes:
    """A set: the count, then the encoded items in ascending byte order."""
    if len(set(items)) != len(items):
        raise ActivationError("spec-duplicate")
    return f_list(sorted(items), count_width)


def params_block(version: int, fields: Sequence[bytes]) -> bytes:
    """u8(version) ‖ field_1 ‖ ... ‖ field_n."""
    if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= 255:
        raise ActivationError("spec-version")
    return u8(version) + b"".join(f_fixed(x, len(x)) for x in fields)


def spec_hash_params(block: bytes) -> bytes:
    """`spec_hash` of a proposal WITH deployment parameters: the tagged hash
    of the canonical encoding of its "Deployment parameters" block. It binds
    every parameter the rule reads; it does not bind the prose around them."""
    if not isinstance(block, (bytes, bytearray)) or len(block) < 1 or block[0] == 0:
        raise ActivationError("spec-version")
    return tagged(TAG_SPEC_PARAMS, bytes(block))


def spec_hash_text(text: bytes) -> bytes:
    """`spec_hash` of a proposal WITHOUT parameters: the tagged hash of the
    bytes of the proposal file at the revision the deployment table names.
    The bytes as stored, with no normalisation."""
    if not isinstance(text, (bytes, bytearray)) or len(text) == 0:
        raise ActivationError("spec-text")
    return tagged(TAG_SPEC_TEXT, bytes(text))


def check_spec_hash(h: bytes) -> bytes:
    """Mandatory: 32 bytes, and never the all-zero value (a placeholder is
    not a specification)."""
    if not isinstance(h, (bytes, bytearray)) or len(h) != SPEC_HASH_BYTES or bytes(h) == bytes(SPEC_HASH_BYTES):
        raise ActivationError("deployment-spec")
    return bytes(h)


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


def ceil_epoch(p: Dict[str, int], height: int) -> int:
    """The first epoch whose opening is at or above `height`."""
    return (height + p["epoch_len"] - 1) // p["epoch_len"]


def cutoff_height(p: Dict[str, int], w: int) -> int:
    """Everything the tally of window `w` reads lies in the past of the
    selected-chain block at this height - 1."""
    return opening(p, (w + 1) * p["period_epochs"] + 1)


def decision_height(p: Dict[str, int], w: int) -> int:
    """The decision point D_w: the earliest height at which window `w` is
    decided (`decided_height`)."""
    return opening(p, (w + 1) * p["period_epochs"] + p["settle_epochs"])


def last_due_window(p: Dict[str, int], height: int) -> int:
    """The largest w whose decision point is at or below `height` (it is
    decided there, or later if finality is behind); -1 when there is none."""
    e = epoch_of(p, height) - p["settle_epochs"]
    if e < p["period_epochs"]:
        return -1
    return e // p["period_epochs"] - 1


# ── Signals ──────────────────────────────────────────────────────────────────


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def check_signal(signal: bytes) -> bytes:
    """EVERY value of the field is valid in a block and in a statement, from
    the genesis. Only the width is fixed."""
    if not isinstance(signal, (bytes, bytearray)) or len(signal) != SIGNAL_BYTES:
        raise ActivationError("signal-width")
    return bytes(signal)


def check_tag(tag: bytes) -> bytes:
    if not isinstance(tag, (bytes, bytearray)) or len(tag) != SIGNAL_TAG_BYTES or bytes(tag) == EMPTY_SLOT:
        raise ActivationError("tag-shape")
    return bytes(tag)


def signal_tags(signal: bytes) -> frozenset:
    """The deployments a field names: its non-zero slots. Order means nothing
    and a repeated slot names its deployment once."""
    s = check_signal(signal)
    slots = (s[i:i + SIGNAL_TAG_BYTES] for i in range(0, SIGNAL_BYTES, SIGNAL_TAG_BYTES))
    return frozenset(x for x in slots if x != EMPTY_SLOT)


def encode_signal(tags: Iterable[bytes]) -> bytes:
    """The field a node writes: the tags in ascending order, then empty slots."""
    ts = sorted({check_tag(x) for x in tags})
    if len(ts) > SIGNAL_SLOTS:
        raise ActivationError("signal-slots")
    return b"".join(ts) + EMPTY_SLOT * (SIGNAL_SLOTS - len(ts))


@dataclass(frozen=True)
class Statement:
    """One included epoch statement of a witness, as far as the tally reads
    it (confirmations design: one per witness and epoch, signed by the key
    that holds the weight, valid only in a block of its own epoch). `key` is
    the witness key id, `signal` the signed 64-byte activation signal,
    `included_height` the height of the block that carries it. Its epoch is
    the epoch entry it is listed under."""
    key: str
    signal: bytes
    included_height: int


def check_config(config: Dict[str, int]) -> int:
    """C_e as the tally reads it: key id -> weight. Returns its total. A
    weight is a u128 above zero and the total fits u128, as PoCI requires."""
    total = 0
    for wgt in config.values():
        if not _is_int(wgt) or not 0 < wgt <= U128_MAX:
            raise ActivationError("config-weight")
        total += wgt
    if total > U128_MAX:
        raise ActivationError("config-total")
    return total


def witness_epoch_yes(p: Dict[str, int], epoch: int, config: Dict[str, int],
                      statements: Iterable[Statement]) -> Dict[bytes, int]:
    """Per tag, the weight of the witnesses of `config` whose statement for
    `epoch` names it. A statement is counted when its signer is an entry of
    the configuration and the block that carries it has a height in the
    epoch. A witness counts for a tag when it has at least one counted
    statement and EVERY counted statement of it names the tag (the
    confirmations design refuses a second statement of one key in one chain;
    this rule keeps the tally defined if a chain ever held two)."""
    check_config(config)
    lo, hi = opening(p, epoch), opening(p, epoch + 1)
    seen: Dict[str, frozenset] = {}
    for s in statements:
        tags = signal_tags(s.signal)
        if s.key not in config or not lo <= s.included_height < hi:
            continue
        seen[s.key] = tags if s.key not in seen else seen[s.key] & tags
    yes: Dict[bytes, int] = {}
    for k, agreed in seen.items():
        for tag in agreed:
            yes[tag] = yes.get(tag, 0) + config[k]
    return yes


def miners_pass(yes: int, total: int) -> bool:
    """Strictly more than half. Block counts: u64."""
    if not _is_int(yes) or not _is_int(total) or not 0 <= yes <= total <= U64_MAX:
        raise ActivationError("tally-miner")
    return MINER_DEN * yes > MINER_NUM * total


def witnesses_pass(yes: int, total: int) -> bool:
    """Strictly more than two thirds (`poci::quorum`: 3 got > 2 total). A
    window sums `period_epochs` totals of u128, so `yes`, `total` and the two
    products need more than 128 bits: 256-bit integers in the implementation."""
    if not _is_int(yes) or not _is_int(total) or not 0 <= yes <= total or WITNESS_DEN * total > U256_MAX:
        raise ActivationError("tally-witness")
    return WITNESS_DEN * yes > WITNESS_NUM * total


@dataclass(frozen=True)
class Tally:
    """The numbers of one window: what the chain holds below the window's
    cutoff. `miner_yes` and `witness_yes` map a tag to its count; a tag that
    is not a key counts 0. When the window is decided is not part of it."""
    miner_yes: Dict[bytes, int]
    miner_total: int
    witness_yes: Dict[bytes, int]
    witness_total: int

    def passes(self, tag: bytes) -> bool:
        tag = check_tag(tag)
        return (miners_pass(self.miner_yes.get(tag, 0), self.miner_total)
                and witnesses_pass(self.witness_yes.get(tag, 0), self.witness_total))

    def passing_tags(self) -> List[bytes]:
        return sorted(x for x in self.miner_yes if x in self.witness_yes and self.passes(x))


def check_tally(t: Tally) -> Tally:
    miners_pass(0, t.miner_total)
    witnesses_pass(0, t.witness_total)
    for tag, y in t.miner_yes.items():
        check_tag(tag)
        miners_pass(y, t.miner_total)
    for tag, y in t.witness_yes.items():
        check_tag(tag)
        witnesses_pass(y, t.witness_total)
    return t


def tally_for(tag: bytes, miner_yes: int, miner_total: int, witness_yes: int, witness_total: int) -> Tally:
    """A tally with numbers on one tag only (timelines, tests)."""
    return check_tally(Tally({tag: miner_yes}, miner_total, {tag: witness_yes}, witness_total))


def tally_window(p: Dict[str, int], w: int, block_signals: Sequence[bytes],
                 epochs: Sequence[Tuple[Dict[str, int], Sequence[Statement]]]) -> Tally:
    """The tally of window `w` from what a chain contains below the cutoff
    of `w`. It has no other input: neither the height at which the window is
    decided nor anything at or above the cutoff can change it.

    `block_signals`: the coinbase signal of every blue block of the window
    (selected-chain blocks and the blocks merged as blue below the cutoff),
    in any order; the selected chain alone contributes `window_blocks(p)`,
    so never fewer.
    `epochs`: for each epoch e of the window, in order, C_e and the
    statements for e that the chain includes. C_e is the configuration PoCI
    DERIVES for epoch e (docs/DESIGN-obenblock-poci.md section 4: the step
    computed from the configuration before it and the history up to
    opening(e)), whether or not it ever entered into force and whichever
    configuration the statement itself names; {} before the launch
    configuration.
    """
    if w < 0:
        raise ActivationError("window-range")
    if len(block_signals) < window_blocks(p):
        raise ActivationError("window-blocks")
    if len(epochs) != p["period_epochs"]:
        raise ActivationError("window-epochs")
    miner: Dict[bytes, int] = {}
    for s in block_signals:
        for tag in signal_tags(s):
            miner[tag] = miner.get(tag, 0) + 1
    wit: Dict[bytes, int] = {}
    total = 0
    for e, (config, statements) in zip(window_epochs(p, w), epochs):
        total += check_config(config)
        for tag, wgt in witness_epoch_yes(p, e, config, statements).items():
            wit[tag] = wit.get(tag, 0) + wgt
    return check_tally(Tally(miner, len(block_signals), wit, total))


# ── When a window is decided ─────────────────────────────────────────────────


def final_ok(p: Dict[str, int], w: int, finalized_slot: int) -> bool:
    """Everything the tally of window `w` reads is final. `finalized_slot`
    is the SLOT of a finalized checkpoint; slot c names the block at height
    c - 1, so a slot equal to the cutoff makes the chain below the cutoff
    final. Passing the height of the named block instead fails by one."""
    if not _is_int(finalized_slot) or finalized_slot < 0:
        raise ActivationError("finality-slot")
    return finalized_slot >= cutoff_height(p, w)


def check_finality(steps: Sequence[Tuple[int, int]]) -> Sequence[Tuple[int, int]]:
    """Finality along one selected chain, as steps: (height, slot) says that
    the state of the selected-chain block at `height`, and of every block
    above it until the next step, holds a finalized checkpoint of that slot.
    Heights and slots ascend strictly: finality never goes back."""
    prev = (-1, -1)
    for step in steps:
        h, slot = step
        if not _is_int(h) or not _is_int(slot) or h <= prev[0] or slot <= prev[1]:
            raise ActivationError("finality-order")
        prev = (h, slot)
    return steps


def decided_height(p: Dict[str, int], w: int, steps: Sequence[Tuple[int, int]]) -> Optional[int]:
    """The first height to which the decision of window `w` applies: the
    first h at or above the decision point whose parent, the selected-chain
    block at h - 1, has a state in which the cutoff of `w` is final. None
    while finality has not reached the cutoff: a stalled window waits, it is
    not dropped."""
    if w < 0:
        raise ActivationError("window-range")
    for h, slot in check_finality(steps):
        if final_ok(p, w, slot):
            return max(decision_height(p, w), h + 1)
    return None


@dataclass(frozen=True)
class Decided:
    """One decided window: the height its decision applies from, and its tally."""
    height: int
    tally: Tally


def check_decided(p: Dict[str, int], decided: Sequence[Decided]) -> Sequence[Decided]:
    """`decided[w]` is window w. Windows are decided in order, each at or
    above its decision point; several may be decided at one block when
    finality resumes after a stall."""
    prev = 0
    for w, x in enumerate(decided):
        if not _is_int(x.height) or x.height < decision_height(p, w) or x.height < prev:
            raise ActivationError("decided-order")
        check_tally(x.tally)
        prev = x.height
    return decided


def on_time(p: Dict[str, int], tallies: Sequence[Tally]) -> List[Decided]:
    """Every window decided at its decision point: finality never behind."""
    return [Decided(decision_height(p, w), x) for w, x in enumerate(tallies)]


def decide(p: Dict[str, int], tallies: Sequence[Tally], steps: Sequence[Tuple[int, int]]) -> List[Decided]:
    """The decided windows of a chain with these window tallies and this
    finality. The list ends at the first window that is not decided."""
    out: List[Decided] = []
    for w, x in enumerate(tallies):
        h = decided_height(p, w, steps)
        if h is None:
            break
        out.append(Decided(h, x))
    return list(check_decided(p, out))


# ── Deployments ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Deployment:
    obip: int      # the OBIP that specifies the change
    name: str      # lower-case ASCII, digits and '-', 1 to 32 bytes
    start: int     # first window that counts
    timeout: int   # first window that no longer counts
    delay: int     # windows between the lock-in decision and activation
    spec_hash: bytes   # 32 bytes, mandatory: the parameters block or the proposal text (spec_hash_*)


def check_deployment(p: Dict[str, int], d: Deployment) -> Deployment:
    for v in (d.obip, d.start, d.timeout, d.delay):
        if not _is_int(v):
            raise ActivationError("deployment-type")
    if d.obip < 2 or d.obip >= 1 << 32:  # OBIP-1 is the process itself
        raise ActivationError("deployment-obip")
    name = d.name.encode("ascii", "strict") if isinstance(d.name, str) and d.name.isascii() else b""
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
    check_spec_hash(d.spec_hash)
    return d


def deployment_message(p: Dict[str, int], d: Deployment) -> bytes:
    """The bytes the id is the tagged hash of: the chain, every field of the
    deployment, and the hash of what it specifies. The name is
    length-prefixed and every other field has a fixed width, so the message
    has one reading (`parse_deployment_message` is its inverse): two
    different definitions never have the same message."""
    check_deployment(p, d)
    name = d.name.encode("ascii")
    return (u32(p["chain_id"]) + u32(d.obip) + u64(d.start) + u64(d.timeout) + u64(d.delay)
            + u8(len(name)) + name + check_spec_hash(d.spec_hash))


def parse_deployment_message(msg: bytes) -> Tuple[int, Deployment]:
    """(chain id, deployment) of a message, or `deployment-message` if the
    bytes are not exactly one. It exists to show that the message decides
    the definition; no rule calls it."""
    fixed = 4 + 4 + 8 + 8 + 8 + 1
    if not isinstance(msg, (bytes, bytearray)) or len(msg) < fixed:
        raise ActivationError("deployment-message")
    msg = bytes(msg)
    n = msg[fixed - 1]
    if len(msg) != fixed + n + SPEC_HASH_BYTES:
        raise ActivationError("deployment-message")
    le = lambda lo, hi: int.from_bytes(msg[lo:hi], "little")  # noqa: E731
    try:
        name = msg[fixed:fixed + n].decode("ascii")
    except UnicodeDecodeError:
        raise ActivationError("deployment-message") from None
    return le(0, 4), Deployment(le(4, 8), name, le(8, 16), le(16, 24), le(24, 32), msg[fixed + n:])


def deployment_id(p: Dict[str, int], d: Deployment) -> bytes:
    """What identifies a deployment: the tagged hash of its message."""
    return tagged(TAG_DEPLOYMENT, deployment_message(p, d))


def signal_tag(p: Dict[str, int], d: Deployment) -> bytes:
    """What a signal for the deployment carries: its id, all 32 bytes of it.
    BY CONSTRUCTION two definitions have the same tag only if their ids are
    equal, that is, only if two different messages collide under the tagged
    SHA-256; there is no shorter value that a second definition could be
    made to match. A deployment whose tag would be the empty slot is not
    valid."""
    tag = deployment_id(p, d)
    if len(tag) != SIGNAL_TAG_BYTES:
        raise ActivationError("deployment-tag")
    if tag == EMPTY_SLOT:
        raise ActivationError("deployment-tag")
    return tag


def check_tags_distinct(tags: Sequence[bytes]) -> None:
    """Two entries of one table never answer to the same signal."""
    if len({check_tag(x) for x in tags}) != len(tags):
        raise ActivationError("table-tag")


def check_table(p: Dict[str, int], table: Sequence[Deployment]) -> None:
    """A node's deployment table: valid entries, distinct names, distinct
    tags, and never more entries counting in one window than a signal field
    can name. One OBIP may appear twice (a second attempt after a failure,
    under another name). A table never holds one name under two
    specifications: a node enforces one definition of a deployment."""
    for d in table:
        check_deployment(p, d)
    if len({d.name for d in table}) != len(table):
        raise ActivationError("table-name")
    check_tags_distinct([signal_tag(p, d) for d in table])
    # [start, timeout) is half open: at one window, ends are taken before starts.
    live = 0
    for _, step in sorted([(d.start, 1) for d in table] + [(d.timeout, -1) for d in table]):
        live += step
        if live > SIGNAL_SLOTS:
            raise ActivationError("table-slots")


# ── State machine ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class State:
    name: str
    lock_window: Optional[int] = None  # the window that passed; set from LOCKED_IN on
    lock_height: Optional[int] = None  # the height at which that window was decided


def initial_state(d: Deployment) -> State:
    """The state before any window is decided."""
    return _open_state(d, -1)


def _open_state(d: Deployment, w: int) -> State:
    # After the decision of window w with no lock-in: the next window to be
    # decided is w + 1, the next to BEGIN is w + 2.
    if w + 1 >= d.timeout:
        return State(FAILED)
    if w + 2 >= d.start:
        return State(STARTED)
    return State(DEFINED)


def activation_height(p: Dict[str, int], d: Deployment, lock_height: int) -> int:
    """The first height at which the deployment's rules apply, for a lock-in
    decided at `lock_height`: the first epoch opening at or above the
    decision, plus `delay` windows. A decision on time, at D_k, gives
    D_(k + delay). The height is fixed at the decision and nothing moves it."""
    return opening(p, ceil_epoch(p, lock_height) + d.delay * p["period_epochs"])


def earliest_activation_height(p: Dict[str, int], decided_at: int) -> int:
    """The lowest activation height of ANY deployment that a decision at
    `decided_at` locks in: no delay is shorter than `min_delay_periods`."""
    return opening(p, ceil_epoch(p, decided_at) + p["min_delay_periods"] * p["period_epochs"])


def next_state(p: Dict[str, int], d: Deployment, prev: State, w: int, x: Decided) -> State:
    """The state after the decision of window `w`. The timeout counts
    decided windows: FAILED comes when the last counting window is decided
    without a pass, however late that is. ACTIVE is a matter of height and
    is applied by `state_at`."""
    if prev.name not in STATES or w < 0:
        raise ActivationError("state-input")
    if prev.name in (ACTIVE, FAILED, LOCKED_IN):
        return prev
    # Lock-in is checked before the timeout: the last counting window can lock in.
    if d.start <= w < d.timeout and check_tally(x.tally).passes(signal_tag(p, d)):
        return State(LOCKED_IN, w, x.height)
    return _open_state(d, w)


def _at(p: Dict[str, int], d: Deployment, s: State, height: int) -> State:
    if s.name == LOCKED_IN and height >= activation_height(p, d, s.lock_height):
        return State(ACTIVE, s.lock_window, s.lock_height)
    return s


def states(p: Dict[str, int], d: Deployment, decided: Sequence[Decided]) -> List[State]:
    """`result[w]` is the state in force at the block where window w is decided."""
    check_deployment(p, d)
    out, s = [], initial_state(d)
    for w, x in enumerate(check_decided(p, decided)):
        s = next_state(p, d, s, w, x)
        out.append(_at(p, d, s, x.height))
    return out


def state_at(p: Dict[str, int], d: Deployment, decided: Sequence[Decided], height: int) -> State:
    """The state that applies to a block at `height` on the chain whose
    decided windows are `decided`. Decisions above `height` are not read."""
    check_deployment(p, d)
    s = initial_state(d)
    for w, x in enumerate(check_decided(p, decided)):
        if x.height > height:
            break
        s = next_state(p, d, s, w, x)
    return _at(p, d, s, height)


def is_active(p: Dict[str, int], d: Deployment, decided: Sequence[Decided], height: int) -> bool:
    return state_at(p, d, decided, height).name == ACTIVE


# ── What a block and a vote commit to ────────────────────────────────────────


def rules_id(p: Dict[str, int], active: Iterable[Deployment]) -> bytes:
    """The identifier of a rule set: the chain and the sorted ids of the
    ACTIVE deployments. It is NOT part of the configuration id."""
    ids = sorted(deployment_id(p, d) for d in active)
    if len(set(ids)) != len(ids):
        raise ActivationError("rules-duplicate")
    return tagged(TAG_RULES, u32(p["chain_id"]) + u32(len(ids)) + b"".join(ids))


def rules_id_at(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided], height: int) -> bytes:
    """The rule set a block at `height` is validated under, and commits to."""
    check_table(p, table)
    return rules_id(p, [d for d in table if is_active(p, d, decided, height)])


def target_height(target_slot: int) -> int:
    """The height of the block a vote's target names: slot c names the
    selected-chain block at height c - 1."""
    if not _is_int(target_slot) or target_slot < 1:
        raise ActivationError("target-slot")
    return target_slot - 1


def vote_config_id(config_id: bytes, rules: bytes) -> bytes:
    """What a vote of either tier signs, and carries, where it named the
    configuration id: the configuration together with the rule set of the
    block its target names. Votes of two rule sets for one target never add
    up, from the activation height on and not before."""
    for x in (config_id, rules):
        if not isinstance(x, (bytes, bytearray)) or len(x) != 32:
            raise ActivationError("vote-config-width")
    return tagged(TAG_VOTE_CONFIG, bytes(config_id) + bytes(rules))


def vote_config_id_at(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided], config_id: bytes,
                      target_slot: int) -> bytes:
    return vote_config_id(config_id, rules_id_at(p, table, decided, target_height(target_slot)))


def signal_for(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided], height: int,
               opted_in: Iterable[str] = ()) -> bytes:
    """The signal a block template or an epoch statement at `height` carries.
    The default is NO signal: installing software signals nothing. The
    operator opts in to a deployment by name; the field then names it while
    its windows count and it is neither locked in, active nor failed. A
    local choice: no rule reads how a signal was chosen."""
    check_table(p, table)
    by_name = {d.name: d for d in table}
    chosen = set(opted_in)
    if not chosen <= set(by_name):
        raise ActivationError("signal-unknown-name")
    w = window_of_epoch(p, epoch_of(p, height))
    tags = []
    for name in sorted(chosen):
        d = by_name[name]
        if d.start <= w < d.timeout and state_at(p, d, decided, height).name in (DEFINED, STARTED):
            tags.append(signal_tag(p, d))
    return encode_signal(tags)


OPT_IN_SEPARATOR = ":"
_HEX = "0123456789abcdef"


def opt_in_string(p: Dict[str, int], d: Deployment) -> str:
    """What an operator gives the node to opt in: `<name>:<tag>`, the tag as
    64 lower-case hexadecimal characters. The whole tag, always."""
    return d.name + OPT_IN_SEPARATOR + signal_tag(p, d).hex()


def parse_opt_in(text: str) -> Tuple[str, bytes]:
    """(name, tag) of an opt-in string, for `pinned_opt_ins`. Refused
    (`opt-in-form`): a bare name, a tag that is not exactly 64 lower-case
    hexadecimal characters (so: a prefix of a tag, the 32 characters of the
    former width, upper case, the word for the eye), an empty name. The node
    compares all 32 bytes; nothing shorter is ever accepted as a tag."""
    if not isinstance(text, str) or text.count(OPT_IN_SEPARATOR) != 1:
        raise ActivationError("opt-in-form")
    name, tag_hex = text.split(OPT_IN_SEPARATOR)
    if not 1 <= len(name) <= 32 or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name):
        raise ActivationError("opt-in-form")
    if len(tag_hex) != 2 * SIGNAL_TAG_BYTES or any(c not in _HEX for c in tag_hex):
        raise ActivationError("opt-in-form")
    tag = bytes.fromhex(tag_hex)
    if tag == EMPTY_SLOT:
        raise ActivationError("opt-in-form")
    return name, tag


_PROQUINT_CONSONANTS = "bdfghjklmnprstvz"
_PROQUINT_VOWELS = "aiou"


def proquint(data: bytes) -> str:
    """Pronounceable words for bytes, five letters for every 16 bits, most
    significant first (the "proquint" encoding: 0x7f000001 is
    "lusab-babad")."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0 or len(data) % 2:
        raise ActivationError("proquint-width")
    words = []
    for i in range(0, len(data), 2):
        v = int.from_bytes(data[i:i + 2], "big")
        words.append(_PROQUINT_CONSONANTS[(v >> 12) & 15] + _PROQUINT_VOWELS[(v >> 10) & 3]
                     + _PROQUINT_CONSONANTS[(v >> 6) & 15] + _PROQUINT_VOWELS[(v >> 4) & 3]
                     + _PROQUINT_CONSONANTS[v & 15])
    return "-".join(words)


def eye_word(tag: bytes) -> str:
    """Two short words shown beside a tag, FOR THE EYE ONLY: a person who
    reads a tag aloud, or looks at two screens, notices a wrong or cut tag
    at a glance. 32 bits of a tagged hash of the tag, so it is no part of
    the tag and changes entirely when one bit of the tag changes. It is not
    a security value: two tags with the same word are found in seconds
    (about 2^16 tries for any pair, 2^32 for a given one). No function here
    takes it as input, and a node never matches on it."""
    return proquint(tagged(TAG_EYE, check_tag(tag))[:4])


def pinned_opt_ins(p: Dict[str, int], table: Sequence[Deployment],
                   pins: Iterable[Tuple[str, bytes]]) -> Tuple[List[str], List[Tuple[str, bytes]]]:
    """The operator's opt-ins, each recorded as (name, tag): the definition
    the operator read when opting in. Returns the names whose table entry
    still has that tag, for `signal_for`, and the pins that match nothing:
    the name is unknown, or the table has it under another tag because the
    software now carries other dates or another specification. A pin that
    matches nothing signals nothing and is reported; it is never moved to
    the new definition, so software that redefines a deployment under the
    same name collects no signal its operators did not give. The comparison
    is of the whole tag, 32 bytes: a tag that agrees with the table's in its
    first 16 bytes, or in 31, is another tag."""
    check_table(p, table)
    by_name = {d.name: signal_tag(p, d) for d in table}
    names, moved = set(), []
    for name, tag in pins:
        if by_name.get(name) == check_tag(tag):
            names.add(name)
        else:
            moved.append((name, bytes(tag)))
    return sorted(names), moved


# ── A change the node cannot read ────────────────────────────────────────────


def unknown_passes(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided]) -> List[Tuple[int, bytes, int]]:
    """(window, tag, halt height) for every tag that passes a decided window
    and is the tag of no deployment of `table`: software this node does not
    run may have locked a change in there. The halt height is the earliest
    height at which such a change could activate. No valid deployment counts
    a window below the quiet time, so nothing is reported there; a tag of
    the table is read by its own definition, whatever window it passes in."""
    check_table(p, table)
    known = {signal_tag(p, d) for d in table}
    out = []
    for w, x in enumerate(check_decided(p, decided)):
        if w < p["quiet_periods"]:
            continue
        for tag in x.tally.passing_tags():
            if tag not in known:
                out.append((w, tag, earliest_activation_height(p, x.height)))
    return out


def halt_height(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided],
                acknowledged: Iterable[bytes] = ()) -> Optional[int]:
    """The node rule for a change it cannot read: from this height on the
    node accepts no block, and says why, until its operator acts. The
    operator either installs software whose table has a deployment with the
    tag (it is then read like any other) or acknowledges the tag: the node
    then goes on under its own rule set, by the operator's stated choice.
    None when there is nothing to halt for."""
    ack = {check_tag(x) for x in acknowledged}
    heights = [h for _, tag, h in unknown_passes(p, table, decided) if tag not in ack]
    return min(heights) if heights else None


def accepts_height(p: Dict[str, int], table: Sequence[Deployment], decided: Sequence[Decided], height: int,
                   acknowledged: Iterable[bytes] = ()) -> bool:
    h = halt_height(p, table, decided, acknowledged)
    return h is None or height < h


# ── Vectors ──────────────────────────────────────────────────────────────────


# ── Sizes that follow from the width of the signal field ─────────────────────
#
# Not rules of this mechanism. The layout of the coinbase commitment belongs
# to the confirmations design (its section 3.3) and the limits to the node
# (read on obenblock/relaunch-20261222 at c82758f; file and line in
# docs/DESIGN-obenblock-activation.md, section 2.5). They are restated here
# so that the numbers of section 2.4 are computed and not typed.

COINBASE_BASE_BYTES = 8 + 8 + 32 + 32
"""Tag, height, parents commitment, body commitment
(`core/block_rules.rs`, COINBASE_COMMITMENT_LEN)."""
LEDGER_FIELDS_BYTES = 8 + 8 + 32 + 32 + 32
"""`"OBB-LG01"`, chain_pos, history_root, state_root, conf_commitment."""
SIGNAL_OFFSET = COINBASE_BASE_BYTES + LEDGER_FIELDS_BYTES
HEADER_JOB_EXTRA_BYTES = 5 + 8
"""What the node's own header job appends: `/obb/` and the extranonce
(`node/src/mining/sha256d.rs`, COINBASE_TAG and EXTRANONCE_LEN)."""
MAX_SCRIPT_SIG_BYTES = 1 + 4 + (3 + 7 * (4 + 8192) + 8) + 1 + 7 * (1 + 4 + 8192) + 2 + 2 * 32
"""`core::MAX_SCRIPT_SIG_LEN` = `policy::MAX_POLICY_WITNESS_LEN`."""
COINBASE_RESERVE_BYTES = 1_000
"""`template::EXTERNAL_COINBASE_RESERVE`: the whole coinbase of a template,
with one output of at most COINBASE_MAX_SPK_BYTES."""
COINBASE_MAX_SPK_BYTES = 64


def compact_size_len(n: int) -> int:
    """Bytes of the length prefix the wire encoding writes (`write_varint`)."""
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5 if n <= 0xFFFF_FFFF else 9


def widest_coinbase_bytes(script_sig_len: int, spk_len: int = COINBASE_MAX_SPK_BYTES) -> int:
    """`template::widest_coinbase_size`: one input, one output, on the wire."""
    return (4 + 1 + 32 + 4 + compact_size_len(script_sig_len) + script_sig_len + 4
            + 1 + 8 + compact_size_len(spk_len) + spk_len + 4)


def max_miner_bytes(commitment_len: int, reserve: int = COINBASE_RESERVE_BYTES) -> int:
    """`template::external_coinbase_max_extra`: the most bytes a miner may
    append after the commitment (`max_coinbase_extra_bytes`). 0 when the
    commitment alone does not fit."""
    if widest_coinbase_bytes(commitment_len) > reserve:
        return 0
    lo, hi = 0, max(0, MAX_SCRIPT_SIG_BYTES - commitment_len)
    while lo < hi:                      # the size is monotone in the length
        mid = lo + (hi - lo + 1) // 2
        if widest_coinbase_bytes(commitment_len + mid) <= reserve:
            lo = mid
        else:
            hi = mid - 1
    return lo


def sizes(signal_bytes: int = SIGNAL_BYTES) -> Dict[str, int]:
    """Every size that depends on the width of the signal field."""
    commitment = SIGNAL_OFFSET + signal_bytes
    job_script_sig = commitment + HEADER_JOB_EXTRA_BYTES
    return {
        "signal_bytes": signal_bytes,
        "signal_offset": SIGNAL_OFFSET,
        "coinbase_commitment_bytes": commitment,
        "ledger_extension_bytes": commitment - COINBASE_BASE_BYTES,
        "miner_bytes_offset": commitment,
        "min_script_sig_bytes": commitment,
        "max_miner_bytes": max_miner_bytes(commitment),
        "header_job_script_sig_bytes": job_script_sig,
        "header_job_script_sig_length_prefix_bytes": compact_size_len(job_script_sig),
        "header_job_coinb1_bytes": 4 + 1 + 32 + 4 + compact_size_len(job_script_sig) + commitment + 5,
        "statement_signal_bytes": signal_bytes,
    }


def demo_tag(label: str) -> bytes:
    """A tag for vectors and tests that is the tag of no deployment."""
    return tagged(TAG_TEST, label.encode("ascii"))[:SIGNAL_TAG_BYTES]


def sig(*tags: bytes) -> bytes:
    return encode_signal(tags)


def demo_spec(label: str) -> bytes:
    """A specification hash for vectors and tests (the text form)."""
    return spec_hash_text(("demo proposal text: " + label).encode("ascii"))


DEMO_SPEC = demo_spec("example")


def _dep_json(d: Deployment) -> dict:
    return {"obip": d.obip, "name": d.name, "start": d.start, "timeout": d.timeout, "delay": d.delay,
            "spec_hash": d.spec_hash.hex()}


def dep_from_json(j: dict) -> Deployment:
    return Deployment(j["obip"], j["name"], j["start"], j["timeout"], j["delay"], bytes.fromhex(j["spec_hash"]))


def _state_json(s: State) -> dict:
    return {"state": s.name, "lock_window": s.lock_window, "lock_height": s.lock_height}


def _tally_json(t: Tally) -> dict:
    return {"miner_yes": {k.hex(): v for k, v in sorted(t.miner_yes.items())}, "miner_total": t.miner_total,
            "witness_yes": {k.hex(): str(v) for k, v in sorted(t.witness_yes.items())},
            "witness_total": str(t.witness_total)}


def height_cases() -> list:
    out = []
    for net in ("mainnet", "regtest", "small"):
        p = PARAMS[net]
        rows = []
        for w in (0, 1, 4, 5, 30):
            rows.append({"window": w, "first_height": window_first_height(p, w),
                         "end_height": window_end_height(p, w), "cutoff_height": cutoff_height(p, w),
                         "decision_height": decision_height(p, w)})
        probes = []
        for h in (0, decision_height(p, 0) - 1, decision_height(p, 0), decision_height(p, 1) - 1,
                  decision_height(p, 1), decision_height(p, 7) + 3):
            probes.append({"height": h, "last_due_window": last_due_window(p, h)})
        out.append({"params": net, "window_blocks": window_blocks(p), "windows": rows, "probes": probes})
    return out


def field_cases() -> dict:
    """The signal field: any 64 bytes are valid; what they name."""
    one, two, three = demo_tag("one"), demo_tag("two"), demo_tag("three")
    lo, hi = sorted((one, two))
    fields = [("no signal", NO_SIGNAL), ("one tag", sig(one)), ("two tags, as a node writes them", sig(one, two)),
              ("two tags in descending order", hi + lo), ("the same tag twice", one + one),
              ("an empty slot first", EMPTY_SLOT + one), ("all ones", b"\xff" * SIGNAL_BYTES)]
    errors = []
    for label, fn in (("three tags do not fit", lambda: encode_signal([one, two, three])),
                      ("the empty slot is not a tag", lambda: encode_signal([EMPTY_SLOT])),
                      ("a field of 31 bytes", lambda: signal_tags(bytes(31))),
                      ("a field of 4 bytes", lambda: signal_tags(bytes(4))),
                      ("a field of 32 bytes, the width before the whole-id tag", lambda: signal_tags(bytes(32))),
                      ("a field of 63 bytes", lambda: signal_tags(bytes(63))),
                      ("a field of 65 bytes", lambda: signal_tags(bytes(65))),
                      ("a tag of 16 bytes, the width before", lambda: encode_signal([one[:16]]))):
        try:
            fn()
            got = None
        except ActivationError as e:
            got = e.args[0]
        errors.append({"label": label, "error": got})
    return {"fields": [{"label": label, "field": f.hex(), "names": sorted(x.hex() for x in signal_tags(f))}
                       for label, f in fields],
            "written": [{"tags": [one.hex()], "field": sig(one).hex()},
                        {"tags": [hi.hex(), lo.hex()], "field": sig(hi, lo).hex()}],
            "errors": errors}


def threshold_cases() -> list:
    """The edges of both thresholds, on one tag."""
    out = []
    tag = demo_tag("five")
    n, wt = 40_320, 9_000_000
    big = 56 * U128_MAX          # 56 epochs of the largest total a configuration can have
    for label, my, wy, total in [
        ("both one above the edge", n // 2 + 1, 2 * wt // 3 + 1, wt),
        ("miners exactly half", n // 2, wt, wt),
        ("witnesses exactly two thirds", n, 2 * wt // 3, wt),
        ("hash alone: every block, no witness weight", n, 0, wt),
        ("witnesses alone: all weight, no block", 0, wt, wt),
        ("both everything", n, wt, wt),
        ("nothing", 0, 0, wt),
        # No witness configuration at all (the epochs before the witness layer is in force).
        ("no witness weight exists", n, 0, 0),
        # Above 128 bits: 56 * (2^128 - 1) is divisible by three.
        ("56 epochs of total 2^128 - 1: exactly two thirds", n, 2 * big // 3, big),
        ("56 epochs of total 2^128 - 1: one above two thirds", n, 2 * big // 3 + 1, big),
        ("56 epochs of total 2^128 - 1: everything", n, big, big),
    ]:
        t = tally_for(tag, my, n, wy, total)
        out.append({"label": label, "tag": tag.hex(), "miner_yes": my, "miner_total": n, "witness_yes": str(wy),
                    "witness_total": str(total), "passes": t.passes(tag)})
    return out


def _small_window(case: str):
    """Spelled-out windows on the `small` parameters (3 epochs of 6 blocks:
    18 selected-chain blocks)."""
    p, w = PARAMS["small"], 2
    first = window_first_height(p, w)
    e0, e1, e2 = list(window_epochs(p, w))
    one, three = demo_tag("one"), demo_tag("three")
    yes, no = sig(one), NO_SIGNAL
    cfg = {"a": 40, "b": 30, "c": 30}
    blocks = [yes] * 10 + [no] * 8
    full = lambda e: [Statement("a", yes, opening(p, e) + 1), Statement("b", yes, opening(p, e) + 2),  # noqa: E731
                      Statement("c", no, opening(p, e) + 2)]
    epochs = [(cfg, full(e0)), (cfg, full(e1)), (cfg, full(e2))]
    if case == "passes":
        pass
    elif case == "nine of eighteen blocks":
        blocks = [yes] * 9 + [no] * 9
    elif case == "merged blue blocks count: ten of twenty":
        blocks = [yes] * 10 + [no] * 8 + [no, no]
    elif case == "merged blue blocks count: twelve of twenty":
        blocks = [yes] * 10 + [no] * 8 + [yes, yes]
    elif case == "two statements of one witness in an epoch that disagree":
        # a names the deployment in one statement and not in another: it does not count in that epoch.
        epochs[1] = (cfg, full(e1) + [Statement("a", no, opening(p, e1) + 4)])
    elif case == "a statement included in the next epoch is not counted":
        epochs[2] = (cfg, [Statement("a", yes, opening(p, e2 + 1)), Statement("b", yes, opening(p, e2) + 1)])
    elif case == "a statement in the last block of its epoch is counted":
        epochs[2] = (cfg, [Statement("a", yes, opening(p, e2 + 1) - 1), Statement("b", yes, opening(p, e2) + 1)])
    elif case == "a statement included below its epoch is not counted":
        epochs[1] = (cfg, [Statement("a", yes, opening(p, e1) - 1), Statement("b", yes, opening(p, e1))])
    elif case == "a key outside the configuration is ignored":
        epochs = [(cfg, full(e) + [Statement("zz", yes, opening(p, e) + 1)]) for e in (e0, e1, e2)]
        epochs[0] = (cfg, [Statement("zz", yes, opening(p, e0) + 1), Statement("b", yes, opening(p, e0) + 1)])
    elif case == "configurations change between epochs":
        epochs = [({"a": 10, "b": 10}, [Statement("a", yes, opening(p, e0))]),
                  ({"a": 10, "b": 10, "c": 40}, [Statement("c", yes, opening(p, e1)), Statement("a", yes, opening(p, e1))]),
                  ({"c": 40}, [Statement("c", yes, opening(p, e2))])]
    elif case == "two deployments in one window":
        both = sig(one, three)
        blocks = [both] * 10 + [sig(three)] * 8
        epochs = [(cfg, [Statement("a", both, opening(p, e)), Statement("b", both, opening(p, e)),
                         Statement("c", sig(three), opening(p, e))]) for e in (e0, e1, e2)]
    elif case == "tags in any order, and one tag twice":
        lo, hi = sorted((one, three))
        blocks = [hi + lo] * 5 + [one + one] * 5 + [no] * 8
        epochs = [(cfg, [Statement("a", EMPTY_SLOT + one, opening(p, e)), Statement("b", hi + lo, opening(p, e))])
                  for e in (e0, e1, e2)]
    elif case == "weights of 2^128 - 1":
        # One key that is the whole configuration, three epochs: the sum has 130 bits.
        blocks = [yes] * 18
        epochs = [({"a": U128_MAX}, [Statement("a", yes, opening(p, e))]) for e in (e0, e1, e2)]
    elif case == "weights of 2^128 - 1, silent in one epoch of three":
        blocks = [yes] * 18
        epochs = [({"a": U128_MAX}, [Statement("a", yes, opening(p, e))]) for e in (e0, e1)] + [({"a": U128_MAX}, [])]
    else:
        raise KeyError(case)
    assert first == opening(p, e0)
    return p, w, blocks, epochs


SMALL_WINDOW_CASES = ["passes", "nine of eighteen blocks", "merged blue blocks count: ten of twenty",
                      "merged blue blocks count: twelve of twenty",
                      "two statements of one witness in an epoch that disagree",
                      "a statement included in the next epoch is not counted",
                      "a statement in the last block of its epoch is counted",
                      "a statement included below its epoch is not counted",
                      "a key outside the configuration is ignored",
                      "configurations change between epochs", "two deployments in one window",
                      "tags in any order, and one tag twice", "weights of 2^128 - 1",
                      "weights of 2^128 - 1, silent in one epoch of three"]


def _epochs_json(p, w, epochs) -> list:
    return [{"epoch": e, "config": {k: str(v) for k, v in cfg.items()},
             "statements": [{"key": s.key, "signal": s.signal.hex(), "included_height": s.included_height}
                            for s in statements]}
            for e, (cfg, statements) in zip(window_epochs(p, w), epochs)]


def window_cases() -> list:
    out = []
    for case in SMALL_WINDOW_CASES:
        p, w, blocks, epochs = _small_window(case)
        t = tally_window(p, w, blocks, epochs)
        out.append({"label": case, "params": "small", "window": w, "block_signals": [b.hex() for b in blocks],
                    "epochs": _epochs_json(p, w, epochs), "tally": _tally_json(t),
                    "passing_tags": [x.hex() for x in t.passing_tags()]})
    return out


def _config_case(case: str):
    """Which configuration the tally reads (design section 4). Each epoch
    lists the configuration PoCI derives for it (`derived`, the rule), the
    one in force at its opening, and the height at which the derived one
    entered into force, if it did inside the epoch."""
    p, w = PARAMS["small"], 2
    e0, e1, e2 = list(window_epochs(p, w))
    yes = sig(demo_tag("one"))
    o = lambda e, k=0: opening(p, e) + k   # noqa: E731
    if case == "a handoff in the middle of each epoch":
        c0, c1, c2 = {"a": 10, "b": 10}, {"a": 10, "b": 10, "c": 40}, {"c": 40}
        rows = [
            # epoch, derived, in force at the opening, handoff height, statements
            (e0, c0, c0, o(e0), [Statement("a", yes, o(e0))]),
            # a states before the handoff (naming the old configuration), c after it.
            (e1, c1, c0, o(e1, 3), [Statement("a", yes, o(e1)), Statement("c", yes, o(e1, 4))]),
            # c states before the handoff of this epoch: it is an entry of the configuration in force.
            (e2, c2, c1, o(e2, 2), [Statement("c", yes, o(e2))]),
        ]
    elif case == "an epoch whose handoff never happened":
        c0, c1 = {"a": 10, "b": 10}, {"a": 10, "b": 10, "c": 70}
        rows = [
            (e0, c0, c0, o(e0), [Statement("a", yes, o(e0)), Statement("b", yes, o(e0, 1))]),
            # Finality is stalled through the whole epoch: the configuration in force stays the old
            # one and c, an entry of the derived one only, cannot state. Its weight counts against.
            (e1, c1, c0, None, [Statement("a", yes, o(e1)), Statement("b", yes, o(e1, 1))]),
            # Finality resumes: the chain steps through the configuration of e1 and enters this one.
            (e2, c1, c0, o(e2, 1), [Statement("a", yes, o(e2)), Statement("b", yes, o(e2)), Statement("c", yes, o(e2, 2))]),
        ]
    else:
        raise KeyError(case)
    blocks = [yes] * window_blocks(p)
    derived = [(c, sts) for _, c, _, _, sts in rows]
    # NOT the rule: the same statements under the configuration in force at each opening.
    in_force = [(c, sts) for _, _, c, _, sts in rows]
    return p, w, blocks, rows, derived, in_force


CONFIG_CASES = ["a handoff in the middle of each epoch", "an epoch whose handoff never happened"]


def config_cases() -> list:
    out = []
    tag = demo_tag("one")
    for case in CONFIG_CASES:
        p, w, blocks, rows, derived, in_force = _config_case(case)
        t = tally_window(p, w, blocks, derived)
        wrong = tally_window(p, w, blocks, in_force)
        out.append({
            "label": case, "params": "small", "window": w, "block_signals": [b.hex() for b in blocks],
            "epochs": [{"epoch": e, "derived": {k: str(v) for k, v in c.items()},
                        "in_force_at_opening": {k: str(v) for k, v in f.items()}, "handoff_height": h,
                        "statements": [{"key": s.key, "signal": s.signal.hex(), "included_height": s.included_height}
                                       for s in sts]}
                       for e, c, f, h, sts in rows],
            "tally": _tally_json(t), "passes": t.passes(tag),
            "not_the_rule_in_force_at_opening": {"witness_yes": str(wrong.witness_yes.get(tag, 0)),
                                                 "witness_total": str(wrong.witness_total),
                                                 "would_pass": wrong.passes(tag)},
        })
    return out


def deployment_cases() -> dict:
    p = PARAMS["mainnet"]
    good = [Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC), Deployment(19, "example-b", 10, 62, 26, DEMO_SPEC),
            Deployment(20, "example-c", 9, 13, 2, DEMO_SPEC)]
    bad = [
        (Deployment(1, "process", 4, 8, 1, DEMO_SPEC), "deployment-obip"),
        (Deployment(18, "", 4, 8, 1, DEMO_SPEC), "deployment-name"),
        (Deployment(18, "Upper", 4, 8, 1, DEMO_SPEC), "deployment-name"),
        (Deployment(18, "a" * 33, 4, 8, 1, DEMO_SPEC), "deployment-name"),
        (Deployment(18, "x", 3, 8, 1, DEMO_SPEC), "deployment-quiet"),
        (Deployment(18, "x", 4, 7, 1, DEMO_SPEC), "deployment-life"),
        (Deployment(18, "x", 4, 57, 1, DEMO_SPEC), "deployment-life"),
        (Deployment(18, "x", 4, 8, 0, DEMO_SPEC), "deployment-delay"),
        (Deployment(18, "x", 4, 8, 27, DEMO_SPEC), "deployment-delay"),
        (Deployment(18, "x", 4, 8, 1, DEMO_SPEC[:31]), "deployment-spec"),
        (Deployment(18, "x", 4, 8, 1, DEMO_SPEC + b"\x00"), "deployment-spec"),
        (Deployment(18, "x", 4, 8, 1, bytes(32)), "deployment-spec"),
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
        ("three entries, two of them counting together", good, None),
        ("three entries counting in one window: more than a signal can name",
         [good[0], Deployment(21, "y", 4, 8, 1, DEMO_SPEC), Deployment(22, "z", 7, 11, 1, DEMO_SPEC)], "table-slots"),
        ("a third entry may start at the window where another ends",
         [good[0], Deployment(21, "y", 4, 8, 1, DEMO_SPEC), Deployment(22, "z", 8, 12, 1, DEMO_SPEC)], None),
        ("same name twice", [good[0], Deployment(21, "example-a", 9, 13, 1, DEMO_SPEC)], "table-name"),
        ("one definition under two specifications",
         [good[0], Deployment(18, "example-a", 4, 8, 1, demo_spec("another text"))], "table-name"),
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
        "valid": [{"deployment": _dep_json(d), "id": deployment_id(p, d).hex(), "tag": signal_tag(p, d).hex()}
                  for d in good],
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


def decision_cases() -> list:
    """When a window is decided, from the finality of a chain (mainnet clock)."""
    p = PARAMS["mainnet"]
    c4, d4, c5, d5 = cutoff_height(p, 4), decision_height(p, 4), cutoff_height(p, 5), decision_height(p, 5)
    slot = 60                    # the firm grid of the base: checkpoint slots are multiples of 60
    out = []
    for label, steps in [
        ("the cutoff is final well before the decision point", [(c4 + 130, c4)]),
        ("final in the state of the last block below the decision point", [(d4 - 1, c4)]),
        ("final in the state of the block at the decision point: one block late", [(d4, c4)]),
        ("one checkpoint short at the decision point, final three epochs later",
         [(c4 + 130, c4 - slot), (d4 + 3 * 720 + 7, c4 + 3 * 720)]),
        ("finality never reaches the cutoff: not decided, not dropped", [(c4 + 130, c4 - slot)]),
        # Slot c names block c - 1: the height of the last block below the cutoff is not the slot that makes it final.
        ("a checkpoint one slot below the cutoff does not decide the window", [(c4 + 130, c4 - 1)]),
        ("finality resumes above two cutoffs at once: both windows decided at one block",
         [(c4 - 500, c4 - 10 * slot), (d5 + 900, c5 + slot)]),
        ("finality passes the next cutoff early: each window still waits for its own decision point",
         [(c4 + 130, c4), (c5 + 130, c5)]),
    ]:
        out.append({"label": label, "params": "mainnet", "finality": [list(s) for s in steps],
                    "windows": [{"window": w, "cutoff_height": cutoff_height(p, w), "decision_point": decision_height(p, w),
                                 "decided_height": decided_height(p, w, steps)} for w in (4, 5)]})
    assert (c4, d4, c5, d5) == (281 * 720, 282 * 720, 337 * 720, 338 * 720)
    return out


def _timeline(label: str, d: Deployment, marks: str, net: str = "mainnet", late: Optional[Dict[int, int]] = None,
              stalled_from: Optional[int] = None) -> dict:
    """`marks[w]`: P both thresholds pass; m miners only; w witnesses only;
    . neither. `late[w]`: blocks by which window w is decided after its
    decision point (later windows are never decided before it).
    `stalled_from`: finality stops before this window's cutoff is final, so
    it and every later window stay undecided."""
    p = PARAMS[net]
    n, wt = window_blocks(p), 9_000_000
    tag = signal_tag(p, d)
    spec = {"P": (n, wt), "m": (n, 2 * wt // 3), "w": (n // 2, wt), ".": (0, 0)}
    decided, prev = [], 0
    for w, c in enumerate(marks):
        if stalled_from is not None and w >= stalled_from:
            break
        prev = max(prev, decision_height(p, w) + (late or {}).get(w, 0))
        decided.append(Decided(prev, tally_for(tag, spec[c][0], n, spec[c][1], wt)))
    sts = states(p, d, decided)
    lock = next((s for s in sts if s.lock_height is not None), None)
    tip = decided[-1].height if decided else 0
    return {
        "label": label, "params": net, "deployment": _dep_json(d), "tag": tag.hex(),
        "initial": _state_json(initial_state(d)),
        "windows": [{"window": w, "marks": c, "miner_yes": spec[c][0], "miner_total": n, "witness_yes": str(spec[c][1]),
                     "witness_total": str(wt), "decision_point": decision_height(p, w), "decided_height": x.height,
                     "state": s.name, "lock_window": s.lock_window}
                    for w, (c, x, s) in enumerate(zip(marks, decided, sts))],
        "undecided_from": stalled_from,
        "undecided_marks": marks[len(decided):],
        "activation_height": None if lock is None else activation_height(p, d, lock.lock_height),
        "state_long_after": state_at(p, d, decided, tip + 100 * n).name,
    }


def timeline_cases() -> list:
    a = Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC)
    slow = Deployment(19, "example-b", 4, 8, 3, DEMO_SPEC)
    n = window_blocks(PARAMS["mainnet"])
    return [
        _timeline("defined, started, locked in at the first counting window, active one window later", a, "....P....."),
        _timeline("signals before the start do not count", a, "PPPP......"),
        _timeline("hash alone for the whole life: failed", a, "....mmmm.."),
        _timeline("witnesses alone for the whole life: failed", a, "....wwww.."),
        _timeline("locks in at the last counting window", a, "....mw.P.."),
        _timeline("a pass after the timeout does not count", a, "........PP"),
        _timeline("nothing ever signals: failed at the timeout", a, ".........."),
        _timeline("a delay of three windows", slow, ".....P......"),
        _timeline("after lock-in, later passing windows change nothing", a, "....PPPPPP"),
        _timeline("after lock-in, silence does not undo it", a, "....P" + "mw..."),
        _timeline("regtest clock", Deployment(18, "example-a", 1, 5, 1, DEMO_SPEC), ".P....", "regtest"),
        # Late decisions (review finding A-3).
        _timeline("the passing window is decided one block late: active one epoch later than on time", a, "....P.....",
                  late={4: 1}),
        _timeline("the last counting window passes and is decided two windows late: locked in, not failed", a,
                  ".......P....", late={7: 2 * n}),
        _timeline("a window without a pass decided late: the failure comes late, and nothing else changes", a,
                  "..........", late={5: 3 * n}),
        _timeline("finality stalls for good after a passing window: nothing is decided, nothing locks in, nothing fails",
                  a, "....PPPP..", stalled_from=4),
        _timeline("finality stalls after the lock-in: the activation height does not move", a, "....P.....",
                  stalled_from=5),
    ]


def signal_cases() -> list:
    """What a node signals: nothing unless its operator opted in by name."""
    p = PARAMS["mainnet"]
    a, b = Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC), Deployment(19, "example-b", 5, 9, 1, DEMO_SPEC)
    table = [a, b]
    n, wt = window_blocks(p), 9_000_000
    ta = signal_tag(p, a)
    none = tally_for(ta, 0, n, 0, wt)
    a_pass = tally_for(ta, n, n, wt, wt)
    decided = on_time(p, [none] * 5 + [a_pass] + [none] * 4)      # example-a locks in at window 5
    out = []
    for h in (window_first_height(p, 3), window_first_height(p, 4), window_first_height(p, 5),
              decision_height(p, 5) - 1, decision_height(p, 5), decision_height(p, 6), window_first_height(p, 9)):
        out.append({"height": h, "window_of_height": window_of_epoch(p, epoch_of(p, h)),
                    "signal_no_opt_in": signal_for(p, table, decided, h).hex(),
                    "signal_opted_in_example_a": signal_for(p, table, decided, h, ["example-a"]).hex(),
                    "signal_opted_in_both": signal_for(p, table, decided, h, ["example-a", "example-b"]).hex(),
                    "states": {d.name: state_at(p, d, decided, h).name for d in table}})
    return [{"params": "mainnet", "table": [_dep_json(d) for d in table], "lock_in_window_of_example_a": 5,
             "probes": out}]


def demo_config_id(label: str) -> bytes:
    """A stand-in for a PoCI configuration id (vectors and tests)."""
    return tagged(TAG_TEST, b"config/" + label.encode("ascii"))


def vote_cases() -> dict:
    """What blocks commit to and votes sign around an activation (mainnet).
    example-a locks in at window 4, on time: it is active from epoch 338."""
    p = PARAMS["mainnet"]
    a = Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC)
    n, wt = window_blocks(p), 9_000_000
    ta = signal_tag(p, a)
    decided = on_time(p, [tally_for(ta, 0, n, 0, wt)] * 4 + [tally_for(ta, n, n, wt, wt)] + [tally_for(ta, 0, n, 0, wt)] * 2)
    act = activation_height(p, a, decided[4].height)
    cfg_old, cfg_new = demo_config_id("epoch-337"), demo_config_id("epoch-338")
    blocks = [{"height": h, "rules_id": rules_id_at(p, [a], decided, h).hex(),
               "rules_id_of_a_node_without_the_deployment": rules_id_at(p, [], decided, h).hex()}
              for h in (act - 1, act, act + 1)]
    votes = []
    for label, slot, cfg in [
        ("target one firm slot below the activation", act - 60, cfg_old),
        ("target slot equal to the activation height: it names the last block of the old rules", act, cfg_old),
        ("first confirmation target above the activation, the old configuration still in force", act + 10, cfg_old),
        ("first firm target above the activation, the old configuration still in force", act + 60, cfg_old),
        ("the same target after the handoff: the configuration changed, the rule set did not", act + 60, cfg_new),
    ]:
        votes.append({"label": label, "target_slot": slot, "target_height": target_height(slot), "config_id": cfg.hex(),
                      "rules_id": rules_id_at(p, [a], decided, target_height(slot)).hex(),
                      "vote_config_id": vote_config_id_at(p, [a], decided, cfg, slot).hex(),
                      "vote_config_id_of_a_node_without_the_deployment":
                          vote_config_id_at(p, [], decided, cfg, slot).hex()})
    return {"params": "mainnet", "deployment": _dep_json(a), "activation_height": act,
            "tag_vote_config": TAG_VOTE_CONFIG.decode(), "blocks": blocks, "votes": votes}


def halt_cases() -> list:
    """The node rule for a tag it cannot read (mainnet)."""
    p = PARAMS["mainnet"]
    a = Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC)
    n, wt = window_blocks(p), 9_000_000
    ta, nine = signal_tag(p, a), demo_tag("nine")
    none = tally_for(ta, 0, n, 0, wt)
    both = Tally({ta: n, nine: n}, n, {ta: wt, nine: wt}, wt)
    on = on_time(p, [none] * 5 + [both] + [none] * 2)
    late = [Decided(x.height + (1 if w >= 5 else 0), x.tally) for w, x in enumerate(on)]
    early = on_time(p, [none] * 2 + [both] + [none] * 5)
    out = []
    for label, table, decided, ack in [
        ("a node without example-a: its tag and an unknown tag pass window 5", [], on, []),
        ("a node with example-a: one unknown tag passes window 5", [a], on, []),
        ("the same, the window decided one block late: the halt is one epoch later", [a], late, []),
        ("the operator acknowledged the unknown tag", [a], on, [nine]),
        ("the node without example-a acknowledged one of the two tags only", [], on, [nine]),
        ("the same tags pass in window 2, below the quiet time: no definition can count it", [], early, []),
        ("nothing unknown passes", [a], on_time(p, [none] * 8), []),
    ]:
        halt = halt_height(p, table, decided, ack)
        out.append({"label": label, "params": "mainnet", "table": [_dep_json(d) for d in table],
                    "acknowledged": [x.hex() for x in ack],
                    "decided_heights": [x.height for x in decided],
                    "passing_tags": {str(w): [g.hex() for g in x.tally.passing_tags()] for w, x in enumerate(decided)
                                     if x.tally.passing_tags()},
                    "unknown_passes": [{"window": w, "tag": tag.hex(), "halt_height": h}
                                       for w, tag, h in unknown_passes(p, table, decided)],
                    "halt_height": halt,
                    "accepts": None if halt is None else {str(halt - 1): accepts_height(p, table, decided, halt - 1, ack),
                                                          str(halt): accepts_height(p, table, decided, halt, ack)}})
    return out


def demo_params_block(threshold: int = 2) -> Tuple[List[dict], bytes]:
    """An illustration of the framing rules, NOT a proposal: a limit, a
    script, a set of three keys and how many of them must sign."""
    keys = [sha256(b"demo attestor key %d" % i) for i in (1, 2, 3)]
    script = b"\x51\x20" + sha256(b"demo vault script")
    fields = [
        ("limit", "u64", f_uint(1_000_000, 8)),
        ("vault_script", "byte string, u16 length", f_var(script)),
        ("attestor_keys", "set of 32-byte keys, u16 count", f_set(keys)),
        ("threshold", "u8", f_uint(threshold, 1)),
    ]
    block = params_block(1, [enc for _, _, enc in fields])
    return [{"name": n, "type": ty, "encoded": enc.hex()} for n, ty, enc in fields], block


def spec_cases() -> dict:
    """The specification hash, and two deployments that differ in nothing else."""
    p = PARAMS["mainnet"]
    fields, block = demo_params_block()
    _, other = demo_params_block(threshold=3)
    text = b"# OBIP-99: an example without parameters\n\nThe rule, in words.\n"
    a = Deployment(18, "example-a", 4, 8, 1, spec_hash_params(block))
    b = Deployment(18, "example-a", 4, 8, 1, spec_hash_params(other))
    n, wt = window_blocks(p), 9_000_000
    ta, tb = signal_tag(p, a), signal_tag(p, b)
    none = tally_for(ta, 0, n, 0, wt)
    decided = on_time(p, [none] * 4 + [tally_for(ta, n, n, wt, wt)] + [none] * 4)   # window 4 passes for a
    act = activation_height(p, a, decision_height(p, 4))
    halt = halt_height(p, [b], decided)
    long_after = decision_height(p, 9)

    def twin(d):
        return {"deployment": _dep_json(d), "id": deployment_id(p, d).hex(), "tag": signal_tag(p, d).hex(),
                "rules_id_when_active": rules_id(p, [d]).hex()}

    def pins_json(table):
        names, moved = pinned_opt_ins(p, table, [("example-a", ta)])
        return {"signals_for": names, "moved": [[name, tag.hex()] for name, tag in moved],
                "signal_in_window_4": signal_for(p, table, [], window_first_height(p, 4), names).hex()}

    return {
        "tags": {"params": TAG_SPEC_PARAMS.decode(), "text": TAG_SPEC_TEXT.decode()},
        "params_example": {"note": "an illustration of the framing rules, not a proposal", "version": 1,
                           "fields": fields, "block": block.hex(), "spec_hash": spec_hash_params(block).hex()},
        "text_example": {"bytes": text.hex(), "spec_hash": spec_hash_text(text).hex()},
        "same_bytes_two_kinds": {"bytes": block.hex(), "as_params": spec_hash_params(block).hex(),
                                 "as_text": spec_hash_text(block).hex()},
        "twins": {
            "note": "two deployments that differ only in spec_hash: the example block with threshold 2 (a) and 3 (b)",
            "params": "mainnet",
            "a": twin(a), "b": twin(b),
            "window_4": "every blue block and every unit of witness weight names the tag of a",
            "state_long_after": {"node with a": state_at(p, a, decided, long_after).name,
                                 "node with b": state_at(p, b, decided, long_after).name},
            "node_with_a": {"activation_height": act, "halt_height": halt_height(p, [a], decided),
                            "rules_id_at_activation": rules_id_at(p, [a], decided, act).hex()},
            "node_with_b": {"unknown_passes": [{"window": w, "tag": tag.hex(), "halt_height": h}
                                               for w, tag, h in unknown_passes(p, [b], decided)],
                            "halt_height": halt,
                            "accepts_below_the_halt": accepts_height(p, [b], decided, halt - 1),
                            "accepts_at_the_halt": accepts_height(p, [b], decided, halt),
                            "accepts_at_the_halt_after_acknowledging": accepts_height(p, [b], decided, halt, [ta]),
                            "rules_id_at_activation": rules_id_at(p, [b], decided, act).hex()},
            "opt_in_recorded_for_a": {"pin": ["example-a", ta.hex()], "node with a": pins_json([a]),
                                      "node with b": pins_json([b])},
        },
    }


def tag_cases() -> dict:
    """The tag is the whole id: what a prefix match is worth, the opt-in
    string, the word for the eye, and the sizes that follow."""
    p = PARAMS["mainnet"]
    a = Deployment(18, "example-a", 4, 8, 1, DEMO_SPEC)
    ta = signal_tag(p, a)
    near16 = ta[:16] + tagged(TAG_TEST, b"another second half")[:16]
    near31 = ta[:31] + bytes([ta[31] ^ 1])
    n, wt = window_blocks(p), 9_000_000
    long_after = decision_height(p, 9)

    def everything_names(tag):
        none = tally_for(tag, 0, n, 0, wt)
        decided = on_time(p, [none] * 4 + [tally_for(tag, n, n, wt, wt)] + [none] * 4)
        return {"tag": tag.hex(), "state_of_the_deployment_long_after": state_at(p, a, decided, long_after).name,
                "unknown_passes": [{"window": w, "tag": x.hex(), "halt_height": h}
                                   for w, x, h in unknown_passes(p, [a], decided)],
                "halt_height": halt_height(p, [a], decided),
                "opt_in_with_this_tag_signals_for": pinned_opt_ins(p, [a], [(a.name, tag)])[0]}

    good = opt_in_string(p, a)
    refused = []
    for label, text in (("a bare name", a.name), ("the first 16 bytes of the tag", a.name + ":" + ta.hex()[:32]),
                        ("63 characters", good[:-1]), ("65 characters", good + "0"),
                        ("upper case", a.name + ":" + ta.hex().upper()),
                        ("the word for the eye in place of the tag", a.name + ":" + eye_word(ta)),
                        ("no name", ":" + ta.hex()), ("two separators", good + ":"),
                        ("the empty slot", a.name + ":" + EMPTY_SLOT.hex())):
        try:
            parse_opt_in(text)
            got = None
        except ActivationError as e:
            got = e.args[0]
        refused.append({"label": label, "text": text, "error": got})
    return {
        "note": "a tag is the whole deployment id: two definitions share one only if the tagged SHA-256 collides",
        "params": "mainnet", "deployment": _dep_json(a), "message": deployment_message(p, a).hex(),
        "id": deployment_id(p, a).hex(), "tag": ta.hex(), "opt_in": good, "eye_word": eye_word(ta),
        "eye_word_note": "for the eye only: 32 bits, never an input, never matched on",
        "proquint_check": {"bytes": "7f000001", "words": proquint(bytes.fromhex("7f000001"))},
        "everything_names_the_tag": everything_names(ta),
        "everything_names_a_tag_with_the_same_first_16_bytes": everything_names(near16),
        "everything_names_a_tag_with_the_same_first_31_bytes": everything_names(near31),
        "opt_in_refused": refused,
        "sizes": {"note": "the layout is the confirmations design's and the limits are the node's; restated, "
                          "not ruled here",
                  "with_the_4_byte_signal_of_the_first_version": sizes(4),
                  "at_99f91b2_two_16_byte_tags": sizes(32),
                  "now_two_32_byte_tags": sizes(SIGNAL_BYTES),
                  "with_the_80_byte_commitment_of_the_code_today": {
                      "max_miner_bytes": max_miner_bytes(COINBASE_BASE_BYTES),
                      "header_job_coinb1_bytes": 4 + 1 + 32 + 4 + 1 + COINBASE_BASE_BYTES + 5},
                  "max_script_sig_bytes": MAX_SCRIPT_SIG_BYTES, "coinbase_reserve_bytes": COINBASE_RESERVE_BYTES},
    }


def generate() -> dict:
    return {
        "format": "obb-activation-vectors-v5",
        "description": "ObenBlock activation of consensus changes (docs/DESIGN-obenblock-activation.md; "
                       "reference/obb_activation.py)",
        "constants": {"signal_slots": SIGNAL_SLOTS, "signal_tag_bytes": SIGNAL_TAG_BYTES, "signal_bytes": SIGNAL_BYTES,
                      "miner_num": MINER_NUM, "miner_den": MINER_DEN, "witness_num": WITNESS_NUM,
                      "witness_den": WITNESS_DEN, "tag_deployment": TAG_DEPLOYMENT.decode(),
                      "tag_rules": TAG_RULES.decode(), "tag_vote_config": TAG_VOTE_CONFIG.decode(),
                      "tag_test": TAG_TEST.decode(), "tag_spec_params": TAG_SPEC_PARAMS.decode(),
                      "tag_spec_text": TAG_SPEC_TEXT.decode(), "spec_hash_bytes": SPEC_HASH_BYTES,
                      "tag_eye": TAG_EYE.decode(), "params": PARAMS},
        "notes": ["witness weights and sums are decimal strings: a weight and the total of one configuration fit "
                  "u128, the sums over a window and the threshold products need 256-bit integers",
                  "tags and signal fields are hex; a tag absent from a tally counts 0",
                  "timeline marks: P both pass, m miners only, w witnesses only, . neither",
                  "a checkpoint is a slot: slot c names the selected-chain block at height c - 1",
                  "every deployment carries spec_hash (hex); the example deployments use the text form over a "
                  "demo label",
                  "a tag is a whole deployment id, 32 bytes; a signal field is two tags, 64 bytes"],
        "heights": height_cases(),
        "fields": field_cases(),
        "thresholds": threshold_cases(),
        "windows": window_cases(),
        "configurations": config_cases(),
        "decisions": decision_cases(),
        "deployments": deployment_cases(),
        "timelines": timeline_cases(),
        "signals": signal_cases(),
        "votes": vote_cases(),
        "halt": halt_cases(),
        "spec": spec_cases(),
        "tags": tag_cases(),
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
          f"{len(doc['configurations'])} configurations, "
          f"{len(doc['deployments']['valid']) + len(doc['deployments']['invalid'])} deployments, "
          f"{len(doc['decisions'])} decisions, {len(doc['timelines'])} timelines, {len(doc['votes']['votes'])} votes, {len(doc['halt'])} halts, {len(doc['spec'])} spec sections, {len(doc['tags'])} tag sections; sha256={hashlib.sha256(contents).hexdigest()}")


if __name__ == "__main__":
    main()