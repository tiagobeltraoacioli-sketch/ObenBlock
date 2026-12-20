# Audit round 6: relaunch review (2026-12-20)

Scope: the ObenBlock consensus and node code at the point of the relaunch
decision (kHeavyHash proof of work and a new genesis, OBIP-14). Three
read-only passes (DAG and fork choice; monetary policy and genesis ledger;
difficulty, proof of work and block validation), then the proof-of-work
change itself. This is an internal code review. It is not an independent
audit, and nothing here was tested on a public network or on mining
hardware.

**Result.** No critical finding: no way was found to split consensus between
honest nodes, to create coins beyond the schedule, or to spend the locked
allocations early. One high-severity denial-of-service surface and several
medium design gaps are open; they are listed with their status.

Severity is for a mainnet launch: High = should be closed or bounded before
launch; Medium = should have an owner decision before launch; Low/Info =
track.

## Summary

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| D-1 | High (DoS) | Stall relief can be claimed off-tip by choosing stale parents | **Mitigated**: policy rule in `ingress::unrequested_relief_admission`. Consensus rule stays a draft (OBIP-17 §2) |
| V-1 | Medium | Proof of work was checked after the Merkle and structure checks of a received block | **Fixed** for kHeavyHash (`node/src/ingress.rs`) |
| V-2 | Medium | Pow limit is far below launch difficulty and `MIN_CHAIN_WORK` is 0 at launch | Open: release procedure (below) |
| M-1 | Medium | Genesis text was tied to the ledger constants only by tests | **Fixed** (`genesis::check_ledger_commitment`, called at start-up) |
| D-2 | Medium | ASERT height counts the longest parent path, not blocks produced | Open (design limit at 30-second blocks): OBIP-17 §1 |
| D-3 | Medium (design) | Ledger is selected-chain only: merged blocks apply no transactions and earn nothing | Open: OBIP-16 |
| P-1 | Medium | No ASIC can connect: Bitcoin-dialect stratum removed, kHeavyHash bridge not written | **Bridge written** (`tools/obenblock-stratum`, OBIP-15); not yet tested on hardware |
| P-2 | Medium | Launch hashrate parameter (1 TH/s) is an assumption | Owner parameter; see below |
| M-2 | Low | Zero-value outputs are consensus-valid | **Fixed** in consensus for ObenBlock (`Transaction::validate_dust_for`) |
| M-3 | Low | Supply audit runs on demand only | **Fixed**: periodic audit, `gnb_supply_audit_ok` metric and alert |
| D-4 | Low | Unmergeable tips accumulate; templates have no future-tip guard | Reviewed: no change needed (below) |
| D-5 | Low | Header height is miner-influenced within the parent rule and not monotone along time | Open (documented behaviour) |
| V-3 | Low | `liveness_activation_height()` reads the raw chain-id cell, not `node_chain_id()` | **Fixed** |
| V-4 | Low | DESIGN-obenblock §5.1 described the relief incorrectly | Fixed in docs |
| M-4 | Info | Documentation and comments disagreed with the code on allocation shares and key policies | Fixed in docs and comments |
| M-5 | Info | 20-byte key hashes (80-bit collision, 160-bit preimage classically) | Accepted; policy outputs use 32 bytes |
| D-6 | Info | No pruning; `k = 10` is over-provisioned for 30-second blocks; wire `blue_score` is advisory | Accepted |
| V-5 | Info | `scoped_override` test hooks are `pub` in production builds; two notions of height | Accepted |
| K-1 | Info | kHeavyHash rank test uses f64 | Accepted (Kaspa-exact); see OBIP-14 |

## Verified correct

- Coinbase value: subsidy by height, slow start (5,760 blocks), fees,
  witness-pool split; no path pays more than `subsidy + fees`.
- Cap arithmetic: 9,000,000 mined + 1,000,000 carry-over + 1,250,000 team
  + 1,250,000 founder = 12,500,000 OBB; the slow-start shortfall is not
  re-minted.
- Genesis ledger: written in one atomic batch; snapshot hash and vesting
  hash checked before any write; conversion 3,810,744,000 BLCH →
  1,000,000 OBB with deterministic rounding.
- Vesting: height timelocks enforced in consensus; the locked outputs
  cannot be spent before their unlock heights.
- Replay protection (chain id in the signature hash), coinbase maturity,
  duplicate-transaction and duplicate-input rules.
- GHOSTDAG: blue set, selected parent and ordering are deterministic
  functions of the block's past; no colouring inconsistency was found
  between acceptance paths (gossip, RPC, sync, body replacement).
- ASERT anchored at genesis: integer-only, identical in Rust and the
  Python reference on all vectors.

## Findings

### D-1 Stall relief off-tip (High, DoS)

`accept.rs` (expected bits of a block), `core/liveness.rs`,
`gnb-smh/src/stall_relief.rs`. A block's relief is a function of its own
timestamp and its parents' latest timestamp. Nothing requires the parents
to be recent. A miner can name a parent that is hours old, stamp the block
"now" and meet a target relaxed up to the pow limit. The block cannot win
fork choice (its blue work is counted at its own easy bits), so ledger
safety is not affected. But the node validates, stores and may relay it,
at a cost to the attacker that is a small fraction of an honest block's.
Existing bounds: the unrequested-block window, the minimum-chain-work
admission and per-peer rations in `ingress.rs`.

Recommendation: (1) now, as policy: do not store or relay an unrequested
block that claims more than a few relief steps unless it builds on or near
the node's tip; (2) later, in consensus: OBIP-17 §2.

Status: (1) is implemented. `ingress::unrequested_relief_admission` drops
an unrequested block (`DropReason::UnrequestedStaleRelief`) when the relief
steps it claims over its parents exceed, by more than
`UNREQUESTED_RELIEF_SLACK_STEPS` = 2, the steps the same timestamp earns
over the newest timestamp among the node's valid tips. A real stall passes
(nothing newer exists, so both counts are equal); a block that ignores
blocks the node holds does not. A requested block (sync, orphan parent,
`submitblock`) is not subject to it, so a node on a minority branch can
still be brought to the heavier chain. (2) is not implemented: validity
must be a function of `past(B)` alone, and from `past(B)` a real stall and
a miner ignoring newer blocks are the same; a consensus bound needs the
model OBIP-17 asks for.

### V-1 Proof of work checked late (Medium) — fixed

`ingress.rs` ran `validate_structure_without_pow` (Merkle root over the
whole body) before the proof of work, a deliberate order for GnB-SMH (64
MiB per evaluation). Under a header-only proof that costs microseconds,
the order let any peer make the node hash megabytes for free. The node now
checks the kHeavyHash proof first; GnB keeps its order.

### V-2 Launch window (Medium)

Mainnet pow limit `0x1d00ffff` is about 2^12.8 easier than the launch bits
and `MIN_CHAIN_WORK` is necessarily 0 before the first block. Until a
release pins a minimum chain work and a checkpoint, a new node can be fed
a long low-work chain during initial sync (it will reorganise to the real
one once it sees it, but pays the cost). Procedure: ship a point release
with `MIN_CHAIN_WORK` and a checkpoint within the first day
(`tools/release/min_chain_work.py`), and again after the slow start.

### M-1 Genesis text and ledger (Medium) — fixed

The genesis block id commits to the coinbase text. The text states the
carry-over snapshot hash, the vesting hash, the conversion and both
allocations, but only unit tests compared the text with the constants the
ledger is built from. A build with edited constants would have kept the
genesis id and a different ledger. `core::genesis::check_ledger_commitment`
now derives each statement from the constants and the node refuses to
start if the text does not contain them.

### D-2 ASERT input (Medium)

See OBIP-17 §1. With 30-second blocks and the present propagation times the
DAG is almost a chain and the effect is small (a few per cent of block
rate at the propagation delays measured on the test network). It matters
if the block interval is ever reduced. Not changed: the fix replaces the
input of every difficulty, subsidy and timelock computation and is OBIP-17
§1; it is a design limit of the present parameters, not an error in them.

### D-3 Selected-chain ledger (Medium, design)

See OBIP-16. The owner asked for a Kaspa-style BlockDAG; the ordering is
one, the ledger is not. Not a defect against the current specification.

### P-1 No path for ASICs (Medium)

OBIP-14 selects kHeavyHash because ASICs exist. They speak Kaspa's stratum
dialect. The node's stratum servers spoke Bitcoin's and were removed;
`tools/obenblock-stratum` is still the SHA-256d proxy. Until OBIP-15 is
implemented and tested on hardware, only `getblocktemplate` clients and the
CPU miner can mine. The equality of the hash function with Kaspa's is
established by 32 vectors generated from Kaspa's source files, not by a
device.

Status: the bridge is written (`tools/obenblock-stratum`). Its dialect
follows the source of the Kaspa reference bridge (commit `523bba85` of the
`rdugan` fork), and a CPU client mines regtest blocks through it that a
real node accepts (`tests/e2e_regtest.rs`). No ASIC has been connected:
OBIP-15 §8 lists what a hardware test must confirm, first of all that
firmware accepts a job timestamp in seconds (Kaspa's is in milliseconds).

### P-2 Launch hashrate (Medium, parameter)

`LAUNCH_HASHRATE_HPS = 10^12`. One current kHeavyHash ASIC is three to four
orders of magnitude above that. If ASICs arrive at launch, blocks come
faster than 30 seconds until ASERT (2-hour half-life) catches up, and the
slow start limits what that early period mints. If only CPUs are present
(hundreds of kH/s per core), 1 TH/s is not reached and stall relief sets
the pace: the first block needs hours. The owner should set this value
from the hashrate actually committed for launch day.

### M-2 Zero-value outputs (Low)

`core/mod.rs` accepts an output of value 0 (relay policy refuses dust, a
miner can include it). Each is a permanent UTXO entry for the price of its
bytes. Recommendation: a consensus minimum at the next hard fork.

Status: fixed before genesis, so no fork is needed. On ObenBlock a
non-coinbase transaction with an output of value 0 is invalid
(`Transaction::validate_dust_for`, error `zero-value output`); GnB's rule
is unchanged. Coinbase outputs are not covered: their number is bounded by
consensus (one miner output and at most 16 witness-share outputs).

### M-3 Supply audit on demand (Low)

The UTXO-sum audit runs from RPC/CLI. Recommendation: run it at each
checkpoint interval and export the result as a metric.

Status: fixed. The node audits the UTXO sum against the emission schedule
10 minutes after start and every 6 hours, and exports
`gnb_supply_audit_ok` (1, 0, or −1 before the first run) and
`gnb_supply_audit_height`. A failure is logged and alerted on
(`ObenBlockSupplyAuditFailed`); it does not stop the node.

### D-4, D-5, V-3, V-5, D-6, M-5

- D-4: a tip that can no longer be merged (outside every new block's
  merge bound) stays in the tip set; template building filters it each
  time. Templates do not refuse a parent stamped in the node's future
  beyond the consensus bound for the new block. Reviewed again: the
  template's time is `max(now, latest parent time)`, so the block it
  describes is valid wherever its parent was; no change.
- D-5: `height = max(parent heights) + 1` lets a miner pick, within the
  parent rules, between adjacent heights, hence between adjacent subsidy
  and timelock heights. Bounded by one block's difference.
- V-3: `liveness_activation_height()` falls back to GnB's value when the
  chain id cell is unset, while `node_chain_id()` falls back to the
  process chain's mainnet. The node sets the cell before any use; library
  users that do not could compute GnB's liveness rule on ObenBlock.
  Fixed: it now reads `node_chain_id()`.
- V-5, D-6, M-5: as in the table.

### K-1 Floating point in the proof of work (Info)

kHeavyHash's matrix rank test is Kaspa's f64 elimination. It is kept
bit-exact because changing it would change which matrices are redrawn, and
with that the function ASICs implement. All operations are IEEE 754 basic
operations on values that start as integers 0..15.

## What changed in this round

- Proof of work: SHA-256d → kHeavyHash (OBIP-14); 88-byte header; witness
  shares; CPU miner; `getblocktemplate` (`kheavyhash` object) and
  `submitblock` (u64 time and nonce); genesis tool.
- New genesis: regtest mined; mainnet placeholder until launch.
- Removed: built-in Bitcoin-dialect Stratum V1/V2 servers and their
  secp256k1 dependency tree.
- Fixes V-1, M-1, M-2, M-3, V-3; D-1 policy rule.
- kHeavyHash stratum bridge (OBIP-15) in `tools/obenblock-stratum`.
- Launch bits recomputed for 1 TH/s (`0x1b0961eb`).

## Not done

- OBIP-16 (merge-set ledger) and OBIP-17 §1 and §2 (consensus):
  specifications only.
- Mainnet genesis (mined at launch) and a mainnet-difficulty rehearsal
  vector.
- Any test on kHeavyHash hardware (the bridge included) or on a
  multi-host network.
