# Audit round 6: relaunch review (2026-12-20), as applied to the SHA-256d line

Round 6 was an internal code review of the ObenBlock consensus and node
code, made on 2026-12-20 on a branch that replaced the proof of work by
kHeavyHash (OBIP-14) and carried the 12,500,000 OBB cap. Three read-only
passes (DAG and fork choice; monetary policy and genesis ledger;
difficulty, proof of work and block validation), then the proof-of-work
change itself. It is not an independent audit, and nothing in it was tested
on a public network or on mining hardware.

**Owner decision, 2026-12-22: SHA-256d is kept.** The kHeavyHash branch
(`claude/sweet-mccarthy-lxv2lc`, commit `58c5c04`) is not merged; OBIP-14
and OBIP-15 are recorded as Rejected. This document is the round's record
on the line that ships: the findings that do not depend on kHeavyHash were
ported by hand, each with a test that fails without the fix, and the table
says for every finding what was done here and why.

**What round 6 did not read.** The review read a tree with the 12,500,000
OBB cap and without the code this line carries on top of it: the 1,000,000
OBB cap and its allocations (the genesis ledger of 2026-12-22 included),
the consensus minimum fee of 1% of the value sent, the 80/20 split of fees
between miner and witnesses, the five post-quantum packages of the December
round (their gates are unset on every network), and, as present code, the
built-in Stratum V1 and V2 servers (the reviewed branch had removed them).
None of that is covered by the "verified correct" list below. The figures
that list quotes are the reviewed tree's; this line's are in
`docs/MONETARY-POLICY.md`.

**Result of the review.** No critical finding: no way was found to split
consensus between honest nodes, to create coins beyond the schedule, or to
spend the locked allocations early. One high-severity denial-of-service
surface and several medium design gaps were listed.

Severity is for a mainnet launch: High = should be closed or bounded before
launch; Medium = should have an owner decision before launch; Low/Info =
track.

## Summary

| Id | Severity | Finding | Status on this line |
| --- | --- | --- | --- |
| D-1 | High (DoS) | Stall relief can be claimed off-tip by choosing stale parents | **Mitigated** (ported): policy rule `ingress::unrequested_relief_admission`. The consensus rule stays a draft (OBIP-17 §2) |
| V-1 | Medium | Proof of work was checked after the Merkle and structure checks of a received block | **Fixed** (ported, for SHA-256d): `node/src/ingress.rs` |
| V-2 | Medium | Pow limit is far below launch difficulty and `MIN_CHAIN_WORK` is 0 at launch | Open: release procedure (below) |
| M-1 | Medium | Genesis text was tied to the ledger constants only by tests | **Fixed** (ported): `genesis::check_ledger_commitment`, called at start-up |
| D-2 | Medium | ASERT height counts the longest parent path, not blocks produced | Open (design limit at 30-second blocks): OBIP-17 §1 |
| D-3 | Medium (design) | Ledger is selected-chain only: merged blocks apply no transactions and earn nothing | Open: OBIP-16 |
| P-1 | Medium | No ASIC could connect to the kHeavyHash node | **Does not apply**: SHA-256d is kept, with the built-in Stratum V1/V2 servers and the proxy in `tools/obenblock-stratum` |
| P-2 | Medium | Launch hashrate parameter is an assumption | Owner parameter, in its SHA-256d form: `LAUNCH_HASHRATE_HPS` = 10^18 (1 EH/s), launch bits `0x19009d69`; see below |
| M-2 | Low | Zero-value outputs are consensus-valid | **Fixed** (ported) in consensus for ObenBlock: `Transaction::validate_dust_for` |
| M-3 | Low | Supply audit runs on demand only | **Fixed** (ported): periodic audit, `gnb_supply_audit_ok` metric and alert |
| D-4 | Low | Unmergeable tips accumulate; templates have no future-tip guard | Reviewed in the round: no change needed (below) |
| D-5 | Low | Header height is miner-influenced within the parent rule and not monotone along time | Open (documented behaviour) |
| V-3 | Low | `liveness_activation_height()` reads the raw chain-id cell, not `node_chain_id()` | **Fixed** (ported) |
| V-4 | Low | DESIGN-obenblock §5.1 described the relief incorrectly | **Fixed** in the document (ported, SHA-256d wording) |
| M-4 | Info | Documentation and comments disagreed with the code on allocation shares and key policies | Not ported as a change: the texts the finding named were rewritten on this line when the cap was scaled (2026-10-25) and again with the genesis ledger of 2026-12-22. This was not a new search of every comment |
| M-5 | Info | 20-byte key hashes (80-bit collision, 160-bit preimage classically) | Accepted; policy outputs use 32 bytes |
| D-6 | Info | No pruning; `k = 10` is over-provisioned for 30-second blocks; wire `blue_score` is advisory | Accepted |
| V-5 | Info | `scoped_override` test hooks are `pub` in production builds; two notions of height | Accepted |
| K-1 | Info | kHeavyHash rank test uses f64 | **Does not apply**: there is no kHeavyHash code on this line |

## The ports and their tests

Each fix was written against a test that failed on the unfixed code of this
line (commit `23bb550`).

| Fix | Code | Test |
| --- | --- | --- |
| V-1 | `ingress::BlockIngress::handle_block_gated`: the SHA-256d proof before `validate_structure_without_pow` | `node/tests/obb_round6.rs`, `the_proof_of_work_of_a_received_block_is_judged_before_its_body` |
| D-1 | `ingress::unrequested_relief_admission`, `DropReason::UnrequestedStaleRelief`, wired where an unrequested block's parents are all known | unit cases in `ingress.rs` (`unrequested_block_admission` test); `obb_round6.rs`, `an_unrequested_block_cannot_claim_relief_over_stale_parents` (dropped unrequested, accepted when requested) |
| M-1 | `genesis::ledger_statements`, `check_ledger_commitment`, called by `genesis_init::verified_genesis` for ObenBlock | `genesis.rs`, `genesis_text_is_bound_to_the_ledger_constants` (each statement misstated alone is refused by name) |
| M-2 | `Transaction::validate_dust_for` | `consensus_tests.rs`, `dust_threshold_is_exact_and_skips_the_coinbase`; `node/tests/obb_regtest_genesis.rs` (a mined block that is valid in everything else is refused for the zero-value output, by the ingress gate and by `accept_block` itself) |
| M-3 | `storage::utxo_audit::run_periodic_audit`, the timer in `main.rs`, `metrics::set_supply_audit`, alert `ObenBlockSupplyAuditFailed`, monitor alert `SUPPLY_AUDIT_FAILED` | `obb_round6.rs`, `the_supply_audit_is_a_metric` (-1, then 1 with the height, 0 with one unit above the issuance, 1 again at the bound); `deploy/obenblock-monitor/test_obbmon.py` (the alert, and every series an alert rule reads is one the node registers) |
| V-3 | `liveness::liveness_activation_height` | `crates/gnb-crypto/tests/obb_genesis_process_chain.rs` (an ObenBlock process that has not chosen its network gets ObenBlock's liveness height) |

Two notes on M-1 as ported:

- The supply cap is one of the statements, derived from `MAX_SUPPLY_SAT`
  (the reviewed branch checked four statements and not the cap), so the cap
  in the text cannot drift from the constant either.
- It runs for ObenBlock only. GnB's genesis text was mined with the ledger
  of its time and does not state this binary's constants; the test
  `the_gnb_genesis_text_states_the_ledger_it_was_mined_with` records that.
  GnB is not launched from this tree; whether this binary should refuse
  the GnB chain outright is an owner decision.
- The genesis ledger changed after the port (owner decision, 2026-12-22:
  18% carry-over, 10% founder on the key `obb1qe986…2073`, 72% mined, no
  team allocation), and M-1 changed with it. The statements are now six:
  the snapshot hash, the conversion, the founder allocation, the key hash
  of the founder key, the mined allocation and the cap. The text states
  the founder key by its key hash instead of the SHA3-256 of a keys file,
  and a text that grants a team allocation is refused for that alone. The
  founder public key in the tree is checked against the same key hash
  (`vesting::parse_spec`), so the text, the constant and the key cannot
  drift apart. The test also refuses the text of the ledger of 2026-10-25
  by name.

## Verified correct (by the review, on the reviewed tree)

- Coinbase value: subsidy by height, slow start (5,760 blocks), fees,
  witness-pool split; no path pays more than `subsidy + fees`.
- Cap arithmetic of the reviewed tree (12,500,000 OBB: 9,000,000 mined,
  1,000,000 carry-over, 1,250,000 team, 1,250,000 founder); the slow-start
  shortfall is not re-minted. This line's allocations were not read by the
  review; their sum is asserted at compile time and by the tests of
  `core/tokenomics.rs`. (The split of this line since 2026-12-22, 720,000
  mined, 180,000 carry-over and 100,000 founder with no team allocation,
  was not read by the review either.)
- Genesis ledger: written in one atomic batch; snapshot hash and vesting
  hash checked before any write; conversion with deterministic rounding.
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

### V-1 Proof of work checked late (Medium), fixed

`ingress.rs` ran `validate_structure_without_pow` (Merkle root over the
whole body) before the proof of work, a deliberate order for GnB-SMH (64
MiB per evaluation). Under a header-only proof that costs microseconds,
the order let any peer make the node hash megabytes for free. The finding
was written for kHeavyHash; it holds unchanged for SHA-256d, whose proof is
one double SHA-256 of the 80-byte header. The node now checks the SHA-256d
proof first; GnB keeps its order.

### V-2 Launch window (Medium)

The mainnet pow limit `0x1d00ffff` is far easier than the launch bits
(`0x19009d69`, 1 EH/s) and `MIN_CHAIN_WORK` is necessarily 0 before the
first block. Until a release pins a minimum chain work and a checkpoint, a
new node can be fed a long low-work chain during initial sync (it will
reorganise to the real one once it sees it, but pays the cost). Procedure:
ship a point release with `MIN_CHAIN_WORK` and a checkpoint within the
first day (`tools/release/min_chain_work.py`), and again after the slow
start.

### M-1 Genesis text and ledger (Medium), fixed

The genesis block id commits to the coinbase text. The text states the
carry-over snapshot hash, the vesting hash, the conversion and the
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

See OBIP-16. The ordering is a BlockDAG's; the ledger is the selected
chain's. Not a defect against the current specification.

### P-2 Launch hashrate (Medium, parameter)

On this line `LAUNCH_HASHRATE_HPS = 10^18` (1 EH/s of SHA-256d). If less
hashrate is present at launch, stall relief sets the pace until ASERT
(2-hour half-life) has followed; if more is present, blocks come faster
than 30 seconds until ASERT catches up, and the slow start limits what that
early period mints. The owner should set this value from the hashrate
actually committed for launch day; changing it changes the launch bits and
with them the mainnet genesis, which is not mined yet.

### M-2 Zero-value outputs (Low)

`core/mod.rs` accepted an output of value 0 (relay policy refuses it, a
miner can include it). Each is a permanent UTXO entry for the price of its
bytes. Recommendation: a consensus minimum at the next hard fork.

Status: fixed before genesis, so no fork is needed. On ObenBlock a
non-coinbase transaction with an output of value 0 is invalid
(`Transaction::validate_dust_for`, error `zero-value output`); GnB's rule
is unchanged. Coinbase outputs are not covered: their number is bounded by
consensus (one miner output and at most 16 witness-share outputs). The
genesis blocks are not affected: a genesis has a coinbase only.

### M-3 Supply audit on demand (Low)

The UTXO-sum audit ran from RPC/CLI only. Recommendation: run it at each
checkpoint interval and export the result as a metric.

Status: fixed. The node audits the UTXO sum against the emission schedule
10 minutes after start and every 6 hours, and exports
`gnb_supply_audit_ok` (1, 0, or -1 before the first run) and
`gnb_supply_audit_height`. A failure is logged and alerted on
(`ObenBlockSupplyAuditFailed` in the Prometheus rules,
`SUPPLY_AUDIT_FAILED` in `obbmon.py`); it does not stop the node.

### D-4, D-5, V-3, V-5, D-6, M-5

- D-4: a tip that can no longer be merged (outside every new block's
  merge bound) stays in the tip set; template building filters it each
  time. Templates do not refuse a parent stamped in the node's future
  beyond the consensus bound for the new block. Reviewed again in the
  round: the template's time is `max(now, latest parent time)`, so the
  block it describes is valid wherever its parent was; no change.
- D-5: `height = max(parent heights) + 1` lets a miner pick, within the
  parent rules, between adjacent heights, hence between adjacent subsidy
  and timelock heights. Bounded by one block's difference.
- V-3: `liveness_activation_height()` fell back to GnB's value when the
  chain id cell was unset, while `node_chain_id()` falls back to the
  process chain's mainnet. The node sets the cell before any use; library
  users that do not could compute GnB's liveness rule on ObenBlock.
  Fixed: it now reads `node_chain_id()`.
- V-5, D-6, M-5: as in the table.

## Not ported, and why

- The kHeavyHash proof of work, its 88-byte header with 64-bit time and
  nonce, its vectors and CPU miner (OBIP-14); the Kaspa-dialect stratum
  bridge (OBIP-15); the removal of the built-in Stratum V1/V2 servers and
  of secp256k1; the launch bits for 1 TH/s; the site and launch-kit texts
  about kHeavyHash. Reason: owner decision of 2026-12-22, SHA-256d is kept.
  The work exists on the branch named above.
- P-1 and K-1 are findings about that code and have no object here.

## Not done

- OBIP-16 (merge-set ledger) and OBIP-17 §1 and §2 (consensus):
  specifications only, both drafts.
- V-2: the release procedure is written, not exercised.
- Mainnet genesis: a launch placeholder; it is mined at launch
  (`docs/OBENBLOCK-GENESIS.md`).
- A review of what round 6 did not read (list at the top).
- Any test on mining hardware or on a multi-host network.
