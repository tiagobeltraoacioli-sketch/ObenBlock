# ObenBlock: activation of consensus changes by the network

Status: design and Python reference, 2026-12-22. **Not implemented in Rust.**
It is base code: it must exist at the genesis, because a later OBIP can only
use a mechanism that every node already has. Two independent reviewers read
this document before any Rust is written (section 14).

Reference: `reference/obb_activation.py`, vectors
`reference/obb_activation_vectors.json`, tests
`reference/obb_activation_test.py` (44 tests). Process: `docs/obip/obip-0001.md`.
Plain summary for everyone: `docs/GOVERNANCE.md`.

## 1. What is decided

Owner principle, 2026-12-22 (translated): "future modifications in the BIP
model and without alteration by the founder, decentralized and open source
model". For the protocol this means: after the genesis a consensus rule
changes only when the network activates an OBIP. No founder, release
publisher, key holder or service operator can change a rule, the ledger, the
witness set or finality alone.

| Topic | Decision |
| --- | --- |
| Who activates | miners **and** witnesses, over the same windows; neither side alone |
| Miner signal | a fixed 4-byte field in the coinbase commitment; the 80-byte header is not touched |
| Witness signal | a 4-byte field in the statement each witness signs once per epoch with the key that holds its weight |
| Miner threshold | strictly more than 1/2 of the window's blue blocks |
| Witness threshold | strictly more than 2/3 of the witness weight, summed over the window's epochs (the PoCI quorum) |
| Finality | a window counts only when its whole tally lies below a finalized checkpoint |
| Window | 56 epochs (14 days at 30 s blocks); decided 2 epochs after it ends |
| Quiet time | no window counts before epoch 224 (56 days: two share windows) |
| States | defined, started, locked in, active, failed |
| Delay | at least one window (14 days) between the lock-in decision and activation, at an epoch opening |
| Timeout | a deployment that does not lock in by its timeout has failed; nothing is forced |
| Nodes that do not know a rule | the rule set is named in every configuration id; such a node stops at the activation and says why |
| Privileged keys | none |

## 2. Where the signals live

### 2.1 The constraint

ObenBlock is mined by stock SHA-256d ASIC firmware. The header is Bitcoin's
80 bytes. `OBB_BLOCK_VERSION = 0x2000_0000` (`core/pow_scheme.rs`), and
firmware rolls header version bits 13 to 28 (BIP 320, mask `0x1fffe000`).
`gnb_smh::sha256d::version_ok` requires every other version bit (0 to 12, 29
to 31) to equal `OBB_BLOCK_VERSION`: today a block with any low bit set is
invalid.

### 2.2 The options

| Place | For | Against |
| --- | --- | --- |
| Header version bits 0 to 12 (BIP 9 style) | visible in the header; Bitcoin has signalled this way through the same firmware | needs `version_ok` relaxed, and with it the proof-of-work path, both Stratum servers, the external Stratum bridge and the share rule: the code with hardware evidence behind it. 13 bits. A pool or a rental marketplace that rewrites the version breaks signalling silently |
| Bits 13 to 28 | none | firmware rolls them; they carry no intent |
| **A field in the coinbase commitment** | the coinbase is built by whoever builds the block template, which is the party that chooses the rules of the block; firmware never sees it; fixed width; costs 4 bytes | not in the header: a header-only client needs the coinbase and its Merkle branch to read it |
| A field in the witness vote | witnesses sign it with their own key | says nothing about current hash power |

### 2.3 Decision

- **Miner signal: `signal`, 4 bytes little-endian, a fixed field of the
  coinbase commitment** (the block of fixed-width fields at the start of the
  coinbase `script_sig`, `docs/CONSENSUS.md`, "Coinbase commitment"). The
  coinbase txid covers it, so the block id and the proof of work cover it.
- **Witness signal: `signal`, 4 bytes little-endian, in a message the
  witness signs with the key that owns the weight**: the epoch statement of
  the confirmations design (one per witness and epoch, signed by the hybrid
  KES key, included in a block of that epoch). Not in the fast confirmation
  votes: those are signed by a short-lived delegated key, and consent to a
  rule change comes from the key that holds the weight. If the genesis had
  no epoch statement, the carrier would be the PoCI vote; the tally rule of
  section 4 is written for either ("signed signal message").
- **The header rule stays exactly as it is.** Version bits 0 to 12 stay
  pinned. Nothing in this mechanism reads the header version.
- **Every value of both fields is valid, from the genesis.** A node counts
  all 32 bits whether or not it knows a deployment for them. A field that
  refused unknown bits would need a rule change to be used, which is the
  problem this mechanism exists to solve.

Bit `b` set means: the software that built this block (or signed this vote)
implements the deployment that reads bit `b` in this window, and its
operator did not decline it.

### 2.4 Interface with the genesis format

The confirmations design (branch `obenblock/confirmations-design-20261222`,
read at its commit `0520fd8`, `reference/obb_confirm_reference.py`) revises
the coinbase commitment and adds the epoch statement. It already has both
fields this mechanism needs:

| Field there | Where | Use here |
| --- | --- | --- |
| `activation_signal`, `u32le` | offset 192 of the 196-byte coinbase commitment (ledger extension `OBB-LG01`) | the miner signal |
| `activation_signal`, `u32le` | the epoch statement, inside `stmt_msg` (signed by the KES leaf of the epoch) and in its wire form | the witness signal. A statement is valid only in a block of its own epoch, and two different statements of one key for one epoch are evidence of a fault |

What this document asks of that design, and it is **not** yet agreed:

1. **Drop "reserved: must be 0 until an OBIP defines it".** At `0520fd8` a
   non-zero `activation_signal` in the coinbase is a decode error. A field
   that refuses non-zero values can only be put to use by a consensus change,
   and the only way to activate a consensus change would be that field. From
   the genesis every value must be valid in both places and be read by the
   tally of section 4.
2. The configuration id commits to `rules_id` (section 7):
   `config_id = H(... ‖ params_digest ‖ rules_id)`. That design uses the PoCI
   configuration unchanged, so this is one added input to the PoCI
   configuration preimage at the genesis.
3. Each block's state exposes the finalized checkpoint of the firm tier (it
   does: `conf_commitment` carries it).

The tally reads nothing else.

## 3. Windows and heights

`height` is a block's DAG height: its selected parent's height + 1
(`docs/CONSENSUS.md`). A selected chain has exactly one block per height.
`L = epoch_len` (720 on mainnet), `opening(e) = e * L`, `P = period_epochs`
(56), `S = settle_epochs` (2).

| Term | Definition | Mainnet |
| --- | --- | --- |
| window `w` | epochs `w*P` to `(w+1)*P - 1` | 40,320 heights, 14 days |
| vote cutoff of `w` | `opening((w+1)*P + 1)`: a vote for an epoch of `w` counts when included below this height | 6 hours after the window |
| decision height `D_w` | `opening((w+1)*P + S)`: states change here | 12 hours after the window |

Why two epochs. A vote is included at most `vote_ttl` blocks above its
target, so every vote for the window's last epoch is in a block below the
cutoff (test `test_late_votes_fit_below_the_cutoff`, for the base's
720/60/720 and 20/5/20 clocks). The second epoch lets the checkpoint at the
cutoff become final in ordinary operation (a checkpoint is finalized within a
few slots of 60 blocks).

## 4. The tally of a window

Everything is read from the past of the selected-chain block at height
`D_w - 1`.

**Miners.** The blue blocks of the window are the selected-chain blocks whose
height is in the window, plus the blocks whose height is in the window that
the selected chain merged as blue (GHOSTDAG).

```text
miner_total       = number of blue blocks of the window        (at least P*L)
miner_yes[b]      = those whose coinbase signal has bit b
miners pass b    <=>  2 * miner_yes[b] > miner_total
```

Blue blocks, not only the selected chain: a miner that withholds blocks to
win the selection gets more than its share of the selected chain; its share
of the blue blocks stays its share of the work.

**Witnesses.** For each epoch `e` of the window, `C_e` is the configuration
in force (frozen weights, `docs/DESIGN-obenblock-poci.md` §2). A signed
signal message ("vote" below and in the reference: the epoch statement, or a
PoCI vote where no statement exists) is counted for `e` when it is for epoch
`e` (the statement's epoch, or the vote's target), its signer is in `C_e`,
and it is included at or above `opening(e)` and below the window's vote
cutoff. With the epoch statement there is one per witness and epoch, included
inside the epoch itself.

```text
witness w signals b in e  <=>  w has at least one counted vote for e,
                               and EVERY counted vote of w for e has bit b
witness_yes[b]    = sum over e of the weight in C_e of the witnesses that signal b in e
witness_total     = sum over e of total(C_e)
witnesses pass b <=>  3 * witness_yes[b] > 2 * witness_total      (poci::quorum)
```

A witness that signals a bit in one counted message of an epoch and not in
another (two PoCI votes, or two conflicting statements, which are a fault)
does not count for that bit in that epoch. A witness that did not vote counts
against. With no configuration in force (`witness_total = 0`, the epochs
before the witness layer starts) nothing passes.

The sum over the window, not every epoch separately: one epoch of censored
votes then costs one epoch's weight and does not void fourteen days.

**Finality.** `final_ok(w)`: in the state of the selected-chain block at
height `D_w - 1`, the finalized checkpoint is at or above the vote cutoff of
`w`. Then every block and every vote the tally read is below a finalized
checkpoint, and every node that follows finality computes the same tally and
keeps it. If finality is stalled at `D_w`, the window does not count.

```text
window w passes for bit b  <=>  miners pass b  AND  witnesses pass b  AND  final_ok(w)
```

## 5. Deployments

A deployment is one consensus change. Its parameters are written in the
Activation section of its OBIP and compiled into the node's deployment
table:

| Field | Meaning | Bounds (fixed at genesis) |
| --- | --- | --- |
| `obip` | the OBIP that specifies the change | 2 or more |
| `name` | lower-case ASCII, digits, `-` | 1 to 32 bytes, unique in a table |
| `bit` | signal bit | 0 to 31 |
| `start` | first window that counts | at least `quiet_periods` = 4 (epoch 224) |
| `timeout` | first window that no longer counts | `start + 4` to `start + 52` (56 days to 2 years) |
| `delay` | windows between the lock-in decision and activation | 1 to 26 (14 days to 1 year) |

`deployment_id = tagged("OBB/activation/deployment", chain_id ‖ obip ‖ bit ‖
start ‖ timeout ‖ delay ‖ len(name) ‖ name)`: every field that changes the
behaviour. Two deployments may use one bit when the later starts at least
one window after the earlier one's timeout.

The thresholds, the window, the settling time, the quiet time and these
bounds are the same for every deployment. An OBIP cannot ask for an easier
threshold for itself. They are consensus rules; changing them is a consensus
change that goes through the mechanism as it stands.

Window `w` counts for a deployment when `start <= w < timeout`.

## 6. States

```text
                  first counting window
                  about to begin              a counting window passes         delay windows later
   DEFINED  ───────────────────►  STARTED  ─────────────────────►  LOCKED_IN  ───────────────►  ACTIVE
                                     │
                                     │  the last counting window is decided without a pass
                                     ▼
                                  FAILED
```

The state in force from `D_w`, from the state before it and the tally of `w`
(`next_state` in the reference):

| Before | Condition at `D_w` | After |
| --- | --- | --- |
| ACTIVE, FAILED | any | unchanged (terminal) |
| LOCKED_IN (at window `k`) | `w >= k + delay` | ACTIVE |
| LOCKED_IN | otherwise | LOCKED_IN |
| DEFINED, STARTED | `start <= w < timeout` and window `w` passes for the bit | LOCKED_IN at `w` |
| DEFINED, STARTED | else `w + 1 >= timeout` | FAILED |
| DEFINED, STARTED | else `w + 2 >= start` | STARTED |
| DEFINED, STARTED | else | DEFINED |

- Lock-in is checked before the timeout, so the last counting window can
  lock in.
- STARTED is announced before the first counting window begins (`D_{start-2}`
  is below `opening(start * P)`); it is information for operators. What
  counts is the window index, never the STARTED label.
- **Activation height** `= D_{k + delay} = opening((k + delay + 1) * P + S)`:
  an epoch opening, at least 14 days after the lock-in decision. The rules of
  the deployment apply to every block at or above it.
- Lock-in cannot be undone, and ACTIVE is final. A failed deployment stays
  failed; a new attempt is a new deployment (new name and dates, in a new
  release that nodes choose to run).
- There is no forced activation at the timeout (section 9.3).

Earliest possible activation of anything: start 4, lock-in at window 4,
delay 1: height `(6*56 + 2) * 720`, epoch 338, 84.5 days after the genesis.

## 7. What activation does, and nodes that do not know a rule

```text
rules_id = tagged("OBB/activation/rules", chain_id ‖ u32le(n) ‖ id_1 ‖ ... ‖ id_n)
           over the ids of the ACTIVE deployments, sorted
```

The configuration id of every epoch commits to the `rules_id` in force at the
epoch's opening. Votes name the configuration id, and at the base a block
that carries a vote whose signature does not verify under the node's own
configuration id is invalid (`core/powit.rs`, "invalid attestation
signature"). So:

- `rules_id` changes exactly at an activation height, which is an epoch
  opening: the rule set is constant within an epoch, and the change enters
  through the ordinary PoCI handoff.
- Votes cast under different rule sets never add up to a quorum.
- **A node whose software does not contain an activated deployment computes
  another configuration id. From the activation it finds the network's
  blocks with votes invalid and stops there.** It does not follow rules it
  cannot check, and it does not split silently. It must report the reason:
  it has counted all 32 bits all along (`unknown_bits` in the reference), so
  it knows that a bit no deployment of its table reads passed in window `k`,
  and it says so from `D_k` on: "an unknown change may have locked in on bit
  b; this software may stop at height H at the earliest". It refuses no block
  for that, and treats no peer as faulty.
- A node that knows the deployment but whose operator rejects the change has
  one honest option: run software without it. If such nodes hold more than
  one third of the witness weight the others cannot finalize either; that is
  a split of the network, in the open, not a silent override.

Nodes below the activation are not affected: a deployment in DEFINED, STARTED
or LOCKED_IN changes no rule and no identifier.

## 8. The constants, and why

| Constant | Value | Why |
| --- | --- | --- |
| Miner threshold | > 1/2 | The witness side is the guard against rented hash. A higher miner threshold would not add safety against a hash renter; it would make the veto cheaper (at 90%, a tenth of the hash blocks every change). At 1/2 a veto costs as much as a pass |
| Witness threshold | > 2/3 | The weight that can finalize. A change activated by less could not be finalized by the witnesses that agreed to it |
| Window | 56 epochs | Fourteen days of sustained agreement. A burst of rented hash for a day moves nothing |
| Settling | 2 epochs | Late votes, then finality of the cutoff (section 3) |
| Quiet time | 4 windows = 224 epochs | Twice the 112-epoch share window: when the first window that can count opens, no unit of witness weight comes from shares mined in the first 112 epochs of the chain |
| Minimum delay | 1 window | Fourteen days for every operator to upgrade or to decide to leave, with the lock-in visible on chain |
| Life | 4 to 52 windows | At least four chances; at most two years of a reserved bit |

Wall-clock drift: windows are heights. With `k` times the hash power ASERT
runs the chain ahead of schedule by about `2 h * log2(k)` (half-life
`ASERT_HALFLIFE_SECS` = 2 hours): ten times the hash shortens a 14-day window
by about 7 hours.

## 9. Capture analysis

Witness weight is earned by proof-of-work shares over 112 epochs and grows by
at most 1/64 per epoch (`docs/DESIGN-obenblock.md` §6.3). The figures below
come from `reference/obb_growth_cap.py` (`flood_scenario`: honest miners at
steady state, then a renter with `k` times their hash on new keys) and are
asserted in `obb_activation_test.py`, class `Capture`. They hold for the cap
of the base; a slower cap (the confirmations design is studying W/128 and
W/256) lengthens them.

### 9.1 What each party can do

| Party | Activate a change | Block a change (veto) |
| --- | --- | --- |
| Renter with 51% of the hash, no weight | **No.** Passes the miner side. Its weight tends to its hash share, which stays below 2/3 (measured with exactly half of the hash: more than 1/3 after 57 epochs, 14.25 days; never more than 1/2) | Yes, on the miner side, by holding half of the blocks in **every** counting window until the timeout; after about 14 days also on the witness side |
| Renter with two thirds of the hash | **No.** Its weight tends to exactly 2/3 and the threshold is strict | Yes |
| Renter with 90% of the hash | **Not for weeks.** More than 1/3 of the weight after 27 epochs (6.75 days), more than 2/3 after 71 (17.75 days). Earliest window it carries alone begins at epoch 42 of the rental; earliest lock-in decision after 99 epochs (24.75 days) of continuous rental at nine times everyone else's hash; activation 14 days later (38.75 days). Then: yes, see 9.2 | Yes |
| Witnesses with more than 1/3 of the weight | No | Yes (and they can already stall finality) |
| Witnesses with more than 2/3 of the weight, without half of the hash | **No.** The miner side fails | Yes |
| More than 1/2 of the blue blocks **and** more than 2/3 of the weight, for a full window | Yes: under this mechanism that is the network | Yes |
| The founder | Nothing more than any other miner or witness. No key of his is read by any rule | the same |
| Whoever publishes the software | **No.** A release can add a definition; a definition activates nothing | It can omit a definition from its own release; anyone else can publish one |

### 9.2 Both together, held by one party

A party that holds more than half of the hash and more than two thirds of
the weight for the 14 days of a window activates any deployment that is in
its counting windows. Three things bound the damage, and none of them is a
guarantee:

1. It can only switch on a change that node operators already run as a
   **defined** deployment: reviewed, merged and shipped as an OBIP, between
   its start and its timeout. It cannot write a new rule.
2. It takes weeks and is visible on chain the whole time (weights in
   `getpowitinfo`, signals in every coinbase and vote), and the activation is
   at least 14 days after the lock-in.
3. Such a party already controls finality and block production. The
   activation mechanism gives it nothing it did not have.

A chain in which one party holds that position is centralised in fact,
whatever the rules say. The mechanism makes that visible; it cannot prevent
it.

### 9.3 The veto

A hash majority, or more than a third of the weight, can refuse every change
for as long as it holds that position. That is the safe direction: the rules
stay what they were. It is also a real cost: a fix that most of the network
wants can be held up. Not adopted, on purpose:

- **Forced activation at the timeout** (BIP 8 with `lockinontimeout`). It is
  a height written in a release that activates whatever the signals say: the
  thing the principle removes.
- **A lower threshold on a second attempt.** Thresholds chosen by the
  proposal are thresholds chosen by the proposer.

The veto-holder must win every counting window; those who want the change
need one.

### 9.4 The launch

In the first weeks the chain has few miners, and the first configuration is
whoever mined the first epochs (`docs/DESIGN-obenblock-poci.md` §9). The
quiet time keeps every window before epoch 224 from counting, so nothing can
activate before day 84.5. If the hash and the weight are still in one
party's hands after that, 9.2 applies to that party, founder or not.

## 10. What remains, stated plainly

- **Nodes run the software they choose.** Nothing in a protocol can stop a
  group of operators from running software with other rules from a height
  they agree on. That is a fork of the network made in the open, by those who
  run it, and it is the last defence against a captured activation as much
  as the way around a veto. This mechanism does not prevent it and does not
  claim to.
- **Activation only switches on rules the software already implements.** The
  signals choose when and whether, never what. What a deployment does is
  decided by the code that node operators install, which is why the review
  rules of OBIP-1 and independent release attestations
  (`docs/GOVERNANCE.md`) matter as much as the thresholds.
- **There is no fast path.** The quickest change takes a full window, the
  settling time and the delay: about 28.5 days from the start of its first
  counting window. A consensus bug that must be fixed in hours is fixed the
  way Bitcoin fixed its own: operators choose to run corrected software, in
  public, and the change is written up as an OBIP afterwards. Nobody has a
  key that does it for them.
- **Concentration is not solved by rules.** See 9.2 and 9.4.

## 11. Existing gates and parameters

- The gates of the base that are 0 on ObenBlock (hardening, second hardening,
  liveness, exact coloring, PoWit and the witness commitment from height 0,
  PoCI) are part of the genesis rules. They are not deployments.
- The gates that are `NEVER` on mainnet at `23bb550` (suite 0x0004, the
  256-bit address form, the hash-based witness signature and the sunset of
  the legacy witness key) cannot keep their present form, "a height constant
  that a later release sets". Each becomes either a genesis rule or a
  deployment. The recommendation per gate is in the report
  (`OB-GOVERNANCE.md`, section 5).
- The PoCI parameters (`PociParams`, `params_digest`) and the constants of
  this mechanism are consensus rules like any other.
- Not consensus, so outside this mechanism: the transport handshake version a
  node offers, mempool policy, the minimum chain work, and everything a node
  operator sets locally.

## 12. Implementation packages (not done)

| Package | Files | Tests |
| --- | --- | --- |
| ACT-1 core | new `crates/gnb-crypto/src/core/activation_obip.rs`: parameters, `Deployment`, table checks, tally, state machine, `rules_id`; pure functions | `crates/gnb-crypto/tests/obb_activation_vectors.rs` reproduces `reference/obb_activation_vectors.json` byte for byte; the exhaustive pattern test and the random-timeline invariants of the reference, ported |
| ACT-2 formats | the two `activation_signal` fields of the confirmations format, with every value valid: coinbase commitment (`core/pow_scheme.rs`, `core/block_rules.rs`, `node/src/template.rs`, built-in Stratum V1/V2 job builders, `tools/obenblock-stratum`) and epoch statement (the confirmations implementation); `rules_id` in the configuration id (`core/powit/poci.rs`); `reference/obb_confirm_reference.py`, `reference/poci_reference.py` and their vectors | every value of the signal is valid in both places; a statement with an altered signal fails its signature; a block whose commitment omits the field is invalid; the Stratum end-to-end tests still pass with a non-zero signal; configuration ids differ exactly when `rules_id` differs |
| ACT-3 node | per-window tallies and per-deployment state stored with the chain and rebuilt on a reorganisation; RPC `getdeployments`; `--signal-decline <name>`; witness duty and templates set `default_signal`; warning and metric for unknown bits | reorganisation across a decision height; restart inside every state; a node without the deployment stops at the activation with the stated reason; a tally read from blocks equals the stored one |
| ACT-4 gates | `core/activation_suite4.rs`, `core/address256_activation.rs`, `core/activation_kes_hash.rs`: the ObenBlock height becomes "genesis" or "the activation height of deployment X"; the combined rule in `validate_tx_inputs` reads the same source | one test lists every gate of the tree and fails when an ObenBlock gate is neither 0 nor driven by a deployment (the gate table owed since the December integration); the cross-package test of the December merge |
| ACT-5 rehearsal | regtest scenario on the 4-epoch window; partition simulator (`reference/sim/`) with signals | miners only: no lock-in; witnesses only: no lock-in; both: locked in, then active at the computed height; finality stalled at the decision: the window does not count; a split of witnesses across two rule sets finalizes on neither side below 2/3 |

## 13. Choices made here, for external review

1. Coinbase field instead of header version bits (2.2).
2. Blue blocks instead of the selected chain only (section 4); counted by
   number, not by work.
3. Witness weight summed over the window instead of a quorum in every epoch.
4. The "every counted vote agrees" rule for a witness within an epoch.
5. `final_ok` as a condition of counting, and the two settling epochs.
6. Miner threshold at 1/2 (section 8). The alternative is 2/3 on both sides.
7. Lock-in that cannot be undone, with no brake during the delay. An
   alternative not adopted: a second bit by which more than 1/3 of the weight
   cancels a lock-in during the delay; it would hand a veto to the same third
   that already has one before lock-in.
8. `rules_id` in the configuration id, which makes every activation a stop
   for nodes without the deployment (no "soft fork" that old nodes follow
   without checking).
9. The quiet time of 224 epochs and the 14-day minimum delay.
10. The epoch statement, signed by the key that holds the weight, as the
    carrier; never the fast confirmation vote. With the statement included
    inside its own epoch, the vote cutoff has one epoch of slack: the settling
    time could be one epoch instead of two. Kept at two here.

## 14. Not done / not proven

- **No Rust.** Nothing here is implemented in the node. The packages of
  section 12 are a plan.
- **Not reviewed.** No one but the author has read this document or the
  reference. The base's review rule (two independent reviewers before
  implementation) applies.
- **Coordinated with the confirmations design by reading its reference
  (`0520fd8`), not by agreement.** The two fields exist there. The request
  of section 2.4 (every value valid from the genesis, `rules_id` in the
  configuration id) is open and contradicts that reference as committed. Its
  design document was not committed when this was written. If that design
  changes the statement's inclusion rule or the growth cap, sections 3, 4
  and 9 must be re-derived (the settling time from the inclusion bound, the
  capture figures from the cap).
- **The capture figures are a model.** `flood_scenario` assumes honest miners
  at a steady state who keep mining, and a renter on new keys. It does not
  model honest miners leaving, a renter who buys existing witness keys, or
  the price of the hash.
- **Selfish selection is argued, not measured.** The reason for counting
  blue blocks (section 4) is not backed by a simulation on this DAG.
- **The stop of a node without the deployment** (section 7) relies on the
  base rule that a vote failing its signature invalidates the block; that
  rule was read in the code at `23bb550`, not exercised with two rule sets.
- **No regtest rehearsal and no partition simulation** with signals.
- **Whether a header-only client needs the signals** was not studied; with
  `rules_id` in the configuration id a finality certificate already names
  the rule set.
