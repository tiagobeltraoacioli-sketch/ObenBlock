# ObenBlock: activation of consensus changes by the network

Status: design and Python reference, 2026-12-22, **revised the same day after
the first independent review** (`REVIEW-B-design-surface.md`, verdict
"implementation should not start as written"; findings A-1 to A-7 and N-1).
**Not implemented in Rust. The revision itself has not been reviewed**
(section 14). It is base code: it must exist at the genesis, because a later
OBIP can only use a mechanism that every node already has.

Also on 2026-12-22 the coordinator ruled on the point the revision had left
open: the id of a deployment binds what the deployment specifies, through a
mandatory `spec_hash` (section 5.1). That change is in the reference and is
not reviewed either.

And later the same day the coordinator closed the point that decision left
open: the tag of a deployment is its whole id, 32 bytes, and the signal
field is 64 bytes. A 16-byte tag left about 2^64 tries to the author of two
definitions; the price of closing it is 32 bytes a block, paid once, before
a genesis after which this layout changes only through the mechanism itself.
Section 2.4 lists every number that moved, section 2.5 every limit that
reads the coinbase. Not reviewed.

Reference: `reference/obb_activation.py`, vectors
`reference/obb_activation_vectors.json` (format v5), tests
`reference/obb_activation_test.py` (108 tests; class `ReviewB` holds the
reviewer's twelve boundary checks, class `SpecHash` the eight on the
specification hash, class `FullTag` the seven on the whole-id tag). Process:
`docs/obip/obip-0001.md`.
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
| What a signal says | it names deployments, each by its tag: the whole 32-byte id of its definition (its dates and the hash of what it specifies); never a free bit, never a truncated hash |
| Miner signal | a fixed 64-byte field in the coinbase commitment (two tags); the 80-byte header is not touched |
| Witness signal | the same 64-byte field in the statement each witness signs once per epoch with the key that holds its weight |
| Default | **no signal.** An operator opts in to a definition, by its name and its tag. Installing software signals nothing, and an opt-in never moves to another definition |
| Miner threshold | strictly more than 1/2 of the window's blue blocks |
| Witness threshold | strictly more than 2/3 of the witness weight, summed over the window's epochs (the PoCI quorum), with the weights of the configuration PoCI derives for each epoch |
| Finality | a window is decided only when everything its tally reads is below a finalized checkpoint; a stalled window waits, it is not dropped |
| Window | 56 epochs (14 days at 30 s blocks); decided 2 epochs after it ends, later if finality is behind |
| Quiet time | no window counts before epoch 224 (56 days: two share windows) |
| States | defined, started, locked in, active, failed |
| Delay | at least one window (14 days) between the lock-in decision and activation, at an epoch opening |
| Timeout | a deployment whose last counting window is decided without a pass has failed; nothing is forced |
| Rule set | every block commits to the rule set of its own height and every vote signs the rule set of the block it votes for; the configuration id does not carry it |
| Nodes that do not know a rule | such a node refuses every block from the earliest height the change could activate, by rule, and says why, until its operator installs the change or tells the node in so many words to go on without it |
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
| Header version bits 0 to 12 (BIP 9 style) | visible in the header; Bitcoin has signalled this way through the same firmware | needs `version_ok` relaxed, and with it the proof-of-work path, both Stratum servers, the external Stratum bridge and the share rule: the code with hardware evidence behind it. 13 bare bits, which cannot name a definition (2.3). A pool or a rental marketplace that rewrites the version breaks signalling silently |
| Bits 13 to 28 | none | firmware rolls them; they carry no intent |
| **A field in the coinbase commitment** | the coinbase is built by whoever builds the block template, which is the party that chooses the rules of the block; firmware never sees it; fixed width; costs 64 bytes a block | not in the header: a header-only client needs the coinbase and its Merkle branch to read it |
| A field in the witness vote | witnesses sign it with their own key | says nothing about current hash power |

### 2.3 Decision

- **Miner signal: `activation_signal`, 64 bytes, a fixed field of the
  coinbase commitment** (the block of fixed-width fields at the start of the
  coinbase `script_sig`, `docs/CONSENSUS.md`, "Coinbase commitment"). The
  coinbase txid covers it, so the block id and the proof of work cover it.
  It is the signal of whoever builds the block template: a solo miner, or a
  pool for all the hash that points at it. A hasher, and rented hash, signal
  what their pool signals. "Miners" below means template builders weighted
  by the blocks they find.
- **Witness signal: `activation_signal`, 64 bytes, in the epoch statement**
  of the confirmations design (one per witness and epoch, signed by the
  hybrid KES key that owns the weight, valid only in a block of that epoch).
  Not in the fast confirmation votes: those are signed by a short-lived
  delegated key, and consent to a rule change comes from the key that holds
  the weight. The statement is the only carrier.
- **What the field holds.** Two slots of 32 bytes. A slot is empty (32 zero
  bytes) or holds a **tag**: a whole `deployment_id` (section 5), the
  tagged hash with nothing cut off. The field names the set of its
  non-empty slots, and a slot names a deployment only when all 32 bytes are
  equal: agreement in the first 16 bytes, or in 31, is no match anywhere
  (class `FullTag`). Order means
  nothing and the same tag twice names it once. A node writes its tags in
  ascending order, empty slots last (the vectors pin that; no rule checks
  it).
- **The header rule stays exactly as it is.** Version bits 0 to 12 stay
  pinned. Nothing in this mechanism reads the header version.
- **Every value of both fields is valid, from the genesis.** A node counts
  every tag whether or not a deployment of its table has it. A field that
  refused unknown values would need a rule change to be used, which is the
  problem this mechanism exists to solve.
- **The default is no signal.** A node writes 64 zero bytes in its templates
  and in its statements unless its operator has opted in to a definition:
  the name of a deployment together with its tag (`--signal <name>:<tag>`,
  once per deployment; the tag is the whole 32 bytes, 64 lower-case
  hexadecimal characters, and a bare name, a prefix or any shorter form is
  refused: `parse_opt_in`). If the software later
  carries that name under another tag, because a date or the specification
  changed, the node signals nothing for it and says so: an opt-in never
  moves to another definition (reference `pinned_opt_ins`). By name alone, a
  release that redefined a deployment would collect the signals of every
  operator who had opted in to the old one. Installing a release, for a
  security fix or for any other reason, signals nothing: a release can carry
  a definition, it cannot cast the votes of the people who install it
  (review A-5). A tag in a field means: the operator of the software that
  built this template, or signed this statement, asked it to signal for that
  deployment.
- **How an operator checks 64 characters: the node does it.** The opt-in
  string is taken from where the operator read the proposal, not from the
  node: an OBIP with parameters prints it; for a text proposal the operator
  recomputes it from the file (5.1) or takes it from the announcement of
  the proposal's authors. The node compares it, all 32 bytes, with the tag
  of its own table entry. Equal: the software carries the definition the
  operator read. Not equal: the node refuses the opt-in and prints both
  tags and both `spec_hash` values. So nobody has to compare two long
  strings by eye, and nothing shorter than the whole tag is ever accepted.
  For the moments when a person does look (a tag read over a call, a
  screenshot, a printed proposal), every place that shows a tag shows it in
  eight groups of eight characters with its **check word** beside it: two
  five-letter words, such as `gutir-hufaj`, made from 32 bits of
  `tagged("OBB/activation/eye", tag)` in the proquint encoding (reference
  `eye_word`; vectors, section `tags`). A wrong or shortened tag shows
  another word. The check word is for the eye only. It is 32 bits, and two
  tags with the same word are found in seconds, so it is never an input,
  never part of an opt-in or of an acknowledgement, and no code matches on
  it (test `FullTag.test_the_word_for_the_eye_is_never_a_matcher`).

**Why tags, and why whole ids** (review A-4). A bare bit does not say which
definition its signer meant: a definition written after the signals could
read them, and two definitions could read one bit. So a signal must commit
to the definition it is for. Three encodings were weighed:

| Encoding | Verdict |
| --- | --- |
| 4 bytes: a truncated hash of the sorted list of ids signalled | **Not sound.** A 32-bit value is matched by search. A few billion tries over the free fields of a definition (its name alone has up to 32 bytes) give a second definition, or a second list, with the same four bytes: minutes on one computer |
| A hash of the sorted list, of any width | **Not sound either.** Counterexample: release R1 knows deployment X; release R2 knows X and Y. An operator on R2 signals for both, so the field holds `H({X, Y})`. A node on R1 cannot form that list, so it cannot tell that the field names X. R1 nodes and R2 nodes then count different tallies for X, a deployment both know, and separate at its activation. A node must be able to test "does this field name X" from the field and X alone |
| **Tags: each signalled deployment named on its own** | Adopted. The test is a comparison of 32 bytes |

Tag width: the whole id. Until 2026-12-22 a tag was the first 16 bytes of
the id. That is enough against a stranger: a definition made to answer to a
tag that someone else fixed needs a second preimage of 128 bits. It is not
enough against the author of a proposal, who chooses free bytes in it (a
key, a script) and can look for TWO definitions with one 16-byte tag in
about 2^64 tries, a search a funded party can make. With such a pair the
party publishes one definition, lets the network signal for it, and ships
software with the other: that software would have read the lock-in as its
own, without a halt. With the whole id as the tag there is nothing shorter
to match. By construction (`signal_tag`, and test
`FullTag.test_two_definitions_share_a_tag_only_if_the_hash_collides`): the
tag is the id; the id is the tagged SHA-256 of a message; the message can
be read back, so two different definitions have two different messages.
Two definitions therefore share a tag only if SHA-256 itself collides. The
pair above is then two deployments like any other two: signals for one
count nothing for the other, and the node that carries the unpublished one
sees a tag it does not know and halts (7.2; test
`FullTag.test_two_definitions_whose_ids_share_a_prefix_are_two_deployments`).

Number of slots, with a slot of 32 bytes:

| Slots | Field | Coinbase commitment | Statement | What it allows |
| --- | --- | --- | --- | --- |
| 1 | 32 bytes | 224 bytes | 32 bytes | one deployment per block and statement. Two deployments whose lives overlap can never pass in the same window: each needs more than half of the blocks |
| **2** | **64 bytes** | **256 bytes** | **64 bytes** | two deployments counting at once; the table rule of section 5 keeps a table to two |
| 4 | 128 bytes | 320 bytes | 128 bytes | four |

Two is kept, and the reason is the same now that a slot costs twice as
much. One slot would save 32 bytes a block and make proposals wait for one
another: a block could name one deployment, each deployment needs more than
half of the blocks of a window, so two whose lives overlap could never pass
in the same window; and a life is at least four windows (56 days), so a fix
would wait behind whatever was counting, or fight it for the same blocks.
With two slots, one proposal and one other count side by side and neither
takes a signal from the other. A third slot is 32 more bytes in every block
and every statement for as long as the chain lives, used or not, and every
proposal that counts at the same time is one more change each operator has
to read at once. So the rule of section 5 stays: never more than two
entries of a table counting in one window, and a field can always name
everything that counts.

The layout of the commitment belongs to the confirmations design; 2.4 is
the request. The coinbase prefix a mining device receives (`coinb1`) is 305
bytes with the 256-byte commitment: 127 with the 80-byte commitment of the
code today, 243 with the 196 bytes the review measured, 271 with 224. The
review found nothing in this repository that limits it, and section 2.5
goes through every limit again; **no size above 127 bytes has been tried on
mining hardware**.

### 2.4 Interface to the confirmations design

**Moved since `99f91b2`, the tip the confirmations design was written
against (2026-12-22).** Every number below is computed by the reference
(`sizes`, vectors section `tags`). Nothing else in this section moved.

| What | At `99f91b2` | Now | Since |
| --- | --- | --- | --- |
| tag of a deployment | 16 bytes: `deployment_id[0:16]` | **32 bytes: `deployment_id`** | this tip |
| empty slot | 16 zero bytes | **32 zero bytes** | this tip |
| `activation_signal`, in the coinbase commitment and in the statement | 32 bytes: two 16-byte tags | **64 bytes: two 32-byte tags** | this tip |
| offset of the signal in the commitment | 192 | 192 | not moved |
| coinbase commitment | 224 bytes | **256 bytes** | this tip |
| ledger extension (what follows the 80-byte base) | 144 bytes | **176 bytes** | this tip |
| first miner byte | offset 224 | **offset 256** | this tip |
| shortest valid coinbase `script_sig` | 224 bytes | **256 bytes** | this tip |
| the statement's signal, in what the witness signs and on the wire | 32 bytes | **64 bytes** (32 more per statement) | this tip |
| miner bytes a template leaves after the commitment (`max_coinbase_extra_bytes`) | 650 | **618** (794 in the code today, with 80 bytes) | this tip |
| `script_sig` of the node's own header job | 237 bytes, one-byte length | **269 bytes, three-byte length** | this tip |
| `coinb1` of a Stratum V1 job | 271 bytes | **305 bytes** | this tip |
| message of `deployment_id` | chain, number, dates, delay, name | the same, then `spec_hash[32]` (5.1) | `c120a72` |
| operator's opt-in | `--signal <name>` | `--signal <name>:<tag>`, the tag in full | `c120a72`, full tag at this tip |

Not moved: `rules_id` (32 bytes, the same message, over ids whose values
changed at `c120a72` and not since), `vote_config_id`, `conf_commitment`,
`config_id`, every offset from 0 to 191, the six items of what the tally
reads, every threshold, window and height.

The confirmations design (branch `obenblock/confirmations-design-20261222`,
`docs/DESIGN-obenblock-confirmations.md` sections 3.2 to 3.7) owns the
coinbase commitment, the epoch statement, the votes and the certificate. At
`cb16595` it implemented what the first version of this document asked for,
and the review showed that request was wrong (A-2) or insufficient (A-4).
Read again at `402a1f6` for this revision: it has the layout of `99f91b2`
(a 224-byte commitment, a 32-byte signal of two 16-byte tags at offset 192,
`activation_signal[32]` in the signed digest of what it now calls the
report). **What it must sign and commit now** (that branch was not edited):

`tagged(tag, m) = SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ m)` (`poci::tagged`);
integers little-endian.

1. **`config_id` goes back to the PoCI text**, 110-byte preimage, with no
   `rules_id`:

   ```text
   config_id = sha256d( "OBB-POCI-v1/config" ‖ u32(chain_id) ‖ u64(epoch) ‖ u128(total)
                        ‖ merkle_root[32] ‖ poci_params_digest[32] )
   ```

   Its sentence "`rules_id` is constant within an epoch" goes: the rule set
   changes at a height, the configuration at a handoff, and they are two
   events.

2. **Every vote signs the rule set of the block its target names.**

   ```text
   rules_id(h)    = tagged("OBB/activation/rules", u32(chain_id) ‖ u32(n) ‖ id_1 ‖ ... ‖ id_n)
                    ids of the deployments ACTIVE at height h, sorted          (unchanged)
   vote_config_id = tagged("OBB/activation/vote-config", config_id[32] ‖ rules_id(target.slot - 1)[32])
                    64-byte message
   ```

   `vote_config_id[32]` takes the place of `config_id[32]`, same position and
   width, in:
   - the firm vote's signed message (`msg_v3` of `reference/poci_reference.py`);
   - the confirmation vote: `conf_msg` and its wire form (3.5);
   - the certificate (3.7);
   - the evidence rule ("the same `config_id`" becomes "the same
     `vote_config_id`").

   Where a rule says "`config_id` is the configuration in force at the
   target" it becomes "`vote_config_id` is the value for the configuration in
   force at the target and the rule set of the block the target names". A
   vote that carries another value is treated exactly as a vote that names
   another `config_id` is treated today (not counted, not a fault of the
   peer). Sizes do not change. Slot `c` names the block at height `c - 1`,
   so a vote whose target slot is an activation height `H` names the last
   block of the old rules and is the same for every node; the first targets
   under the new rule set are `H + K` (fast tier) and `H + I` (firm tier).

3. **Every block commits the rule set of its own height**, inside the hash
   that is already at offset 160, with no new byte:

   ```text
   conf_commitment = tagged("OBB-CONF-v1/commit", config_id[32] ‖ rules_id(height(B))[32]
                            ‖ u64(justified.slot) ‖ justified.hash[32]
                            ‖ u64(finalized.slot) ‖ finalized.hash[32])
   ```

   `bad-ledger-conf-commitment` then also refuses a block made under another
   rule set, from the activation height itself. **This item goes beyond the
   coordinator's decision on A-2**; the reason is in section 7.1. Without it
   the rest of this list still stands.

4. **`activation_signal` is 64 bytes in both places**: two slots of 32
   bytes, every value valid, compared with nothing:
   - coinbase commitment: offset 192, 64 bytes. The ledger extension is 176
     bytes and the commitment **256 bytes** (80 in the code today); miner
     bytes start at offset 256; a `script_sig` shorter than 256 bytes is
     invalid:

     ```text
       0   8  "GNB-CB01"            80   8  "OBB-LG01"         160  32  conf_commitment
       8   8  height                88   8  chain_pos          192  32  activation_signal, slot 1
      16  32  parents commitment    96  32  history_root       224  32  activation_signal, slot 2
      48  32  body commitment      128  32  state_root         256      miner bytes
     ```
   - epoch statement (the report): `activation_signal[32]` becomes
     `activation_signal[64]` at the same position in the signed digest and
     in the wire form (32 bytes more per statement; 60 more than the
     four-byte signal of the first version).

5. **The statement keeps `config_id`** (the plain configuration id). It
   carries no rule set of its own: it is valid only inside a block, and the
   block commits one (item 3).

6. **What the tally reads, and nothing else**: the signal field of every
   blue block; key, epoch, signal and including block of every statement;
   the firm tier's finalized checkpoint in every block's state (it is in
   `conf_commitment` already); and for each epoch `e` the configuration PoCI
   derives for `e`.

Left to that design, flagged: two votes for one slot under two rule sets
name different `vote_config_id` and are therefore not evidence under the
"same id" rule (a witness that signs for both sides of a rule split); and
review finding C-7 (statement slots can be flooded), which is also a cheap
veto here (section 14).

**How the two changes since `99f91b2` were checked.** When `spec_hash`
entered the id (`c120a72`), the old and the new vector files, compared leaf
by leaf, differed only in the values of ids and tags, at the same widths,
and in what was added. When the tag became the whole id (this tip), they
differ only in this: every tag grew from 16 to 32 bytes with the old value
as its first 16 bytes, every signal field from 32 to 64 bytes with each old
slot as the first 16 bytes of the new slot; no id, no `rules_id`, no
`vote_config_id`, no height, state or count changed, and no 16-byte value
is left in the file. `conf_commitment` and the coinbase layout are not
modelled in the reference beyond their sizes (`sizes`): their text here
follows from the widths. The confirmations design reads `rules_id` as 32
opaque bytes; on account of this tip it changes the width of
`activation_signal` in its two places, and the sizes that follow from it.

### 2.5 The limits that read the coinbase

Read on `obenblock/relaunch-20261222` at `c82758f`, where the commitment is
the 80 bytes of the base (the ledger extension is not implemented on any
branch). The question: does a 256-byte commitment fit every limit as it
stands. It does; nothing had to be worked around.

| Limit | Where (`c82758f`) | As it stands | With 256 bytes |
| --- | --- | --- | --- |
| Longest `script_sig` the node accepts | `crates/gnb-crypto/src/core/mod.rs:786` (`MAX_SCRIPT_SIG_LEN` = `policy::MAX_POLICY_WITNESS_LEN`, `core/policy.rs:149`), refused by the decoder at `mod.rs:947`; the same cap for a transaction at `core/limits.rs:55` and `:142` | 114,834 bytes | fits: 256 alone, 269 in a header job, 673 at the genesis |
| The commitment and its check | `core/block_rules.rs:247` (`COINBASE_COMMITMENT_LEN`, 80), `:316` (a shorter `script_sig` is refused), `:319` to `:328` (four slices at offsets 0, 8, 16, 48) | 80 bytes | the constant becomes 256; the four slices stay where they are; the ledger fields and the signal come after them |
| The coinbase reserve of a template | `node/src/template.rs:86` (`EXTERNAL_COINBASE_RESERVE`, 1,000 bytes for a coinbase with one output of at most 64 bytes), `:155` (`external_coinbase_max_extra`), reported by `getblocktemplate` at `node/src/rpc/mod.rs:2021` and `:2070` | a `script_sig` of at most 874 bytes: 794 miner bytes after 80 (pinned at `template.rs:850` and `rpc/mod.rs:5175`) | fits: **618 miner bytes** left. The header job uses 13, the node's own miner tag at most 42. The witness share outputs are budgeted apart (`template.rs:553` to `:559`) |
| The node's own miner | `template.rs:368` (`miner_coinbase_reserve`), `:792` to `:795` (re-assembly cuts at the constant, behind a tag check) | computed from the constant | follows the constant |
| Stratum V1 built in: where the extranonce is | `node/src/mining/sha256d.rs:44` (8 bytes), `:48` (`/obb/`), `:306` (the job's `script_sig` ends with the extranonce), `:338` to `:357` (`split_coinbase` finds it by comparing two encodings), `:408` (a submit writes the last 8 bytes); `node/src/stratum/jobs.rs:63`, `:129`, `:138` | no offset is counted from the start of the `script_sig` | fits. `coinb1` is 305 bytes. The job's `script_sig` is 269 bytes and its length takes the three-byte form (`core/mod.rs:637`); the split compares encodings and does not care, and the genesis coinbase (497 bytes) has the three-byte form already |
| Stratum V1 line limit | `node/src/stratum/protocol.rs:25` (8 KiB), applied at `protocol.rs:47` and `session.rs:792` | to lines read from a miner | not concerned: `mining.notify` is sent, not read |
| Stratum V2 built in | `node/src/stratum_v2/template_adapter.rs:20` and `:38` | a standard channel gets the Merkle root; the server computes it from the same job; the coinbase is not sent | not concerned |
| The external Stratum server | `tools/obenblock-stratum/src/job.rs:179` (takes `coinb1` and `coinb2` from the node), `:118` (reads every form of length), `:293` to `:302` (finds the coinbase in the block by comparing bytes); line limit `src/types.rs:42` (8 KiB) at `src/codec.rs:56` and `:67` | no fixed offset; the limit is on lines read from a miner | fits |
| The genesis coinbase | `crates/gnb-crypto/src/core/genesis.rs:257` (commitment, then the text), `:490` (the text is under 1,000 bytes; it is 417) | a `script_sig` of 497 bytes | 673 bytes if the genesis carries the extension; only the 114,834 cap applies (no template) |
| The launch kit's rehearsal vector | `reference/obb_genesis_vectors.json` (`mainnet.rehearsal`), `deploy/obenblock-launch/test_launch_kit.py:149`, `obb-launch.sh:72` to `:75`, `rehearse-regtest.sh:108` | a pinned block id and nonce, not a size | no limit. It is the id of a genesis with the 80-byte commitment: it has to be mined again when the ledger extension reaches the genesis coinbase, at 224 bytes as at 256 |

Values that are pinned and move with the constant, when the extension is
implemented: 794 (`template.rs:850`, `rpc/mod.rs:5175`,
`docs/CONSENSUS.md:2567`), `coinbase_commitment_len` in
`reference/merkle_vectors.json`, the "80-byte" sentences of
`docs/OBENBLOCK-MINING.md` and `docs/STRATUM.md`.

Not something this repository can answer: whether mining firmware and the
proxies of rental marketplaces accept a `coinb1` of 305 bytes. Bitcoin's
own rule keeps a coinbase `script_sig` to 100 bytes, so no Bitcoin pool
sends a prefix this long (section 14).


## 3. Windows and heights

`height` is a block's DAG height: its selected parent's height + 1
(`docs/CONSENSUS.md`). A selected chain has exactly one block per height.
`L = epoch_len` (720 on mainnet), `opening(e) = e * L`, `P = period_epochs`
(56), `S = settle_epochs` (2).

| Term | Definition | Mainnet |
| --- | --- | --- |
| window `w` | epochs `w*P` to `(w+1)*P - 1` | 40,320 heights, 14 days |
| cutoff of `w` | `opening((w+1)*P + 1)`: everything the tally of `w` reads lies below this height | 6 hours after the window |
| decision point `D_w` | `opening((w+1)*P + S)`: the earliest height at which `w` is decided | 12 hours after the window |
| decided height of `w` | the first height `h >= D_w` such that the state of the selected-chain block at `h - 1` holds a finalized checkpoint whose slot is at or above the cutoff of `w` (section 4) | `D_w` in ordinary operation |

**Slots and heights.** A PoCI checkpoint is a pair (slot, block), and slot
`c` names the selected-chain block at height `c - 1`. "Final at or above the
cutoff" compares a **slot** with the cutoff: a finalized slot equal to the
cutoff makes every block below the cutoff final. Comparing the height of the
named block instead fails the ordinary case by one (review A-7; vectors
`decisions`, "a checkpoint one slot below the cutoff").

Why two epochs. The first puts the window's content below the cutoff: a
statement is valid only in a block of its own epoch, and a block that is
merged as blue is merged within a few heights of its own (a blue has at most
k = 10 blues in its anticone; the merge depth, 360, bounds every merge),
far less than an epoch on mainnet. The rule does not rely on that: a block
merged at or above the cutoff is not counted, so the tally stays a function
of the chain below the cutoff on every clock. The second epoch lets the
checkpoint at the cutoff become final in ordinary operation (a checkpoint is
finalized within a few slots of 60 blocks).

## 4. The tally of a window

The tally of window `w` is a function of the past of the selected-chain
block at height `cutoff - 1` and of nothing else: not of the height at which
the window is decided, not of anything at or above the cutoff.

**Miners.** The blue blocks of the window are the selected-chain blocks
whose height is in the window, plus the blocks whose height is in the window
that a selected-chain block below the cutoff merged as blue (GHOSTDAG).

```text
miner_total       = number of blue blocks of the window        (at least P*L)
miner_yes[t]      = those whose coinbase signal names tag t
miners pass t    <=>  2 * miner_yes[t] > miner_total
```

Blue blocks, not only the selected chain: a miner that holds back a short
run of blocks to win the selection (up to k = 10) does not push the blocks
mined meanwhile out of the count; they are merged as blue. This does **not**
make a miner's share of the count equal its share of the work in general:
blocks mined in parallel with a private run longer than k are red and are
not counted, so a miner with a majority of the work can hold more of the
blue blocks than of the work. No outcome depends on it (a majority passes
the miner side either way, a minority cannot), but the first version's
sentence "its share of the blue blocks stays its share of the work" was
false (review A-7).

**Witnesses.** For each epoch `e` of the window, **`C_e` is the
configuration PoCI derives for epoch `e`** (`docs/DESIGN-obenblock-poci.md`
section 4: the step computed from the configuration before it and the
history up to `opening(e)`), **whether or not it ever entered into force**,
and whichever configuration a statement itself names. It is a function of
history at or below `opening(e)`, which is final when the window is decided.
It is not "the configuration in force during `e`": under PoCI that is
`C_(e-1)`, or an older one after a stall, until the handoff inside the
epoch, so the first version's wording let two faithful implementations count
different weights (review A-1).

A statement is counted for `e` when the chain includes it in a block of
epoch `e` (heights `opening(e)` to `opening(e+1) - 1`; the genesis format
accepts it nowhere else) and its signer is an entry of `C_e`.

```text
witness x signals t in e  <=>  x has at least one counted statement for e,
                               and EVERY counted statement of x for e names t
witness_yes[t]    = sum over e of the weight in C_e of the witnesses that signal t in e
witness_total     = sum over e of total(C_e)
witnesses pass t <=>  3 * witness_yes[t] > 2 * witness_total      (poci::quorum)
```

- The genesis format allows one statement per key, epoch and chain; "every
  counted statement" is what the rule says if that ever changes.
- A witness with no counted statement counts against. With no configuration
  (`witness_total = 0`, the epochs before the witness layer starts) nothing
  passes.
- Two effects of reading `C_e`, both towards "no change". An entry of `C_e`
  that is in no configuration in force during `e` (the handoff did not
  happen in that epoch) cannot have a valid statement there, and its weight
  counts against (vector "an epoch whose handoff never happened": 130 of
  200, no pass, where the other reading gave 60 of 60). An entry of the
  configuration in force that is not an entry of `C_e` can state, and its
  statement counts for nothing.
- The sum runs over the window, not over every epoch separately: an epoch of
  missing statements costs that epoch's weight.
- Leaving statements or blocks out never adds to a count (test
  `test_leaving_statements_out_never_adds_weight`).

**Widths.** Block counts fit `u64`. A weight and the total of one
configuration fit `u128` (PoCI). The sum of 56 totals needs up to 134 bits
and three times it 136: the witness side is computed with 256-bit integers,
as the growth cap is. Vectors hold weights of `2^128 - 1` (`thresholds`,
`windows`).

**When a window is decided** (review A-3).

```text
window w is decided at the first height h >= D_w such that, in the state of the
selected-chain block at height h - 1, the firm tier's finalized checkpoint has a
slot at or above the cutoff of w.

window w passes for tag t  <=>  miners pass t  AND  witnesses pass t,
and the pass takes effect when w is decided.
```

In ordinary operation `h = D_w`. If finality is behind, the window waits and
is decided at the first block after its cutoff becomes final. Windows are
decided in order; several can be decided at one block when finality resumes.
A window is never dropped, and nothing is decided without finality. The
finalized checkpoint of a block's state is consensus data: every block
commits to it (`conf_commitment`).

The first version dropped a window whose cutoff was not final at `D_w`. Six
hours of stalled finality once every fourteen days then voided every window,
which made the veto far cheaper than sections 8 and 9 said.

Deciding late cannot be used to choose a tally:

1. What is counted lies below the cutoff, and the decision needs that same
   cutoff final. Whoever delays a decision delays a decision on the same
   content. The tally function takes no finality and no height as input
   (test `test_stalling_cannot_choose_what_is_counted`).
2. While the cutoff is not final, the content below it is not final either:
   a party with enough hash could reorganise it. A rewritten chain still
   holds only the blocks its miners signalled in and the statements
   witnesses signed for it, and leaving any of them out lowers the counts.
   So a stall with a rewrite can turn a pass into a failure, which a hash
   majority can do anyway by not signalling, and can produce a pass only if
   that party has more than half of the blue blocks and statements from more
   than two thirds of the weight on the rewritten chain: the pass condition
   itself.
3. What a staller does get is delay: the lock-in, and with it the
   activation, move by the length of the stall. And since the timeout counts
   decided windows (section 6), a deployment stays open for as long as its
   windows are undecided and can lock in long after its nominal dates, on
   signals that were given inside its life.

## 5. Deployments

A deployment is one consensus change. Its parameters are written in the
Activation section of its OBIP and compiled into the node's deployment
table:

| Field | Meaning | Bounds (fixed at genesis) |
| --- | --- | --- |
| `obip` | the OBIP that specifies the change | 2 or more |
| `name` | lower-case ASCII, digits, `-` | 1 to 32 bytes, unique in a table |
| `start` | first window that counts | at least `quiet_periods` = 4 (epoch 224) |
| `timeout` | first window that no longer counts | `start + 4` to `start + 52` (56 days to 2 years) |
| `delay` | windows between the lock-in decision and activation | 1 to 26 (14 days to 1 year) |
| `spec_hash` | the hash of what the deployment specifies (5.1) | 32 bytes, mandatory, never all zero |

```text
deployment_id = tagged("OBB/activation/deployment", u32(chain_id) ‖ u32(obip) ‖ u64(start)
                       ‖ u64(timeout) ‖ u64(delay) ‖ u8(len(name)) ‖ name ‖ spec_hash[32])
tag           = deployment_id               what a signal carries: all 32 bytes; never 32 zero bytes
```

Every field is in the id, so every field moves the tag, and so does the
chain. A definition answers only to its own tag: one written after signals
were given cannot read them, and two definitions that differ in any field
never share a signal (tests `ReviewB`, parts 9 and 10; class `SpecHash`).
The message can be read back into the chain and the six fields
(`parse_deployment_message`), so two definitions share a tag only if the
hash collides (2.3; class `FullTag`).

### 5.1 `spec_hash`: what a deployment specifies

Coordinator's decision of 2026-12-22. Without it, two releases could carry a
deployment with the same number, name and dates and different parameters
(another vault script, other attestor keys). They would have one id and
count the same signals, and then either separate at the activation or leave
the choice of the keys to whichever release most operators had installed.

There are two kinds, under two domain tags, so that one can never be taken
for the other:

```text
a proposal WITH deployment parameters
    spec_hash = tagged("OBB/activation/spec/params", block)
    block     = u8(version) ‖ field_1 ‖ ... ‖ field_n     the canonical encoding of the
                                                          proposal's "Deployment parameters"
a proposal WITHOUT parameters
    spec_hash = tagged("OBB/activation/spec/text", the bytes of docs/obip/obip-NNNN.md
                       at the revision that the deployment table names)
```

**Parameters.** Every value that a rule of the deployment reads and that the
base rules do not already fix is a parameter: a key, a script, an address, a
limit, a table, a constant. The proposal lists them in its "Deployment
parameters" section and defines their encoding; the rule reads them from
that block and from nowhere else (OBIP-1). The framing is the same for every
proposal:

- the first byte is the version of the encoding, 1 to 255; another encoding
  is another version, and so another hash;
- the fields come in the order the proposal lists them, and every one is
  always present. There is no optional field: "no value" is a value that
  the proposal spells out (a zero, an empty string, an empty list);
- an integer has the width the proposal states, little-endian;
- a byte string of fixed width is its bytes; one of variable length is its
  length (`u16` unless the proposal states `u32`) and then its bytes;
- a list is its count and then its items, in the order the proposal gives a
  meaning to; a set is its count and then its items in ascending byte
  order, with no item twice;
- nothing else: no padding, no trailing byte, no text outside ASCII. One
  value has one encoding, and a decoder refuses every other.

The proposal carries a test vector: the values, the bytes of the block and
the `spec_hash`. The block encodes values, not the file, so such a proposal
can print its own `spec_hash`, `deployment_id` and tag. The vectors hold a
worked block (section `spec`, "an illustration of the framing rules, not a
proposal": a limit, a script, a set of three keys, a threshold).

**Text.** For a proposal with nothing to parameterise, the hash is taken over
the bytes of the proposal file as they are stored, with no normalisation (a
line ending, a final newline or a byte order mark makes another text), at
one revision of this repository. The deployment table names that revision
by its full commit id. The commit id is a pointer for whoever recomputes;
what binds is the hash of the bytes. A file cannot contain its own hash, so
such a proposal lists the other fields and the words "spec: text", and its
`spec_hash`, id and tag are read in the deployment table and in
`getdeployments`. Later edits of the file (its status line, a typo) change
nothing: the table names the revision that was frozen.

**Where the software carries it.** The deployment table is one constant list
in the consensus crate (package ACT-1 of section 12, not written yet:
`crates/gnb-crypto/src/core/activation_obip.rs`), one entry per deployment:
`obip`, `name`, `start`, `timeout`, `delay`, `spec_hash`, and, outside the
id, `spec_kind` (parameters or text) and `spec_source` (the path of the
proposal and the revision). For the parameters kind the entry holds no
literal hash: `spec_hash` is `spec_hash_params(encode(PARAMS))`, where
`PARAMS` is the one constant that the rule's own code reads, so the
software cannot enforce parameters other than the ones its id names. For
the text kind the entry holds the 32 bytes, and a CI step recomputes them
from `git show <revision>:<path>`.

**How a node shows it to its operator.** `getdeployments` lists, for every
entry: the name, the OBIP, the three dates as windows and as heights,
`spec_kind`, `spec_hash`, `spec_source`, the tag (which is the
`deployment_id`) in eight groups of eight characters with its check word
(2.3), the state, the tallies, and the string to opt in with
(`<name>:<tag>`, the tag in full).
`getdeployment <name>` adds, for the parameters kind, every parameter
decoded from the block the node enforces, field by field, and the block in
hex. The node logs one line per entry when it starts (name, tag,
`spec_hash`). When it reports a tag that passed and that it does not know
(7.2), it lists the entries of its own table that counted in that window
with their tags, so that an operator sees at once that the software has a
proposal under another specification than the one the network locked in.

**What follows** (reference, class `SpecHash`; vectors, section `spec`):

- two deployments that differ only in `spec_hash` have different ids,
  different tags and different `rules_id`; one bit of the hash is enough;
- signals for one never count for the other. Half of the network on each
  is no pass for either, and neither is miners on one with witnesses on the
  other;
- a node whose table has the deployment under another `spec_hash` sees a tag
  of no entry of its table pass, and halts by the rule of 7.2, exactly as a
  node that has no such deployment. Its own definition counted nothing;
- a table never holds one name under two specifications.

**What it does not bind.** The code: what a rule does is what the installed
software does (section 14 says what an operator can do about it). For the
parameters kind, the prose of the proposal: two texts around one parameter
block are one definition.

A table holds distinct names and distinct tags, and **never more than two
entries counting in one window** (`table-slots`): a signal names at most two
deployments, and a third could not be signalled together with the other two.
`[start, timeout)` is half open, so an entry may start at the window where
another ends.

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

States change when a window is decided (`next_state` in the reference):

| Before | Condition when window `w` is decided, at height `h` | After |
| --- | --- | --- |
| ACTIVE, FAILED | any | unchanged (terminal) |
| LOCKED_IN | any | LOCKED_IN; it becomes ACTIVE by height, below |
| DEFINED, STARTED | `start <= w < timeout` and window `w` passes for the deployment's tag | LOCKED_IN, with lock height `h` |
| DEFINED, STARTED | else `w + 1 >= timeout` | FAILED |
| DEFINED, STARTED | else `w + 2 >= start` | STARTED |
| DEFINED, STARTED | else | DEFINED |

- Lock-in is checked before the timeout, so the last counting window can
  lock in.
- **The timeout counts decided windows.** A deployment fails when its last
  counting window is decided without a pass, however late that is. While a
  counting window is undecided the deployment is neither failed nor locked
  in.
- STARTED is announced before the first counting window begins (in ordinary
  operation `D_(start-2)` is below `opening(start * P)`); it is information
  for operators. What counts is the window index, never the STARTED label.
- **Activation height** `= opening(ceil(h / L) + delay * P)` for a lock
  height `h`: the first epoch opening at or above the decision, plus `delay`
  windows. A decision on time (`h = D_k`) gives `D_(k + delay)`, as before.
  A decision one block late gives one epoch more. It is always an epoch
  opening, at least `delay` whole windows after the decision, and it is
  fixed at the decision: a later stall does not move it. The rules of the
  deployment apply to every block at or above it.
- The decided height is a property of the selected chain, like every other
  fact above the finalized checkpoint: two branches can decide a late window
  at different blocks and then differ by an epoch in an activation height
  until one of them is final. Which window locked in cannot differ; it is in
  finalized history.
- Lock-in cannot be undone, and ACTIVE is final. A failed deployment stays
  failed; a new attempt is a new deployment (new name and dates, in a new
  release that nodes choose to run).
- There is no forced activation at the timeout (section 9.3).

Earliest possible activation of anything: start 4, lock-in at window 4
decided on time, delay 1: height `(6*56 + 2) * 720`, epoch 338, 84.5 days
after the genesis.

## 7. What activation does, and nodes that do not know a rule

```text
rules_id(h) = tagged("OBB/activation/rules", u32(chain_id) ‖ u32(n) ‖ id_1 ‖ ... ‖ id_n)
              over the ids of the deployments ACTIVE at height h, sorted
```

### 7.1 Where the rule set is committed

**Not in the configuration id.** The first version put it there and said the
change "enters through the ordinary PoCI handoff". The review (A-2) showed
what that does: at an activation height `H = opening(E)` the configuration
in force is `C_(E-1)`, whose id was fixed under the old rule set, and it
stays in force until a checkpoint of epoch `E` is finalized under it: 61
blocks at the least, and for as long as firm finality is stalled. In that
interval the votes of nodes with and without the deployment named one id and
added up, on blocks that already followed the new rules.

**In what every vote signs.**

```text
vote_config_id = tagged("OBB/activation/vote-config", config_id ‖ rules_id(target.slot - 1))
```

A vote of either tier signs, and where it carried `config_id` carries, this
value: the configuration together with the rule set of the block its target
names. Slot `H` names block `H - 1`, the last block of the old rules, so
votes for it are the same for every node. Every target that names a block at
or above `H` is signed under the new rule set by nodes that have the
deployment and under the old one by nodes that do not, and those never add
up to a quorum, whichever configuration is in force and whenever the handoff
comes (tests `RuleSetAndVotes`; vectors `votes`).

**In every block** (an addition to the decision taken on A-2). The block's
`conf_commitment` covers `rules_id(height(B))`, so a block made under
another rule set is invalid from `H` itself. With the rule set in votes
only, a node that goes on without the deployment (7.2) would leave the
network's chain at the first block that happens to carry a vote above `H`,
or to break an old rule, or never if miners include no votes: a height the
design does not control, which is the defect A-2 describes. With the
commitment the height is `H` for every node. It costs no byte.

### 7.2 A node whose software does not contain an activated change

Every node counts every tag, known or not. The rule, the same for every
node:

```text
If a tag that is the tag of no deployment in the node's table passes a decided
window k >= quiet_periods, decided at height h, the node refuses every block at
or above
    H_halt = opening(ceil(h / L) + min_delay * P)
until its operator acts.
```

`H_halt` is the earliest height at which any deployment locked in by that
decision could activate (no delay is shorter than `min_delay` = 1 window);
`D_k` plus one window when the decision is on time. Windows below the quiet
time are not read: no valid definition can count them. A tag of the node's
own table is read by its definition, in whatever window it passes.

- **It is a halt, not a fork.** The pass is in finalized history, so every
  chain the node could follow contains it, and the node refuses blocks at or
  above `H_halt` on all of them. A miner that has not upgraded cannot extend
  the old rules past `H_halt` either: its own node refuses the block. The
  first version said such a node "stops"; the base does not stop, it follows
  the best chain it still accepts, and a second chain with its own votes
  could form in silence (A-2).
- **It says why**, from the decision on, at least one window (14 days)
  before the halt: the tag, the window, `H_halt`, in the log, in
  `getdeployments` and as a metric. It names the height because it needs
  nothing from the definition it does not have. Until `H_halt` it validates
  and relays as usual and treats no peer as faulty.
- **The operator has two ways out.** Install software whose table has a
  deployment with that tag: the tag is then read by its definition (whether
  the window counted for it, its real activation height) and the node
  follows the change. Or acknowledge the tag by value
  (`--acknowledge-unknown <tag>`): the node goes on under its own rule set.
  If the change did activate, the network's blocks commit another rule set
  and are invalid for that node: a separation its operator chose in so many
  words (section 10), never a default. An acknowledgement covers the tag it
  names and nothing else; installing the definition later restores the
  normal reading.
- **The same deployment under another specification is a rule the node does
  not know.** A node whose table has the proposal with other parameters, or
  frozen at another text, has another tag for it (5.1). The tag that passed
  is then the tag of no entry of its table: the node halts as above, and
  its report shows its own entry beside the unknown tag.
- **The halt can come early.** The node cannot know the delay of a
  definition it does not have, so it stops at the earliest possible
  activation, up to 25 windows before the real one when the delay is long.
  It never stops after it (test
  `test_the_halt_is_never_above_the_height_at_which_the_change_applies`).
- **One majority alone halts nobody.** The halt needs a pass, so more than
  half of the blue blocks and more than two thirds of the weight over a
  whole window, decided on finalized content. A party that holds both can
  halt every node that has not acknowledged, by passing a tag that has no
  definition (section 14).
- A node that knows the deployment but whose operator rejects the change has
  one honest option: run software without it. That node then sees the tag as
  unknown, halts, and goes on only by acknowledging it. If such nodes hold
  more than one third of the witness weight the others cannot finalize
  either; that is a split of the network, in the open.

Nodes below the activation are not affected: a deployment in DEFINED,
STARTED or LOCKED_IN changes no rule and no identifier.

## 8. The constants, and why

| Constant | Value | Why |
| --- | --- | --- |
| Miner threshold | > 1/2 | The witness side is the guard against rented hash. A higher miner threshold would not add safety against a hash renter; it would make the veto cheaper (at 90%, a tenth of the hash blocks every change). At 1/2 a veto on the miner side costs as much as a pass |
| Witness threshold | > 2/3 | The weight that can finalize. A change activated by less could not be finalized by the witnesses that agreed to it |
| Window | 56 epochs | Fourteen days of sustained agreement. A burst of rented hash for a day cannot pass a window, and since a stalled window is decided late instead of being dropped, it cannot void one either |
| Settling | 2 epochs | The window's content below the cutoff, then finality of the cutoff (section 3) |
| Quiet time | 4 windows = 224 epochs | Twice the 112-epoch share window: when the first window that can count opens, no unit of witness weight comes from shares mined in the first 112 epochs of the chain |
| Minimum delay | 1 window | Fourteen days for every operator to upgrade or to decide to leave, with the lock-in visible on chain. It is also the notice a node without the change gets before it halts |
| Life | 4 to 52 windows | At least four chances; at most two years of an occupied slot |
| Signal slots | 2 tags of 32 bytes | 2.3 |

Wall-clock drift: windows are heights. With `k` times the hash power ASERT
runs the chain ahead of schedule by about `2 h * log2(k)` (half-life
`ASERT_HALFLIFE_SECS` = 2 hours): ten times the hash shortens a 14-day window
by about 7 hours.

## 9. Capture analysis

Witness weight is earned by proof-of-work shares over 112 epochs, and a
growth cap limits how fast a newcomer's weight rises
(`docs/DESIGN-obenblock.md` §6.3).

**The table of 9.1 is to be regenerated from the shared capture table once
the growth-cap rule is fixed.** The first version took its figures from
`reference/obb_growth_cap.py` (`flood_scenario`). The review (N-1, A-6)
showed that model leaves out two things that decide the outcome: the cap's
floor `G_min` follows the entrant's own difficulty, and a miner that holds
the selected chain can leave honest shares out. The base rule will change
(the floor taken from the lowest first-block share work over the whole
112-epoch weight window; the confirmations design owns that change), and
both documents will then read one table. The class `Capture` of the tests
still pins the old model's output, labelled as a model, so that a change of
the model is noticed; nothing below rests on it.

### 9.1 What each party can do

| Party | Activate a change | Block a change (veto) |
| --- | --- | --- |
| A miner or renter with a majority of the hash, no weight at the start | **Not by hash alone**: the miner side passes; the witness side needs more than 2/3 of the weight over a whole window. Whether and when such a party reaches that weight is what the growth cap decides, and the first version's "No" for 51% and for two thirds of the hash is withdrawn. It assumed the party includes honest shares; then its weight tends to its hash share. **A miner that holds the selected chain and leaves honest shares out has a weight that tends to 1**, not to its hash share (confirmations design, section 5 "Censor" and section 12 item 10). How much of the selected chain a miner with 51% to 67% of the hash can hold on this DAG is measured by neither design | Yes, on the miner side, by keeping more than half of the blue blocks from signalling in **every** counting window until the last one is decided; on the witness side as soon as it holds more than 1/3 of the weight |
| An entrant with 90% of the hash or more | **Yes, after a time the committed figures do not bound.** The first version's "more than 2/3 of the weight after 71 epochs, earliest lock-in after 99" is the model without `G_min`; above about 93% of the hash the floor is the entrant's budget and the weight comes far sooner (review N-1). What holds from this mechanism alone, whatever the weights do: no lock-in sooner than 58 epochs (14.5 days) after the party holds both majorities, and no activation sooner than 14 days after that (28.5 days) | Yes |
| Witnesses with more than 1/3 of the weight | No | Yes (and they can already stall finality, which now delays decisions and no longer voids them) |
| Witnesses with more than 2/3 of the weight, without half of the blue blocks | **No.** The miner side fails | Yes |
| More than 1/2 of the blue blocks **and** more than 2/3 of the weight, for a full window | Yes: under this mechanism that is the network | Yes |
| The founder | Nothing more than any other miner or witness. No key of his is read by any rule | the same |
| Whoever publishes the software | **No.** A release can add a definition; a definition activates nothing and, since the default is no signal, casts nobody's vote | It can omit a definition from its own release; anyone else can publish one |

### 9.2 Both together, held by one party

A party that holds more than half of the blue blocks and more than two
thirds of the weight for the 14 days of a window passes any tag it likes.
Three things bound the damage, and none of them is a guarantee:

1. A pass binds only nodes whose table has a definition with that tag. For a
   definition that operators already run (reviewed, merged and shipped as an
   OBIP, inside its life) the party switches it on. For a definition it
   prepared in private and publishes afterwards, the lock-in binds the nodes
   that then install it; every other node sees an unknown tag pass and halts
   (7.2) until its operator decides. So it cannot make the network's nodes
   follow a rule they do not have. It can stop them, and it can present
   operators with a lock-in they never had a window to refuse; the tag
   proves only that the definition was fixed before the signals, not that
   anyone could read it.
2. It is visible on chain the whole time (weights in `getpowitinfo`, tags in
   every coinbase and statement), the lock-in cannot come sooner than 14.5
   days after the party holds both majorities, and the activation is at
   least 14 days after the lock-in. How long a newcomer needs to **reach**
   two thirds of the weight is the growth cap's question; under the rule as
   committed it is days, not weeks, for a large entrant (review N-1), and the
   first version's "it takes weeks" is withdrawn until the table is
   regenerated.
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
need one. Stalling finality is no longer a veto: it postpones the decisions,
and the windows are then counted as they were (section 4). One cheap veto
remains outside this document's reach, on the witness side: statements must
be included to count, and the review found that the statement slots of the
genesis format can be flooded for well under 1% of the hashrate (C-7,
section 14).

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
  signals choose when and whether, never what, and each signal names the
  definition it is for. What a deployment does is decided by the code that
  node operators install, which is why the review rules of OBIP-1 and
  independent release attestations (`docs/GOVERNANCE.md`) matter as much as
  the thresholds.
- **What stays with whoever publishes the software.** The publisher writes
  the definitions (name, dates, delay) and the behaviour of the software,
  its defaults included. No rule can read how a signal was chosen, so a
  release that signalled without being asked is possible; it would be a
  defect that anyone can see in the code and on chain, and the
  implementation plan tests the default (section 12, ACT-3). The publisher
  cannot make a definition count: that takes the operators' opt-in on both
  sides.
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
  node offers, mempool policy, the minimum chain work, which deployments an
  operator signals for, which unknown tags an operator acknowledges, and
  everything else a node operator sets locally.

## 12. Implementation packages (not done)

| Package | Files | Tests |
| --- | --- | --- |
| ACT-1 core | new `crates/gnb-crypto/src/core/activation_obip.rs`: parameters, `Deployment` with `spec_hash` (both kinds, the framing, `spec_kind` and `spec_source` beside it), tags, table checks, the tally with 256-bit sums, decided heights, the state machine, `rules_id`, `vote_config_id`, the halt height; pure functions. For the parameters kind the entry's hash is computed from the constant the rule reads; a CI step recomputes the text kind from the named revision | `crates/gnb-crypto/tests/obb_activation_vectors.rs` reproduces `reference/obb_activation_vectors.json` byte for byte; the exhaustive pattern test, the random timelines (on time and late) and the walk over every block of the reference, ported |
| ACT-2 formats | the interface of 2.4: the two 64-byte `activation_signal` fields, every value valid (coinbase commitment of 256 bytes, the limits of 2.5: `core/pow_scheme.rs`, `core/block_rules.rs`, `node/src/template.rs`, built-in Stratum V1/V2 job builders, `tools/obenblock-stratum`; epoch statement: the confirmations implementation); `config_id` without `rules_id`; `vote_config_id` in the firm vote, the confirmation vote and the certificate; `rules_id` in `conf_commitment`; `reference/obb_confirm_reference.py`, `reference/poci_reference.py` and their vectors | every value of the signal is valid in both places; a statement with an altered signal fails its signature; a block whose commitment is shorter than 256 bytes is invalid; a header job's `script_sig` of 269 bytes splits around its extranonce and gives the same header on V1, V2 and RPC; the Stratum end-to-end tests still pass with a non-zero signal; `vote_config_id` differs exactly when the rule set of the target's block differs; a block that commits another rule set is refused |
| ACT-3 node | per-window tallies for every tag, decided heights and per-deployment state stored with the chain and rebuilt on a reorganisation; RPC `getdeployments` (states, tallies, `spec_kind`, `spec_hash`, `spec_source`, id, tag, unknown passes, the halt height) and `getdeployment <name>` (the decoded parameters); `--signal <name>:<tag>` and `--acknowledge-unknown <tag>`, the tag in full, 64 hexadecimal characters, nothing shorter accepted; the check word beside every tag shown, never read; witness duty and templates write `signal_for`; the halt | **a node started without `--signal` writes the all-zero field in every template and every statement**; an opt-in given for one tag writes nothing once the table has the name under another tag, and a bare name is refused; a node whose table has the deployment under another `spec_hash` halts at `H_halt` and its report shows both; reorganisation across a decided height; restart inside every state; a node without the deployment halts at `H_halt` with the stated reason, and each of the operator's two actions lifts it; a tally read from blocks equals the stored one |
| ACT-4 gates | `core/activation_suite4.rs`, `core/address256_activation.rs`, `core/activation_kes_hash.rs`: the ObenBlock height becomes "genesis" or "the activation height of deployment X"; the combined rule in `validate_tx_inputs` reads the same source | one test lists every gate of the tree and fails when an ObenBlock gate is neither 0 nor driven by a deployment (the gate table owed since the December integration); the cross-package test of the December merge |
| ACT-5 rehearsal | regtest scenario on the 4-epoch window; partition simulator (`reference/sim/`) with signals | miners only: no lock-in; witnesses only: no lock-in; both: locked in, then active at the computed height; finality stalled at the decision point: the window is decided late and then counts; two rule sets across an activation with the handoff delayed: votes do not add up from `H`; a node without the deployment halts at `H_halt`; a split of witnesses across two rule sets finalizes on neither side below 2/3 |

## 13. Choices made here, for external review

1. Coinbase field instead of header version bits (2.2).
2. Tags instead of bits; two slots (2.3). The coordinator asked to keep
   four bytes unless they cannot carry the commitment safely: they cannot,
   and a hash of the list fails for a second reason (the counterexample of
   2.3). The width of a tag is item 15.
3. No signal by default; opt-in to a definition, by name and tag, which
   never moves to another definition (2.3).
4. Blue blocks instead of the selected chain only (section 4); counted by
   number, not by work.
5. Witness weight summed over the window instead of a quorum in every epoch,
   with the weights of the configuration PoCI derives for each epoch, in
   force or not.
6. The "every counted statement agrees" rule for a witness within an epoch.
7. A window is decided when its cutoff is final, late if need be, in order;
   the timeout counts decided windows; the activation height is the first
   epoch opening at or above the decision plus the delay.
8. Miner threshold at 1/2 (section 8). The alternative is 2/3 on both sides.
9. Lock-in that cannot be undone, with no brake during the delay. An
   alternative not adopted: a second signal by which more than 1/3 of the
   weight cancels a lock-in during the delay; it would hand a veto to the
   same third that already has one before lock-in.
10. The rule set in what every vote signs (`vote_config_id`, by the block the
    target names) and, added here, in what every block commits; not in the
    configuration id (7.1).
11. The halt at the earliest possible activation for a node that sees an
    unknown tag pass, lifted only by its operator (7.2). Every activation is
    then a stop for nodes without the deployment: there is no "soft fork"
    that old nodes follow without checking. Not adopted: carrying the delay
    in the clear in the signal so that such a node could stop at the exact
    height; it would take a byte of each tag.
12. The quiet time of 224 epochs and the 14-day minimum delay.
13. The epoch statement, signed by the key that holds the weight, as the
    only carrier; never the fast confirmation vote. With the statement
    included inside its own epoch the cutoff has one epoch of slack, and the
    settling time could be one epoch instead of two. Kept at two here.
14. The id binds what the deployment specifies (`spec_hash`, 5.1):
    coordinator's decision of 2026-12-22 on the point this list had left
    open. Two kinds under two domain tags. The parameters kind binds every
    value a rule reads and not the prose around them; the text kind binds
    the bytes of the proposal file, which therefore cannot print its own id.
    It left one point open, which item 15 closes.
15. The tag is the whole id; the signal field is 64 bytes (2.3, 2.4):
    coordinator's decision of 2026-12-22. A 16-byte tag left about 2^64
    tries to the author of two definitions. Closing it costs 32 bytes in
    every block and every statement; two slots are kept. Chosen here, not
    by the coordinator: the opt-in and the acknowledgement take the whole
    tag and nothing shorter; an operator's check is made by the node, on a
    string taken from the proposal; the check word for the eye, and its
    encoding (2.3).

## 14. Not done / not proven

- **No Rust.** Nothing here is implemented in the node. The packages of
  section 12 are a plan.
- **Reviewed once; the revision is not reviewed.** The first version was
  read by one independent reviewer, who found the state machine, the
  thresholds and the window arithmetic correct at every boundary tried and
  two missing definitions that could each split the network (A-1, A-2). This
  revision answers A-1 to A-7 in the text, the reference and the vectors,
  and nobody but its author has read it. The base's rule (two independent
  reviewers before implementation) is not met.
- **The interface of 2.4 is a request, not an agreement.** At `402a1f6` the
  confirmations design has the sizes of `99f91b2`: a 32-byte signal and a
  224-byte commitment. Its document, its reference and its vectors change
  when it adopts the sizes of this tip. If it changes the statement's
  inclusion rule, sections 3 and 4 must be re-derived.
- **A coinbase prefix of 305 bytes was not tried on mining hardware** or
  through a rental marketplace's proxy (2.3, 2.5). Nothing in the
  repository limits it. What is not known is outside it: Bitcoin's rule
  keeps a coinbase `script_sig` to 100 bytes, so firmware written for
  Bitcoin pools has never been sent a `coinb1` this long, and 127 bytes
  (the code today) is the longest that any test of this project sent to a
  device. This was already true at 224 bytes (271); the whole-id tag adds
  34. It needs one real device and one rental proxy before the genesis.
- **The capture table (9.1) is not valid until regenerated.** Open under it:
  the growth-cap floor (`G_min`), the censoring miner, how much of the
  selected chain a 51% to 67% miner can hold under GHOSTDAG with k = 10, and
  the honest fill of the share slots, which nobody can measure before a
  launch (review N-1, A-6, "Not checked").
- **Statement slots can be flooded** (review C-7): one share keeps a key for
  112 epochs, a block carries at most 8 statements, and nothing orders them.
  Once fewer than two thirds of the honest weight gets a statement included,
  the witness side of every window fails: a veto for well under 1% of the
  hashrate, and with more than 8,640 equal honest keys no deployment could
  ever pass. The fix is a rule of the confirmations design (the review
  suggests a weight floor for statements).
- **`spec_hash` is in the reference and in this document only**, written
  and tested by one author on the day it was decided, and not reviewed. No
  proposal has a "Deployment parameters" block yet, so the framing rules of
  5.1 have been applied to one made-up example.
- **The id never binds the code.** A tag names a definition: its dates and
  its parameters, or its text. What the rule does with them is what the
  installed software does, and no hash in a signal can change that; for the
  parameters kind the prose of the proposal is not bound either (5.1). What
  an operator can do: build the node from the source at the tagged revision
  of the release, and compare the table that this binary reports
  (`getdeployments`: tag, `spec_hash`, parameters) with the proposal.
- **The whole-id tag is in the reference and in this document only**,
  written the day it was decided, and not reviewed. The check word and its
  encoding are this document's choice.
- **A definition prepared in private** can be signalled by a party with both
  majorities and published afterwards (9.2). Tags prove that a definition
  was fixed before the signals, not that it was public.
- **A party with both majorities can halt every node that has not
  acknowledged**, by passing a tag with no definition (7.2): once per tag,
  with one window's notice, visible on chain. The first version only warned
  in that case and stopped nowhere by rule. The halt was chosen because the
  alternative is a node that follows blocks under rules it cannot check.
- **The halt can come up to 25 windows before the real activation** (7.2),
  and **entries of a derived configuration that never entered into force
  cannot state** and count against (section 4).
- **A late decision is chain-dependent until final** (section 6), and a
  miner of the block below a decision point can move an activation by one
  epoch by leaving the finalizing votes out. Not exercised.
- **Selfish selection is argued, not measured.** The reason for counting
  blue blocks (section 4) is not backed by a simulation on this DAG.
- **No regtest rehearsal and no partition simulation** with signals, late
  decisions, two rule sets or the halt.
- **Header-only clients** were not studied. A certificate names
  `vote_config_id`, which a client can compare with the rule set it expects;
  it cannot read a rule set out of it.

Moved out of this list by the revision: the stop of a node without the
deployment no longer relies on a vote failing its signature (it is the rule
of 7.2, in the reference, with vectors), and the request "every value of the
signal valid from the genesis" is met by the confirmations reference since
its commit `54e705e`.
