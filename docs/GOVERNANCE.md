# ObenBlock governance

Written 2026-12-22 for the new genesis. Short on purpose. The process is
`docs/obip/obip-0001.md`; the mechanism is
`docs/DESIGN-obenblock-activation.md`.

## The rule

After the genesis, the rules of ObenBlock change only through an ObenBlock
Improvement Proposal (OBIP) that the network itself activates. Nobody can
change them alone: not the founder, not whoever publishes the software, not
the holder of any key, not the operator of any service.

The code is open. Anyone can read it, build it, run it, check a release
against it, propose a change, or publish a different version.

## Open source

| Part of the tree | License | Where it is stated |
| --- | --- | --- |
| The node (`node/`), `crates/gnb-crypto`, `crates/gnb-secret`, `crates/coherence-core`, `crates/gnb-wallet-wasm` | AGPL-3.0-or-later | `LICENSE`, each `Cargo.toml` |
| `crates/gnb-smh` (proof of work), `rust/`, `reference/`, `analysis/`, `tools/obenblock-stratum`, `tools/relsig`, `audit/consistency` | MIT OR Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`, each `Cargo.toml` |
| Vendored `crates/pqcrypto-internals` | MIT OR Apache-2.0 (its origin's) | its `Cargo.toml` |
| OBIPs (`docs/obip/`) | BSD-2-Clause | each OBIP's preamble; text in `docs/obip/LICENSE` |
| Every path that names no license: `docs/`, `site/`, `deploy/`, `worker/`, `brand/`, `scripts/`, `test/`, `genesis/`, `tools/ponte/`, `tools/release/` | AGPL-3.0-or-later | the root `LICENSE`; `README.md`, "License" |

- **Holder line** (owner, 2026-12-22): "Copyright (c) 2026 The ObenBlock
  developers". It covers the work done in this repository. It replaces no
  upstream notice: `NOTICE` says which parts come from the Bloch node, from
  other projects and from standards bodies, and their notices stay.
- **Why the unlabelled paths follow the root `LICENSE`.** It is what a reader
  already assumes of a repository with one root license, and it needs no
  grant from anyone else: those paths document, deploy or ship the AGPL node
  (the web wallet in `site/` is compiled from an AGPL crate; `deploy/` holds
  the node's service files). A more permissive statement for what is built
  from the Bloch-derived code could not be made by this project alone.
- **New files** carry an `SPDX-License-Identifier` line that matches the
  part of the tree they are in (`AGPL-3.0-or-later`, `MIT OR Apache-2.0`, or
  `BSD-2-Clause` for an OBIP's supporting files). This applies to source
  files: code, scripts and configuration that can hold a comment. Documents
  and data are covered by the statement for their path. No holder line is
  needed in a file. The existing files are not being edited in bulk for now.
- **A check** runs in CI: `scripts/check-holder-line.py` fails when one of
  the project's earlier holder names comes back outside the upstream paths,
  and when the holder line or one of the upstream notices listed in it is
  no longer in its file.

This document changes no license of any existing part. What is still open is
listed under "Not true yet" below.

The repository must be public before the genesis, with its whole history. A
chain whose source cannot be read is not governed by this document.

## No privileged key

No consensus rule reads a key that belongs to a person or an organisation.
There is no administrator key, no pause, no freeze, no alert key, no remote
update, and no address that receives a protocol fee. Checked at commit
`23bb550`; the inventory is in the round's report (`OB-GOVERNANCE.md`).

- Block rewards and fees go to whoever mines the block (80%) and to the
  witnesses whose shares the block includes (20%, in 16 slots; an empty slot
  is not issued).
- The witness set is earned by proof-of-work shares. Nobody appoints it.
- Finality is decided by the witnesses' votes. When there is no quorum it
  stops; each operator recovers by their own decision
  (`setfinalitycheckpoint`), and no release decides for them.
- Checkpoints anchored in Bloch are advice. A node compares them and warns;
  it never obeys them.

## How to propose a change

1. Write an OBIP in the format of OBIP-1 and open a pull request. Anyone
   can.
2. An editor checks the form and assigns a number. Editors (at least three
   people) have clerical duties only and cannot refuse a proposal because
   they dislike it.
3. For a consensus change: a byte-level specification, an executable
   reference with test vectors, the node code behind a deployment, an
   independent review, and an Activation section.
4. Node operators choose whether to run software that contains the
   deployment. Miners and witnesses signal for it only when their operators
   ask for it by name.

## How a change is activated

1. Time is cut into windows of 56 epochs (14 days). No window counts before
   epoch 224 (day 56).
2. **Nobody signals by default.** A miner (whoever builds the block: a solo
   miner, or a pool for the machines that point at it) or a witness signals
   for a change only after its operator has asked for it by the change's
   name. Installing a release, for a security fix or for any other reason,
   is not a vote.
3. A signal names the change it is for: a short fingerprint of the change's
   definition (its proposal number, name, dates and delay), written in the
   coinbase of a block or in the statement a witness signs every epoch. A
   signal given for one definition is never counted for another, and a
   definition written later cannot claim signals given before it.
4. A window passes when more than half of its blocks **and** witnesses with
   more than two thirds of the witness weight signalled for the change.
5. A window is counted once everything in it is final. If finality is slow
   the window waits and is counted late; it is not thrown away, and nothing
   is decided on history that can still change.
6. One passing window locks the change in. It becomes active at least 14
   days later, at the start of an epoch.
7. A change whose last window is counted without a pass has failed. Nothing
   is forced.
8. Hash power alone cannot activate a change. Witness weight alone cannot.
   A release cannot. A key cannot.

**A node that does not have an activated change stops, by rule, and says
why.** Every node counts every signal, including signals for changes its
software does not know. When such a change passes, the node announces it at
once. At least 14 days later, at the earliest height the change could take
effect, it refuses further blocks until its operator does one of two things:
install software that contains the change, or tell the node, naming the
change's fingerprint, to carry on without it. The second choice puts that
node on a network of its own if the change did take effect. A node never
follows rules it cannot check, and never leaves the network without its
operator saying so.

What this does not do. The fingerprint names the definition of a change, not
the text or the code of its rule: what a change does is what the software
that operators install does. A party that holds more than half of the blocks
and more than two thirds of the witness weight for 14 days is, by these
rules, the network; it can also make every node stop and ask its operator,
by passing a signal for a change that nobody has. How fast a newcomer with a
great deal of hash power can reach that weight is being recalculated: the
table in the design was wrong for the largest entrants and for a miner that
leaves other people's shares out. The open points are listed in
`docs/DESIGN-obenblock-activation.md`, section 14.

## How anyone rebuilds and verifies a release

A release is a commit of the public repository and the files built from it.

1. Check out the commit the release names.
2. Build it: `cargo build --release --locked` (toolchain pinned in
   `rust-toolchain.toml`, dependencies pinned in `Cargo.lock`).
3. Write the manifest of what you built and compare it with the published
   one: `tools/relsig` (`docs/RELEASE-SIGNING.md`).
4. If you stand behind it, sign the manifest with your own key and publish
   the signature. That is an **attestation**: "I built this commit and these
   are the bytes".

There is no official publisher key. Each operator decides which attesters
they rely on and how many must agree (`relsig verify` checks `k` of `n`
signatures against a key-set file that the operator pins). A release
attested by one party only, the founder included, is that party's word and
nothing more. The launch kit's release gate must be configured with
independent attesters, not with one key.

## What the founder holds

- The founder allocation of the genesis ledger: 100,000 OBB (10%), locked by
  consensus: nothing spendable in the first year, then 36 monthly tranches.
  Before its height a tranche cannot be spent by anyone, the founder
  included.
- Nothing in consensus: no key, no veto, no reserved seat, no fee, no
  special vote. As a miner or a witness the founder counts for the work
  done, like anyone.
- Outside the protocol the founder may run services (a website, an explorer,
  a DNS seed, a pool). They are conveniences that anyone can run instead;
  the chain does not depend on them.

## What does not change

These are part of the genesis rules:

1. **Supply.** Never more than 1,000,000 OBB. No tail emission.
2. **Genesis split.** 18% to the holders of the Bloch Genesis-3 snapshot
   (180,000 OBB), 10% to the founder, locked as above (100,000 OBB), 72%
   mined (720,000 OBB). No team allocation, no treasury, no premine beyond
   these.
3. **Fee.** Every transaction pays at least 1% of what it sends to others
   (change back to the same script is exempt), and never less than the size
   floor.
4. **Reward split.** 80% of every block's subsidy and fees to the miner, 20%
   to the witness slots.
5. **No privileged key** in consensus.
6. **Changes only by network activation**, as above.

What "does not change" means, honestly: no party can change these alone, and
the software refuses any block that breaks them. It does not mean that
change is physically impossible. The network could change any of them
through the activation mechanism (more than half of the blocks and more than
two thirds of the witness weight for 14 days, in software that operators
chose to install), and any group of operators can always run other software
and become another network. What is promised is that nobody is moved to
other rules without choosing them, and that a proposal touching one of these
six must say so in its title.

## Yours to decide, and services anyone can run

- **Local to each node operator:** which release to run, which peers and DNS
  seeds to use, the minimum chain work and the assumed-valid block, a
  finality checkpoint for syncing or recovery, the transport versions
  accepted, mempool policy, which deployments to signal for (none until
  the operator names one), which unknown changes to carry on without.
- **Services, not protocol:** the website and web wallet, the explorer and
  its API, DNS seeds, mining pools and Stratum bridges, the anchor publisher,
  the launch kit. Each is in the repository; anyone can run their own.

## Not true yet

This document describes the network the new genesis is meant to start. On
2026-12-22:

- The activation mechanism is a design and a Python reference. It is not in
  the node. Its first independent review (2026-12-22) concluded that
  implementation should not start as written; the design was revised the
  same day and the revision has not been reviewed.
- The tree still has consensus switches that a release would set (listed as
  class C in the report). Each must become a genesis rule or a deployment
  before the genesis.
- The constants of the tree at `23bb550` still give 8% to the snapshot
  holders and 10% to a team; the split above is the owner's decision of
  2026-12-22 and is being applied on the integration branch. Read this
  section again against the final constants.
- There is no roster of editors, no independent attester, and no release
  key set. Builds have not been shown to be reproducible bit for bit, so an
  attestation today says "I built this commit", not "everyone gets these
  bytes".
- The repository is not known to be public. The site's "Open source" button
  points to an address that was private when last recorded, and most
  documents still cite an address of a closed account.
- Licenses, still open after the holder line, `NOTICE` and the OBIP license
  text were added: ten source files out of several hundred carry an SPDX
  line; `tools/obenblock-stratum` is a port of an AGPL Bloch program and is
  marked MIT OR Apache-2.0 here; the fonts embedded in the site are under
  the SIL Open Font License and its text is not in the tree; the ports of
  Bitcoin Core and Bitcoin Cash Node routines in `audit/consistency` carry no
  upstream notice in the files themselves; the trademark side of `brand/` is
  not stated anywhere.
