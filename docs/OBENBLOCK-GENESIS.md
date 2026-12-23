# ObenBlock genesis and launch

Status: implemented (package O6c of docs/DESIGN-obenblock.md). The regtest
genesis is mined and in use. The mainnet genesis is complete except for its
launch timestamp, the BIP 320 version bits and the nonce, which by owner
decision are mined at launch, and for the founder public key of its ledger,
which the owner supplies before that ("Founder key" below).

## What the genesis is

Both ObenBlock networks have their own genesis block. The code is in
`crates/gnb-crypto/src/core/genesis.rs` and the executable reference is in
`reference/obb_genesis.py`. The vectors in `reference/obb_genesis_vectors.json`
pin both.

| | mainnet | regtest |
| --- | --- | --- |
| chain id | `0x4F420001` | `0x4F420002` |
| header bits | `0x1d00ffff` (pow limit, difficulty 1) | `0x207fffff` (pow limit) |
| ASERT anchor | genesis height and time, launch bits `0x1c163d43` (1,648 MH/s, difficulty 11.51) | genesis height and time, `0x207fffff` |
| timestamp | **set at launch** | 1,792,281,600 (2026-10-18 00:00 UTC) |
| version | `0x20000000` + rolled BIP 320 bits, **set at launch** | `0x20000000` |
| nonce | **set at launch** | 4 |
| block id (display order) | **set at launch** | `5836da6a…9289b5d4` |

A mainnet genesis was mined and launched on 2026-10-25 (timestamp
1792968604, block id `000000004baf19fe…bbb8437b`). That chain was stopped on
2026-10-26 at height 3. The relaunch decided on 2026-12-22 starts from a new
genesis: the mainnet column is "set at launch" again and that block id
belongs to no network. The genesis ledger changed with it (below), so the
genesis text and the regtest genesis changed too: the regtest id until then
was `08d99125…65e8d4c6`.

The header is the 80-byte SHA-256d header (§4.1). It has no parents, so the
parent commitment is `SHA-256d("OBB-PARENTS-v1" ‖ 00000000)`. The Merkle
field is Bitcoin's transaction root, as in every ObenBlock header
(docs/CONSENSUS.md, "Header Merkle root and body commitment (ObenBlock)"):
with one transaction, `txid(coinbase)`.

The coinbase `script_sig` starts with the 80-byte commitment of height 0
(`GNB-CB01`), like every later coinbase; its last 32 bytes are the body
commitment over the empty witness list, the empty shielded section and the
empty PoWit section (PoWit and liveness apply from height 0). The genesis text follows it. The
text states the whole ledger: the cap, the SHA3-256 of the Bloch Genesis-3
snapshot and its conversion, the locked founder allocation and the key hash
of the founder key of the network, and the mined allocation. The coinbase
has one output of 0 to an all-zero script.

```text
ObenBlock mainnet genesis: SHA-256d proof of work, PoWit finality, every rule from height 0, 1M OBB cap. Carryover Bloch G3 terminal snapshot sha3 3d67246e94881a17d302b464f79fee55886d8068794e76fed43081117fbe308d 3810744000 BLCH -> 180000 OBB, to the key hashes of the snapshot. Founder 100000 OBB locked, 1y cliff + 36 monthly, key hash e986db5149cff7499b282a048272a09aff0af4ff. Mined 720000 OBB. No other allocation.
```

The genesis ledger (§3; owner decision, 2026-12-22):

- the Bloch Genesis-3 snapshot (`genesis/bloch-g3-carryover.tsv.gz`), the
  one GnB's genesis names;
- the fixed conversion to 180,000 OBB, 18% of the cap
  (`floor(v × 180,000 OBB / 3,810,744,000 BLCH)` per output: 452,725 outputs,
  179,999.99835393 OBB);
- to the snapshot's own 20-byte key hashes: 16 keys. The carry-over is not
  locked, for any key (no timelock; spendable from the first block: the
  owner's decision of 2026-12-22). The founder key holds 93.94% of it,
  169,093.00249282 OBB, which with the locked founder allocation is 26.9%
  of the cap on one key; key `be7c81…65e6` holds 4.65%
  ([MONETARY-POLICY.md](MONETARY-POLICY.md), "Who holds the carry-over");
- 36 locked founder tranches, 100,000 OBB (10% of the cap), on the founder
  key of the network (`crates/gnb-crypto/genesis/vesting.json`, regtest:
  `vesting-regtest.json`).

The other 720,000 OBB (72%) are mined. There is no team allocation: the
ledger this chain had before 2026-12-22 (8% carry-over, 10% team, 10%
founder on a separate key) is described in
[MONETARY-POLICY.md](MONETARY-POLICY.md). A node checks at start-up that the
genesis text states the ledger its constants build
(`core::genesis::check_ledger_commitment`, audit round 6, M-1) and refuses
to start otherwise.

The node writes the ledger on first boot with the code it uses for GnB
(`node/src/genesis_init.rs`). Start it with `--carryover-snapshot` exactly
as for GnB.

## Founder key

Every founder tranche is spendable by one key alone, after its height: the
owner's existing key, the key of the address
`obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073` (its Bloch form is
`bloch1qe986…2073`; the same key hash owns that address's outputs in the
snapshot). The ledger asks for that key and nothing else: no second key,
no co-signer. Opening the owner's Bloch JSON keystore with its password in
the ObenBlock wallet is wallet work, not a property of the ledger; it is
proven by the wallet's own tests, not here.

The tree pins the key by its 20-byte key hash,
`e986db5149cff7499b282a048272a09aff0af4ff`
(`vesting::OBB_MAINNET_FOUNDER_KEY_HASH`), which the genesis text states.
That is final. A timelocked output, though, cannot be made from a key hash:
the only timelocked script is a spend policy, and a policy commits to the
full public key (docs/MULTISIG.md). So the tree also needs the public key
itself (a hybrid ML-DSA-65 + Falcon-1024 key, 3,745 bytes, or 3,749 with
the suite header), which only the keystore's owner can print:

```text
gnb-cli --chain obenblock --mainnet pubkey <keystore.json>
```

It asks for the password on the terminal and prints the public key, in hex,
on standard output. `--mainnet` is there because a keystore written by a
Bloch tool (version 2) does not authenticate its network, so the tool opens
it only for a stated one. The command reads the file and changes nothing.
The same file can be checked first, offline, with
`gnb-cli --chain obenblock --mainnet keycheck <keystore.json>` (RUNNING.md,
"Checking a wallet file offline"): it must print the address
`obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073` and
`stored key matches the address: yes`. A test runs the `pubkey` line on a
keystore the Bloch command-line wallet wrote (a test key:
`node/tests/obb_founder_vesting.rs`).
Save the output to a file and write it into the tree (the tool checks that it hashes to the
pinned key hash and refuses any other key):

```text
python3 deploy/obenblock-launch/lib/apply_founder_key.py set . founder-pubkey.hex
```

While a key file holds `FOUNDER-PUBLIC-KEY-PENDING`:

- a node refuses to start ObenBlock mainnet and says why;
- `gnb-mine-genesis --chain obenblock` refuses to mine the mainnet genesis
  (`--rehearsal` mines the template for a rehearsal only);
- the launch kit refuses the genesis step.

**State since 2026-12-22: the key is written.** Every spend on Bloch
publishes the spender's full public key, so the key did not have to be
printed from the keystore: it was read from a finalized transaction that
this key signed on the Bloch L1. That key (3,745 bytes, ML-DSA-65 then
Falcon-1024, no suite header: a key from before the suite envelope,
SHA3-256
`e986db5149cff7499b282a048272a09aff0af4ff40179cf4d9c1a6899987dbd5`) hashes to
the pinned key hash, which is the whole check: a key that hashes to it is
the founder key, wherever it was read. It was written with the kit's
`founder-key` step. No keystore, password or secret key was used. So:

- the three refusals above no longer apply: `apply_founder_key.py status .`
  prints `set e986db5149cff7499b282a048272a09aff0af4ff`, and a second `set`
  is refused;
- what keeps a mainnet node from starting is the launch placeholder genesis
  alone, and `gnb-mine-genesis --chain obenblock` is no longer refused;
- the 36 locked outputs name the key as it is, in its raw form. A test
  spends such an output with a raw test key opened from a keystore of the
  same layout (`node/tests/obb_founder_vesting.rs`);
- **still owed before the genesis:** the owner's offline `keycheck` of his
  keystore on the final binary, as described above. The public key proves
  which key the outputs are locked to; only `keycheck` proves that this
  software opens the keystore and signs with that key.

Supplying the key changes neither the genesis text nor any constant: the
genesis id depends on the key hash, which is already fixed. Nobody but the
owner opens the keystore, and the public key reveals nothing about the
secret key.

Regtest locks the same allocation on a test key that anyone can derive
(`vesting::OBB_REGTEST_FOUNDER_TEST_SEED`), so tests and local networks can
spend the tranches after their heights.

## Open blockers

With the founder key written, the latch on that key no longer refuses the
search of the mainnet genesis. Its successor is a list in the source,
`OBB_MAINNET_GENESIS_BLOCKERS` in `crates/gnb-crypto/src/core/genesis.rs`:
each entry is a short name and one line that says what is missing. While
the list is not empty:

- `gnb-mine-genesis --chain obenblock` exits with status 2 and prints every
  entry (`genesis::mining_refusal`);
- the kit's genesis step stops on the operator's machine, before any host
  is contacted, and `host/genesis-build.sh` stops before the search
  (`deploy/obenblock-launch/lib/genesis_blockers.py` reads the list; a list
  it cannot read is refused, never taken as empty).

A rehearsal of the search (`--rehearsal`), regtest and any test network are
not concerned. A node is refused as before by the launch placeholder alone.

No entry is open: the list is empty since 2026-12-23, and nothing refuses
the search of the mainnet genesis any more.

Closed:

- `base-fee-rule-r0`: the rule is in the tree since a76b83c (the fee base is
  the net gain per script, decided by one function) and its independent
  review passed on 2026-12-23 with no finding of medium severity or above.
- `owner-keycheck`: the keycheck was run offline by the holder of the
  founder key on 2026-12-23 with a build of the tree of a76b83c, and the
  stored key matches the address of the ledger.
- `bridge-vault-set`: not part of the genesis. The genesis commits to no
  bridge vault set and carries no exit fee rule; a vault after the genesis
  is an ordinary policy script and pays the ordinary fee in both
  directions; a vault set recognized by the rules, or another fee for it,
  is a rule change through the activation count.
- `second-design-review`: done on 2026-12-22. Two review passes of the
  designs were made; the first concluded that implementation should not
  start as written, the designs were revised, and the second accepted the
  revised mechanism on conditions. The genesis takes from them only the
  small changes of this round: the fee base and the growth floor (the two
  activation provisions were left out, see `activation-mechanism` below).
- `handoff-rule`: the genesis changes nothing in the handoff of witness
  sets. Two conflicting votes by one key under one configuration are
  evidence, as before; a pair under the two configurations of a handoff is
  not admissible evidence at the genesis. That, one handoff step per
  finalization and a bound on the weight leaving at one handoff are
  proposals for after the genesis; the limit is stated in
  `docs/DESIGN-obenblock-poci.md`.
- `mainnet-launch-bits`: the launch bits are `0x1c163d43`, the consensus
  rule at 1,648 MH/s: 411 to 412 MH/s per host, measured on 2026-12-23 on
  three launch hosts of one CPU model with the miner as the launch runs it
  (30 threads, a node and one witness share thread beside it), four mining
  hosts. Difficulty 11.51: a 30-second block at block 1. The genesis
  header itself stays at the pow limit.
- `growth-cap-floor`: the genesis rule is the running minimum since block 0
  at 1/64 of an epoch, and block 1 prices epoch 0 (commit ad053fc, with the
  vectors of the design's author). The independent conformance review of
  that commit was in progress when the owner ordered the launch on
  2026-12-23, and the entry was closed on the owner's decision.
- `activation-mechanism`: the activation mechanism is specified and
  modelled, and is not in the node. The genesis carries no provision for
  it: the two provisions built and reviewed on branch
  `obenblock/hooks-20261223` (the firm vote signing the rule-set
  identifier, and the bytes after the coinbase commitment left unread)
  were left out when the owner ordered the launch on 2026-12-23. The
  mechanism, the vote binding included, is the first proposal, and is
  adopted by the nodes that install it (ruled 2026-12-22 and 2026-12-23).

An entry is removed in the commit that closes it, together with its line in
the tests that pin the list (`the_open_blockers_of_the_mainnet_genesis_are_these`
in `core/genesis.rs`, `OPEN_MAINNET_GENESIS_BLOCKERS` in
`node/tests/obb_founder_vesting.rs`, `GenesisBlockers.NAMES` in the kit
test) and its row here. Emptying the list is therefore a change in three
tests, which a reviewer sees; the list is not a switch a release can flip.
It was emptied on 2026-12-23, in the commit that closed the last two
entries.

## Rules from height 0

A process running ObenBlock reaches none of GnB's legacy regimes:

- **Hardening activations.** Both are at height 0: v3 transactions, sighash
  v3, canonical witnesses, PF-4, the conservative suite 0x0003, and the H2
  PoWit rules.
- **PoWit.** It applies from height 0, and `--powit-height` is refused. The
  genesis is checkpoint slot 0, justified and final. The witness set is
  empty for the first two epochs.
- **Proof of work.** SHA-256d is bound to the chain id
  (`core::set_node_chain_id`). A process that only selected the chain (a
  wallet or the CLI) uses it as well.
- **Witness commitment.** Every block commits its witnesses from height 1,
  through the coinbase commitment. The GnB `|wc:` suffix never applies.
- **Slow start (§4.2).** The subsidy is
  `floor(full × min(h, 5,760) / 5,760)`, then GnB's halving schedule.
- **Launch policy.** The minimum chain work is 0. There is no assumed-valid
  block and no release finality checkpoint.

## Launch: mining the mainnet genesis

Until the launch constants are pasted, a node refuses to start ObenBlock
mainnet and prints the command below.

0. The founder public key must be set first ("Founder key" above). The list of
   open blockers must be empty ("Open blockers" above).
1. Fix the launch time `T` in Unix seconds. It must fit in a `u32` and
   should be the real launch moment. It is also the ASERT anchor time: the
   schedule height at time `t` is `(t - T) / 30`.
2. On a multi-core machine, run:

   ```text
   cargo run --release -p gnb --bin gnb-mine-genesis -- --chain obenblock --timestamp T
   ```

   The search needs about 2^32 SHA-256d. The rehearsal took 10 s on 32 threads
   of the build host. When a version's 2^32 nonces are exhausted, the search
   rolls the BIP 320 version bits and keeps `T` as given. It prints
   `OBB_MAINNET_GENESIS_TIMESTAMP`, `_VERSION`, `_NONCE` and `_HASH`.
3. Replace the LAUNCH PLACEHOLDER block in
   `crates/gnb-crypto/src/core/genesis.rs` with the printed constants.
4. In `reference/obb_genesis.py`, add the same `timestamp`, `version` and
   `nonce` to `NETWORKS["mainnet"]`. Then run
   `python3 reference/obb_genesis.py --write`. The vectors then carry the
   mined header and `"launched": true`.
5. Run the checks:

   ```text
   python3 reference/obb_genesis.py --check
   cargo test --release -p gnb-crypto genesis
   cargo test --release -p gnb-crypto --test obb_genesis_vectors --test obb_genesis_process_chain
   ```

   Then run the workspace tests.
6. The genesis constants are compiled into `gnb-crypto`, so rebuild and
   re-pin the browser wallet core (`scripts/build-wallet-wasm.sh`).
7. Start the first nodes:

   ```text
   obenblock --chain obenblock --carryover-snapshot bloch-g3-carryover.tsv …
   ```

   The binary is still named `gnb` until the rebrand. The first node
   verifies the genesis proof and its pinned id before it writes anything.

### Example run

The vectors include this run as `mainnet.rehearsal`, with
`T = 1,792,281,600`. It is not the mainnet genesis.

- nonce: 3,296,446,213;
- version: `0x20002000`;
- id: `00000000de9ea0164eb18a9de90088dff8fb4768788ead781036195918b27a13`.

`gnb-mine-genesis` searches the nonces in one range per thread and stops at
the first hit, so when a version has more than one solution the nonce it
prints depends on the number of threads. The rehearsal above is what a
32-thread host finds (the launch kit's rehearsal compares with it).

## Regtest

```text
gnb --chain obenblock --regtest --carryover-snapshot bloch-g3-carryover.tsv
```

The regtest genesis was mined with
`gnb-mine-genesis --chain obenblock --regtest` (its text names the regtest
founder key, so it has its own id). The test
`node/tests/obb_regtest_genesis.rs` boots a fresh data directory through
`genesis_init`, mines blocks on it with SHA-256d through the real template
and acceptance code, and restarts the node.

## Public test network

A third ObenBlock network, added on 2026-12-22 for public tests before the
mainnet genesis: `gnb --chain obenblock --testnet`. It is **not launched**:
its genesis is a placeholder of its own (`TEST NETWORK GENESIS PLACEHOLDER`
in `crates/gnb-crypto/src/core/genesis.rs`), so a node refuses to start on
it and names the command that mines it, exactly as on mainnet.

| | public test network |
| --- | --- |
| chain id | `0x4F420003` |
| ports | 18112 (P2P), 18212 (RPC), 18312 (metrics) |
| P2P protocol id | `/obenblock-testnet/pq/1.0.0` (handshake 3: `/obenblock-testnet/pq/3.0.0`) |
| default data directory | `./obenblock-testnet-data` |
| DNS seed | none yet |
| addresses | the test family (`obb1t…`, `obb1n…`, `tobb1z…`), shared with regtest |
| coin | test coins without value; shown as tOBB by the launch kit |
| header bits | `0x1d00ffff` (pow limit, difficulty 1), as mainnet |
| ASERT anchor | genesis height and time, launch bits `0x1c21518b` (about 1.1 GH/s at 30 s blocks: a lower estimate of the test hosts' CPUs, to be replaced by a bench on a host before the genesis is mined) |
| timestamp, version, nonce, block id | **set when it is mined** |

Everything else is mainnet's, so that the test network rehearses the real
genesis path and no rule exists for it alone:

- **Ledger**: the mainnet construction under the test chain id: the
  carry-over paid to the 16 snapshot keys (not locked) and the 36 founder
  tranches on the mainnet founder key (key hash
  `e986db5149cff7499b282a048272a09aff0af4ff`). The genesis text is mainnet's
  with the word "testnet", so the coinbase, its txid and the block id are
  this network's own.
- **Rules**: every activation table reads as mainnet's (the two hardening
  heights at 0, PoWit and the liveness rules from height 0, the 256-bit
  address form, the suite 0x0004 and the hash-based witness key format not
  scheduled), the PoCI clock is mainnet's (720 / 60 / 720) and the witness
  key format is today's.
- **Refusals**: a node does not start on the placeholder; a build with the
  `test-pow-limit` feature does not run on this network (as on mainnet;
  such builds are for `--regtest`); the launch kit builds no release and
  installs none for `NETWORK="testnet"` until the genesis is mined.

A process is started for one test network. Regtest and the public test
network share the address family, so an address does not say which of the
two a key is used on: the node, `gnb-cli` and the wallet fix it from their
flags (`--testnet` or `--regtest`), and a key of the test family then signs
for that network alone (`chain::set_process_network`). A transaction signed
for one is invalid on the other and on mainnet, because the chain id is in
every signature.

What is still open before this genesis is mined: the launch bits (a bench on
a host), and whether the ledger gains a commitment to the bridge vault set
from the fee rules under review. The list of open blockers above is
mainnet's; it does not apply here.

A rehearsal of the search (not a genesis; the example timestamp of the
vectors):

```text
gnb-mine-genesis --chain obenblock --testnet --timestamp 1792281600 --rehearsal
```

finds version `0x20000000`, nonce 1,086,392,162 and the block id
`000000004eef1fdc…356e0ea2` (display order), recorded in
`reference/obb_genesis_vectors.json` under `testnet.rehearsal` and checked
by `crates/gnb-crypto/tests/obb_genesis_vectors.rs`.
