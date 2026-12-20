# ObenBlock mainnet launch runbook

This runbook launches ObenBlock mainnet on three servers. Every step runs
from the Mac, through `obb-launch.sh` in this folder. Each step prints what
it did; the checks to make before you go on are listed after each step.

The code launched is branch `obenblock/mainnet-launch` (kHeavyHash proof of
work, PoCI from genesis, the node's CPU miner, the explorer API and the
site). What that means for the launch:

- **The proof of work is kHeavyHash, and there is no Stratum endpoint.**
  The header is 88 bytes with a 64-bit nonce; the proof is Kaspa's
  kHeavyHash over a pre-pow hash of the header, the time and the nonce, and
  the block id is SHA-256d of the header (a different value, with no leading
  zeros). The node has no Stratum server, and Bitcoin SHA-256d ASICs and
  Bitcoin Stratum firmware cannot mine this chain. Kaspa-class ASICs compute
  the same function, but they speak Kaspa's stratum dialect: the bridge
  between it and an ObenBlock node is a draft (`docs/obip/obip-0015.md`) and
  is **not shipped**. At launch, mining is the hosts' own CPU miners (the
  node's `--mine`) and anyone who solo mines through `getblocktemplate`
  header jobs and `submitblock` on a node's RPC
  (`docs/OBENBLOCK-MINING.md`). See "Mining".
- **PoCI is strict from genesis.** The first 4 epochs (24 h) have no
  finality. The configuration that then enters into force is built from the
  witness share work of those epochs, and only at block 3,600 (one epoch of
  burial). **No witness running from the genesis means no finality, ever,
  and the first outside witness would own it.** The kit runs one witness on
  each host, from the first start.
- The genesis target is sized for 1 TH/s of kHeavyHash; stall relief lowers
  it while blocks are late (see "First blocks").

| Host | Login | Role |
| --- | --- | --- |
| 136.244.93.186 | key `~/.ssh/edgevana_fleet_g4`, user `ubuntu` | build host; node (mining), witness, explorer API |
| 209.250.236.240 | key `~/.ssh/edgevana_fleet_g4`, user `ubuntu` | node (mining), witness, explorer API |
| 152.236.5.112 | password only (`senha:` line of `~/Desktop/gnb-servidor-teste-152.txt`), user `ubuntu` | node (mining), witness, explorer API |

On every host:

| Item | Value |
| --- | --- |
| users | `obenblock` (node), `obenblock-api` (explorer API) |
| binaries | `/opt/obenblock/current/` → `/opt/obenblock/releases/<id>/` (the id carries a content digest) |
| data | `/var/lib/obenblock` (archive node), with `witness/` (KES key, vote record) |
| config | `/etc/obenblock/obenblock.env`, `explorer-api.env`, `rpc.key`, `explorer-api.key`, `witness.pw` (0600 root, given to the node by systemd `LoadCredential`) |
| units | `obenblock-node`, `obenblock-explorer-api` |
| ports | P2P 18110/tcp public (ufw); no Stratum port; explorer API 2087/tcp from Cloudflare's IPv4 ranges only (ufw per range AND the nftables table `inet gnb_explorer` of `obenblock-explorer-firewall`, re-applied every 5 min); RPC 18210 and metrics 18310 on 127.0.0.1 only |
| explorer API | TLS on 2087 with a Let's Encrypt certificate for `nodeN.obenblock.xyz` (+ the sslip.io name as a second SAN during the move); every request HMAC-signed by the Worker (`OBB_API_AUTH=hmac+static` at launch, then `hmac`); clock on NTP |
| node | `--miner-address <OWNER> --mine --mine-threads <logical CPUs - 2> --witness-key … --share-threads 1 --rpc-api-key-file … --archive --metrics`, `--peer` = the other two hosts |
| miner | the node's own `--mine` (`NODE_MINE="on"`, `MINER_THREADS="auto"`); every block it finds pays `OWNER_ADDRESS` |
| payout | `OWNER_ADDRESS` = `obb1q52273b58c1032291d562f582c413bbf05efabcdd0df82055`, the owner's GnB miner key `gnb1q52273…df82055` in ObenBlock notation (same key hash; only the prefix differs) |

There is no separate miner unit. The SHA-256d kit ran `obenblock-cpu-miner`
through the node's Stratum V1 server and an external job server
(`obenblock-stratum.service`); those were Bitcoin-dialect SHA-256d software
and cannot mine kHeavyHash. `deploy` stops and removes their units, env
files and ufw rules on a host that still has them.

Optional, off by default: the kHeavyHash stratum bridge for ASICs
(`ASIC_BRIDGE="on"`, `ASIC_BRIDGE_ALLOW="<the miners' addresses or CIDRs>"`
in `kit.conf`; `README.md` here, `docs/obip/obip-0015.md`). It has not been
tested on ASIC hardware. Decide before `build`: a release built with the
option off has no bridge binary, and `deploy` refuses to install the bridge
from it. Test one device against one host before you rely on it.

The kit never stops, starts, edits or removes GnB's `gnb-node`, its data
(`/opt/gnb`, `/var/lib/gnb`) or any `bloch-*` unit. `preflight` and
`verify` report their state and nothing more.

## The command sequence

```
cp kit.conf.example kit.conf
./obb-launch.sh preflight
./obb-launch.sh genesis --rehearsal
./obb-launch.sh dns
./obb-launch.sh genesis
git -C <SRC_DIR> add <the four files the step prints>
git -C <SRC_DIR> -c user.name=gnb-smh -c user.email=gnb-smh@proton.me commit -m "obenblock: mainnet genesis <id>"
./obb-launch.sh build
./obb-launch.sh deploy
./obb-launch.sh explorer-tls
./obb-launch.sh start
./obb-launch.sh verify
./obb-launch.sh backup-keys
./obb-launch.sh site
```

then the `node scripts/site-launch-fill.mjs …` and `npx wrangler …`
commands that `site` prints, run by the owner, and once the Worker reads
all three origins: `./obb-launch.sh explorer-auth hmac` and the key
rotation of step 8.

## 0. Prepare (the day before)

1. The launch checkout is the worktree of `obenblock/mainnet-launch`
   (`/Users/tiagobulhoes/worktrees/obenblock-mainnet`). Merge this kit's
   branch into it if it is not merged yet. Note the commit.
2. Fill `kit.conf` (copy it from `kit.conf.example`):
   - `OWNER_ADDRESS`: already the owner's key in `obb1` form (both forms
     are recorded there);
   - `SRC_DIR`: the launch checkout;
   - `LAUNCH_TS`: the launch moment in Unix seconds, or empty for the moment
     the genesis step runs;
   - `EXPLORER_NAMES`: the explorer origin names (default
     `node1/node2/node3.obenblock.xyz`); remove an entry to use the host's
     sslip.io name instead.
3. Create the DNS records `./obb-launch.sh dns` prints, in the Cloudflare
   dashboard of `obenblock.xyz`: the three A records `node1/node2/node3`
   (the host's IP, proxy status **DNS only**, grey cloud) and the CAA record
   `obenblock.xyz CAA 0 issue "letsencrypt.org"`. The A records must resolve
   before step 4.
4. Rehearse the genesis step. It runs on a scratch copy at the documented
   rehearsal time and never touches `SRC_DIR`:

   ```
   ./obb-launch.sh genesis --rehearsal
   ```

   It must end with `GENESIS BLOCK ID (display order): <64 hex>` (the id is
   SHA-256d of the header: no leading zeros) after the genesis tests pass.
   No kHeavyHash rehearsal id is documented yet
   (`reference/obb_genesis.py` `MAINNET_REHEARSAL` is `None`), so the step
   says so and compares nothing; once the reference records one, paste it
   into `REHEARSAL_GENESIS` in `obb-launch.sh` and `rehearse-regtest.sh`
   and the step checks it (`rehearsal genesis reproduced`).
5. Run the read-only checks:

   ```
   ./obb-launch.sh preflight
   ```

   Check for each host:
   - `sudo=passwordless` on 136 and 209, `sudo=password-ok` on 152;
   - `gnb-node=inactive` (GnB is stopped on these hosts);
   - no `port … in use` line for 18110, 18210, 18310, 2087;
   - `python3` present, `ufw: Status: active`. If ufw is inactive the rules
     are recorded but not enforced; decide this before the launch.
   Port 80 must be free for the certificate step.
6. Hashrate: there is nothing to rent for the launch. Bitcoin ASIC rentals
   (MiningRigRentals, NiceHash SHA-256) cannot mine kHeavyHash, and
   Kaspa-class ASICs have no endpoint to connect to until the stratum bridge
   exists ("Mining" below). Plan the first blocks on the hosts' CPUs and
   stall relief ("First blocks").

## 1. Genesis (launch day, T − about 1 h)

```
./obb-launch.sh genesis
```

Type `MINE` when asked. The step:

1. copies `SRC_DIR` to `136:~/obenblock-launch/src` (without `.git`,
   `target/`, this kit's `state/` and `kit.conf`: no secret leaves the Mac);
2. builds `gnb-mine-genesis` and mines the kHeavyHash proof of the 88-byte
   header at `LAUNCH_TS` (Bitcoin's Merkle root over the coinbase txid, the
   body commitment in the coinbase);
3. writes the constants into `crates/gnb-crypto/src/core/genesis.rs` and
   `reference/obb_genesis.py`, rewrites `reference/obb_genesis_vectors.json`
   and checks the reference;
4. runs the genesis, Merkle and kHeavyHash mining tests
   (`obb_kheavyhash_mining`; `--full-tests`: the whole workspace);
5. copies the four changed files into a scratch tree, checks them, and only
   then replaces them in `SRC_DIR` together.

Before you go on:

- the step ends with `GENESIS BLOCK ID (display order): <64 hex>` (not
  zero-prefixed: the id is not the proof-of-work hash);
- `git -C $SRC_DIR status` shows exactly the four files;
- commit them with the command the step printed. **The build refuses a
  tree with uncommitted or untracked files** and a genesis that differs
  from the committed one, so the release is exactly that commit.

The timestamp is also the ASERT anchor time. A block may not be stamped more
than 600 s ahead of the nodes' clocks, and none can come before `LAUNCH_TS`:
never set it more than a few minutes in the future. A timestamp somewhat in
the past is harmless (stall relief already counts from it).

The browser wallet core compiles the genesis constants in: rebuild and
re-pin it with `scripts/build-wallet-wasm.sh` in `SRC_DIR` and commit, for
the site (step 8).

## 2. Build

```
./obb-launch.sh build
```

On 136, from the committed tree:

- `obenblock` (the node, built as `gnb`; the build refuses a node that
  still takes `--stratum`), `obenblock-cli`, `obenblock-wallet`,
  `obenblock-mine-genesis`;
- no Stratum software, unless `ASIC_BRIDGE="on"`: then also
  `obenblock-kheavy-bridge` (the kHeavyHash bridge of
  `tools/obenblock-stratum`);
- the launcher, units, host scripts, explorer API, carry-over snapshot,
  `RELEASE` and `SHA256SUMS`, as
  `obenblock-release-<commit>-g<last 8 hex of the genesis id>-c<content digest>`.

The tarball and its `.sha256` are copied to `state/dist/`.

Before you go on: `RELEASE` shows `genesis=<raw id>` equal to the genesis
step's raw id, `pow=kheavyhash` and `stratum=none`; the Mac's checksum check
says OK.

## 3. Deploy

```
./obb-launch.sh deploy
```

For each host the step copies the tarball and the explorer API key to
`/tmp/obenblock-kit/` and runs `install.sh` with sudo. It:

- checks `SHA256SUMS`; refuses a release without a mainnet genesis, a port
  that belongs to another process, and a release id that is already
  installed with other contents;
- creates the users; installs the release and points `current` at it
  (`previous` keeps the last one);
- writes the env files (`OBB_NODE_MINE`, `OBB_MINE_THREADS` among them);
  creates `rpc.key` once;
- retires what the SHA-256d kit installed for Stratum, if present: the
  `obenblock-cpu-miner` and `obenblock-stratum` units (stopped, disabled,
  deleted), `miner.env`, `stratum.env` and the `ObenBlock stratum` ufw
  rules;
- **generates the host's PoWit witness key** once (`obenblock-cli
  witnesskeygen`, KES depth 12, 4,096 epochs ≈ 2.8 years) in
  `/var/lib/obenblock/witness/`, with a random password in
  `/etc/obenblock/witness.pw` (0600 root; the node reads it through systemd
  `LoadCredential`; it is never logged or put on a command line). It prints
  the witness id;
- installs and enables the units; opens 18110 and, for the
  explorer API, 2087 from each Cloudflare IPv4 range in ufw; installs and
  starts `obenblock-explorer-firewall` (+ its 5-minute re-apply timer: the
  nftables table `inet gnb_explorer`, nothing else) — the API's drop-in
  requires it and refuses to start without the table; turns NTP on if it is
  off (the API refuses requests 60 s off);
- if the node already runs (an upgrade or a config change), restarts the
  node and then the explorer API on the new release, one host at a time.

The explorer API's shared secret is created once on the Mac
(`state/secrets/explorer-api.key`), the same on the three hosts: it is the
Worker secret `OBB_API_KEY`.

Before you go on: each host prints `witness key … (witness id …)` and
`installed release <id> (genesis <raw id>); units enabled, not started`.

## 4. Explorer API certificates

```
./obb-launch.sh explorer-tls
```

It prints the DNS records again, then on each host checks that the names
resolve to that host, and gets one Let's Encrypt certificate for
`nodeN.obenblock.xyz` and the host's sslip.io name (certbot standalone;
`EXPLORER_SSLIP_SAN="off"` drops the second name at a later issuance). The hooks live in this certificate's own renewal file:
80/tcp is opened only if it was not already allowed, and only the rule the
kit added is deleted afterwards. The certificate is copied to
`/etc/obenblock/tls`, and the explorer API is enabled and started.

The Worker's `OBB_ORIGINS` are `https://nodeN.obenblock.xyz:2087`, its
`OBB_FALLBACK_ORIGINS` the sslip.io names (used only while no in-zone origin
answers). If port 80 is taken on a host, the step refuses: leave that host out
of the origins, or set `EXPLORER_TLS="none"` and use a Cloudflare Tunnel
(`deploy/explorer-api/README.md`).

## 5. Start

```
./obb-launch.sh start
```

On 136 first, then 209, then 152: the node (waits for its RPC; it starts
mining with `--mine` as soon as it runs), then the explorer API. It refuses
a host where an `obenblock` process runs outside the unit.

The node writes the genesis ledger on its first boot (the log says
`carryover VERIFIED: 452726 Bloch outputs`; 72 vesting tranches), after
checking the genesis proof and its pinned id. The step prints, per host:

```
obenblock-node active
miner: the node mines (--mine, auto threads)
explorer-api active
```

Nothing listens for miners: there is no Stratum URL to hand out.

## 6. Verify

```
./obb-launch.sh verify
```

It runs `status.py` (as root, read-only) on each host, takes two samples
15 s apart, and prints one row per host and `RESULT OK` or `RESULT FAIL`.

FAIL means one of these:

- not exactly one node process; the node unit not active; a node running
  another release than `/opt/obenblock/current` (a deploy that was not
  restarted);
- the RPC silent, public, or without its API key;
- chain id not `0x4f420001`; genesis differs from the mined one or between
  hosts;
- **a chain split**: different block ids at the lowest common height, or
  different finalized checkpoints at one height; tips more than 29 blocks
  apart; a node syncing or behind;
- a peer list without the other two kit hosts;
- the node not mining (`--mine` missing while `NODE_MINE="on"`), with the
  wrong thread count (`--mine-threads`, logical CPUs − 2), or not hashing
  (the node's CPU time between the samples); `--mine` on while the plan
  says off;
- a unit of the SHA-256d kit still active (`obenblock-cpu-miner`,
  `obenblock-stratum`);
- the ASIC bridge: running while `ASIC_BRIDGE` is off; or, while it is on,
  not installed, not active, not listening, without a ufw rule, without a
  job from the node, or with a block the node refused;
- the witness missing or halted; and, from block 3,600 + 2 checkpoint
  intervals on: PoCI not active, the host's witness not in the PoCI
  configuration in force,
  or none of its votes included in the chain; a finality conflict.

WARN: GnB running, the explorer API not active, a tip that did not move between the samples (normal while only CPUs
mine at the launch difficulty), finalized heights apart, a witness whose
last included vote is more than an epoch old, no share work in the
bootstrap epochs.

Run it a few minutes after the start, after the first block, during the
bootstrap (the witnesses must show share work), and after block 3,600 (the
witnesses must be in the configuration and voting).
`./obb-launch.sh logs <host> [lines] [obenblock-explorer-api]` shows a
journal (default: the node's, where the miner logs).

There is no Stratum check: nothing serves Stratum.

## 7. Back up the keys

```
./obb-launch.sh backup-keys
```

Copies each host's witness directory (KES key, vote record, high-water
file) and vote records into `state/secrets/keys-<host>-<time>.tgz` (0600).
Keep them off the hosts.

- A witness key must never run on two nodes at once (PoCI §8: a double vote
  is evidence and bars the key). Restore a backup only on a replacement host
  with the original stopped; the signer's rollback guard halts signing if
  its record is stale, and `gnb-cli powitsignerclear` clears it once the
  operator has checked (`docs/RUNNING.md`, "Witness signer protection").

## 8. Site and Worker

```
./obb-launch.sh site
```

Refuses unless the last verify was `RESULT OK`. It copies `site/`,
`worker/`, `wrangler.toml` and `scripts/site-launch-fill.mjs` from
`SRC_DIR` to `state/site-deploy/` and:

- writes `launch.json` (genesis hash, launch time, seed nodes, release id
  and tarball SHA-256, the launch bits; no Stratum endpoint: the pages say
  in fixed text that pool and ASIC mining need a kHeavyHash stratum bridge
  that is not shipped yet, and that solo mining uses
  `getblocktemplate`/`submitblock`), checked against every `data-launch` key of the pages, and
  fills the pages with `--strict` when `node` is installed;
- sets the Worker's `[vars]` in the copied `wrangler.toml`:
  `OBB_ORIGIN_ZONE=obenblock.xyz`, `OBB_ORIGINS` (the three
  `https://nodeN.obenblock.xyz:2087`), `OBB_FALLBACK_ORIGINS` (the sslip.io
  names), `OBB_CHAIN_ID=0x4f420001`, `OBB_GENESIS_HASH` (`getblockhash 0`
  of the mined genesis, the raw order the origins sign);
- prints the commands, which it never runs:

```
cd state/site-deploy
node scripts/site-launch-fill.mjs launch.json site --strict
npx wrangler login
npx wrangler secret delete OBB_ORIGINS
npx wrangler secret put OBB_API_KEY < state/secrets/explorer-api.key
npx wrangler deploy
```

(with absolute paths; `secret delete` removes an `OBB_ORIGINS` secret of an
older deploy, a variable and a secret cannot share a name). Then check
`https://obenblock.xyz/api/originstatus` (the three hosts `ok`, `fallback:
false`), `https://obenblock.xyz/api/getnetworkinfo` (`chain_id`
`0x4f420001`) and `https://obenblock.xyz/#launch`.

Once the three origins have answered through the Worker:

1. `./obb-launch.sh explorer-auth hmac` (the API stops accepting the old
   static header);
2. rotate the shared key: move `state/secrets/explorer-api.key` aside, run
   `./obb-launch.sh deploy` (a new key is created and installed; the running
   units are restarted), then
   `npx wrangler secret put OBB_API_KEY < state/secrets/explorer-api.key`;
3. later, empty `OBB_FALLBACK_ORIGINS` in `wrangler.toml`, redeploy the
   Worker, and set `EXPLORER_SSLIP_SAN="off"` for the next certificate.

## Mining

What can mine ObenBlock at launch:

| Who | How |
| --- | --- |
| the three hosts | the node's own CPU miner: `--mine --mine-threads <logical CPUs − 2> --miner-address <OWNER_ADDRESS>` (`NODE_MINE`, `MINER_THREADS` in `kit.conf`) |
| a solo miner with its own node | the same flags, or `getblocktemplate` header jobs + `submitblock` on the node's RPC (`docs/OBENBLOCK-MINING.md`, `reference/obb_job.py`) |
| a pool, an ASIC, a rental | **nothing yet** |

- `getblocktemplate` answers `"pow": "kheavyhash"` with a `kheavyhash`
  object: the job's pre-pow hash, time window and bits. A miner rolls the
  64-bit nonce over `kHeavyHash(pre_pow_hash, time, nonce)` and returns a
  solution with `submitblock`. The RPC is on 127.0.0.1 with the API key
  `/etc/obenblock/rpc.key` on the kit's hosts; it is not a public mining
  endpoint.
- **ASIC mining needs a kHeavyHash (Kaspa-dialect) stratum bridge.** One is
  in the tree (`tools/obenblock-stratum`, the draft
  `docs/obip/obip-0015.md`) and the kit installs it with `ASIC_BRIDGE="on"`
  (off by default). Kaspa-class ASICs compute kHeavyHash, so the hardware
  fits at the hash level; the bridge mines blocks with software clients on
  regtest, but **no ASIC has been connected to it**. It is solo: every
  block pays `OWNER_ADDRESS`. There is no pool that pays out.
- Bitcoin SHA-256d ASICs, Bitcoin Stratum V1/V2 firmware, NiceHash SHA-256
  and MiningRigRentals SHA-256 rigs cannot mine this chain. Do not publish
  a Stratum URL: nothing on the hosts listens for one.
- `tools/obenblock-stratum` is the kHeavyHash stratum bridge (Kaspa stratum
  dialect) and a CPU client of it. It is part of a release only with
  `ASIC_BRIDGE="on"`, and it has not been tested on ASIC hardware.
- A found block shows in `./obb-launch.sh logs <host>` and as a moving tip
  in `verify`.

## First blocks: what to expect

The genesis is anchored at the launch difficulty, 1 TH/s of kHeavyHash
(`OBB_LAUNCH_BITS = 0x1b0961eb`). ASERT cannot lower block 1, whose parent
is the genesis; stall relief does (DESIGN §5.1): once a block is 180 s
late its target doubles every 30 minutes, in 60 s steps. The slow start
pays almost nothing for the first blocks (the subsidy ramps up over 5,760
blocks).

Median times from the genesis timestamp (`lib/first_blocks.py`, the
consensus formulas, Monte Carlo):

| hashrate | block 1 | block 10 | block 100 | block 1,000 |
| --- | --- | --- | --- | --- |
| 1 MH/s | 6.6 h | 28 h | 5.6 d | 50 d |
| 10 MH/s | 4.8 h | 20 h | 34 h | 5.9 d |
| 100 MH/s | 3.2 h | 14 h | 23 h | 36 h |
| 1 GH/s | 1.6 h | 8 h | 17 h | 28 h |
| 10 GH/s | 25 min | 3.4 h | 10 h | 21 h |
| 100 GH/s | 3 min | 43 min | 4.2 h | 15 h |
| 1 TH/s | 19 s | 5 min | 50 min | 8.3 h (on schedule) |

CPU note: the kHeavyHash rate of the hosts' CPUs with the node's `--mine`
has not been measured for this runbook (the SHA-256d figures of
`obenblock-cpu-miner --bench` do not apply; kHeavyHash is far slower per
hash on a CPU). Measure it on the build host before the launch
(`gethashrate` on a node that mines, or the miner's log lines) and read the
row for it: `python3 lib/first_blocks.py 5M` (also with `--start-delay <s>`
if the miners start later than `LAUNCH_TS`). With CPUs only, the launch
difficulty is reached through stall relief: expect the first block hours
after `LAUNCH_TS`, not seconds.

Finality: none before block 3,600 (24 h of epochs plus one epoch of burial
at 30 s blocks, so about 30 h after the genesis if blocks are on schedule,
later if they are not). Wallets and exchanges treat everything before it as
provisional.

## Known issues from the rehearsal (2026-10-19)

That rehearsal ran the SHA-256d code. The kit has not been rehearsed end to
end on kHeavyHash yet: run `rehearse-regtest.sh` on the build host before
the launch.

- **Fixed (branch `obenblock/poci-net-fix`): peers banned each other on
  PoWit votes after the PoCI launch height.** A PoCI vote's v3 signature
  covers the `config_id` in force at the voter's tip, and the vote does not
  carry it. Right after a handoff (every finalized epoch boundary) a node
  one block ahead or behind verifies a neighbour's honest vote under
  another configuration; the signature fails there, and gossip classified
  that as `invalid attestation signature`, a context-free fault: the author
  was disconnected and discouraged, and the hosts split into partitions
  finalizing different checkpoints. The node now refuses such a vote for
  its own view only (`Ignore`, never misbehaviour; the deliverer keeps the
  verification charge unless the vote verifies under the previous
  configuration), and a misbehaviour line now names the refusal reason
  (rate-limited). Regression tests: `ingress::tests::poci_vote_under_another_configuration_is_not_a_fault`,
  `node/tests/poci_partition.rs` `votes_across_a_handoff_are_never_a_peer_fault`.
- **Fixed (same branch): finality stuck at the launch checkpoint.** Each
  witness share thread mined, admitted and gossiped every share it found;
  where shares are cheap (regtest at the pow limit, and any block whose
  bits are easy) that is thousands per second, which filled every node's
  share pool and the transaction topic until gossipsub dropped frames,
  votes among them (`absent_weight` over a third with votes in the chain;
  configurations built from very uneven share work). A witness now
  publishes at most one share per attested block. That rehearsal also paced
  its SHA-256d CPU miners (a pause after each block): unpaced, regtest at
  the pow limit runs at tens of blocks per second, which no node, the
  5-block checkpoint interval or the 20-block vote lifetime is made for.
  **Open for kHeavyHash:** that miner is gone and the node's `--mine` has
  no pause, so `rehearse-regtest.sh` now mines on one node with one thread
  by default (`MINER_NODES`, `MINER_THREADS_REG`); whether regtest finality
  advances at that block rate has to be confirmed by a new rehearsal. The
  "not in the witness set" FAIL read the share-work set of the
  epoch; `status.py` now reads the key's weight in the PoCI configuration
  in force (`getpowitinfo.poci.signer_weights`).
- **Three equal witnesses: one host down halts finality.** Strict PoCI
  needs more than two thirds of the configuration in force (§3 of
  `docs/DESIGN-obenblock-poci.md`): with three keys of equal weight that is
  all three (2/3 is not enough). If one host is offline, blocks go on but
  nothing is finalized until it returns: wallets and exchanges wait, and
  the absent key is not pruned (a stall is not absence, §4.1). The rule is
  not changed. Operational guidance:
  - run four or more witness keys, each on its own machine and power or
    network domain, with weights as even as possible: with four equal keys
    one may be down (3/4 > 2/3); with seven, two;
  - never run one key in two places (the signer lock and the rollback
    guard stop the second instance; a double vote is evidence and a
    100-epoch ban, §5); a standby host takes over with the same key only
    after the first one is stopped for good;
  - watch `getpowitinfo.poci.absent_weight` (`over_a_third`) and the
    `verify` warning for a witness whose last included vote is more than
    an epoch old; restore the host before an outage outlasts what
    settlement can wait;
  - if a key is lost for good with no quorum left, recovery is the
    coordinated `setfinalitycheckpoint` procedure of §7, never automatic.
- After the hosts' CPU blocks become rare (outside hashrate raises the
  difficulty), the CPU witness share threads still produce the only witness
  share work; an outside party mining witness shares with kHeavyHash ASIC
  hardware could grow its weight, limited by the growth cap
  (DESIGN-obenblock.md §6.3).

## Stop and rollback

| Command | Effect |
| --- | --- |
| `./obb-launch.sh stop [host…]` | stops and disables the obenblock units; data kept |
| `./obb-launch.sh rollback [host…]` | `current` back to `previous`, that release's units reinstalled, every enabled obenblock unit restarted (also a failed one) |
| `./obb-launch.sh remove [host…]` | stops the units and deletes them, their drop-ins, the kit's ufw rules (by their `ObenBlock` comment) and the explorer certificate; moves `/etc/obenblock`, `/opt/obenblock`, `/var/lib/obenblock` (with the witness keys) to `*.removed-<UTC time>`; deletes nothing else |

A wrong genesis (a wrong timestamp, for example) is a new chain:

1. `stop` on all hosts, then `remove` on all hosts (the data is moved
   aside);
2. revert the genesis commit in `SRC_DIR`;
3. repeat steps 1 to 6. The witness keys are generated anew by `deploy`
   (the old ones are in the moved-aside data and in your backups).

## Rehearsal (done before the launch)

`rehearse-regtest.sh` runs the kit end to end on the build host, without
root or systemd and without touching any service:

```
~/worktrees/obb-remote.sh run ~/worktrees/obenblock-launch bash deploy/obenblock-launch/rehearse-regtest.sh
```

It covers: the kit tests; `genesis --rehearsal` on a scratch copy; the
release build (and that it carries no Stratum tool and a node without
`--stratum` flags); a staged install with the real owner address and a real
witness key; a loopback boot of the rehearsal mainnet genesis (owner
address valid in both forms, `getblocktemplate` answering
`pow: kheavyhash`, a `--stratum` flag refused); the placeholder build's
refusal; three regtest nodes from the release launcher on separate ports,
peered, each with a witness, the node(s) of `MINER_NODES` mining with
`--mine`, run past the regtest PoCI launch height (100) until finality
advances; `status.py` + `verify_summary.py` on them; the explorer API over
TLS; the node's `obb_kheavyhash_mining` test; the site values; a clean stop.

What it cannot cover: systemd (units, `LoadCredential`, sandboxing are
checked statically and with `systemd-analyze` only), ufw, certbot and the
DNS names, the password host's expect path, the real hosts' CPUs and
network, any Stratum path (there is none), kHeavyHash ASICs, mainnet
difficulty and timing (regtest blocks are at the pow limit), the Worker and
wrangler.
