# ObenBlock mining: kHeavyHash, getblocktemplate and submitblock

Status: implementation notes (docs/DESIGN-obenblock.md §4; the proof of work
is specified by [OBIP-14](obip/obip-0014.md)). Everything here applies only
when the node runs the kHeavyHash proof of work scheme (`core::pow_scheme`,
set at startup by the chain parameters). A GnB node is unchanged: its
built-in miner is GnB-SMH and `getblocktemplate` has no `kheavyhash` object.

This page replaces the SHA-256d interface of the abandoned first chain (the
`sha256d` object, its `stratum` sub-object and `previousblockhash`). Those
fields no longer exist.

Code: `node/src/pow/mod.rs` (CPU search), `node/src/mining/kheavy.rs`
(pool interface), `node/src/template.rs` (block version, parent order),
`crates/gnb-smh/src/obb_pow.rs` and `crates/gnb-smh/src/kheavyhash.rs` (the
proof). Reference: `reference/obb_job.py`, vectors
`reference/obb_job_vectors.json` (produced by
`node/tests/obb_kheavyhash_mining.rs`, recomputed by
`reference/obb_job_test.py` from the job fields alone, the computation a
pool does). The header root is specified in docs/CONSENSUS.md, "Header
Merkle root and body commitment (ObenBlock)" (`reference/obb_merkle.py`).

**What works today.** `getblocktemplate` header jobs and `submitblock`
(section 3), and the built-in CPU miner on regtest and development chains
(section 2), and a Kaspa-dialect stratum bridge on top of them,
`tools/obenblock-stratum` (section 4, [OBIP-15](obip/obip-0015.md), a
draft). **What is not established:** that a real ASIC mines through that
bridge. No device has been tested against ObenBlock. Compatibility is
established at the hash-function level (bit-exact against Kaspa's code),
and the bridge's dialect only against the source of the reference Kaspa
bridge and against software clients written from it.

## 1. The header and the proof

```text
offset  size  field                 source in getblocktemplate (kheavyhash object)
     0     4  version, u32le        version (0x20000000); the bits of version_rolling_mask are free
     4    32  parents_commitment    parents_commitment (header byte order)
    36    32  merkle_root           Bitcoin's root of the txids (section 3.3)
    68     8  time, u64le           curtime, in [mintime, maxtime] (section 3.5)
    76     4  bits, u32le           bits (hex)
    80     8  nonce, u64le          noncerange 0000000000000000ffffffffffffffff
                                                                    = 88 bytes
```

```text
block_id     = SHA-256d(header)
pre_pow_hash = SHA-256d("OBB-PREPOW-v1" ‖ u32le(version) ‖ parents_commitment ‖ merkle_root ‖ u32le(bits))
pow_hash     = kHeavyHash(pre_pow_hash, time, nonce)
valid       <=> pow_hash, read as a 256-bit little-endian integer, <= target
```

`target` is big-endian hex in the template. kHeavyHash is Kaspa's function,
bit for bit (DESIGN-obenblock.md §4.1; `reference/kheavyhash.py`; 32 vectors
from rusty-kaspa's code in
`crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json`). The block id is not
the proof-of-work hash: a block's id generally has no leading zeros.

A kHeavyHash miner is given three things: the 32-byte `pre_pow_hash`, the
`time` and a target. It searches the 64-bit nonce and never sees the
header.

- **version**: the bits outside `0x1fffe000` must equal `0x20000000`. A
  pool or a software miner may set the 16 free bits, but the version is
  inside `pre_pow_hash`: each value is a new job. A Kaspa-protocol miner
  cannot roll it.
- **time**: consensus requires at least the latest parent timestamp and at
  most 600 s ahead of the validating node's clock, and the time also
  selects the stall-relief step of `bits` (section 3.5). `[mintime,
  maxtime]` is the range in which a time keeps the job's `bits`. The time
  is an input of kHeavyHash, so the pool, not the miner, chooses it: a new
  time is a new job (with the same `pre_pow_hash`).
- **merkle root**: inside `pre_pow_hash`. A new coinbase extranonce gives a
  new root and so a new `pre_pow_hash`.
- **nonce**: the full u64. Pools partition it between miners by nonce
  prefix (section 4), as Kaspa stratum does.
- **parents**: the template's `parents`, sorted ascending. The full list
  travels in the block.

## 2. The built-in miner

`--mine --miner-address …` mines with the CPU: it computes the kHeavyHash
matrix and the first cSHAKE state once per header, then searches the 64-bit
nonce, 262,144 nonces per thread per round (`pow::KHEAVY_ROUND_ATTEMPTS`),
with a fresh template after each round or at once on a new tip. It rolls
neither version nor time; a new template carries a new time. It is meant
for regtest (pow limit `0x207fffff`, about two hashes per block) and
development. One kHeavyHash is far slower on a CPU than one SHA-256d
(hundreds of kH/s per core, not tens of MH/s). Mainnet starts at 1 TH/s
(launch bits `0x1b0961eb`, DESIGN-obenblock.md §4.2), which a CPU does not
reach.

## 3. Pool interface

### 3.1 `getblocktemplate`

Everything a GnB template had stays (transactions, `depends`,
`coinbase_script_sig_prefix`, `coinbase_outputs`, `powit`,
`coinbase_merkle_branch`, size limits). Under kHeavyHash, `pow` is
`kheavyhash`, `pow_log2_n` is `null`, and the `kheavyhash` object adds:

| Field | Meaning |
| --- | --- |
| `header_layout` | the six fields above, as text |
| `pre_pow_layout` | the preimage of `pre_pow_hash`, as text |
| `pow` | the validity rule, as text |
| `version`, `version_rolling_mask` | block version (integer), BIP 320 mask (hex, `1fffe000`) |
| `parents_commitment` | header bytes 4..36 (hex, header byte order) |
| `bits`, `target` | compact bits (hex) and target (big-endian hex) of `curtime`: stall relief applied, the same value as the top-level `bits` and a header job's |
| `asert_bits` | the template's ASERT bits before stall relief (hex; the top-level `asert_bits` as hex) |
| `curtime`, `mintime`, `maxtime` | the job time and the time window that keeps `bits` (3.5) |
| `relief_step`, `next_bits_time` | the stall-relief step of the window, the first time of the next step (`null` without stall relief) |
| `noncerange` | `0000000000000000ffffffffffffffff` |
| `merkle_root_rule` | `bitcoin-sha256d` |
| `merkle_branch` | Bitcoin merkle branch of the coinbase (hex, hashing byte order); the same list as the top-level `coinbase_merkle_branch` |
| `extranonce_bytes` | 8 |
| `header_job` | `null`, or a job when one was requested (3.2) |

There is no `previousblockhash` and no `stratum` object.

The top-level `merkle_rule` is `bitcoin-sha256d` too, and
`coinbase_script_sig_prefix` is the 80-byte coinbase commitment (its last
32 bytes are the body commitment, which also covers the template's PoWit
section, so a pool must carry `powit` into the block exactly as listed).

`powit` is the hex of the PoWit section in the block's own wire format, the
bytes the block carries after its transactions and the bytes the body
commitment hashes. On ObenBlock (PoCI, docs/DESIGN-obenblock-poci.md) that
is:

```text
varint n ‖ n × witness share
varint n ‖ n × attestation (v3 vote)
varint n ‖ n × PoCI evidence (config_id ‖ two attestations)
varint n ‖ n × (u8 tag ‖ item)     membership list: exits (tag 0), then rejoins (tag 1)
```

An empty section is `00 00 00 00`. Copy the bytes verbatim; a pool that
re-encodes the section must use this layout (GnB's layout, without the PoCI
evidence list and the tags, produces a block whose body commitment fails).
The template's size budget counts the section in this same format.
(Fixed 2026-10-18: `powit` used to be the pre-PoCI encoding, so a block
built from it with PoCI evidence, a rejoin or an exit in the template was
invalid; header jobs were not affected. `node/tests/poci_template.rs`.)

### 3.2 Header jobs

```text
getblocktemplate [{"header_job": {"coinbase_script_pubkey": "<hex>", "extranonce": "<16 hex>"}}]
```

The node builds a complete block: the template's transactions and PoWit
section, and a coinbase paying `coinbase_outputs` to the pool's script (a
20-byte key hash or a 33-byte spend policy; anything else is refused before
any hash is spent) with the `script_sig`
`coinbase_commitment ‖ "/obb/" ‖ extranonce`. Without `extranonce` the node
picks a random one. Any other field in `header_job` is an error.
`header_job` returns:

| Field | Meaning |
| --- | --- |
| `header` | the 88-byte header, nonce 0, `time` = `curtime` |
| `pre_pow_hash` | the `pre_pow_hash` of that header (hex, 32 bytes) |
| `block` | the full block (`submitblock` wire hex), nonce 0 |
| `merkle_root`, `coinbase_txid`, `time`, `bits` | of that block |
| `mintime`, `maxtime` | the time window of `bits` (3.5) |
| `coinb1`, `coinb2`, `extranonce` | the coinbase wire bytes around the extranonce |
| `merkle_branch` | the Bitcoin merkle branch of the coinbase |

The extranonce is the last 8 bytes of the coinbase `script_sig`, so
`coinb1` ends with `"/obb/"` and `coinb2` starts with the input's
`sequence`. The answer is cached for 5 s per parameter set (the
`getblocktemplate` gate, L-8).

One header job serves every worker of a pool. For each worker the pool
picks an 8-byte extranonce, computes that worker's Merkle root (3.3) and
its `pre_pow_hash`:

```text
version, parents_commitment, bits = header[0..4], header[4..36], header[76..80]
pre_pow_hash = SHA-256d("OBB-PREPOW-v1" ‖ u32le(version) ‖ parents_commitment ‖ merkle_root ‖ u32le(bits))
```

and hands the worker `(pre_pow_hash, time, target)`. Alternatively, or in
addition, a pool gives every worker the same `pre_pow_hash` and a distinct
nonce prefix. The pool, not the miner, does the SHA-256d work: a miner
only evaluates kHeavyHash.

### 3.3 The Merkle root

The header root is Bitcoin's transaction Merkle root (consensus,
docs/CONSENSUS.md "Header Merkle root and body commitment (ObenBlock)"):

```text
coinbase_txid = SHA-256d(coinb1 ‖ extranonce ‖ coinb2)
merkle_root   = fold: cur = coinbase_txid; cur = SHA-256d(cur ‖ s) for s in merkle_branch
```

`coinb1 ‖ extranonce ‖ coinb2` is the coinbase's wire encoding (Bitcoin's
legacy transaction serialization, no segwit marker), and the coinbase txid
is SHA-256d of exactly those bytes. The rest of the block (witnesses, the
PoWit section) is committed by the coinbase commitment inside `coinb1`, so
it never changes the branch. `reference/obb_job.py` is the executable form
(`job_root`, `job_pre_pow_hash`, `job_header`).

### 3.4 `submitblock`

```text
submitblock ["<block hex>", {"version": <u32>, "time": <u64>, "nonce": <u64>[, "extranonce": "<16 hex>"]}]
```

The optional second parameter writes a solution's fields into the `block`
of its job: `version`, `time` and `nonce` into the header and, with
`extranonce` (8 bytes), the last 8 bytes of the coinbase `script_sig`
(which must follow `"/obb/"`, as in every header job), after which the node
recomputes the header root. A pool that gave a worker its own extranonce
must send it: without it the node submits the job's own coinbase, which is
another Merkle root and not the block the miner solved.

`time` and `nonce` are u64: a JSON integer, or a hex string of 1 to 16
digits (for clients whose numbers lose precision above 2^53). `version` is
a JSON integer. `version`, `time` and `nonce` are required, and any other
field is an error. Without the second parameter the block is submitted as
given (a pool that patches the block itself, or any full block). The block
then goes through the normal acceptance path; nothing is trusted from the
solution. Under GnB-SMH the second parameter is ignored, as before.

### 3.5 Job time and stall relief

A block's `bits` depend on its own time (DESIGN-obenblock.md §5.1): with
`P` the latest parent timestamp, `step(t) = floor(max(0, t - P - 180) / 60)`,
and every step relaxes the target. `bits` must equal the expected value
exactly, so a solution whose time falls in another step than its job's is
not a block. Every job therefore carries the window of its step:

```text
k        = step(curtime)
mintime  = P                    if k = 0,   P + 180 + 60 k   otherwise
maxtime  = min(P + 180 + 60 (k + 1) - 1,  now + 600)
next_bits_time = P + 180 + 60 (k + 1)
```

Rules for a pool:

- never stamp a job with a `time` outside `[mintime, maxtime]`. Within the
  window a pool may re-stamp the time (the miner gets the same
  `pre_pow_hash` with another `time`); the miner does not change it;
- fetch a new template when its clock reaches `next_bits_time`: the next
  step has an easier target and other `bits`, so another `pre_pow_hash`.
  Solutions of the old job with a time in its window are still valid
  blocks, unless the parents changed;
- with no block for long, steps repeat every 60 s: one job per minute.

## 4. Stratum

The node itself has no stratum server; the bridge is a separate process.
The Bitcoin-dialect Stratum V1 and V2
servers of the first chain (`--stratum`, `--stratum-v2`) were removed
together with SHA-256d: docs/STRATUM.md. Bitcoin Stratum firmware builds an
80-byte header from `coinb1`, `coinb2` and a merkle branch and hashes it
with SHA-256d; it cannot be given a `pre_pow_hash`.

kHeavyHash ASICs speak Kaspa's stratum dialect, which maps onto the
interface above:

| Kaspa stratum | Source |
| --- | --- |
| `mining.notify(job_id, pre_pow_hash as four u64 words, timestamp)` | the worker's `pre_pow_hash` (3.2) and the job's `time` |
| `mining.set_difficulty` | the pool's share difficulty |
| extranonce (`mining.subscribe` / `set_extranonce`) | a nonce prefix: the pool fixes the high bytes of the 64-bit nonce per connection and the device rolls the rest |
| `mining.submit(worker, job_id, nonce)` | `submitblock [job.block, {"version", "time", "nonce"[, "extranonce"]}]` when `kHeavyHash(pre_pow_hash, time, nonce)` meets `target` |

`tools/obenblock-stratum` is a bridge that speaks this dialect on top of
header jobs, specified in the draft [OBIP-15](obip/obip-0015.md). Run it
next to a node that has an RPC API key:

```text
cargo build --release --manifest-path tools/obenblock-stratum/Cargo.toml
OBB_STRATUM_PAYOUT_ADDRESS=<obb1 address> \
OBB_STRATUM_RPC_API_KEY_FILE=/etc/obenblock/rpc.key \
tools/obenblock-stratum/target/release/obenblock-stratum      # miners: stratum+tcp://HOST:5555
```

What it does with the interface above (details and configuration in
`tools/obenblock-stratum/README.md`):

- one header job per payout script, with one random coinbase extranonce per
  bridge process; connections are kept apart by a nonce prefix (2 bytes by
  default);
- a job's `time` is the template's `curtime` and is never changed; a new
  job is cut on a tip change, every 10 s, and before the clock passes
  `maxtime` or reaches `next_bits_time`;
- every block pays the bridge's address, or (`OBB_STRATUM_PAYOUT_MODE=miner`)
  the address the finder authorized with, at one template per address;
- the stratum port is plaintext and unauthenticated: firewall it.

No ASIC has been connected to it. It is tested against the reference
bridge's own vectors, against `obenblock-cpu-miner` (in the same tool)
speaking each firmware family's form, and on regtest against this node:
`tests/e2e_regtest.rs` there mines blocks through the bridge that the node
accepts. `node/tests/obb_kheavyhash_mining.rs`
(`nonce_only_miner_finds_a_block_the_node_accepts`) simulates the flow in
software on regtest: a pool derives a worker's `pre_pow_hash` from the
job's JSON alone, a miner that knows only `(pre_pow_hash, time, target)`
searches the nonce from a pool-assigned prefix, and the node accepts the
block submitted with `submitblock`.

Pools that build their own coinbase instead of using `header_job`: the
coinbase `script_sig` is `coinbase_script_sig_prefix ‖ miner bytes` (at
most `max_coinbase_extra_bytes`), its outputs are `coinbase_outputs` with
the pool's script as the first one's, the transactions are the listed ones
in order, and the block carries the template's `powit` section; the branch
is `coinbase_merkle_branch`.

## 5. Witness shares

Witness shares (PoWit, §6 of the design) use kHeavyHash too, over a
separate pre-pow hash:

```text
share_pre_pow = SHA-256d("OBB-WSHARE-v1/pre" ‖ u32le(version) ‖ attested ‖ job_commitment ‖ u32le(bits))
valid        <=> kHeavyHash(share_pre_pow, time, nonce) <= share target
```

The version must equal the block version exactly, `time` must equal the
attested block's timestamp, and the nonce is limited to 2^48 − 1 per job
(`core::witness_share::kheavy`, `reference/obb_shares.py`). A share job is
again `(pre-pow hash, time, target)`, so the same kind of device can mine
it, but the job server must hold the attested block's data to cut each
job. `getblocktemplate` does not hand out share jobs; in this code shares
are mined by a node that runs a witness key (docs/DESIGN-witness-shares.md).
