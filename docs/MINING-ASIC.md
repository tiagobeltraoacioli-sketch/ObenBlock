# Mining ObenBlock with kHeavyHash ASICs

Status: launch documentation, rewritten for the kHeavyHash relaunch
([OBIP-14](obip/obip-0014.md)). Values marked `[AT LAUNCH: …]` are
published at launch (docs/LAUNCH.md).

ObenBlock's proof of work is kHeavyHash, bit-exact with Kaspa's function.
The hardware class that can compute it is the ASICs built for Kaspa.
Bitcoin (SHA-256d) ASICs, SHA-256 rentals and Bitcoin Stratum V1/V2
firmware cannot mine ObenBlock: the SHA-256d chain mined on 2026-10-19 is
abandoned, and the node's Bitcoin-dialect Stratum servers were removed
(docs/STRATUM.md).

**Read this first.** ASIC mining is not ready end to end:

- compatibility is established **at the hash-function level only**: the
  node's kHeavyHash reproduces 32 vectors generated from rusty-kaspa's own
  code (`crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json`);
- **no real ASIC has been tested** against ObenBlock;
- **the stratum bridge has never served a real device**. kHeavyHash ASICs
  speak Kaspa's stratum dialect; `tools/obenblock-stratum` implements it
  for ObenBlock ([OBIP-15](obip/obip-0015.md), a draft) and is tested only
  against the reference Kaspa bridge's source and vectors and against
  software clients (§4).

Sources: docs/DESIGN-obenblock.md §4 and §5.1, docs/OBENBLOCK-MINING.md,
`crates/gnb-smh/src/obb_pow.rs`, `crates/gnb-smh/src/kheavyhash.rs`,
`node/src/mining/kheavy.rs`.

## 1. Which hardware

| Hardware | Mines ObenBlock? |
| --- | --- |
| ASICs built for Kaspa's kHeavyHash | They compute the same function. Not tested; they connect through the stratum bridge of §4 |
| Bitcoin SHA-256d ASICs (and SHA-256 rentals such as MiningRigRentals) | No. They compute SHA-256d of an 80-byte header |
| CPUs | The node's built-in miner, for regtest and development (§3) |

No device model has been validated, so this page names none.

## 2. Why a Kaspa-class device computes the proof

A Kaspa miner never sees a block header. It is given three values and
searches a fourth (DESIGN-obenblock.md §4.1):

```text
pre_pow_hash   32 bytes, from the pool
time           u64, from the pool
target         from the pool
nonce          u64, searched by the device

pow_hash = kHeavyHash(pre_pow_hash, time, nonce)
valid   <=> pow_hash, read as a little-endian 256-bit integer, <= target
```

ObenBlock uses exactly this function and this comparison. What differs
from Kaspa is outside the device:

- `pre_pow_hash` is ObenBlock's own:
  `SHA-256d("OBB-PREPOW-v1" ‖ u32le(version) ‖ parents_commitment ‖ merkle_root ‖ u32le(bits))`.
  To the device it is 32 opaque bytes;
- `time` is the header time in seconds;
- the block id is `SHA-256d` of the 88-byte header, computed by the node
  and the pool, not by the device.

Consequences for a miner:

- the device searches only the 64-bit nonce;
- it cannot roll the version, the time or the coinbase. The version, the
  Merkle root and the bits are inside `pre_pow_hash`; each change is a new
  job from the pool. There is no BIP 320 version rolling and no `ntime`
  rolling on the device;
- pools split work between devices by nonce prefix (Kaspa stratum's
  extranonce) or by giving each a `pre_pow_hash` of its own.

This is an argument from the function's definition. How real firmware
behaves against an ObenBlock job (its handling of the time field, its
difficulty convention, its extranonce sizes) is not known until a device is
tested.

## 3. What works today

- **`getblocktemplate` header jobs and `submitblock`.** A pool, or a solo
  miner with its own software, asks its node for a header job, derives
  `(pre_pow_hash, time, target)` per worker, and returns a solution with
  `submitblock [block, {"version", "time", "nonce"[, "extranonce"]}]`.
  The full interface is docs/OBENBLOCK-MINING.md §3. The node's test
  `node/tests/obb_kheavyhash_mining.rs`
  (`nonce_only_miner_finds_a_block_the_node_accepts`) runs this flow in
  software on regtest with a miner that knows only those three values.
- **The built-in CPU miner** (`--mine --miner-address obb1…`). It works on
  regtest and development chains. One kHeavyHash is far slower on a CPU
  than one SHA-256d (hundreds of kH/s per core, not tens of MH/s), so on
  mainnet it is a lottery (§8).

## 4. What is missing

- **A stratum bridge tested on hardware.** Kaspa ASIC firmware expects:

  | Message | Content |
  | --- | --- |
  | `mining.notify(job_id, pre_pow_hash, timestamp)` | the job; `pre_pow_hash` as four u64 words |
  | `mining.set_difficulty` | the share difficulty |
  | extranonce | a nonce prefix fixed by the pool; the device rolls the rest of the nonce |
  | `mining.submit(worker, job_id, nonce)` | a solution |

  `tools/obenblock-stratum` serves this from header jobs
  ([OBIP-15](obip/obip-0015.md), a draft; docs/STRATUM.md §4 says how to
  run it). It answers each firmware family in the form the reference Kaspa
  bridge uses for it (IceRiver, Bitmain, others), rounds difficulties to
  powers of two as that bridge does for those units, and listens on port
  5555. The node itself has no `--stratum*` flags, and there is no public
  mining endpoint.

  **It has not been tested on any ASIC.** What is verified: its job
  encodings and difficulty conversion against the reference bridge's own
  test vectors, and blocks mined through it by software clients and
  accepted by a regtest node. What a device might do differently is listed
  in OBIP-15 §8. The first is the job timestamp: ObenBlock's is in seconds,
  Kaspa's in milliseconds, and whether any firmware cares is unknown.
- **A hardware test.** No ASIC has been connected.
- **Pool software.** The bridge is solo: every block pays one configured
  address (or the finder's own address, for a few addresses). It keeps
  PPLNS accounts but pays nobody. There is no pool that pays out.
- **Witness-share jobs for ASICs** (§9).

## 5. Network difficulty at launch

- The genesis anchors ASERT at `bits = 0x1b0961eb`, the target for
  **1 TH/s** of kHeavyHash at 30 s blocks (`OBB_LAUNCH_BITS`,
  `LAUNCH_HASHRATE_HPS = 10^12`, an owner-set launch parameter;
  `crates/gnb-crypto/src/core/pow_scheme.rs`).
- That is 30,000,022,888,137 expected hashes per block, about 6,985 times
  the pow limit's work.
- The pow limit is `0x1d00ffff` (about 2^32 hashes per block). The
  difficulty never goes below it.
- After block 1, ASERT moves the difficulty toward the real hashrate:
  30 s target, 2 h half-life (DESIGN-obenblock.md §4.2).

## 6. Stall relief

If the hashrate is far below the target, ASERT alone would stall. Stall
relief eases a late block's own target (DESIGN-obenblock.md §5.1):

- after 180 s without a block, the target doubles every 30 min, in 60 s
  steps, up to the pow limit. From the launch bits it reaches the pow limit
  after about 6.5 h of lateness;
- each step has other `bits`, so it is a new job (a new `pre_pow_hash`).
  Every job carries the time window in which its `bits` hold (`mintime` to
  `maxtime`), and a pool fetches a new job at `next_bits_time`
  (docs/OBENBLOCK-MINING.md §3.5);
- a solution stamped with a time outside its job's window is not a block.

A miner cannot fake lateness by more than 600 s (`MAX_FUTURE_SECS`), which
is at most about 1.26 times easier.

## 7. What a block pays

- Slow start: block `h` pays a subsidy of
  `floor(1.07020547 OBB × min(h, 5,760) / 5,760)` (DESIGN-obenblock.md
  §4.2, `pow_scheme::slow_start_subsidy_sat`). Block 1 pays 0.00018579 OBB,
  block 720 pays 0.13377568 OBB, block 3,600 pays 0.66887841 OBB, and the
  full 1.07020547 OBB is reached at block 5,760.
- The miner gets 80 % of the subsidy, plus 10 % of every witness-share slot
  it fills, plus all fees. The other 20 % pays witness shares
  (docs/MONETARY-POLICY.md, "Mining subsidy").
- A coinbase is spendable after 100 blocks (`COINBASE_MATURITY`).
- Before height 3,600 there is no finality (docs/LAUNCH.md §5). A block
  can be reorganized out by a heavier chain, and its reward with it.

## 8. Expected first-block timing

The first block must meet the launch difficulty, made easier only by stall
relief: block 1's parent is the genesis, so ASERT does not lower it. The
table below gives **median** times from the genesis timestamp. It is the
output of `deploy/obenblock-launch/lib/first_blocks.py` (the consensus
formulas, Monte Carlo); run it again for other hashrates.

| Hashrate | Block 1 | Block 10 | Block 100 | Block 1,000 |
| --- | --- | --- | --- | --- |
| 1 MH/s | 6.6 h | 27 h | 5.6 d | 50 d |
| 1 GH/s | 1.7 h | 8.2 h | 17 h | 28 h |
| 10 GH/s | 27 min | 3.4 h | 10 h | 21 h |
| 100 GH/s | 4 min | 43 min | 4.3 h | 15 h |
| 1 TH/s | 22 s | 5 min | 50 min | 8.3 h (on schedule) |

How to read it:

- These are medians. Block 1 can come much earlier or later.
- Below 1 TH/s, the following blocks also need relief until ASERT has moved
  the target. Then blocks settle at 30 s.
- Above 1 TH/s blocks come faster than 30 s until ASERT has raised the
  difficulty; the slow start (§7) makes those blocks pay almost nothing.
- If hashrate starts after the genesis timestamp, relief has already run
  for that long. `python3 lib/first_blocks.py 5G --start-delay <s>` gives
  the times for your case.
- The 1 MH/s row is the order of magnitude of a few CPU hosts. The node's
  CPU miner has not been benchmarked for this page.

## 9. What not to expect

- **No ASIC support end to end yet** (§4), and no hardware validation.
- **No pool and no public endpoint.** With your own software on header
  jobs you mine solo to the script you put in the job.
- **Little reward in the first two days.** The slow start pays almost
  nothing for the first blocks (§7). It exists so that an early hashrate
  surge cannot take a large part of the supply.
- **No finality before height 3,600**, and no finality from block mining
  alone after it. Finality weight comes from witness shares (PoWit), not
  from blocks (docs/LAUNCH.md §5).
- **No witness-share jobs for ASICs.** A witness share is also a kHeavyHash
  proof over `(pre-pow hash, time, nonce)`, so the same kind of device
  could mine one, but each job needs chunks of the attested block and
  nothing hands such jobs to a device today. Witness shares are mined by
  nodes that run with `--witness-key`
  (docs/DESIGN-witness-shares.md).
- **No merged mining** with Kaspa or any other chain
  (DESIGN-obenblock.md §1). Hashrate on ObenBlock is hashrate not
  elsewhere.
- **No price, no market, no guaranteed return.** Rented hashrate costs the
  rent whether or not it finds a block.

## 10. Before you move hashrate

1. Check the genesis hash from several sources (docs/LAUNCH.md §4). The
   mainnet genesis is set at launch; the id `000000002f515b31…` is the
   abandoned SHA-256d chain's.
2. The stratum bridge (`tools/obenblock-stratum`, OBIP-15) has not been
   tested on hardware. Wait for a report of a device tested against it, or
   test one device yourself against your own node, on regtest first,
   before you point more hashrate at it.
3. A block your software submits is accepted only if `submitblock` answers
   `{"accepted": true, "hash": …}`; any other answer carries an `error`.
