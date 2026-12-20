# ObenBlock and stratum

Status: the node has **no built-in stratum server**. kHeavyHash ASICs are
served by a separate bridge, `tools/obenblock-stratum` (§4), which has not
been tested on hardware. This page replaces the
description of the built-in Bitcoin-dialect Stratum V1 and V2 servers,
which were removed with the change of proof of work to kHeavyHash
([OBIP-14](obip/obip-0014.md)).

## 1. What was removed

- The built-in Stratum V1 server (`--stratum`, `--stratum-addr`,
  `--stratum-payout`, `--stratum-max-sessions…`, port 3333) and the
  Stratum V2 server (`--stratum-v2…`, port 3334, cargo feature
  `stratum-v2`), with their code (`node/src/stratum`,
  `node/src/stratum_v2`). The node no longer accepts any `--stratum*`
  flag.
- The `stratum` object of `getblocktemplate` header jobs
  (`mining.notify` parameters) and `previousblockhash`.

`tools/obenblock-stratum` was a Bitcoin-dialect Stratum V1 proxy for the
SHA-256d chain. It was rewritten as the kHeavyHash bridge of §4; nothing
in the tree serves Bitcoin Stratum any more.

## 2. Why

Bitcoin's Stratum (V1, and V2 standard or extended channels) carries
SHA-256d work. The firmware builds an 80-byte header itself, from a
previous-block field, a Merkle root (or `coinb1`, `coinb2` and a merkle
branch), `ntime`, `nbits` and a 32-bit nonce, and hashes it with SHA-256d.
ObenBlock's proof is `kHeavyHash(pre_pow_hash, time, nonce)` with a 64-bit
nonce over an 88-byte header that the miner never sees
(docs/DESIGN-obenblock.md §4.1). Neither the messages nor the devices
behind them can express that work.

## 3. The dialect kHeavyHash ASICs speak

ASICs built for Kaspa use Kaspa's stratum dialect: JSON lines over TCP
with these messages (as implemented by the Kaspa stratum bridges those
devices are used with):

| Message | Content |
| --- | --- |
| `mining.subscribe`, `mining.authorize` | session setup, worker name |
| `mining.set_extranonce` (or the subscribe result) | a nonce prefix fixed by the server; the device rolls the remaining bytes of the 64-bit nonce |
| `mining.set_difficulty` | the share difficulty |
| `mining.notify(job_id, pre_pow_hash, timestamp)` | a job: `pre_pow_hash` as four u64 words, and the time |
| `mining.submit(worker, job_id, nonce)` | a solution |

There is no coinbase, merkle branch, version or `ntime` in a job: the
server fixes all of them, and each change is a new job. The mapping onto
ObenBlock's `getblocktemplate` header jobs and `submitblock` is in
docs/OBENBLOCK-MINING.md §4. The messages field by field, and which
firmware family gets which form, are in [OBIP-15](obip/obip-0015.md) §3.

## 4. The bridge

`tools/obenblock-stratum` is a Kaspa-dialect stratum bridge for ObenBlock,
specified in the draft [OBIP-15](obip/obip-0015.md). It is a process next
to the node, not part of it: it reads header jobs with `getblocktemplate`,
serves them to miners, validates shares with the node's own kHeavyHash and
submits blocks with `submitblock`.

```text
cargo build --release --manifest-path tools/obenblock-stratum/Cargo.toml
OBB_STRATUM_PAYOUT_ADDRESS=<obb1 address> \
OBB_STRATUM_RPC_API_KEY_FILE=/etc/obenblock/rpc.key \
tools/obenblock-stratum/target/release/obenblock-stratum
```

Miners connect to `stratum+tcp://HOST:5555` with an `obb1…` address as the
worker name. Configuration, limits and the systemd units are in
`tools/obenblock-stratum/README.md`. The same tool has
`obenblock-cpu-miner`, a CPU client of the dialect.

What is and is not established:

- **Not tested on ASIC hardware.** No IceRiver, Bitmain or other device
  has been connected to it.
- The dialect was written from the source of the reference bridge
  (`kaspa-stratum-bridge` with the IceRiver and Bitmain handling), and its
  job encodings and difficulty conversion reproduce that bridge's own test
  vectors.
- Blocks mined through the bridge by software clients (the CPU miner in
  each firmware family's form, and a second client written from the wire
  format alone) are accepted by a regtest node
  (`tools/obenblock-stratum/tests/e2e_regtest.rs`).
- The hash function is bit-exact against Kaspa's code
  (`crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json`).
- One known difference from Kaspa that firmware could notice: the job
  timestamp is in seconds, not milliseconds. OBIP-15 §8 lists this and the
  other points a hardware test must settle.

The stratum port is plaintext and unauthenticated. Firewall it to your
miners.

Without the bridge:

- pools and solo miners use `getblocktemplate` header jobs and
  `submitblock` with their own software (docs/OBENBLOCK-MINING.md §3);
- the built-in CPU miner (`--mine`) works on regtest and development
  chains (docs/OBENBLOCK-MINING.md §2).

See also docs/MINING-ASIC.md (which hardware, what works today, what is
missing).
