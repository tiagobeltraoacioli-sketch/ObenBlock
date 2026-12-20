# ObenBlock and stratum

Status: the node has **no stratum server**. This page replaces the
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

`tools/obenblock-stratum` (a Stratum V1 solo-pool proxy and
`obenblock-cpu-miner`) was written for the SHA-256d chain. It is still in
the tree and does not work with kHeavyHash.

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
docs/OBENBLOCK-MINING.md §4.

## 4. Status of a bridge

A Kaspa-dialect stratum bridge for ObenBlock is specified as a draft in
[OBIP-15](obip/obip-0015.md). It is **not implemented**. No real ASIC has
been tested against ObenBlock; compatibility is established only at the
hash-function level (the node's kHeavyHash is bit-exact against Kaspa's
code, `crates/gnb-smh/tests/vectors/kheavyhash_kaspa.json`).

Until a bridge exists:

- pools and solo miners use `getblocktemplate` header jobs and
  `submitblock` with their own software (docs/OBENBLOCK-MINING.md §3);
- the built-in CPU miner (`--mine`) works on regtest and development
  chains (docs/OBENBLOCK-MINING.md §2).

See also docs/MINING-ASIC.md (which hardware, what works today, what is
missing).
