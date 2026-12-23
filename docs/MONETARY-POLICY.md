# ObenBlock monetary policy

Consensus rules, defined in `crates/gnb-crypto/src/core/tokenomics.rs`,
`crates/gnb-crypto/src/core/carryover.rs` and
`crates/gnb-crypto/src/core/witness_share.rs`. ObenBlock (ticker OBB) has a
1,000,000 OBB cap (owner decision, 2026-10-25) in three allocations (owner
decision, 2026-12-22): the Bloch carry-over, the founder allocation and
mining. Its genesis carries no balance from the GnB chain and pays the Bloch
carryover from the Bloch Genesis-3 snapshot to the snapshot's own keys,
converted proportionally to 18% of the cap. The subsidy ramps up over the
first 5,760 blocks (slow start, [DESIGN-obenblock.md](DESIGN-obenblock.md)
§3, §4.2). The constants are shared with the discontinued GnB chain; the 1%
payment fee and the fee split below are ObenBlock rules (GnB keeps the size
floor and 100% of fees to the miner).

## Hard cap: 1,000,000 OBB

| Allocation | Share | Amount |
| --- | --- | --- |
| Bloch Genesis-3 carryover | 18% | 180,000 OBB (179,999.99835393 issued after rounding) |
| Founder, locked | 10% | 100,000 OBB |
| Mining | 72% | 720,000 OBB (at most 719,999.33953557 issued after rounding) |
| **Total, at most** | 100% | **999,999.33788950 OBB** |

The three allocations are the whole cap, to the base unit: 18,000,000,000,000
+ 10,000,000,000,000 + 72,000,000,000,000 = 100,000,000,000,000 base units
(1,000,000 OBB; a compile-time assertion in `tokenomics.rs`). There is no
other allocation. The slow start withholds about 246 OBB more, and empty
witness slots and rounding are never issued, so the real total is lower.

### Who holds the carry-over

The snapshot is public and its ownership is narrow: its 452,726 outputs are
on 16 keys.

| Key | Share of the carry-over | OBB at the genesis |
| --- | --- | --- |
| `obb1qe986…2073` (key hash `e986db5149cff7499b282a048272a09aff0af4ff`), which is also the founder key | 93.94% | 169,093.00249282 |
| the next key | 4.65% | 8,363.57616989 |
| the other 14 keys together | 1.41% | 2,543.41969122 |

The next key is the key hash `be7c81e18f20e62e572caeb88139f8068e5265e6`.

No carry-over output is locked, for any key, the founder key included: the
owner's decision of 2026-12-22.

The carry-over is not locked: its outputs have no timelock and no vesting,
and are spendable from the first block. The founder key therefore holds
169,093 OBB that it can spend at once (16.9% of the cap) and, apart from
them, the founder allocation of 100,000 OBB that is locked (below): 26.9%
of the cap on one key. `reference/obb_genesis.py --check` and
`crates/gnb-crypto/tests/obb_ledger_split.rs` recompute these figures from
the snapshot.

### The split before 2026-12-22

Until the owner decision of 2026-12-22 the cap was split in four: 8%
carry-over (80,000 OBB), 10% team (100,000 OBB, locked, a 2-of-3 multisig),
10% founder (100,000 OBB, locked, on a separate founder key) and 72% mined.
The chain launched with that ledger on 2026-10-25 was stopped at height 3 on
2026-10-26 and belongs to no network. The team allocation no longer exists:
its 10% went to the carry-over (8% to 18%). The founder allocation kept its
size and its lock and moved to another key. The mining allocation and the
subsidy schedule did not change.

No pools. Every block's subsidy AND its transaction fees are split between
the miner (80%, plus an inclusion bonus) and the PoWit witnesses whose shares
the block includes (20%, in 16 slots); see [Rewards](#rewards).

## Founder allocation (locked)

Defined in `crates/gnb-crypto/src/core/vesting.rs`. The allocation is
written into the genesis ledger as 36 outputs. Every output pays to a
spend policy (see [MULTISIG.md](MULTISIG.md)) with an absolute timelock, so
the lock is a consensus rule: before its height a tranche cannot be spent by
anyone, the founder included.

| | |
| --- | --- |
| Cliff | 1,051,200 blocks (1 year): nothing unlocks |
| Tranches | 36, one every 87,600 blocks (1 month) |
| Tranche k unlocks at | 1,051,200 + k × 87,600 (first 1,138,800; last 4,204,800, 4 years) |
| Tranche value | 100,000 OBB / 36 = 2,777.77777777 OBB, remainder in the last (2,777.77777805 OBB) |
| Tranches sum to | exactly 100,000 OBB (35 × 2,777.77777777 + 2,777.77777805) |
| Key | one key, alone (1-of-1): the key with hash `e986db5149cff7499b282a048272a09aff0af4ff`, address `obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073` |

The founder key is the owner's existing key, the one that owns the outputs
of that address in the snapshot; no other key can spend a tranche, and that
key cannot spend one before its height. Its 20-byte key hash is the
consensus constant `OBB_MAINNET_FOUNDER_KEY_HASH`, and the genesis text
states it, so the genesis block id commits to it. A timelocked output is a
spend policy, and a policy holds the full public key, so the tree also needs
the public key itself: `crates/gnb-crypto/genesis/vesting.json`, checked
against the key hash. The key is written since 2026-12-22, read from the
owner's own transfer on the Bloch L1; a file that holds
`FOUNDER-PUBLIC-KEY-PENDING` builds no ledger
([OBENBLOCK-GENESIS.md](OBENBLOCK-GENESIS.md), "Founder key"). Regtest
locks the same allocation on a public test key
(`genesis/vesting-regtest.json`). Outpoints are synthetic, like the
carryover: `txid = SHA3-256("GNB-VESTING-v1" ‖ 'F' ‖ k ‖ policy hash)`,
`vout = 0`.

## Mining subsidy

- Initial subsidy 0.08561643 OBB per block (floor(720,000 OBB / (2 × 4,204,800))),
  reached after the slow start (`floor(full × min(h, 5,760) / 5,760)`).
- Halving every 4,204,800 blocks (4 × 365 days at 30 s), by integer right
  shift in base units.
- The subsidy reaches zero after 24 halvings (height 100,915,200, about 96
  years) and stays zero. There is no tail emission.
- The genesis block pays nothing; mining starts at height 1.

## Rewards

PoWit applies from height 0 on ObenBlock. The subsidy and the block's total
fees are each split the same way (`core::witness_share::split_reward`):

- 20% of the amount goes to 16 witness-share slots; each included share pays
  90% of a slot to its payout script, and the miner gets the other 10% as an
  inclusion bonus;
- the miner gets the other 80%, plus the bonuses;
- slots left empty are not paid: not issued for the subsidy, burned for the
  fees. So the miner never gains by dropping other people's shares.

Coinbase output 0 pays the miner at most its part; outputs `1..=n` pay each
share exactly its slot of the subsidy plus its slot of the fees. See
[DESIGN-witness-shares.md](DESIGN-witness-shares.md).

## Fees

Every non-coinbase transaction must pay, by consensus,

```text
size_fee  = max(10,000, ceil(size_bytes × 2,000 / 1,000))        base units
value_fee = ceil(fee_base × 100 / 10,000)                        (1%)
min_fee   = max(size_fee, value_fee)
```

`fee_base` is the value the transaction sends to others, counted as the
**net gain per script** (rule R0, `core::fee_base`). With `in(s)` the sum of
the coins the transaction spends whose `script_pubkey` is `s`, and `out(s)`
the sum of its outputs to `s`:

```text
fee_base = sum over every script s with an output of max(0, out(s) − in(s))
```

Scripts are compared byte for byte, and the order of inputs and outputs does
not matter. A script that gets back no more than it put in counts zero: that
is change, and a consolidation of coins of ONE script pays the size floor
only. A script that gets back more than it put in counts for the difference.
Sending 1 OBB costs at least 0.01 OBB; a tiny payment pays the size floor (a
typical one-input, two-output transaction of about 8.6 kB: about 0.00017
OBB).

The rule is checked on data the txid commits to (the outputs, and the script
and value of every spent coin), so no witness can lower it. It holds from
block 0 on every ObenBlock network. One function decides the base for the
consensus check, the mempool, the block template and the wallets
(`core::fee_base`; `node/tests/obb_fee_base_one_function.rs`).

Until 2026-12-22 (on no launched chain) an output was change whenever its
script was the script of ANY spent coin, whatever that coin was worth. A
payee that added one dust coin of its own script made the whole payment
"change" and the 1% optional. Under R0 that payee's script gains the payment
and the 1% is owed (`crates/gnb-crypto/tests/obb_fee_base_r0.rs`).

### What the rule means for wallets and exchanges

Consensus sees scripts, not owners: every movement of value from one script
to another pays 1%, also between two addresses of one holder.

- **Change returns only to a script the transaction spends, and at most what
  that script put in.** Then the only scripts that gain are the payees, and
  the fee is max(size fee, 1% of the amount paid). A wallet that selects no
  superfluous coin has a change smaller than every selected coin, so one
  change output to any of the scripts it spends satisfies this.
- **A fresh change address is a payment to a new script** and costs 1% of the
  change.
- **Merging two own addresses, an exchange sweep, a key rotation and a move
  to another address form** pay 1% of what moves. Example: 10 OBB paid from
  addresses holding 1 and 100, with the change returned to the address that
  held 1, costs 0.99 OBB instead of 0.1 OBB, because that address gains 89
  OBB.
- The project's wallets spend one script per payment and return the change to
  it (`wallet/payment.rs`), so an ordinary payment costs exactly 1% of the
  amount, never more.

## Bloch Genesis-3 carryover

The genesis ledger is the Bloch Genesis-3 terminal snapshot, the same file
Bloch Genesis-4 opened with (`genesis/bloch-g3-carryover.tsv.gz`):

| | |
| --- | --- |
| Rows | 452,726 |
| Total | 3,810,744,000 BLCH |
| SHA3-256 (uncompressed) | `3d67246e94881a17d302b464f79fee55886d8068794e76fed43081117fbe308d` |
| SHA-256 (uncompressed) | `84ddbbac2afdd5c78618096a7d4f66cf5b04a3e5757a03fe90550e50096183f6` |

Conversion, per output: `obb = floor(blch × 180,000 OBB / 3,810,744,000 BLCH)`,
same owner hash. A Genesis-3 block reward of 8,400 BLCH becomes 0.39677291 OBB.
The smallest converted output is 0.00141699 OBB, above the dust threshold.

- One row of value 0 converts to nothing and is dropped: 452,725 UTXOs are
  written.
- 38 rows carry vout `16777216`, a Bloch exporter defect (`1` written
  little-endian, read big-endian). GnB records them at vout `1`, the real
  Genesis-3 outpoint.
- The genesis coinbase text commits to the snapshot hash and the conversion.
- A node's first boot requires `--carryover-snapshot`; the file is verified
  (hash, rows, totals, converted totals) before anything is written, and the
  node refuses to start on any mismatch.

### Owners

Addresses are 20-byte public-key hashes and the address checksum covers only
the hash, so a Bloch address `bloch1q<hash><checksum>` is the GnB address
`gnb1q<hash><checksum>`. Wallet key derivation is unchanged from Bloch: the
same seed or keystore yields the same keys, which sign GnB transactions under
the GnB sighash domain. Signatures never replay between the two chains.
