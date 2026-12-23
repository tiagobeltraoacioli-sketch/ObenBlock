# ObenBlock: the 256-bit single-key output and its address

Status: implemented behind an activation height that is **never** on every
network except ObenBlock regtest. Nothing in this document is in force on
ObenBlock mainnet or on any GnB network until the owner schedules it.

## 1. What changes and what does not

A single-key output of ObenBlock commits to 20 bytes of the hash of its
public key: `script_pubkey = SHA3-256(public_key)[0..20]`. The signatures
that spend it are post-quantum (hybrid ML-DSA-65 AND Falcon-1024, suite
0x0001; SLH-DSA-SHAKE-128s AND Falcon-1024, suite 0x0003), but until the
key is revealed the only thing protecting the coin is a 160-bit hash
commitment.

This design adds a second single-key output form that commits to the whole
hash:

```text
script_pubkey = 04 || SHA3-256(enveloped_public_key)          33 bytes
```

What does not change:

- **Legacy outputs.** Every 20-byte output, the genesis carry-over included,
  stays spendable for ever under byte-identical rules. No code path of the
  legacy form reads the new gate.
- **Signatures, sighash, witness encoding, transaction and block
  encodings.** The witness that spends the new form is the existing
  single-key witness of sighash v3.
- **The fee rule.** Minimum fee = max(size floor, 1% of the value paid to
  others); the value paid to others is the net gain per script (rule R0 since
  2026-12-22: an output to a script the transaction spends is not counted up
  to what that script put in; `core::fee_base`, `core::tokenomics`). The rule
  compares scripts byte for byte and does not know output forms (section 7).
- **Keystores.** No keystore format changes and nothing about the new
  address is stored (section 8).
- **GnB.** GnB has no such output and no such address at any height.

## 2. Byte layout

### 2.1 Output script

| Offset | Length | Content |
| --- | --- | --- |
| 0 | 1 | `0x04`, the form's tag (`core::key_hash256::KEY_HASH256_TAG`) |
| 1 | 32 | SHA3-256 (FIPS 202) of the enveloped public key, all 32 bytes |

The enveloped public key is the suite-enveloped encoding the code already
uses everywhere outside the carry-over: `B1 0C || suite (u16 little-endian)
|| key body` (3,749 bytes for the hybrid suite 0x0001: 4 + 3,745). The hash
therefore commits to the signature suite. The hybrid suite also has a raw
encoding (the 3,745-byte body alone), which the genesis carry-over commits
to in 20-byte outputs; that encoding is **not** accepted in a witness that
spends the new form. One key has exactly one 256-bit script; a wallet
holding a raw key derives it from the enveloped encoding of the same key
(`core::key_hash256::enveloped_public_key`).

The hash is plain SHA3-256 of those bytes: no domain tag and no second
hash. The script's own tag byte and length select the rule, so a domain tag
inside the hash would add nothing (section 2.3).

### 2.2 Witness and signature

The `script_sig` of an input spending the form is the single-key witness of
sighash v3, unchanged: `u32 LE signature length || signature || u32 LE
public-key length || public key`, the signature canonical
(`sighash::canonical_witness_under`). Two checks follow, in the code path of
`sighash::check_input_witnesses_with`:

1. ownership (`key_hash256::witness_key_matches`): the witness key is an
   enveloped encoding and `SHA3-256(key)` equals the 32 bytes after the tag;
2. the signature, by the rule of every single-key input
   (`crypto::verify_bound_under` over the sighash-v3 digest).

The sighash-v3 digest commits to the script of every spent output, so a
signature made over a transaction "as if" the coin were the legacy coin of
the same key does not verify for the 256-bit coin, and the reverse (vector
`addr256/cross/signature-made-for-the-legacy-coin`).

The form is spent only under sighash v3. `OutputRules::at` therefore
requires both the form's own height and the hardening activation
(version-3 transactions): where either is not reached the script is not an
output kind.

### 2.3 Why no script is two forms

| `script_pubkey` | Form |
| --- | --- |
| 20 bytes | legacy key hash |
| 33 bytes, first byte `0x02` | spend policy (multisig, timelocks, trees) |
| 33 bytes, first byte `0x04` | 256-bit key hash (from its height) |
| anything else | not an output; refused at every height |

Lengths and tags are disjoint, and each rule compares the whole commitment
of its own form: the legacy rule compares 20 bytes with a 20-byte script,
the new rule compares 32 bytes with the 32 bytes after the tag. Neither
rule ever compares a prefix. Consequences, each pinned by a test or vector:

- a 256-bit script whose first 20 hash bytes equal some key's legacy hash
  is not owned by that key (`addr256/cross/256-bit-script-stretched-from-a-legacy-hash`);
- a 20-byte script equal to the first 20 bytes of a 256-bit script (the tag
  and 19 hash bytes) is not owned by that script's key
  (`addr256/cross/legacy-coin-on-the-first-20-bytes-of-a-256-bit-script`);
- `0x02 || h` and `0x04 || h` with the same 32 bytes are two different
  scripts under two different rules; a single-key witness does not spend a
  policy script and a policy witness does not spend a key-hash script;
- tag `0x04` was free: the witness-side tags `0x02`/`0x03` of the policy
  encoding are not script tags, and `check_tx_context_free` has refused
  every 33-byte script not starting with `0x02` at every height, so no
  valid block of any network holds a `0x04` script today.

For an enveloped key the legacy script is the first 20 bytes of the same
hash the new form commits to in full. The two scripts are two destinations
with separate coins; anyone can see that they belong to the same key
(section 6).

## 3. Activation

The gate is `crates/gnb-crypto/src/core/address256_activation.rs`, next to
`activation.rs` and following its pattern (constants per network, a
`for_chain` function, a thread-scoped override for tests, a `for_signer`
accessor for wallets).

| Network | Constant | Default |
| --- | --- | --- |
| GnB mainnet | `MAINNET_ADDRESS256_ACTIVATION_HEIGHT` | `NEVER` |
| GnB testnet | `TESTNET_ADDRESS256_ACTIVATION_HEIGHT` | `NEVER` |
| ObenBlock mainnet | `OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT` | `NEVER` |
| ObenBlock regtest | `REGTEST_ADDRESS256_ACTIVATION_HEIGHT` | `0` |

ObenBlock regtest can be started with another height
(`--address256-height N`, regtest only), so a node can be run across the
boundary. On every other network the flag is refused.

Rules, with `H` the form's height and `A` the hardening activation height:

- **A block at height `h < max(H, A)`**: a `0x04 || hash32` script is not
  an output kind. A transaction or coinbase creating one is invalid with
  the error of every unsupported script, byte for byte
  (`output N: unsupported script_pubkey (33 bytes)`), and no witness spends
  one. With `H = NEVER` this is the whole rule: the node validates and
  produces exactly what the base does.
- **A block at height `h >= max(H, A)`**: the script is the third output
  kind, in transactions and in the coinbase, and is spent as in section 2.2.

Mempool and mining follow the height of the next block:

- Where the form is not scheduled, admission refuses such an output as
  consensus-invalid (`Rejected`), as before.
- Where it is scheduled and the next block is below `max(H, A)`, a
  transaction whose only failure is a 256-bit output is refused as relay
  policy (`NonStandard`): it becomes valid later, so the peer that relayed
  it is not penalised and the transaction is not remembered as invalid
  beyond the next chain move.
- The block template and the external-coinbase check
  (`template::check_external_coinbase_script`) accept a 256-bit payout
  script only for a block at or above the height; the Stratum payout
  address parser accepts a 256-bit address only where the form is
  scheduled, and each job re-checks the height.

Scheduling the form on ObenBlock mainnet is a hard fork: a block that
carries the new output is invalid for a node that has not upgraded. It
needs a height far enough ahead for every node, miner and witness to
upgrade, and it requires the hardening activation (already at height 0 on
ObenBlock).

## 4. Address text

The address is a new format version of ADDRESS-V2 (Bech32m), specified in
[ADDRESS-V2.md](ADDRESS-V2.md) under "Format version 3": HRP `obb`
(mainnet) or `tobb` (regtest), data words `3` (version) and `0` (kind), the
32 hash bytes, six checksum characters. 64 characters on mainnet
(`obb1rq…`), 65 on regtest (`tobb1rq…`).

- It is not a stretched legacy address: `obb1q…` keeps meaning 20 bytes and
  no legacy spelling of the new destination exists.
- It cannot be confused with the 32-byte policy address: that one is
  version 2 kind 1 (`obb1zp…`) and decodes to `02 || hash`; version 3 has
  kind 0 only, a 32-byte payload only, and no GnB HRP.
- The parsers are separate functions. Existing callers of the legacy/v2
  parsers (the wasm wallet, the fuzz targets, the node's legacy paths) keep
  refusing a version-3 string exactly as they refuse any unknown format;
  a caller accepts a 256-bit destination only where it asks for one
  (`address::destination_script_any_in`).

Reference implementation and vectors: `reference/obb_address256.py`,
`reference/obb_address256_vectors.json` (8 key vectors, 178 address cases;
28 accepted, 150 rejected), replayed by
`crates/gnb-crypto/tests/obb_address256_vectors.rs`.

## 5. Security argument

Sources for the hash numbers: NIST FIPS 202 (SHA-3 standard), table 4,
gives SHA3-256 a security strength of 128 bits against collisions and 256
bits against preimages and second preimages. A truncation to `n` bits has
generic strengths `n/2` (collision) and `n` (preimage and second preimage)
(NIST SP 800-107r1, section 5.1). Quantum numbers are the generic query
bounds: Grover's search finds a preimage of an `n`-bit value in about
`2^(n/2)` evaluations of the function; the Brassard-Hoyer-Tapp algorithm
finds a collision in about `2^(n/3)` queries with a quantum-accessible
table of the same size. Both are counts of evaluations of the attacked
function, not machine costs.

### 5.1 What an attacker of a single-key output must do

To steal an unspent single-key coin whose key has never been revealed, the
attacker must present a public key that matches the committed hash **and**
a valid signature under it. So the attacker needs a key pair of their own
whose (enveloped) public key hashes to the victim's commitment: a second
preimage in which every trial is a fresh key generation followed by a
hash. With many funded scripts as targets the work divides by their number
(any match steals one coin).

| | Legacy, 160 bits | New form, 256 bits |
| --- | --- | --- |
| Second preimage, classical, one target | `2^160` | `2^256` |
| Second preimage, classical, `T` targets | `2^160 / T` | `2^256 / T` |
| Second preimage, Grover, one target | about `2^80` | about `2^128` |
| Second preimage, Grover, `T` targets | about `2^80 / sqrt(T)` | about `2^128 / sqrt(T)` |
| Collision, classical | `2^80` | `2^128` |
| Collision, Brassard-Hoyer-Tapp | about `2^53.3` queries and table entries | about `2^85.3` |

Targets today: the ledger shipped in `genesis/bloch-g3-carryover.tsv.gz`
has 452,726 rows naming **16** distinct 20-byte hashes (measured from the
file: `gzip -dc … | wc -l`, `cut -f4 | sort -u | wc -l`). The multi-target
divisor is the number of distinct funded scripts, not the number of
outputs: 16 today (`2^4`), and it grows with adoption. With `T = 2^20`
funded scripts the legacy form's Grover bound is about `2^70` iterations
and its classical bound `2^140`; the new form's are about `2^118` and
`2^236`.

Reading the table:

- **Second preimage is the attack on a single-key address**, and it is
  where the two forms differ in kind. `2^128` Grover iterations is the
  generic cost NIST uses to define its category 5 (key search on AES-256),
  which is the level of the Falcon-1024 half of the signature suites.
  `2^80` iterations, each a key generation of two lattice schemes run in
  superposition, is far from practical, but it is the weakest link of a
  category-5 construction by a wide margin, and the multi-target divisor
  works against it as the chain is adopted.
- **Collisions do not steal a single-key coin**: two keys with the same
  hash are both the attacker's. Collisions matter where someone else
  contributes to the hashed data and the commitment is agreed before it is
  opened, which is the policy form (`02 || hash`, already 256 bits) and any
  future contract that fixes a participant's key hash before the key is
  shown. The new form's collision strength is 128 bits classical, NIST
  category 2 by definition (collision search on a 256-bit hash). It is
  **not** category 5 against collisions; no 256-bit hash is. A 384- or
  512-bit commitment would be needed for that and is not proposed here,
  because the single-key ownership rule does not rest on collision
  resistance.
- **Classical `2^80` collisions on the legacy form are within reach of
  very large computations** (the same order as the work of a large
  proof-of-work network over hours to days). This does not break a legacy
  single-key coin (previous point), and it is one more reason not to build
  new commitments on 160 bits.

### 5.2 What the form does not protect

- **A revealed key.** After the first spend from a script the public key is
  on chain, and the commitment no longer hides it. The fee rule's
  same-script change makes reuse of a script the cheap path, so most
  active keys are revealed keys. For those, security is the signature
  suite alone; a hash-based signature half (suites 0x0003, 0x0004) is what
  keeps a revealed key safe if lattices fall. That is the signature
  package's subject, not this one.
- **Coins left in legacy scripts.** Activation changes nothing for them.
  They stay at the 160-bit margin until their owner moves them.
- **The hash function itself.** Both forms rest on SHA3-256. A structural
  break of Keccak is outside this argument.
- **The address checksum** detects typing errors; it authenticates nothing.

## 6. Privacy note

For a key stored in its enveloped encoding (every key created by the
wallet since the envelope exists), the legacy script equals bytes 1..21 of
the 256-bit script. Anyone holding one address of such a key can compute
or recognise the other. For a raw carry-over key the legacy script commits
to the raw bytes and the 256-bit script to the enveloped bytes, so the two
are unlinkable until the key is revealed by a spend. A holder who wants no
link between an old and a new address must use a new key.

## 7. The fee rule and migration

The fee rule is form-blind: what a script receives is not counted up to what
the coins of that same script, byte for byte, put in (rule R0, the net gain
per script; [MONETARY-POLICY.md](MONETARY-POLICY.md), "Fees"). When this
design was written an output was change whenever its script was the script of
any spent coin; R0 replaced that on 2026-12-22 and the fifth row below is the
case it changed.

| Transaction | Value "paid to others" | Minimum fee |
| --- | --- | --- |
| Spends a 256-bit coin, pays X to someone, change back to the **same** 256-bit script | X | max(size floor, 1% of X) |
| Spends a legacy coin, pays X to someone, change back to the same legacy script | X | max(size floor, 1% of X) |
| Spends a legacy coin and sends X to the 256-bit script **of the same key** | X | max(size floor, 1% of X) |
| Spends a 256-bit coin and sends everything back to the same 256-bit script | 0 | size floor |
| Spends a legacy coin together with a small coin of the 256-bit script of the same key, and sends X of the legacy value to that 256-bit script | X: the 256-bit script gains X (before R0: 0) | max(size floor, 1% of X) |

The third row is the migration: **moving coins from a legacy address to
the 256-bit address of the same key is a payment and costs 1% of the
amount moved.** The consensus rule has no notion of "same owner", only of
"same script", and this design does not add one (a change exemption for
fresh change addresses is a change to the fee rule and is out of scope).
Tests: `node/tests/obb_address256.rs`
(`the_fee_rule_treats_the_form_as_any_other_script`) at the consensus
level, `crates/gnb-crypto/tests/obb_wallet_address256.rs` at the wallet
level.

Size cost: the script is 33 bytes instead of 20, so each such output is 13
bytes longer on the wire and in the UTXO set; at the size floor's rate
(`MIN_FEE_RATE_SAT_PER_KB` = 2,000 sat per 1,000 bytes) that is 26 sat per
output, and only for transactions above the 10,000-sat floor
(`MIN_TX_FEE_SAT`). The witness is the same size as a legacy single-key
witness with an enveloped key.

Guidance for holders, once the form is active:

1. New receipts: give out the 256-bit address. It costs nothing extra.
2. Existing legacy coins: there is no deadline and no rule forcing a move.
   Moving them costs 1%. A holder who will spend them anyway can let them
   drain: pay from the legacy address, and receive at the 256-bit address
   from then on.
3. A wallet never spends from both addresses in one transaction (the
   change could return to only one of the scripts, and the transaction
   would link them); `gnb-wallet send --from auto` picks one.
4. Carry-over keys (raw encoding) have a 256-bit address too, derived from
   the enveloped encoding of the same key; the wallet signs with the right
   encoding for each form.

## 8. Node and wallet

### 8.1 Node: places keyed on a destination

- **UTXO-by-address index** (`CF_ADDR_UTXO`): keyed by the full script, so
  a 256-bit script has its own keys. No format change.
- **Address history index** (`CF_ADDR_TX_HISTORY`): legacy rows are keyed
  by the first 20 bytes of the script. A 256-bit script gets its own rows
  with a 57-byte key that no legacy query range returns:
  `script[0..20] || FF×8 || script[20..33] || position (u64 BE) || tx index
  (u32 BE) || io index (u32 BE)`. The derivation is structural (from the
  script alone, not from the activation height), so connect and disconnect
  always compute the same keys, and since no valid block ever held a
  `0x04` script no existing database has rows that would need migration.
- **Aggregates** (balances per holder, rich list, tiers, history counters):
  a 256-bit script is its own holder, identified by its 33 bytes; a 20-byte
  script that happens to equal the first 20 bytes of a 256-bit script is a
  different holder (`node/tests/address256_index.rs`). The UTXO-set audit
  (`storage/utxo_audit.rs`) counts as holders the same scripts, so its
  comparison with the maintained totals stays exact with 256-bit coins in
  the set.
- **RPC**: `validateaddress`, `validateaddressverbose`, `getbalance`,
  `getutxos`, `listtransactions`, `getaddressinfo`,
  `getaddressbalance_at_height`, `getaddresshistory`, `getrichlist`,
  `gettransactionfull` and the send path's destination parser accept and
  return the 256-bit address **only where the form is scheduled** on the
  node's network. Elsewhere every answer is what it was (a version-3
  string is `invalid address`). The handlers read the node's schedule, not
  a height: the height is judged per block, by consensus, admission and
  the job builders. Tests: `node/tests/obb_address256.rs` (scheduled) and
  `node/tests/obb_address256_unscheduled.rs` (its own process, with the
  height at never).
- **Mempool**: admission (section 3), the per-script pending balance and
  transaction listing.
- **Mining**: block template, external coinbase check, Stratum payout
  address, the node's own `--miner-address`. Where the form is not
  scheduled the Stratum parser is the parser of before, with its error.

### 8.2 Command-line wallet

- `gnb-wallet address <keystore>`: on a network that has scheduled the
  form, prints the 256-bit address first and the legacy address second,
  with a note while the height is still ahead. `--address256` prints the
  256-bit address alone (with a warning where the form is not scheduled);
  `--legacy` prints the legacy address alone. On every network that has
  not scheduled the form (all of them at this release's defaults except
  regtest) the command prints exactly what it printed before.
- **Default after activation on ObenBlock**: the 256-bit address is the
  address shown first by `address`, and `send --from auto` (the default)
  spends from the 256-bit address when it alone can fund the payment and
  from the legacy address otherwise. Change returns to the script that was
  spent, as the fee rule requires for the exemption.
- `gnb-wallet send <keystore> <to> <amount> [--from auto|legacy|address256]`:
  the destination may be a legacy address or a 256-bit address. A 256-bit
  destination or source is refused, before anything is signed, when the
  node's next block is below the form's height, when the form is not
  scheduled, or when the height is unknown.
- **Keystores**: untouched. The 256-bit address is derived from the public
  key each time; nothing is written. The v3 keystore's associated data
  binds the legacy address string as before, so every existing keystore
  opens unchanged and a keystore written by this version opens in the
  previous one.
- Spend-policy documents (descriptors, PQ-PSBT, multisig): a policy spend
  may **pay to** a 256-bit destination where the form is scheduled, and
  the height is checked where it is known (`PolicySpend::target_height`,
  `PqPsbt::review`). There is no descriptor expression for a 256-bit
  single-key output (section 9).

## 9. Not done / not proven

- **Not scheduled anywhere real.** ObenBlock mainnet's height is `NEVER`.
  Choosing it is the owner's decision and a hard fork (section 3).
- **No descriptor expression** for the 256-bit single-key output:
  `gnbd1(…, pkh(KEY))` still means the 20-byte form, and there is no
  `pkh256`-style expression, Python reference or vectors for one. Watch-only
  tooling built on descriptors cannot name a 256-bit single-key
  destination yet.
- **The wasm wallet, the web wallet, the explorer front end and the
  Cloudflare worker** do not know the form (second wave). They refuse a
  version-3 address as an unknown format.
- **`gnb-cli send` (the node's own CLI)** and its policy/vault commands
  accept legacy destinations only. `tools/obenblock-stratum` has its own
  address parser and does not know the form. `deploy/explorer-api` does
  not know the form.
- **Witness-share (PoWit) payouts** are legacy 20-byte destinations.
- **Policy outputs' history rows** are filed under the first 20 bytes of
  the policy script, as before this work; a policy script and a 20-byte
  script sharing those bytes share history rows. This predates the form
  and was not changed.
- **No measurement of index cost at scale.** The history layout was tested
  for correctness (own rows, own counters, reorg symmetry), not benchmarked
  with millions of 256-bit holders.
- **No proof beyond the generic bounds.** Section 5 uses the generic
  strengths of an ideal hash; it is not a reduction, and it does not cost
  a real quantum attack (circuit depth of key generation under Grover,
  error correction). The claim is comparative: the new form removes the
  160-bit commitment as the weakest link; it does not make the system
  "category 5" as a whole (collision strength is 128 bits; revealed keys
  rest on the signature suite).
- **No migration incentive or exemption.** Moving legacy coins costs 1%;
  whether to exempt a one-time move is a revenue-rule question left to the
  owner.
- **No rule retiring the legacy form.** Legacy outputs can still be
  created after activation.
- **Independent review.** The consensus change has vectors checked by an
  independent Python judge and tests for every refusal, but no review by a
  second person.
