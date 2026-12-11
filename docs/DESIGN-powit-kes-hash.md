# Witness key version 2: Falcon-1024 AND a hash-based one-time signature

Status: implemented behind a gate that is `NEVER` on ObenBlock mainnet
(`core::activation_kes_hash`). Nothing below changes a byte that an existing
network validates or produces while the gate is at its default.

Sources of the decisions recorded here:

- Coordinator's brief of the post-quantum hardening round (2026-12-10),
  package OB-KESH: add a hash-based signature next to the witnesses' lattice
  one, standard construction only, stateful one-time keys, gated.
- Owner decision of 2026-12-10, relayed by the coordinator while this work
  was in progress (it replaces decision D2 of the brief for this package):
  the new key version signs with **Falcon-1024 AND the hash-based signature**;
  ML-DSA-65 is not part of the new key version; the Falcon half is bound to
  the new version; the one-time leaf is a function of the duty; whether old
  keys stay acceptable after the gate is a parameter this document defines.

Code: `crates/gnb-crypto/src/core/hashsig.rs` (the standard primitive),
`core/kes_hash.rs` (the key version), `core/activation_kes_hash.rs` (the
gate), `node/src/powit_signer.rs` (the signer's record). Executable
reference: `reference/obb_kes_hash.py`.

## 1. Why

ObenBlock is proof of work with PoCI finality (DESIGN-obenblock-poci.md).
Proof of work rests on a hash function. Finality rests on witness
signatures, and a version 1 witness key (DESIGN-powit-kes.md) signs with a
hybrid ML-DSA-65 ‖ Falcon-1024 leaf: two schemes of one family. A break of
structured lattices would let anyone sign for every witness, justify and
finalize conflicting checkpoints, and forge evidence against honest keys.

A version 2 key signs every duty with two unrelated families, and both
signatures must verify:

| half | scheme | rests on |
|---|---|---|
| lattice | Falcon-1024, the repository's `clean` implementation, canonical compact encoding | NTRU lattices (SIS over NTRU) |
| hash | WOTS+ under an XMSS tree, FIPS 205 §5 and §6, SHAKE256, n = 32 | SHAKE256 only |

Finality then holds if either family holds. The Falcon half, which is
existing and reviewed code, also covers a mistake in the new hash code; the
hash half covers a lattice break. A version 2 vote is also about 2.6 kB
smaller than a version 1 vote (§9).

## 2. The standard used, and why this one

**FIPS 205** (Stateless Hash-Based Digital Signature Standard, August 2024):
its WOTS+ (§5, Algorithms 5 to 8) and its XMSS (§6, Algorithms 9 to 11),
with the address scheme of §4.2 and the SHAKE256 functions of §11.1, with
the WOTS+ parameters of SLH-DSA-SHAKE-256s/256f (Table 2):

```
n = 32, lg_w = 4, w = 16, len_1 = 64, len_2 = 3, len = 67
PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 256)
F / H / T_l (PK.seed, ADRS, M) = SHAKE256(PK.seed ‖ ADRS ‖ M, 256)
```

`core::hashsig` implements exactly these algorithms and nothing else; the
tree height `h'` is an argument, as in the standard's pseudocode.

The alternative was RFC 8391 / NIST SP 800-208 (XMSS proper). FIPS 205 was
chosen because:

1. **Its XMSS takes the leaf index as an argument** (`xmss_sign(M, SK.seed,
   idx, PK.seed, ADRS)`), which is what a duty-indexed one-time key needs.
   RFC 8391 keeps the index as a counter inside the secret key, the very
   state this design avoids (§5).
2. **Multi-target protection by construction.** Every hash call is keyed by
   the per-key `PK.seed` and tweaked by a 32-byte address naming the layer,
   tree, key pair, chain and position. Two hash calls anywhere in the system
   never share an input prefix, so an attacker gains nothing from attacking
   many witnesses, epochs or chains at once.
3. **Independent implementations and official vectors exist for exactly
   these parameters.** SLH-DSA-SHAKE-256s and -256f use this WOTS+ and this
   XMSS (heights 8 and 4) on every hypertree layer, so the NIST ACVP vectors
   and the two SLH-DSA crates already in the workspace exercise this code
   (§11). For RFC 8391 the workspace holds no implementation and a new
   dependency would have been needed.
4. About a third of the hash calls of RFC 8391's construction (no bitmask
   and key derivations per call).

What is **not** from FIPS 205 is listed in §12 for external review.

## 3. The key

`d` is the key's depth (`1..=16`, default 12 = 4,096 epochs, as version 1);
`chain_id` the chain's 32-bit id. SHA3-256 with a domain tag, as version 1:

```
seed_{e+1} = SHA3("OBB-KES-v2/step"   ‖ seed_e)                       32 bytes, secret
fseed_e    = SHA3("OBB-KES-v2/falcon" ‖ seed_e)                       seeds epoch e's Falcon-1024 key generation
SK.seed_e  = SHA3("OBB-KES-v2/xmss"   ‖ seed_e)                       epoch e's one-time secrets
PK.seed    = SHA3("OBB-KES-v2/pkseed" ‖ u32le(chain_id) ‖ u8(d) ‖ seed_0)   public

FL_e        = SHA3("OBB-KES-v2/fpk"   ‖ falcon_pk_e)                  falcon_pk_e: 1,793 bytes
fnode       = SHA3("OBB-KES-v2/fnode" ‖ left ‖ right)
falcon_root = Merkle root over FL_0 .. FL_{2^d - 1}

xmss_root   = root of the FIPS 205 XMSS tree of height h' = d + 4, layer
              address 0, tree address 0, whose leaf 16·e + s is the WOTS+
              public key s of epoch e:
                leaf(16e + s)  = wots_pkGen(SK.seed_e, PK.seed, ADRS{WOTS_HASH, key pair 16e + s})
                node(z, i)     = H(PK.seed, ADRS{TREE, height z, index i}, node(z-1, 2i) ‖ node(z-1, 2i+1))

root        = SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(d) ‖ falcon_root ‖ PK.seed ‖ xmss_root)
```

Epoch `e`'s Falcon-1024 key pair is the output of the repository's key
generator run on the seeded stream of `fseed_e`
(`pqcrypto_internals::with_seeded_rng_scope`, the mechanism version 1 leaves
and wallets use).

The epoch's sixteen one-time keys form the subtree of height 4 whose root is
`node(4, e) = xmss_node(SK.seed_e, e, 4, PK.seed, ADRS)`, the standard's own
function. A signer needs `SK.seed_e` for nothing outside that subtree.

**Public key.** A witness key stays a `KesPublic { depth: u8, root: [u8; 32] }`
with no change of any wire format:

```
depth = 0x80 | d        bit 7: key version 2; bits 5-6: zero; bits 0-4: d (1..=16)
root  = the commitment above
witness id = SHA3("GNB-KES-v1/id" ‖ u8(depth) ‖ root)[0..20]     (formula unchanged)
```

A depth byte with bit 7 set was never a valid key (`kes::verify` requires
`1 <= depth <= 16`), so below the gate a version 2 key is rejected by the
code path that always rejected it. Every existing message already commits
`u8(depth) ‖ root`: the PoCI v3 vote, the exit and the rejoin therefore
commit the key version, the chain, both trees and `PK.seed` without a new
message format. Registration needs no new transaction: a witness is
registered by the share work credited to its 20-byte id, and the id commits
the depth byte and the root, hence the hash-based root next to the Falcon
root.

## 4. What is signed, and the signature

A witness signs three kinds of message. Each is a 32-byte digest `m` that
exists today and is unchanged:

| duty | `m` | defined in |
|---|---|---|
| vote | `SHA3(u32le(18) ‖ "OBB-POCI-v1/attest" ‖ u32le(chain_id) ‖ config_id ‖ u8(depth) ‖ root ‖ source ‖ target)` | DESIGN-obenblock-poci.md §2 |
| exit | `SHA3(u32le(17) ‖ "OBB-POWIT-v1/exit" ‖ u32le(chain_id) ‖ u8(depth) ‖ root ‖ u64le(epoch))` | DESIGN-obenblock.md §5.2 |
| rejoin | `SHA3(u32le(18) ‖ "OBB-POCI-v1/rejoin" ‖ u32le(chain_id) ‖ u8(depth) ‖ root ‖ u64le(epoch))` | DESIGN-obenblock-poci.md §4.1 |

(Witness shares are proofs of work that name a witness id. They carry no
signature and are untouched.)

For a duty with digest `m`, signed in epoch `e` with one-time slot `s` (§5):

- **Falcon half.** Epoch `e`'s Falcon-1024 key signs the 47 bytes

  ```
  "OBB-KES-v2/sig" (14 bytes) ‖ 0x02 ‖ m (32 bytes)
  ```

  `0x02` is the component tag suite signatures use for Falcon-1024. This is
  the technique of suite 0x0003 (a version-specific tag inside what Falcon
  signs, `crypto::bound_component_message` = `"GNB-TXSIG-v3" ‖ suite ‖
  component ‖ digest`): no other Falcon signer of this repository signs a
  message with this prefix, so the half cannot be moved into or out of a
  suite 0x0001 signature (legacy or sighash v3), a suite 0x0003 signature or
  a version 1 leaf signature (§10, tests).
- **Hash half.** `SIG_XMSS = xmss_sign(m, SK.seed_e, 16e + s, PK.seed, ADRS)`
  for the tree of height `d + 4`: the WOTS+ signature of `m` by leaf
  `16e + s` and its authentication path. WOTS+ signs `m` itself; the one-time
  keys exist in no other context.

The signature travels in the existing `KesSignature`:

```
index    u32      = e
leaf_pk  bytes    = falcon_pk_e, exactly 1,793 bytes
path     [32]·d   = the Falcon tree's sibling hashes of leaf e, bottom up
sig      bytes    = u16le(falcon_len) ‖ falcon_sig ‖ PK.seed[32] ‖ sig_wots[2,144] ‖ AUTH[(d + 4)·32]
```

`falcon_sig` is the canonical compact encoding (header `0x3A`, 40-byte
nonce, compressed coefficients; the padded form is refused).
`sig_wots` is `len · n = 67 · 32` bytes, `AUTH` holds `d + 4` nodes bottom
up. The length of `sig` must be exactly `2 + falcon_len + 32 + 2,144 +
32 (d + 4)`. Wire encoding of a `KesSignature` (unchanged):
`u32le index ‖ varint ‖ leaf_pk ‖ varint ‖ sig ‖ u8 path_len ‖ path`.

**Verification** of `(depth, root)`, epoch `e`, slot `s`, digest `m`
(`kes_hash::verify`):

1. `depth & 0xE0 == 0x80` and `d = depth & 0x1F` in `1..=16`; `e < 2^d`;
   `s < 16`.
2. `index == e`; `path` has `d` entries; `leaf_pk` is 1,793 bytes; `sig` has
   the exact length for `d`.
3. `falcon_root'` = the root of the path from `SHA3("OBB-KES-v2/fpk" ‖ leaf_pk)`
   at index `e`.
4. `xmss_root' = xmss_pkFromSig(16e + s, sig_wots ‖ AUTH, m, PK.seed, ADRS)`
   (FIPS 205 Algorithm 11, height `d + 4`).
5. `SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(d) ‖ falcon_root' ‖ PK.seed ‖ xmss_root') == root`.
6. Falcon-1024 verifies `falcon_sig` (canonical) under `leaf_pk` over
   `"OBB-KES-v2/sig" ‖ 0x02 ‖ m`.

All six must hold. Steps 3 to 5 bind the Falcon key of the epoch, `PK.seed`
and the one-time key of the slot to the witness key in one commitment; a
half taken from another epoch, slot, witness or chain fails step 5.

## 5. One-time keys: the leaf is the duty

The one-time leaf is a fixed function of the duty, not a counter:

| duty | epoch `e` | slot `s` |
|---|---|---|
| vote for a target at height `t` | `t / epoch_len` | `(t mod epoch_len) / checkpoint_interval` |
| exit of epoch `e` | `e` | 14 |
| rejoin of epoch `e` | `e` | 15 |

A vote's target must be a checkpoint slot (`t mod checkpoint_interval = 0`);
for a version 2 key this is part of signature verification, so a valid vote
and its one-time key determine each other.

**Sizing.** An honest witness signs at most one vote per target height (the
signer guard's high-water rule, DESIGN-obenblock-poci.md §8). Mainnet has
`epoch_len / checkpoint_interval = 720 / 60 = 12` targets per epoch, regtest
`20 / 5 = 4`. With one exit and one rejoin message per epoch (both are
functions of chain, key and epoch only) the maximum is **14 signatures per
epoch on mainnet**. An epoch has 16 one-time keys: slots 0 to 13 for votes,
14 and 15 as above. `kes_hash::clock_fits` is asserted at compile time for
both ObenBlock clocks: a clock with more than 14 slots per epoch does not
build.

**Why not a counter.** With a counter the signer must persist "next free
leaf" and a restored backup silently reuses leaves. With the duty as the
index there is no allocation to lose: "two different messages under one
leaf" is exactly "two different messages for one duty", which the protocol
already treats as a fault (§7) and the signer already refuses (§6). Signing
the same message again, after a restart or on another machine, reproduces
the same one-time signature.

**Exhaustion.** There is nothing to run out of inside an epoch: each duty has
its own key, and a key that signed is spent. A second, different message for
a duty whose key is spent is refused, for that duty only; the other slots of
the epoch and the next epoch are unaffected. Nothing is ever reallocated.
After epoch `2^d - 1` the key is exhausted and the signer refuses with
`kes: key exhausted; generate a new witness key`, as version 1.

## 6. The signer's state

Three layers, each sufficient for an honest single signer:

1. **The key signs duties, not leaves** (`KesHashSigner::sign_vote`,
   `sign_exit`, `sign_rejoin`). The signer computes the message from the
   duty itself, belongs to one chain (the chain id is in the key file and in
   `PK.seed`; another chain's id is refused, since every message would
   differ under the same one-time keys), and remembers for its lifetime the
   digest each leaf signed: another digest for the same leaf is refused. A
   signature that does not verify is not returned.
2. **The vote record** (`node/src/powit_signer.rs`). For a version 2 key
   the record (`powit-votes-<keyid>.json`, format
   `gnb-powit-vote-record/2`) carries a list `leaves`: one entry per
   one-time key used, with the digest it signed and the duty class. The
   entry is written durably (temporary file, fsync, rename, fsync of the
   directory) **before the signature is computed**, in addition to the vote
   entry and the high-water marks that are written before a signature is
   released. A request to sign another digest with a recorded leaf is
   refused. Version 1 records are byte-identical to before (the list is
   omitted when empty).
3. **The existing protection, unchanged**: the exclusive signer lock, the
   high-water marks in the record and beside the key file (a target must be
   strictly above every target signed: one vote per target height, so one
   message per vote leaf), the refusal to start on an unreadable record,
   and the rollback guard, which stops the signer and persists an alert when
   a vote of its key appears in the chain or the pool that its record does
   not hold. A restored or copied state is caught by the same mechanism as
   for version 1; a version 2 key adds no state that a backup can corrupt.

**What a reused one-time key costs.** If an operator defeats all of the
above (restores an old record AND an old high-water file onto a machine
that sees neither chain nor pool) and signs a second, different vote for a
target height: (a) the pair is a PoCI double vote and the key is banned for
100 epochs (§7), as for version 1; (b) the two WOTS+ signatures reveal, per
chain, the lower of the two positions, so the hash half of that one leaf no
longer protects further messages for that same target height. The Falcon
half of the leaf and every other leaf are unaffected.

## 7. Evidence

No new rule. The existing ones, and how one-time keys map onto them:

- PoCI evidence is two votes by one key under one `config_id` that are a
  double vote (same target height, different target) or a strict surround
  (`poci::check_evidence`); both signatures must verify; the key is banned
  for `POCI_BAN_EPOCHS = 100` epochs.
- A vote's one-time key is its target height (§5). Two valid version 2
  votes under one one-time key are therefore two votes for one target
  height. If they name the same configuration and different targets, that
  is the existing double vote, and the existing ban applies. The evidence
  carries both halves of both votes; forging evidence against an honest
  version 2 key needs a Falcon forgery AND a WOTS+ forgery.
- Two votes for one target height that differ only in source, or that name
  different configurations, are not evidence today (DESIGN-obenblock-poci.md
  §5 explains why: a vote naming another configuration counts nowhere).
  They would also reuse a one-time key. An honest signer never produces
  them (one vote per target height). This design adds no rule for them: a
  rule "two signatures under one leaf" would ban for shapes the protocol
  deliberately does not punish, and it is not needed for safety, which
  already counts a key once per target.
- Exits and rejoins have one message per key and epoch, so a second message
  under their leaf does not exist.

## 8. Gates, and what happens to version 1 keys

`core::activation_kes_hash`, next to `core::activation` and with its API
(per-chain `const fn`, process-wide getter, thread-scoped override for
tests). Both heights are read against the **duty height**: a vote's target
height, or the opening height of an exit's or rejoin's epoch. The rule
needs no block context, so a block, the pool and a finality certificate
judge a signature identically.

| | activation `A`: version 2 valid iff duty height >= `A` | legacy sunset `S`: version 1 valid iff duty height < `S` |
|---|---|---|
| ObenBlock mainnet | `NEVER` | `NEVER` |
| ObenBlock regtest | `0` | `NEVER` |
| GnB mainnet, testnet | `NEVER` | `NEVER` |

With both at `NEVER`: version 1 signatures are verified by `kes::verify`
with the arguments they had before; a version 2 key is a key with an
out-of-range depth byte, invalid as before. No message, id, `config_id` or
vector changes at any gate value: the formats are unchanged, and
configurations name witness ids, not key versions.

**The transition parameter.** The default, `S = NEVER`, means: *a version 1
key stays valid until its witness registers a version 2 key and moves its
share work to the new id.* Both versions vote side by side and count towards
the same quorum.

The consequence, stated plainly: **finality rests on hash functions only to
the extent that weight has moved.** Under a lattice break, every version 1
key can be forged. Safety of a configuration then holds only while

```
weight of version 1 keys + weight of faulty version 2 keys <= 1/3 of the total
```

and forged evidence can ban honest version 1 keys. The full guarantee needs
either every witness to have re-registered, or the sunset.

**Scheduling the sunset.** From `S` on, a version 1 key signs nothing (votes,
exits and rejoins alike; a forged rejoin would otherwise bring dead weight
back into a configuration). Its weight still sits in the configuration in
force until absence prunes it (`PRUNE_AFTER = 4` epochs), and pruning happens
at a handoff, which needs finality. **`S` must therefore not be scheduled
while version 1 keys hold a third or more of the weight of the configuration
in force: finality would stop and the protocol has no way to resume it.**
Scheduling `A` and later `S` are hard forks and the owner's decision.

## 9. Sizes and limits

Measured by `crates/gnb-crypto/tests/kes_hash_cost.rs` on the machine of §11
(depth 12; a Falcon-1024 compact signature varies by a few bytes around
@@FALCON_LEN@@):

| object | version 1 | version 2 |
|---|---|---|
| leaf public key carried | 3,749 (enveloped ML-DSA-65 ‖ Falcon-1024) | 1,793 (Falcon-1024) |
| `sig` field | @@V1_SIG@@ | @@V2_SIG@@ (= 2 + falcon + 32 + 2,144 + 512) |
| vote (attestation), wire | @@V1_VOTE@@ | @@V2_VOTE@@ |
| exit / rejoin, wire | @@V1_EXIT@@ | @@V2_EXIT@@ |
| PoCI evidence (two votes) | @@V1_EVIDENCE@@ | @@V2_EVIDENCE@@ |
| witness share | unchanged | unchanged (no signature) |

Every version 2 object is smaller than its version 1 counterpart, so no
limit that holds for version 1 can be exceeded by version 2:

| limit | value | largest version 2 use |
|---|---|---|
| `kes::MAX_LEAF_PK_LEN` | 8,192 | 1,793 |
| `kes::MAX_LEAF_SIG_LEN` | 8,192 | 4,280 at `d = 16` with the longest Falcon signature (compile-time assertion) |
| KES path entries | 16 | `d` |
| P2P PoWit item (`network::MAX_WIRE_POWIT_ITEM`) | 40,960 | evidence, @@V2_EVIDENCE@@ |
| PoWit section of a block: 32 votes + 4 evidence + 4 exits + 4 rejoins | counts, then bytes against `MAX_BLOCK_SIZE` = 1,000,000 | @@V2_SECTION@@ (version 1: @@V1_SECTION@@) |
| block template | the section's real bytes are subtracted from the transaction budget (`node/src/template.rs`) | no change of rule |
| body commitment | covers the whole section, both halves of every signature included | no change of rule |
| finality certificate | no byte limit; one entry per voter | @@V2_CERT_ENTRY@@ per voter (version 1: @@V1_CERT_ENTRY@@) |
| `getfinalitycertificate` | returns the certificate's wire bytes as hex; no limit of its own | smaller |

## 10. Security argument

- **Unforgeability.** A valid version 2 signature needs a Falcon-1024
  signature under the epoch's key and a WOTS+ signature under the duty's
  one-time key, both bound to the witness key by one SHA3-256 commitment.
  An attacker who breaks lattices still needs a WOTS+ forgery; one who
  breaks the hash construction still needs a Falcon forgery.
- **Hash half.** WOTS+ with tweakable hashing is the scheme whose security
  FIPS 205 relies on; forging under an unused key or forging a second
  message under a used key needs a (second) preimage or a target-collision
  for SHAKE256 with a 256-bit output at a unique address. The one-time
  discipline is §5 and §6.
- **The message.** WOTS+ signs the 32-byte digest `m`. As for version 1,
  two different duty preimages with one digest would share a signature:
  security relies on the collision resistance of SHA3-256, which every
  signature of this chain already relies on. This is an assumption on top
  of FIPS 205, where WOTS+ signs values the signer computed itself; see §12.
- **Falcon half not liftable.** Tests place one Falcon-1024 key pair in a
  suite 0x0001 key, a suite 0x0003 key and a version 2 leaf, and show that
  the Falcon signature made in any one context verifies in no other
  (`the_falcon_half_is_not_liftable_in_any_direction`). The boundary of the
  technique is stated as a test too: suite 0x0001's legacy signer signs any
  bytes it is given; no consensus context signs 47 bytes of this form, and a
  version 2 leaf key exists only inside the signer, which signs nothing
  else.
- **Forward security.** A signer at epoch `e` holds `seed_e`. The Falcon
  secret key and the WOTS+ secrets of every earlier epoch derive from
  earlier seeds through SHA3-256, which the step erased, on disk first
  (the key file is rewritten durably before the signature is produced).
  An attacker who takes the machine at epoch `e` cannot sign epochs `< e`
  with either half.
- **Chain separation.** `chain_id` enters `PK.seed` and the root: the same
  root seed on two chains gives two unrelated keys with unrelated one-time
  keys, and a signature made on one chain fails step 5 on the other.

## 11. Verification of the implementation, and cost

**Known-answer tests against independent implementations.**

| check | independent source | what it covers |
|---|---|---|
| `tests/acvp_slhdsa_shake256_xmss.rs` keyGen, 20 cases | NIST ACVP-Server, SLH-DSA-SHAKE-256s and -256f | `wots_pk_gen`, `xmss_node`, addresses, hash functions |
| same, sigVer, 14 cases (2 valid) | NIST | `wots_pk_from_sig`, `xmss_pk_from_sig` on valid and modified signatures |
| same, sigGen, 5 cases = 67 XMSS signatures | NIST | `wots_sign`, `xmss_sign` byte for byte, heights 4 and 8, 17 layer addresses |
| `tests/hashsig_differential.rs` | RustCrypto `slh-dsa` (SLH-DSA-SHAKE-256f) | the same on pseudo-random keys; identical verdicts on mutations |
| `tests/kes_hash_vectors.rs` | `reference/obb_kes_hash.py`, written from the text of FIPS 205 | the primitive again, and every byte of §3 to §5 except Falcon's own |
| `reference/obb_kes_hash_test.py` | NIST | the reference itself against the same NIST cases |

**Cost**, measured on @@MACHINE@@ (`tests/kes_hash_cost.rs`, @@PROFILE@@):

| operation | time |
|---|---|
| key generation, whole key at depth 12 (4,096 Falcon key pairs + 65,536 one-time keys) | @@KEYGEN12@@ |
| of which the hash tree | @@KEYGEN12_HASH@@ |
| sign one duty (Falcon key generation and signature, the epoch's subtree, the paths, self-verification) | @@SIGN@@ |
| verify one signature (both halves) | @@VERIFY@@ |
| of which the hash half | @@VERIFY_HASH@@ |
| version 1 verification, for comparison | @@VERIFY_V1@@ |

## 12. Fixed by this design, for external review

FIPS 205 defines the algorithms; these choices are ObenBlock's:

1. **Tree height `d + 4` (up to 20).** FIPS 205's parameter sets use heights
   3 to 9 inside a hypertree; this is a single tree of height 16 at the
   default depth, the shape of the XMSS parameter sets with `h = 16` in
   RFC 8391 / SP 800-208. The algorithms are those of FIPS 205 at another
   value of their height parameter.
2. **Per-epoch `SK.seed`.** The standard derives every WOTS+ secret from one
   `SK.seed`. Here leaf `16e + s` uses `SK.seed_e` from the forward-secure
   chain (the forward-secure XMSS of Buchmann, Dahmen and Hülsing, 2011).
   Verification is the standard's, unchanged; only where the signer's
   secrets come from differs.
3. **`PK.seed` derived from `seed_0`** with the chain id and depth, instead
   of sampled independently.
4. **WOTS+ signs the duty digest directly** (§10), without a randomized
   message hash. One-time security against a chosen message is then the
   adaptive one; the known reduction to the tweakable hash loses a factor of
   about `len · w` (2^10), which n = 32 absorbs.
5. **The Falcon message** `"OBB-KES-v2/sig" ‖ 0x02 ‖ m` and the SHA3-256
   tags of §3.
6. **The key commitment** and the use of bit 7 of the depth byte as the
   version.
7. **The duty to slot mapping** of §5 and the 16 slots per epoch.
8. **The Falcon tree** is a second SHA3-256 Merkle tree with the structure
   of version 1 and new tags, kept apart from the XMSS tree so that the
   Falcon half does not depend on one-time state.

## 13. Tests

In `crates/gnb-crypto`: `core/hashsig.rs` (unit), `core/kes_hash/tests.rs`,
`core/powit/kes_hash_tests.rs`, `core/activation_kes_hash.rs` (unit) and the
vector tests of §11. In `node`: `tests/kes_hash_signer.rs`.

- Known-answer tests (§11).
- A forged or altered leaf: every region of the signature, lengths, random
  one-time signature.
- The leaf of another epoch or slot; halves of two epochs mixed.
- Authentication path substitution, both trees.
- A signature moved between witnesses, between configurations, between
  message classes (also for one and the same digest), between chains.
- One-time refusal in the signer and in the persisted record; refusal after
  a simulated restore; exhaustion.
- Forward security: the state after a step, refusal to go back, a rolled
  back epoch number refused against the trees.
- The Falcon half in every other signature context, both directions.
- The PoCI state machine with both key versions: one quorum, half-valid
  votes rejected and not counted (valid Falcon with invalid hash half, and
  the reverse), evidence, exits, and every gate value.
- With the gates at their defaults the existing PoWit, PoCI, liveness and
  partition tests and every consensus vector pass unchanged.

## 14. Not done / not proven

@@NOT_DONE@@
