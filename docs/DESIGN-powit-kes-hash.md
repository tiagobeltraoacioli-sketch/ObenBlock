# Witness key version 2: ML-DSA-65 AND Falcon-1024 AND a hash-based one-time signature

Status: implemented behind a gate that is `NEVER` on ObenBlock mainnet
(`core::activation_kes_hash`). Nothing below changes a byte that an existing
network validates or produces while the gate is at its default.

The measured numbers of §4, §9 and §11 are those one run of
`tests/kes_hash_cost.rs` printed (release profile, 2026-12-10; the machine
is named in §11). What was and was not run on this branch is in §14 and in
the package report.

Code: `crates/gnb-crypto/src/core/hashsig.rs` (the standard primitive),
`core/kes_hash.rs` (the key version), `core/activation_kes_hash.rs` (the
gate), `node/src/powit_signer.rs` (the signer's record). Executable
reference: `reference/obb_kes_hash.py`.

## 0. Decisions this document records, in order

All three are of 2026-12-10, during the post-quantum hardening round, package
OB-KESH. The branch history shows all three; only the last is on the
consensus path.

1. **Brief, decision D2.** Keep the witnesses' hybrid ML-DSA-65 ‖ Falcon-1024
   KES leaf and add a hash-based signature next to it; standard construction
   only, stateful one-time keys, gated.
2. **Owner decision relayed by the coordinator (about 20:15 local).** The new
   key version signs with Falcon-1024 AND the hash-based signature; ML-DSA-65
   is not part of it; the one-time leaf is a function of the duty; whether
   old keys stay acceptable after the gate is a parameter this document
   defines. Built as commit `fd3ce1e` (a Falcon-only leaf). That code is in
   the branch history and nowhere on the consensus path of the tip.
3. **Owner decision relayed by the coordinator (about 21:20 local), final for
   this round.** ML-DSA-65 stays: the new signature is **ML-DSA-65 AND
   Falcon-1024 AND the hash-based signature, all three must verify.** The
   leaf of the new key version is the hybrid key pair exactly as a version 1
   leaf has it, plus hash-based one-time keys. The key carries a **scheme
   identifier** in what is registered and signed, so that a leaner scheme
   (Falcon-1024 and hash-based only) can be admitted later by its own gate
   without a new format; in this round only the triple scheme is implemented
   and admitted and every other scheme value is refused. The lattice
   signatures are bound to the new version and scheme.

## 1. Why

ObenBlock is proof of work with PoCI finality (DESIGN-obenblock-poci.md).
Proof of work rests on a hash function. Finality rests on witness
signatures, and a version 1 witness key (DESIGN-powit-kes.md) signs with a
hybrid ML-DSA-65 ‖ Falcon-1024 leaf: two schemes of one family. A break of
structured lattices would let anyone sign for every witness, justify and
finalize conflicting checkpoints, and forge evidence against honest keys.

A version 2 key of scheme 1 signs every duty three times, with two unrelated
families, and all three signatures must verify:

| part | scheme | rests on |
|---|---|---|
| lattice, component 1 | ML-DSA-65 (FIPS 204), the implementation version 1 leaves and wallets use | module lattices (MLWE, MSIS) |
| lattice, component 2 | Falcon-1024, the repository's `clean` implementation, canonical compact encoding | NTRU lattices (SIS over NTRU) |
| hash | WOTS+ under an XMSS tree, FIPS 205 §5 and §6, SHAKE256, n = 32 | SHAKE256 only |

Finality then holds if either family holds. The lattice half is the existing
leaf, existing and reviewed code, and also covers a mistake in the new hash
code; the hash half covers a break of both lattice schemes. Nothing of a
version 1 signature is removed: a version 2 signature is a version 1 leaf
signature (over bound messages, §4) plus the hash half, about 2.7 kB more
per signature (§9).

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
`chain_id` the chain's 32-bit id; `scheme` the key's scheme identifier (one
byte; `0x01` in this round). SHA3-256 with a domain tag, as version 1; no
tag is a prefix of another:

```
seed_{e+1} = SHA3("OBB-KES-v2/step"   ‖ seed_e)                       32 bytes, secret
lseed_e    = SHA3("OBB-KES-v2/leaf"   ‖ seed_e)                       seeds epoch e's hybrid key generation
SK.seed_e  = SHA3("OBB-KES-v2/xmss"   ‖ seed_e)                       epoch e's one-time secrets
PK.seed    = SHA3("OBB-KES-v2/pkseed" ‖ u32le(chain_id) ‖ u8(scheme) ‖ u8(d) ‖ seed_0)   public

L_e         = SHA3("OBB-KES-v2/lpk"   ‖ pk_e)                         pk_e: 3,749 bytes
node        = SHA3("OBB-KES-v2/node"  ‖ left ‖ right)
leaf_root   = Merkle root over L_0 .. L_{2^d - 1}

xmss_root   = root of the FIPS 205 XMSS tree of height h' = d + 4, layer
              address 0, tree address 0, whose leaf 16·e + s is the WOTS+
              public key s of epoch e:
                leaf(16e + s)  = wots_pkGen(SK.seed_e, PK.seed, ADRS{WOTS_HASH, key pair 16e + s})
                node(z, i)     = H(PK.seed, ADRS{TREE, height z, index i}, node(z-1, 2i) ‖ node(z-1, 2i+1))

root        = SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(scheme) ‖ u8(d) ‖ leaf_root ‖ PK.seed ‖ xmss_root)
```

**The leaf of an epoch is a version 1 leaf.** `pk_e` is the hybrid
ML-DSA-65 ‖ Falcon-1024 public key in its suite 0x0001 envelope
(`B1 0C 01 00 ‖ mldsa_pk[1,952] ‖ falcon_pk[1,793]`, 3,749 bytes), and the
key pair is the output of `crypto::generate_keypair_from_seed_secret(lseed_e)`,
the function `kes::leaf_keypair` calls for a version 1 leaf. Only the seed
differs: it comes from this key version's own chain (tags `OBB-KES-v2/…`),
so the same 32 root bytes used as a version 1 and as a version 2 seed give
unrelated leaves.

The epoch's sixteen one-time keys form the subtree of height 4 whose root is
`node(4, e) = xmss_node(SK.seed_e, e, 4, PK.seed, ADRS)`, the standard's own
function. A signer needs `SK.seed_e` for nothing outside that subtree.

**Public key and scheme tag.** A witness key stays a
`KesPublic { depth: u8, root: [u8; 32] }` with no change of any wire format.
The byte that carried the depth is the key byte:

```
key byte = 1 s s d d d d d
           bit 7      : key version 2
           bits 6-5   : scheme     01 = scheme 1: ML-DSA-65 AND Falcon-1024 AND hash-based (this document)
                                   10 = scheme 2: reserved for Falcon-1024 AND hash-based; not implemented, refused
                                   00, 11: no key
           bits 4-0   : d, 1..=16
           example    : scheme 1, d = 12  ->  0xAC
root     = the commitment above
witness id = SHA3("GNB-KES-v1/id" ‖ u8(key byte) ‖ root)[0..20]     (formula unchanged)
```

`kes_hash::key_version` is the one place that reads the byte: bit 7 clear
and bits 6-5 zero and `1 <= d <= 16` is a version 1 key (exactly the bytes
`kes::verify` accepts today); bit 7 set, scheme `01` and `1 <= d <= 16` is a
version 2 key of scheme 1; **every other byte is no key**, at any height on
any network, including the reserved scheme 2. Of the 256 values, 16 + 16
are keys.

A key byte with bit 7 set was never a valid key (`kes::verify` requires
`1 <= depth <= 16`), so below the gate a version 2 key is rejected by the
code path that always rejected it.

**The scheme is in what is registered and in what is signed**, without a new
format:

- *registered*: a witness is registered by the share work credited to its
  20-byte id; the id commits the key byte (version, scheme, depth) and the
  root, and the root commits the scheme again together with the chain, both
  trees and `PK.seed`. No new transaction.
- *signed*: every existing message already commits `u8(key byte) ‖ root`
  (the PoCI v3 vote, the exit, the rejoin), so each duty digest names the
  scheme; the two lattice signatures sign it once more in their component
  messages (§4); the hash half is keyed by `PK.seed`, which commits it.

**Admitting scheme 2 later** needs: its own gate next to
`core::activation_kes_hash`, one more arm in `key_version`, a leaf of its
own (a Falcon-1024 key alone) under the same tags with `scheme = 0x02`, and
its verification. No message, wire format, record or RPC field changes: the
key byte, `PK.seed`, the root and the component messages already carry the
scheme. A scheme 1 and a scheme 2 key from one seed are unrelated keys
(other `PK.seed`, other root, other id).

## 4. What is signed, and the signature

A witness signs three kinds of message. Each is a 32-byte digest `m` that
exists today and is unchanged:

| duty | `m` | defined in |
|---|---|---|
| vote | `SHA3(u32le(18) ‖ "OBB-POCI-v1/attest" ‖ u32le(chain_id) ‖ config_id ‖ u8(key byte) ‖ root ‖ source ‖ target)` | DESIGN-obenblock-poci.md §2 |
| exit | `SHA3(u32le(17) ‖ "OBB-POWIT-v1/exit" ‖ u32le(chain_id) ‖ u8(key byte) ‖ root ‖ u64le(epoch))` | DESIGN-obenblock.md §5.2 |
| rejoin | `SHA3(u32le(18) ‖ "OBB-POCI-v1/rejoin" ‖ u32le(chain_id) ‖ u8(key byte) ‖ root ‖ u64le(epoch))` | DESIGN-obenblock-poci.md §4.1 |

(Witness shares are proofs of work that name a witness id. They carry no
signature and are untouched: their size does not change.)

For a duty with digest `m`, signed in epoch `e` with one-time slot `s` (§5):

- **Lattice half.** Each component of epoch `e`'s hybrid key signs its own
  48 bytes:

  ```
  ML-DSA-65   signs  "OBB-KES-v2/sig" (14 bytes) ‖ u8(scheme) ‖ 0x01 ‖ m (32 bytes)
  Falcon-1024 signs  "OBB-KES-v2/sig" (14 bytes) ‖ u8(scheme) ‖ 0x02 ‖ m (32 bytes)
  ```

  `0x01` / `0x02` are the component ids suite signatures use
  (`crypto::COMPONENT_MLDSA65`, `COMPONENT_FALCON1024`). This is the
  repository's suite-bound context technique (`crypto::bound_component_message`
  = `"GNB-TXSIG-v3" ‖ u16le(suite) ‖ component ‖ digest`, 47 bytes) with this
  key version's own tag and the scheme where the suite stands. A version 1
  leaf signs the bare digest `m` with both components; a suite 0x0001 or
  0x0002 transaction signs the bare sighash (legacy) or a message starting
  with `"GNB-TXSIG-v3"`; suite 0x0003's Falcon half signs a message starting
  with `"GNB-TXSIG-v3"`. No other signer of this repository signs a message
  with the prefix `"OBB-KES-v2/sig"`, so neither lattice signature can be
  moved into or out of a version 1 leaf signature, a suite 0x0001 signature
  (legacy or sighash v3), a suite 0x0002 signature or a suite 0x0003
  signature, and a signature made for one scheme or component is not one for
  another (§10, tests in every direction).
- **Hash half.** `SIG_XMSS = xmss_sign(m, SK.seed_e, 16e + s, PK.seed, ADRS)`
  for the tree of height `d + 4`: the WOTS+ signature of `m` by leaf
  `16e + s` and its authentication path. WOTS+ signs `m` itself; the one-time
  keys exist in no other context.

The signature travels in the existing `KesSignature`:

```
index    u32      = e
leaf_pk  bytes    = pk_e, exactly 3,749 bytes (suite 0x0001 envelope, as a version 1 leaf)
path     [32]·d   = the leaf tree's sibling hashes of leaf e, bottom up
sig      bytes    = u16le(lattice_len) ‖ lattice_sig ‖ PK.seed[32] ‖ sig_wots[2,144] ‖ AUTH[(d + 4)·32]

lattice_sig       = B1 0C 01 00 ‖ mldsa_sig[3,309] ‖ falcon_sig
```

`lattice_sig` has the encoding of a version 1 leaf signature (the canonical
suite 0x0001 signature envelope): `mldsa_sig` is the fixed-length ML-DSA-65
signature, `falcon_sig` the canonical compact Falcon-1024 encoding (header
`0x3A`, 40-byte nonce, compressed coefficients; the padded form is refused).
`lattice_len <= 4 + 3,309 + 1,462`. `sig_wots` is `len · n = 67 · 32`
bytes, `AUTH` holds `d + 4` nodes bottom up. The length of `sig` must be
exactly `2 + lattice_len + 32 + 2,144 + 32 (d + 4)`. Wire encoding of a
`KesSignature` (unchanged):
`u32le index ‖ varint ‖ leaf_pk ‖ varint ‖ sig ‖ u8 path_len ‖ path`.

**Verification** of `(key byte, root)`, epoch `e`, slot `s`, digest `m`
(`kes_hash::verify`):

1. The key byte is a version 2 key of an admitted scheme (scheme 1) with
   `d` in `1..=16`; `e < 2^d`; `s < 16`.
2. `index == e`; `path` has `d` entries; `leaf_pk` is 3,749 bytes; `sig` has
   the exact length for `d` and its `lattice_len`.
3. `leaf_root'` = the root of the path from `SHA3("OBB-KES-v2/lpk" ‖ leaf_pk)`
   at index `e`.
4. `xmss_root' = xmss_pkFromSig(16e + s, sig_wots ‖ AUTH, m, PK.seed, ADRS)`
   (FIPS 205 Algorithm 11, height `d + 4`).
5. `SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(scheme) ‖ u8(d) ‖ leaf_root' ‖ PK.seed ‖ xmss_root') == root`.
6. `lattice_sig` is a canonical suite 0x0001 signature encoding and
   `leaf_pk` a suite 0x0001 public key.
7. ML-DSA-65 verifies `mldsa_sig` under the key's ML-DSA part over
   `"OBB-KES-v2/sig" ‖ u8(scheme) ‖ 0x01 ‖ m`.
8. Falcon-1024 verifies `falcon_sig` (canonical) under the key's Falcon part
   over `"OBB-KES-v2/sig" ‖ u8(scheme) ‖ 0x02 ‖ m`.

All eight must hold. Steps 3 to 5 bind the hybrid key of the epoch, `PK.seed`
and the one-time key of the slot to the witness key in one commitment; a
part taken from another epoch, slot, witness, scheme or chain fails step 5.
Steps 7 and 8 are both evaluated (no early exit between the two lattice
components).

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
   signature that does not verify (all three parts) is not returned.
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

**Secret memory.** The epoch seed is held in the repository's secret memory
(`gnb_secret::SecretBytes`: locked, wiped on drop), as version 1's, and so
is the hybrid secret key of the epoch while it signs. The two secrets that
exist on the stack, the hybrid key generation seed and `SK.seed`, are wiped
where they live and are never moved (a moved value is wiped at its new place
only). They are derived in functions of their own (`epoch_commitments`,
`sign_hash_half`, `sign_lattice_half`), and the caller overwrites the dead
stack below it afterwards (`gnb_secret::scrub_stack`, 256 KiB), which also
covers the hash states and the WOTS+ secret values (the `PRF` outputs of
FIPS 205 Algorithm 6) a one-time signature passes through.
`tests/kes_hash_secret_hygiene.rs` reads the dead stack after key
generation, a vote, an exit and a rejoin, the epoch step and the opening of
stored state. Its first run found one copy of `SK.seed` left by `sign_vote`
(an explicit `drop(sk_seed)`, which moves); the structure above is the fix.

**What a reused one-time key costs.** If an operator defeats all of the
above (restores an old record AND an old high-water file onto a machine
that sees neither chain nor pool) and signs a second, different vote for a
target height: (a) the pair is a PoCI double vote and the key is banned for
100 epochs (§7), as for version 1; (b) the two WOTS+ signatures reveal, per
chain, the lower of the two positions, so the hash half of that one leaf no
longer protects further messages for that same target height. The lattice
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
  carries all three signatures of both votes; forging evidence against an
  honest version 2 key needs an ML-DSA-65 forgery AND a Falcon-1024 forgery
  AND a WOTS+ forgery.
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

| | activation `A`: version 2 (scheme 1) valid iff duty height >= `A` | legacy sunset `S`: version 1 valid iff duty height < `S` |
|---|---|---|
| ObenBlock mainnet | `NEVER` | `NEVER` |
| ObenBlock regtest | `0` | `NEVER` |
| GnB mainnet, testnet | `NEVER` | `NEVER` |

With both at `NEVER`: version 1 signatures are verified by `kes::verify`
with the arguments they had before; a version 2 key is a key with an
out-of-range depth byte, invalid as before. No message, id, `config_id` or
vector changes at any gate value: the formats are unchanged, and
configurations name witness ids, not key versions.

The gate admits **scheme 1 only**. The reserved scheme 2 has no gate and no
code: its key byte is no key at any height on any network. Admitting it is
a separate hard fork with its own height (§3).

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

A version 2 signature is a version 1 signature plus the hash half, so every
object that carries a witness signature **grows**. What the hash half adds
to one signature does not depend on the Falcon signature's length:

```
2 (length prefix) + 32 (PK.seed) + 2,144 (WOTS+) + 32 (d + 4) (XMSS path)
= 2,690 bytes at d = 12, 2,818 bytes at d = 16
```

Measured by `crates/gnb-crypto/tests/kes_hash_cost.rs` (`sizes_fit_every_limit`),
depth 12. A Falcon-1024 compact signature varies by a few bytes from one
signature to the next; "longest" puts the longest one the implementation can
return (1,462 bytes) in every signature:

| object | version 1, measured | version 2, measured | version 1, longest | version 2, longest |
|---|---|---|---|---|
| leaf public key carried | 3,749 | 3,749 (the same hybrid key) | | |
| `sig` field | 4,585 | 7,274 | 4,775 | 7,465 |
| vote (attestation), wire | 8,842 | 11,531 | 9,032 | 11,722 |
| exit, wire | 8,770 | 11,460 | 8,960 | 11,650 |
| rejoin, wire | 8,771 | 11,454 | 8,960 | 11,650 |
| PoCI evidence (two votes) | 17,712 | 23,100 | 18,096 | 23,476 |
| certificate entry (one voter) | 8,762 | 11,451 | 8,952 | 11,642 |
| witness share | unchanged | unchanged (no signature) | | |

Every limit such an object meets, with the longest signatures:

| limit | value | largest version 2 use | must it grow? |
|---|---|---|---|
| `kes::MAX_LEAF_PK_LEN` | 8,192 | 3,749 | no |
| `kes::MAX_LEAF_SIG_LEN` | 8,192 | 7,593 at `d = 16` (compile-time assertion in `kes_hash`) | no |
| KES path entries (`kes::MAX_DEPTH`) | 16 | `d` | no |
| P2P PoWit item (`network::MAX_WIRE_POWIT_ITEM`) | 40,960 | evidence, 23,988 at `d = 16` | no |
| P2P frame (`transport::MAX_FRAME_PAYLOAD`) | 4,194,304 | a block, at most 1,000,000 | no |
| PoWit section of a block, counts | 32 votes, 4 evidence, 4 exits, 4 rejoins | unchanged | no |
| block size (`MAX_BLOCK_SIZE`) | 1,000,000 | a block full of version 2 items: 562,208 at `d = 12`, 574,496 at `d = 16` (version 1: 433,088 / 439,232) | no, see below |
| block template | the section's real bytes are subtracted from the transaction budget (`node/src/template.rs`) | no change of rule | no |
| body commitment | covers the whole section, all three signatures of every vote included | no change of rule | no |
| finality certificate | no byte limit; one entry per voter | grows by the hash half per voter | no |
| `getfinalitycertificate` | returns the certificate's wire bytes as hex; no limit of its own | twice the certificate's size in characters | no |

**No constant has to grow for a version 2 vote to be valid, relayed, mined
and certified**, at any depth up to 16 and with the longest signatures.

**What does change is the room left for transactions** in a block whose
PoWit section is full. The count limits are unchanged, each item is larger,
and the template takes the section's bytes off the transaction budget: with
every one of the 44 items present and of version 2, the section takes
562,208 bytes (version 1: 433,088), that is
129,120 bytes fewer for transactions in that block. Such a block
is the worst case (32 distinct votes need 32 witnesses voting in one block,
plus four evidence pairs, four exits and four rejoins at once); an ordinary
block carries the votes of one slot. If the owner wants that worst case to
leave as much transaction room as today, the constants to change behind the
activation gate would be `MAX_BLOCK_SIZE` (+135,264 bytes covers
`d = 16`) or the per-block counts. Neither is changed here: block capacity
is fee-market policy and not this package's to decide.

## 10. Security argument

- **Unforgeability.** A valid version 2 signature needs an ML-DSA-65
  signature and a Falcon-1024 signature under the epoch's hybrid key and a
  WOTS+ signature under the duty's one-time key, all bound to the witness
  key by one SHA3-256 commitment. An attacker who breaks both lattice
  schemes still needs a WOTS+ forgery; one who breaks the hash construction
  still needs both lattice forgeries. Compared with version 1 nothing is
  weaker: the lattice half is the version 1 leaf signature over a bound
  message.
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
- **Lattice signatures not liftable.** Tests place one hybrid key pair
  (ML-DSA-65 key M, Falcon-1024 key F) in a version 1 KES leaf, a suite
  0x0001 key, M alone in a suite 0x0002 key, F in a suite 0x0003 key, and a
  version 2 leaf, and show that a signature M or F makes in any one context
  verifies in no other, whole or component by component, in both directions;
  that a component signed under the other component's id is refused; and
  that signatures made for another scheme value are refused
  (`the_lattice_signatures_are_not_liftable_in_any_direction`). The boundary
  of the technique is stated as a test too
  (`the_boundary_of_the_tag_is_the_legacy_raw_signer`): the legacy signers of
  suites 0x0001 and 0x0002 sign any bytes they are given; no consensus
  context signs 48 bytes of this form, and a version 2 leaf key exists only
  inside the signer, which signs nothing else.
- **Forward security.** A signer at epoch `e` holds `seed_e`. The lattice
  secret keys and the WOTS+ secrets of every earlier epoch derive from
  earlier seeds through SHA3-256, which the step erased, on disk first
  (the key file is rewritten durably before the signature is produced).
  An attacker who takes the machine at epoch `e` cannot sign epochs `< e`
  with any of the three.
- **Chain and scheme separation.** `chain_id` and `scheme` enter `PK.seed`
  and the root: the same root seed on two chains, or under two schemes,
  gives unrelated keys with unrelated one-time keys, and a signature made
  for one fails step 5 for the other.

## 11. Verification of the implementation, and cost

**Known-answer tests against independent implementations.**

| check | independent source | what it covers |
|---|---|---|
| `tests/acvp_slhdsa_shake256_xmss.rs` keyGen, 20 cases | NIST ACVP-Server, SLH-DSA-SHAKE-256s and -256f | `wots_pk_gen`, `xmss_node`, addresses, hash functions |
| same, sigVer, 14 cases (2 valid) | NIST | `wots_pk_from_sig`, `xmss_pk_from_sig` on valid and modified signatures |
| same, sigGen, 5 cases = 67 XMSS signatures | NIST | `wots_sign`, `xmss_sign` byte for byte, heights 4 and 8, 17 layer addresses |
| `tests/hashsig_differential.rs` | RustCrypto `slh-dsa` (SLH-DSA-SHAKE-256f) | the same on pseudo-random keys; identical verdicts on mutations |
| `tests/kes_hash_vectors.rs` | `reference/obb_kes_hash.py`, written from the text of FIPS 205 | the primitive again, and every byte of §3 to §5 except the lattice keys and signatures themselves |
| `reference/obb_kes_hash_test.py` | NIST | the reference itself against the same NIST cases |

The lattice half has no new primitive code: key generation, signing and
verification are the calls a version 1 leaf and suite 0x0001 make.

**Cost**, measured on an Intel Core i9-9880H (8 cores, 16 threads, 2.3 GHz) with 16 GB, macOS 26.6.2, rustc 1.94.1, while other builds of this round were running on the same machine (`tests/kes_hash_cost.rs`, release profile):

| operation | version 2 | version 1 |
|---|---|---|
| key generation per epoch (one hybrid key pair; version 2 adds sixteen WOTS+ key pairs) | 103 ms | 87 ms |
| the one-time subtree of one epoch (sixteen WOTS+ key pairs), timed alone | 51.2 ms | |
| key generation, whole key at depth 12 (4,096 hybrid key pairs; version 2 adds 65,536 one-time keys) | 373 s measured, one thread (extrapolated from the per-epoch cost: 423 s; with that key: sign 122 ms, verify 1.21 ms) | 356 s (extrapolated from the per-epoch cost) |
| sign one duty | 96.5 ms | 76.9 ms |
| verify one signature | 1.2 ms | 429 µs |
| the hash half of one verification, timed alone | 780 µs | |
| verify a block's 32 votes | 38.5 ms | 13.7 ms |

How to read these: the rows were timed one after another while other builds
ran on the same machine, so they are not additive (the one-time subtree
timed alone took longer than the difference between the two key generation
rows) and are good to a few tens of percent. Signing derives the epoch's
hybrid key pair from the seed each time, as version 1 does, and that is
most of both signing rows; version 2 adds the one-time signature and up to
fifteen WOTS+ key generations for the four lowest authentication nodes.
Verification, the cost every node pays for every vote, goes from about 0.43
ms to about 1.2 ms: 2.8 times, of which the hash half is about two thirds.
Key generation is single-threaded; nothing here was tuned.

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
3. **`PK.seed` derived from `seed_0`** with the chain id, scheme and depth,
   instead of sampled independently.
4. **WOTS+ signs the duty digest directly** (§10), without a randomized
   message hash. One-time security against a chosen message is then the
   adaptive one; the known reduction to the tweakable hash loses a factor of
   about `len · w` (2^10), which n = 32 absorbs.
5. **The component messages** `"OBB-KES-v2/sig" ‖ u8(scheme) ‖ u8(component)
   ‖ m` (48 bytes) and the SHA3-256 tags of §3.
6. **The key commitment**, and the key byte: bit 7 as the version, bits 6-5
   as the scheme, the two scheme values assigned (1 = triple, 2 = reserved).
7. **The duty to slot mapping** of §5 and the 16 slots per epoch.
8. **The leaf tree** is a second SHA3-256 Merkle tree with the structure of
   version 1 and new tags, kept apart from the XMSS tree so that the lattice
   half does not depend on one-time state.
9. **The hybrid signature keeps the suite 0x0001 envelope** (`B1 0C 01 00`)
   inside the version 2 signature although its components sign other
   messages than a suite 0x0001 signature's: the envelope names the
   encoding (which components, in which order, which canonical form), the
   message tag names the context. A reviewer may prefer an envelope of its
   own; the binding does not depend on it (§10).

## 13. Tests

In `crates/gnb-crypto`: `core/hashsig.rs` (unit), `core/kes_hash/tests.rs`,
`core/powit/kes_hash_tests.rs`, `core/activation_kes_hash.rs` (unit), the
vector tests of §11, `tests/kes_hash_cost.rs` (every size against every
limit of §9) and `tests/kes_hash_secret_hygiene.rs`. In `node`:
`tests/kes_hash_signer.rs` and `tests/kes_hash_node.rs`.

- Known-answer tests (§11).
- The key byte: the 32 bytes that are keys; scheme values 0, 2 and 3 are no
  key, and nothing "signed" for such a key verifies.
- A forged or altered leaf: every region of the signature (envelope, ML-DSA
  part, Falcon part, `PK.seed`, chains, both paths), lengths, random
  one-time signature.
- Each of the three signatures required on its own: with one of them
  invalid and the other two valid, no vote.
- The leaf of another epoch or slot; halves of two epochs mixed.
- Authentication path substitution, both trees.
- A signature moved between witnesses, between configurations, between
  message classes (also for one and the same digest), between chains.
- One-time refusal in the signer and in the persisted record; refusal after
  a simulated restore; exhaustion.
- Forward security: the state after a step, refusal to go back, a rolled
  back epoch number refused against the trees.
- Both lattice components in every other signature context, both
  directions; between components; between scheme values.
- The PoCI state machine with both key versions: one quorum; a vote with a
  valid lattice half and an invalid hash half, and a vote with a valid hash
  half and one invalid lattice signature (each of the two), rejected,
  invalidating a block and counted towards no quorum; evidence; exits; and
  every gate value.
- Through the node (`tests/kes_hash_node.rs`): version 2 witness keys vote,
  justify, finalize and exit through the pool, the block template, block
  validation, the certificate and the RPC objects; a vote with one of its
  three signatures invalid enters no pool and no certificate.
- The signer record (`tests/kes_hash_signer.rs`): the one-time key is on
  disk before the signature exists; every crash point; a restored record;
  a record listing one key for two messages; another writer; exit and
  rejoin keys; a version 1 record unchanged; a key of another chain; the
  command line.
- The key file: round trip, wrong password, every public field altered, a
  version 2 file relabelled as version 1 (refused), version 1 files through
  the same loader.
- Secret hygiene (§6): no secret of the key in dead stack frames after any
  operation of the signer.
- With the gates at their defaults the existing PoWit, PoCI, liveness and
  partition tests and every consensus vector pass unchanged (which of them
  were run on this branch, and which were not, is in the package report).

## 14. Not done / not proven

Stated as of the last commit that touched this document; the package report
(OB-KESH) carries the state of the test runs.

1. **No external review.** The nine choices of §12 are this design's and
   have been reviewed by nobody outside it. In particular nobody has checked
   the adaptive one-time security claim of §12.4 beyond the citation, nor
   the per-epoch `SK.seed` construction against the forward-secure XMSS
   literature line by line.
2. **No security proof** of the composition (hybrid leaf AND one-time
   signature under one SHA3-256 commitment) is given; §10 is an argument.
3. **Tree heights above 8 have no official vectors.** NIST's vectors cover
   XMSS heights 4 and 8. Heights up to 20 are covered by the independent
   Python reference (heights 5 to 7 in the vector file) and by the
   algorithm being the same at every height, not by a third-party vector.
4. **The witness id stays 20 bytes** (`SHA3(...)[0..20]`), as for version 1:
   160 bits against a classical second preimage, about 80 bits against a
   quantum collision search between two keys of one attacker. Unchanged by
   this design and not improved by it.
5. **Scheme 2 (Falcon-1024 AND hash-based) is reserved, not implemented.**
   No code path accepts it and no test exercises a real scheme 2 key. The
   Falcon-only leaf built under decision 2 (§0) is in the branch history
   (`fd3ce1e`), not on the tip.
6. **Suite 0x0004** (if another package of this round adds one) is not in
   the non-liftability tests: it did not exist on this branch.
7. **Full restore.** A restore of the key directory AND the data directory
   to a state before a vote that the node then never sees again is not
   detectable by any local file; it is caught only by evidence (§6).
8. **The command-line exit and rejoin** (`gnb-cli powitexit`, `powitrejoin`)
   rely on their message being a function of (chain, key, epoch), which
   makes a second message under their one-time key impossible by
   construction; they do not write the leaf ledger the node's duty writes.
9. **Constant time.** The hash half is not written to be constant time
   beyond what the SHAKE256 implementation gives; WOTS+ chain lengths depend
   on the (public) message digest only. No side-channel analysis was done.
10. **No network rehearsal.** Nothing was run on a multi-node network; the
    node tests run in one process.
11. **Activation is not scheduled** and no activation plan (how witnesses
    generate and register version 2 keys, how weight moves, when a sunset
    could be considered) is written beyond §8.
12. **Stack hygiene is tested in one build on one platform.**
    `tests/kes_hash_secret_hygiene.rs` reads the dead stack of an
    unoptimized build on x86-64 macOS. It says nothing about registers,
    about what an optimizing build keeps where, about other platforms, or
    about memory beyond the 256 KiB `scrub_stack` overwrites.
13. **The version 1 key file loader is unchanged.** `kes::KesKeyFile::load`
    does not look at the file's `version`, and `kes::KesSigner::from_parts`
    shifts by the stored key byte without a range check: for a byte of 64
    or more it stops by a panic (overflow checks are on in every profile),
    not by an error. `WitnessKeyFile`, which the node and the command line
    now use, refuses such a file with an error first. A binary older than
    this module that is pointed at a version 2 key file ends in that panic;
    it does not sign.
