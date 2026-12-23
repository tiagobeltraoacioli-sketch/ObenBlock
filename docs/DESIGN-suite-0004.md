# Suite 0x0004: SLH-DSA-SHAKE-256s AND Falcon-1024 (the cold suite)

Status: implemented behind its own activation gate, 2026-12-10. ObenBlock
mainnet default: not scheduled (`NEVER`). GnB networks: never. Regtest: from
genesis. The consensus text is `docs/CONSENSUS.md`, "Suite 0x0004"; this
document records why the suite looks the way it does, what it costs and what
is not proven.

## 1. Decision

Decisions of the post-quantum hardening round (coordinator, 2026-12-10):

| Topic | Decision |
| --- | --- |
| Suite 0x0003 | stays exactly as it is (SLH-DSA-SHAKE-128s AND Falcon-1024) |
| Suite 0x0004 | new: SLH-DSA-SHAKE-256s AND Falcon-1024, both halves NIST category 5, for cold and treasury keys |
| Composition | AND: every component must verify. A suite is never changed in place and never replaced by one of its halves |
| Wallet default on ObenBlock | suite 0x0003 for new keys once the new rules are scheduled; 0x0004 only on request |
| Not in this round | a lattice-emergency freeze, a change exemption for fresh change addresses, a post-quantum wrap for Stratum V2 |

## 2. What the suite is

```text
pk  = B1 0C 04 00 ‖ slh_pk (64) ‖ falcon_pk (1,793)                     exactly 1,861 bytes
sig = B1 0C 04 00 ‖ slh_sig (29,792) ‖ falcon_sig (compact, ≤ 1,462)   at most 31,258 bytes
sk  = B1 0C 04 00 ‖ slh_sk (128) ‖ falcon_sk (2,305)                    2,437 bytes (wallet only)
```

- `slh_*` are the FIPS 205 encodings of SLH-DSA-SHAKE-256s (n = 32, h = 64,
  d = 8, h' = 8, a = 14, k = 22, lg w = 4, m = 47; security category 5;
  FIPS 205, Table 2). The signature is `R (32) ‖ SIG_FORS (10,560) ‖ SIG_HT
  (19,200)`.
- `falcon_*` are the Falcon-1024 encodings suite 0x0001 and 0x0003 already
  use, under the same canonical-form rule (compact signature, one encoding).
- Each half signs its own 47-byte message
  `"GNB-TXSIG-v3" ‖ 04 00 ‖ component ‖ sighash_v3`, component 0x04 for
  SLH-DSA-SHAKE-256s and 0x02 for Falcon-1024. The suite id is in both
  messages and in the sighash, so no half of a 0x0004 signature is a valid
  half of any other suite's signature, and a SHAKE-256s signature is never
  read under a SHAKE-128s key (other component id, other lengths, other
  parameter set).
- SLH-DSA is used in its pure form with the empty context (FIPS 205,
  Algorithms 22 and 24), hedged with 32 fresh bytes of `opt_rand`.
- The suite is valid only in sighash-v3 transaction signatures (key-hash
  witnesses and spend-policy keys), from its own activation height
  (`core::activation_suite4`), and never below the second hardening height.

The small ("s") parameter set was chosen over the fast one: SLH-DSA-SHAKE-256f
signs faster but its signature is 49,856 bytes against 29,792 (FIPS 205,
Table 2). A cold key signs rarely and every node stores and relays the
signature, so size decides.

## 3. Why AND composition

A suite-0x0004 signature is valid only if the SLH-DSA half AND the Falcon
half verify, each under its own key and over its own message. To forge one,
an attacker has to forge both schemes. The cost of the cheaper attack does
not matter; the suite stands as long as either half stands.

This is the concatenation ("AND") combiner that hybrid signature designs use
(see the IETF PQUIP draft "Hybrid signature spectrums" for the terminology;
the claim here is only the plain one, unforgeability while at least one
component is unforgeable). Three alternatives were rejected:

- **OR, or a single-scheme suite.** Either makes the weaker or the only
  scheme the whole security. A hash-based signature alone would put every
  cold coin on one implementation (`fips205`, not externally audited, §9)
  and on one construction.
- **Swapping a half of an existing suite.** Suite ids are consensus: outputs
  are locked to keys of a suite, and a signature commits to its suite id.
  Changing what 0x0003 means would change the verdict on existing
  signatures. A new strength gets a new id.
- **Nesting (one scheme signing the other's signature).** It adds no
  unforgeability over AND with domain-separated messages and makes the
  canonical-form rules harder to state.

What AND does not give: a signature is not unique. Falcon signatures are
randomized and SLH-DSA is hedged, so one signer can produce many valid
signatures for one digest. That is the case for every suite here and is why
the transaction id does not commit to witnesses (the witness id does). Each
half has exactly one accepted encoding, so a third party cannot re-encode a
signature it did not make.

## 4. What each half contributes

Security categories: ML-DSA-65 is category 3 (FIPS 204), Falcon-1024 is
category 5 (Falcon specification, round 3), SLH-DSA-SHAKE-128s is category 1
and SLH-DSA-SHAKE-256s is category 5 (FIPS 205, Table 2). Under AND, the
level of a suite in a given world is the level of its strongest surviving
half.

| Scenario | 0x0001: ML-DSA-65 AND Falcon-1024 | 0x0003: SLH-DSA-SHAKE-128s AND Falcon-1024 | 0x0004: SLH-DSA-SHAKE-256s AND Falcon-1024 |
| --- | --- | --- | --- |
| No cryptanalytic break; generic classical and quantum attacks only | holds, category 5 (Falcon) | holds, category 5 (Falcon) | holds, category 5 (both) |
| NTRU lattices fall, Module-LWE/SIS hold | holds, category 3 (ML-DSA-65) | holds, category 1 (SLH-DSA) | holds, category 5 (SLH-DSA) |
| Module-LWE/SIS fall, NTRU holds | holds, category 5 (Falcon) | not affected | not affected |
| Lattices fall as a family (NTRU and Module-LWE/SIS) | **forgeable** | holds, category 1 (SLH-DSA) | holds, category 5 (SLH-DSA) |
| SHAKE256 loses a property the SLH-DSA construction needs, but still hashes messages collision-resistantly | not affected | holds, category 5 (Falcon) | holds, category 5 (Falcon) |
| A verifier bug accepts forgeries in one library (`fips205`, or PQClean's Falcon) | the other half must still be forged | the other half must still be forged | the other half must still be forged |
| One signer leaks its key (side channel, fault) | the other key is still needed | the other key is still needed | the other key is still needed |

Reading the table:

- The row "lattices fall as a family" is why suites 0x0003 and 0x0004 exist.
  It is also where they differ: with 0x0003 the surviving half is
  category 1, with 0x0004 it is category 5. A cold or treasury key has to
  hold for as long as the coins sit, so its level should not drop when one
  family falls. That is the whole case for 0x0004 over 0x0003.
- The SHAKE row is narrower than it looks. Falcon hashes the message to a
  point with SHAKE256, ML-DSA uses SHAKE throughout, addresses are SHA3-256
  hashes and the proof of work is SHA-256d. A break of SHA-3 as a hash
  function (preimages, collisions) is a break of the chain, not of a suite.
  The row covers the weaker events: an attack on the hash-based signature
  construction itself. Such attacks exist in the literature for a sibling
  parameter family (Perlner, Kelsey, Cooper, "Breaking Category Five
  SPHINCS+ with SHA-256", PQCrypto 2022: a forgery attack on the SHA-256
  category-5 parameter sets, which the standard answered by moving those
  sets to SHA-512; the SHAKE sets were not affected). The Falcon half is
  the answer to the next surprise of that kind.
- In suite 0x0004 the Falcon half adds no category: SLH-DSA-SHAKE-256s is
  category 5 alone. It is there for the last three rows. It costs 1,793
  bytes of key, at most 1,462 bytes of signature next to 29,792, and one
  Falcon-1024 verification, the one every hybrid signature already pays
  (its share of the cold verification time was not measured on its own).

Two limits of the table, stated here rather than in a footnote:

- **The address hash.** A key-hash output commits to
  `SHA3-256(pk)[0..20]`, 160 bits. Before the key is revealed, an attacker
  who finds ANY valid key with that hash, and knows its secret, can spend.
  That is a second-preimage search on 160 bits: about 2^160 classical hash
  evaluations, about 2^80 Grover iterations (each of them a key generation
  and a hash). It sits above category 1 and below category 3, whatever the
  suite of the key behind it. The 32-byte SHA3-256 address form of this
  round (package OB-ADDR) removes that cap. Until then a cold key that
  wants category 5 end to end can sit in a 1-of-1 spend policy: policy
  outputs already commit to a 32-byte SHA3-256 hash (`0x02 ‖ hash`).
- **The transaction, not the key, is what is signed.** The sighash, the
  merkle roots and the proof of work have their own assumptions (SHA3-256,
  SHA-256d). A suite cannot be stronger than what it signs.

## 5. Address reuse and the fee rule's same-script change

ObenBlock charges 1% of what a transaction pays to others. Change is exempt,
and the rule recognises change structurally: what an output returns to the
script of a spent input, up to what the inputs of that script put in (rule
R0, the net gain per script: [MONETARY-POLICY.md](MONETARY-POLICY.md)). A wallet that wants the exemption therefore sends its
change back to the address it spends from. The address is reused, and from
the first spend on its public key is on the chain for as long as coins sit
there. This round does not change that rule.

On a chain with elliptic-curve keys this would be the textbook mistake,
since a revealed public key is exactly what Shor's algorithm needs. Here no
key is elliptic. What a revealed key exposes depends on the suite:

- **Suite 0x0001.** The revealed key is `mldsa_pk ‖ falcon_pk`, two lattice
  public keys. If lattices fall as a family (§4), anyone can compute a
  signature for it. Coins on a reused 0x0001 address are then forgeable
  where they sit. Coins behind a never-revealed 0x0001 key are hidden by
  the address hash, but only until their first spend, which reveals the key
  to every node before the transaction confirms. So "do not reuse" protects
  only coins that never move.
- **Suites 0x0003 and 0x0004.** The revealed key contains `slh_pk`
  (`PK.seed ‖ PK.root`), and a spend needs an SLH-DSA signature under it.
  SLH-DSA's unforgeability rests on properties of the hash function (FIPS
  205; the SPHINCS+ proofs), the same family of assumptions the address
  hash, the merkle roots and the sighash already rest on. Revealing
  `slh_pk` exposes the coins to hash cryptanalysis and nothing else, and
  they were exposed to that before the key was revealed. If lattices fall,
  the reused address still needs an SLH-DSA forgery: category 1 for 0x0003,
  category 5 for 0x0004.

So with a hash-based half the key on the chain is no longer the weak point
in the lattice-break scenario, and the fee rule's incentive to reuse the
spending address stops being a cryptographic cost. Three things keep it
honest:

- SLH-DSA is stateless. A key signs any number of messages without keeping
  a counter, and FIPS 205's parameter sets are specified for up to 2^64
  signatures per key. Reuse does not wear the key out, unlike the stateful
  hash-based schemes (XMSS, LMS).
- Reuse still costs privacy: every payment from and change to one address
  is linked. That is not a cryptographic weakness and is unchanged.
- Every signature is one more run of the signer. A cold key should sign on a
  machine where side channels and faults are not in reach (§9).

## 6. Costs

Measured on the reference machine of this round (Intel Core i9-9880H, 16 logical cores, 16 GB, macOS 26.6.2, rustc 1.94.1;
other builds were running on it, 1-minute load average about 7),
release build, one thread, medians of 21 runs (verification: 101):
`cargo test --release -p gnb-crypto --test suite4_cost -- --ignored --nocapture`.

| | 0x0001 hybrid | 0x0003 conservative | 0x0004 cold |
| --- | --- | --- | --- |
| public key | 3,749 B | 1,829 B | 1,861 B |
| secret key | 6,341 B | 2,373 B | 2,437 B |
| signature, at most | 4,775 B | 9,322 B | 31,258 B |
| signature, measured | 4,580 B | 9,129 B | 31,064 B |
| key generation | 58.9 ms | 454.6 ms | 463.1 ms |
| signing | 13.8 ms | 3.52 s | 5.11 s |
| verification | 0.417 ms | 3.155 ms | 6.443 ms |

What the size meets (every number is asserted from the code's constants in
`crates/gnb-crypto/tests/suite4_cost.rs`):

| Limit | Value | A cold signature there |
| --- | --- | --- |
| Wire `script_sig` cap (`MAX_SCRIPT_SIG_LEN`) | 114,834 B | a key-hash witness is 33,127 B: fits; not changed |
| One key-hash input | | 32,901 to 33,170 B |
| One-input, two-output payment | | at most 33,238 B |
| Standard transaction (`MAX_TX_SIZE`, 400 KiB) | 409,600 B | 12 cold inputs fit, 13 never; the wallet refuses before signing |
| Block (`MAX_BLOCK_SIZE`) | 1,000,000 B | at most 30 cold inputs; at most 32 cold signatures in any form |
| Block template (`MAX_TEMPLATE_TX_BYTES`) | 967,232 B | 29 typical one-input payments |
| Policy signature | 32 KiB from the suite's height (10 KiB below) | fits |
| Policy witness (`MAX_POLICY_WITNESS_LEN`) | 114,834 B, not changed | at most 3 cold signatures; the tools refuse a policy no quorum of which fits |
| P2P frame | 4 MiB | a full block fits, as before |
| PQ-PSBT v1 signature field | 8,192 B | does not fit; v1 refuses cold keys by name (it is hybrid-only) |
| Policy spend file, partial signature | 32 KiB (was 10 KiB) | fits |

Fees (the rules are unchanged; `suite4_cost.rs`,
`the_fee_rules_price_a_cold_input_by_its_size`): the size floor is 2,000
base units per 1,000 bytes, so a one-input cold payment pays at least 66,476
base units (0.00066476 OBB) against 17,286 for a hybrid one. On ObenBlock
the minimum is the larger of that and 1% of the amount paid to others, so
the signature size sets the fee only for payments below about 0.0665 OBB.

Verification cost as a denial-of-service bound. A block holds at most 30
cold inputs. Verified one after another on one thread they take 195.9 ms,
against 49.6 ms for the same block filled with hybrid inputs (120 of them)
and 282.3 ms for conservative ones (91). Through the node's real block
connect the full cold block took 537.7 ms and the full hybrid block (115
inputs) 189.9 ms (`node/tests/fix_suite4_cold.rs`,
`measure_a_full_block_of_cold_inputs_through_block_connect`; that run was
made at a 1-minute load average of 45, so both figures are high). A block of
cold inputs therefore costs four times a block of hybrid inputs and about
0.7 of a block of conservative inputs. The conservative block is valid
wherever the cold one is (suite 0x0004 needs the second hardening rules), so
a block of cold inputs is cheaper to verify than the worst block valid at
the same height: the large signature buys few verifications per byte. At
30 s per block, 0.2 s is under 1% of the interval. No new per-block
verification limit is needed, and none was added.

The relay signature budget charges `COLD_VERIFY_TOKENS` = 16 tokens for a
cold signature (the measured ratio to a hybrid verification, 15.2 and 15.5
in two runs, rounded up), against 8 for a conservative one and 1 for a
hybrid one. The most cold signatures a standard transaction can hold (13 by
size) cost 208 tokens, within one connection's burst of 400
(`node/tests/fix_suite4_cold.rs` asserts it).

Signing takes seconds (5.1 s here) and writes 144,936 bytes of stack in a
release build, 529,752 in an unoptimized one
(`crates/gnb-crypto/tests/secret_hygiene.rs`,
`the_cold_signer_and_key_generator_stay_within_the_deep_scrub`). With the
deep scrub that follows it (1 MiB), a cold signing or key generation needs a
little more than 1 MiB of free stack on its thread. That is fine for a cold
key on a desktop or server and is not something a constrained signing device
was evaluated for (§9).

## 7. Choices made in this package (for external review)

The construction uses standardized parts only. The parameters and encodings
below were fixed here, and are listed so a reviewer can check each one:

1. Suite id `0x0004` and the envelope `B1 0C 04 00`, the fixed-length SLH-DSA
   component first, as in suite 0x0003.
2. Component id `0x04` for SLH-DSA-SHAKE-256s in the bound message. The
   SHAKE-128s id `0x03` is not reused, so the two parameter sets never sign
   the same string even under one suite id.
3. The empty FIPS 205 context. Domain separation is in the 47-byte message
   (tag, suite, component), as for suite 0x0003.
4. Hedged signing with 32 bytes of `opt_rand` from the process's
   `randombytes` source (the operating system, or the seeded scope in
   tests).
5. Seeded key derivation: `SHA3-256("GNB-SUITE-0004/keygen-v1" ‖ seed[..32])`
   seeds the deterministic generator the other suites use; SLH-DSA draws its
   96 bytes first, then Falcon-1024. The tag differs from suite 0x0003's in
   one byte, and the hybrid derivation uses the seed itself, so one phrase
   gives three keys that share no key material (tested).
6. The gate: suite 0x0004 is valid at height `h` iff the second hardening
   rules are active at `h` and `h` is at or above the suite's own height.
7. The policy signature cap of 32 KiB under the suite's rules, with the
   witness cap unchanged, hence at most three cold signatures per policy
   witness.
8. `COLD_VERIFY_TOKENS` (§6).
9. The wallet default rule (`wallet::default_key_suite`): suite 0x0003 for a
   new key exactly when the chain is ObenBlock and the build schedules the
   suite-0x0004 rules there; hybrid otherwise.
10. The deep stack scrub (`gnb_secret::DEEP_STACK_SCRUB_BYTES`, 1 MiB) sized
    from the measured reach of the signer in an unoptimized build (529,752
    bytes; a release build reaches 144,936 and would be covered by the
    ordinary 256 KiB scrub).

## 8. Activation and rollout

- The gate is `core::activation_suite4`, one height per network, with the
  API of `core::activation`. Defaults: ObenBlock mainnet `NEVER`, GnB mainnet
  and testnet `NEVER`, regtest 0.
- With the gate at `NEVER` a node validates and produces exactly what the
  base release does. A suite-0x0004 key or signature gets the verdict of an
  unknown suite, word for word (`node/tests/fix_suite4_cold.rs` compares it
  with the same bytes relabelled 0x0005).
- Scheduling the height is the owner's decision and is a hard fork for nodes
  that do not upgrade: the suite makes more transactions valid, so an old
  node rejects the first block that carries a cold spend. Every node has to
  run a scheduling release before the height.
- The CLI wallets create suite-0x0004 keys only where the suite is scheduled
  (`--suite cold`), refuse to sign with one for a block below the height,
  and never make it a default.

## 9. Not done / not proven

- **`fips205` is not externally audited.** No independent security audit of
  the `fips205` crate is known to us, and this round did not perform one.
  The evidence here is conformance: the NIST ACVP keyGen, sigGen and sigVer
  vectors of the parameter set, and agreement with RustCrypto's `slh-dsa`
  (also unaudited) on keys, signatures and verdicts. Vectors are not a
  certification and say nothing about side channels.
- **No side-channel or fault evaluation of the signer.** The SLH-DSA signer
  is integer-only hashing with no secret-dependent branches known to us, but
  no constant-time analysis was done. Fault attacks on the SPHINCS framework
  are published (Castelnovi, Martinelli, Prest, "Grafting Trees: a Fault
  Attack against the SPHINCS Framework", PQCrypto 2018). The wallet verifies
  every signature it makes before releasing it (`crypto::sign_bound_checked`)
  and releases nothing that fails; that is detection of the faulted
  signatures those attacks collect, not a proof of resistance.
- **No proof of the composition.** §3 is the standard argument, not a
  machine-checked or peer-reviewed proof for this encoding.
- **The 160-bit address cap** (§4) stands until the 32-byte address form is
  active; it is owned by package OB-ADDR.
- **One machine.** Every timing is from one x86_64 macOS machine. Other
  CPUs, ARM and 32-bit targets were not measured, and cross-platform
  determinism of SLH-DSA is argued (integer hashing) and cross-checked by a
  second implementation, not tested on a second architecture.
- **No activation height.** ObenBlock mainnet is `NEVER`. The fork
  coordination (§8) is not planned here.
- **Tooling that does not carry the suite:** PQ-PSBT v1, static descriptors,
  the bridge vault, the wasm wallet, the web wallet and the explorer front
  end. They are hybrid-only today (they do not carry suite 0x0003 either);
  the command-line tools refuse a cold key there by name.
- **Policies with more than three cold signers** cannot be spent: the
  witness cap was not raised (a wire-format change). The tools refuse to
  create one; consensus cannot stop someone from locking coins to such a
  script hash.
- **Constrained signing devices** (hardware wallets, secure elements) were
  not evaluated: time, stack and RAM of the SHAKE-256s signer.
- **No fuzzing campaign.** The two witness fuzz targets
  (`policy_witness_decode`, `script_sig_verify`) gained the suite-0x0004
  invariants; they were type-checked on the stable toolchain (`cargo check`
  of `node/fuzz`), not built with libFuzzer and not run.
- **No lattice-emergency procedure.** If lattices fall, coins under suite
  0x0001 keys are forgeable; moving them to suite 0x0003 or 0x0004 in time
  is up to their owners. A freeze or forced migration is out of this
  round's scope by decision.
- **Stack hygiene is best effort.** The deep scrub covers the measured reach
  of the signer in the two builds of this machine (unoptimized and release);
  another compiler, target or optimization level lays frames out differently
  and has to be measured again (`tests/secret_hygiene.rs` does it in the
  profile it is run in). The release run of that file found the wallet seed
  left in a dead frame by the seeded key derivation, for this suite and for
  suite 0x0003, where an optimizing build had inlined the hash of
  `tag ‖ seed` into the function that scrubs; both derivations are now kept
  out of line. The tests look at each wrapper's own frame through an
  out-of-line caller; the wallet and command-line code above the wrappers
  was not examined that way. Heap copies inside the library are wiped by its
  own `zeroize` on drop, which this package did not audit. The deep scrub
  needs 1 MiB of free stack: a thread with less (a 1 MiB main thread, a
  small worker stack) overflows on a cold signing; the command-line tools
  sign on the main thread, and only macOS was run.
