# ObenBlock peer-to-peer security

The protocol ids, topics and ports below are GnB's. Every network has its
own (`node/src/network/chain_separation.rs`,
`crates/gnb-crypto/src/core/chain.rs`): ObenBlock negotiates
`/obenblock/pq/1.0.0` (handshake version 2) and `/obenblock/pq/3.0.0`
(version 3) on ports 18110 and 18210
([DESIGN-obenblock.md](DESIGN-obenblock.md) §2), its regtest
`/obenblock-regtest/pq/1.0.0` and `/obenblock-regtest/pq/3.0.0`.

## Transport: `/gnb/pq/3.0.0` and `/gnb/pq/2.0.0`

Every connection (TCP and WebSocket) is secured by a post-quantum handshake.
There are two versions. A node offers both by default, version 3 first: two
nodes that have version 3 run it, and a node that has only version 2 is still
served on version 2 (section "Handshake versions" below).

### Version 3 (`node/src/transport/handshake_v3.rs`)

Design, byte layouts, security argument and measurements:
[DESIGN-p2p-handshake-v-next.md](DESIGN-p2p-handshake-v-next.md).

| Part | Construction |
| --- | --- |
| Key exchange | X25519 **and** ML-KEM-1024 (FIPS 203) **and** HQC-256, all ephemeral. HQC-256 is the round-4 revision of 2023-04-30 (`pqcrypto-hqc` 0.2.2), **not** the future FIPS 207: a standardized HQC will be another handshake version. Session keys come from HKDF-SHA-512 over the three shared secrets, salted with the transcript hash, so the session stays confidential unless all three are broken. |
| Transcript | SHA3-512 over every field of both opening messages, each with its length: the suite name, the negotiated protocol id (which names the chain), both sides' lists of offered versions, every ephemeral key and ciphertext, both identity keys of both sides, both nonces. |
| Authentication | As in version 2: each side signs the transcript with its libp2p key (Ed25519) **and** its PQ identity key (hybrid ML-DSA-65 ‖ Falcon-1024, strict enveloped canonical form), under a context string of its role. |
| Mutual binding | As in version 2: the responder signs the transcript of both opening messages, the initiator signs the full transcript in a third message. |
| Cipher | As in version 2. |

Rejected outright, besides everything version 2 rejects: a message that is
not in its one canonical encoding (a length written in more bytes than
needed, trailing bytes), a frame over its exact limit (`Init` 12,682 bytes,
`Resp` 24,701, `Finish` 4,843), an ML-KEM-1024 key that fails the modulus
check of FIPS 203 section 7.2, an HQC-256 key or ciphertext of the wrong size
or with a set bit above its vector, an HQC-256 ciphertext that is not a valid
encapsulation to the ephemeral key (explicit rejection), a libp2p key that is
not Ed25519 in its canonical protobuf encoding, a malformed list of offered
versions, and a handshake whose version is not the highest both sides offer.

An inbound version 3 handshake costs more CPU before the peer has proved
anything (one HQC-256 encapsulation above all). At most two of them (one on
a machine with fewer than four cores) do that work at the same time,
process-wide; the others wait their turn within the usual limits (pending
inbound connections, the 10 s upgrade timeout).

### Version 2 (`node/src/transport/upgrade.rs`)

| Part | Construction |
| --- | --- |
| Key exchange | ML-KEM-768 (FIPS 203) **and** X25519, both ephemeral. Session keys come from HKDF-SHA256 over both shared secrets, salted with the transcript hash, so the session stays confidential unless both are broken. |
| Authentication | Each side signs the transcript with its libp2p key (Ed25519, from which the `PeerId` is derived) **and** its PQ identity key (hybrid ML-DSA-65 ‖ Falcon-1024, the consensus scheme, verified in the strict enveloped canonical form). |
| Mutual binding | The responder signs the transcript of both opening messages; the initiator then signs the full transcript in a third message. Neither side accepts the connection before verifying the other's signatures. |
| Cipher | ChaCha20-Poly1305, monotonic counters (replay and reorder rejected), frame length bound into the AEAD. |

Rejected outright: other handshake versions, a non-hybrid PQ key, a low-order
X25519 point, a wrong-size ML-KEM key, an ML-KEM-768 key that fails the
modulus check of FIPS 203 section 7.2 (a 12-bit coefficient not below
q = 3,329), oversized handshake frames, and connections to oneself.

The modulus check is new in this release, in both versions: the linked
ML-KEM code (PQClean, through `pqcrypto-mlkem`) does not make the input checks
of FIPS 203 (RUSTSEC-2026-0585), so the handshake makes the one that applies
to it. No key generator produces a key that fails it, so no node of an
earlier release is refused. The other check of that advisory, on a stored
decapsulation key, has no object here: the transport's ML-KEM keys are
generated for one handshake, kept in memory only and wiped after one use
(`docs/DESIGN-p2p-handshake-v-next.md`, section 4.6).

### Handshake versions

| Setting | Offers | Meaning |
| --- | --- | --- |
| default of every network | 3, then 2 | version 3 with every peer that has it, version 2 with the others |
| `--p2p-min-handshake-version 3` | 3 | version 3 required: a node that only has version 2 cannot connect, in either direction |
| `--p2p-max-handshake-version 2` | 2 | version 3 off: the node sends exactly what a release from before version 3 sends (it still makes the FIPS 203 key check above) |

The lowest offered version is the node's minimum accepted version. The
network's default is `ChainProtocols::handshake_versions`
(`node/src/network/chain_separation.rs`); the options override it; an
impossible choice stops the node at start. This is not a consensus rule.

No downgrade: the protocol negotiation that picks the version is not
authenticated, so someone on the path could answer "not available" for
version 3. Two nodes that both offer version 3 then do **not** fall back:
the connection fails. In version 3 both lists of offered versions are inside
the signed transcript. In version 2, which has no room for a list, a node
that also offers version 3 puts a fixed mark in the last 8 bytes of its
nonce (`GNBPQv3+`; the nonce is under both signatures), and two nodes that
see each other's mark refuse to complete version 2. A node of an earlier
release ignores the nonce's content and is unaffected.

A network with no version 2 nodes left (or a new one launched from a build
that has version 3) should require version 3; see the design document,
section 5.5.

### Secret memory

The ephemeral ML-KEM decapsulation key (ML-KEM-768 in version 2, ML-KEM-1024
in version 3), the ephemeral HQC-256 secret key and the shared secrets live in
locked, wiped `SecretBytes` regions (audit CRY-4: the `pqcrypto` wrapper's
were `Copy` arrays kept unwiped in the handshake's state); each ephemeral
key is wiped as soon as it is used, and the stack the C code
used is scrubbed after each KEM call. The PQ identity key is held the same
way for the node's whole run (`docs/RUNNING.md`, "Secret key memory"). The
connection's ChaCha20-Poly1305 stream keys and the libp2p Ed25519 identity
key are not (wiped on drop, not locked; same section).

### Identities and pinning

- `p2p_identity.bin`: libp2p Ed25519 key (owner-only permissions).
- `p2p_pq_identity.bin`: PQ identity key (owner-only, written atomically,
  self-tested on load; a corrupt file stops the node instead of being
  replaced).
- `p2p_pq_pins.json`: `PeerId` → PQ key fingerprint. The first handshake with
  a peer pins its PQ key; any later handshake for that `PeerId` with another
  PQ key is refused. Forging the Ed25519 key of a known peer is therefore not
  enough to impersonate it. A malformed pin file stops the node (dropping pins
  would re-open every known peer to impersonation).

The node logs its PQ fingerprint at start. To rotate a node's PQ key, its
peers must remove its entry from their pin files.

Both handshake versions use the same identity files and the same pin file: a
peer pinned under version 2 is the same pinned peer under version 3.

Not claimed: identity hiding (identities travel in clear), traffic-analysis
resistance, a formal proof, a third-party audit. HQC-256 is a pre-standard
revision in unmaintained code; the session keys do not rest on it alone (the
design document, sections 2 and 11, says what was and was not checked).
Miners connect through Stratum, which is a separate channel with its own
security (docs/STRATUM.md) and is not covered by this handshake.

## Blocks at the network edge

GnB-SMH costs as much to verify as one mining attempt (v1: ~0.5 s, 64 MiB;
v3, from the PoW + PoWit activation: ~90 ms, 4 MiB), so a block received
from a peer is evaluated only after every cheap check, and never on the
message processor (`node/src/ingress.rs`, `node/src/pow/verifier.rs`; the
merge of the audit replaced `network/pow_gate.rs` with them;
docs/CONSENSUS.md, "Anti-DoS work rule" and the sections after it):

1. Blocks already known are dropped. An unsolicited block claiming a height
   more than 1,000 above the tip is dropped before decoding.
2. A block this node did not ask for is processed only if its chain can
   reach the work of the selected-chain block 11 below the tip, and not at
   all while the node is below the minimum chain work (initial sync) unless
   its own chain reaches it (Bitcoin Core's `AcceptBlock`).
3. Context-free checks: structure (size, Merkle root, coinbase, the PoWit
   section's shape), id and height bound to the content.
4. Every parent known: the anti-DoS work rule, then height, `bits`
   (`expected_bits`, exactly) and timestamp, as block acceptance requires.
   A parent unknown (an orphan): `bits` no easier than 16 times the target a
   child of the tip would carry now, in the orphan's own algorithm.
5. The proof is evaluated on a bounded worker pool (half the logical CPUs, 1
   to 4) off the processor. Gossip evaluations are charged to the
   delivering peer (4, then one per minute) and its network group (IPv4
   /16, IPv6 /32: 8, then one per 30 s) and refunded when the proof is
   valid; a peer or group out of budget, or a full queue, gets `Ignore`.
   Blocks this node requested go first and are charged only when invalid.
6. A peer that delivers an invalid block it authored (or, once the chain
   contains the hardening activation block, relays one with an invalid
   proof, structure or encoding) is disconnected and its address (IPv4, or
   IPv6 /64) refused for 24 hours; `--peer` peers and loopback are exempt.

Gossiped transactions are relayed only after this node's mempool accepted
them, budgeted per connection and node-wide (docs/MEMPOOL.md). PoWit items
(witness shares, attestations, equivocation proofs) are relayed only after
this node admitted them; they are verified with transactions, off the block
path, on a bounded pool with per-peer and per-network-group budgets of
failed verifications, and an item whose id, encoding, share proof or
witness signature is invalid counts against its sender like an invalid
block.

Gossip is validated before it is relayed (`validate_messages`): a block is
relayed only after its proof verified, an orphan only once it connects.

## Peers and addresses

Connection management follows Bitcoin Core (details: `docs/RUNNING.md`,
"Peers and connections"):

- 8 full-relay and 2 block-relay-only outbound connections are kept whatever
  the inbound count; inbound connections never use those slots.
- When the inbound slots are full, an inbound peer is evicted as Core's
  `SelectNodeToEvict` chooses (netgroup diversity, low latency, novel blocks
  and transactions, uptime are protected; the youngest peer of the largest
  netgroup goes).
- Block-relay-only connections carry no gossip at all (no transactions, PoWit
  items, addresses or block announcements); blocks are polled over them.
  They are saved as anchors (`anchors.json`) and re-dialed first after a
  restart.
- Feeler connections test new-table addresses about every 2 minutes.
- Addresses live in keyed new and tried tables (Core's addrman with a secret
  key derived from the node's identity), learned only from answers to the
  node's own `GetPeers`; peer exchange carries public IP literals only (host
  names and IPv6 forms embedding a private IPv4 are refused).
- Sync requests are rate limited per peer; peers whose budget has refilled
  are forgotten, so the limiter never locks new peers out.

## Mempool policy

- Transactions spend confirmed outputs only (no unconfirmed chains).
- Replace-by-fee: a transaction conflicting with pool entries replaces all of
  them only if it pays their total fee plus 1 sat/byte of its own size, has a
  strictly higher fee rate than each, replaces at most 100, and fits without
  further eviction. Otherwise the first-seen transaction stays.
- A full pool evicts its lowest fee-rate entry only for a newcomer paying at
  least 1 sat/byte more (incremental relay fee).
- Entries expire after 72 hours.
