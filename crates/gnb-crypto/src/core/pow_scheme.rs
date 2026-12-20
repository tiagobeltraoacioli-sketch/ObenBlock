//! Proof-of-work scheme selector: GnB-SMH (GnB) or kHeavyHash (ObenBlock,
//! docs/DESIGN-obenblock.md §4).
//!
//! The scheme is a process-wide consensus input, set once at node startup
//! from the chain the node runs ([`set_node_pow_scheme`]), like the chain id.
//! It defaults to [`PowScheme::GnbSmh`], under which every function of
//! `core` behaves exactly as before this module existed: GnB's chain rules,
//! vectors and legacy regimes are untouched. Under [`PowScheme::KHeavyHash`]:
//!
//! * `Block::block_hash` is the SHA-256d of the 88-byte header
//!   ([`BlockHeader::obb_block_id`]). It is not the proof-of-work hash;
//! * `Block::validate_pow` is [`check_kheavyhash_pow`]: the version rule,
//!   canonical parent list, canonical `bits` at or below the pow limit, and
//!   `le256(kHeavyHash(pre_pow_hash, time, nonce)) <= target`, Kaspa's
//!   function over Kaspa's three miner inputs (`gnb_smh::obb_pow`), so
//!   hardware built for Kaspa computes the proof;
//! * `block_work` is `floor(2^256 / (target + 1))`, with no GnB-SMH shift
//!   (`POW_V3_DIFFICULTY_SHIFT`);
//! * `expected_bits` is ASERT (30 s, half-life 2 h) anchored at the genesis
//!   block, clamped to the scheme's pow limit, at every height (no hardening
//!   switch: ObenBlock applies its rules from genesis).
//!
//! The executable reference is `reference/obb_pow.py`; its vectors
//! (`reference/obb_pow_vectors.json`) are checked by
//! `crates/gnb-crypto/tests/obb_pow_vectors.rs` and
//! `crates/gnb-smh/tests/vectors_obb_pow.rs`.
//!
//! Choices this module makes (all conservative):
//! * regtest pow limit `0x207fffff`, so a CPU mines it in about two hashes;
//!   mainnet `0x1d00ffff` (2^32 hashes);
//! * block version `0x20000000`; bits 13 to 28 are free for the miner
//!   (`gnb_smh::obb_pow::BIP320_VERSION_MASK`);
//! * the header's time and nonce are full 64-bit fields (a Kaspa miner rolls
//!   a 64-bit nonce), so every `BlockHeader` has exactly one 88-byte form;
//! * launch bits are `target_to_bits(floor(2^256 / (LAUNCH_HASHRATE_HPS * 30)) - 1)`,
//!   pinned as [`OBB_LAUNCH_BITS`].

use std::sync::OnceLock;

use gnb_smh::difficulty::{self, AsertAnchor, AsertParams, Target};
use gnb_smh::obb_pow::{self, ParentsError, PowHeader};

use super::{pow_cache, Block, BlockHeader, MerkleRoot, ASERT_HALFLIFE_SECS, MAX_PARENTS, TARGET_BLOCK_TIME};

// ── ObenBlock constants ─────────────────────────────────────────────────────

/// Mainnet pow limit: `0x1d00ffff` (2^32 hashes per block).
pub const OBB_POW_LIMIT_BITS: u32 = obb_pow::POW_LIMIT_BITS;
/// Regtest pow limit: `0x207fffff` (about two hashes per block).
pub const OBB_REGTEST_POW_LIMIT_BITS: u32 = 0x207F_FFFF;
/// kHeavyHash hashrate the launch difficulty assumes: 1 TH/s, about ten
/// small Kaspa ASICs (§4.2). An owner parameter of the genesis: ASERT moves
/// the target by a factor of two for every two hours the chain runs ahead of
/// or behind schedule, and stall relief keeps blocks coming meanwhile, so a
/// wrong guess costs hours, not the chain.
pub const LAUNCH_HASHRATE_HPS: u128 = 1_000_000_000_000;
/// Genesis (and ASERT anchor) bits of ObenBlock mainnet: the target of
/// [`LAUNCH_HASHRATE_HPS`] at 30 s blocks, rounded down by the compact
/// encoding (work 30,000,022,888,137).
pub const OBB_LAUNCH_BITS: u32 = 0x1B09_61EB;
/// Block version; a miner may set bits 13 to 28 on top of it.
pub const OBB_BLOCK_VERSION: u32 = 0x2000_0000;
/// Slow start (§4.2): the subsidy ramps from 0 to full over these blocks.
pub const SLOW_START_BLOCKS: u64 = 5_760;

/// Consensus parameters of the kHeavyHash scheme for one chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KHeavyParams {
    /// Easiest compact target the chain accepts.
    pub pow_limit_bits: u32,
    /// Bits of the genesis block, which anchors ASERT.
    pub genesis_bits: u32,
    /// Timestamp of the genesis block (the ASERT anchor time).
    pub genesis_timestamp: u64,
    /// Header version outside the free-bits mask.
    pub block_version: u32,
}

impl KHeavyParams {
    /// ObenBlock mainnet with the genesis timestamp of its genesis block
    /// (package O6c fixes it).
    pub const fn obenblock_mainnet(genesis_timestamp: u64) -> Self {
        KHeavyParams {
            pow_limit_bits: OBB_POW_LIMIT_BITS,
            genesis_bits: OBB_LAUNCH_BITS,
            genesis_timestamp,
            block_version: OBB_BLOCK_VERSION,
        }
    }

    /// ObenBlock regtest: the genesis target is the (easy) pow limit.
    pub const fn obenblock_regtest(genesis_timestamp: u64) -> Self {
        KHeavyParams {
            pow_limit_bits: OBB_REGTEST_POW_LIMIT_BITS,
            genesis_bits: OBB_REGTEST_POW_LIMIT_BITS,
            genesis_timestamp,
            block_version: OBB_BLOCK_VERSION,
        }
    }

    pub fn pow_limit(&self) -> Target {
        difficulty::bits_to_target(self.pow_limit_bits)
    }

    /// ASERT as on GnB (30 s spacing, 2 h half-life), clamped to this pow limit.
    pub fn asert_params(&self) -> AsertParams {
        AsertParams {
            target_spacing: TARGET_BLOCK_TIME as i64,
            halflife: ASERT_HALFLIFE_SECS,
            pow_limit: self.pow_limit(),
        }
    }

    /// The ASERT anchor: the genesis block.
    pub fn asert_anchor(&self) -> AsertAnchor {
        AsertAnchor { height: 0, bits: self.genesis_bits, timestamp: self.genesis_timestamp as i64 }
    }

    /// Expected `bits` of a block at `height` (>= 1) whose parents' latest
    /// timestamp is `parent_timestamp` (`difficulty_parent_timestamp`).
    /// Always canonical (`target_to_bits`).
    pub fn expected_bits(&self, parent_timestamp: u64, height: u64) -> Result<u32, String> {
        let parent_time = i64::try_from(parent_timestamp)
            .map_err(|_| format!("parent timestamp {parent_timestamp} out of range"))?;
        if i64::try_from(self.genesis_timestamp).is_err() {
            return Err(format!("genesis timestamp {} out of range", self.genesis_timestamp));
        }
        difficulty::asert_next_bits(&self.asert_params(), &self.asert_anchor(), parent_time, height)
            .map_err(|e| e.to_string())
    }
}

/// The proof-of-work scheme of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PowScheme {
    /// GnB-SMH v1/v3 (by height, `core::pow_algo`): GnB.
    GnbSmh,
    /// kHeavyHash over the 88-byte header's `pre_pow_hash`, time and nonce:
    /// ObenBlock.
    KHeavyHash(KHeavyParams),
}

impl PowScheme {
    pub fn name(&self) -> &'static str {
        match self {
            PowScheme::GnbSmh => "gnb-smh",
            PowScheme::KHeavyHash(_) => "kheavyhash",
        }
    }

    pub fn kheavy_params(&self) -> Option<KHeavyParams> {
        match self {
            PowScheme::GnbSmh => None,
            PowScheme::KHeavyHash(p) => Some(*p),
        }
    }
}

static NODE_POW_SCHEME: OnceLock<PowScheme> = OnceLock::new();

/// Set the process-wide PoW scheme (once, at startup, before any block is
/// hashed). Idempotent for the same value; `Err(existing)` otherwise.
pub fn set_node_pow_scheme(scheme: PowScheme) -> Result<(), PowScheme> {
    match NODE_POW_SCHEME.set(scheme) {
        Ok(()) => Ok(()),
        Err(_) => {
            let cur = *NODE_POW_SCHEME.get().expect("OnceLock set");
            if cur == scheme { Ok(()) } else { Err(cur) }
        }
    }
}

/// The process-wide PoW scheme. Until set, the scheme of the node's chain
/// (`genesis::pow_scheme_for(node_chain_id())`): [`PowScheme::GnbSmh`] in a
/// process that selected no chain or GnB, kHeavyHash in one that selected
/// ObenBlock (a process can never run ObenBlock under GnB-SMH).
pub fn node_pow_scheme() -> PowScheme {
    NODE_POW_SCHEME.get().copied().unwrap_or_else(|| super::genesis::pow_scheme_for(super::node_chain_id()))
}

/// The kHeavyHash parameters when the process runs the kHeavyHash scheme.
#[inline]
pub fn node_kheavy_params() -> Option<KHeavyParams> {
    node_pow_scheme().kheavy_params()
}

// ── The header under kHeavyHash ─────────────────────────────────────────────

/// Why a header fails the proof-of-work rules (in check order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowHeaderError {
    /// The version differs from the block version outside the free-bits mask.
    Version,
    /// The parent list is not canonical.
    Parents(ParentsError),
    /// `bits` is malformed or not the canonical encoding.
    BitsNotCanonical,
    /// The target is easier than the pow limit.
    AbovePowLimit,
    /// The proof-of-work hash does not meet the target.
    InsufficientWork,
}

impl std::fmt::Display for PowHeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version => f.write_str("version outside the free-bits mask"),
            Self::Parents(e) => write!(f, "parent list: {e}"),
            Self::BitsNotCanonical => f.write_str("bits malformed or not canonical"),
            Self::AbovePowLimit => f.write_str("target above the pow limit"),
            Self::InsufficientWork => f.write_str("proof-of-work hash above the target"),
        }
    }
}

impl std::error::Error for PowHeaderError {}

impl BlockHeader {
    /// The six fields of the 88-byte header: the parent commitment is over
    /// `parents` in header order (canonical order is checked separately).
    /// Every header has exactly one such form (time and nonce are 64-bit).
    pub fn obb_pow_header(&self) -> PowHeader {
        PowHeader {
            version: self.version,
            parents_commitment: obb_pow::parents_commitment(&self.parents),
            merkle_root: self.merkle_root.0,
            time: self.timestamp,
            bits: self.bits,
            nonce: self.nonce,
        }
    }

    /// The 88-byte serialization the block id hashes.
    pub fn obb_header_bytes(&self) -> [u8; obb_pow::POW_HEADER_LEN] {
        self.obb_pow_header().to_bytes()
    }

    /// Block id on ObenBlock: `SHA-256d(header)`.
    pub fn obb_block_id(&self) -> [u8; 32] {
        self.obb_pow_header().id()
    }

    /// What a miner works on: `pre_pow_hash` (every field but the time and
    /// the nonce); with the time and a nonce it is the whole proof input.
    pub fn obb_pre_pow_hash(&self) -> [u8; 32] {
        self.obb_pow_header().pre_pow_hash()
    }

    /// `kHeavyHash(pre_pow_hash, time, nonce)`: the value compared with the
    /// target (`None`: no proof exists for this header; never valid).
    pub fn obb_pow_hash(&self) -> Option<[u8; 32]> {
        self.obb_pow_header().pow_hash()
    }
}

/// Every proof-of-work rule of one header, cheap ones first. That `bits`
/// equals the expected value ([`KHeavyParams::expected_bits`]) is the
/// caller's check, as on GnB.
pub fn check_kheavyhash_pow(header: &BlockHeader, params: &KHeavyParams) -> Result<(), PowHeaderError> {
    if !obb_pow::version_ok(header.version, params.block_version) {
        return Err(PowHeaderError::Version);
    }
    obb_pow::check_parents(&header.parents, MAX_PARENTS).map_err(PowHeaderError::Parents)?;
    let target = difficulty::try_canonical_bits_to_target(header.bits).ok_or(PowHeaderError::BitsNotCanonical)?;
    if target > params.pow_limit() {
        return Err(PowHeaderError::AbovePowLimit);
    }
    match header.obb_pow_hash() {
        Some(pow) if obb_pow::meets_target(&pow, &target) => Ok(()),
        _ => Err(PowHeaderError::InsufficientWork),
    }
}

/// Chain work of an ObenBlock block: `floor(2^256 / (target + 1))`;
/// 0 for malformed bits.
pub fn obb_block_work(bits: u32) -> u128 {
    obb_pow::work_from_bits(bits)
}

/// Slow start (§4.2): `floor(full_sat * min(height, SLOW_START_BLOCKS) / SLOW_START_BLOCKS)`.
/// Pure helper; the coinbase rule that applies it belongs to the chain
/// parameters (package O6c).
pub fn slow_start_subsidy_sat(full_sat: u64, height: u64) -> u64 {
    if height >= SLOW_START_BLOCKS {
        return full_sat;
    }
    (full_sat as u128 * height as u128 / SLOW_START_BLOCKS as u128) as u64
}

// ── Dispatch used by `core` (one line at each GnB call site) ────────────────

/// `Block::validate_pow` under kHeavyHash. Valid proofs enter the same process
/// cache as GnB-SMH proofs, so `Block::pow_is_cached` keeps its meaning.
pub(super) fn validate_pow_kheavyhash(block: &Block, params: &KHeavyParams) -> bool {
    let ok = check_kheavyhash_pow(&block.header, params).is_ok();
    if ok {
        if let Ok(mut cache) = pow_cache().lock() {
            cache.insert(block.block_hash());
        }
    }
    ok
}

// ── The header Merkle root on ObenBlock (Bitcoin's tree) ────────────────────
//
// docs/CONSENSUS.md, "Header Merkle root and body commitment (ObenBlock)".
// The header root is Bitcoin's transaction root over the txids (SHA-256d),
// so a pool can vary the coinbase and rebuild the root from a Merkle branch
// with standard code: `sha256d(cur ‖ sibling)` up the branch. Every
// other byte of the block (witnesses, the shielded section, the PoWit
// section) is committed by the coinbase commitment instead
// ([`obb_body_commitment`]), which the coinbase txid covers. GnB keeps its
// tagged tree and its body roots.

/// Tag of the ObenBlock body commitment (coinbase commitment bytes 48..80).
pub const OBB_BODY_COMMITMENT_TAG: &[u8] = b"OBB/coinbase/body";

/// Bitcoin's Merkle root over `ids` and Bitcoin Core's `mutated` flag
/// (`ComputeMerkleRoot`, consensus/merkle.cpp):
///
/// * no ids: 32 zero bytes;
/// * each level pairs its nodes left to right with `SHA-256d(l ‖ r)`; a
///   level of odd length first appends a copy of its last node;
/// * `mutated` is set when, on any level BEFORE that duplication, the nodes
///   at positions `2i` and `2i + 1` are equal (CVE-2012-2459: `[.., x]` and
///   `[.., x, x]` share a root; a block whose tree is mutated is invalid).
pub fn bitcoin_merkle_root(ids: &[[u8; 32]]) -> (MerkleRoot, bool) {
    if ids.is_empty() {
        return (MerkleRoot::ZERO, false);
    }
    let mut mutated = false;
    let mut level: Vec<[u8; 32]> = ids.to_vec();
    while level.len() > 1 {
        mutated |= level.chunks_exact(2).any(|p| p[0] == p[1]);
        if level.len() % 2 == 1 {
            let last = level[level.len() - 1];
            level.push(last);
        }
        level = level.chunks_exact(2).map(|p| bitcoin_merkle_node(&p[0], &p[1])).collect();
    }
    (MerkleRoot(level[0]), mutated)
}

/// An inner node of Bitcoin's tree: `SHA-256d(left ‖ right)`.
pub fn bitcoin_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    obb_pow::sha256d(&buf)
}

/// [`bitcoin_merkle_root`] over the txids of `txs` (`Transaction::txid`:
/// SHA-256d of the wire encoding, `script_sig`s included only for the
/// coinbase), in block order.
pub fn obb_tx_merkle_root(txs: &[super::Transaction]) -> (MerkleRoot, bool) {
    let ids: Vec<[u8; 32]> = txs.iter().map(super::Transaction::txid).collect();
    bitcoin_merkle_root(&ids)
}

/// The ObenBlock header-root rule: `header.merkle_root` is Bitcoin's root
/// over the block's txids and the tree is not mutated.
pub fn obb_validate_merkle(block: &Block) -> bool {
    let (root, mutated) = obb_tx_merkle_root(&block.transactions);
    !mutated && root == block.header.merkle_root
}

/// The error `check_block_hardened_at` reports for a block whose header root
/// fails: a mutated tree (on ObenBlock) or any other mismatch.
pub fn merkle_error(block: &Block) -> &'static str {
    if node_kheavy_params().is_some() && obb_tx_merkle_root(&block.transactions).1 {
        "bad-txns-duplicate: mutated merkle tree (CVE-2012-2459)"
    } else {
        "invalid merkle root"
    }
}

/// `tagged_hash("OBB/coinbase/body", witness_root ‖ shielded_root ‖ powit_root)`:
/// the 32 bytes an ObenBlock coinbase commitment carries at offset 48 in
/// place of GnB's bare witness root.
pub fn obb_body_commitment_parts(witness_root: &MerkleRoot, shielded_root: &[u8; 32], powit_root: &[u8; 32]) -> MerkleRoot {
    MerkleRoot(super::block_rules::tagged_hash(OBB_BODY_COMMITMENT_TAG, &[&witness_root.0, shielded_root, powit_root]))
}

/// The body commitment of `block`: its witness root
/// (`block_rules::witness_root`, the wtxids with the coinbase as zero), the
/// root of its shielded section and the root of its PoWit section in the
/// exact wire encoding of the block's body format
/// (`PowitBody::root_for(BodyFormat::at(height))`: on a PoCI chain the PoCI
/// evidence list and the membership list with its exits and rejoins; with
/// the exits list from the liveness activation; GnB's v2 body root hashes
/// the same section the same way). Together with the header's transaction
/// root this commits every byte of the block's wire encoding except the
/// uncommitted `blue_score` and the height (bound to the parents by
/// `accept_block` and committed by the coinbase commitment's height field):
/// a relay that deletes, adds or swaps any PoWit item (share, vote, PoCI
/// evidence, exit, rejoin) changes the commitment, so the altered copy is
/// refused (`bad witness commitment`) without disqualifying the id.
pub fn obb_body_commitment(block: &Block) -> MerkleRoot {
    obb_body_commitment_for(block, super::powit::BodyFormat::at(block.height))
}

/// [`obb_body_commitment`] with the PoWit section hashed in an explicit
/// body format (tools and tests; consensus uses the block's own format).
pub fn obb_body_commitment_for(block: &Block, fmt: super::powit::BodyFormat) -> MerkleRoot {
    let powit_root = block.powit.root_for(fmt);
    obb_body_commitment_parts(&super::block_rules::witness_root(&block.transactions), &block.shielded_root(), &powit_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(parents: Vec<[u8; 32]>, bits: u32, nonce: u64) -> BlockHeader {
        BlockHeader { version: OBB_BLOCK_VERSION, parents, merkle_root: MerkleRoot([7; 32]), timestamp: 1_800_000_000, bits, nonce }
    }

    /// Grind a nonce at the regtest pow limit (about two hashes).
    fn mined(mut h: BlockHeader, params: &KHeavyParams) -> BlockHeader {
        while check_kheavyhash_pow(&h, params) == Err(PowHeaderError::InsufficientWork) {
            h.nonce += 1;
        }
        h
    }

    #[test]
    fn launch_bits_are_the_launch_hashrate() {
        let t = obb_pow::target_for_hashes(LAUNCH_HASHRATE_HPS, TARGET_BLOCK_TIME);
        assert_eq!(difficulty::target_to_bits(&t), OBB_LAUNCH_BITS, "{:08x}", difficulty::target_to_bits(&t));
        assert!(difficulty::is_canonical_bits(OBB_LAUNCH_BITS));
        assert_eq!(obb_block_work(OBB_LAUNCH_BITS), 30_000_022_888_137, "30 s at 1 TH/s, rounded harder");
        assert!(difficulty::bits_to_target(OBB_LAUNCH_BITS) < difficulty::bits_to_target(OBB_POW_LIMIT_BITS));
    }

    #[test]
    fn asert_is_anchored_at_genesis() {
        let p = KHeavyParams::obenblock_mainnet(1_800_000_000);
        assert_eq!(p.expected_bits(p.genesis_timestamp, 1).unwrap(), OBB_LAUNCH_BITS);
        assert_eq!(p.expected_bits(p.genesis_timestamp + 30 * 99, 100).unwrap(), OBB_LAUNCH_BITS);
        // One half-life behind schedule doubles the target.
        let late = p.expected_bits(p.genesis_timestamp + 7_200, 1).unwrap();
        let want = difficulty::target_to_bits(&Target(
            (primitive_types::U256::from_big_endian(&difficulty::bits_to_target(OBB_LAUNCH_BITS).0) << 1).to_big_endian(),
        ));
        assert_eq!(late, want);
        // Far behind: clamped to the pow limit, never easier.
        assert_eq!(p.expected_bits(p.genesis_timestamp + 10_000_000, 1).unwrap(), OBB_POW_LIMIT_BITS);
        assert!(p.expected_bits(p.genesis_timestamp, 0).is_err());
        assert!(p.expected_bits(u64::MAX, 1).is_err());
    }

    #[test]
    fn regtest_mines_and_checks() {
        let p = KHeavyParams::obenblock_regtest(1_800_000_000);
        let h = mined(header(vec![[1; 32], [2; 32]], OBB_REGTEST_POW_LIMIT_BITS, 0), &p);
        assert_eq!(check_kheavyhash_pow(&h, &p), Ok(()));
        assert_eq!(h.obb_block_id(), PowHeader::from_bytes(&h.obb_header_bytes()).id());
        assert_eq!(h.obb_block_id(), obb_pow::sha256d(&h.obb_header_bytes()));
        // The proof is over the pre-pow hash, the time and the nonce; the id
        // is not the proof hash.
        let pow = h.obb_pow_hash().unwrap();
        assert_eq!(Some(pow), gnb_smh::kheavyhash::kheavyhash(&h.obb_pre_pow_hash(), h.timestamp, h.nonce));
        assert_ne!(pow, h.obb_block_id());

        let mut bad = h.clone();
        bad.parents = vec![[2; 32], [1; 32]];
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::Parents(ParentsError::NotSorted)));
        bad.parents = vec![[1; 32], [1; 32]];
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::Parents(ParentsError::Duplicate)));
        bad.parents = (0..=MAX_PARENTS as u16).map(|i| { let mut x = [0u8; 32]; x[..2].copy_from_slice(&i.to_be_bytes()); x }).collect();
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::Parents(ParentsError::TooMany)));

        let mut bad = h.clone();
        bad.version |= 0x0000_1000;
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::Version));
        let mut rolled = h.clone();
        rolled.version |= 0x0000_2000;
        assert_ne!(check_kheavyhash_pow(&rolled, &p), Err(PowHeaderError::Version));

        // The nonce and the time are 64-bit: no value is out of range, and
        // values that differ only above bit 32 are different headers.
        let mut wide = h.clone();
        wide.nonce += 1 << 32;
        assert_ne!(wide.obb_block_id(), h.obb_block_id());
        assert_ne!(wide.obb_pow_hash(), h.obb_pow_hash());
        let wide = mined(BlockHeader { nonce: u64::MAX - 64, ..h.clone() }, &p);
        assert!(wide.nonce > u32::MAX as u64);
        assert_eq!(check_kheavyhash_pow(&wide, &p), Ok(()));
        let mut later = h.clone();
        later.timestamp += 1 << 32;
        assert_ne!(later.obb_block_id(), h.obb_block_id());
        assert_ne!(later.obb_pow_hash(), h.obb_pow_hash());

        let mut bad = h.clone();
        bad.bits = 0x2100_7FFF; // same target family, non-canonical / above limit
        assert!(check_kheavyhash_pow(&bad, &p).is_err());
        bad.bits = 0x2100_FFFF;
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::AbovePowLimit));
        bad.bits = 0x0080_0001;
        assert_eq!(check_kheavyhash_pow(&bad, &p), Err(PowHeaderError::BitsNotCanonical));

        // Mainnet rejects a regtest-easy target.
        let m = KHeavyParams::obenblock_mainnet(1_800_000_000);
        assert_eq!(check_kheavyhash_pow(&h, &m), Err(PowHeaderError::AbovePowLimit));
    }

    #[test]
    fn slow_start_ramps_linearly() {
        let full = super::super::tokenomics::INITIAL_SUBSIDY_SAT;
        assert_eq!(slow_start_subsidy_sat(full, 0), 0);
        assert_eq!(slow_start_subsidy_sat(full, 2_880), full / 2);
        assert_eq!(slow_start_subsidy_sat(full, SLOW_START_BLOCKS), full);
        assert_eq!(slow_start_subsidy_sat(full, u64::MAX), full);
        let withheld: u64 = (1..SLOW_START_BLOCKS).map(|h| full - slow_start_subsidy_sat(full, h)).sum();
        assert_eq!(withheld / super::super::tokenomics::SAT_PER_GNB, 3_081, "about 3,080 OBB (§4.2)");
        assert_eq!(slow_start_subsidy_sat(u64::MAX, SLOW_START_BLOCKS - 1), (u64::MAX as u128 * 5_759 / 5_760) as u64);
    }

    /// Review finding (CRITICAL, D1): the body commitment hashed the PoWit
    /// section in the GnB/liveness encoding, which carries neither the PoCI
    /// evidence list nor the rejoins, so a relay could strip or swap them
    /// under the same block id. In the PoCI format every item is committed.
    #[test]
    fn body_commitment_covers_poci_evidence_and_rejoins() {
        use super::super::kes::{KesPublic, KesSignature};
        use super::super::powit::{poci::PociEvidence, Attestation, BodyFormat, Checkpoint, PowitBody, WitnessExit,
                                  WitnessRejoin};
        let sig = |n: u8| KesSignature { index: 0, leaf_pk: vec![n], sig: vec![n; 4], path: vec![[n; 32]] };
        let key = |n: u8| KesPublic { depth: 1, root: [n; 32] };
        let vote = |n: u8, t: u8| Attestation {
            source: Checkpoint { height: 80, hash: [1; 32] },
            target: Checkpoint { height: 85, hash: [t; 32] },
            witness: key(n),
            sig: sig(t),
        };
        let ev = |n: u8| PociEvidence { config_id: [0xC0; 32], a: vote(n, 2), b: vote(n, 3) };
        let rejoin = |n: u8| WitnessRejoin { witness: key(n), epoch: 9, sig: sig(n) };
        let block = |powit: PowitBody| Block {
            header: header(vec![[3; 32]], 0x207f_ffff, 0),
            transactions: Vec::new(),
            blue_score: 90,
            height: 90,
            shielded_transactions: Vec::new(),
            powit,
        };
        let full = PowitBody {
            poci_evidence: vec![ev(5), ev(6)],
            exits: vec![WitnessExit { witness: key(7), epoch: 9, sig: sig(7) }],
            rejoins: vec![rejoin(8), rejoin(9)],
            ..PowitBody::default()
        };
        let poci = BodyFormat { exits: true, poci: true };
        let honest = obb_body_commitment_for(&block(full.clone()), poci);
        let mut variants: Vec<(&str, PowitBody)> = Vec::new();
        let mut b = full.clone();
        b.poci_evidence.pop();
        variants.push(("evidence deleted", b));
        let mut b = full.clone();
        b.poci_evidence.swap(0, 1);
        variants.push(("evidence swapped", b));
        let mut b = full.clone();
        let e = &mut b.poci_evidence[0];
        std::mem::swap(&mut e.a, &mut e.b);
        variants.push(("evidence votes swapped", b));
        let mut b = full.clone();
        b.rejoins.remove(0);
        variants.push(("rejoin deleted", b));
        let mut b = full.clone();
        b.rejoins.swap(0, 1);
        variants.push(("rejoins swapped", b));
        let mut b = full.clone();
        b.rejoins[1] = rejoin(10);
        variants.push(("rejoin replaced", b));
        let mut b = full.clone();
        b.exits.clear();
        variants.push(("exit deleted", b));
        for (what, body) in variants {
            let altered = block(body);
            assert_eq!(altered.block_hash(), block(full.clone()).block_hash(), "{what}: same header, same id");
            assert_ne!(obb_body_commitment_for(&altered, poci), honest, "{what}: the commitment changes");
        }
        // The commitment is the hash of the section's wire bytes.
        let mut wire = Vec::new();
        full.write_wire_for(&mut wire, poci);
        let back = PowitBody::read_wire_for(&mut std::io::Cursor::new(&wire[..]), poci).unwrap();
        assert_eq!(obb_body_commitment_for(&block(back), poci), honest);
        // The encoding the commitment used before ignores both lists.
        let mut stripped = full.clone();
        stripped.poci_evidence.clear();
        stripped.rejoins.clear();
        assert_eq!(full.root_with(true), stripped.root_with(true), "the old encoding: the bug");
        // An empty section is the same with and without PoCI (genesis
        // commitments unchanged).
        let empty = block(PowitBody::default());
        assert_eq!(obb_body_commitment_for(&empty, poci),
                   obb_body_commitment_for(&empty, BodyFormat { exits: true, poci: false }));
    }

    #[test]
    fn default_scheme_is_gnb_smh() {
        // The lib test binary never sets the scheme; GnB code paths are the default.
        assert_eq!(node_pow_scheme(), PowScheme::GnbSmh);
        assert_eq!(node_kheavy_params(), None);
        assert_eq!(PowScheme::GnbSmh.name(), "gnb-smh");
    }
}
