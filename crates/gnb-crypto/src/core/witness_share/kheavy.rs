//! Witness shares on kHeavyHash (ObenBlock, docs/DESIGN-obenblock.md §6.1).
//!
//! The share proof is kHeavyHash over the same three values a block proof
//! uses (a 32-byte pre-pow hash, a time and a 64-bit nonce), so a device
//! that mines blocks mines shares. The custody sampling is per *job*: a job
//! fixes eight pseudo-random 64-byte chunks of the attested block's
//! transaction stream (`super::tx_stream`), and the pre-pow hash commits to
//! them. Within a job a miner has 2^48 nonces ([`SHARE_NONCE_MAX`]); every
//! further job needs eight fresh chunks, so the job server must hold the
//! block.
//!
//! ```text
//! idx_k          = u64le(SHA-256d("OBB-WSHARE-v1/idx" ‖ attested ‖ SHA-256d(payout)
//!                                 ‖ u64le(job_nonce) ‖ u8(k))[0..8]) mod n_chunks
//! job_commitment = SHA-256d("OBB-WSHARE-v1/job" ‖ attested ‖ witness ‖ SHA-256d(payout)
//!                           ‖ u64le(job_nonce) ‖ chunk[idx_0] ‖ … ‖ chunk[idx_7])
//! share_pre_pow  = SHA-256d("OBB-WSHARE-v1/pre" ‖ u32le(version) ‖ attested
//!                           ‖ job_commitment ‖ u32le(bits))
//! valid         <=> le256(kHeavyHash(share_pre_pow, time, nonce)) <= target(bits) × SHARE_TARGET_FACTOR
//! work           = floor(2^256 / (share_target + 1))
//! ```
//!
//! `job_nonce` is the share's `nonce` field; `version`, `time` and the header
//! nonce are [`KHeavyShareFields`]. The pre-pow tag differs from a block's
//! (`OBB-PREPOW-v1`), so a share proof is never a block proof. The executable
//! reference is `reference/obb_shares.py`; `reference/obb_shares_vectors.json`
//! pins it and `crates/gnb-crypto/tests/obb_share_vectors.rs` checks this
//! module and the dispatch in `core` against it.
//!
//! Rules that keep one job at 2^48 attempts (the custody bound of §6.1):
//! * the share's `time` must equal the attested block's timestamp. A free
//!   `time` would multiply every job's attempts by the size of its range;
//! * the share's `version` must equal the chain's block version exactly (no
//!   free bits: a miner working from a pre-pow hash cannot roll them, and a
//!   software miner must not get 2^16 extra jobs from one set of chunks);
//! * the share's nonce is at most 2^48 - 1: a pool gives a Kaspa-protocol
//!   miner a two-byte zero extranonce and the miner rolls the other six;
//! * the share id is a tagged SHA-256d over every field
//!   (`"OBB-WSHARE-v1/id"`), computable before the proof is checked, as on GnB.

use gnb_smh::difficulty::{bits_to_target, Target};
use gnb_smh::kheavyhash;
use gnb_smh::obb_pow as pow;

use super::{chunk, n_chunks, share_target, tx_stream, KHeavyShareFields, ShareError, WitnessShare,
            MAX_PAYOUT_SCRIPT, SAMPLE_CHUNKS};
use crate::core::pow_scheme::KHeavyParams;
use crate::core::Block;

/// Tag of the per-job chunk selection.
pub const DS_IDX: &[u8] = b"OBB-WSHARE-v1/idx";
/// Tag of the job commitment.
pub const DS_JOB: &[u8] = b"OBB-WSHARE-v1/job";
/// Tag of the share pre-pow hash.
pub const DS_PRE: &[u8] = b"OBB-WSHARE-v1/pre";
/// Largest share nonce: 48 bits per job.
pub const SHARE_NONCE_MAX: u64 = (1 << 48) - 1;
/// Tag of the share id.
pub const DS_ID: &[u8] = b"OBB-WSHARE-v1/id";

/// `SHA-256d(payout)`, the payout's binding in every share hash.
pub fn payout_hash(payout: &[u8]) -> [u8; 32] {
    pow::sha256d(payout)
}

/// Chunk indices a job selects, out of `n` chunks (`n >= 1`).
pub fn sample_indices(attested: &[u8; 32], payout: &[u8], job_nonce: u64, n: u64) -> [u64; SAMPLE_CHUNKS] {
    let ph = payout_hash(payout);
    let mut out = [0u64; SAMPLE_CHUNKS];
    let mut pre = Vec::with_capacity(DS_IDX.len() + 32 + 32 + 8 + 1);
    for (k, slot) in out.iter_mut().enumerate() {
        pre.clear();
        pre.extend_from_slice(DS_IDX);
        pre.extend_from_slice(attested);
        pre.extend_from_slice(&ph);
        pre.extend_from_slice(&job_nonce.to_le_bytes());
        pre.push(k as u8);
        let d = pow::sha256d(&pre);
        *slot = u64::from_le_bytes(d[..8].try_into().expect("8 bytes")) % n;
    }
    out
}

/// The job commitment over the attested block's transaction `stream`.
pub fn job_commitment(attested: &[u8; 32], witness: &[u8; 20], payout: &[u8], job_nonce: u64, stream: &[u8])
    -> [u8; 32]
{
    let idx = sample_indices(attested, payout, job_nonce, n_chunks(stream));
    let mut b = Vec::with_capacity(DS_JOB.len() + 32 + 20 + 32 + 8 + SAMPLE_CHUNKS * super::CHUNK_BYTES);
    b.extend_from_slice(DS_JOB);
    b.extend_from_slice(attested);
    b.extend_from_slice(witness);
    b.extend_from_slice(&payout_hash(payout));
    b.extend_from_slice(&job_nonce.to_le_bytes());
    for i in idx {
        b.extend_from_slice(&chunk(stream, i));
    }
    pow::sha256d(&b)
}

/// The share's pre-pow hash: `SHA-256d("OBB-WSHARE-v1/pre" ‖ u32le(version)
/// ‖ attested ‖ job_commitment ‖ u32le(bits))`. With the share's time and
/// nonce it is the whole kHeavyHash input.
pub fn share_pre_pow(version: u32, attested: &[u8; 32], job_commitment: &[u8; 32], bits: u32) -> [u8; 32] {
    let mut b = Vec::with_capacity(DS_PRE.len() + 4 + 32 + 32 + 4);
    b.extend_from_slice(DS_PRE);
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(attested);
    b.extend_from_slice(job_commitment);
    b.extend_from_slice(&bits.to_le_bytes());
    pow::sha256d(&b)
}

/// Unique id of an ObenBlock share: `SHA-256d("OBB-WSHARE-v1/id" ‖ attested ‖
/// witness ‖ SHA-256d(payout) ‖ u32le(bits) ‖ u64le(job_nonce) ‖ u32le(version)
/// ‖ u32le(time) ‖ u64le(nonce))`.
pub fn share_id(share: &WitnessShare, f: &KHeavyShareFields) -> [u8; 32] {
    let mut b = Vec::with_capacity(DS_ID.len() + 32 + 20 + 32 + 4 + 8 + 16);
    b.extend_from_slice(DS_ID);
    b.extend_from_slice(&share.attested);
    b.extend_from_slice(&share.witness);
    b.extend_from_slice(&payout_hash(&share.payout));
    b.extend_from_slice(&share.bits.to_le_bytes());
    b.extend_from_slice(&share.nonce.to_le_bytes());
    b.extend_from_slice(&f.version.to_le_bytes());
    b.extend_from_slice(&f.time.to_le_bytes());
    b.extend_from_slice(&f.nonce.to_le_bytes());
    pow::sha256d(&b)
}

/// What a share is checked against: the attested block's id, `bits`,
/// timestamp and transaction stream.
#[derive(Clone, Copy, Debug)]
pub struct AttestedParts<'a> {
    pub id: [u8; 32],
    pub bits: u32,
    pub timestamp: u64,
    pub stream: &'a [u8],
}

/// Verify a share against the parts of the block it attests, cheap checks
/// first (the job commitment and one kHeavyHash at the end). Returns the
/// share's work: `floor(2^256 / (share_target + 1))`.
pub fn verify_share_parts(share: &WitnessShare, attested: &AttestedParts<'_>, params: &KHeavyParams)
    -> Result<u128, ShareError>
{
    if share.payout.len() > MAX_PAYOUT_SCRIPT {
        return Err(ShareError::PayoutTooLong);
    }
    let f = share.kheavy.ok_or(ShareError::WrongScheme)?;
    if share.attested != attested.id {
        return Err(ShareError::WrongAttestedBlock);
    }
    if share.bits != attested.bits {
        return Err(ShareError::WrongBits);
    }
    if f.version != params.block_version {
        return Err(ShareError::Version);
    }
    if f.nonce > SHARE_NONCE_MAX {
        return Err(ShareError::NonceRange);
    }
    if u64::from(f.time) != attested.timestamp {
        return Err(ShareError::WrongTime);
    }
    let block_target = bits_to_target(share.bits);
    if block_target.is_zero() {
        return Err(ShareError::BadTarget);
    }
    let target = share_target(&block_target);
    let job = job_commitment(&share.attested, &share.witness, &share.payout, share.nonce, attested.stream);
    let pre = share_pre_pow(f.version, &share.attested, &job, share.bits);
    match kheavyhash::kheavyhash(&pre, u64::from(f.time), f.nonce) {
        Some(h) if pow::meets_target(&h, &target) => {}
        _ => return Err(ShareError::InsufficientWork),
    }
    Ok(pow::work(&target))
}

/// Verify an ObenBlock share against the block it attests (its ObenBlock
/// id, whatever the process scheme). Returns the share's work.
pub fn verify_share(share: &WitnessShare, attested: &Block, params: &KHeavyParams) -> Result<u128, ShareError> {
    // Cheap refusals before the block's stream is assembled.
    if share.payout.len() > MAX_PAYOUT_SCRIPT {
        return Err(ShareError::PayoutTooLong);
    }
    if share.kheavy.is_none() {
        return Err(ShareError::WrongScheme);
    }
    let id = attested.header.obb_block_id();
    if share.attested != id {
        return Err(ShareError::WrongAttestedBlock);
    }
    let stream = tx_stream(attested);
    verify_share_parts(share, &AttestedParts { id, bits: attested.header.bits, timestamp: attested.header.timestamp,
                                               stream: &stream }, params)
}

/// One mining job: what a miner needs (the pre-pow hash, the time and the
/// target) and what the job server keeps to turn a found nonce into a share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareJob {
    pub attested: [u8; 32],
    pub witness: [u8; 20],
    pub payout: Vec<u8>,
    pub job_nonce: u64,
    pub job_commitment: [u8; 32],
    /// The chain's block version (a share carries exactly it).
    pub version: u32,
    /// The attested block's timestamp (fixed for the job).
    pub time: u32,
    pub bits: u32,
    /// The share target: `target(bits) × SHARE_TARGET_FACTOR`.
    pub target: Target,
}

impl ShareJob {
    /// A job for a share attesting `attested` (`None` if its timestamp does
    /// not fit u32, so no share for it can be valid).
    pub fn new(attested: &Block, witness: [u8; 20], payout: &[u8], job_nonce: u64, params: &KHeavyParams)
        -> Option<ShareJob>
    {
        Self::from_stream(attested, &tx_stream(attested), witness, payout, job_nonce, params)
    }

    /// [`Self::new`] with the attested block's stream precomputed (one per
    /// attested block, reused across jobs).
    pub fn from_stream(attested: &Block, stream: &[u8], witness: [u8; 20], payout: &[u8], job_nonce: u64,
                       params: &KHeavyParams) -> Option<ShareJob>
    {
        let time = u32::try_from(attested.header.timestamp).ok()?;
        let id = attested.header.obb_block_id();
        let bits = attested.header.bits;
        Some(ShareJob {
            attested: id,
            witness,
            payout: payout.to_vec(),
            job_nonce,
            job_commitment: job_commitment(&id, &witness, payout, job_nonce, stream),
            version: params.block_version,
            time,
            bits,
            target: share_target(&bits_to_target(bits)),
        })
    }

    /// The pre-pow hash a miner works on (with [`Self::time`] and a nonce).
    pub fn pre_pow_hash(&self) -> [u8; 32] {
        share_pre_pow(self.version, &self.attested, &self.job_commitment, self.bits)
    }

    /// Whether one nonce meets the share target.
    pub fn meets(&self, nonce: u64) -> bool {
        nonce <= SHARE_NONCE_MAX
            && kheavyhash::kheavyhash(&self.pre_pow_hash(), u64::from(self.time), nonce)
                .is_some_and(|h| pow::meets_target(&h, &self.target))
    }

    /// The share a nonce that [`Self::meets`] the target makes.
    pub fn share(&self, nonce: u64) -> WitnessShare {
        WitnessShare {
            attested: self.attested,
            witness: self.witness,
            payout: self.payout.clone(),
            bits: self.bits,
            nonce: self.job_nonce,
            kheavy: Some(KHeavyShareFields { version: self.version, time: self.time, nonce }),
        }
    }

    /// CPU search over nonces `start ..= start + attempts - 1`, stopping at
    /// [`SHARE_NONCE_MAX`]; `stop` is polled every 2^12 attempts. For regtest
    /// and tests: mainnet shares need mining hardware.
    pub fn mine_cpu(&self, start: u64, attempts: u64, stop: &std::sync::atomic::AtomicBool) -> Option<WitnessShare> {
        let state = kheavyhash::State::new(&self.pre_pow_hash(), u64::from(self.time))?;
        for i in 0..attempts {
            if i & 0xFFF == 0 && stop.load(std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            let nonce = start.checked_add(i).filter(|n| *n <= SHARE_NONCE_MAX)?;
            if pow::meets_target(&state.pow_hash(nonce), &self.target) {
                return Some(self.share(nonce));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::pow_scheme::{OBB_BLOCK_VERSION, OBB_POW_LIMIT_BITS};
    use crate::core::{BlockHeader, MerkleRoot, Transaction, TxInput, TxOutput};
    use std::sync::atomic::AtomicBool;

    /// Block target 2^248: a share (target 2^252) succeeds once in 16 hashes.
    const EASY_BITS: u32 = 0x2001_0000;

    fn params() -> KHeavyParams {
        KHeavyParams::obenblock_regtest(1_800_000_000)
    }

    fn block(payload: &[u8], bits: u32) -> Block {
        let cb = Transaction {
            version: 1,
            inputs: vec![TxInput { prev_txid: [0; 32], prev_index: u32::MAX, script_sig: payload.to_vec(), sequence: 0 }],
            outputs: vec![TxOutput { value: 1, script_pubkey: vec![0xAB; 22] }],
            locktime: 0,
        };
        let header = BlockHeader {
            version: OBB_BLOCK_VERSION, parents: vec![[7; 32]], merkle_root: MerkleRoot([3; 32]),
            timestamp: 1_800_000_123, bits, nonce: 5,
        };
        Block { header, transactions: vec![cb], height: 100, blue_score: 100, shielded_transactions: vec![],
                powit: Default::default() }
    }

    fn mine(b: &Block, payout: &[u8], job_nonce: u64) -> WitnessShare {
        let job = ShareJob::new(b, [9; 20], payout, job_nonce, &params()).unwrap();
        job.mine_cpu(0, 1 << 16, &AtomicBool::new(false)).expect("1/16 per attempt")
    }

    #[test]
    fn mined_share_verifies_with_its_work() {
        let b = block(&[1u8; 300], EASY_BITS);
        let s = mine(&b, b"payout-a", 7);
        let w = verify_share(&s, &b, &params()).unwrap();
        assert_eq!(w, pow::work(&share_target(&bits_to_target(EASY_BITS))));
        assert_eq!(w, 15, "floor(2^256 / (2^252 + 1))");
        assert_eq!(s.nonce, 7, "the share's nonce field is the job nonce");
        // The wire round trip carries the header fields on ObenBlock only.
        let wire = s.to_wire_bytes();
        let back = WitnessShare::read_wire_in(&mut std::io::Cursor::new(&wire[..]), true).unwrap();
        assert_eq!(back, s);
        let mut gnb = std::io::Cursor::new(&wire[..]);
        assert_eq!(WitnessShare::read_wire_in(&mut gnb, false).unwrap().kheavy, None);
        assert_eq!(gnb.position() as usize, wire.len() - 16, "GnB's decoder leaves the 16 header bytes");
    }

    #[test]
    fn the_job_binds_the_data_the_witness_and_the_payout() {
        let b = block(&[1u8; 300], EASY_BITS);
        let id = b.header.obb_block_id();
        let st = tx_stream(&b);
        let other = tx_stream(&block(&[2u8; 300], EASY_BITS));
        let j = job_commitment(&id, &[9; 20], b"p", 1, &st);
        assert_ne!(j, job_commitment(&id, &[9; 20], b"p", 1, &other), "chunk bytes are committed");
        assert_ne!(j, job_commitment(&id, &[8; 20], b"p", 1, &st), "witness is committed");
        assert_ne!(j, job_commitment(&id, &[9; 20], b"q", 1, &st), "payout is committed");
        assert_ne!(j, job_commitment(&id, &[9; 20], b"p", 2, &st), "job nonce is committed");

        // A mined share cannot be re-pointed or have its job swapped. (The
        // re-pointed share fails unless the new header also happens to meet
        // the 1/16 target, so grind a payout on which it does not.)
        let s = mine(&b, b"payout-a", 7);
        let stolen = (0u8..).map(|i| WitnessShare { payout: vec![b't', i], ..s.clone() })
            .find(|t| verify_share(t, &b, &params()).is_err()).unwrap();
        assert_eq!(verify_share(&stolen, &b, &params()), Err(ShareError::InsufficientWork));
    }

    #[test]
    fn each_job_samples_different_chunks() {
        let a = [9u8; 32];
        let distinct: std::collections::HashSet<_> = (0..64).map(|n| sample_indices(&a, b"p", n, 1_000)).collect();
        assert_eq!(distinct.len(), 64);
        assert!(sample_indices(&a, b"p", 5, 1).iter().all(|&i| i == 0));
        // A different payout selects different chunks for the same job nonce.
        assert_ne!(sample_indices(&a, b"p", 5, 1_000), sample_indices(&a, b"q", 5, 1_000));
    }

    #[test]
    fn refusals_in_order() {
        let b = block(&[1u8; 300], EASY_BITS);
        let p = params();
        let s = mine(&b, b"payout-a", 7);
        let f = s.kheavy.unwrap();
        let with = |g: KHeavyShareFields| WitnessShare { kheavy: Some(g), ..s.clone() };

        assert_eq!(verify_share(&WitnessShare { kheavy: None, ..s.clone() }, &b, &p), Err(ShareError::WrongScheme));
        assert_eq!(verify_share(&WitnessShare { payout: vec![0; MAX_PAYOUT_SCRIPT + 1], ..s.clone() }, &b, &p),
                   Err(ShareError::PayoutTooLong));
        let mut moved = b.clone();
        moved.header.nonce += 1;
        assert_eq!(verify_share(&s, &moved, &p), Err(ShareError::WrongAttestedBlock));
        assert_eq!(verify_share(&WitnessShare { bits: OBB_POW_LIMIT_BITS, ..s.clone() }, &b, &p),
                   Err(ShareError::WrongBits));
        assert_eq!(verify_share(&with(KHeavyShareFields { version: f.version | 0x1000, ..f }), &b, &p),
                   Err(ShareError::Version));
        assert_eq!(verify_share(&with(KHeavyShareFields { time: f.time + 1, ..f }), &b, &p),
                   Err(ShareError::WrongTime));
        // No free version bits in a share: a job is 2^48 attempts.
        assert_eq!(verify_share(&with(KHeavyShareFields { version: f.version | 0x2000, ..f }), &b, &p),
                   Err(ShareError::Version));
        // The nonce is 48 bits: one above is refused whatever its hash.
        assert_eq!(verify_share(&with(KHeavyShareFields { nonce: SHARE_NONCE_MAX + 1, ..f }), &b, &p),
                   Err(ShareError::NonceRange));
        assert_ne!(verify_share(&with(KHeavyShareFields { nonce: SHARE_NONCE_MAX, ..f }), &b, &p),
                   Err(ShareError::NonceRange));
        let job = ShareJob::new(&b, [9; 20], b"payout-a", 7, &p).unwrap();
        assert!(job.meets(f.nonce) && !job.meets(SHARE_NONCE_MAX + 1));
        assert!(job.mine_cpu(SHARE_NONCE_MAX + 1, 1 << 16, &AtomicBool::new(false)).is_none());
        // A share proof is not a block proof: the pre-pow tags differ.
        assert_ne!(job.pre_pow_hash(),
                   gnb_smh::obb_pow::pre_pow_hash(job.version, &job.attested, &job.job_commitment, job.bits));
        // A u64 timestamp that does not fit u32 has no job.
        let mut late = b.clone();
        late.header.timestamp = u64::from(u32::MAX) + 1;
        assert!(ShareJob::new(&late, [9; 20], b"p", 0, &p).is_none());
    }

    #[test]
    fn ids_cover_every_field() {
        let b = block(&[1u8; 64], EASY_BITS);
        let s = mine(&b, b"payout-a", 7);
        let f = s.kheavy.unwrap();
        let id = super::super::share_id(&s);
        assert_eq!(id, share_id(&s, &f));
        let variants = [
            WitnessShare { attested: [1; 32], ..s.clone() },
            WitnessShare { witness: [1; 20], ..s.clone() },
            WitnessShare { payout: b"x".to_vec(), ..s.clone() },
            WitnessShare { bits: 1, ..s.clone() },
            WitnessShare { nonce: 8, ..s.clone() },
            WitnessShare { kheavy: Some(KHeavyShareFields { version: f.version ^ 0x2000, ..f }), ..s.clone() },
            WitnessShare { kheavy: Some(KHeavyShareFields { time: f.time ^ 1, ..f }), ..s.clone() },
            WitnessShare { kheavy: Some(KHeavyShareFields { nonce: f.nonce ^ 1, ..f }), ..s.clone() },
            WitnessShare { kheavy: None, ..s.clone() },
        ];
        let ids: std::collections::HashSet<_> = variants.iter().map(super::super::share_id).chain([id]).collect();
        assert_eq!(ids.len(), variants.len() + 1);
    }

    #[test]
    fn gnb_path_refuses_an_obenblock_share() {
        // The lib test process never sets the scheme: verify_share is GnB's.
        let b = block(&[1u8; 64], EASY_BITS);
        let s = mine(&b, b"payout-a", 7);
        let s = WitnessShare { attested: b.block_hash(), ..s };
        assert_eq!(super::super::verify_share(&s, &b, |_, _| [0; 32]), Err(ShareError::WrongScheme));
    }

    #[test]
    fn empty_stream_samples_one_zero_chunk() {
        let a = [5u8; 32];
        let j = job_commitment(&a, &[1; 20], b"p", 3, &[]);
        let mut pre = DS_JOB.to_vec();
        pre.extend_from_slice(&a);
        pre.extend_from_slice(&[1; 20]);
        pre.extend_from_slice(&payout_hash(b"p"));
        pre.extend_from_slice(&3u64.to_le_bytes());
        pre.extend_from_slice(&[0u8; SAMPLE_CHUNKS * super::super::CHUNK_BYTES]);
        assert_eq!(j, pow::sha256d(&pre));
    }
}
