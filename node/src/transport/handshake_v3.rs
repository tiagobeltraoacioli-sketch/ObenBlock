//! Handshake version 3 of the post-quantum security upgrade (protocol ids
//! `/gnb/pq/3.0.0`, `/obenblock/pq/3.0.0`, `/obenblock-regtest/pq/3.0.0`).
//! Design, security argument and measurements:
//! `docs/DESIGN-p2p-handshake-v-next.md`.
//!
//! # What version 3 is
//!
//! Version 3 names exactly one suite ([`SUITE`]); nothing in it is
//! negotiated:
//!
//! - **Key exchange: X25519 + ML-KEM-1024 (FIPS 203) + HQC-256**, all three
//!   ephemeral on both sides. HQC-256 is the round-4 revision of 2023-04-30
//!   (`gnb_secret::pq::HQC256_REVISION`), NOT the future FIPS 207: the
//!   standardized HQC will be another handshake version, never a silent
//!   change of this one. A lattice problem (ML-KEM), a code problem (HQC)
//!   and an elliptic curve: the session keys hold if any ONE of the three
//!   shared secrets stays secret.
//! - **Authentication: unchanged.** Each side signs the transcript with its
//!   libp2p Ed25519 key AND its hybrid ML-DSA-65 ‖ Falcon-1024 identity key
//!   (strict enveloped, canonical form); the PQ key is pinned per `PeerId`
//!   on first contact in the same pin store version 2 uses.
//! - **Transcript: SHA3-512** over every field of both opening messages,
//!   each prefixed with its length, starting with the suite name and the
//!   negotiated multistream protocol id (which names the chain) and
//!   including both sides' lists of offered handshake versions.
//! - **Key schedule: HKDF-SHA-512** (RFC 5869), salt = the 64-byte
//!   transcript hash, input keying material = `ss_mlkem (32) ‖ ss_x25519
//!   (32) ‖ ss_hqc (64)`, two 32-byte ChaCha20-Poly1305 keys.
//!
//! ```text
//!   INITIATOR                                              RESPONDER
//!   Init { 3, offered_i, mlkem_pk, hqc_pk, x25519_i,
//!          ed_pk_i, pq_pk_i, nonce_i } ──>
//!                                 th_i = H("init", protocol id, Init)
//!                                 ss_x = X25519(x_r, x25519_i)
//!                                 (ss_m, ct_m) = ML-KEM-1024.Encaps(mlkem_pk)
//!                                 (ss_h, ct_h) = HQC-256.Encaps(hqc_pk)
//!                                 th_r = H("resp", th_i, Resp without signatures)
//!   <── Resp { 3, offered_r, ct_m, ct_h, x25519_r, ed_pk_r, pq_pk_r, nonce_r,
//!              Ed25519(ctx_r ‖ th_r), PQ(ctx_r ‖ th_r) }
//!   check versions, verify both signatures, pin pq_pk_r
//!   ss_x, ss_m = Decaps(ct_m), ss_h = Decaps(ct_h)   (explicit HQC rejection)
//!   th_f = H("finish", th_r)
//!   Finish { Ed25519(ctx_i ‖ th_f), PQ(ctx_i ‖ th_f) } ──>
//!                                 verify both signatures, pin pq_pk_i
//!   keys = HKDF-SHA-512(salt = th_r, ss_m ‖ ss_x ‖ ss_h)        keys = …
//! ```
//!
//! # No downgrade
//!
//! Both lists of offered versions are inside the signed transcript, and each
//! side refuses a handshake whose version is not the highest one both lists
//! contain ([`check_versions`]). Version 2 has no room for a list: there a
//! node that also offers version 3 marks its nonce
//! (`upgrade::V3_CAPABLE_SENTINEL`), which the version 2 transcript signs.
//!
//! Not claimed: identity hiding, traffic-analysis resistance, post-compromise
//! security within a session, a formal proof, or a third-party audit.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use hkdf::Hkdf;
use libp2p::identity;
use libp2p::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;

use crate::crypto;
use crate::crypto::SecretBytes;
use crate::transport::identity::fingerprint;
use crate::transport::upgrade::{Finish, PqConfig, PqUpgradeError};
use crate::transport::{stream::KyberStream, RxStream, TxStream, STREAM_KEY_SIZE};

// ── Protocol constants ──────────────────────────────────────────────────────

/// multistream-select protocol id of handshake version 3 on GnB (mainnet and
/// testnet). Another chain negotiates its own
/// (`network::chain_separation::ChainProtocols::transport_v3`).
pub const PQ_PROTOCOL_ID_V3: &str = "/gnb/pq/3.0.0";

/// Handshake version carried in `InitV3` and `RespV3`.
pub const PQ_HANDSHAKE_VERSION_3: u8 = 3;

/// The one suite handshake version 3 means. The HQC part names the revision
/// actually implemented; a standardized HQC is a new version with a new
/// name.
pub const SUITE: &str = "X25519+ML-KEM-1024+HQC-256-R4-2023-04-30";

/// First transcript item of every version 3 hash: protocol name, version and
/// [`SUITE`].
const DOMAIN: &[u8] = b"GNB-P2P-PQ-v3 X25519+ML-KEM-1024+HQC-256-R4-2023-04-30";
const LABEL_I2R: &[u8] = b"GNB-P2P-PQ-v3 i->r";
const LABEL_R2I: &[u8] = b"GNB-P2P-PQ-v3 r->i";
/// Prefix of the message the responder signs (the transcript hash follows).
pub const SIG_CONTEXT_RESPONDER: &[u8] = b"GNB-P2P-PQ-v3 responder signature\0";
/// Prefix of the message the initiator signs.
pub const SIG_CONTEXT_INITIATOR: &[u8] = b"GNB-P2P-PQ-v3 initiator signature\0";

/// ML-KEM-1024 (FIPS 203) sizes.
pub const MLKEM1024_PK_SIZE: usize = 1568;
pub const MLKEM1024_CT_SIZE: usize = 1568;
/// HQC-256 sizes in the revision of 2023-04-30.
pub const HQC256_PK_SIZE: usize = 7245;
pub const HQC256_CT_SIZE: usize = 14421;
const _: () = assert!(MLKEM1024_PK_SIZE == gnb_secret::pq::MLKEM1024_PUBLIC_KEY_BYTES
    && MLKEM1024_CT_SIZE == gnb_secret::pq::MLKEM1024_CIPHERTEXT_BYTES
    && HQC256_PK_SIZE == gnb_secret::pq::HQC256_PUBLIC_KEY_BYTES
    && HQC256_CT_SIZE == gnb_secret::pq::HQC256_CIPHERTEXT_BYTES);

/// Shared-secret sizes and the fixed layout of the input keying material.
const SS_MLKEM_SIZE: usize = gnb_secret::pq::MLKEM1024_SHARED_SECRET_BYTES;
const SS_X25519_SIZE: usize = 32;
const SS_HQC_SIZE: usize = gnb_secret::pq::HQC256_SHARED_SECRET_BYTES;
/// `ss_mlkem (32) ‖ ss_x25519 (32) ‖ ss_hqc (64)`.
pub const IKM_SIZE: usize = SS_MLKEM_SIZE + SS_X25519_SIZE + SS_HQC_SIZE;
const _: () = assert!(IKM_SIZE == 128);

/// Transcript hash length (SHA3-512).
pub const TRANSCRIPT_HASH_SIZE: usize = 64;
const NONCE_SIZE: usize = 32;

/// A libp2p Ed25519 public key in its canonical protobuf encoding
/// (`08 01 12 20` ‖ 32 bytes) and an Ed25519 signature.
pub const ED25519_PK_PROTOBUF_SIZE: usize = 36;
pub const ED25519_SIG_SIZE: usize = 64;
/// The enveloped hybrid ML-DSA-65 ‖ Falcon-1024 public key and the largest
/// signature of that suite (`crypto::max_signature_len()`).
pub const PQ_PK_SIZE: usize = crypto::HYBRID_PUBLIC_KEY_LEN;
pub const PQ_SIG_MAX_SIZE: usize =
    crypto::SUITE_HEADER_LEN + crypto::MLDSA_SIG_LEN + gnb_secret::pq::FALCON1024_SIGNATURE_BYTES;

/// Most handshake versions one side may list.
pub const MAX_OFFERED_VERSIONS: usize = 8;

/// Encoded size of a byte vector of `n` bytes in the bincode standard
/// configuration: a one-byte length below 251, else `0xFB` and a u16.
const fn vec_size(n: usize) -> usize {
    assert!(n <= u16::MAX as usize);
    (if n < 251 { 1 } else { 3 }) + n
}

/// Largest body of each version 3 message (the 4-byte frame length not
/// counted). Every field has a fixed size except the list of offered
/// versions (1 to [`MAX_OFFERED_VERSIONS`] bytes) and the PQ signature
/// (Falcon-1024 signatures vary in length), so these are tight: a frame that
/// announces more is refused before its body is read.
pub const INIT_V3_MAX_SIZE: u32 = (1
    + vec_size(MAX_OFFERED_VERSIONS)
    + vec_size(MLKEM1024_PK_SIZE)
    + vec_size(HQC256_PK_SIZE)
    + 32
    + vec_size(ED25519_PK_PROTOBUF_SIZE)
    + vec_size(PQ_PK_SIZE)
    + NONCE_SIZE) as u32;
pub const RESP_V3_MAX_SIZE: u32 = (1
    + vec_size(MAX_OFFERED_VERSIONS)
    + vec_size(MLKEM1024_CT_SIZE)
    + vec_size(HQC256_CT_SIZE)
    + 32
    + vec_size(ED25519_PK_PROTOBUF_SIZE)
    + vec_size(PQ_PK_SIZE)
    + NONCE_SIZE
    + vec_size(ED25519_SIG_SIZE)
    + vec_size(PQ_SIG_MAX_SIZE)) as u32;
pub const FINISH_V3_MAX_SIZE: u32 = (vec_size(ED25519_SIG_SIZE) + vec_size(PQ_SIG_MAX_SIZE)) as u32;
// The largest version 3 message stays under the bound version 2 applies to
// every handshake frame.
const _: () = assert!(RESP_V3_MAX_SIZE <= crate::transport::upgrade::MAX_HANDSHAKE_MSG_SIZE
    && INIT_V3_MAX_SIZE < RESP_V3_MAX_SIZE
    && FINISH_V3_MAX_SIZE < INIT_V3_MAX_SIZE);

// ── Wire messages ───────────────────────────────────────────────────────────
//
// serde + bincode standard configuration, framed `u32 BE length ‖ body`,
// exactly like version 2: `u8` is one byte, `[u8; 32]` is 32 bytes, a
// `Vec<u8>` is its length (one byte below 251, else 0xFB and a little-endian
// u16) followed by its bytes; fields in declaration order. Unlike version 2
// a body must be the ONE canonical encoding of its message
// ([`decode_canonical`]).

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InitV3 {
    /// [`PQ_HANDSHAKE_VERSION_3`].
    pub version: u8,
    /// Every handshake version the initiator offers, highest first.
    pub offered: Vec<u8>,
    /// Ephemeral ML-KEM-1024 encapsulation key.
    pub mlkem_pk: Vec<u8>,
    /// Ephemeral HQC-256 public key.
    pub hqc_pk: Vec<u8>,
    /// Ephemeral X25519 public key.
    pub x25519_pk: [u8; 32],
    /// libp2p `PublicKey::encode_protobuf()` of an Ed25519 key.
    pub ed_pk: Vec<u8>,
    /// Hybrid ML-DSA-65 ‖ Falcon-1024 public key (enveloped).
    pub pq_pk: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RespV3 {
    /// [`PQ_HANDSHAKE_VERSION_3`].
    pub version: u8,
    /// Every handshake version the responder offers, highest first.
    pub offered: Vec<u8>,
    /// ML-KEM-1024 ciphertext for the initiator's key.
    pub mlkem_ct: Vec<u8>,
    /// HQC-256 ciphertext for the initiator's key.
    pub hqc_ct: Vec<u8>,
    pub x25519_pk: [u8; 32],
    pub ed_pk: Vec<u8>,
    pub pq_pk: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    /// Ed25519 signature of `SIG_CONTEXT_RESPONDER ‖ th_r`.
    pub ed_sig: Vec<u8>,
    /// Hybrid signature of the same message.
    pub pq_sig: Vec<u8>,
}

// The third message has version 2's layout (`upgrade::Finish`): the
// initiator's two signatures, here of `SIG_CONTEXT_INITIATOR ‖ th_f`.

// ── Versions ────────────────────────────────────────────────────────────────

/// Whether `list` is a well-formed list of offered versions: 1 to
/// [`MAX_OFFERED_VERSIONS`] entries, strictly descending (so one set of
/// versions has one encoding).
pub fn offered_list_is_canonical(list: &[u8]) -> bool {
    !list.is_empty() && list.len() <= MAX_OFFERED_VERSIONS && list.windows(2).all(|w| w[0] > w[1])
}

/// The no-downgrade rule. `own` and `peer` are the two lists of offered
/// versions (both go into the signed transcript) and `running` is the
/// version of the handshake in progress: it must be the HIGHEST version both
/// lists contain. A peer whose list is malformed, or does not contain the
/// version it is running, is refused as well.
///
/// With versions 2 and 3 only, a version 3 handshake always passes; the rule
/// is what makes a later version 4 safe to add: two nodes that both offer 4
/// and find themselves in version 3 (because something between them removed
/// 4 from the negotiation) both stop here.
pub fn check_versions(own: &[u8], peer: &[u8], running: u8) -> Result<(), PqUpgradeError> {
    if !offered_list_is_canonical(peer) || !peer.contains(&running) || !own.contains(&running) {
        return Err(PqUpgradeError::BadVersionList);
    }
    match own.iter().copied().filter(|v| peer.contains(v)).max() {
        Some(best) if best == running => Ok(()),
        Some(best) => Err(PqUpgradeError::Downgrade { running, common: best }),
        None => Err(PqUpgradeError::BadVersionList),
    }
}

// ── Decoding (stateless checks) ─────────────────────────────────────────────

/// Decode `body` as the one canonical encoding of a `T`: no trailing bytes,
/// and encoding the result gives `body` back (bincode accepts a length
/// written in more bytes than needed; version 3 does not).
pub fn decode_canonical<T: Serialize + for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, PqUpgradeError> {
    let cfg = bincode::config::standard();
    let (msg, used): (T, usize) =
        bincode::serde::decode_from_slice(body, cfg).map_err(|e| PqUpgradeError::Deserialize(e.to_string()))?;
    if used != body.len() {
        return Err(PqUpgradeError::Deserialize("trailing bytes".into()));
    }
    let again = bincode::serde::encode_to_vec(&msg, cfg).map_err(|e| PqUpgradeError::Serialize(e.to_string()))?;
    if again != body {
        return Err(PqUpgradeError::NonCanonical);
    }
    Ok(msg)
}

fn too_large(len: usize, max: u32) -> PqUpgradeError {
    PqUpgradeError::MessageTooLarge { got: u32::try_from(len).unwrap_or(u32::MAX), max }
}

/// A version 3 peer's two identity keys: the libp2p key must be an Ed25519
/// key in its canonical protobuf encoding (one key, one byte string, one
/// `PeerId`), the PQ key an enveloped hybrid ML-DSA-65 ‖ Falcon-1024 key.
fn peer_identity(ed_pk: &[u8], pq_pk: &[u8]) -> Result<identity::PublicKey, PqUpgradeError> {
    let ed = identity::PublicKey::try_decode_protobuf(ed_pk).map_err(|e| PqUpgradeError::BadIdentityPk(e.to_string()))?;
    if ed.key_type() != identity::KeyType::Ed25519 {
        return Err(PqUpgradeError::BadIdentityPk("not an Ed25519 key".into()));
    }
    if ed_pk.len() != ED25519_PK_PROTOBUF_SIZE || ed.encode_protobuf() != ed_pk {
        return Err(PqUpgradeError::BadIdentityPk("not the canonical encoding".into()));
    }
    if pq_pk.len() != PQ_PK_SIZE || !crypto::is_hybrid_public_key(pq_pk) {
        return Err(PqUpgradeError::BadPqPk);
    }
    Ok(ed)
}

/// Whether two signatures have sizes a version 3 peer can have produced.
fn signature_sizes_ok(ed_sig: &[u8], pq_sig: &[u8]) -> bool {
    ed_sig.len() == ED25519_SIG_SIZE && !pq_sig.is_empty() && pq_sig.len() <= PQ_SIG_MAX_SIZE
}

/// Decode an `InitV3` body and run every check that needs no key and no
/// state: size, canonical encoding, version, the list of offered versions,
/// the size and encoding of both ephemeral KEM keys and of both identity
/// keys. (The `pq_handshake_v3_decode` fuzz target calls this.)
pub fn parse_init(body: &[u8]) -> Result<(InitV3, identity::PublicKey), PqUpgradeError> {
    if body.len() > INIT_V3_MAX_SIZE as usize {
        return Err(too_large(body.len(), INIT_V3_MAX_SIZE));
    }
    // The version is the first byte of the body in versions 2 and 3: name it
    // before decoding the rest.
    match body.first() {
        Some(&PQ_HANDSHAKE_VERSION_3) => {}
        Some(&v) => return Err(PqUpgradeError::UnsupportedVersion(v)),
        None => return Err(PqUpgradeError::Deserialize("empty message".into())),
    }
    let init: InitV3 = decode_canonical(body)?;
    if !offered_list_is_canonical(&init.offered) || !init.offered.contains(&PQ_HANDSHAKE_VERSION_3) {
        return Err(PqUpgradeError::BadVersionList);
    }
    if init.mlkem_pk.len() != MLKEM1024_PK_SIZE || !gnb_secret::pq::mlkem_encapsulation_key_is_canonical(&init.mlkem_pk) {
        return Err(PqUpgradeError::BadKemPk);
    }
    if !gnb_secret::pq::hqc256_public_key_is_canonical(&init.hqc_pk) {
        return Err(PqUpgradeError::BadHqcPk);
    }
    let ed = peer_identity(&init.ed_pk, &init.pq_pk)?;
    Ok((init, ed))
}

/// Decode a `RespV3` body and run every stateless check (see
/// [`parse_init`]), the sizes of both signatures included.
pub fn parse_resp(body: &[u8]) -> Result<(RespV3, identity::PublicKey), PqUpgradeError> {
    if body.len() > RESP_V3_MAX_SIZE as usize {
        return Err(too_large(body.len(), RESP_V3_MAX_SIZE));
    }
    match body.first() {
        Some(&PQ_HANDSHAKE_VERSION_3) => {}
        Some(&v) => return Err(PqUpgradeError::UnsupportedVersion(v)),
        None => return Err(PqUpgradeError::Deserialize("empty message".into())),
    }
    let resp: RespV3 = decode_canonical(body)?;
    if !offered_list_is_canonical(&resp.offered) || !resp.offered.contains(&PQ_HANDSHAKE_VERSION_3) {
        return Err(PqUpgradeError::BadVersionList);
    }
    if resp.mlkem_ct.len() != MLKEM1024_CT_SIZE {
        return Err(PqUpgradeError::BadKemCt);
    }
    if !gnb_secret::pq::hqc256_ciphertext_is_canonical(&resp.hqc_ct) {
        return Err(PqUpgradeError::BadHqcCt);
    }
    let ed = peer_identity(&resp.ed_pk, &resp.pq_pk)?;
    if !signature_sizes_ok(&resp.ed_sig, &resp.pq_sig) {
        return Err(PqUpgradeError::BadResponderSignature);
    }
    Ok((resp, ed))
}

/// Decode a version 3 `Finish` body: size, canonical encoding, signature
/// sizes.
pub fn parse_finish(body: &[u8]) -> Result<Finish, PqUpgradeError> {
    if body.len() > FINISH_V3_MAX_SIZE as usize {
        return Err(too_large(body.len(), FINISH_V3_MAX_SIZE));
    }
    let fin: Finish = decode_canonical(body)?;
    if !signature_sizes_ok(&fin.ed_sig, &fin.pq_sig) {
        return Err(PqUpgradeError::BadInitiatorSignature);
    }
    Ok(fin)
}

// ── Transcript ──────────────────────────────────────────────────────────────

/// Length-prefixed transcript hashing (no field can shift into another):
/// every item is `u64 LE length ‖ bytes`. The first two items of every hash
/// are [`DOMAIN`] and the message label.
struct Transcript(Sha3_512);

impl Transcript {
    fn new(label: &[u8]) -> Self {
        let mut t = Transcript(Sha3_512::new());
        t.put(DOMAIN);
        t.put(label);
        t
    }
    fn put(&mut self, field: &[u8]) {
        self.0.update((field.len() as u64).to_le_bytes());
        self.0.update(field);
    }
    fn finish(self) -> [u8; TRANSCRIPT_HASH_SIZE] {
        self.0.finalize().into()
    }
}

/// `th_i`: the negotiated multistream protocol id (it names the chain and
/// the version) and every field of `Init`, in wire order.
pub fn th_init(protocol_id: &str, m: &InitV3) -> [u8; TRANSCRIPT_HASH_SIZE] {
    let mut t = Transcript::new(b"init");
    t.put(protocol_id.as_bytes());
    t.put(&[m.version]);
    t.put(&m.offered);
    t.put(&m.mlkem_pk);
    t.put(&m.hqc_pk);
    t.put(&m.x25519_pk);
    t.put(&m.ed_pk);
    t.put(&m.pq_pk);
    t.put(&m.nonce);
    t.finish()
}

/// `th_r`: `th_i` and every field of `Resp` except its two signatures, in
/// wire order. Both sides' identities, ephemeral keys, ciphertexts, nonces
/// and version lists are under this hash; it is what the responder signs and
/// the salt of the key schedule.
pub fn th_resp(th_i: &[u8; TRANSCRIPT_HASH_SIZE], m: &RespV3) -> [u8; TRANSCRIPT_HASH_SIZE] {
    let mut t = Transcript::new(b"resp");
    t.put(th_i);
    t.put(&[m.version]);
    t.put(&m.offered);
    t.put(&m.mlkem_ct);
    t.put(&m.hqc_ct);
    t.put(&m.x25519_pk);
    t.put(&m.ed_pk);
    t.put(&m.pq_pk);
    t.put(&m.nonce);
    t.finish()
}

/// `th_f`: what the initiator signs.
pub fn th_finish(th_r: &[u8; TRANSCRIPT_HASH_SIZE]) -> [u8; TRANSCRIPT_HASH_SIZE] {
    let mut t = Transcript::new(b"finish");
    t.put(th_r);
    t.finish()
}

/// The message a side signs: its context string, then the transcript hash.
pub fn signed_message(context: &[u8], th: &[u8; TRANSCRIPT_HASH_SIZE]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + th.len());
    m.extend_from_slice(context);
    m.extend_from_slice(th);
    m
}

fn verify_both(ed: &identity::PublicKey, pq_pk: &[u8], msg: &[u8], ed_sig: &[u8], pq_sig: &[u8]) -> bool {
    // Both are always evaluated; the result is the AND.
    let ed_ok = ed.verify(msg, ed_sig);
    let pq_ok = crypto::verify_enveloped_canonical(pq_pk, msg, pq_sig);
    ed_ok & pq_ok
}

// ── Key schedule ────────────────────────────────────────────────────────────

/// HKDF-SHA-512 over the input keying material, salted with `th_r`. Its own
/// frame (never inlined) so that [`derive_keys`] can scrub the stack HMAC
/// used.
#[inline(never)]
fn derive_keys_unscrubbed(ikm: &[u8], th_r: &[u8; TRANSCRIPT_HASH_SIZE])
    -> (Zeroizing<[u8; STREAM_KEY_SIZE]>, Zeroizing<[u8; STREAM_KEY_SIZE]>)
{
    let hk = Hkdf::<Sha512>::new(Some(th_r), ikm);
    let mut k_i2r = Zeroizing::new([0u8; STREAM_KEY_SIZE]);
    let mut k_r2i = Zeroizing::new([0u8; STREAM_KEY_SIZE]);
    hk.expand(LABEL_I2R, k_i2r.as_mut()).expect("HKDF output length is valid");
    hk.expand(LABEL_R2I, k_r2i.as_mut()).expect("HKDF output length is valid");
    (k_i2r, k_r2i)
}

/// Session keys: `PRK = HKDF-Extract(salt = th_r, IKM = ss_mlkem ‖ ss_x25519
/// ‖ ss_hqc)`, `k_i2r = HKDF-Expand(PRK, "GNB-P2P-PQ-v3 i->r", 32)`,
/// `k_r2i = HKDF-Expand(PRK, "GNB-P2P-PQ-v3 r->i", 32)`, HKDF with
/// HMAC-SHA-512 (RFC 5869). The three secrets have fixed lengths, so the
/// concatenation is unambiguous; `th_r` binds the keys to every public key,
/// ciphertext, identity, nonce and version list of the handshake.
///
/// CRY-4: `ikm` is a `SecretBytes` (the three shared secrets are copied into
/// it straight from their own regions), the keys are returned in cleaning
/// owners, and the stack HMAC used is scrubbed.
fn derive_keys(ikm: &SecretBytes, th_r: &[u8; TRANSCRIPT_HASH_SIZE])
    -> (Zeroizing<[u8; STREAM_KEY_SIZE]>, Zeroizing<[u8; STREAM_KEY_SIZE]>)
{
    debug_assert_eq!(ikm.len(), IKM_SIZE);
    let keys = derive_keys_unscrubbed(ikm, th_r);
    gnb_secret::scrub_stack();
    keys
}

/// `ss_mlkem ‖ ss_x25519 ‖ ss_hqc` in one secret region.
fn input_keying_material(ss_mlkem: &SecretBytes, ss_x25519: &SecretBytes, ss_hqc: &SecretBytes) -> SecretBytes {
    assert!(
        ss_mlkem.len() == SS_MLKEM_SIZE && ss_x25519.len() == SS_X25519_SIZE && ss_hqc.len() == SS_HQC_SIZE,
        "shared secrets have fixed lengths"
    );
    let mut ikm = SecretBytes::zeroed(IKM_SIZE);
    ikm[..SS_MLKEM_SIZE].copy_from_slice(ss_mlkem);
    ikm[SS_MLKEM_SIZE..SS_MLKEM_SIZE + SS_X25519_SIZE].copy_from_slice(ss_x25519);
    ikm[SS_MLKEM_SIZE + SS_X25519_SIZE..].copy_from_slice(ss_hqc);
    ikm
}

// ── KEMs on secret memory (CRY-4) ───────────────────────────────────────────
//
// As in version 2: keys and shared secrets are generated and used in
// `SecretBytes` regions through PQClean's C functions (`gnb_secret::pq`),
// and the stack the C code used is scrubbed after each call. HQC-256 goes
// deepest (about 176 KB), inside the 256 KiB `scrub_stack` clears.

/// Ephemeral ML-KEM-1024 key pair; the decapsulation key in secret memory.
fn mlkem_keypair() -> (Vec<u8>, SecretBytes) {
    let mut pk = vec![0u8; MLKEM1024_PK_SIZE];
    let mut sk = SecretBytes::zeroed(gnb_secret::pq::MLKEM1024_SECRET_KEY_BYTES);
    // PQClean's key generator cannot fail on these lengths.
    gnb_secret::pq::mlkem1024_keypair(&mut pk, &mut sk).expect("ML-KEM-1024 key generation");
    gnb_secret::scrub_stack();
    (pk, sk)
}

/// Encapsulate to the initiator's ML-KEM-1024 key: `(shared secret,
/// ciphertext)`, or `None` for a key of the wrong size or one that fails the
/// modulus check of FIPS 203 section 7.2 (`PqUpgradeError::BadKemPk`).
fn mlkem_encapsulate(pk: &[u8]) -> Option<(SecretBytes, Vec<u8>)> {
    let mut ct = vec![0u8; MLKEM1024_CT_SIZE];
    let mut ss = SecretBytes::zeroed(SS_MLKEM_SIZE);
    let r = gnb_secret::pq::mlkem1024_encapsulate(pk, &mut ct, &mut ss);
    gnb_secret::scrub_stack();
    r.ok().map(|()| (ss, ct))
}

/// Decapsulate the responder's ML-KEM-1024 ciphertext, or `None` for one of
/// the wrong size (`PqUpgradeError::BadKemCt`).
fn mlkem_decapsulate(sk: &[u8], ct: &[u8]) -> Option<SecretBytes> {
    let mut ss = SecretBytes::zeroed(SS_MLKEM_SIZE);
    let r = gnb_secret::pq::mlkem1024_decapsulate(sk, ct, &mut ss);
    gnb_secret::scrub_stack();
    r.ok().map(|()| ss)
}

/// Ephemeral HQC-256 key pair; the secret key in secret memory.
fn hqc_keypair() -> (Vec<u8>, SecretBytes) {
    let mut pk = vec![0u8; HQC256_PK_SIZE];
    let mut sk = SecretBytes::zeroed(gnb_secret::pq::HQC256_SECRET_KEY_BYTES);
    // PQClean's key generator cannot fail on these lengths.
    gnb_secret::pq::hqc256_keypair(&mut pk, &mut sk).expect("HQC-256 key generation");
    gnb_secret::scrub_stack();
    (pk, sk)
}

/// Encapsulate to the initiator's HQC-256 key: `(shared secret,
/// ciphertext)`, or `None` for a key of the wrong size or encoding
/// (`PqUpgradeError::BadHqcPk`).
fn hqc_encapsulate(pk: &[u8]) -> Option<(SecretBytes, Vec<u8>)> {
    let mut ct = vec![0u8; HQC256_CT_SIZE];
    let mut ss = SecretBytes::zeroed(SS_HQC_SIZE);
    let r = gnb_secret::pq::hqc256_encapsulate(pk, &mut ct, &mut ss);
    gnb_secret::scrub_stack();
    r.ok().map(|()| (ss, ct))
}

/// Decapsulate the responder's HQC-256 ciphertext with the ephemeral key.
/// `None` when the ciphertext has the wrong size or encoding, or is not a
/// valid encapsulation to this key (`PqUpgradeError::BadHqcCt`): rejection
/// is explicit, the implicit-rejection value never reaches the key schedule
/// (`gnb_secret::pq::hqc256_decapsulate`). Safe because the key decapsulates
/// this one ciphertext and is then wiped.
fn hqc_decapsulate(sk: &[u8], ct: &[u8]) -> Option<SecretBytes> {
    let mut ss = SecretBytes::zeroed(SS_HQC_SIZE);
    let r = gnb_secret::pq::hqc256_decapsulate(sk, ct, &mut ss);
    gnb_secret::scrub_stack();
    r.ok().map(|()| ss)
}

fn x25519_ephemeral() -> (x25519_dalek::StaticSecret, [u8; 32]) {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(seed.as_mut());
    let sk = x25519_dalek::StaticSecret::from(*seed);
    let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
    (sk, pk)
}

#[inline(never)]
fn x25519_shared_unscrubbed(sk: &x25519_dalek::StaticSecret, peer: &[u8; 32]) -> Option<SecretBytes> {
    let ss = sk.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
    // A low-order point gives the all-zero secret: refused.
    ss.was_contributory().then(|| SecretBytes::from_slice(ss.as_bytes()))
}

/// The X25519 shared secret in secret memory, or `WeakX25519` for a
/// low-order point (as version 2); the stack the scalar multiplication used
/// is scrubbed.
fn x25519_shared(sk: &x25519_dalek::StaticSecret, peer: &[u8; 32]) -> Result<SecretBytes, PqUpgradeError> {
    let ss = x25519_shared_unscrubbed(sk, peer);
    gnb_secret::scrub_stack();
    ss.ok_or(PqUpgradeError::WeakX25519)
}

fn sign_both(cfg: &PqConfig, msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PqUpgradeError> {
    let ed = cfg.keypair().sign(msg).map_err(|e| PqUpgradeError::SigningFailed(e.to_string()))?;
    let pq = cfg.pq().sign(msg).map_err(PqUpgradeError::SigningFailed)?;
    Ok((ed, pq))
}

// ── Inbound work gate ───────────────────────────────────────────────────────

/// How many inbound version 3 handshakes may run their pre-authentication
/// public-key work (HQC-256 and ML-KEM-1024 encapsulation, the three
/// signatures) at the same time, in the whole process: 2, or 1 on a machine
/// with fewer than four cores.
///
/// That work is about 41 ms of CPU on a 2019 laptop core (HQC-256
/// encapsulation about 27 ms, the hybrid signature about 14 ms; measured,
/// design document section 8.1) and anyone who can open a connection can
/// ask for it, before proving anything. The node's runtime has four worker threads: without a bound,
/// four such connections at a time would occupy all of them. Waiting
/// handshakes queue here; the swarm's pending-inbound limit bounds the
/// queue and its upgrade timeout bounds the wait.
pub fn inbound_work_slots() -> usize {
    static SLOTS: OnceLock<usize> = OnceLock::new();
    *SLOTS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map(usize::from).unwrap_or(1);
        if cores < 4 { 1 } else { 2 }
    })
}

fn inbound_gate() -> &'static tokio::sync::Semaphore {
    static GATE: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Semaphore::new(inbound_work_slots()))
}

static INBOUND_WORK_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static INBOUND_WORK_PEAK: AtomicUsize = AtomicUsize::new(0);
static INBOUND_WORK_TOTAL: AtomicUsize = AtomicUsize::new(0);

/// The most inbound version 3 handshakes that were inside the gated section
/// at one time since the process started, and how many entered it in all
/// (tests; an operator metric later).
pub fn inbound_work_stats() -> (usize, usize) {
    (INBOUND_WORK_PEAK.load(Ordering::SeqCst), INBOUND_WORK_TOTAL.load(Ordering::SeqCst))
}

/// Marks one handshake as inside the gated section until dropped.
struct ActiveWork;

impl ActiveWork {
    fn enter() -> Self {
        let now = INBOUND_WORK_ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
        INBOUND_WORK_PEAK.fetch_max(now, Ordering::SeqCst);
        INBOUND_WORK_TOTAL.fetch_add(1, Ordering::SeqCst);
        ActiveWork
    }
}

impl Drop for ActiveWork {
    fn drop(&mut self) {
        INBOUND_WORK_ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

// ── Wire I/O ────────────────────────────────────────────────────────────────

async fn write_msg<S: AsyncWrite + Unpin, T: Serialize>(s: &mut S, msg: &T, max: u32) -> Result<(), PqUpgradeError> {
    let bytes = bincode::serde::encode_to_vec(msg, bincode::config::standard())
        .map_err(|e| PqUpgradeError::Serialize(e.to_string()))?;
    if bytes.len() > max as usize {
        return Err(too_large(bytes.len(), max));
    }
    s.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    s.write_all(&bytes).await?;
    s.flush().await?;
    Ok(())
}

/// Read one frame whose body is at most `max` bytes: the announced length is
/// checked before anything is allocated or read.
async fn read_frame<S: AsyncRead + Unpin>(s: &mut S, max: u32) -> Result<Vec<u8>, PqUpgradeError> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len);
    if len > max {
        return Err(PqUpgradeError::MessageTooLarge { got: len, max });
    }
    let mut body = vec![0u8; len as usize];
    s.read_exact(&mut body).await?;
    Ok(body)
}

// ── Initiator (dialer) ──────────────────────────────────────────────────────

pub(super) async fn initiate<T>(cfg: PqConfig, mut socket: T) -> Result<(PeerId, KyberStream<T>), PqUpgradeError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let offered = cfg.versions().offered();
    let (mlkem_pk, mlkem_sk) = mlkem_keypair();
    let (hqc_pk, hqc_sk) = hqc_keypair();
    let (x_sk, x_pk) = x25519_ephemeral();
    let mut nonce = [0u8; NONCE_SIZE];
    rand::rng().fill_bytes(&mut nonce);
    let init = InitV3 {
        version: PQ_HANDSHAKE_VERSION_3,
        offered: offered.clone(),
        mlkem_pk,
        hqc_pk,
        x25519_pk: x_pk,
        ed_pk: cfg.keypair().public().encode_protobuf(),
        pq_pk: cfg.pq().public_key().to_vec(),
        nonce,
    };
    let th_i = th_init(cfg.protocol_id_v3(), &init);
    write_msg(&mut socket, &init, INIT_V3_MAX_SIZE).await?;

    // Everything that needs no secret first; the two decapsulations run only
    // for a responder whose signatures over the whole transcript verify.
    let (resp, peer_ed) = parse_resp(&read_frame(&mut socket, RESP_V3_MAX_SIZE).await?)?;
    check_versions(&offered, &resp.offered, PQ_HANDSHAKE_VERSION_3)?;
    let peer_id = peer_ed.to_peer_id();
    if peer_id == cfg.keypair().public().to_peer_id() {
        return Err(PqUpgradeError::SelfConnection);
    }
    let th_r = th_resp(&th_i, &resp);
    if !verify_both(&peer_ed, &resp.pq_pk, &signed_message(SIG_CONTEXT_RESPONDER, &th_r), &resp.ed_sig, &resp.pq_sig) {
        return Err(PqUpgradeError::BadResponderSignature);
    }
    cfg.pins().check_and_pin(&peer_id, fingerprint(&resp.pq_pk)).map_err(PqUpgradeError::Pin)?;

    let ss_x = x25519_shared(&x_sk, &resp.x25519_pk)?;
    let ss_m = mlkem_decapsulate(&mlkem_sk, &resp.mlkem_ct).ok_or(PqUpgradeError::BadKemCt)?;
    drop(mlkem_sk); // CRY-4: each ephemeral key is wiped as soon as it is used
    let ss_h = hqc_decapsulate(&hqc_sk, &resp.hqc_ct).ok_or(PqUpgradeError::BadHqcCt)?;
    drop(hqc_sk);

    let (ed_sig, pq_sig) = sign_both(&cfg, &signed_message(SIG_CONTEXT_INITIATOR, &th_finish(&th_r)))?;
    write_msg(&mut socket, &Finish { ed_sig, pq_sig }, FINISH_V3_MAX_SIZE).await?;

    let ikm = input_keying_material(&ss_m, &ss_x, &ss_h);
    let (k_i2r, k_r2i) = derive_keys(&ikm, &th_r);
    Ok((peer_id, KyberStream::new(socket, TxStream::from_owned_key(k_i2r), RxStream::from_owned_key(k_r2i))))
}

// ── Responder (listener) ────────────────────────────────────────────────────

pub(super) async fn respond<T>(cfg: PqConfig, mut socket: T) -> Result<(PeerId, KyberStream<T>), PqUpgradeError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Cheap refusals first: nothing below `parse_init` and the X25519 check
    // costs more than a hash until the gate.
    let (init, peer_ed) = parse_init(&read_frame(&mut socket, INIT_V3_MAX_SIZE).await?)?;
    let offered = cfg.versions().offered();
    check_versions(&offered, &init.offered, PQ_HANDSHAKE_VERSION_3)?;
    let peer_id = peer_ed.to_peer_id();
    if peer_id == cfg.keypair().public().to_peer_id() {
        return Err(PqUpgradeError::SelfConnection);
    }
    let th_i = th_init(cfg.protocol_id_v3(), &init);
    let (x_sk, x_pk) = x25519_ephemeral();
    let ss_x = x25519_shared(&x_sk, &init.x25519_pk)?;
    drop(x_sk);
    let mut nonce = [0u8; NONCE_SIZE];
    rand::rng().fill_bytes(&mut nonce);

    // The expensive part an unauthenticated peer can ask for: bounded.
    let (ss_m, ss_h, resp, th_r) = {
        let _slot = inbound_gate()
            .acquire()
            .await
            .map_err(|_| PqUpgradeError::Io(std::io::Error::other("inbound handshake gate closed")))?;
        let _active = ActiveWork::enter();
        let (ss_m, mlkem_ct) = mlkem_encapsulate(&init.mlkem_pk).ok_or(PqUpgradeError::BadKemPk)?;
        let (ss_h, hqc_ct) = hqc_encapsulate(&init.hqc_pk).ok_or(PqUpgradeError::BadHqcPk)?;
        let mut resp = RespV3 {
            version: PQ_HANDSHAKE_VERSION_3,
            offered,
            mlkem_ct,
            hqc_ct,
            x25519_pk: x_pk,
            ed_pk: cfg.keypair().public().encode_protobuf(),
            pq_pk: cfg.pq().public_key().to_vec(),
            nonce,
            ed_sig: Vec::new(),
            pq_sig: Vec::new(),
        };
        let th_r = th_resp(&th_i, &resp);
        let (ed_sig, pq_sig) = sign_both(&cfg, &signed_message(SIG_CONTEXT_RESPONDER, &th_r))?;
        resp.ed_sig = ed_sig;
        resp.pq_sig = pq_sig;
        (ss_m, ss_h, resp, th_r)
    };
    write_msg(&mut socket, &resp, RESP_V3_MAX_SIZE).await?;

    // The initiator is accepted only after it signs the FULL transcript.
    let fin = parse_finish(&read_frame(&mut socket, FINISH_V3_MAX_SIZE).await?)?;
    if !verify_both(&peer_ed, &init.pq_pk, &signed_message(SIG_CONTEXT_INITIATOR, &th_finish(&th_r)), &fin.ed_sig, &fin.pq_sig) {
        return Err(PqUpgradeError::BadInitiatorSignature);
    }
    cfg.pins().check_and_pin(&peer_id, fingerprint(&init.pq_pk)).map_err(PqUpgradeError::Pin)?;

    let ikm = input_keying_material(&ss_m, &ss_x, &ss_h);
    let (k_i2r, k_r2i) = derive_keys(&ikm, &th_r);
    Ok((peer_id, KyberStream::new(socket, TxStream::from_owned_key(k_r2i), RxStream::from_owned_key(k_i2r))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::{Sha3_256, Shake256};

    /// The vectors of the independent Python reference
    /// (`reference/p2p_handshake_v3.py`, standard library only).
    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../reference/p2p_handshake_v3_vectors.json")).expect("vectors parse")
    }

    fn text<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
        v[key].as_str().unwrap_or_else(|| panic!("{key} is a string"))
    }

    fn bytes(v: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(text(v, key)).unwrap_or_else(|_| panic!("{key} is hexadecimal"))
    }

    fn number(v: &serde_json::Value, key: &str) -> usize {
        v[key].as_u64().unwrap_or_else(|| panic!("{key} is a number")) as usize
    }

    /// The vectors' inputs: `SHAKE-256("GNB-P2P-PQ-v3 test vector <case>/<field>")[..len]`.
    fn filler(case: usize, field: &str, len: usize) -> Vec<u8> {
        let mut xof = Shake256::default();
        xof.update(format!("GNB-P2P-PQ-v3 test vector {case}/{field}").as_bytes());
        let mut out = vec![0u8; len];
        xof.finalize_xof().read(&mut out);
        out
    }

    fn filler32(case: usize, field: &str) -> [u8; 32] {
        filler(case, field, 32).try_into().unwrap()
    }

    fn sha3_256_hex(data: &[u8]) -> String {
        hex::encode(<Sha3_256 as Digest>::digest(data))
    }

    fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(msg, bincode::config::standard()).unwrap()
    }

    fn vector_messages(case: usize, c: &serde_json::Value) -> (InitV3, RespV3, Finish) {
        let ed_pk = |who: &str| [&[0x08, 0x01, 0x12, 0x20][..], &filler(case, &format!("{who}.ed_pk"), 32)].concat();
        let pq_pk = |who: &str| [&[0xB1, 0x0C, 0x01, 0x00][..], &filler(case, &format!("{who}.pq_pk"), PQ_PK_SIZE - 4)].concat();
        let init = InitV3 {
            version: PQ_HANDSHAKE_VERSION_3,
            offered: bytes(c, "offered_initiator"),
            mlkem_pk: filler(case, "init.mlkem_pk", MLKEM1024_PK_SIZE),
            hqc_pk: filler(case, "init.hqc_pk", HQC256_PK_SIZE),
            x25519_pk: filler32(case, "init.x25519_pk"),
            ed_pk: ed_pk("init"),
            pq_pk: pq_pk("init"),
            nonce: filler32(case, "init.nonce"),
        };
        let resp = RespV3 {
            version: PQ_HANDSHAKE_VERSION_3,
            offered: bytes(c, "offered_responder"),
            mlkem_ct: filler(case, "resp.mlkem_ct", MLKEM1024_CT_SIZE),
            hqc_ct: filler(case, "resp.hqc_ct", HQC256_CT_SIZE),
            x25519_pk: filler32(case, "resp.x25519_pk"),
            ed_pk: ed_pk("resp"),
            pq_pk: pq_pk("resp"),
            nonce: filler32(case, "resp.nonce"),
            ed_sig: filler(case, "resp.ed_sig", ED25519_SIG_SIZE),
            pq_sig: filler(case, "resp.pq_sig", number(c, "responder_pq_sig_len")),
        };
        let fin = Finish {
            ed_sig: filler(case, "finish.ed_sig", ED25519_SIG_SIZE),
            pq_sig: filler(case, "finish.pq_sig", number(c, "finish_pq_sig_len")),
        };
        (init, resp, fin)
    }

    /// Handshake vectors: for every case of the Python reference the Rust
    /// code produces the same message bytes (the wire layout), the same
    /// three transcript hashes, the same two signed messages and the same
    /// two session keys. Neither side generated the other's values.
    #[test]
    fn vectors_encoding_transcript_and_key_schedule_match_the_python_reference() {
        let v = vectors();
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let case = number(c, "case");
            let e = &c["expected"];
            let (init, resp, fin) = vector_messages(case, c);

            // Wire layout.
            let (init_body, resp_body, fin_body) = (encode(&init), encode(&resp), encode(&fin));
            assert_eq!(init_body.len(), number(e, "init_body_len"), "case {case}");
            assert_eq!(hex::encode(&init_body[..8]), text(e, "init_body_prefix"), "case {case}");
            assert_eq!(sha3_256_hex(&init_body), text(e, "init_body_sha3_256"), "case {case}: Init bytes");
            assert_eq!(resp_body.len(), number(e, "resp_body_len"), "case {case}");
            assert_eq!(sha3_256_hex(&resp_body), text(e, "resp_body_sha3_256"), "case {case}: Resp bytes");
            assert_eq!(fin_body.len(), number(e, "finish_body_len"), "case {case}");
            assert_eq!(sha3_256_hex(&fin_body), text(e, "finish_body_sha3_256"), "case {case}: Finish bytes");
            // ... and each is its own canonical encoding.
            assert_eq!(decode_canonical::<InitV3>(&init_body).unwrap(), init);
            assert_eq!(decode_canonical::<RespV3>(&resp_body).unwrap(), resp);
            assert_eq!(decode_canonical::<Finish>(&fin_body).unwrap().pq_sig, fin.pq_sig);

            // Transcript.
            let th_i = th_init(text(c, "protocol_id"), &init);
            let th_r = th_resp(&th_i, &resp);
            let th_f = th_finish(&th_r);
            assert_eq!(hex::encode(th_i), text(e, "th_i"), "case {case}");
            assert_eq!(hex::encode(th_r), text(e, "th_r"), "case {case}");
            assert_eq!(hex::encode(th_f), text(e, "th_f"), "case {case}");
            assert_eq!(hex::encode(signed_message(SIG_CONTEXT_RESPONDER, &th_r)), text(e, "responder_signed_message"));
            assert_eq!(hex::encode(signed_message(SIG_CONTEXT_INITIATOR, &th_f)), text(e, "initiator_signed_message"));

            // Key schedule.
            let ikm = input_keying_material(
                &SecretBytes::from_slice(&filler(case, "ss_mlkem", SS_MLKEM_SIZE)),
                &SecretBytes::from_slice(&filler(case, "ss_x25519", SS_X25519_SIZE)),
                &SecretBytes::from_slice(&filler(case, "ss_hqc", SS_HQC_SIZE)),
            );
            assert_eq!(sha3_256_hex(&ikm), text(e, "ikm_sha3_256"), "case {case}: order of the three secrets");
            let (k_i2r, k_r2i) = derive_keys(&ikm, &th_r);
            assert_eq!(hex::encode(k_i2r.as_slice()), text(e, "k_i2r"), "case {case}");
            assert_eq!(hex::encode(k_r2i.as_slice()), text(e, "k_r2i"), "case {case}");
        }
        // The largest case has every variable field at its maximum: the
        // three size limits are exact, not estimates.
        let e = &cases[2]["expected"];
        assert_eq!(number(e, "init_body_len"), INIT_V3_MAX_SIZE as usize);
        assert_eq!(number(e, "resp_body_len"), RESP_V3_MAX_SIZE as usize);
        assert_eq!(number(e, "finish_body_len"), FINISH_V3_MAX_SIZE as usize);
    }

    /// Every constant of the version (names, labels, signature contexts,
    /// sizes, limits) is the one the reference states.
    #[test]
    fn vectors_constants_and_sizes_match_the_python_reference() {
        let v = vectors();
        assert_eq!(number(&v, "version"), PQ_HANDSHAKE_VERSION_3 as usize);
        assert_eq!(text(&v, "suite"), SUITE);
        assert_eq!(text(&v, "domain").as_bytes(), DOMAIN);
        assert_eq!(DOMAIN, format!("GNB-P2P-PQ-v3 {SUITE}").as_bytes(), "the transcript names the suite");
        assert!(SUITE.contains("HQC-256-R4-2023-04-30"), "the suite names the HQC revision");
        assert_eq!(gnb_secret::pq::HQC256_REVISION, "hqc-submission_2023-04-30");
        assert_eq!(text(&v, "label_i2r").as_bytes(), LABEL_I2R);
        assert_eq!(text(&v, "label_r2i").as_bytes(), LABEL_R2I);
        assert_eq!(bytes(&v, "context_responder_hex"), SIG_CONTEXT_RESPONDER);
        assert_eq!(bytes(&v, "context_initiator_hex"), SIG_CONTEXT_INITIATOR);
        // Neither context is a prefix of the other, and neither message can
        // be a version 2 signed message (those are 32 bytes long).
        assert_eq!(SIG_CONTEXT_RESPONDER.len(), SIG_CONTEXT_INITIATOR.len());
        assert_ne!(SIG_CONTEXT_RESPONDER, SIG_CONTEXT_INITIATOR);
        assert_eq!(signed_message(SIG_CONTEXT_RESPONDER, &[0; 64]).len(), 34 + 64);

        let s = &v["sizes"];
        let expected = [
            ("mlkem1024_public_key", MLKEM1024_PK_SIZE),
            ("mlkem1024_ciphertext", MLKEM1024_CT_SIZE),
            ("mlkem1024_shared_secret", SS_MLKEM_SIZE),
            ("hqc256_public_key", HQC256_PK_SIZE),
            ("hqc256_ciphertext", HQC256_CT_SIZE),
            ("hqc256_shared_secret", SS_HQC_SIZE),
            ("ed25519_public_key_protobuf", ED25519_PK_PROTOBUF_SIZE),
            ("ed25519_signature", ED25519_SIG_SIZE),
            ("pq_public_key", PQ_PK_SIZE),
            ("pq_signature_max", PQ_SIG_MAX_SIZE),
            ("init_body_max", INIT_V3_MAX_SIZE as usize),
            ("resp_body_max", RESP_V3_MAX_SIZE as usize),
            ("finish_body_max", FINISH_V3_MAX_SIZE as usize),
            ("v2_handshake_frame_cap", crate::transport::upgrade::MAX_HANDSHAKE_MSG_SIZE as usize),
        ];
        assert_eq!(s.as_object().unwrap().len(), expected.len());
        for (key, value) in expected {
            assert_eq!(number(s, key), value, "{key}");
        }
        assert_eq!((INIT_V3_MAX_SIZE, RESP_V3_MAX_SIZE, FINISH_V3_MAX_SIZE), (12_682, 24_701, 4_843));
        assert_eq!(PQ_SIG_MAX_SIZE, crypto::max_signature_len(), "the largest signature of the identity suite");
        assert_eq!(IKM_SIZE, 128);
    }

    /// The no-downgrade rule gives the reference's verdict on every case of
    /// its table: the running version must be the highest one both lists
    /// hold. Version 4 does not exist; the cases with it show what the rule
    /// does on the day it does.
    #[test]
    fn vectors_version_rule_matches_the_python_reference() {
        let v = vectors();
        let table = v["version_rule"].as_array().unwrap();
        assert!(table.len() >= 20);
        let (mut ok, mut downgrade, mut bad) = (0, 0, 0);
        for row in table {
            let (own, peer, running) = (bytes(row, "own"), bytes(row, "peer"), number(row, "running") as u8);
            let got = match check_versions(&own, &peer, running) {
                Ok(()) => "ok".to_string(),
                Err(PqUpgradeError::Downgrade { running: r, common }) => {
                    assert_eq!(r, running);
                    format!("downgrade:{common}")
                }
                Err(PqUpgradeError::BadVersionList) => "bad-list".to_string(),
                Err(e) => panic!("unexpected error {e}"),
            };
            assert_eq!(got, text(row, "result"), "own {own:?} peer {peer:?} running {running}");
            match got.as_str() {
                "ok" => ok += 1,
                "bad-list" => bad += 1,
                _ => downgrade += 1,
            }
        }
        assert!(ok >= 5 && downgrade >= 3 && bad >= 5, "the table exercises every verdict");
    }

    #[test]
    fn offered_lists_have_one_encoding() {
        assert!(offered_list_is_canonical(&[3]));
        assert!(offered_list_is_canonical(&[3, 2]));
        assert!(offered_list_is_canonical(&[255, 3, 2, 0]));
        assert!(offered_list_is_canonical(&[9, 8, 7, 6, 5, 4, 3, 2]));
        assert!(!offered_list_is_canonical(&[]), "empty");
        assert!(!offered_list_is_canonical(&[2, 3]), "ascending");
        assert!(!offered_list_is_canonical(&[3, 3]), "duplicate");
        assert!(!offered_list_is_canonical(&[3, 2, 2]), "duplicate");
        assert!(!offered_list_is_canonical(&[10, 9, 8, 7, 6, 5, 4, 3, 2]), "more than MAX_OFFERED_VERSIONS");
        // What this build offers is canonical, for every setting.
        use crate::transport::upgrade::HandshakeVersions as V;
        for v in [V::V2_ONLY, V::V2_AND_V3, V::V3_ONLY] {
            assert!(offered_list_is_canonical(&v.offered()), "{v:?}");
        }
        assert_eq!(V::V2_AND_V3.offered(), [3, 2]);
        assert_eq!(V::V3_ONLY.offered(), [3]);
    }

    /// X25519 as shipped (`x25519-dalek`) gives the shared secret of RFC
    /// 7748 section 6.1 in both directions, through the function the
    /// handshake uses.
    #[test]
    fn x25519_matches_rfc_7748() {
        let v = vectors();
        let k = &v["x25519_rfc7748"];
        let key = |name: &str| -> [u8; 32] { bytes(k, name).try_into().unwrap() };
        let (a, b) = (x25519_dalek::StaticSecret::from(key("alice_private")), x25519_dalek::StaticSecret::from(key("bob_private")));
        assert_eq!(x25519_dalek::PublicKey::from(&a).to_bytes(), key("alice_public"));
        assert_eq!(x25519_dalek::PublicKey::from(&b).to_bytes(), key("bob_public"));
        assert_eq!(&x25519_shared(&a, &key("bob_public")).unwrap()[..], key("shared_secret"));
        assert_eq!(&x25519_shared(&b, &key("alice_public")).unwrap()[..], key("shared_secret"));
    }

    /// Every point of small order (and each of its other encodings) is
    /// refused: the shared secret would be all zero whatever the scalar.
    #[test]
    fn x25519_low_order_points_are_refused() {
        let v = vectors();
        let points = v["x25519_low_order_points"].as_array().unwrap();
        assert_eq!(points.len(), 7);
        let (sk, _) = x25519_ephemeral();
        for p in points {
            let point: [u8; 32] = hex::decode(p.as_str().unwrap()).unwrap().try_into().unwrap();
            assert!(matches!(x25519_shared(&sk, &point), Err(PqUpgradeError::WeakX25519)), "{p}");
            // The same point with the unused top bit set is the same point.
            let mut high = point;
            high[31] |= 0x80;
            assert!(matches!(x25519_shared(&sk, &high), Err(PqUpgradeError::WeakX25519)), "{p} with bit 255");
        }
    }

    /// Each of the three shared secrets and the transcript decide both keys:
    /// one changed bit in any of them changes both, the two directions
    /// differ, and the three secrets are not interchangeable.
    #[test]
    fn key_schedule_depends_on_every_secret_and_on_the_transcript() {
        let (m, x, h) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 64]);
        let th = [0x44u8; 64];
        let keys = |m: &[u8], x: &[u8], h: &[u8], th: &[u8; 64]| {
            let ikm = input_keying_material(&SecretBytes::from_slice(m), &SecretBytes::from_slice(x), &SecretBytes::from_slice(h));
            let (a, b) = derive_keys(&ikm, th);
            (*a, *b)
        };
        let base = keys(&m, &x, &h, &th);
        assert_ne!(base.0, base.1, "one key per direction");
        let mut seen = vec![base.0, base.1];
        let flip = |v: &[u8], at: usize| {
            let mut v = v.to_vec();
            v[at] ^= 0x01;
            v
        };
        let mut th2 = th;
        th2[63] ^= 0x01;
        for (name, other) in [
            ("ML-KEM secret", keys(&flip(&m, 0), &x, &h, &th)),
            ("X25519 secret", keys(&m, &flip(&x, 31), &h, &th)),
            ("HQC secret, first half", keys(&m, &x, &flip(&h, 0), &th)),
            ("HQC secret, second half", keys(&m, &x, &flip(&h, 63), &th)),
            ("transcript", keys(&m, &x, &h, &th2)),
            ("ML-KEM and X25519 secrets swapped", keys(&x, &m, &h, &th)),
        ] {
            assert!(!seen.contains(&other.0) && !seen.contains(&other.1), "{name} must change both keys");
            seen.extend([other.0, other.1]);
        }
    }

    #[test]
    fn derived_keys_require_drop_cleanup() {
        fn needs_drop<T>(_: &T) -> bool {
            std::mem::needs_drop::<T>()
        }
        let ikm = SecretBytes::zeroed(IKM_SIZE);
        let (i2r, r2i) = derive_keys(&ikm, &[0u8; 64]);
        assert!(needs_drop(&i2r) && needs_drop(&r2i), "both derived keys need cleaning owners");
        assert!(needs_drop(&ikm), "the input keying material is wiped on drop");
    }

    /// CRY-4 for version 3: the ephemeral ML-KEM-1024 and HQC-256 keys and
    /// every shared secret live in `SecretBytes`; both sides agree; and no
    /// copy of a secret is left in the dead stack frames of the C code or of
    /// the key schedule (read back with the test-only probe after each
    /// call).
    #[test]
    fn v3_secrets_live_in_secret_memory_and_leave_no_stack_residue() {
        use gnb_secret::test_support::{dead_stack_below_caller, residue};
        // ML-KEM-1024 decapsulation key: dk_pke (1,536 bytes) and the
        // implicit-rejection seed z (last 32); ek and H(ek) are public.
        fn mlkem_secret_parts(sk: &[u8]) -> [&[u8]; 2] {
            [&sk[..1536], &sk[sk.len() - 32..]]
        }
        // HQC-256 secret key: the seed of (x, y) (40 bytes) and sigma (32);
        // the rest is the public key.
        fn hqc_secret_parts(sk: &[u8]) -> [&[u8]; 2] {
            [&sk[..40], &sk[40..72]]
        }

        gnb_secret::scrub_stack();
        let (m_pk, m_sk) = mlkem_keypair();
        let stack = dead_stack_below_caller();
        assert_eq!((m_pk.len(), m_sk.len()), (MLKEM1024_PK_SIZE, 3168));
        for part in mlkem_secret_parts(&m_sk) {
            assert!(residue(&stack, part).is_empty(), "mlkem_keypair left its key on the stack");
        }
        gnb_secret::scrub_stack();
        let (ss_m_r, m_ct) = mlkem_encapsulate(&m_pk).unwrap();
        let stack = dead_stack_below_caller();
        assert!(residue(&stack, &ss_m_r).is_empty(), "mlkem_encapsulate left the shared secret on the stack");
        gnb_secret::scrub_stack();
        let ss_m_i = mlkem_decapsulate(&m_sk, &m_ct).unwrap();
        let stack = dead_stack_below_caller();
        assert_eq!(ss_m_i, ss_m_r, "both sides derive one ML-KEM secret");
        assert!(residue(&stack, &ss_m_i).is_empty(), "mlkem_decapsulate left the shared secret on the stack");
        for part in mlkem_secret_parts(&m_sk) {
            assert!(residue(&stack, part).is_empty(), "mlkem_decapsulate left the key on the stack");
        }

        gnb_secret::scrub_stack();
        let (h_pk, h_sk) = hqc_keypair();
        let stack = dead_stack_below_caller();
        assert_eq!((h_pk.len(), h_sk.len()), (HQC256_PK_SIZE, 7317));
        assert_eq!(&h_sk[72..], &h_pk[..], "the public key is the tail of the secret key");
        for part in hqc_secret_parts(&h_sk) {
            assert!(residue(&stack, part).is_empty(), "hqc_keypair left its key on the stack");
        }
        gnb_secret::scrub_stack();
        let (ss_h_r, h_ct) = hqc_encapsulate(&h_pk).unwrap();
        let stack = dead_stack_below_caller();
        assert_eq!(h_ct.len(), HQC256_CT_SIZE);
        assert!(residue(&stack, &ss_h_r).is_empty(), "hqc_encapsulate left the shared secret on the stack");
        gnb_secret::scrub_stack();
        let ss_h_i = hqc_decapsulate(&h_sk, &h_ct).unwrap();
        let stack = dead_stack_below_caller();
        assert_eq!(ss_h_i, ss_h_r, "both sides derive one HQC secret");
        assert!(residue(&stack, &ss_h_i).is_empty(), "hqc_decapsulate left the shared secret on the stack");
        for part in hqc_secret_parts(&h_sk) {
            assert!(residue(&stack, part).is_empty(), "hqc_decapsulate left the key on the stack");
        }

        let (x_i, x_i_pk) = x25519_ephemeral();
        let (x_r, x_r_pk) = x25519_ephemeral();
        gnb_secret::scrub_stack();
        let ss_x_i = x25519_shared(&x_i, &x_r_pk).unwrap();
        let stack = dead_stack_below_caller();
        assert_eq!(ss_x_i, x25519_shared(&x_r, &x_i_pk).unwrap(), "both sides derive one X25519 secret");
        assert!(residue(&stack, &ss_x_i).is_empty(), "x25519_shared left the shared secret on the stack");

        let th_r = [0x5Au8; 64];
        gnb_secret::scrub_stack();
        let ikm = input_keying_material(&ss_m_i, &ss_x_i, &ss_h_i);
        let (k_i2r, k_r2i) = derive_keys(&ikm, &th_r);
        let stack = dead_stack_below_caller();
        assert!(residue(&stack, &ikm).is_empty(), "the key schedule left input keying material on the stack");
        assert_ne!(k_i2r.as_slice(), k_r2i.as_slice());

        // Wrong sizes and encodings are refusals, never panics.
        assert!(mlkem_encapsulate(&m_pk[1..]).is_none(), "wrong-size ML-KEM key");
        assert!(mlkem_decapsulate(&m_sk, &m_ct[1..]).is_none(), "wrong-size ML-KEM ciphertext");
        assert!(hqc_encapsulate(&h_pk[1..]).is_none(), "wrong-size HQC key");
        assert!(hqc_decapsulate(&h_sk, &h_ct[1..]).is_none(), "wrong-size HQC ciphertext");
        // A changed HQC ciphertext is REFUSED (explicit rejection): no
        // secret comes out, so none can reach the key schedule.
        let mut bad = h_ct.clone();
        bad[100] ^= 0x01;
        assert!(hqc_decapsulate(&h_sk, &bad).is_none(), "a changed HQC ciphertext must not decapsulate");
        let mut bad = h_ct.clone();
        *bad.last_mut().unwrap() ^= 0x01; // the salt
        assert!(hqc_decapsulate(&h_sk, &bad).is_none(), "a changed HQC salt must not decapsulate");
    }

    /// The gate admits one or two handshakes at a time, never more and never
    /// none.
    #[test]
    fn inbound_work_slots_is_one_or_two() {
        let slots = inbound_work_slots();
        let cores = std::thread::available_parallelism().map(usize::from).unwrap_or(1);
        assert_eq!(slots, if cores < 4 { 1 } else { 2 });
        assert!(inbound_gate().available_permits() <= slots);
    }
}
