//! Shared helpers of the handshake version tests (`p2p_handshake_v3.rs`,
//! `p2p_handshake_negotiation.rs`): an in-memory duplex, and two peers
//! written here from the documents, not from the production code.
//!
//! * [`old`]: a **frozen version 2 peer**, the handshake of every release
//!   before version 3 (transcript, key schedule and message order copied
//!   from `transport/upgrade.rs` at commit 2f26548, against public APIs
//!   only). It knows nothing about version 3: random 32-byte nonces, no
//!   downgrade check. What the upgraded code does with a node that has not
//!   upgraded is tested against it.
//! * [`reference`]: an **independent version 3 peer** written from
//!   `docs/DESIGN-p2p-handshake-v-next.md`: its own transcript (SHA3-512),
//!   its own key schedule (HKDF-SHA-512), the KEMs called directly. A
//!   session between it and the production code carries data in both
//!   directions only if the two implementations agree on every byte of the
//!   transcript and on both keys. It also builds the crafted messages of
//!   the refusal tests.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use gnb::transport::identity::{PeerPins, PqIdentity};
use gnb::transport::stream::KyberStream;
use gnb::transport::upgrade::{HandshakeVersions, PqConfig, PqUpgradeError};
use libp2p::identity;
use libp2p::PeerId;

// ── In-memory duplex ─────────────────────────────────────────────────────────

type Queue = Arc<Mutex<VecDeque<u8>>>;

/// One end of an in-memory full-duplex pipe. Dropping an end closes it: the
/// other end then reads EOF, like a TCP socket. An optional hook sees (and
/// may change) every byte this end writes, with its offset in the stream.
pub struct PipeEnd {
    incoming: Queue,
    outgoing: Queue,
    in_closed: Arc<AtomicBool>,
    out_closed: Arc<AtomicBool>,
    written: usize,
    tamper: Option<Box<dyn FnMut(usize, &mut u8) + Send>>,
    /// Every byte this end wrote (after tampering), for size measurements.
    pub tap: Arc<Mutex<Vec<u8>>>,
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        self.out_closed.store(true, Ordering::SeqCst);
    }
}

impl AsyncRead for PipeEnd {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>> {
        let mut q = self.incoming.lock().unwrap();
        if q.is_empty() {
            if self.in_closed.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(0));
            }
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = q.len().min(buf.len());
        for b in buf.iter_mut().take(n) {
            *b = q.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for PipeEnd {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let mut out = buf.to_vec();
        if let Some(f) = this.tamper.as_mut() {
            for (i, b) in out.iter_mut().enumerate() {
                f(this.written + i, b);
            }
        }
        this.written += out.len();
        this.tap.lock().unwrap().extend_from_slice(&out);
        this.outgoing.lock().unwrap().extend(out);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl PipeEnd {
    /// Change every byte this end writes through `f(offset, byte)`.
    pub fn tampering(mut self, f: impl FnMut(usize, &mut u8) + Send + 'static) -> Self {
        self.tamper = Some(Box::new(f));
        self
    }

    /// Flip the lowest bit of the byte at `offset` of what this end writes.
    pub fn flipping(self, offset: usize) -> Self {
        self.tampering(move |at, b| {
            if at == offset {
                *b ^= 0x01;
            }
        })
    }
}

/// A connected pair of pipe ends.
pub fn duplex() -> (PipeEnd, PipeEnd) {
    let (a_to_b, b_to_a): (Queue, Queue) = Default::default();
    let (a_closed, b_closed) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    (
        PipeEnd {
            incoming: b_to_a.clone(),
            outgoing: a_to_b.clone(),
            in_closed: b_closed.clone(),
            out_closed: a_closed.clone(),
            written: 0,
            tamper: None,
            tap: Default::default(),
        },
        PipeEnd {
            incoming: a_to_b,
            outgoing: b_to_a,
            in_closed: a_closed,
            out_closed: b_closed,
            written: 0,
            tamper: None,
            tap: Default::default(),
        },
    )
}

// ── Nodes ────────────────────────────────────────────────────────────────────

/// The protocol ids the tests negotiate (GnB's).
pub const V2_ID: &str = "/gnb/pq/2.0.0";
pub const V3_ID: &str = "/gnb/pq/3.0.0";

/// A node's two identities, its pins, and a production upgrade.
pub struct Node {
    pub kp: identity::Keypair,
    pub peer_id: PeerId,
    pub pq: Arc<PqIdentity>,
    pub pins: Arc<PeerPins>,
    pub cfg: PqConfig,
}

/// A fresh node offering `versions`.
pub fn node(versions: HandshakeVersions) -> Node {
    let kp = identity::Keypair::generate_ed25519();
    let pq = Arc::new(PqIdentity::generate().expect("pq identity"));
    node_with(kp, pq, versions)
}

/// A node with given identities offering `versions`.
pub fn node_with(kp: identity::Keypair, pq: Arc<PqIdentity>, versions: HandshakeVersions) -> Node {
    let pins = Arc::new(PeerPins::in_memory());
    let cfg = PqConfig::new(&kp, pq.clone(), pins.clone()).with_handshake_versions(V3_ID, versions);
    Node { peer_id: kp.public().to_peer_id(), kp, pq, pins, cfg }
}

/// The same identities and pins, offering other versions (a node whose
/// operator changed the setting, or the same node seen before and after an
/// upgrade).
pub fn reconfigured(n: &Node, versions: HandshakeVersions) -> Node {
    let cfg = PqConfig::new(&n.kp, n.pq.clone(), n.pins.clone()).with_handshake_versions(V3_ID, versions);
    Node { kp: n.kp.clone(), peer_id: n.peer_id, pq: n.pq.clone(), pins: n.pins.clone(), cfg }
}

pub type Session<S> = Result<(PeerId, KyberStream<S>), PqUpgradeError>;

/// `ping` from `a` reaches `b` and `pong` comes back: both directions of the
/// session work, so both sides derived the same two keys.
pub async fn exchange<A, B>(a: &mut KyberStream<A>, b: &mut KyberStream<B>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    a.write_all(b"ping across the session").await.unwrap();
    a.flush().await.unwrap();
    let mut buf = [0u8; 23];
    b.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping across the session");
    b.write_all(b"pong").await.unwrap();
    b.flush().await.unwrap();
    let mut buf = [0u8; 4];
    a.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
}

// ── Framing ──────────────────────────────────────────────────────────────────

/// One handshake frame the way the protocol writes it: u32 BE length, then
/// the bincode (standard configuration) body.
pub fn frame<T: serde::Serialize>(msg: &T) -> Vec<u8> {
    frame_body(&bincode::serde::encode_to_vec(msg, bincode::config::standard()).unwrap())
}

pub fn frame_body(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

pub async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut body).await?;
    Ok(body)
}

pub fn decode<T: for<'de> serde::Deserialize<'de>>(body: &[u8]) -> T {
    let (msg, used) = bincode::serde::decode_from_slice(body, bincode::config::standard()).expect("decodes");
    assert_eq!(used, body.len(), "no trailing bytes");
    msg
}

/// Someone on the path between an initiator and a responder: relays the
/// three handshake frames (0 = Init, 1 = Resp, 2 = Finish) through
/// `rewrite(index, body) -> body` and then closes both sides. If a side
/// stops (it refused what it received), both sides are closed at once.
pub async fn man_in_the_middle(mut to_initiator: PipeEnd, mut to_responder: PipeEnd, mut rewrite: impl FnMut(usize, Vec<u8>) -> Vec<u8>) {
    for (index, from_initiator) in [(0usize, true), (1, false), (2, true)] {
        let (src, dst) = if from_initiator { (&mut to_initiator, &mut to_responder) } else { (&mut to_responder, &mut to_initiator) };
        let Ok(body) = read_frame(src).await else { return };
        if dst.write_all(&frame_body(&rewrite(index, body))).await.is_err() {
            return;
        }
    }
}

// ── The frozen version 2 peer ────────────────────────────────────────────────

pub mod old {
    use super::*;
    use gnb::transport::upgrade::{Finish, Init, Resp};
    use gnb::transport::{RxStream, TxStream};
    use hkdf::Hkdf;
    use sha2::Sha256;
    use sha3::{Digest, Sha3_256};

    const DOMAIN: &[u8] = b"GNB-P2P-PQ-v2";

    fn hash(label: &[u8], items: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        for item in [DOMAIN, label].iter().chain(items.iter()) {
            h.update((item.len() as u64).to_le_bytes());
            h.update(item);
        }
        h.finalize().into()
    }

    pub fn th_init(m: &Init) -> [u8; 32] {
        hash(b"init", &[&[m.version], &m.mlkem_pk, &m.x25519_pk, &m.ed_pk, &m.pq_pk, &m.nonce])
    }

    pub fn th_resp(th_i: &[u8; 32], m: &Resp) -> [u8; 32] {
        hash(b"resp", &[th_i, &m.mlkem_ct, &m.x25519_pk, &m.ed_pk, &m.pq_pk, &m.nonce])
    }

    pub fn th_finish(th_r: &[u8; 32]) -> [u8; 32] {
        hash(b"finish", &[th_r])
    }

    fn keys(ss_mlkem: &[u8], ss_x25519: &[u8; 32], th_r: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let ikm = [ss_mlkem, ss_x25519.as_slice()].concat();
        let hk = Hkdf::<Sha256>::new(Some(th_r), &ikm);
        let (mut i2r, mut r2i) = ([0u8; 32], [0u8; 32]);
        hk.expand(b"GNB-P2P-PQ-v2 i->r", &mut i2r).unwrap();
        hk.expand(b"GNB-P2P-PQ-v2 r->i", &mut r2i).unwrap();
        (i2r, r2i)
    }

    fn verify(peer_ed: &identity::PublicKey, pq_pk: &[u8], msg: &[u8; 32], ed_sig: &[u8], pq_sig: &[u8]) -> bool {
        peer_ed.verify(msg, ed_sig) & gnb::crypto::verify_enveloped_canonical(pq_pk, msg, pq_sig)
    }

    fn random32() -> [u8; 32] {
        use rand::RngCore;
        let mut n = [0u8; 32];
        rand::rng().fill_bytes(&mut n);
        n
    }

    /// The version 2 dialer of a release before version 3. `nonce`: `None`
    /// for the 32 random bytes such a node sends.
    pub async fn initiate<S>(n: &Node, socket: S, nonce: Option<[u8; 32]>) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        initiate_as(&n.kp, &n.pq, socket, nonce).await
    }

    pub async fn initiate_as<S>(kp: &identity::Keypair, pq_id: &PqIdentity, mut socket: S, nonce: Option<[u8; 32]>) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use gnb_secret::pq;
        let mut kem_pk = vec![0u8; pq::MLKEM768_PUBLIC_KEY_BYTES];
        let mut kem_sk = vec![0u8; pq::MLKEM768_SECRET_KEY_BYTES];
        pq::mlkem768_keypair(&mut kem_pk, &mut kem_sk).unwrap();
        let x_sk = x25519_dalek::StaticSecret::from(random32());
        let init = Init {
            version: 2,
            mlkem_pk: kem_pk,
            x25519_pk: x25519_dalek::PublicKey::from(&x_sk).to_bytes(),
            ed_pk: kp.public().encode_protobuf(),
            pq_pk: pq_id.public_key().to_vec(),
            nonce: nonce.unwrap_or_else(random32),
        };
        let th_i = th_init(&init);
        socket.write_all(&frame(&init)).await.map_err(|e| e.to_string())?;
        let resp: Resp = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Resp: {e}"))?);
        let peer_ed = identity::PublicKey::try_decode_protobuf(&resp.ed_pk).map_err(|e| e.to_string())?;
        let th_r = th_resp(&th_i, &resp);
        if !verify(&peer_ed, &resp.pq_pk, &th_r, &resp.ed_sig, &resp.pq_sig) {
            return Err("bad responder signature".into());
        }
        let mut ss_m = [0u8; 32];
        pq::mlkem768_decapsulate(&kem_sk, &resp.mlkem_ct, &mut ss_m).map_err(|e| e.to_string())?;
        let ss_x = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pk)).to_bytes();
        let th_f = th_finish(&th_r);
        let fin = Finish { ed_sig: kp.sign(&th_f).unwrap(), pq_sig: pq_id.sign(&th_f).unwrap() };
        socket.write_all(&frame(&fin)).await.map_err(|e| e.to_string())?;
        let (i2r, r2i) = keys(&ss_m, &ss_x, &th_r);
        Ok((peer_ed.to_peer_id(), KyberStream::new(socket, TxStream::new(i2r), RxStream::new(r2i))))
    }

    /// The version 2 listener of a release before version 3. `nonce`:
    /// `None` for the 32 random bytes such a node sends.
    pub async fn respond<S>(n: &Node, socket: S, nonce: Option<[u8; 32]>) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        respond_as(&n.kp, &n.pq, socket, nonce).await
    }

    pub async fn respond_as<S>(kp: &identity::Keypair, pq_id: &PqIdentity, mut socket: S, nonce: Option<[u8; 32]>) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use gnb_secret::pq;
        let init: Init = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Init: {e}"))?);
        if init.version != 2 {
            return Err(format!("unsupported handshake version {}", init.version));
        }
        let peer_ed = identity::PublicKey::try_decode_protobuf(&init.ed_pk).map_err(|e| e.to_string())?;
        let th_i = th_init(&init);
        let mut ct = vec![0u8; pq::MLKEM768_CIPHERTEXT_BYTES];
        let mut ss_m = [0u8; 32];
        pq::mlkem768_encapsulate(&init.mlkem_pk, &mut ct, &mut ss_m).map_err(|e| e.to_string())?;
        let x_sk = x25519_dalek::StaticSecret::from(random32());
        let ss_x = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(init.x25519_pk)).to_bytes();
        let mut resp = Resp {
            mlkem_ct: ct,
            x25519_pk: x25519_dalek::PublicKey::from(&x_sk).to_bytes(),
            ed_pk: kp.public().encode_protobuf(),
            pq_pk: pq_id.public_key().to_vec(),
            nonce: nonce.unwrap_or_else(random32),
            ed_sig: Vec::new(),
            pq_sig: Vec::new(),
        };
        let th_r = th_resp(&th_i, &resp);
        resp.ed_sig = kp.sign(&th_r).unwrap();
        resp.pq_sig = pq_id.sign(&th_r).unwrap();
        socket.write_all(&frame(&resp)).await.map_err(|e| e.to_string())?;
        let fin: Finish = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Finish: {e}"))?);
        if !verify(&peer_ed, &init.pq_pk, &th_finish(&th_r), &fin.ed_sig, &fin.pq_sig) {
            return Err("bad initiator signature".into());
        }
        let (i2r, r2i) = keys(&ss_m, &ss_x, &th_r);
        Ok((peer_ed.to_peer_id(), KyberStream::new(socket, TxStream::new(r2i), RxStream::new(i2r))))
    }
}

// ── The independent version 3 peer ───────────────────────────────────────────

pub mod reference {
    use super::*;
    use gnb::transport::handshake_v3::{InitV3, RespV3};
    use gnb::transport::upgrade::Finish;
    use gnb::transport::{RxStream, TxStream};
    use gnb_secret::pq;
    use hkdf::Hkdf;
    use sha2::Sha512;
    use sha3::{Digest, Sha3_512};

    // Every constant below is typed in from the design document, not
    // imported from the production module.
    pub const DOMAIN: &[u8] = b"GNB-P2P-PQ-v3 X25519+ML-KEM-1024+HQC-256-R4-2023-04-30";
    pub const CONTEXT_RESPONDER: &[u8] = b"GNB-P2P-PQ-v3 responder signature\0";
    pub const CONTEXT_INITIATOR: &[u8] = b"GNB-P2P-PQ-v3 initiator signature\0";
    const LABEL_I2R: &[u8] = b"GNB-P2P-PQ-v3 i->r";
    const LABEL_R2I: &[u8] = b"GNB-P2P-PQ-v3 r->i";

    fn hash(label: &[u8], items: &[&[u8]]) -> [u8; 64] {
        let mut h = Sha3_512::new();
        for item in [DOMAIN, label].iter().chain(items.iter()) {
            h.update((item.len() as u64).to_le_bytes());
            h.update(item);
        }
        h.finalize().into()
    }

    pub fn th_init(protocol_id: &str, m: &InitV3) -> [u8; 64] {
        hash(
            b"init",
            &[protocol_id.as_bytes(), &[m.version], &m.offered, &m.mlkem_pk, &m.hqc_pk, &m.x25519_pk, &m.ed_pk, &m.pq_pk, &m.nonce],
        )
    }

    pub fn th_resp(th_i: &[u8; 64], m: &RespV3) -> [u8; 64] {
        hash(b"resp", &[th_i, &[m.version], &m.offered, &m.mlkem_ct, &m.hqc_ct, &m.x25519_pk, &m.ed_pk, &m.pq_pk, &m.nonce])
    }

    pub fn th_finish(th_r: &[u8; 64]) -> [u8; 64] {
        hash(b"finish", &[th_r])
    }

    pub fn signed(context: &[u8], th: &[u8; 64]) -> Vec<u8> {
        [context, th.as_slice()].concat()
    }

    /// HKDF-SHA-512, salt `th_r`, input `ss_mlkem ‖ ss_x25519 ‖ ss_hqc`.
    pub fn keys(ss_mlkem: &[u8; 32], ss_x25519: &[u8; 32], ss_hqc: &[u8; 64], th_r: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
        let ikm = [ss_mlkem.as_slice(), ss_x25519.as_slice(), ss_hqc.as_slice()].concat();
        let hk = Hkdf::<Sha512>::new(Some(th_r), &ikm);
        let (mut i2r, mut r2i) = ([0u8; 32], [0u8; 32]);
        hk.expand(LABEL_I2R, &mut i2r).unwrap();
        hk.expand(LABEL_R2I, &mut r2i).unwrap();
        (i2r, r2i)
    }

    fn random32() -> [u8; 32] {
        use rand::RngCore;
        let mut n = [0u8; 32];
        rand::rng().fill_bytes(&mut n);
        n
    }

    /// The initiator's ephemeral secrets.
    pub struct InitSecrets {
        pub mlkem_sk: Vec<u8>,
        pub hqc_sk: Vec<u8>,
        pub x_sk: x25519_dalek::StaticSecret,
    }

    /// A correct version 3 `Init` from `n` offering `offered`.
    pub fn init(n: &Node, offered: &[u8]) -> (InitV3, InitSecrets) {
        let mut mlkem_pk = vec![0u8; pq::MLKEM1024_PUBLIC_KEY_BYTES];
        let mut mlkem_sk = vec![0u8; pq::MLKEM1024_SECRET_KEY_BYTES];
        pq::mlkem1024_keypair(&mut mlkem_pk, &mut mlkem_sk).unwrap();
        let mut hqc_pk = vec![0u8; pq::HQC256_PUBLIC_KEY_BYTES];
        let mut hqc_sk = vec![0u8; pq::HQC256_SECRET_KEY_BYTES];
        pq::hqc256_keypair(&mut hqc_pk, &mut hqc_sk).unwrap();
        let x_sk = x25519_dalek::StaticSecret::from(random32());
        let init = InitV3 {
            version: 3,
            offered: offered.to_vec(),
            mlkem_pk,
            hqc_pk,
            x25519_pk: x25519_dalek::PublicKey::from(&x_sk).to_bytes(),
            ed_pk: n.kp.public().encode_protobuf(),
            pq_pk: n.pq.public_key().to_vec(),
            nonce: random32(),
        };
        (init, InitSecrets { mlkem_sk, hqc_sk, x_sk })
    }

    /// The responder's three shared secrets.
    pub struct RespSecrets {
        pub ss_mlkem: [u8; 32],
        pub ss_x25519: [u8; 32],
        pub ss_hqc: [u8; 64],
    }

    /// A correct, unsigned version 3 `Resp` from `n` to `init`.
    pub fn resp_unsigned(n: &Node, init: &InitV3, offered: &[u8]) -> (RespV3, RespSecrets) {
        let mut mlkem_ct = vec![0u8; pq::MLKEM1024_CIPHERTEXT_BYTES];
        let mut ss_mlkem = [0u8; 32];
        pq::mlkem1024_encapsulate(&init.mlkem_pk, &mut mlkem_ct, &mut ss_mlkem).unwrap();
        let mut hqc_ct = vec![0u8; pq::HQC256_CIPHERTEXT_BYTES];
        let mut ss_hqc = [0u8; 64];
        pq::hqc256_encapsulate(&init.hqc_pk, &mut hqc_ct, &mut ss_hqc).unwrap();
        let x_sk = x25519_dalek::StaticSecret::from(random32());
        let ss_x25519 = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(init.x25519_pk)).to_bytes();
        let resp = RespV3 {
            version: 3,
            offered: offered.to_vec(),
            mlkem_ct,
            hqc_ct,
            x25519_pk: x25519_dalek::PublicKey::from(&x_sk).to_bytes(),
            ed_pk: n.kp.public().encode_protobuf(),
            pq_pk: n.pq.public_key().to_vec(),
            nonce: random32(),
            ed_sig: Vec::new(),
            pq_sig: Vec::new(),
        };
        (resp, RespSecrets { ss_mlkem, ss_x25519, ss_hqc })
    }

    /// Sign `resp` as `n` over the transcript that starts at `th_i`; returns
    /// `th_r`.
    pub fn sign_resp(n: &Node, th_i: &[u8; 64], resp: &mut RespV3) -> [u8; 64] {
        let th_r = th_resp(th_i, resp);
        let msg = signed(CONTEXT_RESPONDER, &th_r);
        resp.ed_sig = n.kp.sign(&msg).unwrap();
        resp.pq_sig = n.pq.sign(&msg).unwrap();
        th_r
    }

    /// The initiator's `Finish` for the transcript `th_r`.
    pub fn finish(n: &Node, th_r: &[u8; 64]) -> Finish {
        let msg = signed(CONTEXT_INITIATOR, &th_finish(th_r));
        Finish { ed_sig: n.kp.sign(&msg).unwrap(), pq_sig: n.pq.sign(&msg).unwrap() }
    }

    fn verify(peer_ed: &identity::PublicKey, pq_pk: &[u8], msg: &[u8], ed_sig: &[u8], pq_sig: &[u8]) -> bool {
        peer_ed.verify(msg, ed_sig) & gnb::crypto::verify_enveloped_canonical(pq_pk, msg, pq_sig)
    }

    /// A complete version 3 dialer.
    pub async fn initiate<S>(n: &Node, protocol_id: &str, offered: &[u8], mut socket: S) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (init, secrets) = init(n, offered);
        let th_i = th_init(protocol_id, &init);
        socket.write_all(&frame(&init)).await.map_err(|e| e.to_string())?;
        let resp: RespV3 = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Resp: {e}"))?);
        if resp.version != 3 {
            return Err(format!("responder runs version {}", resp.version));
        }
        let peer_ed = identity::PublicKey::try_decode_protobuf(&resp.ed_pk).map_err(|e| e.to_string())?;
        let th_r = th_resp(&th_i, &resp);
        if !verify(&peer_ed, &resp.pq_pk, &signed(CONTEXT_RESPONDER, &th_r), &resp.ed_sig, &resp.pq_sig) {
            return Err("bad responder signature".into());
        }
        let mut ss_mlkem = [0u8; 32];
        pq::mlkem1024_decapsulate(&secrets.mlkem_sk, &resp.mlkem_ct, &mut ss_mlkem).map_err(|e| e.to_string())?;
        let mut ss_hqc = [0u8; 64];
        pq::hqc256_decapsulate(&secrets.hqc_sk, &resp.hqc_ct, &mut ss_hqc).map_err(|e| e.to_string())?;
        let ss_x25519 = secrets.x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(resp.x25519_pk)).to_bytes();
        socket.write_all(&frame(&finish(n, &th_r))).await.map_err(|e| e.to_string())?;
        let (i2r, r2i) = keys(&ss_mlkem, &ss_x25519, &ss_hqc, &th_r);
        Ok((peer_ed.to_peer_id(), KyberStream::new(socket, TxStream::new(i2r), RxStream::new(r2i))))
    }

    /// A complete version 3 listener.
    pub async fn respond<S>(n: &Node, protocol_id: &str, offered: &[u8], mut socket: S) -> Result<(PeerId, KyberStream<S>), String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let init: InitV3 = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Init: {e}"))?);
        if init.version != 3 {
            return Err(format!("initiator runs version {}", init.version));
        }
        let peer_ed = identity::PublicKey::try_decode_protobuf(&init.ed_pk).map_err(|e| e.to_string())?;
        let th_i = th_init(protocol_id, &init);
        let (mut resp, secrets) = resp_unsigned(n, &init, offered);
        let th_r = sign_resp(n, &th_i, &mut resp);
        socket.write_all(&frame(&resp)).await.map_err(|e| e.to_string())?;
        let fin: Finish = decode(&read_frame(&mut socket).await.map_err(|e| format!("reading Finish: {e}"))?);
        if !verify(&peer_ed, &init.pq_pk, &signed(CONTEXT_INITIATOR, &th_finish(&th_r)), &fin.ed_sig, &fin.pq_sig) {
            return Err("bad initiator signature".into());
        }
        let (i2r, r2i) = keys(&secrets.ss_mlkem, &secrets.ss_x25519, &secrets.ss_hqc, &th_r);
        Ok((peer_ed.to_peer_id(), KyberStream::new(socket, TxStream::new(r2i), RxStream::new(i2r))))
    }
}
