//! kHeavyHash, Kaspa's proof-of-work function, bit for bit.
//!
//! ObenBlock's proof of work (`crate::obb_pow`) feeds it the same three
//! inputs a Kaspa miner receives, so hardware and firmware built for Kaspa
//! compute ObenBlock's proof unchanged:
//!
//! ```text
//! kHeavyHash(pre_pow_hash, timestamp, nonce):
//!   h1     = cSHAKE256(pre_pow_hash ‖ u64le(timestamp) ‖ 0^32 ‖ u64le(nonce),
//!                      N = "", S = "ProofOfWorkHash")[0..32]
//!   M      = matrix(pre_pow_hash)                       64 × 64, entries 0..=15
//!   v      = the 64 nibbles of h1, high nibble first
//!   p[i]   = (Σ_j M[i][j] · v[j]) >> 10                 0..=14
//!   h2[i]  = h1[i] XOR ((p[2i] << 4) | p[2i+1])         32 bytes
//!   out    = cSHAKE256(h2, N = "", S = "HeavyHash")[0..32]
//!
//! matrix(seed): xoshiro256++ seeded with the four little-endian u64 words of
//!   `seed`; each row takes four outputs, sixteen 4-bit entries per output,
//!   low nibble first; the whole matrix is redrawn until its rank is 64.
//! ```
//!
//! The rank is computed as Kaspa computes it: Gauss-Jordan elimination in
//! IEEE-754 double precision with threshold `1e-9`, in exactly this order of
//! operations. The matrix is consensus data (it decides which draw is used),
//! so the float algorithm is normative and must not be "improved": Rust's
//! `f64` arithmetic (`+ - * /`, no fused multiply-add, no fast-math) is
//! IEEE-754 on every supported target, so the result is the same everywhere.
//!
//! The two cSHAKE256 instances are single Keccak-f\[1600\] permutations over
//! precomputed states (the cSHAKE prefix block absorbed, the padding bits
//! already in place); `tests::initial_states_are_cshake256` rebuilds both
//! from `sha3::CShake256`. `tests/vectors_kheavyhash.rs` checks the whole
//! function against outputs of Kaspa's own code (rusty-kaspa 0.15).

/// State of `cSHAKE256(N = "", S = "ProofOfWorkHash")` after its prefix
/// block, with the padding of an 80-byte message applied (`0x04` at byte 80,
/// `0x80` at byte 135).
const POW_INITIAL_STATE: [u64; 25] = [
    1242148031264380989, 3008272977830772284, 2188519011337848018, 1992179434288343456, 8876506674959887717,
    5399642050693751366, 1745875063082670864, 8605242046444978844, 17936695144567157056, 3343109343542796272,
    1123092876221303306, 4963925045340115282, 17037383077651887893, 16629644495023626889, 12833675776649114147,
    3784524041015224902, 1082795874807940378, 13952716920571277634, 13411128033953605860, 15060696040649351053,
    9928834659948351306, 5237849264682708699, 12825353012139217522, 6706187291358897596, 196324915476054915,
];

/// State of `cSHAKE256(N = "", S = "HeavyHash")` after its prefix block, with
/// the padding of a 32-byte message applied (`0x04` at byte 32, `0x80` at
/// byte 135).
const HEAVY_INITIAL_STATE: [u64; 25] = [
    4239941492252378377, 8746723911537738262, 8796936657246353646, 1272090201925444760, 16654558671554924250,
    8270816933120786537, 13907396207649043898, 6782861118970774626, 9239690602118867528, 11582319943599406348,
    17596056728278508070, 15212962468105129023, 7812475424661425213, 3370482334374859748, 5690099369266491460,
    8596393687355028144, 570094237299545110, 9119540418498120711, 16901969272480492857, 13372017233735502424,
    14372891883993151831, 5171152063242093102, 10573107899694386186, 6096431547456407061, 1592359455985097269,
];

fn le_words(b: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (k, word) in w.iter_mut().enumerate() {
        *word = u64::from_le_bytes(b[8 * k..8 * k + 8].try_into().expect("8 bytes"));
    }
    w
}

fn from_le_words(w: &[u64]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for k in 0..4 {
        b[8 * k..8 * k + 8].copy_from_slice(&w[k].to_le_bytes());
    }
    b
}

/// `cSHAKE256(in ‖ …, S = "HeavyHash")[0..32]` of a 32-byte input.
fn heavy_cshake(input: &[u8; 32]) -> [u8; 32] {
    let mut state = HEAVY_INITIAL_STATE;
    for (s, w) in state.iter_mut().zip(le_words(input)) {
        *s ^= w;
    }
    keccak::f1600(&mut state);
    from_le_words(&state[..4])
}

/// xoshiro256++ (Blackman and Vigna), the generator Kaspa seeds the matrix with.
struct Xoshiro256PlusPlus {
    s: [u64; 4],
}

impl Xoshiro256PlusPlus {
    fn new(seed: &[u8; 32]) -> Self {
        Xoshiro256PlusPlus { s: le_words(seed) }
    }

    fn next(&mut self) -> u64 {
        let s = &mut self.s;
        let res = s[0].wrapping_add(s[0].wrapping_add(s[3]).rotate_left(23));
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        res
    }
}

/// The 64 × 64 matrix of one `pre_pow_hash` (entries `0..=15`, full rank).
#[derive(Clone, PartialEq, Eq)]
pub struct Matrix(Box<[[u16; 64]; 64]>);

impl core::fmt::Debug for Matrix {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Matrix(row0 = {:?}…)", &self.0[0][..8])
    }
}

impl Matrix {
    /// The matrix of `pre_pow_hash`: the first full-rank draw of the stream.
    ///
    /// The all-zero seed is the fixed point of xoshiro256++: every draw is
    /// the zero matrix and the search never ends (in Kaspa's code as well).
    /// Callers must refuse it first; [`State::new`] does and returns `None`.
    /// ObenBlock's `pre_pow_hash` is a SHA-256d output, so reaching it needs
    /// a preimage of zero.
    pub fn generate(pre_pow_hash: &[u8; 32]) -> Matrix {
        let mut generator = Xoshiro256PlusPlus::new(pre_pow_hash);
        loop {
            let m = Self::draw(&mut generator);
            if m.rank() == 64 {
                return m;
            }
        }
    }

    fn draw(generator: &mut Xoshiro256PlusPlus) -> Matrix {
        let mut m = Box::new([[0u16; 64]; 64]);
        for row in m.iter_mut() {
            for j in (0..64).step_by(16) {
                let val = generator.next();
                for shift in 0..16 {
                    row[j + shift] = ((val >> (4 * shift)) & 0x0F) as u16;
                }
            }
        }
        Matrix(m)
    }

    /// Rank by Kaspa's float elimination (normative; see the module text).
    fn rank(&self) -> usize {
        const EPS: f64 = 1e-9;
        let mut a = [[0f64; 64]; 64];
        for (fr, r) in a.iter_mut().zip(self.0.iter()) {
            for (f, &e) in fr.iter_mut().zip(r.iter()) {
                *f = f64::from(e);
            }
        }
        let mut rank = 0;
        let mut row_selected = [false; 64];
        for i in 0..64 {
            let mut j = 0;
            while j < 64 {
                if !row_selected[j] && a[j][i].abs() > EPS {
                    break;
                }
                j += 1;
            }
            if j != 64 {
                rank += 1;
                row_selected[j] = true;
                for p in (i + 1)..64 {
                    a[j][p] /= a[j][i];
                }
                for k in 0..64 {
                    if k != j && a[k][i].abs() > EPS {
                        for p in (i + 1)..64 {
                            a[k][p] -= a[j][p] * a[k][i];
                        }
                    }
                }
            }
        }
        rank
    }

    /// The heavy step: `h1` to the final 32-byte output.
    pub fn heavy_hash(&self, h1: &[u8; 32]) -> [u8; 32] {
        let mut v = [0u16; 64];
        for (i, b) in h1.iter().enumerate() {
            v[2 * i] = u16::from(b >> 4);
            v[2 * i + 1] = u16::from(b & 0x0F);
        }
        let mut h2 = [0u8; 32];
        for i in 0..32 {
            // Each sum is at most 64 · 15 · 15 = 14,400: no u16 overflow.
            let (mut sum1, mut sum2) = (0u16, 0u16);
            for j in 0..64 {
                sum1 += self.0[2 * i][j] * v[j];
                sum2 += self.0[2 * i + 1][j] * v[j];
            }
            h2[i] = h1[i] ^ ((((sum1 >> 10) << 4) as u8) | ((sum2 >> 10) as u8));
        }
        heavy_cshake(&h2)
    }
}

/// Everything of one `(pre_pow_hash, timestamp)` a search reuses across
/// nonces: the matrix and the first sponge state.
#[derive(Clone, Debug)]
pub struct State {
    matrix: Matrix,
    base: [u64; 25],
}

impl State {
    /// `None` for the all-zero `pre_pow_hash`, which has no matrix
    /// ([`Matrix::generate`]).
    pub fn new(pre_pow_hash: &[u8; 32], timestamp: u64) -> Option<State> {
        if pre_pow_hash == &[0u8; 32] {
            return None;
        }
        let mut base = POW_INITIAL_STATE;
        for (s, w) in base.iter_mut().zip(le_words(pre_pow_hash)) {
            *s ^= w;
        }
        base[4] ^= timestamp;
        Some(State { matrix: Matrix::generate(pre_pow_hash), base })
    }

    /// The proof-of-work hash of `nonce` (raw bytes; compared as a
    /// little-endian integer).
    pub fn pow_hash(&self, nonce: u64) -> [u8; 32] {
        let mut state = self.base;
        state[9] ^= nonce;
        keccak::f1600(&mut state);
        self.matrix.heavy_hash(&from_le_words(&state[..4]))
    }
}

/// `kHeavyHash(pre_pow_hash, timestamp, nonce)`; `None` for the all-zero
/// `pre_pow_hash` (no matrix exists for it).
pub fn kheavyhash(pre_pow_hash: &[u8; 32], timestamp: u64, nonce: u64) -> Option<[u8; 32]> {
    State::new(pre_pow_hash, timestamp).map(|s| s.pow_hash(nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::{CShake256, CShake256Core};

    fn cshake(customization: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut h = CShake256::from_core(CShake256Core::new(customization));
        h.update(msg);
        let mut out = [0u8; 32];
        h.finalize_xof().read(&mut out);
        out
    }

    /// Both precomputed states are cSHAKE256 with Kaspa's customization
    /// strings: the shortcut and the generic sponge agree on every input.
    #[test]
    fn initial_states_are_cshake256() {
        let mut x = 0x0123_4567_89AB_CDEFu64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..64 {
            let mut pre = [0u8; 32];
            for c in pre.chunks_mut(8) {
                c.copy_from_slice(&next().to_le_bytes());
            }
            let (ts, nonce) = (next(), next());
            let mut msg = Vec::with_capacity(80);
            msg.extend_from_slice(&pre);
            msg.extend_from_slice(&ts.to_le_bytes());
            msg.extend_from_slice(&[0u8; 32]);
            msg.extend_from_slice(&nonce.to_le_bytes());
            let mut state = POW_INITIAL_STATE;
            for (s, w) in state.iter_mut().zip(le_words(&pre)) {
                *s ^= w;
            }
            state[4] ^= ts;
            state[9] ^= nonce;
            keccak::f1600(&mut state);
            assert_eq!(from_le_words(&state[..4]), cshake(b"ProofOfWorkHash", &msg));
            assert_eq!(heavy_cshake(&pre), cshake(b"HeavyHash", &pre));
        }
    }

    #[test]
    fn matrix_is_full_rank_with_nibble_entries() {
        for seed in [[1u8; 32], [0xFF; 32], [0x42; 32]] {
            let m = Matrix::generate(&seed);
            assert_eq!(m.rank(), 64);
            assert!(m.0.iter().flatten().all(|&e| e <= 15));
            assert_eq!(m, Matrix::generate(&seed), "a pure function of the seed");
        }
        assert_ne!(Matrix::generate(&[1; 32]), Matrix::generate(&[2; 32]));
    }

    /// The rank routine tells a singular matrix from a regular one (the
    /// redraw path of `generate`).
    #[test]
    fn rank_detects_singular_matrices() {
        let zero = Matrix(Box::new([[0u16; 64]; 64]));
        assert_eq!(zero.rank(), 0);
        let mut id = Box::new([[0u16; 64]; 64]);
        for (i, row) in id.iter_mut().enumerate() {
            row[i] = 1;
        }
        assert_eq!(Matrix(id.clone()).rank(), 64);
        id[63] = id[62];
        assert_eq!(Matrix(id.clone()).rank(), 63, "two equal rows");
        id[63] = [0; 64];
        for j in 0..63 {
            id[63][j] = 15; // a multiple-free combination of the other rows
        }
        assert_eq!(Matrix(id).rank(), 63);
    }

    #[test]
    fn state_reuse_matches_the_one_shot_function() {
        let pre = [7u8; 32];
        let st = State::new(&pre, 1_800_000_000).unwrap();
        for nonce in [0u64, 1, 2, u64::MAX, 1 << 48] {
            assert_eq!(Some(st.pow_hash(nonce)), kheavyhash(&pre, 1_800_000_000, nonce));
        }
        assert_ne!(st.pow_hash(0), st.pow_hash(1));
        assert_ne!(kheavyhash(&pre, 1, 0), kheavyhash(&pre, 2, 0), "the timestamp is hashed");
        assert_ne!(kheavyhash(&[8; 32], 1, 0), kheavyhash(&pre, 1, 0));
        assert!(State::new(&[0; 32], 1).is_none() && kheavyhash(&[0; 32], 1, 0).is_none(), "the zero seed has no matrix");
    }
}
