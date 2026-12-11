//! SLH-DSA-SHAKE-256s (NIST FIPS 205, stateless hash-based signatures): the
//! post-quantum half of a release signature.
//!
//! * Parameter set SLH-DSA-SHAKE-256s (FIPS 205, Table 2: n = 32, h = 64,
//!   d = 8, h' = 8, a = 14, k = 22, lg w = 4, m = 47; security category 5).
//!   Public key 64 bytes (`PK.seed ‖ PK.root`), secret key 128 bytes
//!   (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`), signature 29,792 bytes.
//!   Security rests on SHAKE256 only.
//! * Pure signing (FIPS 205 Algorithm 22 `slh_sign`, Algorithm 24
//!   `slh_verify`): the signed message is `M' = 0x00 ‖ |ctx| ‖ ctx ‖ M`,
//!   where `M` is the canonical manifest and `ctx` is
//!   `relsig/v1/<project>` ([`context`]). No pre-hash.
//! * Hedged signing: `opt_rand` is 32 fresh bytes from the operating
//!   system. The signature is valid whatever `opt_rand` is; it hardens
//!   signing against fault and side-channel attacks (FIPS 205, section 9.2).
//!   [`sign_with_randomness`] takes `opt_rand` from the caller for the NIST
//!   vectors and the fixed vectors of this crate (`opt_rand = PK.seed` is
//!   the deterministic variant).
//! * Every signature is verified before it is returned: a signature
//!   computed with a fault can reveal one-time key material of the
//!   hypertree, and it does not verify, so it never leaves this module.
//! * Implementation: the `fips205` crate (pure Rust, no `unsafe`), pinned
//!   exactly in `Cargo.toml`, checked against the NIST ACVP vectors of this
//!   parameter set (`tests/acvp_slhdsa_256s.rs`) and against RustCrypto's
//!   independent `slh-dsa` crate (`tests/slhdsa_differential.rs`).
//!
//! Secret keys and seeds are held in [`zeroize::Zeroizing`] buffers and the
//! `fips205` private key is wiped when it drops. Memory is not locked, and
//! the copies `fips205` makes on the stack while it works are not wiped
//! (docs/RELEASE-SIGNING.md, "Not done / not proven").

use fips205::slh_dsa_shake_256s as params;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::{OsRng, RngCore};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The name of the parameter set in the text formats of this crate.
pub const ALGORITHM_NAME: &str = "slh-dsa-shake-256s";
/// The id of the parameter set in the binary formats of this crate
/// (signature file, key file).
pub const ALGORITHM_ID: u16 = 1;
/// FIPS 205 security parameter `n`: the length of `SK.seed`, `SK.prf`,
/// `PK.seed`, `PK.root` and `opt_rand`.
pub const N: usize = params::N;
/// Public key length: `PK.seed ‖ PK.root`.
pub const PUBLIC_KEY_LEN: usize = params::PK_LEN;
/// Secret key length: `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`.
pub const SECRET_KEY_LEN: usize = params::SK_LEN;
/// Signature length.
pub const SIGNATURE_LEN: usize = params::SIG_LEN;
/// Longest FIPS 205 context string.
pub const MAX_CONTEXT_LEN: usize = 255;
/// The context string is this prefix followed by the project name.
pub const CONTEXT_PREFIX: &str = "relsig/v1/";

// Compile-time pins of the FIPS 205 sizes the file formats are written for.
const _: () = assert!(N == 32 && PUBLIC_KEY_LEN == 64 && SECRET_KEY_LEN == 128 && SIGNATURE_LEN == 29_792);
// The longest context: the prefix and a project name of the longest form.
const _: () = assert!(CONTEXT_PREFIX.len() + crate::manifest::MAX_PROJECT_BYTES <= MAX_CONTEXT_LEN);

/// A public key.
pub type PublicKey = [u8; PUBLIC_KEY_LEN];
/// A secret key, wiped when it drops.
pub type SecretKey = Zeroizing<[u8; SECRET_KEY_LEN]>;

/// The FIPS 205 context string of a project's release signatures: the ASCII
/// bytes of `relsig/v1/<project>`. It separates projects (a signature for
/// one project's manifest is not a signature for another project) and
/// versions of this scheme. `project` must satisfy
/// [`crate::manifest::validate_project`].
pub fn context(project: &str) -> Result<Vec<u8>, String> {
    crate::manifest::validate_project(project)?;
    Ok(format!("{CONTEXT_PREFIX}{project}").into_bytes())
}

/// The fingerprint of a public key: SHA3-256 of its 64 bytes.
pub fn fingerprint(public_key: &PublicKey) -> [u8; 32] {
    Sha3_256::digest(public_key).into()
}

/// A key pair from the three FIPS 205 seeds (Algorithm 18,
/// `slh_keygen_internal`): the NIST ACVP keyGen interface, and the fixed
/// keys of test vectors. Real keys come from [`generate_keypair`].
pub fn keypair_from_seeds(sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> (PublicKey, SecretKey) {
    let (public, private) = params::KG::keygen_with_seeds(sk_seed, sk_prf, pk_seed);
    // The secret key is the three seeds and the public key (FIPS 205,
    // Figure 15). It is assembled from the caller's seeds, so the fips205
    // value never has to be serialized; it is wiped when it drops here.
    drop(private);
    let public: PublicKey = public.into_bytes();
    let mut secret: SecretKey = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    secret[..N].copy_from_slice(sk_seed);
    secret[N..2 * N].copy_from_slice(sk_prf);
    secret[2 * N..].copy_from_slice(&public);
    (public, secret)
}

/// A fresh key pair (FIPS 205 Algorithm 21, `slh_keygen`): `SK.seed`,
/// `SK.prf` and `PK.seed` are 96 bytes from the operating system.
pub fn generate_keypair() -> Result<(PublicKey, SecretKey), String> {
    let mut seeds = Zeroizing::new([0u8; 3 * N]);
    OsRng.try_fill_bytes(&mut seeds[..]).map_err(|e| format!("the operating system gave no randomness: {e}"))?;
    let (a, rest) = seeds.split_at(N);
    let (b, c) = rest.split_at(N);
    // The three slices are N bytes each by construction.
    let seed = |s: &[u8]| -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        out.copy_from_slice(s);
        out
    };
    Ok(keypair_from_seeds(&seed(a), &seed(b), &seed(c)))
}

/// The public key inside a secret key (its last 64 bytes).
pub fn public_key_of(secret_key: &[u8; SECRET_KEY_LEN]) -> PublicKey {
    let mut public = [0u8; PUBLIC_KEY_LEN];
    public.copy_from_slice(&secret_key[2 * N..]);
    public
}

/// Check a secret key: `fips205` recomputes `PK.root` from the seeds (one
/// top-layer tree, a fraction of a second) and refuses a key whose stored
/// root differs. An error means the key is corrupted.
pub fn check_secret_key(secret_key: &[u8; SECRET_KEY_LEN]) -> Result<(), String> {
    params::PrivateKey::try_from_bytes(secret_key).map(drop).map_err(|e| format!("SLH-DSA secret key: {e}"))
}

/// `opt_rand` handed to the `fips205` signer: a `rand_core` generator that
/// yields exactly the 32 bytes drawn before the call, once, and fails on any
/// other request (which `fips205` never makes).
struct OptRand {
    bytes: Zeroizing<[u8; N]>,
    used: bool,
}

impl RngCore for OptRand {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Unreachable through `try_sign_with_rng` (it calls
        // `try_fill_bytes`). A misuse must not sign with predictable bytes
        // silently, so it stops the process.
        self.try_fill_bytes(dest).expect("opt_rand is requested once, as 32 bytes");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        if self.used || dest.len() != N {
            let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).expect("CUSTOM_START is not zero");
            return Err(rand_core::Error::from(code));
        }
        dest.copy_from_slice(&self.bytes[..]);
        self.used = true;
        Ok(())
    }
}

impl rand_core::CryptoRng for OptRand {}

/// FIPS 205 Algorithm 22 (`slh_sign`, pure) over `message` with the context
/// `ctx` and an explicit `opt_rand` (`PK.seed` gives the deterministic
/// variant). The signature is verified before it is returned.
pub fn sign_with_randomness(
    secret_key: &[u8; SECRET_KEY_LEN],
    message: &[u8],
    ctx: &[u8],
    opt_rand: &[u8; N],
) -> Result<Vec<u8>, String> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err("SLH-DSA context longer than 255 bytes".into());
    }
    let private = params::PrivateKey::try_from_bytes(secret_key).map_err(|e| format!("SLH-DSA secret key: {e}"))?;
    let mut rng = OptRand { bytes: Zeroizing::new(*opt_rand), used: false };
    let signature = private
        .try_sign_with_rng(&mut rng, message, ctx, true)
        .map_err(|e| format!("SLH-DSA signer: {e}"))?;
    drop(private);
    if !verify(&public_key_of(secret_key), message, &signature, ctx) {
        return Err("the SLH-DSA signature just produced does not verify (a computation fault?); it was discarded".into());
    }
    Ok(signature.to_vec())
}

/// Hedged pure SLH-DSA-SHAKE-256s signature of `message` under `ctx`:
/// `opt_rand` is 32 fresh bytes from the operating system.
pub fn sign(secret_key: &[u8; SECRET_KEY_LEN], message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
    let mut opt_rand = Zeroizing::new([0u8; N]);
    OsRng.try_fill_bytes(&mut opt_rand[..]).map_err(|e| format!("the operating system gave no randomness: {e}"))?;
    sign_with_randomness(secret_key, message, ctx, &opt_rand)
}

/// FIPS 205 Algorithm 24 (`slh_verify`, pure). Exact lengths are required (a
/// 64-byte key, a 29,792-byte signature, a context of at most 255 bytes);
/// anything else is `false`. Never panics.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8], ctx: &[u8]) -> bool {
    if ctx.len() > MAX_CONTEXT_LEN {
        return false;
    }
    let (Ok(pk), Ok(sig)) = (<&[u8; PUBLIC_KEY_LEN]>::try_from(public_key), <&[u8; SIGNATURE_LEN]>::try_from(signature)) else {
        return false;
    };
    match params::PublicKey::try_from_bytes(pk) {
        Ok(pk) => pk.verify(message, sig, ctx),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(tag: u8) -> (PublicKey, SecretKey) {
        keypair_from_seeds(&[tag; N], &[tag ^ 0x55; N], &[tag ^ 0xaa; N])
    }

    #[test]
    fn sizes_are_the_fips205_shake_256s_sizes() {
        assert_eq!((N, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN), (32, 64, 128, 29_792));
    }

    #[test]
    fn context_is_the_prefix_and_the_project() {
        assert_eq!(context("obenblock").unwrap(), b"relsig/v1/obenblock");
        assert_eq!(context("bloch").unwrap(), b"relsig/v1/bloch");
        assert_ne!(context("obenblock").unwrap(), context("obenblock2").unwrap());
        assert!(context("Oben Block").is_err());
        assert!(context("").is_err());
        assert_eq!(context(&"a".repeat(32)).unwrap().len(), 42);
    }

    #[test]
    fn round_trip_and_every_binding() {
        let (pk, sk) = test_key(1);
        // The secret key ends with the public key (FIPS 205 Figure 15).
        assert_eq!(&sk[2 * N..], &pk[..]);
        assert_eq!(public_key_of(&sk), pk);
        check_secret_key(&sk).unwrap();
        let ctx = context("obenblock").unwrap();
        let sig = sign(&sk, b"manifest", &ctx).unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, b"manifest", &sig, &ctx));
        assert!(!verify(&pk, b"manifest!", &sig, &ctx), "the message is bound");
        assert!(!verify(&pk, b"manifest", &sig, &context("bloch").unwrap()), "the project is bound");
        assert!(!verify(&pk, b"manifest", &sig, b""), "the context is bound");
        let (other, _) = test_key(2);
        assert!(!verify(&other, b"manifest", &sig, &ctx), "the key is bound");
        for at in [0, N, SIGNATURE_LEN / 2, SIGNATURE_LEN - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!verify(&pk, b"manifest", &bad, &ctx), "bit flip at byte {at}");
        }
        // Exact lengths.
        assert!(!verify(&pk, b"manifest", &sig[..SIGNATURE_LEN - 1], &ctx));
        let mut long = sig.clone();
        long.push(0);
        assert!(!verify(&pk, b"manifest", &long, &ctx));
        assert!(!verify(&pk[..63], b"manifest", &sig, &ctx));
        assert!(!verify(&[], b"", &[], &[]));
        assert!(!verify(&pk, b"manifest", &sig, &[0u8; 256]));
    }

    #[test]
    fn deterministic_variant_and_hedged_variant() {
        let (pk, sk) = test_key(3);
        let pk_seed: [u8; N] = pk[..N].try_into().unwrap();
        let d1 = sign_with_randomness(&sk, b"m", b"ctx", &pk_seed).unwrap();
        let d2 = sign_with_randomness(&sk, b"m", b"ctx", &pk_seed).unwrap();
        assert_eq!(d1, d2, "opt_rand = PK.seed is the deterministic variant");
        let h = sign(&sk, b"m", b"ctx").unwrap();
        assert_ne!(h, d1, "production signing is hedged");
        assert!(verify(&pk, b"m", &d1, b"ctx") && verify(&pk, b"m", &h, b"ctx"));
    }

    #[test]
    fn corrupted_secret_keys_and_long_contexts_are_errors() {
        let (_, sk) = test_key(4);
        let mut bad = *sk;
        bad[SECRET_KEY_LEN - 1] ^= 1; // PK.root no longer matches the seeds
        assert!(check_secret_key(&bad).is_err());
        assert!(sign(&bad, b"m", b"").is_err());
        assert!(sign(&sk, b"m", &[0u8; 256]).is_err());
    }

    #[test]
    fn fresh_keys_differ_and_sign() {
        let (pk1, sk1) = generate_keypair().unwrap();
        let (pk2, _) = generate_keypair().unwrap();
        assert_ne!(pk1, pk2);
        check_secret_key(&sk1).unwrap();
        assert_ne!(fingerprint(&pk1), fingerprint(&pk2));
        // SHA3-256 of the 64 key bytes, nothing else.
        assert_eq!(fingerprint(&pk1), <[u8; 32]>::from(Sha3_256::digest(pk1)));
    }

    #[test]
    fn opt_rand_is_given_once_and_only_as_32_bytes() {
        let mut rng = OptRand { bytes: Zeroizing::new([7u8; N]), used: false };
        let mut short = [0u8; 16];
        assert!(rng.try_fill_bytes(&mut short).is_err());
        let mut out = [0u8; N];
        rng.try_fill_bytes(&mut out).unwrap();
        assert_eq!(out, [7u8; N]);
        assert!(rng.try_fill_bytes(&mut out).is_err(), "a second request fails");
    }
}
