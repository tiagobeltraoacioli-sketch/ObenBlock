//! ML-DSA-65 and Falcon-1024 key generation and signing on caller-owned
//! secret buffers (audit CRY-4).
//!
//! The `pqcrypto-mldsa` / `pqcrypto-falcon` wrappers hold secret keys in
//! `SecretKey` types that are `Copy` byte arrays: `keypair()` returns one by
//! value, `SecretKey::from_bytes` builds one on the stack for every
//! signature, and none of the copies can be wiped by ownership. These
//! functions call the same PQClean `clean` C functions those wrappers call
//! (the only variants this workspace links), writing the secret key straight
//! into the caller's buffer (a [`crate::SecretBytes`]) and signing from a
//! borrowed slice of it, so no secret-key value is ever created on the Rust
//! side. Output is byte-identical to the wrappers' (tested below, under a
//! seeded RNG). Unlike `pqcrypto-falcon`, the C return code is checked.
//!
//! The same holds for the key-encapsulation mechanisms of the node's P2P
//! handshake: ML-KEM-768 and ML-KEM-1024 (FIPS 203; feature `mlkem`) and
//! HQC-256 in its round-4 revision of 2023-04-30 (feature `hqc`; NOT the
//! future FIPS 207, see [`HQC256_REVISION`]). Known answers: NIST ACVP
//! vectors for ML-KEM and PQClean's known-answer case for each
//! (`tests/kem_kat.rs`, `tests/vectors/KEM-KAT-PROVENANCE.md`).

use pqcrypto_falcon::ffi as falcon_ffi;
use pqcrypto_mldsa::ffi as mldsa_ffi;

/// ML-DSA-65 public-key length.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = mldsa_ffi::PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES;
/// ML-DSA-65 secret-key length.
pub const MLDSA65_SECRET_KEY_BYTES: usize = mldsa_ffi::PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIGNATURE_BYTES: usize = mldsa_ffi::PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES;
/// Falcon-1024 public-key length.
pub const FALCON1024_PUBLIC_KEY_BYTES: usize = falcon_ffi::PQCLEAN_FALCON1024_CLEAN_CRYPTO_PUBLICKEYBYTES;
/// Falcon-1024 secret-key length.
pub const FALCON1024_SECRET_KEY_BYTES: usize = falcon_ffi::PQCLEAN_FALCON1024_CLEAN_CRYPTO_SECRETKEYBYTES;
/// Largest Falcon-1024 (compact) signature.
pub const FALCON1024_SIGNATURE_BYTES: usize = falcon_ffi::PQCLEAN_FALCON1024_CLEAN_CRYPTO_BYTES;

/// Why a key generation or signature failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqError {
    /// A buffer has the wrong length.
    BadLength {
        /// Which buffer.
        what: &'static str,
        /// Its length.
        got: usize,
        /// The length the algorithm needs.
        expected: usize,
    },
    /// The C function returned a non-zero code (for a signer: the secret key
    /// does not decode; for HQC-256 decapsulation: the ciphertext is not one
    /// the key's owner could have been sent).
    Failed {
        /// Which function.
        what: &'static str,
        /// Its return code.
        code: i32,
    },
    /// A public value of the right length is not in its one canonical
    /// encoding (an ML-KEM coefficient not below q, FIPS 203 section 7.2; a
    /// set bit above an HQC vector's length).
    BadEncoding {
        /// Which value.
        what: &'static str,
    },
}

impl std::fmt::Display for PqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PqError::BadLength { what, got, expected } => write!(f, "{what}: {got} bytes, expected {expected}"),
            PqError::Failed { what, code } => write!(f, "{what} failed (code {code})"),
            PqError::BadEncoding { what } => write!(f, "{what}: not a canonical encoding"),
        }
    }
}

impl std::error::Error for PqError {}

fn check_len(what: &'static str, got: usize, expected: usize) -> Result<(), PqError> {
    if got == expected { Ok(()) } else { Err(PqError::BadLength { what, got, expected }) }
}

/// ML-DSA-65 key generation (`PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair`,
/// what `pqcrypto_mldsa::mldsa65::keypair` calls) into `pk` and `sk`.
/// Randomness comes from `PQCRYPTO_RUST_randombytes` (the OS, or the seeded
/// stream of `pqcrypto_internals::with_seeded_rng_scope`).
pub fn mldsa65_keypair(pk: &mut [u8], sk: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-DSA-65 public key", pk.len(), MLDSA65_PUBLIC_KEY_BYTES)?;
    check_len("ML-DSA-65 secret key", sk.len(), MLDSA65_SECRET_KEY_BYTES)?;
    // SAFETY: PQClean writes exactly PUBLICKEYBYTES to `pk` and
    // SECRETKEYBYTES to `sk`; both are valid, exclusively borrowed buffers of
    // those lengths.
    let rc = unsafe { mldsa_ffi::PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-DSA-65 key generation", code: rc });
    }
    Ok(())
}

/// ML-DSA-65 detached signature of `msg` with secret key `sk` and an empty
/// context (`..._crypto_sign_signature_ctx(.., NULL, 0, sk)`, exactly what
/// `pqcrypto_mldsa::mldsa65::detached_sign` calls).
pub fn mldsa65_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, PqError> {
    check_len("ML-DSA-65 secret key", sk.len(), MLDSA65_SECRET_KEY_BYTES)?;
    let mut sig = vec![0u8; MLDSA65_SIGNATURE_BYTES];
    let mut siglen: usize = 0;
    // SAFETY: `sig` has room for CRYPTO_BYTES (the most PQClean writes),
    // `siglen` is a valid out-pointer, `msg` is readable for `msg.len()`
    // bytes, the context is empty (NULL, 0) and `sk` is readable for
    // SECRETKEYBYTES.
    let rc = unsafe {
        mldsa_ffi::PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
            sig.as_mut_ptr(),
            &mut siglen,
            msg.as_ptr(),
            msg.len(),
            std::ptr::null(),
            0,
            sk.as_ptr(),
        )
    };
    if rc != 0 || siglen > sig.len() {
        return Err(PqError::Failed { what: "ML-DSA-65 signing", code: rc });
    }
    sig.truncate(siglen);
    Ok(sig)
}

/// Falcon-1024 key generation (`PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair`,
/// what `pqcrypto_falcon::falcon1024::keypair` calls) into `pk` and `sk`.
pub fn falcon1024_keypair(pk: &mut [u8], sk: &mut [u8]) -> Result<(), PqError> {
    check_len("Falcon-1024 public key", pk.len(), FALCON1024_PUBLIC_KEY_BYTES)?;
    check_len("Falcon-1024 secret key", sk.len(), FALCON1024_SECRET_KEY_BYTES)?;
    // SAFETY: PQClean writes exactly PUBLICKEYBYTES to `pk` and
    // SECRETKEYBYTES to `sk`; both are valid, exclusively borrowed buffers of
    // those lengths.
    let rc = unsafe { falcon_ffi::PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "Falcon-1024 key generation", code: rc });
    }
    Ok(())
}

/// Falcon-1024 detached (compact) signature of `msg` with secret key `sk`
/// (`PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature`, what
/// `pqcrypto_falcon::falcon1024::detached_sign` calls). A secret key the C
/// code cannot decode is an error (the wrapper ignored the return code and
/// returned an empty signature, audit CRY-5).
pub fn falcon1024_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, PqError> {
    check_len("Falcon-1024 secret key", sk.len(), FALCON1024_SECRET_KEY_BYTES)?;
    let mut sig = vec![0u8; FALCON1024_SIGNATURE_BYTES];
    let mut siglen: usize = 0;
    // SAFETY: `sig` has room for CRYPTO_BYTES (the most PQClean writes),
    // `siglen` is a valid out-pointer, `msg` is readable for `msg.len()`
    // bytes and `sk` for SECRETKEYBYTES.
    let rc = unsafe {
        falcon_ffi::PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature(
            sig.as_mut_ptr(),
            &mut siglen,
            msg.as_ptr(),
            msg.len(),
            sk.as_ptr(),
        )
    };
    if rc != 0 || siglen == 0 || siglen > sig.len() {
        return Err(PqError::Failed { what: "Falcon-1024 signing", code: rc });
    }
    sig.truncate(siglen);
    Ok(sig)
}

// ── ML-KEM-768 (feature `mlkem`: the node's P2P handshake) ─────────────────

/// ML-KEM-768 public-key length.
#[cfg(feature = "mlkem")]
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES;
/// ML-KEM-768 secret (decapsulation) key length.
#[cfg(feature = "mlkem")]
pub const MLKEM768_SECRET_KEY_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES;
/// ML-KEM-768 ciphertext length.
#[cfg(feature = "mlkem")]
pub const MLKEM768_CIPHERTEXT_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES;
/// ML-KEM-768 shared-secret length.
#[cfg(feature = "mlkem")]
pub const MLKEM768_SHARED_SECRET_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES;

#[cfg(feature = "mlkem")]
use pqcrypto_mlkem::ffi as mlkem_ffi;

/// ML-KEM-768 key generation (`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`)
/// into `pk` and `sk`. The `pqcrypto_mlkem` wrapper returns the
/// decapsulation key as a `Copy` array that is never wiped; here it is
/// written straight into the caller's buffer. The `clean` code is the
/// portable reference the wrapper falls back to and is byte-compatible with
/// its AVX2 / NEON variants (one FIPS 203 algorithm; tested below).
#[cfg(feature = "mlkem")]
pub fn mlkem768_keypair(pk: &mut [u8], sk: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-768 public key", pk.len(), MLKEM768_PUBLIC_KEY_BYTES)?;
    check_len("ML-KEM-768 secret key", sk.len(), MLKEM768_SECRET_KEY_BYTES)?;
    // SAFETY: PQClean writes exactly PUBLICKEYBYTES to `pk` and
    // SECRETKEYBYTES to `sk`, both valid exclusively borrowed buffers of
    // those lengths.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-768 key generation", code: rc });
    }
    Ok(())
}

/// ML-KEM-768 encapsulation to `pk`: writes the ciphertext to `ct` and the
/// shared secret to `ss` (`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`). The key
/// must pass both input checks of FIPS 203 section 7.2 (ML-KEM.Encaps): its
/// length (`PqError::BadLength`) and the modulus check,
/// [`mlkem_encapsulation_key_is_canonical`] (`PqError::BadEncoding`).
/// PQClean runs neither (RUSTSEC-2026-0585); without them this function
/// would accept keys a conforming implementation refuses. Nothing is written
/// to `ct` or `ss` for a refused key.
#[cfg(feature = "mlkem")]
pub fn mlkem768_encapsulate(pk: &[u8], ct: &mut [u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-768 public key", pk.len(), MLKEM768_PUBLIC_KEY_BYTES)?;
    check_len("ML-KEM-768 ciphertext", ct.len(), MLKEM768_CIPHERTEXT_BYTES)?;
    check_len("ML-KEM-768 shared secret", ss.len(), MLKEM768_SHARED_SECRET_BYTES)?;
    if !mlkem_encapsulation_key_is_canonical(pk) {
        return Err(PqError::BadEncoding { what: "ML-KEM-768 public key" });
    }
    // SAFETY: `ct` and `ss` are exclusively borrowed buffers of exactly the
    // lengths PQClean writes; `pk` is readable for PUBLICKEYBYTES.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-768 encapsulation", code: rc });
    }
    Ok(())
}

/// ML-KEM-768 decapsulation of `ct` with secret key `sk` into `ss`
/// (`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`; implicit rejection, so any
/// well-sized ciphertext yields a shared secret).
#[cfg(feature = "mlkem")]
pub fn mlkem768_decapsulate(sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-768 secret key", sk.len(), MLKEM768_SECRET_KEY_BYTES)?;
    check_len("ML-KEM-768 ciphertext", ct.len(), MLKEM768_CIPHERTEXT_BYTES)?;
    check_len("ML-KEM-768 shared secret", ss.len(), MLKEM768_SHARED_SECRET_BYTES)?;
    // SAFETY: `ss` is an exclusively borrowed buffer of exactly BYTES;
    // `ct` and `sk` are readable for CIPHERTEXTBYTES and SECRETKEYBYTES.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-768 decapsulation", code: rc });
    }
    Ok(())
}

// ── ML-KEM-1024 (feature `mlkem`: P2P handshake version 3) ─────────────────

/// ML-KEM-1024 public (encapsulation) key length.
#[cfg(feature = "mlkem")]
pub const MLKEM1024_PUBLIC_KEY_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_CRYPTO_PUBLICKEYBYTES;
/// ML-KEM-1024 secret (decapsulation) key length.
#[cfg(feature = "mlkem")]
pub const MLKEM1024_SECRET_KEY_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_CRYPTO_SECRETKEYBYTES;
/// ML-KEM-1024 ciphertext length.
#[cfg(feature = "mlkem")]
pub const MLKEM1024_CIPHERTEXT_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_CRYPTO_CIPHERTEXTBYTES;
/// ML-KEM-1024 shared-secret length.
#[cfg(feature = "mlkem")]
pub const MLKEM1024_SHARED_SECRET_BYTES: usize = mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_CRYPTO_BYTES;

/// ML-KEM-1024 key generation (`PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair`)
/// into `pk` and `sk`, exactly like [`mlkem768_keypair`].
#[cfg(feature = "mlkem")]
pub fn mlkem1024_keypair(pk: &mut [u8], sk: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-1024 public key", pk.len(), MLKEM1024_PUBLIC_KEY_BYTES)?;
    check_len("ML-KEM-1024 secret key", sk.len(), MLKEM1024_SECRET_KEY_BYTES)?;
    // SAFETY: PQClean writes exactly PUBLICKEYBYTES to `pk` and
    // SECRETKEYBYTES to `sk`, both valid exclusively borrowed buffers of
    // those lengths.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-1024 key generation", code: rc });
    }
    Ok(())
}

/// The modulus check of FIPS 203 section 7.2 (ML-KEM.Encaps, input check 2)
/// on an encapsulation key of any parameter set: every 12-bit coefficient of
/// `pk[..len - 32]` is below q = 3329, that is, the key equals
/// `ByteEncode12(ByteDecode12(key))`. PQClean does not run it (it reduces
/// the coefficients silently; RUSTSEC-2026-0585), so without it a key has
/// several byte strings and this code would accept keys that a conforming
/// implementation refuses. Both encapsulation functions of this module call
/// it. The length is the caller's check. Public data: not constant time.
#[cfg(feature = "mlkem")]
pub fn mlkem_encapsulation_key_is_canonical(pk: &[u8]) -> bool {
    const Q: u16 = 3329;
    if pk.len() < 32 || (pk.len() - 32) % 3 != 0 {
        return false;
    }
    pk[..pk.len() - 32].chunks_exact(3).all(|c| {
        let lo = u16::from(c[0]) | (u16::from(c[1] & 0x0F) << 8);
        let hi = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        lo < Q && hi < Q
    })
}

/// ML-KEM-1024 encapsulation to `pk`: writes the ciphertext to `ct` and the
/// shared secret to `ss` (`PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc`). Like
/// [`mlkem768_encapsulate`], the key must pass both input checks of FIPS 203
/// section 7.2: its length and [`mlkem_encapsulation_key_is_canonical`]
/// (`PqError::BadEncoding`).
#[cfg(feature = "mlkem")]
pub fn mlkem1024_encapsulate(pk: &[u8], ct: &mut [u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-1024 public key", pk.len(), MLKEM1024_PUBLIC_KEY_BYTES)?;
    check_len("ML-KEM-1024 ciphertext", ct.len(), MLKEM1024_CIPHERTEXT_BYTES)?;
    check_len("ML-KEM-1024 shared secret", ss.len(), MLKEM1024_SHARED_SECRET_BYTES)?;
    if !mlkem_encapsulation_key_is_canonical(pk) {
        return Err(PqError::BadEncoding { what: "ML-KEM-1024 public key" });
    }
    // SAFETY: `ct` and `ss` are exclusively borrowed buffers of exactly the
    // lengths PQClean writes; `pk` is readable for PUBLICKEYBYTES.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-1024 encapsulation", code: rc });
    }
    Ok(())
}

/// ML-KEM-1024 decapsulation of `ct` with secret key `sk` into `ss`
/// (`PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec`; implicit rejection, so any
/// well-sized ciphertext yields a shared secret).
#[cfg(feature = "mlkem")]
pub fn mlkem1024_decapsulate(sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("ML-KEM-1024 secret key", sk.len(), MLKEM1024_SECRET_KEY_BYTES)?;
    check_len("ML-KEM-1024 ciphertext", ct.len(), MLKEM1024_CIPHERTEXT_BYTES)?;
    check_len("ML-KEM-1024 shared secret", ss.len(), MLKEM1024_SHARED_SECRET_BYTES)?;
    // SAFETY: `ss` is an exclusively borrowed buffer of exactly BYTES;
    // `ct` and `sk` are readable for CIPHERTEXTBYTES and SECRETKEYBYTES.
    let rc = unsafe { mlkem_ffi::PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "ML-KEM-1024 decapsulation", code: rc });
    }
    Ok(())
}

// ── HQC-256, round-4 submission of 2023-04-30 (feature `hqc`) ──────────────
//
// NOT the future FIPS 207. NIST selected HQC in March 2025 and has not
// published the standard; the specification has changed since this revision
// (key and shared-secret sizes included). What is linked here is exactly the
// code of `pqcrypto-hqc` 0.2.2: PQClean's `clean` HQC-256 of the submission
// package `hqc-submission_2023-04-30`, with the decapsulation fix of
// 2024-12-10 (CVE-2024-54137). Everything that uses it names that revision
// ([`HQC256_REVISION`]); a different revision is a different algorithm with
// different keys and must get a new name and a new handshake version.

/// The HQC revision these functions implement (PQClean `META.yml`,
/// `implementations[clean].version`).
#[cfg(feature = "hqc")]
pub const HQC256_REVISION: &str = "hqc-submission_2023-04-30";
/// SHA-256 of the first known-answer case of that revision (PQClean
/// `META.yml`, `nistkat-sha256`): the fixture
/// `tests/vectors/hqc256-r4-20230430-kat-count0.rsp` has this digest.
#[cfg(feature = "hqc")]
pub const HQC256_KAT_COUNT0_SHA256: &str = "e89c520e1ac615ecf6923f211569177c536a89bf94bebf85bb263528282092c4";
/// HQC-256 public-key length: seed (40) ‖ s (7,205).
#[cfg(feature = "hqc")]
pub const HQC256_PUBLIC_KEY_BYTES: usize = hqc_ffi::PQCLEAN_HQC256_CLEAN_CRYPTO_PUBLICKEYBYTES;
/// HQC-256 secret-key length: seed (40) ‖ sigma (32) ‖ public key (7,245).
#[cfg(feature = "hqc")]
pub const HQC256_SECRET_KEY_BYTES: usize = hqc_ffi::PQCLEAN_HQC256_CLEAN_CRYPTO_SECRETKEYBYTES;
/// HQC-256 ciphertext length: u (7,205) ‖ v (7,200) ‖ salt (16).
#[cfg(feature = "hqc")]
pub const HQC256_CIPHERTEXT_BYTES: usize = hqc_ffi::PQCLEAN_HQC256_CLEAN_CRYPTO_CIPHERTEXTBYTES;
/// HQC-256 shared-secret length (64 in this revision).
#[cfg(feature = "hqc")]
pub const HQC256_SHARED_SECRET_BYTES: usize = hqc_ffi::PQCLEAN_HQC256_CLEAN_CRYPTO_BYTES;

/// Bytes of an HQC-256 vector of n = 57,637 bits; the last byte uses its low
/// 5 bits only.
#[cfg(feature = "hqc")]
const HQC256_VEC_N_BYTES: usize = 7205;
#[cfg(feature = "hqc")]
const HQC256_VEC_N_LAST_BYTE_MASK: u8 = 0x1F;
#[cfg(feature = "hqc")]
const HQC256_SEED_BYTES: usize = 40;
#[cfg(feature = "hqc")]
const _: () = assert!(HQC256_PUBLIC_KEY_BYTES == HQC256_SEED_BYTES + HQC256_VEC_N_BYTES
    && HQC256_CIPHERTEXT_BYTES == HQC256_VEC_N_BYTES + 7200 + 16
    && HQC256_SECRET_KEY_BYTES == HQC256_SEED_BYTES + 32 + HQC256_PUBLIC_KEY_BYTES
    && HQC256_VEC_N_BYTES * 8 - 57_637 == 3
    && HQC256_SHARED_SECRET_BYTES == 64);

#[cfg(feature = "hqc")]
use pqcrypto_hqc::ffi as hqc_ffi;

/// Whether an HQC-256 public key of the right length is canonical: the three
/// bits above the 57,637 of the vector `s` are zero. The C code neither
/// checks nor clears them (they take part in the arithmetic), so without
/// this one key has eight byte strings. Honest keys always pass (the key
/// generator masks them). This rule is this crate's, not the submission's.
#[cfg(feature = "hqc")]
pub fn hqc256_public_key_is_canonical(pk: &[u8]) -> bool {
    pk.len() == HQC256_PUBLIC_KEY_BYTES && pk[HQC256_PUBLIC_KEY_BYTES - 1] & !HQC256_VEC_N_LAST_BYTE_MASK == 0
}

/// Whether an HQC-256 ciphertext of the right length is canonical: the three
/// bits above the 57,637 of the vector `u` are zero (`v` is 57,600 bits, a
/// whole number of bytes). Decapsulation refuses a non-canonical `u` anyway
/// (it never equals the re-encryption); this names the reason.
#[cfg(feature = "hqc")]
pub fn hqc256_ciphertext_is_canonical(ct: &[u8]) -> bool {
    ct.len() == HQC256_CIPHERTEXT_BYTES && ct[HQC256_VEC_N_BYTES - 1] & !HQC256_VEC_N_LAST_BYTE_MASK == 0
}

/// HQC-256 key generation (`PQCLEAN_HQC256_CLEAN_crypto_kem_keypair`) into
/// `pk` and `sk`. Randomness comes from `PQCRYPTO_RUST_randombytes`, as for
/// the other PQClean code. The C function reaches about 104 KB of stack (measured, x86-64).
#[cfg(feature = "hqc")]
pub fn hqc256_keypair(pk: &mut [u8], sk: &mut [u8]) -> Result<(), PqError> {
    check_len("HQC-256 public key", pk.len(), HQC256_PUBLIC_KEY_BYTES)?;
    check_len("HQC-256 secret key", sk.len(), HQC256_SECRET_KEY_BYTES)?;
    // SAFETY: PQClean writes exactly PUBLICKEYBYTES to `pk` and
    // SECRETKEYBYTES to `sk`, both valid exclusively borrowed buffers of
    // those lengths.
    let rc = unsafe { hqc_ffi::PQCLEAN_HQC256_CLEAN_crypto_kem_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "HQC-256 key generation", code: rc });
    }
    Ok(())
}

/// HQC-256 encapsulation to `pk`: writes the ciphertext to `ct` and the
/// 64-byte shared secret to `ss` (`PQCLEAN_HQC256_CLEAN_crypto_kem_enc`).
/// A key of the wrong length or with a non-canonical encoding
/// ([`hqc256_public_key_is_canonical`]) is refused before the C code runs.
/// The C function reaches about 162 KB of stack (measured, x86-64).
#[cfg(feature = "hqc")]
pub fn hqc256_encapsulate(pk: &[u8], ct: &mut [u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("HQC-256 public key", pk.len(), HQC256_PUBLIC_KEY_BYTES)?;
    check_len("HQC-256 ciphertext", ct.len(), HQC256_CIPHERTEXT_BYTES)?;
    check_len("HQC-256 shared secret", ss.len(), HQC256_SHARED_SECRET_BYTES)?;
    if !hqc256_public_key_is_canonical(pk) {
        return Err(PqError::BadEncoding { what: "HQC-256 public key" });
    }
    // SAFETY: `ct` and `ss` are exclusively borrowed buffers of exactly the
    // lengths PQClean writes; `pk` is readable for PUBLICKEYBYTES.
    let rc = unsafe { hqc_ffi::PQCLEAN_HQC256_CLEAN_crypto_kem_enc(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) };
    if rc != 0 {
        return Err(PqError::Failed { what: "HQC-256 encapsulation", code: rc });
    }
    Ok(())
}

/// HQC-256 decapsulation of `ct` with secret key `sk` into `ss`
/// (`PQCLEAN_HQC256_CLEAN_crypto_kem_dec`).
///
/// **Explicit rejection.** The C function returns -1 when the ciphertext is
/// not the encryption the key's owner would have been sent, after writing an
/// implicit-rejection value to `ss`. That value is the subject of
/// CVE-2025-48946 (in this revision it does not depend on the ciphertext's
/// salt, so many malformed ciphertexts share one). This function never
/// hands it out: on failure `ss` is zeroed and `PqError::Failed` is
/// returned, and the caller must abort. That is safe only for a key used
/// for ONE decapsulation (the handshake's ephemeral key): a long-lived key
/// behind this function would give a decryption-failure oracle.
/// The C function reaches about 176 KB of stack (measured, x86-64), the
/// deepest of the three: below [`crate::STACK_SCRUB_BYTES`].
#[cfg(feature = "hqc")]
pub fn hqc256_decapsulate(sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), PqError> {
    check_len("HQC-256 secret key", sk.len(), HQC256_SECRET_KEY_BYTES)?;
    check_len("HQC-256 ciphertext", ct.len(), HQC256_CIPHERTEXT_BYTES)?;
    check_len("HQC-256 shared secret", ss.len(), HQC256_SHARED_SECRET_BYTES)?;
    if !hqc256_ciphertext_is_canonical(ct) {
        return Err(PqError::BadEncoding { what: "HQC-256 ciphertext" });
    }
    // SAFETY: `ss` is an exclusively borrowed buffer of exactly BYTES;
    // `ct` and `sk` are readable for CIPHERTEXTBYTES and SECRETKEYBYTES.
    let rc = unsafe { hqc_ffi::PQCLEAN_HQC256_CLEAN_crypto_kem_dec(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
    if rc != 0 {
        zeroize::Zeroize::zeroize(ss);
        return Err(PqError::Failed { what: "HQC-256 decapsulation", code: rc });
    }
    Ok(())
}

#[cfg(all(test, feature = "mlkem"))]
mod mlkem_tests {
    use super::*;
    use pqcrypto_mlkem::mlkem768;
    use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};

    /// Interoperable with the wrapper in both directions (whichever variant,
    /// clean or AVX2, it dispatches to), and byte-identical key generation
    /// under the same seeded randomness.
    #[test]
    fn mlkem768_matches_the_pqcrypto_wrapper() {
        let mut pk = vec![0u8; MLKEM768_PUBLIC_KEY_BYTES];
        let mut sk = crate::SecretBytes::zeroed(MLKEM768_SECRET_KEY_BYTES);
        mlkem768_keypair(&mut pk, &mut sk).unwrap();
        // Wrapper encapsulates to our key; we decapsulate.
        let (wss, wct) = mlkem768::encapsulate(&mlkem768::PublicKey::from_bytes(&pk).unwrap());
        let mut ss = crate::SecretBytes::zeroed(MLKEM768_SHARED_SECRET_BYTES);
        mlkem768_decapsulate(&sk, wct.as_bytes(), &mut ss).unwrap();
        assert_eq!(ss.as_slice(), wss.as_bytes());
        // We encapsulate to a wrapper key; the wrapper decapsulates.
        let (wpk, wsk) = mlkem768::keypair();
        let mut ct = vec![0u8; MLKEM768_CIPHERTEXT_BYTES];
        let mut ss2 = crate::SecretBytes::zeroed(MLKEM768_SHARED_SECRET_BYTES);
        mlkem768_encapsulate(wpk.as_bytes(), &mut ct, &mut ss2).unwrap();
        let back = mlkem768::decapsulate(&mlkem768::Ciphertext::from_bytes(&ct).unwrap(), &wsk);
        assert_eq!(ss2.as_slice(), back.as_bytes());
        // Seeded key generation: the same bytes as the wrapper.
        let seed = [0x6Bu8; 32];
        let (wpk, wsk) = pqcrypto_internals::with_seeded_rng_scope(&seed, mlkem768::keypair);
        let (pk, sk) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
            let mut pk = vec![0u8; MLKEM768_PUBLIC_KEY_BYTES];
            let mut sk = crate::SecretBytes::zeroed(MLKEM768_SECRET_KEY_BYTES);
            mlkem768_keypair(&mut pk, &mut sk).unwrap();
            (pk, sk)
        });
        assert_eq!((pk.as_slice(), sk.as_slice()), (wpk.as_bytes(), wsk.as_bytes()));
        assert!(matches!(mlkem768_decapsulate(&sk, &[0u8; 10], &mut [0u8; 32]), Err(PqError::BadLength { .. })));
    }
}

#[cfg(all(test, feature = "mlkem"))]
mod mlkem1024_tests {
    use super::*;
    use crate::test_support::{dead_stack_below_caller, residue};
    use pqcrypto_mlkem::mlkem1024;
    use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};

    fn keypair() -> (Vec<u8>, crate::SecretBytes) {
        let mut pk = vec![0u8; MLKEM1024_PUBLIC_KEY_BYTES];
        let mut sk = crate::SecretBytes::zeroed(MLKEM1024_SECRET_KEY_BYTES);
        mlkem1024_keypair(&mut pk, &mut sk).unwrap();
        (pk, sk)
    }

    /// Interoperable with the wrapper in both directions (whichever variant,
    /// clean or AVX2, it dispatches to), and byte-identical key generation
    /// under the same seeded randomness.
    #[test]
    fn mlkem1024_matches_the_pqcrypto_wrapper() {
        assert_eq!(
            (MLKEM1024_PUBLIC_KEY_BYTES, MLKEM1024_SECRET_KEY_BYTES, MLKEM1024_CIPHERTEXT_BYTES, MLKEM1024_SHARED_SECRET_BYTES),
            (1568, 3168, 1568, 32),
            "FIPS 203 table 3"
        );
        let (pk, sk) = keypair();
        // Wrapper encapsulates to our key; we decapsulate.
        let (wss, wct) = mlkem1024::encapsulate(&mlkem1024::PublicKey::from_bytes(&pk).unwrap());
        let mut ss = crate::SecretBytes::zeroed(MLKEM1024_SHARED_SECRET_BYTES);
        mlkem1024_decapsulate(&sk, wct.as_bytes(), &mut ss).unwrap();
        assert_eq!(ss.as_slice(), wss.as_bytes());
        // We encapsulate to a wrapper key; the wrapper decapsulates.
        let (wpk, wsk) = mlkem1024::keypair();
        let mut ct = vec![0u8; MLKEM1024_CIPHERTEXT_BYTES];
        let mut ss2 = crate::SecretBytes::zeroed(MLKEM1024_SHARED_SECRET_BYTES);
        mlkem1024_encapsulate(wpk.as_bytes(), &mut ct, &mut ss2).unwrap();
        let back = mlkem1024::decapsulate(&mlkem1024::Ciphertext::from_bytes(&ct).unwrap(), &wsk);
        assert_eq!(ss2.as_slice(), back.as_bytes());
        // Seeded key generation: the same bytes as the wrapper.
        let seed = [0x6Cu8; 32];
        let (wpk, wsk) = pqcrypto_internals::with_seeded_rng_scope(&seed, mlkem1024::keypair);
        let (pk, sk) = pqcrypto_internals::with_seeded_rng_scope(&seed, keypair);
        assert_eq!((pk.as_slice(), sk.as_slice()), (wpk.as_bytes(), wsk.as_bytes()));
        assert!(matches!(mlkem1024_decapsulate(&sk, &[0u8; 10], &mut [0u8; 32]), Err(PqError::BadLength { .. })));
        assert!(matches!(mlkem1024_encapsulate(&pk[1..], &mut ct, &mut ss2), Err(PqError::BadLength { .. })));
        assert!(matches!(mlkem1024_keypair(&mut [0u8; 10], &mut [0u8; 10]), Err(PqError::BadLength { .. })));
    }

    /// FIPS 203 section 7.2, input check 2: a coefficient that is not below
    /// q = 3329 is refused; q - 1 is accepted; every generated key passes.
    /// (ML-KEM-768, the key exchange of handshake version 2, has the same
    /// rule: `mlkem768_encapsulation_refuses_a_key_that_fails_the_modulus_check`.)
    #[test]
    fn mlkem1024_encapsulation_refuses_a_key_that_fails_the_modulus_check() {
        let mut ct = vec![0u8; MLKEM1024_CIPHERTEXT_BYTES];
        let mut ss = crate::SecretBytes::zeroed(MLKEM1024_SHARED_SECRET_BYTES);
        for _ in 0..20 {
            let (pk, _) = keypair();
            assert!(mlkem_encapsulation_key_is_canonical(&pk), "generated keys are canonical");
        }
        let (pk, _) = keypair();
        // First coefficient (low 12 bits of bytes 0..2) and second (high 12 bits).
        let with_first = |v: u16| {
            let mut k = pk.clone();
            k[0] = v as u8;
            k[1] = (k[1] & 0xF0) | (v >> 8) as u8;
            k
        };
        let with_second = |v: u16| {
            let mut k = pk.clone();
            k[1] = (k[1] & 0x0F) | ((v & 0x0F) as u8) << 4;
            k[2] = (v >> 4) as u8;
            k
        };
        for v in [3329u16, 3330, 4095] {
            for bad in [with_first(v), with_second(v)] {
                assert!(!mlkem_encapsulation_key_is_canonical(&bad), "{v} is not below q");
                assert_eq!(
                    mlkem1024_encapsulate(&bad, &mut ct, &mut ss),
                    Err(PqError::BadEncoding { what: "ML-KEM-1024 public key" })
                );
            }
        }
        for good in [with_first(3328), with_second(3328), with_first(0), with_second(0)] {
            assert!(mlkem_encapsulation_key_is_canonical(&good));
            assert_eq!(mlkem1024_encapsulate(&good, &mut ct, &mut ss), Ok(()));
        }
        // The last coefficient pair, just before the 32-byte seed rho.
        let mut last = pk.clone();
        let n = MLKEM1024_PUBLIC_KEY_BYTES - 32;
        last[n - 1] = 0xFF;
        last[n - 2] |= 0xF0;
        assert!(!mlkem_encapsulation_key_is_canonical(&last));
        // The seed is not a coefficient: any value is canonical.
        let mut seed = pk.clone();
        seed[n..].fill(0xFF);
        assert!(mlkem_encapsulation_key_is_canonical(&seed));
        // Not a key length at all.
        assert!(!mlkem_encapsulation_key_is_canonical(&pk[..31]));
        assert!(!mlkem_encapsulation_key_is_canonical(&pk[1..]));
    }

    /// The same input check on ML-KEM-768, the key exchange of handshake
    /// version 2 (restated 2026-12-11: until then this module left the
    /// ML-KEM-768 function without the check, to keep version 2 exactly as
    /// it was, and a test asserted that; RUSTSEC-2026-0585 is the reason the
    /// check is now made for both parameter sets). A coefficient that is not
    /// below q = 3329 is refused and nothing is computed; q - 1 and 0 are
    /// accepted; every generated key passes.
    #[test]
    fn mlkem768_encapsulation_refuses_a_key_that_fails_the_modulus_check() {
        let generate = || {
            let mut pk = vec![0u8; MLKEM768_PUBLIC_KEY_BYTES];
            let mut sk = crate::SecretBytes::zeroed(MLKEM768_SECRET_KEY_BYTES);
            mlkem768_keypair(&mut pk, &mut sk).unwrap();
            pk
        };
        let mut ct = vec![0u8; MLKEM768_CIPHERTEXT_BYTES];
        let mut ss = crate::SecretBytes::zeroed(MLKEM768_SHARED_SECRET_BYTES);
        for _ in 0..20 {
            let pk = generate();
            assert!(mlkem_encapsulation_key_is_canonical(&pk), "generated keys are canonical");
            assert_eq!(mlkem768_encapsulate(&pk, &mut ct, &mut ss), Ok(()), "and are accepted");
        }
        let pk = generate();
        // First coefficient (low 12 bits of bytes 0..2) and second (high 12 bits).
        let with_first = |v: u16| {
            let mut k = pk.clone();
            k[0] = v as u8;
            k[1] = (k[1] & 0xF0) | (v >> 8) as u8;
            k
        };
        let with_second = |v: u16| {
            let mut k = pk.clone();
            k[1] = (k[1] & 0x0F) | ((v & 0x0F) as u8) << 4;
            k[2] = (v >> 4) as u8;
            k
        };
        // The last coefficient of the last polynomial, just before the
        // 32-byte seed rho.
        let n = MLKEM768_PUBLIC_KEY_BYTES - 32;
        let with_last = |v: u16| {
            let mut k = pk.clone();
            k[n - 2] = (k[n - 2] & 0x0F) | ((v & 0x0F) as u8) << 4;
            k[n - 1] = (v >> 4) as u8;
            k
        };
        for v in [3329u16, 3330, 4095] {
            for bad in [with_first(v), with_second(v), with_last(v)] {
                assert!(!mlkem_encapsulation_key_is_canonical(&bad), "{v} is not below q");
                ct.fill(0);
                let mut ss = crate::SecretBytes::zeroed(MLKEM768_SHARED_SECRET_BYTES);
                assert_eq!(
                    mlkem768_encapsulate(&bad, &mut ct, &mut ss),
                    Err(PqError::BadEncoding { what: "ML-KEM-768 public key" })
                );
                assert!(ct.iter().all(|b| *b == 0) && ss.iter().all(|b| *b == 0), "nothing was computed");
            }
        }
        for good in [with_first(3328), with_second(3328), with_last(3328), with_first(0), with_second(0), with_last(0)] {
            assert!(mlkem_encapsulation_key_is_canonical(&good));
            assert_eq!(mlkem768_encapsulate(&good, &mut ct, &mut ss), Ok(()));
        }
        // The seed is not a coefficient: any value is canonical.
        let mut seed = pk.clone();
        seed[n..].fill(0xFF);
        assert!(mlkem_encapsulation_key_is_canonical(&seed));
        assert_eq!(mlkem768_encapsulate(&seed, &mut ct, &mut ss), Ok(()));
        // The length check comes first and has its own error.
        assert!(matches!(mlkem768_encapsulate(&pk[1..], &mut ct, &mut ss), Err(PqError::BadLength { .. })));
    }

    /// CRY-4: after `scrub_stack` no copy of the decapsulation key's secret
    /// parts or of a shared secret is left in the dead frames of the C code.
    #[test]
    fn mlkem1024_leaves_no_stack_residue_once_scrubbed() {
        // Secret parts of a decapsulation key: dk_pke (384 * 4 bytes) and the
        // implicit-rejection seed z (last 32); ek and H(ek) are public.
        fn secret_parts(sk: &[u8]) -> [&[u8]; 2] {
            [&sk[..1536], &sk[sk.len() - 32..]]
        }
        let mut pk = vec![0u8; MLKEM1024_PUBLIC_KEY_BYTES];
        let mut sk = crate::SecretBytes::zeroed(MLKEM1024_SECRET_KEY_BYTES);
        let mut ct = vec![0u8; MLKEM1024_CIPHERTEXT_BYTES];
        let mut ss_r = crate::SecretBytes::zeroed(MLKEM1024_SHARED_SECRET_BYTES);
        let mut ss_i = crate::SecretBytes::zeroed(MLKEM1024_SHARED_SECRET_BYTES);
        crate::scrub_stack();
        mlkem1024_keypair(&mut pk, &mut sk).unwrap();
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        for part in secret_parts(&sk) {
            assert!(residue(&stack, part).is_empty(), "key generation left the key on the stack");
        }
        mlkem1024_encapsulate(&pk, &mut ct, &mut ss_r).unwrap();
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        assert!(residue(&stack, &ss_r).is_empty(), "encapsulation left the shared secret on the stack");
        mlkem1024_decapsulate(&sk, &ct, &mut ss_i).unwrap();
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        assert_eq!(ss_i, ss_r);
        assert!(residue(&stack, &ss_i).is_empty(), "decapsulation left the shared secret on the stack");
        for part in secret_parts(&sk) {
            assert!(residue(&stack, part).is_empty(), "decapsulation left the key on the stack");
        }
    }
}

#[cfg(all(test, feature = "hqc"))]
mod hqc256_tests {
    use super::*;
    use crate::test_support::{dead_stack_below_caller, residue};
    use pqcrypto_hqc::hqc256;
    use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};

    fn keypair() -> (Vec<u8>, crate::SecretBytes) {
        let mut pk = vec![0u8; HQC256_PUBLIC_KEY_BYTES];
        let mut sk = crate::SecretBytes::zeroed(HQC256_SECRET_KEY_BYTES);
        hqc256_keypair(&mut pk, &mut sk).unwrap();
        (pk, sk)
    }

    fn encapsulate(pk: &[u8]) -> (Vec<u8>, crate::SecretBytes) {
        let mut ct = vec![0u8; HQC256_CIPHERTEXT_BYTES];
        let mut ss = crate::SecretBytes::zeroed(HQC256_SHARED_SECRET_BYTES);
        hqc256_encapsulate(pk, &mut ct, &mut ss).unwrap();
        (ct, ss)
    }

    /// The sizes of the revision named by [`HQC256_REVISION`] (its `api.h`).
    /// A later HQC revision has other sizes: this test fails if the linked
    /// code is not that revision.
    #[test]
    fn hqc256_sizes_are_those_of_the_2023_04_30_revision() {
        assert_eq!(
            (HQC256_PUBLIC_KEY_BYTES, HQC256_SECRET_KEY_BYTES, HQC256_CIPHERTEXT_BYTES, HQC256_SHARED_SECRET_BYTES),
            (7245, 7317, 14421, 64)
        );
        assert_eq!(HQC256_REVISION, "hqc-submission_2023-04-30");
    }

    /// Both sides agree; interoperable with the `pqcrypto-hqc` wrapper in
    /// both directions; byte-identical key generation under the same seeded
    /// randomness; the secret key ends with the public key.
    #[test]
    fn hqc256_round_trip_and_wrapper_interop() {
        let (pk, sk) = keypair();
        assert_eq!(&sk[72..], pk.as_slice(), "sk = seed (40) || sigma (32) || pk");
        let (ct, ss_r) = encapsulate(&pk);
        let mut ss_i = crate::SecretBytes::zeroed(HQC256_SHARED_SECRET_BYTES);
        hqc256_decapsulate(&sk, &ct, &mut ss_i).unwrap();
        assert_eq!(ss_i, ss_r);
        assert!(ss_i.iter().any(|b| *b != 0));
        // Wrapper encapsulates to our key; we decapsulate.
        let (wss, wct) = hqc256::encapsulate(&hqc256::PublicKey::from_bytes(&pk).unwrap());
        hqc256_decapsulate(&sk, wct.as_bytes(), &mut ss_i).unwrap();
        assert_eq!(ss_i.as_slice(), wss.as_bytes());
        // We encapsulate to a wrapper key; the wrapper decapsulates.
        let (wpk, wsk) = hqc256::keypair();
        let (ct, ss) = encapsulate(wpk.as_bytes());
        let back = hqc256::decapsulate(&hqc256::Ciphertext::from_bytes(&ct).unwrap(), &wsk);
        assert_eq!(ss.as_slice(), back.as_bytes());
        // Seeded key generation: the same bytes as the wrapper.
        let seed = [0x7Du8; 32];
        let (wpk, wsk) = pqcrypto_internals::with_seeded_rng_scope(&seed, hqc256::keypair);
        let (pk, sk) = pqcrypto_internals::with_seeded_rng_scope(&seed, keypair);
        assert_eq!((pk.as_slice(), sk.as_slice()), (wpk.as_bytes(), wsk.as_bytes()));
        // Fresh randomness per call.
        let (ct1, ss1) = encapsulate(&pk);
        let (ct2, ss2) = encapsulate(&pk);
        assert_ne!(ct1, ct2);
        assert_ne!(ss1, ss2);
    }

    /// A ciphertext that is not a valid encapsulation is an ERROR and the
    /// output buffer is zeroed, wherever it was changed (u, v or the salt).
    /// The C function writes an implicit-rejection value before it returns
    /// -1, and that value is the same for every salt (CVE-2025-48946,
    /// present in this revision): the handshake never sees it. The
    /// `pqcrypto-hqc` wrapper is no alternative: it asserts on the return
    /// code, so a hostile ciphertext makes it PANIC.
    #[test]
    fn hqc256_decapsulation_rejects_explicitly_and_never_returns_the_rejection_value() {
        let (pk, sk) = keypair();
        let (ct, ss) = encapsulate(&pk);
        // What the C function leaves in its output buffer, and its return code.
        let raw = |ct: &[u8]| -> (i32, Vec<u8>) {
            assert_eq!(ct.len(), HQC256_CIPHERTEXT_BYTES);
            let mut out = vec![0u8; HQC256_SHARED_SECRET_BYTES];
            // SAFETY: buffers of exactly the lengths PQClean reads and writes.
            let rc = unsafe { hqc_ffi::PQCLEAN_HQC256_CLEAN_crypto_kem_dec(out.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
            (rc, out)
        };
        assert_eq!(raw(&ct), (0, ss.to_vec()));
        let flipped = |at: usize, mask: u8| {
            let mut c = ct.clone();
            c[at] ^= mask;
            c
        };
        let (u, v, salt) = (0usize, 7205usize, 7205 + 7200);
        assert_eq!(salt + 16, HQC256_CIPHERTEXT_BYTES, "ct = u (7205) || v (7200) || salt (16)");
        let mut rejections = Vec::new();
        for (what, bad) in [
            ("u", flipped(u, 0x01)),
            ("v", flipped(v + 10, 0x01)),
            ("salt, first byte", flipped(salt, 0x01)),
            ("salt, last byte", flipped(salt + 15, 0x80)),
        ] {
            let mut out = crate::SecretBytes::from_slice(&[0xAB; 64]);
            assert_eq!(
                hqc256_decapsulate(&sk, &bad, &mut out),
                Err(PqError::Failed { what: "HQC-256 decapsulation", code: -1 }),
                "changed {what}"
            );
            assert!(out.iter().all(|b| *b == 0), "nothing is handed out for a changed {what}");
            let (rc, value) = raw(&bad);
            assert_eq!(rc, -1, "the C function reports the changed {what}");
            assert_ne!(value, ss.as_slice());
            assert!(value.iter().any(|b| *b != 0), "the C function did write a rejection value");
            rejections.push(value);
        }
        // The flaw the explicit rejection keeps out of the key schedule: two
        // ciphertexts that differ only in the salt share one rejection value.
        assert_eq!(rejections[2], rejections[3], "CVE-2025-48946: the rejection value ignores the salt");
        assert_ne!(rejections[0], rejections[2]);
        // The wrapper panics on a rejected ciphertext (`assert_eq!` on the
        // return code, `pqcrypto-hqc` 0.2.2 `src/hqc256.rs`): production
        // code never calls it (`secret_hygiene`).
        let wsk = hqc256::SecretKey::from_bytes(&sk).unwrap();
        let bad = hqc256::Ciphertext::from_bytes(&flipped(u, 0x01)).unwrap();
        // (The panic message goes to this test's captured output.)
        let wrapper = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hqc256::decapsulate(&bad, &wsk)));
        assert!(wrapper.is_err(), "the wrapper is expected to panic on a rejected ciphertext");
        // A wrong key rejects too.
        let (_, other) = keypair();
        let mut out = crate::SecretBytes::zeroed(64);
        assert!(matches!(hqc256_decapsulate(&other, &ct, &mut out), Err(PqError::Failed { .. })));
        // And the untouched ciphertext still decapsulates.
        hqc256_decapsulate(&sk, &ct, &mut out).unwrap();
        assert_eq!(out, ss);
    }

    /// One key, one byte string: a set bit above the 57,637 bits of `s`
    /// (public key) or `u` (ciphertext) is refused before the C code runs;
    /// wrong lengths are refused.
    #[test]
    fn hqc256_refuses_non_canonical_encodings_and_wrong_lengths() {
        let (pk, sk) = keypair();
        let (ct, _) = encapsulate(&pk);
        let mut out_ct = vec![0u8; HQC256_CIPHERTEXT_BYTES];
        let mut out = crate::SecretBytes::zeroed(HQC256_SHARED_SECRET_BYTES);
        for _ in 0..8 {
            let (p, _) = keypair();
            let (c, _) = encapsulate(&p);
            assert!(hqc256_public_key_is_canonical(&p) && hqc256_ciphertext_is_canonical(&c), "generated values are canonical");
        }
        for bit in [0x20u8, 0x40, 0x80] {
            let mut bad_pk = pk.clone();
            bad_pk[HQC256_PUBLIC_KEY_BYTES - 1] |= bit;
            assert!(!hqc256_public_key_is_canonical(&bad_pk));
            assert_eq!(
                hqc256_encapsulate(&bad_pk, &mut out_ct, &mut out),
                Err(PqError::BadEncoding { what: "HQC-256 public key" })
            );
            let mut bad_ct = ct.clone();
            bad_ct[7204] |= bit;
            assert!(!hqc256_ciphertext_is_canonical(&bad_ct));
            assert_eq!(
                hqc256_decapsulate(&sk, &bad_ct, &mut out),
                Err(PqError::BadEncoding { what: "HQC-256 ciphertext" })
            );
        }
        assert!(!hqc256_public_key_is_canonical(&pk[1..]));
        assert!(!hqc256_ciphertext_is_canonical(&ct[1..]));
        assert!(matches!(hqc256_keypair(&mut [0u8; 10], &mut [0u8; 10]), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_encapsulate(&pk[1..], &mut out_ct, &mut out), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_encapsulate(&pk, &mut out_ct[1..], &mut out), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_encapsulate(&pk, &mut out_ct, &mut [0u8; 32]), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_decapsulate(&sk[1..], &ct, &mut out), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_decapsulate(&sk, &ct[1..], &mut out), Err(PqError::BadLength { .. })));
        assert!(matches!(hqc256_decapsulate(&sk, &ct, &mut [0u8; 32]), Err(PqError::BadLength { .. })));
    }

    /// CRY-4: HQC's C code keeps the key seed, sigma and the shared secret
    /// in stack frames up to about 176 KB below the caller. Control: without
    /// `scrub_stack` the key seed is found there. With it (what every caller
    /// does) nothing is.
    #[test]
    fn hqc256_leaves_no_stack_residue_once_scrubbed() {
        // Secret parts of a secret key: the seed of x and y (40 bytes) and
        // sigma (32); the rest is the public key.
        fn secret_parts(sk: &[u8]) -> [&[u8]; 2] {
            [&sk[..40], &sk[40..72]]
        }
        let mut pk = vec![0u8; HQC256_PUBLIC_KEY_BYTES];
        let mut sk = crate::SecretBytes::zeroed(HQC256_SECRET_KEY_BYTES);
        let mut ct = vec![0u8; HQC256_CIPHERTEXT_BYTES];
        let mut ss_r = crate::SecretBytes::zeroed(HQC256_SHARED_SECRET_BYTES);
        let mut ss_i = crate::SecretBytes::zeroed(HQC256_SHARED_SECRET_BYTES);

        crate::scrub_stack();
        hqc256_keypair(&mut pk, &mut sk).unwrap();
        let stack = dead_stack_below_caller();
        assert!(
            secret_parts(&sk).iter().any(|part| !residue(&stack, part).is_empty()),
            "control: the C key generator leaves the key seed in its dead frames"
        );
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        for part in secret_parts(&sk) {
            assert!(residue(&stack, part).is_empty(), "key generation left the key on the stack");
        }

        hqc256_encapsulate(&pk, &mut ct, &mut ss_r).unwrap();
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        assert!(residue(&stack, &ss_r).is_empty(), "encapsulation left the shared secret on the stack");

        hqc256_decapsulate(&sk, &ct, &mut ss_i).unwrap();
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        assert_eq!(ss_i, ss_r);
        assert!(residue(&stack, &ss_i).is_empty(), "decapsulation left the shared secret on the stack");
        for part in secret_parts(&sk) {
            assert!(residue(&stack, part).is_empty(), "decapsulation left the key on the stack");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};

    /// Byte-identical to the wrappers under the same seeded randomness: the
    /// key pair, and the signatures (both signers draw randomness).
    #[test]
    fn matches_the_pqcrypto_wrappers_byte_for_byte() {
        use pqcrypto_falcon::falcon1024;
        use pqcrypto_mldsa::mldsa65;
        let seed = [0x5Cu8; 32];
        let msg = b"gnb-secret pq equivalence";
        let (wpk, wsk, wsig) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
            let (pk, sk) = mldsa65::keypair();
            let sig = mldsa65::detached_sign(msg, &sk);
            (pk.as_bytes().to_vec(), sk.as_bytes().to_vec(), sig.as_bytes().to_vec())
        });
        let (pk, sk, sig) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
            let mut pk = vec![0u8; MLDSA65_PUBLIC_KEY_BYTES];
            let mut sk = crate::SecretBytes::zeroed(MLDSA65_SECRET_KEY_BYTES);
            mldsa65_keypair(&mut pk, &mut sk).unwrap();
            let sig = mldsa65_sign(&sk, msg).unwrap();
            (pk, sk, sig)
        });
        assert_eq!((pk.as_slice(), sk.as_slice(), sig.as_slice()), (wpk.as_slice(), wsk.as_slice(), wsig.as_slice()));
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_BYTES);
        let ds = mldsa65::DetachedSignature::from_bytes(&sig).unwrap();
        assert!(mldsa65::verify_detached_signature(&ds, msg, &mldsa65::PublicKey::from_bytes(&pk).unwrap()).is_ok());

        let (wpk, wsk, wsig) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
            let (pk, sk) = falcon1024::keypair();
            let sig = falcon1024::detached_sign(msg, &sk);
            (pk.as_bytes().to_vec(), sk.as_bytes().to_vec(), sig.as_bytes().to_vec())
        });
        let (pk, sk, sig) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
            let mut pk = vec![0u8; FALCON1024_PUBLIC_KEY_BYTES];
            let mut sk = crate::SecretBytes::zeroed(FALCON1024_SECRET_KEY_BYTES);
            falcon1024_keypair(&mut pk, &mut sk).unwrap();
            let sig = falcon1024_sign(&sk, msg).unwrap();
            (pk, sk, sig)
        });
        assert_eq!((pk.as_slice(), sk.as_slice(), sig.as_slice()), (wpk.as_slice(), wsk.as_slice(), wsig.as_slice()));
        let ds = falcon1024::DetachedSignature::from_bytes(&sig).unwrap();
        assert!(falcon1024::verify_detached_signature(&ds, msg, &falcon1024::PublicKey::from_bytes(&pk).unwrap()).is_ok());
    }

    #[test]
    fn wrong_lengths_and_undecodable_keys_are_errors() {
        let mut pk = vec![0u8; MLDSA65_PUBLIC_KEY_BYTES];
        assert!(matches!(mldsa65_keypair(&mut pk, &mut [0u8; 10]), Err(PqError::BadLength { .. })));
        assert!(matches!(mldsa65_sign(&[0u8; 10], b"m"), Err(PqError::BadLength { .. })));
        assert!(matches!(falcon1024_sign(&[0u8; 10], b"m"), Err(PqError::BadLength { .. })));
        // An all-zero Falcon key has a bad header byte: the C signer refuses.
        assert!(matches!(falcon1024_sign(&[0u8; FALCON1024_SECRET_KEY_BYTES], b"m"), Err(PqError::Failed { .. })));
    }
}
