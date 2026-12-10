//! The encrypted secret-key file of one release signer.
//!
//! # Layout (version 1, exactly 262 bytes, integers big-endian)
//!
//! ```text
//! offset  length  field
//!      0       8  magic "RLSGKEY1" (format and version)
//!      8       2  signature algorithm id: 1 = SLH-DSA-SHAKE-256s
//!     10       2  KDF id: 1 = Argon2id, version 0x13 (RFC 9106), 32-byte output
//!     12       4  Argon2id memory cost in KiB
//!     16       4  Argon2id time cost (passes)
//!     20       4  Argon2id parallelism (lanes)
//!     24      16  Argon2id salt (random per file)
//!     40       2  AEAD id: 1 = AES-256-GCM, 96-bit nonce, 128-bit tag
//!     42      12  AEAD nonce (random per file)
//!     54      64  public key (PK.seed ‖ PK.root), in clear
//!    118     144  AES-256-GCM( secret key, 128 bytes ) ‖ tag, 16 bytes
//! ```
//!
//! * The AEAD key is `Argon2id(password, salt, memory, passes, lanes)`, 32
//!   bytes. Salt and nonce are fresh for every file, so a (key, nonce) pair
//!   is never used twice.
//! * **The associated data is the whole header, bytes 0 to 117**: magic,
//!   algorithm, KDF id and parameters, salt, AEAD id, nonce and public key.
//!   No header field can be changed without failing the tag. (The wallet key
//!   file of this repository binds its version, network and public key;
//!   here every header byte is bound.)
//! * Argon2id parameters are bounded when a file is opened, before any
//!   memory is allocated: memory 64 MiB to 1 GiB, 3 to 16 passes, 1 to 16
//!   lanes. The ceilings are the wallet's (a crafted file cannot ask for
//!   terabytes); the floor refuses a file sealed with a weakened KDF. New
//!   files use 256 MiB, 4 passes, 4 lanes, the wallet's parameters.
//! * After the tag verifies, the decrypted secret key must end with the
//!   header's public key and must be consistent (`PK.root` recomputed from
//!   the seeds). A wrong password, a damaged file and a file that fails
//!   those checks are reported with the same words, so a crafted file
//!   cannot be used to test passwords in bulk through the error message.
//! * A new password must be at least 12 characters and not on the short
//!   list of common passwords (the wallet's rule and list).

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::slh;

/// Magic of a version 1 key file.
pub const MAGIC: &[u8; 8] = b"RLSGKEY1";
/// KDF id of Argon2id version 0x13.
pub const KDF_ARGON2ID: u16 = 1;
/// AEAD id of AES-256-GCM.
pub const AEAD_AES_256_GCM: u16 = 1;
/// Salt length.
pub const SALT_LEN: usize = 16;
/// Nonce length.
pub const NONCE_LEN: usize = 12;
/// Tag length.
pub const TAG_LEN: usize = 16;
/// Length of the header (the associated data).
pub const HEADER_LEN: usize = 8 + 2 + 2 + 4 + 4 + 4 + SALT_LEN + 2 + NONCE_LEN + slh::PUBLIC_KEY_LEN;
/// Length of a key file.
pub const FILE_LEN: usize = HEADER_LEN + slh::SECRET_KEY_LEN + TAG_LEN;
/// Shortest new password, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;

const _: () = assert!(HEADER_LEN == 118 && FILE_LEN == 262);

/// Argon2id parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes.
    pub passes: u32,
    /// Lanes.
    pub lanes: u32,
}

impl KdfParams {
    /// Parameters of new key files: 256 MiB, 4 passes, 4 lanes (the wallet
    /// key file's, crates/gnb-crypto/src/wallet/encryption.rs).
    pub const DEFAULT: KdfParams = KdfParams { memory_kib: 262_144, passes: 4, lanes: 4 };
    /// The weakest parameters accepted: 64 MiB, 3 passes, 1 lane (64 MiB and
    /// 3 passes are RFC 9106's second recommended option).
    pub const FLOOR: KdfParams = KdfParams { memory_kib: 65_536, passes: 3, lanes: 1 };
    /// The strongest parameters accepted: 1 GiB, 16 passes, 16 lanes (the
    /// wallet's ceilings: a file cannot ask for more).
    pub const CEILING: KdfParams = KdfParams { memory_kib: 1_048_576, passes: 16, lanes: 16 };

    /// Refuse parameters outside the floor and the ceiling.
    pub fn check(&self) -> Result<(), String> {
        let (f, c) = (Self::FLOOR, Self::CEILING);
        let ok = (f.memory_kib..=c.memory_kib).contains(&self.memory_kib)
            && (f.passes..=c.passes).contains(&self.passes)
            && (f.lanes..=c.lanes).contains(&self.lanes);
        if ok {
            Ok(())
        } else {
            Err(format!(
                "Argon2id parameters out of bounds (memory {} KiB, {} passes, {} lanes; accepted: {} to {} KiB, {} to {} passes, {} to {} lanes)",
                self.memory_kib, self.passes, self.lanes, f.memory_kib, c.memory_kib, f.passes, c.passes, f.lanes, c.lanes
            ))
        }
    }
}

/// Why a key file was not opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Not a version 1 key file of this tool, or parameters out of bounds.
    Malformed(String),
    /// The tag did not verify, or the decrypted key is not consistent with
    /// the header. One error for all of them (see the module documentation).
    WrongPasswordOrCorrupted,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Malformed(why) => write!(f, "{why}"),
            OpenError::WrongPasswordOrCorrupted => write!(f, "wrong password, or the key file is corrupted"),
        }
    }
}

/// The rule for a new password: at least 12 characters and not one of the
/// common passwords of that length (the wallet's rule and list; the
/// comparison ignores case and surrounding white space).
pub fn check_new_password(password: &str) -> Result<(), String> {
    const DENYLIST: &[&str] = &[
        "password1234", "password12345", "passwordpassword", "123456789012", "1234567890123", "12345678901234",
        "qwertyuiopas", "qwertyuiop12", "qwerty1234567", "letmeinplease", "welcomewelcome", "administrator",
        "qwerty12345", "iloveyoumost", "monkeymonkey123", "dragonballz12", "testtesttest", "ababababab12",
    ];
    let chars = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(format!("the password must be at least {MIN_PASSWORD_CHARS} characters (it has {chars})"));
    }
    let normalized = Zeroizing::new(password.trim().to_lowercase());
    if DENYLIST.contains(&normalized.as_str()) {
        return Err("the password is on the list of common passwords; use a phrase of several random words".into());
    }
    let first = password.chars().next();
    if password.chars().all(|c| Some(c) == first) {
        return Err("the password is one character repeated".into());
    }
    Ok(())
}

fn derive_key(password: &[u8], salt: &[u8; SALT_LEN], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(kdf.memory_kib, kdf.passes, kdf.lanes, Some(32)).map_err(|e| format!("Argon2id parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut key[..])
        .map_err(|e| format!("Argon2id: {e}"))?;
    Ok(key)
}

fn header(kdf: KdfParams, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN], public_key: &slh::PublicKey) -> Vec<u8> {
    let mut h = Vec::with_capacity(FILE_LEN);
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(&slh::ALGORITHM_ID.to_be_bytes());
    h.extend_from_slice(&KDF_ARGON2ID.to_be_bytes());
    h.extend_from_slice(&kdf.memory_kib.to_be_bytes());
    h.extend_from_slice(&kdf.passes.to_be_bytes());
    h.extend_from_slice(&kdf.lanes.to_be_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(&AEAD_AES_256_GCM.to_be_bytes());
    h.extend_from_slice(nonce);
    h.extend_from_slice(public_key);
    debug_assert_eq!(h.len(), HEADER_LEN);
    h
}

/// Seal `secret_key` under `password` with the given parameters, salt and
/// nonce. The caller guarantees the salt and the nonce are fresh
/// ([`seal`] draws them); this entry point exists for fixed test vectors.
pub fn seal_with(
    secret_key: &[u8; slh::SECRET_KEY_LEN],
    password: &[u8],
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, String> {
    kdf.check()?;
    slh::check_secret_key(secret_key)?;
    let public_key = slh::public_key_of(secret_key);
    let mut file = header(kdf, salt, nonce, &public_key);
    let key = derive_key(password, salt, kdf)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    let sealed = cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: &secret_key[..], aad: &file })
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;
    file.extend_from_slice(&sealed);
    debug_assert_eq!(file.len(), FILE_LEN);
    Ok(file)
}

/// Seal `secret_key` under `password`: fresh salt and nonce from the
/// operating system, the default Argon2id parameters.
pub fn seal(secret_key: &[u8; slh::SECRET_KEY_LEN], password: &[u8]) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut salt).map_err(|e| format!("the operating system gave no randomness: {e}"))?;
    OsRng.try_fill_bytes(&mut nonce).map_err(|e| format!("the operating system gave no randomness: {e}"))?;
    seal_with(secret_key, password, KdfParams::DEFAULT, &salt, &nonce)
}

struct Header {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    public_key: slh::PublicKey,
}

fn parse_header(file: &[u8]) -> Result<Header, String> {
    if file.len() < MAGIC.len() || &file[..MAGIC.len()] != MAGIC {
        return Err("not a relsig secret-key file (version 1)".into());
    }
    if file.len() != FILE_LEN {
        return Err(format!("a relsig secret-key file is {FILE_LEN} bytes, this one is {}", file.len()));
    }
    let u16_at = |at: usize| u16::from_be_bytes([file[at], file[at + 1]]);
    let u32_at = |at: usize| u32::from_be_bytes([file[at], file[at + 1], file[at + 2], file[at + 3]]);
    if u16_at(8) != slh::ALGORITHM_ID {
        return Err(format!("unsupported signature algorithm id {} in the key file (this tool signs with {} only)", u16_at(8), slh::ALGORITHM_NAME));
    }
    if u16_at(10) != KDF_ARGON2ID {
        return Err(format!("unsupported KDF id {} in the key file", u16_at(10)));
    }
    let kdf = KdfParams { memory_kib: u32_at(12), passes: u32_at(16), lanes: u32_at(20) };
    kdf.check()?;
    if u16_at(40) != AEAD_AES_256_GCM {
        return Err(format!("unsupported AEAD id {} in the key file", u16_at(40)));
    }
    Ok(Header {
        kdf,
        salt: file[24..40].try_into().expect("16 bytes"),
        nonce: file[42..54].try_into().expect("12 bytes"),
        public_key: file[54..118].try_into().expect("64 bytes"),
    })
}

/// The public key written in the header of a key file. It is NOT
/// authenticated until [`open`] succeeds.
pub fn header_public_key(file: &[u8]) -> Result<slh::PublicKey, String> {
    Ok(parse_header(file)?.public_key)
}

/// Open a key file: the secret key and its public key.
pub fn open(file: &[u8], password: &[u8]) -> Result<(slh::SecretKey, slh::PublicKey), OpenError> {
    let h = parse_header(file).map_err(OpenError::Malformed)?;
    let key = derive_key(password, &h.salt, h.kdf).map_err(OpenError::Malformed)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    let mut buffer = Zeroizing::new(file[HEADER_LEN..].to_vec());
    cipher
        .decrypt_in_place(Nonce::from_slice(&h.nonce), &file[..HEADER_LEN], &mut *buffer)
        .map_err(|_| OpenError::WrongPasswordOrCorrupted)?;
    let mut secret: slh::SecretKey = Zeroizing::new([0u8; slh::SECRET_KEY_LEN]);
    if buffer.len() != slh::SECRET_KEY_LEN {
        return Err(OpenError::WrongPasswordOrCorrupted);
    }
    secret.copy_from_slice(&buffer);
    if slh::public_key_of(&secret) != h.public_key || slh::check_secret_key(&secret).is_err() {
        return Err(OpenError::WrongPasswordOrCorrupted);
    }
    Ok((secret, h.public_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"correct horse battery staple";
    const SALT: [u8; SALT_LEN] = [0x11; SALT_LEN];
    const NONCE: [u8; NONCE_LEN] = [0x22; NONCE_LEN];

    fn key() -> (slh::PublicKey, slh::SecretKey) {
        slh::keypair_from_seeds(&[1; 32], &[2; 32], &[3; 32])
    }

    /// One sealed file at the floor parameters, shared by the tests (each
    /// Argon2id run at the floor takes 64 MiB).
    fn sealed() -> &'static [u8] {
        static FILE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        FILE.get_or_init(|| seal_with(&key().1, PASSWORD, KdfParams::FLOOR, &SALT, &NONCE).unwrap())
    }

    #[test]
    fn layout() {
        let (pk, _) = key();
        let file = sealed();
        assert_eq!(file.len(), 262);
        assert_eq!(&file[0..8], b"RLSGKEY1");
        assert_eq!(&file[8..10], &[0, 1]);
        assert_eq!(&file[10..12], &[0, 1]);
        assert_eq!(&file[12..16], &65_536u32.to_be_bytes());
        assert_eq!(&file[16..20], &3u32.to_be_bytes());
        assert_eq!(&file[20..24], &1u32.to_be_bytes());
        assert_eq!(&file[24..40], &SALT);
        assert_eq!(&file[40..42], &[0, 1]);
        assert_eq!(&file[42..54], &NONCE);
        assert_eq!(&file[54..118], &pk);
        assert_eq!(header_public_key(file).unwrap(), pk);
        // The secret key is not in the file in clear.
        let (_, sk) = key();
        assert!(!file.windows(32).any(|w| w == &sk[..32] || w == &sk[32..64]));
    }

    #[test]
    fn open_round_trip_and_wrong_password() {
        let (pk, sk) = key();
        let (opened, opened_pk) = open(sealed(), PASSWORD).unwrap();
        assert_eq!(&opened[..], &sk[..]);
        assert_eq!(opened_pk, pk);
        assert_eq!(open(sealed(), b"correct horse battery stapl").unwrap_err(), OpenError::WrongPasswordOrCorrupted);
        assert_eq!(open(sealed(), b"").unwrap_err(), OpenError::WrongPasswordOrCorrupted);
    }

    /// Every byte of the header is authenticated: flipping one bit anywhere
    /// in the file is refused (as malformed where the field is checked
    /// before the KDF runs, as a failed tag everywhere else).
    #[test]
    fn every_header_byte_and_every_ciphertext_byte_is_bound() {
        let file = sealed();
        // One position in every field, checked through the real `open`.
        // (Flipping every bit of 262 bytes would run Argon2id 2,096 times;
        // the associated data is one contiguous slice, so one position per
        // field shows the slice covers the field.)
        for at in [0, 7, 9, 11, 15, 19, 23, 24, 39, 41, 42, 53, 54, 117, 118, 200, 245, 246, 261] {
            let mut bad = file.to_vec();
            bad[at] ^= 0x01;
            assert!(open(&bad, PASSWORD).is_err(), "byte {at}");
        }
        // The public key and the nonce are checked by the tag only.
        for at in [42, 53, 54, 117] {
            let mut bad = file.to_vec();
            bad[at] ^= 0x80;
            assert_eq!(open(&bad, PASSWORD).unwrap_err(), OpenError::WrongPasswordOrCorrupted, "byte {at}");
        }
    }

    #[test]
    fn malformed_files() {
        let file = sealed();
        let malformed = |bytes: &[u8]| match open(bytes, PASSWORD) {
            Err(OpenError::Malformed(why)) => why,
            other => panic!("expected Malformed, got {other:?}"),
        };
        assert!(malformed(&[]).contains("not a relsig secret-key file"));
        assert!(malformed(b"RLSGKEY2").contains("not a relsig secret-key file"));
        assert!(malformed(&file[..FILE_LEN - 1]).contains("262 bytes"));
        let mut long = file.to_vec();
        long.push(0);
        assert!(malformed(&long).contains("262 bytes"));
        let with = |at: usize, bytes: &[u8]| {
            let mut f = file.to_vec();
            f[at..at + bytes.len()].copy_from_slice(bytes);
            f
        };
        assert!(malformed(&with(8, &[0, 2])).contains("unsupported signature algorithm id 2"));
        assert!(malformed(&with(10, &[0, 2])).contains("unsupported KDF id 2"));
        assert!(malformed(&with(40, &[0, 2])).contains("unsupported AEAD id 2"));
    }

    /// Out-of-bounds Argon2id parameters are refused before the KDF runs
    /// (the test would not finish, or would need a terabyte, otherwise).
    #[test]
    fn kdf_bounds_are_enforced_before_the_kdf_runs() {
        let file = sealed();
        let with_kdf = |m: u32, t: u32, p: u32| {
            let mut f = file.to_vec();
            f[12..16].copy_from_slice(&m.to_be_bytes());
            f[16..20].copy_from_slice(&t.to_be_bytes());
            f[20..24].copy_from_slice(&p.to_be_bytes());
            f
        };
        for (m, t, p) in [(u32::MAX, 3, 1), (1_048_577, 3, 1), (65_535, 3, 1), (8, 1, 1), (65_536, 2, 1), (65_536, 17, 1),
                          (65_536, u32::MAX, 1), (65_536, 3, 0), (65_536, 3, 17), (0, 0, 0)] {
            match open(&with_kdf(m, t, p), PASSWORD) {
                Err(OpenError::Malformed(why)) => assert!(why.contains("out of bounds"), "{why}"),
                other => panic!("({m}, {t}, {p}): expected Malformed, got {other:?}"),
            }
        }
        let (_, sk) = key();
        for weak in [KdfParams { memory_kib: 1024, passes: 1, lanes: 1 }, KdfParams { memory_kib: 65_536, passes: 2, lanes: 1 },
                     KdfParams { memory_kib: 2_000_000, passes: 3, lanes: 1 }] {
            assert!(seal_with(&sk, PASSWORD, weak, &SALT, &NONCE).unwrap_err().contains("out of bounds"));
        }
        assert!(KdfParams::DEFAULT.check().is_ok() && KdfParams::FLOOR.check().is_ok() && KdfParams::CEILING.check().is_ok());
    }

    /// A file whose tag verifies but whose content is not a consistent key
    /// (sealed by someone who knows the password) gives the same error as a
    /// wrong password.
    #[test]
    fn inconsistent_content_is_reported_as_a_wrong_password() {
        let (pk, sk) = key();
        let key = derive_key(PASSWORD, &SALT, KdfParams::FLOOR).unwrap();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
        let seal_raw = |content: &[u8], header_pk: &slh::PublicKey| {
            let mut file = header(KdfParams::FLOOR, &SALT, &NONCE, header_pk);
            let sealed = cipher.encrypt(Nonce::from_slice(&NONCE), Payload { msg: content, aad: &file }).unwrap();
            file.extend_from_slice(&sealed);
            file
        };
        // The genuine content opens.
        assert!(open(&seal_raw(&sk[..], &pk), PASSWORD).is_ok());
        // Another key's public key in the header.
        let (other_pk, _) = slh::keypair_from_seeds(&[9; 32], &[9; 32], &[9; 32]);
        assert_eq!(open(&seal_raw(&sk[..], &other_pk), PASSWORD).unwrap_err(), OpenError::WrongPasswordOrCorrupted);
        // A secret key whose root does not match its seeds.
        let mut broken = *sk;
        broken[0] ^= 1;
        assert_eq!(open(&seal_raw(&broken, &pk), PASSWORD).unwrap_err(), OpenError::WrongPasswordOrCorrupted);
        // `seal_with` itself refuses such a key.
        assert!(seal_with(&broken, PASSWORD, KdfParams::FLOOR, &SALT, &NONCE).is_err());
    }

    #[test]
    fn new_files_use_fresh_salt_and_nonce_and_the_default_parameters() {
        let (_, sk) = key();
        let a = seal(&sk, PASSWORD).unwrap();
        let b = seal(&sk, PASSWORD).unwrap();
        assert_ne!(a[24..40], b[24..40], "salt");
        assert_ne!(a[42..54], b[42..54], "nonce");
        assert_ne!(a[118..], b[118..], "ciphertext");
        assert_eq!(&a[12..16], &262_144u32.to_be_bytes());
        assert_eq!(&a[16..20], &4u32.to_be_bytes());
        assert_eq!(&a[20..24], &4u32.to_be_bytes());
        assert_eq!(&open(&a, PASSWORD).unwrap().0[..], &sk[..]);
    }

    #[test]
    fn password_rule() {
        assert!(check_new_password("correct horse battery staple").is_ok());
        assert!(check_new_password("twelve chars").is_ok());
        assert!(check_new_password("eleven char").unwrap_err().contains("at least 12 characters (it has 11)"));
        assert!(check_new_password("").is_err());
        // Characters, not bytes: eleven two-byte characters are 22 bytes.
        assert!(check_new_password("ééééééééééé").is_err());
        for common in ["password1234", "PASSWORD1234", "  passwordpassword  ", "administrator", "testtesttest"] {
            assert!(check_new_password(common).unwrap_err().contains("common passwords"), "{common:?}");
        }
        assert!(check_new_password("aaaaaaaaaaaaaaaa").unwrap_err().contains("one character repeated"));
    }
}
