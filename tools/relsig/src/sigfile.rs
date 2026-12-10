//! The detached SLH-DSA signature file: one file per signer.
//!
//! # Layout (version 1, exactly 29,866 bytes, integers big-endian)
//!
//! ```text
//! offset  length  field
//!      0       8  magic "RLSGSIG1" (format and version)
//!      8       2  signature algorithm id: 1 = SLH-DSA-SHAKE-256s, pure,
//!                 context "relsig/v1/<project>"
//!     10      64  the signer's public key (PK.seed ‖ PK.root)
//!     74  29,792  the signature over the canonical manifest bytes
//! ```
//!
//! The public key in the file only says which pinned key to check the
//! signature against: the verifier looks it up in its key set and refuses a
//! key that is not there. Nothing in this file is trusted.
//!
//! A file of any other length is refused, whatever it holds: a truncated
//! file, a file with bytes after the signature, a signature of another
//! parameter set.

use crate::slh;

/// Magic of a version 1 signature file.
pub const MAGIC: &[u8; 8] = b"RLSGSIG1";
/// Offset of the public key.
pub const PUBLIC_KEY_OFFSET: usize = 10;
/// Offset of the signature.
pub const SIGNATURE_OFFSET: usize = PUBLIC_KEY_OFFSET + slh::PUBLIC_KEY_LEN;
/// Length of a signature file.
pub const FILE_LEN: usize = SIGNATURE_OFFSET + slh::SIGNATURE_LEN;

const _: () = assert!(SIGNATURE_OFFSET == 74 && FILE_LEN == 29_866);

/// A parsed signature file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureFile {
    /// The public key the file names.
    pub public_key: slh::PublicKey,
    /// The 29,792 signature bytes.
    pub signature: Vec<u8>,
}

impl SignatureFile {
    /// The file bytes for `signature` made by `public_key`.
    pub fn encode(public_key: &slh::PublicKey, signature: &[u8]) -> Result<Vec<u8>, String> {
        if signature.len() != slh::SIGNATURE_LEN {
            return Err(format!("an {} signature is {} bytes, not {}", slh::ALGORITHM_NAME, slh::SIGNATURE_LEN, signature.len()));
        }
        let mut out = Vec::with_capacity(FILE_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&slh::ALGORITHM_ID.to_be_bytes());
        out.extend_from_slice(public_key);
        out.extend_from_slice(signature);
        Ok(out)
    }

    /// Parse the bytes of a signature file. Exact: the magic, the algorithm
    /// id and the length must all be those of version 1.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < MAGIC.len() + 2 {
            return Err(format!("truncated: {} bytes, a signature file is {FILE_LEN}", bytes.len()));
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return Err("not a relsig signature file (version 1)".into());
        }
        let algorithm = u16::from_be_bytes([bytes[8], bytes[9]]);
        if algorithm != slh::ALGORITHM_ID {
            return Err(format!("wrong parameter set: algorithm id {algorithm} (this tool accepts {} only, id {})", slh::ALGORITHM_NAME, slh::ALGORITHM_ID));
        }
        if bytes.len() < FILE_LEN {
            return Err(format!("truncated: {} bytes, a signature file is {FILE_LEN}", bytes.len()));
        }
        if bytes.len() > FILE_LEN {
            return Err(format!("oversized: {} bytes, a signature file is {FILE_LEN}", bytes.len()));
        }
        Ok(SignatureFile {
            public_key: bytes[PUBLIC_KEY_OFFSET..SIGNATURE_OFFSET].try_into().expect("64 bytes"),
            signature: bytes[SIGNATURE_OFFSET..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let signature: Vec<u8> = (0..slh::SIGNATURE_LEN).map(|i| (i % 251) as u8).collect();
        SignatureFile::encode(&[0xab; 64], &signature).unwrap()
    }

    #[test]
    fn layout_and_round_trip() {
        let file = sample();
        assert_eq!(file.len(), 29_866);
        assert_eq!(&file[..8], b"RLSGSIG1");
        assert_eq!(&file[8..10], &[0, 1]);
        assert_eq!(&file[10..74], &[0xab; 64]);
        assert_eq!(file[74], 0);
        assert_eq!(file[75], 1);
        let parsed = SignatureFile::parse(&file).unwrap();
        assert_eq!(parsed.public_key, [0xab; 64]);
        assert_eq!(parsed.signature.len(), 29_792);
        assert_eq!(SignatureFile::encode(&parsed.public_key, &parsed.signature).unwrap(), file);
    }

    #[test]
    fn any_other_length_is_refused() {
        let file = sample();
        for cut in [0, 1, 9, 10, 73, 74, FILE_LEN - 1] {
            let e = SignatureFile::parse(&file[..cut]).unwrap_err();
            assert!(e.starts_with("truncated"), "{cut}: {e}");
        }
        for extra in [1, 2, 1024] {
            let mut long = file.clone();
            long.extend(std::iter::repeat(0u8).take(extra));
            let e = SignatureFile::parse(&long).unwrap_err();
            assert!(e.starts_with("oversized"), "{extra}: {e}");
        }
        assert!(SignatureFile::encode(&[0; 64], &[0u8; 7_856]).is_err());
    }

    #[test]
    fn magic_and_parameter_set() {
        let file = sample();
        let mut other = file.clone();
        other[7] = b'2';
        assert_eq!(SignatureFile::parse(&other).unwrap_err(), "not a relsig signature file (version 1)");
        assert!(SignatureFile::parse(&[0u8; FILE_LEN]).unwrap_err().contains("not a relsig signature file"));
        for id in [0u16, 2, 0x0100, u16::MAX] {
            let mut other = file.clone();
            other[8..10].copy_from_slice(&id.to_be_bytes());
            let e = SignatureFile::parse(&other).unwrap_err();
            assert!(e.starts_with("wrong parameter set"), "{id}: {e}");
        }
        // A signature of another parameter set under the right id has
        // another length: SLH-DSA-SHAKE-128s (7,856 bytes) is "truncated",
        // SLH-DSA-SHAKE-256f (49,856 bytes) is "oversized".
        let mut short = file[..74].to_vec();
        short.extend_from_slice(&[0u8; 7_856]);
        assert!(SignatureFile::parse(&short).unwrap_err().starts_with("truncated"));
        let mut fast = file[..74].to_vec();
        fast.extend_from_slice(&[0u8; 49_856]);
        assert!(SignatureFile::parse(&fast).unwrap_err().starts_with("oversized"));
    }
}
