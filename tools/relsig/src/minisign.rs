//! Verification of minisign signatures (Ed25519): the classical half of a
//! release signature. Verification only: signing stays with the owner's
//! existing tool (`minisign`, or `rsign`).
//!
//! # Format (minisign, <https://jedisct1.github.io/minisign/>)
//!
//! Public key file: an `untrusted comment: ` line, then the base64 of
//! `"Ed" ‖ key id (8 bytes) ‖ Ed25519 public key (32 bytes)` (42 bytes, 56
//! characters). The key-set file of this crate pins that base64 line.
//!
//! Signature file, four lines:
//!
//! ```text
//! untrusted comment: <anything>
//! base64( algorithm (2 bytes) ‖ key id (8 bytes) ‖ signature (64 bytes) )
//! trusted comment: <text>
//! base64( global signature (64 bytes) )
//! ```
//!
//! * algorithm `Ed` (legacy): `signature` is Ed25519 over the file;
//! * algorithm `ED` (prehashed, the default of current minisign and the only
//!   mode of `rsign`): `signature` is Ed25519 over BLAKE2b-512 of the file;
//! * `global signature` is Ed25519 over `signature ‖ <text>`, where `<text>`
//!   is the trusted comment without the `trusted comment: ` prefix and
//!   without its line end.
//!
//! All three checks are made: the key id, the signature and the global
//! signature. Both modes are accepted (the manifest is small, so the legacy
//! mode costs nothing here). The algorithm bytes are not covered by either
//! signature; relabelling one mode as the other changes the signed bytes
//! from the file to its 64-byte BLAKE2b-512 digest or back, and a 64-byte
//! string is never a canonical manifest (docs/RELEASE-SIGNING.md).
//!
//! Minisign 2's SLH-DSA-SHA2-128s keys (algorithm `SL`) are not accepted
//! here: the post-quantum half of a release is this crate's own
//! SLH-DSA-SHAKE-256s signatures ([`crate::slh`]).
//!
//! The parser accepts what `minisign` and `rsign` write and nothing looser:
//! exactly four lines, each ended by LF or CR LF (the last line end is
//! optional), canonical padded base64 of the exact lengths, no other bytes.
//! Ed25519 is `ed25519-dalek`'s `verify_strict`: canonical `S`, and no
//! small-order public key or `R`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};

/// Largest signature file read. (minisign allows 1,024 bytes of untrusted
/// comment and 8,192 of trusted comment.)
pub const MAX_SIGNATURE_FILE_BYTES: usize = 16 * 1024;
/// Largest public key file read.
pub const MAX_PUBLIC_KEY_FILE_BYTES: usize = 4 * 1024;
/// Characters in the base64 public key line.
pub const PUBLIC_KEY_BASE64_LEN: usize = 56;

const UNTRUSTED_PREFIX: &str = "untrusted comment: ";
const TRUSTED_PREFIX: &str = "trusted comment: ";

/// A pinned minisign public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key_id: [u8; 8],
    key: [u8; 32],
}

/// A parsed minisign signature file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    prehashed: bool,
    key_id: [u8; 8],
    signature: [u8; 64],
    trusted_comment: Vec<u8>,
    global_signature: [u8; 64],
}

/// The key id as minisign prints it (the 8 bytes as a little-endian number,
/// upper-case hexadecimal).
pub fn key_id_text(key_id: &[u8; 8]) -> String {
    format!("{:016X}", u64::from_le_bytes(*key_id))
}

impl PublicKey {
    /// The key from its base64 line (the second line of a `.pub` file).
    pub fn from_base64(line: &str) -> Result<Self, String> {
        if line.len() != PUBLIC_KEY_BASE64_LEN {
            return Err(format!("a minisign public key is {PUBLIC_KEY_BASE64_LEN} base64 characters, found {}", line.len()));
        }
        let raw = STANDARD.decode(line).map_err(|_| "the minisign public key is not canonical base64".to_string())?;
        if raw.len() != 42 {
            return Err(format!("a minisign public key is 42 bytes, found {}", raw.len()));
        }
        if &raw[..2] == b"SL" {
            return Err("this is a Minisign 2 SLH-DSA key; the minisign half of a release is Ed25519 (algorithm 'Ed')".into());
        }
        if &raw[..2] != b"Ed" {
            return Err("the minisign public key is not an Ed25519 key (algorithm 'Ed')".into());
        }
        let key_id: [u8; 8] = raw[2..10].try_into().expect("8 bytes");
        let key: [u8; 32] = raw[10..42].try_into().expect("32 bytes");
        let point = VerifyingKey::from_bytes(&key).map_err(|_| "the minisign public key is not a valid Ed25519 point".to_string())?;
        if point.is_weak() {
            return Err("the minisign public key is a small-order Ed25519 point".into());
        }
        Ok(PublicKey { key_id, key })
    }

    /// The key from the contents of a minisign `.pub` file: an
    /// `untrusted comment: ` line and the base64 line.
    pub fn from_pub_file(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_PUBLIC_KEY_FILE_BYTES {
            return Err(format!("the minisign public key file is larger than {MAX_PUBLIC_KEY_FILE_BYTES} bytes"));
        }
        let lines = split_lines(bytes, "minisign public key file")?;
        match lines.as_slice() {
            [comment, key] if comment.starts_with(UNTRUSTED_PREFIX) => Self::from_base64(key),
            _ => Err("a minisign public key file is an 'untrusted comment: ' line and one base64 line".into()),
        }
    }

    /// The base64 line of this key (what the key-set file pins).
    pub fn to_base64(&self) -> String {
        let mut raw = Vec::with_capacity(42);
        raw.extend_from_slice(b"Ed");
        raw.extend_from_slice(&self.key_id);
        raw.extend_from_slice(&self.key);
        STANDARD.encode(raw)
    }

    /// The 8-byte key id.
    pub fn key_id(&self) -> &[u8; 8] {
        &self.key_id
    }

    /// Verify `signature` over `message` (the manifest bytes): the key id,
    /// the Ed25519 signature (over the message, or over its BLAKE2b-512
    /// digest in prehashed mode) and the global signature over the
    /// signature and the trusted comment.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), String> {
        if signature.key_id != self.key_id {
            return Err(format!(
                "the signature is from minisign key {}, the pinned key is {}",
                key_id_text(&signature.key_id),
                key_id_text(&self.key_id)
            ));
        }
        let key = VerifyingKey::from_bytes(&self.key).map_err(|_| "the pinned minisign key is not a valid Ed25519 point".to_string())?;
        let digest;
        let signed: &[u8] = if signature.prehashed {
            digest = Blake2b512::digest(message);
            &digest
        } else {
            message
        };
        key.verify_strict(signed, &Ed25519Signature::from_bytes(&signature.signature))
            .map_err(|_| "the minisign signature does not verify for this manifest and the pinned key".to_string())?;
        let mut global = Vec::with_capacity(64 + signature.trusted_comment.len());
        global.extend_from_slice(&signature.signature);
        global.extend_from_slice(&signature.trusted_comment);
        key.verify_strict(&global, &Ed25519Signature::from_bytes(&signature.global_signature))
            .map_err(|_| "the minisign global signature (over the trusted comment) does not verify".to_string())?;
        Ok(())
    }
}

impl Signature {
    /// Parse the contents of a `.minisig` file.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_SIGNATURE_FILE_BYTES {
            return Err(format!("the minisign signature file is larger than {MAX_SIGNATURE_FILE_BYTES} bytes"));
        }
        let lines = split_lines(bytes, "minisign signature file")?;
        let [untrusted, sig_line, trusted, global_line] = lines.as_slice() else {
            return Err(format!("a minisign signature file has four lines, found {}", lines.len()));
        };
        if !untrusted.starts_with(UNTRUSTED_PREFIX) {
            return Err("the first line of the minisign signature file is not an 'untrusted comment: ' line".into());
        }
        let raw = STANDARD.decode(sig_line).map_err(|_| "the minisign signature line is not canonical base64".to_string())?;
        if raw.len() >= 2 && &raw[..2] == b"SL" {
            return Err("this is a Minisign 2 SLH-DSA signature; the minisign half of a release is Ed25519".into());
        }
        if raw.len() != 74 {
            return Err(format!("a minisign Ed25519 signature line is 74 bytes, found {}", raw.len()));
        }
        let prehashed = match &raw[..2] {
            b"Ed" => false,
            b"ED" => true,
            _ => return Err("unsupported minisign signature algorithm (neither 'Ed' nor 'ED')".into()),
        };
        let Some(trusted_comment) = trusted.strip_prefix(TRUSTED_PREFIX) else {
            return Err("the third line of the minisign signature file is not a 'trusted comment: ' line".into());
        };
        let global = STANDARD.decode(global_line).map_err(|_| "the minisign global signature line is not canonical base64".to_string())?;
        if global.len() != 64 {
            return Err(format!("a minisign global signature is 64 bytes, found {}", global.len()));
        }
        Ok(Signature {
            prehashed,
            key_id: raw[2..10].try_into().expect("8 bytes"),
            signature: raw[10..74].try_into().expect("64 bytes"),
            trusted_comment: trusted_comment.as_bytes().to_vec(),
            global_signature: global.try_into().expect("64 bytes"),
        })
    }

    /// True for the prehashed mode (`ED`), false for the legacy mode (`Ed`).
    pub fn is_prehashed(&self) -> bool {
        self.prehashed
    }

    /// The 8-byte id of the key that made the signature.
    pub fn key_id(&self) -> &[u8; 8] {
        &self.key_id
    }

    /// The trusted comment (authenticated once [`PublicKey::verify`]
    /// returned `Ok`), with characters that are not printable replaced.
    pub fn trusted_comment(&self) -> String {
        String::from_utf8_lossy(&self.trusted_comment).chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
    }
}

/// The lines of a small text file: UTF-8, each line ended by LF or CR LF
/// (optional on the last line), no empty line, no NUL.
fn split_lines<'a>(bytes: &'a [u8], what: &str) -> Result<Vec<&'a str>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("the {what} is not UTF-8"))?;
    if text.contains('\0') {
        return Err(format!("the {what} holds a NUL byte"));
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = Vec::new();
    for line in body.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.contains('\r') {
            return Err(format!("the {what} has an empty line or a stray carriage return"));
        }
        lines.push(line);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made by the real minisign, published in the test suite of the minisign
    // author's `minisign-verify` crate (tests/vectors/minisign/PROVENANCE.md).
    const PK: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const LEGACY: &str = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1555779966\tfile:test\nQtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==\n";
    const PREHASHED: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1556193335\tfile:test\ny/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==\n";

    #[test]
    fn both_modes_of_the_published_vectors_verify() {
        let pk = PublicKey::from_base64(PK).unwrap();
        assert_eq!(pk.to_base64(), PK);
        assert_eq!(key_id_text(pk.key_id()), "E7620F1842B4E81F");
        let legacy = Signature::parse(LEGACY.as_bytes()).unwrap();
        assert!(!legacy.is_prehashed());
        pk.verify(b"test", &legacy).unwrap();
        assert_eq!(legacy.trusted_comment(), "timestamp:1555779966 file:test");
        let prehashed = Signature::parse(PREHASHED.as_bytes()).unwrap();
        assert!(prehashed.is_prehashed());
        pk.verify(b"test", &prehashed).unwrap();
        assert!(pk.verify(b"Test", &legacy).is_err());
        assert!(pk.verify(b"Test", &prehashed).is_err());
        assert!(pk.verify(b"", &prehashed).is_err());
    }

    #[test]
    fn line_ends() {
        let pk = PublicKey::from_base64(PK).unwrap();
        for text in [PREHASHED.to_string(), PREHASHED.trim_end().to_string(), PREHASHED.replace('\n', "\r\n")] {
            pk.verify(b"test", &Signature::parse(text.as_bytes()).unwrap()).unwrap();
        }
        for bad in [format!("{PREHASHED}\n"), format!("\n{PREHASHED}"), format!("{PREHASHED}extra\n"), PREHASHED.replace('\n', "\r"),
                    PREHASHED.replace("trusted comment: timestamp", "trusted comment: \rtimestamp"), format!("{PREHASHED}\0")] {
            assert!(Signature::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_part_of_a_signature_file_is_checked() {
        let pk = PublicKey::from_base64(PK).unwrap();
        let lines: Vec<&str> = PREHASHED.lines().collect();
        let rebuild = |l: &[&str]| l.join("\n") + "\n";
        // The untrusted comment is not signed.
        let other_comment = rebuild(&["untrusted comment: anything at all", lines[1], lines[2], lines[3]]);
        pk.verify(b"test", &Signature::parse(other_comment.as_bytes()).unwrap()).unwrap();
        // The trusted comment is: one changed character fails the global signature.
        let changed = rebuild(&[lines[0], lines[1], "trusted comment: timestamp:1556193335\tfile:tesu", lines[3]]);
        let e = pk.verify(b"test", &Signature::parse(changed.as_bytes()).unwrap()).unwrap_err();
        assert!(e.contains("global signature"), "{e}");
        // A trailing space in the trusted comment is part of it.
        let spaced = rebuild(&[lines[0], lines[1], &format!("{} ", lines[2]), lines[3]]);
        assert!(pk.verify(b"test", &Signature::parse(spaced.as_bytes()).unwrap()).is_err());
        // Missing prefixes, missing lines.
        for bad in [rebuild(&[lines[1], lines[2], lines[3]]), rebuild(&[lines[0], lines[1], lines[2]]),
                    rebuild(&["comment: x", lines[1], lines[2], lines[3]]),
                    rebuild(&[lines[0], lines[1], "timestamp:1556193335\tfile:test", lines[3]]),
                    rebuild(&[lines[0], lines[1], lines[3], lines[2]]), String::new(), "\n".into()] {
            assert!(Signature::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // Base64: truncated, padded twice, not canonical, wrong length.
        let cut = &lines[1][..lines[1].len() - 4];
        assert!(Signature::parse(rebuild(&[lines[0], cut, lines[2], lines[3]]).as_bytes()).is_err());
        assert!(Signature::parse(rebuild(&[lines[0], &format!("{}AAAA", lines[1].trim_end_matches('=')), lines[2], lines[3]]).as_bytes()).is_err());
        assert!(Signature::parse(rebuild(&[lines[0], lines[1], lines[2], &lines[3][..84]]).as_bytes()).is_err());
        assert!(Signature::parse(rebuild(&[lines[0], &lines[1].replace('=', ""), lines[2], lines[3]]).as_bytes()).is_err(), "padding is required");
        // The legacy vector's last base64 character before '=' is 'A' (bits
        // 000000); 'B' sets bits that the padding discards: not canonical.
        let legacy: Vec<&str> = LEGACY.lines().collect();
        assert!(legacy[1].ends_with("A="));
        let loose = format!("{}B=", &legacy[1][..legacy[1].len() - 2]);
        assert!(Signature::parse(rebuild(&[legacy[0], &loose, legacy[2], legacy[3]]).as_bytes()).is_err());
        // Too large.
        let big = format!("untrusted comment: {}\n{}\n{}\n{}\n", "x".repeat(MAX_SIGNATURE_FILE_BYTES), lines[1], lines[2], lines[3]);
        assert!(Signature::parse(big.as_bytes()).unwrap_err().contains("larger than"));
    }

    fn with_raw(line: &str, edit: impl Fn(&mut Vec<u8>)) -> String {
        let mut raw = STANDARD.decode(line).unwrap();
        edit(&mut raw);
        STANDARD.encode(raw)
    }

    #[test]
    fn algorithm_key_id_and_signature_bytes() {
        let pk = PublicKey::from_base64(PK).unwrap();
        let lines: Vec<&str> = PREHASHED.lines().collect();
        let file = |sig_line: &str| format!("{}\n{}\n{}\n{}\n", lines[0], sig_line, lines[2], lines[3]);
        // Another key id.
        let other_id = file(&with_raw(lines[1], |r| r[2] ^= 1));
        let e = pk.verify(b"test", &Signature::parse(other_id.as_bytes()).unwrap()).unwrap_err();
        assert!(e.contains("the pinned key is E7620F1842B4E81F"), "{e}");
        // Relabelled as legacy: the signature is then checked over the file
        // itself, not its digest, and fails.
        let relabelled = file(&with_raw(lines[1], |r| r[1] = b'd'));
        let sig = Signature::parse(relabelled.as_bytes()).unwrap();
        assert!(!sig.is_prehashed());
        assert!(pk.verify(b"test", &sig).is_err());
        // ... and it does verify over the 64-byte BLAKE2b-512 digest of the
        // file: the relabelling moves the signed bytes, it forges nothing.
        // (The global signature still holds: it covers the signature bytes
        // and the trusted comment, not the algorithm.)
        pk.verify(&Blake2b512::digest(b"test"), &sig).unwrap();
        // Unknown algorithms.
        for alg in [*b"ed", *b"eD", *b"XX", [0, 0]] {
            let e = Signature::parse(file(&with_raw(lines[1], |r| r[..2].copy_from_slice(&alg))).as_bytes()).unwrap_err();
            assert!(e.contains("unsupported minisign signature algorithm"), "{e}");
        }
        // Minisign 2 SLH-DSA.
        let e = Signature::parse(file(&with_raw(lines[1], |r| r[..2].copy_from_slice(b"SL"))).as_bytes()).unwrap_err();
        assert!(e.contains("Minisign 2 SLH-DSA"), "{e}");
        // One flipped bit anywhere in the signature or the global signature.
        for at in [10, 41, 42, 73] {
            let bad = file(&with_raw(lines[1], |r| r[at] ^= 0x01));
            assert!(pk.verify(b"test", &Signature::parse(bad.as_bytes()).unwrap()).is_err(), "byte {at}");
        }
        let bad_global = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], with_raw(lines[3], |r| r[0] ^= 1));
        assert!(pk.verify(b"test", &Signature::parse(bad_global.as_bytes()).unwrap()).unwrap_err().contains("global signature"));
        // A non-canonical S (S + L) is refused by verify_strict.
        let high_s = file(&with_raw(lines[1], |r| {
            const L: [u8; 32] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
            let mut carry = 0u16;
            for i in 0..32 {
                let sum = u16::from(r[42 + i]) + u16::from(L[i]) + carry;
                r[42 + i] = sum as u8;
                carry = sum >> 8;
            }
            assert_eq!(carry, 0, "S + L fits in 32 bytes for this vector");
        }));
        assert!(pk.verify(b"test", &Signature::parse(high_s.as_bytes()).unwrap()).is_err());
    }

    #[test]
    fn public_key_forms() {
        let file = format!("untrusted comment: minisign public key E7620F1842B4E81F\n{PK}\n");
        assert_eq!(PublicKey::from_pub_file(file.as_bytes()).unwrap(), PublicKey::from_base64(PK).unwrap());
        assert!(PublicKey::from_pub_file(PK.as_bytes()).is_err(), "the comment line is required");
        assert!(PublicKey::from_pub_file(format!("{file}{PK}\n").as_bytes()).is_err());
        assert!(PublicKey::from_base64(&PK[..55]).is_err());
        assert!(PublicKey::from_base64(&format!("{PK}=")).is_err());
        assert!(PublicKey::from_base64(&PK.to_lowercase()).is_err());
        let raw = STANDARD.decode(PK).unwrap();
        let with_alg = |alg: &[u8; 2]| {
            let mut r = raw.clone();
            r[..2].copy_from_slice(alg);
            STANDARD.encode(r)
        };
        assert!(PublicKey::from_base64(&with_alg(b"ED")).unwrap_err().contains("not an Ed25519 key"));
        assert!(PublicKey::from_base64(&with_alg(b"SL")).unwrap_err().contains("Minisign 2 SLH-DSA"));
        // Small-order points: the identity (y = 1) and the point of order 2
        // (y = -1) are refused as pinned keys.
        for y in [[1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                  [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]] {
            let mut r = raw.clone();
            r[10..].copy_from_slice(&y);
            assert!(PublicKey::from_base64(&STANDARD.encode(r)).unwrap_err().contains("small-order"));
        }
    }
}
