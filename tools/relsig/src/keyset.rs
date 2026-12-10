//! The pinned key-set file: everything a verifier trusts.
//!
//! One file pins the project, the minisign (Ed25519) public key, the
//! SLH-DSA-SHAKE-256s public keys and the threshold. A verifier is given
//! this file and nothing else to trust, so no part of the check can be left
//! out by leaving out an option: the Ed25519 half and the hash-based half
//! are both in the file, and both are required.
//!
//! # Canonical form (version 1)
//!
//! ASCII text, lines ended by one line feed, nothing else:
//!
//! ```text
//! relsig keyset v1
//! project: <project>
//! minisign: <56 base64 characters: "Ed" ‖ key id ‖ Ed25519 public key>
//! algorithm: slh-dsa-shake-256s
//! threshold: <k>
//! keys: <n>
//! key: <128 lowercase hexadecimal characters> <label>        (n lines)
//! end
//! ```
//!
//! * `project` as in the manifest. It fixes the SLH-DSA context string and
//!   must equal the manifest's project.
//! * `minisign` is the second line of the owner's minisign `.pub` file.
//! * `1 <= k <= n <= 16`, decimal, no leading zero. `n = k = 1` is the
//!   single-signer case.
//! * A key line is the SLH-DSA-SHAKE-256s public key (`PK.seed ‖ PK.root`)
//!   and a label of 1 to 32 characters of `a-z 0-9 -` (first and last not
//!   `-`). Labels only name signers in messages. Key lines are in strictly
//!   ascending order of the hexadecimal key (so no key appears twice); no
//!   label appears twice.
//!
//! The file is configuration, not a signed object: its integrity is the
//! integrity of the place it is pinned in. [`Keyset::id`] (SHA3-256 of the
//! file) is printed by every verification, so two parties can compare the
//! key set they pin by one value.

use sha3::{Digest, Sha3_256};
use std::collections::BTreeSet;

use crate::manifest::validate_project;
use crate::{hexs, minisign, slh};

/// First line of a version 1 key-set file.
pub const HEADER: &str = "relsig keyset v1";
/// Most keys in a key set.
pub const MAX_KEYS: usize = 16;
/// Longest label, in bytes.
pub const MAX_LABEL_BYTES: usize = 32;
/// Largest key-set file accepted, in bytes.
pub const MAX_KEYSET_BYTES: usize = 8 * 1024;

/// One pinned SLH-DSA public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedKey {
    /// The signer's label.
    pub label: String,
    /// `PK.seed ‖ PK.root`.
    pub public_key: slh::PublicKey,
}

/// A key set. A value of this type always satisfies the rules above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyset {
    project: String,
    minisign: minisign::PublicKey,
    threshold: usize,
    keys: Vec<PinnedKey>,
}

/// The label rule.
pub fn validate_label(label: &str) -> Result<(), String> {
    let b = label.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_LABEL_BYTES
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-';
    if ok {
        Ok(())
    } else {
        Err(format!("label {label:?} is not 1 to {MAX_LABEL_BYTES} characters of a-z, 0-9 and '-' (not first or last)"))
    }
}

fn parse_small(text: &str) -> Option<usize> {
    let canonical = !text.is_empty() && text.len() <= 2 && text.bytes().all(|c| c.is_ascii_digit()) && !text.starts_with('0');
    if canonical {
        text.parse().ok()
    } else {
        None
    }
}

impl Keyset {
    /// A key set from its parts. `keys` must already be in strictly
    /// ascending order of the key bytes.
    pub fn new(project: &str, minisign: minisign::PublicKey, threshold: usize, keys: Vec<PinnedKey>) -> Result<Self, String> {
        validate_project(project)?;
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(format!("a key set has 1 to {MAX_KEYS} keys, found {}", keys.len()));
        }
        if threshold == 0 || threshold > keys.len() {
            return Err(format!("threshold {threshold} is not between 1 and the number of keys ({})", keys.len()));
        }
        let mut labels = BTreeSet::new();
        for key in &keys {
            validate_label(&key.label)?;
            if !labels.insert(key.label.as_str()) {
                return Err(format!("label '{}' is used for two keys", key.label));
            }
        }
        for pair in keys.windows(2) {
            if pair[0].public_key == pair[1].public_key {
                return Err(format!("the key of '{}' and '{}' is listed twice", pair[0].label, pair[1].label));
            }
            if pair[0].public_key > pair[1].public_key {
                return Err("the keys are not in ascending order".into());
            }
        }
        Ok(Keyset { project: project.into(), minisign, threshold, keys })
    }

    /// As [`Keyset::new`], after sorting `keys`.
    pub fn build(project: &str, minisign: minisign::PublicKey, threshold: usize, mut keys: Vec<PinnedKey>) -> Result<Self, String> {
        keys.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        Self::new(project, minisign, threshold, keys)
    }

    /// The project.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The pinned minisign (Ed25519) public key.
    pub fn minisign(&self) -> &minisign::PublicKey {
        &self.minisign
    }

    /// The threshold `k`.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// The pinned SLH-DSA keys.
    pub fn keys(&self) -> &[PinnedKey] {
        &self.keys
    }

    /// The pinned key equal to `public_key`, if any.
    pub fn find(&self, public_key: &slh::PublicKey) -> Option<&PinnedKey> {
        self.keys.iter().find(|k| &k.public_key == public_key)
    }

    /// The canonical bytes of the file.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!(
            "{HEADER}\nproject: {}\nminisign: {}\nalgorithm: {}\nthreshold: {}\nkeys: {}\n",
            self.project,
            self.minisign.to_base64(),
            slh::ALGORITHM_NAME,
            self.threshold,
            self.keys.len()
        );
        for key in &self.keys {
            out.push_str(&format!("key: {} {}\n", hexs::encode(&key.public_key), key.label));
        }
        out.push_str("end\n");
        out.into_bytes()
    }

    /// The id of this key set: SHA3-256 of its canonical bytes.
    pub fn id(&self) -> [u8; 32] {
        Sha3_256::digest(self.to_bytes()).into()
    }

    /// Parse a key-set file. Strict: anything [`Keyset::to_bytes`] would not
    /// produce is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_KEYSET_BYTES {
            return Err(format!("the key-set file is {} bytes, more than the limit of {MAX_KEYSET_BYTES}", bytes.len()));
        }
        if let Some(at) = bytes.iter().position(|b| *b != b'\n' && !(0x20..=0x7e).contains(b)) {
            return Err(format!("byte 0x{:02x} at offset {at} is neither printable ASCII nor a line feed", bytes[at]));
        }
        let Some(body) = bytes.strip_suffix(b"\n") else {
            return Err("the key-set file does not end with a line feed".into());
        };
        let text = std::str::from_utf8(body).map_err(|_| "the key-set file is not ASCII".to_string())?;
        let mut lines = text.split('\n');
        if lines.next() != Some(HEADER) {
            return Err(format!("the first line is not '{HEADER}'"));
        }
        let mut field = |key: &str| -> Result<&str, String> {
            let line = lines.next().ok_or_else(|| format!("the '{key}' line is missing"))?;
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix(": "))
                .ok_or_else(|| format!("expected the line '{key}: <value>', found {line:?}"))
        };
        let project = field("project")?;
        let minisign = minisign::PublicKey::from_base64(field("minisign")?)?;
        let algorithm = field("algorithm")?;
        if algorithm != slh::ALGORITHM_NAME {
            return Err(format!("unsupported parameter set {algorithm:?} (this tool verifies {} only)", slh::ALGORITHM_NAME));
        }
        let threshold = field("threshold")?;
        let threshold = parse_small(threshold).ok_or_else(|| format!("the threshold {threshold:?} is not a decimal number from 1 to {MAX_KEYS}"))?;
        let count = field("keys")?;
        let count = parse_small(count)
            .filter(|n| *n <= MAX_KEYS)
            .ok_or_else(|| format!("the key count {count:?} is not a decimal number from 1 to {MAX_KEYS}"))?;
        let mut keys = Vec::with_capacity(count);
        for number in 1..=count {
            let value = field("key").map_err(|e| format!("{count} keys declared, {} listed ({e})", number - 1))?;
            let (hex, label) = value.split_once(' ').ok_or_else(|| format!("key line {number} is not '<public key> <label>'"))?;
            let public_key = hexs::decode_array::<{ slh::PUBLIC_KEY_LEN }>(hex)
                .ok_or_else(|| format!("key line {number}: the public key is not {} lowercase hexadecimal characters", 2 * slh::PUBLIC_KEY_LEN))?;
            keys.push(PinnedKey { label: label.to_string(), public_key });
        }
        match lines.next() {
            Some("end") => {}
            Some(line) => return Err(format!("expected 'end' after the {count} declared keys, found {line:?}")),
            None => return Err("the last line is not 'end'".into()),
        }
        if lines.next().is_some() {
            return Err("there is data after the 'end' line".into());
        }
        let keyset = Self::new(project, minisign, threshold, keys)?;
        if keyset.to_bytes() != bytes {
            return Err("the key-set file is not in canonical form".into());
        }
        Ok(keyset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINISIGN: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

    fn pinned(label: &str, fill: u8) -> PinnedKey {
        PinnedKey { label: label.into(), public_key: [fill; slh::PUBLIC_KEY_LEN] }
    }

    fn sample() -> Keyset {
        let minisign = minisign::PublicKey::from_base64(MINISIGN).unwrap();
        Keyset::build("obenblock", minisign, 2, vec![pinned("carol", 0x33), pinned("alice", 0x11), pinned("bob", 0x22)]).unwrap()
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let k = sample();
        let text = String::from_utf8(k.to_bytes()).unwrap();
        assert_eq!(text, format!(
            "relsig keyset v1\nproject: obenblock\nminisign: {MINISIGN}\nalgorithm: slh-dsa-shake-256s\nthreshold: 2\nkeys: 3\nkey: {} alice\nkey: {} bob\nkey: {} carol\nend\n",
            "11".repeat(64), "22".repeat(64), "33".repeat(64)));
        assert_eq!(Keyset::parse(text.as_bytes()).unwrap(), k);
        assert_eq!(k.id(), <[u8; 32]>::from(Sha3_256::digest(text.as_bytes())));
        assert_eq!(k.find(&[0x22; 64]).unwrap().label, "bob");
        assert!(k.find(&[0x44; 64]).is_none());
        assert_eq!((k.threshold(), k.keys().len(), k.project()), (2, 3, "obenblock"));
    }

    #[test]
    fn strict_parsing() {
        let good = String::from_utf8(sample().to_bytes()).unwrap();
        let refused = |text: String, why: &str| assert!(Keyset::parse(text.as_bytes()).is_err(), "{why}");
        refused(String::new(), "empty");
        refused(good.trim_end().to_string(), "no final line feed");
        refused(format!("{good}\n"), "blank line at the end");
        refused(good.replace('\n', "\r\n"), "CRLF");
        refused(good.replace("relsig keyset v1", "relsig keyset v2"), "version");
        refused(good.replace("algorithm: slh-dsa-shake-256s", "algorithm: slh-dsa-shake-128s"), "another parameter set");
        refused(good.replace("algorithm: slh-dsa-shake-256s", "algorithm: slh-dsa-sha2-256s"), "another hash family");
        refused(good.replace("algorithm: slh-dsa-shake-256s\n", ""), "no algorithm line");
        refused(good.replace(&format!("minisign: {MINISIGN}\n"), ""), "no minisign key: the Ed25519 half cannot be left out");
        refused(good.replace(MINISIGN, &MINISIGN[..52]), "short minisign key");
        refused(good.replace("threshold: 2", "threshold: 0"), "threshold 0");
        refused(good.replace("threshold: 2", "threshold: 4"), "threshold above n");
        refused(good.replace("threshold: 2", "threshold: 02"), "leading zero");
        refused(good.replace("threshold: 2", "threshold: -1"), "negative");
        refused(good.replace("keys: 3", "keys: 2"), "count too small");
        refused(good.replace("keys: 3", "keys: 4"), "count too large");
        refused(good.replace("keys: 3", "keys: 17"), "more than the limit");
        refused(good.replace(" alice", " Alice"), "label case");
        refused(good.replace(" alice", " bob"), "label twice");
        refused(good.replace(" alice", ""), "no label");
        refused(good.replace(" alice", " alice "), "trailing space");
        refused(good.replace(&"11".repeat(64), &"11".repeat(63)), "short key");
        refused(good.replace(&"11".repeat(64), &"AA".repeat(64)), "upper-case key");
        refused(good.replace(&"11".repeat(64), &"22".repeat(64)), "the same key twice");
        refused(good.replace(&"11".repeat(64), &"44".repeat(64)), "keys out of order");
        refused(good.replace("project: obenblock", "project: OBENBLOCK"), "project");
        refused(format!("{good}key: {} dave\n", "44".repeat(64)), "data after end");
    }

    #[test]
    fn construction_rules() {
        let minisign = || minisign::PublicKey::from_base64(MINISIGN).unwrap();
        assert!(Keyset::build("obenblock", minisign(), 1, vec![pinned("solo", 1)]).is_ok(), "n = k = 1");
        assert!(Keyset::build("obenblock", minisign(), 0, vec![pinned("solo", 1)]).is_err());
        assert!(Keyset::build("obenblock", minisign(), 2, vec![pinned("solo", 1)]).is_err());
        assert!(Keyset::build("obenblock", minisign(), 1, vec![]).is_err());
        let e = Keyset::build("obenblock", minisign(), 2, vec![pinned("a", 1), pinned("b", 1)]).unwrap_err();
        assert!(e.contains("listed twice"), "{e}");
        let e = Keyset::build("obenblock", minisign(), 2, vec![pinned("a", 1), pinned("a", 2)]).unwrap_err();
        assert!(e.contains("used for two keys"), "{e}");
        let five: Vec<PinnedKey> = (1..=5).map(|i| pinned(&format!("signer-{i}"), i)).collect();
        let k = Keyset::build("bloch", minisign(), 3, five).unwrap();
        assert_eq!((k.threshold(), k.keys().len()), (3, 5));
        let many: Vec<PinnedKey> = (1..=17).map(|i| pinned(&format!("s{i}"), i)).collect();
        assert!(Keyset::build("bloch", minisign(), 3, many).is_err());
        for bad in ["", "-a", "a-", "A", "a b", "a_b", &"a".repeat(33)] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
        }
        // Different key sets have different ids.
        assert_ne!(sample().id(), k.id());
    }
}
