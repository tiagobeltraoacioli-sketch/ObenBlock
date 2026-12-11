//! Refusals: why a command did not do what it was asked, as one line and one
//! exit status per class (docs/RELEASE-SIGNING.md, "Exit statuses").

use std::fmt;

/// The class of a refusal. The discriminant is the process exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Bad command line.
    Usage = 2,
    /// A file could not be read or written (and is not one of the classes
    /// below).
    Io = 3,
    /// An output file already exists. Nothing is ever overwritten.
    Exists = 4,
    /// The pinned key-set file is missing or malformed.
    Keyset = 10,
    /// The manifest is missing, too large or not in canonical form.
    Manifest = 11,
    /// The manifest is validly signed but is not for the pinned project or
    /// the expected release.
    Binding = 12,
    /// The files on disk are not exactly the artifacts of the manifest.
    Artifacts = 13,
    /// The Ed25519 / minisign signature is missing, malformed, from another
    /// key or does not verify.
    Minisign = 14,
    /// An SLH-DSA signature file is malformed: truncated, oversized, not a
    /// signature file, or of another parameter set.
    SlhFile = 15,
    /// The SLH-DSA half does not hold: a signature from a key that is not
    /// pinned, a signature that does not verify, one signer twice, or fewer
    /// than the threshold.
    SlhThreshold = 16,
    /// The encrypted secret-key file is malformed or its parameters are out
    /// of bounds.
    KeyFile = 17,
    /// Wrong password or corrupted key file; or a new password that is too
    /// weak.
    Password = 18,
    /// A self-check failed (the signature just produced did not verify, the
    /// operating system gave no randomness). Nothing was written.
    Internal = 70,
}

impl Class {
    /// The process exit status of this class.
    pub fn status(self) -> i32 {
        self as i32
    }

    /// The short name printed in the one-line reason.
    pub fn name(self) -> &'static str {
        match self {
            Class::Usage => "usage",
            Class::Io => "io",
            Class::Exists => "exists",
            Class::Keyset => "keyset",
            Class::Manifest => "manifest",
            Class::Binding => "binding",
            Class::Artifacts => "artifacts",
            Class::Minisign => "minisign",
            Class::SlhFile => "slh-dsa-file",
            Class::SlhThreshold => "slh-dsa",
            Class::KeyFile => "key-file",
            Class::Password => "password",
            Class::Internal => "internal",
        }
    }
}

/// A refusal: its class and a one-line reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The class (and so the exit status).
    pub class: Class,
    /// One line, no line feed.
    pub reason: String,
}

impl Refusal {
    /// A refusal of `class` with `reason` (line feeds and other control
    /// characters are replaced, so the reason is always one line).
    pub fn new(class: Class, reason: impl Into<String>) -> Self {
        let reason: String = reason.into().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        Refusal { class, reason }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "relsig: refused [{}]: {}", self.class.name(), self.reason)
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_its_own_status_and_name() {
        let all = [
            Class::Usage, Class::Io, Class::Exists, Class::Keyset, Class::Manifest, Class::Binding,
            Class::Artifacts, Class::Minisign, Class::SlhFile, Class::SlhThreshold, Class::KeyFile,
            Class::Password, Class::Internal,
        ];
        let mut statuses: Vec<i32> = all.iter().map(|c| c.status()).collect();
        let mut names: Vec<&str> = all.iter().map(|c| c.name()).collect();
        statuses.sort_unstable();
        statuses.dedup();
        names.sort_unstable();
        names.dedup();
        assert_eq!(statuses.len(), all.len());
        assert_eq!(names.len(), all.len());
        // 0 is success, 1 is a generic shell failure, 101 a Rust panic.
        assert!(statuses.iter().all(|s| ![0, 1, 101].contains(s) && (2..=125).contains(s)));
    }

    #[test]
    fn a_reason_is_one_line() {
        let r = Refusal::new(Class::Manifest, "line one\nline two\r\x1b[31m");
        assert!(!r.reason.contains(['\n', '\r', '\x1b']));
        assert_eq!(r.to_string(), "relsig: refused [manifest]: line one line two  [31m");
    }
}
