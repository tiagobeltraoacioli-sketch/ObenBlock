//! relsig: release co-signatures.
//!
//! A release is accepted only if the existing Ed25519 / minisign signature
//! **and** `k` of `n` pinned SLH-DSA-SHAKE-256s signatures (NIST FIPS 205,
//! security category 5) verify over one canonical manifest of the release's
//! artifacts. Whoever forges the classical signature alone, or breaks one
//! hash-based key alone, installs nothing.
//!
//! * [`manifest`]: the canonical manifest (what is signed) and the check of
//!   a release directory against it.
//! * [`slh`]: SLH-DSA-SHAKE-256s through the pinned `fips205` crate; the
//!   context string `relsig/v1/<project>`.
//! * [`minisign`]: verification of the minisign signature (Ed25519, legacy
//!   and prehashed modes).
//! * [`keyset`]: the pinned key-set file (project, minisign key, SLH-DSA
//!   keys, threshold).
//! * [`sigfile`]: the detached SLH-DSA signature file.
//! * [`keyfile`]: the encrypted secret-key file (Argon2id, AES-256-GCM).
//! * [`verify`]: the whole release check, with one refusal class per cause.
//! * [`cli`]: the command line.
//!
//! The formats, the signing ceremony, what the scheme protects and what it
//! does not are in `docs/RELEASE-SIGNING.md`.
//!
//! This crate depends on nothing else in the repository it lives in, so the
//! directory can be copied into another repository as it is.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli;
pub mod error;
pub mod hexs;
pub mod keyfile;
pub mod keyset;
pub mod manifest;
pub mod minisign;
pub mod sigfile;
pub mod slh;
pub mod verify;
