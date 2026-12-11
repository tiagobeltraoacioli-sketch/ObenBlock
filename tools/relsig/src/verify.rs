//! The release check: a release is accepted only if **every** step holds.
//!
//! 1. The pinned key-set file parses ([`crate::keyset`]).
//! 2. The minisign signature is by the pinned Ed25519 key and verifies over
//!    the manifest bytes exactly as given ([`crate::minisign`]).
//! 3. Every SLH-DSA signature file given is well formed, is from a pinned
//!    key, is from a key no other file given is from, and verifies over the
//!    same manifest bytes under the context `relsig/v1/<pinned project>`;
//!    and there are at least `k` of them ([`crate::sigfile`], [`crate::slh`]).
//! 4. The manifest, now authenticated twice, parses in canonical form
//!    ([`crate::manifest`]).
//! 5. The manifest's project is the pinned project, and its release id is
//!    the expected one when the caller named one.
//! 6. The release directory holds exactly the manifest's artifacts, each
//!    with the listed size, SHA-256, SHA3-256 and SHA-512.
//!
//! The signatures are checked over the raw manifest bytes BEFORE the
//! manifest is parsed, and the context string comes from the pinned key
//! set, never from the manifest: no unauthenticated byte chooses how it is
//! itself verified. Step 3 is strict: one supplied signature file that is
//! malformed, unpinned, repeated or invalid refuses the release even when
//! `k` others are good, so a stale or foreign signature is noticed, not
//! skipped.
//!
//! There is no option that turns a step off. A key set without a minisign
//! key does not parse; a call without a minisign signature or without
//! SLH-DSA signatures is refused.

use std::path::Path;

use crate::error::{Class, Refusal};
use crate::keyset::Keyset;
use crate::manifest::{Manifest, MAX_MANIFEST_BYTES};
use crate::sigfile::SignatureFile;
use crate::{hexs, minisign, slh};

/// One SLH-DSA signature file handed to the verifier.
pub struct SignatureInput<'a> {
    /// A name for messages (the file's path).
    pub name: &'a str,
    /// The file's bytes.
    pub bytes: &'a [u8],
}

/// Everything the verifier is given.
pub struct Input<'a> {
    /// The pinned key-set file.
    pub keyset: &'a [u8],
    /// The manifest, as given.
    pub manifest: &'a [u8],
    /// The minisign signature file over the manifest, if one was given.
    pub minisig: Option<&'a [u8]>,
    /// The SLH-DSA signature files given.
    pub signatures: &'a [SignatureInput<'a>],
    /// The release directory.
    pub dir: &'a Path,
    /// The release id the caller expects, if it named one.
    pub expected_release: Option<&'a str>,
}

/// What an accepted release was accepted on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The verified manifest.
    pub manifest: Manifest,
    /// SHA3-256 of the pinned key-set file.
    pub keyset_id: [u8; 32],
    /// The threshold `k` and the number of pinned keys `n`.
    pub threshold: (usize, usize),
    /// Labels of the pinned keys whose signatures verified, in key order.
    pub signers: Vec<String>,
    /// True when the minisign signature is in prehashed mode.
    pub minisign_prehashed: bool,
    /// The minisign trusted comment (authenticated).
    pub minisign_trusted_comment: String,
}

impl Accepted {
    /// The one-line summary printed on success.
    pub fn summary(&self) -> String {
        format!(
            "relsig: OK project={} release={} commit={} created={} artifacts={} minisign=ok({}) slh-dsa-shake-256s={}/{}[{}] threshold={} keyset={}",
            self.manifest.project(),
            self.manifest.release(),
            self.manifest.commit(),
            self.manifest.created(),
            self.manifest.artifacts().len(),
            if self.minisign_prehashed { "prehashed" } else { "legacy" },
            self.signers.len(),
            self.threshold.1,
            self.signers.join(","),
            self.threshold.0,
            hexs::encode(&self.keyset_id),
        )
    }
}

/// Check a release. `Ok` only if every step of the module documentation
/// holds; otherwise the first refusal, with its class.
pub fn verify_release(input: &Input<'_>) -> Result<Accepted, Refusal> {
    // 1. The pinned key set.
    let keyset = Keyset::parse(input.keyset).map_err(|e| Refusal::new(Class::Keyset, format!("pinned key-set file: {e}")))?;
    let context = slh::context(keyset.project()).map_err(|e| Refusal::new(Class::Keyset, e))?;

    if input.manifest.len() > MAX_MANIFEST_BYTES {
        return Err(Refusal::new(Class::Manifest, format!("the manifest is {} bytes, more than the limit of {MAX_MANIFEST_BYTES}", input.manifest.len())));
    }

    // 2. The Ed25519 / minisign half, over the bytes as given.
    let minisig = input.minisig.ok_or_else(|| Refusal::new(Class::Minisign, "no minisign signature was given (the Ed25519 half is required)"))?;
    let minisig = minisign::Signature::parse(minisig).map_err(|e| Refusal::new(Class::Minisign, e))?;
    keyset.minisign().verify(input.manifest, &minisig).map_err(|e| Refusal::new(Class::Minisign, e))?;

    // 3. The SLH-DSA half: every file given must count.
    let (k, n) = (keyset.threshold(), keyset.keys().len());
    if input.signatures.is_empty() {
        return Err(Refusal::new(Class::SlhThreshold, format!("no SLH-DSA signature was given ({k} of {n} pinned keys are required)")));
    }
    let mut parsed = Vec::with_capacity(input.signatures.len());
    for given in input.signatures {
        let file = SignatureFile::parse(given.bytes).map_err(|e| Refusal::new(Class::SlhFile, format!("{}: {e}", given.name)))?;
        parsed.push((given.name, file));
    }
    let mut signed = vec![None::<&str>; n];
    for (name, file) in &parsed {
        let Some(index) = keyset.keys().iter().position(|key| key.public_key == file.public_key) else {
            return Err(Refusal::new(
                Class::SlhThreshold,
                format!("{name}: signed by a key that is not pinned (fingerprint {})", hexs::encode(&slh::fingerprint(&file.public_key))),
            ));
        };
        let label = &keyset.keys()[index].label;
        if let Some(first) = signed[index] {
            return Err(Refusal::new(Class::SlhThreshold, format!("{first} and {name} are both from signer '{label}': a signer counts once")));
        }
        // Verified against the PINNED key bytes (equal to the file's by the
        // lookup above).
        if !slh::verify(&keyset.keys()[index].public_key, input.manifest, &file.signature, &context) {
            return Err(Refusal::new(
                Class::SlhThreshold,
                format!("{name}: the signature of '{label}' does not verify for this manifest and the project '{}'", keyset.project()),
            ));
        }
        signed[index] = Some(*name);
    }
    let signers: Vec<String> = keyset.keys().iter().zip(&signed).filter(|(_, s)| s.is_some()).map(|(key, _)| key.label.clone()).collect();
    if signers.len() < k {
        return Err(Refusal::new(
            Class::SlhThreshold,
            format!("{} valid SLH-DSA signature(s) from pinned keys, {k} of {n} are required", signers.len()),
        ));
    }

    // 4. The authenticated manifest, in canonical form.
    let manifest = Manifest::parse(input.manifest).map_err(|e| Refusal::new(Class::Manifest, e))?;

    // 5. It is a manifest of this project, and of the expected release.
    if manifest.project() != keyset.project() {
        return Err(Refusal::new(
            Class::Binding,
            format!("the manifest is for project '{}', the pinned key set is for '{}'", manifest.project(), keyset.project()),
        ));
    }
    if let Some(expected) = input.expected_release {
        if manifest.release() != expected {
            return Err(Refusal::new(Class::Binding, format!("the manifest is for release '{}', expected '{expected}'", manifest.release())));
        }
    }

    // 6. The files on disk.
    manifest.check_dir(input.dir).map_err(|e| Refusal::new(Class::Artifacts, e))?;

    Ok(Accepted {
        manifest,
        keyset_id: keyset.id(),
        threshold: (k, n),
        signers,
        minisign_prehashed: minisig.is_prehashed(),
        minisign_trusted_comment: minisig.trusted_comment(),
    })
}
