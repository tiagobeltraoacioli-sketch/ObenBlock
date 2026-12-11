//! The release manifest: the bytes both signatures are made over.
//!
//! # Canonical form (version 1)
//!
//! ASCII text, every line ended by one line feed (0x0A), no carriage return,
//! no byte outside 0x20..=0x7E besides the line feed, nothing after the last
//! line:
//!
//! ```text
//! relsig manifest v1
//! project: <project>
//! release: <release id>
//! commit: <source commit>
//! created: <YYYY-MM-DDTHH:MM:SSZ>
//! artifacts: <N>
//! <sha256> <sha3-256> <sha512> <size> <name>        (N lines)
//! end
//! ```
//!
//! * `project`: 1 to 32 characters of `a-z 0-9 -`, first and last not `-`.
//!   It is also the last part of the SLH-DSA context string
//!   (`relsig/v1/<project>`, [`crate::slh::context`]).
//! * `release`: 1 to 128 characters of `A-Z a-z 0-9 . _ -`, the first a
//!   letter or a digit.
//! * `commit`: the full source commit, 40 or 64 lowercase hexadecimal
//!   characters (a SHA-1 or a SHA-256 git object id).
//! * `created`: UTC, exactly `YYYY-MM-DDTHH:MM:SSZ`, a real calendar date
//!   from 1970 on, no leap second. Given by the caller: this crate never
//!   reads a clock, so the same inputs give the same bytes.
//! * `N`: decimal, 1 to 4,096, no leading zero.
//! * An artifact line is five fields separated by ONE space: SHA-256
//!   (64 lowercase hexadecimal characters), SHA3-256 (64), SHA-512 (128), the
//!   size in bytes (decimal, no leading zero, at most 2^64 - 1) and the name.
//! * A name is the path of a regular file relative to the release
//!   directory, 1 to 255 bytes, components separated by `/`, each component
//!   1 or more characters of `A-Z a-z 0-9 . _ + -` and never `.` or `..`.
//!   So there is no absolute path, no `..`, no empty component, no space and
//!   no backslash.
//! * Artifact lines are in strictly ascending byte order of their names (so
//!   no name appears twice). Two names that differ only in ASCII letter case
//!   are refused, and so is a name that is also a directory of another name.
//!
//! [`Manifest::parse`] accepts exactly the output of [`Manifest::to_bytes`]:
//! there is one byte string per manifest value, and the parser ends by
//! checking it.

use sha2::{Digest, Sha256, Sha512};
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::hexs;

/// First line of a version 1 manifest.
pub const HEADER: &str = "relsig manifest v1";
/// Last line of a manifest.
pub const TRAILER: &str = "end";
/// Largest manifest accepted, in bytes. (4,096 artifact lines of the
/// longest form are 2.3 MiB.)
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Most artifacts in one manifest.
pub const MAX_ARTIFACTS: usize = 4096;
/// Longest artifact name, in bytes.
pub const MAX_NAME_BYTES: usize = 255;
/// Longest project name, in bytes.
pub const MAX_PROJECT_BYTES: usize = 32;
/// Longest release id, in bytes.
pub const MAX_RELEASE_BYTES: usize = 128;
/// Deepest directory nesting scanned under a release directory.
pub const MAX_DEPTH: usize = 16;

/// One artifact: a regular file of the release and its three digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Path relative to the release directory, `/` separated.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 (FIPS 180-4) of the file.
    pub sha256: [u8; 32],
    /// SHA3-256 (FIPS 202) of the file.
    pub sha3_256: [u8; 32],
    /// SHA-512 (FIPS 180-4) of the file.
    pub sha512: [u8; 64],
}

/// A release manifest. A value of this type always satisfies every rule of
/// the canonical form (the constructors check them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    project: String,
    release: String,
    commit: String,
    created: String,
    artifacts: Vec<Artifact>,
}

/// The project name rule (also the tail of the SLH-DSA context string).
pub fn validate_project(project: &str) -> Result<(), String> {
    let b = project.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_PROJECT_BYTES
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-';
    if ok {
        Ok(())
    } else {
        Err(format!("project {project:?} is not 1 to {MAX_PROJECT_BYTES} characters of a-z, 0-9 and '-' (not first or last)"))
    }
}

/// The release id rule.
pub fn validate_release(release: &str) -> Result<(), String> {
    let b = release.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_RELEASE_BYTES
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && b[0].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err(format!("release id {release:?} is not 1 to {MAX_RELEASE_BYTES} characters of A-Z, a-z, 0-9, '.', '_' and '-' starting with a letter or a digit"))
    }
}

/// The source commit rule: a full git object id.
pub fn validate_commit(commit: &str) -> Result<(), String> {
    let hex = commit.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if hex && (commit.len() == 40 || commit.len() == 64) {
        Ok(())
    } else {
        Err(format!("commit {commit:?} is not a full commit id (40 or 64 lowercase hexadecimal characters)"))
    }
}

/// The creation time rule: `YYYY-MM-DDTHH:MM:SSZ`, a real UTC date.
pub fn validate_created(created: &str) -> Result<(), String> {
    let err = || format!("creation time {created:?} is not a UTC time of the form YYYY-MM-DDTHH:MM:SSZ");
    let b = created.as_bytes();
    let shape = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return Err(err());
    }
    let num = |from: usize, to: usize| created[from..to].parse::<u32>().map_err(|_| err());
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, minute, second) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if year < 1970 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }
    Ok(())
}

/// The artifact name rule (see the module documentation).
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(format!("artifact name {name:?} is not 1 to {MAX_NAME_BYTES} bytes long"));
    }
    for component in name.split('/') {
        if component.is_empty() {
            return Err(format!("artifact name {name:?} has an empty path component (absolute path, '//' or a trailing '/')"));
        }
        if component == "." || component == ".." {
            return Err(format!("artifact name {name:?} has the path component '{component}' (path traversal)"));
        }
        if !component.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-')) {
            return Err(format!("artifact name {name:?} has a character outside A-Z, a-z, 0-9, '.', '_', '+', '-' and '/'"));
        }
    }
    Ok(())
}

/// A canonical decimal: digits only, no leading zero (except `0` itself).
fn parse_decimal(text: &str) -> Option<u64> {
    let canonical = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    if canonical {
        text.parse().ok()
    } else {
        None
    }
}

impl Artifact {
    fn line(&self) -> String {
        format!(
            "{} {} {} {} {}",
            hexs::encode(&self.sha256),
            hexs::encode(&self.sha3_256),
            hexs::encode(&self.sha512),
            self.size,
            self.name
        )
    }

    fn parse_line(line: &str, number: usize) -> Result<Self, String> {
        let err = |what: &str| format!("artifact line {number}: {what}");
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() != 5 {
            return Err(err("not five fields separated by single spaces (SHA-256, SHA3-256, SHA-512, size, name)"));
        }
        Ok(Artifact {
            sha256: hexs::decode_array(fields[0]).ok_or_else(|| err("the SHA-256 field is not 64 lowercase hexadecimal characters"))?,
            sha3_256: hexs::decode_array(fields[1]).ok_or_else(|| err("the SHA3-256 field is not 64 lowercase hexadecimal characters"))?,
            sha512: hexs::decode_array(fields[2]).ok_or_else(|| err("the SHA-512 field is not 128 lowercase hexadecimal characters"))?,
            size: parse_decimal(fields[3]).ok_or_else(|| err("the size is not a decimal number below 2^64 without leading zeros"))?,
            name: fields[4].to_string(),
        })
    }
}

impl Manifest {
    /// A manifest from its parts. `artifacts` must already be in strictly
    /// ascending byte order of their names; every rule of the canonical form
    /// is checked.
    pub fn new(project: &str, release: &str, commit: &str, created: &str, artifacts: Vec<Artifact>) -> Result<Self, String> {
        validate_project(project)?;
        validate_release(release)?;
        validate_commit(commit)?;
        validate_created(created)?;
        if artifacts.is_empty() {
            return Err("a manifest lists at least one artifact".into());
        }
        if artifacts.len() > MAX_ARTIFACTS {
            return Err(format!("{} artifacts, more than the limit of {MAX_ARTIFACTS}", artifacts.len()));
        }
        for a in &artifacts {
            validate_name(&a.name)?;
        }
        for pair in artifacts.windows(2) {
            let (a, b) = (&pair[0].name, &pair[1].name);
            if a == b {
                return Err(format!("artifact '{a}' is listed twice"));
            }
            if a.as_bytes() > b.as_bytes() {
                return Err(format!("artifacts are not in ascending byte order of their names ('{a}' is before '{b}')"));
            }
        }
        let names: BTreeSet<&str> = artifacts.iter().map(|a| a.name.as_str()).collect();
        let mut folded = BTreeMap::new();
        for a in &artifacts {
            if let Some(other) = folded.insert(a.name.to_ascii_lowercase(), a.name.as_str()) {
                return Err(format!("artifacts '{other}' and '{}' differ only in letter case", a.name));
            }
            for (i, _) in a.name.match_indices('/') {
                if names.contains(&a.name[..i]) {
                    return Err(format!("'{}' is listed as a file and is a directory of '{}'", &a.name[..i], a.name));
                }
            }
        }
        let manifest = Manifest {
            project: project.into(),
            release: release.into(),
            commit: commit.into(),
            created: created.into(),
            artifacts,
        };
        let size = manifest.to_bytes().len();
        if size > MAX_MANIFEST_BYTES {
            return Err(format!("the manifest would be {size} bytes, more than the limit of {MAX_MANIFEST_BYTES}"));
        }
        Ok(manifest)
    }

    /// As [`Manifest::new`], after sorting `artifacts` by name.
    pub fn build(project: &str, release: &str, commit: &str, created: &str, mut artifacts: Vec<Artifact>) -> Result<Self, String> {
        artifacts.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        Self::new(project, release, commit, created, artifacts)
    }

    /// The project.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The release id.
    pub fn release(&self) -> &str {
        &self.release
    }

    /// The source commit.
    pub fn commit(&self) -> &str {
        &self.commit
    }

    /// The creation time the caller gave.
    pub fn created(&self) -> &str {
        &self.created
    }

    /// The artifacts, in ascending byte order of their names.
    pub fn artifacts(&self) -> &[Artifact] {
        &self.artifacts
    }

    /// The canonical bytes: what the Ed25519 / minisign signature and every
    /// SLH-DSA signature are made over.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(HEADER);
        out.push('\n');
        for (key, value) in [("project", &self.project), ("release", &self.release), ("commit", &self.commit), ("created", &self.created)] {
            out.push_str(key);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        out.push_str(&format!("artifacts: {}\n", self.artifacts.len()));
        for a in &self.artifacts {
            out.push_str(&a.line());
            out.push('\n');
        }
        out.push_str(TRAILER);
        out.push('\n');
        out.into_bytes()
    }

    /// Parse canonical manifest bytes. Strict: anything [`Manifest::to_bytes`]
    /// would not produce is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(format!("the manifest is {} bytes, more than the limit of {MAX_MANIFEST_BYTES}", bytes.len()));
        }
        if let Some(at) = bytes.iter().position(|b| *b != b'\n' && !(0x20..=0x7e).contains(b)) {
            return Err(format!("byte 0x{:02x} at offset {at} is neither printable ASCII nor a line feed", bytes[at]));
        }
        let Some(body) = bytes.strip_suffix(b"\n") else {
            return Err("the manifest does not end with a line feed".into());
        };
        // Printable ASCII and line feeds only: valid UTF-8.
        let text = std::str::from_utf8(body).map_err(|_| "the manifest is not ASCII".to_string())?;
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
        let release = field("release")?;
        let commit = field("commit")?;
        let created = field("created")?;
        let count = field("artifacts")?;
        let count = parse_decimal(count)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=MAX_ARTIFACTS).contains(n))
            .ok_or_else(|| format!("the artifact count {count:?} is not a decimal number from 1 to {MAX_ARTIFACTS}"))?;
        let mut artifacts = Vec::with_capacity(count);
        for number in 1..=count {
            let line = lines.next().ok_or_else(|| format!("{count} artifacts declared, {} listed", number - 1))?;
            if line == TRAILER {
                return Err(format!("{count} artifacts declared, {} listed", number - 1));
            }
            artifacts.push(Artifact::parse_line(line, number)?);
        }
        match lines.next() {
            Some(TRAILER) => {}
            Some(line) => return Err(format!("expected '{TRAILER}' after the {count} declared artifacts, found {line:?}")),
            None => return Err(format!("the last line is not '{TRAILER}'")),
        }
        if lines.next().is_some() {
            return Err(format!("there is data after the '{TRAILER}' line"));
        }
        let manifest = Self::new(project, release, commit, created, artifacts)?;
        // The invariant the signatures rest on: one byte string per value.
        if manifest.to_bytes() != bytes {
            return Err("the manifest is not in canonical form".into());
        }
        Ok(manifest)
    }

    /// The manifest of the release directory `dir`: every regular file under
    /// it, hashed. Refuses a directory with anything but regular files and
    /// directories in it (see [`scan_dir`]).
    pub fn from_dir(dir: &Path, project: &str, release: &str, commit: &str, created: &str) -> Result<Self, String> {
        // Fail on a bad header before hashing gigabytes.
        validate_project(project)?;
        validate_release(release)?;
        validate_commit(commit)?;
        validate_created(created)?;
        let mut artifacts = Vec::new();
        for (name, path) in scan_dir(dir)? {
            let digests = hash_file(&path).map_err(|e| format!("cannot read '{name}': {e}"))?;
            artifacts.push(Artifact { name, size: digests.size, sha256: digests.sha256, sha3_256: digests.sha3_256, sha512: digests.sha512 });
        }
        Self::build(project, release, commit, created, artifacts)
    }

    /// Check that the release directory `dir` holds exactly the artifacts of
    /// this manifest: the same set of regular files (none missing, none
    /// extra, nothing that is not a regular file), each with the listed size
    /// and all three listed digests.
    pub fn check_dir(&self, dir: &Path) -> Result<(), String> {
        let on_disk = scan_dir(dir)?;
        for a in &self.artifacts {
            if !on_disk.contains_key(&a.name) {
                return Err(format!("artifact '{}' is in the manifest but not in the release directory", a.name));
            }
        }
        let listed: BTreeSet<&str> = self.artifacts.iter().map(|a| a.name.as_str()).collect();
        if let Some(extra) = on_disk.keys().find(|name| !listed.contains(name.as_str())) {
            return Err(format!("file '{extra}' is in the release directory but not in the manifest"));
        }
        for a in &self.artifacts {
            let d = hash_file(&on_disk[&a.name]).map_err(|e| format!("cannot read artifact '{}': {e}", a.name))?;
            if d.size != a.size {
                return Err(format!("artifact '{}' is {} bytes, the manifest says {}", a.name, d.size, a.size));
            }
            let mut differ = Vec::new();
            if d.sha256 != a.sha256 {
                differ.push("SHA-256");
            }
            if d.sha3_256 != a.sha3_256 {
                differ.push("SHA3-256");
            }
            if d.sha512 != a.sha512 {
                differ.push("SHA-512");
            }
            if !differ.is_empty() {
                return Err(format!("artifact '{}' does not match the manifest ({} differ)", a.name, differ.join(", ")));
            }
        }
        Ok(())
    }
}

/// Size and digests of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digests {
    /// Bytes read.
    pub size: u64,
    /// SHA-256.
    pub sha256: [u8; 32],
    /// SHA3-256.
    pub sha3_256: [u8; 32],
    /// SHA-512.
    pub sha512: [u8; 64],
}

/// Size, SHA-256, SHA3-256 and SHA-512 of `bytes`.
pub fn hash_bytes(bytes: &[u8]) -> Digests {
    Digests {
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
        sha3_256: Sha3_256::digest(bytes).into(),
        sha512: Sha512::digest(bytes).into(),
    }
}

/// Size, SHA-256, SHA3-256 and SHA-512 of the file at `path`, in one pass.
pub fn hash_file(path: &Path) -> std::io::Result<Digests> {
    let mut file = fs::File::open(path)?;
    let (mut h256, mut h3, mut h512) = (Sha256::new(), Sha3_256::new(), Sha512::new());
    let mut buffer = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        h256.update(&buffer[..n]);
        h3.update(&buffer[..n]);
        h512.update(&buffer[..n]);
    }
    Ok(Digests { size, sha256: h256.finalize().into(), sha3_256: h3.finalize().into(), sha512: h512.finalize().into() })
}

/// The regular files under the release directory `root`: artifact name to
/// path. Links are never followed. Refused, with the offending name:
///
/// * anything that is neither a regular file nor a directory (a symbolic
///   link, a device, a FIFO, a socket);
/// * a file with a set-user-id, set-group-id or sticky bit (Unix);
/// * a name outside the artifact name rule ([`validate_name`]) or not UTF-8;
/// * a directory with no file under it (a manifest cannot describe it);
/// * more than [`MAX_ARTIFACTS`] files or more than [`MAX_DEPTH`] levels.
pub fn scan_dir(root: &Path) -> Result<BTreeMap<String, PathBuf>, String> {
    let meta = fs::metadata(root).map_err(|e| format!("cannot read the release directory {}: {e}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", root.display()));
    }
    let mut out = BTreeMap::new();
    walk(root, "", 1, &mut out)?;
    if out.is_empty() {
        return Err(format!("the release directory {} holds no file", root.display()));
    }
    Ok(out)
}

fn walk(dir: &Path, prefix: &str, depth: usize, out: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let shown = if prefix.is_empty() { "the release directory" } else { prefix };
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {shown}: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot list {shown}: {e}"))?;
        let name = entry.file_name().into_string().map_err(|raw| format!("a file name in {shown} is not UTF-8: {raw:?}"))?;
        let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        validate_name(&rel)?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("cannot read '{rel}': {e}"))?;
        let kind = meta.file_type();
        if kind.is_symlink() {
            return Err(format!("'{rel}' is a symbolic link (a release holds regular files only)"));
        } else if kind.is_dir() {
            if depth >= MAX_DEPTH {
                return Err(format!("'{rel}' is nested deeper than {MAX_DEPTH} directories"));
            }
            let before = out.len();
            walk(&path, &rel, depth + 1, out)?;
            if out.len() == before {
                return Err(format!("directory '{rel}' holds no file (a manifest cannot describe it)"));
            }
        } else if kind.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.mode() & 0o7000 != 0 {
                    return Err(format!("'{rel}' has a set-user-id, set-group-id or sticky bit"));
                }
            }
            if out.len() >= MAX_ARTIFACTS {
                return Err(format!("more than {MAX_ARTIFACTS} files in the release directory"));
            }
            out.insert(rel, path);
        } else {
            return Err(format!("'{rel}' is not a regular file (a release holds regular files only)"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "2f26548000000000000000000000000000000001";
    const CREATED: &str = "2026-12-10T12:00:00Z";

    fn artifact(name: &str, content: &[u8]) -> Artifact {
        let d = hash_bytes(content);
        Artifact { name: name.into(), size: d.size, sha256: d.sha256, sha3_256: d.sha3_256, sha512: d.sha512 }
    }

    fn sample() -> Manifest {
        Manifest::build("obenblock", "362c8a11010c-gd756dda0-c920dd912", COMMIT, CREATED, vec![
            artifact("units/obenblock-node.service", b"[Unit]\n"),
            artifact("obenblock", b"\x7fELF"),
            artifact("SHA256SUMS", b""),
        ]).unwrap()
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let m = sample();
        let bytes = m.to_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "relsig manifest v1");
        assert_eq!(lines[1], "project: obenblock");
        assert_eq!(lines[2], "release: 362c8a11010c-gd756dda0-c920dd912");
        assert_eq!(lines[3], format!("commit: {COMMIT}"));
        assert_eq!(lines[4], format!("created: {CREATED}"));
        assert_eq!(lines[5], "artifacts: 3");
        // Byte order: upper case before lower case.
        assert!(lines[6].ends_with(" 0 SHA256SUMS"));
        assert!(lines[7].ends_with(" 4 obenblock"));
        assert!(lines[8].ends_with(" 7 units/obenblock-node.service"));
        assert_eq!(lines[9], "end");
        assert_eq!(lines.len(), 10);
        assert!(text.ends_with("end\n"));
        assert_eq!(Manifest::parse(&bytes).unwrap(), m);
        // The empty file: the well-known digests of the empty string.
        assert!(lines[6].starts_with("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e 0 "));
    }

    /// Every edit of a canonical manifest that is not another canonical
    /// manifest is refused.
    #[test]
    fn strict_parsing() {
        let good = String::from_utf8(sample().to_bytes()).unwrap();
        let refused = |text: String, why: &str| {
            let e = Manifest::parse(text.as_bytes()).expect_err(why);
            assert!(!e.is_empty());
            e
        };
        refused(String::new(), "empty");
        refused(good.trim_end().to_string(), "no final line feed");
        refused(format!("{good}\n"), "blank line after end");
        refused(format!("{good}x\n"), "data after end");
        refused(format!("\n{good}"), "leading blank line");
        refused(good.replace('\n', "\r\n"), "CRLF");
        refused(format!("\u{feff}{good}"), "byte order mark");
        refused(good.replace("relsig manifest v1", "relsig manifest v2"), "another version");
        refused(good.replace("project: ", "project:"), "no space after the colon");
        refused(good.replace("project: ", "project:  "), "two spaces");
        refused(good.replace("project: obenblock\n", ""), "missing field");
        refused(good.replace("project: obenblock\nrelease", "release"), "missing field");
        refused(good.replace("created: ", "Created: "), "field name case");
        let swapped = {
            let mut l: Vec<&str> = good.lines().collect();
            l.swap(1, 2);
            l.join("\n") + "\n"
        };
        refused(swapped, "fields out of order");
        refused(good.replace("artifacts: 3", "artifacts: 03"), "leading zero");
        refused(good.replace("artifacts: 3", "artifacts: 2"), "count too small");
        refused(good.replace("artifacts: 3", "artifacts: 4"), "count too large");
        refused(good.replace("artifacts: 3", "artifacts: 0"), "zero");
        refused(good.replace("artifacts: 3", "artifacts: +3"), "sign");
        refused(good.replace(" 4 obenblock", " 04 obenblock"), "size leading zero");
        refused(good.replace(" 4 obenblock", " 18446744073709551616 obenblock"), "size 2^64");
        refused(good.replace(" 4 obenblock", "  4 obenblock"), "double space");
        refused(good.replace(" 4 obenblock", " 4 obenblock "), "trailing space");
        refused(good.replace(" 4 obenblock", " 4\tobenblock"), "tab");
        refused(good.replace("e3b0c442", "E3B0C442"), "upper-case digest");
        refused(good.replace("e3b0c442", "e3b0c44"), "short digest");
        refused(good.replace("project: obenblock", "project: Obenblock"), "project case");
        refused(good.replace("project: obenblock", "project: oben/block"), "project slash");
        refused(good.replace("project: obenblock", "project: -obenblock"), "project hyphen");
        refused(good.replace(COMMIT, &COMMIT[..12]), "short commit");
        refused(good.replace(COMMIT, &COMMIT.to_uppercase()), "upper-case commit");
        refused(good.replace(CREATED, "2026-12-10 12:00:00Z"), "space in time");
        refused(good.replace(CREATED, "2026-12-10T12:00:00+00:00"), "offset");
        refused(good.replace(CREATED, "2026-02-30T12:00:00Z"), "30 February");
        refused(good.replace(CREATED, "2026-12-10T24:00:00Z"), "hour 24");
        refused(good.replace(CREATED, "2026-12-10T23:59:60Z"), "leap second");
        refused(good.replace(CREATED, "1969-12-31T23:59:59Z"), "before 1970");
        // One byte over the size limit is refused for its size, before
        // anything is parsed.
        let big = "x".repeat(MAX_MANIFEST_BYTES + 1);
        assert!(refused(big, "too large").contains("more than the limit"));
        // 2100 is not a leap year, 2000 and 2028 are.
        assert!(Manifest::parse(good.replace(CREATED, "2100-02-29T00:00:00Z").as_bytes()).is_err());
        assert!(Manifest::parse(good.replace(CREATED, "2028-02-29T00:00:00Z").as_bytes()).is_ok());
        assert!(Manifest::parse(good.replace(CREATED, "2000-02-29T23:59:59Z").as_bytes()).is_ok());
    }

    #[test]
    fn a_file_listed_twice_is_refused() {
        let a = artifact("obenblock", b"one");
        let e = Manifest::new("obenblock", "r1", COMMIT, CREATED, vec![a.clone(), a.clone()]).unwrap_err();
        assert_eq!(e, "artifact 'obenblock' is listed twice");
        // The same through the parser: duplicate the line and fix the count.
        let good = String::from_utf8(Manifest::new("obenblock", "r1", COMMIT, CREATED, vec![a.clone()]).unwrap().to_bytes()).unwrap();
        let line = good.lines().nth(6).unwrap();
        let twice = good.replace("artifacts: 1", "artifacts: 2").replace(&format!("{line}\n"), &format!("{line}\n{line}\n"));
        assert_eq!(Manifest::parse(twice.as_bytes()).unwrap_err(), "artifact 'obenblock' is listed twice");
        // The same name with other digests is still the same name.
        let other = good.replace("artifacts: 1", "artifacts: 2").replace(&format!("{line}\n"), &format!("{line}\n{}\n", artifact("obenblock", b"two").line()));
        assert_eq!(Manifest::parse(other.as_bytes()).unwrap_err(), "artifact 'obenblock' is listed twice");
    }

    #[test]
    fn order_case_and_file_directory_conflicts_are_refused() {
        let m = |names: &[&str]| Manifest::new("p", "r", COMMIT, CREATED, names.iter().map(|n| artifact(n, b"x")).collect());
        assert!(m(&["a", "b"]).is_ok());
        assert!(m(&["b", "a"]).unwrap_err().contains("not in ascending byte order"));
        assert!(m(&["README", "readme"]).unwrap_err().contains("differ only in letter case"));
        assert!(m(&["bin", "bin/tool"]).unwrap_err().contains("is listed as a file and is a directory"));
        assert!(m(&["a/b", "a/b/c"]).unwrap_err().contains("is listed as a file and is a directory"));
        assert!(m(&["a-b", "a/b"]).is_ok());
        assert!(m(&[]).unwrap_err().contains("at least one artifact"));
        // `build` sorts; `new` does not.
        let built = Manifest::build("p", "r", COMMIT, CREATED, vec![artifact("b", b"x"), artifact("a", b"x")]).unwrap();
        assert_eq!(built.artifacts().iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    }

    #[test]
    fn path_traversal_and_odd_names_are_refused() {
        for bad in ["../evil", "a/../b", "..", ".", "./a", "a/./b", "/etc/passwd", "a//b", "a/", "/", "", "a b", "a\\b",
                    "a\tb", "caf\u{e9}", "a:b", "a*b", "~root", "$(id)", "a;b", "a\nb", "a\0b"] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
            let e = Manifest::new("p", "r", COMMIT, CREATED, vec![artifact(bad, b"x")]);
            assert!(e.is_err(), "{bad:?}");
        }
        assert!(validate_name("../evil").unwrap_err().contains("path traversal"));
        assert!(validate_name("a/../b").unwrap_err().contains("path traversal"));
        assert!(validate_name("/etc/passwd").unwrap_err().contains("absolute path"));
        assert!(validate_name(&"a".repeat(MAX_NAME_BYTES)).is_ok());
        assert!(validate_name(&"a".repeat(MAX_NAME_BYTES + 1)).is_err());
        for good in ["obenblock", "host/install.sh", "share/bloch-g3-carryover.tsv.gz", "lib++/a_b-c.d", "...", ".hidden", "-x"] {
            assert!(validate_name(good).is_ok(), "{good:?}");
        }
        // Through the parser: a manifest line with a traversal name.
        let good = String::from_utf8(Manifest::new("p", "r", COMMIT, CREATED, vec![artifact("evil", b"x")]).unwrap().to_bytes()).unwrap();
        let e = Manifest::parse(good.replace(" 1 evil", " 1 ../evil").as_bytes()).unwrap_err();
        assert!(e.contains("path traversal"), "{e}");
    }

    #[test]
    fn field_rules() {
        assert!(validate_project("obenblock").is_ok());
        assert!(validate_project("bloch-l2").is_ok());
        assert!(validate_project(&"a".repeat(32)).is_ok());
        for bad in ["", "-a", "a-", "A", "a b", "a_b", "a.b", &"a".repeat(33), "a/b"] {
            assert!(validate_project(bad).is_err(), "{bad:?}");
        }
        assert!(validate_release("362c8a11010c-gd756dda0-c920dd912").is_ok());
        assert!(validate_release("v1.2.3_rc1").is_ok());
        for bad in ["", "-a", ".a", "_a", "a b", "a/b", &"a".repeat(129)] {
            assert!(validate_release(bad).is_err(), "{bad:?}");
        }
        assert!(validate_commit(&"a".repeat(40)).is_ok());
        assert!(validate_commit(&"0".repeat(64)).is_ok());
        for bad in ["", &"a".repeat(39), &"a".repeat(41), &"A".repeat(40), &"g".repeat(40), "2f26548"] {
            assert!(validate_commit(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_decimal("0"), Some(0));
        assert_eq!(parse_decimal("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "00", "01", "+1", "-1", "1 ", " 1", "1e3", "18446744073709551616", "١"] {
            assert_eq!(parse_decimal(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn directory_scan_and_check() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("release");
        fs::create_dir_all(dir.join("host")).unwrap();
        fs::write(dir.join("obenblock"), b"node").unwrap();
        fs::write(dir.join("host/install.sh"), b"#!/bin/bash\n").unwrap();
        let m = Manifest::from_dir(&dir, "obenblock", "r1", COMMIT, CREATED).unwrap();
        assert_eq!(m.artifacts().iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["host/install.sh", "obenblock"]);
        assert_eq!(m.artifacts()[1], artifact("obenblock", b"node"));
        m.check_dir(&dir).unwrap();

        // Same size, other content: all three digests differ.
        fs::write(dir.join("obenblock"), b"n0de").unwrap();
        assert_eq!(m.check_dir(&dir).unwrap_err(), "artifact 'obenblock' does not match the manifest (SHA-256, SHA3-256, SHA-512 differ)");
        fs::write(dir.join("obenblock"), b"node!").unwrap();
        assert_eq!(m.check_dir(&dir).unwrap_err(), "artifact 'obenblock' is 5 bytes, the manifest says 4");
        fs::write(dir.join("obenblock"), b"node").unwrap();
        m.check_dir(&dir).unwrap();

        fs::write(dir.join("extra"), b"").unwrap();
        assert_eq!(m.check_dir(&dir).unwrap_err(), "file 'extra' is in the release directory but not in the manifest");
        fs::remove_file(dir.join("extra")).unwrap();
        fs::remove_file(dir.join("host/install.sh")).unwrap();
        assert!(m.check_dir(&dir).unwrap_err().contains("directory 'host' holds no file"));
        fs::remove_dir(dir.join("host")).unwrap();
        assert_eq!(m.check_dir(&dir).unwrap_err(), "artifact 'host/install.sh' is in the manifest but not in the release directory");
        fs::create_dir(dir.join("host")).unwrap();
        fs::write(dir.join("host/install.sh"), b"#!/bin/bash\n").unwrap();
        m.check_dir(&dir).unwrap();

        fs::write(dir.join("bad name"), b"").unwrap();
        assert!(m.check_dir(&dir).unwrap_err().contains("character outside"));
        assert!(Manifest::from_dir(&dir, "obenblock", "r1", COMMIT, CREATED).is_err());
        fs::remove_file(dir.join("bad name")).unwrap();

        assert!(scan_dir(&dir.join("obenblock")).unwrap_err().contains("is not a directory"));
        assert!(scan_dir(&dir.join("missing")).unwrap_err().contains("cannot read the release directory"));
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(scan_dir(&empty).unwrap_err().contains("holds no file"));
    }

    #[cfg(unix)]
    #[test]
    fn links_and_set_id_files_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("release");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("obenblock"), b"node").unwrap();
        let m = Manifest::from_dir(&dir, "obenblock", "r1", COMMIT, CREATED).unwrap();

        // A link whose target has the listed content is still refused.
        fs::write(tmp.path().join("outside"), b"node").unwrap();
        fs::remove_file(dir.join("obenblock")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("outside"), dir.join("obenblock")).unwrap();
        assert!(m.check_dir(&dir).unwrap_err().contains("is a symbolic link"));
        fs::remove_file(dir.join("obenblock")).unwrap();
        fs::write(dir.join("obenblock"), b"node").unwrap();

        // A link to a directory is not followed either.
        std::os::unix::fs::symlink(tmp.path(), dir.join("up")).unwrap();
        assert!(m.check_dir(&dir).unwrap_err().contains("'up' is a symbolic link"));
        fs::remove_file(dir.join("up")).unwrap();

        fs::set_permissions(dir.join("obenblock"), fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(m.check_dir(&dir).unwrap_err().contains("set-user-id"));
        // A set-group-id bit sticks only if this user is in the file's group
        // (the file inherits the group of the temporary directory): assert
        // the refusal when the bit is really there.
        fs::set_permissions(dir.join("obenblock"), fs::Permissions::from_mode(0o2755)).unwrap();
        if fs::metadata(dir.join("obenblock")).unwrap().permissions().mode() & 0o2000 != 0 {
            assert!(Manifest::from_dir(&dir, "obenblock", "r1", COMMIT, CREATED).unwrap_err().contains("set-group-id"));
        } else {
            eprintln!("note: the set-group-id bit could not be set here; that refusal was not exercised");
        }
        fs::set_permissions(dir.join("obenblock"), fs::Permissions::from_mode(0o755)).unwrap();
        m.check_dir(&dir).unwrap();
    }
}
