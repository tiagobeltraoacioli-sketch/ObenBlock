//! The canonical manifest form: the fixed vector, and the differential
//! against the independent Python reference (`reference/relsig_manifest.py`).
//!
//! * `vectors/release-v1/manifest` is the canonical manifest of
//!   `vectors/release-v1/artifacts/`; it was written by the Python reference,
//!   and the Rust implementation must produce the same bytes.
//! * On pseudo-random release directories, the two implementations write the
//!   same manifest, byte for byte.
//! * On hundreds of edits of a canonical manifest (changed, removed, inserted
//!   and swapped bytes and lines), the two strict parsers give the same
//!   verdict: both accept exactly the canonical form.
//! * On changes of a release directory, the two directory checks give the
//!   same verdict.
//!
//! The Python half needs `python3`; without it those tests are skipped with a
//! line on standard error (the fixed vector is still checked).

mod common;

use relsig::hexs;
use relsig::manifest::Manifest;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const VECTOR_MANIFEST: &[u8] = include_bytes!("vectors/release-v1/manifest");
const VECTOR_MANIFEST_SHA256: &str = "1445bc3b3cd361615dca858df60fc85515a635defd146d4dece693e9e989bfcd";
const VECTOR_ARTIFACTS: [(&str, &[u8]); 4] = [
    ("SHA256SUMS", include_bytes!("vectors/release-v1/artifacts/SHA256SUMS")),
    ("bin/demo-node", include_bytes!("vectors/release-v1/artifacts/bin/demo-node")),
    ("share/empty", include_bytes!("vectors/release-v1/artifacts/share/empty")),
    ("share/notes.txt", include_bytes!("vectors/release-v1/artifacts/share/notes.txt")),
];

fn vector_dir(tmp: &Path) -> PathBuf {
    let dir = tmp.join("artifacts");
    for (name, bytes) in VECTOR_ARTIFACTS {
        common::put(&dir, name, bytes);
    }
    dir
}

#[test]
fn the_fixed_vector_is_reproduced_byte_for_byte() {
    assert_eq!(hexs::encode(&Sha256::digest(VECTOR_MANIFEST)), VECTOR_MANIFEST_SHA256, "the committed manifest vector was edited");
    assert_eq!(VECTOR_MANIFEST.len(), 1262);
    let tmp = tempfile::tempdir().unwrap();
    let dir = vector_dir(tmp.path());
    let built = Manifest::from_dir(&dir, "relsig-test", "v1.0.0-vector", "0123456789abcdef0123456789abcdef01234567", "2026-12-10T00:00:00Z").unwrap();
    assert!(built.to_bytes() == VECTOR_MANIFEST, "the manifest of the vector artifacts is not the committed vector");
    let parsed = Manifest::parse(VECTOR_MANIFEST).unwrap();
    assert_eq!(parsed, built);
    assert_eq!((parsed.project(), parsed.release(), parsed.created()), ("relsig-test", "v1.0.0-vector", "2026-12-10T00:00:00Z"));
    assert_eq!(parsed.commit(), "0123456789abcdef0123456789abcdef01234567");
    let names: Vec<&str> = parsed.artifacts().iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["SHA256SUMS", "bin/demo-node", "share/empty", "share/notes.txt"]);
    assert_eq!(parsed.artifacts().iter().map(|a| a.size).collect::<Vec<_>>(), [240, 4096, 0, 82]);
    // The digests of one artifact, written out (the empty file's are the
    // well-known digests of the empty string, checked in the unit tests).
    let demo = &parsed.artifacts()[1];
    assert_eq!(hexs::encode(&demo.sha256), "05984599f1ce97ef9e0173f7f26552a483c37a144fc59f466c4c0dc3a8313aea");
    assert_eq!(hexs::encode(&demo.sha3_256), "106a9cfb464f66ec3f9e1dbc50df37180492011c13384245223bed6bc851638c");
    assert_eq!(
        hexs::encode(&demo.sha512),
        "8d517e5e05209a093380de06d28a441ffc70d81301af2ffc8b337f150428267638e090c6c4ccd9ce5fe5fd777255ba6955c1c38a02434307cd8e9929f69df92c"
    );
    parsed.check_dir(&dir).unwrap();
}

/// Deterministic test stream (SplitMix64).
struct Stream(u64);
impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn component(&mut self) -> String {
        const ALPHABET: &[u8] = b"ABCXYZabcxyz0189._+-";
        let len = 1 + self.below(12);
        let mut out: String = (0..len).map(|_| ALPHABET[self.below(ALPHABET.len())] as char).collect();
        if out == "." || out == ".." {
            out.push('x');
        }
        out
    }
}

fn reference_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/relsig_manifest.py")
}

/// `python3`, if it runs.
fn python() -> Option<&'static str> {
    let ok = Command::new("python3").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    if !ok {
        common::skipped("manifest_vectors", "python3 is not installed; the Python reference was not compared");
    }
    ok.then_some("python3")
}

fn reference_build(python: &str, dir: &Path, project: &str, release: &str, commit: &str, created: &str) -> Result<Vec<u8>, String> {
    let out = Command::new(python)
        .arg("-I")
        .arg(reference_script())
        .args(["build", "--dir", common::s(dir), "--project", project, "--release", release, "--commit", commit, "--created", created])
        .output()
        .unwrap();
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn reference_check(python: &str, dir: &Path, manifest: &Path) -> bool {
    Command::new(python).arg("-I").arg(reference_script()).args(["check", "--dir", common::s(dir), "--manifest", common::s(manifest)]).output().unwrap().status.success()
}

/// A pseudo-random release directory: 1 to 12 files, nested up to three
/// levels, of 0 bytes to a little over the 64 KiB hashing buffer.
fn random_tree(s: &mut Stream, root: &Path) {
    let files = 1 + s.below(12);
    let mut made = 0;
    let mut used = std::collections::BTreeSet::new();
    while made < files {
        let depth = s.below(3);
        let name = (0..=depth).map(|_| s.component()).collect::<Vec<_>>().join("/");
        // Skip a name that collides with one made already: the same name in
        // another letter case (the test machine's file system may fold
        // case), or a file where a directory is needed.
        let lower = name.to_ascii_lowercase();
        let clash = used.iter().any(|u: &String| *u == lower || u.starts_with(&format!("{lower}/")) || lower.starts_with(&format!("{u}/")));
        if clash {
            continue;
        }
        used.insert(lower);
        let size = match s.below(6) {
            0 => 0,
            1 => 65_536,
            2 => 65_537 + s.below(5000),
            _ => s.below(3000),
        };
        common::put(root, &name, &s.bytes(size));
        made += 1;
    }
}

#[test]
fn the_python_reference_writes_the_same_manifests() {
    let Some(python) = python() else { return };
    // The committed vector first.
    let tmp = tempfile::tempdir().unwrap();
    let dir = vector_dir(tmp.path());
    let reference = reference_build(python, &dir, "relsig-test", "v1.0.0-vector", "0123456789abcdef0123456789abcdef01234567", "2026-12-10T00:00:00Z").unwrap();
    assert!(reference == VECTOR_MANIFEST, "the Python reference no longer writes the committed vector");
    // Then pseudo-random trees.
    let mut s = Stream(0x004D_414E_1F35);
    for round in 0..16 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("release");
        random_tree(&mut s, &dir);
        let commit = hexs::encode(&s.bytes(if round % 2 == 0 { 20 } else { 32 }));
        let release = format!("r{round}.{}", hexs::encode(&s.bytes(4)));
        let created = format!("20{:02}-{:02}-{:02}T{:02}:{:02}:{:02}Z", 26 + s.below(70), 1 + s.below(12), 1 + s.below(28), s.below(24), s.below(60), s.below(60));
        let ours = Manifest::from_dir(&dir, "obenblock", &release, &commit, &created).unwrap().to_bytes();
        let theirs = reference_build(python, &dir, "obenblock", &release, &commit, &created).unwrap();
        assert!(ours == theirs, "round {round}: the two implementations write different manifests:\n{}\n{}", String::from_utf8_lossy(&ours), String::from_utf8_lossy(&theirs));
        let manifest = common::put(tmp.path(), "manifest", &ours);
        assert!(reference_check(python, &dir, &manifest), "round {round}");
    }
    // Both refuse the same bad header fields.
    for (project, release, commit, created) in [
        ("Obenblock", "r1", common::COMMIT, common::CREATED),
        ("obenblock", "r 1", common::COMMIT, common::CREATED),
        ("obenblock", "r1", "2f26548", common::CREATED),
        ("obenblock", "r1", common::COMMIT, "2026-02-30T00:00:00Z"),
        ("obenblock", "r1", common::COMMIT, "2026-12-10T12:00:60Z"),
        ("obenblock", "r1", common::COMMIT, "2026-12-10T12:00:00"),
    ] {
        assert!(Manifest::from_dir(&dir, project, release, commit, created).is_err(), "{project} {release} {commit} {created}");
        assert!(reference_build(python, &dir, project, release, commit, created).is_err(), "{project} {release} {commit} {created}");
    }
}

/// One edit of `text` (the kinds an attacker or a careless tool would make).
fn mutate(s: &mut Stream, text: &[u8]) -> Vec<u8> {
    let mut out = text.to_vec();
    let lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    let join = |l: &[&[u8]]| l.join(&b'\n');
    match s.below(12) {
        0 => {
            let at = s.below(out.len());
            out[at] ^= 1 << s.below(8);
        }
        1 => {
            let at = s.below(out.len());
            out[at] = s.next() as u8;
        }
        2 => {
            let at = s.below(out.len());
            out.remove(at);
        }
        3 => {
            let at = s.below(out.len() + 1);
            const INSERTED: &[u8] = b" \n\t0aA/.-:\r\x00\xff";
            out.insert(at, INSERTED[s.below(INSERTED.len())]);
        }
        4 => {
            // Swap two lines (the last element of `lines` is the empty tail).
            let mut l = lines.clone();
            let (a, b) = (s.below(l.len() - 1), s.below(l.len() - 1));
            l.swap(a, b);
            out = join(&l);
        }
        5 => {
            let mut l = lines.clone();
            let at = s.below(l.len() - 1);
            l.insert(at, lines[at]);
            out = join(&l);
        }
        6 => {
            let mut l = lines.clone();
            l.remove(s.below(l.len() - 1));
            out = join(&l);
        }
        7 => out.truncate(s.below(out.len())),
        8 => out.extend_from_slice(&b"end\n"[s.below(4)..]),
        9 => {
            // An artifact name replaced by a traversal or an odd name.
            let names: [&[u8]; 8] = [b"../x", b"/x", b"a//b", b"a/./b", b"a/", b"..", b"a b", b"A"];
            let text = String::from_utf8_lossy(text).into_owned();
            let line = 6 + s.below(lines.len() - 8);
            let old = text.lines().nth(line).unwrap().rsplit(' ').next().unwrap().to_string();
            out = text.replacen(&format!(" {old}\n"), &format!(" {}\n", String::from_utf8_lossy(names[s.below(8)])), 1).into_bytes();
        }
        10 => {
            // The artifact count changed.
            let text = String::from_utf8_lossy(text).into_owned();
            let n = lines.len() - 8;
            let new = ["0", "00", "1", "+1", "4097", "18446744073709551616"][s.below(6)].to_string();
            out = text.replacen(&format!("artifacts: {n}\n"), &format!("artifacts: {new}\n"), 1).into_bytes();
        }
        _ => {
            // A size with a leading zero, or upper-case hexadecimal.
            let text = String::from_utf8_lossy(text).into_owned();
            out = if s.below(2) == 0 { text.replacen("a", "A", 1 + s.below(3)) } else { text.replacen(" 0 ", " 00 ", 1).replacen(" 1", " 01", 1) }.into_bytes();
        }
    }
    out
}

#[test]
fn the_two_strict_parsers_accept_exactly_the_same_bytes() {
    let Some(python) = python() else { return };
    let mut s = Stream(0x0050_4152_5345);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..3 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("release");
        random_tree(&mut s, &dir);
        common::put(&dir, "zz-empty", b"");
        common::put(&dir, "zz-one", b"1");
        let canonical = common::manifest_of(&dir, "obenblock", "r1").to_bytes();
        let cases = tmp.path().join("cases");
        let mut inputs = vec![canonical.clone()];
        for _ in 0..150 {
            inputs.push(mutate(&mut s, &canonical));
        }
        let mut command = Command::new(python);
        command.arg("-I").arg(reference_script()).arg("parse");
        for (i, bytes) in inputs.iter().enumerate() {
            command.arg("--manifest").arg(common::put(&cases, &format!("{i:04}"), bytes));
        }
        let out = command.output().unwrap();
        let verdicts: Vec<bool> = String::from_utf8_lossy(&out.stdout).lines().map(|l| l.starts_with("ok ")).collect();
        assert_eq!(verdicts.len(), inputs.len(), "the reference did not answer for every case: {}", String::from_utf8_lossy(&out.stderr));
        for (i, bytes) in inputs.iter().enumerate() {
            let ours = Manifest::parse(bytes);
            assert_eq!(ours.is_ok(), verdicts[i], "round {round}, case {i}: Rust says {ours:?}, the reference says {}:\n{}", verdicts[i], String::from_utf8_lossy(bytes));
            // Accepted means canonical: the bytes are the value's only form.
            if let Ok(m) = &ours {
                assert!(m.to_bytes() == *bytes);
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(verdicts[0], "the canonical manifest itself");
    }
    // Nearly every edit is refused; the few accepted ones are edits that
    // give another canonical manifest (a changed digest or size digit, a
    // changed letter of a name that keeps the order).
    assert!(refused >= 330 && accepted >= 3, "accepted {accepted}, refused {refused}");
}

#[test]
fn the_two_directory_checks_agree() {
    let Some(python) = python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let dir = common::make_release_dir(tmp.path());
    let m = common::manifest_of(&dir, "obenblock", "r1");
    let manifest = common::put(tmp.path(), "manifest", &m.to_bytes());
    let both = |what: &str, expected: bool| {
        let ours = m.check_dir(&dir);
        assert_eq!(ours.is_ok(), expected, "{what}: {ours:?}");
        assert_eq!(reference_check(python, &dir, &manifest), expected, "{what}: the reference disagrees");
    };
    both("untouched", true);
    let tarball = dir.join("obenblock-release-test.tar.gz");
    let original = fs::read(&tarball).unwrap();
    let mut flipped = original.clone();
    flipped[3] ^= 0x01;
    fs::write(&tarball, &flipped).unwrap();
    both("one flipped bit, same size", false);
    fs::write(&tarball, &original[..original.len() - 1]).unwrap();
    both("one byte shorter", false);
    fs::write(&tarball, &original).unwrap();
    both("restored", true);
    common::put(&dir, "extra", b"");
    both("an extra file", false);
    fs::remove_file(dir.join("extra")).unwrap();
    fs::remove_file(dir.join("SHA256SUMS")).unwrap();
    both("a missing file", false);
    common::put(&dir, "SHA256SUMS", b"0000  obenblock-release-test.tar.gz\n");
    both("restored", true);
    fs::rename(dir.join("host/install.sh"), dir.join("install.sh")).unwrap();
    both("a moved file", false);
    fs::rename(dir.join("install.sh"), dir.join("host/install.sh")).unwrap();
    #[cfg(unix)]
    {
        fs::remove_file(&tarball).unwrap();
        common::put(tmp.path(), "outside", &original);
        std::os::unix::fs::symlink(tmp.path().join("outside"), &tarball).unwrap();
        both("a symbolic link to a file with the listed content", false);
        fs::remove_file(&tarball).unwrap();
        fs::write(&tarball, &original).unwrap();
    }
    both("restored", true);
}
