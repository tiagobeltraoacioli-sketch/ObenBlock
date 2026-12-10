//! The `relsig` command line.
//!
//! ```text
//! relsig keygen   --out <key-file> [--password-file <file>]
//! relsig keyset   --project <p> --minisign-pubkey <minisign.pub> --threshold <k>
//!                 --key <label>=<public-key-hex> [--key ...] --out <keyset-file>
//! relsig manifest --dir <release-dir> --project <p> --release <id> --commit <hex>
//!                 --created <YYYY-MM-DDTHH:MM:SSZ> --out <manifest-file>
//! relsig sign     --key <key-file> --manifest <file> (--dir <release-dir> | --manifest-only)
//!                 --out <signature-file> [--password-file <file>]
//! relsig verify   --keyset <file> --dir <release-dir> --manifest <file>
//!                 --minisig <file> --sig <file> [--sig <file> ...] [--release <id>]
//! relsig version
//! ```
//!
//! Options are `--name value` (never `--name=value`), each at most once
//! (`--key` and `--sig` repeat), in any order; anything else is a usage
//! error. No command overwrites a file. `verify` has no option that skips a
//! check: leaving out `--minisig` or `--sig` is a refusal, not a shortcut.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::error::{Class, Refusal};
use crate::keyset::{Keyset, PinnedKey, MAX_KEYS, MAX_KEYSET_BYTES};
use crate::manifest::{Manifest, MAX_MANIFEST_BYTES};
use crate::sigfile::{self, SignatureFile};
use crate::verify::{verify_release, Input, SignatureInput};
use crate::{hexs, keyfile, minisign, slh};

/// The usage text.
pub const USAGE: &str = "\
relsig: release co-signatures (Ed25519 / minisign AND k-of-n SLH-DSA-SHAKE-256s)

  relsig keygen   --out <key-file> [--password-file <file>]
  relsig keyset   --project <p> --minisign-pubkey <minisign.pub> --threshold <k>
                  --key <label>=<public-key-hex> [--key ...] --out <keyset-file>
  relsig manifest --dir <release-dir> --project <p> --release <id> --commit <hex>
                  --created <YYYY-MM-DDTHH:MM:SSZ> --out <manifest-file>
  relsig sign     --key <key-file> --manifest <file> (--dir <release-dir> | --manifest-only)
                  --out <signature-file> [--password-file <file>]
  relsig verify   --keyset <file> --dir <release-dir> --manifest <file>
                  --minisig <file> --sig <file> [--sig <file> ...] [--release <id>]
  relsig version

Exit status: 0 accepted / done; 2 usage; 3 I/O; 4 output exists; 10 key set;
11 manifest; 12 wrong project or release; 13 artifacts; 14 minisign;
15 SLH-DSA signature file; 16 SLH-DSA threshold; 17 key file; 18 password;
70 internal self-check. See docs/RELEASE-SIGNING.md.
";

struct Options {
    single: BTreeMap<&'static str, String>,
    multi: BTreeMap<&'static str, Vec<String>>,
    flags: BTreeSet<&'static str>,
}

impl Options {
    fn parse(args: &[String], single: &[&'static str], multi: &[&'static str], flags: &[&'static str]) -> Result<Self, Refusal> {
        let usage = |why: String| Refusal::new(Class::Usage, why);
        let mut out = Options { single: BTreeMap::new(), multi: BTreeMap::new(), flags: BTreeSet::new() };
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            i += 1;
            if let Some(name) = flags.iter().find(|n| **n == arg) {
                if !out.flags.insert(*name) {
                    return Err(usage(format!("{arg} is given twice")));
                }
                continue;
            }
            let name_single = single.iter().find(|n| **n == arg);
            let name_multi = multi.iter().find(|n| **n == arg);
            if name_single.is_none() && name_multi.is_none() {
                return Err(usage(if arg.starts_with("--") { format!("unknown option {arg}") } else { format!("unexpected argument {arg:?}") }));
            }
            let value = match args.get(i) {
                Some(v) if !v.starts_with("--") && !v.is_empty() => v.clone(),
                _ => return Err(usage(format!("{arg} needs a value"))),
            };
            i += 1;
            if let Some(name) = name_single {
                if out.single.insert(*name, value).is_some() {
                    return Err(usage(format!("{arg} is given twice")));
                }
            } else if let Some(name) = name_multi {
                out.multi.entry(*name).or_default().push(value);
            }
        }
        Ok(out)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.single.get(name).map(String::as_str)
    }

    fn require(&self, name: &str) -> Result<&str, Refusal> {
        self.get(name).ok_or_else(|| Refusal::new(Class::Usage, format!("{name} is required")))
    }

    fn all(&self, name: &str) -> &[String] {
        self.multi.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

/// Read a whole file of at most `limit` bytes; a refusal of `class`
/// otherwise.
fn read_limited(path: &str, limit: usize, class: Class, what: &str) -> Result<Vec<u8>, Refusal> {
    let file = fs::File::open(path).map_err(|e| Refusal::new(class, format!("cannot read the {what} {path}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Refusal::new(class, format!("cannot read the {what} {path}: {e}")))?;
    if bytes.len() > limit {
        return Err(Refusal::new(class, format!("the {what} {path} is oversized: more than {limit} bytes")));
    }
    Ok(bytes)
}

/// Create `path` with `bytes`. Never overwrites: an existing path is a
/// refusal of class `Exists`.
fn write_new(path: &str, bytes: &[u8], private: bool) -> Result<(), Refusal> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Refusal::new(Class::Exists, format!("{path} exists; nothing is overwritten"))
        } else {
            Refusal::new(Class::Io, format!("cannot create {path}: {e}"))
        }
    })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(Refusal::new(Class::Io, format!("cannot write {path}: {e}")));
    }
    Ok(())
}

fn refuse_existing(path: &str) -> Result<(), Refusal> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Refusal::new(Class::Exists, format!("{path} exists; nothing is overwritten")));
    }
    Ok(())
}

/// Refuse an output path inside the release directory: the file would be an
/// artifact the manifest does not list.
fn refuse_inside(dir: &str, out: &str) -> Result<(), Refusal> {
    let io = |what: &str, e: std::io::Error| Refusal::new(Class::Io, format!("cannot resolve {what}: {e}"));
    let dir_abs = fs::canonicalize(dir).map_err(|e| io(dir, e))?;
    let parent = match Path::new(out).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => Path::new(".").to_path_buf(),
    };
    let parent_abs = fs::canonicalize(&parent).map_err(|e| io(&parent.display().to_string(), e))?;
    if parent_abs.starts_with(&dir_abs) {
        return Err(Refusal::new(Class::Usage, format!("{out} is inside the release directory {dir}: write it outside (it would be an unlisted artifact)")));
    }
    Ok(())
}

/// The password: the first line of `--password-file` (which must not be
/// readable by group or others), or a prompt without echo.
fn read_password(file: Option<&str>, prompt: &str, confirm: bool) -> Result<Zeroizing<String>, Refusal> {
    if let Some(path) = file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(path).map_err(|e| Refusal::new(Class::Io, format!("cannot read the password file {path}: {e}")))?;
            if meta.mode() & 0o077 != 0 {
                return Err(Refusal::new(Class::Io, format!("the password file {path} is readable by group or others (chmod 600)")));
            }
        }
        let bytes = Zeroizing::new(read_limited(path, 4096, Class::Io, "password file")?);
        let text = std::str::from_utf8(&bytes).map_err(|_| Refusal::new(Class::Io, format!("the password file {path} is not UTF-8")))?;
        let line = text.strip_suffix('\n').unwrap_or(text);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(|c| c == '\n' || c == '\r') {
            return Err(Refusal::new(Class::Io, format!("the password file {path} has more than one line")));
        }
        return Ok(Zeroizing::new(line.to_string()));
    }
    let ask = |text: &str| rpassword::prompt_password(text).map(Zeroizing::new).map_err(|e| Refusal::new(Class::Io, format!("cannot read the password: {e}")));
    let password = ask(prompt)?;
    if confirm && *ask("Repeat the password: ")? != *password {
        return Err(Refusal::new(Class::Password, "the two passwords differ"));
    }
    Ok(password)
}

fn keygen(args: &[String]) -> Result<(), Refusal> {
    let o = Options::parse(args, &["--out", "--password-file"], &[], &[])?;
    let out = o.require("--out")?;
    refuse_existing(out)?;
    let password = read_password(o.get("--password-file"), "Password for the new signing key: ", true)?;
    keyfile::check_new_password(&password).map_err(|e| Refusal::new(Class::Password, e))?;
    let (public, secret) = slh::generate_keypair().map_err(|e| Refusal::new(Class::Internal, e))?;
    let file = keyfile::seal(&secret, password.as_bytes()).map_err(|e| Refusal::new(Class::Internal, e))?;
    // Never leave a key file that cannot be opened.
    match keyfile::open(&file, password.as_bytes()) {
        Ok((_, opened)) if opened == public => {}
        _ => return Err(Refusal::new(Class::Internal, "the key file just sealed does not open; nothing was written")),
    }
    write_new(out, &file, true)?;
    println!("algorithm: {}", slh::ALGORITHM_NAME);
    println!("public-key: {}", hexs::encode(&public));
    println!("fingerprint: {}", hexs::encode(&slh::fingerprint(&public)));
    println!("key-file: {out}");
    Ok(())
}

fn keyset(args: &[String]) -> Result<(), Refusal> {
    let o = Options::parse(args, &["--project", "--minisign-pubkey", "--threshold", "--out"], &["--key"], &[])?;
    let out = o.require("--out")?;
    let project = o.require("--project")?;
    let threshold = o.require("--threshold")?;
    let threshold: usize = threshold
        .parse()
        .ok()
        .filter(|_| threshold.bytes().all(|c| c.is_ascii_digit()))
        .ok_or_else(|| Refusal::new(Class::Usage, format!("--threshold {threshold:?} is not a number")))?;
    let pub_path = o.require("--minisign-pubkey")?;
    let pub_file = read_limited(pub_path, minisign::MAX_PUBLIC_KEY_FILE_BYTES, Class::Io, "minisign public key file")?;
    let minisign = minisign::PublicKey::from_pub_file(&pub_file).map_err(|e| Refusal::new(Class::Keyset, format!("{pub_path}: {e}")))?;
    let mut keys = Vec::new();
    for entry in o.all("--key") {
        let (label, hex) = entry.split_once('=').ok_or_else(|| Refusal::new(Class::Usage, format!("--key {entry:?} is not <label>=<public-key-hex>")))?;
        let public_key = hexs::decode_array::<{ slh::PUBLIC_KEY_LEN }>(hex)
            .ok_or_else(|| Refusal::new(Class::Keyset, format!("the public key of '{label}' is not {} lowercase hexadecimal characters", 2 * slh::PUBLIC_KEY_LEN)))?;
        keys.push(PinnedKey { label: label.to_string(), public_key });
    }
    let keyset = Keyset::build(project, minisign, threshold, keys).map_err(|e| Refusal::new(Class::Keyset, e))?;
    write_new(out, &keyset.to_bytes(), false)?;
    println!("keyset: {out}");
    println!("project: {}", keyset.project());
    println!("threshold: {} of {}", keyset.threshold(), keyset.keys().len());
    for key in keyset.keys() {
        println!("signer: {} fingerprint {}", key.label, hexs::encode(&slh::fingerprint(&key.public_key)));
    }
    println!("minisign-key-id: {}", minisign::key_id_text(keyset.minisign().key_id()));
    println!("keyset-id: {}", hexs::encode(&keyset.id()));
    Ok(())
}

fn manifest(args: &[String]) -> Result<(), Refusal> {
    let o = Options::parse(args, &["--dir", "--project", "--release", "--commit", "--created", "--out"], &[], &[])?;
    let (dir, out) = (o.require("--dir")?, o.require("--out")?);
    let (project, release, commit, created) = (o.require("--project")?, o.require("--release")?, o.require("--commit")?, o.require("--created")?);
    refuse_existing(out)?;
    refuse_inside(dir, out)?;
    let manifest = Manifest::from_dir(Path::new(dir), project, release, commit, created).map_err(|e| Refusal::new(Class::Manifest, e))?;
    let bytes = manifest.to_bytes();
    write_new(out, &bytes, false)?;
    println!("manifest: {out}");
    println!("project: {} release: {} commit: {}", manifest.project(), manifest.release(), manifest.commit());
    println!("artifacts: {}", manifest.artifacts().len());
    println!("manifest-sha256: {}", hexs::encode(&Sha256::digest(&bytes)));
    Ok(())
}

fn sign(args: &[String]) -> Result<(), Refusal> {
    let o = Options::parse(args, &["--key", "--manifest", "--dir", "--out", "--password-file"], &[], &["--manifest-only"])?;
    let (key_path, manifest_path, out) = (o.require("--key")?, o.require("--manifest")?, o.require("--out")?);
    let bytes = read_limited(manifest_path, MAX_MANIFEST_BYTES, Class::Manifest, "manifest")?;
    let manifest = Manifest::parse(&bytes).map_err(|e| Refusal::new(Class::Manifest, format!("{manifest_path}: {e}")))?;
    match (o.get("--dir"), o.flag("--manifest-only")) {
        (Some(_), true) => return Err(Refusal::new(Class::Usage, "give --dir or --manifest-only, not both")),
        (None, false) => {
            return Err(Refusal::new(
                Class::Usage,
                "give --dir <release-dir> to check the artifacts against the manifest before signing, or --manifest-only to sign without having them",
            ))
        }
        (Some(dir), false) => {
            refuse_inside(dir, out)?;
            manifest.check_dir(Path::new(dir)).map_err(|e| Refusal::new(Class::Artifacts, e))?;
            eprintln!("relsig: the {} artifact(s) in {dir} match the manifest", manifest.artifacts().len());
        }
        (None, true) => eprintln!("relsig: --manifest-only: the artifacts were NOT checked by this signer"),
    }
    refuse_existing(out)?;
    eprintln!(
        "relsig: signing project={} release={} commit={} created={} artifacts={} manifest-sha256={}",
        manifest.project(),
        manifest.release(),
        manifest.commit(),
        manifest.created(),
        manifest.artifacts().len(),
        hexs::encode(&Sha256::digest(&bytes))
    );
    let key_file = read_limited(key_path, keyfile::FILE_LEN, Class::KeyFile, "key file")?;
    // Report a malformed key file before asking for a password.
    keyfile::header_public_key(&key_file).map_err(|e| Refusal::new(Class::KeyFile, format!("{key_path}: {e}")))?;
    let password = read_password(o.get("--password-file"), "Password of the signing key: ", false)?;
    let (secret, public) = keyfile::open(&key_file, password.as_bytes()).map_err(|e| match e {
        keyfile::OpenError::Malformed(why) => Refusal::new(Class::KeyFile, format!("{key_path}: {why}")),
        keyfile::OpenError::WrongPasswordOrCorrupted => Refusal::new(Class::Password, format!("{key_path}: {e}")),
    })?;
    drop(password);
    let context = slh::context(manifest.project()).map_err(|e| Refusal::new(Class::Manifest, e))?;
    eprintln!("relsig: computing the {} signature (this takes a few seconds)", slh::ALGORITHM_NAME);
    let signature = slh::sign(&secret, &bytes, &context).map_err(|e| Refusal::new(Class::Internal, e))?;
    drop(secret);
    let file = SignatureFile::encode(&public, &signature).map_err(|e| Refusal::new(Class::Internal, e))?;
    write_new(out, &file, false)?;
    println!("signature: {out}");
    println!("signer-fingerprint: {}", hexs::encode(&slh::fingerprint(&public)));
    println!("context: {}", String::from_utf8_lossy(&context));
    Ok(())
}

fn verify(args: &[String]) -> Result<(), Refusal> {
    let o = Options::parse(args, &["--keyset", "--dir", "--manifest", "--minisig", "--release"], &["--sig"], &[])?;
    let (keyset_path, dir, manifest_path) = (o.require("--keyset")?, o.require("--dir")?, o.require("--manifest")?);
    let keyset = read_limited(keyset_path, MAX_KEYSET_BYTES, Class::Keyset, "pinned key-set file")?;
    let manifest = read_limited(manifest_path, MAX_MANIFEST_BYTES, Class::Manifest, "manifest")?;
    let minisig = match o.get("--minisig") {
        Some(path) => Some(read_limited(path, minisign::MAX_SIGNATURE_FILE_BYTES, Class::Minisign, "minisign signature")?),
        None => None,
    };
    let paths = o.all("--sig");
    if paths.len() > MAX_KEYS {
        return Err(Refusal::new(Class::SlhThreshold, format!("{} SLH-DSA signature files given, a key set has at most {MAX_KEYS} keys", paths.len())));
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        files.push(read_limited(path, sigfile::FILE_LEN, Class::SlhFile, "SLH-DSA signature file")?);
    }
    let signatures: Vec<SignatureInput<'_>> = paths.iter().zip(&files).map(|(name, bytes)| SignatureInput { name: name.as_str(), bytes: bytes.as_slice() }).collect();
    let accepted = verify_release(&Input {
        keyset: &keyset,
        manifest: &manifest,
        minisig: minisig.as_deref(),
        signatures: &signatures,
        dir: Path::new(dir),
        expected_release: o.get("--release"),
    })?;
    println!("{}", accepted.summary());
    Ok(())
}

/// Run the command line `args` (without the program name). Returns the
/// process exit status; a refusal is printed as one line on standard error.
pub fn run(args: &[String]) -> i32 {
    let Some((command, rest)) = args.split_first() else {
        eprint!("{USAGE}");
        return Class::Usage.status();
    };
    let result = match command.as_str() {
        "keygen" => keygen(rest),
        "keyset" => keyset(rest),
        "manifest" => manifest(rest),
        "sign" => sign(rest),
        "verify" => verify(rest),
        "version" | "--version" => {
            println!("relsig {} (manifest v1, keyset v1, {}, context {}<project>)", env!("CARGO_PKG_VERSION"), slh::ALGORITHM_NAME, slh::CONTEXT_PREFIX);
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(Refusal::new(Class::Usage, format!("unknown command {other:?} (relsig help)"))),
    };
    match result {
        Ok(()) => 0,
        Err(refusal) => {
            eprintln!("{refusal}");
            refusal.class.status()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn option_parsing_is_strict() {
        let parse = |list: &[&str]| Options::parse(&args(list), &["--out", "--dir"], &["--sig"], &["--manifest-only"]);
        let o = parse(&["--dir", "d", "--sig", "a", "--out", "o", "--sig", "b", "--manifest-only"]).unwrap();
        assert_eq!((o.get("--dir"), o.get("--out")), (Some("d"), Some("o")));
        assert_eq!(o.all("--sig"), ["a", "b"]);
        assert!(o.flag("--manifest-only"));
        assert!(o.require("--out").is_ok());
        let none = parse(&[]).unwrap();
        assert!(none.all("--sig").is_empty() && !none.flag("--manifest-only"));
        assert_eq!(none.require("--out").unwrap_err().class, Class::Usage);
        for bad in [
            &["--out", "a", "--out", "b"][..],
            &["--unknown", "x"],
            &["stray"],
            &["--out"],
            &["--out", "--dir", "d"],
            &["--out", ""],
            &["--out=a"],
            &["--manifest-only", "--manifest-only"],
            &["--dir", "d", "extra"],
            &["-o", "a"],
        ] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} was accepted"));
            assert_eq!(e.class, Class::Usage, "{bad:?}");
        }
    }

    #[test]
    fn unknown_commands_and_no_command_are_usage_errors() {
        assert_eq!(run(&[]), 2);
        assert_eq!(run(&args(&["frobnicate"])), 2);
        assert_eq!(run(&args(&["verify", "--no-minisign"])), 2);
        assert_eq!(run(&args(&["verify", "--skip-slh-dsa"])), 2);
        assert_eq!(run(&args(&["verify", "--insecure"])), 2);
        assert_eq!(run(&args(&["version"])), 0);
        assert_eq!(run(&args(&["help"])), 0);
    }

    #[test]
    fn nothing_is_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("out");
        let path = path.to_str().unwrap();
        write_new(path, b"first", false).unwrap();
        let e = write_new(path, b"second", false).unwrap_err();
        assert_eq!(e.class, Class::Exists);
        assert_eq!(fs::read(path).unwrap(), b"first");
        assert_eq!(refuse_existing(path).unwrap_err().class, Class::Exists);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let secret = tmp.path().join("secret");
            write_new(secret.to_str().unwrap(), b"k", true).unwrap();
            assert_eq!(fs::metadata(&secret).unwrap().permissions().mode() & 0o777, 0o600);
            // A dangling link is an existing path too.
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(tmp.path().join("nowhere"), &link).unwrap();
            assert_eq!(refuse_existing(link.to_str().unwrap()).unwrap_err().class, Class::Exists);
            assert_eq!(write_new(link.to_str().unwrap(), b"x", false).unwrap_err().class, Class::Exists);
        }
    }

    #[test]
    fn an_output_inside_the_release_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("release");
        fs::create_dir_all(dir.join("sub")).unwrap();
        let d = dir.to_str().unwrap();
        assert!(refuse_inside(d, dir.join("manifest").to_str().unwrap()).is_err());
        assert!(refuse_inside(d, dir.join("sub/manifest").to_str().unwrap()).is_err());
        assert!(refuse_inside(d, tmp.path().join("release/../release/manifest").to_str().unwrap()).is_err());
        assert!(refuse_inside(d, tmp.path().join("manifest").to_str().unwrap()).is_ok());
    }

    #[test]
    fn files_over_their_limit_are_refused_with_the_class_of_the_input() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        fs::write(&path, [0u8; 11]).unwrap();
        let p = path.to_str().unwrap();
        assert_eq!(read_limited(p, 11, Class::Io, "file").unwrap().len(), 11);
        let e = read_limited(p, 10, Class::SlhFile, "SLH-DSA signature file").unwrap_err();
        assert_eq!(e.class, Class::SlhFile);
        assert!(e.reason.contains("oversized"), "{e}");
        let e = read_limited(tmp.path().join("missing").to_str().unwrap(), 10, Class::Minisign, "minisign signature").unwrap_err();
        assert_eq!(e.class, Class::Minisign);
    }

    #[cfg(unix)]
    #[test]
    fn password_files() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pw");
        let p = path.to_str().unwrap();
        let write = |text: &str, mode: u32| {
            let _ = fs::remove_file(&path);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        write("correct horse battery staple\n", 0o600);
        assert_eq!(read_password(Some(p), "", false).unwrap().as_str(), "correct horse battery staple");
        write("no line end", 0o400);
        assert_eq!(read_password(Some(p), "", false).unwrap().as_str(), "no line end");
        write("windows line end\r\n", 0o600);
        assert_eq!(read_password(Some(p), "", false).unwrap().as_str(), "windows line end");
        write("  spaces are kept  \n", 0o600);
        assert_eq!(read_password(Some(p), "", false).unwrap().as_str(), "  spaces are kept  ");
        write("two\nlines\n", 0o600);
        assert!(read_password(Some(p), "", false).is_err());
        write("readable by others\n", 0o644);
        assert!(read_password(Some(p), "", false).unwrap_err().reason.contains("readable by group or others"));
        write("readable by group\n", 0o640);
        assert!(read_password(Some(p), "", false).is_err());
    }
}
