//! Guards on `Cargo.toml` and `Cargo.lock`: what this tool is built from.
//!
//! `cargo deny` (deny.toml, CI) holds the graph to the advisory, licence and
//! source policy. These checks run in `cargo test`, without a network, and
//! pin the few facts the tool's claims rest on:
//!
//! * `fips205` is exactly the release the NIST vectors were run against, and
//!   only the SLH-DSA-SHAKE-256s parameter set is compiled;
//! * the Ed25519 half is built on a `curve25519-dalek` release that has the
//!   fix of RUSTSEC-2026-0620 (the AVX-512 backend computed wrong scalar
//!   multiplications in every release from 1.1.0 to 5.0.0; fixed in 5.1.0);
//! * every dependency comes from crates.io: no path, no git, so no crate of
//!   the repository around this tool (it must be copyable into another one);
//! * the second implementations used as test oracles stay test-only and stay
//!   at the releases the vectors were made with.
//!
//! Plain line parsing of the two files: no TOML crate for one test.

use std::path::Path;

fn read(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

struct Package {
    name: String,
    version: String,
    source: Option<String>,
}

/// The `[[package]]` entries of `Cargo.lock`.
fn locked() -> Vec<Package> {
    let lock = read("Cargo.lock");
    let field = |block: &str, key: &str| -> Option<String> {
        block.lines().find_map(|l| l.strip_prefix(&format!("{key} = \"")).and_then(|v| v.strip_suffix('"')).map(str::to_string))
    };
    let packages: Vec<Package> = lock
        .split("[[package]]")
        .skip(1)
        .map(|block| Package {
            name: field(block, "name").expect("a locked package has a name"),
            version: field(block, "version").expect("a locked package has a version"),
            source: field(block, "source"),
        })
        .collect();
    assert!(packages.len() > 20, "Cargo.lock parsing looks broken: {} packages", packages.len());
    packages
}

fn versions(packages: &[Package], name: &str) -> Vec<String> {
    packages.iter().filter(|p| p.name == name).map(|p| p.version.clone()).collect()
}

/// `major.minor.patch` of a release without a pre-release tag.
fn triple(version: &str) -> (u64, u64, u64) {
    let parts: Vec<u64> = version.split('.').map(|p| p.parse().unwrap_or_else(|_| panic!("{version} is not x.y.z"))).collect();
    assert_eq!(parts.len(), 3, "{version} is not x.y.z");
    (parts[0], parts[1], parts[2])
}

/// The lines of one table of Cargo.toml (`[dependencies]`, ...), comments
/// removed.
fn table(manifest: &str, name: &str) -> Vec<String> {
    let header = format!("[{name}]");
    manifest
        .lines()
        .skip_while(|l| l.trim() != header)
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

#[test]
fn the_hash_based_signature_crate_is_the_reviewed_release_and_one_parameter_set() {
    let packages = locked();
    assert_eq!(versions(&packages, "fips205"), ["0.4.1"], "fips205 in Cargo.lock");
    let dependencies = table(&read("Cargo.toml"), "dependencies");
    let line = dependencies.iter().find(|l| l.starts_with("fips205 ")).expect("fips205 is a dependency");
    assert_eq!(line, r#"fips205 = { version = "=0.4.1", default-features = false, features = ["slh_dsa_shake_256s"] }"#);
}

#[test]
fn the_ed25519_half_is_built_on_a_fixed_curve_release() {
    let packages = locked();
    let curve = versions(&packages, "curve25519-dalek");
    assert_eq!(curve.len(), 1, "one curve25519-dalek in the graph, found {curve:?}");
    assert!(triple(&curve[0]) >= (5, 1, 0), "curve25519-dalek {} is before 5.1.0, the fix of RUSTSEC-2026-0620", curve[0]);
    let dalek = versions(&packages, "ed25519-dalek");
    assert_eq!(dalek.len(), 1, "one ed25519-dalek in the graph, found {dalek:?}");
    assert_eq!(triple(&dalek[0]).0, 3, "ed25519-dalek {}", dalek[0]);
}

#[test]
fn every_dependency_comes_from_crates_io() {
    let packages = locked();
    let own: Vec<&Package> = packages.iter().filter(|p| p.source.is_none()).collect();
    assert_eq!(own.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["relsig"], "the only package without a registry source is the tool itself");
    for p in &packages {
        if let Some(source) = &p.source {
            assert_eq!(source, "registry+https://github.com/rust-lang/crates.io-index", "{} {} comes from {source}", p.name, p.version);
        }
        for prefix in ["gnb", "bloch", "coherence", "obenblock"] {
            assert!(!p.name.starts_with(prefix), "{} is a crate of the surrounding repository", p.name);
        }
    }
    let manifest = read("Cargo.toml");
    for section in ["dependencies", "dev-dependencies"] {
        for line in table(&manifest, section) {
            assert!(!line.contains("path =") && !line.contains("git ="), "[{section}] {line}: a path or git dependency");
        }
    }
}

#[test]
fn the_test_oracles_are_test_only_and_pinned() {
    let manifest = read("Cargo.toml");
    let dependencies = table(&manifest, "dependencies");
    let dev = table(&manifest, "dev-dependencies");
    for oracle in ["slh-dsa", "minisign-verify", "serde_json", "tempfile"] {
        assert!(!dependencies.iter().any(|l| l.starts_with(&format!("{oracle} "))), "{oracle} must not be a dependency of the tool");
        assert!(dev.iter().any(|l| l.starts_with(&format!("{oracle} "))), "{oracle} is a dev-dependency");
    }
    assert!(dev.iter().any(|l| l.starts_with("slh-dsa ") && l.contains(r#""=0.2.0-rc.5""#)), "slh-dsa is pinned exactly: {dev:?}");
    assert!(dev.iter().any(|l| l == r#"minisign-verify = "=0.3.0""#), "minisign-verify is pinned exactly: {dev:?}");
    let packages = locked();
    assert_eq!(versions(&packages, "slh-dsa"), ["0.2.0-rc.5"]);
    assert_eq!(versions(&packages, "minisign-verify"), ["0.3.0"]);
}
