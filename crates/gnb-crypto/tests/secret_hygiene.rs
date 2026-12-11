//! Audit CRY-4 tripwire: no production code builds a `pqcrypto` secret key
//! (signing keys, and the ML-KEM-768 keys and shared secrets of the node's
//! P2P handshake), and no secret is left in dead stack frames.
//!
//! The `pqcrypto-mldsa` / `pqcrypto-falcon` `SecretKey` types are `Copy`
//! fixed-size arrays: `keypair()` returns one by value, `from_bytes` builds
//! one for every signature, `detached_sign` takes one, and no copy can be
//! wiped. Production code generates and uses secret keys through
//! `gnb_secret::pq` on `SecretBytes` buffers instead (`crypto::
//! generate_keypair_secret`, `crypto::sign`). This test scans the production
//! sources of every crate that handles GnB secret keys (comments, string
//! literals and `#[cfg(test)]` items removed) and fails if any of those
//! wrapper entry points comes back. Test fixtures may still use them to
//! build legacy keys.

use std::path::{Path, PathBuf};

/// Wrapper entry points that create or consume a `Copy` secret-key value.
const FORBIDDEN: &[&str] = &[
    "SecretKey::from_bytes",
    "mldsa65::keypair(",
    "falcon1024::keypair(",
    "detached_sign(",
    "detached_sign_ctx(",
    "falcon1024::sign(",
    "mldsa65::sign(",
    // ML-KEM-768 (the node's P2P handshake): the wrapper's decapsulation key
    // and shared secrets are `Copy` arrays too (`gnb_secret::pq::mlkem768_*`).
    "mlkem768::keypair(",
    "mlkem768::encapsulate(",
    "mlkem768::decapsulate(",
    // P2P handshake version 3: ML-KEM-1024 and HQC-256, the same `Copy`
    // wrapper types (`gnb_secret::pq::mlkem1024_*`, `hqc256_*`). The HQC
    // wrapper's `decapsulate` also PANICS on a ciphertext that fails
    // decapsulation (it asserts on the C return code): a peer could stop a
    // thread of a node that called it (`gnb_secret::pq::hqc256_decapsulate`
    // returns an error instead).
    "mlkem1024::keypair(",
    "mlkem1024::encapsulate(",
    "mlkem1024::decapsulate(",
    "hqc256::keypair(",
    "hqc256::encapsulate(",
    "hqc256::decapsulate(",
];

/// Compatibility key-generation entry points that hand the secret key out as
/// a plain `Vec` (the caller must wipe it). Production code outside their
/// own module uses the `SecretBytes` variants (`generate_keypair_secret`,
/// `generate_keypair_from_seed_secret`, `diversified_keypair_secret`,
/// `falcon::keypair_secret`, `wallet::generate_keypair`).
const COMPAT_VEC_SECRETS: &[&str] = &[
    "crypto::generate_keypair()",
    "generate_keypair_zeroizing(",
    "generate_keypair_from_seed(",
    "generate_keypair_from_seed_zeroizing(",
    "diversified_keypair(",
    "falcon::keypair(",
    "falcon::keypair_zeroizing(",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `src` with comments and string/char literal contents blanked out, so
/// braces and patterns inside them are not seen.
fn code_only(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 0;
            while i < b.len() {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'r' && (b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#'))
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            // raw string r"..." / r#"..."#
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if b.get(j) != Some(&b'"') {
                out.push(c);
                i += 1;
                continue;
            }
            j += 1;
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == b'"' && b[j + 1..].iter().take(hashes).filter(|&&h| h == b'#').count() == hashes {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            out.extend_from_slice(b"\"\"");
            i = j;
        } else if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                if b[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            out.extend_from_slice(b"\"\"");
            i = j + 1;
        } else if c == b'\'' {
            // char literal or lifetime
            if b.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += 1;
                }
                out.extend_from_slice(b"' '");
                i = j + 1;
            } else if b.get(i + 2) == Some(&b'\'') {
                out.extend_from_slice(b"' '");
                i += 3;
            } else {
                out.push(c);
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `code` without its `#[cfg(test)]` items (attribute through the end of the
/// item: its `;` or its matching closing brace).
fn without_test_items(code: &str) -> String {
    const ATTR: &str = "#[cfg(test)]";
    let mut out = String::new();
    let mut i = 0;
    while let Some(pos) = code[i..].find(ATTR) {
        let start = i + pos;
        out.push_str(&code[i..start]);
        let b = code.as_bytes();
        let mut j = start + ATTR.len();
        let mut depth = 0usize;
        while j < b.len() {
            match b[j] {
                b';' if depth == 0 => {
                    j += 1;
                    break;
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        j += 1;
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        i = j;
    }
    out.push_str(&code[i..]);
    out
}

fn production_sources() -> Vec<(PathBuf, String)> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.parent().unwrap().parent().unwrap();
    let mut files = Vec::new();
    for dir in ["crates/gnb-crypto/src", "crates/gnb-wallet-wasm/src", "node/src"] {
        rust_files(&root.join(dir), &mut files);
    }
    files.sort();
    files
        .into_iter()
        // Whole files that are test modules (`#[cfg(test)] mod tests;`).
        .filter(|p| !p.file_name().unwrap().to_string_lossy().ends_with("tests.rs"))
        .map(|p| {
            let src = std::fs::read_to_string(&p).unwrap();
            (p, without_test_items(&code_only(&src)))
        })
        .collect()
}

#[test]
fn no_production_code_creates_a_pqcrypto_secret_key() {
    let sources = production_sources();
    assert!(sources.len() > 50, "scanned too few files: {}", sources.len());
    let mut hits = Vec::new();
    for (path, code) in &sources {
        for pattern in FORBIDDEN {
            if code.contains(pattern) {
                hits.push(format!("{}: {}", path.display(), pattern));
            }
        }
        if !path.ends_with("crates/gnb-crypto/src/crypto/mod.rs") {
            for pattern in COMPAT_VEC_SECRETS {
                if code.contains(pattern) {
                    hits.push(format!("{}: {} (plain-Vec secret; use the SecretBytes variant)", path.display(), pattern));
                }
            }
        }
        // Importing the trait is how the wrappers' secret values are used.
        for (module, secret_traits) in [("pqcrypto_traits::sign::", &["SecretKey"][..]),
                                        ("pqcrypto_traits::kem::", &["SecretKey", "SharedSecret"][..])] {
            for t in secret_traits {
                if code.lines().any(|l| l.contains(module) && l.contains(t)) {
                    hits.push(format!("{}: imports {module}{t}", path.display()));
                }
            }
        }
    }
    assert!(hits.is_empty(), "CRY-4: production code uses Copy pqcrypto secret keys:\n{}", hits.join("\n"));
}

/// The scanner itself: test items, comments and strings are ignored, a
/// production call is found.
#[test]
fn the_scanner_sees_production_code_only() {
    let src = r#"
        // mldsa65::keypair() in a comment
        /* falcon1024::keypair() in a block comment */
        const S: &str = "detached_sign(";
        fn f<'a>(x: &'a [u8]) -> char { let _ = x; '{' }
        #[cfg(test)]
        mod tests {
            fn t() { let _ = mldsa65::keypair(); if true { } }
        }
        #[cfg(test)]
        use pqcrypto_traits::sign::SecretKey;
        fn prod() { let k = SecretKey::from_bytes(&[]); }
    "#;
    let code = without_test_items(&code_only(src));
    assert!(!code.contains("mldsa65::keypair("));
    assert!(!code.contains("falcon1024::keypair("));
    assert!(!code.contains("detached_sign("));
    assert!(code.contains("SecretKey::from_bytes"), "{code}");
    assert!(code.contains("fn prod()"));
}

// ── No copy of a secret in dead stack frames (CRY-4) ────────────────────────
//
// Each test runs the operation under test and then copies the dead stack its
// frames left below the test's own frame (`gnb_secret::test_support::
// dead_stack_below_caller`), and looks there for any 16-byte window of the
// secret. Before CRY-4 they found copies: the `Copy` pqcrypto `SecretKey`
// values built per signature and returned by key generation, the BIP39 seed
// returned by value as a `[u8; 64]`, the KES seed taken by value, and the
// expanded keys and hash states of the C signers and the SHA-3 / PBKDF2 code
// (now overwritten by `gnb_secret::scrub_stack`). For KES this was checked
// by running the KES test against the pre-CRY-4 `core/kes.rs` (with the
// CRY-4 crypto layer): its `generate` and `evolve_to` checks fail there (35
// and 170 windows of the seed); its `sign` check passes there too (the
// crypto layer's own scrub covers what KES signing leaves) and guards
// against a regression of either layer.

use gnb_crypto::crypto::{self, SecretBytes};
use gnb_secret::test_support::{dead_stack_below_caller, residue, RESIDUE_WINDOW};

/// The secret parts of an enveloped hybrid secret key: the ML-DSA-65 key
/// seed `K` and `s1 ‖ s2 ‖ t0`, and the Falcon-1024 `f ‖ g ‖ F`. (`rho`, `tr`
/// and the headers are public or derived from the public key, which is on
/// the stack legitimately.)
fn secret_parts(sk: &[u8]) -> Vec<&[u8]> {
    assert_eq!(sk.len(), crypto::HYBRID_SECRET_KEY_LEN);
    let m = crypto::SUITE_HEADER_LEN;
    let f = m + crypto::MLDSA_SECRET_LEN;
    vec![&sk[m + 32..m + 64], &sk[m + 128..f], &sk[f + 1..]]
}

fn assert_no_residue(stack: &[u8], what: &str, parts: &[&[u8]]) {
    // `residue` skips windows of one repeated byte, so a secret made only of
    // such windows (a `[0x77; 32]` fixture) could never be found and the
    // check would pass whatever the stack holds (review finding).
    for (p, part) in parts.iter().enumerate() {
        assert!(part.windows(RESIDUE_WINDOW).any(|w| w.iter().any(|&b| b != w[0])),
            "{what}: secret part {p} has no window `residue` can look for (degenerate fixture)");
    }
    let hits: Vec<_> = parts.iter().enumerate()
        .flat_map(|(p, s)| residue(stack, s).into_iter().map(move |h| (p, h)))
        .collect();
    assert!(hits.is_empty(),
        "{what}: {} windows of the secret are in dead stack frames, first (part, (offset, depth)): {:?}",
        hits.len(), &hits[..hits.len().min(8)]);
}

#[test]
fn signing_leaves_no_secret_key_in_dead_stack() {
    let (pk, sk) = crypto::generate_keypair_from_seed_secret(&[0x4D; 32]).unwrap();
    gnb_secret::scrub_stack(); // only what signing leaves is measured
    let sig = crypto::sign(&sk, b"CRY-4 stack residue").unwrap();
    let stack = dead_stack_below_caller();
    assert!(crypto::verify(&pk, b"CRY-4 stack residue", &sig));
    assert_no_residue(&stack, "crypto::sign", &secret_parts(&sk));

    gnb_secret::scrub_stack();
    let sig = crypto::sign_bound(&sk, &[0x5E; 32]).unwrap();
    let stack = dead_stack_below_caller();
    assert!(!sig.is_empty());
    assert_no_residue(&stack, "crypto::sign_bound", &secret_parts(&sk));

    // A legacy raw secret key (no envelope) is enveloped for signing.
    let kp = gnb_crypto::wallet::Keypair {
        private_key: SecretBytes::from_slice(&sk[crypto::SUITE_HEADER_LEN..]),
        public_key: pk.clone(),
        address: crypto::address_from_pubkey(&pk, true),
    };
    gnb_secret::scrub_stack();
    let sig = kp.sign(b"legacy").unwrap();
    let stack = dead_stack_below_caller();
    assert!(crypto::verify(&pk, b"legacy", &sig));
    assert_no_residue(&stack, "Keypair::sign (raw legacy key)", &secret_parts(&sk));
}

#[test]
fn key_generation_leaves_no_secret_key_in_dead_stack() {
    gnb_secret::scrub_stack();
    let (_, sk) = crypto::generate_keypair_secret();
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "crypto::generate_keypair_secret", &secret_parts(&sk));

    let seed = SecretBytes::from_slice(&[0x2A; 32]);
    gnb_secret::scrub_stack();
    let (_, sk) = crypto::generate_keypair_from_seed_secret(&seed).unwrap();
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "crypto::generate_keypair_from_seed_secret", &secret_parts(&sk));

    let master: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(29).wrapping_add(3)).collect();
    gnb_secret::scrub_stack();
    let (_, sk) = crypto::diversified_keypair_secret(&master, 7).unwrap();
    let stack = dead_stack_below_caller();
    let mut parts = secret_parts(&sk);
    parts.push(&master);
    assert_no_residue(&stack, "crypto::diversified_keypair_secret", &parts);

    gnb_secret::scrub_stack();
    let kp = gnb_crypto::wallet::generate_keypair(true);
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "wallet::generate_keypair", &secret_parts(&kp.private_key));
}

#[test]
fn seed_derivation_leaves_no_seed_in_dead_stack() {
    use gnb_crypto::wallet::seed::{SeedPhrase, SeedVersion};
    let phrase = SeedPhrase::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    ).unwrap();
    gnb_secret::scrub_stack();
    let seed = phrase.to_seed_bytes();
    let stack = dead_stack_below_caller();
    assert_eq!(seed.len(), 64);
    assert_no_residue(&stack, "SeedPhrase::to_seed_bytes", &[&seed[..]]);

    gnb_secret::scrub_stack();
    let seed = phrase.to_seed_bytes_versioned(SeedVersion::V2Bip39Sha512, "TREZOR").unwrap();
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "SeedPhrase::to_seed_bytes_versioned", &[&seed[..]]);

    gnb_secret::scrub_stack();
    let wallet = gnb_crypto::wallet::Wallet::from_seed_versioned(
        &phrase, "TREZOR", SeedVersion::V2Bip39Sha512, gnb_crypto::address::Network::Testnet).unwrap();
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "Wallet::from_seed_versioned (seed)", &[&seed[..]]);
    let kp = wallet.into_keypair();
    assert_no_residue(&stack, "Wallet::from_seed_versioned (key)", &secret_parts(&kp.private_key));
}

#[test]
fn kes_signing_and_evolution_leave_no_seed_in_dead_stack() {
    use gnb_crypto::core::kes::KesSigner;
    // A root seed with no repeated-byte window (a `[0x77; 32]` root left the
    // generate, sign and seed_0 evolve checks unable to fail).
    let bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let root = SecretBytes::from_slice(&bytes);
    let root_arr: &[u8; 32] = root.as_slice().try_into().unwrap();
    gnb_secret::scrub_stack();
    let mut signer = KesSigner::generate(2, root_arr, |_| {}).unwrap();
    let stack = dead_stack_below_caller();
    let seed0 = signer.secret_bytes()[9..41].to_vec();
    assert_eq!(seed0, root.as_slice());
    assert_no_residue(&stack, "KesSigner::generate", &[&seed0]);

    gnb_secret::scrub_stack();
    let sig = signer.sign(b"epoch 0").unwrap();
    let stack = dead_stack_below_caller();
    assert!(!sig.sig.is_empty());
    // The epoch-0 leaf secret key signing derived (`leaf_seed = SHA3-256(
    // "GNB-KES-v1/leaf" ‖ seed_0)`, docs/DESIGN-powit-kes.md) must not be
    // left behind either.
    let leaf_seed: [u8; 32] = {
        use sha3::Digest;
        let mut h = sha3::Sha3_256::new();
        h.update(b"GNB-KES-v1/leaf");
        h.update(&seed0);
        h.finalize().into()
    };
    let (leaf_pk, leaf_sk) = crypto::generate_keypair_from_seed_secret(&leaf_seed).unwrap();
    assert_eq!(sig.leaf_pk, leaf_pk, "the derived leaf key is the one that signed");
    let mut parts = secret_parts(&leaf_sk);
    parts.push(&seed0);
    parts.push(&leaf_seed);
    assert_no_residue(&stack, "KesSigner::sign", &parts);

    gnb_secret::scrub_stack();
    signer.evolve_to(1).unwrap();
    let stack = dead_stack_below_caller();
    let seed1 = signer.secret_bytes()[9..41].to_vec();
    assert_ne!(seed0, seed1);
    // Forward security: the erased seed is nowhere, nor is the new one.
    assert_no_residue(&stack, "KesSigner::evolve_to", &[&seed0, &seed1]);
}

// ── Conservative suite 0x0003 (P5-S): SLH-DSA secrets ───────────────────────
//
// `fips205`'s secret-key value (`PrivateKey`) is not `Copy` and is zeroized on
// drop, but every way of building one (`PrivateKey::try_from_bytes`,
// `KG::keygen_with_seeds`, `try_keygen*`) and of extracting its bytes by value
// (`into_bytes`) copies the secret around; it is confined to the one wrapper
// module that scrubs the stack after it, `crypto/slhdsa.rs`.

/// `fips205` entry points that create or expose a secret-key value.
const SLHDSA_SECRET_APIS: &[&str] = &[
    "PrivateKey::try_from_bytes",
    "keygen_with_seeds",
    "try_keygen",
    "_test_only_raw_sign",
    "slh_dsa_shake_128s::KG",
    // Suite 0x0004: the SHAKE-256s parameter set, the same wrapper module.
    "slh_dsa_shake_256s::KG",
];

#[test]
fn fips205_secret_keys_are_built_only_by_the_slhdsa_wrapper() {
    let sources = production_sources();
    let mut wrapper_uses = 0;
    let mut hits = Vec::new();
    for (path, code) in &sources {
        let in_wrapper = path.ends_with("crates/gnb-crypto/src/crypto/slhdsa.rs");
        for pattern in SLHDSA_SECRET_APIS {
            if code.contains(pattern) {
                if in_wrapper {
                    wrapper_uses += 1;
                } else {
                    hits.push(format!("{}: {}", path.display(), pattern));
                }
            }
        }
        if !in_wrapper && code.contains("fips205") {
            hits.push(format!("{}: names the fips205 crate (only crypto/slhdsa.rs may)", path.display()));
        }
    }
    assert!(wrapper_uses >= 2, "control: the wrapper's own uses were not found ({wrapper_uses})");
    assert!(hits.is_empty(), "CRY-4: SLH-DSA secret keys handled outside crypto/slhdsa.rs:\n{}", hits.join("\n"));
}

/// The secret parts of an enveloped conservative secret key: SLH-DSA's
/// `SK.seed ‖ SK.prf` and Falcon-1024's `f ‖ g ‖ F` (`PK.seed`, `PK.root`
/// and the headers are public).
fn conservative_secret_parts(sk: &[u8]) -> Vec<&[u8]> {
    assert_eq!(sk.len(), crypto::CONSERVATIVE_SECRET_KEY_LEN);
    let h = crypto::SUITE_HEADER_LEN;
    let f = h + crypto::slhdsa::SECRET_KEY_LEN;
    vec![&sk[h..h + 2 * crypto::slhdsa::N], &sk[f + 1..]]
}

#[test]
fn conservative_signing_and_key_generation_leave_no_secret_in_dead_stack() {
    gnb_secret::scrub_stack();
    let (pk, sk) = crypto::generate_conservative_keypair_secret().unwrap();
    let stack = dead_stack_below_caller();
    assert_no_residue(&stack, "crypto::generate_conservative_keypair_secret", &conservative_secret_parts(&sk));

    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(53).wrapping_add(7)).collect();
    gnb_secret::scrub_stack();
    let (spk, ssk) = crypto::generate_conservative_keypair_from_seed_secret(&seed).unwrap();
    let stack = dead_stack_below_caller();
    let mut parts = conservative_secret_parts(&ssk);
    parts.push(&seed);
    assert_no_residue(&stack, "crypto::generate_conservative_keypair_from_seed_secret", &parts);

    gnb_secret::scrub_stack();
    let sig = crypto::sign_bound(&sk, &[0x3C; 32]).unwrap();
    let stack = dead_stack_below_caller();
    assert!(crypto::verify_bound_under(&pk, &[0x3C; 32], &sig, crypto::SuiteRules::HARDENING2));
    assert_no_residue(&stack, "crypto::sign_bound (conservative)", &conservative_secret_parts(&sk));
    let _ = spk;
}

// ── Cold suite 0x0004: SLH-DSA-SHAKE-256s secrets ───────────────────────────
//
// The SHAKE-256s signer works in frames about four times the size of the
// SHAKE-128s ones. In an unoptimized build it reaches past
// `gnb_secret::scrub_stack` (256 KiB); in a release build it stays within
// it. Its wrapper uses `gnb_secret::scrub_stack_deep` in every build. The
// first test MEASURES how deep the raw `fips205` code writes (no wrapper, no
// scrub) and fails if the deep scrub does not cover it with a quarter to
// spare; the second looks for the key in the dead stack, twice the deep
// scrub's depth, after each cold operation. Both run on their own thread:
// the probes need more stack than a test thread has.

/// Depth of the probes below: twice the deep scrub, like the ordinary probe.
const DEEP_PROBE: usize = 2 * gnb_secret::DEEP_STACK_SCRUB_BYTES;
/// What is painted before a reach measurement (see
/// `gnb_secret::test_support::paint_stack_below_caller`).
const DEEP_PAINT: usize = DEEP_PROBE + 16 * 1024;

fn on_a_deep_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(4 * DEEP_PAINT + (16 << 20))
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("the deep-stack thread panicked")
}

/// Call `f` from a frame of its own that is dead when this returns.
///
/// The probes read the stack BELOW their caller. An optimizing build may
/// inline a wrapper under test into the test function, and then whatever the
/// wrapper keeps in its own frame (a hasher's buffer, a spilled copy) lies
/// in the test's live frame, where no probe looks: the check would pass
/// without having looked. Through this function the wrapper's frame is
/// always below the test's, inlined into this one or not.
#[inline(never)]
fn out_of_line<T>(f: impl FnOnce() -> T) -> T {
    std::hint::black_box(f())
}

/// A fixed `opt_rand` source for the raw `fips205` signer.
struct FixedRng([u8; 32]);
impl rand_core_06::RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 { unimplemented!() }
    fn next_u64(&mut self) -> u64 { unimplemented!() }
    fn fill_bytes(&mut self, dest: &mut [u8]) { self.try_fill_bytes(dest).unwrap() }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}
impl rand_core_06::CryptoRng for FixedRng {}

/// How deep below their caller the raw `fips205` key generators and signers
/// write, in bytes: `(128s keygen, 128s sign, 256s keygen, 256s sign)`.
/// Measured by painting the stack and comparing a snapshot of it before and
/// after the call (`gnb_secret::test_support::stack_reach_between`), with
/// two markers so a run of marker-valued bytes at the deepest point cannot
/// hide the reach; the larger value counts.
fn raw_slhdsa_stack_reach() -> (usize, usize, usize, usize) {
    use fips205::traits::{KeyGen, Signer};
    use gnb_secret::test_support::{
        dead_stack_below_caller_n as snapshot, paint_stack_below_caller as paint, stack_reach_between as reach,
    };
    let mut out = (0, 0, 0, 0);
    for marker in [0xA5u8, 0x3C] {
        paint::<DEEP_PAINT>(marker);
        let before = snapshot::<DEEP_PROBE>();
        let (_pk, sk) = fips205::slh_dsa_shake_128s::KG::keygen_with_seeds(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
        out.0 = out.0.max(reach(&before, &snapshot::<DEEP_PROBE>()));
        paint::<DEEP_PAINT>(marker);
        let before = snapshot::<DEEP_PROBE>();
        let sig = sk.try_sign_with_rng(&mut FixedRng([4u8; 32]), b"stack reach", b"", true).expect("128s signature");
        out.1 = out.1.max(reach(&before, &snapshot::<DEEP_PROBE>()));
        std::hint::black_box(&sig);
        drop(sk);

        paint::<DEEP_PAINT>(marker);
        let before = snapshot::<DEEP_PROBE>();
        let (_pk, sk) = fips205::slh_dsa_shake_256s::KG::keygen_with_seeds(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
        out.2 = out.2.max(reach(&before, &snapshot::<DEEP_PROBE>()));
        paint::<DEEP_PAINT>(marker);
        let before = snapshot::<DEEP_PROBE>();
        let sig = sk.try_sign_with_rng(&mut FixedRng([4u8; 32]), b"stack reach", b"", true).expect("256s signature");
        out.3 = out.3.max(reach(&before, &snapshot::<DEEP_PROBE>()));
        std::hint::black_box(&sig);
        drop(sk);
    }
    out
}

/// The number `gnb_secret::DEEP_STACK_SCRUB_BYTES` rests on. Run with
/// `--nocapture` to read the measured values (they differ between the test
/// and the release profile; the bound must hold in both).
#[test]
fn the_cold_signer_and_key_generator_stay_within_the_deep_scrub() {
    let (keygen128, sign128, keygen256, sign256) = on_a_deep_stack(raw_slhdsa_stack_reach);
    println!("stack reach below the caller, bytes: SLH-DSA-SHAKE-128s keygen {keygen128}, sign {sign128}; \
              SLH-DSA-SHAKE-256s keygen {keygen256}, sign {sign256}; scrub {} / deep scrub {}",
             gnb_secret::STACK_SCRUB_BYTES, gnb_secret::DEEP_STACK_SCRUB_BYTES);
    // The probe saw the bottom of every reach (a reach equal to the probe
    // depth would mean "at least").
    for reach in [keygen128, sign128, keygen256, sign256] {
        assert!(reach > 4 * 1024, "the probe measured nothing ({reach} bytes)");
        assert!(reach < DEEP_PROBE, "the probe is too shallow for a reach of {reach} bytes");
    }
    // SHAKE-256s: within three quarters of the deep scrub.
    let deep = gnb_secret::DEEP_STACK_SCRUB_BYTES;
    assert!(4 * sign256 <= 3 * deep, "the SHAKE-256s signer reaches {sign256} bytes; the deep scrub is {deep}");
    assert!(4 * keygen256 <= 3 * deep, "the SHAKE-256s key generator reaches {keygen256} bytes; the deep scrub is {deep}");
    // SHAKE-128s (suite 0x0003) stays within the ordinary scrub, as its
    // documentation says; unchanged by suite 0x0004.
    let scrub = gnb_secret::STACK_SCRUB_BYTES;
    assert!(sign128 < scrub && keygen128 < scrub, "SHAKE-128s reaches {keygen128} / {sign128} bytes; the scrub is {scrub}");
}

/// The secret parts of an enveloped cold secret key: SLH-DSA's
/// `SK.seed ‖ SK.prf` (64 bytes) and Falcon-1024's `f ‖ g ‖ F` (`PK.seed`,
/// `PK.root` and the headers are public).
fn cold_secret_parts(sk: &[u8]) -> Vec<&[u8]> {
    assert_eq!(sk.len(), crypto::COLD_SECRET_KEY_LEN);
    let h = crypto::SUITE_HEADER_LEN;
    let f = h + crypto::slhdsa::shake256s::SECRET_KEY_LEN;
    vec![&sk[h..h + 2 * crypto::slhdsa::shake256s::N], &sk[f + 1..]]
}

/// [`assert_no_residue`] that reports instead of panicking, so one run of
/// the (slow) cold test shows every operation that leaves key material.
fn residue_report(stack: &[u8], what: &str, parts: &[&[u8]]) -> Option<String> {
    for (p, part) in parts.iter().enumerate() {
        assert!(part.windows(RESIDUE_WINDOW).any(|w| w.iter().any(|&b| b != w[0])),
            "{what}: secret part {p} has no window `residue` can look for (degenerate fixture)");
    }
    let hits: Vec<_> = parts.iter().enumerate()
        .flat_map(|(p, s)| residue(stack, s).into_iter().map(move |h| (p, stack.len() - h.1, h.0)))
        .collect();
    if hits.is_empty() {
        return None;
    }
    Some(format!("{what}: {} windows of the secret are in dead stack frames, first (part, bytes below the caller, \
                  offset in the part): {:?}", hits.len(), &hits[..hits.len().min(8)]))
}

#[test]
fn cold_signing_and_key_generation_leave_no_secret_in_dead_stack() {
    use gnb_secret::test_support::dead_stack_below_caller_n as deep_stack;
    let found = on_a_deep_stack(|| {
        let mut found: Vec<String> = Vec::new();
        gnb_secret::scrub_stack_deep();
        let (pk, sk) = out_of_line(|| crypto::generate_cold_keypair_secret().unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        found.extend(residue_report(&stack, "crypto::generate_cold_keypair_secret", &cold_secret_parts(&sk)));

        let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(59).wrapping_add(11)).collect();
        gnb_secret::scrub_stack_deep();
        let (spk, ssk) = out_of_line(|| crypto::generate_cold_keypair_from_seed_secret(&seed).unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        let mut parts = cold_secret_parts(&ssk);
        parts.push(&seed);
        found.extend(residue_report(&stack, "crypto::generate_cold_keypair_from_seed_secret", &parts));

        gnb_secret::scrub_stack_deep();
        let sig = out_of_line(|| crypto::sign_bound(&sk, &[0x3D; 32]).unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        assert!(crypto::verify_bound_under(&pk, &[0x3D; 32], &sig, crypto::SuiteRules::COLD));
        found.extend(residue_report(&stack, "crypto::sign_bound (cold)", &cold_secret_parts(&sk)));

        gnb_secret::scrub_stack_deep();
        let sig = out_of_line(|| crypto::sign_bound_checked(&ssk, &spk, &[0x3E; 32]).unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        assert!(crypto::verify_bound_under(&spk, &[0x3E; 32], &sig, crypto::SuiteRules::COLD));
        found.extend(residue_report(&stack, "crypto::sign_bound_checked (cold)", &cold_secret_parts(&ssk)));

        // The wallet path: a keypair of the cold suite signing a v3 digest.
        gnb_secret::scrub_stack_deep();
        let kp = out_of_line(|| gnb_crypto::wallet::generate_keypair_for_suite(true, crypto::KeySuite::Cold).unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        found.extend(residue_report(&stack, "wallet::generate_keypair_for_suite (cold)", &cold_secret_parts(&kp.private_key)));
        gnb_secret::scrub_stack_deep();
        let sig = out_of_line(|| kp.sign_tx_digest(&[0x3F; 32], gnb_crypto::core::sighash::SighashVersion::V3).unwrap());
        let stack = deep_stack::<DEEP_PROBE>();
        assert!(crypto::verify_bound_under(&kp.public_key, &[0x3F; 32], &sig, crypto::SuiteRules::COLD));
        found.extend(residue_report(&stack, "Keypair::sign_tx_digest (cold)", &cold_secret_parts(&kp.private_key)));
        found
    });
    assert!(found.is_empty(), "{} cold operations leave key material in the dead stack:\n{}", found.len(), found.join("\n"));
}

/// The conservative suite 0x0003 through the same out-of-line caller. Its
/// seeded key derivation has the form of the cold suite's (a SHA3-256 of
/// `tag ‖ seed`), and an optimizing build inlines the wrappers called by
/// `conservative_signing_and_key_generation_leave_no_secret_in_dead_stack`
/// into that test (its release binary has no symbol for them): what they
/// keep in their own frames is then in the test's live frame, which no probe
/// reads. Here those frames are dead when the probe runs, in every build.
#[test]
fn conservative_wrappers_leave_no_secret_in_their_own_dead_frames() {
    let mut found: Vec<String> = Vec::new();
    gnb_secret::scrub_stack();
    let (pk, sk) = out_of_line(|| crypto::generate_conservative_keypair_secret().unwrap());
    let stack = dead_stack_below_caller();
    found.extend(residue_report(&stack, "crypto::generate_conservative_keypair_secret", &conservative_secret_parts(&sk)));

    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(53).wrapping_add(7)).collect();
    gnb_secret::scrub_stack();
    let (_spk, ssk) = out_of_line(|| crypto::generate_conservative_keypair_from_seed_secret(&seed).unwrap());
    let stack = dead_stack_below_caller();
    let mut parts = conservative_secret_parts(&ssk);
    parts.push(&seed);
    found.extend(residue_report(&stack, "crypto::generate_conservative_keypair_from_seed_secret", &parts));

    gnb_secret::scrub_stack();
    let sig = out_of_line(|| crypto::sign_bound(&sk, &[0x3C; 32]).unwrap());
    let stack = dead_stack_below_caller();
    assert!(crypto::verify_bound_under(&pk, &[0x3C; 32], &sig, crypto::SuiteRules::HARDENING2));
    found.extend(residue_report(&stack, "crypto::sign_bound (conservative)", &conservative_secret_parts(&sk)));
    assert!(found.is_empty(), "{} conservative operations leave key material in the dead stack:\n{}", found.len(), found.join("\n"));
}

/// The hybrid suite 0x0001 through the out-of-line caller, for the same
/// reason: the wrappers' own frames are dead when the probe runs, whatever
/// the build inlines. The seed is not a constant here, so `residue` can look
/// for it (`key_generation_leaves_no_secret_key_in_dead_stack` derives from
/// `[0x2A; 32]`, which it cannot).
#[test]
fn hybrid_wrappers_leave_no_secret_in_their_own_dead_frames() {
    let mut found: Vec<String> = Vec::new();
    gnb_secret::scrub_stack();
    let (pk, sk) = out_of_line(crypto::generate_keypair_secret);
    let stack = dead_stack_below_caller();
    found.extend(residue_report(&stack, "crypto::generate_keypair_secret", &secret_parts(&sk)));

    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(61).wrapping_add(13)).collect();
    gnb_secret::scrub_stack();
    let (_spk, ssk) = out_of_line(|| crypto::generate_keypair_from_seed_secret(&seed).unwrap());
    let stack = dead_stack_below_caller();
    let mut parts = secret_parts(&ssk);
    parts.push(&seed);
    found.extend(residue_report(&stack, "crypto::generate_keypair_from_seed_secret", &parts));

    gnb_secret::scrub_stack();
    let sig = out_of_line(|| crypto::sign_bound(&sk, &[0x5F; 32]).unwrap());
    let stack = dead_stack_below_caller();
    assert!(crypto::verify_bound(&pk, &[0x5F; 32], &sig));
    found.extend(residue_report(&stack, "crypto::sign_bound (hybrid)", &secret_parts(&sk)));
    assert!(found.is_empty(), "{} hybrid operations leave key material in the dead stack:\n{}", found.len(), found.join("\n"));
}

/// The depth, in bytes below the caller, of the deepest byte within the
/// first `within` bytes below the caller that holds neither zero (scrubbed,
/// or never used) nor `marker` (painted and not written since): what a
/// callee left behind. `0` if none.
///
/// `within` bounds the scan to where the code under test can have written.
/// A scrub function leaves bytes of its own at the far end of its buffer
/// (the address `black_box` stores, the return addresses of its callees:
/// measured 40 bytes above and 240 bytes below the end), which are no
/// secret and are not what the test is about.
fn deepest_leftover(snapshot: &[u8], marker: u8, within: usize) -> usize {
    let top = &snapshot[snapshot.len() - within..];
    match top.iter().position(|b| *b != 0 && *b != marker) {
        Some(deepest) => top.len() - deepest,
        None => 0,
    }
}

/// The rule the deep scrub exists for, and its control. The frames of the
/// SHAKE-256s signer hold more than `SK.seed ‖ SK.prf`: the WOTS+ and FORS
/// secret values derived from them, enough to forge for the tree addresses
/// they belong to. So the requirement is on EVERY byte the signer wrote, not
/// on copies of the seeds. With `reach` the measured depth of the raw
/// `fips205` signer in this build (`raw_slhdsa_stack_reach`), every scan
/// below covers `reach` and 64 KiB more:
///
/// * the control, after the raw signer and only the ordinary 256 KiB scrub.
///   Where the signer reaches past that scrub (an unoptimized build: 529,752
///   bytes measured), what it wrote is still there below the scrub: this is
///   what the wrappers would leave with `gnb_secret::scrub_stack`, and the
///   wrapper checks below fail in such a build without the deep scrub. Where
///   the signer stays within the ordinary scrub (a release build: 144,936
///   bytes measured), that scrub leaves nothing either, and the deep scrub
///   is margin there;
/// * after the raw signer and the deep scrub nothing is left;
/// * after each cold wrapper (`crypto::sign_bound`, the key generators)
///   nothing is left below the wrapper's own shallow frames, which hold no
///   key material that
///   `cold_signing_and_key_generation_leave_no_secret_in_dead_stack` would
///   not find;
/// * after `crypto::sign_bound_checked`, whose verifier runs after the
///   scrub on public data, nothing is left deeper than what that verifier
///   alone leaves.
#[test]
fn the_deep_scrub_clears_what_the_ordinary_scrub_leaves_of_the_cold_signer() {
    use fips205::traits::{KeyGen, Signer};
    use gnb_secret::test_support::{dead_stack_below_caller_n as snapshot, paint_stack_below_caller as paint};
    const SCRUB: usize = gnb_secret::STACK_SCRUB_BYTES;
    const DEEP: usize = gnb_secret::DEEP_STACK_SCRUB_BYTES;
    // What the scrub functions' own frames (a return address, saved
    // registers) and a wrapper's frames above its scrub may leave.
    const OWN_FRAMES: usize = 64 * 1024;
    assert!(OWN_FRAMES < SCRUB);
    let (reach, control, seed_windows_after_scrub) = on_a_deep_stack(|| {
        let (sk_seed, sk_prf): ([u8; 32], [u8; 32]) =
            (std::array::from_fn(|i| (i as u8).wrapping_mul(67).wrapping_add(5)),
             std::array::from_fn(|i| (i as u8).wrapping_mul(71).wrapping_add(9)));
        let secret = [sk_seed, sk_prf].concat();
        let raw_sign = || {
            let (_pk, sk) = fips205::slh_dsa_shake_256s::KG::keygen_with_seeds(&sk_seed, &sk_prf, &[3u8; 32]);
            let sig = sk.try_sign_with_rng(&mut FixedRng([4u8; 32]), b"residue control", b"", true).expect("signature");
            std::hint::black_box(&sig);
        };
        // How deep the raw signer writes in this build, and so how deep to
        // look. The deep scrub covers it with a quarter to spare
        // (`the_cold_signer_and_key_generator_stay_within_the_deep_scrub`),
        // so the scan ends above the deep scrub's own far end.
        let reach = raw_slhdsa_stack_reach().3;
        let within = reach + OWN_FRAMES;
        assert!(within + OWN_FRAMES <= DEEP, "the SHAKE-256s signer reaches {reach} bytes; the deep scrub is {DEEP}");
        let (pk, sk) = crypto::generate_cold_keypair_secret().unwrap();
        let mut seed_windows_after_scrub = 0usize;
        let mut control = 0usize;
        for marker in [0xA5u8, 0x3C] {
            // Control: the ordinary scrub.
            paint::<DEEP_PAINT>(marker);
            raw_sign();
            gnb_secret::scrub_stack();
            let stack = snapshot::<DEEP_PROBE>();
            let left = deepest_leftover(&stack, marker, within);
            if reach > SCRUB + OWN_FRAMES {
                assert!(left > SCRUB, "the signer reaches {reach} bytes, past the ordinary scrub, yet the deepest \
                                       leftover after that scrub is at {left}");
            } else if reach + OWN_FRAMES < SCRUB {
                assert!(left < OWN_FRAMES, "the signer reaches {reach} bytes, within the ordinary scrub, yet that \
                                            scrub left bytes {left} bytes below the caller");
            }
            control = control.max(left);
            seed_windows_after_scrub += residue(&stack, &secret).len();

            // The deep scrub leaves nothing.
            paint::<DEEP_PAINT>(marker);
            raw_sign();
            gnb_secret::scrub_stack_deep();
            let stack = snapshot::<DEEP_PROBE>();
            let left = deepest_leftover(&stack, marker, within);
            assert!(left < OWN_FRAMES, "scrub_stack_deep left signer bytes {left} bytes below the caller");
            assert!(residue(&stack, &secret).is_empty(), "the deep scrub left a copy of the SLH-DSA secret seeds");

            // The wrappers.
            paint::<DEEP_PAINT>(marker);
            let sig = crypto::sign_bound(&sk, &[0x51; 32]).unwrap();
            let left = deepest_leftover(&snapshot::<DEEP_PROBE>(), marker, within);
            assert!(left < OWN_FRAMES, "crypto::sign_bound (cold) left signer bytes {left} bytes below the caller");
            std::hint::black_box(&sig);

            // `crypto::sign_bound_checked` is `sign_bound` followed by the
            // verifier, which runs after the scrub, on public data only (the
            // signature, the public key, the digest). So it may leave what
            // the verifier alone leaves, and nothing deeper: the verifier's
            // own depth is measured first, and it has to be shallow enough
            // for the bound to tell it from the signer's frames.
            paint::<DEEP_PAINT>(marker);
            assert!(crypto::verify_bound_under(&pk, &[0x51; 32], &sig, crypto::SuiteRules::COLD));
            let verifier = deepest_leftover(&snapshot::<DEEP_PROBE>(), marker, within);
            assert!(verifier + OWN_FRAMES < reach, "the cold verifier writes {verifier} bytes below its caller");
            paint::<DEEP_PAINT>(marker);
            let sig = crypto::sign_bound_checked(&sk, &pk, &[0x52; 32]).unwrap();
            let left = deepest_leftover(&snapshot::<DEEP_PROBE>(), marker, within);
            assert!(left <= verifier + OWN_FRAMES,
                    "crypto::sign_bound_checked (cold) left bytes {left} bytes below the caller; the verifier alone leaves {verifier}");
            std::hint::black_box(&sig);

            paint::<DEEP_PAINT>(marker);
            let pair = crypto::generate_cold_keypair_secret().unwrap();
            let left = deepest_leftover(&snapshot::<DEEP_PROBE>(), marker, within);
            assert!(left < OWN_FRAMES, "crypto::generate_cold_keypair_secret left bytes {left} bytes below the caller");
            drop(pair);

            paint::<DEEP_PAINT>(marker);
            let pair = crypto::generate_cold_keypair_from_seed_secret(&[0x53; 32]).unwrap();
            let left = deepest_leftover(&snapshot::<DEEP_PROBE>(), marker, within);
            assert!(left < OWN_FRAMES, "crypto::generate_cold_keypair_from_seed_secret left bytes {left} bytes below the caller");
            drop(pair);
        }
        (reach, control, seed_windows_after_scrub)
    });
    // Whether a copy of the SEEDS themselves lies below the ordinary scrub
    // depends on the frame layout of the build: reported, not required.
    println!("the raw SHAKE-256s signer reaches {reach} bytes below its caller (ordinary scrub {SCRUB}, deep scrub {DEEP}); \
              after the ordinary scrub its deepest leftover is at {control} bytes, with {seed_windows_after_scrub} windows \
              of SK.seed ‖ SK.prf in the dead stack");
}
