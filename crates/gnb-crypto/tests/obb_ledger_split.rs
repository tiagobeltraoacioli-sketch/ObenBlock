//! The genesis ledger split of 2026-12-22 (owner decision): 18% Bloch
//! carry-over, 10% founder, 72% mined, and nothing else.
//!
//! 1. The allocations plus mining are exactly 1,000,000 OBB in base units.
//! 2. Every figure of the split before it (the 80,000 OBB carry-over, the
//!    team allocation of 100,000 OBB, the 72 locked tranches, the keys file
//!    the genesis text named, the totals derived from them) is gone from the
//!    code, the documents, the site and the kit, or is one of the places
//!    listed in [`EXPLAINED`], each with its reason. A new mention fails the
//!    test until it is removed or explained; an explanation that matches
//!    nothing fails too, so the list cannot rot.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use gnb_crypto::core::{carryover, tokenomics, vesting, ChainId};

#[test]
fn allocations_plus_mining_are_exactly_one_million_obb_in_base_units() {
    const OBB: u64 = 100_000_000;
    assert_eq!(tokenomics::SAT_PER_GNB, OBB);
    assert_eq!(tokenomics::CARRYOVER_ALLOCATION_SAT, 18_000_000_000_000, "180,000 OBB, 18%");
    assert_eq!(tokenomics::FOUNDER_ALLOCATION_SAT, 10_000_000_000_000, "100,000 OBB, 10%");
    assert_eq!(tokenomics::MINING_ALLOCATION_SAT, 72_000_000_000_000, "720,000 OBB, 72%");
    assert_eq!(
        tokenomics::CARRYOVER_ALLOCATION_SAT + tokenomics::FOUNDER_ALLOCATION_SAT + tokenomics::MINING_ALLOCATION_SAT,
        100_000_000_000_000
    );
    assert_eq!(tokenomics::MAX_SUPPLY_SAT, 1_000_000 * OBB);
    assert_eq!(tokenomics::MAX_SUPPLY_SAT, 100_000_000_000_000);

    // What the ledger and the schedule can issue: the converted carry-over
    // (floor per output), the founder tranches (exact) and the subsidy of
    // every height (halvings round down). Below the cap, never above it.
    let founder: u64 = (1..=tokenomics::VESTING_TRANCHES)
        .map(|k| tokenomics::vesting_tranche_value(tokenomics::FOUNDER_ALLOCATION_SAT, k))
        .sum();
    assert_eq!(founder, tokenomics::FOUNDER_ALLOCATION_SAT, "the tranches sum to exactly 100,000 OBB");
    assert_eq!(carryover::CARRYOVER_CONVERTED_TOTAL_SAT, 17_999_999_835_393);
    assert!(carryover::CARRYOVER_CONVERTED_TOTAL_SAT <= tokenomics::CARRYOVER_ALLOCATION_SAT);
    let mined = tokenomics::issued_through_sat(u64::MAX);
    assert_eq!(mined, 71_999_933_953_557);
    assert!(mined <= tokenomics::MINING_ALLOCATION_SAT);
    let total = carryover::CARRYOVER_CONVERTED_TOTAL_SAT + founder + mined;
    assert_eq!(total, 99_999_933_788_950, "999,999.33788950 OBB");
    assert!(total < tokenomics::MAX_SUPPLY_SAT);

    // The founder allocation is on the key the owner named, on mainnet.
    assert_eq!(hex::encode(vesting::founder_key_hash(ChainId::ObenBlockMainnet)), "e986db5149cff7499b282a048272a09aff0af4ff");
}

/// The directories and files of the repository that state the ledger.
const ROOTS: [&str; 15] = [
    "README.md", "docs", "site", "brand", "reference", "deploy", "test", "scripts", "tools", "genesis",
    "node/src", "node/tests", "crates/gnb-crypto/src", "crates/gnb-crypto/tests", "crates/gnb-crypto/genesis",
];

/// Directory names that hold no source text of ours.
const SKIP_DIRS: [&str; 4] = ["node_modules", "target", ".git", "state"];

/// A figure of the split before 2026-12-22. Unless `anywhere`, the needle
/// is not a hit when a digit, `_` or `,` precedes it (so "80,000 OBB" does
/// not match inside "180,000 OBB").
struct Former {
    needle: &'static str,
    anywhere: bool,
}

const fn former(needle: &'static str, anywhere: bool) -> Former {
    Former { needle, anywhere }
}

/// The word "team" (any case, not inside another word) is matched
/// separately: see [`TEAM`].
const FORMER: [Former; 29] = [
    // The 8% carry-over.
    former("80,000 OBB", false), former("80000 OBB", false), former("80_000 * SAT", false),
    former("80k carry", false), former("80k Bloch", false), former("-> 80000", true),
    former("8% Bloch", false), former("8% of the cap", false), former("| 8% |", true),
    // Its converted total, and the totals derived from it.
    former("79,999.99675352", true), former("7999999675352", false), former("7_999_999_675_352", false),
    former("79_999_933_628_909", true), former("99_999_933_628_909", false), former("999,999.33628909", true),
    // One Genesis-3 coinbase under the 8% conversion.
    former("17_634_351", true), former("17634351", true), former("0.17634351", true),
    // The team allocation and the two-allocation lock.
    former("TEAM_ALLOCATION", true), former("Role::Team", true), former("VESTING_SPEC_SHA3", true),
    former("72 locked", true), former("72 timelocked", true), former("72 tranches", true),
    former("2 × 100,000", true), former("2 x 100,000", true), former("2 × 36", true),
    // The keys file the genesis text of 2026-10-25 named (founder + team).
    former("e24828c3cc6d56fe635581b8214af8733f4b060784d13bd92f2d558940d90d20", true),
    former("four allocations", true),
];

const TEAM: &str = "team";

/// (path, what is found there, why it stays). The path is relative to the
/// repository root; a directory ends with `/` and covers what is under it.
const EXPLAINED: &[(&str, &str, &str)] = &[
    // This test and the tests that assert the absence of the former ledger.
    ("crates/gnb-crypto/tests/obb_ledger_split.rs", "*", "this file lists the former figures"),
    ("site/tests/explorer-supply.test.mjs", "*", "asserts that the site and the explorer state none of them"),
    ("node/tests/obb_founder_vesting.rs", "team", "asserts that the former team keys spend nothing"),
    ("deploy/obenblock-launch/test_launch_kit.py", "team", "asserts that a key file with a team section is refused"),
    ("reference/obb_genesis.py", "team", "the check that a key file has no team section, and its message"),
    ("crates/gnb-crypto/tests/obb_genesis_vectors.rs", "team", "asserts that the reference ledger has no team entry"),
    // The ledger of 2026-10-25, kept byte for byte as a fixture.
    ("crates/gnb-crypto/tests/vectors/vesting-former-20261025.json", "team", "the former keys file, a test fixture"),
    // GnB's genesis text is the text GnB's genesis was mined with.
    ("crates/gnb-crypto/src/core/mod.rs", "team", "GENESIS_COINBASE_TEXT: the text of GnB's mined genesis, and its comment"),
    ("crates/gnb-crypto/src/core/mod.rs", "e24828c3cc6d56fe635581b8214af8733f4b060784d13bd92f2d558940d90d20",
     "GENESIS_COINBASE_TEXT names the keys file of GnB's launch"),
    // The modules of the ledger say what changed, and test that the former
    // text is refused.
    ("crates/gnb-crypto/src/core/tokenomics.rs", "team", "module documentation: the split before 2026-12-22, and that there is no fourth allocation"),
    ("crates/gnb-crypto/src/core/vesting.rs", "team", "module documentation and tests: no team role, team-format files refused, former keys named nowhere"),
    ("crates/gnb-crypto/src/core/genesis.rs", "team", "the check that refuses a text with a team allocation, and its tests"),
    ("crates/gnb-crypto/src/core/genesis.rs", "80000 OBB", "tests: the text of the ledger of 2026-10-25 is refused; the new text holds no such figure"),
    ("crates/gnb-crypto/src/core/genesis.rs", "-> 80000", "tests: the text of the ledger of 2026-10-25 is refused"),
    ("crates/gnb-crypto/src/core/genesis.rs", "e24828c3cc6d56fe635581b8214af8733f4b060784d13bd92f2d558940d90d20",
     "tests: the former keys file hash is not in the new text, and is what GnB's text names"),
    ("node/src/storage/utxo_audit.rs", "team", "documentation: there is no other locked allocation since 2026-12-22"),
    ("test/functional/rpc_gettxoutsetinfo.py", "team", "comment: there is no team allocation"),
    // Documents: each states the present split and says what it was before.
    ("README.md", "team", "ObenBlock column: no team allocation; GnB column: the split GnB launched with"),
    ("README.md", "8% Bloch", "GnB column: the split GnB launched with"),
    ("docs/MONETARY-POLICY.md", "team", "section \"The split before 2026-12-22\""),
    ("docs/MONETARY-POLICY.md", "80,000 OBB", "section \"The split before 2026-12-22\""),
    ("docs/OBENBLOCK-GENESIS.md", "team", "says that there is no team allocation and where the former ledger is described"),
    ("docs/DESIGN-obenblock.md", "team", "§3: the allocations before 2026-12-22, in one sentence"),
    ("docs/CONSENSUS.md", "team", "the genesis ledger held team tranches until 2026-12-22"),
    ("docs/LAUNCH.md", "team", "supply row: no team allocation"),
    ("docs/ANNOUNCEMENT-DRAFT.md", "team", "says: no team allocation"),
    ("docs/RELEASE-NOTES-0.2.0.md", "team", "dated release notes of 0.2.0, with a note on the later decisions"),
    ("docs/RELEASE-NOTES-0.2.0.md", "72 locked", "dated release notes of 0.2.0, with a note on the later decisions"),
    // Dated records of decisions and audits: not rewritten.
    ("docs/security/", "*", "dated audit records, each describes the tree it reviewed"),
    ("docs/obip/obip-0014.md", "team", "a rejected proposal, kept as written (it quotes the 12.5M ledger of its time)"),
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repository root")
}

fn files_under(root: &Path, out: &mut Vec<PathBuf>) {
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                files_under(&p, out);
            }
        } else {
            out.push(p);
        }
    }
}

fn is_word_char(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// The former figures a line states.
fn hits(line: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let lower = line.to_lowercase();
    for f in &FORMER {
        let hay = if f.needle == "four allocations" { &lower } else { line };
        let mut from = 0;
        while let Some(i) = hay[from..].find(f.needle) {
            let at = from + i;
            let before = hay[..at].chars().next_back();
            if f.anywhere || !before.is_some_and(|c| c.is_ascii_digit() || c == '_' || c == ',') {
                out.push(f.needle);
                break;
            }
            from = at + f.needle.len();
        }
    }
    let mut from = 0;
    while let Some(i) = lower[from..].find(TEAM) {
        let at = from + i;
        if !is_word_char(lower[..at].chars().next_back()) && !is_word_char(lower[at + TEAM.len()..].chars().next()) {
            out.push(TEAM);
            break;
        }
        from = at + TEAM.len();
    }
    out
}

fn explained(path: &str, what: &str) -> Option<usize> {
    EXPLAINED.iter().position(|(p, w, _)| {
        (*w == "*" || *w == what) && (if p.ends_with('/') { path.starts_with(p) } else { path == *p })
    })
}

#[test]
fn the_matcher_finds_the_former_figures_and_not_the_new_ones() {
    assert_eq!(hits("| Bloch Genesis-3 carryover | 8% | 80,000 OBB |"), vec!["80,000 OBB", "| 8% |"]);
    assert_eq!(hits("3810744000 BLCH -> 80000 OBB, Team 100000 + founder"), vec!["80000 OBB", "-> 80000", TEAM]);
    assert_eq!(hits("pub const TEAM_ALLOCATION_SAT: u64 = 100_000 * SAT_PER_GNB;"), vec!["TEAM_ALLOCATION"]);
    assert_eq!(hits("the 72 locked team and founder tranches"), vec!["72 locked", TEAM]);
    assert_eq!(hits("TEAM</p><strong>10"), vec![TEAM]);
    // The new split is not a hit.
    assert!(hits("| Bloch Genesis-3 carryover | 18% | 180,000 OBB (179,999.99835393 issued after rounding) |").is_empty());
    assert!(hits("3810744000 BLCH -> 180000 OBB, to the key hashes of the snapshot. Founder 100000 OBB locked").is_empty());
    assert!(hits("pub const CARRYOVER_ALLOCATION_SAT: u64 = 180_000 * SAT_PER_GNB;").is_empty());
    assert!(hits("18% Bloch carry-over and 10% founder; converted proportionally to 18% of the cap").is_empty());
    assert!(hits("a steam engine, teams of two, the Keccak teammates").is_empty(), "only the word");
}

#[test]
fn every_former_figure_is_gone_or_explained() {
    let repo = repo();
    let mut files = Vec::new();
    for root in ROOTS {
        let p = repo.join(root);
        assert!(p.exists(), "{root} is part of the repository");
        files_under(&p, &mut files);
    }
    assert!(files.len() > 200, "the sweep reads the repository ({} files)", files.len());
    let mut used = vec![0usize; EXPLAINED.len()];
    let mut unexplained: BTreeMap<(String, &'static str), Vec<usize>> = BTreeMap::new();
    let mut read = 0usize;
    for f in &files {
        let Ok(text) = std::fs::read_to_string(f) else { continue }; // not UTF-8: a binary file
        read += 1;
        let rel = f.strip_prefix(&repo).unwrap().to_string_lossy().replace('\\', "/");
        for (n, line) in text.lines().enumerate() {
            for what in hits(line) {
                match explained(&rel, what) {
                    Some(i) => used[i] += 1,
                    None => unexplained.entry((rel.clone(), what)).or_default().push(n + 1),
                }
            }
        }
    }
    assert!(read > 200, "{read} text files read");
    let report: Vec<String> = unexplained.iter().map(|((p, w), lines)| format!("{p}: \"{w}\" at line(s) {lines:?}")).collect();
    assert!(report.is_empty(), "a figure of the split before 2026-12-22 is stated and not explained:\n{}", report.join("\n"));
    let stale: Vec<String> = EXPLAINED.iter().zip(&used).filter(|(_, n)| **n == 0)
        .map(|((p, w, why), _)| format!("{p}: \"{w}\" ({why})")).collect();
    assert!(stale.is_empty(), "explanations that match nothing any more (remove them):\n{}", stale.join("\n"));
}
