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
    ("docs/GOVERNANCE.md", "team", "says: no team allocation; and what the tree at 23bb550 gave"),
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

/// Who holds the carry-over, recomputed from the shipped snapshot with the
/// consensus conversion, and what each document and page that describes the
/// split says about it: the number of keys, the founder key's share, and
/// that the carry-over is not locked.
mod distribution {
    use super::repo;
    use gnb_crypto::core::{carryover, tokenomics, vesting, ChainId};
    use std::collections::BTreeMap;
    use std::io::Read;

    /// (outputs written, base units) per key hash, from the snapshot.
    fn by_key() -> BTreeMap<String, (u64, u64)> {
        let gz = std::fs::File::open(repo().join("genesis/bloch-g3-carryover.tsv.gz")).expect("the snapshot is shipped");
        let mut text = String::new();
        flate2::read::GzDecoder::new(gz).read_to_string(&mut text).expect("snapshot gzip decodes");
        let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 4, "{line}");
            let converted = carryover::convert_value(f[2].parse().expect("value"));
            let e = out.entry(f[3].to_string()).or_default();
            if converted > 0 {
                e.0 += 1;
                e.1 += converted;
            }
        }
        out
    }

    /// A share of the converted total as a percentage with two decimals,
    /// rounded half up.
    fn percent(part: u64, total: u64) -> String {
        let hundredths = (u128::from(part) * 10_000 * 2 + u128::from(total)) / (u128::from(total) * 2);
        format!("{}.{:02}%", hundredths / 100, hundredths % 100)
    }

    /// Base units as OBB with eight decimals and thousands separators.
    fn obb(sat: u64) -> String {
        let whole = (sat / tokenomics::SAT_PER_GNB).to_string();
        let mut grouped = String::new();
        for (i, c) in whole.chars().enumerate() {
            if i > 0 && (whole.len() - i) % 3 == 0 {
                grouped.push(',');
            }
            grouped.push(c);
        }
        format!("{grouped}.{:08}", sat % tokenomics::SAT_PER_GNB)
    }

    #[test]
    fn the_carryover_distribution_is_stated_as_the_snapshot_gives_it() {
        let keys = by_key();
        let total: u64 = keys.values().map(|v| v.1).sum();
        let outputs: u64 = keys.values().map(|v| v.0).sum();
        assert_eq!(total, carryover::CARRYOVER_CONVERTED_TOTAL_SAT);
        assert_eq!(outputs, carryover::CARRYOVER_CONVERTED_UTXOS);
        assert_eq!(keys.len(), 16, "distinct key hashes in the snapshot");

        let founder_hash = hex::encode(vesting::founder_key_hash(ChainId::ObenBlockMainnet));
        let mut ranked: Vec<(&String, &(u64, u64))> = keys.iter().collect();
        ranked.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
        assert_eq!(ranked[0].0, &founder_hash, "the founder key is the largest holder of the carry-over");
        let founder = ranked[0].1 .1;
        let second = ranked[1].1 .1;
        let others: u64 = ranked[2..].iter().map(|r| r.1 .1).sum();
        assert_eq!(ranked.len() - 2, 14);
        assert_eq!(founder + second + others, total);
        assert_eq!((founder, second, others), (16_909_300_249_282, 836_357_616_989, 254_341_969_122));
        assert_eq!(ranked[0].1 .0, 426_193, "outputs of the founder key");
        assert_eq!((percent(founder, total), percent(second, total), percent(others, total)),
                   ("93.94%".to_string(), "4.65%".to_string(), "1.41%".to_string()));
        assert_eq!((obb(founder), obb(second), obb(others)),
                   ("169,093.00249282".to_string(), "8,363.57616989".to_string(), "2,543.41969122".to_string()));
        // Against the cap: what the founder key can spend at once, and with
        // the locked founder allocation.
        let cap = tokenomics::MAX_SUPPLY_SAT;
        assert_eq!(percent(founder, cap), "16.91%");
        assert_eq!(percent(founder + tokenomics::FOUNDER_ALLOCATION_SAT, cap), "26.91%");

        // Not locked: a carry-over output is a plain key-hash output, the
        // only output type that cannot hold a timelock.
        let snapshot = {
            let gz = std::fs::File::open(repo().join("genesis/bloch-g3-carryover.tsv.gz")).unwrap();
            let mut bytes = Vec::new();
            flate2::read::GzDecoder::new(gz).read_to_end(&mut bytes).unwrap();
            carryover::verify_and_convert(&bytes).expect("the shipped snapshot verifies")
        };
        assert_eq!(snapshot.utxos.len() as u64, carryover::CARRYOVER_CONVERTED_UTXOS);
        assert!(snapshot.utxos.iter().all(|u| u.output.script_pubkey.len() == 20), "every carry-over output is a 20-byte key hash");

        // The documents and pages that describe the split.
        let share = percent(founder, total);
        let whole_obb = obb(founder);
        let whole_obb = whole_obb.split('.').next().unwrap();
        // Decided 2026-12-22: the carry-over is locked for no key. Every text
        // names the second key and its share, and what the founder key has
        // of the cap with its locked allocation (tenths, rounded half up).
        let second_share = percent(second, total);
        let second_key = ranked[1].0.to_string();
        assert_eq!(second_key.len(), 40, "a key hash in hex");
        let second_short = format!("{}…{}", &second_key[..6], &second_key[36..]);
        let both_tenths = {
            let t = ((founder + tokenomics::FOUNDER_ALLOCATION_SAT) as u128 * 1000 + cap as u128 / 2) / cap as u128;
            format!("{}.{}%", t / 10, t % 10)
        };
        assert_eq!((second_share.as_str(), second_short.as_str(), both_tenths.as_str()), ("4.65%", "be7c81…65e6", "26.9%"));
        for (path, exact) in [
            ("docs/MONETARY-POLICY.md", true), ("docs/OBENBLOCK-GENESIS.md", true),
            ("README.md", false), ("docs/DESIGN-obenblock.md", false), ("docs/LAUNCH.md", false),
            ("docs/ANNOUNCEMENT-DRAFT.md", false), ("docs/GOVERNANCE.md", true), ("site/index.html", false),
            ("brand/obenblock/obenblock-preview.html", false), ("site/assets/explorer-views.js", false),
        ] {
            let text = std::fs::read_to_string(repo().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(flat.contains("16 keys"), "{path}: the number of keys");
            assert!(flat.contains(&share), "{path}: the founder key's share ({share})");
            assert!(flat.contains(&format!("{whole_obb} OBB")) || flat.contains(&obb(founder)), "{path}: the founder key's carry-over in OBB");
            assert!(flat.to_lowercase().contains("not locked"), "{path}: that the carry-over is not locked");
            assert!(flat.to_lowercase().contains("for any key"), "{path}: that no key's carry-over is locked");
            assert!(flat.contains(&second_share), "{path}: the second key's share ({second_share})");
            assert!(flat.contains(&second_key) || flat.contains(&second_short), "{path}: the second key by its key hash ({second_short})");
            assert!(flat.contains(&format!("{both_tenths} of the cap")), "{path}: the founder key's carry-over with its locked allocation, of the cap ({both_tenths})");
            if exact {
                assert!(flat.contains(&obb(founder)), "{path}: the exact figure");
            }
            for stale in ["about 94%", "93.9% of", "94% of all coins"] {
                assert!(!flat.contains(stale), "{path}: a vaguer statement is left: {stale}");
            }
        }
        // The monetary policy also gives the other keys and both shares of
        // the cap (to one decimal, rounded half up).
        let tenths = |part: u64| {
            let t = (u128::from(part) * 1_000 * 2 + u128::from(cap)) / (u128::from(cap) * 2);
            format!("{}.{}% of the cap", t / 10, t % 10)
        };
        assert_eq!((tenths(founder), tenths(founder + tokenomics::FOUNDER_ALLOCATION_SAT)),
                   ("16.9% of the cap".to_string(), "26.9% of the cap".to_string()));
        let policy = std::fs::read_to_string(repo().join("docs/MONETARY-POLICY.md")).unwrap();
        let policy = policy.split_whitespace().collect::<Vec<_>>().join(" ");
        for figure in [percent(second, total), percent(others, total), obb(second), obb(others),
                       tenths(founder), tenths(founder + tokenomics::FOUNDER_ALLOCATION_SAT)] {
            assert!(policy.contains(&figure), "docs/MONETARY-POLICY.md: {figure}");
        }

        // The reference vectors hold the same figures (the reference
        // recomputes them from the snapshot on its own at --check).
        let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(repo().join("reference/obb_genesis_vectors.json")).unwrap()).unwrap();
        let d = &vectors["ledger"]["carryover_distribution"];
        assert_eq!(d["locked"], false);
        assert_eq!(d["keys"], 16);
        assert_eq!(d["founder_key_outputs"], 426_193);
        assert_eq!(d["founder_key_sat"], founder.to_string());
        assert_eq!(d["second_key_sat"], second.to_string());
        assert_eq!(d["other_keys_sat"], others.to_string());
    }
}
