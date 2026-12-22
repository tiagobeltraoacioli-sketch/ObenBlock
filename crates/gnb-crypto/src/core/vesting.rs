//! The locked founder allocation in the genesis ledger.
//!
//! The founder allocation (`tokenomics::FOUNDER_ALLOCATION_SAT`, 100,000 OBB,
//! 10% of the cap) is written into the genesis ledger as [`VESTING_TRANCHES`]
//! outputs. Tranche `k` pays to a 1-of-1 spend policy (`core::policy`) over
//! the founder key of the chain with the absolute timelock
//! `after = vesting_unlock_height(k)`: 1 year with nothing spendable, then
//! one tranche per month for 3 years. Before its height a tranche cannot be
//! spent by anyone, the founder included: the lock is a consensus rule.
//!
//! There is no team allocation (owner decision, 2026-12-22: the genesis
//! ledger is 18% carry-over, 10% founder, 72% mined). The team role, its
//! 2-of-3 keys and its 36 tranches are gone from the ledger and from the
//! key files.
//!
//! # The founder key of a chain
//!
//! A timelocked output is a spend policy, and a policy commits to the full
//! public key (`SHA3-256("GNB-POLICY-v1" ‖ policy)`), not to a key hash: the
//! script system has no "timelocked key hash" form. Each chain therefore has
//!
//! * a pinned 20-byte key hash ([`founder_key_hash`], a consensus constant:
//!   `SHA3-256(public key)[..20]`, the hash an address shows), which the
//!   genesis text of an ObenBlock network states, and
//! * a key file with the public key itself ([`founder_spec`], embedded at
//!   build time), which must hash to it. Changing the key is a deliberate
//!   edit of both, and a new chain.
//!
//! | chain | key | file |
//! | --- | --- | --- |
//! | ObenBlock mainnet | the owner's existing key, `obb1qe986…2073` ([`OBB_MAINNET_FOUNDER_KEY_HASH`]); the same key holds its carry-over outputs | `genesis/vesting.json` |
//! | ObenBlock regtest | a test key anyone can derive ([`OBB_REGTEST_FOUNDER_TEST_SEED`]) | `genesis/vesting-regtest.json` |
//! | GnB (both networks) | the founder key GnB's genesis was mined with | `genesis/vesting-gnb.json` |
//!
//! A key file holds [`FOUNDER_KEY_PENDING`] until the owner prints the
//! public key from the keystore (`gnb-cli --chain obenblock --mainnet pubkey <keystore.json>`; nobody
//! else opens that file) and the launch kit writes it
//! (`deploy/obenblock-launch/lib/apply_founder_key.py`). While it is pending
//! no genesis ledger can be built: the node refuses to start that network
//! and `gnb-mine-genesis` refuses to mine its genesis.
//!
//! The mainnet key is written since 2026-12-22 (docs/OBENBLOCK-GENESIS.md,
//! "Founder key"): the key that the owner's own transfer on the Bloch L1
//! published, in its raw form (ML-DSA-65 then Falcon-1024, 3,745 bytes, no
//! suite header), which is the form its key hash commits to. The tranche
//! policies name it in that form.
//!
//! The outputs have synthetic outpoints (no transaction creates them, like
//! the carry-over): `txid = SHA3-256("GNB-VESTING-v1" ‖ 'F' ‖ k ‖ policy hash)`,
//! `vout = 0`.

use serde::Deserialize;
use sha3::{Digest, Sha3_256};

use super::policy::SpendPolicy;
use super::tokenomics::{vesting_tranche_value, vesting_unlock_height, FOUNDER_ALLOCATION_SAT, VESTING_TRANCHES};
use super::{ChainId, TxOutput};

/// The value a key file holds while the founder public key is not set.
pub const FOUNDER_KEY_PENDING: &str = "FOUNDER-PUBLIC-KEY-PENDING";

/// ObenBlock mainnet: the key hash of the founder key, the owner's existing
/// key `obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073` (the Bloch
/// address `bloch1qe986…2073`; owner decision, 2026-12-22). Every founder
/// tranche is spendable by this key alone.
pub const OBB_MAINNET_FOUNDER_KEY_HASH: [u8; 20] = [
    0xe9, 0x86, 0xdb, 0x51, 0x49, 0xcf, 0xf7, 0x49, 0x9b, 0x28,
    0x2a, 0x04, 0x82, 0x72, 0xa0, 0x9a, 0xff, 0x0a, 0xf4, 0xff,
];

/// ObenBlock regtest: the key hash of the regtest founder key, the hybrid
/// key `crypto::generate_keypair_from_seed` derives from
/// [`OBB_REGTEST_FOUNDER_TEST_SEED`].
pub const OBB_REGTEST_FOUNDER_KEY_HASH: [u8; 20] = [
    0x87, 0x4a, 0x0e, 0x20, 0x4b, 0x16, 0x98, 0x7f, 0x57, 0x73,
    0x5d, 0xe8, 0x9c, 0xdf, 0x3b, 0x18, 0x3a, 0x4e, 0x61, 0xb9,
];

/// The seed of the regtest founder key. PUBLIC: anyone can derive the
/// secret key, which is the point (tests and local networks spend the
/// regtest tranches with it). It protects nothing and is bound to regtest
/// by the chain id.
pub const OBB_REGTEST_FOUNDER_TEST_SEED: &[u8] = b"ObenBlock regtest founder TEST key v1 (public seed, no value)";

/// GnB (mainnet and testnet): the key hash of the founder key GnB's genesis
/// was mined with. Unchanged; only the team tranches left GnB's ledger with
/// the team allocation.
pub const GNB_FOUNDER_KEY_HASH: [u8; 20] = [
    0x52, 0x27, 0x3b, 0x58, 0xc1, 0x03, 0x22, 0x91, 0xd5, 0x62,
    0xf5, 0x82, 0xc4, 0x13, 0xbb, 0xf0, 0x5e, 0xfa, 0xbc, 0xdd,
];

const OBB_MAINNET_SPEC: &str = include_str!("../../genesis/vesting.json");
const OBB_REGTEST_SPEC: &str = include_str!("../../genesis/vesting-regtest.json");
const GNB_SPEC: &str = include_str!("../../genesis/vesting-gnb.json");

const DOMAIN: &[u8] = b"GNB-VESTING-v1";

/// The pinned key hash of the founder key of `id`.
pub const fn founder_key_hash(id: ChainId) -> [u8; 20] {
    match id {
        ChainId::Mainnet | ChainId::Testnet => GNB_FOUNDER_KEY_HASH,
        // The public test network locks its founder tranches on the same
        // key as mainnet (the mainnet construction under the test chain id).
        ChainId::ObenBlockMainnet | ChainId::ObenBlockTestnet => OBB_MAINNET_FOUNDER_KEY_HASH,
        ChainId::ObenBlockRegtest => OBB_REGTEST_FOUNDER_KEY_HASH,
    }
}

/// The embedded key file of `id` (`{"founder": "<public key, hex>"}`).
pub const fn founder_spec(id: ChainId) -> &'static str {
    match id {
        ChainId::Mainnet | ChainId::Testnet => GNB_SPEC,
        ChainId::ObenBlockMainnet | ChainId::ObenBlockTestnet => OBB_MAINNET_SPEC,
        ChainId::ObenBlockRegtest => OBB_REGTEST_SPEC,
    }
}

/// SHA3-256 of the key file of `id`: the `vesting_sha3` marker a data
/// directory records with its genesis ledger (`node/src/genesis_init.rs`).
pub fn spec_sha3(id: ChainId) -> [u8; 32] {
    Sha3_256::digest(founder_spec(id).as_bytes()).into()
}

/// Whether the key file of `id` still holds [`FOUNDER_KEY_PENDING`].
pub fn founder_key_pending(id: ChainId) -> bool {
    matches!(serde_json::from_str::<SpecFile>(founder_spec(id)), Ok(f) if f.founder.trim() == FOUNDER_KEY_PENDING)
}

/// The only beneficiary of a locked genesis output. (The enum is kept, with
/// its tag in the outpoint derivation, so a founder tranche keeps the
/// outpoint it had while a team role existed.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Founder,
}

impl Role {
    fn tag(self) -> u8 {
        match self {
            Role::Founder => b'F',
        }
    }
    pub fn allocation(self) -> u64 {
        match self {
            Role::Founder => FOUNDER_ALLOCATION_SAT,
        }
    }
}

/// One locked output of the genesis ledger.
#[derive(Debug, Clone)]
pub struct Tranche {
    pub role: Role,
    /// 1-based tranche number.
    pub k: u32,
    pub unlock_height: u64,
    pub policy: SpendPolicy,
    pub txid: [u8; 32],
    pub vout: u32,
    pub output: TxOutput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecFile {
    founder: String,
}

/// Parse a key file (`{"founder": hex}`) and check its key against
/// `key_hash`. Returns the founder public key. Refused: a file that is not
/// exactly that object (one that still names a team, for example), the
/// pending value, a key that is not a hybrid key, and a key that does not
/// hash to `key_hash`.
pub fn parse_spec(text: &str, key_hash: &[u8; 20]) -> Result<Vec<u8>, String> {
    let f: SpecFile = serde_json::from_str(text)
        .map_err(|e| format!("vesting spec is not configured or malformed: {}", e))?;
    if f.founder.trim() == FOUNDER_KEY_PENDING {
        return Err(format!(
            "the founder public key is not set (the key file holds {FOUNDER_KEY_PENDING}): print it from the \
             keystore of the key with hash {} with `gnb-cli --chain obenblock --mainnet pubkey <keystore.json>` and write it with \
             deploy/obenblock-launch/lib/apply_founder_key.py (docs/OBENBLOCK-GENESIS.md, \"Founder key\")",
            hex::encode(key_hash)
        ));
    }
    let key = hex::decode(f.founder.trim()).map_err(|_| "vesting spec: key is not hex".to_string())?;
    // The policy every tranche uses, validated once (a hybrid key).
    SpendPolicy::new(1, vec![key.clone()], 1, 0).map_err(|e| format!("founder key: {}", e))?;
    let got = &Sha3_256::digest(&key)[..20];
    if got != key_hash {
        return Err(format!(
            "the founder public key hashes to {}, not to the pinned key hash {}: it is not the founder key of this chain",
            hex::encode(got),
            hex::encode(key_hash)
        ));
    }
    Ok(key)
}

/// The locked outputs for a founder key: [`VESTING_TRANCHES`] tranches that
/// sum to exactly `FOUNDER_ALLOCATION_SAT` (equal tranches rounded down, the
/// remainder in the last one).
pub fn tranches(founder_key: &[u8]) -> Result<Vec<Tranche>, String> {
    let role = Role::Founder;
    let mut out = Vec::with_capacity(VESTING_TRANCHES as usize);
    for k in 1..=VESTING_TRANCHES {
        let unlock_height = vesting_unlock_height(k);
        let after = u32::try_from(unlock_height).map_err(|_| "unlock height exceeds u32")?;
        let policy = SpendPolicy::new(1, vec![founder_key.to_vec()], after, 0)
            .map_err(|e| format!("{:?} tranche {}: {}", role, k, e))?;
        let mut h = Sha3_256::new();
        h.update(DOMAIN);
        h.update([role.tag()]);
        h.update(k.to_le_bytes());
        h.update(policy.hash());
        let txid: [u8; 32] = h.finalize().into();
        let output = TxOutput {
            value: vesting_tranche_value(role.allocation(), k),
            script_pubkey: policy.script_pubkey(),
        };
        out.push(Tranche { role, k, unlock_height, policy, txid, vout: 0, output });
    }
    Ok(out)
}

/// The consensus locked outputs of `id`, from its embedded key file after
/// checking the key against the pinned key hash.
pub fn genesis_tranches_for(id: ChainId) -> Result<Vec<Tranche>, String> {
    tranches(&parse_spec(founder_spec(id), &founder_key_hash(id))?)
}

/// The consensus locked outputs of the node's chain
/// ([`genesis_tranches_for`] of `super::node_chain_id`).
pub fn genesis_tranches() -> Result<Vec<Tranche>, String> {
    genesis_tranches_for(super::node_chain_id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{Address, AddressFamily};
    use crate::core::tokenomics::{vesting_unlock_height, SAT_PER_GNB};

    /// Every chain id, and the ones whose founder key is set in this tree.
    const ALL: [ChainId; 4] = [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest];

    fn spec_json(founder: &[u8]) -> String {
        serde_json::json!({ "founder": hex::encode(founder) }).to_string()
    }

    fn key_hash(key: &[u8]) -> [u8; 20] {
        Sha3_256::digest(key)[..20].try_into().unwrap()
    }

    /// The keys of the ledger of 2026-10-25, which no ObenBlock output may
    /// name: SHA3-256 of the former founder key and of the three team keys
    /// (`tests/vectors/vesting-former-20261025.json`).
    const FORMER_KEY_SHA3: [&str; 4] = [
        "52273b58c1032291d562f582c413bbf05efabcdd12d6fbe7507e3156a1fd841c",
        "6c1b12f32c9e2ec9ea195682144e279cfb6f9631e38c90d6b9d74f5c3607845b",
        "622d1aef746e4664929fca2e0344a64e5caed85a624606728177747c1ad9370f",
        "0fa8027ddac86eef270ccd5a8e47655fe82054540ba3bc06ea61c0900c6496c0",
    ];

    #[test]
    fn the_mainnet_founder_key_is_the_owner_address() {
        // The address as the owner gave it (Bloch form): the code checks its
        // checksum, and its hash is the pinned constant.
        let bloch = "bloch1qe986db5149cff7499b282a048272a09aff0af4ff84242073";
        let a = Address::parse_in(bloch, AddressFamily::ObenBlock).expect("checksum");
        assert_eq!(a.hash(), &OBB_MAINNET_FOUNDER_KEY_HASH);
        assert_eq!(a.to_string_in(AddressFamily::ObenBlock), "obb1qe986db5149cff7499b282a048272a09aff0af4ff84242073");
        assert!(Address::parse_in("bloch1qe986db5149cff7499b282a048272a09aff0af4ff84242074", AddressFamily::ObenBlock).is_err());
        assert_eq!(founder_key_hash(ChainId::ObenBlockMainnet), OBB_MAINNET_FOUNDER_KEY_HASH);
        // It is neither the former founder key nor the regtest test key.
        assert_ne!(OBB_MAINNET_FOUNDER_KEY_HASH, GNB_FOUNDER_KEY_HASH);
        assert_ne!(OBB_MAINNET_FOUNDER_KEY_HASH, OBB_REGTEST_FOUNDER_KEY_HASH);
    }

    #[test]
    fn mainnet_is_pending_until_the_owner_key_is_set() {
        let id = ChainId::ObenBlockMainnet;
        if founder_key_pending(id) {
            let why = genesis_tranches_for(id).unwrap_err();
            assert!(why.contains(FOUNDER_KEY_PENDING) && why.contains("gnb-cli --chain obenblock --mainnet pubkey <keystore.json>")
                    && why.contains("e986db5149cff7499b282a048272a09aff0af4ff") && why.contains("apply_founder_key.py"),
                    "{why}");
        } else {
            // Set: it is the owner's key and nothing else.
            let t = genesis_tranches_for(id).expect("the key hashes to the pinned hash");
            assert!(t.iter().all(|x| key_hash(&x.policy.pubkeys[0]) == OBB_MAINNET_FOUNDER_KEY_HASH));
        }
        // A key that is not the owner's is refused whatever the file says:
        // the regtest key and the former founder key do not hash to it.
        for other in [ChainId::ObenBlockRegtest, ChainId::Mainnet] {
            let why = parse_spec(founder_spec(other), &OBB_MAINNET_FOUNDER_KEY_HASH).unwrap_err();
            assert!(why.contains("not to the pinned key hash e986db5149cff7499b282a048272a09aff0af4ff"), "{why}");
        }
        // Only the two networks whose key is known are never pending.
        assert!(!founder_key_pending(ChainId::ObenBlockRegtest) && !founder_key_pending(ChainId::Mainnet));
    }

    /// Since 2026-12-22 the mainnet key file holds the owner's public key
    /// (written with the launch kit's `founder-key` step from the key the
    /// owner's own transfer on the Bloch L1 published): the ledger builds,
    /// from that key and no other. What a pending file is told stays as it
    /// was, read from the rule itself now that no network's file is pending.
    #[test]
    fn the_mainnet_founder_key_is_set() {
        let id = ChainId::ObenBlockMainnet;
        assert!(!founder_key_pending(id), "the mainnet founder public key is set");
        let key = parse_spec(founder_spec(id), &OBB_MAINNET_FOUNDER_KEY_HASH).expect("the key file holds the founder key");
        // The raw hybrid key of a wallet from before the suite envelope:
        // ML-DSA-65 (1,952 bytes) then Falcon-1024 (1,793 bytes).
        assert_eq!(key.len(), 1_952 + 1_793);
        assert_eq!(key_hash(&key), OBB_MAINNET_FOUNDER_KEY_HASH);
        assert_eq!(hex::encode(Sha3_256::digest(&key)), "e986db5149cff7499b282a048272a09aff0af4ff40179cf4d9c1a6899987dbd5");
        let t = genesis_tranches_for(id).expect("the mainnet ledger builds");
        assert_eq!(t.len(), VESTING_TRANCHES as usize);
        assert!(t.iter().all(|x| x.policy.pubkeys == vec![key.clone()] && x.policy.threshold == 1));
        assert_eq!(t.iter().map(|x| x.output.value).sum::<u64>(), FOUNDER_ALLOCATION_SAT);
        assert_eq!(FOUNDER_ALLOCATION_SAT, 100_000 * SAT_PER_GNB);
        // The file is the canonical form the kit writes: one key, lower-case
        // hex, nothing else.
        assert_eq!(founder_spec(id), format!("{{\n  \"founder\": \"{}\"\n}}\n", hex::encode(&key)));
        // Every network has its key now.
        for id in ALL {
            assert!(!founder_key_pending(id), "{id:?}");
        }
        // A pending file is still refused, and still told what to do.
        let why = parse_spec(&format!(r#"{{"founder":"{FOUNDER_KEY_PENDING}"}}"#), &OBB_MAINNET_FOUNDER_KEY_HASH).unwrap_err();
        assert!(why.contains(FOUNDER_KEY_PENDING) && why.contains("gnb-cli --chain obenblock --mainnet pubkey <keystore.json>")
                && why.contains("e986db5149cff7499b282a048272a09aff0af4ff") && why.contains("apply_founder_key.py"),
                "{why}");
    }

    #[test]
    fn the_regtest_founder_key_is_the_public_test_key() {
        let (pk, _sk) = crate::crypto::generate_keypair_from_seed(OBB_REGTEST_FOUNDER_TEST_SEED).unwrap();
        let spec = parse_spec(founder_spec(ChainId::ObenBlockRegtest), &OBB_REGTEST_FOUNDER_KEY_HASH)
            .unwrap_or_else(|e| panic!("{e}\nderived key: {}\nderived key hash: {}", hex::encode(&pk), hex::encode(key_hash(&pk))));
        assert_eq!(hex::encode(&spec), hex::encode(&pk), "genesis/vesting-regtest.json holds the derived key");
        assert_eq!(key_hash(&pk), OBB_REGTEST_FOUNDER_KEY_HASH);
        assert_eq!(founder_key_hash(ChainId::ObenBlockRegtest), OBB_REGTEST_FOUNDER_KEY_HASH);
    }

    #[test]
    fn gnb_keeps_its_founder_key() {
        for id in [ChainId::Mainnet, ChainId::Testnet] {
            let key = parse_spec(founder_spec(id), &founder_key_hash(id)).unwrap();
            assert_eq!(key_hash(&key), GNB_FOUNDER_KEY_HASH);
            assert_eq!(hex::encode(Sha3_256::digest(&key)), FORMER_KEY_SHA3[0]);
        }
    }

    /// The tranches of every chain whose key is set: 36 outputs that sum to
    /// exactly 100,000 OBB, the remainder in the last one, each locked to
    /// its height by a 1-of-1 policy over the chain's founder key.
    #[test]
    fn tranches_lock_every_unit_of_the_founder_allocation() {
        assert_eq!(FOUNDER_ALLOCATION_SAT, 100_000 * SAT_PER_GNB);
        assert_eq!(FOUNDER_ALLOCATION_SAT, 10_000_000_000_000);
        for id in ALL {
            if founder_key_pending(id) {
                continue;
            }
            let t = genesis_tranches_for(id).unwrap();
            assert_eq!(t.len(), 36, "{id:?}");
            assert_eq!(t.iter().map(|x| x.output.value as u128).sum::<u128>(), 10_000_000_000_000u128, "{id:?}");
            for x in &t {
                assert_eq!(x.role, Role::Founder);
                assert_eq!(x.output.value, if x.k == 36 { 277_777_777_805 } else { 277_777_777_777 });
                assert_eq!(x.unlock_height, vesting_unlock_height(x.k));
                assert_eq!(x.unlock_height, 1_051_200 + x.k as u64 * 87_600, "1-year cliff, then monthly");
                assert_eq!(x.policy.after as u64, x.unlock_height, "locked until its height");
                assert_eq!(x.policy.older, 0);
                assert!(x.unlock_height > 1_051_200, "nothing unlocks in the first year");
                assert_eq!((x.policy.threshold, x.policy.pubkeys.len()), (1, 1), "one key, alone");
                assert_eq!(key_hash(&x.policy.pubkeys[0]), founder_key_hash(id));
                assert_eq!(x.output.script_pubkey, x.policy.script_pubkey());
                assert_eq!(x.vout, 0);
            }
            assert_eq!(t.last().unwrap().unlock_height, 4_204_800, "the last tranche unlocks after four years");
            let mut ids: Vec<_> = t.iter().map(|x| x.txid).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), 36, "outpoints are distinct");
            let mut scripts: Vec<_> = t.iter().map(|x| x.output.script_pubkey.clone()).collect();
            scripts.sort();
            scripts.dedup();
            assert_eq!(scripts.len(), 36, "each tranche has its own script (its own timelock)");
        }
    }

    /// No ObenBlock tranche names a key of the former ledger (the separate
    /// founder key, the three team keys), and the former founder's policy
    /// with a tranche's own timelock is a different output.
    #[test]
    fn no_obenblock_tranche_names_a_former_key() {
        let former_founder = parse_spec(founder_spec(ChainId::Mainnet), &GNB_FOUNDER_KEY_HASH).unwrap();
        for id in [ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest] {
            if founder_key_pending(id) {
                // Pending: no tranche exists at all, and the former key is
                // not what the pinned hash names.
                assert_ne!(key_hash(&former_founder), founder_key_hash(id));
                continue;
            }
            for x in genesis_tranches_for(id).unwrap() {
                for k in &x.policy.pubkeys {
                    assert!(!FORMER_KEY_SHA3.contains(&hex::encode(Sha3_256::digest(k)).as_str()), "{id:?} tranche {}", x.k);
                }
                let former = SpendPolicy::new(1, vec![former_founder.clone()], x.policy.after, 0).unwrap();
                assert_ne!(former.script_pubkey(), x.output.script_pubkey);
            }
        }
        assert!(!FORMER_KEY_SHA3.contains(&hex::encode(Sha3_256::digest(
            crate::crypto::generate_keypair_from_seed(OBB_REGTEST_FOUNDER_TEST_SEED).unwrap().0)).as_str()));
    }

    #[test]
    fn malformed_or_unsafe_specs_are_refused() {
        let founder = crate::crypto::generate_keypair().0;
        let h = key_hash(&founder);
        assert_eq!(parse_spec(&spec_json(&founder), &h), Ok(founder.clone()));
        assert!(parse_spec(r#"{"status":"pending"}"#, &h).is_err());
        assert!(parse_spec(&format!(r#"{{"founder":"{FOUNDER_KEY_PENDING}"}}"#), &h).unwrap_err().contains("not set"));
        // The former format (a team section) is not a key file any more.
        let with_team = serde_json::json!({
            "founder": hex::encode(&founder),
            "team": { "threshold": 2, "pubkeys": [hex::encode(crate::crypto::generate_keypair().0)] },
        }).to_string();
        assert!(parse_spec(&with_team, &h).unwrap_err().contains("malformed"));
        assert!(parse_spec(r#"{"founder":"zz"}"#, &h).unwrap_err().contains("not hex"));
        let mut short = founder.clone();
        short.truncate(100);
        assert!(parse_spec(&spec_json(&short), &key_hash(&short)).unwrap_err().contains("founder key"), "not a hybrid key");
        // The right format and a valid key, but not the pinned one.
        let other = crate::crypto::generate_keypair().0;
        assert!(parse_spec(&spec_json(&other), &h).unwrap_err().contains("not to the pinned key hash"));
    }

    /// The genesis text of an ObenBlock network states the founder key hash
    /// of that network (the text is in the genesis block id).
    #[test]
    fn genesis_texts_commit_to_the_founder_key() {
        use crate::core::genesis::{OBB_MAINNET_GENESIS_TEXT, OBB_REGTEST_GENESIS_TEXT};
        assert!(OBB_MAINNET_GENESIS_TEXT.contains(&format!("key hash {}", hex::encode(OBB_MAINNET_FOUNDER_KEY_HASH))),
                "re-mine the genesis after changing the founder key");
        assert!(OBB_REGTEST_GENESIS_TEXT.contains(&format!("key hash {}", hex::encode(OBB_REGTEST_FOUNDER_KEY_HASH))));
        assert!(!OBB_REGTEST_GENESIS_TEXT.contains(&hex::encode(OBB_MAINNET_FOUNDER_KEY_HASH)));
    }

    #[test]
    fn a_pending_key_blocks_the_genesis_ledger() {
        for id in ALL {
            assert_eq!(genesis_tranches_for(id).is_err(), founder_key_pending(id), "{id:?}");
        }
    }
}
