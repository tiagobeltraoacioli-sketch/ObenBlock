//! The genesis block of each chain, and the rules ObenBlock applies from it
//! (docs/DESIGN-obenblock.md §3).
//!
//! GnB keeps its genesis (`super::genesis_block`, the constants
//! `super::GENESIS_*`), shared by its mainnet and testnet. ObenBlock has one
//! genesis per network, built here ([`chain_genesis`]):
//!
//! * **Header**: SHA-256d proof of work over the 80-byte header
//!   (`super::pow_scheme`), version [`OBB_BLOCK_VERSION`] (BIP 320 bits may
//!   be rolled), no parents, a `u32` timestamp and nonce. The header `bits`
//!   are the network's pow limit ([`OBB_POW_LIMIT_BITS`], Bitcoin's
//!   difficulty 1; regtest [`OBB_REGTEST_POW_LIMIT_BITS`]), so the genesis is
//!   mined on a CPU in minutes. The ASERT anchor is the genesis block (its
//!   height and timestamp) with the launch bits [`OBB_LAUNCH_BITS`] (the
//!   hash rate measured on the launch hosts, §4.2; regtest: the pow limit),
//!   so block 1 is already expected at the launch difficulty
//!   (`Sha256dParams::asert_anchor`).
//! * **Coinbase**: one input whose `script_sig` is the 80-byte coinbase
//!   commitment of height 0 (`block_rules::coinbase_commitment` with the
//!   ObenBlock body commitment, `pow_scheme::obb_body_commitment`, as every
//!   later ObenBlock coinbase starts) followed by the genesis text, which
//!   commits to the Bloch Genesis-3 snapshot (`carryover::CARRYOVER_SNAPSHOT_SHA3`),
//!   the conversion, the founder allocation and the key hash of the founder
//!   key (`vesting::founder_key_hash`), the mined allocation and the cap. One
//!   output of 0 to an unspendable all-zero script: the first mined subsidy
//!   is at height 1.
//! * **Header root**: Bitcoin's transaction root, as for every ObenBlock
//!   block (`pow_scheme::bitcoin_merkle_root`): with one transaction, the
//!   coinbase txid. The empty shielded and PoWit sections (with the exits
//!   list: liveness applies from height 0) are committed by the coinbase
//!   commitment's body commitment.
//! * **Ledger** (owner decision, 2026-12-22): the Bloch Genesis-3 snapshot
//!   under the fixed conversion
//!   `floor(v × CARRYOVER_ALLOCATION_SAT / CARRYOVER_SOURCE_TOTAL_SAT)` to the
//!   snapshot's own 20-byte key hashes (`carryover::verify_and_convert`),
//!   180,000 OBB (18% of the 1M cap), and the locked founder tranches
//!   (`vesting::genesis_tranches`), 100,000 OBB (10%) on the founder key of
//!   the network. 720,000 OBB (72%) are mined. There is no team allocation.
//!   The node writes the ledger with the code it uses for GnB. Nothing mined
//!   or moved on GnB exists on ObenBlock.
//!
//! The executable reference is `reference/obb_genesis.py`; it recomputes
//! every field from the constants, and `reference/obb_genesis_vectors.json`
//! pins them (`crates/gnb-crypto/tests/obb_genesis_vectors.rs`).
//!
//! # Mainnet launch (owner decision: mined at launch)
//!
//! Everything of the mainnet genesis is fixed except its timestamp, the BIP
//! 320 version bits the search rolls, and its nonce. Until the launch they are
//! the placeholders below ([`OBB_MAINNET_GENESIS_TIMESTAMP`] = 0) and a node
//! refuses to start ObenBlock mainnet ([`launch_refusal`]). At launch, run
//! [`OBB_MAINNET_GENESIS_MINE_COMMAND`] and follow
//! `docs/OBENBLOCK-GENESIS.md`.
//!
//! # Rules from height 0
//!
//! None of GnB's legacy regimes is reachable on ObenBlock:
//!
//! * both hardening activations at height 0 (`activation`; v3 transactions,
//!   sighash v3, canonical witnesses, PF-4, the conservative suite 0x0003,
//!   the H2 PoWit rules);
//! * PoWit from height 0 (`super::powit_height`, which ignores the test
//!   override on ObenBlock); the witness set is empty for the first two
//!   epochs;
//! * SHA-256d proof of work, bound to the chain id
//!   (`super::set_node_chain_id`, [`pow_scheme_for`]; a process that only
//!   selected the ObenBlock chain falls back to it too);
//! * every block's witnesses are committed (the coinbase commitment) from
//!   height 0 ([`witness_commitment_height`]);
//! * the subsidy ramps up over the first `SLOW_START_BLOCKS` blocks
//!   (`tokenomics::block_subsidy_sat`, §4.2 "slow start");
//! * minimum chain work 0 and no assumed-valid block at launch
//!   ([`OBB_MIN_CHAIN_WORK`]; the node's defaults).

use super::chain::Chain;
use super::pow_scheme::{PowScheme, Sha256dParams, OBB_BLOCK_VERSION, OBB_POW_LIMIT_BITS, OBB_REGTEST_POW_LIMIT_BITS};
#[allow(unused_imports)] // rustdoc links
use super::pow_scheme::OBB_LAUNCH_BITS;
use super::{block_rules, pow_scheme, Block, BlockHeader, ChainId, MerkleRoot, Transaction, TxInput, TxOutput};

// ── ObenBlock genesis constants ─────────────────────────────────────────────

/// The genesis text of a network: its name and the key hash of its founder
/// key (`vesting::founder_key_hash`; a literal here, compared with the
/// constant by the tests). States the whole ledger: the cap, the carry-over
/// snapshot (`carryover::CARRYOVER_SNAPSHOT_SHA3`) and its conversion, the
/// locked founder allocation with its key, and the mined allocation
/// ([`ledger_statements`] derives each statement from the consensus
/// constants and a node checks them at start-up).
macro_rules! obb_genesis_text {
    ($network:literal, $founder_key_hash:literal) => {
        concat!(
            "ObenBlock ", $network, " genesis: SHA-256d proof of work, PoWit finality, every rule from height 0, \
1M OBB cap. Carryover Bloch G3 terminal snapshot sha3 3d67246e94881a17d302b464f79fee55886d8068794e76fed43081117fbe308d \
3810744000 BLCH -> 180000 OBB, to the key hashes of the snapshot. \
Founder 100000 OBB locked, 1y cliff + 36 monthly, key hash ", $founder_key_hash, ". \
Mined 720000 OBB. No other allocation."
        )
    };
}

/// Genesis text of ObenBlock mainnet (after the 80-byte coinbase commitment).
pub const OBB_MAINNET_GENESIS_TEXT: &str = obb_genesis_text!("mainnet", "e986db5149cff7499b282a048272a09aff0af4ff");
/// Genesis text of ObenBlock regtest.
pub const OBB_REGTEST_GENESIS_TEXT: &str = obb_genesis_text!("regtest", "874a0e204b16987f57735de89cdf3b183a4e61b9");
/// Genesis text of the ObenBlock public test network: the ledger statements
/// of mainnet (the same construction on the same keys) under the name
/// "testnet", so its genesis id is its own.
pub const OBB_TESTNET_GENESIS_TEXT: &str = obb_genesis_text!("testnet", "e986db5149cff7499b282a048272a09aff0af4ff");

// History: a mainnet genesis was mined and launched on 2026-10-25 (timestamp
// 1792968604, version 0x20002000, nonce 3658528418, block id
// 000000004baf19fe8f8ece82d6d3bcd203aafd7afc4adb21acb21becbbb8437b in display
// order). That chain was stopped on 2026-10-26 at height 3. The relaunch
// (owner decision, 2026-12-22) starts from a new genesis, so these constants
// are the placeholder again and that block id belongs to no network.
//
// LAUNCH PLACEHOLDER (owner decision, docs/DESIGN-obenblock.md §3: the
// mainnet genesis is mined at launch). The three values below and
// `OBB_MAINNET_GENESIS_HASH` are produced by
// `OBB_MAINNET_GENESIS_MINE_COMMAND` with the launch timestamp; until then
// the timestamp is 0 and a node refuses to start ObenBlock mainnet.
/// Unix time of the ObenBlock mainnet genesis (also the ASERT anchor time).
/// **0 = not launched (placeholder).**
pub const OBB_MAINNET_GENESIS_TIMESTAMP: u64 = 0;
/// Header version of the mainnet genesis: [`OBB_BLOCK_VERSION`] plus the
/// BIP 320 bits the genesis search rolled. **Placeholder until launch.**
pub const OBB_MAINNET_GENESIS_VERSION: u32 = OBB_BLOCK_VERSION;
/// Nonce of the mainnet genesis. **Placeholder until launch.**
pub const OBB_MAINNET_GENESIS_NONCE: u64 = 0;
/// Block id of the mainnet genesis. **All zero = not launched (placeholder).**
pub const OBB_MAINNET_GENESIS_HASH: [u8; 32] = [0u8; 32];
/// Header bits of the mainnet genesis: the pow limit (difficulty 1).
pub const OBB_MAINNET_GENESIS_BITS: u32 = OBB_POW_LIMIT_BITS;

/// Unix time of the ObenBlock regtest genesis: 2026-10-18 00:00:00 UTC.
pub const OBB_REGTEST_GENESIS_TIMESTAMP: u64 = 1_792_281_600;
/// Header version of the regtest genesis.
pub const OBB_REGTEST_GENESIS_VERSION: u32 = OBB_BLOCK_VERSION;
/// Nonce of the regtest genesis: the smallest nonce that meets the regtest
/// target, what `gnb-mine-genesis --chain obenblock --regtest --threads 1`
/// finds. Re-mined on 2026-12-22 with the genesis text (the ledger split
/// and the regtest founder key hash); the genesis before it had nonce 0 and
/// the id 08d99125...65e8d4c6.
pub const OBB_REGTEST_GENESIS_NONCE: u64 = 4;
/// Block id of the regtest genesis (raw SHA-256d digest;
/// 5836da6a5f6315284212ed75c3776c7d4f57c527b99b8d4c685daf809289b5d4 in
/// Bitcoin's display order).
pub const OBB_REGTEST_GENESIS_HASH: [u8; 32] = [
    0xd4, 0xb5, 0x89, 0x92, 0x80, 0xaf, 0x5d, 0x68,
    0x4c, 0x8d, 0x9b, 0xb9, 0x27, 0xc5, 0x57, 0x4f,
    0x7d, 0x6c, 0x77, 0xc3, 0x75, 0xed, 0x12, 0x42,
    0x28, 0x15, 0x63, 0x5f, 0x6a, 0xda, 0x36, 0x58,
];
/// Header bits of the regtest genesis: the regtest pow limit.
pub const OBB_REGTEST_GENESIS_BITS: u32 = OBB_REGTEST_POW_LIMIT_BITS;

// TEST NETWORK GENESIS PLACEHOLDER. The genesis of the public test network
// is not mined yet: its launch bits wait for a bench on a host
// (`pow_scheme::OBB_TESTNET_LAUNCH_BITS`) and its text may still gain a
// commitment. The three values below and `OBB_TESTNET_GENESIS_HASH` are
// produced by `OBB_TESTNET_GENESIS_MINE_COMMAND` with the launch timestamp;
// until then the timestamp is 0 and a node refuses to start the network.
/// Unix time of the ObenBlock testnet genesis (also its ASERT anchor time).
/// **0 = not launched (placeholder).**
pub const OBB_TESTNET_GENESIS_TIMESTAMP: u64 = 0;
/// Header version of the testnet genesis: [`OBB_BLOCK_VERSION`] plus the
/// BIP 320 bits the genesis search rolled. **Placeholder until launch.**
pub const OBB_TESTNET_GENESIS_VERSION: u32 = OBB_BLOCK_VERSION;
/// Nonce of the testnet genesis. **Placeholder until launch.**
pub const OBB_TESTNET_GENESIS_NONCE: u64 = 0;
/// Block id of the testnet genesis. **All zero = not launched (placeholder).**
pub const OBB_TESTNET_GENESIS_HASH: [u8; 32] = [0u8; 32];
/// Header bits of the testnet genesis: the pow limit (difficulty 1), as on
/// mainnet; block 1 is at the network's launch bits.
pub const OBB_TESTNET_GENESIS_BITS: u32 = OBB_POW_LIMIT_BITS;

/// The command that mines the testnet genesis at its launch.
pub const OBB_TESTNET_GENESIS_MINE_COMMAND: &str =
    "cargo run --release -p gnb --bin gnb-mine-genesis -- --chain obenblock --testnet --timestamp <launch unix time>";

/// The command that mines the mainnet genesis at launch (replace the
/// timestamp with the launch time, `date -u +%s`); it prints the constants
/// above to paste. `docs/OBENBLOCK-GENESIS.md` has the whole procedure.
pub const OBB_MAINNET_GENESIS_MINE_COMMAND: &str =
    "cargo run --release -p gnb --bin gnb-mine-genesis -- --chain obenblock --timestamp <launch unix time>";

/// Minimum chain work of ObenBlock mainnet at launch: 0, with no release
/// finality checkpoint and no assumed-valid block (§3). Each release sets
/// them from independent nodes (`tools/release/min_chain_work.py`); the node
/// default is `ingress::OBENBLOCK_MINIMUM_CHAIN_WORK`, which must equal it.
pub const OBB_MIN_CHAIN_WORK: u128 = 0;

// ── Per-chain genesis ───────────────────────────────────────────────────────

/// The constants that fix a chain's genesis block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainGenesis {
    pub chain_id: ChainId,
    /// Coinbase text (after the 80-byte commitment on ObenBlock).
    pub text: &'static str,
    pub version: u32,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
    /// `block_hash()` of the genesis; all zero while it is a placeholder.
    pub expected_hash: [u8; 32],
}

/// The genesis constants of the network `id`. GnB mainnet and testnet share
/// one genesis (`super::genesis_block`).
pub const fn chain_genesis(id: ChainId) -> ChainGenesis {
    match id {
        ChainId::Mainnet | ChainId::Testnet => ChainGenesis {
            chain_id: id,
            text: super::GENESIS_COINBASE_TEXT,
            version: 1,
            timestamp: super::GENESIS_TIMESTAMP,
            bits: super::GENESIS_BITS,
            nonce: super::GENESIS_NONCE,
            expected_hash: super::GENESIS_EXPECTED_HASH,
        },
        ChainId::ObenBlockMainnet => ChainGenesis {
            chain_id: id,
            text: OBB_MAINNET_GENESIS_TEXT,
            version: OBB_MAINNET_GENESIS_VERSION,
            timestamp: OBB_MAINNET_GENESIS_TIMESTAMP,
            bits: OBB_MAINNET_GENESIS_BITS,
            nonce: OBB_MAINNET_GENESIS_NONCE,
            expected_hash: OBB_MAINNET_GENESIS_HASH,
        },
        ChainId::ObenBlockRegtest => ChainGenesis {
            chain_id: id,
            text: OBB_REGTEST_GENESIS_TEXT,
            version: OBB_REGTEST_GENESIS_VERSION,
            timestamp: OBB_REGTEST_GENESIS_TIMESTAMP,
            bits: OBB_REGTEST_GENESIS_BITS,
            nonce: OBB_REGTEST_GENESIS_NONCE,
            expected_hash: OBB_REGTEST_GENESIS_HASH,
        },
        ChainId::ObenBlockTestnet => ChainGenesis {
            chain_id: id,
            text: OBB_TESTNET_GENESIS_TEXT,
            version: OBB_TESTNET_GENESIS_VERSION,
            timestamp: OBB_TESTNET_GENESIS_TIMESTAMP,
            bits: OBB_TESTNET_GENESIS_BITS,
            nonce: OBB_TESTNET_GENESIS_NONCE,
            expected_hash: OBB_TESTNET_GENESIS_HASH,
        },
    }
}

impl ChainGenesis {
    /// Whether the constants are still the launch placeholder (ObenBlock
    /// mainnet or testnet before it is mined).
    pub const fn is_placeholder(&self) -> bool {
        self.timestamp == 0
    }

    /// The genesis block these constants describe.
    pub fn block(&self) -> Block {
        self.block_with(self.version, self.timestamp, self.nonce)
    }

    /// The genesis block with another version, timestamp and nonce (the
    /// mining tool's search space; the text and bits stay).
    pub fn block_with(&self, version: u32, timestamp: u64, nonce: u64) -> Block {
        match self.chain_id.chain() {
            Chain::Gnb => super::create_genesis_block_with(timestamp, self.bits, nonce),
            Chain::ObenBlock => obenblock_genesis_block(self.text, version, timestamp, self.bits, nonce),
        }
    }
}

/// The ObenBlock genesis coinbase for `text`: the 80-byte commitment of
/// height 0 (no parents; the body commitment of a coinbase-only block with
/// empty shielded and PoWit sections), then the text; one output of 0 to an
/// all-zero script.
pub fn obenblock_genesis_coinbase(text: &str) -> Transaction {
    let mut cb = Transaction {
        version: 1,
        inputs: vec![TxInput {
            prev_txid: [0u8; 32],
            prev_index: u32::MAX,
            script_sig: Vec::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput { value: 0, script_pubkey: vec![0u8; 20] }],
        locktime: 0,
    };
    // The witness root counts the coinbase as all-zero, so it does not
    // depend on the script_sig it is written into.
    let commitment = block_rules::coinbase_commitment(0, &[], &obenblock_genesis_body_commitment(&cb));
    cb.inputs[0].script_sig = block_rules::coinbase_script_sig(&commitment, text.as_bytes());
    cb
}

// The genesis root includes the liveness exits section (height 0).
const _: () = assert!(super::liveness::OBENBLOCK_LIVENESS_ACTIVATION_HEIGHT == 0, "the genesis root assumes it");

/// The body commitment of an ObenBlock genesis with coinbase `cb`
/// (`pow_scheme::obb_body_commitment` of the genesis): its witness root, the
/// empty shielded section and the empty PoWit section in the ObenBlock body
/// format (exits list and PoCI on both ObenBlock networks from height 0; an
/// empty section is the same bytes in every format). Computed
/// without the process-wide heights so tools and other chains' processes
/// get it too; equal to the node's value in a process running ObenBlock
/// (`tests/obb_genesis_regtest.rs`).
pub fn obenblock_genesis_body_commitment(cb: &Transaction) -> MerkleRoot {
    let shell = genesis_shell(cb);
    pow_scheme::obb_body_commitment_parts(
        &block_rules::witness_root(&shell.transactions), &shell.shielded_root(),
        &shell.powit.root_for(super::powit::BodyFormat { exits: true, poci: true }))
}

/// The header Merkle root of an ObenBlock genesis with coinbase `cb`:
/// Bitcoin's root over the one txid, which is that txid.
pub fn obenblock_genesis_merkle_root(cb: &Transaction) -> MerkleRoot {
    pow_scheme::bitcoin_merkle_root(&[cb.txid()]).0
}

fn genesis_shell(cb: &Transaction) -> Block {
    Block {
        header: BlockHeader { version: 0, parents: vec![], merkle_root: MerkleRoot::ZERO, timestamp: 0, bits: 0, nonce: 0 },
        transactions: vec![cb.clone()],
        blue_score: 0,
        height: 0,
        shielded_transactions: Vec::new(),
        powit: Default::default(),
    }
}

/// An ObenBlock genesis block (see the module documentation).
pub fn obenblock_genesis_block(text: &str, version: u32, timestamp: u64, bits: u32, nonce: u64) -> Block {
    let cb = obenblock_genesis_coinbase(text);
    Block {
        header: BlockHeader {
            version,
            parents: vec![],
            merkle_root: obenblock_genesis_merkle_root(&cb),
            timestamp,
            bits,
            nonce,
        },
        transactions: vec![cb],
        blue_score: 0,
        height: 0,
        shielded_transactions: Vec::new(),
        powit: Default::default(),
    }
}

// ── Chain rules bound to the genesis ────────────────────────────────────────

/// The proof-of-work scheme of the network `id`: GnB-SMH for GnB, SHA-256d
/// anchored at the network's genesis for ObenBlock (ASERT anchor bits: the
/// launch bits of the network on mainnet and on the test network, the pow
/// limit on regtest).
pub const fn pow_scheme_for(id: ChainId) -> PowScheme {
    match id {
        ChainId::Mainnet | ChainId::Testnet => PowScheme::GnbSmh,
        ChainId::ObenBlockMainnet => PowScheme::Sha256d(Sha256dParams::obenblock_mainnet(OBB_MAINNET_GENESIS_TIMESTAMP)),
        ChainId::ObenBlockRegtest => PowScheme::Sha256d(Sha256dParams::obenblock_regtest(OBB_REGTEST_GENESIS_TIMESTAMP)),
        ChainId::ObenBlockTestnet => PowScheme::Sha256d(Sha256dParams::obenblock_testnet(OBB_TESTNET_GENESIS_TIMESTAMP)),
    }
}

/// Bind the proof-of-work scheme of an ObenBlock network to the process
/// (`super::set_node_chain_id`): `Err` when another scheme was set first.
/// GnB networks bind nothing (their scheme is the default).
pub(super) fn bind_pow_scheme(id: ChainId) -> Result<(), PowScheme> {
    match id.chain() {
        Chain::Gnb => Ok(()),
        Chain::ObenBlock => super::pow_scheme::set_node_pow_scheme(pow_scheme_for(id)),
    }
}

/// Why a node must not start on `id` with this binary's constants: the
/// genesis of the network (ObenBlock mainnet, ObenBlock testnet) is still
/// the launch placeholder, or the founder public key of its genesis ledger
/// is still pending (`vesting::founder_key_pending`), or both. `None` for
/// every network whose genesis and founder key are fixed.
pub fn launch_refusal(id: ChainId) -> Option<String> {
    let founder_key = super::vesting::founder_key_pending(id).then(|| format!(
        "the founder public key of the {} genesis ledger is not set (the key file holds {}): print it with \
         `gnb-cli --chain obenblock --mainnet pubkey <keystore.json>` and write it with deploy/obenblock-launch/lib/apply_founder_key.py \
         (docs/OBENBLOCK-GENESIS.md, \"Founder key\")",
        id.params().network_name, super::vesting::FOUNDER_KEY_PENDING,
    ));
    let g = chain_genesis(id);
    if !g.is_placeholder() && g.expected_hash != [0u8; 32] {
        return founder_key;
    }
    Some(format!(
        "the {} genesis is not mined yet (launch placeholder in crates/gnb-crypto/src/core/genesis.rs). \
         Mine it at launch with `{}` and paste the printed constants (docs/OBENBLOCK-GENESIS.md); \
         use --regtest for local development{}",
        id.params().network_name, genesis_mine_command(id),
        founder_key.map(|w| format!(". Before that: {w}")).unwrap_or_default(),
    ))
}

/// What the genesis text of `id` must state for this binary's ledger, each
/// statement derived here from the consensus constants: the hex of the
/// carry-over snapshot hash (`carryover::CARRYOVER_SNAPSHOT_SHA3`), the
/// conversion, the locked founder allocation, the key hash of the founder
/// key (`vesting::founder_key_hash`), the mined allocation and the cap.
/// Pairs of (what it is, the exact substring).
pub fn ledger_statements(id: ChainId) -> [(&'static str, String); 6] {
    use super::tokenomics::{CARRYOVER_ALLOCATION_SAT, FOUNDER_ALLOCATION_SAT, MINING_ALLOCATION_SAT, SAT_PER_GNB};
    let unit = match id.chain() {
        Chain::Gnb => "GNB",
        Chain::ObenBlock => "OBB",
    };
    [
        ("carry-over snapshot hash", hex::encode(super::carryover::CARRYOVER_SNAPSHOT_SHA3)),
        ("carry-over conversion", format!("{} BLCH -> {} {unit}", super::carryover::CARRYOVER_SOURCE_TOTAL_SAT / SAT_PER_GNB,
                                          CARRYOVER_ALLOCATION_SAT / SAT_PER_GNB)),
        ("founder allocation", format!("Founder {} {unit} locked", FOUNDER_ALLOCATION_SAT / SAT_PER_GNB)),
        ("founder key hash", format!("key hash {}", hex::encode(super::vesting::founder_key_hash(id)))),
        ("mined allocation", format!("Mined {} {unit}", MINING_ALLOCATION_SAT / SAT_PER_GNB)),
        ("supply cap", format!("{}M {unit} cap", cap_in_millions())),
    ]
}

/// `MAX_SUPPLY_SAT` in millions of coins, as a genesis text writes it
/// ("1" for 1,000,000, "12.5" for 12,500,000).
fn cap_in_millions() -> String {
    let coins = super::tokenomics::MAX_SUPPLY_SAT / super::tokenomics::SAT_PER_GNB;
    let (whole, rest) = (coins / 1_000_000, coins % 1_000_000);
    if rest == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{}", format!("{rest:06}").trim_end_matches('0'))
    }
}

/// The command that mines the genesis of `id` at its launch: the test
/// network's own, otherwise mainnet's.
pub const fn genesis_mine_command(id: ChainId) -> &'static str {
    match id {
        ChainId::ObenBlockTestnet => OBB_TESTNET_GENESIS_MINE_COMMAND,
        ChainId::Mainnet | ChainId::Testnet | ChainId::ObenBlockMainnet | ChainId::ObenBlockRegtest => {
            OBB_MAINNET_GENESIS_MINE_COMMAND
        }
    }
}

/// One open blocker of a mainnet genesis: a short name and, in one line,
/// what is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisBlocker {
    pub name: &'static str,
    pub reason: &'static str,
}

/// What is still open before the ObenBlock mainnet genesis may be mined
/// (decided on 2026-12-22, the day the founder public key was written and
/// the latch on that key stopped refusing). While this list is not empty
/// [`mining_refusal`] refuses the search of the mainnet genesis and names
/// every entry.
///
/// An entry leaves the list in the commit that closes it, together with its
/// line in the two tests that pin the list
/// (`the_open_blockers_of_the_mainnet_genesis_are_these` here and
/// `OPEN_MAINNET_GENESIS_BLOCKERS` in `node/tests/obb_founder_vesting.rs`):
/// emptying the list is a change a reviewer sees in a test. Regtest, a test
/// network and a `--rehearsal` of the search are not concerned.
///
/// The list is EMPTY since 2026-12-23: the last two entries were closed on
/// the owner's order to launch, and how each entry was closed is recorded
/// in docs/OBENBLOCK-GENESIS.md, "Open blockers". Nothing here refuses the
/// search of the mainnet genesis any more. (The closing bracket stays on
/// its own line: the launch kit reads the list in this form.)
pub const OBB_MAINNET_GENESIS_BLOCKERS: &[GenesisBlocker] = &[
];

/// The open blockers of the genesis of `id`: [`OBB_MAINNET_GENESIS_BLOCKERS`]
/// for ObenBlock mainnet, none for any other network.
pub const fn genesis_blockers(id: ChainId) -> &'static [GenesisBlocker] {
    match id {
        ChainId::ObenBlockMainnet => OBB_MAINNET_GENESIS_BLOCKERS,
        // The latch is mainnet's alone: regtest and the test network are
        // not concerned.
        ChainId::Mainnet | ChainId::Testnet | ChainId::ObenBlockRegtest | ChainId::ObenBlockTestnet => &[],
    }
}

/// Why `gnb-mine-genesis` must not mine the genesis of `id` now. Two
/// latches, either one enough:
///
/// * the founder public key of its ledger is pending
///   (`vesting::founder_key_pending`), so no node could build the ledger the
///   mined genesis commits to;
/// * the network has open blockers ([`genesis_blockers`]): the successor of
///   the first latch, which stopped refusing when the key was written.
///
/// `None` when neither holds, and for a `rehearsal` (the search of the
/// template, whose result launches nothing).
pub fn mining_refusal(id: ChainId, rehearsal: bool) -> Option<String> {
    if rehearsal {
        return None;
    }
    let key = super::vesting::founder_key_pending(id).then(|| format!(
        "the founder public key of the {} genesis ledger is not set (the key file holds {}): the genesis is not \
         mined before it. Print the key with `gnb-cli --chain obenblock --mainnet pubkey <keystore.json>` and write it with \
         deploy/obenblock-launch/lib/apply_founder_key.py (docs/OBENBLOCK-GENESIS.md, \"Founder key\"). \
         A rehearsal of the search takes --rehearsal",
        id.params().network_name, super::vesting::FOUNDER_KEY_PENDING,
    ));
    let open = open_blockers_refusal(id, genesis_blockers(id));
    match (key, open) {
        (None, None) => None,
        (Some(why), None) | (None, Some(why)) => Some(why),
        (Some(key), Some(open)) => Some(format!("{key}. Also: {open}")),
    }
}

/// The refusal for a list of open blockers of the genesis of `id`: `None`
/// for an empty list, else one line that names every entry with its reason.
/// [`mining_refusal`] gives it the list of the network; the list is an
/// argument so that the refusal stays under test while the list in the
/// source is empty.
fn open_blockers_refusal(id: ChainId, blockers: &[GenesisBlocker]) -> Option<String> {
    (!blockers.is_empty()).then(|| format!(
        "the {} genesis is not mined while {} blocker(s) are open (OBB_MAINNET_GENESIS_BLOCKERS in \
         crates/gnb-crypto/src/core/genesis.rs; docs/OBENBLOCK-GENESIS.md, \"Open blockers\"): {}. \
         A rehearsal of the search takes --rehearsal",
        id.params().network_name, blockers.len(),
        blockers.iter().map(|b| format!("[{}] {}", b.name, b.reason)).collect::<Vec<_>>().join("; "),
    ))
}

/// Audit round 6, M-1. The genesis text of `id` names the ledger this binary
/// writes: it contains every statement of [`ledger_statements`], and nothing
/// of the ledger this chain had before 2026-12-22 (a team allocation). The text is
/// inside the genesis block id, the ledger constants are not, so without
/// this check a binary whose constants were edited would keep the genesis id
/// and run a different ledger. An ObenBlock node calls it before it writes
/// or accepts a genesis ledger (`node/src/genesis_init.rs`).
pub fn check_ledger_commitment(id: ChainId) -> Result<(), String> {
    check_ledger_commitment_in(chain_genesis(id).text, id)
}

/// [`check_ledger_commitment`] for an explicit text.
pub fn check_ledger_commitment_in(text: &str, id: ChainId) -> Result<(), String> {
    for (what, needle) in ledger_statements(id) {
        if !text.contains(&needle) {
            return Err(format!("the genesis text does not commit to this binary's {what} ({needle}): \
                                the ledger constants and the genesis block disagree"));
        }
    }
    // This binary's ledger has no team allocation: a text that states one
    // is the text of another ledger.
    if text.contains("Team ") {
        return Err("the genesis text states a team allocation and this binary's ledger has none: \
                    the ledger constants and the genesis block disagree".into());
    }
    Ok(())
}

/// First height whose blocks must commit to their witnesses
/// (`super::witnesses_committed`): GnB's `WITNESS_COMMITMENT_HEIGHT`, 0 on
/// ObenBlock, whose coinbase commitment (which covers the witness root)
/// applies from the first block.
pub fn witness_commitment_height() -> u64 {
    match super::node_chain_id().chain() {
        Chain::Gnb => super::WITNESS_COMMITMENT_HEIGHT,
        Chain::ObenBlock => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{carryover, pow_scheme, vesting};

    /// The lib test binary never selects a chain: GnB's genesis is unchanged
    /// and still the default.
    #[test]
    fn gnb_genesis_is_unchanged() {
        for id in [ChainId::Mainnet, ChainId::Testnet] {
            let g = chain_genesis(id);
            assert_eq!(g.block().to_wire_bytes(), crate::core::genesis_block().to_wire_bytes());
            assert_eq!(g.block().block_hash(), crate::core::GENESIS_EXPECTED_HASH);
            assert!(!g.is_placeholder());
            assert_eq!(pow_scheme_for(id), PowScheme::GnbSmh);
            assert_eq!(launch_refusal(id), None);
        }
        assert_eq!(witness_commitment_height(), crate::core::WITNESS_COMMITMENT_HEIGHT);
    }

    /// §3: the ObenBlock genesis text commits to the snapshot GnB's genesis
    /// names, to the conversion of 2026-12-22 and to the founder key of its
    /// network, and to nothing of the ledger before it.
    #[test]
    fn genesis_texts_commit_to_the_snapshot_and_the_founder_key() {
        for (id, text, net) in [(ChainId::ObenBlockMainnet, OBB_MAINNET_GENESIS_TEXT, "mainnet"),
                                (ChainId::ObenBlockRegtest, OBB_REGTEST_GENESIS_TEXT, "regtest"),
                                (ChainId::ObenBlockTestnet, OBB_TESTNET_GENESIS_TEXT, "testnet")] {
            assert!(text.starts_with(&format!("ObenBlock {net} genesis: ")), "{text}");
            assert!(text.contains(&hex::encode(carryover::CARRYOVER_SNAPSHOT_SHA3)));
            assert!(text.contains("3810744000 BLCH -> 180000 OBB"));
            assert!(text.contains(&format!("Founder 100000 OBB locked, 1y cliff + 36 monthly, key hash {}.",
                                           hex::encode(vesting::founder_key_hash(id)))));
            assert!(text.ends_with("Mined 720000 OBB. No other allocation."));
            assert!(crate::core::GENESIS_COINBASE_TEXT.contains(&hex::encode(carryover::CARRYOVER_SNAPSHOT_SHA3)));
            assert!(text.len() < 1_000, "far below the script_sig cap");
            // Former figures and keys: the 8% carry-over, the team
            // allocation, the keys file of 2026-10-25 and its founder key.
            for gone in ["80000 OBB", "-> 80000", "Team", "team", "keys sha3",
                         "e24828c3cc6d56fe635581b8214af8733f4b060784d13bd92f2d558940d90d20",
                         "52273b58c1032291d562f582c413bbf05efabcdd"] {
                assert!(!text.replace("180000 OBB", "").contains(gone), "{net}: {gone}");
            }
        }
        assert!(OBB_MAINNET_GENESIS_TEXT.contains("key hash e986db5149cff7499b282a048272a09aff0af4ff."));
        assert_ne!(OBB_MAINNET_GENESIS_TEXT, OBB_REGTEST_GENESIS_TEXT);
        assert_ne!(vesting::founder_key_hash(ChainId::ObenBlockMainnet), vesting::founder_key_hash(ChainId::ObenBlockRegtest));
        // The public test network: mainnet's text with the network's name,
        // so its coinbase, its txid and its genesis are its own.
        assert_eq!(OBB_TESTNET_GENESIS_TEXT,
                   OBB_MAINNET_GENESIS_TEXT.replacen("ObenBlock mainnet genesis: ", "ObenBlock testnet genesis: ", 1));
        assert_ne!(OBB_TESTNET_GENESIS_TEXT, OBB_MAINNET_GENESIS_TEXT);
        assert_ne!(OBB_TESTNET_GENESIS_TEXT, OBB_REGTEST_GENESIS_TEXT);
    }

    /// The coinbase carries the height-0 commitment, pays nothing, and the
    /// header root is Bitcoin's root, the coinbase txid.
    #[test]
    fn obenblock_genesis_structure() {
        for id in [ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest, ChainId::ObenBlockTestnet] {
            let g = chain_genesis(id);
            let b = g.block();
            assert_eq!((b.height, b.blue_score), (0, 0));
            assert!(b.header.parents.is_empty() && b.shielded_transactions.is_empty() && b.powit.is_empty());
            assert_eq!(b.header.bits, if id == ChainId::ObenBlockRegtest { OBB_REGTEST_POW_LIMIT_BITS } else { OBB_POW_LIMIT_BITS });
            assert!(b.validate_coinbase_format());
            assert_eq!(b.transactions.len(), 1);
            let cb = &b.transactions[0];
            assert_eq!(cb.outputs.len(), 1);
            assert_eq!((cb.outputs[0].value, cb.outputs[0].script_pubkey.as_slice()), (0, &[0u8; 20][..]));
            // This lib test process runs GnB-SMH, so the commitment is
            // checked against the ObenBlock body commitment directly.
            let want = block_rules::coinbase_commitment(0, &[], &obenblock_genesis_body_commitment(cb));
            assert_eq!(&cb.inputs[0].script_sig[..block_rules::COINBASE_COMMITMENT_LEN], &want[..]);
            assert_ne!(obenblock_genesis_body_commitment(cb), block_rules::witness_root(&b.transactions),
                       "the body commitment, not GnB's bare witness root");
            assert_eq!(&cb.inputs[0].script_sig[block_rules::COINBASE_COMMITMENT_LEN..], g.text.as_bytes());
            assert_eq!(b.header.merkle_root, obenblock_genesis_merkle_root(cb));
            assert_eq!(b.header.merkle_root.0, cb.txid(), "Bitcoin's root of one transaction is its txid");
            // The header fits the 80-byte layout and the BIP 320 version rule.
            assert!(b.header.sha256d_pow_bytes().is_ok() || g.is_placeholder());
            assert!(gnb_smh::sha256d::version_ok(b.header.version, OBB_BLOCK_VERSION));
            let PowScheme::Sha256d(p) = pow_scheme_for(id) else { panic!("ObenBlock is SHA-256d") };
            assert_eq!(p.genesis_timestamp, g.timestamp);
            assert_eq!(p.asert_anchor().height, 0);
        }
        // Mainnet anchors ASERT at the launch bits, above the genesis's own
        // (pow-limit) target; regtest at its pow limit.
        let PowScheme::Sha256d(m) = pow_scheme_for(ChainId::ObenBlockMainnet) else { unreachable!() };
        assert_eq!((m.genesis_bits, m.pow_limit_bits), (pow_scheme::OBB_LAUNCH_BITS, OBB_POW_LIMIT_BITS));
        let PowScheme::Sha256d(r) = pow_scheme_for(ChainId::ObenBlockRegtest) else { unreachable!() };
        assert_eq!((r.genesis_bits, r.pow_limit_bits), (OBB_REGTEST_POW_LIMIT_BITS, OBB_REGTEST_POW_LIMIT_BITS));
    }

    /// The successor latch (2026-12-22): the search of the ObenBlock mainnet
    /// genesis is refused while a blocker is open, the refusal names every
    /// entry, and nothing else is touched: a rehearsal, regtest and GnB.
    ///
    /// The list was emptied by the launch decision of 2026-12-23, with this
    /// test and the two pins. The refusal is therefore shown on a list of
    /// two entries given to the function `mining_refusal` asks, and the
    /// state of the tree is pinned beside it: no entry, and no refusal
    /// about blockers.
    #[test]
    fn the_mainnet_genesis_search_is_refused_while_blockers_are_open() {
        let open = [
            GenesisBlocker { name: "x-one", reason: "a first thing that is missing before the genesis" },
            GenesisBlocker { name: "x-two", reason: "a second thing that is missing before the genesis" },
        ];
        let why = open_blockers_refusal(ChainId::ObenBlockMainnet, &open).expect("the mainnet genesis search is refused");
        for b in &open {
            assert!(why.contains(&format!("[{}] {}", b.name, b.reason)), "{} is named with its reason: {why}", b.name);
        }
        assert!(why.contains(&format!("{} blocker(s) are open", open.len())), "{why}");
        assert!(why.contains("OBB_MAINNET_GENESIS_BLOCKERS") && why.contains("--rehearsal") && why.contains("mainnet"), "{why}");
        // The refusal is about the blockers alone, and one entry is enough.
        assert!(!why.contains(vesting::FOUNDER_KEY_PENDING), "{why}");
        assert!(open_blockers_refusal(ChainId::ObenBlockMainnet, &open[..1]).is_some_and(|w| w.contains("1 blocker(s) are open")));
        assert_eq!(open_blockers_refusal(ChainId::ObenBlockMainnet, &[]), None);
        // The tree: the list of the mainnet is the constant, it is empty,
        // and what `mining_refusal` says is about the founder key alone
        // (nothing, with the key set).
        let listed = genesis_blockers(ChainId::ObenBlockMainnet);
        assert_eq!(listed, OBB_MAINNET_GENESIS_BLOCKERS);
        assert!(listed.is_empty(), "an entry added to the list is added to this test and to the two pins");
        let now = mining_refusal(ChainId::ObenBlockMainnet, false);
        assert_eq!(now.is_some(), vesting::founder_key_pending(ChainId::ObenBlockMainnet));
        assert!(now.is_none_or(|w| !w.contains("OBB_MAINNET_GENESIS_BLOCKERS")));
        // Not touched: a rehearsal of the search, and every other network.
        assert_eq!(mining_refusal(ChainId::ObenBlockMainnet, true), None);
        for id in ChainId::ALL {
            if id == ChainId::ObenBlockMainnet {
                continue;
            }
            assert!(genesis_blockers(id).is_empty(), "{id:?} has no blocker list");
            for rehearsal in [false, true] {
                assert_eq!(mining_refusal(id, rehearsal), None, "{id:?}");
            }
        }
        // The latch is on the search only: what a node is told is unchanged.
        let node = launch_refusal(ChainId::ObenBlockMainnet);
        assert!(node.is_none_or(|w| !w.contains("OBB_MAINNET_GENESIS_BLOCKERS")));
    }

    /// The list, entry by entry. An entry is removed here in the commit
    /// that closes it (and in `OPEN_MAINNET_GENESIS_BLOCKERS` of
    /// `node/tests/obb_founder_vesting.rs`), and nowhere else: emptying the
    /// list without touching this test fails it.
    #[test]
    fn the_open_blockers_of_the_mainnet_genesis_are_these() {
        let names: Vec<&str> = OBB_MAINNET_GENESIS_BLOCKERS.iter().map(|b| b.name).collect();
        // Empty since 2026-12-23 (the launch decision; docs/OBENBLOCK-GENESIS.md,
        // "Open blockers", says how each entry was closed).
        assert_eq!(names, [] as [&str; 0]);
        for (i, b) in OBB_MAINNET_GENESIS_BLOCKERS.iter().enumerate() {
            // A name is a short lower-case slug, used once.
            assert!(!b.name.is_empty() && b.name.len() <= 32
                && b.name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'), "{}", b.name);
            assert!(OBB_MAINNET_GENESIS_BLOCKERS[..i].iter().all(|o| o.name != b.name), "{} twice", b.name);
            // A reason is one line that says what is missing.
            assert!(b.reason.len() >= 20 && b.reason.len() <= 160 && !b.reason.contains('\n') && !b.reason.ends_with('.'),
                "{}: {:?}", b.name, b.reason);
        }
        // The mainnet launch bits are no longer a listed blocker: they are
        // sized for the hash rate measured on the launch hosts (ruled
        // 2026-12-23), not for the 1 EH/s of the earlier value 0x19009d69.
        assert_eq!(OBB_LAUNCH_BITS, 0x1C16_3D43);
    }

    /// Until the launch the mainnet genesis is a placeholder and the node is
    /// told how to mine it; regtest is mined.
    ///
    /// The public test network (chain id 0x4F42_0003) is a placeholder of
    /// its own: a node is refused and told that network's command, its
    /// proof of work is mainnet's with its own launch bits, and its ledger
    /// is mainnet's construction (the same founder key, the same tranches)
    /// under the test chain id. The mining latch (the open blockers) is
    /// mainnet's alone.
    #[test]
    fn the_public_test_network_is_a_launch_placeholder_of_its_own() {
        let id = ChainId::ObenBlockTestnet;
        let t = chain_genesis(id);
        assert!(t.is_placeholder(), "the test network genesis is not mined yet");
        assert_eq!((OBB_TESTNET_GENESIS_TIMESTAMP, OBB_TESTNET_GENESIS_NONCE, OBB_TESTNET_GENESIS_HASH), (0, 0, [0u8; 32]));
        assert_eq!((t.expected_hash, t.bits, t.text), ([0u8; 32], OBB_POW_LIMIT_BITS, OBB_TESTNET_GENESIS_TEXT));
        let why = launch_refusal(id).expect("the placeholder is refused");
        assert!(why.starts_with("the testnet genesis is not mined yet"), "{why}");
        assert!(why.contains(OBB_TESTNET_GENESIS_MINE_COMMAND) && why.contains("OBENBLOCK-GENESIS.md"), "{why}");
        assert!(OBB_TESTNET_GENESIS_MINE_COMMAND.contains("-- --chain obenblock --testnet --timestamp "));
        assert!(!why.contains(OBB_MAINNET_GENESIS_MINE_COMMAND), "not mainnet's command: {why}");
        assert_eq!(genesis_mine_command(id), OBB_TESTNET_GENESIS_MINE_COMMAND);
        assert_eq!(genesis_mine_command(ChainId::ObenBlockMainnet), OBB_MAINNET_GENESIS_MINE_COMMAND);
        assert!(launch_refusal(ChainId::ObenBlockMainnet).is_none_or(|w| !w.contains("--testnet")));

        // Proof of work: mainnet's rules and limit, its own launch bits.
        let PowScheme::Sha256d(p) = pow_scheme_for(id) else { panic!("ObenBlock is SHA-256d") };
        let PowScheme::Sha256d(m) = pow_scheme_for(ChainId::ObenBlockMainnet) else { panic!("ObenBlock is SHA-256d") };
        assert_eq!(p, pow_scheme::Sha256dParams::obenblock_testnet(OBB_TESTNET_GENESIS_TIMESTAMP));
        assert_eq!((p.pow_limit_bits, p.block_version), (m.pow_limit_bits, m.block_version));
        assert_eq!(p.pow_limit_bits, OBB_POW_LIMIT_BITS);
        assert_eq!(p.genesis_bits, pow_scheme::OBB_TESTNET_LAUNCH_BITS);
        assert_eq!(m.genesis_bits, pow_scheme::OBB_LAUNCH_BITS);
        assert_ne!(p.genesis_bits, m.genesis_bits);

        // The ledger: the mainnet construction under the test chain id.
        assert_eq!(vesting::founder_key_hash(id), vesting::founder_key_hash(ChainId::ObenBlockMainnet));
        assert!(!vesting::founder_key_pending(id));
        let (ours, mainnet) = (vesting::genesis_tranches_for(id).unwrap(), vesting::genesis_tranches_for(ChainId::ObenBlockMainnet).unwrap());
        assert_eq!(ours.len(), mainnet.len());
        assert_eq!(ours.len() as u32, crate::core::tokenomics::VESTING_TRANCHES);
        for (a, b) in ours.iter().zip(&mainnet) {
            assert_eq!((a.output.value, &a.output.script_pubkey, a.unlock_height), (b.output.value, &b.output.script_pubkey, b.unlock_height));
        }
        assert_eq!(check_ledger_commitment(id), Ok(()));
        // The genesis itself differs from mainnet's: another text, so
        // another coinbase and another header root.
        let (tb, mb) = (t.block_with(OBB_BLOCK_VERSION, 1, 0), chain_genesis(ChainId::ObenBlockMainnet).block_with(OBB_BLOCK_VERSION, 1, 0));
        assert_ne!(tb.header.merkle_root, mb.header.merkle_root);
        assert_ne!(tb.transactions[0].txid(), mb.transactions[0].txid());

        // The latch on the search is mainnet's: this network has no list.
        assert!(genesis_blockers(id).is_empty());
        for rehearsal in [false, true] {
            assert_eq!(mining_refusal(id, rehearsal), None);
        }
    }

    #[test]
    fn mainnet_is_a_launch_placeholder_and_regtest_is_mined() {
        let m = chain_genesis(ChainId::ObenBlockMainnet);
        if m.is_placeholder() {
            let why = launch_refusal(ChainId::ObenBlockMainnet).expect("placeholder refused");
            assert!(why.contains(OBB_MAINNET_GENESIS_MINE_COMMAND) && why.contains("OBENBLOCK-GENESIS.md"), "{why}");
            assert_eq!(m.expected_hash, [0u8; 32]);
        } else {
            assert_ne!(m.expected_hash, [0u8; 32], "a launched genesis pins its hash");
            assert!(u32::try_from(m.timestamp).is_ok() && u32::try_from(m.nonce).is_ok());
        }
        // The miner refuses the mainnet genesis while the key is pending or
        // a blocker is open (the successor latch), a rehearsal is never
        // refused, and regtest never is.
        let pending = vesting::founder_key_pending(ChainId::ObenBlockMainnet);
        let open = genesis_blockers(ChainId::ObenBlockMainnet);
        assert_eq!(mining_refusal(ChainId::ObenBlockMainnet, false).is_some(), pending || !open.is_empty());
        if let Some(why) = mining_refusal(ChainId::ObenBlockMainnet, false) {
            assert!(why.contains("--rehearsal"), "{why}");
            assert_eq!(why.contains(vesting::FOUNDER_KEY_PENDING), pending, "{why}");
            assert_eq!(why.contains("gnb-cli --chain obenblock --mainnet pubkey <keystore.json>"), pending, "{why}");
            assert_eq!(why.contains("OBB_MAINNET_GENESIS_BLOCKERS"), !open.is_empty(), "{why}");
        }
        assert_eq!(mining_refusal(ChainId::ObenBlockMainnet, true), None);
        for rehearsal in [false, true] {
            assert_eq!(mining_refusal(ChainId::ObenBlockRegtest, rehearsal), None);
        }
        // The founder public key of the mainnet ledger: while it is pending
        // the node is refused and told what to do, whatever the state of
        // the genesis constants.
        let why = launch_refusal(ChainId::ObenBlockMainnet);
        assert_eq!(why.is_some(), m.is_placeholder() || vesting::founder_key_pending(ChainId::ObenBlockMainnet));
        if vesting::founder_key_pending(ChainId::ObenBlockMainnet) {
            let why = why.unwrap();
            assert!(why.contains(vesting::FOUNDER_KEY_PENDING) && why.contains("gnb-cli --chain obenblock --mainnet pubkey <keystore.json>")
                    && why.contains("apply_founder_key.py"), "{why}");
        }
        let r = chain_genesis(ChainId::ObenBlockRegtest);
        assert!(!r.is_placeholder() && r.expected_hash != [0u8; 32]);
        assert_eq!(launch_refusal(ChainId::ObenBlockRegtest), None);
        // The regtest proof, under the regtest parameters (the scheme of
        // this process is GnB-SMH, so check the header directly).
        let PowScheme::Sha256d(p) = pow_scheme_for(ChainId::ObenBlockRegtest) else { unreachable!() };
        let b = r.block();
        assert_eq!(pow_scheme::check_sha256d_pow(&b.header, &p), Ok(()));
        assert_eq!(b.header.sha256d_block_id(), OBB_REGTEST_GENESIS_HASH);
    }

    /// Audit round 6, M-1: the genesis text of both ObenBlock networks
    /// names this binary's ledger constants (the check a node runs before it
    /// writes the ledger), and a text that misstates any one of them is
    /// refused by name.
    #[test]
    fn genesis_text_is_bound_to_the_ledger_constants() {
        use crate::core::tokenomics::{CARRYOVER_ALLOCATION_SAT, FOUNDER_ALLOCATION_SAT, MAX_SUPPLY_SAT,
                                      MINING_ALLOCATION_SAT, SAT_PER_GNB};
        for (id, text) in [(ChainId::ObenBlockMainnet, OBB_MAINNET_GENESIS_TEXT),
                           (ChainId::ObenBlockRegtest, OBB_REGTEST_GENESIS_TEXT),
                           (ChainId::ObenBlockTestnet, OBB_TESTNET_GENESIS_TEXT)] {
            assert_eq!(check_ledger_commitment(id), Ok(()), "{id:?}");
            assert!(text.contains("SHA-256d proof of work") && text.contains("1M OBB cap"));
            assert!(text.contains("3810744000 BLCH -> 180000 OBB"));
            assert!(text.contains("Founder 100000 OBB locked"));
            assert!(text.contains("Mined 720000 OBB"));
            // Each statement, misstated alone, is refused and named.
            let statements = ledger_statements(id);
            assert_eq!(statements.len(), 6);
            for (what, needle) in &statements {
                assert_eq!(text.matches(needle.as_str()).count(), 1, "{what}: stated once");
                let mut altered = needle.clone().into_bytes();
                let i = altered.iter().position(|b| b.is_ascii_digit()).expect("every statement has a figure");
                altered[i] = if altered[i] == b'9' { b'8' } else { altered[i] + 1 };
                let other = text.replace(needle.as_str(), std::str::from_utf8(&altered).unwrap());
                assert_ne!(other, text);
                let why = check_ledger_commitment_in(&other, id).unwrap_err();
                assert!(why.contains(what) && why.contains(needle.as_str()), "{why}");
            }
            // The text of the other unit is not this binary's.
            assert!(check_ledger_commitment_in(&text.replace("OBB", "GNB"), id).is_err());
            // Nor are the texts of the ledgers this chain had before: the
            // one of 2026-10-25 (8% carry-over, team and founder 10% each,
            // the keys file by its SHA3-256) and the 12.5M one before it.
            let of_october = format!(
                "ObenBlock {} genesis: SHA-256d proof of work, PoWit finality, every rule from height 0, \
                 1M OBB cap. Carryover Bloch G3 terminal snapshot sha3 {} 3810744000 BLCH -> 80000 OBB, the key \
                 hashes of GnB's genesis. Team 100000 + founder 100000 OBB locked, 1y cliff + 36 monthly, keys sha3 \
                 e24828c3cc6d56fe635581b8214af8733f4b060784d13bd92f2d558940d90d20.",
                id.params().network_name, hex::encode(carryover::CARRYOVER_SNAPSHOT_SHA3));
            let why = check_ledger_commitment_in(&of_october, id).unwrap_err();
            assert!(why.contains("carry-over conversion") && why.contains("-> 180000 OBB"), "{why}");
            let old = of_october.replace("1M OBB cap", "12.5M OBB cap").replace("-> 80000 OBB", "-> 1000000 OBB")
                .replace("Team 100000 + founder 100000", "Team 1250000 + founder 1250000");
            assert!(check_ledger_commitment_in(&old, id).unwrap_err().contains("carry-over conversion"));
            // A text that is right in every statement but still grants a
            // team allocation is refused for that.
            let with_team = format!("{text} Team 100000 OBB locked.");
            let why = check_ledger_commitment_in(&with_team, id).unwrap_err();
            assert!(why.contains("team allocation"), "{why}");
        }
        // The statements are the constants.
        assert_eq!(MAX_SUPPLY_SAT / SAT_PER_GNB, 1_000_000);
        assert_eq!(cap_in_millions(), "1");
        assert_eq!((CARRYOVER_ALLOCATION_SAT / SAT_PER_GNB, FOUNDER_ALLOCATION_SAT / SAT_PER_GNB,
                    MINING_ALLOCATION_SAT / SAT_PER_GNB), (180_000, 100_000, 720_000));
    }

    /// GnB's genesis text is from before the cap was scaled (2026-10-25): it
    /// states the 12.5M ledger, and this binary's constants are the 1M
    /// ledger. The check says so. It is not applied to GnB at start-up
    /// (`node/src/genesis_init.rs` runs it for ObenBlock only): GnB's
    /// genesis id is fixed, and GnB is not launched from this tree.
    #[test]
    fn the_gnb_genesis_text_states_the_ledger_it_was_mined_with() {
        for id in [ChainId::Mainnet, ChainId::Testnet] {
            let why = check_ledger_commitment(id).unwrap_err();
            assert!(why.contains("carry-over conversion") && why.contains("3810744000 BLCH -> 180000 GNB"), "{why}");
            let text = chain_genesis(id).text;
            assert!(text.contains("12.5M GNB cap") && text.contains("3810744000 BLCH -> 1000000 GNB"));
            // The snapshot is the same file on both chains.
            let (what, needle) = &ledger_statements(id)[0];
            assert!(text.contains(needle.as_str()), "{what}");
            // The keys file GnB's text names is the one of its launch
            // (founder and a 2-of-3 team), kept as a test fixture; GnB's
            // founder key in this binary is the key of that file.
            let former = include_str!("../../tests/vectors/vesting-former-20261025.json");
            let sha3: [u8; 32] = <sha3::Sha3_256 as sha3::Digest>::digest(former.as_bytes()).into();
            assert!(text.contains(&format!("keys sha3 {}.", hex::encode(sha3))));
            let v: serde_json::Value = serde_json::from_str(former).unwrap();
            assert_eq!(v["team"]["pubkeys"].as_array().unwrap().len(), 3);
            assert_eq!(hex::decode(v["founder"].as_str().unwrap()).unwrap(),
                       vesting::parse_spec(vesting::founder_spec(id), &vesting::founder_key_hash(id)).unwrap());
        }
    }

    #[test]
    fn min_chain_work_is_zero_at_launch() {
        assert_eq!(OBB_MIN_CHAIN_WORK, 0);
    }
}
