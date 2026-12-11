//! This chain's transaction rules that the shared pipeline
//! (`accept::validate_block_in_view_classified_at`, `mempool::admission`,
//! `template::self_check`) adds to the audit rule set.
//!
//! Every block of the current chain was validated with these rules at every
//! height (they predate the 2026-10-14 chain reset), so they are not gated by
//! the hardening activation:
//!
//! * `locktime` is a block height: a transaction is final, and so includable,
//!   only in a block at height ≥ `locktime` (`0` is always final);
//! * every output, the coinbase's included, is one of the two defined kinds
//!   (`core::policy::output_kind`: a 20-byte key hash or a 33-byte spend
//!   policy); anything else would be an unspendable, unaccountable burn.
//!   From the activation height of the 256-bit single-key form
//!   (`core::address256_activation`; never, on every network that has not
//!   scheduled it) a third kind is defined, `0x04 ‖ hash32`
//!   (`core::key_hash256`); below that height such a script is refused with
//!   the same error as any other undefined script, as before;
//! * no output below the dust threshold;
//! * a policy spend (multisig / timelocks, docs/MULTISIG.md) reveals the
//!   policy the spent output commits to — checked FIRST, before any field of
//!   the revealed policy is read: a made-up policy is a witness failure, never
//!   a timelock to evaluate or a confirmation height to look up (audit F1) —,
//!   satisfies its timelocks — absolute `after` against `locktime`, relative
//!   `older` against the spent output's confirmation point (a genesis-ledger
//!   output is confirmed at the genesis, docs/CONSENSUS.md) — and a
//!   policy-tree spend (one revealed branch) is valid only from
//!   `core::powit_height()`. From the second hardening height
//!   (`activation::hardening2_*`, PF-4) the revealed policy or branch must
//!   not name one key twice in its raw and enveloped encodings
//!   (`policy::SpendPolicy::check_key_identities`), and its keys may also be
//!   conservative suite-0x0003 keys (P5-S: SLH-DSA-SHAKE-128s AND Falcon-1024;
//!   below that height such a policy does not decode, exactly as before,
//!   `core::sighash::suite_rules_for_height`), and from the suite-0x0004
//!   height (`core::activation_suite4`) cold suite-0x0004 keys
//!   (SLH-DSA-SHAKE-256s AND Falcon-1024), under the same mapping; a policy
//!   witness is then also bounded as a whole by the wire cap
//!   (`policy::MAX_POLICY_WITNESS_LEN`). The policy's keys and
//!   signatures are checked with every other input script
//!   (`core::sighash::verify_input_signatures`, which checks the same hash
//!   again);
//! * BIP30: no transaction may create an outpoint that is still unspent, and
//!   no transaction may spend its own block's coinbase (both also hardening
//!   rules of the audit, VAL-2 / VAL-3, and both on this chain from genesis).

use crate::core::key_hash256::{self, OutputRules};
use crate::core::{self, policy, Transaction, TxOutput};

/// Confirmation-height reader for a txid's outputs (the tx index):
/// `Ok(None)` when unknown, `Err` when the index could not be read.
#[allow(dead_code)] // library API (fuzz targets, tests); the binary counts confirmations
pub type ConfirmHeightLookup<'a> = dyn Fn(&[u8; 32]) -> Result<Option<u64>, String> + 'a;

/// Marks an error caused by missing local index data, never by the block.
pub const STORAGE_ERR: &str = "storage: ";

/// Rules that need only the transaction and the height of the block it is
/// (or would be) in: finality, output kinds, dust. The output kinds are
/// those of `height` (`OutputRules::for_height`: the 256-bit single-key form
/// from its activation height, process-wide).
pub fn check_tx_context_free(tx: &Transaction, height: u64) -> Result<(), String> {
    check_tx_context_free_under(tx, height, OutputRules::for_height(height))
}

/// [`check_tx_context_free`] with the output kinds given (`outputs`; the
/// consensus value is `OutputRules::for_height(height)`). Under
/// `OutputRules::LEGACY` this is the rule, and the error bytes, of the code
/// that predates the 256-bit form.
pub fn check_tx_context_free_under(tx: &Transaction, height: u64, outputs: OutputRules) -> Result<(), String> {
    if u64::from(tx.locktime) > height {
        return Err(format!("non-final: locktime {} > block height {}", tx.locktime, height));
    }
    for (j, out) in tx.outputs.iter().enumerate() {
        if key_hash256::output_form(&out.script_pubkey, outputs).is_none() {
            return Err(format!("output {}: unsupported script_pubkey ({} bytes)", j, out.script_pubkey.len()));
        }
    }
    if !tx.is_coinbase() {
        tx.validate_dust().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Confirmations reader for a txid's outputs at the spending block: `Ok(None)`
/// when unknown (no confirmation), `Err` when it could not be read.
pub type ConfirmationsLookup<'a> = dyn Fn(&[u8; 32]) -> Result<Option<u64>, String> + 'a;

/// The policy-spend rules that depend on the chain, for a non-coinbase `tx`
/// spending `prevouts` (one per input, in order) in a block at `height`.
/// `confirm_height` resolves the block height a spent output was confirmed
/// at; its read failures are reported with the [`STORAGE_ERR`] prefix. A
/// relative timelock counts `height - confirm_height` (header heights: the
/// measure below the hardening activation; the node's connect, mempool and
/// template paths use [`check_policy_spends_with_confirmations`] with the
/// measure of the regime, `accept::confirmations_in_view`, re-audit B1-T14).
#[allow(dead_code)] // library API (fuzz targets, tests)
pub fn check_policy_spends(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirm_height: &ConfirmHeightLookup<'_>,
) -> Result<(), String> {
    check_policy_spends_with_confirmations(tx, prevouts, height,
        &|t| confirm_height(t).map(|c| c.map(|c| height.saturating_sub(c))))
}

/// [`check_policy_spends`] with the confirmations of each spent output given
/// directly (`confirmations`, the measure of the spending block's regime:
/// header-height difference below the hardening activation, selected-chain
/// depth from it, `accept::MaturityRule`). Absolute timelocks (`after`)
/// compare `tx.locktime`, a header height, in both regimes.
///
/// The revealed policy (a v1 policy, or a tree branch with its Merkle path)
/// must hash to the spent output before anything reads it (audit F1): the
/// timelocks, the branch rule and the confirmation lookup apply only to the
/// policy the output commits to. Before that order a made-up policy with
/// `older != 0` made the lookup run for any spendable policy output, and an
/// output with no tx-index row (the genesis ledger) answered "unknown", a
/// read failure (no verdict) a free invalid transaction could put into any
/// block. The verdict of a transaction is unchanged (every rule must pass,
/// and `core::sighash::check_input_witnesses` rejects the same mismatch);
/// only which failure is reported, and that a mismatch is never a lookup.
pub fn check_policy_spends_with_confirmations(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_policy_spends_under(tx, prevouts, height, core::activation::hardening2_active_at(height),
        core::sighash::suite_rules_for_height(height), confirmations)
}

/// [`check_policy_spends_with_confirmations`] with the PF-4 key-identity
/// rule of the second hardening upgrade on (`key_identity_rule`, the
/// consensus value is `hardening2_active_at(height)`) or off, and the
/// signature suites a policy key may use (`suites`, P5-S; the consensus
/// value is `core::sighash::suite_rules_for_height(height)`: the
/// conservative suite 0x0003 from the second hardening height, under
/// sighash v3).
fn check_policy_spends_under(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    key_identity_rule: bool,
    suites: crate::crypto::SuiteRules,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    for (i, (inp, prev)) in tx.inputs.iter().zip(prevouts).enumerate() {
        if policy::output_kind(&prev.script_pubkey) != Some(policy::OutputKind::Policy) {
            continue;
        }
        let w = policy::AnyPolicyWitness::decode_under(&inp.script_sig, suites)
            .map_err(|e| format!("malformed policy witness at input {}: {}", i, e))?;
        // Same check and message as `core::sighash::check_input_witnesses`.
        if w.script_pubkey() != prev.script_pubkey {
            return Err(format!("policy does not match the output at input {}", i));
        }
        if w.is_branch() && !core::powit_active(height) {
            return Err(format!("policy-tree spend before activation at input {}", i));
        }
        let pol = w.policy();
        // PF-4 (second hardening upgrade): the revealed policy (or branch)
        // must not name one key twice in its two encodings (raw and
        // enveloped, `policy::key_identity`); under sighash v3 one signer
        // would fill both slots. Below the height: unchanged.
        if key_identity_rule && pol.check_key_identities().is_err() {
            return Err(format!(
                "input {}: the revealed policy names the same key twice (raw and enveloped encodings)", i));
        }
        if pol.after != 0 && tx.locktime < pol.after {
            return Err(format!("input {}: absolute timelock: locktime {} < {}", i, tx.locktime, pol.after));
        }
        if pol.older != 0 {
            let age = confirmations(&inp.prev_txid)
                .map_err(|e| format!("{}{}", STORAGE_ERR, e))?
                .ok_or_else(|| format!("{}confirmation height of input {} unknown", STORAGE_ERR, i))?;
            if age < u64::from(pol.older) {
                return Err(format!("input {}: relative timelock: {} confirmations < {}", i, age, pol.older));
            }
        }
    }
    Ok(())
}

/// Every rule of this module for a non-coinbase transaction (relative
/// timelocks in header heights, see [`check_policy_spends`]).
#[allow(dead_code)] // library API (fuzz targets, tests)
pub fn check_tx_chain_rules(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirm_height: &ConfirmHeightLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free(tx, height)?;
    check_policy_spends(tx, prevouts, height, confirm_height)
}

/// [`check_tx_chain_rules`] with relative timelocks counted by
/// `confirmations` ([`check_policy_spends_with_confirmations`]).
pub fn check_tx_chain_rules_with_confirmations(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free(tx, height)?;
    check_policy_spends_with_confirmations(tx, prevouts, height, confirmations)
}

/// [`check_tx_chain_rules_with_confirmations`] WITHOUT the PF-4 key-identity
/// rule of the second hardening upgrade, for mempool admission only: how to
/// classify a transaction the full rules refuse (`mempool::admission`).
///
/// The identity rule only tightens the rules from a height, so a peer one
/// block behind across the activation, or a release without the rule,
/// relays such a transaction honestly. When the full rules fail but these
/// pass, the only failure is the new rule: admission answers it as a policy
/// refusal (`AdmissionError::NonStandard`, no penalty for the delivering
/// peer), never `Rejected`. Bitcoin Core makes the same split: a
/// transaction that fails `STANDARD_SCRIPT_VERIFY_FLAGS` is re-checked with
/// `MANDATORY_SCRIPT_VERIFY_FLAGS` alone (`PolicyScriptChecks`), and only a
/// failure of the mandatory flags is consensus-invalid
/// (`TX_CONSENSUS`); a failure of the newer soft-fork flags alone is
/// `TX_NOT_STANDARD` and costs the peer nothing.
pub fn check_tx_chain_rules_without_key_identity_rule(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free(tx, height)?;
    check_policy_spends_under(tx, prevouts, height, false, core::sighash::suite_rules_for_height(height), confirmations)
}

/// [`check_tx_chain_rules_with_confirmations`] with the conservative
/// suite 0x0003 allowed in policy keys whatever the height (P5-S), for
/// mempool admission only: how to classify a transaction the full rules
/// refuse. When the full rules fail but these pass, the only failure is that
/// a revealed policy lists a conservative key before the second hardening
/// height: the next block is below it, so a peer one block ahead across the
/// height relays such a spend honestly, and admission answers it as a policy
/// refusal (`AdmissionError::NonStandard`), never `Rejected` (the split of
/// [`check_tx_chain_rules_without_key_identity_rule`]).
pub fn check_tx_chain_rules_with_conservative_suite(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free(tx, height)?;
    check_policy_spends_under(tx, prevouts, height, core::activation::hardening2_active_at(height),
        crate::crypto::SuiteRules::HARDENING2, confirmations)
}

/// [`check_tx_chain_rules_with_confirmations`] with the 256-bit single-key
/// output form allowed whatever the height, for mempool admission only: how
/// to classify a transaction the full rules refuse. When the full rules fail
/// but these pass, the only failure is an output of that form for a block
/// below the form's activation height. On a network that has scheduled the
/// form, a peer one block ahead across the height relays such a transaction
/// honestly, so admission answers it as a policy refusal
/// (`AdmissionError::NonStandard`), never `Rejected` (the split of
/// [`check_tx_chain_rules_without_key_identity_rule`]). Admission does not
/// call this where the form is not scheduled: there the verdict is
/// `Rejected`, as before.
pub fn check_tx_chain_rules_with_key_hash256(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free_under(tx, height, OutputRules::KEY_HASH256)?;
    check_policy_spends_with_confirmations(tx, prevouts, height, confirmations)
}

/// [`check_tx_chain_rules_with_confirmations`] with every suite this node's
/// chain schedules allowed in policy keys whatever the height
/// (`core::sighash::widest_scheduled_suite_rules`: suite 0x0004 too, where
/// it is scheduled), for mempool admission only, like
/// [`check_tx_chain_rules_with_conservative_suite`]: when the full rules
/// fail but these pass, the only failure is that a revealed policy lists a
/// key of a suite that is not valid yet at the next block's height, a policy
/// refusal.
pub fn check_tx_chain_rules_with_scheduled_suites(
    tx: &Transaction,
    prevouts: &[TxOutput],
    height: u64,
    confirmations: &ConfirmationsLookup<'_>,
) -> Result<(), String> {
    check_tx_context_free(tx, height)?;
    check_policy_spends_under(tx, prevouts, height, core::activation::hardening2_active_at(height),
        core::sighash::widest_scheduled_suite_rules(), confirmations)
}

/// Where a transaction is being validated: the height of the block it is (or
/// would be) in, and how to find when a spent output was confirmed.
pub struct SpendContext<'a> {
    pub height: u64,
    pub confirm_height: &'a ConfirmHeightLookup<'a>,
}

/// UTXO reader for the state a transaction or block is validated against.
pub type UtxoLookup<'a> = dyn Fn(&[u8; 32], u32) -> Result<Option<TxOutput>, String> + 'a;

/// Every rule a non-coinbase transaction must pass in a block at
/// `ctx.height` (no coinbase maturity, no in-block context): inputs exist and
/// are not spent twice (`spent_set` tracks spends across the caller's
/// transactions), this module's rules, the input scripts under the version /
/// sighash rule of that height (`core::sighash::verify_tx_scripts`, policy
/// spends included), value conservation and the consensus minimum fee.
/// Returns the fee. The block pipeline (`accept`) runs the same rules.
pub fn validate_tx_inputs(
    tx: &Transaction,
    utxo_lookup: &UtxoLookup<'_>,
    mut spent_set: Option<&mut std::collections::HashSet<([u8; 32], u32)>>,
    ctx: &SpendContext<'_>,
) -> Result<u64, String> {
    let mut local: std::collections::HashSet<([u8; 32], u32)> = std::collections::HashSet::new();
    let mut prevouts = Vec::with_capacity(tx.inputs.len());
    let mut total_in = 0u64;
    for inp in &tx.inputs {
        let op = (inp.prev_txid, inp.prev_index);
        if spent_set.as_ref().is_some_and(|s| s.contains(&op)) || !local.insert(op) {
            return Err(format!("double-spend: {}:{} already consumed", hex::encode(&op.0[..8]), op.1));
        }
        let out = utxo_lookup(&op.0, op.1)?
            .ok_or_else(|| format!("UTXO {}:{} not found", hex::encode(&op.0[..8]), op.1))?;
        total_in = core::limits::money_add(total_in, out.value).map_err(|e| format!("input overflow: {}", e))?;
        prevouts.push(out);
    }
    check_tx_chain_rules(tx, &prevouts, ctx.height, ctx.confirm_height)?;
    core::sighash::verify_tx_scripts_at_all_gates(tx, &prevouts, core::node_chain_id(), ctx.height,
                                                  core::activation::hardening_activation_height(),
                                                  core::activation::hardening2_activation_height(),
                                                  core::activation_suite4::suite4_activation_height(),
                                                  core::address256_activation::address256_activation_height())?;
    if let Some(s) = spent_set.as_mut() {
        s.extend(local);
    }
    let total_out = core::limits::check_tx_money_range(tx).map_err(|e| format!("output sum overflow: {}", e))?;
    if total_in < total_out {
        return Err(format!("inputs {} < outputs {}", total_in, total_out));
    }
    let fee = total_in - total_out;
    core::check_min_fee(tx, fee, &prevouts)?;
    Ok(fee)
}

/// Why a block's transactions were not accepted (see
/// `accept::BlockInvalidity`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockTxError {
    /// A rule over data the block id commits to: permanent.
    Invalid(String),
    /// A rule over witness bytes the block id does not commit to.
    InvalidWitness(String),
    /// The state could not be read.
    Storage(String),
}

impl std::fmt::Display for BlockTxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockTxError::Invalid(e) | BlockTxError::InvalidWitness(e) => write!(f, "{}", e),
            BlockTxError::Storage(e) => write!(f, "storage error during validation: {}", e),
        }
    }
}

/// Validate every transaction of `block` against the state the lookups
/// describe (its selected parent's), exactly as the acceptance pipeline does
/// (`accept::validate_block_in_view_classified`), and return the total fee.
#[cfg(feature = "node")]
pub fn validate_block_transactions(
    block: &core::Block,
    utxo_lookup: &UtxoLookup<'_>,
    coinbase_height: &dyn Fn(&[u8; 32]) -> Result<Option<u64>, String>,
    confirm_height: &ConfirmHeightLookup<'_>,
) -> Result<u64, BlockTxError> {
    struct View<'a> {
        utxo: &'a UtxoLookup<'a>,
        coinbase: &'a dyn Fn(&[u8; 32]) -> Result<Option<u64>, String>,
        confirm: &'a ConfirmHeightLookup<'a>,
        error: std::cell::RefCell<Option<String>>,
    }
    use crate::reorg::ViewError;
    impl View<'_> {
        fn note<T>(&self, r: Result<T, String>) -> Result<T, ViewError> {
            r.map_err(|e| {
                self.error.borrow_mut().get_or_insert_with(|| e.clone());
                ViewError::io(e)
            })
        }
    }
    // No tx-block or DAG records in this view: from the hardening activation
    // coinbase maturity and relative timelocks count selected-chain depth
    // (`accept::MaturityRule`), which needs them, so such a block is reported
    // as a storage error (no verdict), never judged on another measure.
    const NO_DAG: &str = "selected-chain depth needs the tx index and DAG records (not in this view)";
    impl crate::reorg::UtxoView for View<'_> {
        fn view_utxo(&self, t: &[u8; 32], i: u32) -> Result<Option<TxOutput>, ViewError> { self.note((self.utxo)(t, i)) }
        fn view_coinbase_height(&self, t: &[u8; 32]) -> Result<Option<u64>, ViewError> { self.note((self.coinbase)(t)) }
        fn view_tx_height(&self, t: &[u8; 32]) -> Result<Option<u64>, ViewError> { self.note((self.confirm)(t)) }
        fn view_tx_block(&self, _: &[u8; 32]) -> Result<Option<[u8; 32]>, ViewError> { self.note(Err(NO_DAG.into())) }
        fn view_dag_data(&self, _: &[u8; 32]) -> Result<Option<crate::consensus::GhostdagData>, ViewError> {
            self.note(Err(NO_DAG.into()))
        }
        // The caller's `confirm_height` answers every confirmation (a
        // genesis-ledger output included, at height 0 if it knows it).
        fn view_genesis_ledger(&self, _: &[u8; 32]) -> Result<bool, ViewError> { Ok(false) }
    }
    let view = View { utxo: utxo_lookup, coinbase: coinbase_height, confirm: confirm_height, error: Default::default() };
    let verdict = crate::accept::validate_block_in_view_classified(&view, block);
    if let Some(e) = view.error.into_inner() {
        return Err(BlockTxError::Storage(e));
    }
    verdict.map_err(|f| match f {
        crate::accept::ConnectFailure::Invalid(e) if e.witness_dependent => BlockTxError::InvalidWitness(e.reason),
        crate::accept::ConnectFailure::Invalid(e) => BlockTxError::Invalid(e.reason),
        crate::accept::ConnectFailure::Storage(e) => BlockTxError::Storage(e.msg),
    })?;
    // The fee total the coinbase may claim (the verdict already checked it).
    let mut created: std::collections::HashMap<([u8; 32], u32), u64> = std::collections::HashMap::new();
    let mut fees = 0u64;
    for (i, tx) in block.transactions.iter().enumerate() {
        if i > 0 {
            let mut inp = 0u64;
            for x in &tx.inputs {
                inp += match created.get(&(x.prev_txid, x.prev_index)) {
                    Some(v) => *v,
                    None => utxo_lookup(&x.prev_txid, x.prev_index).ok().flatten().map(|o| o.value).unwrap_or(0),
                };
            }
            fees += inp.saturating_sub(tx.outputs.iter().map(|o| o.value).sum::<u64>());
        }
        let txid = tx.txid();
        for (j, o) in tx.outputs.iter().enumerate() {
            created.insert((txid, j as u32), o.value);
        }
    }
    Ok(fees)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::TxInput;

    fn tx(locktime: u32, spk: Vec<u8>, value: u64) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput { prev_txid: [1; 32], prev_index: 0, script_sig: vec![], sequence: u32::MAX }],
            outputs: vec![TxOutput { value, script_pubkey: spk }],
            locktime,
        }
    }

    #[test]
    fn locktime_is_a_block_height() {
        assert!(check_tx_context_free(&tx(10, vec![0; 20], 10_000), 10).is_ok());
        assert!(check_tx_context_free(&tx(11, vec![0; 20], 10_000), 10).unwrap_err().contains("non-final"));
        assert!(check_tx_context_free(&tx(0, vec![0; 20], 10_000), 0).is_ok());
    }

    #[test]
    fn only_the_defined_output_kinds_and_no_dust() {
        assert!(check_tx_context_free(&tx(0, vec![0; 21], 10_000), 5).unwrap_err().contains("unsupported"));
        assert!(check_tx_context_free(&tx(0, vec![0; 20], 1), 5).is_err());
    }

    /// The 256-bit single-key output form (`0x04 ‖ hash32`) is an output
    /// kind from its activation height and, below it, refused with the bytes
    /// the code produced before the form existed. This binary's chain (GnB
    /// mainnet) never activates it.
    #[test]
    fn the_256_bit_key_hash_output_is_gated_by_its_own_height() {
        use crate::core::address256_activation::scoped_override_address256;
        let kh256 = |fill: u8| {
            let mut s = vec![key_hash256::KEY_HASH256_TAG];
            s.extend_from_slice(&[fill; 32]);
            s
        };
        let pays = tx(0, kh256(0x11), 10_000);
        const OLD: &str = "output 0: unsupported script_pubkey (33 bytes)";
        // The schedule of this chain: never.
        for h in [0, 1, 17_500, 1_000_000, u64::MAX - 1] {
            assert_eq!(check_tx_context_free(&pays, h), Err(OLD.to_string()), "height {h}");
        }
        assert_eq!(check_tx_context_free_under(&pays, 5, OutputRules::LEGACY), Err(OLD.to_string()));
        // Scheduled at 100, with the hardening upgrade (sighash v3) from 0.
        let _h = crate::core::activation::scoped_override(0);
        let _a = scoped_override_address256(100);
        assert_eq!(check_tx_context_free(&pays, 99), Err(OLD.to_string()));
        assert_eq!(check_tx_context_free(&pays, 100), Ok(()));
        assert_eq!(check_tx_context_free(&pays, 101), Ok(()));
        // Dust applies to the form as to every output.
        assert!(check_tx_context_free(&tx(0, kh256(0x11), 1), 100).is_err());
        // The other tags and lengths stay undefined at every height.
        for spk in [vec![0x04; 32], vec![0x04; 34], vec![0x05; 33], vec![0x03; 33], vec![0x00; 33], vec![0x04; 21]] {
            let n = spk.len();
            assert_eq!(
                check_tx_context_free(&tx(0, spk, 10_000), 100),
                Err(format!("output 0: unsupported script_pubkey ({n} bytes)"))
            );
        }
        // The two older kinds are untouched on both sides.
        let mut pol = vec![policy::POLICY_TAG];
        pol.extend_from_slice(&[0x22; 32]);
        for h in [99, 100] {
            assert_eq!(check_tx_context_free(&tx(0, vec![0; 20], 10_000), h), Ok(()));
            assert_eq!(check_tx_context_free(&tx(0, pol.clone(), 10_000), h), Ok(()));
        }
        // The form needs the hardening upgrade too: scheduled below it, it
        // starts at the hardening height.
        drop(_a);
        drop(_h);
        let _h = crate::core::activation::scoped_override(200);
        let _a = scoped_override_address256(100);
        assert_eq!(check_tx_context_free(&pays, 150), Err(OLD.to_string()));
        assert_eq!(check_tx_context_free(&pays, 200), Ok(()));
    }

    /// Audit F1: the revealed policy is checked against the spent output
    /// before any of its fields is read. A made-up policy with both
    /// timelocks unsatisfiable is reported as the mismatch, and no
    /// confirmation is looked up for it (the lookup panics here); the real
    /// policy is judged by its timelocks, with the lookup.
    #[test]
    fn a_revealed_policy_is_checked_against_the_output_before_its_timelocks() {
        let key = |_| crate::crypto::generate_keypair().0;
        let real = policy::SpendPolicy::new(1, vec![key(0)], 0, 5).unwrap();
        let fake = policy::SpendPolicy::new(1, vec![key(1)], 1_000, 7).unwrap();
        let prev = TxOutput { value: 10_000, script_pubkey: real.script_pubkey() };
        let spend = |p: &policy::SpendPolicy| {
            let mut t = tx(0, vec![0; 20], 5_000);
            t.inputs[0].script_sig = policy::PolicyWitness { policy: p.clone(), signatures: vec![(0, vec![1; 64])] }.encode();
            t
        };
        let never = |_: &[u8; 32]| -> Result<Option<u64>, String> { panic!("no lookup for a made-up policy") };
        let e = check_policy_spends_with_confirmations(&spend(&fake), &[prev.clone()], 10, &never).unwrap_err();
        assert_eq!(e, "policy does not match the output at input 0");

        let four = |_: &[u8; 32]| -> Result<Option<u64>, String> { Ok(Some(4)) };
        let e = check_policy_spends_with_confirmations(&spend(&real), &[prev.clone()], 10, &four).unwrap_err();
        assert!(e.contains("relative timelock: 4 confirmations < 5"), "{e}");
        let five = |_: &[u8; 32]| -> Result<Option<u64>, String> { Ok(Some(5)) };
        check_policy_spends_with_confirmations(&spend(&real), &[prev], 10, &five).unwrap();
    }
}
