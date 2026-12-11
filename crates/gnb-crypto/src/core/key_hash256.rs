//! The 256-bit single-key output form (docs/DESIGN-address-256.md).
//!
//! A single-key output used to commit to 20 bytes of the hash of its public
//! key (`SHA3-256(pk)[..20]`, the 20-byte `script_pubkey`). This form commits
//! to all 32:
//!
//! ```text
//! script_pubkey = 0x04 ‖ SHA3-256(enveloped_public_key)        33 bytes
//!                 ^tag    ^32 bytes, no truncation
//! ```
//!
//! * `0x04` is [`KEY_HASH256_TAG`]. A 33-byte script is told apart by its
//!   first byte: `0x02` is a spend policy ([`super::policy::POLICY_TAG`]),
//!   `0x04` is this form, anything else is not an output. A 20-byte script is
//!   the legacy key hash. Lengths and tags are disjoint, so no script is two
//!   forms, and a witness is checked against exactly the form of the script
//!   it spends: the legacy rule compares 20 bytes with a 20-byte script, this
//!   rule compares 32 bytes with the 32 bytes after the tag. Neither ever
//!   compares a prefix.
//! * `enveloped_public_key` is the suite-enveloped encoding of the key,
//!   `B1 0C ‖ suite u16 LE ‖ body` (`crypto::split_envelope`), so the hash
//!   commits to the signature suite. The hybrid suite 0x0001 also has a raw
//!   encoding (the body alone, exactly `crypto::legacy_hybrid_pubkey_len()`
//!   bytes; the genesis carry-over commits to it in 20-byte outputs). That
//!   encoding is **not** accepted in a witness spending this form: one key
//!   has one 256-bit script. [`enveloped_public_key`] maps a raw hybrid key
//!   to its enveloped encoding (`policy::key_identity`) for wallets.
//! * The hash is plain SHA3-256 (FIPS 202) of those bytes: no domain tag
//!   (the script's tag byte and length already separate the forms), no
//!   second hash.
//!
//! # Witness
//!
//! The witness of an input spending this form is the single-key witness of
//! sighash v3, unchanged: `[u32 LE sig_len][sig][u32 LE pk_len][pk]`, `sig`
//! canonical (`sighash::canonical_witness_under`). The rule that differs is
//! the ownership check ([`witness_key_matches`]): `pk` is enveloped and
//! `SHA3-256(pk)` equals the 32 bytes after the tag. The signature rule is
//! the one of every single-key input (`crypto::verify_bound_under` over the
//! sighash-v3 digest, which commits to the spent script and so to this form).
//!
//! # Gate
//!
//! The form exists only from its activation height
//! ([`super::address256_activation`]) and only where sighash v3 is in force:
//! [`OutputRules`] carries that decision, and [`output_form`] is
//! `policy::output_kind` plus this form under those rules. With
//! [`OutputRules::LEGACY`] every function here answers exactly as the code
//! did before the form existed.

use std::borrow::Cow;

use sha3::{Digest, Sha3_256};

use super::policy;
use super::{activation, address256_activation, ChainId};

/// First byte of a 256-bit single-key `script_pubkey`.
pub const KEY_HASH256_TAG: u8 = 0x04;

/// Length of a 256-bit single-key `script_pubkey`: the tag and the hash.
pub const KEY_HASH256_SPK_LEN: usize = 33;

/// Length of the committed hash.
pub const KEY_HASH256_LEN: usize = 32;

/// Whether `script_pubkey` has the layout of the form (33 bytes starting
/// with [`KEY_HASH256_TAG`]). Structure only: whether such a script is a
/// valid output at a height is [`output_form`]'s answer.
pub fn is_script(script_pubkey: &[u8]) -> bool {
    script_pubkey.len() == KEY_HASH256_SPK_LEN && script_pubkey[0] == KEY_HASH256_TAG
}

/// The output script committing to `hash`.
pub fn script(hash: &[u8; KEY_HASH256_LEN]) -> Vec<u8> {
    let mut s = Vec::with_capacity(KEY_HASH256_SPK_LEN);
    s.push(KEY_HASH256_TAG);
    s.extend_from_slice(hash);
    s
}

/// The 32 committed bytes of a script of the form; `None` for anything else.
pub fn script_hash(script_pubkey: &[u8]) -> Option<[u8; KEY_HASH256_LEN]> {
    if !is_script(script_pubkey) {
        return None;
    }
    let mut hash = [0u8; KEY_HASH256_LEN];
    hash.copy_from_slice(&script_pubkey[1..]);
    Some(hash)
}

/// Why a public key has no 256-bit script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyHash256Error {
    /// The bytes are neither a suite envelope nor the raw hybrid encoding.
    NotAPublicKey,
}

impl std::fmt::Display for KeyHash256Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyHash256Error::NotAPublicKey => f.write_str(
                "public key is neither a suite envelope nor the raw hybrid encoding; it has no 256-bit address"),
        }
    }
}

impl std::error::Error for KeyHash256Error {}

/// The encoding of `public_key` the form commits to: the key itself when it
/// carries a suite envelope, `B1 0C 01 00 ‖ key` when it is the raw hybrid
/// encoding (`policy::key_identity`). Format only; the key material is not
/// checked.
pub fn enveloped_public_key(public_key: &[u8]) -> Result<Cow<'_, [u8]>, KeyHash256Error> {
    let identity = policy::key_identity(public_key);
    if is_enveloped_encoding(&identity) {
        Ok(identity)
    } else {
        Err(KeyHash256Error::NotAPublicKey)
    }
}

/// `SHA3-256` of the enveloped encoding of `public_key`.
pub fn hash_public_key(public_key: &[u8]) -> Result<[u8; KEY_HASH256_LEN], KeyHash256Error> {
    Ok(Sha3_256::digest(&*enveloped_public_key(public_key)?).into())
}

/// The 256-bit output script of `public_key` (given in either encoding).
pub fn script_for_public_key(public_key: &[u8]) -> Result<Vec<u8>, KeyHash256Error> {
    Ok(script(&hash_public_key(public_key)?))
}

/// The enveloped encoding and nothing else: a suite envelope whose total
/// length is not the raw hybrid length (a string of exactly that length is
/// read as a raw hybrid key by `crypto::public_key_suite_under`, whatever
/// its first bytes are).
fn is_enveloped_encoding(public_key: &[u8]) -> bool {
    public_key.len() != crate::crypto::legacy_hybrid_pubkey_len() && crate::crypto::split_envelope(public_key).is_some()
}

/// Consensus ownership rule of the form: the witness public key is the
/// enveloped encoding and its SHA3-256 equals the 32 bytes the script
/// commits to. All 32 bytes are compared; a script of any other form never
/// matches.
pub fn witness_key_matches(public_key: &[u8], script_pubkey: &[u8]) -> bool {
    is_script(script_pubkey)
        && is_enveloped_encoding(public_key)
        && Sha3_256::digest(public_key)[..] == script_pubkey[1..]
}

/// Which output forms exist for a block (the gate of this form).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutputRules {
    key_hash256: bool,
}

impl OutputRules {
    /// The two forms of every height before the activation: a 20-byte key
    /// hash and a 33-byte policy.
    pub const LEGACY: OutputRules = OutputRules { key_hash256: false };

    /// Those two and the 256-bit single-key form.
    pub const KEY_HASH256: OutputRules = OutputRules { key_hash256: true };

    /// The rules of a block at header height `height`: the form exists iff
    /// both its own activation and the first hardening upgrade (sighash v3,
    /// under which alone it is spent) are in force.
    pub const fn at(height: u64, address256_activation_height: u64, hardening_activation_height: u64) -> OutputRules {
        OutputRules {
            key_hash256: activation::is_active_at(height, address256_activation_height)
                && activation::is_active_at(height, hardening_activation_height),
        }
    }

    /// [`Self::at`] under the process-wide activation heights (the node's
    /// chain; a test's `scoped_override_address256` / `scoped_override`).
    pub fn for_height(height: u64) -> OutputRules {
        Self::at(
            height,
            address256_activation::address256_activation_height(),
            activation::hardening_activation_height(),
        )
    }

    /// [`Self::at`] for a signer of chain `chain_id` (wallets): the block the
    /// payment targets is at `next_block_height`.
    pub fn for_signer(next_block_height: u64, chain_id: ChainId) -> OutputRules {
        Self::at(
            next_block_height,
            address256_activation::address256_activation_height_for_signer(chain_id),
            activation::hardening_activation_height_for_signer(chain_id),
        )
    }

    /// Whether the 256-bit single-key form exists under these rules.
    pub const fn key_hash256(self) -> bool {
        self.key_hash256
    }
}

/// The form of an output script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputForm {
    /// 20-byte `SHA3-256(pubkey)[..20]`.
    PubkeyHash,
    /// 33-byte `0x02 ‖ policy_hash`.
    Policy,
    /// 33-byte `0x04 ‖ SHA3-256(enveloped pubkey)`.
    KeyHash256,
}

/// Classify a `script_pubkey` under `rules`; `None` if it is not a valid
/// output there. Under [`OutputRules::LEGACY`] this is `policy::output_kind`
/// exactly.
pub fn output_form(script_pubkey: &[u8], rules: OutputRules) -> Option<OutputForm> {
    match policy::output_kind(script_pubkey) {
        Some(policy::OutputKind::PubkeyHash) => Some(OutputForm::PubkeyHash),
        Some(policy::OutputKind::Policy) => Some(OutputForm::Policy),
        None if rules.key_hash256() && is_script(script_pubkey) => Some(OutputForm::KeyHash256),
        None => None,
    }
}

/// [`output_form`] for a block at header height `height` under the
/// process-wide activation heights.
pub fn output_form_at(script_pubkey: &[u8], height: u64) -> Option<OutputForm> {
    output_form(script_pubkey, OutputRules::for_height(height))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::activation::NEVER;
    use crate::crypto;

    /// The enveloped hybrid key of seed 0x42. (The hash itself is pinned
    /// against an independent implementation by the Python reference's
    /// vectors: `tests/obb_address256_vectors.rs`, section `keys`.)
    fn seed42() -> Vec<u8> {
        crypto::generate_keypair_from_seed(&[0x42; 32]).unwrap().0
    }

    #[test]
    fn layout_is_tag_then_the_whole_hash() {
        let pk = seed42();
        assert_eq!(pk.len(), 3_749);
        let s = script_for_public_key(&pk).unwrap();
        assert_eq!(s.len(), KEY_HASH256_SPK_LEN);
        assert_eq!(s[0], KEY_HASH256_TAG);
        assert_eq!(s[1..], Sha3_256::digest(&pk)[..]);
        assert!(is_script(&s));
        assert_eq!(script_hash(&s), Some(Sha3_256::digest(&pk).into()));
        assert_eq!(script(&script_hash(&s).unwrap()), s);
        // The legacy script of the same enveloped key is the first 20 bytes
        // of the same hash: related, but a different script and form.
        assert_eq!(s[1..21], Sha3_256::digest(&pk)[..20]);
    }

    #[test]
    fn raw_and_enveloped_encodings_have_one_script() {
        let pk = seed42();
        let raw = pk[4..].to_vec();
        assert_eq!(raw.len(), crypto::legacy_hybrid_pubkey_len());
        assert_eq!(script_for_public_key(&raw), script_for_public_key(&pk));
        assert!(matches!(enveloped_public_key(&pk), Ok(Cow::Borrowed(_))));
        assert_eq!(&*enveloped_public_key(&raw).unwrap(), pk.as_slice());
        // Not the hash of the raw bytes.
        assert_ne!(script_for_public_key(&raw).unwrap()[1..], Sha3_256::digest(&raw)[..]);
        for junk in [&b""[..], b"short", &[0u8; 100], &[0xB1, 0x0C]] {
            assert_eq!(script_for_public_key(junk), Err(KeyHash256Error::NotAPublicKey));
        }
    }

    #[test]
    fn the_witness_key_is_enveloped_and_all_32_bytes_count() {
        let pk = seed42();
        let raw = pk[4..].to_vec();
        let s = script_for_public_key(&pk).unwrap();
        assert!(witness_key_matches(&pk, &s));
        // The raw encoding of the same key is not the committed encoding...
        assert!(!witness_key_matches(&raw, &s));
        // ...and a script committing to the hash of the raw bytes is owned by
        // no witness: the raw encoding is refused whatever the script says.
        let of_raw = script(&Sha3_256::digest(&raw).into());
        assert!(!witness_key_matches(&raw, &of_raw));
        assert!(!witness_key_matches(&pk, &of_raw));
        // Every one of the 32 bytes is compared.
        for i in 1..KEY_HASH256_SPK_LEN {
            let mut t = s.clone();
            t[i] ^= 0x01;
            assert!(!witness_key_matches(&pk, &t), "byte {i}");
        }
        // Never a prefix or another form: the legacy 20-byte script of the
        // key, the policy tag, a truncated or extended script.
        let legacy = Sha3_256::digest(&pk)[..20].to_vec();
        assert!(!witness_key_matches(&pk, &legacy));
        let mut policy_tagged = s.clone();
        policy_tagged[0] = policy::POLICY_TAG;
        assert!(!witness_key_matches(&pk, &policy_tagged));
        assert!(!witness_key_matches(&pk, &s[..32]));
        let mut long = s.clone();
        long.push(0);
        assert!(!witness_key_matches(&pk, &long));
    }

    #[test]
    fn a_string_of_the_raw_hybrid_length_is_never_an_enveloped_key() {
        // Even one that happens to start with the envelope magic.
        let mut k = vec![0u8; crypto::legacy_hybrid_pubkey_len()];
        k[..4].copy_from_slice(&[0xB1, 0x0C, 0x01, 0x00]);
        let s = script(&Sha3_256::digest(&k).into());
        assert!(!witness_key_matches(&k, &s));
        // As a wallet input it is a raw key and gets the envelope.
        let wrapped = enveloped_public_key(&k).unwrap();
        assert_eq!(wrapped.len(), k.len() + 4);
        assert_eq!(wrapped[4..], k[..]);
    }

    #[test]
    fn forms_are_disjoint_and_gated() {
        let kh = script(&[7u8; 32]);
        let mut pol = kh.clone();
        pol[0] = policy::POLICY_TAG;
        let legacy = vec![7u8; 20];
        for rules in [OutputRules::LEGACY, OutputRules::KEY_HASH256] {
            assert_eq!(output_form(&legacy, rules), Some(OutputForm::PubkeyHash));
            assert_eq!(output_form(&pol, rules), Some(OutputForm::Policy));
            // Every other length and every other tag is no output.
            for len in [0usize, 1, 19, 21, 32, 34, 64] {
                assert_eq!(output_form(&vec![KEY_HASH256_TAG; len], rules), None, "{len}");
            }
            for tag in (0u8..=255).filter(|t| *t != policy::POLICY_TAG && *t != KEY_HASH256_TAG) {
                let mut s = kh.clone();
                s[0] = tag;
                assert_eq!(output_form(&s, rules), None, "tag {tag:#04x}");
            }
        }
        assert_eq!(output_form(&kh, OutputRules::LEGACY), None);
        assert_eq!(output_form(&kh, OutputRules::KEY_HASH256), Some(OutputForm::KeyHash256));
        // Under the legacy rules the classifier is `policy::output_kind`.
        for s in [&legacy, &pol, &kh, &vec![0u8; 5]] {
            assert_eq!(output_form(s, OutputRules::LEGACY).is_some(), policy::output_kind(s).is_some());
        }
        // `policy::output_kind` itself does not know the form at any height.
        assert_eq!(policy::output_kind(&kh), None);
    }

    #[test]
    fn rules_need_both_heights() {
        assert_eq!(OutputRules::at(99, 100, 0), OutputRules::LEGACY);
        assert_eq!(OutputRules::at(100, 100, 0), OutputRules::KEY_HASH256);
        assert_eq!(OutputRules::at(u64::MAX - 1, NEVER, 0), OutputRules::LEGACY);
        // Scheduled below the hardening height: still only from sighash v3.
        assert_eq!(OutputRules::at(150, 100, 200), OutputRules::LEGACY);
        assert_eq!(OutputRules::at(200, 100, 200), OutputRules::KEY_HASH256);
        assert_eq!(OutputRules::at(0, 0, 0), OutputRules::KEY_HASH256);
        assert!(!OutputRules::LEGACY.key_hash256());
        assert!(OutputRules::KEY_HASH256.key_hash256());
    }

    #[test]
    fn process_wide_rules_follow_the_overrides() {
        let _h = activation::scoped_override(10);
        {
            let _a = address256_activation::scoped_override_address256(20);
            assert_eq!(OutputRules::for_height(19), OutputRules::LEGACY);
            assert_eq!(OutputRules::for_height(20), OutputRules::KEY_HASH256);
            assert_eq!(OutputRules::for_signer(19, ChainId::ObenBlockMainnet), OutputRules::LEGACY);
            assert_eq!(OutputRules::for_signer(20, ChainId::ObenBlockMainnet), OutputRules::KEY_HASH256);
            let kh = script(&[1u8; 32]);
            assert_eq!(output_form_at(&kh, 19), None);
            assert_eq!(output_form_at(&kh, 20), Some(OutputForm::KeyHash256));
        }
        {
            let _a = address256_activation::scoped_override_address256(5);
            assert_eq!(OutputRules::for_height(9), OutputRules::LEGACY);
            assert_eq!(OutputRules::for_height(10), OutputRules::KEY_HASH256);
        }
        // Without an override of this gate: the chain's schedule.
        assert_eq!(OutputRules::for_signer(u64::MAX - 1, ChainId::Mainnet), OutputRules::LEGACY);
        assert_eq!(OutputRules::for_signer(u64::MAX - 1, ChainId::ObenBlockMainnet), OutputRules::LEGACY);
    }
}

/// Spends of the form through the complete input-script rule
/// (`sighash::verify_tx_scripts_with`): real keys, real signatures.
#[cfg(test)]
mod spend_tests {
    use super::*;
    use crate::core::activation::NEVER;
    use crate::core::sighash::{self, SighashV3Precomputed, TX_VERSION_V3};
    use crate::core::{Transaction, TxInput, TxOutput};
    use crate::crypto;

    const CHAIN: ChainId = ChainId::Mainnet;
    /// The form's activation height in these tests (hardening from 0).
    const ACT: u64 = 100;

    struct Signer {
        pk: Vec<u8>,
        sk: Vec<u8>,
    }

    fn signer(seed: u8) -> Signer {
        let (pk, sk) = crypto::generate_keypair_from_seed(&[seed; 32]).unwrap();
        Signer { pk, sk }
    }

    fn legacy_script(pk: &[u8]) -> Vec<u8> {
        Sha3_256::digest(pk)[..20].to_vec()
    }

    /// A version-3 transaction whose one input spends a coin locked by
    /// `prev_script`, signed by `s` (suite 0x0001) over the digest that
    /// commits to that script, with `witness_pk` as the witness public key.
    fn spend(s: &Signer, witness_pk: &[u8], prev_script: &[u8]) -> (Transaction, Vec<TxOutput>) {
        let prevouts = vec![TxOutput { value: 1_000_000, script_pubkey: prev_script.to_vec() }];
        let mut tx = Transaction {
            version: TX_VERSION_V3,
            inputs: vec![TxInput { prev_txid: [0x5A; 32], prev_index: 1, script_sig: vec![], sequence: u32::MAX }],
            outputs: vec![TxOutput { value: 900_000, script_pubkey: vec![0x77; 20] }],
            locktime: 0,
        };
        let pre = SighashV3Precomputed::new(&tx, &prevouts).unwrap();
        let digest = pre.digest(0, crypto::SUITE_MLDSA65_FALCON1024, CHAIN).unwrap();
        let sig = crypto::sign_bound(&s.sk, &digest).unwrap();
        tx.inputs[0].script_sig = Transaction::build_script_sig(&sig, witness_pk);
        (tx, prevouts)
    }

    /// The rule at `height` with the form activating at [`ACT`].
    fn verify(tx: &Transaction, prevouts: &[TxOutput], height: u64) -> Result<(), String> {
        sighash::verify_tx_scripts_with(tx, prevouts, CHAIN, height, 0, 0, ACT).map(|_| ())
    }

    /// The rule of the code before the form existed (no such gate).
    fn verify_before_the_form(tx: &Transaction, prevouts: &[TxOutput], height: u64) -> Result<(), String> {
        sighash::verify_tx_scripts_at(tx, prevouts, CHAIN, height, 0, 0).map(|_| ())
    }

    #[test]
    #[cfg_attr(miri, ignore = "signs and verifies through the PQClean C code, which Miri cannot execute")]
    fn a_spend_verifies_from_the_activation_and_is_refused_exactly_as_before_below_it() {
        let a = signer(0xA1);
        let script = script_for_public_key(&a.pk).unwrap();
        let (tx, prevouts) = spend(&a, &a.pk, &script);
        assert_eq!(verify(&tx, &prevouts, ACT), Ok(()));
        assert_eq!(verify(&tx, &prevouts, ACT + 1_000_000), Ok(()));
        // Below the activation: the verdict and the error bytes of the code
        // that never knew the form, at every height.
        let old = verify_before_the_form(&tx, &prevouts, ACT - 1).unwrap_err();
        assert_eq!(old, "pubkey mismatch at input 0");
        assert_eq!(verify(&tx, &prevouts, ACT - 1), Err(old.clone()));
        assert_eq!(verify(&tx, &prevouts, 0), Err(old.clone()));
        assert_eq!(verify_before_the_form(&tx, &prevouts, ACT), Err(old.clone()));
        assert_eq!(sighash::verify_tx_scripts_with(&tx, &prevouts, CHAIN, u64::MAX - 1, 0, 0, NEVER).map(|_| ()), Err(old));
    }

    #[test]
    #[cfg_attr(miri, ignore = "signs and verifies through the PQClean C code, which Miri cannot execute")]
    fn only_the_committed_key_in_its_enveloped_encoding_spends() {
        let a = signer(0xA1);
        let b = signer(0xB2);
        let script = script_for_public_key(&a.pk).unwrap();
        // Another key, correctly signed by that key.
        let (tx, prevouts) = spend(&b, &b.pk, &script);
        assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
        // The right public key, signed by the wrong secret key.
        let (tx, prevouts) = spend(&b, &a.pk, &script);
        assert_eq!(verify(&tx, &prevouts, ACT), Err("invalid signature at input 0".into()));
        // The raw encoding of the right key (a valid witness key for a
        // legacy output) does not spend the form...
        let raw = a.pk[4..].to_vec();
        let (tx, prevouts) = spend(&a, &raw, &script);
        assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
        // ...and an output committing to the hash of the raw bytes is spent
        // by neither encoding (wallets hash the enveloped encoding only).
        let of_raw = super::script(&Sha3_256::digest(&raw).into());
        for witness_pk in [&raw, &a.pk] {
            let (tx, prevouts) = spend(&a, witness_pk, &of_raw);
            assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
        }
        // The same raw key still spends its legacy 20-byte output.
        let (tx, prevouts) = spend(&a, &raw, &legacy_script(&raw));
        assert_eq!(verify(&tx, &prevouts, ACT), Ok(()));
    }

    /// No script is owned through a prefix of another form's hash, in either
    /// direction, with the form active.
    #[test]
    #[cfg_attr(miri, ignore = "signs and verifies through the PQClean C code, which Miri cannot execute")]
    fn cross_form_spends_are_refused_in_both_directions() {
        let a = signer(0xA1);
        let hash: [u8; 32] = Sha3_256::digest(&a.pk).into();
        let kh256 = super::script(&hash);
        let legacy = legacy_script(&a.pk);
        assert_eq!(legacy[..], hash[..20]);

        // Both scripts of the key are its own, each under its own rule.
        for script in [&kh256, &legacy] {
            let (tx, prevouts) = spend(&a, &a.pk, script);
            assert_eq!(verify(&tx, &prevouts, ACT), Ok(()));
        }

        // New form whose first 20 hash bytes are the key's legacy hash but
        // whose other 12 differ: not the key's.
        let mut near = hash;
        near[31] ^= 0x01;
        let (tx, prevouts) = spend(&a, &a.pk, &super::script(&near));
        assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
        let mut near = hash;
        near[20] ^= 0x80;
        let (tx, prevouts) = spend(&a, &a.pk, &super::script(&near));
        assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));

        // Legacy 20-byte script made of the first 20 bytes of the 33-byte
        // script (tag included), or of bytes 12..32 of the hash: not the key's.
        for squat in [kh256[..20].to_vec(), hash[12..].to_vec()] {
            let (tx, prevouts) = spend(&a, &a.pk, &squat);
            assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
        }

        // The same 32 bytes under the policy tag are a policy output: the
        // single-key witness is not a policy witness...
        let mut as_policy = kh256.clone();
        as_policy[0] = policy::POLICY_TAG;
        let (tx, prevouts) = spend(&a, &a.pk, &as_policy);
        assert!(verify(&tx, &prevouts, ACT).unwrap_err().starts_with("malformed policy witness at input 0"));
        // ...and a policy witness does not spend the single-key form.
        let pol = policy::SpendPolicy::new(1, vec![a.pk.clone()], 0, 0).unwrap();
        let (mut tx, prevouts) = spend(&a, &a.pk, &kh256);
        let (sig, _) = Transaction::parse_script_sig_exact(&tx.inputs[0].script_sig).unwrap();
        tx.inputs[0].script_sig = policy::PolicyWitness { policy: pol, signatures: vec![(0, sig.to_vec())] }.encode();
        assert!(verify(&tx, &prevouts, ACT).unwrap_err().starts_with("input 0: non-canonical script_sig framing"));

        // Any other tag is no output form at all.
        let mut other_tag = kh256.clone();
        other_tag[0] = 0x05;
        let (tx, prevouts) = spend(&a, &a.pk, &other_tag);
        assert_eq!(verify(&tx, &prevouts, ACT), Err("pubkey mismatch at input 0".into()));
    }

    /// Sighash v3 commits to the spent script: a signature made for the
    /// key's legacy coin is not a signature for its 256-bit coin at the same
    /// outpoint and value, and the reverse.
    #[test]
    #[cfg_attr(miri, ignore = "signs and verifies through the PQClean C code, which Miri cannot execute")]
    fn a_signature_is_bound_to_the_form_it_spends() {
        let a = signer(0xA1);
        let kh256 = script_for_public_key(&a.pk).unwrap();
        let legacy = legacy_script(&a.pk);
        let (tx, _) = spend(&a, &a.pk, &legacy);
        let as_kh256 = vec![TxOutput { value: 1_000_000, script_pubkey: kh256.clone() }];
        assert_eq!(verify(&tx, &as_kh256, ACT), Err("invalid signature at input 0".into()));
        let (tx, _) = spend(&a, &a.pk, &kh256);
        let as_legacy = vec![TxOutput { value: 1_000_000, script_pubkey: legacy }];
        assert_eq!(verify(&tx, &as_legacy, ACT), Err("invalid signature at input 0".into()));
    }

    /// The form is spent only under sighash v3: a caller that pairs the
    /// form's rules with the v2 digest gets a refusal, not a v2 spend.
    #[test]
    #[cfg_attr(miri, ignore = "signs and verifies through the PQClean C code, which Miri cannot execute")]
    fn the_form_has_no_sighash_v2_spend() {
        let a = signer(0xA1);
        let script = script_for_public_key(&a.pk).unwrap();
        let prevouts = vec![TxOutput { value: 1_000_000, script_pubkey: script }];
        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxInput { prev_txid: [0x5A; 32], prev_index: 1, script_sig: vec![], sequence: u32::MAX }],
            outputs: vec![TxOutput { value: 900_000, script_pubkey: vec![0x77; 20] }],
            locktime: 0,
        };
        let sig = crypto::sign(&a.sk, &tx.sighash(0, CHAIN)).unwrap();
        tx.inputs[0].script_sig = Transaction::build_script_sig(&sig, &a.pk);
        let err = sighash::check_input_witnesses_with(
            &tx, &prevouts, sighash::SighashVersion::V2, crypto::SuiteRules::LEGACY, OutputRules::KEY_HASH256,
        ).unwrap_err();
        assert!(err.starts_with("pubkey mismatch at input 0"), "{err}");
        // Through the height-derived rules the pairing cannot arise: the
        // form scheduled below the hardening height starts at that height.
        assert_eq!(
            sighash::verify_tx_scripts_with(&tx, &prevouts, CHAIN, 150, 200, NEVER, 100).map(|_| ()),
            Err("pubkey mismatch at input 0".into())
        );
    }
}
