//! Bounded GnB address codec; no transaction or consensus encoding lives here.
//!
//! The checksum, alphabet and case rules follow Bitcoin BIP 173 / BIP 350:
//! https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
//! https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
//! BIP 350's constant avoids the original Bech32 insertion weakness. Including
//! the HRP binds transcription checks to the network. Our first data word, 2,
//! is a GnB *address format* version, not a Bitcoin witness/consensus version.
//! This checksum is not authentication and these are not Bitcoin addresses.

use super::{AddressError, AddressFamily, Network};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32M: u32 = 0x2bc830a3;
const FORMAT_VERSION: u8 = 2;

/// HRP of a v2 address of `family` on `network`. ObenBlock's regtest uses
/// the testnet slot of [`Network`], so its HRP is `tobb` (like `tgnb`).
pub(super) fn hrp(family: AddressFamily, network: Network) -> &'static str {
    match (family, network) {
        (AddressFamily::Gnb, Network::Mainnet) => "gnb",
        (AddressFamily::Gnb, Network::Testnet) => "tgnb",
        (AddressFamily::ObenBlock, Network::Mainnet) => "obb",
        (AddressFamily::ObenBlock, Network::Testnet) => "tobb",
    }
}

/// Version 2 begins with `z`, disjoint from all exact legacy prefixes. This
/// leaves legacy acceptance and diagnostics unchanged, including hex casing.
/// Only the HRPs `family` accepts are candidates, so a GnB parser keeps its
/// exact pre-ObenBlock diagnostics for `obb1z…` strings.
pub(super) fn is_v2_candidate(s: &str, family: AddressFamily) -> bool {
    // Bytes, not `str` slices: an untrusted string may split a UTF-8
    // character anywhere, and only an ASCII match is a candidate.
    let bytes = s.as_bytes();
    family.accepted().iter().any(|&f| {
        [Network::Mainnet, Network::Testnet].into_iter().any(|n| {
            let hrp = hrp(f, n).as_bytes();
            bytes.len() >= hrp.len() + 2
                && bytes[..hrp.len()].eq_ignore_ascii_case(hrp)
                && bytes[hrp.len()..hrp.len() + 2].eq_ignore_ascii_case(b"1z")
        })
    })
}

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    let mut check = 1u32;
    for value in values {
        let top = check >> 25;
        check = ((check & 0x1ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if top & (1 << bit) != 0 {
                check ^= generator;
            }
        }
    }
    check
}

fn hrp_words(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|c| c & 31))
}

fn encode(hrp: &str, words: &[u8]) -> String {
    let check = polymod(hrp_words(hrp).chain(words.iter().copied()).chain([0; 6])) ^ BECH32M;
    let mut encoded = String::with_capacity(hrp.len() + 1 + words.len() + 6);
    encoded.push_str(hrp);
    encoded.push('1');
    for &word in words {
        encoded.push(char::from(CHARSET[usize::from(word)]));
    }
    for shift in (0..6).rev() {
        encoded.push(char::from(CHARSET[((check >> (shift * 5)) & 31) as usize]));
    }
    encoded
}

fn decode(s: &str) -> Result<(String, Vec<u8>), AddressError> {
    // Check before allocating or lowercasing. Every supported address is ASCII.
    if s.len() > 90 || s.bytes().any(|c| !(33..=126).contains(&c)) {
        return Err(AddressError::BadEncoding);
    }
    if s.bytes().any(|c| c.is_ascii_lowercase()) && s.bytes().any(|c| c.is_ascii_uppercase()) {
        return Err(AddressError::BadEncoding);
    }
    let lower = s.to_ascii_lowercase();
    let separator = lower.rfind('1').ok_or(AddressError::BadEncoding)?;
    if separator == 0 || lower.len() - separator - 1 < 6 {
        return Err(AddressError::BadEncoding);
    }
    let (hrp, encoded) = lower.split_at(separator);
    let mut words = Vec::with_capacity(encoded.len() - 1);
    for c in encoded.bytes().skip(1) {
        let word = CHARSET
            .iter()
            .position(|&candidate| candidate == c)
            .ok_or(AddressError::BadEncoding)?;
        words.push(word as u8);
    }
    if polymod(hrp_words(hrp).chain(words.iter().copied())) != BECH32M {
        return Err(AddressError::BadChecksum);
    }
    words.truncate(words.len() - 6);
    Ok((hrp.to_owned(), words))
}

// Private callers use only 8->5 (encoding) and 5->8 (strict decoding). The
// accumulator is masked to the maximum live bits, independently of word size.
fn convert_bits(data: &[u8], from: u8, to: u8, pad: bool) -> Option<Vec<u8>> {
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    let max_value = (1u32 << to) - 1;
    let max_accumulator = (1u32 << (from + to - 1)) - 1;
    let mut result = Vec::new();
    for &value in data {
        if u32::from(value) >> from != 0 {
            return None;
        }
        accumulator = ((accumulator << from) | u32::from(value)) & max_accumulator;
        bits += from;
        while bits >= to {
            bits -= to;
            result.push(((accumulator >> bits) & max_value) as u8);
        }
    }
    if pad {
        if bits != 0 {
            result.push(((accumulator << (to - bits)) & max_value) as u8);
        }
    } else if bits >= from || ((accumulator << (to - bits)) & max_value) != 0 {
        return None;
    }
    Some(result)
}

pub(super) fn encode_address(family: AddressFamily, network: Network, kind: u8, hash: &[u8]) -> String {
    debug_assert!((kind == 0 && hash.len() == 20) || (kind == 1 && hash.len() == 32));
    let hrp = hrp(family, network);
    let mut words = vec![FORMAT_VERSION, kind];
    // Every byte fits in eight bits; failure is impossible for this conversion.
    words.extend(convert_bits(hash, 8, 5, true).expect("8-bit bytes"));
    encode(hrp, &words)
}

// ── Format version 3: the 256-bit single-key destination (ObenBlock) ────────

/// Address format version of the 256-bit single-key destination
/// (`core::key_hash256`, docs/ADDRESS-V2.md "Format version 3"). The first
/// data word, so every such string starts `obb1r` / `tobb1r`.
const FORMAT_VERSION_256: u8 = 3;

/// The only kind defined under format version 3: a single key, 32-byte hash.
const KIND_256_SINGLE_KEY: u8 = 0;

/// Format version 3 is defined for ObenBlock's HRPs only (`obb`, `tobb`):
/// GnB has no 256-bit output form, and its parsers refuse these strings as
/// they always did.
fn hrp_256(network: Network) -> &'static str {
    hrp(AddressFamily::ObenBlock, network)
}

/// Whether `s` starts (ASCII, case-insensitive) with an ObenBlock HRP, the
/// separator and the version-3 word `r`, and `family` is ObenBlock. Disjoint
/// from every legacy prefix (`obb1q`/`obb1t`/`obb1m`/`obb1n`) and from
/// version 2 (`…1z`).
pub(super) fn is_v3_candidate(s: &str, family: AddressFamily) -> bool {
    if family != AddressFamily::ObenBlock {
        return false;
    }
    let bytes = s.as_bytes();
    [Network::Mainnet, Network::Testnet].into_iter().any(|n| {
        let hrp = hrp_256(n).as_bytes();
        bytes.len() >= hrp.len() + 2
            && bytes[..hrp.len()].eq_ignore_ascii_case(hrp)
            && bytes[hrp.len()..hrp.len() + 2].eq_ignore_ascii_case(b"1r")
    })
}

/// The version-3 string of a 256-bit single-key hash: Bech32m over the data
/// words `[3, 0] ‖ words(hash)` (2 + 52 = 54 words; the 256 hash bits fill
/// 52 five-bit words with 4 zero padding bits), then the 6 checksum words:
/// 64 characters on mainnet (`obb1r…`), 65 on regtest (`tobb1r…`).
pub(super) fn encode_address256(network: Network, hash: &[u8; 32]) -> String {
    let mut words = vec![FORMAT_VERSION_256, KIND_256_SINGLE_KEY];
    words.extend(convert_bits(hash, 8, 5, true).expect("8-bit bytes"));
    encode(hrp_256(network), &words)
}

/// Decode a version-3 string (see [`is_v3_candidate`]): an ObenBlock HRP,
/// version word 3, kind word 0 and exactly 32 bytes with strict padding.
/// Every other combination is refused: version 3 with a 20-byte payload or
/// with the policy kind, a GnB HRP, an unknown kind.
pub(super) fn decode_address256(s: &str, family: AddressFamily) -> Result<(Network, [u8; 32]), AddressError> {
    let (decoded_hrp, words) = decode(s)?;
    if family != AddressFamily::ObenBlock {
        return Err(AddressError::BadPrefix);
    }
    let network = [Network::Mainnet, Network::Testnet]
        .into_iter()
        .find(|n| hrp_256(*n) == decoded_hrp)
        .ok_or(AddressError::BadPrefix)?;
    if words.len() < 2 || words[0] != FORMAT_VERSION_256 || words[1] != KIND_256_SINGLE_KEY {
        return Err(AddressError::BadEncoding);
    }
    let hash = convert_bits(&words[2..], 5, 8, false).ok_or(AddressError::BadEncoding)?;
    <[u8; 32]>::try_from(hash.as_slice()).map(|h| (network, h)).map_err(|_| AddressError::BadEncoding)
}

/// Decode a v2 address whose HRP `family` accepts (see [`is_v2_candidate`]).
pub(super) fn decode_address(s: &str, family: AddressFamily) -> Result<(Network, u8, Vec<u8>), AddressError> {
    let (decoded_hrp, words) = decode(s)?;
    let network = family
        .accepted()
        .iter()
        .flat_map(|&f| [Network::Mainnet, Network::Testnet].map(|n| (hrp(f, n), n)))
        .find(|(candidate, _)| *candidate == decoded_hrp)
        .map(|(_, n)| n)
        .ok_or(AddressError::BadPrefix)?;
    if words.len() < 2 || words[0] != FORMAT_VERSION {
        return Err(AddressError::BadEncoding);
    }
    let expected = match words[1] {
        0 => 20,
        1 => 32,
        _ => return Err(AddressError::BadEncoding),
    };
    let hash = convert_bits(&words[2..], 5, 8, false).ok_or(AddressError::BadEncoding)?;
    if hash.len() != expected {
        return Err(AddressError::BadEncoding);
    }
    Ok((network, words[1], hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_bip350_generic_checksum_vectors() {
        // Generic BIP 350 vectors test the checksum layer; their HRPs and data
        // are not valid GnB addresses. Source linked in the module comment.
        for valid in [
            "A1LQFN3A", "a1lqfn3a",
            "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v", "?1v759aa",
        ] {
            let (hrp, words) = decode(valid).unwrap_or_else(|e| panic!("{valid}: {e}"));
            assert_eq!(encode(&hrp, &words), valid.to_ascii_lowercase());
            assert!(decode_address(valid, AddressFamily::Gnb).is_err());
        }
        for invalid in [
            "\u{20}1xj0phk", "\u{7f}1g6xzxy", "\u{80}1vctc34",
            "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
            "qyrz8wqd2c9m", "1qyrz8wqd2c9m", "y1b0jsk6g", "lt1igcx5c0",
            "in1muywd", "mm1crxm3i", "au1s5cgom", "M1VUXWEZ", "16plkw9", "1p2gdwpf",
        ] {
            assert!(decode(invalid).is_err(), "{invalid:?}");
        }
        // A BIP 173 checksum must not be accepted as Bech32m.
        assert_eq!(decode("a12uel5l"), Err(AddressError::BadChecksum));
    }

    fn words(kind: u8, hash_len: usize) -> Vec<u8> {
        let mut words = vec![2, kind];
        words.extend(convert_bits(&vec![0; hash_len], 8, 5, true).unwrap());
        words
    }

    #[test]
    fn application_format_rejects_unknown_hrp_version_kind_and_lengths() {
        let valid = words(0, 20);
        assert!(decode_address(&encode("other", &valid), AddressFamily::Gnb).is_err());
        for version in [0, 1, 3, 31] {
            let mut bad = valid.clone();
            bad[0] = version;
            assert!(decode_address(&encode("gnb", &bad), AddressFamily::Gnb).is_err());
        }
        for kind in [2, 3, 31] {
            assert!(decode_address(&encode("gnb", &words(kind, 20)), AddressFamily::Gnb).is_err());
        }
        for (kind, wrong_len) in [
            (0, 0),
            (0, 19),
            (0, 21),
            (0, 32),
            (1, 0),
            (1, 20),
            (1, 31),
            (1, 33),
        ] {
            assert!(decode_address(&encode("gnb", &words(kind, wrong_len)), AddressFamily::Gnb).is_err());
        }
        for too_short in [vec![], vec![2]] {
            assert!(decode_address(&encode("gnb", &too_short), AddressFamily::Gnb).is_err());
        }
    }

    #[test]
    fn strict_padding_rejects_nonzero_and_superfluous_bits() {
        let mut nonzero = words(1, 32);
        *nonzero.last_mut().unwrap() |= 1;
        assert_eq!(
            decode_address(&encode("gnb", &nonzero), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
        let mut excessive = words(0, 20);
        excessive.push(0); // A whole extra data word is not permitted padding.
        assert_eq!(
            decode_address(&encode("gnb", &excessive), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
        assert_eq!(
            decode_address(&encode("gnb", &words(0, 20)), AddressFamily::Gnb).unwrap().2,
            vec![0; 20]
        );
        assert_eq!(
            decode_address(&encode("gnb", &words(1, 32)), AddressFamily::Gnb).unwrap().2,
            vec![0; 32]
        );
    }

    #[test]
    fn bound_case_and_network_are_enforced_before_acceptance() {
        let valid = encode_address(AddressFamily::Gnb, Network::Mainnet, 0, &[42; 20]);
        assert!(decode_address(&valid.to_ascii_uppercase(), AddressFamily::Gnb).is_ok());
        assert_eq!(
            decode_address(&valid.replacen("gnb", "Gnb", 1), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
        assert_eq!(
            decode_address(&valid.replacen("gnb", "tgnb", 1), AddressFamily::Gnb),
            Err(AddressError::BadChecksum)
        );
        assert_eq!(
            decode_address(&format!("gnb1z{}", "q".repeat(86)), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
        assert_eq!(
            decode_address(&format!("{valid}é"), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
        assert_eq!(
            decode_address(&format!("{valid}\n"), AddressFamily::Gnb),
            Err(AddressError::BadEncoding)
        );
    }

    #[test]
    fn obenblock_hrps_and_gnb_aliases() {
        for network in [Network::Mainnet, Network::Testnet] {
            for (kind, len) in [(0u8, 20usize), (1, 32)] {
                let obb = encode_address(AddressFamily::ObenBlock, network, kind, &vec![7; len]);
                let gnb = encode_address(AddressFamily::Gnb, network, kind, &vec![7; len]);
                assert!(obb.starts_with(if network == Network::Mainnet { "obb1z" } else { "tobb1z" }));
                assert!(is_v2_candidate(&obb, AddressFamily::ObenBlock));
                // GnB does not know the obb HRPs: not a candidate, so its
                // legacy diagnostics stay what they were.
                assert!(!is_v2_candidate(&obb, AddressFamily::Gnb));
                assert_eq!(decode_address(&obb, AddressFamily::Gnb), Err(AddressError::BadPrefix));
                for s in [&obb, &gnb] {
                    assert_eq!(decode_address(s, AddressFamily::ObenBlock).unwrap(), (network, kind, vec![7; len]));
                }
                assert!(is_v2_candidate(&gnb.to_ascii_uppercase(), AddressFamily::ObenBlock));
            }
        }
    }

    fn words256(version: u8, kind: u8, hash_len: usize) -> Vec<u8> {
        let mut words = vec![version, kind];
        words.extend(convert_bits(&vec![0xA5; hash_len], 8, 5, true).unwrap());
        words
    }

    #[test]
    fn version_3_is_the_256_bit_single_key_form_of_obenblock_only() {
        for (network, head, len) in [(Network::Mainnet, "obb1rq", 64), (Network::Testnet, "tobb1rq", 65)] {
            let s = encode_address256(network, &[0xA5; 32]);
            assert!(s.starts_with(head), "{s}");
            assert_eq!(s.len(), len);
            assert!(is_v3_candidate(&s, AddressFamily::ObenBlock));
            assert!(is_v3_candidate(&s.to_ascii_uppercase(), AddressFamily::ObenBlock));
            assert!(!is_v2_candidate(&s, AddressFamily::ObenBlock));
            assert_eq!(decode_address256(&s, AddressFamily::ObenBlock), Ok((network, [0xA5; 32])));
            assert_eq!(decode_address256(&s.to_ascii_uppercase(), AddressFamily::ObenBlock), Ok((network, [0xA5; 32])));
            // GnB: not a candidate, and refused even when asked directly.
            assert!(!is_v3_candidate(&s, AddressFamily::Gnb));
            assert_eq!(decode_address256(&s, AddressFamily::Gnb), Err(AddressError::BadPrefix));
            // The version-2 decoder does not read a version-3 string.
            assert_eq!(decode_address(&s, AddressFamily::ObenBlock), Err(AddressError::BadEncoding));
        }
        // A version-2 string is not a version-3 candidate.
        let v2 = encode_address(AddressFamily::ObenBlock, Network::Mainnet, 1, &[0xA5; 32]);
        assert!(!is_v3_candidate(&v2, AddressFamily::ObenBlock));
        assert_eq!(decode_address256(&v2, AddressFamily::ObenBlock), Err(AddressError::BadEncoding));
    }

    #[test]
    fn version_3_rejects_every_other_version_kind_length_and_hrp() {
        let ob = AddressFamily::ObenBlock;
        assert!(decode_address256(&encode("obb", &words256(3, 0, 32)), ob).is_ok());
        // Wrong length for the version: the 20-byte legacy hash, and one off.
        for len in [0usize, 19, 20, 21, 31, 33, 40] {
            assert_eq!(decode_address256(&encode("obb", &words256(3, 0, len)), ob), Err(AddressError::BadEncoding), "{len}");
        }
        // The policy kind and unknown kinds do not exist under version 3.
        for kind in [1u8, 2, 3, 31] {
            assert_eq!(decode_address256(&encode("obb", &words256(3, kind, 32)), ob), Err(AddressError::BadEncoding), "{kind}");
        }
        // Other version words with the same payload.
        for version in [0u8, 1, 2, 4, 31] {
            assert_eq!(decode_address256(&encode("obb", &words256(version, 0, 32)), ob), Err(AddressError::BadEncoding), "{version}");
        }
        // Version 2 does not take a 32-byte single-key payload either.
        assert_eq!(decode_address(&encode("obb", &words256(2, 0, 32)), ob), Err(AddressError::BadEncoding));
        // GnB HRPs carry no version 3, in either family.
        for hrp in ["gnb", "tgnb", "other"] {
            let s = encode(hrp, &words256(3, 0, 32));
            assert_eq!(decode_address256(&s, ob), Err(AddressError::BadPrefix), "{hrp}");
            assert!(!is_v3_candidate(&s, ob));
            assert!(decode_address(&s, AddressFamily::Gnb).is_err());
        }
        // Too short, strict padding, mixed case, HRP bound by the checksum.
        for short in [vec![], vec![3], vec![3, 0]] {
            assert_eq!(decode_address256(&encode("obb", &short), ob), Err(AddressError::BadEncoding));
        }
        let mut nonzero = words256(3, 0, 32);
        *nonzero.last_mut().unwrap() |= 1;
        assert_eq!(decode_address256(&encode("obb", &nonzero), ob), Err(AddressError::BadEncoding));
        let mut extra = words256(3, 0, 32);
        extra.push(0);
        assert_eq!(decode_address256(&encode("obb", &extra), ob), Err(AddressError::BadEncoding));
        let valid = encode_address256(Network::Mainnet, &[7; 32]);
        assert_eq!(decode_address256(&valid.replacen("obb", "Obb", 1), ob), Err(AddressError::BadEncoding));
        assert_eq!(decode_address256(&valid.replacen("obb", "tobb", 1), ob), Err(AddressError::BadChecksum));
    }

    #[test]
    fn candidate_check_never_slices_inside_a_character() {
        for s in ["ob\u{e9}1zqqqqqq", "obb\u{e9}zqqqq", "\u{e9}", "tob\u{1F600}", "gn\u{e9}1z", ""] {
            assert!(!is_v2_candidate(s, AddressFamily::ObenBlock), "{s:?}");
            assert!(!is_v2_candidate(s, AddressFamily::Gnb), "{s:?}");
            assert!(!is_v3_candidate(s, AddressFamily::ObenBlock), "{s:?}");
        }
        for s in ["ob\u{e9}1rqqqqqq", "obb\u{e9}rqqqq", "tob\u{1F600}1r", "obb1", "tobb1"] {
            assert!(!is_v3_candidate(s, AddressFamily::ObenBlock), "{s:?}");
        }
    }
}
