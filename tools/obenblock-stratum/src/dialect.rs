//! The Kaspa stratum dialect, as kHeavyHash ASIC firmware speaks it.
//!
//! Everything here follows the reference bridge,
//! github.com/onemorebsmith/kaspa-stratum-bridge, in the state that carries
//! the ASIC handling (commit 523bba85, the head of github.com/rdugan/
//! kaspa-stratum-bridge and pull request 90 of the original). The functions
//! name the file they mirror; the tests replay the reference's own vectors
//! (`src/kaspastratum/stratum_test.go`).
//!
//! ```text
//! miner  -> mining.subscribe [agent, ...]
//! bridge -> result [true, "EthereumStratum/1.0.0"]                     (default)
//!           result [null, extranonce_hex, 8 - extranonce_bytes]        (agent contains "GodMiner": Bitmain)
//! miner  -> mining.authorize ["address.worker", password]
//! bridge -> result true
//!           mining.set_extranonce [extranonce_hex]                     (default)
//!           mining.set_extranonce [extranonce_hex, 8 - extranonce_bytes]  (Bitmain)
//!           mining.set_difficulty [difficulty]
//!           mining.notify [job_id, [w0, w1, w2, w3], timestamp]        (default)
//!           mining.notify [job_id, hex(pre_pow_hash ‖ u64le(timestamp))]  (agent contains "BzMiner" or "IceRiverMiner")
//! miner  -> mining.submit ["address.worker", job_id, nonce_hex]
//! bridge -> result true | error [code, text, null]
//! ```
//!
//! `w0..w3` are `pre_pow_hash` read as four little-endian u64, sent as JSON
//! numbers. `job_id` is a decimal counter, as a string. `nonce_hex` is the
//! nonce as a hexadecimal number (most significant digit first), optionally
//! `0x`-prefixed; a nonce of at most `16 - 2 × extranonce_bytes` digits is
//! the miner's part and is completed with the connection's extranonce on the
//! left.

use serde_json::{json, Value};

/// How a connection's firmware wants its messages, from the agent string of
/// `mining.subscribe`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Agent {
    /// `gostratum/default_client.go`, `bitmainRegex` (`.*(GodMiner).*`).
    pub bitmain: bool,
    /// `kaspastratum/client_handler.go`, `bigJobRegex`
    /// (`.*(BzMiner|IceRiverMiner).*`).
    pub big_job: bool,
}

impl Agent {
    /// Classify an agent string. The reference's regular expressions are
    /// plain, case-sensitive substring tests.
    pub fn classify(agent: &str) -> Agent {
        Agent {
            bitmain: agent.contains("GodMiner"),
            big_job: agent.contains("BzMiner") || agent.contains("IceRiverMiner"),
        }
    }
}

/// `GenerateJobHeader` (`hasher.go`): the 32 bytes as four little-endian u64.
pub fn job_words(pre_pow_hash: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for (i, word) in w.iter_mut().enumerate() {
        *word = u64::from_le_bytes(pre_pow_hash[8 * i..8 * i + 8].try_into().unwrap());
    }
    w
}

/// `GenerateLargeJobParams` (`hasher.go`): the 32 bytes in order, then the
/// timestamp as 8 little-endian bytes, all in hex (80 digits).
pub fn big_job(pre_pow_hash: &[u8; 32], timestamp: u64) -> String {
    format!("{}{}", hex::encode(pre_pow_hash), hex::encode(timestamp.to_le_bytes()))
}

/// The params of `mining.notify` for a job.
pub fn notify_params(job_id: u64, pre_pow_hash: &[u8; 32], timestamp: u64, agent: Agent) -> Value {
    if agent.big_job {
        json!([job_id.to_string(), big_job(pre_pow_hash, timestamp)])
    } else {
        json!([job_id.to_string(), job_words(pre_pow_hash), timestamp])
    }
}

/// The result of `mining.subscribe` (`HandleSubscribe`).
pub fn subscribe_result(agent: Agent, extranonce_hex: &str) -> Value {
    if agent.bitmain {
        json!([Value::Null, extranonce_hex, 8 - extranonce_hex.len() / 2])
    } else {
        json!([true, "EthereumStratum/1.0.0"])
    }
}

/// The params of `mining.set_extranonce` (`SendExtranonce`).
pub fn set_extranonce_params(agent: Agent, extranonce_hex: &str) -> Value {
    if agent.bitmain {
        json!([extranonce_hex, 8 - extranonce_hex.len() / 2])
    } else {
        json!([extranonce_hex])
    }
}

/// A difficulty as the JSON number Go's encoder writes for a `float64`:
/// without a fraction when it has none.
pub fn difficulty_value(d: f64) -> Value {
    if d.fract() == 0.0 && (1.0..9_007_199_254_740_992.0).contains(&d) {
        json!(d as u64)
    } else {
        json!(d)
    }
}

/// A job as a miner receives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifiedJob {
    pub job_id: String,
    pub pre_pow_hash: [u8; 32],
    pub timestamp: u64,
}

fn word_of(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        // Some pools send the words as hex or decimal strings.
        Value::String(s) => s.strip_prefix("0x").map(|h| u64::from_str_radix(h, 16).ok()).unwrap_or_else(|| s.parse().ok()),
        _ => None,
    }
}

impl NotifiedJob {
    /// Parse the params of a `mining.notify` in either form (the miner's
    /// side of [`notify_params`]).
    pub fn parse(params: &Value) -> Result<NotifiedJob, String> {
        let p = params.as_array().ok_or("notify: params are not an array")?;
        let job_id = match p.first() {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return Err("notify: no job id".into()),
        };
        match p.get(1) {
            Some(Value::String(h)) => {
                let b = hex::decode(h).map_err(|_| "notify: job is not hex")?;
                if b.len() != 40 {
                    return Err(format!("notify: job of {} bytes, expected 40", b.len()));
                }
                Ok(NotifiedJob {
                    job_id,
                    pre_pow_hash: b[..32].try_into().unwrap(),
                    timestamp: u64::from_le_bytes(b[32..].try_into().unwrap()),
                })
            }
            Some(Value::Array(words)) => {
                if words.len() != 4 {
                    return Err("notify: expected four words".into());
                }
                let mut pre = [0u8; 32];
                for (i, w) in words.iter().enumerate() {
                    let w = word_of(w).ok_or("notify: a word is not a u64")?;
                    pre[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
                }
                let timestamp = p.get(2).and_then(word_of).ok_or("notify: no timestamp")?;
                Ok(NotifiedJob { job_id, pre_pow_hash: pre, timestamp })
            }
            _ => Err("notify: no job".into()),
        }
    }
}

/// The 64-bit nonce of a `mining.submit`, as `HandleSubmit`
/// (`share_handler.go`) reads it: a leading `0x` is dropped; with an
/// extranonce, a nonce of at most `16 - len(extranonce_hex)` digits is
/// left-padded with zeros to that length and prefixed with the extranonce;
/// the result is parsed as a hexadecimal number of at most 16 digits. A
/// longer nonce is taken as the whole nonce, whatever its high bytes (the
/// reference does not check them against the extranonce).
pub fn complete_nonce(extranonce_hex: &str, nonce: &str) -> Result<u64, String> {
    let n = nonce.strip_prefix("0x").or_else(|| nonce.strip_prefix("0X")).unwrap_or(nonce);
    let full;
    let digits = if !extranonce_hex.is_empty() && extranonce_hex.len() <= 16 && n.len() <= 16 - extranonce_hex.len() {
        full = format!("{extranonce_hex}{n:0>width$}", width = 16 - extranonce_hex.len());
        full.as_str()
    } else {
        n
    };
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("nonce is not a hexadecimal number of at most 16 digits".into());
    }
    u64::from_str_radix(digits, 16).map_err(|e| e.to_string())
}

/// The decimal job id of a `mining.submit` (`validateSubmit`: `ParseUint`
/// base 10).
pub fn parse_job_id(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `stratum_test.go`, `TestHeaderSerialization`: the serialized header
    /// (Kaspa's pre-pow hash) the reference derives its job encodings from.
    const REF_HEADER: [u8; 32] = [133, 58, 11, 178, 12, 232, 111, 38, 102, 218, 38, 0, 153, 227, 171, 36, 187, 77, 247, 200,
                                  58, 150, 48, 227, 245, 25, 242, 154, 65, 20, 46, 210];

    #[test]
    fn job_words_match_the_reference_vector() {
        // "job separated to parts (lolminer/srbminer)".
        assert_eq!(job_words(&REF_HEADER),
                   [2769687437080476293, 2642455852654975590, 16370749824715673019, 15145064868898544117]);
    }

    #[test]
    fn big_job_matches_the_reference_vector() {
        // "job as single string (bzminer)".
        assert_eq!(big_job(&REF_HEADER, 1662696346),
                   "853a0bb20ce86f2666da260099e3ab24bb4df7c83a9630e3f519f29a41142ed29abb1a6300000000");
    }

    #[test]
    fn notify_forms_follow_the_agent() {
        let std = notify_params(7, &REF_HEADER, 1662696346, Agent::classify("lolMiner 1.60"));
        assert_eq!(std.to_string(),
                   r#"["7",[2769687437080476293,2642455852654975590,16370749824715673019,15145064868898544117],1662696346]"#);
        for agent in ["BzMiner-v14", "IceRiverMiner-v1.1"] {
            let big = notify_params(7, &REF_HEADER, 1662696346, Agent::classify(agent));
            assert_eq!(big, json!(["7", "853a0bb20ce86f2666da260099e3ab24bb4df7c83a9630e3f519f29a41142ed29abb1a6300000000"]));
        }
        // Words above 2^53 survive the JSON round trip as integers.
        let back: Value = serde_json::from_str(&std.to_string()).unwrap();
        assert_eq!(back[1][2].as_u64(), Some(16370749824715673019));
    }

    #[test]
    fn both_notify_forms_parse_back_to_the_job() {
        for agent in ["", "cgminer", "BzMiner", "IceRiverMiner", "GodMiner"] {
            for ts in [0u64, 1_800_000_030, u64::MAX] {
                let p = notify_params(41, &REF_HEADER, ts, Agent::classify(agent));
                let j = NotifiedJob::parse(&serde_json::from_str(&p.to_string()).unwrap()).unwrap();
                assert_eq!(j, NotifiedJob { job_id: "41".into(), pre_pow_hash: REF_HEADER, timestamp: ts }, "{agent}");
            }
        }
        for bad in [json!([]), json!(["1"]), json!(["1", "zz"]), json!(["1", "00"]), json!(["1", [1, 2, 3], 4]),
                    json!(["1", [1, 2, 3, 4]]), json!(["1", [1, 2, 3, -4], 5]), json!({"a": 1})] {
            assert!(NotifiedJob::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn agents_are_classified_as_the_reference_regexes_do() {
        assert_eq!(Agent::classify("GodMiner/2.0.0"), Agent { bitmain: true, big_job: false });
        assert_eq!(Agent::classify("xx GodMiner"), Agent { bitmain: true, big_job: false });
        assert_eq!(Agent::classify("IceRiverMiner-v1.1"), Agent { bitmain: false, big_job: true });
        assert_eq!(Agent::classify("BzMiner-v20.0.0"), Agent { bitmain: false, big_job: true });
        assert_eq!(Agent::classify("godminer"), Agent::default(), "case-sensitive");
        assert_eq!(Agent::classify("lolMiner 1.76"), Agent::default());
        assert_eq!(Agent::classify(""), Agent::default());
    }

    #[test]
    fn subscribe_and_extranonce_follow_the_agent() {
        let (bitmain, other) = (Agent::classify("GodMiner"), Agent::default());
        assert_eq!(subscribe_result(other, "00ab").to_string(), r#"[true,"EthereumStratum/1.0.0"]"#);
        assert_eq!(subscribe_result(bitmain, "00ab").to_string(), r#"[null,"00ab",6]"#);
        assert_eq!(subscribe_result(bitmain, "").to_string(), r#"[null,"",8]"#);
        assert_eq!(set_extranonce_params(other, "00ab").to_string(), r#"["00ab"]"#);
        assert_eq!(set_extranonce_params(bitmain, "00ab").to_string(), r#"["00ab",6]"#);
        assert_eq!(set_extranonce_params(bitmain, "0000ab").to_string(), r#"["0000ab",5]"#);
    }

    #[test]
    fn nonces_are_completed_with_the_extranonce() {
        // Two extranonce bytes: up to 12 digits are the miner's part.
        assert_eq!(complete_nonce("00ab", "1"), Ok(0x00ab_0000_0000_0001));
        assert_eq!(complete_nonce("00ab", "0x1"), Ok(0x00ab_0000_0000_0001));
        assert_eq!(complete_nonce("00ab", "ffffffffffff"), Ok(0x00ab_ffff_ffff_ffff));
        assert_eq!(complete_nonce("00ab", "FFFFFFFFFFFF"), Ok(0x00ab_ffff_ffff_ffff), "either case");
        // Longer: the whole nonce, as sent (the reference does not check the prefix).
        assert_eq!(complete_nonce("00ab", "00ab000000000001"), Ok(0x00ab_0000_0000_0001));
        assert_eq!(complete_nonce("00ab", "1234567890abcdef"), Ok(0x1234_5678_90ab_cdef));
        assert_eq!(complete_nonce("00ab", "1ffffffffffff"), Ok(0x1_ffff_ffff_ffff), "13 digits: taken as the number");
        // No extranonce: the number as sent.
        assert_eq!(complete_nonce("", "1"), Ok(1));
        assert_eq!(complete_nonce("", "0xffffffffffffffff"), Ok(u64::MAX));
        // One and three bytes.
        assert_eq!(complete_nonce("7f", "2"), Ok(0x7f00_0000_0000_0002));
        assert_eq!(complete_nonce("010203", "abc"), Ok(0x0102_0300_0000_0abc));
        // An empty miner part is the prefix with zeros (Go pads the empty string).
        assert_eq!(complete_nonce("00ab", ""), Ok(0x00ab_0000_0000_0000));
        for bad in ["", "xyz", "12345678901234567", "+1", "1 ", "-1", "0x"] {
            assert!(complete_nonce("", bad).is_err(), "{bad:?}");
        }
        assert!(complete_nonce("00ab", "zz").is_err());
        assert!(complete_nonce("00ab", "12345678901234567").is_err());
    }

    #[test]
    fn job_ids_are_decimal_strings() {
        assert_eq!(parse_job_id(&json!("12")), Some(12));
        assert_eq!(parse_job_id(&json!("0")), Some(0));
        for bad in [json!(12), json!("0x12"), json!("a"), json!(""), json!("+1"), json!("99999999999999999999999")] {
            assert_eq!(parse_job_id(&bad), None, "{bad}");
        }
    }

    #[test]
    fn difficulties_are_written_as_go_writes_them() {
        assert_eq!(difficulty_value(4096.0).to_string(), "4096");
        assert_eq!(difficulty_value(0.125).to_string(), "0.125");
        assert_eq!(difficulty_value(1.0).to_string(), "1");
    }
}
