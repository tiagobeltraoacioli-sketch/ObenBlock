//! Jobs: one node header job (`getblocktemplate [{"header_job": …}]`,
//! docs/OBENBLOCK-MINING.md §3.2) turned into what a kHeavyHash miner is
//! given, plus what a winning share needs to become a block.
//!
//! The node builds the complete candidate block (transactions, PoWit
//! section, a coinbase paying the requested script) and returns its 88-byte
//! header, its `pre_pow_hash` and the block. A miner receives
//! `(pre_pow_hash, time)` and searches the 64-bit nonce; it can change
//! nothing else, so one node job is exactly one stratum job. Connections
//! that pay the same script share the job and are kept apart by nonce prefix
//! ([`crate::extranonce`]). A share that meets the block target is submitted
//! as the job's block with `submitblock`'s second parameter
//! `{version, time, nonce, extranonce}`; the node writes them in and judges
//! the block like any other.
//!
//! [`ObbJob::from_template`] trusts no single field: it recomputes the Merkle
//! root from the coinbase split and the branch, the parents commitment from
//! the parents, and `pre_pow_hash` from the header, and refuses a template
//! whose fields disagree. The kHeavyHash matrix of the job is computed once,
//! here, and reused for every share.
//!
//! The job's `time` is the node's `curtime` and is never changed: a new time
//! is a new job (the time is an input of kHeavyHash). `bits` belong to the
//! stall-relief step of that time, `[mintime, maxtime]`
//! (docs/OBENBLOCK-MINING.md §3.5); [`ObbJob::window_over`] tells the
//! template source when a new job must be cut.

use std::time::Instant;

use serde_json::Value;

use crate::types::COINBASE_EXTRANONCE_LEN;
use crate::validator::{
    bitcoin_merkle_root, bits_difficulty, parents_commitment, pre_pow_hash, sha256d, try_bits_to_target, PowHeader,
    PowState, Target, MERKLE_RULE, POW_HEADER_LEN,
};

/// One job: a candidate block of the node, for one payout script.
#[derive(Clone, Debug)]
pub struct ObbJob {
    /// Unique per process, in publication order (logs, accounting).
    pub seq: u64,
    pub height: u64,
    pub parents: Vec<[u8; 32]>,
    pub parents_commitment: [u8; 32],
    /// Block version. A Kaspa-dialect miner cannot roll it.
    pub version: u32,
    pub merkle_root: [u8; 32],
    /// Header bits of this job (stall relief of `time` applied).
    pub bits: u32,
    pub target: Target,
    /// `bits` on the share-difficulty scale (`2^224 / target`).
    pub net_difficulty: f64,
    /// Header time of the job (the node's `curtime`), an input of the proof.
    pub time: u64,
    /// The time window that keeps `bits`; `time` is inside it.
    pub mintime: u64,
    pub maxtime: u64,
    /// The stall-relief step of the window (0: not late).
    pub relief_step: u64,
    /// First time with the next step's (easier) bits: fetch a new job then.
    /// `None` without stall relief at this height.
    pub next_bits_time: Option<u64>,
    /// What the miner hashes.
    pub pre_pow_hash: [u8; 32],
    /// The kHeavyHash matrix and first sponge state of `(pre_pow_hash, time)`.
    pub state: PowState,
    /// The node's candidate block (`submitblock` wire hex, nonce 0).
    pub block_hex: String,
    /// The coinbase extranonce the block was built with.
    pub extranonce: [u8; COINBASE_EXTRANONCE_LEN],
    /// The script the coinbase pays.
    pub script_pubkey: Vec<u8>,
    pub created: Instant,
}

fn hex32(v: &Value, what: &str) -> Result<[u8; 32], String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    let b = hex::decode(s).map_err(|_| format!("{what}: not hex"))?;
    b.try_into().map_err(|_| format!("{what}: not 32 bytes"))
}

fn hexbytes(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    hex::decode(s).map_err(|_| format!("{what}: not hex"))
}

fn u64_of(v: &Value, what: &str) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| format!("{what}: not an unsigned integer"))
}

fn hex_u32(v: &Value, what: &str) -> Result<u32, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    if s.len() != 8 {
        return Err(format!("{what}: not 8 hex digits"));
    }
    u32::from_str_radix(s, 16).map_err(|_| format!("{what}: not hex"))
}

impl ObbJob {
    /// Build a job from a `getblocktemplate` result that carries a header job
    /// requested for `script_pubkey` with `extranonce`.
    pub fn from_template(gbt: &Value, script_pubkey: &[u8], extranonce: [u8; COINBASE_EXTRANONCE_LEN], seq: u64)
        -> Result<Self, String>
    {
        if let Some(e) = gbt.get("error").and_then(Value::as_str) {
            return Err(format!("getblocktemplate: {e}"));
        }
        if gbt.get("pow").and_then(Value::as_str) != Some("kheavyhash") {
            return Err("getblocktemplate: not a kHeavyHash template (is this an ObenBlock node?)".into());
        }
        let k = gbt.get("kheavyhash").filter(|v| v.is_object()).ok_or("getblocktemplate: no kheavyhash object")?;
        let rule = k.get("merkle_root_rule").and_then(Value::as_str).unwrap_or("");
        if rule != MERKLE_RULE {
            return Err(format!("getblocktemplate: unsupported merkle_root_rule {rule:?} (this bridge needs {MERKLE_RULE})"));
        }
        let n_extra = k.get("extranonce_bytes").and_then(Value::as_u64).unwrap_or(0);
        if n_extra != COINBASE_EXTRANONCE_LEN as u64 {
            return Err(format!("getblocktemplate: extranonce_bytes {n_extra}, this bridge needs {COINBASE_EXTRANONCE_LEN}"));
        }
        let hj = k.get("header_job").filter(|v| v.is_object()).ok_or("getblocktemplate: no header_job (request one)")?;
        let version = k.get("version").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok())
            .ok_or("kheavyhash.version")?;
        let commitment = hex32(&k["parents_commitment"], "kheavyhash.parents_commitment")?;
        let parents = gbt.get("parents").and_then(Value::as_array).ok_or("parents")?
            .iter().map(|p| hex32(p, "parents[]")).collect::<Result<Vec<_>, _>>()?;
        if parents_commitment(&parents) != commitment {
            return Err("getblocktemplate: parents do not hash to parents_commitment".into());
        }
        let height = gbt.get("height").and_then(Value::as_u64).ok_or("height")?;
        let relief_step = k.get("relief_step").and_then(Value::as_u64).unwrap_or(0);
        let next_bits_time = match k.get("next_bits_time") {
            None | Some(Value::Null) => None,
            Some(v) => Some(u64_of(v, "kheavyhash.next_bits_time")?),
        };

        let header_bytes: [u8; POW_HEADER_LEN] = hexbytes(&hj["header"], "header_job.header")?
            .try_into().map_err(|_| format!("header_job.header: not {POW_HEADER_LEN} bytes"))?;
        let header = PowHeader::from_bytes(&header_bytes);
        if header.version != version {
            return Err("header_job: header version is not kheavyhash.version".into());
        }
        if header.parents_commitment != commitment {
            return Err("header_job: header parents commitment is not the template's".into());
        }
        if header.nonce != 0 {
            return Err("header_job: header nonce is not 0".into());
        }
        let coinb1 = hexbytes(&hj["coinb1"], "header_job.coinb1")?;
        let coinb2 = hexbytes(&hj["coinb2"], "header_job.coinb2")?;
        let branch = hj["merkle_branch"].as_array().ok_or("header_job.merkle_branch: not an array")?
            .iter().map(|b| hex32(b, "header_job.merkle_branch[]")).collect::<Result<Vec<_>, _>>()?;
        if hexbytes(&hj["extranonce"], "header_job.extranonce")? != extranonce {
            return Err("header_job: the node used another extranonce than requested".into());
        }
        // The coinbase must pay the script this job was asked for.
        if script_pubkey.is_empty() || !coinb2.windows(script_pubkey.len()).any(|w| w == script_pubkey) {
            return Err("header_job: the coinbase does not pay the requested script".into());
        }
        let mut coinbase = coinb1;
        coinbase.extend_from_slice(&extranonce);
        coinbase.extend_from_slice(&coinb2);
        let root = bitcoin_merkle_root(&sha256d(&coinbase), &branch);
        if root != header.merkle_root {
            return Err("header_job: the header root differs from the one computed from coinb1 ‖ extranonce ‖ coinb2 \
                        and merkle_branch".into());
        }
        if hex32(&hj["merkle_root"], "header_job.merkle_root")? != root {
            return Err("header_job.merkle_root differs from the header's".into());
        }
        let time = u64_of(&hj["time"], "header_job.time")?;
        if time != header.time {
            return Err("header_job.time differs from the header's".into());
        }
        let bits = hex_u32(&hj["bits"], "header_job.bits")?;
        if bits != header.bits || hex_u32(&k["bits"], "kheavyhash.bits")? != bits {
            return Err("header_job: bits differ between the header, header_job.bits and kheavyhash.bits".into());
        }
        let target = try_bits_to_target(bits).ok().filter(|t| !t.is_zero())
            .ok_or_else(|| format!("header_job: malformed bits {bits:08x}"))?;
        let mintime = u64_of(&hj["mintime"], "header_job.mintime")?;
        let maxtime = u64_of(&hj["maxtime"], "header_job.maxtime")?;
        if !(mintime <= time && time <= maxtime) {
            return Err(format!("header_job: time {time} outside its window [{mintime}, {maxtime}]"));
        }
        if next_bits_time.is_some_and(|t| t <= maxtime) {
            return Err("header_job: maxtime reaches the next relief step".into());
        }
        let pre = pre_pow_hash(version, &commitment, &root, bits);
        if hex32(&hj["pre_pow_hash"], "header_job.pre_pow_hash")? != pre {
            return Err("header_job.pre_pow_hash differs from the one computed from the header".into());
        }
        let state = PowState::new(&pre, time).ok_or("header_job: pre_pow_hash is zero")?;
        let block_hex = hj["block"].as_str().ok_or("header_job.block: not a string")?.to_string();
        if block_hex.is_empty() || block_hex.len() % 2 != 0 || !block_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("header_job.block: not hex".into());
        }
        Ok(ObbJob {
            seq, height, parents, parents_commitment: commitment, version, merkle_root: root, bits, target,
            net_difficulty: bits_difficulty(bits), time, mintime, maxtime, relief_step, next_bits_time,
            pre_pow_hash: pre, state, block_hex, extranonce, script_pubkey: script_pubkey.to_vec(),
            created: Instant::now(),
        })
    }

    /// `kHeavyHash(pre_pow_hash, time, nonce)`.
    pub fn pow_hash(&self, nonce: u64) -> [u8; 32] {
        self.state.pow_hash(nonce)
    }

    /// The 88-byte header of a share of this job.
    pub fn header(&self, nonce: u64) -> PowHeader {
        PowHeader {
            version: self.version, parents_commitment: self.parents_commitment, merkle_root: self.merkle_root,
            time: self.time, bits: self.bits, nonce,
        }
    }

    /// Whether this job should be replaced at `now`: its window has ended or
    /// the next relief step (easier bits, another `pre_pow_hash`) has begun.
    /// Its own shares stay valid blocks (their time is the job's, inside the
    /// window) unless the parents changed.
    pub fn window_over(&self, now: u64) -> bool {
        now > self.maxtime || self.next_bits_time.is_some_and(|t| now >= t)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) use crate::fixtures::{n_vectors, template_from_vector, vector_extranonce, vector_script};
    use crate::validator::meets_target;

    pub(crate) fn job_of(i: usize) -> ObbJob {
        ObbJob::from_template(&template_from_vector(i), &vector_script(i), vector_extranonce(i), 1).unwrap()
    }

    #[test]
    fn jobs_build_from_every_vector_and_reproduce_its_shares() {
        let v: Value = serde_json::from_str(include_str!("../../../reference/obb_job_vectors.json")).unwrap();
        for i in 0..n_vectors() {
            let job = job_of(i);
            let case = &v["cases"][i];
            assert_eq!(hex::encode(job.pre_pow_hash), case["expect"]["pre_pow_hash"].as_str().unwrap());
            assert_eq!(hex::encode(job.merkle_root), case["expect"]["merkle_root"].as_str().unwrap());
            assert_eq!(hex::encode(job.header(0).to_bytes()), case["expect"]["header"].as_str().unwrap());
            assert_eq!(hex::encode(job.header(0).id()), case["expect"]["block_id"].as_str().unwrap());
            // The shares of the job as issued (others roll the version or the time: other jobs).
            let own = |s: &&Value| s["time"] == case["job"]["time"] && s["version"] == case["job"]["version"];
            assert!(case["shares"].as_array().unwrap().iter().filter(own).count() >= 3);
            for s in case["shares"].as_array().unwrap().iter().filter(own) {
                let nonce = s["nonce"].as_u64().unwrap();
                assert_eq!(hex::encode(job.pow_hash(nonce)), s["pow_hash"].as_str().unwrap());
                assert_eq!(meets_target(&job.pow_hash(nonce), &job.target), s["meets_target"].as_bool().unwrap());
                assert_eq!(hex::encode(job.header(nonce).to_bytes()), s["header"].as_str().unwrap());
            }
        }
    }

    #[test]
    fn inconsistent_templates_are_refused() {
        let good = template_from_vector(1);
        let (spk, en) = (vector_script(1), vector_extranonce(1));
        assert!(ObbJob::from_template(&good, &spk, en, 1).is_ok());
        type Break = Box<dyn Fn(&mut Value)>;
        let breaks: Vec<(&str, Break)> = vec![
            ("pow", Box::new(|t| t["pow"] = "sha256d".into())),
            ("no kheavyhash", Box::new(|t| t["kheavyhash"] = Value::Null)),
            ("rule", Box::new(|t| t["kheavyhash"]["merkle_root_rule"] = "other".into())),
            ("extranonce_bytes", Box::new(|t| t["kheavyhash"]["extranonce_bytes"] = 4.into())),
            ("no header_job", Box::new(|t| t["kheavyhash"]["header_job"] = Value::Null)),
            ("version", Box::new(|t| t["kheavyhash"]["version"] = 1.into())),
            ("parents", Box::new(|t| t["parents"][0] = "22".repeat(32).into())),
            ("commitment", Box::new(|t| t["kheavyhash"]["parents_commitment"] = "22".repeat(32).into())),
            ("coinb2", Box::new(|t| {
                let s = t["kheavyhash"]["header_job"]["coinb2"].as_str().unwrap().to_string();
                t["kheavyhash"]["header_job"]["coinb2"] = format!("{s}00").into();
            })),
            ("branch", Box::new(|t| t["kheavyhash"]["header_job"]["merkle_branch"][0] = "33".repeat(32).into())),
            ("merkle_root", Box::new(|t| t["kheavyhash"]["header_job"]["merkle_root"] = "33".repeat(32).into())),
            ("pre_pow_hash", Box::new(|t| t["kheavyhash"]["header_job"]["pre_pow_hash"] = "33".repeat(32).into())),
            ("time", Box::new(|t| t["kheavyhash"]["header_job"]["time"] = 5.into())),
            ("bits", Box::new(|t| t["kheavyhash"]["header_job"]["bits"] = "1d00ffff".into())),
            ("template bits", Box::new(|t| t["kheavyhash"]["bits"] = "1d00ffff".into())),
            ("window", Box::new(|t| t["kheavyhash"]["header_job"]["maxtime"] = 5.into())),
            ("next step inside the window", Box::new(|t| {
                t["kheavyhash"]["next_bits_time"] = t["kheavyhash"]["header_job"]["maxtime"].clone();
            })),
            ("block", Box::new(|t| t["kheavyhash"]["header_job"]["block"] = "zz".into())),
            ("header length", Box::new(|t| t["kheavyhash"]["header_job"]["header"] = "00".repeat(80).into())),
            ("node error", Box::new(|t| t["error"] = "busy".into())),
        ];
        for (name, f) in breaks {
            let mut t = good.clone();
            f(&mut t);
            assert!(ObbJob::from_template(&t, &spk, en, 1).is_err(), "{name} must be refused");
        }
        assert!(ObbJob::from_template(&good, &spk, [9; 8], 1).is_err(), "another extranonce than requested");
        assert!(ObbJob::from_template(&good, &[0xEE; 20], en, 1).is_err(), "a coinbase paying another script");
    }

    #[test]
    fn window_ends_at_maxtime_or_the_next_relief_step() {
        let mut job = job_of(0);
        let t = job.time;
        (job.mintime, job.maxtime, job.next_bits_time) = (t - 30, t + 209, Some(t + 210));
        assert!(!job.window_over(t));
        assert!(!job.window_over(t + 209));
        assert!(job.window_over(t + 210), "the next step has easier bits: a new job");
        job.next_bits_time = None;
        assert!(!job.window_over(t + 209));
        assert!(job.window_over(t + 210), "past maxtime");
        // The future limit can end the window before the next step.
        (job.maxtime, job.next_bits_time) = (t + 100, Some(t + 210));
        assert!(job.window_over(t + 101));
    }
}
