//! The downstream side: one stratum connection, in the Kaspa dialect
//! ([`crate::dialect`], docs/obip/obip-0015.md).
//!
//! [`Session`] is a pure state machine over incoming lines and published
//! jobs (no I/O, unit tested); [`serve`] is the thin async loop around it.
//!
//! * `mining.subscribe [agent, …]`: the agent string selects the firmware
//!   family's message forms; the answer is the family's.
//! * `mining.authorize [user, password]`: `user` is an ObenBlock address of
//!   this network, optionally `<address>.<worker>`. Work starts here, as in
//!   the reference bridge (a miner need not subscribe first):
//!   `mining.set_extranonce`, `mining.set_difficulty`, `mining.notify`.
//!   `d=<difficulty>` in the password sets the starting difficulty (an
//!   extension; the reference ignores the password).
//! * `mining.notify` for every new job of the connection's payout script,
//!   preceded by `mining.set_difficulty` when vardiff moved (the reference
//!   also changes difficulty only with a job).
//! * `mining.submit [user, job_id, nonce]`. The nonce is completed with the
//!   connection's nonce prefix and judged with the job's kHeavyHash state:
//!   below the share target it is credited, at or below the block target it
//!   is submitted to the node.
//! * `mining.extranonce.subscribe` is answered `true`. Any other method is
//!   ignored without an answer, as the reference does.
//!
//! Two behaviours come from firmware quirks the reference works around:
//!
//! * **Wrong job ids.** IceRiver and Bitmain firmware can submit a nonce
//!   under the id of another recent job (`share_handler.go`, the job-history
//!   loop). A nonce that fails under the job it names is tried against the
//!   connection's other recent jobs, newest first, and credited to the one
//!   it solves.
//! * **No block target on the wire.** The miner knows only the share
//!   difficulty. It is capped at the job's network difficulty
//!   ([`crate::vardiff`]), so every nonce that is a block is also a share
//!   the miner submits.
//!
//! Beyond the reference (which never answers 22): a nonce already credited
//! on this connection is refused as a duplicate.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};

use crate::codec::{error_line, notification_line, parse_request, result_line, LineReader, Request};
use crate::dialect::{self, Agent};
use crate::job::ObbJob;
use crate::jobstore::JobStore;
use crate::pplns::PplnsLedger;
use crate::rpc::RpcClient;
use crate::template::{DemandLease, PayoutDemand, Published};
use crate::types::{
    error_codes, error_texts, methods, Line, Metrics, PayoutMode, PoolError, ShareOutcome, StratumConfig, WorkerId,
};
use crate::validator::{difficulty_to_target, meets_share_target, meets_target, pow_difficulty};
use crate::vardiff::Vardiff;

/// Jobs kept per connection (the reference's `maxjobs`).
pub const JOB_CACHE: usize = 32;
/// Credited shares remembered for duplicate detection (32-byte proof-of-work
/// hashes; only shares that met the share or block target are remembered,
/// so filling it takes real proof of work).
const SEEN_CAP: usize = 16_384;
/// Consecutive refused submits (low difficulty, malformed, duplicate) after
/// which the connection is closed. A healthy miner sends few of them in a
/// row; a flood of shares without proof of work never gets far.
pub const MAX_CONSECUTIVE_BAD_SUBMITS: u32 = 256;
/// Longest agent string kept (it is logged).
const MAX_AGENT_LEN: usize = 128;

/// A share that met the block target: what `submitblock` needs.
#[derive(Clone, Debug)]
pub struct BlockFound {
    pub job: Arc<ObbJob>,
    pub nonce: u64,
    /// The block id (`SHA-256d` of the 88-byte header), raw digest bytes.
    pub id: [u8; 32],
    pub account: String,
}

#[derive(Debug, Default)]
pub struct Reaction {
    pub send: Vec<String>,
    pub block: Option<BlockFound>,
    /// Close the connection after sending (protocol abuse).
    pub close: bool,
}

/// Duplicate key: the share's proof-of-work hash. Two submits are the same
/// work exactly when they hash the same `(pre_pow_hash, time, nonce)`,
/// whatever job id or hex spelling they arrived with.
type SeenKey = [u8; 32];

pub struct Session {
    pub id: WorkerId,
    /// The connection's nonce prefix, as hex (empty: none).
    extranonce: String,
    cfg: Arc<StratumConfig>,
    metrics: Arc<Metrics>,
    ledger: Arc<PplnsLedger>,
    demand: Arc<PayoutDemand>,
    agent: Agent,
    subscribed: bool,
    account: Option<String>,
    worker_name: String,
    /// The script this connection's blocks pay, once authorized.
    script: Option<Vec<u8>>,
    _lease: Option<DemandLease>,
    vardiff: Vardiff,
    jobs: JobStore,
    seen: HashSet<SeenKey>,
    seen_order: VecDeque<SeenKey>,
    /// A share was credited: difficulty hints from the client are ignored
    /// from now on (vardiff owns the difficulty).
    credited_any: bool,
    bad_streak: u32,
}

impl Session {
    pub fn new(id: WorkerId, extranonce: String, cfg: Arc<StratumConfig>, metrics: Arc<Metrics>, ledger: Arc<PplnsLedger>,
               demand: Arc<PayoutDemand>) -> Self
    {
        let vardiff = Vardiff::from_cfg(&cfg);
        Self {
            id, extranonce, cfg, metrics, ledger, demand, agent: Agent::default(), subscribed: false, account: None,
            worker_name: String::new(), script: None, _lease: None, vardiff, jobs: JobStore::new(JOB_CACHE),
            seen: HashSet::new(), seen_order: VecDeque::new(), credited_any: false, bad_streak: 0,
        }
    }

    pub fn is_subscribed(&self) -> bool {
        self.subscribed
    }

    pub fn is_authorized(&self) -> bool {
        self.account.is_some()
    }

    pub fn difficulty(&self) -> f64 {
        self.vardiff.current()
    }

    pub fn extranonce(&self) -> &str {
        &self.extranonce
    }

    /// The script this connection's blocks pay (`None` before authorization).
    pub fn script(&self) -> Option<&[u8]> {
        self.script.as_deref()
    }

    fn set_difficulty_line(&mut self) -> String {
        self.vardiff.mark_announced();
        notification_line(&Value::Null, methods::SET_DIFFICULTY, json!([dialect::difficulty_value(self.vardiff.current())]))
    }

    /// Lines for the job of this connection's script in a publication: none
    /// when there is no such job, or it is the work the miner already has.
    pub fn on_publication(&mut self, p: &Published) -> Vec<String> {
        let Some(job) = self.script.as_deref().and_then(|s| p.job_for(s)).cloned() else { return Vec::new() };
        self.on_job(&job)
    }

    /// Lines for a new job: `mining.set_difficulty` when the difficulty
    /// changed (vardiff, or the job's network difficulty), then
    /// `mining.notify`. A job with the `pre_pow_hash` and time of the last
    /// one sent is the same work and is not sent again (a miner would
    /// search the same nonces twice).
    pub fn on_job(&mut self, job: &Arc<ObbJob>) -> Vec<String> {
        if !self.is_authorized() {
            return Vec::new();
        }
        if self.jobs.latest().is_some_and(|(_, l)| l.pre_pow_hash == job.pre_pow_hash && l.time == job.time) {
            return Vec::new();
        }
        self.vardiff.set_cap(job.net_difficulty);
        let id = self.jobs.insert(job.clone());
        let mut out = Vec::new();
        if self.vardiff.needs_announce() {
            out.push(self.set_difficulty_line());
        }
        out.push(notification_line(&json!(id), methods::NOTIFY,
                                   dialect::notify_params(id, &job.pre_pow_hash, job.time, self.agent)));
        out
    }

    /// Periodic housekeeping: the vardiff idle escape. A lowered difficulty
    /// is announced at once (shares at it are accepted from now on).
    pub fn on_tick(&mut self, now: Instant) -> Vec<String> {
        if !self.is_authorized() || self.jobs.is_empty() || self.vardiff.on_idle(now).is_none() {
            return Vec::new();
        }
        vec![self.set_difficulty_line()]
    }

    /// Handle one line from the miner. `current` is the latest publication
    /// (its job is sent right after authorization).
    pub fn handle_line(&mut self, line: &str, current: Option<&Published>) -> Reaction {
        let req = match parse_request(line) {
            Ok(Some(r)) => r,
            Ok(None) => return Reaction::default(),
            Err(_) => {
                return Reaction { send: vec![error_line(&Value::Null, error_codes::OTHER, "malformed JSON")], close: true,
                                  ..Reaction::default() };
            }
        };
        match req.method.as_str() {
            methods::SUBSCRIBE => {
                self.subscribed = true;
                if let Some(agent) = req.params.first().and_then(Value::as_str) {
                    let shown: String = agent.chars().filter(|c| !c.is_control()).take(MAX_AGENT_LEN).collect();
                    self.agent = Agent::classify(agent);
                    log::info!("{}: subscribed, agent {shown:?} (bitmain {}, big job {})", self.id, self.agent.bitmain,
                               self.agent.big_job);
                }
                Reaction { send: vec![result_line(&req.id, dialect::subscribe_result(self.agent, &self.extranonce))],
                           ..Reaction::default() }
            }
            methods::AUTHORIZE => self.authorize(&req, current),
            methods::SUBMIT => self.submit(&req),
            methods::EXTRANONCE_SUBSCRIBE => Reaction { send: vec![result_line(&req.id, json!(true))], ..Default::default() },
            methods::SUGGEST_DIFFICULTY => {
                let d = req.params.first().and_then(Value::as_f64).unwrap_or(0.0);
                let _ = self.suggest(d);
                Reaction { send: vec![result_line(&req.id, json!(true))], ..Default::default() }
            }
            // The reference has no handler for anything else and stays silent.
            _ => Reaction::default(),
        }
    }

    fn refuse_authorize(&self, req: &Request, msg: &str) -> Reaction {
        Reaction { send: vec![error_line(&req.id, error_codes::UNAUTHORIZED, msg)], ..Default::default() }
    }

    fn authorize(&mut self, req: &Request, current: Option<&Published>) -> Reaction {
        let user = req.params.first().and_then(Value::as_str).unwrap_or("").trim().to_string();
        if user.is_empty() || user.len() > 256 {
            return self.refuse_authorize(req, "empty or oversized username");
        }
        let account = crate::addr::username_address(&user).to_string();
        let script = match (crate::addr::script_for(&account, self.cfg.network), self.cfg.payout_mode) {
            (Ok(s), PayoutMode::Miner) => s,
            (Ok(_), PayoutMode::Pool) => self.cfg.payout.script_pubkey.clone(),
            (Err(_), _) if self.cfg.any_user => self.cfg.payout.script_pubkey.clone(),
            (Err(e), _) => {
                return self.refuse_authorize(req, &format!(
                    "username must be an ObenBlock address ({e}): <address> or <address>.<worker>"));
            }
        };
        if self.script.as_deref() != Some(script.as_slice()) {
            let Some(lease) = self.demand.register(&script) else {
                return self.refuse_authorize(req, "too many distinct payout addresses are being mined to; try again later");
            };
            self._lease = Some(lease);
        }
        if let Some(pass) = req.params.get(1).and_then(Value::as_str) {
            for part in pass.split([',', ';', ' ']) {
                if let Some(d) = part.trim().strip_prefix("d=").and_then(|v| v.parse::<f64>().ok()) {
                    let _ = self.suggest(d);
                }
            }
        }
        let first = self.account.is_none();
        if first {
            self.metrics.workers_authorized.fetch_add(1, Ordering::Relaxed);
        }
        let pays = if script == self.cfg.payout.script_pubkey { self.cfg.payout.address.clone() } else { account.clone() };
        log::info!("{}: authorized {user} (difficulty {}, blocks pay {pays})", self.id, self.vardiff.current());
        self.account = Some(account);
        self.worker_name = user;
        self.script = Some(script);
        let mut send = vec![result_line(&req.id, json!(true))];
        if first {
            // HandleAuthorize: the extranonce follows the answer.
            if !self.extranonce.is_empty() {
                send.push(notification_line(&Value::Null, methods::SET_EXTRANONCE,
                                            dialect::set_extranonce_params(self.agent, &self.extranonce)));
            }
            // The reference sends the difficulty with the first job; here it
            // goes out at once, so a miner has it even while the node is slow.
            send.push(self.set_difficulty_line());
        }
        if let Some(p) = current {
            send.extend(self.on_publication(p));
        }
        Reaction { send, ..Default::default() }
    }

    /// A client difficulty hint (`mining.suggest_difficulty`, `d=`):
    /// honoured only until the first credited share, so a client cannot pin
    /// itself back to the floor once vardiff runs.
    fn suggest(&mut self, d: f64) -> bool {
        if self.credited_any {
            return false;
        }
        self.vardiff.suggest(d)
    }

    fn reject(&mut self, id: &Value, outcome: ShareOutcome) -> Reaction {
        if !matches!(outcome, ShareOutcome::Stale) {
            self.bad_streak = self.bad_streak.saturating_add(1);
        }
        let (code, text) = match &outcome {
            ShareOutcome::Stale => (error_codes::JOB_NOT_FOUND_OR_STALE, error_texts::JOB_NOT_FOUND),
            ShareOutcome::Duplicate => (error_codes::DUPLICATE_SHARE, error_texts::DUPLICATE_SHARE),
            ShareOutcome::LowDifficulty => (error_codes::LOW_DIFFICULTY, error_texts::LOW_DIFFICULTY),
            _ => (error_codes::OTHER, error_texts::OTHER),
        };
        self.metrics.record_outcome(&outcome, 0.0);
        if let Some(a) = &self.account {
            self.ledger.record(a.clone(), "", None, &outcome);
        }
        let close = self.bad_streak >= MAX_CONSECUTIVE_BAD_SUBMITS;
        if close {
            log::warn!("{}: closing after {} consecutive refused submits", self.id, self.bad_streak);
        }
        Reaction { send: vec![error_line(id, code, text)], close, ..Default::default() }
    }

    fn malformed(&mut self, id: &Value, why: &str) -> Reaction {
        log::debug!("{}: malformed submit: {why}", self.id);
        self.reject(id, ShareOutcome::Rejected { code: error_codes::OTHER, message: why.to_string() })
    }

    fn submit(&mut self, req: &Request) -> Reaction {
        let Some(account) = self.account.clone() else {
            return Reaction { send: vec![error_line(&req.id, error_codes::UNAUTHORIZED, "unauthorized worker")], ..Default::default() };
        };
        if req.params.len() < 3 {
            return self.malformed(&req.id, "submit needs [worker, job_id, nonce]");
        }
        let Some(job_id) = dialect::parse_job_id(&req.params[1]) else {
            return self.malformed(&req.id, "the job id is not a decimal number");
        };
        let Some(nonce_str) = req.params[2].as_str() else {
            return self.malformed(&req.id, "the nonce is not a string");
        };
        let Some(named) = self.jobs.get(job_id).cloned() else {
            return self.reject(&req.id, ShareOutcome::Stale);
        };
        let nonce = match dialect::complete_nonce(&self.extranonce, nonce_str) {
            Ok(n) => n,
            Err(e) => return self.malformed(&req.id, &e),
        };

        let now = Instant::now();
        let announced = match self.vardiff.grace(now) {
            Some(g) => g.min(self.vardiff.current()),
            None => self.vardiff.current(),
        };
        let share_target = difficulty_to_target(announced);
        // The named job first, then the other recent ones (module docs).
        let named_pow = named.pow_hash(nonce);
        let judge = |job: &Arc<ObbJob>, pow: [u8; 32]| {
            let (block, share) = (meets_target(&pow, &job.target), meets_share_target(&pow, &share_target));
            (block || share).then(|| (job.clone(), pow, block, share))
        };
        let hit = judge(&named, named_pow).or_else(|| {
            self.jobs.others(job_id).find_map(|(other_id, job)| {
                let r = judge(job, job.pow_hash(nonce));
                if r.is_some() {
                    log::debug!("{}: nonce {nonce:016x} named job {job_id} but solves job {other_id}", self.id);
                }
                r
            })
        });
        let Some((job, pow, meets_block, meets_share)) = hit else {
            // Vardiff moves down only as fast as the next job announces it.
            let _ = self.vardiff.note_low_share(pow_difficulty(&named_pow));
            return self.reject(&req.id, ShareOutcome::LowDifficulty);
        };
        let key: SeenKey = pow;
        if self.seen.contains(&key) {
            return self.reject(&req.id, ShareOutcome::Duplicate);
        }

        // Only now, with the proof checked, is the share remembered: a
        // share without proof of work costs no memory.
        self.seen.insert(key);
        self.seen_order.push_back(key);
        while self.seen_order.len() > SEEN_CAP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.bad_streak = 0;
        self.credited_any = true;

        let mut block = None;
        let outcome = if meets_block {
            block = Some(BlockFound { job: job.clone(), nonce, id: job.header(nonce).id(), account: account.clone() });
            ShareOutcome::Block
        } else {
            ShareOutcome::Accepted
        };
        let credited = if meets_share { announced } else { pow_difficulty(&pow).min(announced) };
        self.metrics.record_outcome(&outcome, credited);
        self.ledger.record(account, "", Some(credited), &outcome);
        if meets_share {
            // A retarget is announced with the next job, as in the reference.
            let _ = self.vardiff.on_accepted(now, announced);
        }
        Reaction { send: vec![result_line(&req.id, json!(true))], block, close: false }
    }
}

/// Everything a connection task needs.
#[derive(Clone)]
pub struct Shared {
    pub cfg: Arc<StratumConfig>,
    pub metrics: Arc<Metrics>,
    pub ledger: Arc<PplnsLedger>,
    pub rpc: RpcClient,
    pub jobs: watch::Receiver<Option<Published>>,
    pub demand: Arc<PayoutDemand>,
    /// Signalled after a block was submitted: refresh every job.
    pub block_found: Arc<Notify>,
}

/// Submit a found block and record the node's verdict.
pub async fn submit_found_block(rpc: &RpcClient, metrics: &Metrics, block_found: &Notify, found: &BlockFound) {
    let job = &found.job;
    log::info!("BLOCK candidate at height {} id {} nonce {:016x} (worker {}): submitting", job.height, hex::encode(found.id),
               found.nonce, found.account);
    match rpc.submit_block(&job.block_hex, job.version, job.time, found.nonce, Some(&job.extranonce)).await {
        Ok(hash) => {
            metrics.blocks_accepted.fetch_add(1, Ordering::Relaxed);
            log::info!("BLOCK accepted by the node: {hash} (height {})", job.height);
        }
        Err(e) => {
            metrics.blocks_rejected.fetch_add(1, Ordering::Relaxed);
            if !matches!(e, PoolError::Node(_)) {
                metrics.rpc_failures.fetch_add(1, Ordering::Relaxed);
            }
            log::error!("BLOCK refused at height {}: {e}", job.height);
        }
    }
    block_found.notify_one();
}

async fn read_line_until<R: AsyncBufRead + Unpin>(reader: &mut LineReader<R>, deadline: tokio::time::Instant, what: &str)
    -> Result<Option<Line>, PoolError>
{
    match tokio::time::timeout_at(deadline, reader.next_line()).await {
        Ok(r) => r,
        Err(_) => Err(PoolError::Timeout(what.to_string())),
    }
}

/// Serve one connection until it closes.
pub async fn serve(stream: TcpStream, id: WorkerId, extranonce: String, mut shared: Shared) -> Result<(), PoolError> {
    let _ = stream.set_nodelay(true);
    let (rd, mut wr) = stream.into_split();
    let mut reader = LineReader::new(BufReader::new(rd));
    let mut session = Session::new(id, extranonce, shared.cfg.clone(), shared.metrics.clone(), shared.ledger.clone(),
                                   shared.demand.clone());
    let started = tokio::time::Instant::now();
    let mut idle_deadline = started + shared.cfg.idle_timeout;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Jobs already published before this connection count as seen; the
    // current one is sent on authorization.
    let _ = shared.jobs.borrow_and_update();
    let result = loop {
        // A connection that has not authorized within the handshake timeout
        // is closed (the reference: 20 s without a miner address).
        let deadline = if session.is_authorized() {
            idle_deadline
        } else {
            idle_deadline.min(started + shared.cfg.handshake_timeout)
        };
        let out: Vec<String>;
        tokio::select! {
            r = read_line_until(&mut reader, deadline, "connection idle or not authorized in time") => {
                let line = match r {
                    Ok(Some(l)) => l,
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                };
                shared.metrics.bytes_in.fetch_add(line.len() as u64, Ordering::Relaxed);
                idle_deadline = tokio::time::Instant::now() + shared.cfg.idle_timeout;
                let current = shared.jobs.borrow().clone();
                let reaction = session.handle_line(&line, current.as_ref());
                if let Some(found) = reaction.block {
                    let (rpc, metrics, wake) = (shared.rpc.clone(), shared.metrics.clone(), shared.block_found.clone());
                    tokio::spawn(async move { submit_found_block(&rpc, &metrics, &wake, &found).await });
                }
                if reaction.close {
                    break write_all(&mut wr, &reaction.send, &shared.metrics).await;
                }
                out = reaction.send;
            }
            changed = shared.jobs.changed() => {
                if changed.is_err() {
                    break Ok(()); // the template source stopped
                }
                let p = shared.jobs.borrow_and_update().clone();
                out = match p { Some(p) => session.on_publication(&p), None => Vec::new() };
            }
            _ = tick.tick() => {
                out = session.on_tick(Instant::now());
            }
        }
        if let Err(e) = write_all(&mut wr, &out, &shared.metrics).await {
            break Err(e);
        }
    };
    if session.is_authorized() {
        shared.metrics.workers_authorized.fetch_sub(1, Ordering::Relaxed);
    }
    result
}

async fn write_all(wr: &mut (impl AsyncWriteExt + Unpin), lines: &[String], metrics: &Metrics) -> Result<(), PoolError> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut buf = String::new();
    for l in lines {
        buf.push_str(l);
        buf.push('\n');
    }
    metrics.bytes_out.fetch_add(buf.len() as u64, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(30), async {
        wr.write_all(buf.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| PoolError::Timeout("write to miner".into()))?
    .map_err(PoolError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::NotifiedJob;
    use crate::job::tests::job_of;
    use crate::types::Network;
    use crate::validator::PowState;
    use sha3::{Digest, Sha3_256};

    const MAIN_ADDR: &str = "obb1q0000000000000000000000000000000000000000335d2ee7";
    /// The script the vector jobs pay (20 × 0x76).
    const POOL_SCRIPT: [u8; 20] = [0x76; 20];
    const EN: &str = "00ab";
    /// Network difficulty of the test job, and the share difficulties around it.
    const NET: i32 = -24;
    const SHARE: i32 = -28;
    const FLOOR: i32 = -31;

    fn d(exp: i32) -> f64 {
        2f64.powi(exp)
    }

    fn cfg() -> Arc<StratumConfig> {
        Arc::new(StratumConfig {
            network: Network::Mainnet,
            payout: crate::types::Payout { address: "pool".into(), script_pubkey: POOL_SCRIPT.to_vec() },
            vardiff_initial: d(SHARE),
            vardiff_min: d(FLOOR),
            pplns_window_shares: 100,
            ..StratumConfig::default()
        })
    }

    /// A mainnet key-hash address (`obb1q ‖ hex(hash ‖ SHA3(SHA3(hash))[:4])`).
    fn main_address(hash: [u8; 20]) -> String {
        let check = Sha3_256::digest(Sha3_256::digest(hash));
        format!("obb1q{}{}", hex::encode(hash), hex::encode(&check[..4]))
    }

    /// Vector job 0 with a block target of difficulty 2^NET (the vector's own
    /// bits are the regtest limit, which about every other hash meets), and
    /// its time moved by `dt`.
    fn job(dt: u64) -> ObbJob {
        let mut j = job_of(0);
        j.target = difficulty_to_target(d(NET));
        j.net_difficulty = d(NET);
        j.time += dt;
        j.state = PowState::new(&j.pre_pow_hash, j.time).unwrap();
        j
    }

    fn published(job: ObbJob) -> Published {
        let mut p = Published::default();
        p.jobs.insert(job.script_pubkey.clone(), Arc::new(job));
        p
    }

    fn session_with(cfg: Arc<StratumConfig>, extranonce: &str) -> (Session, Arc<Metrics>, Arc<PplnsLedger>) {
        let m = Arc::new(Metrics::new());
        let l = Arc::new(PplnsLedger::new(&cfg));
        let dm = PayoutDemand::new(cfg.payout.script_pubkey.clone(), cfg.max_payout_scripts, Arc::new(Notify::new()));
        (Session::new(WorkerId(1), extranonce.into(), cfg, m.clone(), l.clone(), dm), m, l)
    }

    fn v(line: &str) -> Value {
        serde_json::from_str(line).unwrap()
    }

    fn authorize_line(id: u64) -> String {
        format!(r#"{{"id":{id},"method":"mining.authorize","params":["{MAIN_ADDR}.rig1","x"]}}"#)
    }

    /// A session of `agent`, authorized, holding [`job`]`(0)` under job id 1.
    fn ready_session(agent: &str) -> (Session, Arc<Metrics>, Arc<PplnsLedger>, Arc<ObbJob>) {
        let (mut s, m, l) = session_with(cfg(), EN);
        let p = published(job(0));
        s.handle_line(&format!(r#"{{"id":1,"method":"mining.subscribe","params":["{agent}"]}}"#), Some(&p));
        let r = s.handle_line(&authorize_line(2), Some(&p));
        assert!(r.send.iter().any(|l| l.contains("mining.notify")), "work starts on authorize");
        let j = p.job_for(&POOL_SCRIPT).unwrap().clone();
        (s, m, l, j)
    }

    /// A nonce under prefix [`EN`] for which `want(nonce)` holds, and its
    /// miner part as the 12 hex digits a miner sends.
    fn find_nonce(want: impl Fn(u64) -> bool) -> (u64, String) {
        let prefix = u64::from_str_radix(EN, 16).unwrap() << 48;
        let n = (0u64..5_000_000).find(|n| want(prefix | n)).expect("a nonce");
        (prefix | n, format!("{n:012x}"))
    }

    fn is_share(s: &Session, job: &ObbJob, nonce: u64) -> bool {
        meets_share_target(&job.pow_hash(nonce), &difficulty_to_target(s.difficulty()))
    }

    fn is_block(job: &ObbJob, nonce: u64) -> bool {
        meets_target(&job.pow_hash(nonce), &job.target)
    }

    fn submit_line(id: u64, job_id: &str, nonce: &str) -> String {
        format!(r#"{{"id":{id},"method":"mining.submit","params":["{MAIN_ADDR}.rig1","{job_id}","{nonce}"]}}"#)
    }

    fn err_of(r: &Reaction) -> Value {
        v(&r.send[0])["error"].clone()
    }

    fn accepted(r: &Reaction) -> bool {
        v(&r.send[0])["result"] == json!(true)
    }

    #[test]
    fn subscribe_answers_in_the_firmware_family_form() {
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(r#"{"id":1,"method":"mining.subscribe","params":["IceRiverMiner-v1.1","EthereumStratum/1.0.0"]}"#, None);
        assert_eq!(r.send, vec![r#"{"id":1,"result":[true,"EthereumStratum/1.0.0"],"error":null}"#]);
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(r#"{"id":"x","method":"mining.subscribe","params":["GodMiner/2.0.0"]}"#, None);
        assert_eq!(r.send, vec![r#"{"id":"x","result":[null,"00ab",6],"error":null}"#]);
        assert!(s.is_subscribed() && !s.is_authorized());
        // No params at all: the default form.
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(r#"{"id":1,"method":"mining.subscribe","params":[]}"#, None);
        assert_eq!(v(&r.send[0])["result"], json!([true, "EthereumStratum/1.0.0"]));
    }

    #[test]
    fn authorize_starts_work_in_the_reference_order() {
        let (mut s, m, _) = session_with(cfg(), EN);
        let p = published(job(0));
        s.handle_line(r#"{"id":1,"method":"mining.subscribe","params":["lolMiner 1.76"]}"#, Some(&p));
        let r = s.handle_line(&authorize_line(2), Some(&p));
        assert_eq!(r.send.len(), 4);
        assert_eq!(r.send[0], r#"{"id":2,"result":true,"error":null}"#);
        assert_eq!(r.send[1], r#"{"id":null,"jsonrpc":"2.0","method":"mining.set_extranonce","params":["00ab"]}"#);
        let sd = v(&r.send[2]);
        assert_eq!((sd["method"].as_str(), sd["params"][0].as_f64()), (Some("mining.set_difficulty"), Some(d(SHARE))));
        let n = v(&r.send[3]);
        assert_eq!((n["method"].as_str(), n["id"].as_u64(), n["jsonrpc"].as_str()), (Some("mining.notify"), Some(1), Some("2.0")));
        let j = job(0);
        assert_eq!(n["params"], json!(["1", dialect::job_words(&j.pre_pow_hash), j.time]));
        assert_eq!(NotifiedJob::parse(&n["params"]).unwrap().pre_pow_hash, j.pre_pow_hash);
        assert_eq!(m.snapshot().workers_authorized, 1);
        assert_eq!(s.script(), Some(&POOL_SCRIPT[..]));
    }

    #[test]
    fn bitmain_and_big_job_agents_get_their_forms() {
        let (mut s, _, _) = session_with(cfg(), EN);
        let p = published(job(0));
        s.handle_line(r#"{"id":1,"method":"mining.subscribe","params":["GodMiner/2.0.0"]}"#, Some(&p));
        let r = s.handle_line(&authorize_line(2), Some(&p));
        assert_eq!(r.send[1], r#"{"id":null,"jsonrpc":"2.0","method":"mining.set_extranonce","params":["00ab",6]}"#);
        assert!(v(&r.send[3])["params"][1].is_array(), "Bitmain takes the word form");

        let (mut s, _, _) = session_with(cfg(), EN);
        s.handle_line(r#"{"id":1,"method":"mining.subscribe","params":["IceRiverMiner-v1.1"]}"#, Some(&p));
        let r = s.handle_line(&authorize_line(2), Some(&p));
        let j = job(0);
        assert_eq!(v(&r.send[3])["params"], json!(["1", dialect::big_job(&j.pre_pow_hash, j.time)]));
        assert_eq!(r.send[1], r#"{"id":null,"jsonrpc":"2.0","method":"mining.set_extranonce","params":["00ab"]}"#);
    }

    #[test]
    fn a_miner_may_authorize_without_subscribing_and_no_prefix_means_no_set_extranonce() {
        let (mut s, _, _) = session_with(cfg(), "");
        let r = s.handle_line(&authorize_line(1), Some(&published(job(0))));
        let methods: Vec<String> = r.send[1..].iter().map(|l| v(l)["method"].as_str().unwrap().to_string()).collect();
        assert_eq!(methods, vec!["mining.set_difficulty", "mining.notify"]);
    }

    #[test]
    fn work_waits_for_the_first_job() {
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(&authorize_line(1), None);
        assert!(!r.send.iter().any(|l| l.contains("mining.notify")));
        let out = s.on_publication(&published(job(0)));
        assert_eq!(out.len(), 1, "the difficulty was announced on authorize: {out:?}");
        assert!(out[0].contains("mining.notify"));
    }

    #[test]
    fn foreign_usernames_are_refused_unless_any_user() {
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(r#"{"id":2,"method":"mining.authorize","params":["bc1qsomething.rig","x"]}"#, None);
        assert_eq!(err_of(&r)[0], json!(24));
        assert!(!s.is_authorized());
        let r = s.handle_line(r#"{"id":2,"method":"mining.authorize","params":["","x"]}"#, None);
        assert_eq!(err_of(&r)[0], json!(24));
        let any = Arc::new(StratumConfig { any_user: true, ..(*cfg()).clone() });
        let (mut s, _, _) = session_with(any, EN);
        let r = s.handle_line(r#"{"id":2,"method":"mining.authorize","params":["rental-user-17","x"]}"#, None);
        assert!(accepted(&r));
        assert_eq!(s.script(), Some(&POOL_SCRIPT[..]));
    }

    #[test]
    fn payout_modes_choose_the_script() {
        assert_eq!(main_address([0; 20]), MAIN_ADDR);
        // Pool: the configured script, whatever address the miner names.
        let (s, ..) = ready_session("x");
        assert_eq!(s.script(), Some(&POOL_SCRIPT[..]));
        // Miner: the authorized address's own script, and its own job.
        let c = Arc::new(StratumConfig { payout_mode: PayoutMode::Miner, max_payout_scripts: 2, ..(*cfg()).clone() });
        let (mut s, _, _) = session_with(c.clone(), EN);
        let mut p = published(job(0));
        let r = s.handle_line(&authorize_line(1), Some(&p));
        assert!(accepted(&r));
        assert_eq!(s.script(), Some(&[0u8; 20][..]), "MAIN_ADDR is the all-zero key hash");
        assert!(!r.send.iter().any(|l| l.contains("mining.notify")), "no job for that script yet");
        assert_eq!(s.demand.scripts().len(), 2, "the template source now fetches a job for it");
        let mut own = job(0);
        own.script_pubkey = vec![0; 20];
        own.pre_pow_hash = [9; 32];
        p.jobs.insert(vec![0; 20], Arc::new(own));
        let out = s.on_publication(&p);
        assert_eq!(NotifiedJob::parse(&v(out.last().unwrap())["params"]).unwrap().pre_pow_hash, [9; 32]);
        // A third distinct script is over the cap until a connection leaves.
        let mut s2 = Session::new(WorkerId(2), "00ac".into(), c.clone(), Arc::new(Metrics::new()),
                                  Arc::new(PplnsLedger::new(&c)), s.demand.clone());
        let other = format!(r#"{{"id":1,"method":"mining.authorize","params":["{}"]}}"#, main_address([1; 20]));
        let r = s2.handle_line(&other, None);
        assert_eq!(err_of(&r)[0], json!(24), "{r:?}");
        assert!(!s2.is_authorized());
        drop(s);
        assert_eq!(s2.demand.scripts().len(), 1, "a closed connection releases its script");
        assert!(accepted(&s2.handle_line(&other, None)));
        assert_eq!(s2.script(), Some(&[1u8; 20][..]));
    }

    #[test]
    fn valid_share_is_accepted_and_credited() {
        let (mut s, m, l, j) = ready_session("x");
        let (nonce, part) = find_nonce(|n| is_share(&s, &j, n) && !is_block(&j, n));
        let r = s.handle_line(&submit_line(4, "1", &part), None);
        assert_eq!(r.send, vec![r#"{"id":4,"result":true,"error":null}"#]);
        assert!(r.block.is_none());
        assert_eq!(nonce >> 48, 0x00ab);
        assert_eq!((m.snapshot().shares_accepted, m.snapshot().blocks_found), (1, 0));
        assert_eq!(l.totals().accepted, 1);
    }

    #[test]
    fn a_share_that_meets_the_block_target_is_a_block() {
        let (mut s, m, _, j) = ready_session("x");
        let (nonce, part) = find_nonce(|n| is_block(&j, n));
        let r = s.handle_line(&submit_line(4, "1", &part), None);
        assert!(accepted(&r));
        let b = r.block.expect("a block");
        assert_eq!(b.nonce, nonce, "the connection's prefix completes the nonce");
        assert_eq!(b.id, j.header(nonce).id());
        assert!(Arc::ptr_eq(&b.job, &j));
        assert_eq!((m.snapshot().shares_accepted, m.snapshot().blocks_found), (1, 1));
    }

    #[test]
    fn a_block_below_the_share_difficulty_is_still_a_block() {
        // A network easier than the difficulty floor (regtest with real firmware).
        let c = Arc::new(StratumConfig { vardiff_initial: d(-20), vardiff_min: d(-20), ..(*cfg()).clone() });
        let (mut s, m, _) = session_with(c, EN);
        let j = job(0);
        s.handle_line(&authorize_line(1), Some(&published(j.clone())));
        assert_eq!(s.difficulty(), d(-20), "the floor stands above the network difficulty");
        let (_, part) = find_nonce(|n| is_block(&j, n) && !is_share(&s, &j, n));
        let r = s.handle_line(&submit_line(2, "1", &part), None);
        assert!(accepted(&r) && r.block.is_some());
        assert_eq!(m.snapshot().blocks_found, 1);
    }

    #[test]
    fn low_difficulty_share_is_error_23() {
        let (mut s, m, _, j) = ready_session("x");
        let (_, part) = find_nonce(|n| !is_share(&s, &j, n) && !is_block(&j, n));
        let r = s.handle_line(&submit_line(4, "1", &part), None);
        assert_eq!(r.send, vec![r#"{"id":4,"result":null,"error":[23,"Invalid difficulty",null]}"#]);
        assert!(r.block.is_none());
        assert_eq!(m.snapshot().shares_low_difficulty, 1);
    }

    #[test]
    fn duplicate_share_is_error_22_whatever_its_spelling() {
        let (mut s, m, _, j) = ready_session("x");
        let (nonce, part) = find_nonce(|n| is_block(&j, n) && n & 0xffff_ffff_ffff > 0xf);
        assert!(accepted(&s.handle_line(&submit_line(4, "1", &part), None)));
        for spelling in [part.clone(), format!("0x{part}"), part.to_uppercase(), format!("{nonce:016x}"),
                         part.trim_start_matches('0').to_string()] {
            let r = s.handle_line(&submit_line(5, "1", &spelling), None);
            assert_eq!(r.send, vec![r#"{"id":5,"result":null,"error":[22,"Duplicate share submitted",null]}"#], "{spelling}");
            assert!(r.block.is_none(), "a block is submitted once");
        }
        assert_eq!(m.snapshot().shares_duplicate, 5);
        assert_eq!(m.snapshot().shares_accepted, 1);
    }

    #[test]
    fn unknown_job_is_error_21_and_malformed_submits_are_error_20() {
        let (mut s, m, _, _) = ready_session("x");
        let r = s.handle_line(&submit_line(4, "99", "1"), None);
        assert_eq!(r.send, vec![r#"{"id":4,"result":null,"error":[21,"Job not found",null]}"#]);
        assert_eq!(m.snapshot().shares_stale, 1);
        for bad in [
            format!(r#"{{"id":5,"method":"mining.submit","params":["{MAIN_ADDR}","1"]}}"#),
            submit_line(5, "one", "1"),
            submit_line(5, "1", "nothex"),
            submit_line(5, "1", "12345678901234567"),
            format!(r#"{{"id":5,"method":"mining.submit","params":["{MAIN_ADDR}","1",7]}}"#),
            format!(r#"{{"id":5,"method":"mining.submit","params":["{MAIN_ADDR}",1,"1"]}}"#),
        ] {
            let r = s.handle_line(&bad, None);
            assert_eq!(r.send, vec![r#"{"id":5,"result":null,"error":[20,"Unknown problem",null]}"#], "{bad}");
        }
    }

    #[test]
    fn submit_before_authorize_is_refused() {
        let (mut s, _, _) = session_with(cfg(), EN);
        let r = s.handle_line(&submit_line(4, "1", "1"), None);
        assert_eq!(err_of(&r)[0], json!(24));
    }

    #[test]
    fn a_tip_change_makes_older_jobs_stale_and_a_same_tip_job_does_not() {
        let (mut s, _, _, j1) = ready_session("x");
        // Same parents, a later time: job 2; job 1 stays valid.
        let j2 = job(10);
        let out = s.on_publication(&published(j2.clone()));
        assert_eq!(v(out.last().unwrap())["params"][0], json!("2"));
        let (_, on1) = find_nonce(|n| is_share(&s, &j1, n));
        assert!(accepted(&s.handle_line(&submit_line(4, "1", &on1), None)), "an older job of the same parents still pays");
        // Other parents: job 3; jobs 1 and 2 are gone.
        let mut j3 = job(20);
        j3.parents_commitment = [7; 32];
        j3.pre_pow_hash = [8; 32];
        j3.state = PowState::new(&j3.pre_pow_hash, j3.time).unwrap();
        let out = s.on_publication(&published(j3.clone()));
        assert_eq!(v(out.last().unwrap())["params"][0], json!("3"));
        let (_, other1) = find_nonce(|n| is_block(&j1, n) && format!("{:012x}", n & 0xffff_ffff_ffff) != on1);
        for (id, part) in [("1", &other1), ("2", &find_nonce(|n| is_block(&j2, n)).1)] {
            let r = s.handle_line(&submit_line(5, id, part), None);
            assert_eq!(err_of(&r), json!([21, "Job not found", null]), "job {id}");
            assert!(r.block.is_none());
        }
        assert!(accepted(&s.handle_line(&submit_line(6, "3", &find_nonce(|n| is_share(&s, &j3, n)).1), None)));
    }

    #[test]
    fn the_same_work_is_not_sent_twice() {
        let (mut s, ..) = ready_session("x");
        // The node's 5 s cache can answer a refresh with the very same job.
        assert!(s.on_publication(&published(job(0))).is_empty());
        assert_eq!(s.on_publication(&published(job(1))).len(), 1, "a new time is a new job");
    }

    #[test]
    fn a_nonce_under_the_wrong_job_id_is_credited_to_the_job_it_solves() {
        let (mut s, m, _, j1) = ready_session("IceRiverMiner-v1.1");
        let j2 = Arc::new(job(7));
        s.on_job(&j2);
        // A block of job 1 that is nothing on job 2, submitted under job 2's
        // id (the firmware bug the reference works around).
        let (nonce, part) = find_nonce(|n| is_block(&j1, n) && !is_share(&s, &j2, n) && !is_block(&j2, n));
        let r = s.handle_line(&submit_line(4, "2", &part), None);
        assert!(accepted(&r));
        let b = r.block.expect("a block of job 1");
        assert!(Arc::ptr_eq(&b.job, &j1), "submitted as the job it solves");
        assert_eq!((b.nonce, b.job.time), (nonce, j1.time));
        assert_eq!(m.snapshot().shares_accepted, 1);
        // The same nonce under its right id is now a duplicate.
        let r = s.handle_line(&submit_line(5, "1", &part), None);
        assert_eq!(err_of(&r)[0], json!(22));
    }

    #[test]
    fn long_nonces_are_taken_whole() {
        // The reference does not hold a full-length nonce to the extranonce.
        let (mut s, _, _, j) = ready_session("x");
        let nonce = (0x1234_0000_0000_0000u64..).find(|n| is_block(&j, *n)).unwrap();
        let r = s.handle_line(&submit_line(4, "1", &format!("{nonce:016x}")), None);
        assert!(accepted(&r));
        assert_eq!(r.block.unwrap().nonce, nonce);
    }

    #[test]
    fn vardiff_announces_with_the_next_job_and_the_network_caps_it() {
        let c = Arc::new(StratumConfig { vardiff_retarget_shares: 4, ..(*cfg()).clone() });
        let (mut s, _, _) = session_with(c, EN);
        let j = job(0);
        s.handle_line(&authorize_line(1), Some(&published(j.clone())));
        assert_eq!(s.difficulty(), d(SHARE));
        let prefix = 0x00abu64 << 48;
        let (mut n, mut id) = (0u64, 10);
        // Shares as fast as they can be found: 4x per retarget, up to the network difficulty.
        for round in 0..6 {
            let mut sent = 0;
            while sent < 4 {
                n += 1;
                if !is_share(&s, &j, prefix | n) {
                    continue;
                }
                id += 1;
                let r = s.handle_line(&submit_line(id, "1", &format!("{n:x}")), None);
                assert_eq!(r.send.len(), 1, "a retarget is not announced between jobs (round {round}): {:?}", r.send);
                assert!(accepted(&r), "round {round}");
                sent += 1;
            }
        }
        assert_eq!(s.difficulty(), d(NET), "raised up to the network difficulty, not past it");
        // The next job carries the new difficulty first.
        let out = s.on_publication(&published(job(1)));
        assert_eq!(out.len(), 2);
        assert_eq!((v(&out[0])["method"].as_str(), v(&out[0])["params"][0].as_f64()), (Some("mining.set_difficulty"), Some(d(NET))));
        assert_eq!(v(&out[1])["method"], "mining.notify");
        // A job on an easier network brings the difficulty down with it.
        let mut easier = job(2);
        easier.net_difficulty = d(NET - 2);
        let out = s.on_publication(&published(easier));
        assert_eq!(v(&out[0])["params"][0].as_f64(), Some(d(NET - 2)));
    }

    #[test]
    fn low_share_flood_closes_the_connection() {
        let (mut s, _, _, j) = ready_session("x");
        // Hashes that fail even the difficulty floor (vardiff walks down to it under a flood).
        let floor = difficulty_to_target(d(FLOOR));
        let prefix = 0x00abu64 << 48;
        let (mut closed, mut sent) = (false, 0u32);
        for n in 0u64.. {
            if meets_share_target(&j.pow_hash(prefix | n), &floor) {
                continue;
            }
            let r = s.handle_line(&submit_line(9, "1", &format!("{n:x}")), None);
            assert_eq!(err_of(&r)[0], json!(23));
            sent += 1;
            if r.close {
                closed = true;
                break;
            }
            assert!(sent <= MAX_CONSECUTIVE_BAD_SUBMITS, "must close by then");
        }
        assert!(closed);
        assert_eq!(sent, MAX_CONSECUTIVE_BAD_SUBMITS);
    }

    #[test]
    fn unknown_methods_get_no_answer_and_bad_json_closes() {
        let (mut s, _, _) = session_with(cfg(), EN);
        for line in [r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{}]}"#,
                     r#"{"id":2,"method":"mining.get_transactions","params":[]}"#, "", r#"{"id":3,"result":true}"#] {
            let r = s.handle_line(line, None);
            assert!(r.send.is_empty() && !r.close, "{line}");
        }
        let r = s.handle_line(r#"{"id":4,"method":"mining.extranonce.subscribe","params":[]}"#, None);
        assert_eq!(r.send, vec![r#"{"id":4,"result":true,"error":null}"#]);
        let r = s.handle_line("{nope", None);
        assert!(r.close);
    }

    #[test]
    fn password_and_suggestion_set_the_starting_difficulty_once() {
        let c = Arc::new(StratumConfig { vardiff_initial: 4096.0, vardiff_min: 0.125, ..(*cfg()).clone() });
        let (mut s, _, _) = session_with(c, EN);
        let r = s.handle_line(&format!(r#"{{"id":2,"method":"mining.authorize","params":["{MAIN_ADDR}","d=300"]}}"#), None);
        assert_eq!(s.difficulty(), 256.0, "rounded down to a power of two");
        assert_eq!(v(&r.send[2])["params"], json!([256]));
        let r = s.handle_line(r#"{"id":3,"method":"mining.suggest_difficulty","params":[64]}"#, None);
        assert_eq!(r.send, vec![r#"{"id":3,"result":true,"error":null}"#]);
        assert_eq!(s.difficulty(), 64.0);
    }
}
