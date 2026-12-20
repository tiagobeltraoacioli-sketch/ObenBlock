//! The upstream side: one task that follows the node and publishes jobs.
//!
//! * Every `poll_interval` it reads the node's tip set (`getdaginfo`).
//! * It fetches new header jobs (`getblocktemplate`) when the tips change
//!   (miners drop work on the old parents), when `refresh_interval` has
//!   passed (fresh time and mempool), when a job's time window ends (its
//!   `maxtime` has passed, or the node's `next_bits_time`, the next
//!   stall-relief step with easier bits, has come), and right after this
//!   bridge found a block. A job is never re-stamped: its `time` is the
//!   node's, inside the window of its `bits`. A job whose window is already
//!   over when it arrives (the node caches templates for 5 s) is not
//!   published; the next poll asks again.
//! * One header job per payout script in use ([`PayoutDemand`]): the
//!   configured address always, plus, under `PayoutMode::Miner`, the address
//!   of every authorized connection. The jobs are fetched one after another
//!   (the node builds one template at a time and answers a concurrent
//!   request "busy"). A script that appears between refreshes gets its job
//!   at the next poll.
//! * The latest job of every script is published on a `watch` channel. A
//!   failing node keeps the last good jobs published (miners keep working
//!   on them) and is retried at the next poll.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{watch, Notify};

use crate::job::ObbJob;
use crate::rpc::RpcClient;
use crate::types::{Metrics, PoolError, COINBASE_EXTRANONCE_LEN};

/// The latest job of every payout script in use.
#[derive(Clone, Debug, Default)]
pub struct Published {
    pub jobs: HashMap<Vec<u8>, Arc<ObbJob>>,
}

impl Published {
    pub fn job_for(&self, script_pubkey: &[u8]) -> Option<&Arc<ObbJob>> {
        self.jobs.get(script_pubkey)
    }
}

/// The payout scripts jobs are wanted for, with how many connections want
/// each. Bounded: every script costs one `getblocktemplate` per refresh.
#[derive(Debug)]
pub struct PayoutDemand {
    inner: Mutex<HashMap<Vec<u8>, usize>>,
    cap: usize,
    /// Wakes the template source when a script without a job appears.
    wake: Arc<Notify>,
}

impl PayoutDemand {
    /// `default_script` (the configured payout address) is always wanted.
    /// At most `cap` distinct scripts (at least 1) at a time.
    pub fn new(default_script: Vec<u8>, cap: usize, wake: Arc<Notify>) -> Arc<Self> {
        let mut m = HashMap::new();
        m.insert(default_script, 1);
        Arc::new(Self { inner: Mutex::new(m), cap: cap.max(1), wake })
    }

    /// Want jobs for `script` until the lease is dropped. `None` when it
    /// would be one distinct script too many.
    pub fn register(self: &Arc<Self>, script: &[u8]) -> Option<DemandLease> {
        let mut m = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match m.get_mut(script) {
            Some(n) => *n += 1,
            None => {
                if m.len() >= self.cap {
                    return None;
                }
                m.insert(script.to_vec(), 1);
                self.wake.notify_one();
            }
        }
        Some(DemandLease { demand: self.clone(), script: script.to_vec() })
    }

    /// The scripts in use, in a stable order.
    pub fn scripts(&self) -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = self.inner.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        v.sort_unstable();
        v
    }
}

/// One connection's interest in a payout script; released on drop.
#[derive(Debug)]
pub struct DemandLease {
    demand: Arc<PayoutDemand>,
    script: Vec<u8>,
}

impl Drop for DemandLease {
    fn drop(&mut self) {
        let mut m = self.demand.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.script) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.script);
            }
        }
    }
}

pub struct TemplateSource {
    rpc: RpcClient,
    demand: Arc<PayoutDemand>,
    /// The coinbase extranonce of every job of this process (random, so two
    /// bridges paying the same address never hand out the same work).
    extranonce: [u8; COINBASE_EXTRANONCE_LEN],
    poll_interval: Duration,
    refresh_interval: Duration,
    metrics: Arc<Metrics>,
    tx: watch::Sender<Option<Published>>,
    /// Signalled when a block was found, or a new payout script appeared:
    /// look at once.
    pub wake: Arc<Notify>,
    /// Signalled by a found block: refresh every job at once.
    pub block_found: Arc<Notify>,
    counter: u64,
}

impl TemplateSource {
    pub fn new(rpc: RpcClient, default_script: Vec<u8>, max_scripts: usize, poll_interval: Duration,
               refresh_interval: Duration, metrics: Arc<Metrics>)
        -> (Self, watch::Receiver<Option<Published>>, Arc<PayoutDemand>)
    {
        let (tx, rx) = watch::channel(None);
        let wake = Arc::new(Notify::new());
        let demand = PayoutDemand::new(default_script, max_scripts, wake.clone());
        (Self { rpc, demand: demand.clone(), extranonce: rand::random(), poll_interval, refresh_interval, metrics, tx,
                wake, block_found: Arc::new(Notify::new()), counter: 0 }, rx, demand)
    }

    /// Fetch one header job for `script` and build it.
    pub async fn fetch_job(&mut self, script: &[u8]) -> Result<ObbJob, PoolError> {
        let gbt = self.rpc.header_job_template(script, &self.extranonce).await?;
        self.counter += 1;
        ObbJob::from_template(&gbt, script, self.extranonce, self.counter).map_err(PoolError::Protocol)
    }

    fn note(&self, job: &ObbJob) {
        let m = &self.metrics;
        m.templates_total.fetch_add(1, Ordering::Relaxed);
        m.template_height.store(job.height as i64, Ordering::Relaxed);
        m.template_bits.store(job.bits as i64, Ordering::Relaxed);
        m.template_parent_count.store(job.parents.len() as i64, Ordering::Relaxed);
        log::info!("job #{} height {} bits {:08x} (difficulty {:.3e}) step {} time {} in {}..={} parents {} pays {}",
                   job.seq, job.height, job.bits, job.net_difficulty, job.relief_step, job.time, job.mintime,
                   job.maxtime, job.parents.len(), hex::encode(&job.script_pubkey));
    }

    /// Follow the node forever.
    pub async fn run(mut self) {
        let mut last_tips: Option<Vec<String>> = None;
        let mut last_refresh: Option<Instant> = None;
        let mut force = true;
        let mut ticker = tokio::time::interval(self.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = self.wake.notified() => {}
                _ = self.block_found.notified() => { force = true; }
            }
            let tips = match self.rpc.dag_tips().await {
                Ok(t) => t,
                Err(e) => {
                    self.metrics.rpc_failures.fetch_add(1, Ordering::Relaxed);
                    log::warn!("getdaginfo failed: {e}");
                    continue;
                }
            };
            let scripts = self.demand.scripts();
            let mut jobs: HashMap<Vec<u8>, Arc<ObbJob>> = self.tx.borrow().as_ref().map(|p| p.jobs.clone()).unwrap_or_default();
            // Scripts nobody wants any more are dropped with the next publication.
            let before = jobs.len();
            jobs.retain(|s, _| scripts.contains(s));
            let mut changed = jobs.len() != before;
            let now_unix = unix_now();
            let due = force
                || last_tips.as_ref() != Some(&tips)
                || last_refresh.is_none_or(|at| at.elapsed() >= self.refresh_interval)
                || jobs.values().any(|j| j.window_over(now_unix));
            let mut all_ok = true;
            for script in &scripts {
                if !due && jobs.contains_key(script) {
                    continue;
                }
                match self.fetch_job(script).await {
                    Ok(job) if job.window_over(unix_now()) => {
                        all_ok = false;
                        log::debug!("job #{} arrived with its window over (maxtime {}); asking again", job.seq, job.maxtime);
                    }
                    Ok(job) => {
                        self.note(&job);
                        jobs.insert(script.clone(), Arc::new(job));
                        changed = true;
                    }
                    Err(e) => {
                        all_ok = false;
                        self.metrics.rpc_failures.fetch_add(1, Ordering::Relaxed);
                        log::warn!("getblocktemplate failed for script {} (keeping its previous job): {e}", hex::encode(script));
                    }
                }
            }
            if due && all_ok {
                last_tips = Some(tips);
                last_refresh = Some(Instant::now());
                force = false;
            }
            if changed {
                let _ = self.tx.send(Some(Published { jobs }));
            }
        }
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demand_counts_scripts_and_is_bounded() {
        let wake = Arc::new(Notify::new());
        let d = PayoutDemand::new(vec![1; 20], 3, wake);
        assert_eq!(d.scripts(), vec![vec![1; 20]]);
        let a = d.register(&[2; 20]).unwrap();
        let a2 = d.register(&[2; 20]).unwrap();
        let b = d.register(&[3; 20]).unwrap();
        assert!(d.register(&[4; 20]).is_none(), "a fourth distinct script is one too many");
        assert!(d.register(&[1; 20]).is_some(), "the configured script is always available");
        assert_eq!(d.scripts().len(), 3);
        drop(a);
        assert_eq!(d.scripts().len(), 3, "still wanted by another connection");
        drop(a2);
        assert_eq!(d.scripts(), vec![vec![1; 20], vec![3; 20]]);
        assert!(d.register(&[4; 20]).is_some(), "room again");
        drop(b);
    }

    #[test]
    fn the_configured_script_is_never_released() {
        let d = PayoutDemand::new(vec![1; 20], 1, Arc::new(Notify::new()));
        drop(d.register(&[1; 20]).unwrap());
        assert_eq!(d.scripts(), vec![vec![1; 20]]);
        assert!(d.register(&[2; 20]).is_none());
    }
}
