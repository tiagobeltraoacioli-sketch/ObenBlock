//! The jobs one connection was sent, keyed by the job id it was given.
//!
//! Job ids are a per-connection decimal counter, as in the reference bridge
//! (`mining_state.go`, which keeps the last 32 in a ring). The store keeps
//! the last [`JobStore::new`] `cap` jobs, so a share that arrives just after
//! a new job still validates, and so the wrong-job-id search of
//! [`crate::session`] has the recent jobs at hand.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::job::ObbJob;

pub struct JobStore {
    jobs: VecDeque<(u64, Arc<ObbJob>)>,
    cap: usize,
    counter: u64,
}

impl JobStore {
    /// A store keeping the last `cap` jobs.
    pub fn new(cap: usize) -> Self {
        JobStore { jobs: VecDeque::with_capacity(cap.max(1)), cap: cap.max(1), counter: 0 }
    }

    /// Insert a job and return the id it is sent under (1, 2, 3, …). Jobs
    /// built on other parents are dropped: their blocks would only be
    /// siblings of the new tip. Jobs on the same parents are kept, so a new
    /// job on an unchanged tip never turns in-flight shares stale.
    pub fn insert(&mut self, job: Arc<ObbJob>) -> u64 {
        self.jobs.retain(|(_, j)| j.parents_commitment == job.parents_commitment);
        self.counter += 1;
        self.jobs.push_back((self.counter, job));
        while self.jobs.len() > self.cap {
            self.jobs.pop_front();
        }
        self.counter
    }

    pub fn get(&self, id: u64) -> Option<&Arc<ObbJob>> {
        self.jobs.iter().find(|(i, _)| *i == id).map(|(_, j)| j)
    }

    /// The newest job and its id.
    pub fn latest(&self) -> Option<(u64, &Arc<ObbJob>)> {
        self.jobs.back().map(|(i, j)| (*i, j))
    }

    /// Every stored job but `id`, newest first.
    pub fn others(&self, id: u64) -> impl Iterator<Item = (u64, &Arc<ObbJob>)> {
        self.jobs.iter().rev().filter(move |(i, _)| *i != id).map(|(i, j)| (*i, j))
    }

    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::job_of;

    fn job(parents_byte: u8) -> Arc<ObbJob> {
        let mut j = job_of(0);
        j.parents_commitment = [parents_byte; 32];
        Arc::new(j)
    }

    #[test]
    fn ids_count_up_and_old_jobs_are_evicted() {
        let mut s = JobStore::new(2);
        assert_eq!((s.insert(job(1)), s.insert(job(1)), s.insert(job(1))), (1, 2, 3));
        assert!(s.get(1).is_none());
        assert!(s.get(2).is_some() && s.get(3).is_some());
        assert_eq!(s.len(), 2);
        assert_eq!(s.latest().unwrap().0, 3);
        assert_eq!(s.others(3).map(|(i, _)| i).collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn a_tip_change_drops_jobs_of_other_parents_only() {
        let mut s = JobStore::new(16);
        let a = s.insert(job(1));
        let b = s.insert(job(2));
        assert!(s.get(a).is_none(), "a tip change abandons older-tip jobs");
        let c = s.insert(job(2));
        assert!(s.get(b).is_some() && s.get(c).is_some(), "a same-tip job keeps in-flight jobs valid");
        assert_eq!(s.others(b).map(|(i, _)| i).collect::<Vec<_>>(), vec![c]);
    }
}
