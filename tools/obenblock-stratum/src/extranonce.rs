//! Nonce-prefix allocation (the Kaspa dialect's extranonce).
//!
//! A kHeavyHash miner rolls only the 64-bit nonce. Connections that mine the
//! same job are kept apart by the high bytes of the nonce: every live
//! connection holds a distinct prefix of `len` bytes (0 to 3, 2 by default,
//! as in the reference bridge's `extranonce_size`) from
//! [`ExtranonceRegistry`], released when the connection ends
//! ([`ExtranonceLease`] is RAII). The reference counts up from zero and
//! wraps with a warning; here a value held by a live connection is never
//! handed out again, and with every value taken a new connection is refused.
//!
//! Two bridges that pay the same address are kept apart by the coinbase
//! extranonce instead: each process draws a random 8-byte one at start
//! ([`crate::template::TemplateSource`]), so their `pre_pow_hash` differ.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::types::MAX_NONCE_PREFIX_LEN;

#[derive(Debug)]
pub struct ExtranonceRegistry {
    len: usize,
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    next: u32,
    live: HashSet<u32>,
}

impl ExtranonceRegistry {
    /// A registry of `len`-byte prefixes (capped at 3 bytes), starting at a
    /// random value.
    pub fn new(len: usize) -> Self {
        Self::starting_at(len, rand::random())
    }

    pub fn starting_at(len: usize, start: u32) -> Self {
        let len = len.min(MAX_NONCE_PREFIX_LEN);
        Self { len, inner: Mutex::new(Inner { next: start & Self::mask(len), live: HashSet::new() }) }
    }

    fn mask(len: usize) -> u32 {
        ((1u64 << (8 * len)) - 1) as u32
    }

    /// Prefix length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Lease a prefix no live connection holds. `None` when all `256^len`
    /// values are taken. With `len` 0 every lease is the empty prefix.
    pub fn lease(self: &Arc<Self>) -> Option<ExtranonceLease> {
        if self.len == 0 {
            return Some(ExtranonceLease { registry: self.clone(), value: 0 });
        }
        let mask = Self::mask(self.len);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.live.len() as u64 > mask as u64 {
            return None;
        }
        loop {
            let v = g.next;
            g.next = g.next.wrapping_add(1) & mask;
            if g.live.insert(v) {
                return Some(ExtranonceLease { registry: self.clone(), value: v });
            }
        }
    }

    pub fn live(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).live.len()
    }

    fn release(&self, v: u32) {
        if self.len > 0 {
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).live.remove(&v);
        }
    }
}

/// One connection's nonce prefix; released on drop.
#[derive(Debug)]
pub struct ExtranonceLease {
    registry: Arc<ExtranonceRegistry>,
    value: u32,
}

impl ExtranonceLease {
    /// The prefix as the dialect sends it: `2 × len` hex digits, most
    /// significant first (the reference's `%0*x`); empty with `len` 0.
    pub fn hex(&self) -> String {
        format!("{:0width$x}", self.value, width = 2 * self.registry.len)
            .chars().take(2 * self.registry.len).collect()
    }
}

impl Drop for ExtranonceLease {
    fn drop(&mut self) {
        self.registry.release(self.value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_are_distinct_wrap_and_are_released() {
        let r = Arc::new(ExtranonceRegistry::starting_at(2, 0xfffe));
        let a = r.lease().unwrap();
        let b = r.lease().unwrap();
        let c = r.lease().unwrap(); // wraps around
        assert_eq!((a.hex().as_str(), b.hex().as_str(), c.hex().as_str()), ("fffe", "ffff", "0000"));
        assert_eq!(r.live(), 3);
        drop(b);
        assert_eq!(r.live(), 2);
    }

    #[test]
    fn a_held_value_is_skipped_and_a_full_space_refuses() {
        let r = Arc::new(ExtranonceRegistry::starting_at(1, 5));
        let leases: Vec<_> = (0..256).map(|_| r.lease().unwrap()).collect();
        let mut seen: Vec<String> = leases.iter().map(|l| l.hex()).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 256, "every one-byte prefix exactly once");
        assert!(r.lease().is_none(), "no prefix left");
        drop(leases);
        assert_eq!(r.lease().unwrap().hex().len(), 2);
    }

    #[test]
    fn sizes_zero_to_three() {
        let r0 = Arc::new(ExtranonceRegistry::starting_at(0, 77));
        assert_eq!(r0.lease().unwrap().hex(), "");
        assert_eq!(r0.lease().unwrap().hex(), "", "no prefix: every connection shares the nonce space");
        let r3 = Arc::new(ExtranonceRegistry::starting_at(3, 0x0102_0304));
        assert_eq!(r3.lease().unwrap().hex(), "020304", "the start is reduced to three bytes");
        let r9 = Arc::new(ExtranonceRegistry::starting_at(9, 1));
        assert_eq!(r9.len(), 3, "capped at three bytes, as the reference");
    }
}
