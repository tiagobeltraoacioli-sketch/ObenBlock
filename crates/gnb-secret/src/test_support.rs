//! Test support (feature `test-support`): observe what a dropped secret
//! leaves in memory.
//!
//! While a [`Quarantine`] is alive, every region released on the calling
//! thread is wiped as usual but kept mapped instead of returned, so a test
//! can read it after the owner was dropped. [`Quarantine::released`] returns
//! copies of those regions; every byte must be zero.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::ptr::NonNull;

struct Held {
    ptr: NonNull<u8>,
    size: usize,
    locked: bool,
    mapped: bool,
}

thread_local! {
    static QUARANTINE: RefCell<Option<Vec<Held>>> = const { RefCell::new(None) };
}

/// Keeps the regions released on this thread mapped until dropped.
pub struct Quarantine {
    _not_send: PhantomData<*const ()>,
}

impl Quarantine {
    /// Start quarantining on this thread. Panics if one is already active.
    pub fn start() -> Quarantine {
        QUARANTINE.with(|q| {
            let mut q = q.borrow_mut();
            assert!(q.is_none(), "a Quarantine is already active on this thread");
            *q = Some(Vec::new());
        });
        Quarantine { _not_send: PhantomData }
    }

    /// The contents of every region released on this thread since
    /// [`Quarantine::start`], read after their owners were dropped (whole
    /// regions, page padding included).
    pub fn released(&self) -> Vec<Vec<u8>> {
        QUARANTINE.with(|q| {
            q.borrow().as_ref().map_or_else(Vec::new, |held| {
                held.iter()
                    .map(|h| {
                        // SAFETY: a held region stays mapped (and is not
                        // reused) until this quarantine is dropped.
                        unsafe { std::slice::from_raw_parts(h.ptr.as_ptr(), h.size) }.to_vec()
                    })
                    .collect()
            })
        })
    }

    /// `true` iff every byte of every released region is zero.
    pub fn all_released_zeroed(&self) -> bool {
        self.released().iter().all(|r| r.iter().all(|&b| b == 0))
    }
}

impl Drop for Quarantine {
    fn drop(&mut self) {
        let held = QUARANTINE.with(|q| q.borrow_mut().take()).unwrap_or_default();
        for h in held {
            // SAFETY: each held region was handed over once by `Region::drop`
            // instead of being released.
            unsafe { crate::region::release(h.ptr, h.size, h.locked, h.mapped) };
        }
    }
}

/// Called by `Region::drop` after the wipe: keep the region if a quarantine
/// is active on this thread.
pub(crate) fn hold(ptr: NonNull<u8>, size: usize, locked: bool, mapped: bool) -> bool {
    QUARANTINE
        .try_with(|q| match q.borrow_mut().as_mut() {
            Some(list) => {
                list.push(Held { ptr, size, locked, mapped });
                true
            }
            None => false,
        })
        .unwrap_or(false)
}

// ── Stack residue ────────────────────────────────────────────────────────────

/// Bytes of dead stack [`dead_stack_below_caller`] copies: twice
/// [`crate::STACK_SCRUB_BYTES`], so a secret left just past the scrubbed
/// range is seen too.
pub const STACK_PROBE_BYTES: usize = 2 * crate::STACK_SCRUB_BYTES;

/// A copy of the [`STACK_PROBE_BYTES`] of stack directly below the caller's
/// frame: the memory the frames of the functions the caller called before
/// used, and left behind when they returned.
///
/// Call it right after the function under test, from the same function
/// (both calls then start their frames at the same stack pointer), and look
/// for copies of the secret with [`residue`]. This is how the CRY-4 tests
/// show that signing and key generation leave no copy of a secret key in
/// dead stack frames (the `Copy` `pqcrypto` `SecretKey` values, a seed
/// returned by value, the C code's expanded keys).
///
/// Test-only: it reads stack memory no live Rust value owns (volatile byte
/// reads of the probe's own, never-written frame).
#[inline(never)]
pub fn dead_stack_below_caller() -> Vec<u8> {
    let frame = std::mem::MaybeUninit::<[u8; STACK_PROBE_BYTES]>::uninit();
    let base = frame.as_ptr().cast::<u8>();
    let mut out = Vec::with_capacity(STACK_PROBE_BYTES);
    for i in 0..STACK_PROBE_BYTES {
        // SAFETY: `base..base + STACK_PROBE_BYTES` is this function's own
        // stack array, valid for reads; it is never written, so each byte is
        // whatever an earlier, returned frame left there (test-only read of
        // dead memory, no value is formed from it but a `u8`).
        out.push(unsafe { std::ptr::read_volatile(base.add(i)) });
    }
    std::hint::black_box(&frame);
    out
}

/// [`dead_stack_below_caller`] over `N` bytes, for operations whose frames
/// reach deeper than [`STACK_PROBE_BYTES`] (the SLH-DSA-SHAKE-256s signer:
/// probe twice [`crate::DEEP_STACK_SCRUB_BYTES`]). The calling thread needs
/// `N` bytes of free stack: run such a test on a thread with a large stack.
#[inline(never)]
pub fn dead_stack_below_caller_n<const N: usize>() -> Vec<u8> {
    let frame = std::mem::MaybeUninit::<[u8; N]>::uninit();
    let base = frame.as_ptr().cast::<u8>();
    let mut out = Vec::with_capacity(N);
    for i in 0..N {
        // SAFETY: as in `dead_stack_below_caller`: this function's own,
        // never-written stack array, read one byte at a time.
        out.push(unsafe { std::ptr::read_volatile(base.add(i)) });
    }
    std::hint::black_box(&frame);
    out
}

// ── Stack reach ──────────────────────────────────────────────────────────────

/// Fill the `PAINT` bytes of stack directly below the caller's frame with
/// `marker`, so that a later write there changes a byte whatever value it
/// writes (except the marker's own). Used before the first of the two
/// [`dead_stack_below_caller_n`] snapshots [`stack_reach_between`] compares.
///
/// Call all three from the same function. `PAINT` must exceed the
/// snapshots' `N` by a few KiB: the frames start at about the same stack
/// pointer but need not lay out their arrays at exactly the same offset.
#[inline(never)]
pub fn paint_stack_below_caller<const PAINT: usize>(marker: u8) {
    let mut frame = std::mem::MaybeUninit::<[u8; PAINT]>::uninit();
    let base = frame.as_mut_ptr().cast::<u8>();
    for i in 0..PAINT {
        // SAFETY: `base..base + PAINT` is this function's own stack array,
        // valid for writes of `u8`.
        unsafe { std::ptr::write_volatile(base.add(i), marker) };
    }
    std::hint::black_box(&frame);
}

/// How many bytes below the caller's frame were written between two
/// snapshots [`dead_stack_below_caller_n`] took from the same function: the
/// distance from the top of the snapshot down to the deepest byte that
/// differs (index 0 of a snapshot is its deepest byte: the stack grows
/// towards lower addresses). `0` when the snapshots are equal; the snapshot
/// length when the deepest byte differs, in which case the true reach may be
/// larger (probe deeper).
///
/// Two snapshots are compared, instead of scanning one for the painted
/// marker, because the snapshot function writes to its own frame: the
/// compiler's stack probe stores a word on every page of a frame that large.
/// Those words are at the same places in both snapshots.
///
/// A byte rewritten with the value it had (the marker's, after
/// [`paint_stack_below_caller`]) is not seen, so the result can under-report
/// by the length of such a run at the deepest point; callers leave a margin
/// (and may repeat with another marker).
pub fn stack_reach_between(before: &[u8], after: &[u8]) -> usize {
    assert_eq!(before.len(), after.len(), "snapshots of the same depth");
    match before.iter().zip(after).position(|(x, y)| x != y) {
        Some(deepest) => before.len() - deepest,
        None => 0,
    }
}

/// Window length [`residue`] matches.
pub const RESIDUE_WINDOW: usize = 16;

/// Where `memory` holds a copy of part of `secret`: every
/// [`RESIDUE_WINDOW`]-byte window of `secret` found in `memory`, as
/// `(offset in secret, offset in memory)`. Windows of one repeated byte are
/// skipped (they also occur by chance, e.g. as zero padding).
pub fn residue(memory: &[u8], secret: &[u8]) -> Vec<(usize, usize)> {
    use std::collections::HashMap;
    let mut windows: HashMap<&[u8], usize> = HashMap::new();
    for (i, w) in secret.windows(RESIDUE_WINDOW).enumerate() {
        if w.iter().any(|&b| b != w[0]) {
            windows.entry(w).or_insert(i);
        }
    }
    let mut hits = Vec::new();
    for (j, w) in memory.windows(RESIDUE_WINDOW).enumerate() {
        if let Some(&i) = windows.get(w) {
            hits.push((i, j));
        }
    }
    hits
}

#[cfg(test)]
mod residue_tests {
    use super::*;

    #[inline(never)]
    fn leave_a_copy(secret: &[u8; 64]) -> u8 {
        // A by-value copy in a frame that is dead once this returns.
        let copy: [u8; 64] = std::hint::black_box(*secret);
        std::hint::black_box(&copy);
        copy[0]
    }

    /// A callee that writes `DEPTH` bytes of its frame with a value other
    /// than the marker.
    #[inline(never)]
    fn write_a_frame<const DEPTH: usize>() -> u8 {
        let mut frame = [0u8; DEPTH];
        for (i, b) in frame.iter_mut().enumerate() {
            // SAFETY: a live `&mut u8` of this function's own array.
            unsafe { std::ptr::write_volatile(b, 0x11 ^ (i as u8 & 1)) };
        }
        std::hint::black_box(&frame);
        frame[DEPTH / 2]
    }

    /// The reach probe: nothing written since the paint is (about) zero, a
    /// callee's frame is measured to within a few KiB, the deep scrub is
    /// seen at its full depth, and the deep probe covers it.
    #[test]
    fn the_reach_probe_measures_how_deep_a_callee_wrote() {
        const KIB: usize = 1024;
        const PROBE: usize = 2 * crate::DEEP_STACK_SCRUB_BYTES;
        const PAINT: usize = PROBE + 16 * KIB;
        const SLACK: usize = 4 * KIB;
        // A frame between the two scrub depths, for the last two checks.
        const BETWEEN: usize = 400 * KIB;
        assert!(crate::STACK_SCRUB_BYTES + 64 * KIB < BETWEEN && BETWEEN + 64 * KIB < crate::DEEP_STACK_SCRUB_BYTES);
        std::thread::Builder::new()
            .stack_size(4 * PAINT + 8 * KIB * KIB)
            .spawn(|| {
                let snapshot = dead_stack_below_caller_n::<PROBE>;
                paint_stack_below_caller::<PAINT>(0xA5);
                let before = snapshot();
                // Only what this closure itself calls between two snapshots
                // (a few hundred bytes of small frames in a test build).
                let idle = stack_reach_between(&before, &snapshot());
                assert!(idle <= SLACK, "nothing was called, yet {idle} bytes look written");
                // The painted bytes are there (but for the words the
                // snapshot's own stack probe stored, one per page).
                let painted = before.iter().filter(|b| **b == 0xA5).count();
                assert!(painted >= PROBE - PROBE / 256, "{painted} of {PROBE} bytes hold the marker");

                paint_stack_below_caller::<PAINT>(0xA5);
                let before = snapshot();
                write_a_frame::<{ 96 * KIB }>();
                let reach = stack_reach_between(&before, &snapshot());
                assert!((96 * KIB..96 * KIB + SLACK).contains(&reach), "a 96 KiB frame measured as {reach}");

                paint_stack_below_caller::<PAINT>(0xA5);
                let before = snapshot();
                crate::scrub_stack();
                let reach = stack_reach_between(&before, &snapshot());
                assert!((crate::STACK_SCRUB_BYTES..crate::STACK_SCRUB_BYTES + SLACK).contains(&reach), "{reach}");

                paint_stack_below_caller::<PAINT>(0xA5);
                let before = snapshot();
                crate::scrub_stack_deep();
                let reach = stack_reach_between(&before, &snapshot());
                assert!((crate::DEEP_STACK_SCRUB_BYTES..crate::DEEP_STACK_SCRUB_BYTES + SLACK).contains(&reach), "{reach}");

                // The deep scrub clears what a frame deeper than the
                // ordinary scrub left, and the deep probe sees that depth.
                let mut secret = [0u8; 64];
                for (i, b) in secret.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(41).wrapping_add(13);
                }
                leave_a_deep_copy::<BETWEEN>(&secret);
                crate::scrub_stack();
                let stack = dead_stack_below_caller_n::<PROBE>();
                assert!(!residue(&stack, &secret).is_empty(), "the ordinary scrub does not reach a 400 KiB frame");
                leave_a_deep_copy::<BETWEEN>(&secret);
                crate::scrub_stack_deep();
                let stack = dead_stack_below_caller_n::<PROBE>();
                assert!(residue(&stack, &secret).is_empty(), "scrub_stack_deep wiped it");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// A copy of `secret` at the far end of a `DEPTH`-byte frame.
    #[inline(never)]
    fn leave_a_deep_copy<const DEPTH: usize>(secret: &[u8; 64]) -> u8 {
        let mut frame = [0u8; DEPTH];
        // The array's lowest addresses are the deepest part of the frame.
        frame[..64].copy_from_slice(secret);
        std::hint::black_box(&mut frame);
        frame[0]
    }

    /// The probe sees a copy a returned frame left, and sees none after
    /// `scrub_stack`.
    #[test]
    fn the_probe_sees_dead_frames_and_scrub_stack_clears_them() {
        let mut secret = [0u8; 64];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        leave_a_copy(&secret);
        let stack = dead_stack_below_caller();
        assert!(!residue(&stack, &secret).is_empty(), "the probe sees a dead frame's copy");
        leave_a_copy(&secret);
        crate::scrub_stack();
        let stack = dead_stack_below_caller();
        assert!(residue(&stack, &secret).is_empty(), "scrub_stack wiped it");
        assert!(residue(&[7; 64], &[7; 64]).is_empty(), "repeated-byte windows are ignored");
    }
}
