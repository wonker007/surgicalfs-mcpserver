//! Bounds on the work one tool call may do: a cooperative deadline, and a
//! process-wide, byte-weighted memory gate for image work.
//!
//! Tool bodies are synchronous and run inside `block_in_place`: nothing outside
//! can cancel them, and each holds one of `max_concurrent_requests` permits until
//! it returns. So the time and memory a call can consume must be bounded by
//! numbers we chose, checked by the call itself.

use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long one image or PowerPoint call may work before it gives up.
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// A cooperative deadline, checked at natural boundaries (between decode, resize
/// and encode steps; between slides and parts). It cannot interrupt a library
/// call already running — every such call is bounded on its own — it stops the
/// NEXT step from starting.
#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    start: Instant,
    limit: Duration,
}

impl Deadline {
    /// The standard per-call deadline ([`CALL_DEADLINE`]).
    pub fn per_call() -> Self {
        Self::after(CALL_DEADLINE)
    }

    pub fn after(limit: Duration) -> Self {
        Self {
            start: Instant::now(),
            limit,
        }
    }

    pub fn expired(&self) -> bool {
        self.start.elapsed() >= self.limit
    }

    /// `Err` (a structured "took too long" error naming `step`) once expired.
    pub fn check(&self, step: &str) -> SurgicalResult<()> {
        if self.expired() {
            return Err(SurgicalError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "Stopped after {} s while {step}: this file needs more work than one call may do.",
                    self.limit.as_secs()
                ),
                "Use a smaller file, a smaller max_dimension, or a narrower slide range.",
            ));
        }
        Ok(())
    }
}

/// Reservations up to this size go to the small lane...
pub const SMALL_RESERVATION_MAX: u64 = 96 * 1024 * 1024;
/// ...whose reservations together may hold this much.
pub const WORK_MEMORY_SMALL_LANE: u64 = 256 * 1024 * 1024;
/// Everything bigger shares the large lane (a single reservation above this is
/// refused outright).
pub const WORK_MEMORY_LARGE_LANE: u64 = 768 * 1024 * 1024;
/// At most this many callers may wait in the large lane; more are refused at
/// once (a waiting caller holds a request slot).
pub const LARGE_LANE_MAX_WAITERS: usize = 2;
/// How long a call waits for room in its lane before it is refused.
pub const WORK_MEMORY_WAIT: Duration = Duration::from_secs(10);

/// The process-wide work memory shared by the image, PowerPoint-picture,
/// spreadsheet and Word tools: at most 256 + 768 = 1 024 MiB reserved at once.
pub static WORK_MEMORY: WorkMemory = WorkMemory::new(
    SMALL_RESERVATION_MAX,
    WORK_MEMORY_SMALL_LANE,
    WORK_MEMORY_LARGE_LANE,
    LARGE_LANE_MAX_WAITERS,
);

/// Two lanes, so ordinary work is never stuck behind a giant: reservations of
/// at most `small_max` bytes use the small lane, the rest the large one. Each
/// lane is first-come-first-served with its own deadline; the large lane also
/// caps how many callers may wait.
#[derive(Debug)]
pub struct WorkMemory {
    small_max: u64,
    small: MemoryGate,
    large: MemoryGate,
}

impl WorkMemory {
    pub const fn new(
        small_max: u64,
        small_total: u64,
        large_total: u64,
        large_waiters: usize,
    ) -> Self {
        Self {
            small_max,
            small: MemoryGate::with_waiters(small_total, usize::MAX),
            large: MemoryGate::with_waiters(large_total, large_waiters),
        }
    }

    /// Reserve `bytes` in the lane its size belongs to, waiting up to `wait`.
    pub fn reserve(&self, bytes: u64, wait: Duration) -> Result<Reservation<'_>, GateRefusal> {
        if bytes <= self.small_max {
            self.small.reserve(bytes, wait)
        } else {
            self.large.reserve(bytes, wait)
        }
    }

    /// Bytes currently reserved in both lanes.
    #[allow(dead_code)] // observability for tests and the resource-bound tests
    pub fn used(&self) -> u64 {
        self.small.used() + self.large.used()
    }
}

/// Why a reservation was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum GateRefusal {
    /// One call alone would need more than the whole budget.
    TooLarge { wanted: u64, total: u64 },
    /// The budget stayed busy for the whole wait.
    Busy { wanted: u64, waited: Duration },
}

impl GateRefusal {
    pub fn into_error(self) -> SurgicalError {
        match self {
            GateRefusal::TooLarge { wanted, total } => SurgicalError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "Processing this file needs about {} MiB of working memory, more than the {} MiB one call may use.",
                    wanted.div_ceil(1 << 20),
                    total >> 20
                ),
                "Ask for less: a smaller image, crop, max_dimension or range (info_only needs no memory).",
            ),
            GateRefusal::Busy { wanted, waited } => SurgicalError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "The server is busy with other large files (this one needs about {} MiB); waited {} s.",
                    wanted.div_ceil(1 << 20),
                    waited.as_secs()
                ),
                "Try again in a moment.",
            ),
        }
    }
}

#[derive(Debug)]
struct GateState {
    used: u64,
    /// Waiting tickets, oldest first. Only the head may take room, so a large
    /// request is not starved by a stream of small ones.
    queue: VecDeque<u64>,
    next_ticket: u64,
}

/// A byte-weighted gate: callers reserve their estimated peak before allocating
/// and give it back when done (the [`Reservation`] guard releases on drop — on
/// every return path, `?`, and unwinding panics alike). Waiting is FIFO and has
/// a deadline, after which the caller is refused cleanly. No other lock is ever
/// held while waiting here, and the guarded state cannot be left inconsistent
/// (nothing in the critical sections can panic), so poisoning is ignored.
#[derive(Debug)]
pub struct MemoryGate {
    total: u64,
    /// More waiting callers than this and a new one is refused at once.
    max_waiters: usize,
    state: Mutex<GateState>,
    freed: Condvar,
}

impl MemoryGate {
    #[allow(dead_code)] // the lanes use `with_waiters`; tests use this
    pub const fn new(total: u64) -> Self {
        Self::with_waiters(total, usize::MAX)
    }

    pub const fn with_waiters(total: u64, max_waiters: usize) -> Self {
        Self {
            total,
            max_waiters,
            state: Mutex::new(GateState {
                used: 0,
                queue: VecDeque::new(),
                next_ticket: 0,
            }),
            freed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Bytes currently reserved.
    #[allow(dead_code)] // observability for tests and the resource-bound tests
    pub fn used(&self) -> u64 {
        self.lock().used
    }

    /// Reserve `bytes`, waiting up to `wait` for room.
    pub fn reserve(&self, bytes: u64, wait: Duration) -> Result<Reservation<'_>, GateRefusal> {
        if bytes > self.total {
            return Err(GateRefusal::TooLarge {
                wanted: bytes,
                total: self.total,
            });
        }
        let started = Instant::now();
        let deadline = started + wait;
        let mut st = self.lock();
        // Admitted at once when nobody waits and it fits; otherwise it would
        // wait — unless enough callers are waiting already.
        let admitted_now = st.queue.is_empty() && st.used + bytes <= self.total;
        if !admitted_now && st.queue.len() >= self.max_waiters {
            return Err(GateRefusal::Busy {
                wanted: bytes,
                waited: Duration::ZERO,
            });
        }
        let ticket = st.next_ticket;
        st.next_ticket = st.next_ticket.wrapping_add(1);
        st.queue.push_back(ticket);
        loop {
            if st.queue.front() == Some(&ticket) && st.used + bytes <= self.total {
                st.queue.pop_front();
                st.used += bytes;
                drop(st);
                // The next waiter may fit too.
                self.freed.notify_all();
                return Ok(Reservation { gate: self, bytes });
            }
            let now = Instant::now();
            if now >= deadline {
                st.queue.retain(|t| *t != ticket);
                drop(st);
                // We may have been the head blocking others.
                self.freed.notify_all();
                return Err(GateRefusal::Busy {
                    wanted: bytes,
                    waited: started.elapsed(),
                });
            }
            st = self
                .freed
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    fn release(&self, bytes: u64) {
        let mut st = self.lock();
        st.used = st.used.saturating_sub(bytes);
        drop(st);
        self.freed.notify_all();
    }
}

/// Bytes held in a [`MemoryGate`]; released when dropped.
#[derive(Debug)]
#[must_use = "the reservation is released as soon as it is dropped"]
pub struct Reservation<'a> {
    gate: &'a MemoryGate,
    bytes: u64,
}

impl Reservation<'_> {
    #[allow(dead_code)] // observability for tests
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.gate.release(self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn reserve_and_release_on_drop() {
        let gate = MemoryGate::new(100);
        {
            let a = gate.reserve(60, MS).unwrap();
            assert_eq!(a.bytes(), 60);
            assert_eq!(gate.used(), 60);
            let b = gate.reserve(40, MS).unwrap();
            assert_eq!(gate.used(), 100);
            drop(b);
            assert_eq!(gate.used(), 60);
        }
        assert_eq!(gate.used(), 0, "every reservation is given back");
    }

    #[test]
    fn a_request_larger_than_the_whole_budget_is_refused_at_once() {
        let gate = MemoryGate::new(100);
        let t = Instant::now();
        assert_eq!(
            gate.reserve(101, Duration::from_secs(60)).unwrap_err(),
            GateRefusal::TooLarge {
                wanted: 101,
                total: 100
            }
        );
        assert!(t.elapsed() < Duration::from_secs(5), "no waiting");
        assert!(gate.reserve(100, MS).is_ok(), "exactly the total is fine");
        assert_eq!(gate.used(), 0);
    }

    #[test]
    fn a_busy_gate_refuses_after_the_wait_and_leaves_no_trace() {
        let gate = MemoryGate::new(100);
        let held = gate.reserve(80, MS).unwrap();
        let err = gate.reserve(30, Duration::from_millis(30)).unwrap_err();
        assert!(matches!(err, GateRefusal::Busy { wanted: 30, .. }));
        // The refused waiter left the queue: a small request fits immediately.
        assert!(gate.reserve(20, MS).is_ok());
        drop(held);
        assert_eq!(gate.used(), 0);
        // And the gate is fully usable again.
        assert!(gate.reserve(100, MS).is_ok());
    }

    #[test]
    fn early_returns_and_question_mark_release_the_reservation() {
        let gate = MemoryGate::new(100);
        fn work(gate: &MemoryGate, fail: bool) -> Result<u32, String> {
            let _r = gate.reserve(70, MS).map_err(|e| format!("{e:?}"))?;
            if fail {
                return Err("early".into());
            }
            Err::<u32, _>("via ?".to_string())?;
            Ok(1)
        }
        assert!(work(&gate, true).is_err());
        assert_eq!(gate.used(), 0);
        assert!(work(&gate, false).is_err());
        assert_eq!(gate.used(), 0);
    }

    #[test]
    fn a_panic_caught_by_catch_unwind_releases_the_reservation() {
        let gate = MemoryGate::new(100);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _r = gate.reserve(90, MS).unwrap();
            assert_eq!(gate.used(), 90);
            panic!("decoder blew up");
        }));
        assert!(outcome.is_err());
        assert_eq!(gate.used(), 0, "unwinding dropped the guard");
        assert!(gate.reserve(100, MS).is_ok());
    }

    #[test]
    fn a_waiter_proceeds_as_soon_as_room_is_freed() {
        let gate = Arc::new(MemoryGate::new(100));
        let held = gate.reserve(100, MS).unwrap();
        let g2 = Arc::clone(&gate);
        let waiter =
            std::thread::spawn(move || g2.reserve(50, Duration::from_secs(20)).map(|r| r.bytes()));
        std::thread::sleep(Duration::from_millis(20));
        drop(held);
        assert_eq!(waiter.join().unwrap(), Ok(50));
        assert_eq!(gate.used(), 0);
    }

    #[test]
    fn waiting_is_first_come_first_served() {
        // A big request waiting at the head is not overtaken by a small one that
        // would fit, so it cannot be starved.
        let gate = Arc::new(MemoryGate::new(100));
        let held = gate.reserve(60, MS).unwrap();
        let g_big = Arc::clone(&gate);
        let big = std::thread::spawn(move || {
            g_big
                .reserve(90, Duration::from_secs(20))
                .map(|r| {
                    std::thread::sleep(Duration::from_millis(20));
                    r.bytes()
                })
                .is_ok()
        });
        // Let the big request queue up first.
        while gate.lock().queue.is_empty() {
            std::thread::yield_now();
        }
        // A small request behind it times out rather than jumping the queue.
        assert!(matches!(
            gate.reserve(10, Duration::from_millis(30)),
            Err(GateRefusal::Busy { .. })
        ));
        drop(held);
        assert!(big.join().unwrap(), "the big request got its turn");
        assert_eq!(gate.used(), 0);
    }

    #[test]
    fn concurrent_callers_never_exceed_the_total() {
        // Many threads reserve random-ish amounts while a watcher checks the
        // invariant; every reservation is returned at the end.
        let gate = Arc::new(MemoryGate::new(1_000));
        let peak = Arc::new(AtomicU64::new(0));
        let threads = 12;
        let barrier = Arc::new(Barrier::new(threads));
        let handles: Vec<_> = (0..threads as u64)
            .map(|i| {
                let gate = Arc::clone(&gate);
                let peak = Arc::clone(&peak);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut granted = 0;
                    for k in 0..40u64 {
                        let want = 50 + (i * 37 + k * 101) % 400;
                        if let Ok(r) = gate.reserve(want, Duration::from_secs(10)) {
                            granted += 1;
                            peak.fetch_max(gate.used(), Ordering::Relaxed);
                            assert!(gate.used() <= 1_000);
                            std::thread::yield_now();
                            drop(r);
                        }
                    }
                    granted
                })
            })
            .collect();
        let granted: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(granted > 0);
        assert!(peak.load(Ordering::Relaxed) <= 1_000);
        assert_eq!(gate.used(), 0, "nothing leaked");
        assert!(gate.lock().queue.is_empty(), "no stale tickets");
    }

    #[test]
    fn refusals_are_structured_resource_errors() {
        let e = GateRefusal::TooLarge {
            wanted: 900 << 20,
            total: 768 << 20,
        }
        .into_error();
        assert_eq!(e.0.code, ErrorCode::ResourceLimit);
        assert!(e.0.message.contains("900 MiB"), "{}", e.0.message);
        let e = GateRefusal::Busy {
            wanted: 1,
            waited: Duration::from_secs(10),
        }
        .into_error();
        assert!(e.0.message.contains("busy"), "{}", e.0.message);
        assert!(e.0.suggestion.contains("again"));
    }

    #[test]
    fn deadline_checks() {
        let d = Deadline::after(Duration::from_secs(3600));
        assert!(d.check("decoding").is_ok());
        let d = Deadline::after(Duration::ZERO);
        let e = d.check("decoding").unwrap_err();
        assert_eq!(e.0.code, ErrorCode::ResourceLimit);
        assert!(e.0.message.contains("decoding"), "{}", e.0.message);
    }

    // ── N6: two lanes ──

    /// A small instance: small reservations <= 10 share 30; the rest share 100,
    /// with at most 2 waiters.
    fn lanes() -> Arc<WorkMemory> {
        Arc::new(WorkMemory::new(10, 30, 100, 2))
    }

    #[test]
    fn the_production_lanes_are_the_decided_numbers() {
        assert_eq!(SMALL_RESERVATION_MAX, 96 << 20);
        assert_eq!(WORK_MEMORY_SMALL_LANE, 256 << 20);
        assert_eq!(WORK_MEMORY_LARGE_LANE, 768 << 20);
        assert_eq!(LARGE_LANE_MAX_WAITERS, 2);
        // A single reservation above the large lane is refused outright.
        assert!(matches!(
            WORK_MEMORY.reserve((768 << 20) + 1, MS),
            Err(GateRefusal::TooLarge { .. })
        ));
    }

    #[test]
    fn a_large_waiter_at_the_head_does_not_delay_a_small_one() {
        let m = lanes();
        let held = m.reserve(90, MS).unwrap(); // large lane
        let m2 = Arc::clone(&m);
        let big = std::thread::spawn(move || m2.reserve(50, Duration::from_secs(20)).is_ok());
        while m.large.lock().queue.is_empty() {
            std::thread::yield_now();
        }
        // The big one waits at the head of the large lane; a small one is served
        // immediately from its own lane.
        let t = Instant::now();
        let small = m.reserve(8, Duration::from_millis(1)).expect("not delayed");
        assert!(t.elapsed() < Duration::from_secs(5));
        drop(small);
        drop(held);
        assert!(big.join().unwrap());
        assert_eq!(m.used(), 0);
    }

    #[test]
    fn small_lane_exhaustion_does_not_spill_into_the_large_lane() {
        let m = lanes();
        let a = m.reserve(10, MS).unwrap();
        let b = m.reserve(10, MS).unwrap();
        let c = m.reserve(10, MS).unwrap();
        // The small lane (30) is full although the large lane is empty.
        assert!(matches!(
            m.reserve(5, Duration::from_millis(20)),
            Err(GateRefusal::Busy { .. })
        ));
        assert_eq!(m.large.used(), 0);
        // The large lane is unaffected.
        assert!(m.reserve(60, MS).is_ok());
        drop((a, b, c));
        assert_eq!(m.used(), 0);
    }

    #[test]
    fn the_third_large_waiter_is_refused_at_once() {
        let m = lanes();
        let held = m.reserve(100, MS).unwrap();
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let m = Arc::clone(&m);
                std::thread::spawn(move || m.reserve(40, Duration::from_secs(20)).is_ok())
            })
            .collect();
        while m.large.lock().queue.len() < 2 {
            std::thread::yield_now();
        }
        let t = Instant::now();
        let third = m.reserve(40, Duration::from_secs(20));
        assert!(matches!(third, Err(GateRefusal::Busy { waited, .. }) if waited == Duration::ZERO));
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "refused without waiting"
        );
        // The small lane still serves meanwhile.
        assert!(m.reserve(10, MS).is_ok());
        drop(held);
        for w in waiters {
            assert!(w.join().unwrap());
        }
        assert_eq!(m.used(), 0);
        assert!(m.large.lock().queue.is_empty());
    }

    #[test]
    fn lane_reservations_release_on_panic() {
        let m = lanes();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _a = m.reserve(9, MS).unwrap();
            let _b = m.reserve(99, MS).unwrap();
            panic!("boom");
        }));
        assert!(r.is_err());
        assert_eq!(m.used(), 0);
    }
}
