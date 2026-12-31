// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Timer wheel — Linux `kernel/time/timer.c` (`timer_list`).
//!
//! Coarse kernel timeouts that are usually cancelled before they fire run
//! here rather than on hrtimers. Every CPU owns three [`TimerBase`]s:
//! `BASE_LOCAL` (pinned timers), `BASE_GLOBAL` (unpinned: an idle CPU hands
//! their expiry to timer migration, [`crate::timer_migration`]) and
//! `BASE_DEF` (deferrable: never wakes an idle CPU). Each base is Linux's
//! non-cascading hierarchical wheel: `LVL_DEPTH` levels × 64 buckets, level
//! `n` with a granularity of `8^n` jiffies (`calc_wheel_index`), each bucket
//! an intrusive doubly-linked list of [`TimerList`] nodes with a per-level
//! pending bitmap. Enqueue, dequeue and expiry neither allocate nor free and
//! have no capacity limit. A timer fires no earlier than its expiry and at
//! most one level granularity later (Linux's slack).
//!
//! Expiry (`run_timer_softirq`) runs in the executor round, NARF's softirq
//! context, so callbacks may allocate. The timer interrupt only notices that
//! a base is due (`timer_tick`); the CPU's next event — used to program its
//! clockevent and by tickless idle — includes the wheel's next expiry
//! ([`next_timer_event_ns_local`], Linux `get_next_timer_interrupt`), with
//! deferrable timers excluded while the CPU is idle.
//!
//! Lock order: one base lock at a time; no callback runs with a base lock
//! held. `del_timer_sync` waits out a running callback, so it must not be
//! called from that callback or with a lock the callback takes.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_lib::tracepoint::{self, Tp};
use narf_memory::SharedAlloc;

/// `HZ`: jiffies per second.
pub const HZ: u64 = 1000;
const NSEC_PER_JIFFY: u64 = 1_000_000_000 / HZ;

/// `jiffies`: monotonic time in ticks.
#[inline]
pub fn jiffies() -> u64 {
    crate::monotonic_ns() / NSEC_PER_JIFFY
}

/// Monotonic ns at which jiffy `j` begins.
#[inline]
pub fn jiffies_to_ns(j: u64) -> u64 {
    j.saturating_mul(NSEC_PER_JIFFY)
}

/// Jiffies covering at least `ns` (rounded up, as `nsecs_to_jiffies` +1 in
/// `schedule_timeout` callers).
#[inline]
pub fn ns_to_jiffies(ns: u64) -> u64 {
    ns.div_ceil(NSEC_PER_JIFFY)
}

/// `msecs_to_jiffies`: whole jiffies covering `ms` (rounded up).
#[inline]
pub fn msecs_to_jiffies(ms: u64) -> u64 {
    ns_to_jiffies(ms.saturating_mul(1_000_000))
}

// ── round_jiffies (kernel/time/timer.c) ─────────────────────────────────
//
// Periodic housekeeping whose exact phase does not matter rounds its expiry
// to a whole second, so the timers of one CPU (and, skewed by 3 jiffies per
// CPU, of the whole system) fire in one interrupt instead of one each.

/// `round_jiffies_common`, against an explicit `now` (pure; tests).
pub fn round_jiffies_common_at(j: u64, cpu: u64, force_up: bool, now: u64) -> u64 {
    let original = j;
    let skew = cpu.saturating_mul(3);
    let mut j = j.wrapping_add(skew);
    let rem = j % HZ;
    // Just past a whole second (a delayed tick): round down, unless forced up.
    if rem < HZ / 4 && !force_up {
        j -= rem;
    } else {
        j = j - rem + HZ;
    }
    j = j.wrapping_sub(skew);
    // Still in the future (`time_is_after_jiffies`), or the original.
    if j > now {
        j
    } else {
        original
    }
}

/// `__round_jiffies`: round absolute jiffy `j` to a whole second as seen
/// from `cpu`.
pub fn __round_jiffies(j: u64, cpu: usize) -> u64 {
    round_jiffies_common_at(j, cpu as u64, false, jiffies())
}

/// `__round_jiffies_relative`: [`__round_jiffies`] for a delay.
pub fn __round_jiffies_relative(j: u64, cpu: usize) -> u64 {
    let j0 = jiffies();
    round_jiffies_common_at(j.saturating_add(j0), cpu as u64, false, j0) - j0
}

/// `round_jiffies`: round absolute jiffy `j` to a whole second for this CPU.
pub fn round_jiffies(j: u64) -> u64 {
    __round_jiffies(j, this_cpu())
}

/// `round_jiffies_relative`: round a delay of `j` jiffies so it ends on a
/// whole second for this CPU.
pub fn round_jiffies_relative(j: u64) -> u64 {
    __round_jiffies_relative(j, this_cpu())
}

/// `round_jiffies_up`: like [`round_jiffies`] but never earlier than `j`.
pub fn round_jiffies_up(j: u64) -> u64 {
    round_jiffies_common_at(j, this_cpu() as u64, true, jiffies())
}

/// `round_jiffies_up_relative`: like [`round_jiffies_relative`] but never
/// shorter than `j`.
pub fn round_jiffies_up_relative(j: u64) -> u64 {
    let j0 = jiffies();
    round_jiffies_common_at(j.saturating_add(j0), this_cpu() as u64, true, j0) - j0
}

// ── wheel geometry (kernel/time/timer.c) ────────────────────────────────

const LVL_CLK_SHIFT: u32 = 3;
const LVL_CLK_DIV: u64 = 1 << LVL_CLK_SHIFT;
const LVL_CLK_MASK: u64 = LVL_CLK_DIV - 1;
const LVL_BITS: u32 = 6;
const LVL_SIZE: usize = 1 << LVL_BITS;
const LVL_MASK: u64 = LVL_SIZE as u64 - 1;
/// `LVL_DEPTH` for HZ > 100.
pub const LVL_DEPTH: usize = 9;
const WHEEL_SIZE: usize = LVL_SIZE * LVL_DEPTH;

#[inline]
const fn lvl_shift(n: usize) -> u32 {
    n as u32 * LVL_CLK_SHIFT
}
#[inline]
const fn lvl_gran(n: usize) -> u64 {
    1 << lvl_shift(n)
}
/// First delta that no longer fits level `n - 1`.
#[inline]
const fn lvl_start(n: usize) -> u64 {
    (LVL_SIZE as u64 - 1) << ((n as u32 - 1) * LVL_CLK_SHIFT)
}
const WHEEL_TIMEOUT_CUTOFF: u64 = lvl_start(LVL_DEPTH);
const WHEEL_TIMEOUT_MAX: u64 = WHEEL_TIMEOUT_CUTOFF - lvl_gran(LVL_DEPTH - 1);
const NEXT_TIMER_MAX_DELTA: u64 = (1 << 30) - 1;

/// `calc_index`.
#[inline]
fn calc_index(expires: u64, lvl: usize) -> (usize, u64) {
    let e = (expires >> lvl_shift(lvl)) + 1;
    (
        lvl * LVL_SIZE + (e & LVL_MASK) as usize,
        e << lvl_shift(lvl),
    )
}

/// `calc_wheel_index`: the bucket for `expires` relative to the base clock
/// `clk`, and the bucket's expiry.
pub fn calc_wheel_index(expires: u64, clk: u64) -> (usize, u64) {
    if expires < clk {
        return ((clk & LVL_MASK) as usize, clk);
    }
    let delta = expires - clk;
    for lvl in 0..LVL_DEPTH - 1 {
        if delta < lvl_start(lvl + 1) {
            return calc_index(expires, lvl);
        }
    }
    let expires = if delta >= WHEEL_TIMEOUT_CUTOFF {
        clk + WHEEL_TIMEOUT_MAX
    } else {
        expires
    };
    calc_index(expires, LVL_DEPTH - 1)
}

// ── timers ──────────────────────────────────────────────────────────────

/// `TIMER_PINNED`: stays on the CPU it is armed on (`BASE_LOCAL`).
pub const TIMER_PINNED: u32 = 1 << 0;
/// `TIMER_DEFERRABLE`: never wakes an idle CPU (`BASE_DEF`).
pub const TIMER_DEFERRABLE: u32 = 1 << 1;

/// Timer callback (`void (*)(struct timer_list *)`). Runs in the executor
/// round with no base lock held. It may re-arm its own timer; it must not
/// block or wait for its own timer.
///
/// The wheel never touches the timer after handing it over, so, as in Linux,
/// the callback may free it (for instance by dropping the last reference to
/// the object embedding it). That is why it gets a [`TimerRef`] — a pointer,
/// not a borrow that would have to outlive the call.
pub type TimerFn = fn(TimerRef);

/// The expiring timer, as handed to its callback.
#[derive(Copy, Clone, Debug)]
pub struct TimerRef(*const TimerList);

impl TimerRef {
    /// The timer. Valid until the callback frees it; the borrow must end
    /// before that.
    #[inline]
    pub fn timer(&self) -> &TimerList {
        // SAFETY: the wheel hands out live timers (arm contract); a callback
        // that frees its timer does so after its last use of this borrow.
        unsafe { &*self.0 }
    }

    /// Raw pointer, for `container_of` (`from_timer`).
    #[inline]
    pub fn as_ptr(&self) -> *const TimerList {
        self.0
    }
}

const NO_CPU: u32 = u32::MAX;
const MIGRATING: u32 = u32::MAX - 1;

const BASE_LOCAL: usize = 0;
const BASE_GLOBAL: usize = 1;
const BASE_DEF: usize = 2;
const NR_BASES: usize = 3;

/// `struct timer_list`. Caller-owned; must stay at its address while
/// pending and must not be freed until [`del_timer_sync`] returned.
#[repr(C)]
pub struct TimerList {
    /// Intrusive bucket links, guarded by the base lock.
    next: UnsafeCell<*mut TimerList>,
    prev: UnsafeCell<*mut TimerList>,
    expires: UnsafeCell<u64>,
    /// Bucket index while pending.
    idx: UnsafeCell<usize>,
    function: TimerFn,
    flags: u32,
    /// CPU whose base holds the timer, `NO_CPU`, or `MIGRATING`.
    cpu: AtomicU32,
    pending: AtomicBool,
    /// `timer_shutdown`: every later arm is refused (Linux clears
    /// `function`).
    shutdown: AtomicBool,
}

// SAFETY: the `UnsafeCell`s are touched only under the lock of the base the
// timer is on (`cpu`), by the holder of the `MIGRATING` claim, or by its own
// running callback while unlinked — the hrtimer rules.
unsafe impl Sync for TimerList {}
// SAFETY: as above.
unsafe impl Send for TimerList {}

impl core::fmt::Debug for TimerList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimerList")
            .field("flags", &self.flags)
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl TimerList {
    /// `timer_setup(timer, function, flags)`.
    pub const fn new(function: TimerFn, flags: u32) -> Self {
        Self {
            next: UnsafeCell::new(ptr::null_mut()),
            prev: UnsafeCell::new(ptr::null_mut()),
            expires: UnsafeCell::new(0),
            idx: UnsafeCell::new(0),
            function,
            flags,
            cpu: AtomicU32::new(NO_CPU),
            pending: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Whether [`timer_shutdown`] was called on it.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// `timer_pending`.
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    /// Expiry in jiffies (racy unless the caller owns the timer's state).
    pub fn expires(&self) -> u64 {
        // SAFETY: aligned u64 read; staleness is the documented race.
        unsafe { ptr::read_volatile(self.expires.get()) }
    }

    /// CPU whose base holds the timer.
    pub fn cpu(&self) -> Option<u32> {
        let c = self.cpu.load(Ordering::Acquire);
        (c < MIGRATING).then_some(c)
    }

    #[inline]
    fn base_index(&self) -> usize {
        if self.flags & TIMER_DEFERRABLE != 0 {
            BASE_DEF
        } else if self.flags & TIMER_PINNED != 0 {
            BASE_LOCAL
        } else {
            BASE_GLOBAL
        }
    }
}

struct WheelInner {
    clk: u64,
    next_expiry: u64,
    timers_pending: bool,
    pending_map: [u64; LVL_DEPTH],
    vectors: [*mut TimerList; WHEEL_SIZE],
    /// `base->running_timer`: the timer whose callback runs now. Compared,
    /// never dereferenced (the callback may have freed it).
    running_timer: *const TimerList,
    /// An expiry is in progress (the owner and a migrator may both try to
    /// expire a GLOBAL base; one at a time, so `running_timer` is exact).
    expiry_active: bool,
    /// Collected timers waiting for their callback (`idx == EXPIRING`).
    expiring: *mut TimerList,
}

/// `idx` of a timer on its base's expiry list.
const EXPIRING: usize = usize::MAX;

// SAFETY: raw node pointers are guarded by the base lock.
unsafe impl Send for WheelInner {}

/// `struct timer_base`.
pub struct TimerBase {
    cpu: u32,
    index: usize,
    inner: IrqSafeSpinLock<WheelInner>,
    /// Lock-free copy of `next_expiry` (jiffies; `u64::MAX` when empty).
    next_expiry: AtomicU64,
    /// Callbacks run (diagnostic, tests).
    nr_expired: AtomicU64,
}

impl core::fmt::Debug for TimerBase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimerBase")
            .field("cpu", &self.cpu)
            .field("index", &self.index)
            .field("next_expiry", &self.next_expiry.load(Ordering::Relaxed))
            .finish()
    }
}

type Guard = IrqSafeSpinLockGuard<'static, WheelInner>;

/// One CPU's three bases.
struct CpuTimerBases {
    bases: [TimerBase; NR_BASES],
    /// `TIMER_SOFTIRQ` raised by the tick.
    softirq_raised: AtomicBool,
}

static CPU_TIMER_BASES: [AtomicPtr<CpuTimerBases>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];

/// `timers_prepare_cpu`: allocate `cpu`'s bases (not in hard IRQ).
pub fn timers_prepare_cpu(cpu: usize) {
    if cpu >= MAX_CPUS || !CPU_TIMER_BASES[cpu].load(Ordering::Acquire).is_null() {
        return;
    }
    let clk = jiffies();
    // Start from a zeroed heap allocation and write only the
    // non-zero fields. Constructing even one `TimerBase` by value
    // materialises its 576 bucket pointers (4.5 KiB) on the stack,
    // and the unrolled three-base loop kept two such temporaries
    // live: a 9.3 KiB frame, over the 8 KiB budget (#4035).
    // SAFETY: all-zero is a valid `CpuTimerBases` — bools false,
    // pointers null, atomics 0, each base lock unlocked around a
    // zeroed `WheelInner` (empty pending map and bucket vectors).
    // The writes below set every field whose initial value is
    // non-zero before the allocation is published.
    // The allocation is SHARED (FRAME-keyed), never the global
    // allocator: `timers_prepare_cpu` can run inside a domain scope
    // (the KEYS crypto scope was the main #PF 0x23), and a base in
    // that domain's keyed slab window faults for every foreign
    // domain that locks it. See `narf_memory::alloc_shared`.
    let layout = core::alloc::Layout::new::<CpuTimerBases>();
    let raw = narf_memory::alloc_shared(layout);
    assert!(!raw.is_null(), "timer bases allocation failed");
    let boxed = raw.cast::<CpuTimerBases>();
    // SAFETY: `boxed` is a fresh, uniquely owned shared allocation
    // of exactly one `CpuTimerBases`; zeroing it yields the valid
    // value described above.
    unsafe { ptr::write_bytes(boxed, 0, 1) };
    // SAFETY: unpublished and uniquely owned until the CAS below.
    let boxed_ref = unsafe { &mut *boxed };
    for (i, index) in [BASE_LOCAL, BASE_GLOBAL, BASE_DEF].into_iter().enumerate() {
        let base = &mut boxed_ref.bases[i];
        base.cpu = cpu as u32;
        base.index = index;
        base.next_expiry.store(u64::MAX, Ordering::Relaxed);
        // SAFETY: `boxed` is unpublished and uniquely owned, so the
        // lock is uncontended and no other reference to the guarded
        // value exists.
        let inner = unsafe { &mut *base.inner.as_ptr() };
        inner.clk = clk;
        inner.next_expiry = clk + NEXT_TIMER_MAX_DELTA;
    }
    if CPU_TIMER_BASES[cpu]
        .compare_exchange(ptr::null_mut(), boxed, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: never published; still ours. Drop in place, then
        // return the block to the shared heap it came from.
        unsafe {
            ptr::drop_in_place(boxed);
            narf_memory::dealloc_shared(boxed.cast::<u8>(), layout);
        }
    }
}

/// Address of `cpu`'s published bases, 0 when unprepared (tests:
/// a shared base must not sit in a domain slab window).
#[doc(hidden)]
pub fn __cpu_timer_bases_addr_for_test(cpu: usize) -> usize {
    CPU_TIMER_BASES
        .get(cpu)
        .map_or(0, |p| p.load(Ordering::Acquire) as usize)
}

#[inline]
fn cpu_bases(cpu: usize) -> Option<&'static CpuTimerBases> {
    let p = CPU_TIMER_BASES.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: published bases are leaked, never freed.
    (!p.is_null()).then(|| unsafe { &*p })
}

#[inline]
fn this_cpu() -> usize {
    narf_lib::percpu::current_cpu().min(MAX_CPUS - 1)
}

fn this_cpu_bases() -> &'static CpuTimerBases {
    let cpu = this_cpu();
    // Bases are prepared at CPU bring-up; this lazy path is only a
    // fallback for an unprepared CPU, and it must not allocate in
    // atomic context (hard IRQ, or a spinlock held -- `mod_timer`
    // is called under caller locks). There it borrows CPU 0's
    // bases, prepared at boot, as the IRQ path always has.
    if cpu_bases(cpu).is_none() && narf_lib::context::may_sleep() {
        timers_prepare_cpu(cpu);
    }
    cpu_bases(cpu)
        .or_else(|| {
            if narf_lib::context::may_sleep() {
                timers_prepare_cpu(0);
            }
            cpu_bases(0)
        })
        .expect("CPU 0 timer bases (prepared at boot)")
}

// ── wheel primitives (base lock held) ───────────────────────────────────

/// `enqueue_timer` at its computed bucket. Returns true when it became the
/// base's next expiry.
///
/// # Safety
/// `t` is unlinked, owned by the caller, and stays put while linked.
unsafe fn enqueue_timer(base: &TimerBase, w: &mut WheelInner, t: &TimerList) -> bool {
    // SAFETY: caller contract; links are guarded by the base lock.
    unsafe {
        let (idx, bucket_expiry) = calc_wheel_index(*t.expires.get(), w.clk);
        let me = t as *const TimerList as *mut TimerList;
        let head = w.vectors[idx];
        *t.next.get() = head;
        *t.prev.get() = ptr::null_mut();
        if !head.is_null() {
            *(*head).prev.get() = me;
        }
        w.vectors[idx] = me;
        *t.idx.get() = idx;
        w.pending_map[idx / LVL_SIZE] |= 1 << (idx % LVL_SIZE);
        t.pending.store(true, Ordering::Release);
        if tracepoint::enabled(Tp::TimerStart) {
            tracepoint::timer_start(
                me as usize,
                t.function as usize,
                *t.expires.get(),
                bucket_expiry,
                jiffies(),
                trace_flags(t.flags, base.cpu, idx),
            );
        }
        w.timers_pending = true;
        if bucket_expiry < w.next_expiry {
            w.next_expiry = bucket_expiry;
            base.next_expiry.store(bucket_expiry, Ordering::Release);
            return true;
        }
        false
    }
}

/// `timer->flags` as Linux has it for a timer in the bucket `idx` of `cpu`.
fn trace_flags(flags: u32, cpu: u32, idx: usize) -> u32 {
    let deferrable = if flags & TIMER_DEFERRABLE != 0 {
        0x0008_0000
    } else {
        0
    };
    let pinned = if flags & TIMER_PINNED != 0 {
        0x0010_0000
    } else {
        0
    };
    (cpu & 0x0003_FFFF) | deferrable | pinned | ((idx as u32) << 22)
}

/// `detach_timer`, whoever wants it: a cancel, another expiry or the expiry
/// itself, which all make `timer_cancel`. Returns false if `t` was not pending.
fn detach_timer(w: &mut WheelInner, t: &TimerList) -> bool {
    if !t.pending.load(Ordering::Relaxed) {
        return false;
    }
    tracepoint::timer_cancel(ptr::from_ref(t) as usize);
    // SAFETY: pending under this lock ⇒ linked into `vectors[idx]`, or into
    // the expiry list when `idx == EXPIRING`.
    unsafe {
        let idx = *t.idx.get();
        let next = *t.next.get();
        let prev = *t.prev.get();
        if prev.is_null() {
            if idx == EXPIRING {
                w.expiring = next;
            } else {
                w.vectors[idx] = next;
            }
        } else {
            *(*prev).next.get() = next;
        }
        if !next.is_null() {
            *(*next).prev.get() = prev;
        }
        if idx != EXPIRING && w.vectors[idx].is_null() {
            w.pending_map[idx / LVL_SIZE] &= !(1 << (idx % LVL_SIZE));
        }
        *t.next.get() = ptr::null_mut();
        *t.prev.get() = ptr::null_mut();
    }
    t.pending.store(false, Ordering::Release);
    true
}

/// How far (jiffies) a base clock may lag behind an overdue bucket before
/// arming re-files the base (see [`forward_timer_base`]). A lag at or under
/// this files a near-term timer at most one level-2 granularity (64 jiffies)
/// late; past it the level grows with the lag, so the re-file is owed.
const REFILE_LAG: u64 = 64;

/// Re-file every bucketed timer of a lagging base against `now`: the base
/// clock jumps to the present and each timer is indexed by its true delta
/// from it, so overdue timers become due at once and near-term timers land
/// at fine granularity instead of the coarse level the lag implied. Timers
/// already collected for expiry (the expiry list) are left where they are:
/// they are due and their expiry is already running. No callbacks run and
/// nothing allocates; the caller holds the base lock.
fn refile_timers(base: &TimerBase, w: &mut WheelInner, now: u64) {
    // Gather the bucketed timers onto a local list first: re-enqueueing in
    // place would walk buckets it is rewriting.
    let mut head: *mut TimerList = ptr::null_mut();
    for bucket in w.vectors.iter_mut() {
        let mut n = *bucket;
        *bucket = ptr::null_mut();
        while !n.is_null() {
            // SAFETY: linked under this lock ⇒ live (mod_timer contract);
            // `next` is read before the link is rewritten.
            unsafe {
                let next = *(*n).next.get();
                *(*n).next.get() = head;
                *(*n).prev.get() = ptr::null_mut();
                if !head.is_null() {
                    *(*head).prev.get() = n;
                }
                // Not in a bucket while gathered, like a collected timer.
                *(*n).idx.get() = EXPIRING;
                head = n;
                n = next;
            }
        }
    }
    w.pending_map = [0; LVL_DEPTH];
    w.clk = now;
    w.next_expiry = now + NEXT_TIMER_MAX_DELTA;
    w.timers_pending = false;
    base.next_expiry.store(u64::MAX, Ordering::Release);
    while !head.is_null() {
        // SAFETY: gathered above under this lock ⇒ live; `next` is read
        // before `enqueue_timer` rewrites the links. The timer stays put
        // while linked (mod_timer contract), as it did in its old bucket.
        let next = unsafe {
            let t = &*head;
            let next = *t.next.get();
            *t.next.get() = ptr::null_mut();
            *t.prev.get() = ptr::null_mut();
            enqueue_timer(base, w, t);
            next
        };
        head = next;
    }
}

/// `forward_timer_base`: a base whose softirq has not run lately has a
/// lagging clock; bring it up to now so a new timer is indexed against the
/// present, not filed at a coarse level. Linux never advances the clock
/// past a pending bucket, which keeps an overdue bucket collectable but
/// leaves the clock lagging by the overdue amount — and a timer armed then
/// is indexed by `expires - lagging_clk`, so a 20 ms timeout can land in a
/// level-4 bucket and fire seconds late (the NVMe mq timeout smoke: a
/// 20 ms timer arriving after the test's 2 s wait). Past [`REFILE_LAG`]
/// the pending timers are therefore re-filed against the present first;
/// their overdue buckets stay collectable because re-filing makes them due
/// at `now` instead.
fn forward_timer_base(base: &TimerBase, w: &mut WheelInner) {
    let now = jiffies();
    if now <= w.clk {
        return;
    }
    if w.next_expiry > now {
        w.clk = now;
        if !w.timers_pending {
            w.next_expiry = w.clk + NEXT_TIMER_MAX_DELTA;
        }
    } else if w.timers_pending && now - w.clk > REFILE_LAG {
        refile_timers(base, w, now);
    } else {
        w.clk = w.next_expiry;
        if !w.timers_pending {
            w.next_expiry = w.clk + NEXT_TIMER_MAX_DELTA;
        }
    }
}

/// `next_pending_bucket`: distance from `clk` (within `lvl`) to the next
/// pending bucket, wrapping, or `None`.
fn next_pending_bucket(w: &WheelInner, lvl: usize, clk: u64) -> Option<u64> {
    let map = w.pending_map[lvl];
    if map == 0 {
        return None;
    }
    let start = (clk & LVL_MASK) as u32;
    let rotated = map.rotate_right(start);
    Some(u64::from(rotated.trailing_zeros()))
}

/// `__next_timer_interrupt`.
fn next_timer_interrupt(w: &mut WheelInner) -> u64 {
    let mut next = w.clk + NEXT_TIMER_MAX_DELTA;
    let mut clk = w.clk;
    for lvl in 0..LVL_DEPTH {
        let lvl_clk = clk & LVL_CLK_MASK;
        if let Some(pos) = next_pending_bucket(w, lvl, clk) {
            let tmp = (clk + pos) << lvl_shift(lvl);
            if tmp < next {
                next = tmp;
            }
            // A later level cannot hold anything earlier than this.
            if pos <= ((LVL_CLK_DIV - lvl_clk) & LVL_CLK_MASK) {
                break;
            }
        }
        let adj = u64::from(lvl_clk != 0);
        clk >>= LVL_CLK_SHIFT;
        clk += adj;
    }
    w.timers_pending = next != w.clk + NEXT_TIMER_MAX_DELTA;
    next
}

fn recalc_next_expiry(base: &TimerBase, w: &mut WheelInner) {
    let next = next_timer_interrupt(w);
    w.next_expiry = next;
    base.next_expiry.store(
        if w.timers_pending { next } else { u64::MAX },
        Ordering::Release,
    );
}

// ── locking a timer's base ──────────────────────────────────────────────

enum Locked {
    Base(&'static TimerBase, Guard),
    Unbound,
}

fn base_of(cpu: u32, index: usize) -> &'static TimerBase {
    &cpu_bases(cpu as usize)
        .expect("timer bound to an unprepared CPU")
        .bases[index]
}

/// `lock_timer_base`. IRQs masked by the caller.
fn lock_timer_base(t: &TimerList) -> Locked {
    loop {
        let c = t.cpu.load(Ordering::Acquire);
        match c {
            MIGRATING => {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            NO_CPU => {
                if t.cpu
                    .compare_exchange(NO_CPU, MIGRATING, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Locked::Unbound;
                }
            }
            _ => {
                let base = base_of(c, t.base_index());
                let g = base.inner.lock();
                if t.cpu.load(Ordering::Acquire) == c {
                    return Locked::Base(base, g);
                }
            }
        }
    }
}

// ── public operations ───────────────────────────────────────────────────

/// `__mod_timer`: (re)arm `t` to expire at jiffy `expires`. A non-pinned
/// timer moves to the calling CPU's base (Linux queues on the local CPU and
/// lets timer migration handle it when the CPU goes idle); a pinned one is
/// queued here too. Returns whether it was pending before.
///
/// # Safety
/// `t` must stay at its address and not be freed until [`del_timer_sync`]
/// returned (or it fired and was not re-armed).
pub unsafe fn mod_timer(t: &TimerList, expires: u64) -> bool {
    // SAFETY: caller contract.
    unsafe { mod_timer_on(t, expires, false, None) == 1 }
}

/// `timer_reduce`: arm, or move a pending timer's expiry earlier only.
/// Returns whether it was pending before.
///
/// # Safety
/// As for [`mod_timer`].
pub unsafe fn timer_reduce(t: &TimerList, expires: u64) -> bool {
    // SAFETY: caller contract.
    unsafe { mod_timer_on(t, expires, true, None) == 1 }
}

/// [`mod_timer`] (`reduce`: [`timer_reduce`]) that tells a refused arm
/// apart: 1 if the timer was pending, 0 if this call armed it, -1 if it was
/// shut down and nothing was armed. Owners that hold a reference for each
/// pending timer (`sk_reset_timer`'s `sock_hold`) need the difference.
///
/// # Safety
/// As for [`mod_timer`].
pub unsafe fn mod_timer_checked(t: &TimerList, expires: u64, reduce: bool) -> i32 {
    // SAFETY: caller contract.
    unsafe { mod_timer_on(t, expires, reduce, None) }
}

/// `add_timer_on`: arm `t` on `cpu`'s base (offline migration, tests).
///
/// # Safety
/// As for [`mod_timer`].
pub unsafe fn add_timer_on(t: &TimerList, expires: u64, cpu: usize) -> bool {
    // SAFETY: caller contract.
    unsafe { mod_timer_on(t, expires, false, Some(cpu)) == 1 }
}

/// `__mod_timer`. Returns 1 (was pending), 0 (armed now) or -1 (shut down).
unsafe fn mod_timer_on(t: &TimerList, expires: u64, reduce: bool, target: Option<usize>) -> i32 {
    if t.is_shutdown() {
        return -1;
    }
    // `MOD_TIMER_REDUCE` fast path: pending no later already.
    if reduce && t.is_pending() && t.expires() <= expires {
        return 1;
    }
    let (was_pending, kick) = narf_lib::sync::without_interrupts(|| {
        let bases: &'static CpuTimerBases = match target {
            Some(cpu) => cpu_bases(cpu).expect("add_timer_on: CPU not prepared"),
            None => this_cpu_bases(),
        };
        let want = &bases.bases[t.base_index()];
        let (old, mut g) = match lock_timer_base(t) {
            Locked::Base(b, g) => (Some(b), Some(g)),
            Locked::Unbound => (None, None),
        };
        if t.is_shutdown() {
            if g.is_none() {
                t.cpu.store(NO_CPU, Ordering::Release);
            }
            return (-1, None);
        }
        if reduce && t.is_pending() && t.expires() <= expires {
            return (1, None);
        }
        let was_pending = match g.as_mut() {
            Some(g) => i32::from(detach_timer(g, t)),
            None => 0,
        };
        // A running callback keeps its timer on its base, so
        // `del_timer_sync` sees it and the timer stays serialised against
        // itself.
        let running = g
            .as_ref()
            .is_some_and(|g| ptr::eq(g.running_timer, t as *const TimerList));
        let keep = old.is_some_and(|b| ptr::eq(b, want) || running);
        let (base, mut guard) = if keep {
            (old.expect("kept base"), g.take().expect("kept guard"))
        } else {
            if g.is_some() {
                t.cpu.store(MIGRATING, Ordering::Release);
                drop(g.take());
            }
            let ng = want.inner.lock();
            t.cpu.store(want.cpu, Ordering::Release);
            (want, ng)
        };
        // SAFETY: unlinked and owned under `guard`.
        unsafe { *t.expires.get() = expires };
        forward_timer_base(base, &mut guard);
        // SAFETY: caller contract keeps `t` in place.
        let first = unsafe { enqueue_timer(base, &mut guard, t) };
        drop(guard);
        // `trigger_dyntick_cpu`: a new first timer on another CPU's base
        // must reach that CPU's clockevent (deferrable ones never wake it).
        let kick = first && base.cpu as usize != this_cpu() && base.index != BASE_DEF;
        (was_pending, kick.then_some(base.cpu))
    });
    if let Some(cpu) = kick {
        crate::hrtimer::kick_cpu_next_event(cpu);
    }
    was_pending
}

/// `timer_delete` / `del_timer`: deactivate; returns whether it was pending.
/// A running callback is not waited for.
pub fn del_timer(t: &TimerList) -> bool {
    if !t.is_pending() {
        return false;
    }
    narf_lib::sync::without_interrupts(|| match lock_timer_base(t) {
        Locked::Unbound => {
            t.cpu.store(NO_CPU, Ordering::Release);
            false
        }
        Locked::Base(_, mut g) => detach_timer(&mut g, t),
    })
}

/// `try_to_del_timer_sync`: 1 if it was pending and is now removed, 0 if
/// inactive, -1 if its callback is running.
pub fn try_to_del_timer_sync(t: &TimerList) -> i32 {
    narf_lib::sync::without_interrupts(|| match lock_timer_base(t) {
        Locked::Unbound => {
            t.cpu.store(NO_CPU, Ordering::Release);
            0
        }
        Locked::Base(_, mut g) => {
            if ptr::eq(g.running_timer, t as *const TimerList) {
                -1
            } else {
                i32::from(detach_timer(&mut g, t))
            }
        }
    })
}

/// `timer_delete_sync` / `del_timer_sync`: deactivate and wait for a running
/// callback (`base->running_timer`). Not from the timer's own callback. As in
/// `hrtimer_cancel`, a caller with interrupts masked serves other CPUs' requests
/// meanwhile.
pub fn del_timer_sync(t: &TimerList) -> bool {
    loop {
        match try_to_del_timer_sync(t) {
            -1 => {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            r => return r == 1,
        }
    }
}

/// `timer_shutdown`: [`del_timer`], and every later arm is refused. Does not
/// wait for a running callback, so its callback may call it.
pub fn timer_shutdown(t: &TimerList) -> bool {
    t.shutdown.store(true, Ordering::Release);
    narf_lib::sync::without_interrupts(|| match lock_timer_base(t) {
        Locked::Unbound => {
            t.cpu.store(NO_CPU, Ordering::Release);
            false
        }
        Locked::Base(_, mut g) => detach_timer(&mut g, t),
    })
}

/// `timer_shutdown_sync`: [`del_timer_sync`], and every later arm is
/// refused (teardown of the owning object).
pub fn timer_shutdown_sync(t: &TimerList) -> bool {
    t.shutdown.store(true, Ordering::Release);
    del_timer_sync(t)
}

// ── expiry ──────────────────────────────────────────────────────────────

/// `collect_expired_timers`: move every due bucket at the base clock (one
/// per level at most) onto the base's expiry list. The timers stay pending
/// and linked (`idx == EXPIRING`) until their callback is about to run, so a
/// `del_timer` that races the expiry unlinks them from that list like from
/// any bucket. Linux keeps the list on the expiring CPU's stack; the base
/// keeps it here, which keeps the expiry path shallow.
fn collect_expired(w: &mut WheelInner) {
    let mut clk = w.clk;
    for lvl in 0..LVL_DEPTH {
        let idx = lvl * LVL_SIZE + (clk & LVL_MASK) as usize;
        let bit = 1u64 << (idx % LVL_SIZE);
        if w.pending_map[lvl] & bit != 0 {
            w.pending_map[lvl] &= !bit;
            let mut n = w.vectors[idx];
            w.vectors[idx] = ptr::null_mut();
            while !n.is_null() {
                // SAFETY: linked nodes are live (mod_timer contract) and
                // guarded by the base lock.
                unsafe {
                    let next = *(*n).next.get();
                    let head = w.expiring;
                    *(*n).next.get() = head;
                    *(*n).prev.get() = ptr::null_mut();
                    if !head.is_null() {
                        *(*head).prev.get() = n;
                    }
                    w.expiring = n;
                    *(*n).idx.get() = EXPIRING;
                    n = next;
                }
            }
        }
        if clk & LVL_CLK_MASK != 0 {
            break;
        }
        clk >>= LVL_CLK_SHIFT;
    }
}

/// `__run_timers` for one base. Returns callbacks run.
fn run_base(base: &'static TimerBase) -> u64 {
    let now = jiffies();
    if base.next_expiry.load(Ordering::Acquire) > now {
        return 0;
    }
    // A due base is `TIMER_SOFTIRQ` work: counted, and its callbacks' CPU
    // time charged to softirq (`narf_lib::kstat`).
    let _softirq = narf_lib::kstat::softirq_enter(narf_lib::kstat::vector::TIMER);
    let mut ran = 0;
    let mut g = base.inner.lock();
    if g.expiry_active {
        // Another CPU (the owner, or a migrator) is expiring this base.
        return 0;
    }
    g.expiry_active = true;
    // Re-read the clock each round, as Linux's `__run_timers` does: timers
    // that come due while a long batch of callbacks runs expire in this
    // pass, not whenever the softirq next happens to be raised.
    while jiffies() >= g.clk && jiffies() >= g.next_expiry {
        // Jump an idle stretch straight to the next pending bucket.
        if g.next_expiry > g.clk {
            g.clk = g.next_expiry;
        }
        collect_expired(&mut g);
        // `expire_timers`: "expiry is related to the old base->clk value".
        let baseclk = g.clk;
        // While timers run the clock is one ahead, so a callback re-arming
        // for "now" lands in the next round.
        g.clk += 1;
        recalc_next_expiry(base, &mut g);
        loop {
            let head = g.expiring;
            if head.is_null() {
                break;
            }
            // SAFETY: linked ⇒ live (mod_timer contract), under the lock.
            let t = unsafe { &*head };
            detach_timer(&mut g, t);
            g.running_timer = t;
            let f = t.function;
            drop(g);
            if tracepoint::enabled(Tp::TimerExpireEntry) {
                tracepoint::timer_expire_entry(head as usize, jiffies(), f as usize, baseclk);
            }
            // As in the interrupt (`run_hrtimer`): a round may run nested in a
            // task that waits, and what the callback allocates is not that
            // task's protection domain's.
            with_shared_alloc(|| f(TimerRef(head)));
            tracepoint::timer_expire_exit(head as usize);
            ran += 1;
            // `t` may be freed by now: only its address is compared.
            g = base.inner.lock();
            g.running_timer = ptr::null();
        }
    }
    g.expiry_active = false;
    if !g.timers_pending {
        base.next_expiry.store(u64::MAX, Ordering::Release);
    }
    drop(g);
    base.nr_expired.fetch_add(ran, Ordering::Relaxed);
    ran
}

/// `run_timer_softirq`: expire this CPU's due timers on all three bases,
/// then (timer migration) any idle CPU's due global timers. Executor
/// context. Returns callbacks run.
pub fn run_timer_softirq() -> u64 {
    let Some(b) = cpu_bases(this_cpu()) else {
        return 0;
    };
    b.softirq_raised.store(false, Ordering::Relaxed);
    let mut ran = 0;
    for base in &b.bases {
        ran += run_base(base);
    }
    ran + crate::timer_migration::handle_remote()
}

/// Run the due timers of `cpu`'s GLOBAL base from this CPU (timer migration,
/// `timer_expire_remote`).
pub(crate) fn expire_remote_global(cpu: usize) -> u64 {
    cpu_bases(cpu).map_or(0, |b| run_base(&b.bases[BASE_GLOBAL]))
}

/// Test-only: [`expire_remote_global`] for smokes in crates above `time`
/// (the cross-CPU timer migration race needs pinned scheduler tasks).
#[doc(hidden)]
pub fn __expire_global_for_test(cpu: usize) -> u64 {
    expire_remote_global(cpu)
}

/// Test-only: [`global_next`] for smokes in crates above `time`.
#[doc(hidden)]
pub fn __global_next_for_test(cpu: usize) -> u64 {
    global_next(cpu)
}

/// Test-only: backdate `cpu`'s GLOBAL base clock and next expiry by `lag`
/// jiffies, as if its softirq had not run for that long and a bucket came
/// overdue meanwhile. The pending timers keep their expiries, so a timer
/// armed to expire `lag` ago reads exactly as it would after the stall.
#[doc(hidden)]
pub fn __backdate_global_for_test(cpu: usize, lag: u64) {
    let Some(b) = cpu_bases(cpu) else {
        return;
    };
    let base = &b.bases[BASE_GLOBAL];
    narf_lib::sync::without_interrupts(|| {
        let mut g = base.inner.lock();
        g.clk = g.clk.saturating_sub(lag);
        g.next_expiry = g.next_expiry.saturating_sub(lag);
        base.next_expiry.store(g.next_expiry, Ordering::Release);
    });
}

/// `run_local_timers` from the tick: raise the softirq when a base is due,
/// or when this CPU must expire an idle CPU's due global timers
/// (`tmigr_requires_handle_remote`, which Linux checks for `BASE_DEF`).
///
/// Raising it for the remote work too is what makes the next event reported
/// while that work is pending one tick out ([`next_timer_event_ns_local`])
/// rather than the hierarchy's due expiry, which re-armed the clockevent into
/// the past at its minimum delta until the softirq ran.
pub fn timer_tick() {
    let Some(b) = cpu_bases(this_cpu()) else {
        return;
    };
    let now = jiffies();
    if b.bases
        .iter()
        .any(|x| x.next_expiry.load(Ordering::Acquire) <= now)
        || crate::timer_migration::requires_handle_remote()
    {
        b.softirq_raised.store(true, Ordering::Release);
    }
}

/// `local_timer_softirq_pending` for `cpu`: its `TIMER_SOFTIRQ` is raised
/// and has not run yet. Lock-free.
pub fn softirq_pending_on(cpu: usize) -> bool {
    cpu_bases(cpu).is_some_and(|b| b.softirq_raised.load(Ordering::Acquire))
}

/// Next expiry (jiffies) of `cpu`'s base `index`, `u64::MAX` when empty.
fn base_next(cpu: usize, index: usize) -> u64 {
    cpu_bases(cpu).map_or(u64::MAX, |b| {
        b.bases[index].next_expiry.load(Ordering::Acquire)
    })
}

/// Next expiry of `cpu`'s GLOBAL base (timer migration publishes it).
pub(crate) fn global_next(cpu: usize) -> u64 {
    base_next(cpu, BASE_GLOBAL)
}

/// `get_next_timer_interrupt` for this CPU, in monotonic ns (`u64::MAX` when
/// none): LOCAL and, unless timer migration took them over, GLOBAL timers.
/// Deferrable timers count only while the CPU is active (they never wake
/// an idle CPU). Lock-free.
pub fn next_timer_event_ns_local() -> u64 {
    let cpu = this_cpu();
    // `tick_nohz_next_event`: with the timer softirq already raised
    // (`local_timer_softirq_pending`), the next event is one tick out. The
    // due expiry is the softirq's to run, in task context; reporting it again
    // would re-arm the clockevent into the past and re-fire it until the
    // executor gets back to the softirq, which those interrupts starve.
    if cpu_bases(cpu).is_some_and(|b| b.softirq_raised.load(Ordering::Acquire)) {
        return jiffies_to_ns(jiffies().saturating_add(1));
    }
    let idle = !crate::timer_migration::cpu_active(cpu);
    let mut next = base_next(cpu, BASE_LOCAL);
    next = next.min(crate::timer_migration::global_next_for(cpu));
    if !idle {
        next = next.min(base_next(cpu, BASE_DEF));
    }
    if next == u64::MAX {
        u64::MAX
    } else {
        jiffies_to_ns(next)
    }
}

/// `timers_dead_cpu`: move every timer of a dead CPU to this CPU's bases.
/// Returns the timers moved.
pub fn timers_dead_cpu(dead: usize) -> usize {
    let Some(old) = cpu_bases(dead) else {
        return 0;
    };
    let new = this_cpu_bases();
    if ptr::eq(old, new) {
        return 0;
    }
    let mut moved = 0;
    for index in 0..NR_BASES {
        loop {
            let t = narf_lib::sync::without_interrupts(|| {
                let mut og = old.bases[index].inner.lock();
                let found = og.vectors.iter().copied().find(|p| !p.is_null());
                let Some(p) = found else {
                    recalc_next_expiry(&old.bases[index], &mut og);
                    return None;
                };
                // SAFETY: linked ⇒ live (mod_timer contract).
                let t = unsafe { &*p };
                detach_timer(&mut og, t);
                t.cpu.store(MIGRATING, Ordering::Release);
                drop(og);
                let nb = &new.bases[index];
                let mut ng = nb.inner.lock();
                forward_timer_base(nb, &mut ng);
                t.cpu.store(nb.cpu, Ordering::Release);
                // SAFETY: still owned by its arming code.
                unsafe { enqueue_timer(nb, &mut ng, t) };
                Some(())
            });
            if t.is_none() {
                break;
            }
            moved += 1;
        }
    }
    moved
}

/// Callbacks run from `cpu`'s bases (tests).
#[doc(hidden)]
pub fn __test_expired_on(cpu: usize) -> u64 {
    cpu_bases(cpu).map_or(0, |b| {
        b.bases
            .iter()
            .map(|x| x.nr_expired.load(Ordering::Relaxed))
            .sum()
    })
}

// ── /proc/timer_list snapshots ──────────────────────────────────────────

/// The wheel base names `/proc/timer_list` prints (Linux `BASE_LOCAL`,
/// `BASE_GLOBAL`, `BASE_DEF`).
pub const BASE_NAMES: [&str; NR_BASES] = ["BASE_LOCAL", "BASE_GLOBAL", "BASE_DEF"];

/// Number of wheel bases per CPU.
pub const NR_TIMER_BASES: usize = NR_BASES;

/// One pending wheel timer, copied under its base lock.
#[derive(Clone, Copy, Debug)]
pub struct WheelTimerSnapshot {
    pub addr: usize,
    pub function: usize,
    /// `TIMER_*` flags.
    pub flags: u32,
    /// Expiry in jiffies, and the jiffy its bucket fires at (the expiry
    /// rounded up to the bucket's level granularity).
    pub expires: u64,
    pub bucket_expiry: u64,
    /// Wheel level of its bucket (`EXPIRING` timers report `LVL_DEPTH`).
    pub level: u8,
    /// Coarse sleepers (`process_timeout`) only: arming task and site.
    pub owner_task: u64,
    pub site: Option<&'static Location<'static>>,
}

/// A wheel base's clock and next expiry (jiffies) plus its timers.
#[derive(Clone, Copy, Debug, Default)]
pub struct WheelBaseStats {
    pub clk: u64,
    /// `u64::MAX` when nothing is pending.
    pub next_expiry: u64,
    pub nr_expired: u64,
}

/// The jiffy bucket `idx` fires at, for a timer filed there with expiry
/// `expires` while the base clock read `clk`. `calc_index` files a timer at
/// `e = (expires >> shift) + 1`; a timer filed late (already due) or capped
/// at `WHEEL_TIMEOUT_MAX` does not match that and is placed from the clock.
fn bucket_expiry_of(idx: usize, clk: u64, expires: u64) -> u64 {
    let lvl = idx / LVL_SIZE;
    let pos = (idx % LVL_SIZE) as u64;
    let shift = lvl_shift(lvl);
    let e = (expires >> shift) + 1;
    if e & LVL_MASK == pos {
        return e << shift;
    }
    // Pending buckets of a level lie at or after the clock's position.
    let cur = clk >> shift;
    let mut e = (cur & !LVL_MASK) | pos;
    if e < cur {
        e += LVL_SIZE as u64;
    }
    e << shift
}

/// Append every timer pending on wheel base `index` of `cpu`. Returns the
/// base's clock/next-expiry and how many timers were pending (more than were
/// appended when timers were armed faster than the reserve grew). Task
/// context only.
pub fn snapshot_wheel(
    cpu: usize,
    index: usize,
    out: &mut Vec<WheelTimerSnapshot>,
) -> Option<(WheelBaseStats, usize)> {
    let b = cpu_bases(cpu)?;
    let base = b.bases.get(index)?;
    // Size the copy from a count taken under the lock first, so the copy
    // itself never allocates under it (timers armed in between show up
    // as the reported excess).
    let pending = narf_lib::sync::without_interrupts(|| {
        let g = base.inner.lock();
        let mut n = 0usize;
        let mut walk = |mut p: *mut TimerList| {
            while !p.is_null() {
                n += 1;
                // SAFETY: linked nodes are live and guarded by the lock.
                p = unsafe { *(*p).next.get() };
            }
        };
        walk(g.expiring);
        for head in g.vectors.iter() {
            walk(*head);
        }
        n
    });
    out.reserve(pending + 16);
    narf_lib::sync::without_interrupts(|| {
        let g = base.inner.lock();
        let room = out.capacity();
        let mut seen = 0;
        let mut push = |t: &TimerList, idx: usize| {
            seen += 1;
            if out.len() >= room {
                return;
            }
            let (owner_task, site) = if t.function as usize == process_timeout as usize {
                // SAFETY: only `TimeoutNode`s use `process_timeout`; the
                // timer is the first field of the repr(C) node.
                let n = unsafe { &*(t as *const TimerList as *const TimeoutNode) };
                let site = n.site.load(Ordering::Relaxed);
                // SAFETY: null or a `&'static Location` (arm_from).
                (n.owner_task.load(Ordering::Relaxed), unsafe {
                    site.as_ref()
                })
            } else {
                (0, None)
            };
            let (level, bucket_expiry) = if idx == EXPIRING {
                (LVL_DEPTH as u8, g.clk)
            } else {
                (
                    (idx / LVL_SIZE) as u8,
                    bucket_expiry_of(idx, g.clk, t.expires()),
                )
            };
            out.push(WheelTimerSnapshot {
                addr: t as *const TimerList as usize,
                function: t.function as usize,
                flags: t.flags,
                expires: t.expires(),
                bucket_expiry,
                level,
                owner_task,
                site,
            });
        };
        // SAFETY (both walks): linked nodes are live (mod_timer contract)
        // and their links are guarded by the base lock held here.
        let mut n = g.expiring;
        while !n.is_null() {
            // SAFETY: `n` is a live linked node (mod_timer contract) and
            // its links are guarded by the base lock held here.
            let t = unsafe { &*n };
            push(t, EXPIRING);
            // SAFETY: `t` is a live node; `next` is guarded by the base
            // lock held here.
            n = unsafe { *t.next.get() };
        }
        for idx in 0..WHEEL_SIZE {
            let mut n = g.vectors[idx];
            while !n.is_null() {
                // SAFETY: `n` is a live linked node (mod_timer contract)
                // and its links are guarded by the base lock held here.
                let t = unsafe { &*n };
                push(t, idx);
                // SAFETY: `t` is a live node; `next` is guarded by the
                // base lock held here.
                n = unsafe { *t.next.get() };
            }
        }
        let stats = WheelBaseStats {
            clk: g.clk,
            next_expiry: base.next_expiry.load(Ordering::Acquire),
            nr_expired: base.nr_expired.load(Ordering::Relaxed),
        };
        Some((stats, seen))
    })
}

// ── schedule_timeout ────────────────────────────────────────────────────

/// A coarse sleeper on the wheel (`schedule_timeout`'s `process_timeout`
/// timer): wakes its waker by reference at expiry. Owned by the waiter;
/// dropping it deletes the timer synchronously (task context only).
#[repr(C)]
struct TimeoutNode {
    timer: TimerList,
    waker: IrqSafeSpinLock<Option<core::task::Waker>>,
    /// Who armed it last (task, 0 = unknown) and where, for
    /// `/proc/timer_list`; written at arm only.
    owner_task: AtomicU64,
    site: AtomicPtr<Location<'static>>,
}

fn process_timeout(r: TimerRef) {
    // SAFETY: only `TimeoutNode` uses this callback; `timer` is its first
    // field (repr(C)); its owner frees it only after `del_timer_sync`.
    let n = unsafe { &*(r.as_ptr() as *const TimeoutNode) };
    // Clone under the lock, wake after dropping it: a wake takes
    // scheduler locks and may allocate, which must not nest inside
    // the sleeper's waker lock. The registered original stays in
    // the node, so dropping the clone after the wake is a refcount
    // decrement, not a free in timer context.
    let waker = n.waker.lock().clone();
    if let Some(w) = waker {
        w.wake_by_ref();
    }
}

/// `schedule_timeout`-style coarse timeout handle.
///
/// The node is a shared (FRAME-keyed) allocation: arming or expiring another
/// timer of the same bucket writes its links, from whatever domain runs.
pub struct TimeoutHandle(Box<TimeoutNode, SharedAlloc>);

impl core::fmt::Debug for TimeoutHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimeoutHandle")
            .field("pending", &self.0.timer.is_pending())
            .finish()
    }
}

impl TimeoutHandle {
    /// A new, idle timeout. `flags` as for [`TimerList::new`].
    pub fn new(flags: u32) -> Self {
        Self(Box::new_in(
            TimeoutNode {
                timer: TimerList::new(process_timeout, flags),
                waker: IrqSafeSpinLock::new(None),
                owner_task: AtomicU64::new(0),
                site: AtomicPtr::new(ptr::null_mut()),
            },
            SharedAlloc,
        ))
    }

    /// (Re)arm to wake `waker` at jiffy `expires`; the caller is recorded as
    /// the arm site.
    #[track_caller]
    pub fn arm(&self, expires: u64, waker: &core::task::Waker) {
        self.arm_from(expires, waker, Location::caller());
    }

    /// [`Self::arm`] recording `site` (a wrapper's own caller).
    pub fn arm_from(
        &self,
        expires: u64,
        waker: &core::task::Waker,
        site: &'static Location<'static>,
    ) {
        self.0
            .site
            .store(site as *const _ as *mut _, Ordering::Relaxed);
        self.0
            .owner_task
            .store(crate::hrtimer::current_task_id(), Ordering::Relaxed);
        let old = {
            let mut w = self.0.waker.lock();
            match w.as_ref() {
                Some(cur) if cur.will_wake(waker) => None,
                _ => w.replace(waker.clone()),
            }
        };
        drop(old);
        // SAFETY: boxed; Drop deletes it synchronously before freeing.
        unsafe { mod_timer(&self.0.timer, expires) };
    }

    /// Whether the timeout is still pending.
    pub fn is_pending(&self) -> bool {
        self.0.timer.is_pending()
    }

    /// Address of the wheel node (tests: it must not sit in a domain slab
    /// window).
    #[doc(hidden)]
    pub fn __node_addr_for_test(&self) -> usize {
        &*self.0 as *const TimeoutNode as usize
    }
}

impl Drop for TimeoutHandle {
    fn drop(&mut self) {
        del_timer_sync(&self.0.timer);
    }
}
