// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! High-resolution timers — Linux `kernel/time/hrtimer.c`.
//!
//! Every CPU owns an [`HrTimerCpuBase`] (`struct hrtimer_cpu_base`) with
//! eight clock bases (`HRTIMER_MAX_CLOCK_BASES`): MONOTONIC, REALTIME,
//! BOOTTIME and TAI, each in a hard-IRQ and a `_SOFT` variant. Each clock
//! base is a [`TimerQueueHead`] — a red-black tree ordered by expiry with the
//! earliest node cached — of intrusive [`HrTimer`] nodes. Nothing on these
//! paths allocates, frees, or has a capacity limit: a timer is linked through
//! the node embedded in it.
//!
//! * **Enqueue** (`hrtimer_start_range_ns`) queues on the *calling* CPU's base
//!   (Linux `switch_hrtimer_base`: an unpinned restart from another CPU moves
//!   the timer, except while its callback runs). If it becomes that base's
//!   earliest event, the local clockevent is reprogrammed at once
//!   (`hrtimer_reprogram` → `tick_program_event`) through the arm callback
//!   the arch timer installs.
//! * **Expiry** runs on each CPU from its own timer interrupt
//!   ([`hrtimer_interrupt`]): hard bases expire in the interrupt; soft bases
//!   are flagged and expire from the executor ([`hrtimer_run_softirq`]),
//!   NARF's `HRTIMER_SOFTIRQ`. Afterwards the interrupt returns the next
//!   event and the arch code programs the local clockevent to it.
//! * **Remote earlier event**: an enqueue that lands on another CPU's base
//!   (a callback-running timer restarted elsewhere, or a timer handed over at
//!   CPU offline) and is earlier than that CPU's programmed event publishes
//!   the new `expires_next` under the remote base lock, then sends the CPU a
//!   reschedule IPI whose handler re-programs from the base
//!   ([`retrigger_next_event`]; Linux `retrigger_next_event` /
//!   `trigger_dyntick_cpu`). The IPI is unconditional, so a CPU halting
//!   concurrently can never sleep through the new event.
//! * **Sleepers** ([`SleepHandle`], Linux `struct hrtimer_sleeper`): the
//!   expiry callback (`hrtimer_wakeup`) wakes the task by reference. A
//!   scheduler-owned waker takes the IRQ-safe path in hard-IRQ context, so the
//!   wake is placed immediately; the `Waker` itself stays in the sleeper and is
//!   only dropped by its owner, in task context. Other wakers are queued on the
//!   `_SOFT` base and woken from the executor.
//!
//! Time unit: nanoseconds of the timer's clock (`ktime_t`). MONOTONIC is
//! [`crate::monotonic_ns`], the NTP-steered clock; REALTIME and TAI are
//! MONOTONIC plus the wall offset (TAI adds the NTP TAI offset); BOOTTIME is
//! MONOTONIC plus the time spent suspended (`offs_boot`). The clockevent hook
//! takes monotonic counter cycles ([`ns_to_deadline_cycles`], Linux
//! `ktime_expiry_to_cycles`); a clockevent that compares against the raw
//! counter converts. A later change of the NTP rate does not re-program it, as
//! in Linux: the interrupt finds the timer not due and programs the rest, or is
//! late by what the rate changed.
//!
//! Lock order: a CPU base lock is never held while another CPU base lock is
//! taken (`switch_hrtimer_base` releases the old base before it locks the new
//! one, with the timer marked migrating in between), and no callback runs
//! with a base lock held. A sleeper's waker lock nests inside nothing, and
//! nothing nests inside it either: expiry clones the waker under it and
//! wakes after dropping it, so scheduler/allocator locks never order
//! inside the waker lock.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{
    fence, AtomicBool, AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8,
    AtomicUsize, Ordering,
};
use core::task::Waker;

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_lib::tracepoint::{self, Tp};
use narf_memory::SharedAlloc;

use crate::timerqueue::{TimerQueueHead, TimerQueueNode};

/// `ktime_t`: nanoseconds.
pub type Ktime = u64;

/// `KTIME_MAX`: no event.
pub const KTIME_MAX: Ktime = u64::MAX;

/// Clock a timer is measured against (Linux `clockid_t` subset with bases).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ClockId {
    /// CLOCK_MONOTONIC ([`crate::monotonic_ns`]).
    Monotonic = 0,
    Realtime = 1,
    Boottime = 2,
    Tai = 3,
}

/// `HRTIMER_MAX_CLOCK_BASES`: four clocks, hard and soft.
pub const HRTIMER_MAX_CLOCK_BASES: usize = 8;
const HRTIMER_BASE_SOFT: usize = 4;
const HRTIMER_ACTIVE_HARD: u16 = 0x0f;
const HRTIMER_ACTIVE_SOFT: u16 = 0xf0;

/// `enum hrtimer_mode`, as bit flags.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HrtimerMode(u8);

impl HrtimerMode {
    /// Absolute expiry.
    pub const ABS: Self = Self(0x00);
    /// Expiry relative to now.
    pub const REL: Self = Self(0x01);
    /// Keep the timer on the CPU it is started on.
    pub const PINNED: Self = Self(0x02);
    /// Expire from the softirq-equivalent rather than hard IRQ.
    pub const SOFT: Self = Self(0x04);
    /// Expire in hard IRQ even where soft would be the default.
    pub const HARD: Self = Self(0x08);
    /// An alarm timer: the machine has to be awake for it ([`alarmtimer`]).
    ///
    /// [`alarmtimer`]: crate::alarmtimer
    pub const ALARM: Self = Self(0x10);
    pub const ABS_PINNED: Self = Self(0x02);
    pub const REL_PINNED: Self = Self(0x03);
    pub const ABS_SOFT: Self = Self(0x04);
    pub const REL_SOFT: Self = Self(0x05);
    pub const ABS_HARD: Self = Self(0x08);
    pub const REL_HARD: Self = Self(0x09);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Return value of a timer callback (`enum hrtimer_restart`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HrtimerRestart {
    NoRestart,
    Restart,
}

/// Timer callback. Runs without any base lock held, in hard-IRQ context for
/// hard bases and executor context for soft bases. It must not allocate,
/// free, block, or cancel its own timer.
pub type HrTimerFn = fn(&HrTimer) -> HrtimerRestart;

const STATE_INACTIVE: u8 = 0;
const STATE_ENQUEUED: u8 = 1;

/// `timer->base` not yet set: the timer was never started.
const CPU_UNBOUND: u32 = u32::MAX;
/// `migration_base`: the timer is between two CPU bases.
const CPU_MIGRATING: u32 = u32::MAX - 1;

/// A high-resolution timer (`struct hrtimer`).
///
/// The caller owns the storage. Once started, a timer must stay at the same
/// address and must not be freed until it is inactive and its callback is not
/// running, which [`hrtimer_cancel`] guarantees on return.
#[repr(C)]
pub struct HrTimer {
    node: UnsafeCell<TimerQueueNode>,
    softexpires: UnsafeCell<Ktime>,
    function: HrTimerFn,
    /// [`HrtimerMode::ALARM`].
    alarm: bool,
    /// Clock base index (`clock + 4` for soft). Written only while the
    /// caller holds the timer's base or its migration claim.
    base_index: AtomicU8,
    /// CPU whose base holds the timer, or `CPU_UNBOUND` / `CPU_MIGRATING`.
    cpu: AtomicU32,
    /// `STATE_*`, written under the base lock.
    state: AtomicU8,
    /// Counts the starts and ends of the callback: odd while it is in progress
    /// (`cpu_base->running == timer`). Written under the base lock.
    run_seq: AtomicU32,
}

// SAFETY: the `UnsafeCell` fields are touched only under the lock of the CPU
// base named by `cpu`, or by the single holder of the `CPU_MIGRATING` claim,
// or by the running callback while the timer is unlinked (Linux rules).
unsafe impl Sync for HrTimer {}
// SAFETY: as above; no thread affinity.
unsafe impl Send for HrTimer {}

impl core::fmt::Debug for HrTimer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HrTimer")
            .field("cpu", &self.cpu.load(Ordering::Relaxed))
            .field("state", &self.state.load(Ordering::Relaxed))
            .field("running", &self.callback_running())
            .finish_non_exhaustive()
    }
}

impl HrTimer {
    /// `hrtimer_setup(timer, function, clock_id, mode)`. `mode` selects the
    /// soft or hard base and makes an alarm timer (`alarm_init`); the
    /// absolute/relative bit is given at start.
    pub const fn new(function: HrTimerFn, clock: ClockId, mode: HrtimerMode) -> Self {
        let soft = mode.contains(HrtimerMode::SOFT) && !mode.contains(HrtimerMode::HARD);
        Self {
            node: UnsafeCell::new(TimerQueueNode::new()),
            softexpires: UnsafeCell::new(0),
            function,
            alarm: mode.contains(HrtimerMode::ALARM),
            base_index: AtomicU8::new(clock as u8 + if soft { HRTIMER_BASE_SOFT as u8 } else { 0 }),
            cpu: AtomicU32::new(CPU_UNBOUND),
            state: AtomicU8::new(STATE_INACTIVE),
            run_seq: AtomicU32::new(0),
        }
    }

    #[inline]
    fn node_ptr(&self) -> *mut TimerQueueNode {
        self.node.get()
    }

    /// What the timer's events call it.
    fn address(&self) -> usize {
        ptr::from_ref(self) as usize
    }

    /// `container_of(node, struct hrtimer, node)`.
    #[inline]
    fn from_node(node: *mut TimerQueueNode) -> *const HrTimer {
        // `node` is the first field of a `repr(C)` struct.
        node as *const HrTimer
    }

    /// Clock this timer runs against.
    pub fn clock(&self) -> ClockId {
        match self.base_index.load(Ordering::Relaxed) as usize % HRTIMER_BASE_SOFT {
            0 => ClockId::Monotonic,
            1 => ClockId::Realtime,
            2 => ClockId::Boottime,
            _ => ClockId::Tai,
        }
    }

    /// `hrtimer_setup` once more, for another clock. The timer must not be
    /// queued; its callback may still be running, if it does not restart the
    /// timer.
    pub fn set_clock(&self, clock: ClockId) {
        narf_lib::sync::without_interrupts(|| {
            let base = lock_hrtimer_base(self);
            debug_assert!(!self.is_queued());
            let index = self.base_index.load(Ordering::Relaxed);
            let soft = index - index % HRTIMER_BASE_SOFT as u8;
            self.base_index.store(soft + clock as u8, Ordering::Relaxed);
            if matches!(base, Locked::Unbound) {
                self.cpu.store(CPU_UNBOUND, Ordering::Release);
            }
        });
    }

    /// Whether this is an alarm timer ([`HrtimerMode::ALARM`]).
    pub fn is_alarm(&self) -> bool {
        self.alarm
    }

    /// Hard expiry (`hrtimer_get_expires`). Racy unless the caller owns the
    /// timer's state.
    pub fn expires(&self) -> Ktime {
        // SAFETY: a torn read is impossible for an aligned u64; staleness is
        // the documented race.
        unsafe { ptr::read_volatile(ptr::addr_of!((*self.node.get()).expires)) }
    }

    /// Soft expiry (`hrtimer_get_softexpires`).
    pub fn softexpires(&self) -> Ktime {
        // SAFETY: as for `expires`.
        unsafe { ptr::read_volatile(self.softexpires.get()) }
    }

    /// CPU whose base holds the timer, if it was ever started and is not
    /// mid-migration.
    pub fn cpu(&self) -> Option<u32> {
        let c = self.cpu.load(Ordering::Acquire);
        (c < CPU_MIGRATING).then_some(c)
    }

    /// `hrtimer_is_queued`.
    pub fn is_queued(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_ENQUEUED
    }

    /// `hrtimer_callback_running`.
    pub fn callback_running(&self) -> bool {
        self.run_seq.load(Ordering::Acquire) & 1 != 0
    }

    /// `hrtimer_active`: queued or its callback is running. A timer whose
    /// callback queues it again is active all the time: it is unlinked after
    /// the callback started, and the callback ends after it is queued. So an
    /// unlinked timer is inactive only if no callback started or ended
    /// meanwhile; Linux compares the sequence count of the base for that.
    pub fn is_active(&self) -> bool {
        loop {
            let seq = self.run_seq.load(Ordering::Acquire);
            if seq & 1 != 0 || self.is_queued() {
                return true;
            }
            if self.run_seq.load(Ordering::Acquire) == seq {
                return false;
            }
        }
    }

    /// `hrtimer_set_expires_range_ns`. Only while not queued (from the
    /// callback before returning `Restart`, or before starting).
    fn set_expires_range(&self, soft: Ktime, delta: u64) {
        // SAFETY: callers own the unlinked timer (see the `Sync` impl).
        unsafe {
            *self.softexpires.get() = soft;
            (*self.node.get()).expires = soft.saturating_add(delta);
        }
    }

    /// `hrtimer_forward(timer, now, interval)`: push the expiry forward by
    /// whole intervals until it is after `now`; returns the overrun count.
    /// Call only from the callback or while the timer is inactive.
    pub fn forward(&self, now: Ktime, interval: u64) -> u64 {
        let exp = self.expires();
        if now < exp || interval == 0 {
            return 0;
        }
        let delta = now - exp;
        let mut orun = delta / interval + 1;
        let mut next = exp.saturating_add(orun.saturating_mul(interval));
        if next <= now {
            orun += 1;
            next = next.saturating_add(interval);
        }
        let slack = exp - self.softexpires();
        self.set_expires_range(next.saturating_sub(slack), slack);
        orun
    }
}

// ── per-CPU bases ───────────────────────────────────────────────────────

struct CpuBaseInner {
    clock_base: [TimerQueueHead; HRTIMER_MAX_CLOCK_BASES],
    active_bases: u16,
    /// The earliest expiry, monotonic ns (`cpu_base->expires_next`). The
    /// clockevent is programmed for it, except after a hang: see
    /// [`HrTimerCpuBase::next_event`].
    expires_next: Ktime,
    /// Earliest soft expiry, monotonic ns (`softirq_expires_next`).
    softirq_expires_next: Ktime,
    in_hrtirq: bool,
    /// The last expiry pass gave up on callbacks that outran the clock. Until
    /// the next one the clockevent stays at the delay that pass left.
    hang_detected: bool,
    softirq_activated: bool,
    nr_queued: usize,
}

/// One CPU's timer state (`struct hrtimer_cpu_base`).
pub struct HrTimerCpuBase {
    cpu: u32,
    inner: IrqSafeSpinLock<CpuBaseInner>,
    /// What this CPU's clockevent has to fire for, monotonic ns: a lock-free
    /// copy of `expires_next`, or the end of the delay after a hang
    /// (`hrtimer_rearm`). Expiry does not run before it.
    next_event: AtomicU64,
    /// Lock-free copy of `nr_queued`.
    queued: AtomicUsize,
    /// `HRTIMER_SOFTIRQ` raised.
    softirq_raised: AtomicBool,
    /// A remote enqueue asked this CPU to re-program (consumed by the IPI).
    retrigger: AtomicBool,
    /// Callbacks run from this base.
    callbacks: AtomicU64,
    /// `cpu_base->nr_events`: timer interrupts ([`hrtimer_interrupt`]).
    nr_events: AtomicU32,
    /// `cpu_base->nr_retries`: times the queues were run again because
    /// callbacks ran past the next event.
    nr_retries: AtomicU16,
    /// `cpu_base->nr_hangs`: passes that gave up retrying.
    nr_hangs: AtomicU16,
    /// `cpu_base->max_hang_time`: the longest such pass, in ns.
    max_hang_time: AtomicU32,
}

impl core::fmt::Debug for HrTimerCpuBase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HrTimerCpuBase")
            .field("cpu", &self.cpu)
            .field("next_event", &self.next_event.load(Ordering::Relaxed))
            .field("queued", &self.queued.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

// SAFETY: the raw node pointers in `inner` are guarded by its lock.
unsafe impl Send for CpuBaseInner {}

type Guard = IrqSafeSpinLockGuard<'static, CpuBaseInner>;

impl HrTimerCpuBase {
    fn new(cpu: u32) -> Self {
        Self {
            cpu,
            inner: IrqSafeSpinLock::new(CpuBaseInner {
                clock_base: [const { TimerQueueHead::new() }; HRTIMER_MAX_CLOCK_BASES],
                active_bases: 0,
                expires_next: KTIME_MAX,
                softirq_expires_next: KTIME_MAX,
                in_hrtirq: false,
                hang_detected: false,
                softirq_activated: false,
                nr_queued: 0,
            }),
            next_event: AtomicU64::new(KTIME_MAX),
            queued: AtomicUsize::new(0),
            softirq_raised: AtomicBool::new(false),
            retrigger: AtomicBool::new(false),
            callbacks: AtomicU64::new(0),
            nr_events: AtomicU32::new(0),
            nr_retries: AtomicU16::new(0),
            nr_hangs: AtomicU16::new(0),
            max_hang_time: AtomicU32::new(0),
        }
    }

    /// `__hrtimer_reprogram`: `expires` is the earliest event now. After a
    /// hang the clockevent keeps its delay, so that the system makes progress
    /// and no later event is programmed over it. Returns whether the
    /// clockevent is to be programmed for `expires`.
    fn set_expires_next(&self, inner: &mut CpuBaseInner, expires: Ktime) -> bool {
        inner.expires_next = expires;
        if inner.hang_detected {
            return false;
        }
        self.next_event.store(expires, Ordering::Release);
        true
    }
}

/// Bases are allocated per CPU at bring-up (`hrtimers_prepare_cpu`), not
/// sized into a static: this array holds only the pointers.
static CPU_BASES: [AtomicPtr<HrTimerCpuBase>; MAX_CPUS] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_CPUS];

/// `hrtimers_prepare_cpu`: allocate `cpu`'s base if it has none. Must run in
/// a context that may allocate (not hard IRQ). Idempotent.
pub fn hrtimers_prepare_cpu(cpu: usize) {
    if cpu >= MAX_CPUS || !CPU_BASES[cpu].load(Ordering::Acquire).is_null() {
        return;
    }
    // Shared (FRAME-keyed) allocation, never the global allocator:
    // a base allocated inside a domain scope would land in that
    // domain's keyed slab window and fault for foreign domains
    // locking it. See `narf_memory::alloc_shared`.
    let layout = core::alloc::Layout::new::<HrTimerCpuBase>();
    let raw = narf_memory::alloc_shared(layout);
    assert!(!raw.is_null(), "hrtimer base allocation failed");
    let fresh = raw.cast::<HrTimerCpuBase>();
    // SAFETY: fresh, uniquely owned shared allocation of one base.
    unsafe { ptr::write(fresh, HrTimerCpuBase::new(cpu as u32)) };
    if CPU_BASES[cpu]
        .compare_exchange(ptr::null_mut(), fresh, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: `fresh` was never published; we still own it.
        unsafe {
            ptr::drop_in_place(fresh);
            narf_memory::dealloc_shared(fresh.cast::<u8>(), layout);
        }
    }
}

/// Address of `cpu`'s published base, 0 when unprepared (tests:
/// a shared base must not sit in a domain slab window).
#[doc(hidden)]
pub fn __cpu_hrtimer_base_addr_for_test(cpu: usize) -> usize {
    CPU_BASES
        .get(cpu)
        .map_or(0, |p| p.load(Ordering::Acquire) as usize)
}

/// Base of `cpu`, if it has been prepared.
#[inline]
fn cpu_base(cpu: usize) -> Option<&'static HrTimerCpuBase> {
    let p = CPU_BASES.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: bases are leaked on publication and never freed.
    (!p.is_null()).then(|| unsafe { &*p })
}

#[inline]
fn this_cpu() -> usize {
    narf_lib::percpu::current_cpu().min(MAX_CPUS - 1)
}

/// The calling CPU's base. Bases are prepared at CPU bring-up;
/// allocating one here is only a fallback for an unprepared CPU,
/// and never in atomic context (hard IRQ, or a spinlock held --
/// hrtimer start is called under caller locks). A CPU with no
/// base in atomic context borrows CPU 0's (prepared at boot).
fn this_cpu_base() -> &'static HrTimerCpuBase {
    let cpu = this_cpu();
    if let Some(b) = cpu_base(cpu) {
        return b;
    }
    if narf_lib::context::may_sleep() {
        hrtimers_prepare_cpu(cpu);
        if let Some(b) = cpu_base(cpu) {
            return b;
        }
    }
    hrtimers_prepare_cpu_boot();
    cpu_base(0).expect("CPU 0 hrtimer base (prepared at boot)")
}

fn hrtimers_prepare_cpu_boot() {
    if cpu_base(0).is_none() && narf_lib::context::may_sleep() {
        hrtimers_prepare_cpu(0);
    }
}

/// Boot entry (`hrtimers_init`): prepare the boot CPU's base.
pub fn hrtimers_init() {
    hrtimers_prepare_cpu(this_cpu());
    hrtimers_prepare_cpu(0);
}

// ── hooks installed by the arch timer / scheduler ───────────────────────

static ARM_CB: AtomicUsize = AtomicUsize::new(0);
static KICK_CB: AtomicUsize = AtomicUsize::new(0);
static HARDIRQ_WAKER_CB: AtomicUsize = AtomicUsize::new(0);

/// Install the local clockevent programmer (`tick_program_event`): program
/// THIS CPU's timer interrupt no later than `deadline_cycles`. Called with
/// IRQs masked; must be short and allocation-free.
pub fn set_arm_callback(f: fn(deadline_cycles: u64)) {
    ARM_CB.store(f as usize, Ordering::Release);
}

/// Remove the clockevent programmer (tests).
pub fn clear_arm_callback() {
    ARM_CB.store(0, Ordering::Release);
}

/// Whether a clockevent programmer is installed. Without one, consumers fall
/// back to polling.
#[inline]
pub fn arm_callback_installed() -> bool {
    ARM_CB.load(Ordering::Relaxed) != 0
}

/// Install the "make `cpu` re-evaluate its next event" IPI sender.
pub fn set_remote_kick(f: fn(cpu: u32)) {
    KICK_CB.store(f as usize, Ordering::Release);
}

/// Install the scheduler's predicate for wakers whose `wake_by_ref` is safe
/// in hard-IRQ context (allocation- and free-free).
pub fn set_hardirq_waker_predicate(f: fn(&Waker) -> bool) {
    HARDIRQ_WAKER_CB.store(f as usize, Ordering::Release);
}

#[inline]
fn tick_program_event(deadline_ns: Ktime) {
    if deadline_ns == KTIME_MAX {
        return;
    }
    let raw = ARM_CB.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    // SAFETY: only `fn(u64)` values are stored by `set_arm_callback`.
    let f: fn(u64) = unsafe { core::mem::transmute(raw) };
    f(ns_to_deadline_cycles(deadline_ns));
}

/// `ktime_expiry_to_cycles`: the monotonic cycle count at which
/// CLOCK_MONOTONIC reads `ns` or more, at its present rate. Clockevents that
/// compare against the raw counter convert with [`crate::mono_to_raw_cycles`].
#[inline]
pub fn ns_to_deadline_cycles(ns: Ktime) -> u64 {
    if ns == KTIME_MAX {
        return u64::MAX;
    }
    crate::steer::cycles_at(ns)
}

fn remote_kick(cpu: u32) {
    // An offline CPU takes no IPI; its timers move at offline time.
    if !narf_lib::smp::is_online(cpu) {
        return;
    }
    let raw = KICK_CB.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    // SAFETY: only `fn(u32)` values are stored by `set_remote_kick`.
    let f: fn(u32) = unsafe { core::mem::transmute(raw) };
    f(cpu);
}

fn waker_is_hardirq_safe(w: &Waker) -> bool {
    let raw = HARDIRQ_WAKER_CB.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: only `fn(&Waker) -> bool` values are stored.
    let f: fn(&Waker) -> bool = unsafe { core::mem::transmute(raw) };
    f(w)
}

// ── clocks ──────────────────────────────────────────────────────────────

/// `timekeeper::tai_offset`: CLOCK_TAI minus CLOCK_REALTIME, whole seconds.
static TAI_OFFSET_SECS: AtomicI32 = AtomicI32::new(0);

/// Set the TAI−UTC offset (`__timekeeping_set_tai_offset`). The caller, which
/// holds the NTP lock, reports [`clock_was_set`] once it has dropped it.
pub(crate) fn set_tai_offset_secs(secs: i32) {
    TAI_OFFSET_SECS.store(secs, Ordering::Release);
}

/// CLOCK_TAI minus CLOCK_REALTIME, in seconds.
pub fn tai_offset_secs() -> i32 {
    TAI_OFFSET_SECS.load(Ordering::Acquire)
}

/// `base->offset`: base clock minus CLOCK_MONOTONIC, in ns.
#[inline]
fn base_offset(index: usize) -> i64 {
    match index % HRTIMER_BASE_SOFT {
        1 => crate::wall_offset_ns(),
        2 => crate::boot_offset_ns() as i64,
        3 => crate::wall_offset_ns().saturating_add(i64::from(tai_offset_secs()) * 1_000_000_000),
        _ => 0,
    }
}

#[inline]
fn add_offset(t: Ktime, off: i64) -> Ktime {
    if t == KTIME_MAX {
        return KTIME_MAX;
    }
    (t as i128 + off as i128).clamp(0, (KTIME_MAX - 1) as i128) as Ktime
}

#[inline]
fn sub_offset(t: Ktime, off: i64) -> Ktime {
    if t == KTIME_MAX {
        return KTIME_MAX;
    }
    (t as i128 - off as i128).clamp(0, (KTIME_MAX - 1) as i128) as Ktime
}

/// Current time of `clock` in ns (`base->get_time()`).
pub fn clock_now(clock: ClockId) -> Ktime {
    add_offset(crate::monotonic_ns(), base_offset(clock as usize))
}

// ── locking a timer's base ──────────────────────────────────────────────

enum Locked {
    Base(&'static HrTimerCpuBase, Guard),
    /// Never started; the caller holds the migration claim.
    Unbound,
}

/// `lock_hrtimer_base`. IRQs must be masked by the caller.
fn lock_hrtimer_base(timer: &HrTimer) -> Locked {
    loop {
        let c = timer.cpu.load(Ordering::Acquire);
        match c {
            CPU_MIGRATING => {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            CPU_UNBOUND => {
                if timer
                    .cpu
                    .compare_exchange(
                        CPU_UNBOUND,
                        CPU_MIGRATING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return Locked::Unbound;
                }
            }
            _ => {
                let base = cpu_base(c as usize).expect("timer bound to an unprepared CPU base");
                let g = base.inner.lock();
                if timer.cpu.load(Ordering::Acquire) == c {
                    return Locked::Base(base, g);
                }
            }
        }
    }
}

// ── queue primitives (base lock held) ───────────────────────────────────

/// Monotonic-ns expiry of the earliest timer among `mask` bases
/// (`__hrtimer_next_event_base`).
fn next_event_bases(inner: &CpuBaseInner, mask: u16) -> Ktime {
    let mut next = KTIME_MAX;
    let mut bits = inner.active_bases & mask;
    while bits != 0 {
        let i = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let first = inner.clock_base[i].first();
        if first.is_null() {
            continue;
        }
        // SAFETY: linked nodes are live while the base lock is held.
        let exp = unsafe { (*first).expires };
        next = next.min(sub_offset(exp, base_offset(i)));
    }
    next
}

/// `hrtimer_update_next_event`: the earliest event. Soft events count unless
/// the softirq is already pending (it re-programs when it finishes).
fn update_next_event(inner: &mut CpuBaseInner) -> Ktime {
    let soft = if inner.softirq_activated {
        KTIME_MAX
    } else {
        next_event_bases(inner, HRTIMER_ACTIVE_SOFT)
    };
    inner.softirq_expires_next = soft;
    next_event_bases(inner, HRTIMER_ACTIVE_HARD).min(soft)
}

/// `hrtimer_force_reprogram`: evaluate every clock base again. Returns the
/// event the clockevent has to fire for.
fn force_reprogram(base: &HrTimerCpuBase, inner: &mut CpuBaseInner) -> Ktime {
    let next = update_next_event(inner);
    base.set_expires_next(inner, next);
    base.next_event.load(Ordering::Acquire)
}

/// Link `timer` into `inner`'s clock base. Returns true when it is the new
/// earliest event of the whole CPU base.
///
/// # Safety
/// `timer` is unlinked, owned by the caller, and stays put while linked.
unsafe fn enqueue_hrtimer(
    base: &HrTimerCpuBase,
    inner: &mut CpuBaseInner,
    timer: &HrTimer,
) -> bool {
    let idx = timer.base_index.load(Ordering::Relaxed) as usize;
    inner.active_bases |= 1 << idx;
    timer.state.store(STATE_ENQUEUED, Ordering::Release);
    inner.nr_queued += 1;
    base.queued.store(inner.nr_queued, Ordering::Relaxed);
    // SAFETY: caller contract.
    let leftmost = unsafe { inner.clock_base[idx].add(timer.node_ptr()) };
    leftmost && sub_offset(timer.expires(), base_offset(idx)) < inner.expires_next
}

/// `trace_hrtimer_start` of `enqueue_hrtimer`: `timer`, whose expiry is set, is
/// about to be queued.
#[inline]
fn trace_start(timer: &HrTimer, mode: HrtimerMode, was_armed: bool) {
    if tracepoint::enabled(Tp::HrtimerStart) {
        tracepoint::hrtimer_start(
            timer.address(),
            timer.function as usize,
            timer.expires(),
            timer.softexpires(),
            u32::from(mode.0),
            was_armed,
        );
    }
}

/// Unlink a queued `timer` (`__remove_hrtimer`).
fn remove_hrtimer(base: &HrTimerCpuBase, inner: &mut CpuBaseInner, timer: &HrTimer) -> bool {
    if timer.state.load(Ordering::Relaxed) != STATE_ENQUEUED {
        return false;
    }
    let idx = timer.base_index.load(Ordering::Relaxed) as usize;
    // SAFETY: ENQUEUED under this lock ⇒ linked into `clock_base[idx]`.
    let nonempty = unsafe { inner.clock_base[idx].remove(timer.node_ptr()) };
    if !nonempty {
        inner.active_bases &= !(1 << idx);
    }
    timer.state.store(STATE_INACTIVE, Ordering::Release);
    inner.nr_queued -= 1;
    base.queued.store(inner.nr_queued, Ordering::Relaxed);
    true
}

/// After an enqueue onto `base`: program the local clockevent, or ask a
/// remote CPU to re-program, when `expires` (monotonic ns) is the new first
/// event (`hrtimer_reprogram` / remote `trigger_dyntick_cpu`). Returns the
/// CPU to kick after the lock is dropped.
fn reprogram_after_enqueue(
    base: &HrTimerCpuBase,
    inner: &mut CpuBaseInner,
    timer: &HrTimer,
) -> Option<u32> {
    if inner.in_hrtirq {
        // The running interrupt recomputes the next event when it finishes.
        return None;
    }
    let idx = timer.base_index.load(Ordering::Relaxed) as usize;
    let expires = sub_offset(timer.expires(), base_offset(idx));
    if idx >= HRTIMER_BASE_SOFT {
        // A pending softirq is not a promise that the clockevent will be
        // re-programmed for this timer: the softirq only runs on the next
        // executor round, and contexts without one — the kernel-test
        // runner, or any sync spin-wait for an IRQ — never run it. A soft
        // timer enqueued behind a raised softirq would then sit with no
        // clockevent armed for it, and `update_next_event` still excludes
        // soft timers while the softirq is pending, so even an unrelated
        // interrupt would not arm it: the timer strands until something
        // happens to drain the softirq (#2657 — the HPET-fallback wake
        // path never delivered for exactly this reason). Program the
        // clockevent anyway when this expiry is earlier than the
        // programmed event; the pending softirq still expires its due
        // timers when it runs, and the IRQ that fires first merely
        // re-programs. Skip only when a strictly earlier soft expiry is
        // already tracked and no softirq is pending.
        if !inner.softirq_activated && expires >= inner.softirq_expires_next {
            return None;
        }
        inner.softirq_expires_next = inner.softirq_expires_next.min(expires);
    }
    if expires >= inner.expires_next {
        return None;
    }
    if !base.set_expires_next(inner, expires) {
        return None;
    }
    if base.cpu as usize == this_cpu() {
        tick_program_event(expires);
        None
    } else {
        base.retrigger.store(true, Ordering::Release);
        Some(base.cpu)
    }
}

// ── public timer operations ─────────────────────────────────────────────

/// `hrtimer_start_range_ns`: (re)arm `timer` to expire between `tim` and
/// `tim + delta_ns` (`mode` gives absolute/relative). The timer moves to the
/// calling CPU's base unless its callback is running.
///
/// # Safety
/// `timer` must stay at its address and not be freed until
/// [`hrtimer_cancel`] returned, or its callback returned `NoRestart` and it
/// was not restarted.
pub unsafe fn hrtimer_start_range_ns(
    timer: &HrTimer,
    tim: Ktime,
    delta_ns: u64,
    mode: HrtimerMode,
) {
    // SAFETY: caller contract.
    unsafe { start_on(timer, tim, delta_ns, mode, None) }
}

/// [`hrtimer_start_range_ns`] onto a named CPU's base (`add_timer_on`-style;
/// used by CPU offline migration and tests). The base must be prepared.
///
/// # Safety
/// As for [`hrtimer_start_range_ns`].
pub unsafe fn hrtimer_start_on(
    timer: &HrTimer,
    cpu: usize,
    tim: Ktime,
    delta_ns: u64,
    mode: HrtimerMode,
) {
    // SAFETY: caller contract.
    unsafe { start_on(timer, tim, delta_ns, mode, Some(cpu)) }
}

unsafe fn start_on(
    timer: &HrTimer,
    tim: Ktime,
    delta_ns: u64,
    mode: HrtimerMode,
    target: Option<usize>,
) {
    let kick = narf_lib::sync::without_interrupts(|| {
        // Resolve (and on first use allocate) the target before any base
        // lock is held.
        let want: &'static HrTimerCpuBase = match target {
            Some(cpu) => cpu_base(cpu).expect("hrtimer_start_on: CPU base not prepared"),
            None => this_cpu_base(),
        };
        let locked = lock_hrtimer_base(timer);
        let mut was_armed = false;
        let (old, mut g) = match locked {
            Locked::Base(b, mut g) => {
                was_armed = remove_hrtimer(b, &mut g, timer);
                (Some(b), Some(g))
            }
            Locked::Unbound => (None, None),
        };
        let idx = timer.base_index.load(Ordering::Relaxed) as usize;
        let soft = if mode.contains(HrtimerMode::REL) {
            tim.saturating_add(add_offset(crate::monotonic_ns(), base_offset(idx)))
        } else {
            tim
        };
        timer.set_expires_range(soft, delta_ns);
        // enqueue_hrtimer. With a base locked, if the timer had one: the tracer
        // starts no timer.
        trace_start(timer, mode, was_armed);

        // switch_hrtimer_base: a running callback keeps the timer where it is.
        let keep = old.is_some_and(|b| timer.callback_running() || ptr::eq(b, want));
        let (base, mut guard) = if keep {
            (old.expect("kept base"), g.take().expect("kept guard"))
        } else {
            if g.is_some() {
                timer.cpu.store(CPU_MIGRATING, Ordering::Release);
                drop(g.take());
            }
            let ng = want.inner.lock();
            timer.cpu.store(want.cpu, Ordering::Release);
            (want, ng)
        };
        // SAFETY: the timer is unlinked and owned under `guard`; the caller
        // keeps it in place (function contract).
        let first = unsafe { enqueue_hrtimer(base, &mut guard, timer) };
        let kick = if first {
            reprogram_after_enqueue(base, &mut guard, timer)
        } else {
            None
        };
        drop(guard);
        kick
    });
    if let Some(cpu) = kick {
        // Publish (done under the remote lock), fence, then IPI — so the
        // target either sees the new event when it next programs or takes
        // the IPI after it did.
        fence(Ordering::SeqCst);
        REMOTE_KICKS.fetch_add(1, Ordering::Relaxed);
        remote_kick(cpu);
    }
}

/// Remote re-program IPIs sent (diagnostic / tests).
static REMOTE_KICKS: AtomicU64 = AtomicU64::new(0);

/// Number of remote re-program IPIs sent since boot.
pub fn remote_kicks() -> u64 {
    REMOTE_KICKS.load(Ordering::Relaxed)
}

/// `hrtimer_try_to_cancel`: 1 if it was queued and is now removed, 0 if it
/// was inactive, -1 if its callback is running.
pub fn hrtimer_try_to_cancel(timer: &HrTimer) -> i32 {
    if !timer.is_active() {
        return 0;
    }
    narf_lib::sync::without_interrupts(|| match lock_hrtimer_base(timer) {
        Locked::Unbound => {
            timer.cpu.store(CPU_UNBOUND, Ordering::Release);
            0
        }
        Locked::Base(b, mut g) => {
            if timer.callback_running() {
                return -1;
            }
            // A cancel never makes an event earlier; the programmed one may
            // fire spuriously and re-program (Linux skips reprogram too
            // unless the timer was the local first event).
            let queued = remove_hrtimer(b, &mut g, timer);
            if queued {
                tracepoint::hrtimer_cancel(timer.address());
            }
            i32::from(queued)
        }
    })
}

/// `hrtimer_cancel`: cancel and wait for a running callback to finish. Must
/// not be called from the timer's own callback. The caller may have
/// interrupts masked: what the callback waits for on this CPU (a TLB flush, a
/// barrier, a cross-CPU call) is served meanwhile.
pub fn hrtimer_cancel(timer: &HrTimer) -> bool {
    loop {
        match hrtimer_try_to_cancel(timer) {
            -1 => {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
            r => return r == 1,
        }
    }
}

/// `hrtimer_get_remaining`: time to the soft expiry, 0 if due.
pub fn hrtimer_get_remaining(timer: &HrTimer) -> u64 {
    timer.softexpires().saturating_sub(clock_now(timer.clock()))
}

// ── expiry ──────────────────────────────────────────────────────────────

/// `__hrtimer_run_queues`: run every expired timer of `mask` bases.
fn run_queues(base: &'static HrTimerCpuBase, mut g: Guard, now: Ktime, mask: u16) -> Guard {
    let mut bits = g.active_bases & mask;
    while bits != 0 {
        let idx = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let basenow = add_offset(now, base_offset(idx));
        loop {
            let node = g.clock_base[idx].first();
            if node.is_null() {
                break;
            }
            // SAFETY: linked ⇒ the owning timer is live (start contract).
            let timer = unsafe { &*HrTimer::from_node(node) };
            if basenow < timer.softexpires() {
                break;
            }
            g = run_hrtimer(base, g, timer, now);
        }
    }
    g
}

/// `__run_hrtimer`: unlink, run the callback unlocked, re-queue on restart.
fn run_hrtimer(base: &'static HrTimerCpuBase, mut g: Guard, timer: &HrTimer, now: Ktime) -> Guard {
    timer.run_seq.fetch_add(1, Ordering::AcqRel);
    remove_hrtimer(base, &mut g, timer);
    base.callbacks.fetch_add(1, Ordering::Relaxed);
    drop(g);
    let address = timer.address();
    if tracepoint::enabled(Tp::HrtimerExpireEntry) {
        let index = timer.base_index.load(Ordering::Relaxed) as usize;
        let basenow = add_offset(now, base_offset(index));
        tracepoint::hrtimer_expire_entry(address, basenow, timer.function as usize);
    }
    // The callback is not the interrupted task's code: what it allocates is
    // not that task's protection domain's.
    let restart = with_shared_alloc(|| (timer.function)(timer));
    tracepoint::hrtimer_expire_exit(address);
    let mut g = base.inner.lock();
    if restart == HrtimerRestart::Restart && timer.state.load(Ordering::Relaxed) == STATE_INACTIVE {
        trace_start(timer, HrtimerMode::ABS, false);
        // SAFETY: the restarting callback's owner keeps the timer alive.
        unsafe { enqueue_hrtimer(base, &mut g, timer) };
    }
    // Last touch of `timer`: after this a waiting `hrtimer_cancel` may free it.
    timer.run_seq.fetch_add(1, Ordering::AcqRel);
    g
}

/// Times one expiry pass runs the queues before it gives up on callbacks that
/// outrun the clock ("We give it 3 attempts to avoid overreacting on some
/// spurious event").
const MAX_EXPIRY_RUNS: u32 = 3;
/// The longest delay after such a pass.
const MAX_HANG_DELAY_NS: u64 = 100_000_000;

/// What an expiry pass does after it ran the queues for the `runs`th time.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExpiryStep {
    /// The next event is still ahead: program it.
    Done,
    /// It is due already: run the queues again.
    Retry,
    /// Due again after the last run.
    Hang,
}

/// The retry rule of `hrtimer_interrupt`: "if (expires_next < now) { if
/// (++retries < 3) goto retry; ... hang_detected = true; }".
pub(crate) const fn expiry_step(expires_next: Ktime, now: Ktime, runs: u32) -> ExpiryStep {
    if expires_next >= now {
        ExpiryStep::Done
    } else if runs < MAX_EXPIRY_RUNS {
        ExpiryStep::Retry
    } else {
        ExpiryStep::Hang
    }
}

/// When the clockevent fires after a hang (`hrtimer_rearm`): "Give the system
/// a chance to do something else than looping on hrtimer interrupts."
pub(crate) const fn hang_rearm(now: Ktime, max_hang_time: u32) -> Ktime {
    let delay = if (max_hang_time as u64) < MAX_HANG_DELAY_NS {
        max_hang_time as u64
    } else {
        MAX_HANG_DELAY_NS
    };
    now.saturating_add(delay)
}

/// Raise `HRTIMER_SOFTIRQ` when a soft timer is due.
fn raise_due_softirq(base: &HrTimerCpuBase, inner: &mut CpuBaseInner, now: Ktime) {
    if !inner.softirq_activated && now >= inner.softirq_expires_next {
        inner.softirq_expires_next = KTIME_MAX;
        inner.softirq_activated = true;
        base.softirq_raised.store(true, Ordering::Release);
    }
}

/// Expire hard timers of `base` and flag due soft ones (the body of
/// `hrtimer_interrupt`, with `hrtimer_rearm`). Returns the event the
/// clockevent has to fire for (monotonic ns): the next expiry, or the end of a
/// delay when the callbacks ran past the next expiry every time.
fn expire_hard(base: &'static HrTimerCpuBase) -> Ktime {
    let mut g = base.inner.lock();
    g.in_hrtirq = true;
    let entry_time = crate::monotonic_ns();
    let mut now = entry_time;
    let mut runs = 0;
    loop {
        raise_due_softirq(base, &mut g, now);
        g = run_queues(base, g, now, HRTIMER_ACTIVE_HARD);
        runs += 1;
        now = crate::monotonic_ns();
        let next = update_next_event(&mut g);
        g.expires_next = next;
        match expiry_step(next, now, runs) {
            ExpiryStep::Done => {
                g.hang_detected = false;
                break;
            }
            ExpiryStep::Retry => {
                base.nr_retries.fetch_add(1, Ordering::Relaxed);
            }
            ExpiryStep::Hang => {
                let spent = u32::try_from(now.saturating_sub(entry_time)).unwrap_or(u32::MAX);
                base.max_hang_time.fetch_max(spent, Ordering::Relaxed);
                base.nr_hangs.fetch_add(1, Ordering::Relaxed);
                g.hang_detected = true;
                break;
            }
        }
    }
    let event = if g.hang_detected {
        hang_rearm(
            crate::monotonic_ns(),
            base.max_hang_time.load(Ordering::Relaxed),
        )
    } else {
        g.expires_next
    };
    base.next_event.store(event, Ordering::Release);
    g.in_hrtirq = false;
    event
}

/// `hrtimer_interrupt`: the local timer interrupt. Expires this CPU's hard
/// timers, raises the soft expiry if due, and returns the next event in
/// clockevent cycles (`u64::MAX` when none) for the caller to program.
///
/// The interrupt also carries the periodic tick and the scheduler's deadlines.
/// One that comes before the event this base waits for runs no queue, so the
/// delay after a hang holds for them too.
pub fn hrtimer_interrupt() -> u64 {
    // `run_local_timers`: raise the timer softirq when a wheel base is due.
    crate::timer::timer_tick();
    let Some(base) = cpu_base(this_cpu()) else {
        return ns_to_deadline_cycles(crate::timer::next_timer_event_ns_local());
    };
    base.nr_events.fetch_add(1, Ordering::Relaxed);
    if base.retrigger.load(Ordering::Relaxed) && base.retrigger.swap(false, Ordering::AcqRel) {
        force_reprogram(base, &mut base.inner.lock());
    }
    let mut next = base.next_event.load(Ordering::Acquire);
    if next <= crate::monotonic_ns() {
        next = expire_hard(base);
    }
    // The clockevent also carries the timer wheel's next expiry.
    ns_to_deadline_cycles(next.min(crate::timer::next_timer_event_ns_local()))
}

/// Make `cpu` re-evaluate its next event now: set its retrigger flag, then
/// send it the reschedule IPI (`trigger_dyntick_cpu`). Used when a timer is
/// queued on another CPU's base.
pub fn kick_cpu_next_event(cpu: u32) {
    if let Some(base) = cpu_base(cpu as usize) {
        base.retrigger.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        remote_kick(cpu);
    }
}

/// `hrtimer_run_queues`: the periodic-tick (low-resolution) expiry path, for
/// clockevents that cannot be programmed per event. Programs the local
/// clockevent hook (if any) for the next event.
pub fn hrtimer_run_queues() {
    let Some(base) = cpu_base(this_cpu()) else {
        return;
    };
    let now = crate::monotonic_ns();
    if base.next_event.load(Ordering::Acquire) > now {
        return;
    }
    // One run per tick, as Linux does it without high resolution: what is due
    // again by now waits for the next tick.
    let mut g = base.inner.lock();
    g.in_hrtirq = true;
    raise_due_softirq(base, &mut g, now);
    g = run_queues(base, g, now, HRTIMER_ACTIVE_HARD);
    g.hang_detected = false;
    let next = force_reprogram(base, &mut g);
    g.in_hrtirq = false;
    drop(g);
    tick_program_event(next);
}

/// `cpu`'s `HRTIMER_SOFTIRQ` is raised and has not run yet. Lock-free.
pub fn softirq_pending_on(cpu: usize) -> bool {
    cpu_base(cpu).is_some_and(|b| b.softirq_raised.load(Ordering::Acquire))
}

/// `hrtimer_run_softirq`: expire this CPU's soft timers (executor context).
/// Also expires hard timers already due, so a missed or not-yet-delivered
/// interrupt never strands a local timer. Returns the callbacks run.
pub fn hrtimer_run_softirq() -> u64 {
    let Some(base) = cpu_base(this_cpu()) else {
        return 0;
    };
    let before = base.callbacks.load(Ordering::Relaxed);
    // `TIMER_SOFTIRQ`: the timer wheel expires in the same context.
    let wheel = crate::timer::run_timer_softirq();
    let now = crate::monotonic_ns();
    // Load first: this runs on every executor round, and an unconditional
    // swap would dirty the line each time.
    let raised = base.softirq_raised.load(Ordering::Relaxed)
        && base.softirq_raised.swap(false, Ordering::AcqRel);
    if raised || base.next_event.load(Ordering::Acquire) <= now {
        let next = narf_lib::sync::without_interrupts(|| {
            let mut g = base.inner.lock();
            if raised || now >= g.softirq_expires_next {
                // `HRTIMER_SOFTIRQ`: counted, callbacks charged to softirq.
                let _softirq = narf_lib::kstat::softirq_enter(narf_lib::kstat::vector::HRTIMER);
                g.softirq_activated = false;
                g = run_queues(base, g, now, HRTIMER_ACTIVE_SOFT);
            }
            // `hrtimer_update_softirq_timer`: the queue changed, so program
            // the next event. Hard timers have their turn only when that is
            // due, so the delay after a hang holds here too.
            let next = if base.next_event.load(Ordering::Acquire) <= now {
                drop(g);
                expire_hard(base)
            } else {
                force_reprogram(base, &mut g)
            };
            tick_program_event(next);
            next
        });
        let _ = next;
    }
    base.callbacks.load(Ordering::Relaxed) - before + wheel
}

/// Expire every CPU's due hard timers from this CPU (tick broadcast for a
/// global fallback clockevent such as HPET, which has no per-CPU deadline).
/// Due soft timers are raised on their own CPU with a kick. Returns the
/// earliest remaining event across all bases (monotonic ns).
pub fn hrtimer_run_all_bases() -> Ktime {
    let me = this_cpu();
    let now = crate::monotonic_ns();
    let mut earliest = KTIME_MAX;
    for cpu in 0..MAX_CPUS {
        let Some(base) = cpu_base(cpu) else { continue };
        if base.next_event.load(Ordering::Acquire) <= now {
            let soft_was = base.softirq_raised.load(Ordering::Acquire);
            expire_hard(base);
            if cpu != me && !soft_was && base.softirq_raised.load(Ordering::Acquire) {
                remote_kick(cpu as u32);
            }
        }
        earliest = earliest.min(base.next_event.load(Ordering::Acquire));
    }
    earliest
}

/// `retrigger_next_event`: re-program this CPU's clockevent from its base.
/// Runs from the reschedule IPI; cheap no-op unless a remote enqueue or a
/// clock change asked for it.
pub fn retrigger_next_event() {
    let Some(base) = cpu_base(this_cpu()) else {
        return;
    };
    if !base.retrigger.load(Ordering::Relaxed) || !base.retrigger.swap(false, Ordering::AcqRel) {
        return;
    }
    let next = narf_lib::sync::without_interrupts(|| {
        let next = force_reprogram(base, &mut base.inner.lock());
        let next = next.min(crate::timer::next_timer_event_ns_local());
        tick_program_event(next);
        next
    });
    let _ = next;
}

static CLOCK_WAS_SET_NOTIFIER: AtomicUsize = AtomicUsize::new(0);

/// Install the hook `clock_was_set` runs last (`timerfd_clock_was_set`).
pub fn set_clock_was_set_notifier(f: fn()) {
    CLOCK_WAS_SET_NOTIFIER.store(f as usize, Ordering::Release);
}

/// `clock_was_set`: REALTIME/TAI/BOOTTIME offsets changed; the vDSO publishes
/// them and every CPU re-evaluates its bases.
pub fn clock_was_set() {
    crate::steer::notify_vsyscall();
    clock_was_set_bases();
    let raw = CLOCK_WAS_SET_NOTIFIER.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: only `fn()` values are stored by the setter.
        let f: fn() = unsafe { core::mem::transmute(raw) };
        f();
    }
}

fn clock_was_set_bases() {
    let me = this_cpu();
    for cpu in 0..MAX_CPUS {
        let Some(base) = cpu_base(cpu) else { continue };
        base.retrigger.store(true, Ordering::Release);
        if cpu == me {
            retrigger_next_event();
        } else if base.queued.load(Ordering::Relaxed) != 0 {
            fence(Ordering::SeqCst);
            remote_kick(cpu as u32);
        }
    }
}

/// `hrtimer_get_next_event` for this CPU, in clockevent cycles: the event the
/// local clockevent must fire for (`None` when idle with no timers). Lock-free
/// and IRQ-safe; used by tickless idle and the timer interrupt.
pub fn next_event_cycles_local() -> Option<u64> {
    let hr = cpu_base(this_cpu()).map_or(KTIME_MAX, |b| b.next_event.load(Ordering::Acquire));
    // `tick_nohz_next_event`: the earlier of the next hrtimer and the next
    // timer-wheel expiry that may wake this CPU.
    let n = hr.min(crate::timer::next_timer_event_ns_local());
    (n != KTIME_MAX).then(|| ns_to_deadline_cycles(n))
}

/// Next event of `cpu`'s base, monotonic ns (diagnostics, tests).
pub fn next_event_ns_of(cpu: usize) -> Option<Ktime> {
    let n = cpu_base(cpu)?.next_event.load(Ordering::Acquire);
    (n != KTIME_MAX).then_some(n)
}

/// Earliest event across all CPU bases, in cycles (diagnostics; HPET arm).
pub fn next_event_cycles_any() -> Option<u64> {
    let n = (0..MAX_CPUS)
        .filter_map(cpu_base)
        .map(|b| b.next_event.load(Ordering::Acquire))
        .min()
        .unwrap_or(KTIME_MAX);
    (n != KTIME_MAX).then(|| ns_to_deadline_cycles(n))
}

/// Timers queued on this CPU (diagnostic).
pub fn nr_queued_local() -> usize {
    cpu_base(this_cpu()).map_or(0, |b| b.queued.load(Ordering::Relaxed))
}

/// Timers queued on `cpu` (diagnostic, tests).
pub fn nr_queued_on(cpu: usize) -> usize {
    cpu_base(cpu).map_or(0, |b| b.queued.load(Ordering::Relaxed))
}

/// Timers queued on every CPU (diagnostic).
pub fn nr_queued_all() -> usize {
    (0..MAX_CPUS)
        .filter_map(cpu_base)
        .map(|b| b.queued.load(Ordering::Relaxed))
        .sum()
}

// ── /proc/timer_list snapshots ──────────────────────────────────────────

/// One queued hrtimer as `/proc/timer_list` prints it (`print_timer`):
/// copied under its base lock, printed after the lock is dropped.
#[derive(Clone, Copy, Debug)]
pub struct TimerSnapshot {
    /// The timer's address (`<%p>`).
    pub addr: usize,
    /// Its callback's address (`%ps`).
    pub function: usize,
    /// `timer->is_queued`.
    pub state: u8,
    /// Soft and hard expiry in the base's clock (`_softexpires`, `expires`).
    pub softexpires: Ktime,
    pub expires: Ktime,
    /// Sleepers (`hrtimer_wakeup`) only: the task that armed it (0 if
    /// unknown) and where it was armed.
    pub owner_task: u64,
    pub site: Option<&'static Location<'static>>,
}

/// Per-CPU base counters `/proc/timer_list` prints after the clock bases.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuBaseStats {
    /// The earliest expiry, monotonic ns (`KTIME_MAX`: none).
    pub expires_next: Ktime,
    /// Timer interrupts.
    pub nr_events: u32,
    pub nr_retries: u16,
    pub nr_hangs: u16,
    /// In ns.
    pub max_hang_time: u32,
    /// Timers queued over all clock bases.
    pub nr_queued: usize,
}

/// `base->offset` of clock base `index` (0..[`HRTIMER_MAX_CLOCK_BASES`]):
/// that base's clock minus CLOCK_MONOTONIC, in ns.
pub fn clock_base_offset(index: usize) -> i64 {
    base_offset(index)
}

/// The address of clock base `index` of `cpu`, as `print_base` prints it; 0
/// when there is none.
pub fn clock_base_addr(cpu: usize, index: usize) -> usize {
    let Some(base) = cpu_base(cpu) else {
        return 0;
    };
    let g = base.inner.lock();
    g.clock_base
        .get(index)
        .map_or(0, |head| ptr::from_ref(head) as usize)
}

/// The counters of `cpu`'s base, if it was prepared.
pub fn cpu_base_stats(cpu: usize) -> Option<CpuBaseStats> {
    let b = cpu_base(cpu)?;
    Some(CpuBaseStats {
        expires_next: b.inner.lock().expires_next,
        nr_events: b.nr_events.load(Ordering::Relaxed),
        nr_retries: b.nr_retries.load(Ordering::Relaxed),
        nr_hangs: b.nr_hangs.load(Ordering::Relaxed),
        max_hang_time: b.max_hang_time.load(Ordering::Relaxed),
        nr_queued: b.queued.load(Ordering::Relaxed),
    })
}

/// Append every timer queued on clock base `index` of `cpu`, earliest
/// first (`print_active_timers`). Returns how many were queued; when that
/// exceeds what was appended, timers were queued faster than the reserve
/// grew and the tail was dropped (the next read sees them).
///
/// Linux re-takes the base lock once per timer (its O(N²) walk) because it
/// prints under no lock; here the whole tree is copied in one lock hold into
/// space reserved beforehand, so nothing allocates under the IRQ-safe lock.
/// Task context only (it may allocate before locking).
pub fn snapshot_base(cpu: usize, index: usize, out: &mut Vec<TimerSnapshot>) -> usize {
    let Some(base) = cpu_base(cpu) else {
        return 0;
    };
    if index >= HRTIMER_MAX_CLOCK_BASES {
        return 0;
    }
    // Head-room for timers queued between this read and the lock.
    out.reserve(base.queued.load(Ordering::Relaxed) + 16);
    let room = out.capacity();
    narf_lib::sync::without_interrupts(|| {
        let g = base.inner.lock();
        let head = &g.clock_base[index];
        let mut n = head.first();
        let mut seen = 0;
        while !n.is_null() {
            // SAFETY: linked ⇒ the owning timer is live while the base lock
            // is held (start contract).
            let t = unsafe { &*HrTimer::from_node(n) };
            seen += 1;
            if out.len() < room {
                let (owner_task, site) = if is_sleeper(t) {
                    // SAFETY: only sleepers use `hrtimer_wakeup`, and the
                    // timer is the first field of the `repr(C)` sleeper.
                    let sl = unsafe { &*(t as *const HrTimer as *const HrTimerSleeper) };
                    let site = sl.site.load(Ordering::Relaxed);
                    // SAFETY: null or a `&'static Location` (start_from).
                    (sl.owner_task.load(Ordering::Relaxed), unsafe {
                        site.as_ref()
                    })
                } else {
                    (0, None)
                };
                out.push(TimerSnapshot {
                    addr: t as *const HrTimer as usize,
                    function: t.function as usize,
                    state: t.state.load(Ordering::Relaxed),
                    softexpires: t.softexpires(),
                    expires: t.expires(),
                    owner_task,
                    site,
                });
            }
            // SAFETY: `n` is linked into `head`; the base lock is held.
            n = unsafe { head.next_of(n) };
        }
        seen
    })
}

/// The expiry of the first alarm timer queued on `clock`, on any CPU
/// (`timerqueue_getnext(&alarm_bases[type].timerqueue)`).
pub(crate) fn next_alarm(clock: ClockId) -> Option<Ktime> {
    let index = clock as usize;
    let first = |base: &HrTimerCpuBase, index: usize| {
        narf_lib::sync::without_interrupts(|| {
            let g = base.inner.lock();
            let head = &g.clock_base[index];
            let mut n = head.first();
            while !n.is_null() {
                // SAFETY: linked ⇒ the owning timer is live while the base
                // lock is held (start contract).
                let timer = unsafe { &*HrTimer::from_node(n) };
                if timer.alarm {
                    return Some(timer.expires());
                }
                // SAFETY: `n` is linked into `head`; the base lock is held.
                n = unsafe { head.next_of(n) };
            }
            None
        })
    };
    let bases = (0..MAX_CPUS).filter_map(cpu_base);
    bases
        .flat_map(|base| [(base, index), (base, index + HRTIMER_BASE_SOFT)])
        .filter_map(|(base, index)| first(base, index))
        .min()
}

/// `hrtimers_cpu_dying`: move every timer queued on `dying` to the calling
/// CPU's base (the CPU must be on its way offline, its interrupts no longer
/// expiring timers). Returns the timers moved.
pub fn hrtimers_cpu_dying(dying: usize) -> usize {
    let Some(old) = cpu_base(dying) else {
        return 0;
    };
    let new = this_cpu_base();
    if ptr::eq(old, new) {
        return 0;
    }
    let mut moved = 0;
    loop {
        let kick = narf_lib::sync::without_interrupts(|| {
            let mut og = old.inner.lock();
            let mut found = ptr::null::<HrTimer>();
            for idx in 0..HRTIMER_MAX_CLOCK_BASES {
                let n = og.clock_base[idx].first();
                if !n.is_null() {
                    found = HrTimer::from_node(n);
                    break;
                }
            }
            if found.is_null() {
                // `hrtimers_cpu_starting`: "Clear out any left over state from a
                // CPU down operation".
                og.hang_detected = false;
                force_reprogram(old, &mut og);
                return None;
            }
            // SAFETY: linked ⇒ live (start contract).
            let timer = unsafe { &*found };
            remove_hrtimer(old, &mut og, timer);
            timer.cpu.store(CPU_MIGRATING, Ordering::Release);
            drop(og);
            let mut ng = new.inner.lock();
            timer.cpu.store(new.cpu, Ordering::Release);
            trace_start(timer, HrtimerMode::ABS, true);
            // SAFETY: still owned by its starter, which keeps it in place.
            let first = unsafe { enqueue_hrtimer(new, &mut ng, timer) };
            let k = if first {
                reprogram_after_enqueue(new, &mut ng, timer)
            } else {
                None
            };
            Some(k)
        });
        match kick {
            None => break,
            Some(k) => {
                moved += 1;
                if let Some(cpu) = k {
                    fence(Ordering::SeqCst);
                    remote_kick(cpu);
                }
            }
        }
    }
    moved
}

// ── sleepers ────────────────────────────────────────────────────────────

/// `struct hrtimer_sleeper`: a timer that wakes a task.
#[repr(C)]
struct HrTimerSleeper {
    timer: HrTimer,
    waker: IrqSafeSpinLock<Option<Waker>>,
    fired: AtomicBool,
    /// Who armed it last, for `/proc/timer_list`: the task (0 = unknown) and
    /// the call site. Linux's former `CONFIG_TIMER_STATS` recorded the same
    /// `start_pid` / `start_site` pair in every hrtimer. Written at each
    /// arm, read only by [`snapshot_base`]; nothing on the expiry path
    /// touches them.
    owner_task: AtomicU64,
    site: AtomicPtr<Location<'static>>,
}

// ── arm-site bookkeeping ────────────────────────────────────────────────

static TASK_ID_CB: AtomicUsize = AtomicUsize::new(0);

/// Install the "which task is running on this CPU" query used to record a
/// sleeper's owner at arm time (the scheduler's `current_task_id`). Without
/// one, owners read as 0.
pub fn set_current_task_hook(f: fn() -> u64) {
    TASK_ID_CB.store(f as usize, Ordering::Release);
}

#[inline]
pub(crate) fn current_task_id() -> u64 {
    let raw = TASK_ID_CB.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    // SAFETY: only `fn() -> u64` values are stored by the setter.
    let f: fn() -> u64 = unsafe { core::mem::transmute(raw) };
    f()
}

/// `hrtimer_wakeup` as an address, so a snapshot can tell sleepers apart.
#[inline]
fn is_sleeper(t: &HrTimer) -> bool {
    t.function as usize == hrtimer_wakeup as usize
}

/// `hrtimer_wakeup`.
fn hrtimer_wakeup(t: &HrTimer) -> HrtimerRestart {
    // SAFETY: only sleepers use this callback; `timer` is their first field
    // of a `repr(C)` struct, so this is `container_of`.
    let sl = unsafe { &*(t as *const HrTimer as *const HrTimerSleeper) };
    sl.fired.store(true, Ordering::Release);
    // Clone under the lock, wake by reference after dropping it: a
    // wake takes scheduler locks and may allocate, which must not
    // nest inside the sleeper's waker lock. The registered
    // original stays owned by the sleeper, so dropping the clone
    // after the wake is a refcount decrement, not an Arc release
    // in hard-IRQ context. On a hard base the predicate proved the
    // waker's `wake_by_ref` IRQ-safe; soft bases run in executor
    // context.
    let waker = sl.waker.lock().clone();
    if let Some(w) = waker {
        w.wake_by_ref();
    }
    HrtimerRestart::NoRestart
}

/// An armed or idle sleeper owned by its waiter (`hrtimer_sleeper` +
/// `schedule_hrtimeout_range`). Dropping it cancels the timer and waits out
/// a running callback; drop it only in task context.
///
/// The sleeper is a shared (FRAME-keyed) allocation: whoever arms or expires
/// a timer on this CPU walks the queue through it, so it may not sit in the
/// keyed slab window of the domain whose task sleeps.
pub struct SleepHandle(Box<HrTimerSleeper, SharedAlloc>);

impl core::fmt::Debug for SleepHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SleepHandle")
            .field("expires", &self.0.timer.expires())
            .field("queued", &self.0.timer.is_queued())
            .finish()
    }
}

impl SleepHandle {
    /// `hrtimer_setup_sleeper_on_stack`: an inactive sleeper on `clock`.
    /// Allocates; call from task context.
    pub fn new(clock: ClockId) -> Self {
        Self::with_mode(clock, HrtimerMode::ABS)
    }

    /// `alarm_init_on_stack` with `alarmtimer_nsleep_wakeup`: [`Self::new`] for
    /// a sleeper that the machine must be awake for.
    pub fn new_alarm(clock: ClockId) -> Self {
        Self::with_mode(clock, HrtimerMode::ALARM)
    }

    fn with_mode(clock: ClockId, mode: HrtimerMode) -> Self {
        Self(Box::new_in(
            HrTimerSleeper {
                timer: HrTimer::new(hrtimer_wakeup, clock, mode),
                waker: IrqSafeSpinLock::new(None),
                fired: AtomicBool::new(false),
                owner_task: AtomicU64::new(0),
                site: AtomicPtr::new(ptr::null_mut()),
            },
            SharedAlloc,
        ))
    }

    /// New sleeper armed for monotonic `expires_ns` with `slack_ns` range.
    #[track_caller]
    pub fn arm(expires_ns: Ktime, slack_ns: u64, waker: &Waker) -> Self {
        let h = Self::new(ClockId::Monotonic);
        h.start_from(
            expires_ns,
            slack_ns,
            HrtimerMode::ABS,
            waker,
            Location::caller(),
        );
        h
    }

    /// (Re)arm for `expires` (clock time; `mode` absolute or relative) with a
    /// `slack_ns` range, waking `waker`. Reuses the sleeper; no allocation.
    /// The caller is recorded as the arm site.
    #[track_caller]
    pub fn start(&self, expires: Ktime, slack_ns: u64, mode: HrtimerMode, waker: &Waker) {
        self.start_from(expires, slack_ns, mode, waker, Location::caller());
    }

    /// [`Self::start`] recording `site` as the arm site, for wrappers that
    /// captured their own caller (`narf_time::SleepUntil`).
    pub fn start_from(
        &self,
        expires: Ktime,
        slack_ns: u64,
        mode: HrtimerMode,
        waker: &Waker,
        site: &'static Location<'static>,
    ) {
        let sl = &*self.0;
        sl.site.store(site as *const _ as *mut _, Ordering::Relaxed);
        sl.owner_task.store(current_task_id(), Ordering::Relaxed);
        let hard = waker_is_hardirq_safe(waker);
        let old = {
            let mut slot = sl.waker.lock();
            match slot.as_ref() {
                Some(w) if w.will_wake(waker) => None,
                _ => slot.replace(waker.clone()),
            }
        };
        drop(old);
        sl.fired.store(false, Ordering::Release);
        let clock = sl.timer.clock() as u8;
        let want = clock + if hard { 0 } else { HRTIMER_BASE_SOFT as u8 };
        if sl.timer.base_index.load(Ordering::Relaxed) != want {
            // A base change needs the timer unlinked (it is re-linked by the
            // start below).
            hrtimer_cancel(&sl.timer);
            sl.timer.base_index.store(want, Ordering::Relaxed);
        }
        // SAFETY: the Box keeps the timer at a fixed address; Drop cancels
        // before it is freed.
        unsafe { hrtimer_start_range_ns(&sl.timer, expires, slack_ns, mode) };
    }

    /// Point a pending sleeper at `waker`. Returns false if it already fired
    /// or was never armed (the caller re-arms).
    pub fn refresh_waker(&self, waker: &Waker) -> bool {
        let sl = &*self.0;
        if !sl.timer.is_queued() {
            return false;
        }
        if waker_is_hardirq_safe(waker)
            != (sl.timer.base_index.load(Ordering::Relaxed) < HRTIMER_BASE_SOFT as u8)
        {
            // Different wake context: requeue on the right base.
            let exp = sl.timer.softexpires();
            let slack = sl.timer.expires() - exp;
            let site = sl.site.load(Ordering::Relaxed);
            // SAFETY: `site` is null or a `&'static Location` stored above.
            let site = unsafe { site.as_ref() }.unwrap_or(Location::caller());
            self.start_from(exp, slack, HrtimerMode::ABS, waker, site);
            return true;
        }
        let old = {
            let mut slot = sl.waker.lock();
            match slot.as_ref() {
                Some(w) if w.will_wake(waker) => None,
                _ => slot.replace(waker.clone()),
            }
        };
        drop(old);
        // Fired in between: it woke the previous waker; the caller re-arms.
        sl.timer.is_queued()
    }

    /// Whether the timer expired since it was last armed.
    pub fn fired(&self) -> bool {
        self.0.fired.load(Ordering::Acquire)
    }

    /// Whether the timer is queued.
    pub fn is_pending(&self) -> bool {
        self.0.timer.is_queued()
    }

    /// Cancel (no-op if not pending).
    pub fn cancel(&self) {
        hrtimer_cancel(&self.0.timer);
    }

    /// Hard expiry in clock ns.
    pub fn expires_ns(&self) -> Ktime {
        self.0.timer.expires()
    }

    /// CPU whose base holds the timer (tests).
    pub fn cpu(&self) -> Option<u32> {
        let c = self.0.timer.cpu.load(Ordering::Acquire);
        (c < CPU_MIGRATING).then_some(c)
    }

    /// The underlying timer (tests, migration).
    pub fn timer(&self) -> &HrTimer {
        &self.0.timer
    }
}

impl Drop for SleepHandle {
    fn drop(&mut self) {
        hrtimer_cancel(&self.0.timer);
    }
}

/// Whether `cpu` is in the delay after an expiry pass that gave up (test-only).
#[doc(hidden)]
pub fn __test_hang_detected(cpu: usize) -> bool {
    cpu_base(cpu).is_some_and(|b| b.inner.lock().hang_detected)
}

/// Validate every clock base of `cpu` (test-only).
#[doc(hidden)]
pub fn __test_validate(cpu: usize) -> Result<usize, &'static str> {
    let Some(base) = cpu_base(cpu) else {
        return Ok(0);
    };
    let g = base.inner.lock();
    let mut n = 0;
    for head in &g.clock_base {
        // SAFETY: the base lock is held.
        n += unsafe { head.__validate()? };
    }
    if n != g.nr_queued {
        return Err("queued count disagrees with the trees");
    }
    Ok(n)
}
