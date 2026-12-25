// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How fast events sample: the frequency control, the throttle and the
//! `PERF_EVENT_IOC_REFRESH` budget.
//!
//! All three are applied where the overflow happens, which for a counter is an
//! NMI on x86_64. An overflow handler has no reference to the event, so what
//! Linux keeps in `event->hw` for it (`interrupts`, `interrupts_seq`,
//! `freq_time_stamp`, `freq_count_stamp`), and `event->event_limit`, is here in
//! atomics of the CPU and counter that the event has. The scheduling code puts
//! it there before the counter starts ([`attach`]) and takes it back once the
//! counter stands still ([`detach`]).
//!
//! # Linux references (GPL-2.0-or-later), `kernel/events/core.c`
//!
//! - `__perf_event_account_interrupt`, `perf_adjust_period`,
//!   `perf_calculate_period`: [`overflow`].
//! - `perf_event_throttle_group`, `perf_event_unthrottle_group`,
//!   `perf_log_throttle`.
//! - `perf_event_task_tick`, `perf_adjust_freq_unthr_context`: [`tick`].
//! - `perf_swevent_event`, `perf_swevent_set_period`: [`TraceMeter`].
//! - `amd_pmu_adjust_nmi_window` (`arch/x86/events/amd/core.c`).

use super::*;
use narf_lib::perf_limits::{LIMITS, TICK_NSEC};
use narf_linux_perf_uapi::{PERF_RECORD_THROTTLE, PERF_RECORD_UNTHROTTLE};

#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::pmu::sampling as counter;
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::pmu as counter;
#[cfg(target_arch = "aarch64")]
use narf_time::hrtimer::{ClockId, HrTimer, HrtimerMode, HrtimerRestart};

// `max_samples_per_tick` and the frequency control count in the timer's ticks.
const _: () = assert!(narf_lib::perf_limits::HZ == narf_time::timer::HZ);

/// `MAX_INTERRUPTS`: `interrupts` of an event that is throttled.
const MAX_INTERRUPTS: u64 = u64::MAX;
/// The groups that one CPU can have throttled at a time. Those with a counter
/// are at most as many as the counters, and the clocks beyond that go without
/// their siblings and without records.
const THROTTLED_GROUPS: usize = 64;

/// `perf_calculate_period`: an event that counted `count` in `nsec` reaches
/// `frequency` overflows a second with this period. Linux gives up low bits
/// where the products do not fit 64 bits; here they fit.
fn calculate_period(frequency: u64, nsec: u64, count: u64) -> u64 {
    let dividend = u128::from(count) * 1_000_000_000;
    let divisor = u128::from(nsec) * u128::from(frequency);
    let period = dividend.checked_div(divisor).unwrap_or(dividend);
    u64::try_from(period).unwrap_or(u64::MAX)
}

/// `perf_adjust_period`: the next period of an event that samples every
/// `period` events now and counted `count` in `nsec`: an eighth of the way to
/// what [`calculate_period`] says ("low pass filter").
pub(super) fn adjusted_period(period: u64, frequency: u64, nsec: u64, count: u64) -> u64 {
    let wanted = calculate_period(frequency, nsec, count).min(i64::MAX as u64);
    let next = if wanted >= period {
        period.saturating_add((wanted - period).saturating_add(7) / 8)
    } else {
        period - ((period - wanted).saturating_add(7) / 8).min(period)
    };
    next.clamp(1, i64::MAX as u64)
}

/// Take one overflow off a `PERF_EVENT_IOC_REFRESH` budget (`event_limit`; 0 is
/// none). Whether it was the last.
pub(super) fn take_from_budget(limit: &AtomicU32) -> bool {
    let taken = limit.fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
        left.checked_sub(1)
    });
    taken == Ok(1)
}

/// `amd_pmu_adjust_nmi_window`: whether an NMI in which `handled` overflows
/// were found is one of the PMU's. "Perf NMI latency": an overflow that
/// one NMI handled may still have its own on the way, so for 100 ms after one
/// that handled something an NMI without a cause is taken to be such.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(super) fn nmi_is_ours(handled: u32, now: u64, window_end: &AtomicU64) -> bool {
    const WINDOW_NS: u64 = 100_000_000;
    if handled != 0 {
        window_end.store(now.saturating_add(WINDOW_NS), Ordering::Relaxed);
        return true;
    }
    now <= window_end.load(Ordering::Relaxed)
}

/// `hwc->interrupts` and `hwc->interrupts_seq`.
struct Meter {
    interrupts: AtomicU64,
    seq: AtomicU64,
}

impl Meter {
    const fn new() -> Self {
        Self {
            interrupts: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    /// The first half of `__perf_event_account_interrupt`: count an overflow in
    /// the tick `seq`. Returns the overflows of that tick so far.
    fn count(&self, seq: u64) -> u64 {
        let interrupts = if self.seq.swap(seq, Ordering::Relaxed) != seq {
            1
        } else {
            self.interrupts.load(Ordering::Relaxed).saturating_add(1)
        };
        self.interrupts.store(interrupts, Ordering::Relaxed);
        interrupts
    }
}

/// The event that has a counter of a CPU.
pub(super) struct CounterEvent {
    /// Its id, 0 for none.
    id: AtomicU64,
    /// The id of its group's leader.
    group: AtomicU64,
    /// `attr.sample_freq`, 0 for an event with a fixed period.
    frequency: AtomicU64,
    meter: Meter,
    /// `freq_time_stamp` and `freq_count_stamp`.
    time_stamp: AtomicU64,
    count_stamp: AtomicU64,
    /// `event->event_limit`.
    limit: AtomicU32,
    /// An overflow used the last of the budget: the counter stays off until the
    /// event is disabled, which the sample drain does.
    spent: AtomicBool,
}

/// What one CPU keeps. All-zero bytes are the state before the first event.
struct CpuRate {
    counters: [CounterEvent; SAMPLE_COUNTER_SLOTS],
    /// `perf_throttled_seq`: moves with each tick.
    seq: AtomicU64,
    /// When the tick with which `seq` last moved was due ([`tick_due`]).
    tick_ns: AtomicU64,
    /// `perf_throttled_count`.
    throttles: AtomicU32,
    /// `ctx->nr_freq`: the counters whose event has a frequency.
    frequencies: AtomicU32,
    /// The leaders of the throttled groups, 0 for a free entry.
    throttled: [AtomicU64; THROTTLED_GROUPS],
    /// An event here is stopped that would count by itself ([`hold`]).
    holding: AtomicBool,
    /// [`Self::keep_ticking`] since the last [`tick_timer`].
    #[cfg(target_arch = "aarch64")]
    wants_tick: AtomicBool,
}

/// Each CPU's state, allocated zeroed when the first event that can need it is
/// opened, and never freed.
static RATES: [AtomicPtr<CpuRate>; SAMPLE_CPU_SLOTS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; SAMPLE_CPU_SLOTS];

fn cpu_rate(cpu: usize) -> Option<&'static CpuRate> {
    let rate = RATES.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: a non-null entry is an initialised allocation published by
    // `ensure` with Release and never freed or moved.
    unsafe { rate.as_ref() }
}

/// Allocate the state of every CPU id that can run. For `perf_event_open`;
/// returns false when memory ran out.
pub(super) fn ensure() -> bool {
    // [`CpuRate::keep_ticking`] starts a timer.
    #[cfg(target_arch = "aarch64")]
    for cpu in 0..narf_lib::smp::cpu_id_bound() {
        narf_time::hrtimer::hrtimers_prepare_cpu(cpu);
    }
    let layout = core::alloc::Layout::new::<CpuRate>();
    for slot in RATES.iter().take(narf_lib::smp::cpu_id_bound()) {
        if !slot.load(Ordering::Acquire).is_null() {
            continue;
        }
        // SAFETY: `layout` has a non-zero size, and `CpuRate` holds only
        // atomics, for which all-zero bytes are valid.
        let rate = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<CpuRate>();
        if rate.is_null() {
            return false;
        }
        if slot
            .compare_exchange(
                core::ptr::null_mut(),
                rate,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // SAFETY: allocated above with `layout`, never published.
            unsafe { alloc::alloc::dealloc(rate.cast(), layout) };
        }
    }
    true
}

/// A timer interrupt for each [`TICK_NSEC`] on an arm64 CPU that has something
/// for [`tick`]: an event that overflowed or is throttled, or one with a
/// frequency. Linux has its tick on every busy CPU; the periodic timer there
/// comes a few times a second.
#[cfg(target_arch = "aarch64")]
static TICK_TIMERS: [HrTimer; narf_lib::percpu::MAX_CPUS] = [const {
    HrTimer::new(
        tick_timer,
        ClockId::Monotonic,
        HrtimerMode::ABS_PINNED.union(HrtimerMode::HARD),
    )
}; narf_lib::percpu::MAX_CPUS];

#[cfg(target_arch = "aarch64")]
fn tick_timer(timer: &HrTimer) -> HrtimerRestart {
    let cpu = narf_lib::percpu::current_cpu();
    tick(cpu, narf_time::local_clock());
    refresh_user_pages(cpu);
    // One that moved here from a CPU that went offline ends.
    let own = (TICK_TIMERS.get(cpu)).is_some_and(|own| core::ptr::eq(own, timer));
    if own && cpu_rate(cpu).is_some_and(CpuRate::needs_tick) {
        timer.forward(narf_time::monotonic_ns(), TICK_NSEC);
        HrtimerRestart::Restart
    } else {
        HrtimerRestart::NoRestart
    }
}

impl CpuRate {
    /// Whether the tick after this one matters: an event has a frequency or is
    /// throttled, or one overflowed since the last call.
    #[cfg(target_arch = "aarch64")]
    fn needs_tick(&self) -> bool {
        self.wants_tick.swap(false, Ordering::Relaxed)
            || self.frequencies.load(Ordering::Relaxed) != 0
            || self.throttles.load(Ordering::Relaxed) != 0
            || self.holding.load(Ordering::Relaxed)
    }

    /// This CPU, `cpu`, gets its next [`tick`] on time, seen from `now`. With
    /// interrupts masked.
    #[cfg(target_arch = "aarch64")]
    fn keep_ticking(&self, cpu: usize, now: u64) {
        self.wants_tick.store(true, Ordering::Relaxed);
        let Some(timer) = TICK_TIMERS.get(cpu) else {
            return;
        };
        if timer.is_queued() {
            return;
        }
        let since = now.saturating_sub(self.tick_ns.load(Ordering::Relaxed));
        // SAFETY: the timer is a static, never freed or moved.
        unsafe {
            narf_time::hrtimer::hrtimer_start_on(
                timer,
                cpu,
                TICK_NSEC - since % TICK_NSEC,
                0,
                HrtimerMode::REL_PINNED.union(HrtimerMode::HARD),
            );
        }
    }

    /// The timer of an x86_64 CPU comes at each tick.
    #[cfg(target_arch = "x86_64")]
    fn keep_ticking(&self, _cpu: usize, _now: u64) {}

    /// `perf_throttled_seq` for an overflow at `now`. An idle CPU stops its
    /// tick; one that is late by a whole tick is made up for here.
    fn seq(&self, now: u64) -> u64 {
        if self.tick_overdue(now) {
            let last = self.tick_ns.load(Ordering::Relaxed);
            self.tick_ns.store(tick_due(last, now), Ordering::Relaxed);
            return self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        }
        self.seq.load(Ordering::Relaxed)
    }

    fn tick_overdue(&self, now: u64) -> bool {
        now.saturating_sub(self.tick_ns.load(Ordering::Relaxed)) >= 2 * TICK_NSEC
    }

    fn is_throttled(&self, group: u64) -> bool {
        self.throttled
            .iter()
            .any(|entry| entry.load(Ordering::Acquire) == group)
    }

    /// Note `group` as throttled. `None` when there is no room for it, or
    /// whether it was not throttled before.
    fn note_throttled(&self, group: u64) -> Option<bool> {
        if self.is_throttled(group) {
            return Some(false);
        }
        self.throttled
            .iter()
            .any(|entry| {
                entry
                    .compare_exchange(0, group, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            })
            .then_some(true)
    }

    /// `group` is not throttled any more. Whether it was.
    fn forget_throttled(&self, group: u64) -> bool {
        self.throttled.iter().any(|entry| {
            entry
                .compare_exchange(group, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
    }

    /// `perf_event_throttle_group` on this CPU, `cpu`, in the overflow handler
    /// or another interrupt: every counter of `group` stops until the next
    /// tick, and its leader gets a `PERF_RECORD_THROTTLE`. The timers of the
    /// group's clocks, and what counts for its other events, look at
    /// [`Self::is_throttled`]; what counts by itself is stopped here. Returns
    /// false when there was no room to note the group.
    fn throttle(&self, cpu: usize, group: u64) -> bool {
        for (slot, event) in self.counters.iter().enumerate() {
            if event.id.load(Ordering::Acquire) != 0 && event.group.load(Ordering::Relaxed) == group
            {
                event
                    .meter
                    .interrupts
                    .store(MAX_INTERRUPTS, Ordering::Relaxed);
                counter::stop_slot(slot);
            }
        }
        self.throttles.fetch_add(1, Ordering::Relaxed);
        let noted = self.note_throttled(group);
        if noted == Some(true) {
            stage_throttle_record(cpu, group, PERF_RECORD_THROTTLE);
            hold::hold_group(cpu, group);
        }
        noted.is_some()
    }

    /// `perf_event_unthrottle_group` on this CPU for `group`, or for every
    /// group.
    fn unthrottle(&self, cpu: usize, group: Option<u64>) {
        for entry in &self.throttled {
            let throttled = entry.load(Ordering::Acquire);
            if throttled == 0 || group.is_some_and(|group| group != throttled) {
                continue;
            }
            if self.forget_throttled(throttled) {
                stage_throttle_record(cpu, throttled, PERF_RECORD_UNTHROTTLE);
            }
        }
        for (slot, event) in self.counters.iter().enumerate() {
            if event.id.load(Ordering::Acquire) == 0
                || group.is_some_and(|group| group != event.group.load(Ordering::Relaxed))
            {
                continue;
            }
            let was = event.meter.interrupts.compare_exchange(
                MAX_INTERRUPTS,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            if was.is_ok() && !event.spent.load(Ordering::Relaxed) {
                counter::start_slot(slot);
            }
        }
    }
}

/// `perf_adjust_period` for the counter `slot` of this CPU, `cpu`.
fn adjust(cpu: usize, slot: usize, frequency: u64, nsec: u64, count: u64) {
    let period = counter::slot_period(cpu, slot);
    counter::set_slot_period(slot, adjusted_period(period, frequency, nsec, count));
}

/// `__perf_event_overflow` up to the sample, for the counter `slot` of this
/// CPU, `cpu`, whose period ended at `now` and which counts on in the next:
/// [`account`], and an event whose `PERF_EVENT_IOC_REFRESH` budget this overflow
/// used up stops.
///
/// Returns whether the budget ended, for the sample, which even an overflow
/// that throttles has; `None` when no event has the counter. For the overflow
/// handler, with the counters standing still where the PMU can do that.
/// NMI-safe.
pub(super) fn overflow(
    cpu: usize,
    slot: usize,
    now: u64,
    goes_on: impl FnOnce(u64) -> bool,
) -> Option<bool> {
    let event = account(cpu, slot, now)?;
    if !goes_on(event.id.load(Ordering::Relaxed)) {
        return None;
    }
    let spent = take_from_budget(&event.limit);
    if spent {
        event.spent.store(true, Ordering::Relaxed);
        counter::stop_slot(slot);
    }
    Some(spent)
}

/// `__perf_event_account_interrupt` for the counter `slot` of this CPU, `cpu`,
/// at `now`: throttles its group when it had `max_samples_per_tick` overflows in
/// this tick, and moves the period of an event with a frequency. By itself for
/// an overflow that has no sample. Returns what is kept for the counter's event,
/// `None` when it has none. Where [`overflow`] is.
pub(super) fn account(cpu: usize, slot: usize, now: u64) -> Option<&'static CounterEvent> {
    let Some((rate, event)) = cpu_rate(cpu).and_then(|rate| Some((rate, rate.counters.get(slot)?)))
    else {
        counter::stop_slot(slot);
        return None;
    };
    if event.id.load(Ordering::Acquire) == 0 {
        counter::stop_slot(slot);
        return None;
    }
    let seq = rate.seq(now);
    rate.keep_ticking(cpu, now);
    if event.meter.count(seq) >= LIMITS.max_samples_per_tick() {
        rate.throttle(cpu, event.group.load(Ordering::Relaxed));
    }
    let frequency = event.frequency.load(Ordering::Relaxed);
    if frequency != 0 {
        let delta = now.saturating_sub(event.time_stamp.swap(now, Ordering::Relaxed));
        if delta > 0 && delta < 2 * TICK_NSEC {
            let count = counter::slot_last_period(cpu, slot);
            adjust(cpu, slot, frequency, delta, count);
        }
    }
    Some(event)
}

/// When the tick that comes at `now` was due, after one due at `last`: a whole
/// number of ticks later. So one that comes late, because the CPU had
/// interrupts masked, does not put off the next, which its timer has on time.
fn tick_due(last: u64, now: u64) -> u64 {
    let ticks = (now.saturating_sub(last) / TICK_NSEC).max(1);
    last.saturating_add(ticks.saturating_mul(TICK_NSEC))
}

/// `perf_event_task_tick` on this CPU, `cpu`, at `now`, with interrupts masked:
/// what was throttled goes on, and each event with a frequency gets the period
/// that its count of the last tick asks for. The timer's interrupt comes for
/// other timers too; only one a tick does this.
pub(super) fn tick(cpu: usize, now: u64) {
    let Some(rate) = cpu_rate(cpu) else {
        return;
    };
    let last = rate.tick_ns.load(Ordering::Relaxed);
    if now < last.saturating_add(TICK_NSEC - TICK_NSEC / 8) {
        return;
    }
    rate.tick_ns.store(tick_due(last, now), Ordering::Relaxed);
    rate.seq.fetch_add(1, Ordering::Relaxed);
    let throttled = rate.throttles.swap(0, Ordering::Relaxed) != 0;
    let holding = rate.holding.swap(false, Ordering::Relaxed);
    if !throttled && !holding && rate.frequencies.load(Ordering::Relaxed) == 0 {
        return;
    }
    counter::in_interrupt(|| {
        let control = counter::disable_all();
        if throttled {
            rate.unthrottle(cpu, None);
        }
        for (slot, event) in rate.counters.iter().enumerate() {
            let frequency = event.frequency.load(Ordering::Relaxed);
            if frequency == 0 || event.id.load(Ordering::Acquire) == 0 {
                continue;
            }
            #[cfg(target_arch = "x86_64")]
            let held = counter::hold_slot(slot);
            let count = counter::slot_count(cpu, slot);
            let delta = count.wrapping_sub(event.count_stamp.swap(count, Ordering::Relaxed)) as i64;
            if delta > 0 {
                adjust(cpu, slot, frequency, TICK_NSEC, delta as u64);
            }
            #[cfg(target_arch = "x86_64")]
            if held {
                counter::start_slot(slot);
            }
        }
        counter::enable_all(control);
    });
    if holding && !hold::release(cpu) {
        note_held(cpu);
    }
    if throttled {
        queue_sample_drain(cpu);
    }
}

/// Throttle `group` on `cpu`, the running CPU, with interrupts masked.
#[cfg(feature = "kernel-test")]
pub(super) fn throttle_for_test(cpu: usize, group: u64) -> bool {
    ensure() && cpu_rate(cpu).is_some_and(|rate| rate.throttle(cpu, group))
}

/// [`tick`], whenever the last one was.
#[cfg(feature = "kernel-test")]
pub(super) fn tick_for_test(cpu: usize, now: u64) {
    if let Some(rate) = cpu_rate(cpu) {
        rate.tick_ns.store(0, Ordering::Relaxed);
    }
    tick(cpu, now);
}

/// What an event takes along from one counter to the next.
pub(super) struct EventRate {
    meter: Meter,
    time_stamp: AtomicU64,
    /// What the event counted since `freq_count_stamp`.
    counted: AtomicU64,
}

impl EventRate {
    pub(super) const fn new() -> Self {
        Self {
            meter: Meter::new(),
            time_stamp: AtomicU64::new(0),
            counted: AtomicU64::new(0),
        }
    }
}

/// `event` gets the counter `slot` of `cpu`, which does not count for it yet.
/// "Unthrottle events, since we scheduled we might have missed several ticks
/// already" (`event_sched_in`).
pub(super) fn attach(cpu: usize, slot: usize, event: &PerfEventFile) {
    let Some((rate, on)) = cpu_rate(cpu).and_then(|rate| Some((rate, rate.counters.get(slot)?)))
    else {
        return;
    };
    let kept = &event.rate;
    let group = event_group_id(event);
    let interrupts = kept.meter.interrupts.swap(0, Ordering::Relaxed);
    let throttled = interrupts == MAX_INTERRUPTS;
    on.meter
        .interrupts
        .store(if throttled { 0 } else { interrupts }, Ordering::Relaxed);
    on.meter
        .seq
        .store(kept.meter.seq.load(Ordering::Relaxed), Ordering::Relaxed);
    on.time_stamp
        .store(kept.time_stamp.load(Ordering::Relaxed), Ordering::Relaxed);
    on.count_stamp.store(
        counter::slot_count(cpu, slot).wrapping_sub(kept.counted.load(Ordering::Relaxed)),
        Ordering::Relaxed,
    );
    on.limit.store(
        event.refresh_limit.swap(0, Ordering::AcqRel),
        Ordering::Relaxed,
    );
    on.spent.store(false, Ordering::Relaxed);
    on.group.store(group, Ordering::Relaxed);
    let frequency = event.sample_frequency.load(Ordering::Acquire);
    let had_frequency = on.frequency.swap(frequency, Ordering::Relaxed) != 0;
    if frequency != 0 && !had_frequency {
        rate.frequencies.fetch_add(1, Ordering::Relaxed);
        rate.keep_ticking(cpu, narf_time::local_clock());
    }
    on.id.store(event.id, Ordering::Release);
    if throttled && group == event.id {
        stage_throttle_record(cpu, group, PERF_RECORD_UNTHROTTLE);
        queue_sample_drain(cpu);
    }
}

/// `event` gives the counter `slot` of `cpu` back. The counter stands still, and
/// its count is still there.
pub(super) fn detach(cpu: usize, slot: usize, event: &PerfEventFile) {
    let Some((rate, on)) = cpu_rate(cpu).and_then(|rate| Some((rate, rate.counters.get(slot)?)))
    else {
        return;
    };
    if on
        .id
        .compare_exchange(event.id, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let kept = &event.rate;
    kept.meter.interrupts.store(
        on.meter.interrupts.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    kept.meter
        .seq
        .store(on.meter.seq.load(Ordering::Relaxed), Ordering::Relaxed);
    kept.time_stamp
        .store(on.time_stamp.load(Ordering::Relaxed), Ordering::Relaxed);
    kept.counted.store(
        counter::slot_count(cpu, slot).wrapping_sub(on.count_stamp.load(Ordering::Relaxed)),
        Ordering::Relaxed,
    );
    event
        .refresh_limit
        .fetch_add(on.limit.swap(0, Ordering::AcqRel), Ordering::AcqRel);
    if on.frequency.swap(0, Ordering::Relaxed) != 0 {
        rate.frequencies.fetch_sub(1, Ordering::Relaxed);
    }
    if on.group.load(Ordering::Relaxed) == event.id {
        rate.forget_throttled(event.id);
    }
}

/// The budget of the event `id` while it has the counter `slot` of `cpu`.
pub(super) fn budget(cpu: usize, slot: usize, id: u64) -> Option<&'static AtomicU32> {
    let on = cpu_rate(cpu)?.counters.get(slot)?;
    (on.id.load(Ordering::Acquire) == id).then_some(&on.limit)
}

/// There was no room to stage a sample of the counters `spent` of this CPU,
/// `cpu`, whose budgets ended with it. The sample is what has the drain disable
/// the event, so the next overflow is the last instead. For the overflow
/// handler.
pub(super) fn defer_budget_end(cpu: usize, spent: u32) {
    let Some(rate) = cpu_rate(cpu) else {
        return;
    };
    for (slot, event) in rate.counters.iter().enumerate() {
        if spent & (1 << slot) == 0 {
            continue;
        }
        event.limit.fetch_add(1, Ordering::AcqRel);
        event.spent.store(false, Ordering::Relaxed);
        if event.meter.interrupts.load(Ordering::Relaxed) != MAX_INTERRUPTS {
            counter::start_slot(slot);
        }
    }
}

/// An event on `cpu`, the running CPU, is stopped, for the next [`tick`] to have
/// it go on.
pub(super) fn note_held(cpu: usize) {
    if let Some(rate) = cpu_rate(cpu) {
        rate.holding.store(true, Ordering::Relaxed);
    }
}

/// Whether `group` is throttled on `cpu`, so that its software events do not
/// count there (`perf_swevent_stop`).
pub(super) fn group_throttled(cpu: usize, group: u64) -> bool {
    cpu_rate(cpu)
        .is_some_and(|rate| rate.throttles.load(Ordering::Relaxed) != 0 && rate.is_throttled(group))
}

/// A new `PERF_EVENT_IOC_PERIOD` value for the event `id`: a frequency, or 0
/// with a period.
struct PeriodChange {
    id: u64,
    frequency: u64,
    period: u64,
}

/// `__perf_event_period` of the event `id` on `cpu`, if it has a counter there:
/// the counter starts a whole period, and a throttled group goes on. Waits for
/// that CPU.
pub(super) fn change_period(cpu: usize, id: u64, frequency: u64, period: u64) {
    let change = PeriodChange {
        id,
        frequency,
        period,
    };
    let changed = narf_lib::smp_call::call_on_cpu(
        cpu as u32,
        change_period_here,
        core::ptr::from_ref(&change) as u64,
    );
    // An unthrottle is staged there; only here is the drain's waker safe.
    if changed == Ok(1) {
        queue_sample_drain(cpu);
    }
}

/// [`change_period`] on the counter's own CPU. Takes no lock.
fn change_period_here(change: u64) -> u64 {
    // SAFETY: `change_period` keeps the value until `call_on_cpu` returns, and
    // a call that it gives up is never made.
    let change = unsafe { &*(change as *const PeriodChange) };
    let cpu = narf_lib::percpu::current_cpu();
    let Some(rate) = cpu_rate(cpu) else {
        return 0;
    };
    let mut unthrottled = false;
    for (slot, event) in rate.counters.iter().enumerate() {
        if event.id.load(Ordering::Acquire) != change.id {
            continue;
        }
        let period = if change.frequency != 0 {
            event.frequency.store(change.frequency, Ordering::Relaxed);
            None
        } else {
            Some(change.period)
        };
        counter::in_interrupt(|| {
            let control = counter::disable_all();
            if !event.spent.load(Ordering::Relaxed) {
                counter::restart_slot(slot, period);
            }
            if event.meter.interrupts.load(Ordering::Relaxed) == MAX_INTERRUPTS {
                rate.unthrottle(cpu, Some(event.group.load(Ordering::Relaxed)));
                unthrottled = true;
            }
            counter::enable_all(control);
        });
    }
    u64::from(unthrottled)
}

/// What [`overflow`] keeps for a counter, for a software clock on one CPU.
pub(super) struct ClockMeter {
    /// The id of the group's leader.
    pub(super) group: u64,
    meter: Meter,
    /// `event->event_limit` while the clock runs here.
    pub(super) limit: AtomicU32,
}

/// What an expired software clock does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ClockOverflow {
    /// Take a sample, and whether the budget ended with it.
    pub(super) sample: Option<bool>,
    /// The group is throttled: how long the clock stands still, until the next
    /// tick.
    pub(super) held_ns: Option<u64>,
}

impl ClockMeter {
    pub(super) const fn new(group: u64) -> Self {
        Self {
            group,
            meter: Meter::new(),
            limit: AtomicU32::new(0),
        }
    }

    /// `perf_event_overflow` for a clock that expired at `now` on this CPU,
    /// `cpu`, in its timer's interrupt. `excluded`: no overflow, because the
    /// event leaves out what the CPU was doing. `goes_on` is asked last, as in
    /// [`overflow`].
    pub(super) fn overflow(
        &self,
        cpu: usize,
        now: u64,
        excluded: bool,
        goes_on: impl FnOnce() -> bool,
    ) -> ClockOverflow {
        let Some(rate) = cpu_rate(cpu) else {
            return ClockOverflow {
                sample: None,
                held_ns: None,
            };
        };
        // An idle CPU has no tick to end a throttle.
        if rate.tick_overdue(now) {
            tick(cpu, now);
        }
        let to_tick = (rate
            .tick_ns
            .load(Ordering::Relaxed)
            .saturating_add(TICK_NSEC))
        .saturating_sub(now);
        if rate.is_throttled(self.group) {
            return ClockOverflow {
                sample: None,
                held_ns: Some(to_tick),
            };
        }
        if excluded {
            return ClockOverflow {
                sample: None,
                held_ns: None,
            };
        }
        let seq = rate.seq(now);
        rate.keep_ticking(cpu, now);
        let max = LIMITS.max_samples_per_tick();
        let interrupts = self.meter.count(seq);
        let mut held_ns = None;
        if interrupts >= max {
            let noted = counter::in_interrupt(|| rate.throttle(cpu, self.group));
            held_ns = Some(to_tick);
            if !noted && interrupts > max {
                return ClockOverflow {
                    sample: None,
                    held_ns,
                };
            }
        }
        ClockOverflow {
            sample: goes_on().then(|| take_from_budget(&self.limit)),
            held_ns,
        }
    }

    /// The clock leaves `cpu`. Whether it leads a group that is throttled
    /// there.
    pub(super) fn leave(&self, cpu: usize, id: u64) -> bool {
        self.group == id && cpu_rate(cpu).is_some_and(|rate| rate.forget_throttled(id))
    }
}

/// The leader `id` of a throttled group runs again on `cpu`.
pub(super) fn unthrottled_by_start(cpu: usize, id: u64) {
    stage_throttle_record(cpu, id, PERF_RECORD_UNTHROTTLE);
    queue_sample_drain(cpu);
}

/// `hwc->period_left`, `last_period` and the frequency stamps of a tracepoint
/// event, which overflows by the count of its hits (`perf_swevent_event`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TraceMeter {
    /// `hwc->sample_period`.
    period: u64,
    last_period: u64,
    left: i64,
    frequency: u64,
    /// `freq_time_stamp`.
    time_stamp: u64,
    /// The tick of the last hit, and what was counted in it.
    tick: u64,
    hits: u64,
    /// `hwc->interrupts`: the overflows in the tick `overflow_tick`.
    overflows: u64,
    overflow_tick: u64,
    /// `hwc->interrupts == MAX_INTERRUPTS`.
    throttled: bool,
}

impl TraceMeter {
    /// `perf_event_alloc` and `perf_swevent_add` for an event with this
    /// `sample_period`, or with a frequency.
    pub(super) const fn new(period: u64, frequency: u64) -> Self {
        let period = if frequency != 0 { 1 } else { period };
        Self {
            period,
            last_period: period,
            left: (period as i64).wrapping_neg(),
            frequency,
            time_stamp: 0,
            tick: 0,
            hits: 0,
            overflows: 0,
            overflow_tick: 0,
            throttled: false,
        }
    }

    /// `__perf_event_period`.
    pub(super) fn set(&mut self, value: u64) {
        if self.frequency != 0 {
            self.frequency = value;
        } else {
            self.period = value;
        }
        self.left = 0;
    }

    /// `perf_swevent_set_period`: how many periods are over.
    fn set_period(&mut self) -> u64 {
        let period = self.last_period.max(1);
        self.last_period = self.period;
        if self.left < 0 {
            return 0;
        }
        let over = (period + self.left as u64) / period;
        self.left = self.left.wrapping_sub(over.wrapping_mul(period) as i64);
        over
    }

    /// `perf_swevent_event` for a hit at `now` that counts `nr`. `every`: the
    /// event samples its period and has no frequency, and so samples each hit
    /// with the period `nr`. Returns how many samples the hit makes and the
    /// period they have.
    pub(super) fn hit(&mut self, now: u64, nr: u64, every: bool) -> (u64, u64) {
        if self.period == 0 {
            return (0, 0);
        }
        self.tick(now, nr);
        if every && self.frequency == 0 {
            return (1, nr);
        }
        let reported = self.last_period;
        if nr == 1 && self.period == 1 && self.frequency == 0 {
            return (1, reported);
        }
        self.left = self.left.wrapping_add_unsigned(nr);
        if self.left < 0 {
            return (0, reported);
        }
        let over = self.set_period();
        if over != 0 && self.frequency != 0 {
            let delta = now.saturating_sub(core::mem::replace(&mut self.time_stamp, now));
            if delta > 0 && delta < 2 * TICK_NSEC {
                self.adjust(delta, self.last_period);
            }
        }
        (over, reported)
    }

    /// `perf_adjust_freq_unthr_events`: whether the event is still throttled at
    /// `now`, and whether it has just stopped being so.
    pub(super) fn throttled(&mut self, now: u64) -> (bool, bool) {
        let over = self.throttled && now / TICK_NSEC != self.overflow_tick;
        if over {
            self.throttled = false;
        }
        (self.throttled, over)
    }

    /// `perf_swevent_overflow` and `__perf_event_account_interrupt`: how many of
    /// a hit's `over` overflows make a sample, with no more than `max` in a
    /// tick, and whether that throttles the event. The first of a hit is never
    /// held back.
    pub(super) fn admit(&mut self, now: u64, over: u64, max: u64) -> (u64, bool) {
        if over == 0 {
            return (0, false);
        }
        let tick = now / TICK_NSEC;
        if tick != self.overflow_tick {
            self.overflow_tick = tick;
            self.overflows = 0;
        }
        let last = max.saturating_sub(self.overflows).max(2);
        let samples = over.min(last);
        self.overflows = self.overflows.saturating_add(samples);
        self.throttled = over >= last;
        (samples, self.throttled)
    }

    /// `perf_adjust_freq_unthr_events`, once the first hit of a new tick shows
    /// how many the last one with any had.
    fn tick(&mut self, now: u64, nr: u64) {
        if self.frequency == 0 {
            return;
        }
        let tick = now / TICK_NSEC;
        if tick != self.tick {
            self.tick = tick;
            let hits = core::mem::take(&mut self.hits);
            if hits != 0 {
                self.adjust(TICK_NSEC, hits);
            }
        }
        self.hits = self.hits.saturating_add(nr);
    }

    fn adjust(&mut self, nsec: u64, count: u64) {
        self.period = adjusted_period(self.period, self.frequency, nsec, count);
    }
}

/// An event that samples 4000 times a second and counts at a steady rate ends
/// up at the period for that, from the period 1 it starts with, and a gap
/// without overflows does not move it.
fn smoke_perf_frequency_settles_at_linux_period() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if calculate_period(4_000, 250_000, 750_000) != 750_000
        || calculate_period(1_000, 1_000_000, 0) != 0
        || calculate_period(1, 1, u64::MAX) != u64::MAX
        || calculate_period(4_000, 0, 7) != 7_000_000_000
    {
        return TestResult::Fail("wrong period for a frequency");
    }
    // An eighth of the difference, rounded away from the old period.
    if adjusted_period(100, 1_000, 1_000_000, 180) != 110
        || adjusted_period(100, 1_000, 1_000_000, 101) != 101
        || adjusted_period(100, 1_000, 1_000_000, 99) != 99
        || adjusted_period(1, 1_000, 1_000_000, 0) != 1
        || adjusted_period(1_000, 1_000, 1_000_000, 0) != 875
        || adjusted_period(u64::MAX >> 1, 1, 1, u64::MAX) != u64::MAX >> 1
    {
        return TestResult::Fail("wrong step towards the period for a frequency");
    }
    // 3 GHz, and 2 us that each overflow costs.
    let mut period = 1u64;
    for _ in 0..200 {
        let nsec = 2_000 + period / 3;
        period = adjusted_period(period, 4_000, nsec, period + 6_000);
    }
    if !(700_000..=800_000).contains(&period) {
        return TestResult::Fail("the period did not settle where the frequency asks");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_sample_rate",
    smoke_perf_frequency_settles_at_linux_period
);

/// `__perf_event_account_interrupt` counts by the tick, and a late tick does
/// not add two ticks' overflows up.
fn smoke_perf_interrupts_count_by_the_tick() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let meter = Meter::new();
    if meter.count(7) != 1 || meter.count(7) != 2 || meter.count(8) != 1 || meter.count(8) != 2 {
        return TestResult::Fail("wrong number of overflows in a tick");
    }
    meter.interrupts.store(MAX_INTERRUPTS, Ordering::Relaxed);
    if meter.count(8) != MAX_INTERRUPTS || meter.count(9) != 1 {
        return TestResult::Fail("a throttled event counted wrongly");
    }
    // A little early, on time, late, and later than the ticks that followed.
    let last = 10 * TICK_NSEC;
    for (after, due) in [
        (TICK_NSEC - TICK_NSEC / 8, TICK_NSEC),
        (TICK_NSEC, TICK_NSEC),
        (2 * TICK_NSEC - 1, TICK_NSEC),
        (5 * TICK_NSEC + 1, 5 * TICK_NSEC),
    ] {
        if tick_due(last, last + after) != last + due {
            return TestResult::Fail("a late tick puts off the ticks after it");
        }
    }
    let limit = AtomicU32::new(2);
    if take_from_budget(&limit) || !take_from_budget(&limit) || take_from_budget(&limit) {
        return TestResult::Fail("a refresh budget did not end with its last overflow");
    }
    let window = AtomicU64::new(0);
    if nmi_is_ours(0, 1, &window)
        || !nmi_is_ours(1, 1_000, &window)
        || !nmi_is_ours(0, 100_001_000, &window)
        || nmi_is_ours(0, 100_001_001, &window)
    {
        return TestResult::Fail("wrong window for late NMIs");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_sample_rate",
    smoke_perf_interrupts_count_by_the_tick
);

/// `perf_swevent_event`: which hits of a tracepoint make a sample, and with
/// which period.
fn smoke_perf_trace_periods_match_linux() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let samples = |meter: &mut TraceMeter, hits: u64, every: bool| {
        (0..hits)
            .map(|hit| meter.hit(hit, 1, every).0)
            .fold(0, u64::wrapping_add)
    };
    if samples(&mut TraceMeter::new(0, 0), 10, false) != 0 {
        return TestResult::Fail("a counting tracepoint event sampled");
    }
    if samples(&mut TraceMeter::new(1, 0), 10, false) != 10 {
        return TestResult::Fail("a period of 1 did not sample every hit");
    }
    let mut third = TraceMeter::new(3, 0);
    if samples(&mut third, 2, false) != 0
        || third.hit(0, 1, false) != (1, 3)
        || samples(&mut third, 2, false) != 0
        || third.hit(0, 1, false) != (1, 3)
    {
        return TestResult::Fail("a period of 3 did not sample every third hit");
    }
    if TraceMeter::new(3, 0).hit(0, 1, true) != (1, 1)
        || TraceMeter::new(1, 0).hit(0, 70, true) != (1, 70)
    {
        return TestResult::Fail("an event that reports its period did not sample every hit");
    }
    // The first hit finds the whole period to go.
    if TraceMeter::new(10, 0).hit(0, 35, false) != (3, 10) {
        return TestResult::Fail("a hit that counts more did not end as many periods");
    }
    // A new period starts with an overflow, as `period_left` 0 has it.
    third.set(5);
    if third.hit(0, 1, false).0 == 0 || samples(&mut third, 100, false) != 20 {
        return TestResult::Fail("a new period of a tracepoint event did not take effect");
    }
    // 100 000 hits a second, 1000 samples a second wanted.
    let mut meter = TraceMeter::new(0, 1_000);
    for hit in 0..100_000u64 {
        let _ = meter.hit(hit * 10_000, 1, false);
    }
    if !(80..=120).contains(&meter.period) {
        return TestResult::Fail("a tracepoint event did not reach its frequency");
    }
    // At most 10 overflows in a tick, but the first of each hit.
    let mut meter = TraceMeter::new(1, 0);
    if meter.admit(0, 4, 10) != (4, false)
        || meter.admit(1, 1, 10) != (1, false)
        || meter.admit(2, 1_000, 10) != (5, true)
        || meter.throttled(3) != (true, false)
        || meter.throttled(TICK_NSEC) != (false, true)
        || meter.throttled(TICK_NSEC) != (false, false)
        || meter.admit(TICK_NSEC, 1, 1) != (1, false)
    {
        return TestResult::Fail("a tracepoint event was not throttled as in Linux");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_sample_rate",
    smoke_perf_trace_periods_match_linux
);
