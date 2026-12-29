// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pinned hrtimer sampling for Linux CPU/task clocks.
//!
//! Timer storage has a stable heap address until synchronous cancellation.
//! Callbacks retain no event pointer or Arc and never take the perf registry
//! lock: only the event ID crosses into the bounded deferred sample queue.

use super::*;
use narf_time::hrtimer::{self, ClockId, HrTimer, HrtimerMode, HrtimerRestart};

/// The shortest interval between two samples, in ns.
const MIN_PERIOD_NS: u64 = 10_000;

pub(super) fn is_clock(attr: &PerfEventAttr) -> bool {
    attr.type_ == PERF_TYPE_SOFTWARE
        && matches!(
            attr.config,
            PERF_COUNT_SW_CPU_CLOCK | PERF_COUNT_SW_TASK_CLOCK
        )
}

/// `hwc->sample_period` of a clock event: `perf_swevent_init_hrtimer` turns a
/// frequency into a period once, "since hrtimers have a fixed rate". The
/// period is what the attribute says; only the timer is kept at
/// [`MIN_PERIOD_NS`] or more.
pub(super) fn period(attr: &PerfEventAttr) -> u64 {
    if attr.flags & PERF_ATTR_FLAG_FREQ != 0 {
        1_000_000_000 / attr.sample_period_or_freq.max(1)
    } else {
        attr.sample_period_or_freq
    }
}

/// How far the timer goes from one sample to the next (`perf_swevent_hrtimer`:
/// "period = max_t(u64, 10000, event->hw.sample_period)").
const fn full_interval(sample_period: u64) -> u64 {
    if sample_period < MIN_PERIOD_NS {
        MIN_PERIOD_NS
    } else {
        sample_period
    }
}

/// How long the timer of an event that starts runs first
/// (`perf_swevent_start_hrtimer`): what was left of its interval, 10 us when
/// the interval was over already, and a whole one after a reset of the period
/// (`period_left` 0).
const fn first_interval(period_left: i64, sample_period: u64) -> u64 {
    if period_left > 0 {
        period_left as u64
    } else if period_left < 0 {
        MIN_PERIOD_NS
    } else {
        full_interval(sample_period)
    }
}

/// Whether a clock sample of a CPU in user mode (`user`) or in the kernel, with
/// the idle task current or not, is left out (`perf_exclude_event` and the
/// `exclude_idle` test of `perf_swevent_hrtimer`).
const fn excluded(flags: u64, user: bool, idle: bool) -> bool {
    let mode = if user {
        PERF_ATTR_FLAG_EXCLUDE_USER
    } else {
        PERF_ATTR_FLAG_EXCLUDE_KERNEL
    };
    flags & mode != 0 || (idle && flags & PERF_ATTR_FLAG_EXCLUDE_IDLE != 0)
}

#[repr(C)]
struct ClockTimer {
    timer: HrTimer,
    control: IrqSafeSpinLock<()>,
    event_id: u64,
    cpu: usize,
    /// `hwc->sample_period`.
    period: AtomicU64,
    /// `hwc->last_period`, which `PERF_SAMPLE_PERIOD` reports: the period the
    /// event was opened with. Nothing in a clock event changes it.
    last_period: u64,
    active: AtomicBool,
    task: AtomicU64,
    flags: u64,
    needs: Needs,
    /// `event->clock`.
    perf_clock: PerfClock,
    /// The overflows of the tick and, while the clock runs here, what is left
    /// of the event's `PERF_EVENT_IOC_REFRESH` budget.
    meter: rate::ClockMeter,
}

impl ClockTimer {
    /// Start the timer on its CPU for `interval` ns. The caller holds
    /// `control`, and the timer is not queued.
    fn arm(&self, interval: u64) {
        // SAFETY: the Vec that holds the timer has its final size, and its Drop
        // joins all callbacks. The control lock serializes start and stop.
        unsafe {
            hrtimer::hrtimer_start_on(
                &self.timer,
                self.cpu,
                interval,
                0,
                HrtimerMode::REL_PINNED.union(HrtimerMode::HARD),
            );
        }
    }
}

/// `perf_swevent_hrtimer`.
fn clock_expired(timer: &HrTimer) -> HrtimerRestart {
    // SAFETY: this callback is installed only on the first field of the
    // repr(C) ClockTimer. SoftwareClock::drop cancels before freeing storage.
    let clock = unsafe { &*(timer as *const HrTimer).cast::<ClockTimer>() };
    if !clock.active.load(Ordering::Acquire) {
        return HrtimerRestart::NoRestart;
    }
    let cpu = narf_lib::percpu::current_cpu();
    let current = current_task_id();
    let task = clock.task.load(Ordering::Acquire);
    let ip = narf_interrupts::interrupted_ip();
    let user = narf_interrupts::interrupted_user_state().is_some_and(|state| state.user);
    let mut interval = full_interval(clock.period.load(Ordering::Acquire));
    // A broadcast timer or executor-side expiry has no valid interrupted
    // context for a remote CPU. Never attribute its callback IP to the target.
    if cpu == clock.cpu && ip != 0 && (task == u64::MAX || task == current) {
        let overflow = clock.meter.overflow(
            cpu,
            narf_time::local_clock(),
            excluded(clock.flags, user, current == 0),
            || bpf::allows(clock.event_id, clock.last_period, None, 0),
        );
        if let Some(spent) = overflow.sample {
            let staged = capture_clock_sample(
                cpu,
                clock.event_id,
                clock.last_period,
                spent,
                clock.needs,
                clock.perf_clock,
            );
            queue_sample_drain(cpu);
            if spent && staged {
                // The drain disables the event.
                return HrtimerRestart::NoRestart;
            }
            if spent {
                // With no room for the sample nothing would: the next one is
                // the last.
                clock.meter.limit.fetch_add(1, Ordering::AcqRel);
            }
        }
        if let Some(held) = overflow.held_ns {
            // A throttled clock starts a whole interval at the tick
            // (`perf_event_unthrottle` -> `perf_swevent_start_hrtimer`).
            interval = interval.saturating_add(held);
        }
    }
    timer.forward(narf_time::monotonic_ns(), interval);
    if clock.active.load(Ordering::Acquire) {
        HrtimerRestart::Restart
    } else {
        HrtimerRestart::NoRestart
    }
}

pub(super) struct SoftwareClock {
    enabled: AtomicBool,
    // Never resized after construction: intrusive hrtimer nodes cannot move.
    // A CPU id past its end exists only when a test fakes one online later;
    // the clock does not run there (as `sched::CpuVec`).
    timers: Vec<ClockTimer>,
    /// The period of the event, and the first interval of a task that inherits
    /// it.
    period: AtomicU64,
    // `hwc->period_left` of each task the event is on. Allocated at open/fork,
    // never by a switch or IRQ. It follows the task across CPU migration,
    // independently of descendants.
    remaining: IrqSafeSpinLock<TcbChunks<(u64, i64)>>,
    event_id: u64,
    /// `event->event_limit` while no timer of the event runs.
    limit: AtomicU32,
    /// The clock leads a group that was throttled when it stopped.
    throttled: AtomicBool,
}

impl SoftwareClock {
    /// The heap memory of a clock on a machine with `cpus` CPU ids.
    pub(super) const fn footprint(cpus: usize) -> usize {
        cpus * core::mem::size_of::<ClockTimer>()
    }

    /// A clock with a timer for each CPU id below `cpus`
    /// (`narf_lib::smp::cpu_id_bound()`, every CPU the firmware reported), for
    /// the event `id` in the group that the event `group` leads. `None` when
    /// there is no memory for it.
    pub(super) fn try_new(
        id: u64,
        group: u64,
        target: u64,
        attr: &PerfEventAttr,
        cpus: usize,
    ) -> Option<Self> {
        let period = period(attr);
        let needs = Needs::of(attr);
        // perf_event_open checked the clock before the event got here.
        let perf_clock = PerfClock::for_event(attr).unwrap_or(PerfClock::Local);
        let mut timers = Vec::new();
        timers.try_reserve_exact(cpus).ok()?;
        for cpu in 0..cpus {
            // Named-CPU starts require an existing base. Prepare it here,
            // where allocation is permitted, including CPUs a task may later
            // migrate to after hotplug; never allocate from a switch or IRQ.
            hrtimer::hrtimers_prepare_cpu(cpu);
            timers.push(ClockTimer {
                timer: HrTimer::new(clock_expired, ClockId::Monotonic, HrtimerMode::REL_HARD),
                control: IrqSafeSpinLock::new(()),
                event_id: id,
                cpu,
                period: AtomicU64::new(period),
                last_period: period,
                active: AtomicBool::new(false),
                task: AtomicU64::new(u64::MAX),
                flags: attr.flags,
                needs,
                perf_clock,
                meter: rate::ClockMeter::new(group),
            });
        }
        Some(Self {
            enabled: AtomicBool::new(false),
            timers,
            period: AtomicU64::new(period),
            remaining: IrqSafeSpinLock::new(TcbChunks::from_iter([(target, period as i64)])),
            event_id: id,
            limit: AtomicU32::new(0),
            throttled: AtomicBool::new(false),
        })
    }

    pub(super) fn inherit(&self, task: u64) {
        let mut remaining = self.remaining.lock();
        if !remaining.iter().any(|entry| entry.0 == task) {
            remaining.push((task, self.period.load(Ordering::Acquire) as i64));
        }
    }

    pub(super) fn retire(&self, task: u64) {
        for (cpu, clock) in self.timers.iter().enumerate() {
            if clock.task.load(Ordering::Acquire) == task {
                self.stop(cpu);
            }
        }
        self.remaining.lock().retain(|entry| entry.0 != task);
    }

    /// `to` goes on with what is left of the interval of `from`, which is not
    /// running.
    pub(super) fn transfer(&self, from: u64, to: u64) {
        let mut remaining = self.remaining.lock();
        remaining.retain(|entry| entry.0 != to);
        if let Some(entry) = remaining.iter_mut().find(|entry| entry.0 == from) {
            entry.0 = to;
        }
    }

    pub(super) fn start(&self, cpu: usize, task: u64) {
        let Some(clock) = self.timers.get(cpu) else {
            return;
        };
        let _control = clock.control.lock();
        // Disable publishes false before taking any control lock. A switch-in
        // which checked the event before that publication cannot restart a
        // timer after disable has already visited this CPU.
        if !self.enabled.load(Ordering::Acquire) || clock.active.load(Ordering::Acquire) {
            return;
        }
        // A remote disable may have met a running callback. Join it before
        // changing expiry; the callback never takes control or registry locks.
        hrtimer::hrtimer_cancel(&clock.timer);
        let mut remaining = self.remaining.lock();
        let Some((_, left)) = remaining.iter_mut().find(|entry| entry.0 == task) else {
            return;
        };
        let interval = first_interval(core::mem::take(left), clock.period.load(Ordering::Acquire));
        clock.task.store(task, Ordering::Relaxed);
        let limit = self.limit.swap(0, Ordering::AcqRel);
        clock.meter.limit.fetch_add(limit, Ordering::AcqRel);
        if self.throttled.swap(false, Ordering::AcqRel) {
            rate::unthrottled_by_start(cpu, self.event_id);
        }
        clock.active.store(true, Ordering::Release);
        clock.arm(interval);
    }

    pub(super) fn stop(&self, cpu: usize) {
        let Some(clock) = self.timers.get(cpu) else {
            return;
        };
        let _control = clock.control.lock();
        if !clock.active.swap(false, Ordering::AcqRel) {
            return;
        }
        // `perf_swevent_cancel_hrtimer`: less than nothing is left when the
        // timer is late.
        let now = narf_time::monotonic_ns() as i64;
        let left = (clock.timer.expires() as i64).wrapping_sub(now);
        hrtimer::hrtimer_cancel(&clock.timer);
        let limit = clock.meter.limit.swap(0, Ordering::AcqRel);
        self.limit.fetch_add(limit, Ordering::AcqRel);
        if clock.meter.leave(cpu, self.event_id) {
            self.throttled.store(true, Ordering::Release);
        }
        let task = clock.task.load(Ordering::Acquire);
        if let Some(entry) = self
            .remaining
            .lock()
            .iter_mut()
            .find(|entry| entry.0 == task)
        {
            entry.1 = left;
        }
    }

    pub(super) fn stop_all(&self) {
        for cpu in 0..self.timers.len() {
            self.stop(cpu);
        }
    }

    pub(super) fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }

    pub(super) fn disable(&self) {
        self.enabled.store(false, Ordering::Release);
        self.stop_all();
    }

    /// `__perf_event_period`: where the event runs, it stops, forgets what was
    /// left of its interval, and starts again with a whole one of `period`.
    pub(super) fn set_period(&self, period: u64) {
        self.period.store(period, Ordering::Release);
        for clock in &self.timers {
            let _control = clock.control.lock();
            clock.period.store(period, Ordering::Release);
            if clock.active.load(Ordering::Acquire) {
                hrtimer::hrtimer_cancel(&clock.timer);
                clock.arm(first_interval(0, period));
            }
        }
        for (_, left) in self.remaining.lock().iter_mut() {
            *left = 0;
        }
    }

    /// `event->event_limit`: with the timer that runs, or here. An event with a
    /// budget is not inherited, so at most one runs.
    pub(super) fn with_limit<T>(&self, f: impl FnOnce(&AtomicU32) -> T) -> T {
        for clock in &self.timers {
            let _control = clock.control.lock();
            if clock.active.load(Ordering::Acquire) {
                return f(&clock.meter.limit);
            }
        }
        f(&self.limit)
    }

    /// What is left of the interval that runs on `cpu`, in ns.
    #[cfg(feature = "kernel-test")]
    pub(super) fn left_for_test(&self, cpu: usize) -> Option<u64> {
        let clock = self.timers.get(cpu)?;
        let active = clock.active.load(Ordering::Acquire);
        active.then(|| hrtimer::hrtimer_get_remaining(&clock.timer))
    }

    #[cfg(feature = "kernel-test")]
    pub(super) fn expire_for_test(&self, cpu: usize) {
        let Some(clock) = self.timers.get(cpu) else {
            return;
        };
        let _control = clock.control.lock();
        hrtimer::hrtimer_cancel(&clock.timer);
        if clock.active.load(Ordering::Acquire) {
            // SAFETY: same stable storage and control exclusion as start.
            unsafe {
                hrtimer::hrtimer_start_on(
                    &clock.timer,
                    cpu,
                    0,
                    0,
                    HrtimerMode::ABS_PINNED.union(HrtimerMode::HARD),
                );
            }
        }
    }
}

impl Drop for SoftwareClock {
    fn drop(&mut self) {
        self.disable();
        for clock in &self.timers {
            // Also join callbacks which observed active=false during disable.
            hrtimer::hrtimer_cancel(&clock.timer);
        }
    }
}

/// The intervals and the exclusion tests of `perf_swevent_start_hrtimer`,
/// `perf_swevent_hrtimer` and `perf_swevent_init_hrtimer`.
fn smoke_perf_clock_intervals_match_linux() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let attr = |flags: u64, value: u64| PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        config: PERF_COUNT_SW_CPU_CLOCK,
        sample_period_or_freq: value,
        flags,
        ..PerfEventAttr::default()
    };
    if period(&attr(0, 1)) != 1
        || period(&attr(0, 1_000_000)) != 1_000_000
        || period(&attr(PERF_ATTR_FLAG_FREQ, 4000)) != 250_000
        || period(&attr(PERF_ATTR_FLAG_FREQ, 99)) != 1_000_000_000 / 99
    {
        return TestResult::Fail("wrong sample period of a clock event");
    }
    if full_interval(1) != 10_000 || full_interval(10_001) != 10_001 {
        return TestResult::Fail("wrong interval between two samples");
    }
    if first_interval(500, 1) != 500
        || first_interval(-1, 1_000_000) != 10_000
        || first_interval(0, 1_000_000) != 1_000_000
        || first_interval(0, 1) != 10_000
    {
        return TestResult::Fail("wrong first interval of a clock that starts");
    }
    let (user, kernel, idle) = (
        PERF_ATTR_FLAG_EXCLUDE_USER,
        PERF_ATTR_FLAG_EXCLUDE_KERNEL,
        PERF_ATTR_FLAG_EXCLUDE_IDLE,
    );
    if excluded(0, true, false)
        || excluded(0, false, true)
        || !excluded(user, true, false)
        || excluded(user, false, false)
        || !excluded(kernel, false, false)
        || excluded(kernel, true, false)
        || !excluded(idle, false, true)
        || excluded(idle, false, false)
    {
        return TestResult::Fail("wrong samples of a clock event left out");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_software_clock",
    smoke_perf_clock_intervals_match_linux
);
