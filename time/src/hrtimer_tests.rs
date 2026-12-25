// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the per-CPU hrtimer bases (`time/hrtimer`).
//!
//! They run against the live per-CPU bases of the test CPU, alongside the
//! system's own timers, so they assert only on timers they own.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hrtimer::{
    self, hrtimer_cancel, hrtimer_start_on, hrtimer_start_range_ns, ClockId, HrTimer, HrtimerMode,
    HrtimerRestart, SleepHandle,
};

/// A timer with a fire counter (`container_of` via `repr(C)`).
#[repr(C)]
struct Counted {
    timer: HrTimer,
    fired: AtomicUsize,
    /// Order stamp of the last fire.
    order: AtomicU64,
    /// Remaining restarts for the periodic test.
    restarts: AtomicUsize,
    interval: u64,
}

static ORDER: AtomicU64 = AtomicU64::new(0);

fn counted_fn(t: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `Counted` timers use this callback; `timer` is the first
    // field of the repr(C) struct.
    let c = unsafe { &*(t as *const HrTimer as *const Counted) };
    c.fired.fetch_add(1, Ordering::AcqRel);
    c.order
        .store(ORDER.fetch_add(1, Ordering::AcqRel), Ordering::Release);
    if c.restarts.load(Ordering::Acquire) > 0 {
        c.restarts.fetch_sub(1, Ordering::AcqRel);
        t.forward(crate::monotonic_ns(), c.interval);
        return HrtimerRestart::Restart;
    }
    HrtimerRestart::NoRestart
}

fn counted(mode: HrtimerMode) -> Box<Counted> {
    Box::new(Counted {
        timer: HrTimer::new(counted_fn, ClockId::Monotonic, mode),
        fired: AtomicUsize::new(0),
        order: AtomicU64::new(0),
        restarts: AtomicUsize::new(0),
        interval: 0,
    })
}

fn me() -> usize {
    narf_lib::percpu::current_cpu()
}

/// Expire this CPU's due timers until `done` or a 200 ms budget passes.
fn expire_until(mut done: impl FnMut() -> bool) -> bool {
    let end = crate::monotonic_ns() + 200_000_000;
    while crate::monotonic_ns() < end {
        hrtimer::hrtimer_run_softirq();
        if done() {
            return true;
        }
        core::hint::spin_loop();
    }
    done()
}

/// Thousands of timers in one clock base, many with the same expiry: no
/// capacity limit, each fires exactly once, in expiry order (FIFO on ties).
fn smoke_hrtimer_many_timers_one_base_fire_once_in_order() -> TestResult {
    const N: usize = 4096;
    let now = crate::monotonic_ns();
    let timers: Vec<Box<Counted>> = (0..N).map(|_| counted(HrtimerMode::ABS_HARD)).collect();
    narf_lib::sync::without_interrupts(|| {
        for (i, t) in timers.iter().enumerate() {
            // 64 distinct expiries, all just in the past, in reverse order.
            let exp = now - 1_000 - (i % 64) as u64;
            // SAFETY: the Box keeps the timer in place; cancelled below.
            unsafe { hrtimer_start_range_ns(&t.timer, exp, 0, HrtimerMode::ABS) };
        }
    });
    if hrtimer::__test_validate(me()).is_err() {
        return TestResult::Fail("timer queue invariants broken after bulk enqueue");
    }
    let ok = expire_until(|| timers.iter().all(|t| t.fired.load(Ordering::Acquire) >= 1));
    for t in &timers {
        hrtimer_cancel(&t.timer);
    }
    if !ok || timers.iter().any(|t| t.fired.load(Ordering::Acquire) != 1) {
        return TestResult::Fail("a queued timer did not fire exactly once");
    }
    // Earlier expiry fires first; equal expiry fires in enqueue order.
    let mut by_exp: Vec<(u64, usize, u64)> = timers
        .iter()
        .enumerate()
        .map(|(i, t)| {
            (
                now - 1_000 - (i % 64) as u64,
                i,
                t.order.load(Ordering::Acquire),
            )
        })
        .collect();
    by_exp.sort_unstable_by_key(|e| (e.0, e.1));
    if by_exp.windows(2).any(|w| w[0].2 > w[1].2) {
        return TestResult::Fail("timers fired out of expiry/enqueue order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "time/hrtimer",
    smoke_hrtimer_many_timers_one_base_fire_once_in_order
);

/// `hrtimer_active` through the life of a timer that restarts itself: active
/// from the start on, in the callback too, where it is not queued, and between
/// two expiries. Not any more after the last one, or after a cancel.
fn smoke_hrtimer_is_active_while_it_restarts() -> TestResult {
    #[repr(C)]
    struct Watched {
        timer: HrTimer,
        fired: AtomicUsize,
        inactive: AtomicUsize,
    }
    fn watch(t: &HrTimer) -> HrtimerRestart {
        // SAFETY: only `Watched` timers use this callback; `timer` is the first
        // field of the repr(C) struct.
        let w = unsafe { &*(t as *const HrTimer as *const Watched) };
        if t.is_queued() || !t.callback_running() || !t.is_active() {
            w.inactive.fetch_add(1, Ordering::AcqRel);
        }
        if w.fired.fetch_add(1, Ordering::AcqRel) + 1 == 3 {
            return HrtimerRestart::NoRestart;
        }
        t.forward(crate::monotonic_ns(), 100_000);
        HrtimerRestart::Restart
    }
    for mode in [HrtimerMode::ABS_HARD, HrtimerMode::ABS_SOFT] {
        let w = Box::new(Watched {
            timer: HrTimer::new(watch, ClockId::Monotonic, mode),
            fired: AtomicUsize::new(0),
            inactive: AtomicUsize::new(0),
        });
        let unused = !w.timer.is_active();
        let at = crate::monotonic_ns() + 1_000;
        // SAFETY: the Box stays put; cancelled below.
        unsafe { hrtimer_start_range_ns(&w.timer, at, 0, HrtimerMode::ABS) };
        // Read before the count, which the last callback raises first.
        let mut gap = false;
        let done = expire_until(|| {
            let active = w.timer.is_active();
            let fired = w.fired.load(Ordering::Acquire);
            gap |= !active && fired < 3;
            fired == 3 && !w.timer.is_active()
        });
        hrtimer_cancel(&w.timer);
        let inactive = w.inactive.load(Ordering::Acquire);
        let far = crate::monotonic_ns() + 3_600_000_000_000;
        // SAFETY: as above.
        unsafe { hrtimer_start_range_ns(&w.timer, far, 0, HrtimerMode::ABS) };
        let queued = w.timer.is_active();
        let cancelled = hrtimer_cancel(&w.timer) && !w.timer.is_active();
        if !unused || !done || !queued || !cancelled {
            return TestResult::Fail("a timer is active only while it is in use");
        }
        if gap || inactive != 0 {
            return TestResult::Fail("a restarting timer looked inactive");
        }
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_is_active_while_it_restarts);

/// Cancel unlinks a pending timer (it never fires), restart moves the
/// expiry, and cancel of a fired timer is a no-op.
fn smoke_hrtimer_cancel_and_restart() -> TestResult {
    let a = counted(HrtimerMode::ABS_HARD);
    let b = counted(HrtimerMode::ABS_HARD);
    let now = crate::monotonic_ns();
    // SAFETY: Boxes stay put; cancelled before drop.
    unsafe {
        hrtimer_start_range_ns(&a.timer, now + 10_000_000_000, 0, HrtimerMode::ABS);
        hrtimer_start_range_ns(&b.timer, now + 10_000_000_000, 0, HrtimerMode::ABS);
    }
    if !a.timer.is_queued() || hrtimer::hrtimer_try_to_cancel(&a.timer) != 1 || a.timer.is_queued()
    {
        hrtimer_cancel(&b.timer);
        return TestResult::Fail("cancel did not unlink a pending timer");
    }
    // Restart b into the past: it fires; a never does.
    // SAFETY: as above.
    unsafe { hrtimer_start_range_ns(&b.timer, 0, 0, HrtimerMode::REL) };
    let fired = expire_until(|| b.fired.load(Ordering::Acquire) == 1);
    let cancel_after = hrtimer::hrtimer_try_to_cancel(&b.timer);
    hrtimer_cancel(&a.timer);
    if !fired || a.fired.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("restart or cancel changed which timer fired");
    }
    if cancel_after != 0 {
        return TestResult::Fail("cancel of a fired timer reported it pending");
    }
    if hrtimer::__test_validate(me()).is_err() {
        return TestResult::Fail("timer queue invariants broken");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_cancel_and_restart);

/// A callback that forwards and returns `Restart` is re-queued and fires
/// again (`hrtimer_forward` periodic shape).
fn smoke_hrtimer_restart_from_callback() -> TestResult {
    let mut t = counted(HrtimerMode::ABS_HARD);
    t.interval = 1_000_000;
    t.restarts.store(3, Ordering::Release);
    // SAFETY: the Box stays put; cancelled below.
    unsafe { hrtimer_start_range_ns(&t.timer, 0, 0, HrtimerMode::REL) };
    let ok = expire_until(|| t.fired.load(Ordering::Acquire) == 4);
    hrtimer_cancel(&t.timer);
    if !ok {
        return TestResult::Fail("a restarting timer did not fire four times");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_restart_from_callback);

/// The REALTIME base is ordered by realtime expiry and converted through the
/// wall offset; a soft-mode timer expires from the softirq-equivalent.
fn smoke_hrtimer_realtime_and_soft_bases() -> TestResult {
    let rt = Box::new(Counted {
        timer: HrTimer::new(counted_fn, ClockId::Realtime, HrtimerMode::ABS_SOFT),
        fired: AtomicUsize::new(0),
        order: AtomicU64::new(0),
        restarts: AtomicUsize::new(0),
        interval: 0,
    });
    let real_now = hrtimer::clock_now(ClockId::Realtime);
    // SAFETY: the Box stays put; cancelled below.
    unsafe { hrtimer_start_range_ns(&rt.timer, real_now + 2_000_000, 0, HrtimerMode::ABS) };
    let early = rt.fired.load(Ordering::Acquire);
    let ok = expire_until(|| rt.fired.load(Ordering::Acquire) == 1);
    hrtimer_cancel(&rt.timer);
    if early != 0 {
        return TestResult::Fail("a REALTIME timer fired before its expiry");
    }
    if !ok {
        return TestResult::Fail("a soft REALTIME timer never expired");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_realtime_and_soft_bases);

struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

/// A sleeper wakes its waker once; refreshing after expiry reports false so
/// the waiter re-arms; re-arming reuses the sleeper.
fn smoke_hrtimer_sleeper_wakes_and_rearms() -> TestResult {
    let c = Arc::new(CountWake(AtomicUsize::new(0)));
    let w: core::task::Waker = c.clone().into();
    let h = SleepHandle::arm(crate::monotonic_ns() + 1_000_000, 0, &w);
    if !h.refresh_waker(&w) {
        return TestResult::Fail("refresh of a pending sleeper failed");
    }
    if !expire_until(|| c.0.load(Ordering::Acquire) == 1) || !h.fired() {
        return TestResult::Fail("sleeper did not wake its waker");
    }
    if h.refresh_waker(&w) {
        return TestResult::Fail("refresh of a fired sleeper reported it pending");
    }
    h.start(crate::monotonic_ns(), 0, HrtimerMode::ABS, &w);
    if !expire_until(|| c.0.load(Ordering::Acquire) == 2) {
        return TestResult::Fail("re-armed sleeper did not wake");
    }
    drop(h);
    if Arc::strong_count(&c) != 2 {
        return TestResult::Fail("dropping the sleeper leaked or over-released its waker");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_sleeper_wakes_and_rearms);

/// A CPU going offline hands its timers to the caller's base
/// (`hrtimers_cpu_dying`); they then fire there. Uses an index that has
/// never been online as the dying CPU.
fn smoke_hrtimer_offline_moves_timers() -> TestResult {
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(dead) = (1..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !ever.contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    hrtimer::hrtimers_prepare_cpu(dead);
    let timers: Vec<Box<Counted>> = (0..64).map(|_| counted(HrtimerMode::ABS_HARD)).collect();
    let soon = crate::monotonic_ns() + 1_000_000;
    for t in &timers {
        // SAFETY: Boxes stay put; cancelled below.
        unsafe { hrtimer_start_on(&t.timer, dead, soon, 0, HrtimerMode::ABS) };
    }
    if hrtimer::nr_queued_on(dead) != 64 {
        for t in &timers {
            hrtimer_cancel(&t.timer);
        }
        return TestResult::Fail("timers did not queue on the named CPU's base");
    }
    let moved = hrtimer::hrtimers_cpu_dying(dead);
    let left = hrtimer::nr_queued_on(dead);
    let ok = expire_until(|| timers.iter().all(|t| t.fired.load(Ordering::Acquire) == 1));
    for t in &timers {
        hrtimer_cancel(&t.timer);
    }
    if moved != 64 || left != 0 {
        return TestResult::Fail("offline did not move every timer off the dying base");
    }
    if !ok {
        return TestResult::Fail("a migrated timer did not fire on its new base");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_offline_moves_timers);

/// `clock_was_set`: stepping the wall clock forward past a pending
/// CLOCK_REALTIME timer's expiry makes it due at once (its base offset moved),
/// while a MONOTONIC timer with the same distance stays pending.
fn smoke_hrtimer_clock_was_set_moves_realtime_timers() -> TestResult {
    let rt = Box::new(Counted {
        timer: HrTimer::new(counted_fn, ClockId::Realtime, HrtimerMode::ABS_HARD),
        fired: AtomicUsize::new(0),
        order: AtomicU64::new(0),
        restarts: AtomicUsize::new(0),
        interval: 0,
    });
    let mono = counted(HrtimerMode::ABS_HARD);
    const AHEAD: u64 = 10_000_000_000;
    let saved = crate::wall_offset_ns();
    // SAFETY: the Boxes stay put; cancelled below.
    unsafe {
        hrtimer_start_range_ns(
            &rt.timer,
            hrtimer::clock_now(ClockId::Realtime) + AHEAD,
            0,
            HrtimerMode::ABS,
        );
        hrtimer_start_range_ns(
            &mono.timer,
            crate::monotonic_ns() + AHEAD,
            0,
            HrtimerMode::ABS,
        );
    }
    // Step the wall clock 20 s forward (settimeofday): this calls
    // `clock_was_set`.
    crate::set_wall_offset_uncapped(saved.saturating_add(2 * AHEAD as i64));
    let fired = expire_until(|| rt.fired.load(Ordering::Acquire) == 1);
    let mono_pending = mono.timer.is_queued() && mono.fired.load(Ordering::Acquire) == 0;
    crate::set_wall_offset_uncapped(saved);
    hrtimer_cancel(&rt.timer);
    hrtimer_cancel(&mono.timer);
    if !fired {
        return TestResult::Fail("a wall-clock step past a REALTIME timer did not expire it");
    }
    if !mono_pending {
        return TestResult::Fail("a wall-clock step moved a MONOTONIC timer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "time/hrtimer",
    smoke_hrtimer_clock_was_set_moves_realtime_timers
);

/// Linux's MONOTONIC/BOOTTIME split across a suspend: while timekeeping is
/// suspended CLOCK_MONOTONIC stands still; on resume the time asleep is
/// injected into CLOCK_BOOTTIME (`offs_boot`) only. A BOOTTIME hrtimer
/// therefore comes due by the time slept, a MONOTONIC one with the same
/// distance does not, and monotonic time continues from where it stopped.
fn smoke_timekeeping_suspend_injects_boottime() -> TestResult {
    const SLEEP_NS: u64 = 20_000_000;
    const AHEAD: u64 = 30_000_000;
    let boot = Box::new(Counted {
        timer: HrTimer::new(counted_fn, ClockId::Boottime, HrtimerMode::ABS_HARD),
        fired: AtomicUsize::new(0),
        order: AtomicU64::new(0),
        restarts: AtomicUsize::new(0),
        interval: 0,
    });
    let mono = counted(HrtimerMode::ABS_HARD);
    let (m0, b0) = (crate::monotonic_ns(), crate::boottime_ns());
    // SAFETY: the Boxes stay put; cancelled below.
    unsafe {
        hrtimer_start_range_ns(&boot.timer, b0 + AHEAD, 0, HrtimerMode::ABS);
        hrtimer_start_range_ns(&mono.timer, m0 + AHEAD, 0, HrtimerMode::ABS);
    }
    crate::timekeeping_suspend();
    let frozen = crate::monotonic_ns();
    let t = crate::raw_cycles();
    while crate::raw_cycles().wrapping_sub(t) < crate::ns_to_cycles(SLEEP_NS) {
        core::hint::spin_loop();
    }
    let still = crate::monotonic_ns();
    let slept = crate::timekeeping_resume();
    let (m1, b1) = (crate::monotonic_ns(), crate::boottime_ns());
    let ok_order = expire_until(|| {
        boot.fired.load(Ordering::Acquire) == 1 && mono.fired.load(Ordering::Acquire) == 1
    }) && boot.order.load(Ordering::Acquire) < mono.order.load(Ordering::Acquire);
    hrtimer_cancel(&boot.timer);
    hrtimer_cancel(&mono.timer);
    if still != frozen {
        return TestResult::Fail("CLOCK_MONOTONIC advanced while timekeeping was suspended");
    }
    if slept < SLEEP_NS {
        return TestResult::Fail("resume injected less than the time asleep");
    }
    if m1.saturating_sub(m0) > 5_000_000 {
        return TestResult::Fail("CLOCK_MONOTONIC counted the time asleep");
    }
    let boot_gain = b1.saturating_sub(b0).saturating_sub(m1.saturating_sub(m0));
    if boot_gain.abs_diff(slept) > 1_000_000 {
        return TestResult::Fail("CLOCK_BOOTTIME did not gain exactly the time asleep");
    }
    if !ok_order {
        return TestResult::Fail("the BOOTTIME timer did not come due before the MONOTONIC one");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_timekeeping_suspend_injects_boottime);

/// A panic while timekeeping is suspended: the clock goes on from where it
/// stopped, on the panicking CPU only, so its waits end.
fn smoke_panic_thaws_the_suspended_clock() -> TestResult {
    narf_lib::sync::without_interrupts(|| {
        let before = crate::suspended_cycles();
        crate::timekeeping_suspend();
        let frozen = crate::now_cycles();
        // No CPU has this id.
        narf_lib::panic_cpu::__test_set_panic_cpu(Some(narf_lib::percpu::MAX_CPUS));
        let still = crate::now_cycles() == frozen;
        narf_lib::panic_cpu::__test_set_panic_cpu(Some(narf_lib::percpu::current_cpu()));
        let first = crate::now_cycles();
        let deadline = crate::Deadline::after_us(10);
        // Bounded by the counter itself, should the clock stand still.
        let start = crate::raw_cycles();
        let bound = crate::ns_to_cycles(1_000_000_000);
        while !deadline.expired() && crate::raw_cycles().wrapping_sub(start) < bound {
            core::hint::spin_loop();
        }
        let expired = deadline.expired();
        narf_lib::panic_cpu::__test_set_panic_cpu(None);
        // Drop the time asleep, as if the clock had never stopped.
        let resumed = crate::timekeeping_resume();
        crate::SUSPENDED_CYCLES.store(before, Ordering::Release);
        if !still {
            return TestResult::Fail("another CPU's panic moved the suspended clock");
        }
        if first < frozen || first - frozen > bound {
            return TestResult::Fail("the clock did not go on from where it stopped");
        }
        if !expired || resumed != 0 {
            return TestResult::Fail("a wait of the panicking CPU never ends");
        }
        TestResult::Pass
    })
}
kernel_test_in!("time/hrtimer", smoke_panic_thaws_the_suspended_clock);

/// `alarm_bases[]` by another name: [`hrtimer::next_alarm`] finds the first
/// alarm timer of a clock on any of its bases, soft or hard, and only while it
/// is queued. No earlier timer that is not an alarm counts, and
/// `alarmtimer::take_soonest` picks over both clocks and the frozen sleepers.
fn smoke_alarm_timers_are_found_while_queued() -> TestResult {
    use crate::alarmtimer::{freezerset, take_soonest};
    const SEC: u64 = 1_000_000_000;
    let on = |clock, mode: HrtimerMode| {
        Box::new(Counted {
            timer: HrTimer::new(counted_fn, clock, mode),
            ..*counted(mode)
        })
    };
    let alarm = HrtimerMode::ABS_HARD.union(HrtimerMode::ALARM);
    let soft_alarm = HrtimerMode::ABS_SOFT.union(HrtimerMode::ALARM);
    let plain = on(ClockId::Realtime, HrtimerMode::ABS_HARD);
    let hard = on(ClockId::Realtime, alarm);
    let soft = on(ClockId::Realtime, soft_alarm);
    let boot = on(ClockId::Boottime, alarm);
    let start = |c: &Counted, ahead: u64| {
        let at = hrtimer::clock_now(c.timer.clock()) + ahead;
        // SAFETY: the Boxes stay put; cancelled below.
        unsafe { hrtimer_start_range_ns(&c.timer, at, 0, HrtimerMode::ABS) };
        at
    };
    // Whatever an earlier freeze left.
    let _ = take_soonest();
    let body = || -> Result<(), &'static str> {
        if plain.timer.is_alarm() || !hard.timer.is_alarm() || !soft.timer.is_alarm() {
            return Err("only HrtimerMode::ALARM makes an alarm timer");
        }
        start(&plain, 100 * SEC);
        if hrtimer::next_alarm(ClockId::Realtime).is_some() || take_soonest().is_some() {
            return Err("a timer that is no alarm was taken for one");
        }
        let at = start(&hard, 300 * SEC);
        if hrtimer::next_alarm(ClockId::Realtime) != Some(at) {
            return Err("the alarm behind another timer was not found");
        }
        let at = start(&soft, 200 * SEC);
        if hrtimer::next_alarm(ClockId::Realtime) != Some(at) {
            return Err("the earlier alarm on the soft base was not found");
        }
        if hrtimer::next_alarm(ClockId::Boottime).is_some() {
            return Err("an alarm was found on another clock");
        }
        // A tenth of a second for the calls in between.
        let near = |left: Option<i64>, ahead: u64| {
            left.is_some_and(|left| {
                let ahead = ahead as i64;
                left <= ahead && left > ahead - 100_000_000
            })
        };
        start(&boot, 150 * SEC);
        if !near(take_soonest(), 150 * SEC) {
            return Err("the soonest alarm is not the one of the other clock");
        }
        freezerset(
            ClockId::Boottime,
            hrtimer::clock_now(ClockId::Boottime) + 60 * SEC,
        );
        freezerset(
            ClockId::Realtime,
            hrtimer::clock_now(ClockId::Realtime) + 90 * SEC,
        );
        if !near(take_soonest(), 60 * SEC) {
            return Err("the soonest frozen sleeper was not reported");
        }
        if !near(take_soonest(), 150 * SEC) {
            return Err("a frozen sleeper was reported twice");
        }
        for c in [&hard, &soft, &boot] {
            hrtimer_cancel(&c.timer);
        }
        if take_soonest().is_some() {
            return Err("a cancelled alarm was reported");
        }
        Ok(())
    };
    let outcome = body();
    for c in [&plain, &hard, &soft, &boot] {
        hrtimer_cancel(&c.timer);
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("time/hrtimer", smoke_alarm_timers_are_found_while_queued);

/// [`HrTimer::set_clock`] (`hrtimer_setup` again): the timer's next start is on
/// the new clock, on the half of the bases it was set up for.
fn smoke_hrtimer_set_clock_changes_the_base() -> TestResult {
    for mode in [HrtimerMode::ABS_HARD, HrtimerMode::ABS_SOFT] {
        let c = counted(mode);
        for clock in [ClockId::Realtime, ClockId::Monotonic, ClockId::Boottime] {
            c.timer.set_clock(clock);
            if c.timer.clock() != clock {
                return TestResult::Fail("set_clock did not change the clock");
            }
            let before = c.fired.load(Ordering::Acquire);
            let at = hrtimer::clock_now(clock) + 1_000_000;
            // SAFETY: the Box stays put; cancelled below.
            unsafe { hrtimer_start_range_ns(&c.timer, at, 0, HrtimerMode::ABS) };
            let fired = expire_until(|| c.fired.load(Ordering::Acquire) > before);
            let late = hrtimer::clock_now(clock) >= at;
            hrtimer_cancel(&c.timer);
            if !fired || !late {
                return TestResult::Fail("the timer did not expire on its new clock");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_set_clock_changes_the_base);

/// The retry rule and the delay of `hrtimer_interrupt` / `hrtimer_rearm`.
fn smoke_hrtimer_hang_rule_matches_linux() -> TestResult {
    use crate::hrtimer::{expiry_step, hang_rearm, ExpiryStep};
    // "if (expires_next < now)": an event due right now is programmed.
    for runs in 1..=4 {
        if expiry_step(100, 100, runs) != ExpiryStep::Done
            || expiry_step(crate::hrtimer::KTIME_MAX, 100, runs) != ExpiryStep::Done
        {
            return TestResult::Fail("an event that is not past was not programmed");
        }
    }
    // "if (++retries < 3) goto retry": the queues run three times.
    if expiry_step(99, 100, 1) != ExpiryStep::Retry
        || expiry_step(99, 100, 2) != ExpiryStep::Retry
        || expiry_step(99, 100, 3) != ExpiryStep::Hang
    {
        return TestResult::Fail("the queues did not run exactly three times");
    }
    // min(100 * NSEC_PER_MSEC, max_hang_time).
    if hang_rearm(1_000, 250) != 1_250
        || hang_rearm(1_000, 100_000_000) != 100_001_000
        || hang_rearm(1_000, u32::MAX) != 100_001_000
    {
        return TestResult::Fail("wrong delay after a hang");
    }
    TestResult::Pass
}
kernel_test_in!("time/hrtimer", smoke_hrtimer_hang_rule_matches_linux);

static OVERRUN_FIRED: AtomicUsize = AtomicUsize::new(0);

/// Restarts itself for a moment that is over when it returns.
fn overrun_fn(t: &HrTimer) -> HrtimerRestart {
    OVERRUN_FIRED.fetch_add(1, Ordering::AcqRel);
    let now = crate::monotonic_ns();
    t.forward(now, 1);
    while crate::monotonic_ns() < now + 20_000 {
        core::hint::spin_loop();
    }
    HrtimerRestart::Restart
}

/// Expire this CPU's timers until it is out of the delay after a hang, which
/// 100 ms bound. The tests that follow look at its next event too.
fn wait_out_hang(cpu: usize) -> bool {
    let end = crate::monotonic_ns() + 2_000_000_000;
    while hrtimer::__test_hang_detected(cpu) {
        if crate::monotonic_ns() > end {
            return false;
        }
        hrtimer::hrtimer_run_softirq();
        core::hint::spin_loop();
    }
    true
}

/// Callbacks that always run past the next expiry end the interrupt after the
/// third run, and leave the clockevent a delay which a new, earlier timer does
/// not cut short (`hrtimer_interrupt`, `__hrtimer_reprogram`). Once it is over
/// the new timer fires.
fn smoke_hrtimer_interrupt_backs_off_after_a_hang() -> TestResult {
    let overrun = Box::new(HrTimer::new(
        overrun_fn,
        ClockId::Monotonic,
        HrtimerMode::ABS_HARD,
    ));
    let other = counted(HrtimerMode::ABS_HARD);
    let cpu = me();
    if !wait_out_hang(cpu) {
        return TestResult::Fail("the delay after an earlier hang did not end");
    }
    OVERRUN_FIRED.store(0, Ordering::Release);
    let check = || -> Result<(), &'static str> {
        // What is due already has its turn first.
        hrtimer::hrtimer_interrupt();
        if hrtimer::__test_hang_detected(cpu) {
            // A hang of this machine's own, whose delay this test cannot use.
            return Ok(());
        }
        // SAFETY: the Box keeps the timer in place; cancelled below.
        unsafe { hrtimer_start_range_ns(&overrun, 1, 0, HrtimerMode::ABS) };
        if hrtimer::next_event_ns_of(cpu) != Some(1) {
            return Err("a timer that is due was not the next event");
        }
        let before = hrtimer::cpu_base_stats(cpu).ok_or("no stats for this CPU")?;
        let started = crate::monotonic_ns();
        hrtimer::hrtimer_interrupt();
        let after = hrtimer::cpu_base_stats(cpu).ok_or("no stats for this CPU")?;
        if OVERRUN_FIRED.load(Ordering::Acquire) != 3 {
            return Err("the interrupt did not run the queues three times");
        }
        if after.nr_events != before.nr_events.wrapping_add(1)
            || after.nr_retries != before.nr_retries.wrapping_add(2)
            || after.nr_hangs != before.nr_hangs.wrapping_add(1)
            || after.max_hang_time < 60_000
        {
            return Err("the interrupt's counters are wrong");
        }
        let delay = u64::from(after.max_hang_time).min(100_000_000);
        let event = hrtimer::next_event_ns_of(cpu).ok_or("no event after a hang")?;
        if event < started + delay || after.expires_next >= event {
            return Err("the clockevent was not left the delay after a hang");
        }
        // An earlier timer waits for the end of the delay.
        // SAFETY: the Box keeps the timer in place; cancelled below.
        unsafe { hrtimer_start_range_ns(&other.timer, 2, 0, HrtimerMode::ABS) };
        if hrtimer::next_event_ns_of(cpu) != Some(event) {
            return Err("a new timer cut the delay after a hang short");
        }
        Ok(())
    };
    let outcome = narf_lib::sync::without_interrupts(|| {
        let outcome = check();
        // Before interrupts are back: it would overrun the next one too.
        hrtimer_cancel(&overrun);
        outcome
    });
    let waiting = other.timer.is_queued();
    let settled = wait_out_hang(cpu);
    hrtimer_cancel(&other.timer);
    if let Err(why) = outcome {
        return TestResult::Fail(why);
    }
    if !settled {
        return TestResult::Fail("the delay after a hang did not end");
    }
    if waiting && other.fired.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("a timer started in the delay did not fire at its end");
    }
    TestResult::Pass
}
kernel_test_in!(
    "time/hrtimer",
    smoke_hrtimer_interrupt_backs_off_after_a_hang
);
