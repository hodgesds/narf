// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the timer wheel (`time/timer`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::device_timer::DeviceTimer;
use crate::timer::{
    self, add_timer_on, calc_wheel_index, del_timer, del_timer_sync, jiffies, mod_timer, TimerList,
    LVL_DEPTH, TIMER_DEFERRABLE, TIMER_PINNED,
};

/// A wheel timer with a fire counter and the jiffy it fired at.
#[repr(C)]
struct Counted {
    timer: TimerList,
    fired: AtomicUsize,
    at: AtomicU64,
}

fn counted_fn(r: timer::TimerRef) {
    // SAFETY: only `Counted` uses this callback; `timer` is its first field;
    // the test keeps it alive.
    let c = unsafe { &*(r.as_ptr() as *const Counted) };
    c.at.store(jiffies(), Ordering::Release);
    c.fired.fetch_add(1, Ordering::AcqRel);
}

fn counted(flags: u32) -> Box<Counted> {
    Box::new(Counted {
        timer: TimerList::new(counted_fn, flags),
        fired: AtomicUsize::new(0),
        at: AtomicU64::new(0),
    })
}

/// Run this CPU's timer softirq until `done` or a 2 s budget passes.
fn run_until(mut done: impl FnMut() -> bool) -> bool {
    let end = crate::monotonic_ns() + 2_000_000_000;
    while crate::monotonic_ns() < end {
        timer::run_timer_softirq();
        if done() {
            return true;
        }
        core::hint::spin_loop();
    }
    done()
}

/// `calc_wheel_index` places every expiry in a bucket that expires no
/// earlier than the timer and at most one level granularity later, at the
/// level Linux picks for its distance.
fn smoke_timer_wheel_index_bounds() -> TestResult {
    let clk = 1_000_000u64;
    let mut delta = 0u64;
    while delta < 1 << 30 {
        let expires = clk + delta;
        let (idx, bucket) = calc_wheel_index(expires, clk);
        let lvl = idx / 64;
        if lvl >= LVL_DEPTH {
            return TestResult::Fail("bucket index past the last level");
        }
        let gran = 1u64 << (3 * lvl);
        if bucket < expires && delta < (63u64 << (3 * (LVL_DEPTH - 1))) {
            return TestResult::Fail("a bucket expires before its timer");
        }
        if bucket > expires + gran {
            return TestResult::Fail("a bucket expires more than one granularity late");
        }
        delta = delta * 2 + 1;
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_index_bounds);

/// Many timers across levels: each fires exactly once, never before its
/// expiry; a deleted one never fires; no capacity limit.
fn smoke_timer_wheel_fires_once_not_early() -> TestResult {
    const N: usize = 2048;
    let now = jiffies();
    let timers: Vec<Box<Counted>> = (0..N).map(|_| counted(TIMER_PINNED)).collect();
    for (i, t) in timers.iter().enumerate() {
        // 0..=200 jiffies out: levels 0..2.
        // SAFETY: Boxes stay put; deleted below.
        unsafe { mod_timer(&t.timer, now + (i % 201) as u64) };
    }
    let victim = counted(TIMER_PINNED);
    // SAFETY: as above.
    unsafe { mod_timer(&victim.timer, now + 5) };
    let deleted = del_timer(&victim.timer);
    let ok = run_until(|| timers.iter().all(|t| t.fired.load(Ordering::Acquire) >= 1));
    for t in &timers {
        del_timer_sync(&t.timer);
    }
    if !deleted || victim.fired.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a deleted timer fired");
    }
    if !ok || timers.iter().any(|t| t.fired.load(Ordering::Acquire) != 1) {
        return TestResult::Fail("a wheel timer did not fire exactly once");
    }
    for (i, t) in timers.iter().enumerate() {
        if t.at.load(Ordering::Acquire) < now + (i % 201) as u64 {
            return TestResult::Fail("a wheel timer fired before its expiry");
        }
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_fires_once_not_early);

/// `mod_timer` on a pending timer re-arms it (fires once, at the new time);
/// deferrable timers do not count toward an idle CPU's next event.
fn smoke_timer_wheel_mod_and_deferrable() -> TestResult {
    let t = counted(TIMER_PINNED);
    let now = jiffies();
    // SAFETY: Boxes stay put; deleted below.
    unsafe {
        mod_timer(&t.timer, now + 10_000);
        if !mod_timer(&t.timer, now + 3) {
            del_timer_sync(&t.timer);
            return TestResult::Fail("mod_timer did not report the pending timer");
        }
    }
    let fired = run_until(|| t.fired.load(Ordering::Acquire) == 1);
    del_timer_sync(&t.timer);
    if !fired || t.at.load(Ordering::Acquire) > now + 1_000 {
        return TestResult::Fail("mod_timer did not move a pending timer earlier");
    }
    // A deferrable timer due before anything else on this CPU: it is this
    // CPU's next event while active, and changes nothing while idle.
    let d = counted(TIMER_DEFERRABLE);
    crate::timer_migration::tmigr_cpu_deactivate();
    let idle_without = timer::next_timer_event_ns_local();
    crate::timer_migration::tmigr_cpu_activate();
    let soon = jiffies() + 1;
    // SAFETY: as above.
    unsafe { mod_timer(&d.timer, soon) };
    let active_with = timer::next_timer_event_ns_local();
    crate::timer_migration::tmigr_cpu_deactivate();
    let idle_with = timer::next_timer_event_ns_local();
    crate::timer_migration::tmigr_cpu_activate();
    del_timer_sync(&d.timer);
    if active_with > timer::jiffies_to_ns(soon + 1) {
        return TestResult::Fail("an active CPU's next event ignored a deferrable timer");
    }
    if idle_with != idle_without && idle_with <= timer::jiffies_to_ns(soon + 1) {
        return TestResult::Fail("a deferrable timer would wake an idle CPU");
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_mod_and_deferrable);

/// `timers_dead_cpu`: a dead CPU's timers move to this CPU and fire here.
fn smoke_timer_wheel_dead_cpu_moves_timers() -> TestResult {
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(dead) = (1..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !ever.contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    timer::timers_prepare_cpu(dead);
    let now = jiffies();
    let timers: Vec<Box<Counted>> = (0..32)
        .map(|i| counted(if i % 2 == 0 { TIMER_PINNED } else { 0 }))
        .collect();
    for t in &timers {
        // SAFETY: Boxes stay put; deleted below.
        unsafe { add_timer_on(&t.timer, now + 2, dead) };
    }
    let moved = timer::timers_dead_cpu(dead);
    let me = narf_lib::percpu::current_cpu() as u32;
    let all_here = timers.iter().all(|t| t.timer.cpu() == Some(me));
    let fired = run_until(|| timers.iter().all(|t| t.fired.load(Ordering::Acquire) == 1));
    for t in &timers {
        del_timer_sync(&t.timer);
    }
    if moved != 32 || !all_here {
        return TestResult::Fail("a dead CPU's timers did not all move here");
    }
    if !fired {
        return TestResult::Fail("a moved timer did not fire");
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_dead_cpu_moves_timers);

/// A base whose softirq has not run for a long stretch has a lagging clock
/// and an overdue bucket. Arming a near-term timer then must not index it
/// by its distance from the lagging clock: at a 40 s lag a timer 5 jiffies
/// out lands in a level-4 bucket and can fire seconds late (the NVMe mq
/// timeout smoke, whose 20 ms timer missed a 2 s wait). The arm re-files
/// the base against the present, so the overdue timer is due at once and
/// the near-term one is filed at level 0 and fires on time.
fn smoke_timer_wheel_lagging_base_refiles_on_arm() -> TestResult {
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(dead) = (1..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !ever.contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    timer::timers_prepare_cpu(dead);
    // BASE_GLOBAL is base 1 (see `timer::BASE_NAMES`); the re-file must be
    // the only thing that touches it, so it has to start empty.
    let mut snap = Vec::new();
    if timer::snapshot_wheel(dead, 1, &mut snap).is_none_or(|(_, pending)| pending != 0) {
        return TestResult::Skip("dead CPU global base is not empty");
    }
    const LAG: u64 = 40_960;
    let overdue = counted(0);
    let near = counted(0);
    let start = jiffies();
    if start <= 64 {
        return TestResult::Skip("jiffies too small to simulate a lagging base");
    }
    // SAFETY: the Boxes outlive the timers; deleted below. Saturating: early
    // in boot `start` may not have reached LAG yet, and the backdate below
    // saturates the same way, leaving a lag of `start` — still far past the
    // re-file threshold.
    unsafe { add_timer_on(&overdue.timer, start.saturating_sub(LAG), dead) };
    // As if the softirq last ran LAG jiffies ago, when this bucket came due.
    timer::__backdate_global_for_test(dead, LAG);
    let near_expires = jiffies() + 5;
    // SAFETY: as above.
    unsafe { add_timer_on(&near.timer, near_expires, dead) };
    snap.clear();
    let stats = timer::snapshot_wheel(dead, 1, &mut snap);
    let near_addr = core::ptr::from_ref(&near.timer) as usize;
    let filed_fine = snap
        .iter()
        .find(|s| s.addr == near_addr)
        .is_some_and(|s| s.level == 0 && s.bucket_expiry <= near_expires + 1);
    let clk_caught_up = stats.is_some_and(|(stats, _)| stats.clk >= start);
    let end = crate::monotonic_ns() + 1_000_000_000;
    while crate::monotonic_ns() < end
        && (overdue.fired.load(Ordering::Acquire) == 0 || near.fired.load(Ordering::Acquire) == 0)
    {
        let _ = timer::__expire_global_for_test(dead);
        core::hint::spin_loop();
    }
    let fired = (
        overdue.fired.load(Ordering::Acquire),
        near.fired.load(Ordering::Acquire),
    );
    let near_at = near.at.load(Ordering::Acquire);
    del_timer_sync(&overdue.timer);
    del_timer_sync(&near.timer);
    if !filed_fine {
        return TestResult::Fail("a near-term timer on a lagging base was filed coarse");
    }
    if !clk_caught_up {
        return TestResult::Fail("arming on a lagging base did not catch its clock up");
    }
    if fired != (1, 1) {
        return TestResult::Fail("re-filed timers did not both fire");
    }
    if near_at < near_expires {
        return TestResult::Fail("a re-filed timer fired before its expiry");
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_lagging_base_refiles_on_arm);

/// The batch-delete repro: three timers due in the same bucket of one base;
/// whichever callback runs first deletes B, which is collected for this
/// expiry but has not run (another CPU dropping a coarse sleeper whose task
/// was woken some other way does the same). B must not fire, the other two
/// must, and nothing may stay pending. The wheel as first merged unlinked B
/// through its stale bucket links, ran it anyway and lost the rest of the
/// batch: their sleepers were never woken.
#[repr(C)]
struct Batch {
    timer: TimerList,
    fired: AtomicUsize,
}

static BATCH_VICTIM: core::sync::atomic::AtomicPtr<Batch> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

fn batch_fn(r: timer::TimerRef) {
    // SAFETY: only `Batch` uses this callback; `timer` is its first field;
    // the test keeps it alive.
    let b = unsafe { &*(r.as_ptr() as *const Batch) };
    b.fired.fetch_add(1, Ordering::AcqRel);
    let v = BATCH_VICTIM.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !v.is_null() {
        // SAFETY: the victim is a live Box owned by the test.
        del_timer(unsafe { &(*v).timer });
    }
}

fn smoke_timer_wheel_delete_from_collected_batch() -> TestResult {
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(dead) = (1..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !ever.contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    timer::timers_prepare_cpu(dead);
    let mk = || {
        Box::new(Batch {
            timer: TimerList::new(batch_fn, 0),
            fired: AtomicUsize::new(0),
        })
    };
    let (a, b, c) = (mk(), mk(), mk());
    let at = jiffies() + 2;
    // SAFETY: the Boxes outlive the timers; deleted below.
    unsafe {
        add_timer_on(&c.timer, at, dead);
        add_timer_on(&b.timer, at, dead);
        add_timer_on(&a.timer, at, dead);
    }
    // The first callback to run deletes B.
    BATCH_VICTIM.store(&*b as *const Batch as *mut Batch, Ordering::Release);
    let end = crate::monotonic_ns() + 200_000_000;
    while crate::monotonic_ns() < end
        && (a.fired.load(Ordering::Acquire) == 0 || c.fired.load(Ordering::Acquire) == 0)
    {
        let _ = timer::expire_remote_global(dead);
        core::hint::spin_loop();
    }
    let _ = timer::expire_remote_global(dead);
    let fired = (
        a.fired.load(Ordering::Acquire),
        b.fired.load(Ordering::Acquire),
        c.fired.load(Ordering::Acquire),
    );
    let pending = (
        a.timer.is_pending(),
        b.timer.is_pending(),
        c.timer.is_pending(),
    );
    BATCH_VICTIM.store(core::ptr::null_mut(), Ordering::Release);
    del_timer_sync(&a.timer);
    del_timer_sync(&b.timer);
    del_timer_sync(&c.timer);
    if fired.1 != 0 {
        return TestResult::Fail("a timer deleted after it was collected still fired");
    }
    if fired.0 != 1 || fired.2 != 1 || pending.2 {
        return TestResult::Fail("deleting one collected timer lost the rest of the batch");
    }
    if pending.0 || pending.1 {
        return TestResult::Fail("a fired or deleted timer is still pending");
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_timer_wheel_delete_from_collected_batch);

/// A tick that finds this CPU's pinned timer due raises `TIMER_SOFTIRQ`, and
/// from then until the softirq runs the timer is visible only as that: the
/// next event reported is one tick out, not the due expiry (re-arming the
/// clockevent into the past re-fired it until the softirq ran), so whoever
/// decides whether the softirq gets the CPU — tick preemption of a running
/// task, the idle commit — must ask [`crate::softirq_pending_local`]. Running
/// the softirq fires the timer and clears it.
fn smoke_timer_raised_softirq_is_pending_not_next_event() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    timer::timers_prepare_cpu(me);
    timer::run_timer_softirq();
    let c = counted(TIMER_PINNED);
    let at = jiffies() + 1;
    // SAFETY: the Box outlives the timer; deleted below.
    unsafe { add_timer_on(&c.timer, at, me) };
    // Let it come due without running the softirq, then take the tick. Its
    // level-0 bucket expires one jiffy after `at` (Linux `calc_index`: a
    // wheel timer fires on the tick after its expiry), and that is when the
    // tick finds the base due.
    let end = crate::monotonic_ns() + 1_000_000_000;
    while jiffies() <= at && crate::monotonic_ns() < end {
        core::hint::spin_loop();
    }
    let due = jiffies() > at;
    timer::timer_tick();
    let pending = crate::softirq_pending_local() && timer::softirq_pending_on(me);
    let next = timer::next_timer_event_ns_local();
    let now = crate::monotonic_ns();
    let unfired = c.fired.load(Ordering::Acquire) == 0;
    let fired = run_until(|| c.fired.load(Ordering::Acquire) == 1);
    let cleared = !timer::softirq_pending_on(me);
    del_timer_sync(&c.timer);
    if !due {
        return TestResult::Skip("jiffies did not advance");
    }
    if !unfired {
        return TestResult::Skip("the timer ran before the tick (interrupt-context softirq)");
    }
    if !pending {
        return TestResult::Fail(
            "a tick with a due pinned timer did not leave TIMER_SOFTIRQ pending",
        );
    }
    if next < now {
        return TestResult::Fail(
            "with the softirq raised, the next event was reported in the past",
        );
    }
    if !fired || !cleared {
        return TestResult::Fail("running the softirq did not fire the timer and clear the raise");
    }
    TestResult::Pass
}
kernel_test_in!(
    "time/timer",
    smoke_timer_raised_softirq_is_pending_not_next_event
);

/// The object of a [`DeviceTimer`].
struct Device {
    timer: DeviceTimer<Device>,
    /// What the callback lets go of: the last reference but its own.
    held: IrqSafeSpinLock<Option<Arc<Device>>>,
    fired: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl Device {
    fn new(fired: &Arc<AtomicUsize>, dropped: &Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new_cyclic(|me| Device {
            timer: DeviceTimer::new(me.clone(), Device::expired, TIMER_PINNED),
            held: IrqSafeSpinLock::new(None),
            fired: fired.clone(),
            dropped: dropped.clone(),
        })
    }

    fn expired(&self) {
        self.fired.fetch_add(1, Ordering::AcqRel);
        let held = self.held.lock().take();
        drop(held);
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::AcqRel);
    }
}

/// A device timer fires once for each arm, goes with its object while it is
/// queued, and may take the last reference to the object in its callback
/// without waiting for itself.
fn smoke_device_timer_goes_with_its_object() -> TestResult {
    let fired = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let fires = |n| run_until(|| fired.load(Ordering::Acquire) >= n);

    let device = Device::new(&fired, &dropped);
    for n in 1..=2 {
        device.timer.arm(jiffies() + 1);
        if !fires(n) || device.timer.is_pending() {
            return TestResult::Fail("a device timer did not fire once for its arm");
        }
    }
    device.timer.arm(jiffies() + 60_000);
    device.timer.arm_no_later(jiffies() + 120_000);
    device.timer.stop_sync();
    if device.timer.is_pending() {
        return TestResult::Fail("a stopped device timer is still queued");
    }

    // Queued when the object goes away.
    device.timer.arm(jiffies() + 1);
    drop(device);
    if dropped.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("a queued timer kept its object");
    }
    let past = jiffies() + 5;
    run_until(|| jiffies() > past);
    if fired.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("a timer fired after its object was dropped");
    }

    // The callback has the last reference.
    let device = Device::new(&fired, &dropped);
    let last = device.clone();
    device.timer.arm(jiffies() + 1);
    *last.held.lock() = Some(device);
    drop(last);
    if !fires(3) || dropped.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("the callback did not drop the last reference");
    }
    if Arc::strong_count(&fired) != 1 || Arc::strong_count(&dropped) != 1 {
        return TestResult::Fail("a dropped object was not freed");
    }
    TestResult::Pass
}
kernel_test_in!("time/timer", smoke_device_timer_goes_with_its_object);
