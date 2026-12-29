// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMP smokes for the reschedule and TLB-shootdown IPIs on real CPUs.
//!
//! Three groups:
//!
//! - `interrupts/ipi_rate`: per-CPU reschedule / shootdown IPI counts on an
//!   idle system, for a burst of cross-CPU wakes, and for timer-driven wakes,
//!   with the bounds Linux holds: at most one IPI per wake of an idle CPU,
//!   none when that CPU polls in idle (`set_nr_if_polling`), and one
//!   shootdown per kernel unmap (`flush_tlb_kernel_range`) rather than one
//!   per page. A polling idle must still wake on an interrupt.
//! - `interrupts/tlb_smp`: a translation changed on one CPU is never used
//!   again by another — a peer running the address space, a peer that ran it
//!   and switched away (deferred flush, then switch back), a peer that idled
//!   in between, a peer reading concurrently with the change, and a kernel
//!   mapping a peer cached under another address space's PCID.
//! - `interrupts/masked_wait`: two CPUs that wait for each other with
//!   interrupts masked, each for a different kind of request, both finish.
//!
//! Every peer-side step runs in a kernel task pinned to a real AP; the boot
//! CPU drives the phases and waits with a bound, so a regression fails the
//! smoke instead of hanging the run (except where the kernel's own
//! shootdown ack-wait cannot time out by design).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};
use narf_scheduler::{Affinity, CpuId, TaskSpec};

use crate::{VECTOR_RESCHED, VECTOR_TLB_SHOOTDOWN};

fn wait_for(ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(ns));
    loop {
        if done() {
            return true;
        }
        if narf_time::now_cycles() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Online CPUs other than this one that really came up.
fn peers() -> Vec<usize> {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    live.without(me).iter().collect()
}

fn pinned(cpu: usize) -> TaskSpec {
    TaskSpec {
        affinity: Affinity::pinned(CpuId(cpu as u32)),
        ..TaskSpec::kernel_any()
    }
}

fn resched_rcvd(cpu: usize) -> u64 {
    crate::dispatch::fire_count_on_cpu(VECTOR_RESCHED, cpu)
}

fn tlb_rcvd(cpu: usize) -> u64 {
    crate::dispatch::fire_count_on_cpu(VECTOR_TLB_SHOOTDOWN, cpu)
}

fn report(line: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "  ipi-smp: {line}");
}

// ── A task that parks until woken, on a chosen CPU ──────────────────────

const PROBES: usize = 4;
static PROBE_WAKER: [IrqSafeSpinLock<Option<Waker>>; PROBES] =
    [const { IrqSafeSpinLock::new(None) }; PROBES];
static PROBE_POLLS: [AtomicU64; PROBES] = [const { AtomicU64::new(0) }; PROBES];
static PROBE_STOP: [AtomicBool; PROBES] = [const { AtomicBool::new(false) }; PROBES];

/// Parks, publishing its waker, until told to stop.
struct Probe(usize);

impl Future for Probe {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let slot = self.0;
        PROBE_POLLS[slot].fetch_add(1, Ordering::AcqRel);
        if PROBE_STOP[slot].load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *PROBE_WAKER[slot].lock() = Some(cx.waker().clone());
        Poll::Pending
    }
}

fn start_probe(slot: usize, cpu: usize) -> bool {
    *PROBE_WAKER[slot].lock() = None;
    PROBE_POLLS[slot].store(0, Ordering::Release);
    PROBE_STOP[slot].store(false, Ordering::Release);
    narf_scheduler::spawn_with_spec(Probe(slot), pinned(cpu));
    wait_for(1_000_000_000, || {
        PROBE_POLLS[slot].load(Ordering::Acquire) >= 1 && PROBE_WAKER[slot].lock().is_some()
    })
}

fn wake_probe(slot: usize) -> bool {
    let waker = PROBE_WAKER[slot].lock().take();
    waker.map(Waker::wake).is_some()
}

fn stop_probe(slot: usize) {
    PROBE_STOP[slot].store(true, Ordering::Release);
    let _ = wake_probe(slot);
    let _ = wait_for(1_000_000_000, || PROBE_WAKER[slot].lock().is_none());
}

/// Wait until `cpu` sits in its executor idle (and, if `polling`, in a
/// polling state), so the next wake meets a sleeping CPU.
fn settle_idle(cpu: usize, polling: bool) -> bool {
    wait_for(200_000_000, || {
        narf_scheduler::__test_cpu_halted(cpu)
            && (!polling || narf_scheduler::cpu_idle_polling(cpu))
    })
}

// ── interrupts/ipi_rate ─────────────────────────────────────────────────

/// Per-CPU reschedule and shootdown IPIs while this CPU waits idle for
/// 500 ms. The bound is far above Linux's idle desktop (RES ≈ 7/s and
/// TLB ≈ 9/s per CPU on the reference 12-CPU Zen 4) yet three orders of
/// magnitude below the storm the hardware showed (up to ~250 resched/s
/// and ~190 shootdown/s per CPU on an idle desktop); the counts are printed
/// for the record.
fn smoke_ipi_rate_idle_system() -> TestResult {
    let peers = peers();
    if peers.is_empty() {
        return TestResult::Skip("needs a second CPU");
    }
    let before: Vec<(u64, u64)> = (0..MAX_CPUS)
        .map(|c| (resched_rcvd(c), tlb_rcvd(c)))
        .collect();
    let t0 = narf_time::now_cycles();
    let _ = wait_for(500_000_000, || false);
    let ms = narf_time::cycles_to_ns(narf_time::now_cycles().wrapping_sub(t0)) / 1_000_000;
    let mut worst = (0u64, 0u64);
    for &cpu in &peers {
        let resched = resched_rcvd(cpu) - before[cpu].0;
        let tlb = tlb_rcvd(cpu) - before[cpu].1;
        report(format_args!(
            "idle {ms} ms cpu{cpu}: resched {resched} tlb {tlb} polling {}",
            narf_scheduler::cpu_idle_polling(cpu)
        ));
        worst = (worst.0.max(resched), worst.1.max(tlb));
    }
    let per_s = |n: u64| n * 1000 / ms.max(1);
    if per_s(worst.1) > 100 {
        return TestResult::Fail("an idle CPU took more than 100 TLB shootdowns per second");
    }
    if per_s(worst.0) > 500 {
        return TestResult::Fail("an idle CPU took more than 500 reschedule IPIs per second");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/ipi_rate", smoke_ipi_rate_idle_system);

/// A burst of cross-CPU wakes, each of a task parked on an idle peer: Linux
/// sends at most one IPI per wake (the wake list's first entry) and none to
/// a CPU polling in idle. Counted on the receiving CPU's vector, so IPIs
/// from any source to that CPU count against the bound.
fn smoke_ipi_rate_remote_wakes_of_idle_cpu() -> TestResult {
    const WAKES: u64 = 64;
    let peers = peers();
    let Some(&cpu) = peers.first() else {
        return TestResult::Skip("needs a second CPU");
    };
    if !start_probe(0, cpu) {
        return TestResult::Fail("the probe never parked on its CPU");
    }
    let me = narf_lib::percpu::current_cpu();
    let kicks_before = narf_scheduler::resched_kick_stats(me);
    let rcvd_before = resched_rcvd(cpu);
    let mut polled_wakes = 0u64;
    let mut ok = true;
    for n in 1..=WAKES {
        let _ = settle_idle(cpu, false);
        polled_wakes += u64::from(narf_scheduler::cpu_idle_polling(cpu));
        ok &= wake_probe(0);
        ok &= wait_for(100_000_000, || {
            PROBE_POLLS[0].load(Ordering::Acquire) > n && PROBE_WAKER[0].lock().is_some()
        });
        if !ok {
            break;
        }
    }
    let received = resched_rcvd(cpu) - rcvd_before;
    let kicks = narf_scheduler::resched_kick_stats(me);
    stop_probe(0);
    if !ok {
        return TestResult::Fail("a woken task on an idle CPU did not run within 100 ms");
    }
    let sent = kicks.ipi_sent - kicks_before.ipi_sent;
    let by_store = kicks.skip_polling - kicks_before.skip_polling;
    report(format_args!(
        "{WAKES} wakes of cpu{cpu}: resched received {received}, sent by waker {sent}, \
         polling-store kicks {by_store}, wakes that met a polling idle {polled_wakes}"
    ));
    // Before this change every one of these wakes cost an IPI; `by_store`
    // of them are now a store instead.
    if received > WAKES + WAKES / 4 {
        return TestResult::Fail("an idle CPU took more than one reschedule IPI per wake");
    }
    if polled_wakes == WAKES && received > WAKES / 4 {
        return TestResult::Fail("wakes of a CPU polling in idle still sent IPIs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/ipi_rate",
    smoke_ipi_rate_remote_wakes_of_idle_cpu
);

static TIMER_ROUNDS: [AtomicU64; PROBES] = [const { AtomicU64::new(0) }; PROBES];

/// Many short timer-driven wakes: tasks on up to four peers each sleep
/// 200 µs, 250 times. A task's own timer fires on its CPU, so Linux wakes
/// it locally without an IPI; any wake routed through another CPU costs at
/// most one IPI. Bound: reschedule IPIs received by the sleepers' CPUs stay
/// at or below their wakes.
fn smoke_ipi_rate_timer_driven_wakes() -> TestResult {
    const ROUNDS: u64 = 250;
    let peers: Vec<usize> = peers().into_iter().take(PROBES).collect();
    if peers.is_empty() {
        return TestResult::Skip("needs a second CPU");
    }
    let before: Vec<u64> = peers.iter().map(|&c| resched_rcvd(c)).collect();
    let goidle_before: Vec<u64> = peers
        .iter()
        .map(|&c| narf_scheduler::schedstat::cpu_schedstat(c).sched_goidle)
        .collect();
    for (slot, &cpu) in peers.iter().enumerate() {
        TIMER_ROUNDS[slot].store(0, Ordering::Release);
        narf_scheduler::spawn_with_spec(
            async move {
                for _ in 0..ROUNDS {
                    narf_time::sleep_ns(200_000).await;
                    TIMER_ROUNDS[slot].fetch_add(1, Ordering::AcqRel);
                }
            },
            pinned(cpu),
        );
    }
    let done = wait_for(10_000_000_000, || {
        (0..peers.len()).all(|slot| TIMER_ROUNDS[slot].load(Ordering::Acquire) >= ROUNDS)
    });
    let mut worst = 0u64;
    for (i, &cpu) in peers.iter().enumerate() {
        let received = resched_rcvd(cpu) - before[i];
        let idles = narf_scheduler::schedstat::cpu_schedstat(cpu).sched_goidle - goidle_before[i];
        report(format_args!(
            "timer wakes cpu{cpu}: {ROUNDS} sleeps, {idles} idle entries, resched received {received}"
        ));
        worst = worst.max(received);
    }
    if !done {
        return TestResult::Fail("timer-driven sleepers did not finish within 10 s");
    }
    if worst > ROUNDS + ROUNDS / 4 {
        return TestResult::Fail("timer-driven wakes cost more than one reschedule IPI each");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/ipi_rate", smoke_ipi_rate_timer_driven_wakes);

/// A CPU idling in a polling state (MWAIT) still wakes for an interrupt that
/// is not a wake: a TLB-shootdown request published to it is serviced within
/// a bound, and it then returns to polling idle.
fn smoke_ipi_polling_idle_wakes_on_irq() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    if !settle_idle(cpu, true) {
        return TestResult::Skip("the peer does not idle in a polling state (no usable MWAIT)");
    }
    let before = crate::x86_64::ipi::ever_received(cpu as u32);
    crate::x86_64::ipi::__publish_for_test(cpu as u32, 0xFFFF_FFFF_8000_6000, 1, 0);
    crate::x86_64::apic::send_fixed_ipi_cpu(cpu, VECTOR_TLB_SHOOTDOWN);
    let serviced = wait_for(20_000_000, || {
        crate::x86_64::ipi::ever_received(cpu as u32) > before
    });
    if !serviced {
        crate::x86_64::ipi::__clear_for_test(cpu as u32);
        return TestResult::Fail("a CPU in MWAIT idle did not take an interrupt within 20 ms");
    }
    if !settle_idle(cpu, true) {
        return TestResult::Fail("the CPU did not return to polling idle after the interrupt");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/ipi_rate", smoke_ipi_polling_idle_wakes_on_irq);

/// Unmap `pages` pages from `base` as the drain of a `vfree` does, and free
/// their frames. `vfree` itself only queues the range (`deferred_free`), and any
/// CPU may be the one that drains the queue. Returns how many were mapped.
///
/// # Safety
/// `root` is the live kernel root, and `base` a live `valloc` allocation of that
/// many pages which nothing references any more. The caller still owes its
/// `vfree`, which skips the pages that are gone.
unsafe fn unmap_as_vfree(root: PhysAddr, base: u64, pages: u64) -> u64 {
    // SAFETY: forwarded; `valloc` maps no global leaf.
    unsafe {
        narf_memory::paging::unmap_kernel_pages(root, VirtAddr::new(base), pages, &mut |pa| {
            narf_memory::frame::free_frame(narf_memory::frame::PhysFrame::new(pa))
        })
    }
}

/// Unmapping a 200-page kernel range sends one shootdown per peer, not one
/// per page or per lock hold (Linux: one `flush_tlb_kernel_range` per
/// `vunmap`).
fn smoke_ipi_rate_kernel_unmap_is_one_shootdown() -> TestResult {
    const PAGES: usize = 200;
    if peers().is_empty() {
        return TestResult::Skip("needs a second CPU");
    }
    let me = narf_lib::percpu::current_cpu() as u32;
    let Some(root) = narf_memory::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    let Some(ptr) = narf_memory::vmalloc::valloc(PAGES * 4096) else {
        return TestResult::Skip("vmalloc window exhausted");
    };
    // SAFETY: freshly allocated; touch every page so every leaf exists.
    unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0x5a, PAGES * 4096) };
    let before = crate::x86_64::ipi::cpu_stats(me);
    // SAFETY: allocated above with this size and no longer referenced.
    let unmapped = unsafe { unmap_as_vfree(root, ptr.as_ptr() as u64, PAGES as u64) };
    let after = crate::x86_64::ipi::cpu_stats(me);
    // SAFETY: as above. Only the addresses and the page tables are left.
    unsafe { narf_memory::vmalloc::vfree(ptr, PAGES * 4096) };
    let requests = after.kernel_requests - before.kernel_requests;
    report(format_args!(
        "unmap of {unmapped} pages: {requests} kernel shootdown requests, {} IPIs",
        after.ipis_sent - before.ipis_sent
    ));
    if unmapped != PAGES as u64 {
        return TestResult::Fail("the unmap did not find every page");
    }
    // None if the host has every peer scheduled out (`try_flush_preempted`).
    if requests > 1 {
        return TestResult::Fail("a kernel unmap sent more than one shootdown");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/ipi_rate",
    smoke_ipi_rate_kernel_unmap_is_one_shootdown
);

// ── interrupts/masked_wait ──────────────────────────────────────────────

const MASKED_ROUNDS: u64 = 500;
static MASKED_READY: AtomicBool = AtomicBool::new(false);
static MASKED_DONE: AtomicBool = AtomicBool::new(false);
static MASKED_FAILED: AtomicU64 = AtomicU64::new(0);
static MASKED_BOOT_CPU: AtomicUsize = AtomicUsize::new(0);

fn call_nop(arg: u64) -> u64 {
    arg
}

/// Serve other CPUs' requests until `done`, as any masked wait must. The
/// test harness may run the boot CPU with interrupts masked.
fn serve_until(ns: u64, done: impl Fn() -> bool) -> bool {
    wait_for(ns, || {
        narf_lib::sync::service_masked_spin();
        done()
    })
}

/// The boot CPU sends shootdowns to a peer while the peer runs `request`
/// against the boot CPU, both with interrupts masked. `request` returns
/// whether it was served; a count of the others is returned.
fn shoot_against(cpu: usize, request: fn(usize) -> bool) -> Result<u64, &'static str> {
    MASKED_READY.store(false, Ordering::SeqCst);
    MASKED_DONE.store(false, Ordering::SeqCst);
    MASKED_FAILED.store(0, Ordering::SeqCst);
    MASKED_BOOT_CPU.store(narf_lib::percpu::current_cpu(), Ordering::SeqCst);
    narf_scheduler::spawn_with_spec(
        async move {
            narf_lib::sync::without_interrupts(|| {
                MASKED_READY.store(true, Ordering::SeqCst);
                let boot = MASKED_BOOT_CPU.load(Ordering::SeqCst);
                for _ in 0..MASKED_ROUNDS {
                    if !request(boot) {
                        MASKED_FAILED.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
            });
            MASKED_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    if !serve_until(1_000_000_000, || MASKED_READY.load(Ordering::SeqCst)) {
        return Err("the peer never started");
    }
    let target = narf_lib::cpumask::CpuMask::single(cpu);
    narf_lib::sync::without_interrupts(|| {
        for _ in 0..MASKED_ROUNDS {
            // SAFETY: CPL=0 with the shootdown vector installed; flushing a
            // page nobody changed is harmless.
            unsafe { crate::x86_64::ipi::shoot_range_mask(USER_VA, 1, 0, &target) };
        }
    });
    if !serve_until(20_000_000_000, || MASKED_DONE.load(Ordering::SeqCst)) {
        return Err("the peer never finished");
    }
    Ok(MASKED_FAILED.load(Ordering::SeqCst))
}

/// A shootdown sender and a CPU that calls it, or asks it for a barrier,
/// each wait for the other with interrupts masked. The call can time out, so
/// it goes first: if the sender does not serve it, this fails instead of
/// hanging in the barrier, which cannot.
fn smoke_shootdown_and_call_wait_for_each_other() -> TestResult {
    if !narf_lib::smp::remote_barrier_available() {
        return TestResult::Skip("no cross-CPU barrier interrupt");
    }
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    match shoot_against(cpu, |boot| {
        narf_lib::smp_call::call_on_cpu(boot as u32, call_nop, 7) == Ok(7)
    }) {
        Ok(0) => {}
        Ok(_) => return TestResult::Fail("a waiting shootdown sender did not serve a call"),
        Err(why) => return TestResult::Fail(why),
    }
    match shoot_against(cpu, |boot| {
        narf_lib::smp::remote_barrier(&narf_lib::cpumask::CpuMask::single(boot))
    }) {
        Ok(0) => TestResult::Pass,
        Ok(_) => TestResult::Fail("a barrier against a shootdown sender failed"),
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "interrupts/masked_wait",
    smoke_shootdown_and_call_wait_for_each_other
);

/// 0 until the callback runs, 1 while it waits for the canceller, 2 when it
/// was served, 3 when it was not.
static CANCEL_CALLBACK: AtomicUsize = AtomicUsize::new(0);

fn calls_the_canceller(_: &narf_time::hrtimer::HrTimer) -> narf_time::hrtimer::HrtimerRestart {
    CANCEL_CALLBACK.store(1, Ordering::SeqCst);
    // Long enough for the canceller to mask and start waiting.
    let _ = wait_for(5_000_000, || false);
    let boot = MASKED_BOOT_CPU.load(Ordering::SeqCst) as u32;
    let served = narf_lib::smp_call::call_on_cpu(boot, call_nop, 9) == Ok(9);
    CANCEL_CALLBACK.store(if served { 2 } else { 3 }, Ordering::SeqCst);
    narf_time::hrtimer::HrtimerRestart::NoRestart
}

static CANCEL_TIMER: narf_time::hrtimer::HrTimer = narf_time::hrtimer::HrTimer::new(
    calls_the_canceller,
    narf_time::hrtimer::ClockId::Monotonic,
    narf_time::hrtimer::HrtimerMode::ABS_HARD,
);

/// `hrtimer_cancel` with interrupts masked waits for a callback that itself
/// waits for the cancelling CPU.
fn smoke_hrtimer_cancel_serves_the_callback() -> TestResult {
    use narf_time::hrtimer::{hrtimer_cancel, hrtimer_start_on, HrtimerMode};
    if !narf_lib::smp::remote_barrier_available() {
        return TestResult::Skip("no cross-CPU barrier interrupt");
    }
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    narf_time::hrtimer::hrtimers_prepare_cpu(cpu);
    CANCEL_CALLBACK.store(0, Ordering::SeqCst);
    MASKED_BOOT_CPU.store(narf_lib::percpu::current_cpu(), Ordering::SeqCst);
    let at = narf_time::monotonic_ns() + 1_000_000;
    // SAFETY: the timer is a static.
    unsafe { hrtimer_start_on(&CANCEL_TIMER, cpu, at, 0, HrtimerMode::ABS) };
    let running = serve_until(1_000_000_000, || {
        CANCEL_CALLBACK.load(Ordering::SeqCst) == 1
    });
    narf_lib::sync::without_interrupts(|| hrtimer_cancel(&CANCEL_TIMER));
    match (running, CANCEL_CALLBACK.load(Ordering::SeqCst)) {
        (true, 2) => TestResult::Pass,
        (true, _) => TestResult::Fail("hrtimer_cancel left its CPU deaf to the callback"),
        (false, _) => TestResult::Skip("the peer's timer did not fire in time"),
    }
}
kernel_test_in!(
    "interrupts/masked_wait",
    smoke_hrtimer_cancel_serves_the_callback
);

// ── interrupts/tlb_smp ──────────────────────────────────────────────────

const USER_VA: u64 = 0x0000_0080_0000_0000;

/// Load `space` on this CPU through `AddressSpace::activate` and return the
/// CR3 to restore.
fn enter_space(space: &AddressSpace) -> Option<u64> {
    // SAFETY: CPL=0 read.
    let saved = unsafe { narf_arch::x86_64::cr::read_cr3() };
    space.activate().ok()?;
    Some(saved)
}

/// Reload `saved` exactly as `activate` would, so the residency and
/// deferred-flush protocol sees this CPU's CR3 again.
fn leave_space(saved: u64) {
    let root = saved & 0x000F_FFFF_FFFF_F000;
    let tag = (saved & 0xFFF) as u16;
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu() as u32;
        if narf_memory::tlb_shootdown::begin_context_load(cpu, tag, root) {
            // SAFETY: CPL=0; over-invalidation is always correct.
            unsafe { narf_memory::x86_64::paging::flush_nonglobal_all_pcids_local() };
        }
        let value = root | u64::from(tag) | if tag != 0 { 1u64 << 63 } else { 0 };
        // SAFETY: `saved` was this CPU's live CR3 before `enter_space`.
        unsafe { narf_arch::x86_64::cr::write_cr3(value) };
        narf_memory::tlb_shootdown::finish_context_load(cpu, tag, root);
    });
}

/// Read a word through the current CR3 from kernel mode.
fn read_word(va: u64) -> u64 {
    // SAFETY: callers read only VAs mapped in the CR3 they just loaded.
    unsafe {
        narf_arch::x86_64::smap::with_user_access(|| core::ptr::read_volatile(va as *const u64))
    }
}

/// Fault-tolerant read for a VA that may be unmapped mid-change.
fn try_read_word(va: u64) -> Option<u64> {
    let mut out = 0u64;
    // SAFETY: the kernel side is a live local; the user side may fault.
    unsafe {
        narf_arch::x86_64::smap::copy_user_guarded(
            (&mut out as *mut u64).cast(),
            va as *const u8,
            8,
        )
    }
    .ok()
    .map(|()| out)
}

fn frame_with(value: u64) -> Option<PhysAddr> {
    let frame = narf_memory::alloc_frame().ok()?.start_address();
    // SAFETY: a fresh frame through the direct map.
    unsafe { frame.kernel_mut_ptr::<u64>().write_volatile(value) };
    Some(frame)
}

fn map_user_page(space: &AddressSpace, value: u64) -> bool {
    let Some(frame) = frame_with(value) else {
        return false;
    };
    space
        .map_region(Region {
            base: VirtAddr::new(USER_VA),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame].into(),
        })
        .is_ok()
        // SAFETY: fresh user root built by `new_for_user`.
        && unsafe { space.materialize() }.is_ok()
}

/// Replace the page at `USER_VA` with a new frame holding `value` through
/// the real munmap path (`unmap_region` → owner-targeted shootdown).
fn remap_user_page(space: &AddressSpace, value: u64) -> bool {
    space.unmap_region(VirtAddr::new(USER_VA)).is_ok() && map_user_page(space, value)
}

static PHASE: AtomicUsize = AtomicUsize::new(0);
static PEER_SAW: AtomicU64 = AtomicU64::new(0);
static PEER_DONE: AtomicBool = AtomicBool::new(false);

fn new_space(value: u64) -> Option<Arc<AddressSpace>> {
    // SAFETY: builds a fresh user root sharing the kernel half.
    let space = Arc::new(unsafe { AddressSpace::new_for_user() }.ok()?);
    map_user_page(&space, value).then_some(space)
}

/// Shared shape of the user-TLB smokes: the peer loads `space`, reads the
/// page (caching `1`), runs `after_first_read`, signals, waits for the boot
/// CPU to replace the page with `2`, runs `before_second_read`, reads again.
fn user_tlb_case(
    name: &'static str,
    after_first_read: fn(&AddressSpace, &AddressSpace) -> Option<u64>,
    before_second_read: fn(&AddressSpace, Option<u64>),
) -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let (Some(space), Some(other)) = (new_space(1), new_space(7)) else {
        return TestResult::Skip("could not build test address spaces");
    };
    PHASE.store(0, Ordering::SeqCst);
    PEER_SAW.store(0, Ordering::SeqCst);
    PEER_DONE.store(false, Ordering::SeqCst);
    let (a, b) = (space.clone(), other.clone());
    narf_scheduler::spawn_with_spec(
        async move {
            let Some(saved) = enter_space(&a) else {
                PEER_DONE.store(true, Ordering::SeqCst);
                return;
            };
            let first = read_word(USER_VA);
            let token = after_first_read(&a, &b);
            PHASE.store(if first == 1 { 1 } else { 9 }, Ordering::SeqCst);
            let _ = wait_for(2_000_000_000, || PHASE.load(Ordering::SeqCst) == 2);
            before_second_read(&a, token);
            PEER_SAW.store(read_word(USER_VA), Ordering::SeqCst);
            leave_space(saved);
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    if !wait_for(1_000_000_000, || PHASE.load(Ordering::SeqCst) != 0) {
        return TestResult::Fail("the peer never loaded the address space");
    }
    let remapped = PHASE.load(Ordering::SeqCst) == 1 && remap_user_page(&space, 2);
    PHASE.store(2, Ordering::SeqCst);
    let done = wait_for(2_000_000_000, || PEER_DONE.load(Ordering::SeqCst));
    let saw = PEER_SAW.load(Ordering::SeqCst);
    report(format_args!(
        "{name}: cpu{cpu} tag {} read {saw} after the remap",
        space.translation_tag()
    ));
    if !remapped || !done {
        return TestResult::Fail("the test could not drive both CPUs through the remap");
    }
    if saw != 2 {
        return TestResult::Fail("a peer used a stale translation after the shootdown returned");
    }
    TestResult::Pass
}

/// The peer keeps running the address space: the munmap interrupts it.
fn smoke_tlb_unmap_seen_by_running_peer() -> TestResult {
    user_tlb_case("running peer", |_, _| None, |_, _| {})
}
kernel_test_in!("interrupts/tlb_smp", smoke_tlb_unmap_seen_by_running_peer);

/// The peer switches to another address space before the munmap, so it is
/// not interrupted but owes a flush; switching back must pay it before the
/// stale translation can be used (Linux `switch_mm_irqs_off` `tlb_gen`).
fn smoke_tlb_unmap_seen_after_switch_back() -> TestResult {
    user_tlb_case(
        "switch-away peer",
        |_, other| enter_space(other),
        |space, saved_other| {
            if let Some(saved) = saved_other {
                let _ = saved;
                let _ = space.activate();
            }
        },
    )
}
kernel_test_in!("interrupts/tlb_smp", smoke_tlb_unmap_seen_after_switch_back);

/// The peer leaves the address space and idles through the munmap (idle
/// deferral), then loads it again and reads.
fn smoke_tlb_unmap_seen_by_idle_peer() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = new_space(1) else {
        return TestResult::Skip("could not build a test address space");
    };
    PEER_SAW.store(0, Ordering::SeqCst);
    // First visit: load, read (cache), leave, park.
    let a = space.clone();
    PEER_DONE.store(false, Ordering::SeqCst);
    narf_scheduler::spawn_with_spec(
        async move {
            if let Some(saved) = enter_space(&a) {
                PEER_SAW.store(read_word(USER_VA), Ordering::SeqCst);
                leave_space(saved);
            }
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    if !wait_for(1_000_000_000, || PEER_DONE.load(Ordering::SeqCst))
        || PEER_SAW.load(Ordering::SeqCst) != 1
    {
        return TestResult::Fail("the peer did not read the first mapping");
    }
    let idled = settle_idle(cpu, false);
    if !remap_user_page(&space, 2) {
        return TestResult::Skip("could not remap the test page");
    }
    let a = space.clone();
    PEER_DONE.store(false, Ordering::SeqCst);
    narf_scheduler::spawn_with_spec(
        async move {
            if let Some(saved) = enter_space(&a) {
                PEER_SAW.store(read_word(USER_VA), Ordering::SeqCst);
                leave_space(saved);
            }
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    let done = wait_for(1_000_000_000, || PEER_DONE.load(Ordering::SeqCst));
    let saw = PEER_SAW.load(Ordering::SeqCst);
    report(format_args!(
        "idle peer: cpu{cpu} idled {idled}, tag {}, read {saw} after the remap",
        space.translation_tag()
    ));
    if !done || saw != 2 {
        return TestResult::Fail("an idle peer used a stale translation after waking");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/tlb_smp", smoke_tlb_unmap_seen_by_idle_peer);

static RACE_PUBLISHED: AtomicU64 = AtomicU64::new(0);
static RACE_STALE: AtomicU64 = AtomicU64::new(0);
static RACE_READS: AtomicU64 = AtomicU64::new(0);
static RACE_STOP: AtomicBool = AtomicBool::new(false);

/// Concurrent unmap/access: the peer reads the page in a loop while the boot
/// CPU replaces it 200 times. Once generation `g` is published (its munmap
/// shootdown returned and the new page is mapped), no later read may return
/// an older generation.
fn smoke_tlb_concurrent_unmap_access_race() -> TestResult {
    const GENERATIONS: u64 = 200;
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = new_space(1) else {
        return TestResult::Skip("could not build a test address space");
    };
    RACE_PUBLISHED.store(1, Ordering::SeqCst);
    RACE_STALE.store(0, Ordering::SeqCst);
    RACE_READS.store(0, Ordering::SeqCst);
    RACE_STOP.store(false, Ordering::SeqCst);
    PEER_DONE.store(false, Ordering::SeqCst);
    let a = space.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            if let Some(saved) = enter_space(&a) {
                while !RACE_STOP.load(Ordering::SeqCst) {
                    let floor = RACE_PUBLISHED.load(Ordering::SeqCst);
                    if let Some(seen) = try_read_word(USER_VA) {
                        RACE_READS.fetch_add(1, Ordering::Relaxed);
                        if seen < floor {
                            RACE_STALE.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
                leave_space(saved);
            }
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    let _ = wait_for(100_000_000, || RACE_READS.load(Ordering::Relaxed) > 0);
    let mut remapped = true;
    for generation in 2..=GENERATIONS {
        remapped &= remap_user_page(&space, generation);
        RACE_PUBLISHED.store(generation, Ordering::SeqCst);
        if !remapped {
            break;
        }
    }
    let _ = wait_for(10_000_000, || false);
    RACE_STOP.store(true, Ordering::SeqCst);
    let done = wait_for(1_000_000_000, || PEER_DONE.load(Ordering::SeqCst));
    let stale = RACE_STALE.load(Ordering::SeqCst);
    report(format_args!(
        "race: cpu{cpu} tag {} {} reads over {GENERATIONS} remaps, {stale} stale",
        space.translation_tag(),
        RACE_READS.load(Ordering::Relaxed)
    ));
    if !remapped || !done {
        return TestResult::Fail("the race could not run to completion");
    }
    if stale != 0 {
        return TestResult::Fail("a peer read a page generation older than the published one");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/tlb_smp", smoke_tlb_concurrent_unmap_access_race);

/// Shared shape of the cases below: the peer loads `space`, reads `va`
/// (caching its translation) and must see `first`, then waits while the boot
/// CPU runs `mutate`, and reads `va` again. Returns the second read, or
/// `u64::MAX` when it faulted.
///
/// The peer keeps interrupts masked from the first read to the second and
/// services shootdowns by polling, so the only invalidation it performs in
/// between is one the boot CPU's shootdown asked for. With interrupts open,
/// QEMU's TCG dropped the peer's soft TLB on its own often enough that these
/// cases passed with the missed shootdown present.
fn peer_reread(
    space: &Arc<AddressSpace>,
    cpu: usize,
    va: u64,
    first: u64,
    mutate: impl FnOnce() -> bool,
) -> Result<u64, &'static str> {
    PHASE.store(0, Ordering::SeqCst);
    PEER_SAW.store(0, Ordering::SeqCst);
    PEER_DONE.store(false, Ordering::SeqCst);
    let a = space.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            let Some(saved) = enter_space(&a) else {
                PEER_DONE.store(true, Ordering::SeqCst);
                return;
            };
            narf_lib::sync::without_interrupts(|| {
                let seen = read_word(va);
                PHASE.store(if seen == first { 1 } else { 9 }, Ordering::SeqCst);
                let _ = wait_for(2_000_000_000, || {
                    // SAFETY: CPL=0; consumes only this CPU's pending requests.
                    unsafe { crate::x86_64::ipi::poll_pending_shootdown() };
                    narf_lib::smp::service_pending_barriers();
                    PHASE.load(Ordering::SeqCst) == 2
                });
                PEER_SAW.store(try_read_word(va).unwrap_or(u64::MAX), Ordering::SeqCst);
            });
            leave_space(saved);
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    if !wait_for(1_000_000_000, || PHASE.load(Ordering::SeqCst) != 0) {
        return Err("the peer never loaded the address space");
    }
    let mutated = PHASE.load(Ordering::SeqCst) == 1 && mutate();
    PHASE.store(2, Ordering::SeqCst);
    let done = wait_for(2_000_000_000, || PEER_DONE.load(Ordering::SeqCst));
    if !mutated || !done {
        return Err("the test could not drive both CPUs through the change");
    }
    Ok(PEER_SAW.load(Ordering::SeqCst))
}

/// Pages in the region the wide munmap below retires: past the 512-page
/// ranged ceiling, so its invalidation is tag-wide.
const WIDE_PAGES: usize = 600;

/// A tag-wide invalidation of an address space on the tag-0 flushing
/// fallback (every address space on a machine without PCIDE+INVPCID, and
/// any address space after tag exhaustion) must reach a peer running it.
/// Before the fix the IPI fan-out dropped every tag-0 tag-wide request, so
/// after the munmap returned the peer still read the unmapped (and freed)
/// frame instead of faulting.
fn smoke_tlb_wide_unmap_seen_by_flushing_context_peer() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    // SAFETY: builds a fresh user root sharing the kernel half.
    let Ok(mut space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("could not build a test address space");
    };
    // SAFETY: no CPU has activated `space` yet.
    unsafe { space.__test_use_flushing_context() };
    let Some(old) = frame_with(1) else {
        return TestResult::Skip("frame allocator drained");
    };
    let mut phys = alloc::vec![PhysAddr::new(0); WIDE_PAGES];
    phys[0] = old;
    if space
        .map_region(Region {
            base: VirtAddr::new(USER_VA),
            len: (WIDE_PAGES as u64) << 12,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: phys.into(),
        })
        .is_err()
        // SAFETY: fresh user root built by `new_for_user`.
        || unsafe { space.materialize() }.is_err()
    {
        return TestResult::Fail("could not map the wide region");
    }
    let space = Arc::new(space);
    let saw = match peer_reread(&space, cpu, USER_VA, 1, || {
        space.unmap_region(VirtAddr::new(USER_VA)).is_ok()
    }) {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "wide unmap: cpu{cpu} tag {} read {saw:#x} after the munmap",
        space.translation_tag()
    ));
    if saw != u64::MAX {
        return TestResult::Fail(
            "a peer kept a tag-0 translation past a tag-wide munmap shootdown",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_wide_unmap_seen_by_flushing_context_peer
);

/// An in-place mremap grow publishes its tail with no invalidation of its
/// own, so it must first retire a still-deferred munmap of that VA. The peer
/// caches page Y; the boot CPU munmaps Y (a small private unmap, parked in
/// the deferred-flush quarantine), grows the neighbouring region X over Y's
/// VA and backs the new tail page with `2`. Before the fix the grow left the
/// quarantine undrained and the peer kept reading Y's old frame, so a store
/// through that translation would be lost once it was evicted.
fn smoke_tlb_grow_over_deferred_unmap_seen_by_peer() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = new_space(7) else {
        return TestResult::Skip("could not build a test address space");
    };
    let tail = USER_VA + 0x1000;
    let Some(old) = frame_with(1) else {
        return TestResult::Skip("frame allocator drained");
    };
    if space
        .map_region(Region {
            base: VirtAddr::new(tail),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![old].into(),
        })
        .is_err()
        // SAFETY: fresh user root built by `new_for_user`.
        || unsafe { space.materialize() }.is_err()
    {
        return TestResult::Fail("could not map the neighbouring page");
    }
    let saw = match peer_reread(&space, cpu, tail, 1, || {
        if space.punch_fixed(VirtAddr::new(tail), 0x1000).is_err()
            || space.grow_region(VirtAddr::new(USER_VA), 0x2000).is_err()
        {
            return false;
        }
        // SAFETY: the boot CPU never ran `space`, so it caches nothing for
        // the tail; the demand install edits `space`'s own root.
        if unsafe { space.demand_alloc_page(VirtAddr::new(tail)) }.is_err() {
            return false;
        }
        let Some(frame) = space
            .lookup(VirtAddr::new(tail))
            .and_then(|region| region.phys.get(1).copied())
            .filter(|frame| frame.raw() != 0)
        else {
            return false;
        };
        // SAFETY: the frame was just demand-allocated for the tail and is
        // reachable through the direct map.
        unsafe { frame.kernel_mut_ptr::<u64>().write_volatile(2) };
        true
    }) {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "grow over deferred unmap: cpu{cpu} tag {} read {saw:#x} from the tail",
        space.translation_tag()
    ));
    if saw != 2 {
        return TestResult::Fail("a peer read the grown tail through the unmapped page's frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_grow_over_deferred_unmap_seen_by_peer
);

/// A movable mremap lands in the first free hole, usually the VA of a
/// mapping the program just unmapped, and invalidates only its source. The
/// peer caches page Y; the boot CPU munmaps Y (parked in the deferred-flush
/// quarantine) and relocates a page holding `2` onto Y's VA. Before the fix
/// the relocation left the quarantine undrained and the peer kept reading
/// Y's old frame through the moved mapping.
fn smoke_tlb_relocate_over_deferred_unmap_seen_by_peer() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = new_space(7) else {
        return TestResult::Skip("could not build a test address space");
    };
    let hole = USER_VA + 0x1000;
    let source = USER_VA + 0x40_0000;
    let (Some(old), Some(moved)) = (frame_with(1), frame_with(2)) else {
        return TestResult::Skip("frame allocator drained");
    };
    if [(hole, old), (source, moved)].into_iter().any(|(va, frame)| {
        space
            .map_region(Region {
                base: VirtAddr::new(va),
                len: 0x1000,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![frame].into(),
            })
            .is_err()
    })
        // SAFETY: fresh user root built by `new_for_user`.
        || unsafe { space.materialize() }.is_err()
    {
        return TestResult::Fail("could not map the hole and source pages");
    }
    let saw = match peer_reread(&space, cpu, hole, 1, || {
        space.punch_fixed(VirtAddr::new(hole), 0x1000).is_ok()
            // SAFETY: both ranges lie in `space`'s own live root, which the
            // boot CPU edits without running it.
            && unsafe {
                space.relocate_region(
                    VirtAddr::new(source),
                    0x1000,
                    VirtAddr::new(hole),
                    0x1000,
                )
            }
            .is_ok()
    }) {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "relocate over deferred unmap: cpu{cpu} tag {} read {saw:#x} from the destination",
        space.translation_tag()
    ));
    if saw != 2 {
        return TestResult::Fail("a peer read the moved mapping through the unmapped page's frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_relocate_over_deferred_unmap_seen_by_peer
);

/// Growing the break republishes heap VA a brk shrink unmapped. The peer
/// caches the last heap page; the boot CPU trims it (a tail punch of the
/// heap mapping, parked in the deferred-flush quarantine), grows the break
/// back over it and backs the page with `2`. Before the fix the growth left
/// the quarantine undrained: the peer kept reading the trimmed page's frame
/// while every other CPU saw the new one.
fn smoke_tlb_brk_regrow_over_deferred_shrink_seen_by_peer() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    // SAFETY: builds a fresh user root sharing the kernel half.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("could not build a test address space");
    };
    let space = Arc::new(space);
    let tail = USER_VA + 0x1000;
    let (Some(kept), Some(old)) = (frame_with(7), frame_with(1)) else {
        return TestResult::Skip("frame allocator drained");
    };
    if space
        .map_region(Region {
            base: VirtAddr::new(USER_VA),
            len: 0x2000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![kept, old].into(),
        })
        .is_err()
        // SAFETY: fresh user root built by `new_for_user`.
        || unsafe { space.materialize() }.is_err()
    {
        return TestResult::Fail("could not map the heap");
    }
    let saw = match peer_reread(&space, cpu, tail, 1, || {
        if space.punch_fixed(VirtAddr::new(tail), 0x1000).is_err()
            || space
                .brk_extend_region(VirtAddr::new(USER_VA), tail, 1)
                .is_err()
        {
            return false;
        }
        // SAFETY: the boot CPU never ran `space`, so it caches nothing for
        // the tail; the demand install edits `space`'s own root.
        if unsafe { space.demand_alloc_page(VirtAddr::new(tail)) }.is_err() {
            return false;
        }
        let Some(frame) = space
            .lookup(VirtAddr::new(tail))
            .and_then(|region| {
                let index = ((tail - region.base.as_u64()) >> 12) as usize;
                region.phys.get(index).copied()
            })
            .filter(|frame| frame.raw() != 0)
        else {
            return false;
        };
        // SAFETY: the frame was just demand-allocated for the tail and is
        // reachable through the direct map.
        unsafe { frame.kernel_mut_ptr::<u64>().write_volatile(2) };
        true
    }) {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "brk regrow over deferred shrink: cpu{cpu} tag {} read {saw:#x} from the tail",
        space.translation_tag()
    ));
    if saw != 2 {
        return TestResult::Fail("a peer read the regrown heap through the trimmed page's frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_brk_regrow_over_deferred_shrink_seen_by_peer
);

/// Where the parked-unmap cases below put the page the peer caches: its own
/// 2 MiB granule, so unmapping it empties and detaches its page table and
/// the table parks in the deferred-flush quarantine beside the frame.
const PARKED_VA: u64 = USER_VA + 0x40_0000;

/// A fresh address space with one page holding `1` at [`PARKED_VA`], on the
/// tag-0 flushing fallback when `flushing` (every address space on a machine
/// without PCIDE+INVPCID).
fn space_with_page_to_park(flushing: bool) -> Option<Arc<AddressSpace>> {
    // SAFETY: builds a fresh user root sharing the kernel half.
    let mut space = unsafe { AddressSpace::new_for_user() }.ok()?;
    if flushing {
        // SAFETY: no CPU has activated `space` yet.
        unsafe { space.__test_use_flushing_context() };
    }
    let frame = frame_with(1)?;
    (space
        .map_region(Region {
            base: VirtAddr::new(PARKED_VA),
            len: 0x1000,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame].into(),
        })
        .is_ok()
        // SAFETY: fresh user root built by `new_for_user`.
        && unsafe { space.materialize() }.is_ok())
    .then(|| Arc::new(space))
}

/// A parked munmap sends no cross-CPU invalidation, so a peer may keep its
/// translation; what it must never reach through it is a frame the
/// allocator has handed out again. The peer caches the page, the boot CPU
/// munmaps it and then allocates and overwrites a batch of frames (the
/// allocator would return a just-freed frame first). The peer's read may
/// fault or still see the old contents, never the overwrite.
fn smoke_tlb_parked_unmap_frame_is_not_reused() -> TestResult {
    const POISON: u64 = 0xDEAD_F00D_DEAD_F00D;
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = space_with_page_to_park(false) else {
        return TestResult::Skip("could not build a test address space");
    };
    let mut taken = Vec::new();
    if taken.try_reserve_exact(64).is_err() {
        return TestResult::Skip("allocator drained");
    }
    let outcome = peer_reread(&space, cpu, PARKED_VA, 1, || {
        if space.punch_fixed(VirtAddr::new(PARKED_VA), 0x1000).is_err() {
            return false;
        }
        while taken.len() < taken.capacity() {
            let Ok(frame) = narf_memory::alloc_frame() else {
                break;
            };
            // SAFETY: a frame this test just allocated, through the direct map.
            unsafe {
                frame
                    .start_address()
                    .kernel_mut_ptr::<u64>()
                    .write_volatile(POISON)
            };
            taken.push(frame);
        }
        true
    });
    for frame in taken {
        narf_memory::free_frame(frame);
    }
    space.flush_deferred();
    let saw = match outcome {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "parked unmap: cpu{cpu} tag {} read {saw:#x} before the drain",
        space.translation_tag()
    ));
    if saw == POISON {
        return TestResult::Fail("a peer reached a reallocated frame through a parked munmap");
    }
    if saw != 1 && saw != u64::MAX {
        return TestResult::Fail("a peer read something other than the unmapped page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_parked_unmap_frame_is_not_reused
);

/// The peer caches the page, the boot CPU munmaps it (parked, page table
/// and all) and runs `drain`; the peer's next read must fault. The drain's
/// invalidation is the only one a parked unmap ever gets.
fn parked_unmap_drain_case(
    name: &'static str,
    flushing: bool,
    drain: fn(&AddressSpace) -> bool,
) -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(space) = space_with_page_to_park(flushing) else {
        return TestResult::Skip("could not build a test address space");
    };
    let saw = match peer_reread(&space, cpu, PARKED_VA, 1, || {
        space.punch_fixed(VirtAddr::new(PARKED_VA), 0x1000).is_ok() && drain(&space)
    }) {
        Ok(saw) => saw,
        Err(why) => return TestResult::Fail(why),
    };
    report(format_args!(
        "{name}: cpu{cpu} tag {} read {saw:#x} after the drain",
        space.translation_tag()
    ));
    if saw != u64::MAX {
        return TestResult::Fail("a peer kept a translation past the drain of a parked munmap");
    }
    TestResult::Pass
}

fn drain_explicitly(space: &AddressSpace) -> bool {
    space.flush_deferred();
    true
}

/// A second munmap that fills the batch: 600 pages, never touched, mapped
/// and unmapped in another part of the address space.
fn drain_by_filling_the_batch(space: &AddressSpace) -> bool {
    let base = VirtAddr::new(USER_VA + 0x4000_0000);
    let len = (WIDE_PAGES as u64) << 12;
    space
        .map_region(Region {
            base,
            len,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![PhysAddr::new(0); WIDE_PAGES].into(),
        })
        .is_ok()
        && space.punch_fixed(base, len).is_ok()
}

/// An explicit drain (reclaim, teardown) reaches a peer running the address
/// space under a lifetime tag.
fn smoke_tlb_parked_unmap_drain_seen_by_peer() -> TestResult {
    parked_unmap_drain_case("parked unmap drain", false, drain_explicitly)
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_parked_unmap_drain_seen_by_peer
);

/// The same on the tag-0 flushing fallback, where the drain's tag-wide
/// request has to be delivered as a full flush.
fn smoke_tlb_parked_unmap_drain_seen_by_flushing_context_peer() -> TestResult {
    parked_unmap_drain_case(
        "parked unmap drain, flushing context",
        true,
        drain_explicitly,
    )
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_parked_unmap_drain_seen_by_flushing_context_peer
);

/// A later munmap that takes the batch past its page threshold retires the
/// earlier parked unmap on the peer as well.
fn smoke_tlb_parked_unmap_retired_by_threshold_drain() -> TestResult {
    parked_unmap_drain_case(
        "parked unmap threshold drain",
        true,
        drain_by_filling_the_batch,
    )
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_parked_unmap_retired_by_threshold_drain
);

static KVA: AtomicU64 = AtomicU64::new(0);

/// A kernel (vmalloc) mapping the peer cached while running one address
/// space's PCID, then switched away from: unmapping it and mapping the VA to
/// a new frame must not leave the old translation live under that PCID.
/// INVLPG alone only reaches the current PCID (Intel SDM Vol. 3A §4.10.4.1).
fn smoke_tlb_kernel_unmap_flushes_other_pcids() -> TestResult {
    use narf_memory::x86_64::paging::{self, PtFlags};
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let (Some(space), Some(other)) = (new_space(1), new_space(7)) else {
        return TestResult::Skip("could not build test address spaces");
    };
    if space.translation_tag() == 0 {
        return TestResult::Skip("no PCIDs on this machine: every CR3 load flushes");
    }
    let Some(root) = narf_memory::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    let Some(ptr) = narf_memory::vmalloc::valloc(4096) else {
        return TestResult::Skip("vmalloc window exhausted");
    };
    let va = ptr.as_ptr() as u64;
    // SAFETY: freshly allocated page.
    unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
    KVA.store(va, Ordering::SeqCst);
    PHASE.store(0, Ordering::SeqCst);
    PEER_SAW.store(0, Ordering::SeqCst);
    PEER_DONE.store(false, Ordering::SeqCst);
    let (a, b) = (space.clone(), other.clone());
    narf_scheduler::spawn_with_spec(
        async move {
            let va = KVA.load(Ordering::SeqCst);
            let Some(saved) = enter_space(&a) else {
                PEER_DONE.store(true, Ordering::SeqCst);
                return;
            };
            // SAFETY: a live kernel page while PHASE < 2.
            let first = unsafe { core::ptr::read_volatile(va as *const u64) };
            let _ = b.activate();
            PHASE.store(if first == 1 { 1 } else { 9 }, Ordering::SeqCst);
            let _ = wait_for(2_000_000_000, || PHASE.load(Ordering::SeqCst) == 2);
            let _ = a.activate();
            // SAFETY: remapped to a live frame before PHASE 2.
            PEER_SAW.store(
                unsafe { core::ptr::read_volatile(va as *const u64) },
                Ordering::SeqCst,
            );
            leave_space(saved);
            PEER_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    if !wait_for(1_000_000_000, || PHASE.load(Ordering::SeqCst) != 0) {
        return TestResult::Fail("the peer never cached the kernel page");
    }
    let mut old = None;
    let new = frame_with(2);
    let flags = PtFlags::PRESENT | PtFlags::WRITABLE | PtFlags::NO_EXEC;
    let mut remapped = false;
    if let (1, Some(new)) = (PHASE.load(Ordering::SeqCst), new) {
        // SAFETY: the page is ours; the peer does not touch it until PHASE 2.
        unsafe {
            paging::unmap_kernel_pages(root, VirtAddr::new(va), 1, &mut |pa| old = Some(pa));
            remapped = paging::map_4kb(root, VirtAddr::new(va), new, flags).is_ok();
        }
    }
    PHASE.store(2, Ordering::SeqCst);
    let done = wait_for(2_000_000_000, || PEER_DONE.load(Ordering::SeqCst));
    let saw = PEER_SAW.load(Ordering::SeqCst);
    // Restore the original frame for vfree.
    if let Some(old) = old {
        // SAFETY: our page; `new` is released after the batch flush.
        unsafe {
            paging::unmap_kernel_pages(root, VirtAddr::new(va), 1, &mut |pa| {
                narf_memory::frame::free_frame(narf_memory::frame::PhysFrame::new(pa))
            });
            let _ = paging::map_4kb(root, VirtAddr::new(va), old, flags);
        }
    }
    // SAFETY: allocated above with this size.
    unsafe { narf_memory::vmalloc::vfree(ptr, 4096) };
    report(format_args!(
        "kernel page under tag {}: cpu{cpu} read {saw} after the remap",
        space.translation_tag()
    ));
    if !remapped || !done {
        return TestResult::Fail("the test could not drive both CPUs through the remap");
    }
    if saw != 2 {
        return TestResult::Fail(
            "a kernel translation cached under another PCID survived its unmap",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_kernel_unmap_flushes_other_pcids
);

// ── One section for both halves of an invalidation ──────────────────────

/// Which sender runs (its bit), the senders whose cross-CPU half was seen, and
/// those that reached it with interrupts on.
static SECTION_STEP: AtomicU64 = AtomicU64::new(0);
static SECTION_SEEN: AtomicU64 = AtomicU64::new(0);
static SECTION_OPEN: AtomicU64 = AtomicU64::new(0);
static SECTION_STARTED_OPEN: AtomicBool = AtomicBool::new(false);
static SECTION_DONE: AtomicBool = AtomicBool::new(false);

fn note_remote_half() {
    let step = SECTION_STEP.load(Ordering::SeqCst);
    SECTION_SEEN.fetch_or(step, Ordering::SeqCst);
    if narf_arch::interrupts_enabled() {
        SECTION_OPEN.fetch_or(step, Ordering::SeqCst);
    }
}

/// The production senders behind the memory hooks. `note` puts
/// [`note_remote_half`] in front of each.
fn install_senders(note: bool) {
    use crate::x86_64::ipi::{shoot_full, shoot_range, shoot_va};
    use narf_memory::{paging, tlb_shootdown};
    if note {
        paging::set_shootdown_hook(|va| {
            note_remote_half();
            // SAFETY: the shootdown vector is live; called by a flush helper.
            unsafe { shoot_va(va, 0) };
        });
        paging::set_range_shootdown_hook(|va, pages| {
            note_remote_half();
            // SAFETY: as above.
            unsafe { shoot_range(va, pages, 0) };
        });
        paging::set_full_shootdown_hook(|| {
            note_remote_half();
            // SAFETY: as above.
            unsafe { shoot_full() };
        });
        tlb_shootdown::set_ipi_fanout(|req, targets| {
            note_remote_half();
            crate::ipi_fanout_bridge(req, targets);
        });
    } else {
        // SAFETY: as above.
        paging::set_shootdown_hook(|va| unsafe { shoot_va(va, 0) });
        // SAFETY: as above.
        paging::set_range_shootdown_hook(|va, pages| unsafe { shoot_range(va, pages, 0) });
        // SAFETY: as above.
        paging::set_full_shootdown_hook(|| unsafe { shoot_full() });
        crate::install_tlb_shootdown_bridge();
    }
}

/// The cross-CPU half of a flush leaves out the CPU that sends it, so its task
/// must not move between the local flush and the choice of targets. A task with
/// interrupts on runs every sender, and each must reach its cross-CPU half with
/// interrupts masked. Before the change a timer tick in between could move it.
///
/// It looks at the start of the cross-CPU half only. A local flush that ran
/// before the mask began would not be seen here.
fn smoke_tlb_flush_cannot_move_between_its_halves() -> TestResult {
    use narf_memory::tlb_shootdown::{self, ShootdownRequest};
    use narf_memory::x86_64::paging;
    // A domain tag: its requests go to every online CPU, idle ones included.
    const TAG: u16 = 1;
    const NAMES: [&str; 7] = [
        "one page",
        "range",
        "all CPUs",
        "kernel unmap",
        "shootdown",
        "owned",
        "owned, freed tables",
    ];
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(root) = narf_memory::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    let Some(ptr) = narf_memory::vmalloc::valloc(4096) else {
        return TestResult::Skip("vmalloc window exhausted");
    };
    // The task owns the page from here on, however late it runs.
    let kva = ptr.as_ptr() as u64;
    SECTION_STEP.store(0, Ordering::SeqCst);
    SECTION_SEEN.store(0, Ordering::SeqCst);
    SECTION_OPEN.store(0, Ordering::SeqCst);
    SECTION_STARTED_OPEN.store(false, Ordering::SeqCst);
    SECTION_DONE.store(false, Ordering::SeqCst);
    install_senders(true);
    narf_scheduler::spawn_with_spec(
        async move {
            SECTION_STARTED_OPEN.store(narf_arch::interrupts_enabled(), Ordering::SeqCst);
            let va = VirtAddr::new(kva);
            let req = ShootdownRequest::for_va(TAG, USER_VA);
            for step in 0..NAMES.len() {
                SECTION_STEP.store(1 << step, Ordering::SeqCst);
                match step {
                    // SAFETY: CPL=0; flushing a live kernel page is harmless.
                    0 => unsafe { paging::invlpg_global(va) },
                    // SAFETY: as above.
                    1 => unsafe { paging::invlpg_global_range(va, 1) },
                    // SAFETY: CPL=0.
                    2 => unsafe { paging::flush_user_tlb_all_cpus() },
                    // SAFETY: allocated with this size and not used again but
                    // for the `vfree` below.
                    3 => unsafe {
                        unmap_as_vfree(root, kva, 1);
                    },
                    4 => tlb_shootdown::shootdown(req),
                    5 => tlb_shootdown::shootdown_owned(0, req),
                    _ => tlb_shootdown::shootdown_owned_freeing_tables(0, req),
                }
            }
            SECTION_STEP.store(0, Ordering::SeqCst);
            if let Some(ptr) = core::ptr::NonNull::new(kva as *mut u8) {
                // SAFETY: allocated with this size and not used again.
                unsafe { narf_memory::vmalloc::vfree(ptr, 4096) };
            }
            SECTION_DONE.store(true, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    // The harness may run this CPU masked, and it is a target of each flush.
    let done = wait_for(2_000_000_000, || {
        narf_lib::sync::service_masked_spin();
        SECTION_DONE.load(Ordering::SeqCst)
    });
    install_senders(false);
    if !done {
        return TestResult::Fail("the peer did not finish its flushes");
    }
    if !SECTION_STARTED_OPEN.load(Ordering::SeqCst) {
        return TestResult::Skip("the peer's task ran with interrupts masked");
    }
    let seen = SECTION_SEEN.load(Ordering::SeqCst);
    let open = SECTION_OPEN.load(Ordering::SeqCst);
    for (step, name) in NAMES.iter().enumerate() {
        if seen & (1 << step) == 0 || open & (1 << step) != 0 {
            report(format_args!(
                "{name}: seen {seen:#x}, with interrupts on {open:#x}"
            ));
        }
    }
    if seen != (1 << NAMES.len()) - 1 {
        return TestResult::Fail("a flush did not reach the other CPUs");
    }
    if open != 0 {
        return TestResult::Fail("a flush could move to another CPU between its two halves");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_flush_cannot_move_between_its_halves
);

// ── Ranges past the page ceiling ────────────────────────────────────────

/// The leaf entry of a mapped 4 KiB kernel page.
fn kernel_leaf(root: PhysAddr, va: u64) -> Option<*mut narf_memory::paging::PageTableEntry> {
    use narf_memory::paging::{PageTable, WalkIndices};
    let idx = WalkIndices::from_virt(VirtAddr::new(va));
    let mut table = root;
    for slot in [idx.pml4, idx.pdpt, idx.pd] {
        // SAFETY: a live kernel page table, read through the direct map.
        let entry = unsafe { &*table.kernel_ptr::<PageTable>() }.entries[slot];
        if !entry.is_present() {
            return None;
        }
        table = entry.addr();
    }
    let table = table.kernel_mut_ptr::<PageTable>();
    // SAFETY: as above; only the address is taken.
    Some(unsafe { core::ptr::addr_of_mut!((*table).entries[idx.pt]) })
}

/// A kernel range longer than the page ceiling drops everything on every CPU,
/// GLOBAL entries included (Linux `flush_tlb_kernel_range`). Both CPUs cache a
/// GLOBAL page, its leaf is changed, and a long range somewhere else is
/// flushed. Flushing that range page by page leaves the old entry in place.
fn smoke_tlb_long_kernel_range_drops_global_entries() -> TestResult {
    use narf_memory::paging::{self, PageTableEntry, PtFlags};
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let Some(root) = narf_memory::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    let Some(ptr) = narf_memory::vmalloc::valloc(4096) else {
        return TestResult::Skip("vmalloc window exhausted");
    };
    let va = ptr.as_ptr() as u64;
    // SAFETY: freshly allocated page.
    unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
    let (Some(leaf), Some(new)) = (kernel_leaf(root, va), frame_with(2)) else {
        // SAFETY: allocated above with this size.
        unsafe { narf_memory::vmalloc::vfree(ptr, 4096) };
        return TestResult::Skip("no memory for the replacement page");
    };
    // SAFETY: the leaf of our own page.
    let own = unsafe { leaf.read_volatile() };
    // SAFETY: our own page, which no other CPU uses yet.
    unsafe {
        leaf.write_volatile(PageTableEntry::from_raw(own.raw() | PtFlags::GLOBAL.bits()));
        paging::invlpg_global_range(VirtAddr::new(va), 1);
    }
    // The phase (0 start, 1 cached, 2 changed, 3 done) and what the peer read.
    let shared = Arc::new((AtomicUsize::new(0), AtomicU64::new(0)));
    let peer = shared.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            let first = read_word(va);
            peer.0.store(1, Ordering::SeqCst);
            let _ = wait_for(2_000_000_000, || peer.0.load(Ordering::SeqCst) == 2);
            // 9: the page did not even start as expected.
            let second = if first == 1 { read_word(va) } else { 9 };
            peer.1.store(second, Ordering::SeqCst);
            peer.0.store(3, Ordering::SeqCst);
        },
        pinned(cpu),
    );
    let reached = |phase: usize| {
        wait_for(2_000_000_000, || {
            narf_lib::sync::service_masked_spin();
            shared.0.load(Ordering::SeqCst) == phase
        })
    };
    let cached = reached(1);
    let (first, here) = narf_lib::sync::without_interrupts(|| {
        let first = read_word(va);
        // SAFETY: our own leaf and a live frame. The flushed range is user
        // address space, where a flush is always harmless.
        unsafe {
            leaf.write_volatile(PageTableEntry::new(new, own.flags() | PtFlags::GLOBAL));
            paging::invlpg_global_range(
                VirtAddr::new(USER_VA),
                paging::TLB_SINGLE_PAGE_FLUSH_CEILING + 1,
            );
        }
        (first, read_word(va))
    });
    let done = cached && {
        shared.0.store(2, Ordering::SeqCst);
        reached(3)
    };
    // SAFETY: back to the page's own, non-global leaf for vfree. INVLPG drops
    // the GLOBAL entry of the page it names.
    unsafe {
        leaf.write_volatile(own);
        paging::invlpg_global_range(VirtAddr::new(va), 1);
    }
    narf_memory::frame::free_frame(narf_memory::frame::PhysFrame::new(new));
    if !done {
        // The peer may still read the page, so it is not given back.
        return TestResult::Fail("the peer did not follow");
    }
    // SAFETY: allocated above with this size; the peer is done with it.
    unsafe { narf_memory::vmalloc::vfree(ptr, 4096) };
    let there = shared.1.load(Ordering::SeqCst);
    report(format_args!(
        "global page after a long range flush: {here} here, {there} on cpu{cpu}"
    ));
    if first != 1 {
        return TestResult::Fail("the page did not hold its first value");
    }
    if here != 2 {
        return TestResult::Fail("a GLOBAL entry survived a long flush on the CPU that sent it");
    }
    if there != 2 {
        return TestResult::Fail("a GLOBAL entry survived a long flush on another CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_long_kernel_range_drops_global_entries
);

/// The length in bytes of the last tag-1 request sent to other CPUs, 0 for a
/// tag-wide one.
static SENT_BYTES: AtomicU64 = AtomicU64::new(u64::MAX);

/// Other CPUs get a tagged range page by page up to Linux's
/// `tlb_single_page_flush_ceiling` and one flush of the tag past it.
fn smoke_tlb_long_tagged_range_is_sent_tag_wide() -> TestResult {
    use narf_memory::paging::TLB_SINGLE_PAGE_FLUSH_CEILING;
    use narf_memory::tlb_shootdown;
    // A domain tag: its requests go to every online CPU, idle ones included.
    const TAG: u16 = 1;
    if peers().is_empty() {
        return TestResult::Skip("needs a second CPU");
    }
    tlb_shootdown::set_ipi_fanout(|req, targets| {
        if req.tag == Some(TAG) {
            SENT_BYTES.store(req.size.unwrap_or(0), Ordering::SeqCst);
        }
        crate::ipi_fanout_bridge(req, targets);
    });
    let sent = |pages: u64| {
        SENT_BYTES.store(u64::MAX, Ordering::SeqCst);
        tlb_shootdown::shootdown_range(TAG, USER_VA, pages);
        SENT_BYTES.load(Ordering::SeqCst)
    };
    let short = sent(TLB_SINGLE_PAGE_FLUSH_CEILING);
    let long = sent(TLB_SINGLE_PAGE_FLUSH_CEILING + 1);
    crate::install_tlb_shootdown_bridge();
    if short != TLB_SINGLE_PAGE_FLUSH_CEILING * 4096 {
        return TestResult::Fail("a short range was not sent as a range");
    }
    if long != 0 {
        return TestResult::Fail("a long range was sent page by page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/tlb_smp",
    smoke_tlb_long_tagged_range_is_sent_tag_wide
);
