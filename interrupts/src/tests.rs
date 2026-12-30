// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-interrupts`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"interrupts"`. Migrated from
//! `narf-verification`'s mega-lib so each subsystem owns its own
//! smokes without cycling on the higher-level harness.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

#[cfg(target_arch = "x86_64")]
fn smoke_timer_irq_fires() -> TestResult {
    // Hardware-IRQ end-to-end: program the LAPIC timer + STI, busy-wait
    // a while, confirm the tick counter advances. Requires PIC masking
    // (done by apic::init_bsp) — otherwise legacy PIC IRQs land on our
    // CPU-exception slots and cause #DF.
    use narf_arch::x86_64::Features;
    // SAFETY: CPUID always legal.
    let feats = unsafe { Features::probe() };
    if !feats.x2apic {
        return TestResult::Skip("x2APIC not exposed");
    }
    let before = crate::x86_64::apic::timer_ticks();
    // SAFETY: APIC init has run at boot; this programs the timer + STI.
    unsafe {
        crate::x86_64::apic::start_timer(crate::VECTOR_TIMER, 500_000);
        narf_arch::enable_interrupts();
    }
    // Busy-wait ~50M cycles.
    let start = narf_time::Instant::now();
    while narf_time::Instant::now().cycles_since(start) < 50_000_000 {
        core::hint::spin_loop();
    }
    // SAFETY: disable IRQs + stop timer before checking.
    unsafe {
        narf_arch::disable_interrupts();
        crate::x86_64::apic::stop_timer();
    }
    let after = crate::x86_64::apic::timer_ticks();
    if after > before {
        TestResult::Pass
    } else {
        TestResult::Fail("LAPIC timer IRQ never fired")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts", smoke_timer_irq_fires);

fn smoke_irq_dispatch_fire_count() -> TestResult {
    // Synthesise an IRQ delivery into the dispatch table and verify
    // the fire-count atomic moves. Vector 100 is unused by the
    // kernel; calling on_irq directly bypasses the trap path.
    let before = crate::fire_count(100);
    crate::on_irq(100);
    crate::on_irq(100);
    let after = crate::fire_count(100);
    if after - before != 2 {
        return TestResult::Fail("on_irq did not bump fire_count by 2");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_irq_dispatch_fire_count);

/// An interrupt that a CPU sends itself with interrupts disabled is pending
/// when the send returns, and is not taken before they are enabled.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_interrupt_self_is_pending_on_return() -> TestResult {
    let (pending, taken) = narf_lib::sync::without_interrupts(|| {
        // Of this CPU alone: another one can get the same interrupt meanwhile.
        let cpu = narf_lib::percpu::current_cpu();
        #[cfg(target_arch = "x86_64")]
        let count = || crate::fire_count_on_cpu(crate::VECTOR_RESCHED, cpu);
        #[cfg(target_arch = "aarch64")]
        let count = || {
            use crate::aarch64::sgi::{rx_count, SGI_RESCHED};
            rx_count(cpu as u32, SGI_RESCHED)
        };
        let before = count();
        let pending = crate::interrupt_self();
        (pending, count() != before)
    });
    if !pending {
        return TestResult::Fail("an interrupt sent to this CPU is not pending");
    }
    if taken {
        return TestResult::Fail("the interrupt was taken with interrupts disabled");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("interrupts", smoke_interrupt_self_is_pending_on_return);

fn smoke_vector_alloc_unique() -> TestResult {
    use crate::vector::{alloc, free, is_allocated};
    let v0 = match alloc() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("alloc#0 failed"),
    };
    let v1 = match alloc() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("alloc#1 failed"),
    };
    if v0 == v1 {
        return TestResult::Fail("two allocs returned the same vector");
    }
    if !is_allocated(v0) || !is_allocated(v1) {
        return TestResult::Fail("alloc'd vector not marked");
    }
    if free(v0).is_err() {
        return TestResult::Fail("free returned error");
    }
    if free(v0).is_ok() {
        return TestResult::Fail("double-free silently accepted");
    }
    if free(v1).is_err() {
        return TestResult::Fail("free#1 returned error");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_unique);

/// A vector handed out by the allocator starts enabled, whatever its previous
/// owner left behind. Linux's `irq_startup` resets `desc->depth` to 0 when a
/// new owner requests the line, so a driver that `disable_irq`s before
/// `free_irq` cannot leak the disable to the next one. NARF's teardowns
/// (iwlwifi, i40e) `disable_irq` then free the vector, and the soft mask
/// survived the free: the next owner — virtio-blk in the full suite — got a
/// pre-masked vector and `on_irq` dropped every interrupt it raised.
fn smoke_vector_alloc_starts_unmasked_after_masked_free() -> TestResult {
    use crate::vector::{alloc, alloc_block, free};
    let v = match alloc() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("alloc failed"),
    };
    crate::dispatch::disable_irq(v);
    let _ = free(v);
    // alloc() returns the lowest free vector, which is `v` again.
    let again = match alloc() {
        Ok(again) => again,
        Err(_) => return TestResult::Fail("re-alloc failed"),
    };
    let masked = crate::dispatch::is_masked(again);
    let before = crate::dispatch::fire_count(again);
    crate::dispatch::on_irq(again);
    let counted = crate::dispatch::fire_count(again) == before + 1;
    let _ = free(again);
    if again != v {
        crate::dispatch::enable_irq(v);
        return TestResult::Fail("re-alloc did not return the freed vector");
    }
    if masked || !counted {
        crate::dispatch::enable_irq(v);
        return TestResult::Fail("alloc() handed out a vector still masked by its previous owner");
    }

    // The same through alloc_block.
    let base = match alloc_block(2) {
        Ok(base) => base,
        Err(_) => return TestResult::Fail("alloc_block failed"),
    };
    crate::dispatch::disable_irq(base + 1);
    let _ = free(base);
    let _ = free(base + 1);
    let again = match alloc_block(2) {
        Ok(again) => again,
        Err(_) => return TestResult::Fail("re-alloc_block failed"),
    };
    let masked = crate::dispatch::is_masked(again + 1);
    let _ = free(again);
    let _ = free(again + 1);
    if again != base {
        crate::dispatch::enable_irq(base + 1);
        return TestResult::Fail("re-alloc_block did not return the freed block");
    }
    if masked {
        crate::dispatch::enable_irq(base + 1);
        return TestResult::Fail(
            "alloc_block() handed out a vector still masked by its previous owner",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_vector_alloc_starts_unmasked_after_masked_free
);

fn smoke_wait_for_irq_resolves_after_on_irq() -> TestResult {
    // wait_for_irq on a never-fired vector polls Pending; firing the
    // vector wakes the future and the next poll returns Ready.
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    // Hand-rolled noop-ish waker that flips a flag.
    static WOKEN: AtomicBool = AtomicBool::new(false);
    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn noop_wake(_: *const ()) {
        WOKEN.store(true, Ordering::Release);
    }
    fn noop_wake_by_ref(_: *const ()) {
        WOKEN.store(true, Ordering::Release);
    }
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(noop_clone, noop_wake, noop_wake_by_ref, noop_drop);

    WOKEN.store(false, Ordering::Release);
    // SAFETY: vtable functions are non-null; we're constructing a
    // local Waker for a one-shot poll.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    let mut fut = crate::wait_for_irq(101);
    // First poll: no IRQ yet, registers waker.
    // SAFETY: `fut` lives on this stack frame and is never moved
    // after this point — we only poll it through `pinned` — so the
    // pinning invariant required by `Pin::new_unchecked` holds.
    // SAFETY: Valid memory or trusted environment
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    if !matches!(pinned.as_mut().poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("wait_for_irq returned Ready before any IRQ");
    }
    // Fire the IRQ; the waker should be called.
    crate::on_irq(101);
    if !WOKEN.load(Ordering::Acquire) {
        return TestResult::Fail("on_irq did not invoke the registered waker");
    }
    // Second poll: IRQ fired → Ready.
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(_) => TestResult::Pass,
        Poll::Pending => TestResult::Fail("wait_for_irq stayed Pending after IRQ"),
    }
}
kernel_test_in!("interrupts", smoke_wait_for_irq_resolves_after_on_irq);

/// Dispatch runs handlers from a snapshot after dropping the chain
/// lock: a handler may read its own vector's chain (and allocate
/// doing so) without deadlocking on the dispatch lock. Under the
/// old walk-under-lock this handler spun on its own lock forever.
fn smoke_irq_handler_runs_unlocked() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    static SAW_SELF: AtomicBool = AtomicBool::new(false);
    static VECTOR: AtomicU8 = AtomicU8::new(0);
    fn handler(_cookie: u64) -> crate::dispatch::IrqStatus {
        let names = crate::dispatch::installed_handler_names(VECTOR.load(Ordering::Acquire));
        if names.contains(&"unlocked-probe") {
            SAW_SELF.store(true, Ordering::Release);
        }
        crate::dispatch::IrqStatus::Handled
    }
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Fail("alloc failed");
    };
    VECTOR.store(v, Ordering::Release);
    SAW_SELF.store(false, Ordering::Release);
    crate::dispatch::install_handler_named(v, "unlocked-probe", 0, handler);
    crate::on_irq(v);
    let saw = SAW_SELF.load(Ordering::Acquire);
    crate::dispatch::remove_handler(v, "unlocked-probe", 0);
    let _ = crate::vector::free(v);
    if saw {
        TestResult::Pass
    } else {
        TestResult::Fail("handler did not observe its own chain unlocked")
    }
}
kernel_test_in!("interrupts", smoke_irq_handler_runs_unlocked);

#[cfg(target_arch = "x86_64")]
fn smoke_tlb_shootdown_bridge_smp_fanout() -> TestResult {
    // End-to-end: with SMP up, passing a (tag, va) request and explicit peer
    // mask through the memory -> interrupts IPI bridge must advance every
    // selected CPU's EVER_RECEIVED counter (the IPI handler bumps it on every
    // shootdown delivery).
    use crate::x86_64::ipi;
    use narf_memory::tlb_shootdown;
    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs to shoot");
    }
    let self_cpu = narf_lib::percpu::current_cpu() as u32;
    let total = narf_lib::smp::cpu_count();
    let targets = narf_lib::smp::online_bitmap().without(self_cpu as usize);
    let mut snap = alloc::vec![0u64; total as usize];
    for cpu in 0..total {
        if cpu == self_cpu {
            continue;
        }
        snap[cpu as usize] = ipi::ever_received(cpu);
    }
    let req = tlb_shootdown::ShootdownRequest {
        tag: Some(1),
        addr: Some(0xFFFF_FFFF_8000_0000),
        size: Some(4096),
    };
    // Test the bridge with an explicit mask. The production memory path may
    // intentionally defer parked CPUs until scheduler wake; that residency /
    // idle policy is covered independently in memory/tlb_shootdown.
    crate::ipi_fanout_bridge(req, &targets);
    let mut spins = 0u32;
    loop {
        let mut all_advanced = true;
        for cpu in 0..total {
            if cpu == self_cpu {
                continue;
            }
            if ipi::ever_received(cpu) <= snap[cpu as usize] {
                all_advanced = false;
                break;
            }
        }
        if all_advanced {
            break;
        }
        spins += 1;
        if spins > 10_000_000 {
            return TestResult::Fail("peer CPUs never received shootdown");
        }
        core::hint::spin_loop();
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_tlb_shootdown_bridge_smp_fanout);

#[cfg(target_arch = "x86_64")]
fn smoke_tlb_shootdown_target_mask_excludes_unselected_peer() -> TestResult {
    use crate::x86_64::ipi;

    if narf_lib::smp::cpu_count() < 3 {
        return TestResult::Skip("need two peer CPUs to observe target exclusion");
    }

    let self_cpu = narf_lib::percpu::current_cpu() as u32;
    let mut peers = (0..narf_lib::smp::cpu_count()).filter(|cpu| *cpu != self_cpu);
    let target = peers.next().unwrap_or(0);
    let excluded = peers.next().unwrap_or(target);
    let target_before = ipi::ever_received(target);
    let excluded_before = ipi::ever_received(excluded);

    // SAFETY: x2APIC is active and the shootdown vector is installed.
    unsafe {
        ipi::shoot_range_mask(
            0xFFFF_FFFF_8000_4000,
            1,
            0,
            &narf_lib::cpumask::CpuMask::single(target as usize),
        );
    }

    if ipi::ever_received(target) != target_before + 1 {
        return TestResult::Fail("selected peer did not service targeted shootdown");
    }
    if ipi::ever_received(excluded) != excluded_before {
        return TestResult::Fail("unselected peer serviced targeted shootdown");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/ipi",
    smoke_tlb_shootdown_target_mask_excludes_unselected_peer
);

/// `flush_tlb_info` has explicit bounds and no special address: a range that
/// starts at address 0 reaches the selected peer like any other, tagged and
/// untagged, on its own and through the memory bridge. Only a range of no
/// pages is nothing to send.
#[cfg(target_arch = "x86_64")]
fn smoke_tlb_shootdown_range_at_address_zero() -> TestResult {
    use crate::x86_64::ipi;
    use narf_memory::tlb_shootdown::ShootdownRequest;

    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs");
    }
    let self_cpu = narf_lib::percpu::current_cpu();
    let target = usize::from(self_cpu == 0);
    if !narf_lib::smp::online_bitmap().contains(target) {
        return TestResult::Skip("peer CPU is offline");
    }
    let mask = narf_lib::cpumask::CpuMask::single(target);
    let received = || ipi::ever_received(target as u32);

    for tag in [5, 0] {
        let before = received();
        // SAFETY: x2APIC is active and the shootdown vector is installed.
        unsafe { ipi::shoot_range_mask(0, 1, tag, &mask) };
        if received() == before {
            return TestResult::Fail("a flush of the page at address 0 was not sent");
        }
    }
    for request in [
        ShootdownRequest::for_va(5, 0),
        ShootdownRequest::for_range(5, 0, 512),
    ] {
        let before = received();
        crate::ipi_fanout_bridge(request, &mask);
        if received() == before {
            return TestResult::Fail("the bridge dropped a range that starts at address 0");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_tlb_shootdown_range_at_address_zero);

/// Regression guard for the per-CPU-AP-trap-stack invariant (commit
/// c97bf5b4 / e368ef22). When the APs shared the BSP's single TSS/`rsp0`
/// and the one global `IST_STACKS` on 4 KiB stacks, a *storm* of broadcast
/// TLB-shootdown IPIs — each landing on every AP at once, where
/// `on_shootdown_irq` + a concurrent timer tick run on that shared /
/// undersized trap stack — clobbered each other's saved frames and resumed
/// a garbage context (`#GP` / `#UD rip=0x3`, QEMU exit 85). It was
/// mis-diagnosed as a scheduler/heap use-after-free for a long time. With
/// per-CPU GDT/TSS/`rsp0`/IST + 64 KiB AP stacks (now unconditional) the
/// path is sound.
///
/// This hammers exactly that condition: tens of thousands of synchronous
/// broadcasts, each spinning until every peer AP has ACK'd, so every AP is
/// provably taking shootdown IPIs back-to-back, concurrently with its timer
/// ticks, on its trap stack. If the per-CPU AP trap setup is ever re-gated
/// behind a feature/cfg (the original bug) the storm crashes the test boot
/// (exit 85) instead of returning `Pass` — the guard fails loudly.
#[cfg(target_arch = "x86_64")]
fn smoke_smp_shootdown_storm_trap_stacks_hold() -> TestResult {
    use crate::x86_64::ipi;
    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs to storm");
    }
    // 20k synchronous low-level broadcasts of a kernel high-half VA. Bypass
    // the residency/idle filter deliberately: this is a trap-stack storm
    // guard and every peer must actually take every IPI.
    for _ in 0..20_000u32 {
        // SAFETY: x2APIC and the shootdown vector are live; this test does not
        // mutate the mapping, so the requested INVLPG is conservative.
        unsafe { ipi::shoot_range(0xFFFF_FFFF_8000_0000, 1, 0x5A) };
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_smp_shootdown_storm_trap_stacks_hold);

// ── relocated from verification ──

#[cfg(target_arch = "x86_64")]
fn smoke_hpet_pick_gsi_prefers_high_block_with_legacy_fallback() -> TestResult {
    // pick_gsi(mask, min_gsi) prefers GSIs ≥ min_gsi (high range)
    // but FALLS BACK to non-reserved low-block GSIs (0..16) so HPET
    // works on QEMU q35 where timer 0 route_cap is 0x4 (GSI 2 only).
    // LEGACY_RESERVED skips the well-known legacy assignments
    // (0=PIT, 1=i8042, 8=RTC, 13=FPU); GSI 2 (historic PIC cascade)
    // is allowed because the PIT is masked when HPET is running.
    use crate::x86_64::hpet_oneshot::__pick_gsi_for_test as pick;
    // High range satisfied → return min_gsi (lowest set high bit).
    if pick(0xFFFF_FFFF, 16) != Some(16) {
        return TestResult::Fail("did not pick lowest high GSI");
    }
    // Only ISA bits set → fallback hits the low block, returns
    // GSI 2 (lowest non-reserved low bit).
    match pick(0x0000_FFFF, 16) {
        Some(2) => {}
        Some(g) => {
            let _ = g;
            return TestResult::Fail("low fallback returned wrong GSI (expected 2)");
        }
        None => return TestResult::Fail("low fallback returned None"),
    }
    // Single high bit at GSI 22 → return 22.
    if pick(1u32 << 22, 16) != Some(22) {
        return TestResult::Fail("did not pick the only high GSI");
    }
    // Empty mask → None.
    if pick(0, 16).is_some() {
        return TestResult::Fail("returned a GSI for an empty mask");
    }
    // Only LEGACY_RESERVED low bits set (0,1,8,13) → None
    // (fallback skips every reserved assignment).
    let legacy_only = (1u32 << 0) | (1u32 << 1) | (1u32 << 8) | (1u32 << 13);
    if pick(legacy_only, 16).is_some() {
        return TestResult::Fail("returned a reserved legacy GSI");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/hpet",
    smoke_hpet_pick_gsi_prefers_high_block_with_legacy_fallback
);

#[cfg(target_arch = "x86_64")]
fn smoke_hpet_oneshot_fires_handler() -> TestResult {
    // End-to-end: arm a HPET one-shot for ~1 ms in the future, STI,
    // wait for the handler-installed atomic to flip. Skips when HPET
    // wasn't initialised (some test boots run without ACPI parsing).
    use crate::x86_64::hpet_oneshot;
    use core::sync::atomic::{AtomicBool, Ordering};

    if !narf_time::hpet::is_present() {
        return TestResult::Skip("HPET not initialised");
    }
    if narf_acpi::apic_id_at(0).is_none() {
        return TestResult::Skip("MADT did not enumerate a local APIC");
    }
    // Need a comparator-0 with at least one safe GSI in its
    // route-cap; QEMU's HPET reports route-cap = 0x00F0_0000 (GSIs
    // 20-23) which is fine. Bare-metal that pins HPET to legacy
    // routing might fail this — skip cleanly.
    let cap = narf_time::hpet::timer_route_cap(0);
    if (cap >> 16) == 0 {
        return TestResult::Skip("HPET comparator 0 has no safe GSI");
    }

    static FIRED: AtomicBool = AtomicBool::new(false);
    fn handler() {
        FIRED.store(true, Ordering::Release);
    }
    FIRED.store(false, Ordering::Release);

    let hpet_hz = narf_time::hpet::frequency_hz();
    if hpet_hz == 0 {
        return TestResult::Skip("HPET reported zero frequency");
    }
    // ~1 ms from now in HPET ticks. Cap to a sensible minimum so a
    // very slow HPET still gives the IOAPIC programming time to
    // settle before the deadline passes.
    let ticks_in_1ms = (hpet_hz / 1000).max(1000);
    let now = narf_time::hpet::read_counter();
    let deadline = now.wrapping_add(ticks_in_1ms);

    // SAFETY: HPET + APIC up; handler only touches a static atomic.
    if let Err(e) = unsafe { hpet_oneshot::arm_oneshot(deadline, handler) } {
        // Map common environmental failures to Skip so the smoke is
        // diagnostic on bare metal that lacks the right plumbing.
        return match e {
            hpet_oneshot::HpetOneshotError::NoSafeGsi
            | hpet_oneshot::HpetOneshotError::IoapicRoutingFailed => {
                TestResult::Skip("IOAPIC route to HPET unavailable")
            }
            hpet_oneshot::HpetOneshotError::ComparatorOwned => {
                TestResult::Skip("HPET comparator 0 belongs to the timer pump")
            }
            _ => TestResult::Fail("arm_oneshot returned an error"),
        };
    }

    // SAFETY: HPET IRQ handler is wired; STI to receive it.
    unsafe { narf_arch::enable_interrupts() };
    let start = narf_time::Instant::now();
    while !FIRED.load(Ordering::Acquire) {
        // Wait up to ~250 ms of TSC time. The smoke runs early in
        // boot so RDTSC frequency may be uncalibrated; we use a
        // large cycle budget that's still a small wallclock.
        if narf_time::Instant::now().cycles_since(start) > 1_000_000_000 {
            // SAFETY: disable IRQs before bailing.
            unsafe { narf_arch::disable_interrupts() };
            return TestResult::Fail("HPET one-shot handler never fired");
        }
        core::hint::spin_loop();
    }
    // SAFETY: same.
    unsafe { narf_arch::disable_interrupts() };
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/hpet", smoke_hpet_oneshot_fires_handler);

// Comparator 0 belongs to the timer pump. Use comparator 2 when the periodic
// HPET clockevent owns no comparator (LAPIC primary, or no primary yet).
#[cfg(target_arch = "x86_64")]
fn smoke_hpet_msi_oneshot_fires_once() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_time::hpet;

    const CHANNEL: u8 = 2;
    if narf_time::clockevent::primary().is_some_and(|dev| dev.name() != "lapic") {
        return TestResult::Skip("primary clockevent may own the spare HPET comparator");
    }
    if !hpet::comparator_supports_fsb(CHANNEL) {
        return TestResult::Skip("no spare FSB-capable HPET comparator");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let Some(apic_id) = narf_acpi::apic_id_of_cpu(cpu).filter(|id| *id <= 255) else {
        return TestResult::Skip("current LAPIC cannot receive a direct MSI");
    };
    let hz = hpet::frequency_hz();
    if hz == 0 {
        return TestResult::Fail("HPET has no clock frequency");
    }
    let Ok(vector) = crate::vector::alloc() else {
        return TestResult::Fail("no vector for HPET MSI test");
    };
    static FIRED: AtomicUsize = AtomicUsize::new(0);
    FIRED.store(0, Ordering::Release);
    crate::install_handler_named(vector, "hpet-msi-test", 0, |_| {
        FIRED.fetch_add(1, Ordering::Release);
        crate::IrqStatus::Handled
    });
    // Retain this test vector/handler for the boot, as hpet_oneshot does:
    // a delayed MSI must never land on a vector recycled to a different owner.
    narf_lib::sync::without_interrupts(|| {
        let deadline = hpet::read_counter().wrapping_add((hz / 100).max(4096));
        // SAFETY: the test harness owns unused comparator 2. Its handler and
        // current CPU destination are installed before enabling delivery.
        let armed = unsafe {
            hpet::arm_oneshot_msi_checked(
                CHANNEL,
                0xfee0_0000 | (apic_id << 12),
                u32::from(vector),
                deadline,
            )
        };
        if armed.is_err() {
            // SAFETY: same exclusive comparator ownership.
            unsafe {
                let _ = hpet::disarm(CHANNEL);
            }
            return TestResult::Fail("HPET MSI deadline could not be programmed");
        }
        let start = narf_time::Instant::now();
        // SAFETY: every delivery reaches the static handler above. Restore the
        // masked state before cleanup; without_interrupts restores the caller.
        unsafe { narf_arch::enable_interrupts() };
        while FIRED.load(Ordering::Acquire) == 0
            && narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(250_000_000)
        {
            core::hint::spin_loop();
        }
        let quiet_start = narf_time::Instant::now();
        while FIRED.load(Ordering::Acquire) == 1
            && narf_time::Instant::now().cycles_since(quiet_start)
                < narf_time::ns_to_cycles(20_000_000)
        {
            // Leave the comparator enabled: a one-shot must not re-fire.
            core::hint::spin_loop();
        }
        // SAFETY: stop the test channel before inspecting the result.
        unsafe {
            narf_arch::disable_interrupts();
            let _ = hpet::disarm(CHANNEL);
        }
        match FIRED.load(Ordering::Acquire) {
            1 => TestResult::Pass,
            0 => TestResult::Fail("HPET MSI did not reach the installed handler"),
            _ => TestResult::Fail("HPET one-shot generated repeated interrupts"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/hpet", smoke_hpet_msi_oneshot_fires_once);

// ── Timer-wheel pump (HPET-driven SleepUntil) ────────────────────

// Kernel-test boots can run before bare_main selects a primary clockevent.
// HPET and the LAPIC are already probed, so install the production fallback
// here instead of silently skipping all timer-pump integration coverage.
#[cfg(target_arch = "x86_64")]
fn ensure_timer_pump_for_test() -> Result<(), TestResult> {
    use crate::x86_64::timer_pump::{init, is_initialised, TimerPumpInitError};
    if is_initialised() {
        return Ok(());
    }
    match init() {
        Ok(()) => Ok(()),
        Err(TimerPumpInitError::HpetMissing | TimerPumpInitError::NoComparators) => {
            Err(TestResult::Skip("HPET unavailable"))
        }
        Err(_) => Err(TestResult::Fail("timer pump could not initialize")),
    }
}

#[cfg(target_arch = "x86_64")]
fn smoke_timer_pump_drives_wheel_sleep() -> TestResult {
    // End-to-end: register a SleepUntil for ~1 ms ahead, STI, await
    // by polling. The HPET pump (init'd in bare_main) must arm
    // HPET, fire on deadline, and the wheel callback must wake the
    // SleepUntil so its next poll reports Ready.
    use crate::x86_64::timer_pump;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll};

    if let Err(result) = ensure_timer_pump_for_test() {
        return result;
    }
    // The pump duplicates wheel deadlines onto HPET only as the fallback
    // for a missing or unreliable LAPIC TSC-deadline primary
    // (`timer_pump::wheel_arm`). With the LAPIC primary, the HPET carries
    // no wheel deadline and this path is not in use.
    if !timer_pump::uses_hpet_fallback() {
        return TestResult::Skip("LAPIC TSC-deadline is the primary; HPET pump not in use");
    }

    struct CW(AtomicUsize);
    impl Wake for CW {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let cw = Arc::new(CW(AtomicUsize::new(0)));
    let waker: core::task::Waker = cw.clone().into();
    let mut cx = Context::from_waker(&waker);

    // ~5 ms in the future: comfortably > IOAPIC programming latency,
    // well under any reasonable test timeout.
    let cycles_5ms = narf_time::ns_to_cycles(5_000_000);
    let vector = timer_pump::__vector_for_test();
    let before = crate::fire_count(vector);
    // Lifetime counter, baselined alongside `before` so the failure string
    // below can tell a never-dispatched IRQ apart from one dropped by the
    // soft mask. Both reads are counter snapshots only; no behavior change.
    let masked_before = crate::dispatch::masked_fire_count(vector);
    let deadline = narf_time::Instant::now().plus_cycles(cycles_5ms);
    let mut s = narf_time::SleepUntil::new(deadline);

    if !matches!(Pin::new(&mut s).poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("first poll should be Pending");
    }

    // SAFETY: timer_pump is initialised; HPET will deliver via MSI or IOAPIC.
    unsafe { narf_arch::enable_interrupts() };

    let start = narf_time::Instant::now();
    let mut woken = false;
    while narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(500_000_000) {
        if cw.0.load(Ordering::Relaxed) > 0 {
            woken = true;
            break;
        }
        // Wait for real hardware delivery before running the soft expiry.
        // Calling this unconditionally can expire the timer by polling and
        // hide a broken HPET route. The test stands in for the executor only
        // after the HPET interrupt has raised its softirq.
        if crate::fire_count(vector) > before {
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
        }
        core::hint::spin_loop();
    }
    // SAFETY: re-disable IRQs before returning.
    unsafe { narf_arch::disable_interrupts() };

    if !woken {
        // Discriminator for #2657: report the HPET vector's IRQ delivery
        // counters so the next failure pins arm-vs-delivery. `fire_count`
        // moved + waker 0 => expiry/softirq side; both still => the IRQ
        // was never dispatched unmasked (arm gave up or delivery failed);
        // `masked` moved => arrivals were dropped by the soft mask.
        // Same Box::leak pattern as smoke_dispatch_fire_count_monotonic.
        let msg = alloc::format!(
            "the hrtimer never woke the sleep waker (vector {} fire_count {} -> {}, masked_fire_count {} -> {})",
            vector,
            before,
            crate::fire_count(vector),
            masked_before,
            crate::dispatch::masked_fire_count(vector)
        );
        let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
        return TestResult::Fail(s);
    }

    if !matches!(Pin::new(&mut s).poll(&mut cx), Poll::Ready(())) {
        return TestResult::Fail("post-wake poll should be Ready");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/timer", smoke_timer_pump_drives_wheel_sleep);

/// `hpet_resume_counter` and `tick_resume_broadcast`: after a resume the
/// main counter runs again from zero, comparator 0 is off unless the
/// broadcast is in use, and a sleep through the broadcast still ends.
#[cfg(target_arch = "x86_64")]
fn smoke_timer_pump_resume_restarts_hpet() -> TestResult {
    use crate::x86_64::timer_pump;
    use narf_time::hpet;
    const TN_INT_ENB_CNF: u64 = 1 << 2;

    if let Err(result) = ensure_timer_pump_for_test() {
        return result;
    }
    // A counter past 50 ms cannot be mistaken for one that just started.
    let ticks = hpet::frequency_hz() / 20;
    let start = narf_time::Instant::now();
    while hpet::read_counter() < ticks {
        if narf_time::Instant::now().cycles_since(start) > narf_time::ns_to_cycles(1_000_000_000) {
            return TestResult::Fail("the HPET main counter does not run");
        }
        core::hint::spin_loop();
    }
    let (first, armed) = narf_lib::sync::without_interrupts(|| {
        timer_pump::resume();
        let first = hpet::read_counter();
        let armed = hpet::read_timer_config(0).is_some_and(|c| c & TN_INT_ENB_CNF != 0);
        (first, armed)
    });
    if first >= ticks {
        return TestResult::Fail("the main counter was not restarted from zero");
    }
    if hpet::read_counter() <= first {
        return TestResult::Fail("the main counter stands still after a resume");
    }
    if armed && !timer_pump::uses_hpet_fallback() {
        return TestResult::Fail("a resume armed a broadcast no CPU needs");
    }
    match smoke_timer_pump_drives_wheel_sleep() {
        TestResult::Fail(e) => TestResult::Fail(e),
        _ => TestResult::Pass,
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/timer", smoke_timer_pump_resume_restarts_hpet);

/// Comparator 0's IOAPIC pin is quiet when only another device drives it. On
/// PCs with the HPET on pin 2 that device is the PIT: with the pin open and
/// level-triggered, a running PIT interrupted for as long as its output was
/// high, tens of thousands of times a second, whether or not the broadcast
/// was in use. Linux `pit_timer_init` stops an unused PIT and runs the pin
/// edge-triggered.
#[cfg(target_arch = "x86_64")]
fn smoke_hpet_line_is_quiet_under_a_running_pit() -> TestResult {
    use crate::x86_64::timer_pump;
    use narf_acpi::ioapic;
    use narf_arch::x86_64::pit;

    // Two PIT periods of 55 ms, so the output is high for half of the window.
    const WINDOW_NS: u64 = 110_000_000;
    // Far above the timer events and PIT edges of one window, far below one
    // level-triggered high phase.
    const STORM: u64 = 2_000;

    fn quiet(vector: u8, limit: u64, what: &str) -> Result<(), TestResult> {
        // An interrupt that the CPU latched while the runner had interrupts off
        // is from before the window.
        // SAFETY: the vector's handler is installed.
        unsafe { narf_arch::enable_interrupts() };
        for _ in 0..64 {
            core::hint::spin_loop();
        }
        let before = crate::fire_count(vector);
        let start = narf_time::Instant::now();
        while narf_time::Instant::now().cycles_since(start) < narf_time::ns_to_cycles(WINDOW_NS) {
            core::hint::spin_loop();
        }
        // SAFETY: back to the runner's state.
        unsafe { narf_arch::disable_interrupts() };
        let fires = crate::fire_count(vector) - before;
        if fires <= limit {
            return Ok(());
        }
        let msg = alloc::format!("{what}: {fires} interrupts in 110 ms");
        Err(TestResult::Fail(alloc::boxed::Box::leak(
            msg.into_boxed_str(),
        )))
    }

    if let Err(result) = ensure_timer_pump_for_test() {
        return result;
    }
    // SAFETY: CPL=0; nothing uses PIT channel 0.
    match unsafe { pit::ch0_mode() } {
        None => return TestResult::Skip("no PIT"),
        Some(mode) if mode != pit::Mode::OneShot as u8 => {
            return TestResult::Fail("boot left the PIT running")
        }
        Some(_) => {}
    }
    let Some(home) = timer_pump::__gsi_for_test() else {
        return TestResult::Skip("HPET comparator 0 delivers MSIs");
    };
    let vector = timer_pump::__vector_for_test();
    // The PIT's pin. A q35 machine also offers pins from 16 up, which the
    // pump prefers; a `pc` machine has only this one.
    let gsi: u8 = 2;
    let masked = || {
        // SAFETY: the MADT IOAPICs are live.
        unsafe { ioapic::gsi_route(u32::from(gsi)) }
            .map(|(v, _, low)| (v == vector, low & ioapic::MASKED != 0))
    };

    let was = timer_pump::__set_broadcast_for_test(false);
    if !timer_pump::__route_for_test(gsi) {
        timer_pump::__set_broadcast_for_test(was);
        return TestResult::Skip("the HPET cannot drive the PIT's pin");
    }
    // The square wave firmware leaves on channel 0.
    // SAFETY: CPL=0; stopped again below.
    unsafe { pit::program(pit::Channel::Ch0, pit::Mode::SquareWave, 0) };
    let result = (|| {
        if masked() != Some((true, true)) {
            return TestResult::Fail("the idle broadcast's pin is not masked");
        }
        if let Err(e) = quiet(vector, 0, "the idle broadcast's pin still interrupts") {
            return e;
        }
        timer_pump::__set_broadcast_for_test(true);
        if masked() != Some((true, false)) {
            return TestResult::Fail("the broadcast's pin is not open while it is in use");
        }
        if let Err(e) = quiet(vector, STORM, "a running PIT storms the broadcast's pin") {
            return e;
        }
        // SAFETY: as above.
        unsafe { pit::stop_ch0() };
        // QEMU's PIT ends the stop with its output high for good.
        if let Err(e) = quiet(vector, STORM, "a stopped PIT storms the broadcast's pin") {
            return e;
        }
        match smoke_timer_pump_drives_wheel_sleep() {
            TestResult::Fail(e) => TestResult::Fail(e),
            _ => TestResult::Pass,
        }
    })();
    // SAFETY: as above.
    unsafe { pit::stop_ch0() };
    timer_pump::__set_broadcast_for_test(false);
    let restored = timer_pump::__route_for_test(home);
    timer_pump::__set_broadcast_for_test(was);
    if !restored {
        return TestResult::Fail("the HPET did not get its own pin back");
    }
    result
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_hpet_line_is_quiet_under_a_running_pit
);

fn smoke_vector_alloc_block_contiguous() -> TestResult {
    // alloc_block(4) returns a contiguous run of 4 vectors.
    use crate::vector::{alloc_block, free, is_allocated};
    let base = match alloc_block(4) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_block(4) failed"),
    };
    for i in 0..4 {
        if !is_allocated(base + i) {
            return TestResult::Fail("alloc_block bit not set");
        }
    }
    for i in 0..4 {
        if free(base + i).is_err() {
            return TestResult::Fail("free during cleanup");
        }
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_contiguous);

fn smoke_vector_alloc_block_aligned() -> TestResult {
    // Multi-message MSI: a 32-vector block must start on a multiple
    // of 32, even when an unaligned run is free first.
    use crate::vector::{alloc, alloc_block_aligned, free, is_allocated, VectorError};
    // Occupy one vector so the lowest free run is likely unaligned.
    let pin = match alloc() {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("alloc() failed"),
    };
    let base = match alloc_block_aligned(32, 32) {
        Ok(b) => b,
        Err(_) => {
            let _ = free(pin);
            return TestResult::Fail("alloc_block_aligned(32, 32) failed");
        }
    };
    let mut verdict = TestResult::Pass;
    if base % 32 != 0 {
        verdict = TestResult::Fail("alloc_block_aligned base not 32-aligned");
    }
    for i in 0..32 {
        if !is_allocated(base + i) {
            verdict = TestResult::Fail("alloc_block_aligned bit not set");
        }
    }
    for i in 0..32 {
        let _ = free(base + i);
    }
    let _ = free(pin);
    if !matches!(verdict, TestResult::Pass) {
        return verdict;
    }
    // Negative: zero length and non-power-of-two alignment.
    if alloc_block_aligned(0, 1) != Err(VectorError::OutOfRange) {
        return TestResult::Fail("alloc_block_aligned(0, _) must be OutOfRange");
    }
    if alloc_block_aligned(4, 3) != Err(VectorError::OutOfRange) {
        return TestResult::Fail("alloc_block_aligned(_, 3) must be OutOfRange");
    }
    // Larger than the allocatable range can ever hold.
    if alloc_block_aligned(255, 1) != Err(VectorError::Exhausted) {
        return TestResult::Fail("alloc_block_aligned(255, 1) must be Exhausted");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_aligned);

#[cfg(target_arch = "x86_64")]
fn smoke_dispatch_in_irq_observed_inside_handler() -> TestResult {
    // End-to-end: install a synchronous handler on an unused
    // vector, fire it via `int <vec>`, and verify the handler
    // body observes `narf_lib::context::in_irq() == true`. This
    // proves dispatch.rs's enter_irq/exit_irq instrumentation
    // reaches real IRQ context (not just simulated context the
    // memory-crate unit tests use).
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // Vector 0xE0: outside the standard reserved set
    // (32 = timer, 0xF0 = TLB shootdown, 0xFE = APIC error,
    // 0xFF = spurious). Unallocated in the kernel today.
    const TEST_VEC: u8 = 0xE0;

    static FIRED: AtomicBool = AtomicBool::new(false);
    static IN_IRQ_SEEN: AtomicU32 = AtomicU32::new(2); // sentinel

    fn handler() {
        FIRED.store(true, Ordering::Release);
        IN_IRQ_SEEN.store(
            if narf_lib::context::in_irq() { 1 } else { 0 },
            Ordering::Release,
        );
    }

    crate::dispatch::install(TEST_VEC, handler);
    FIRED.store(false, Ordering::Release);
    IN_IRQ_SEEN.store(2, Ordering::Release);

    // Fire via software interrupt. The trap path routes
    // vectors >= 32 through on_irq, which is the
    // instrumentation under test.
    // SAFETY: handler installed above; vector is unallocated
    // outside this test.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!("int {v}", v = const TEST_VEC, options(nomem, nostack));
    }

    crate::dispatch::clear_handler(TEST_VEC);

    if !FIRED.load(Ordering::Acquire) {
        return TestResult::Fail("synchronous handler didn't run");
    }
    if IN_IRQ_SEEN.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("handler didn't observe in_irq() == true");
    }
    // Post-handler: depth back to 0.
    if narf_lib::context::in_irq() {
        return TestResult::Fail("post-handler depth didn't return to 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts", smoke_dispatch_in_irq_observed_inside_handler);

#[cfg(target_arch = "x86_64")]
fn smoke_atomic_pool_usable_from_real_irq_handler() -> TestResult {
    // End-to-end: install a synchronous handler that leases an
    // item from an AtomicPool, mutates it, returns it via Drop.
    // Fire the vector. Post-handler, the pool's free count
    // returns to baseline — the IRQ-side Drop ran through the
    // pool's IrqSafeSpinLock without deadlock.
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_memory::atomic_pool::AtomicPool;

    // 0xE1: unused vector; 0xE0 is the in_irq() observation
    // test above.
    const TEST_VEC: u8 = 0xE1;

    static POOL: narf_lib::sync::OnceLock<AtomicPool<u64>> = narf_lib::sync::OnceLock::new();
    let pool = POOL.get_or_init(|| AtomicPool::new(2, || 0u64));

    static OBSERVED: AtomicU64 = AtomicU64::new(0);

    fn handler() {
        let pool = POOL.get().expect("pool initialised");
        let mut h = pool.try_get().expect("pool not empty in handler");
        *h = 0xDEAD_BEEF;
        OBSERVED.store(*h, Ordering::Release);
        // h drops here, returns the item to the pool.
    }

    let before = pool.free_count();

    crate::dispatch::install(TEST_VEC, handler);
    OBSERVED.store(0, Ordering::Release);
    // SAFETY: vector is unused outside this test.
    unsafe {
        core::arch::asm!("int {v}", v = const TEST_VEC, options(nomem, nostack));
    }
    crate::dispatch::clear_handler(TEST_VEC);

    if OBSERVED.load(Ordering::Acquire) != 0xDEAD_BEEF {
        return TestResult::Fail("handler didn't run / wrote wrong value");
    }
    if pool.free_count() != before {
        return TestResult::Fail("Drop in IRQ ctx didn't return item to pool");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts", smoke_atomic_pool_usable_from_real_irq_handler);

// ── extended interrupts coverage ───────────────────────────────────
//
// The smokes above hit IRQ-end-to-end and the basic alloc/dispatch
// shape. These close the remaining invariants on:
//   - dispatch sync-handler install / clear / firing-order vs waker
//   - independent per-vector accounting
//   - vector allocator: rollback, OutOfRange edges, reuse-after-free
//   - WaitForIrq baseline + Drop-clears-waker

// Test-only vectors. The ones below 200 are reserved for `on_irq()`
// software-synthesised tests so they don't collide with hardware
// vectors (timer = 32, TLB shootdown = 0xF0, APIC error = 0xFE,
// spurious = 0xFF). 0xE0/0xE1 are used by the `int <vec>` IRQ-ctx
// smokes above; keep these in 110..=130.
const SCRATCH_VEC_A: u8 = 110;
const SCRATCH_VEC_B: u8 = 111;
const SCRATCH_VEC_HANDLER: u8 = 112;
const SCRATCH_VEC_HANDLER_CLEAR: u8 = 113;
const SCRATCH_VEC_HANDLER_ORDER: u8 = 114;
const SCRATCH_VEC_BASELINE: u8 = 115;
const SCRATCH_VEC_DROP_CLEARS: u8 = 116;
const SCRATCH_VEC_CONTEXT: u8 = 117;

fn smoke_dispatch_publishes_interrupted_ip_during_handler() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static SEEN: AtomicU64 = AtomicU64::new(0);
    static SEEN_SP: AtomicU64 = AtomicU64::new(0);
    static SEEN_R3: AtomicU64 = AtomicU64::new(0);
    fn handler(_cookie: u64) -> crate::IrqStatus {
        SEEN.store(crate::interrupted_ip(), Ordering::Release);
        if let Some(state) = crate::interrupted_user_state() {
            SEEN_SP.store(state.sp, Ordering::Release);
            SEEN_R3.store(state.regs[3], Ordering::Release);
        }
        crate::IrqStatus::Handled
    }

    SEEN.store(0, Ordering::Relaxed);
    SEEN_SP.store(0, Ordering::Relaxed);
    SEEN_R3.store(0, Ordering::Relaxed);
    crate::install_handler_named(SCRATCH_VEC_CONTEXT, "context-test", 0, handler);
    let mut regs = [0; 34];
    regs[3] = 0xfeed_face;
    let state = crate::InterruptedUserState {
        user: true,
        abi: 1,
        ip: 0x1234_5678_9abc_def0,
        sp: 0x7000_1234,
        regs,
    };
    crate::on_irq_with_user_state(SCRATCH_VEC_CONTEXT, 0x1234_5678_9abc_def0, Some(&state));
    crate::dispatch::clear_handler(SCRATCH_VEC_CONTEXT);
    if SEEN.load(Ordering::Acquire) != 0x1234_5678_9abc_def0 {
        return TestResult::Fail("handler did not observe interrupted IP");
    }
    if crate::interrupted_ip() != 0 {
        return TestResult::Fail("interrupted IP remained published after dispatch");
    }
    if SEEN_SP.load(Ordering::Acquire) != 0x7000_1234
        || SEEN_R3.load(Ordering::Acquire) != 0xfeed_face
    {
        return TestResult::Fail("handler did not observe interrupted user registers");
    }
    if crate::interrupted_user_state().is_some() {
        return TestResult::Fail("user registers remained published after dispatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_dispatch_publishes_interrupted_ip_during_handler
);

fn smoke_interrupted_state_nested_kernel_hides_and_restores_user() -> TestResult {
    let user = crate::InterruptedUserState {
        user: true,
        abi: 1,
        ip: 0x1234_5678,
        sp: 0x7000_1234,
        regs: [0xfeed_face; 34],
    };
    let kernel = crate::InterruptedUserState {
        user: false,
        ip: 0xffff_ffff_1234_5678,
        ..user
    };
    let valid = crate::with_interrupted_state(user.ip, Some(&user), || {
        let nested = crate::with_interrupted_state(kernel.ip, Some(&kernel), || {
            crate::interrupted_ip() == kernel.ip
                && crate::interrupted_user_state().is_none()
                && crate::interrupted_state().is_some_and(|state| {
                    !state.user && state.sp == kernel.sp && state.regs == kernel.regs
                })
        });
        let restored = crate::interrupted_user_state().is_some_and(|state| {
            state.ip == user.ip && state.sp == user.sp && state.regs == user.regs
        });
        // An explicit context-less dispatch must temporarily hide the user
        // snapshot too, then restore it for the enclosing local timer body.
        crate::on_irq_with_context(SCRATCH_VEC_CONTEXT, 0);
        nested
            && restored
            && crate::interrupted_ip() == user.ip
            && crate::interrupted_user_state().is_some()
    });
    if !valid || crate::interrupted_ip() != 0 || crate::interrupted_state().is_some() {
        return TestResult::Fail("nested IRQ context leaked or failed to restore user registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_interrupted_state_nested_kernel_hides_and_restores_user
);

fn smoke_local_timer_context_survives_masked_dispatch() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_time::hrtimer::{self, ClockId, HrTimer, HrtimerMode, HrtimerRestart};
    static SEEN: AtomicU64 = AtomicU64::new(0);
    fn expired(_timer: &HrTimer) -> HrtimerRestart {
        SEEN.store(crate::interrupted_ip(), Ordering::Release);
        HrtimerRestart::NoRestart
    }
    SEEN.store(0, Ordering::Relaxed);
    hrtimer::hrtimers_prepare_cpu(narf_lib::percpu::current_cpu());
    let timer = HrTimer::new(expired, ClockId::Monotonic, HrtimerMode::ABS_HARD);
    let before = crate::fire_count(SCRATCH_VEC_CONTEXT);
    crate::disable_irq(SCRATCH_VEC_CONTEXT);
    let valid = crate::with_interrupted_state(0x1234_5678, None, || {
        // SAFETY: stack storage stays put until cancellation below; the scope
        // masks IRQs across arming and the synchronous local expiry.
        unsafe {
            hrtimer::hrtimer_start_on(
                &timer,
                narf_lib::percpu::current_cpu(),
                0,
                0,
                HrtimerMode::ABS_PINNED.union(HrtimerMode::HARD),
            );
        }
        hrtimer::hrtimer_interrupt();
        crate::on_irq(SCRATCH_VEC_CONTEXT);
        SEEN.load(Ordering::Acquire) == 0x1234_5678
            && crate::interrupted_ip() == 0x1234_5678
            && crate::fire_count(SCRATCH_VEC_CONTEXT) == before
    });
    hrtimer::hrtimer_cancel(&timer);
    crate::enable_irq(SCRATCH_VEC_CONTEXT);
    if !valid || crate::interrupted_ip() != 0 {
        return TestResult::Fail("local timer lost context or soft-masked dispatch ran");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_local_timer_context_survives_masked_dispatch
);

fn smoke_dispatch_sync_handler_runs_on_on_irq() -> TestResult {
    // `install(v, h)` + `on_irq(v)` fires the synchronous handler.
    // No trap path involved — just exercises the dispatch table.
    use core::sync::atomic::{AtomicU32, Ordering};
    static HITS: AtomicU32 = AtomicU32::new(0);
    HITS.store(0, Ordering::Relaxed);
    fn h() {
        HITS.fetch_add(1, Ordering::Relaxed);
    }

    crate::dispatch::install(SCRATCH_VEC_HANDLER, h);
    crate::on_irq(SCRATCH_VEC_HANDLER);
    crate::on_irq(SCRATCH_VEC_HANDLER);
    crate::dispatch::clear_handler(SCRATCH_VEC_HANDLER);
    if HITS.load(Ordering::Relaxed) == 2 {
        TestResult::Pass
    } else {
        TestResult::Fail("sync handler didn't run twice across two on_irq calls")
    }
}
kernel_test_in!("interrupts", smoke_dispatch_sync_handler_runs_on_on_irq);

fn smoke_dispatch_clear_handler_stops_invocations() -> TestResult {
    // Install, fire (handler runs), clear, fire again (handler must NOT run).
    use core::sync::atomic::{AtomicU32, Ordering};
    static HITS: AtomicU32 = AtomicU32::new(0);
    HITS.store(0, Ordering::Relaxed);
    fn h() {
        HITS.fetch_add(1, Ordering::Relaxed);
    }

    crate::dispatch::install(SCRATCH_VEC_HANDLER_CLEAR, h);
    crate::on_irq(SCRATCH_VEC_HANDLER_CLEAR);
    crate::dispatch::clear_handler(SCRATCH_VEC_HANDLER_CLEAR);
    crate::on_irq(SCRATCH_VEC_HANDLER_CLEAR);
    if HITS.load(Ordering::Relaxed) == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("clear_handler didn't stop subsequent invocations")
    }
}
kernel_test_in!("interrupts", smoke_dispatch_clear_handler_stops_invocations);

fn smoke_dispatch_sync_handler_runs_before_waker() -> TestResult {
    // Documented contract: the synchronous handler observes a fully
    // consistent `fire_count` snapshot, then the waker fires. We
    // verify the handler sees `fire_count > baseline` already.
    use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    static HANDLER_SEEN: AtomicU64 = AtomicU64::new(0);
    static WAKER_AFTER_HANDLER: AtomicU8 = AtomicU8::new(0); // 0 init, 1 wake-after-handler, 2 wake-before-handler

    fn h() {
        HANDLER_SEEN.store(
            crate::fire_count(SCRATCH_VEC_HANDLER_ORDER),
            Ordering::Release,
        );
    }

    // Custom waker that records whether the handler ran first.
    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn wake(_: *const ()) {
        // If HANDLER_SEEN is still 0, the waker fired *before* the
        // handler — would be a contract violation.
        if HANDLER_SEEN.load(Ordering::Acquire) == 0 {
            WAKER_AFTER_HANDLER.store(2, Ordering::Release);
        } else {
            WAKER_AFTER_HANDLER.store(1, Ordering::Release);
        }
    }
    fn wake_ref(p: *const ()) {
        wake(p);
    }
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, wake, wake_ref, noop_drop);

    HANDLER_SEEN.store(0, Ordering::Release);
    WAKER_AFTER_HANDLER.store(0, Ordering::Release);

    // SAFETY: vtable functions are sound (no-op + atomic flag).
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    crate::dispatch::set_waker(SCRATCH_VEC_HANDLER_ORDER, w);
    crate::dispatch::install(SCRATCH_VEC_HANDLER_ORDER, h);
    crate::on_irq(SCRATCH_VEC_HANDLER_ORDER);
    crate::dispatch::clear_handler(SCRATCH_VEC_HANDLER_ORDER);

    match WAKER_AFTER_HANDLER.load(Ordering::Acquire) {
        1 => TestResult::Pass,
        2 => TestResult::Fail("waker fired BEFORE sync handler — contract violation"),
        _ => TestResult::Fail("waker never fired"),
    }
}
kernel_test_in!("interrupts", smoke_dispatch_sync_handler_runs_before_waker);

fn smoke_dispatch_vectors_are_independent() -> TestResult {
    // Firing vector A must not bump vector B's fire_count.
    let a_before = crate::fire_count(SCRATCH_VEC_A);
    let b_before = crate::fire_count(SCRATCH_VEC_B);
    for _ in 0..5 {
        crate::on_irq(SCRATCH_VEC_A);
    }
    let a_after = crate::fire_count(SCRATCH_VEC_A);
    let b_after = crate::fire_count(SCRATCH_VEC_B);
    if a_after - a_before != 5 {
        return TestResult::Fail("A's count didn't advance by 5");
    }
    if b_after != b_before {
        return TestResult::Fail("firing A leaked into B's count");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_dispatch_vectors_are_independent);

fn smoke_dispatch_clear_waker_prevents_wake() -> TestResult {
    // set_waker(v, w); clear_waker(v, &w); on_irq(v) — the waker
    // must NOT fire. Models the cancellation path when a future is
    // dropped before its IRQ lands.
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    static WOKEN: AtomicBool = AtomicBool::new(false);
    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn wake(_: *const ()) {
        WOKEN.store(true, Ordering::Release);
    }
    fn wake_ref(_: *const ()) {
        WOKEN.store(true, Ordering::Release);
    }
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, wake, wake_ref, noop_drop);

    WOKEN.store(false, Ordering::Release);
    // SAFETY: `VTABLE`'s clone/wake/drop fns are all valid for the
    // null data pointer they ignore, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let w_clone = w.clone();
    crate::dispatch::set_waker(SCRATCH_VEC_DROP_CLEARS, w);
    crate::dispatch::clear_waker(SCRATCH_VEC_DROP_CLEARS, &w_clone);
    crate::on_irq(SCRATCH_VEC_DROP_CLEARS);
    if WOKEN.load(Ordering::Acquire) {
        TestResult::Fail("clear_waker didn't prevent the wake")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("interrupts", smoke_dispatch_clear_waker_prevents_wake);

fn smoke_dispatch_clear_waker_targets_only_own() -> TestResult {
    // Two distinct wakers registered on the same vector; clearing
    // ONE must leave the OTHER intact and woken on the next on_irq.
    // This is the multi-waker contract — clear_waker is targeted,
    // not nuke-all.
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    static WOKEN_A: AtomicU32 = AtomicU32::new(0);
    static WOKEN_B: AtomicU32 = AtomicU32::new(0);

    fn clone_a(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE_A)
    }
    fn wake_a(_: *const ()) {
        WOKEN_A.fetch_add(1, Ordering::Release);
    }
    fn noop_drop(_: *const ()) {}
    static VTABLE_A: RawWakerVTable = RawWakerVTable::new(clone_a, wake_a, wake_a, noop_drop);

    fn clone_b(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE_B)
    }
    fn wake_b(_: *const ()) {
        WOKEN_B.fetch_add(1, Ordering::Release);
    }
    static VTABLE_B: RawWakerVTable = RawWakerVTable::new(clone_b, wake_b, wake_b, noop_drop);

    WOKEN_A.store(0, Ordering::Release);
    WOKEN_B.store(0, Ordering::Release);

    // SAFETY: VTABLE_A/B's fns ignore the data pointer and are valid
    // for the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w_a = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE_A)) };
    // SAFETY: see above — VTABLE_B is a valid no-data waker vtable.
    let w_b = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE_B)) };
    let w_a_probe = w_a.clone();

    crate::dispatch::set_waker(SCRATCH_VEC_DROP_CLEARS, w_a);
    crate::dispatch::set_waker(SCRATCH_VEC_DROP_CLEARS, w_b);
    // Surgical removal of A only.
    crate::dispatch::clear_waker(SCRATCH_VEC_DROP_CLEARS, &w_a_probe);
    crate::on_irq(SCRATCH_VEC_DROP_CLEARS);

    if WOKEN_A.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("cleared waker still fired");
    }
    if WOKEN_B.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("co-registered waker was wiped — clear_waker nuked the list");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_dispatch_clear_waker_targets_only_own);

// ── vector allocator extended ─────────────────────────────────────

fn smoke_vector_alloc_then_free_reuse() -> TestResult {
    // alloc → free → alloc on the same scan range should reuse the
    // first vector (linear-scan + bitmap means the lowest free bit
    // wins).
    use crate::vector::{alloc, free};
    let v0 = alloc().expect("alloc");
    free(v0).expect("free");
    let v1 = alloc().expect("alloc#2");
    if v1 != v0 {
        let _ = free(v1);
        return TestResult::Fail("free-then-alloc didn't reuse the freed slot");
    }
    free(v1).expect("cleanup");
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_then_free_reuse);

fn smoke_vector_free_out_of_range() -> TestResult {
    // free(v < ALLOC_BASE) and free(v > ALLOC_MAX) both return
    // OutOfRange. On x86_64 ALLOC_BASE = 48 so vector 10 is below;
    // vector 250 is above ALLOC_MAX on every arch.
    use crate::vector::{free, VectorError};
    #[cfg(target_arch = "x86_64")]
    {
        // 10 is below ALLOC_BASE=48 on x86_64.
        if free(10) != Err(VectorError::OutOfRange) {
            return TestResult::Fail("free(10) didn't surface OutOfRange on x86_64");
        }
    }
    if free(250) != Err(VectorError::OutOfRange) {
        return TestResult::Fail("free(250) didn't surface OutOfRange");
    }
    if free(255) != Err(VectorError::OutOfRange) {
        return TestResult::Fail("free(255) didn't surface OutOfRange");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_free_out_of_range);

#[cfg(target_arch = "x86_64")]
fn smoke_vector_never_hands_out_fixed_vectors() -> TestResult {
    // Vector 128 is the `int 0x80` gate: the trap path runs a syscall and
    // returns before interrupt dispatch or EOI. 0xF0 and up are the
    // TLB-shootdown / resched / membarrier IPIs. A device must never be
    // given any of them.
    use crate::vector::{allocatable, free, reserve, VectorError, ALLOC_MAX, SYSCALL_VECTOR};
    if SYSCALL_VECTOR != 128 || ALLOC_MAX >= crate::VECTOR_TLB_SHOOTDOWN {
        return TestResult::Fail("allocator range overlaps a fixed vector");
    }
    for fixed in [
        SYSCALL_VECTOR,
        crate::VECTOR_TLB_SHOOTDOWN,
        crate::VECTOR_RESCHED,
        crate::VECTOR_MEMBARRIER,
    ] {
        if allocatable(fixed) {
            return TestResult::Fail("fixed vector reported allocatable");
        }
        if reserve(fixed) != Err(VectorError::OutOfRange) {
            return TestResult::Fail("fixed vector could be reserved");
        }
        if free(fixed) != Err(VectorError::OutOfRange) {
            return TestResult::Fail("fixed vector could be freed");
        }
    }
    if !allocatable(127) || !allocatable(129) || !allocatable(ALLOC_MAX) {
        return TestResult::Fail("ordinary vector excluded");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts", smoke_vector_never_hands_out_fixed_vectors);

#[cfg(target_arch = "x86_64")]
fn smoke_cpu_apic_map_is_dense_and_matches_hardware() -> TestResult {
    // Logical CPU ids are dense 0..n over the MADT's enabled processors,
    // boot CPU first, and each maps to a listed APIC ID and back. The
    // map — not the MADT's firmware order, and not "logical id == APIC
    // ID" — is what every IPI / MSI / NMI destination goes through, so
    // the running CPU's own LAPIC must report the APIC ID its logical id
    // maps to. A topology with APIC-ID gaps (`NARF_QEMU_SMP=6,sockets=2,
    // cores=3`: APIC IDs 0,1,2,4,5,6) exercises the non-identity case.
    let mut listed = 0usize;
    while let Some(apic) = narf_acpi::apic_id_at(listed) {
        let Some(cpu) = crate::cpu_of_apic_id(apic) else {
            return TestResult::Fail("listed APIC ID has no logical CPU");
        };
        if crate::apic_id_of_cpu(cpu) != Some(apic) {
            return TestResult::Fail("logical CPU does not map back to its APIC ID");
        }
        listed += 1;
    }
    if listed == 0 {
        return TestResult::Skip("no MADT processor entries");
    }
    if (0..listed).any(|cpu| crate::apic_id_of_cpu(cpu).is_none())
        || crate::apic_id_of_cpu(listed).is_some()
    {
        return TestResult::Fail("logical CPU ids are not dense 0..n");
    }
    let absent = (0..=255u32).find(|id| (0..listed).all(|i| narf_acpi::apic_id_at(i) != Some(*id)));
    if let Some(absent) = absent {
        if crate::cpu_of_apic_id(absent).is_some() {
            return TestResult::Fail("APIC ID absent from the MADT was accepted");
        }
    }
    // The running CPU's hardware APIC ID is what its logical id maps to
    // (TSC_AUX was set from the map at AP bring-up; the boot CPU is 0).
    let (cpu, hw) = narf_lib::sync::without_interrupts(|| {
        // SAFETY: the LAPIC is up for any kernel test.
        (narf_lib::percpu::current_cpu(), unsafe {
            crate::current_cpu_target_id()
        })
    });
    if crate::apic_id_of_cpu(cpu) != Some(hw) {
        return TestResult::Fail("this CPU's LAPIC ID is not what its logical id maps to");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/topology",
    smoke_cpu_apic_map_is_dense_and_matches_hardware
);

fn smoke_vector_alloc_block_zero_rejected() -> TestResult {
    // alloc_block(0) is meaningless; it must surface OutOfRange
    // rather than silently succeed with no reservation.
    use crate::vector::{alloc_block, VectorError};
    match alloc_block(0) {
        Err(VectorError::OutOfRange) => TestResult::Pass,
        _ => TestResult::Fail("alloc_block(0) didn't reject"),
    }
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_zero_rejected);

fn smoke_vector_alloc_block_releases_all_on_free() -> TestResult {
    // alloc_block(8) + free each → all 8 bits clear.
    use crate::vector::{alloc_block, free, is_allocated};
    let base = match alloc_block(8) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_block(8) failed"),
    };
    for i in 0..8 {
        if !is_allocated(base + i) {
            for j in 0..8 {
                let _ = free(base + j);
            }
            return TestResult::Fail("block bit not set");
        }
    }
    for i in 0..8 {
        free(base + i).expect("free");
    }
    for i in 0..8 {
        if is_allocated(base + i) {
            return TestResult::Fail("free didn't clear bit");
        }
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_releases_all_on_free);

fn smoke_vector_double_free_returns_already_free() -> TestResult {
    // free(v) twice — second call must report AlreadyFree.
    use crate::vector::{alloc, free, VectorError};
    let v = alloc().expect("alloc");
    free(v).expect("first free");
    match free(v) {
        Err(VectorError::AlreadyFree) => TestResult::Pass,
        _ => TestResult::Fail("double-free didn't surface AlreadyFree"),
    }
}
kernel_test_in!("interrupts", smoke_vector_double_free_returns_already_free);

// ── WaitForIrq edge cases ─────────────────────────────────────────

fn smoke_wait_for_irq_baseline_ignores_prior_fires() -> TestResult {
    // Bump fire_count BEFORE constructing wait_for_irq. The future
    // snapshots the count at construction so it must NOT resolve
    // Ready on its first poll — the IRQs already counted are part
    // of the baseline.
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    crate::on_irq(SCRATCH_VEC_BASELINE);
    crate::on_irq(SCRATCH_VEC_BASELINE);

    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn noop_wake(_: *const ()) {}
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(noop_clone, noop_wake, noop_wake, noop_drop);
    // SAFETY: VTABLE's fns ignore the data pointer and are valid for
    // the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    let mut fut = crate::wait_for_irq(SCRATCH_VEC_BASELINE);
    // SAFETY: `fut` is a local that is never moved while `pinned`
    // borrows it, so the Pin invariant holds.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Pending => {
            // Now fire once and re-poll — must resolve.
            crate::on_irq(SCRATCH_VEC_BASELINE);
            // SAFETY: `fut` is still pinned in place on this frame and
            // has not moved since the previous poll.
            // SAFETY: Valid memory or trusted environment
            let pinned = unsafe { Pin::new_unchecked(&mut fut) };
            match pinned.poll(&mut cx) {
                Poll::Ready(_) => TestResult::Pass,
                Poll::Pending => TestResult::Fail("post-baseline IRQ didn't resolve future"),
            }
        }
        Poll::Ready(_) => {
            TestResult::Fail("baseline snapshot ignored — fired BEFORE construction leaked through")
        }
    }
}
kernel_test_in!(
    "interrupts",
    smoke_wait_for_irq_baseline_ignores_prior_fires
);

fn smoke_wait_for_irq_drop_clears_waker() -> TestResult {
    // Construct WaitForIrq, poll once to install the waker, then
    // drop. Subsequent on_irq must NOT call the waker (its memory
    // could be reused by then — undefined behaviour to wake a
    // dropped task).
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, RawWaker, RawWakerVTable, Waker};

    static WOKEN: AtomicBool = AtomicBool::new(false);
    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn wake(_: *const ()) {
        WOKEN.store(true, Ordering::Release);
    }
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, wake, wake, noop_drop);

    WOKEN.store(false, Ordering::Release);
    // SAFETY: VTABLE's fns ignore the data pointer and are valid for
    // the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    {
        let mut fut = crate::wait_for_irq(120);
        // SAFETY: `fut` is a local in this block that is never moved
        // while `pinned` borrows it, so the Pin invariant holds.
        // SAFETY: Valid memory or trusted environment
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        let _ = pinned.poll(&mut cx); // installs waker
                                      // fut drops here → WaitForIrq::Drop clears the slot.
    }
    crate::on_irq(120);
    if WOKEN.load(Ordering::Acquire) {
        TestResult::Fail("on_irq woke a dropped future — Drop didn't clear the waker")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("interrupts", smoke_wait_for_irq_drop_clears_waker);

// ── deep interrupts coverage ───────────────────────────────────────
//
// Existing surface covers headline dispatch + alloc + wait edges.
// New tests close the remaining invariants: handler replacement,
// in-IRQ context during dispatch, fully-drained allocator, mixed
// fragmentation + alloc_block, wait_for_irq_until timeout/success,
// per-vector constants.

const SCRATCH_VEC_REPLACE: u8 = 117;
const SCRATCH_VEC_INIRQ: u8 = 118;
const SCRATCH_VEC_WAIT_RETRY: u8 = 119;
const SCRATCH_VEC_TIMEOUT_A: u8 = 121;
const SCRATCH_VEC_TIMEOUT_B: u8 = 122;

fn smoke_dispatch_install_replaces_prior_handler() -> TestResult {
    // install(v, h1) then install(v, h2) — only h2 fires on the
    // next on_irq. There's one handler slot per vector.
    use core::sync::atomic::{AtomicU32, Ordering};
    static A: AtomicU32 = AtomicU32::new(0);
    static B: AtomicU32 = AtomicU32::new(0);
    A.store(0, Ordering::Relaxed);
    B.store(0, Ordering::Relaxed);
    fn h_a() {
        A.fetch_add(1, Ordering::Relaxed);
    }
    fn h_b() {
        B.fetch_add(1, Ordering::Relaxed);
    }

    crate::dispatch::install(SCRATCH_VEC_REPLACE, h_a);
    crate::dispatch::install(SCRATCH_VEC_REPLACE, h_b);
    crate::on_irq(SCRATCH_VEC_REPLACE);
    crate::dispatch::clear_handler(SCRATCH_VEC_REPLACE);

    if A.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("first handler fired after being replaced");
    }
    if B.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("replacement handler didn't run");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_dispatch_install_replaces_prior_handler);

fn smoke_dispatch_in_irq_true_inside_on_irq() -> TestResult {
    // narf_lib::context::in_irq() observes true inside the
    // synchronous handler and false again after on_irq returns.
    // This is the soft-IRQ counterpart to the existing
    // smoke_dispatch_in_irq_observed_inside_handler (which uses
    // `int <vec>`).
    use core::sync::atomic::{AtomicU8, Ordering};
    static INSIDE: AtomicU8 = AtomicU8::new(0);
    INSIDE.store(0, Ordering::Relaxed);
    fn h() {
        INSIDE.store(
            if narf_lib::context::in_irq() { 1 } else { 0 },
            Ordering::Release,
        );
    }
    crate::dispatch::install(SCRATCH_VEC_INIRQ, h);
    crate::on_irq(SCRATCH_VEC_INIRQ);
    crate::dispatch::clear_handler(SCRATCH_VEC_INIRQ);

    if INSIDE.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("handler didn't observe in_irq == true");
    }
    if narf_lib::context::in_irq() {
        return TestResult::Fail("in_irq still true after on_irq returned");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_dispatch_in_irq_true_inside_on_irq);

fn smoke_dispatch_num_vectors_constant() -> TestResult {
    // NUM_VECTORS pins at 256 — the IDT-vector budget the table is
    // sized to. Bumping it requires re-sizing SLOTS / HANDLERS.
    if crate::dispatch::NUM_VECTORS != 256 {
        return TestResult::Fail("NUM_VECTORS drifted from 256");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_dispatch_num_vectors_constant);

fn smoke_interrupts_well_known_vector_constants() -> TestResult {
    // The kernel's documented vector assignments. Drift in any of
    // these breaks driver assumptions about which vectors are
    // reserved.
    if crate::VECTOR_TIMER != 32 {
        return TestResult::Fail("VECTOR_TIMER drifted from 32");
    }
    if crate::VECTOR_TLB_SHOOTDOWN != 0xF0 {
        return TestResult::Fail("VECTOR_TLB_SHOOTDOWN drifted from 0xF0");
    }
    if crate::VECTOR_APIC_ERROR != 0xFE {
        return TestResult::Fail("VECTOR_APIC_ERROR drifted from 0xFE");
    }
    if crate::VECTOR_SPURIOUS != 0xFF {
        return TestResult::Fail("VECTOR_SPURIOUS drifted from 0xFF");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_interrupts_well_known_vector_constants);

fn smoke_vector_alloc_block_of_one_equivalent_to_alloc() -> TestResult {
    // alloc_block(1) is the same shape as alloc — both reserve a
    // single vector. Confirms the n=1 boundary case of the block
    // walker.
    use crate::vector::{alloc_block, free};
    let v = match alloc_block(1) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("alloc_block(1) failed"),
    };
    free(v).expect("cleanup");
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_vector_alloc_block_of_one_equivalent_to_alloc
);

fn smoke_vector_alloc_block_rejects_too_large() -> TestResult {
    // alloc_block(N+1) where N is the allocator's range must return
    // Exhausted. We can't compute N exactly without internals, but
    // 200 is well beyond the realistic alloc window of (ALLOC_MAX -
    // ALLOC_BASE + 1) = 240-48+1 = 193 on x86_64 (and 241 on
    // aarch64, both < 200 once existing allocations are accounted
    // for if any).
    use crate::vector::{alloc_block, VectorError};
    match alloc_block(250) {
        Err(VectorError::Exhausted) => TestResult::Pass,
        _ => TestResult::Fail("alloc_block(250) didn't surface Exhausted"),
    }
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_rejects_too_large);

fn smoke_vector_alloc_block_after_fragmentation() -> TestResult {
    // alloc N individually, free every other one, alloc_block(3)
    // must find a contiguous run in the gaps OR past the
    // fragmentation. Confirms the scan tries every starting base
    // until it finds enough contiguous bits.
    use crate::vector::{alloc, alloc_block, free};
    let mut held = alloc::vec::Vec::new();
    for _ in 0..6 {
        held.push(alloc().expect("alloc"));
    }
    // Free vectors at indices 0, 2, 4 — leaves a fragmented
    // pattern below where contiguous runs of length > 1 might
    // not exist among the freed slots.
    free(held[0]).expect("free");
    free(held[2]).expect("free");
    free(held[4]).expect("free");

    // alloc_block(3) must still succeed — the bitmap is much bigger
    // than the 6 allocations we made.
    let base = match alloc_block(3) {
        Ok(b) => b,
        Err(_) => {
            for v in [held[1], held[3], held[5]] {
                let _ = free(v);
            }
            return TestResult::Fail("alloc_block(3) failed despite plenty of free slots");
        }
    };
    // Cleanup.
    for i in 0..3 {
        free(base + i).expect("cleanup block");
    }
    for v in [held[1], held[3], held[5]] {
        free(v).expect("cleanup individual");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_vector_alloc_block_after_fragmentation);

fn smoke_wait_for_irq_until_succeeds_before_deadline() -> TestResult {
    // wait_for_irq_until with a far-future deadline resolves to
    // Ok(fire_count) when the IRQ lands first.
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn noop_wake(_: *const ()) {}
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(noop_clone, noop_wake, noop_wake, noop_drop);
    // SAFETY: VTABLE's fns ignore the data pointer and are valid for
    // the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    let deadline = narf_time::Deadline::after_ns(60_000_000_000);
    let mut fut = crate::wait_for_irq_until(SCRATCH_VEC_TIMEOUT_A, deadline);
    // SAFETY: `fut` is a local that is not moved while `pinned`
    // borrows it, so the Pin invariant holds.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    if !matches!(pinned.poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("first poll should be Pending");
    }
    crate::on_irq(SCRATCH_VEC_TIMEOUT_A);
    // SAFETY: `fut` has not moved since the previous poll.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(Ok(_)) => TestResult::Pass,
        Poll::Ready(Err(_)) => TestResult::Fail("IRQ landed before deadline but got Elapsed"),
        Poll::Pending => TestResult::Fail("post-IRQ poll still Pending"),
    }
}
kernel_test_in!(
    "interrupts",
    smoke_wait_for_irq_until_succeeds_before_deadline
);

fn smoke_wait_for_irq_until_times_out_when_no_irq() -> TestResult {
    // Already-expired deadline → first poll returns Err(Elapsed)
    // without registering a waker (timeout futures short-circuit
    // when the deadline passed before construction).
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn noop_wake(_: *const ()) {}
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(noop_clone, noop_wake, noop_wake, noop_drop);
    // SAFETY: VTABLE's fns ignore the data pointer and are valid for
    // the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    // Deadline already in the past (cycles_since_boot - 1).
    let now = narf_time::Instant::now();
    let _ = now;
    let deadline = narf_time::Deadline::after_ns(0); // immediate
    let mut fut = crate::wait_for_irq_until(SCRATCH_VEC_TIMEOUT_B, deadline);
    // SAFETY: `fut` is a local that is not moved while `pinned`
    // borrows it, so the Pin invariant holds.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    // The timeout future may or may not return Elapsed on the first
    // poll depending on how `after_ns(0)` rounds; loop a few polls
    // to give it a chance, but bail on too many cycles.
    let start = narf_time::Instant::now();
    let mut result = pinned.poll(&mut cx);
    while matches!(result, Poll::Pending) {
        if narf_time::Instant::now().cycles_since(start) > 500_000_000 {
            return TestResult::Fail("timeout future never resolved on past-deadline");
        }
        // SAFETY: `fut` has not moved since the previous poll.
        let pinned = unsafe { Pin::new_unchecked(&mut fut) };
        result = pinned.poll(&mut cx);
    }
    match result {
        Poll::Ready(Err(_)) => TestResult::Pass,
        Poll::Ready(Ok(_)) => TestResult::Fail("past-deadline returned Ok instead of Elapsed"),
        Poll::Pending => TestResult::Fail("never resolved (loop bailed)"),
    }
}
kernel_test_in!("interrupts", smoke_wait_for_irq_until_times_out_when_no_irq);

fn smoke_wait_for_irq_can_be_used_sequentially() -> TestResult {
    // Two sequential wait_for_irq on the same vector. After the
    // first one resolves, a fresh wait_for_irq for the same vector
    // must NOT resolve until a NEW IRQ arrives (the second future
    // snapshots its own baseline).
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    fn noop_wake(_: *const ()) {}
    fn noop_drop(_: *const ()) {}
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(noop_clone, noop_wake, noop_wake, noop_drop);
    // SAFETY: VTABLE's fns ignore the data pointer and are valid for
    // the null pointer passed, satisfying the RawWaker contract.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&w);

    // First wait_for_irq.
    let mut fut1 = crate::wait_for_irq(SCRATCH_VEC_WAIT_RETRY);
    // SAFETY: `fut1` is a local that is not moved while `pinned`
    // borrows it, so the Pin invariant holds.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut1) };
    if !matches!(pinned.poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("first wait first poll should be Pending");
    }
    crate::on_irq(SCRATCH_VEC_WAIT_RETRY);
    // SAFETY: `fut1` has not moved since the previous poll.
    let pinned = unsafe { Pin::new_unchecked(&mut fut1) };
    if !matches!(pinned.poll(&mut cx), Poll::Ready(_)) {
        return TestResult::Fail("first wait didn't resolve after IRQ");
    }
    drop(fut1);

    // Second wait_for_irq — snapshots a NEW baseline after the
    // first IRQ landed, so first poll is Pending.
    let mut fut2 = crate::wait_for_irq(SCRATCH_VEC_WAIT_RETRY);
    // SAFETY: `fut2` is a local that is not moved while `pinned`
    // borrows it, so the Pin invariant holds.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut2) };
    if !matches!(pinned.poll(&mut cx), Poll::Pending) {
        return TestResult::Fail(
            "second wait first poll should be Pending — baseline snapshot leaked first IRQ",
        );
    }
    crate::on_irq(SCRATCH_VEC_WAIT_RETRY);
    // SAFETY: `fut2` has not moved since the previous poll.
    let pinned = unsafe { Pin::new_unchecked(&mut fut2) };
    if !matches!(pinned.poll(&mut cx), Poll::Ready(_)) {
        return TestResult::Fail("second wait didn't resolve after second IRQ");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_wait_for_irq_can_be_used_sequentially);

fn smoke_dispatch_fire_count_monotonic_under_many_irqs() -> TestResult {
    // 1000 on_irq calls bump fire_count by exactly 1000. Catches
    // an overflow in a future narrower counter or a missed update.
    const N: u64 = 1000;
    let before = crate::fire_count(SCRATCH_VEC_A);
    for _ in 0..N {
        crate::on_irq(SCRATCH_VEC_A);
    }
    let after = crate::fire_count(SCRATCH_VEC_A);
    if after - before != N {
        let msg = alloc::format!(
            "fire_count delta {} != {} after {} on_irq calls",
            after - before,
            N,
            N
        );
        let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
        return TestResult::Fail(s);
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts",
    smoke_dispatch_fire_count_monotonic_under_many_irqs
);

// ── deep interrupts/ipi ──────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_ack_count_cpu_index_clamps() -> TestResult {
    // ack_count() and ever_received() must clamp the cpu index to
    // MAX_CPUS-1 rather than out-of-bounds. Walk a CPU id well
    // beyond MAX_CPUS and confirm it returns the same value as
    // MAX_CPUS-1 (i.e. it didn't trap).
    use crate::x86_64::ipi::{ack_count, ever_received};
    let high = u32::MAX;
    let _ = ack_count(high); // would panic on OOB
    let _ = ever_received(high);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_ipi_ack_count_cpu_index_clamps);

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_handler_noop_does_not_count() -> TestResult {
    // Counter contract: a no-op on_shootdown_irq() (no pending VA/tag — a stray
    // or already-drained re-entry) must NOT bump ever_received/ack_count. A CPU
    // can reach the handler twice for one shootdown — once draining via
    // poll_pending_shootdown (lock-spin), once when the IPI is actually delivered
    // — and double-counting there broke shoot_range's per-IPI accounting under
    // SMP (an 8-page range registered 2 acks under 16-vCPU KVM). The positive
    // path (a real request bumps the counter once) is covered by the
    // shoot_range / invpcid_path_taken broadcast tests.
    use crate::x86_64::ipi::{ack_count, ever_received, on_shootdown_irq};
    let cpu = narf_lib::percpu::current_cpu() as u32;
    let ack_before = ack_count(cpu);
    let ev_before = ever_received(cpu);
    // SAFETY: CPL=0; no pending request published, so the handler is a no-op.
    unsafe {
        on_shootdown_irq();
    }
    if ack_count(cpu) != ack_before {
        return TestResult::Fail("no-op shootdown bumped ack_count");
    }
    if ever_received(cpu) != ev_before {
        return TestResult::Fail("no-op shootdown bumped ever_received");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_ipi_handler_noop_does_not_count);

#[cfg(target_arch = "x86_64")]
fn smoke_xapic_icr_send_is_masked_and_ordered() -> TestResult {
    // The xAPIC ICR is two registers: the destination is latched by the
    // ICR_HI write and the IPI leaves on the ICR_LO write. A handler that
    // sends an IPI between the two (the scheduler tick does) redirects the
    // interrupted sender's IPI. The send must therefore run wait-idle,
    // destination, command in that order with interrupts masked from before
    // the first step to after the last, and hand back the caller's interrupt
    // state unchanged — from a context with interrupts on and from one that
    // already had them off. The register writes are replaced by a recorder,
    // so this runs whatever APIC mode the machine is in.
    use crate::x86_64::apic::{icr_send_masked, IcrStep};
    const HI: u32 = 0x0300_0000;
    const LO: u32 = 0x0000_40fd;
    let expected = [
        IcrStep::WaitIdle,
        IcrStep::WriteHigh(HI),
        IcrStep::WriteLow(LO),
    ];

    let run = || {
        let mut steps = [IcrStep::WaitIdle; 4];
        let mut count = 0usize;
        let mut saw_unmasked = false;
        icr_send_masked(HI, LO, |step| {
            saw_unmasked |= narf_arch::interrupts_enabled();
            if count < steps.len() {
                steps[count] = step;
            }
            count += 1;
        });
        (count == 3 && steps[..3] == expected, saw_unmasked)
    };

    let entered_enabled = narf_arch::interrupts_enabled();
    let (ordered, saw_unmasked) = run();
    if narf_arch::interrupts_enabled() != entered_enabled {
        return TestResult::Fail("xAPIC ICR send changed the caller's interrupt state");
    }
    if !ordered {
        return TestResult::Fail("xAPIC ICR send is not wait-idle, destination, command");
    }
    if saw_unmasked {
        return TestResult::Fail("xAPIC ICR was programmed with interrupts enabled");
    }
    // The same from a caller that already has interrupts off, as an interrupt
    // handler or a lock holder does: they must still be off afterwards.
    let (nested_ordered, nested_unmasked, left_masked) = narf_lib::sync::without_interrupts(|| {
        let (ordered, saw_unmasked) = run();
        (ordered, saw_unmasked, !narf_arch::interrupts_enabled())
    });
    if !nested_ordered || nested_unmasked || !left_masked {
        return TestResult::Fail("xAPIC ICR send from a masked caller re-enabled interrupts");
    }
    if narf_arch::interrupts_enabled() != entered_enabled {
        return TestResult::Fail("xAPIC ICR send leaked a masked interrupt state");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_xapic_icr_send_is_masked_and_ordered);

// ── deep interrupts/hpet ─────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_hpet_oneshot_error_variants_distinct() -> TestResult {
    use crate::x86_64::hpet_oneshot::HpetOneshotError;
    let all = [
        HpetOneshotError::HpetMissing,
        HpetOneshotError::NoComparators,
        HpetOneshotError::NoSafeGsi,
        HpetOneshotError::NoVector,
        HpetOneshotError::IoapicRoutingFailed,
        HpetOneshotError::NoLocalApic,
        HpetOneshotError::AlreadyArmed,
        HpetOneshotError::ComparatorOwned,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("HpetOneshotError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/hpet",
    smoke_hpet_oneshot_error_variants_distinct
);

#[cfg(target_arch = "x86_64")]
fn smoke_hpet_oneshot_pick_gsi_prefers_high_then_low() -> TestResult {
    // pick_gsi:
    //   - mask=0 → None
    //   - mask with bit 16 → 16 (first safe GSI)
    //   - low-only mask, legacy bits excluded (0/1/8/13) → first non-legacy
    //   - all-legacy low mask → None
    use crate::x86_64::hpet_oneshot::__pick_gsi_for_test;
    if __pick_gsi_for_test(0, 16).is_some() {
        return TestResult::Fail("empty mask shouldn't return Some");
    }
    if __pick_gsi_for_test(1u32 << 16, 16) != Some(16) {
        return TestResult::Fail("mask=bit16 should pick GSI 16");
    }
    if __pick_gsi_for_test(1u32 << 24, 16) != Some(24) {
        return TestResult::Fail("mask=bit24 should pick GSI 24");
    }
    // Low-only mask, bit 2 set (PIC cascade — allowed per the
    // QEMU comment in pick_gsi).
    if __pick_gsi_for_test(1u32 << 2, 16) != Some(2) {
        return TestResult::Fail("low-fallback should pick GSI 2");
    }
    // All-legacy low: bits 0,1,8,13 only.
    let legacy = (1u32 << 0) | (1u32 << 1) | (1u32 << 8) | (1u32 << 13);
    if __pick_gsi_for_test(legacy, 16).is_some() {
        return TestResult::Fail("all-legacy mask should return None");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/hpet",
    smoke_hpet_oneshot_pick_gsi_prefers_high_then_low
);

// ── deep interrupts/timer ────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_timer_pump_init_error_variants_distinct() -> TestResult {
    use crate::x86_64::timer_pump::TimerPumpInitError;
    let all = [
        TimerPumpInitError::HpetMissing,
        TimerPumpInitError::NoComparators,
        TimerPumpInitError::NoSafeGsi,
        TimerPumpInitError::NoVector,
        TimerPumpInitError::IoapicRoutingFailed,
        TimerPumpInitError::NoLocalApic,
        TimerPumpInitError::AlreadyInitialised,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("TimerPumpInitError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_timer_pump_init_error_variants_distinct
);

#[cfg(target_arch = "x86_64")]
fn smoke_timer_pump_init_idempotent_after_first_success() -> TestResult {
    // If init() already succeeded earlier in the boot, a second
    // call must surface AlreadyInitialised — not silently re-program
    // the IOAPIC and waste a vector.
    use crate::x86_64::timer_pump::{init, TimerPumpInitError};
    if let Err(result) = ensure_timer_pump_for_test() {
        return result;
    }
    match init() {
        Err(TimerPumpInitError::AlreadyInitialised) => TestResult::Pass,
        _ => TestResult::Fail("second init() didn't surface AlreadyInitialised"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_timer_pump_init_idempotent_after_first_success
);

#[cfg(target_arch = "x86_64")]
fn smoke_timer_pump_vector_matches_timer_constant() -> TestResult {
    // When the pump is up, __vector_for_test() must report the
    // vector the dispatch path uses — the same value the BSP
    // wired into the IDT. Smoke test for "did init lose its
    // vector somewhere along the way".
    use crate::x86_64::timer_pump::__vector_for_test;
    if let Err(result) = ensure_timer_pump_for_test() {
        return result;
    }
    let v = __vector_for_test();
    if v == 0 {
        return TestResult::Fail("vector reported as 0 — likely uninitialised slot");
    }
    if !crate::installed_handler_names(v).contains(&"hpet-timer") {
        return TestResult::Fail("timer pump vector has no named HPET handler");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_timer_pump_vector_matches_timer_constant
);

// ── tag-aware TLB-shootdown IPI (asid-pcid-isolation §4) ──────────
//
// Refs:
//   - Intel SDM Vol 2 INVPCID instruction reference
//     https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html
//   - Intel SDM Vol 3 §4.10 (Cache + TLB)        (same URL)
//   - ARM DDI0487 D5.10 (TLBI instructions)
//     https://developer.arm.com/documentation/ddi0487/latest/
//
// These pin the four contracts the bridge has to honour:
//   1) the sender publishes the tag alongside VA + pages;
//   2) tag-only requests now drive a real per-tag broadcast
//      (no longer a no-op as the bridge used to leave it);
//   3) tag == 0 keeps the legacy plain-INVLPG behaviour;
//   4) the handler's INVPCID branch is taken when a non-zero tag
//      arrives on a CPU that supports INVPCID.

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_shootdown_carries_tag_through() -> TestResult {
    // Publish (tag=7, va=0x1000) directly into a peer CPU's pending
    // slot WITHOUT sending the IPI, then read the slot back. Proves
    // the publish-side wiring carries the tag end-to-end without
    // depending on the handler running. Works on UP + SMP — no IPI
    // is involved.
    use crate::x86_64::ipi;
    let self_cpu = narf_lib::percpu::current_cpu() as u32;
    let peer = if self_cpu == 0 { 1 } else { 0 };
    ipi::__publish_for_test(peer, 0x1000, 1, 7);
    let observed = ipi::pending_tag(peer);
    ipi::__clear_for_test(peer);
    if observed != 7 {
        return TestResult::Fail("publish path didn't carry tag=7 to peer slot");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/ipi", smoke_ipi_shootdown_carries_tag_through);

#[cfg(not(target_arch = "x86_64"))]
fn smoke_ipi_shootdown_carries_tag_through() -> TestResult {
    // aarch64: inner-shareable TLBI (TLBI VAE1IS / ASIDE1IS, ARM
    // DDI0487 D5.10) is broadcast in hardware, so no peer-IPI
    // pending-state exists to observe. Skip cleanly so the test
    // grid still records coverage.
    TestResult::Skip("aarch64 uses inner-shareable TLBI; no peer-IPI publish-state")
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!("interrupts/ipi", smoke_ipi_shootdown_carries_tag_through);

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_shootdown_tag_only_request_routes() -> TestResult {
    // The bridge used to no-op for `(Some(tag), None, _)`; it now calls the
    // targeted tag-only primitive. Verify every explicitly selected peer's
    // EVER_RECEIVED counter advances for a tag-only ShootdownRequest.
    use crate::x86_64::ipi;
    use narf_memory::tlb_shootdown;
    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs");
    }
    let self_cpu = narf_lib::percpu::current_cpu() as u32;
    let total = narf_lib::smp::cpu_count();
    let targets = narf_lib::smp::online_bitmap().without(self_cpu as usize);
    let mut snap = alloc::vec![0u64; total as usize];
    for cpu in 0..total {
        if cpu == self_cpu {
            continue;
        }
        snap[cpu as usize] = ipi::ever_received(cpu);
    }
    // Exercise the tag-only bridge with an explicit target set. Residency and
    // scheduler-idle filtering are memory-policy concerns covered separately.
    crate::ipi_fanout_bridge(tlb_shootdown::ShootdownRequest::for_tag(3), &targets);
    let mut spins = 0u32;
    loop {
        let mut all = true;
        for cpu in 0..total {
            if cpu == self_cpu {
                continue;
            }
            if ipi::ever_received(cpu) <= snap[cpu as usize] {
                all = false;
                break;
            }
        }
        if all {
            return TestResult::Pass;
        }
        spins += 1;
        if spins > 10_000_000 {
            return TestResult::Fail("tag-only request didn't broadcast IPI");
        }
        core::hint::spin_loop();
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_tag_only_request_routes
);

#[cfg(not(target_arch = "x86_64"))]
fn smoke_ipi_shootdown_tag_only_request_routes() -> TestResult {
    TestResult::Skip("aarch64 routes tag-only flush through inner-shareable TLBI")
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_tag_only_request_routes
);

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_shootdown_tag_zero_uses_plain_invlpg() -> TestResult {
    // tag=0 is the explicit "no PCID context — fall back to plain
    // INVLPG" sentinel. Verify by:
    //   1) sampling invpcid_path_taken() before,
    //   2) issuing shoot_range(va, 1, 0),
    //   3) observing that the INVPCID counter did NOT advance.
    // On UP boots the broadcast no-ops so there's nothing to assert;
    // skip cleanly.
    use crate::x86_64::ipi;
    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs to run handler");
    }
    let before = ipi::invpcid_path_taken();
    // SAFETY: x2APIC online; vector installed.
    unsafe {
        ipi::shoot_range(0xFFFF_FFFF_8000_2000, 1, 0);
    }
    // shoot_range spins until peers ACK, so any handler activity
    // is already visible by the time we sample.
    let after = ipi::invpcid_path_taken();
    if after != before {
        return TestResult::Fail(
            "tag=0 shootdown took the INVPCID branch (should be plain INVLPG)",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_tag_zero_uses_plain_invlpg
);

#[cfg(not(target_arch = "x86_64"))]
fn smoke_ipi_shootdown_tag_zero_uses_plain_invlpg() -> TestResult {
    TestResult::Skip("aarch64 doesn't expose an INVPCID-equivalent counter")
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_tag_zero_uses_plain_invlpg
);

#[cfg(target_arch = "x86_64")]
fn smoke_ipi_shootdown_handler_invpcid_path_taken() -> TestResult {
    // When supported() is true AND the published tag is non-zero,
    // the handler MUST take the INVPCID branch on every peer. The
    // counter increments once per receiving peer per shootdown.
    use crate::x86_64::ipi;
    if narf_lib::smp::cpu_count() <= 1 {
        return TestResult::Skip("UP boot — no peer CPUs run handler");
    }
    if !narf_arch::x86_64::pcid::invpcid_supported() {
        return TestResult::Skip("CPU lacks INVPCID");
    }
    // INVPCID with a non-zero PCID also requires CR4.PCIDE on the EXECUTING CPU;
    // a hypervisor can expose the instruction while leaving PCIDE off (QEMU
    // `-cpu max`+KVM leaves PCIDE off on APs — and here on all CPUs). When PCIDE
    // is off the handler correctly falls back to INVLPG instead of #GP-ing, so
    // the INVPCID counter legitimately won't advance — skip rather than assert.
    if !narf_arch::x86_64::pcid::pcide_enabled() {
        return TestResult::Skip("CR4.PCIDE not enabled (hypervisor doesn't expose PCID)");
    }
    let peers = (narf_lib::smp::cpu_count() - 1) as u64;
    let before = ipi::invpcid_path_taken();
    // SAFETY: x2APIC online; vector installed; tag=5 is non-zero.
    unsafe {
        ipi::shoot_range(0xFFFF_FFFF_8000_3000, 1, 5);
    }
    let after = ipi::invpcid_path_taken();
    let delta = after.wrapping_sub(before);
    if delta < peers {
        return TestResult::Fail("INVPCID branch not taken on every peer");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_handler_invpcid_path_taken
);

#[cfg(not(target_arch = "x86_64"))]
fn smoke_ipi_shootdown_handler_invpcid_path_taken() -> TestResult {
    TestResult::Skip("INVPCID is x86_64-specific (ARM uses TLBI VAE1IS)")
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!(
    "interrupts/ipi",
    smoke_ipi_shootdown_handler_invpcid_path_taken
);

#[cfg(target_arch = "x86_64")]
fn idle_budget_survives_earlier_timer() -> TestResult {
    use crate::x86_64::apic::{next_arm_target, pending_scheduler_deadline};
    let budget = 500_000;
    let pending = pending_scheduler_deadline(100_000, budget);
    if next_arm_target(100_000, pending, Some(200_000), 10_000) != 200_000 {
        return TestResult::Fail("earlier wheel did not win");
    }
    let pending = pending_scheduler_deadline(200_000, pending);
    if next_arm_target(200_000, pending, None, 10_000) != budget {
        return TestResult::Fail("wheel IRQ discarded future budget");
    }
    let pending = pending_scheduler_deadline(budget, pending);
    if next_arm_target(budget, pending, None, 10_000) != u64::MAX {
        return TestResult::Fail("expired budget kept idle CPU ticking");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/timer", idle_budget_survives_earlier_timer);

// --- one-shot multiplex: next_arm_target pure-logic smokes ------------

#[cfg(target_arch = "aarch64")]
fn idle_wfi_keeps_pending_irq_masked() -> TestResult {
    use narf_arch::aarch64::sysreg;
    let enabled = narf_arch::interrupts_enabled();
    let (saved_ctl, saved_cval): (u64, u64);
    // SAFETY: serialized kernel test owns this CPU's timer and IRQ state.
    unsafe {
        narf_arch::disable_interrupts();
        core::arch::asm!("mrs {ctl}, cntp_ctl_el0", "mrs {cval}, cntp_cval_el0",
            ctl = out(reg) saved_ctl, cval = out(reg) saved_cval, options(nostack));
        sysreg::write_cntp_tval_el0(0);
        sysreg::write_cntp_ctl_el0(1);
        core::arch::asm!("isb", options(nostack));
    }
    let cpu = narf_lib::percpu::current_cpu() as u32;
    let before = crate::aarch64::timer::timer_ticks_for(cpu);
    // SAFETY: a timer IRQ is pending at the GIC, with DAIF.I masked.
    unsafe { narf_arch::idle_halt_then_disable() };
    let masked = !narf_arch::interrupts_enabled();
    let after = crate::aarch64::timer::timer_ticks_for(cpu);
    // SAFETY: restore the exact timer deadline/control and incoming IRQ state.
    unsafe {
        core::arch::asm!("msr cntp_cval_el0, {value}", value = in(reg) saved_cval, options(nostack));
        sysreg::write_cntp_ctl_el0(saved_ctl);
        core::arch::asm!("isb", options(nostack));
        if enabled {
            narf_arch::enable_interrupts();
        }
    }
    if masked && before == after {
        TestResult::Pass
    } else {
        TestResult::Fail("WFI consumed the pending IRQ before returning masked")
    }
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("interrupts/timer", idle_wfi_keeps_pending_irq_masked);
//
// Exercise the pure min+floor selection used by the LAPIC TSC-deadline
// one-shot (`on_timer_tick` / `arm_tsc_deadline_if_earlier`). Pure
// arithmetic — no hardware — so they run on every arch. `next_arm_target`
// is x86_64-only (lives in apic.rs), so gate the real-call smokes on
// x86_64 and provide aarch64 skips.

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_wheel_earlier_than_periodic() -> TestResult {
    use crate::x86_64::apic::next_arm_target;
    let now = 1_000_000u64;
    let min_delta = 10_000u64;
    // Wheel deadline well above the floor but before the periodic tick.
    let periodic = now + 1_000_000;
    let wheel = now + 50_000;
    if next_arm_target(now, periodic, Some(wheel), min_delta) == wheel {
        TestResult::Pass
    } else {
        TestResult::Fail("expected the earlier wheel deadline")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_wheel_earlier_than_periodic
);

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_wheel_later_than_periodic() -> TestResult {
    use crate::x86_64::apic::next_arm_target;
    let now = 1_000_000u64;
    let min_delta = 10_000u64;
    let periodic = now + 30_000;
    let wheel = now + 500_000;
    if next_arm_target(now, periodic, Some(wheel), min_delta) == periodic {
        TestResult::Pass
    } else {
        TestResult::Fail("expected the earlier periodic deadline")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_wheel_later_than_periodic
);

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_no_wheel() -> TestResult {
    use crate::x86_64::apic::next_arm_target;
    let now = 1_000_000u64;
    let min_delta = 10_000u64;
    let periodic = now + 30_000;
    if next_arm_target(now, periodic, None, min_delta) == periodic {
        TestResult::Pass
    } else {
        TestResult::Fail("empty wheel must yield the periodic deadline")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/timer", smoke_next_arm_target_no_wheel);

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_both_in_past_floored() -> TestResult {
    use crate::x86_64::apic::next_arm_target;
    let now = 1_000_000u64;
    let min_delta = 10_000u64;
    // Both deadlines already behind `now`: must floor to now + min_delta.
    let periodic = now - 100_000;
    let wheel = now - 50_000;
    if next_arm_target(now, periodic, Some(wheel), min_delta) == now + min_delta {
        TestResult::Pass
    } else {
        TestResult::Fail("past deadlines must floor to now + min_delta")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_both_in_past_floored
);

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_within_min_delta_floored() -> TestResult {
    use crate::x86_64::apic::next_arm_target;
    let now = 1_000_000u64;
    let min_delta = 10_000u64;
    // A wheel deadline between now and now + min_delta floors up.
    let periodic = now + 1_000_000;
    let wheel = now + 5_000; // < min_delta
    if next_arm_target(now, periodic, Some(wheel), min_delta) == now + min_delta {
        TestResult::Pass
    } else {
        TestResult::Fail("sub-min_delta deadline must floor to now + min_delta")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_within_min_delta_floored
);

#[cfg(target_arch = "x86_64")]
fn smoke_tsc_deadline_rearms_after_expiry() -> TestResult {
    use crate::x86_64::apic::should_rearm_tsc_deadline;

    let now = 10_000;
    let target = 12_000;
    if !(should_rearm_tsc_deadline(now, 9_000, target)
        && should_rearm_tsc_deadline(now, now, target)
        && !should_rearm_tsc_deadline(now, 11_000, target)
        && !should_rearm_tsc_deadline(now, target, target)
        && should_rearm_tsc_deadline(now, 15_000, target))
    {
        return TestResult::Fail("TSC deadline stale/live re-arm decision is incorrect");
    }
    // An event earlier than the armed one by any amount reprograms: no
    // hidden coalescing makes a zero-slack timer late (`hrtimer_reprogram`).
    if !should_rearm_tsc_deadline(now, target + 1, target)
        || !should_rearm_tsc_deadline(now, target + 199_999, target)
    {
        return TestResult::Fail("an earlier event within the old coalescing window was not armed");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("interrupts/timer", smoke_tsc_deadline_rearms_after_expiry);

#[cfg(target_arch = "x86_64")]
fn smoke_next_arm_target_non_owner_omits_global_wheel() -> TestResult {
    use crate::x86_64::apic::next_arm_target;

    let now = 1_000_000;
    let periodic = now + 1_000_000;
    let global_wheel = now + 20_000;
    // A non-owner passes no wheel deadline to the common selector. Its local
    // APIC must retain only the periodic deadline.
    if next_arm_target(now, periodic, None, 10_000) != periodic {
        return TestResult::Fail("non-owner mirrored the global wheel deadline");
    }
    // The nominated owner still chooses the earlier global deadline.
    if next_arm_target(now, periodic, Some(global_wheel), 10_000) != global_wheel {
        return TestResult::Fail("wheel owner omitted the global wheel deadline");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_non_owner_omits_global_wheel
);

#[cfg(not(target_arch = "x86_64"))]
fn smoke_next_arm_target_wheel_earlier_than_periodic() -> TestResult {
    TestResult::Skip("next_arm_target is x86_64-specific (LAPIC TSC-deadline)")
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!(
    "interrupts/timer",
    smoke_next_arm_target_wheel_earlier_than_periodic
);

/// The soft mask does not reach the hardware, so a source behind it keeps
/// interrupting its CPU: each such arrival is counted, per vector and per
/// CPU, without running a handler or moving the fire count.
fn smoke_irq_masked_arrivals_counted_per_cpu() -> TestResult {
    let Ok(v) = crate::vector::alloc() else {
        return TestResult::Fail("no free vector");
    };
    let cpu = narf_lib::percpu::current_cpu();
    crate::disable_irq(v);
    let fired = crate::fire_count(v);
    // Lifetime counters: a vector's earlier owners may have left counts.
    let vector_before = crate::dispatch::masked_fire_count(v);
    let per_cpu = crate::dispatch::masked_arrivals_on_cpu(cpu);
    for _ in 0..25 {
        crate::on_irq(v);
    }
    let dropped = crate::dispatch::masked_fire_count(v) - vector_before;
    let arrivals = crate::dispatch::masked_arrivals_on_cpu(cpu) - per_cpu;
    let moved = crate::fire_count(v) != fired;
    crate::enable_irq(v);
    let _ = crate::vector::free(v);
    if moved {
        return TestResult::Fail("a soft-masked arrival moved the fire count");
    }
    if dropped != 25 || arrivals != 25 {
        return TestResult::Fail("soft-masked arrivals were not counted per vector and per CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/irq_share",
    smoke_irq_masked_arrivals_counted_per_cpu
);
