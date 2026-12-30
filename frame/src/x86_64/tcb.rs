// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FRAME_TCB keying of the trap-entry structures (#4011 S5).
//!
//! The CPU reads the IDT gate, the GDT descriptor and the TSS
//! stack pointers, and pushes the trap frame, with the
//! *interrupted* PKRS rights — before the entry stub's first
//! instruction can widen them. A FRAME-closed domain scope can
//! therefore only take a trap if those tables sit on a key the
//! scope leaves readable. That key is `FRAME_TCB` (15), reclaimed
//! from `SCRATCH` by the `frame_confinement` placement discipline
//! (on by default; `frame_confinement=off` opts out, and then
//! nothing here keys anything, because a module could still be
//! placed in key 15).
//!
//! What this module does, when confinement is on:
//!
//! * the guarded IST / rsp0-baseline / hardirq stacks are
//!   allocated as TCB stacks (`KernelStack::alloc_tcb`, leaf key
//!   15) instead of FRAME stacks — see [`alloc_trap_stack`];
//! * the IDT page and the BSP GDT/TSS pages are tagged key 15 on
//!   every kernel alias ([`tag_bsp_trap_tables`], after the MMU
//!   handoff), and each AP's GDT/TSS block is tagged at AP
//!   bring-up ([`tag_ap_block`]);
//! * the BSP GS block, the NMI GS table, the entry-prefix
//!   statics trap/syscall/`kernel_switch` entry read before
//!   widening rights (CR4 cache, FRAME PML4), the early page
//!   tables and the PT registry are tagged the same way — an
//!   untagged one faults in the entry prefix of the first trap
//!   taken with FRAME closed, recursively;
//! * the guard value of the stack canaries is tagged too, since
//!   functions with a canary run and return with FRAME closed;
//! * so is what `memcpy` and its kin choose their path by, since
//!   the compiler has them move large values there too;
//! * only when every one of those ranges tagged successfully
//!   are the domain trap-stack swap hooks installed and the
//!   trap-table half of the FRAME-close gate recorded
//!   live-verified (`narf_lib::boundary`); any failure, BSP or
//!   AP, leaves/clears the verification so the gate fails
//!   closed instead of trusting a prerequisite record.
//!
//! Dynamic structures (cap-table slots, registries) are not
//! static ranges: they allocate from the TCB arena
//! (`memory/src/tcb_arena.rs`, installed below), whose chunks
//! are keyed before publication and never freed back.
//!
//! Each AP GS block lives on a dedicated page allocated at
//! bring-up and is tagged by [`tag_ap_block`] once that AP's
//! APIC is live; if the dedicated page could not be allocated
//! the block falls back to the heap and tagging clears the live
//! verification instead of keying a shared slab page.
//! Co-located neighbours on the tagged pages are keyed with
//! them — the pages are the unit PKS can name, and every scope
//! that touches them allows the key today; the closed scope
//! leaves it read-only, which is exactly the trap-delivery
//! shape (CPU reads tables, entry prefix reads statics, writes
//! happen after widening).

use core::fmt::Write;

/// True when frame confinement reclaims key 15 as `FRAME_TCB`:
/// on unless the cmdline opts out with
/// `frame_confinement=off|0|no|false`. Same polarity as the
/// modules initcall that sets the placement gate; read here
/// directly because the guarded trap stacks are allocated during
/// MMU bring-up, before that initcall runs.
pub fn frame_confinement_on() -> bool {
    let mut on = true;
    for token in narf_boot::cmdline().split_whitespace() {
        if token == "frame_confinement" {
            on = true;
        } else if let Some(v) = token
            .strip_prefix("frame_confinement")
            .and_then(|r| r.strip_prefix('='))
        {
            on = !matches!(v, "off" | "0" | "no" | "false");
        }
    }
    on
}

/// Allocate a guarded trap stack: TCB-keyed when frame
/// confinement is on, an ordinary FRAME stack otherwise (and as
/// the fallback if the TCB allocation fails, so a guard step
/// never loses its stack to the keying).
pub fn alloc_trap_stack(
    len: usize,
) -> Result<narf_memory::kstack::KernelStack, narf_memory::kstack::KstackError> {
    if frame_confinement_on() {
        if let Ok(stack) = narf_memory::kstack::KernelStack::alloc_tcb(len) {
            return Ok(stack);
        }
    }
    narf_memory::kstack::KernelStack::alloc(len)
}

/// `(base, top)` of the running CPU's guarded stack `which`: the one that it had
/// before it was off, or a new one that it keeps for good.
pub fn own_trap_stack(
    which: narf_memory::kstack::CpuStack,
    index: usize,
    len: usize,
) -> Result<(u64, u64), narf_memory::kstack::KstackError> {
    if let Some(stack) = narf_memory::kstack::cpu_stack(which, index) {
        return Ok(stack);
    }
    let stack = alloc_trap_stack(len)?;
    let (base, top) = (stack.base(), stack.top() & !0xF);
    core::mem::forget(stack);
    narf_memory::kstack::set_cpu_stack(which, index, base, top);
    Ok((base, top))
}

/// Tag one VA range's pages `FRAME_TCB` on every kernel alias,
/// logging the outcome and returning whether it tagged. Failure
/// leaves the range FRAME-keyed and is reported, never silently
/// claimed as tagged — callers must not record live verification
/// or install the trap-stack hooks on a partial tagging.
fn tag_range(what: &str, va: u64, len: u64) -> bool {
    // SAFETY: the range names leaked trap-table pages that are
    // never freed or reused; every scope touching them allows
    // key 15 or runs all-allow (module header).
    match unsafe {
        narf_memory::pageattr::set_va_range_protection_key(
            va,
            len,
            narf_lib::id::DomainId::FRAME_TCB.raw(),
        )
    } {
        Ok(pages) => {
            let _ = writeln!(
                narf_console::Writer,
                "  tcb: {what} tagged FRAME_TCB ({pages} page(s) newly keyed)"
            );
            true
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  tcb: {what} stays FRAME-keyed: {e:?}"
            );
            false
        }
    }
}

/// Prerequisite-mask bits (see `narf_lib::boundary`) this module
/// live-verifies: `frame_tcb_tagged` (2) and `trap_entry_switch`
/// (3), in the narrow trap-table sense documented there.
const LIVE_VERIFIED_BITS: u32 = (1 << 2) | (1 << 3);

/// Tag the BSP's IDT and GDT/TSS pages `FRAME_TCB`. Called once
/// after the MMU handoff and the guarded-stack moves, when the
/// kernel root and direct map are live for the alias walk.
pub fn tag_bsp_trap_tables() {
    // Scope entry (arch pks::enter_domain / enter_irq_scope) unions
    // the caller's stack key into the scope rights; arch cannot
    // consult the kstack registry itself, so publish the lookup.
    // Registered here, after the MMU handoff and before userspace,
    // and NOT gated on frame confinement: domain-keyed task stacks
    // exist either way. Every scope entered before this runs on a
    // FRAME boot/executor stack, which needs no union.
    narf_arch::x86_64::pks::set_stack_domain_hook(stack_domain_of);
    // Dynamic TCB arena: cap-table slot buffers and registry
    // storage carved from dedicated pages, keyed FRAME_TCB
    // when confinement reclaims key 15. Installed either way —
    // with confinement off the pages stay FRAME-keyed but are
    // still never keyed to a registering domain. Installed
    // here, after the MMU handoff, so chunk keying can walk
    // the kernel root; earlier TcbVec buffers are flagged
    // global-heap fallbacks that migrate in on growth.
    narf_memory::tcb_arena::install(frame_confinement_on());
    if !frame_confinement_on() {
        return;
    }
    let mut all_tagged = true;
    let (va, len) = super::idt::idt_range();
    all_tagged &= tag_range("IDT", va, len);
    for (what, va, len) in super::gdt::bsp_table_ranges() {
        all_tagged &= tag_range(what, va, len);
    }
    for (what, va, len) in super::percpu::tcb_ranges() {
        all_tagged &= tag_range(what, va, len);
    }
    // Entry-prefix statics: read before rights widen, so an
    // untagged page here is a recursive fault in a closed scope.
    for (what, va, len) in narf_arch::x86_64::cr::tcb_ranges() {
        all_tagged &= tag_range(what, va, len);
    }
    let (what, va, len) = narf_arch::x86_64::pcid::tcb_range();
    all_tagged &= tag_range(what, va, len);
    for (what, va, len) in narf_memory::tcb_static_ranges() {
        all_tagged &= tag_range(what, va, len);
    }
    // Compiler-emitted canary checks read the guard in whatever rights the
    // function returns with, those of a closed scope included.
    let guard = core::ptr::addr_of!(crate::bare::canary::__stack_chk_guard) as u64;
    all_tagged &= tag_range("stack guard", guard, 8);
    // So do the copies that it emits, of what decides how they copy.
    for (what, va, len) in narf_arch::x86_64::memops::tcb_ranges() {
        all_tagged &= tag_range(what, va, len);
    }
    if !all_tagged {
        // Fail closed: no swap hooks, no live verification, so
        // gated entry downgrades instead of closing FRAME over
        // an untagged trap table.
        let _ = writeln!(
            narf_console::Writer,
            "  tcb: trap-table tagging incomplete; FRAME-close gate stays refused"
        );
        return;
    }
    narf_scheduler::domain_scope::set_trap_stack_hooks(
        swap_domain_trap_stacks,
        restore_domain_trap_stacks,
    );
    narf_lib::boundary::record_frame_close_live_verified(LIVE_VERIFIED_BITS);
}

/// Protection key of the kernel stack containing `sp`, or -1 for an
/// ordinary FRAME stack. Lock-free registry lookup, safe from any
/// scope-entry context.
fn stack_domain_of(sp: u64) -> i32 {
    narf_memory::kstack::stack_domain(sp).map_or(-1, |d| d.raw() as i32)
}

/// Tag one AP's GDT/TSS block `FRAME_TCB` at AP bring-up. The
/// block also holds the AP's boot stacks; they are superseded by
/// the guarded TCB stacks before the AP runs user work, and
/// tagging their pages with the tables is the co-location the
/// module header records.
pub fn tag_ap_block(va: u64, len: u64) {
    if !frame_confinement_on() {
        return;
    }
    if va == 0 || len == 0 || !tag_range("AP trap/GS block", va, len) {
        // This CPU's trap tables stayed FRAME-keyed: a closed
        // scope here could not take a trap. Clear the live
        // verification globally rather than let the gate close
        // FRAME on the strength of the BSP's tagging.
        narf_lib::boundary::clear_frame_close_live_verified(LIVE_VERIFIED_BITS);
    }
}

/// Per-(CPU,domain) domain-keyed trap stacks, leaked: a trap may be
/// in flight on one at scope exit, so they are never freed.
static DOMAIN_TRAP_TOPS: [[core::sync::atomic::AtomicU64; 6]; 15] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 6] }; 15];
// NOTE: indexed by domain only; tops are per-domain and shared across
// CPUs is unsafe for IST, so allocation is per-CPU via slot check below.
static DOMAIN_TRAP_CPU: [core::sync::atomic::AtomicU64; 15] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; 15];

fn domain_trap_tops(domain: u8) -> Option<[u64; 6]> {
    if domain == 0 || domain >= 15 || !frame_confinement_on() {
        return None;
    }
    let cpu = narf_arch::x86_64::cpu::current_cpu() as u64;
    // One cached set per domain, owned by first CPU to claim it;
    // other CPUs allocate fresh leaked stacks each entry rather
    // than share IST tops (correct, if wasteful, until per-CPU cache).
    let claimed = DOMAIN_TRAP_CPU[domain as usize]
        .compare_exchange(
            u64::MAX,
            cpu,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
        || DOMAIN_TRAP_CPU[domain as usize].load(core::sync::atomic::Ordering::Acquire) == cpu;
    if claimed {
        let mut tops = [0u64; 6];
        for (i, top) in tops.iter_mut().enumerate() {
            let slot = &DOMAIN_TRAP_TOPS[domain as usize][i];
            let mut v = slot.load(core::sync::atomic::Ordering::Acquire);
            if v == 0 {
                let stack = narf_memory::kstack::KernelStack::alloc_in_domain(
                    16 * 1024,
                    narf_lib::id::DomainId::new(domain),
                )
                .ok()?;
                v = stack.top() & !0xF;
                core::mem::forget(stack);
                if slot
                    .compare_exchange(
                        0,
                        v,
                        core::sync::atomic::Ordering::AcqRel,
                        core::sync::atomic::Ordering::Acquire,
                    )
                    .is_err()
                {
                    v = slot.load(core::sync::atomic::Ordering::Acquire);
                }
            }
            if narf_memory::kstack::stack_domain(v - 1) != Some(narf_lib::id::DomainId::new(domain))
            {
                return None;
            }
            *top = v;
        }
        Some(tops)
    } else {
        let mut tops = [0u64; 6];
        for top in tops.iter_mut() {
            let stack = narf_memory::kstack::KernelStack::alloc_in_domain(
                16 * 1024,
                narf_lib::id::DomainId::new(domain),
            )
            .ok()?;
            *top = stack.top() & !0xF;
            core::mem::forget(stack);
            // Same verification the cached path applies: a top
            // the registry does not key to this domain would
            // fault on the CPU's trap-frame push in a closed
            // scope, so refuse the swap instead.
            if narf_memory::kstack::stack_domain(*top - 1)
                != Some(narf_lib::id::DomainId::new(domain))
            {
                return None;
            }
        }
        Some(tops)
    }
}

fn swap_domain_trap_stacks(domain: u8) -> Option<([u64; 6], [u64; 6])> {
    let tops = domain_trap_tops(domain)?;
    // SAFETY: caller pinned, TCB writable before narrowing.
    let saved = unsafe { super::gdt::swap_trap_stacks(tops) };
    // gs:[8] mirrors TSS.rsp0 for the entries that read it directly
    // (SYSCALL, the #DB-from-CPL3 and bad-iret frame copies). Swap
    // it with rsp0 or those entries would land on the displaced
    // stack, whose key the closed scope denies.
    // SAFETY: caller pinned with kernel GS, as for the TSS swap.
    unsafe { super::percpu::set_kernel_stack_top(tops[0]) };
    Some((saved, tops))
}
fn restore_domain_trap_stacks(saved: [u64; 6], swapped: [u64; 6]) {
    // SAFETY: caller widened rights first, same CPU pinned.
    unsafe { super::gdt::restore_trap_stacks(saved, swapped) }
    // Restore the gs:[8] mirror only if it still names the swapped
    // top (a per-task retarget inside the scope owns it now), the
    // same rule restore_trap_stacks applies to rsp0 itself.
    if super::percpu::kernel_stack_top() == swapped[0] {
        // SAFETY: same CPU pinned with kernel GS.
        unsafe { super::percpu::set_kernel_stack_top(saved[0]) };
    }
}

/// Opt-in FRAME-close verification (`frame_close_verify` cmdline):
/// the instrument for the PKS-silicon run and the QEMU TCG fixture
/// in CI. See `docs/FRAME_CLOSE_VERIFICATION.md`.
pub fn frame_close_verify_requested() -> bool {
    narf_boot::cmdline()
        .split_whitespace()
        .any(|t| t == "frame_close_verify" || t == "frame_close_verify=1")
}

#[cfg(feature = "kernel-test")]
mod verify_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::id::DomainId;
    use narf_scheduler::frame_close::{
        dispatch_pilot, dispatch_pilot_hooked, pilot_gate, reset_quarantine, PilotOutcome,
        PilotWork,
    };

    // Fixture grant layout (domain-keyed page): flags the IRQ/NMI
    // handlers set, then the parameters the in-closed-scope hook
    // reads (it may not touch FRAME statics).
    const F_IRQ: usize = 0;
    const F_NMI: usize = 8;
    const F_VECTOR: usize = 16;
    const F_CPU: usize = 24;
    const F_APIC: usize = 32;
    const F_X2APIC: usize = 40;
    const F_LAPIC_BASE: usize = 48;

    fn irq_handler(cookie: u64) -> narf_interrupts::IrqStatus {
        // SAFETY: cookie is the fixture grant, live for the test;
        // handler scope is FRAME+TCB+DRIVER_1.
        unsafe {
            core::ptr::write_volatile((cookie as *mut u8).add(F_IRQ).cast::<u64>(), 1);
        }
        narf_interrupts::IrqStatus::Handled
    }

    fn nmi_handler(cookie: u64) -> narf_interrupts::IrqStatus {
        // SAFETY: as above; trap rights union includes DRIVER_1.
        unsafe {
            core::ptr::write_volatile((cookie as *mut u8).add(F_NMI).cast::<u64>(), 1);
        }
        narf_interrupts::IrqStatus::Handled
    }

    /// Runs inside the FRAME-closed scope: inject a fixed IPI
    /// (IRQ) and a self-NMI, spin on the fixture-grant flags.
    /// Touches only grant words and MSR/APIC registers via the
    /// interrupts helpers' register paths... the IPI send itself
    /// reads LAPIC statics, so it is issued through raw MSR/MMIO
    /// by `send_fixed_ipi_cpu`; if that touched FRAME memory the
    /// fault would be contained and the fixture would fail
    /// loudly rather than pass silently.
    fn inject_hook(grant: *mut u8, context: u64) {
        let _ = grant;
        // Parameters ride in the fixture grant (domain memory);
        // its address arrives as the hook context, in a register,
        // because reading a FRAME static here would fault closed.
        let base = context;
        if base == 0 {
            return;
        }
        // SAFETY: base is the fixture grant (domain memory).
        let read = |off: usize| unsafe {
            core::ptr::read_volatile((base as *const u8).add(off).cast::<u64>())
        };
        let vector = read(F_VECTOR) as u32;
        let _cpu = read(F_CPU);
        let apic = read(F_APIC) as u32;
        let x2apic = read(F_X2APIC) != 0;
        let lapic_base = read(F_LAPIC_BASE);
        // Raw ICR writes, registers/MMIO only: the helper paths
        // read FRAME statics, which the closed scope denies.
        let send = |icr_lo: u32| {
            if x2apic {
                // SAFETY: MSR 0x830 is the x2APIC ICR; x2apic was
                // confirmed live before the dispatch.
                unsafe {
                    narf_arch::x86_64::msr::wrmsr(0x830, ((apic as u64) << 32) | u64::from(icr_lo));
                }
            } else {
                // SAFETY: lapic_base is the mapped LAPIC window;
                // HI (destination) before LO (trigger), with a
                // delivery-status spin between sends.
                unsafe {
                    let hi = (lapic_base + 0x310) as *mut u32;
                    let lo = (lapic_base + 0x300) as *mut u32;
                    for _ in 0..100_000 {
                        if core::ptr::read_volatile(lo) & (1 << 12) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    core::ptr::write_volatile(hi, (apic & 0xFF) << 24);
                    core::ptr::write_volatile(lo, icr_lo);
                }
            }
        };
        send(vector); // fixed delivery, edge, physical destination
        send(0x0000_4400); // NMI delivery, level assert
                           // Bounded spin on grant flags (domain memory).
        for _ in 0..200_000_000u64 {
            if read(F_IRQ) != 0 && read(F_NMI) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn log_step(step: &str, result: &str) {
        let _ = writeln!(
            narf_console::Writer,
            "frame-close-verify: step={step} result={result}"
        );
    }

    /// IRQ + NMI delivery and deliberate-fault containment with
    /// FRAME closed, plus the #MC IST slot asserted domain-keyed
    /// under the swap. Skips where PKS is inactive (closure
    /// refused there by design).
    fn smoke_frame_close_trap_delivery() -> TestResult {
        if !narf_arch::x86_64::pks::is_active() {
            log_step("backend", "SKIP no-pks");
            return TestResult::Skip("PKS not active; FRAME closure refused");
        }
        let domain = DomainId::DRIVER_1;
        reset_quarantine(domain);

        // #MC/NMI/#DF IST + rsp0 swap: every swapped top must be
        // keyed to the domain, or the CPU's trap-frame push in a
        // closed scope faults before the stub can widen.
        let Some((saved, swapped)) = swap_domain_trap_stacks(domain.raw()) else {
            return TestResult::Fail("trap-stack swap unavailable");
        };
        let mut tops_ok = true;
        for top in swapped {
            if narf_memory::kstack::stack_domain(top - 1) != Some(domain) {
                tops_ok = false;
            }
        }
        restore_domain_trap_stacks(saved, swapped);
        if !tops_ok {
            log_step("ist-swap", "FAIL");
            return TestResult::Fail("swapped trap stack not domain-keyed");
        }
        log_step(
            "ist-swap",
            "PASS rsp0+ist1-5 domain-keyed (nmi/df/mc/vc/db)",
        );

        // Fixture grant + handlers.
        let layout = core::alloc::Layout::from_size_align(4096, 4096).expect("layout");
        let Some(fixture) = narf_memory::domain_heap::alloc(layout, domain) else {
            return TestResult::Fail("no fixture grant");
        };
        let Ok(vector) = narf_interrupts::vector::alloc() else {
            return TestResult::Fail("no vector for IRQ injection");
        };
        let cpu = narf_arch::x86_64::cpu::current_cpu() as usize;
        // SAFETY: LAPIC is up before kernel tests run.
        let apic = unsafe { narf_interrupts::x86_64::apic::apic_id() };
        {
            use narf_arch::DomainPrimitive;
            // SAFETY: widen to FRAME+TCB+domain to write the
            // domain grant from frame context; restored below.
            let saved = unsafe { narf_arch::Domain::enter_irq_scope(domain.raw()) };
            // SAFETY: fixture grant is live and exclusively ours.
            unsafe {
                core::ptr::write_bytes(fixture, 0, 4096);
                let put = |off: usize, v: u64| {
                    core::ptr::write_volatile(fixture.add(off).cast::<u64>(), v)
                };
                put(F_VECTOR, u64::from(vector));
                put(F_CPU, cpu as u64);
                put(F_APIC, u64::from(apic));
                let (x2apic, lapic_base) = narf_interrupts::x86_64::apic::icr_params();
                put(F_X2APIC, u64::from(x2apic));
                put(F_LAPIC_BASE, lapic_base);
            }
            if let Some(saved) = saved {
                // SAFETY: matching entry above.
                unsafe { narf_arch::Domain::exit_domain(saved) };
            }
        }
        narf_interrupts::install_handler_named_domain(
            vector,
            "frame-close-verify",
            fixture as u64,
            irq_handler,
            domain.raw(),
        );
        let Some(nmi_id) = narf_interrupts::add_nmi_handler(nmi_handler, fixture as u64) else {
            return TestResult::Fail("NMI handler chain full");
        };

        let work = PilotWork {
            slot: 1,
            status: 0,
            seed: 7,
            deliberate_fault: false,
        };
        let outcome = dispatch_pilot_hooked(
            domain,
            pilot_gate(true),
            work,
            Some(inject_hook),
            fixture as u64,
        );
        narf_interrupts::remove_nmi_handler(nmi_id);
        narf_interrupts::remove_handler(vector, "frame-close-verify", fixture as u64);
        let (irq_seen, nmi_seen) = {
            use narf_arch::DomainPrimitive;
            // SAFETY: as above.
            let saved = unsafe { narf_arch::Domain::enter_irq_scope(domain.raw()) };
            // SAFETY: fixture grant live.
            let seen = unsafe {
                (
                    core::ptr::read_volatile(fixture.add(F_IRQ).cast::<u64>()),
                    core::ptr::read_volatile(fixture.add(F_NMI).cast::<u64>()),
                )
            };
            if let Some(saved) = saved {
                // SAFETY: matching entry above.
                unsafe { narf_arch::Domain::exit_domain(saved) };
            }
            seen
        };
        // SAFETY: matched allocation; handlers removed.
        unsafe { narf_memory::domain_heap::free(fixture, layout) };
        let _ = narf_interrupts::vector::free(vector);

        match outcome {
            PilotOutcome::Completed {
                decision: narf_lib::boundary::FrameCloseDecision::Close,
                ..
            } => {}
            _ => {
                log_step("irq-nmi-closed", "FAIL dispatch-not-closed");
                return TestResult::Fail("hooked dispatch did not close FRAME");
            }
        }
        if irq_seen == 0 || nmi_seen == 0 {
            log_step("irq-nmi-closed", "FAIL not-delivered");
            return TestResult::Fail("IRQ/NMI not delivered in closed scope");
        }
        log_step("irq-nmi-closed", "PASS");

        // Deliberate fault in the closed scope: contained.
        let fault_work = PilotWork {
            deliberate_fault: true,
            ..work
        };
        if !matches!(
            dispatch_pilot(domain, pilot_gate(true), fault_work),
            PilotOutcome::ContainedFault { .. }
        ) {
            log_step("deliberate-fault", "FAIL");
            return TestResult::Fail("deliberate fault not contained");
        }
        log_step("deliberate-fault", "PASS contained+quarantined");
        reset_quarantine(domain);
        log_step("verdict", "PASS");
        TestResult::Pass
    }
    kernel_test_in!("frame/frame-close", smoke_frame_close_trap_delivery);
}
