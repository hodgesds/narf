// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-interrupts — IRQ routing.
//!
//! Spec: `interrupts/specification/spec.md`. Stage-2 subset: x2APIC
//! enable + LAPIC-timer periodic IRQ + EOI. Fallbacks to xAPIC on
//! pre-x2APIC parts land when we care about non-Sapphire-Rapids
//! hardware (post-Stage-2).
//!
//! All IRQ vectors are in 32..=255 by convention; 0..=31 are reserved
//! for CPU exceptions. See `frame/x86_64/idt.rs` for the IDT install
//! and `frame/x86_64/trap.rs` for the Rust-side dispatch: vector < 32
//! → exception, vector >= 32 → IRQ (EOI after handler).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod affinity;
pub mod bcm2835_aux_intc;
pub mod bcm2835_intc;
pub mod dispatch;
pub mod gic_dt;
pub mod group_cpus;
pub mod irq_desc;
pub mod irq_thread;
pub mod its_core;
pub mod its_fw;
pub mod of_irq;
pub mod oneshot;
pub mod shared_intx;
pub mod vector;
pub mod wait;
pub mod wake;

mod affinity_tests;
mod alloc_smp_tests;
mod console_lines_tests;
mod gic_dt_tests;
mod gic_spi_tests;
#[cfg(target_arch = "x86_64")]
mod ipi_smp_tests;
#[path = "its_tests.rs"]
mod its_tests;
mod lapic_oneshot_tests;
mod routing_tests;
mod spurious_tests;
mod tests;
mod timer_rate_tests;

pub use dispatch::{
    add_nmi_handler, disable_irq, enable_irq, fire_count, fire_count_on_cpu, in_nmi,
    install as install_handler, install_handler_named, install_handler_named_domain,
    install_handler_named_domain_once, installed_handler_names, interrupted_ip, interrupted_state,
    interrupted_user_state, is_masked, nmi_fire_count, nmi_spurious_count, on_irq,
    on_irq_with_context, on_irq_with_user_state, on_nmi, on_nmi_with_state, remove_handler,
    remove_nmi_handler, snapshot_counters, spurious_count, synchronize_irq, wakes_invoked,
    with_interrupted_state, HandlerEntry, InterruptedUserState, IrqAction, IrqCounterSnapshot,
    IrqStatus, NmiHandler, NmiHandlerId, SyncHandler, NUM_VECTORS, PERCPU_FIRES_MAX,
};
pub use wait::{wait_for_irq, wait_for_irq_until, WaitForIrq};

#[cfg(target_arch = "x86_64")]
pub mod speculation;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64 as current;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64 as current;

/// Typical IRQ-vector assignments.
pub const VECTOR_TIMER: u8 = 32;
/// Cross-CPU TLB-shootdown IPI. Sender writes a target VA to each
/// selected CPU's pending slot, sends fixed-destination x2APIC IPIs,
/// and waits for the selected handlers to invalidate and ACK.
pub const VECTOR_TLB_SHOOTDOWN: u8 = 0xF0;
/// LAPIC error vector — programmed into LVT_ERROR. Reading
/// IA32_X2APIC_ESR after writing 0 to it (Intel SDM Vol 3
/// §11.5.3) reports which error bits latched. Diagnostic
/// only — the kernel doesn't recover from APIC errors.
/// Cross-CPU reschedule IPI. Fire-and-forget: the sender just needs the
/// target CPU to take an interrupt so it exits `hlt` and re-runs its
/// scheduler round (which then observes the awake flag the waker set).
/// The handler does nothing — the act of being interrupted is the whole
/// point; the dispatch framework EOIs afterward.
pub const VECTOR_RESCHED: u8 = 0xF1;
/// Cross-CPU memory-barrier IPI, behind `membarrier(2)`'s expedited
/// commands. Unlike [`VECTOR_RESCHED`] this is a rendezvous, not a
/// notification: the sender waits until every selected CPU has executed a
/// full barrier and acknowledged. The protocol lives in
/// `narf_lib::smp::service_pending_barriers`; this vector only delivers the
/// interrupt (Linux's `ipi_mb`, kernel/sched/membarrier.c).
pub const VECTOR_MEMBARRIER: u8 = 0xF2;
/// Linux `THERMAL_APIC_VECTOR`: the thermal LVT entry of each CPU, through which
/// Intel's thermal monitor and its hardware P-states interrupt. Its one handler is
/// `narf_power::therm_throt`'s, which takes the entry of each CPU with
/// `x86_64::apic::take_thermal_lvt`.
pub const VECTOR_THERMAL: u8 = 0xFA;
pub const VECTOR_APIC_ERROR: u8 = 0xFE;
pub const VECTOR_SPURIOUS: u8 = 0xFF;

/// Send end-of-interrupt to the LAPIC.
///
/// # Safety
/// Must be called from an IRQ handler, with the APIC initialised.
#[cfg(target_arch = "x86_64")]
pub unsafe fn eoi() {
    // SAFETY: platform contract; x86_64 backend writes to the LAPIC EOI
    // register. Must be invoked exactly once per IRQ handler dispatch,
    // else the LAPIC will stall further interrupts on the same level.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        current::eoi();
    }
}

/// End of interrupt for `vector`: [`eoi`] at the local APIC, then at the
/// IOAPIC for a remapped level-triggered line whose redirection entry
/// carries a remapping index instead of `vector` (Linux
/// `ioapic_ir_ack_level`; `narf_acpi::ioapic::eoi_vector`, one load for
/// every other vector).
///
/// # Safety
/// As [`eoi`].
#[cfg(target_arch = "x86_64")]
pub unsafe fn eoi_vector(vector: u8) {
    // SAFETY: the caller's contract.
    unsafe { eoi() };
    narf_acpi::ioapic::eoi_vector(vector);
}

/// Stub: aarch64 GIC EOI lands with the GICv3 skeleton.
///
/// # Safety
/// Same contract as the x86_64 path: call from an IRQ handler exactly once
/// per dispatch with the interrupt controller initialised. Currently a
/// no-op until the GICv3 backend is wired.
#[cfg(not(target_arch = "x86_64"))]
pub unsafe fn eoi() {}

/// Wire `narf-memory`'s `tlb_shootdown::shootdown` IPI fan-out hook
/// to the shootdown IPI. Called once by the boot path
/// after SMP comes up; on a single-CPU boot it's still safe but
/// reduces to a no-op (the hook itself short-circuits when only
/// one CPU is online). aarch64 needs no hook: its TLBI is broadcast.
#[cfg(target_arch = "x86_64")]
pub fn install_tlb_shootdown_bridge() {
    narf_memory::tlb_shootdown::set_ipi_fanout(ipi_fanout_bridge);
}

/// Wire `narf_lib::smp::remote_barrier`'s poke to the per-arch IPI and
/// install the receiving handler. Until this runs, `remote_barrier` reports
/// itself unavailable rather than pretending to synchronize — which is what
/// keeps `membarrier(2)` from advertising expedited commands it cannot
/// honour on a boot whose interrupt controller never came up.
///
/// Idempotent: `dispatch::install` / `sgi::set_handler` both replace in
/// place, and the poke hook is a plain store.
pub fn install_membarrier_ipi() {
    #[cfg(target_arch = "x86_64")]
    {
        dispatch::install(VECTOR_MEMBARRIER, narf_lib::smp::service_pending_barriers);
    }
    #[cfg(target_arch = "aarch64")]
    {
        aarch64::sgi::set_handler(aarch64::sgi::SGI_MEMBARRIER, membarrier_sgi);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    narf_lib::smp::set_barrier_poke(membarrier_poke);
}

/// What other CPUs ask this one for. The interrupt is still pending when a call that this
/// CPU did not answer in time has been withdrawn. CnP is turned on with such a call, and
/// this CPU makes up for it here.
#[cfg(target_arch = "aarch64")]
fn membarrier_sgi() {
    narf_lib::smp::service_pending_barriers();
    narf_memory::aarch64::cnp::catch_up();
}

/// Raise [`VECTOR_MEMBARRIER`] on every CPU in `targets`.
#[cfg(target_arch = "x86_64")]
fn membarrier_poke(targets: &narf_lib::cpumask::CpuMask) {
    x86_64::apic::send_fixed_ipi(targets, VECTOR_MEMBARRIER);
}

/// Raise the barrier SGI on every CPU in `targets`, which does not hold the
/// sender. One whose affinity is not recorded cannot be named, so then all others
/// get it: a CPU without a pending request finds nothing to do, while one left
/// out would hang the sender.
#[cfg(target_arch = "aarch64")]
fn membarrier_poke(targets: &narf_lib::cpumask::CpuMask) {
    use aarch64::sgi::{broadcast_others, send_to_cpu_aff, SGI_MEMBARRIER};
    for cpu in targets.iter() {
        // SAFETY: the GIC's CPU interface is online once the boot path has run
        // `gic::init_per_cpu`, which precedes the hook installation.
        unsafe {
            match narf_arch::aarch64::cpu::mpidr_aff_of(cpu as u32) {
                Some(aff) => send_to_cpu_aff(SGI_MEMBARRIER, aff),
                None => return broadcast_others(SGI_MEMBARRIER),
            }
        }
    }
}

/// Install the notification-only reschedule-IPI handler for [`VECTOR_RESCHED`].
/// `dispatch::install` registers into a global per-vector table, so one
/// call from the BSP at boot covers every CPU. The IDT already routes
/// 32..=254 to the common trap → dispatch path, so no gate work is
/// needed.
///
/// Receiving the interrupt un-halts or interrupts the target CPU. Queue
/// mutation is deliberately deferred to task context: a ready queue may grow,
/// and scheduler policy callbacks are forbidden in hard-IRQ context.
///
/// The handler's work is `retrigger_next_event`: when another
/// CPU queued an earlier hrtimer on this CPU's base it set the base's
/// retrigger flag before sending this IPI, and the handler re-programs the
/// local clockevent from the base (a flag test otherwise).
///
/// It also serves expedited RCU grace periods: the expedite kick is this
/// IPI, and [`rcu_expedite_ipi`] turns a pending request into a
/// reschedule.
#[cfg(target_arch = "x86_64")]
pub fn install_resched_ipi() {
    dispatch::install(VECTOR_RESCHED, resched_ipi);
    narf_rcu::set_expedite_kick(rcu_expedite_kick);
}

#[cfg(target_arch = "x86_64")]
fn resched_ipi() {
    narf_time::hrtimer::retrigger_next_event();
    rcu_expedite_ipi();
}

/// Interrupt this CPU as soon as it has interrupts enabled: the reschedule IPI,
/// sent to itself and pending on return. A task that is about to enter user mode
/// with interrupts disabled is back in the kernel before its first instruction
/// there, on the interrupt's ordinary way out to user mode.
///
/// Call it with interrupts disabled. Returns whether the interrupt is pending.
#[cfg(target_arch = "x86_64")]
pub fn interrupt_self() -> bool {
    x86_64::apic::raise_on_self(VECTOR_RESCHED)
}

/// Interrupt this CPU as soon as it has interrupts enabled: the reschedule SGI,
/// sent to itself and pending on return. A task that is about to enter user mode
/// with interrupts disabled is back in the kernel before its first instruction
/// there, on the interrupt's ordinary way out to user mode.
///
/// Call it with interrupts disabled. Returns whether the interrupt is pending.
#[cfg(target_arch = "aarch64")]
pub fn interrupt_self() -> bool {
    aarch64::sgi::raise_resched_on_self()
}

/// The expedite kick (`sync_rcu_exp_select_cpus`' IPIs): the reschedule
/// vector to every CPU in `mask`.
#[cfg(target_arch = "x86_64")]
fn rcu_expedite_kick(mask: &narf_lib::cpumask::CpuMask) {
    let mask = *mask & narf_lib::smp::online_bitmap();
    if !mask.is_empty() {
        x86_64::apic::send_fixed_ipi(&mask, VECTOR_RESCHED);
    }
}

/// Target side of an expedited RCU grace period, from the reschedule IPI:
/// `rcu_exp_handler`'s non-preemptible arm, `set_tsk_need_resched(current)`.
/// The executor gets the CPU back at its next preemption point and reports
/// a quiescent state at its next cooperative poll boundary. One relaxed
/// load when no expedited grace period is waiting on this CPU.
pub fn rcu_expedite_ipi() {
    if narf_rcu::take_expedite_request() {
        narf_scheduler::resched_current();
    }
}

#[cfg(target_arch = "x86_64")]
fn ipi_fanout_bridge(
    req: narf_memory::tlb_shootdown::ShootdownRequest,
    targets: &narf_lib::cpumask::CpuMask,
) {
    if narf_lib::smp::cpu_count() <= 1 {
        return;
    }
    match (req.tag, req.addr, req.size) {
        // Tag + VA + size: tag-aware range shootdown. Peers
        // INVPCID(tag, va) per page. Intel SDM Vol 2 INVPCID type 0.
        (Some(tag), Some(va), Some(size)) => {
            let pages = size.div_ceil(0x1000);
            // SAFETY: x2APIC online post-boot; vector installed.
            unsafe {
                x86_64::ipi::shoot_range_mask(va, pages.max(1), tag, targets);
            }
        }
        // Tag + VA single-page.
        (Some(tag), Some(va), None) => {
            // SAFETY: same.
            unsafe {
                x86_64::ipi::shoot_range_mask(va, 1, tag, targets);
            }
        }
        // Tag-only (full per-tag flush) — real per-tag broadcast.
        // Peers run `INVPCID(1, tag)` (single-context invalidation,
        // Intel SDM Vol 3 §4.10.4.1). Matches the spec line in
        // `memory/specification/asid-pcid-isolation.md` §4 about
        // tag-scoped fan-out. Tag 0 (an address space on the flushing
        // fallback) has no single context to name; `shoot_tag_only_mask`
        // delivers it as a full non-global flush.
        (Some(tag), None, _) => {
            // SAFETY: x2APIC online; vector installed.
            unsafe {
                x86_64::ipi::shoot_tag_only_mask(tag, targets);
            }
        }
        // No tag — full non-global TLB flush. Publish the full-flush
        // sentinel to the selected peers and wait for their ACKs.
        (None, _, _) => {
            // SAFETY: x2APIC online; vector installed.
            unsafe {
                x86_64::ipi::shoot_full_mask(targets);
            }
        }
    }
}

/// Per-arch CPU "target id" used in MSI / MSI-X routing fields.
///
/// On x86_64 this is the local x2APIC ID (read from MSR 0x802),
/// which is what an MSI-X table entry's upper-address field
/// expects, when a device interrupt can name it ([`msi_max_apic_id`]); on a CPU
/// whose ID is wider it is the boot CPU's, so a driver probed there
/// still gets a working destination. On aarch64 it is the GICv3 collection / affinity
/// triple in a form suitable for `GITS_TYPER` routing — until
/// the ITS skeleton is wired we return 0 so PCIe MSI-X paths
/// at least compile and pass structural smokes.
///
/// # Safety
/// On x86_64 the x2APIC must be online (init runs at boot, so
/// this is satisfied for any post-`init` driver).
#[cfg(target_arch = "x86_64")]
#[inline]
pub unsafe fn current_cpu_target_id() -> u32 {
    // SAFETY: x2APIC online, MSR 0x802 is read-only.
    let apic = unsafe { current::apic::apic_id() };
    if apic <= msi_max_apic_id() {
        apic
    } else {
        msi_target_apic_id(0)
    }
}

/// # Safety
/// No preconditions on aarch64 yet: returns 0 until the GICv3 ITS
/// collection / affinity routing id is wired. Marked `unsafe` only to
/// keep the signature identical to the x86_64 backend.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub unsafe fn current_cpu_target_id() -> u32 {
    0
}

/// APIC ID of logical (scheduler) CPU `cpu`: the destination an MSI,
/// IOAPIC entry or IPI needs to reach the CPU a task is pinned to.
///
/// Logical CPU ids are dense `0..cpu_count`, boot CPU first, the rest in
/// ascending APIC-ID order ([`narf_acpi::apic_id_of_cpu`]); they equal the
/// APIC ID only on a gap-free topology. [`apic_id_at`] is the MADT's
/// firmware order and is neither. `None` when the topology is unknown or
/// there is no such CPU.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn apic_id_of_cpu(cpu: usize) -> Option<u32> {
    narf_acpi::apic_id_of_cpu(cpu)
}

/// Highest APIC ID a compatibility-format device MSI (or IOAPIC entry) can
/// name: the destination is 8 bits (MSI address bits 19:12), and a wider
/// x2APIC ID would alias another CPU. Interrupt remapping with 32-bit
/// destinations lifts it ([`msi_max_apic_id`]). Without that Linux does
/// not bring such a CPU online at all (`try_to_enable_x2apic` ->
/// `x2apic_set_max_apicid(255)`); NARF keeps it online for everything but
/// device vectors.
#[cfg(target_arch = "x86_64")]
pub const MSI_MAX_APIC_ID: u32 = 0xFF;

/// Highest APIC ID a device interrupt can name now: any with x2APIC-mode
/// interrupt remapping ([`x86_64::remap::x2apic`]), else
/// [`MSI_MAX_APIC_ID`].
#[cfg(target_arch = "x86_64")]
pub fn msi_max_apic_id() -> u32 {
    if x86_64::remap::x2apic() {
        u32::MAX
    } else {
        MSI_MAX_APIC_ID
    }
}

/// Whether a device interrupt can carry destination `target` as returned
/// by [`current_cpu_target_id`] / an APIC ID: on x86_64 at most
/// [`msi_max_apic_id`] (255 without x2APIC interrupt remapping); any
/// target elsewhere (an ITS collection, a DeviceID).
pub fn msi_target_reachable(target: u32) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        target <= msi_max_apic_id()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = target;
        true
    }
}

/// The APIC ID a device MSI aimed at logical CPU `cpu` should carry:
/// `cpu`'s own when a device interrupt can name it ([`msi_max_apic_id`]),
/// else the boot CPU's, so the interrupt still lands somewhere. The
/// identity when the topology is unknown (no MADT), as callers did before.
#[cfg(target_arch = "x86_64")]
pub fn msi_target_apic_id(cpu: usize) -> u32 {
    let max = msi_max_apic_id();
    apic_id_of_cpu(cpu)
        .filter(|&apic| apic <= max)
        .or_else(|| apic_id_of_cpu(0))
        .unwrap_or(cpu as u32)
}

/// Whether a device interrupt can be aimed at logical CPU `cpu` (its APIC
/// ID is at most [`msi_max_apic_id`]).
#[cfg(target_arch = "x86_64")]
pub fn msi_reaches_cpu(cpu: usize) -> bool {
    apic_id_of_cpu(cpu).map_or(cpu as u32, |apic| apic) <= msi_max_apic_id()
}

/// aarch64 stub: no APIC; the ITS DeviceID callers pass is 0.
#[cfg(not(target_arch = "x86_64"))]
pub fn msi_target_apic_id(_cpu: usize) -> u32 {
    0
}

/// aarch64 stub: an ITS event can be moved to any CPU's collection.
#[cfg(not(target_arch = "x86_64"))]
pub fn msi_reaches_cpu(_cpu: usize) -> bool {
    true
}

/// Logical CPU id of the processor with APIC ID `apic` (inverse of
/// [`apic_id_of_cpu`]).
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn cpu_of_apic_id(apic: u32) -> Option<usize> {
    narf_acpi::cpu_of_apic_id(apic)
}

/// aarch64 stub: no APIC.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub fn cpu_of_apic_id(_apic: u32) -> Option<usize> {
    None
}

/// aarch64 stub: no APIC.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub fn apic_id_of_cpu(_cpu: usize) -> Option<u32> {
    None
}
