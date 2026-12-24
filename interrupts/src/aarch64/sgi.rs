// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 Software-Generated Interrupts (SGIs).
//!
//! The GIC reserves INTID 0..15 for software-generated IRQs the
//! kernel uses for inter-processor signalling. On GICv3 the sender
//! writes `ICC_SGI1R_EL1` with the target affinity + INTID; on GICv2 it
//! writes `GICD_SGIR` with a CPU-interface target list. The receiving
//! CPU sees the SGI through its normal IRQ entry, ack'd and EOI'd via
//! `super::ack_irq` / `super::eoi_for` (whichever backend
//! `gic::probe` selected).
//!
//! NARF's IPI vector assignments:
//!
//! | INTID | name           | semantics                      |
//! |-------|----------------|--------------------------------|
//! | 0     | RESCHED        | "wake target CPU's scheduler"  |
//! | 1     | TLB_SHOOTDOWN  | "invalidate VA range"          |
//! | 2     | PANIC_HALT     | "halt — printer is using serial"|
//! | 3     | MEMBARRIER     | "execute a full barrier + ack"  |
//! | 4..15 | reserved       |                                |

use core::sync::atomic::{AtomicU64, Ordering};

use narf_arch::aarch64::sysreg;

/// IPI vector for "yield to scheduler / pick up new work."
pub const SGI_RESCHED: u8 = 0;
/// IPI vector for "invalidate VA range" (TLB shootdown).
///
/// Note: under ARM DDI0487 D5.10, `TLBI *E1IS` (inner-shareable)
/// variants — `TLBI VAE1IS`, `TLBI ASIDE1IS`, `TLBI VMALLE1IS` —
/// are broadcast in hardware to every CPU in the inner-shareable
/// domain. The local TLBI from `narf_memory::tlb_shootdown` already
/// covers peers in that domain, so this SGI is currently a delivery
/// /diagnostic surface only (no tag-aware peer handler is needed).
/// Tag-aware peer-IPI logic on aarch64 only becomes necessary if a
/// future SoC reports a partitioned inner-shareable domain. Until
/// then, the x86_64 path in `interrupts/src/x86_64/ipi.rs` carries
/// the tag-aware contract for cross-CPU invalidation.
pub const SGI_TLB_SHOOTDOWN: u8 = 1;
/// IPI vector for "panic — stop touching the serial port + halt."
pub const SGI_PANIC_HALT: u8 = 2;
/// IPI vector for the `membarrier(2)` rendezvous: execute a full memory
/// barrier and acknowledge the CPUs waiting on it.
///
/// Unlike [`SGI_TLB_SHOOTDOWN`], this one carries a real contract on
/// aarch64. TLB invalidation rides on hardware inner-shareable broadcast,
/// so that SGI is diagnostic only; a memory barrier on a *peer* CPU has no
/// such hardware equivalent, and the sender genuinely has to wait for the
/// handler to run. The handler and its ack protocol live in
/// `narf_lib::smp::service_pending_barriers`; `narf_interrupts::
/// install_membarrier_ipi` binds them to this INTID.
pub const SGI_MEMBARRIER: u8 = 3;

/// Per-CPU "scheduler should look for work next time it polls"
/// flag. Set by `default_resched_handler` on SGI_RESCHED receipt;
/// cleared by the scheduler when it next runs.
static NEEDS_RESCHED: [core::sync::atomic::AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

pub fn needs_resched(cpu: u32) -> bool {
    let i = (cpu as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    NEEDS_RESCHED[i].load(Ordering::Acquire)
}

pub fn clear_resched(cpu: u32) {
    let i = (cpu as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    NEEDS_RESCHED[i].store(false, Ordering::Release);
}

/// Default RESCHED handler — flips `NEEDS_RESCHED[current_cpu()]`
/// so the scheduler's next poll knows to look for new work.
///
/// Being interrupted is most of the point: the SGI ends the target's WFI,
/// and its executor drains its wake list at the next round. As on x86_64
/// (`install_resched_ipi`), the handler also re-programs this CPU's
/// clockevent when another CPU queued an earlier hrtimer on its base and
/// kicked it (`retrigger_next_event`, a flag test otherwise).
fn default_resched_handler() {
    let cpu = narf_lib::percpu::current_cpu();
    NEEDS_RESCHED[cpu].store(true, Ordering::Release);
    narf_time::hrtimer::retrigger_next_event();
    // An expedited RCU grace period's kick is this SGI too.
    crate::rcu_expedite_ipi();
}

/// The expedite kick for RCU (`sync_rcu_exp_select_cpus`' IPIs):
/// [`SGI_RESCHED`] to every CPU in `mask`.
fn rcu_expedite_kick(mask: &narf_lib::cpumask::CpuMask) {
    for cpu in (*mask & narf_lib::smp::online_bitmap()).iter() {
        send_resched(cpu as u32);
    }
}

/// Send [`SGI_RESCHED`] to logical CPU `cpu` (Linux `smp_send_reschedule`
/// → `IPI_RESCHEDULE`). A CPU not yet in the MPIDR map is not online and
/// is skipped.
fn send_resched(cpu: u32) {
    if let Some(aff) = narf_arch::aarch64::cpu::mpidr_aff_of(cpu) {
        // SAFETY: the hooks below are installed by `install_defaults`, which
        // runs after this CPU's GIC bring-up (`init_bsp` / `init_ap`).
        unsafe { send_to_cpu_aff(SGI_RESCHED, aff) };
    }
}

/// Send [`SGI_RESCHED`] to this CPU and wait until an IRQ is pending here, so
/// that the next instruction with IRQs unmasked is preceded by it. The write
/// that sends the SGI does not promise that by itself.
///
/// Call it with IRQs masked, or the interrupt is taken in here. Returns false
/// if none showed up as pending.
pub fn raise_resched_on_self() -> bool {
    /// `ISR_EL1.I`: an IRQ is pending, whatever `PSTATE` masks.
    const ISR_I: u64 = 1 << 7;
    /// The SGI is local and takes well under a microsecond.
    const SPINS: u32 = 10_000;
    send_resched(narf_lib::percpu::current_cpu() as u32);
    for _ in 0..SPINS {
        let isr: u64;
        // SAFETY: reading ISR_EL1 at EL1 has no side effects, and an ISB only
        // synchronises this CPU.
        unsafe {
            core::arch::asm!(
                "isb",
                "mrs {isr}, isr_el1",
                isr = out(reg) isr,
                options(nostack, preserves_flags)
            );
        }
        if isr & ISR_I != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Default PANIC_HALT handler — masks IRQs + spins in WFI. Used
/// when one CPU panics and broadcasts to the others before
/// printing the trap frame so the serial port isn't raced.
fn default_panic_halt_handler() -> ! {
    // SAFETY: called from IRQ context on the receiving CPU; we
    // never want to leave halt, so masking IRQs is permanent here.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::disable_interrupts();
    }
    loop {
        // SAFETY: WFI in EL1 is always defined; with IRQs masked
        // we never wake.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!("wfi", options(nostack, preserves_flags));
        }
    }
}

/// Install the framework-default handlers for RESCHED + PANIC_HALT.
/// Called once at boot on the BSP and once per AP entry. Drivers
/// can override via `set_handler` after this runs.
pub fn install_defaults() {
    set_handler(SGI_RESCHED, default_resched_handler);
    // The senders: the scheduler's reschedule kick for a halted target, and
    // the hrtimer's remote kick (`trigger_dyntick_cpu`). Without them a wake
    // aimed at a halted CPU waited for that CPU's next unrelated interrupt.
    narf_scheduler::set_resched_ipi_hook(send_resched);
    narf_time::hrtimer::set_remote_kick(send_resched);
    narf_rcu::set_expedite_kick(rcu_expedite_kick);
    // PANIC_HALT is `fn() -> !` while SgiHandler is `fn()`; the
    // never-returning fn fits with one extra trampoline.
    fn panic_halt_trampoline() {
        default_panic_halt_handler();
    }
    set_handler(SGI_PANIC_HALT, panic_halt_trampoline);
}

/// Convenience: broadcast PANIC_HALT to every other CPU. Called
/// from the panic path before the printer runs.
///
/// # Safety
/// Caller is in panic state — already accepts that we're tearing
/// down. The IPI handler on receiving CPUs masks IRQs + halts.
pub unsafe fn broadcast_panic_halt() {
    // SAFETY: GIC up (caller contract of the panic path).
    unsafe {
        broadcast_others(SGI_PANIC_HALT);
    }
}

/// Per-(CPU, INTID) receive count. Drivers can sample to confirm
/// IPI delivery.
static RX_COUNT: [[AtomicU64; 16]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; 16] }; narf_lib::percpu::MAX_CPUS];

/// Per-INTID SGI handler. The handler runs in IRQ context on the
/// receiving CPU after the trap path has acknowledged it; it
/// runs *before* the EOI write so handler-side fences land while
/// the IRQ is still active.
pub type SgiHandler = fn();

/// Per-INTID handler table. A `None` slot just bumps the receive
/// counter; a `Some(fn)` runs the handler additionally.
static HANDLERS: [core::sync::atomic::AtomicUsize; 16] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; 16];

/// Install a handler for the given SGI INTID. Replaces any prior
/// handler. `intid` is bounded 0..16.
pub fn set_handler(intid: u8, handler: SgiHandler) {
    let i = (intid as usize).min(15);
    HANDLERS[i].store(handler as usize, Ordering::Release);
}

/// Clear the handler for `intid`. Subsequent SGI deliveries only
/// bump the receive counter.
pub fn clear_handler(intid: u8) {
    let i = (intid as usize).min(15);
    HANDLERS[i].store(0, Ordering::Release);
}

/// Snapshot of an SGI's per-CPU receive count.
pub fn rx_count(cpu: u32, intid: u8) -> u64 {
    let cpu_i = (cpu as usize).min(narf_lib::percpu::MAX_CPUS - 1);
    let intid_i = (intid as usize).min(15);
    RX_COUNT[cpu_i][intid_i].load(Ordering::Relaxed)
}

/// Called by the trap path when an SGI lands. Bumps the per-CPU
/// counter + dispatches to the per-INTID handler when one is
/// installed.
#[inline]
pub fn on_sgi(intid: u8) {
    let cpu = narf_lib::percpu::current_cpu();
    let i = (intid as usize).min(15);
    RX_COUNT[cpu][i].fetch_add(1, Ordering::Relaxed);
    let h = HANDLERS[i].load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: stored as `SgiHandler as usize`; round-trip back
        // to the function pointer is sound when `h != 0`.
        // SAFETY: Valid memory or trusted environment
        let f: SgiHandler = unsafe { core::mem::transmute(h) };
        f();
    }
}

/// Send an SGI to a single CPU identified by its MPIDR affinity.
///
/// # Safety
/// The GIC must be initialised (`gic::init_bsp`) on the sending CPU.
pub unsafe fn send_to_cpu_aff(intid: u8, target_aff: u32) {
    if super::gic::is_v2() {
        // GICv2: target-list filter (0) with the target's interface bit.
        let mask = super::gic::v2_cpu_mask_for_aff(target_aff);
        if mask != 0 {
            // SAFETY: caller contract; GICv2 backend active.
            unsafe { super::gic::v2_send_sgi(intid, 0, mask) };
        }
        return;
    }
    let intid = (intid as u64) & 0xF;
    // Decompose target affinity bytes.
    let aff0 = (target_aff & 0xFF) as u64;
    let aff1 = ((target_aff >> 8) & 0xFF) as u64;
    let aff2 = ((target_aff >> 16) & 0xFF) as u64;
    let aff3 = ((target_aff >> 24) & 0xFF) as u64;
    // ICC_SGI1R_EL1: bit pattern per Arm IHI 0069H §11.7.
    //   target list (bits[15:0]) = 1 << (aff0 % 16)
    //   Aff1 (bits[23:16])
    //   INTID (bits[27:24])
    //   Aff2 (bits[39:32])
    //   RS (bits[47:44]) = aff0 / 16, the range of 16 Aff0 values the
    //     target list covers (Linux `gic_send_sgi`, `MPIDR_TO_SGI_RS`).
    //     A bare `1 << aff0` spilled Aff0 >= 16 into the Aff1 field and
    //     hit another CPU. RS is 0 for every Aff0 below 16.
    //   Aff3 (bits[55:48])
    let val = sgi1r_value(intid, aff0, aff1, aff2, aff3);
    // SAFETY: caller-asserted GICv3 sysreg interface online.
    unsafe {
        sysreg::write_icc_sgi1r_el1(val);
    }
}

/// `ICC_SGI1R_EL1` naming the one CPU with affinity `aff3.aff2.aff1.aff0`.
const fn sgi1r_value(intid: u64, aff0: u64, aff1: u64, aff2: u64, aff3: u64) -> u64 {
    (1u64 << (aff0 & 0xF))
        | (aff1 << 16)
        | (intid << 24)
        | (aff2 << 32)
        | ((aff0 >> 4) << 44)
        | (aff3 << 48)
}

/// Broadcast an SGI to all CPUs except the sender.
///
/// # Safety
/// As `send_to_cpu_aff`.
pub unsafe fn broadcast_others(intid: u8) {
    if super::gic::is_v2() {
        // GICv2 TargetListFilter 1: every CPU interface but the sender's.
        // SAFETY: caller contract; GICv2 backend active.
        unsafe { super::gic::v2_send_sgi(intid, 1, 0) };
        return;
    }
    let intid = (intid as u64) & 0xF;
    // IRM (bit 40) = 1 → all-but-self routing; affinity ignored.
    let val = (intid << 24) | (1u64 << 40);
    // SAFETY: see send_to_cpu_aff.
    unsafe {
        sysreg::write_icc_sgi1r_el1(val);
    }
}

/// `ICC_SGI1R_EL1` carries Aff0 as a range selector and a bit in a 16-wide
/// target list, so an Aff0 of 16 or more stays out of the Aff1 field.
fn smoke_aarch64_sgi1r_range_selector() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if sgi1r_value(1, 3, 0, 0, 0) != (1 << 3) | (1 << 24) {
        return TestResult::Fail("Aff0 below 16 changed encoding");
    }
    // Aff0 = 0x12: RS 1, target bit 2, Aff1 untouched.
    let v = sgi1r_value(0, 0x12, 0x5, 0x6, 0x7);
    if v != (1 << 2) | (0x5 << 16) | (0x6 << 32) | (1 << 44) | (0x7 << 48) {
        return TestResult::Fail("Aff0 of 16 or more leaked into Aff1");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("aarch64/sgi", smoke_aarch64_sgi1r_range_selector);
