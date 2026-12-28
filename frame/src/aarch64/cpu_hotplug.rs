// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Linux kernel contributors
//
// Linux sources for portions of this file:
// - arch/arm64/kernel/smp.c (GPL-2.0-only), __cpu_up, op_cpu_disable,
//   arch_cpuhp_cleanup_dead_cpu, cpu_die, cpu_die_early
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/smp.c
// - arch/arm64/kernel/psci.c (GPL-2.0-only), cpu_psci_cpu_boot,
//   cpu_psci_cpu_disable, cpu_psci_cpu_die, cpu_psci_cpu_kill
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/psci.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! How an aarch64 CPU goes off and comes back ([`PhysicalHooks`]).
//!
//! The CPU turns itself off with PSCI `CPU_OFF` ([`die`]), the one that asked
//! waits until the firmware says that it is off ([`stop`]), and `CPU_ON` starts it
//! at `_ap_start` again, as at boot ([`restart`]). A CPU that came out of a spin
//! table has no way back into it and stays online, and so does the one that a
//! trusted OS cannot leave.

use core::sync::atomic::{AtomicI64, Ordering};

use narf_arch::aarch64::psci;
use narf_console::klog;
use narf_interrupts::aarch64::gic;
use narf_interrupts::affinity::{irq_affinity_online_cpu, irq_migrate_all_off_cpu};
use narf_lib::cpumask::AtomicCpuMask;
use narf_scheduler::cpu_lifecycle::{set_physical_hooks, HotPlugError, PhysicalHooks};
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use super::smp::{self, PsciError};

/// The CPUs that PSCI starts (`cpu_psci_ops`). The others have no `cpu_die`.
static PSCI_CPUS: AtomicCpuMask = AtomicCpuMask::new();

/// `secondary_data.status`: what became of the CPU that starts, if it does not
/// come online.
static BOOT_STATUS: AtomicI64 = AtomicI64::new(CPU_MMU_OFF);
const CPU_MMU_OFF: i64 = -1;
const CPU_KILL_ME: i64 = 1;
const CPU_STUCK_IN_KERNEL: i64 = 2;

/// `cpus_stuck_in_kernel`: the CPUs that were started, were not online in time,
/// and are not known to be off. One that was only late is online by now.
static STUCK: AtomicCpuMask = AtomicCpuMask::new();

/// `update_cpu_boot_status`: others see it before this CPU goes on, be it to
/// start another or to go off.
fn update_boot_status(status: i64) {
    BOOT_STATUS.store(status, Ordering::Release);
    narf_arch::aarch64::cache::dsb_ishst();
}

/// The next CPU is about to be started, by whatever means.
pub(super) fn begin_boot() {
    update_boot_status(CPU_MMU_OFF);
}

/// The CPU `logical` is about to be started through PSCI.
pub(super) fn note_psci_cpu(logical: u32) {
    let _ = PSCI_CPUS.set(logical as usize, Ordering::Release);
}

/// The secondary CPUs have been started: let others stop and start them.
pub(super) fn install() {
    set_physical_hooks(PhysicalHooks {
        disable,
        die: Some(die),
        stop,
        restart,
        dying: |cpu| {
            // The GIC moves what is pending with the interrupt, and the CPU still
            // takes what it has acknowledged.
            let _ = irq_migrate_all_off_cpu(cpu as usize);
        },
        starting: |cpu| {
            let _ = irq_affinity_online_cpu(cpu as usize);
        },
        stuck: || {
            let online = narf_lib::smp::online_bitmap();
            !STUCK.load(Ordering::Acquire).and_not(&online).is_empty()
        },
    });
}

/// `op_cpu_disable` and `cpu_psci_cpu_disable`.
fn disable(cpu: u32) -> Result<(), HotPlugError> {
    let has_cpu_off =
        PSCI_CPUS.contains(cpu as usize, Ordering::Acquire) && psci::cpu_off_supported();
    may_go_off(has_cpu_off, psci::tos_resident_on(smp::mpidr_of(cpu)))
}

/// A trusted OS that is resident on the CPU denies `CPU_OFF`.
fn may_go_off(has_cpu_off: bool, tos_resident: bool) -> Result<(), HotPlugError> {
    match (has_cpu_off, tos_resident) {
        (false, _) => Err(HotPlugError::Unsupported),
        (true, true) => Err(HotPlugError::Denied),
        (true, false) => Ok(()),
    }
}

/// `cpu_die` with `cpu_psci_cpu_die`: turn this CPU off. The firmware cleans its
/// caches. Returns only if the firmware does not do it.
fn die(_cpu: u32) {
    // SAFETY: `play_dead` calls this last on the CPU itself, which takes no
    // interrupt any more, nor any other exception from here on
    // (`local_daif_mask`).
    unsafe {
        core::arch::asm!("msr daifset, #0xf", options(nostack, preserves_flags));
        gic::cpu_dying();
    }
    let _ = psci::cpu_off();
}

/// `arch_cpuhp_cleanup_dead_cpu`.
///
/// # Safety
/// As [`PhysicalHooks::stop`]. This only waits.
unsafe fn stop(cpu: u32) {
    if !kill(cpu) {
        const ETIMEDOUT: i32 = 110;
        klog!("CPU{cpu} may not have shut down cleanly: {}", -ETIMEDOUT);
    }
}

/// `cpu_psci_cpu_kill`: wait until the firmware says that `cpu` is off, which may
/// be on its way there. `false`: it does not say so.
fn kill(cpu: u32) -> bool {
    let start = narf_time::monotonic_ns();
    let deadline = Deadline::after_ms(100);
    let mpidr = smp::mpidr_of(cpu);
    loop {
        let last = deadline.expired();
        let state = psci::affinity_info(mpidr, 0);
        if state == psci::AFFINITY_LEVEL_OFF {
            let polled = narf_time::monotonic_ns().saturating_sub(start) / 1_000_000;
            klog!("psci: CPU{cpu} killed (polled {polled} ms)");
            let _ = STUCK.clear(cpu as usize, Ordering::Release);
            return true;
        }
        if last {
            klog!("psci: CPU{cpu} may not have shut down cleanly (AFFINITY_INFO reports {state})");
            return false;
        }
        // usleep_range(100, 1000)
        let _ = responsive_spin_until(|| false, Deadline::after_us(100));
    }
}

/// `psci_to_linux_errno` of a `CPU_ON` that failed, with the number.
fn boot_error(status: PsciError) -> (HotPlugError, i32) {
    match status {
        PsciError::NotSupported => (HotPlugError::Unsupported, -95),
        PsciError::Denied => (HotPlugError::Denied, -1),
        _ => (HotPlugError::Firmware, -22),
    }
}

/// `__cpu_up` with `cpu_psci_cpu_boot`: start a CPU that is off, and wait up to
/// 5 s for it to come online. One that took longer to turn itself off than [`kill`]
/// waited gets that time too, where Linux fails at once.
///
/// # Safety
/// `cpu` was stopped with [`die`], in this kernel or in the one that an image was
/// taken from; its `AP_STACKS` slot still holds its stack.
unsafe fn restart(cpu: u32) -> Result<(), HotPlugError> {
    let mpidr = smp::mpidr_of(cpu);
    let off = || psci::affinity_info(mpidr, 0) != psci::AFFINITY_LEVEL_ON;
    let _ = responsive_spin_until(off, Deadline::after_ms(5_000));
    // A hibernation restore may have left it in the caches.
    smp::clean_ap_entry(cpu);
    begin_boot();
    // SAFETY: the entry of the APs, with the logical id that it expects.
    let started = unsafe { smp::cpu_on(mpidr, smp::ap_entry_phys(), cpu.into()) };
    if let Err(status) = started {
        let (error, errno) = boot_error(status);
        if error != HotPlugError::Denied {
            klog!("psci: failed to boot CPU{cpu} ({errno})");
            klog!("CPU{cpu}: failed to boot: {errno}");
        }
        return Err(error);
    }
    let online = || narf_lib::smp::is_online(cpu);
    if responsive_spin_until(online, Deadline::after_ms(5_000)) {
        return Ok(());
    }
    report_no_show(cpu);
    Err(HotPlugError::DidNotStart)
}

/// The end of `__cpu_up` for a CPU that was started and is not online in time.
pub(super) fn report_no_show(cpu: u32) {
    klog!("CPU{cpu}: failed to come online");
    match BOOT_STATUS.load(Ordering::Acquire) {
        CPU_KILL_ME if kill(cpu) => {
            klog!("CPU{cpu}: died during early boot");
            return;
        }
        CPU_KILL_ME => {
            klog!("CPU{cpu}: may not have shut down cleanly");
            klog!("CPU{cpu}: is stuck in kernel");
        }
        CPU_STUCK_IN_KERNEL => klog!("CPU{cpu}: is stuck in kernel"),
        status => klog!("CPU{cpu}: failed in unknown state : {status:#x}"),
    }
    let _ = STUCK.set(cpu as usize, Ordering::Release);
}

/// `cpu_die_early`: this CPU, not online yet, cannot run with the others. It goes
/// off again where it can.
pub(super) fn die_early() -> ! {
    let cpu = narf_lib::percpu::current_cpu();
    klog!("CPU{cpu}: will not boot");
    update_boot_status(CPU_KILL_ME);
    if PSCI_CPUS.contains(cpu, Ordering::Acquire) {
        let _ = psci::cpu_off();
    }
    update_boot_status(CPU_STUCK_IN_KERNEL);
    narf_arch::halt_forever();
}

#[cfg(feature = "kernel-test")]
#[path = "cpu_hotplug_tests.rs"]
mod tests;
