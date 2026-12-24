// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stop every other CPU when one panics — Linux `panic()` →
//! `panic_other_cpus_shutdown()` → `smp_send_stop()`
//! (`arch/x86/kernel/smp.c::native_stop_other_cpus`).
//!
//! A panic used to halt only the panicking CPU. Every other CPU kept running
//! its tasks — including filesystem writeback and NVMe I/O — against kernel
//! state the panic just declared inconsistent. Linux stops them first:
//! `native_stop_other_cpus` sends `REBOOT_VECTOR`, waits up to 1 s, then
//! NMIs the stragglers and waits 10 ms; each target runs
//! `stop_this_cpu()` (IRQs off, `hlt` forever).
//!
//! NARF goes straight to the NMI: it lands on a CPU spinning with IF=0 too,
//! and the handler never returns, so a CPU stopped inside its NMI handler
//! also never takes another NMI or IRQ. Lock-free throughout — the panicking
//! CPU may hold any lock.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use crate::dispatch::IrqStatus;

/// Set once by the panicking CPU; every NMI after that stops its CPU.
static STOPPING: AtomicBool = AtomicBool::new(false);
/// Logical id of the CPU that panicked (never stopped by its own NMI).
static PANIC_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
/// The CPUs that have stopped.
static STOPPED: AtomicCpuMask = AtomicCpuMask::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// The CPUs that took the interrupt, and those that found out by themselves.
fn stopped() -> CpuMask {
    STOPPED.load(Ordering::Acquire) | narf_lib::panic_cpu::self_stopped()
}

/// How long the panicking CPU waits for the others to acknowledge.
pub const STOP_WAIT_MS: u64 = 1_000;

/// NMI-chain entry: stop this CPU if a panic stop is in progress.
fn stop_nmi(_cookie: u64) -> IrqStatus {
    if !STOPPING.load(Ordering::Acquire) {
        return IrqStatus::None;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if cpu as u32 == PANIC_CPU.load(Ordering::Acquire) {
        return IrqStatus::None;
    }
    STOPPED.set(cpu, Ordering::AcqRel);
    // `stop_this_cpu`: interrupts off, halt forever. Still inside the NMI
    // handler, so NMIs stay blocked as well.
    narf_arch::halt_forever();
}

/// Register the NMI handler and the console's panic-stop hook (idempotent).
/// Called from the BSP's LAPIC bring-up.
pub fn install() {
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = crate::dispatch::add_nmi_handler(stop_nmi, 0);
    narf_console::set_panic_stop_hook(stop_other_cpus);
}

/// The online CPUs other than `me` that have an APIC id.
fn others(me: usize) -> CpuMask {
    narf_lib::smp::online_bitmap()
        .without(me)
        .iter()
        .filter(|&cpu| narf_acpi::apic_id_of_cpu(cpu).is_some())
        .collect()
}

/// `smp_send_stop()`: NMI every other online CPU and wait (bounded) for each
/// to report stopped. Returns the `(targeted, stopped)` sets. Runs once;
/// a second call (a panic on a CPU that is itself being stopped) returns at
/// once.
pub fn stop_other_cpus() -> (CpuMask, CpuMask) {
    if STOPPING.swap(true, Ordering::AcqRel) {
        return (CpuMask::EMPTY, STOPPED.load(Ordering::Acquire));
    }
    let me = narf_lib::percpu::current_cpu();
    PANIC_CPU.store(me as u32, Ordering::Release);
    let targets = others(me);
    // The clock is read before a CPU that may be updating it stops.
    let deadline = narf_time::Deadline::after_ms(STOP_WAIT_MS);
    narf_lib::panic_cpu::begin_stop();
    for cpu in targets.iter() {
        if let Some(apic) = narf_acpi::apic_id_of_cpu(cpu) {
            // SAFETY: the LAPIC was initialised at boot (this is installed
            // from its bring-up); an NMI IPI only interrupts the target.
            unsafe { super::apic::send_nmi_ipi(apic) };
        }
    }
    while !targets.is_subset_of(&stopped()) && !deadline.expired() {
        core::hint::spin_loop();
    }
    (targets, stopped())
}

/// Whether a panic stop has begun (diagnostic).
pub fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}
