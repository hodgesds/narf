// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stop every other CPU when one panics, as Linux arm64 `smp_send_stop()`
//! does (`arch/arm64/kernel/smp.c`): `IPI_CPU_STOP` to every other online CPU,
//! each of which masks its exceptions and parks, and a wait of up to 1 s for
//! them. Lock-free, since the panicking CPU may hold any lock.
//!
//! A CPU that spins on a lock with interrupts masked does not take the
//! interrupt. It finds the panic in the spin and stops there
//! (`narf_lib::panic_cpu`).
//!
//! LINUX-GAP: Linux sends the CPUs that did not answer `IPI_CPU_STOP_NMI`
//! where the interrupt controller has pseudo-NMIs. NARF does not use those,
//! so a CPU that loops with interrupts masked and waits for no lock is
//! reported as still running.

use core::sync::atomic::Ordering;

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use super::sgi;

/// The CPUs that have stopped.
static STOPPED: AtomicCpuMask = AtomicCpuMask::new();

/// The CPUs that took the interrupt, and those that found out by themselves.
fn stopped() -> CpuMask {
    STOPPED.load(Ordering::Acquire) | narf_lib::panic_cpu::self_stopped()
}

/// How long the panicking CPU waits for the others to acknowledge.
const STOP_WAIT_MS: u64 = 1_000;

/// The [`sgi::SGI_PANIC_HALT`] handler (`local_cpu_stop`): this CPU is done.
pub(super) fn stop_this_cpu() {
    STOPPED.set(narf_lib::percpu::current_cpu(), Ordering::AcqRel);
    narf_arch::halt_forever();
}

/// `smp_send_stop()`: interrupt every other online CPU and wait (bounded) for
/// each to report stopped. Returns the `(targeted, stopped)` sets.
pub(super) fn stop_other_cpus() -> (CpuMask, CpuMask) {
    let targets = narf_lib::smp::online_bitmap().without(narf_lib::percpu::current_cpu());
    // The clock is read before a CPU that may be updating it stops.
    let deadline = narf_time::Deadline::after_ms(STOP_WAIT_MS);
    narf_lib::panic_cpu::begin_stop();
    if !targets.is_empty() {
        // SAFETY: installed as the console's hook by `sgi::install_defaults`,
        // which runs after the GIC bring-up. An SGI only interrupts the
        // others, which this panic is about to stop anyway.
        unsafe { sgi::broadcast_others(sgi::SGI_PANIC_HALT) };
    }
    while !targets.is_subset_of(&stopped()) && !deadline.expired() {
        core::hint::spin_loop();
    }
    (targets, stopped())
}
