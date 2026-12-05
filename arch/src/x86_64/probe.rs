// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Recoverable-trap probe state.
//!
//! Linux-style exception-table pattern: arm a probe with a recovery
//! RIP, perform a potentially-faulting access, then check whether the
//! fault was caught. On catch, the trap handler rewrites the saved RIP
//! on the trap frame to the recovery address and returns, so `iretq`
//! resumes at the recovery instead of panic-exiting.
//!
//! Single-probe-at-a-time model — Stage 2 BSP-only. Per-CPU probe
//! state arrives with Wave 3 SMP bring-up.
//!
//! `frame/` owns the actual trap handler and consumes this state.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// Per-CPU probe state. A single CPU probes + catches on its own
/// cell; there's no cross-CPU visibility needed (a CPU's probe is
/// consumed by that CPU's trap handler). Using `[const { … }; N]`
/// because `AtomicU*` isn't `Copy`, so `PerCpu<AtomicU*>` can't
/// repeat-initialise.
#[repr(C, align(64))]
#[derive(Debug)]
struct ProbeCell {
    recovery: AtomicU64,
    caught: AtomicU32,
    error: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<ProbeCell>() == 64);

impl ProbeCell {
    const NEW: Self = Self {
        recovery: AtomicU64::new(0),
        caught: AtomicU32::new(0),
        error: AtomicU64::new(0),
    };
}

static PROBE: [ProbeCell; MAX_CPUS] = [const { ProbeCell::NEW }; MAX_CPUS];

#[inline]
fn probe_for(cpu: usize) -> &'static ProbeCell {
    &PROBE[if cpu < MAX_CPUS { cpu } else { 0 }]
}

#[inline]
fn this_probe() -> &'static ProbeCell {
    let cpu = crate::current_cpu_id().raw() as usize;
    // Stage 2: single-CPU always returns 0; the clamp guards Stage-3
    // where MAX_CPUS could be exceeded by a mis-configured AP.
    probe_for(cpu)
}

/// What the probe caught.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Caught {
    /// 0 if nothing fired; otherwise the CPU-exception vector number.
    pub vector: Option<u32>,
    /// The CPU-pushed error code for vectors that push one (8, 10-14,
    /// 17, 21, 29, 30). Meaningless otherwise.
    pub error_code: u64,
}

/// Arm the probe. The next CPU exception (any vector) redirects to
/// `recovery_rip` instead of panicking, and stores the vector +
/// error code in the caught slot.
///
/// Clears any stale caught state from a prior arming.
pub fn arm(recovery_rip: u64) {
    arm_for_cpu(crate::current_cpu_id().raw() as usize, recovery_rip);
}

/// Arm the probe cell for an already-pinned CPU.  Guarded user copies disable
/// IRQs before resolving the CPU once, then reuse that stable index for their
/// marker and probe state instead of executing RDTSCP for each access.
#[inline]
pub(super) fn arm_for_cpu(cpu: usize, recovery_rip: u64) {
    let cell = probe_for(cpu);
    cell.caught.store(0, Ordering::Release);
    cell.error.store(0, Ordering::Release);
    cell.recovery.store(recovery_rip, Ordering::Release);
}

/// Disarm the probe and return what was caught.
pub fn disarm() -> Caught {
    disarm_for_cpu(crate::current_cpu_id().raw() as usize)
}

/// An interrupt may arrive after an outer probe armed its recovery, or after
/// its exception was caught but before disarm consumed that result. Preserve
/// both across a bounded register operation. The closure must stay on this CPU.
pub(super) fn nested_register_access<T>(f: impl FnOnce() -> T) -> T {
    narf_lib::sync::without_interrupts(|| {
        let cell = this_probe();
        let recovery = cell.recovery.swap(0, Ordering::AcqRel);
        let caught = cell.caught.swap(0, Ordering::AcqRel);
        let error = cell.error.swap(0, Ordering::AcqRel);
        let result = f();
        cell.caught.store(caught, Ordering::Relaxed);
        cell.error.store(error, Ordering::Relaxed);
        cell.recovery.store(recovery, Ordering::Release);
        result
    })
}

/// Disarm the probe cell for an already-pinned CPU.  See [`arm_for_cpu`].
#[inline]
pub(super) fn disarm_for_cpu(cpu: usize) -> Caught {
    let cell = probe_for(cpu);
    cell.recovery.store(0, Ordering::Release);
    let raw = cell.caught.swap(0, Ordering::AcqRel);
    let err = cell.error.swap(0, Ordering::AcqRel);
    Caught {
        vector: if raw == 0 { None } else { Some(raw - 1) },
        error_code: err,
    }
}

/// Lift an armed recovery off `cpu`'s cell without recording a catch, so a
/// fault handler that has to sleep can carry it with the task (see
/// `smap::suspend_guarded_copy`). Returns 0 when nothing was armed.
#[inline]
pub(super) fn take_for_cpu(cpu: usize) -> u64 {
    probe_for(cpu).recovery.swap(0, Ordering::AcqRel)
}

/// Consume the probe from the trap-handler side.
///
/// If a probe is armed, this atomically clears it, records the caught
/// vector + error code, and returns the recovery RIP. Otherwise
/// returns 0.
///
/// Only the trap handler should call this.
#[doc(hidden)]
pub fn consume(vector: u32, error_code: u64) -> u64 {
    let cell = this_probe();
    let recovery = cell.recovery.swap(0, Ordering::AcqRel);
    if recovery != 0 {
        cell.caught.store(vector + 1, Ordering::Release);
        cell.error.store(error_code, Ordering::Release);
    }
    recovery
}
