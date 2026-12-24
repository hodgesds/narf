// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-device request gate for synchronous storage I/O.
//!
//! The synchronous block paths used to take a driver's global
//! `CONTROLLER: IrqSafeSpinLock<Option<...>>` and hold it across the
//! whole device round-trip — submit, then busy-poll for completion
//! (30 s budget for AHCI, up to seconds of aggregate PIO for SDHCI).
//! `IrqSafeSpinLock` masks interrupts, so the waiting CPU ran with
//! interrupts masked for a hardware transfer, and every other CPU
//! doing I/O spun on the same lock, also interrupts-masked. Under a
//! filesystem workload that starves timers and RCU and livelocks the
//! machine: the stall watchdog caught three CPUs `SPIN-NOT-POLLING`
//! on the equivalent virtio-blk lock with work queued on every ready
//! queue, and adding vCPUs made it worse because it is a thundering
//! herd rather than a race.
//!
//! The fix (mirroring `drivers/virtio/src/blk_pci.rs`): the global
//! lock is taken only long enough to read the installed device's
//! address, and mutual exclusion for the actual transfer moves to a
//! per-device `AtomicBool` spun on WITHOUT masking interrupts, so
//! timer ticks, RCU quiescent states and the sleep pumps keep running
//! on a CPU waiting its turn.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_scheduler::sleep_pumps::{block_nested, NestedBlock};
use narf_scheduler::{preempt_count, preempt_disable, PreemptGuard};

/// RAII holder for a device's request gate. See the module docs for
/// why this replaces holding the controller spinlock across I/O.
#[derive(Debug)]
pub struct ReqGate<'a>(&'a AtomicBool);

impl<'a> ReqGate<'a> {
    /// Spin until the gate is ours. Interrupts keep their
    /// caller-supplied state — the whole point — so timer ticks, RCU
    /// quiescent states and the sleep pumps continue to run on this
    /// CPU while we wait.
    pub fn acquire(flag: &'a AtomicBool) -> ReqGate<'a> {
        let mut spins: u32 = 0;
        while flag
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            // A caller with IRQs masked cannot take a TLB-shootdown IPI; drain
            // pending ones while waiting (see
            // `narf_lib::sync::service_masked_spin`), every 256 spins like
            // `IrqSafeSpinLock`.
            if spins & 0xFF == 0 {
                narf_lib::sync::service_masked_spin();
            }
        }
        ReqGate(flag)
    }

    /// Take the gate only if it is free right now, without spinning.
    /// The idle-power monitor (#839) uses this so a gate attempt never
    /// waits out an in-flight transfer — a busy controller is simply
    /// retried on the next tick.
    pub fn try_acquire(flag: &'a AtomicBool) -> Option<ReqGate<'a>> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ReqGate(flag))
    }
}

impl Drop for ReqGate<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Held with a lock that others spin for across a device's command: no task is
/// polled on top of a wait of its holder, and none takes the CPU over from
/// it. Either could want the lock, and as long as it spins on this CPU the
/// holder does not go on.
#[derive(Debug)]
pub struct KeepCpu {
    _nested: NestedBlock,
    _preempt: PreemptGuard,
}

impl KeepCpu {
    /// Before the lock is tried, so that there is no moment without.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            _nested: block_nested(),
            _preempt: preempt_disable(),
        }
    }
}

/// Let other tasks run on this CPU. False if there are none to give way to,
/// or the caller has something that keeps the CPU ([`KeepCpu`]).
pub fn give_way() -> bool {
    preempt_count() == 0 && narf_scheduler::cooperative_yield()
}
