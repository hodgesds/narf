// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF per-CPU speculation transitions: arch/src/speculation.rs. For the Linux
// cross-CPU callback interface, see kernel/smp.c and the credits in LICENSES.md.

//! Execute a baseline policy change on the CPUs that own the control registers.
//! This transport is synchronous. Authorization and workload isolation belong to
//! the caller. The mailbox is static so even a late interrupt cannot outlive it.

use core::sync::atomic::{AtomicU8, Ordering};
use narf_arch::speculation::{configure_current_cpu, state, Policy, State};
use narf_lib::smp;
use narf_lib::sync::IrqSafeSpinLock;

const IDLE: u8 = 0;
const PROTECT: u8 = 1;
const DISABLE: u8 = 2;
const EXECUTING: u8 = 3;
const APPLIED: u8 = 4;
const UNSUPPORTED: u8 = 5;
const FAILED: u8 = 6;

static REQUESTS: [AtomicU8; smp::MAX_CPUS] = [const { AtomicU8::new(IDLE) }; smp::MAX_CPUS];
// Serializes writers and pins the issuing CPU throughout a transaction. The
// handler never takes this lock. Concurrent requests fail immediately.
static VECTOR: IrqSafeSpinLock<Option<u8>> = IrqSafeSpinLock::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Unsupported,
    Failed,
}

fn apply_on_interrupt(_: u64) -> crate::IrqStatus {
    let request = &REQUESTS[narf_lib::percpu::current_cpu()];
    let pending = request.load(Ordering::Acquire);
    let policy = match pending {
        PROTECT => Policy::Protected,
        DISABLE => Policy::Disabled,
        _ => return crate::IrqStatus::Handled,
    };
    if request
        .compare_exchange(pending, EXECUTING, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // SAFETY: only apply_all publishes a request. This IRQ runs on the
        // target with preemption masked and the issuing policy owns the CPU set.
        let observed = unsafe { configure_current_cpu(policy) };
        request.store(outcome(policy, observed), Ordering::Release);
    }
    crate::IrqStatus::Handled
}

fn outcome(policy: Policy, state: State) -> u8 {
    match (policy, state) {
        (Policy::Protected, State::Protected) | (Policy::Disabled, State::Disabled) => APPLIED,
        (_, State::Unsupported) => UNSUPPORTED,
        _ => FAILED,
    }
}

fn apply(cpu: usize, here: usize, vector: u8, policy: Policy) -> Result<(), Error> {
    let result = if cpu == here {
        // SAFETY: the transaction guard pins the issuer and disables interrupts.
        outcome(policy, unsafe { configure_current_cpu(policy) })
    } else {
        let request = &REQUESTS[cpu];
        let pending = if policy == Policy::Protected {
            PROTECT
        } else {
            DISABLE
        };
        request.store(pending, Ordering::Release);
        crate::x86_64::apic::send_fixed_ipi(1u64 << cpu, vector);
        let start = narf_time::now_cycles();
        let timeout = narf_time::ns_to_cycles(100_000_000);
        let result = loop {
            let current = request.load(Ordering::Acquire);
            if matches!(current, APPLIED | UNSUPPORTED | FAILED) {
                break current;
            }
            // An undelivered command can be cancelled. Once claimed, the
            // bounded register sequence completes before the mailbox is reused.
            if current == pending
                && narf_time::now_cycles().wrapping_sub(start) >= timeout
                && request
                    .compare_exchange(pending, IDLE, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Err(Error::Busy);
            }
            core::hint::spin_loop();
        };
        request.store(IDLE, Ordering::Release);
        result
    };
    match result {
        APPLIED => Ok(()),
        UNSUPPORTED => Err(Error::Unsupported),
        _ => Err(Error::Failed),
    }
}

/// Apply one policy to every logical CPU, including all SMT siblings.
/// Requires a fully online physical topology. A failure restores the prior
/// policy on CPUs already touched, and a failed restoration is reported.
///
/// # Safety
///
/// The caller must own the machine policy for the whole transition. Disabling
/// additionally requires that *all* workloads which can run on these CPUs
/// belong to a trust domain permitting the weaker policy until it is restored.
/// The transport itself establishes no such authorization or isolation.
pub unsafe fn apply_all(policy: Policy) -> Result<(), Error> {
    transition(policy, false)
}

/// Read back and reassert the protected baseline on a fully protected CPU set.
/// Neither the forward operation nor recovery can select Disabled.
pub fn reapply_protected() -> Result<(), Error> {
    transition(Policy::Protected, true)
}

fn transition(policy: Policy, protected_only: bool) -> Result<(), Error> {
    let mut guard = VECTOR.try_lock().ok_or(Error::Busy)?;
    let count = smp::cpu_count();
    if count == 0 || count as usize > smp::MAX_CPUS || count > 64 {
        return Err(Error::Unsupported);
    }
    let all = u64::MAX >> (64 - count);
    if smp::online_bitmap() != all {
        return Err(Error::Busy);
    }
    let here = narf_lib::percpu::current_cpu();
    if here >= count as usize {
        return Err(Error::Busy);
    }
    let mut was_protected = 0u64;
    for cpu in 0..count as usize {
        match state(cpu) {
            State::Protected => was_protected |= 1u64 << cpu,
            State::Disabled => {}
            State::Unsupported => return Err(Error::Unsupported),
            _ => return Err(Error::Failed),
        }
    }
    let desired = if policy == Policy::Protected { all } else { 0 };
    if protected_only && was_protected != all {
        return Err(Error::Busy);
    }
    let targets = if protected_only {
        all
    } else {
        was_protected ^ desired
    };
    if targets == 0 {
        return Ok(());
    }
    let vector = if targets & !(1u64 << here) != 0 {
        if !crate::x86_64::apic::x2apic_active() && !crate::x86_64::apic::mmio_remapped() {
            return Err(Error::Unsupported);
        }
        if guard.is_none() {
            let irq = crate::vector::alloc().map_err(|_| Error::Busy)?;
            crate::install_handler_named(irq, "speculation-policy", 0, apply_on_interrupt);
            *guard = Some(irq);
        }
        guard.unwrap()
    } else {
        0
    };
    change_targets(
        targets,
        was_protected,
        policy,
        || smp::online_bitmap() == all,
        |cpu, request| apply(cpu, here, vector, request),
    )
}

fn change_targets(
    mut targets: u64,
    was_protected: u64,
    policy: Policy,
    topology_stable: impl Fn() -> bool,
    mut set: impl FnMut(usize, Policy) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut touched = 0u64;
    let result = loop {
        if !topology_stable() {
            break Err(Error::Busy);
        }
        if targets == 0 {
            break Ok(());
        }
        let cpu = targets.trailing_zeros() as usize;
        targets &= targets - 1;
        match set(cpu, policy) {
            Ok(()) => touched |= 1u64 << cpu,
            // Delivery was cancelled before the CPU touched its registers.
            Err(Error::Busy) => break Err(Error::Busy),
            Err(error) => {
                touched |= 1u64 << cpu;
                break Err(error);
            }
        }
    };
    if result.is_ok() {
        return result;
    }
    let mut result = result;
    while touched != 0 {
        let cpu = touched.trailing_zeros() as usize;
        touched &= touched - 1;
        let old = if was_protected & (1u64 << cpu) != 0 {
            Policy::Protected
        } else {
            Policy::Disabled
        };
        if set(cpu, old).is_err() {
            result = Err(Error::Failed);
        }
    }
    result
}

fn rollback_on_partial_transition() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut observed = [Policy::Protected; 3];
    let mut attempts = 0;
    let result = change_targets(
        0b111,
        0b111,
        Policy::Disabled,
        || true,
        |cpu, policy| {
            attempts += 1;
            observed[cpu] = policy;
            if cpu == 1 && policy == Policy::Disabled {
                Err(Error::Failed)
            } else {
                Ok(())
            }
        },
    );
    if result != Err(Error::Failed) || attempts != 4 || observed != [Policy::Protected; 3] {
        return TestResult::Fail("hardware failure did not roll back every touched CPU");
    }
    let mut calls = 0;
    let result = change_targets(
        0b11,
        0b11,
        Policy::Disabled,
        || true,
        |cpu, _| {
            calls += 1;
            if cpu == 1 {
                Err(Error::Busy)
            } else {
                Ok(())
            }
        },
    );
    if result != Err(Error::Busy) || calls != 3 {
        return TestResult::Fail("undelivered command was treated as a register write");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("interrupts/speculation", rollback_on_partial_transition);
