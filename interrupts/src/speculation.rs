// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF per-CPU speculation transitions: arch/src/speculation.rs. For the Linux
// cross-CPU callback interface, see kernel/smp.c and the credits in LICENSES.md.

//! Execute a baseline policy change on the CPUs that own the control registers.
//! This transport is synchronous. Authorization and workload isolation belong to
//! the caller. The mailbox is static so even a late interrupt cannot outlive it.

use core::sync::atomic::{AtomicU8, Ordering};
use narf_arch::speculation::{configure_current_cpu, state, Policy, State};
use narf_lib::cpumask::CpuMask;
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
        crate::x86_64::apic::send_fixed_ipi_cpu(cpu, vector);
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
            // Interrupts are masked here, and the target may be waiting for
            // this CPU before it takes the command.
            narf_lib::sync::service_masked_spin();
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
    let domain = all_cpus().ok_or(Error::Unsupported)?;
    transition(policy, false, domain)
}

/// Apply one policy to the CPUs in `mask` only. CPUs outside the mask are
/// untouched and their state is not consulted. Requires every CPU in the
/// mask to be online; a partially online domain fails with [`Error::Busy`]
/// and touches nothing. A failure restores the prior policy on CPUs already
/// touched, and a failed restoration is reported. An empty mask, or a mask
/// naming a CPU the kernel does not know, is [`Error::Unsupported`].
///
/// This is the per-domain form of [`apply_all`]: the sysfs per-LLC files
/// pass one LLC's CPU mask, so one LLC can run `Disabled` while the rest of
/// the machine stays `Protected`.
///
/// # Safety
///
/// As [`apply_all`], for the CPUs in `mask`: the caller must own the
/// machine policy for the transition, and disabling additionally requires
/// that all workloads which can run on these CPUs belong to a trust domain
/// permitting the weaker policy until it is restored.
pub unsafe fn apply_to_mask(policy: Policy, mask: &CpuMask) -> Result<(), Error> {
    transition(policy, false, *mask)
}

/// Read back and reassert the protected baseline on a fully protected CPU set.
/// Neither the forward operation nor recovery can select Disabled.
pub fn reapply_protected() -> Result<(), Error> {
    let domain = all_cpus().ok_or(Error::Unsupported)?;
    transition(Policy::Protected, true, domain)
}

/// The per-domain form of [`reapply_protected`]: re-read and reassert the
/// protected baseline on the CPUs in `mask`. Refuses a domain that is not
/// fully protected ([`Error::Busy`]); use [`apply_to_mask`] to restore a
/// domain running `Disabled`.
pub fn reapply_protected_mask(mask: &CpuMask) -> Result<(), Error> {
    transition(Policy::Protected, true, *mask)
}

/// Every logical CPU the kernel knows, or `None` when the count is
/// unusable.
fn all_cpus() -> Option<CpuMask> {
    let count = smp::cpu_count();
    if count == 0 || count as usize > smp::MAX_CPUS {
        None
    } else {
        Some(CpuMask::first_n(count as usize))
    }
}

/// Which CPUs a transition moves. Pure, so the masked transition is testable
/// without hardware: `protected_only` re-applies the whole domain (the
/// re-verify path), otherwise only the CPUs whose state differs from the
/// requested policy move. Re-applying the policy a CPU already runs is a
/// no-op success — there is no latch, counter, or one-way step anywhere in
/// the transition, so enable/disable may repeat without limit.
fn targets_for(
    policy: Policy,
    protected_only: bool,
    domain: CpuMask,
    was_protected: CpuMask,
) -> CpuMask {
    if protected_only {
        domain
    } else {
        let desired = if policy == Policy::Protected {
            domain
        } else {
            CpuMask::EMPTY
        };
        // Masked to the domain: `was_protected` is built from domain CPUs
        // only, but the XOR must never name a CPU outside it.
        (was_protected ^ desired) & domain
    }
}

fn transition(policy: Policy, protected_only: bool, domain: CpuMask) -> Result<(), Error> {
    let mut guard = VECTOR.try_lock().ok_or(Error::Busy)?;
    let all = all_cpus().ok_or(Error::Unsupported)?;
    if domain.is_empty() || !domain.is_subset_of(&all) {
        return Err(Error::Unsupported);
    }
    if !domain.is_subset_of(&smp::online_bitmap()) {
        return Err(Error::Busy);
    }
    let count = smp::cpu_count() as usize;
    let here = narf_lib::percpu::current_cpu();
    if here >= count {
        return Err(Error::Busy);
    }
    let mut was_protected = CpuMask::EMPTY;
    for cpu in domain.iter() {
        match state(cpu) {
            State::Protected => was_protected.set(cpu),
            State::Disabled => {}
            State::Unsupported => return Err(Error::Unsupported),
            _ => return Err(Error::Failed),
        }
    }
    if protected_only && was_protected != domain {
        return Err(Error::Busy);
    }
    let targets = targets_for(policy, protected_only, domain, was_protected);
    if targets.is_empty() {
        return Ok(());
    }
    let vector = if !targets.without(here).is_empty() {
        if !crate::x86_64::apic::x2apic_active() && !crate::x86_64::apic::mmio_remapped() {
            return Err(Error::Unsupported);
        }
        if guard.is_none() {
            let irq = crate::vector::alloc_for_cpus().map_err(|_| Error::Busy)?;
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
        || domain.is_subset_of(&smp::online_bitmap()),
        |cpu, request| apply(cpu, here, vector, request),
    )
}

fn change_targets(
    targets: CpuMask,
    was_protected: CpuMask,
    policy: Policy,
    topology_stable: impl Fn() -> bool,
    mut set: impl FnMut(usize, Policy) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut touched = CpuMask::EMPTY;
    let mut targets = targets.iter();
    let result = loop {
        if !topology_stable() {
            break Err(Error::Busy);
        }
        let Some(cpu) = targets.next() else {
            break Ok(());
        };
        match set(cpu, policy) {
            Ok(()) => touched.set(cpu),
            // Delivery was cancelled before the CPU touched its registers.
            Err(Error::Busy) => break Err(Error::Busy),
            Err(error) => {
                touched.set(cpu);
                break Err(error);
            }
        }
    };
    if result.is_ok() {
        return result;
    }
    let mut result = result;
    for cpu in touched.iter() {
        let old = if was_protected.contains(cpu) {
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
        CpuMask::from_u64(0b111),
        CpuMask::from_u64(0b111),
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
        CpuMask::from_u64(0b11),
        CpuMask::from_u64(0b11),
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

/// The masked transition moves exactly the CPUs whose state differs, and
/// re-applying the policy a domain already runs is a no-op — the property
/// unlimited enable/disable toggling rests on. A domain outside the mask is
/// never a target, in either direction.
fn masked_targets_only_move_differing_cpus() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let m = CpuMask::from_u64;
    let t = |policy, only, domain, was| targets_for(policy, only, m(domain), m(was)).low_u64();
    // Domain 0b0111: CPUs 0,1 protected, CPU 2 disabled.
    if t(Policy::Disabled, false, 0b0111, 0b0011) != 0b0011
        || t(Policy::Protected, false, 0b0111, 0b0011) != 0b0100
        || t(Policy::Disabled, false, 0b0111, 0b0111) != 0b0111
        || t(Policy::Protected, false, 0b0111, 0b0111) != 0
        || t(Policy::Disabled, false, 0b0111, 0) != 0
        || t(Policy::Protected, false, 0b0111, 0) != 0b0111
        // Re-verify re-applies the whole domain, even already-protected CPUs.
        || t(Policy::Protected, true, 0b0111, 0b0111) != 0b0111
        || t(Policy::Protected, true, 0b0111, 0b0011) != 0b0111
        // CPUs outside the domain are never targets.
        || t(Policy::Disabled, false, 0b0011, 0b1111) != 0b0011
    {
        return TestResult::Fail("masked transition targets the wrong CPUs");
    }
    // A domain past the first mask word moves like any other.
    let top = smp::MAX_CPUS - 1;
    let wide = CpuMask::single(top).with(0);
    if targets_for(Policy::Disabled, false, wide, wide) != wide
        || !targets_for(Policy::Protected, false, wide, wide).is_empty()
        || targets_for(Policy::Protected, false, wide, CpuMask::single(0)) != CpuMask::single(top)
    {
        return TestResult::Fail("masked transition lost a CPU in a later mask word");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "interrupts/speculation",
    masked_targets_only_move_differing_cpus
);
