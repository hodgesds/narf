// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Nonboot-CPU disable/enable phase plan (#4086 remainder).
//!
//! The syscore phase and the `pm_test` processors/core admission
//! landed; the phase itself — Linux `disable_nonboot_cpus()` /
//! `enable_nonboot_cpus()` around platform-off — is still the
//! remainder, and it is also an S3 correctness item. This module
//! is the sequencing core: which CPUs disable in which order,
//! rollback when one refuses, re-enable in reverse, and where
//! the `pm_test` abort points sit relative to the phase. The
//! Execution runs through hooks the composition root may install
//! (CPU hotplug); with none installed the phase executes through
//! the scheduler CPU lifecycle directly (park between polls,
//! migrate IRQs off, stop; restart and unpark on the way back —
//! the hibernation `freeze_secondary_cpus` sequence), so the
//! `processors` pm_test level is offered whenever more than the
//! boot CPU is online (#4086).
//!
//! Suspend-to-idle uses the phase without the stop: the other CPUs
//! stay online and only run no task, and wait in their deepest idle
//! state (`crate::s2idle`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// The disable/enable plan for one suspend transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuPhasePlan {
    /// CPUs to disable, in order (highest id first, boot CPU
    /// never included — Linux freezes nonboot CPUs and keeps the
    /// boot CPU running the suspend).
    pub disable_order: Vec<u32>,
    /// The boot CPU that stays online.
    pub boot_cpu: u32,
}

/// Build the plan from the online CPU set.
pub fn plan(online: &[u32], boot_cpu: u32) -> CpuPhasePlan {
    let mut disable_order: Vec<u32> = online
        .iter()
        .copied()
        .filter(|cpu| *cpu != boot_cpu)
        .collect();
    disable_order.sort_unstable_by(|a, b| b.cmp(a));
    disable_order.dedup();
    CpuPhasePlan {
        disable_order,
        boot_cpu,
    }
}

impl CpuPhasePlan {
    /// CPUs to re-enable, in order: the exact reverse of disable,
    /// so a CPU that was frozen last wakes first.
    pub fn enable_order(&self) -> Vec<u32> {
        self.disable_order.iter().rev().copied().collect()
    }

    /// Rollback when disabling `failed` refuses: re-enable the
    /// CPUs already disabled before it, in reverse order, and
    /// abort the transition (Linux returns the error and the
    /// suspend unwinds with all CPUs back online).
    pub fn rollback(&self, failed: u32) -> Vec<u32> {
        let mut done = TcbVec::new();
        for cpu in &self.disable_order {
            if *cpu == failed {
                break;
            }
            done.push(*cpu);
        }
        done.reverse();
        done.into()
    }
}

/// Where a `pm_test` level aborts relative to the CPU phase
/// (Linux `kernel/power/suspend.c` test points).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmTestLevel {
    /// No test abort.
    None,
    /// Abort after freezing tasks.
    Freezer,
    /// Abort after device suspend.
    Devices,
    /// Abort after platform prepare.
    Platform,
    /// Abort after `disable_nonboot_cpus()`.
    Processors,
    /// Abort after `syscore_suspend()`.
    Core,
}

impl PmTestLevel {
    /// Parse a `/sys/power/pm_test` store.
    pub fn parse(text: &str) -> Option<PmTestLevel> {
        match text.trim() {
            "none" => Some(PmTestLevel::None),
            "freezer" => Some(PmTestLevel::Freezer),
            "devices" => Some(PmTestLevel::Devices),
            "platform" => Some(PmTestLevel::Platform),
            "processors" => Some(PmTestLevel::Processors),
            "core" => Some(PmTestLevel::Core),
            _ => None,
        }
    }

    /// The sysfs label.
    pub const fn label(self) -> &'static str {
        match self {
            PmTestLevel::None => "none",
            PmTestLevel::Freezer => "freezer",
            PmTestLevel::Devices => "devices",
            PmTestLevel::Platform => "platform",
            PmTestLevel::Processors => "processors",
            PmTestLevel::Core => "core",
        }
    }

    /// Does reaching this level require the CPU phase to have
    /// run (so the unwind must re-enable nonboot CPUs)?
    pub const fn after_cpu_phase(self) -> bool {
        matches!(self, PmTestLevel::Processors | PmTestLevel::Core)
    }
}

/// CPU hotplug hooks installed by the composition root:
/// disable/enable one CPU, `Err(errno)` refuses.
pub type CpuHotplugHook = fn(u32) -> Result<(), i32>;

static DISABLE_HOOK: AtomicUsize = AtomicUsize::new(0);
static ENABLE_HOOK: AtomicUsize = AtomicUsize::new(0);
static DISABLED: IrqSafeSpinLock<TcbVec<u32>> = IrqSafeSpinLock::new(TcbVec::new());
static PHASE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// The CPUs of [`DISABLED`] were stopped, and not only parked.
static STOPPED: AtomicBool = AtomicBool::new(false);

/// Install the hotplug hooks (composition root, once).
pub fn set_hotplug_hooks(disable: CpuHotplugHook, enable: CpuHotplugHook) {
    DISABLE_HOOK.store(disable as usize, Ordering::Release);
    ENABLE_HOOK.store(enable as usize, Ordering::Release);
}

/// Whether the phase can actually disable CPUs (hooks present
/// and more than the boot CPU online) — gates offering the
/// `processors` pm_test level.
pub fn phase_available() -> bool {
    narf_lib::smp::cpu_count() > 1
}

fn lifecycle_cap(
) -> narf_capabilities::Cap<narf_scheduler::cpu_lifecycle::CpuLifecycle, narf_capabilities::Invoke>
{
    narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Suspend-to-idle's disable: `cpu` runs no task until [`unpark`]. It stays
/// online, takes interrupts, and waits as `crate::s2idle` tells it. Its perf
/// events stay on their counters.
fn park(cpu: u32) -> Result<(), i32> {
    use narf_scheduler::cpu_lifecycle;
    cpu_lifecycle::cpu_park(narf_scheduler::CpuId(cpu), &lifecycle_cap()).map_err(|_| -16)
}

/// Undo [`park`].
fn unpark(cpu: u32) -> Result<(), i32> {
    use narf_scheduler::cpu_lifecycle;
    cpu_lifecycle::cpu_unpark(narf_scheduler::CpuId(cpu), &lifecycle_cap()).map_err(|_| -16)
}

/// The CPUs that run tasks. One that user space took offline waits as a parked
/// one does, and must not run tasks after the resume either.
fn cpus_with_tasks() -> Vec<u32> {
    use narf_scheduler::{cpu_state, CpuId, CpuState};
    narf_lib::smp::online_bitmap()
        .iter()
        .map(|cpu| cpu as u32)
        .filter(|&cpu| cpu_state(CpuId(cpu)) != CpuState::Offline)
        .collect()
}

/// Default disable hook: park `cpu` between polls, migrate its
/// device IRQs to the CPUs that stay, then stop it (INIT on
/// x86_64, PSCI `CPU_OFF` on aarch64). A CPU that cannot be
/// stopped stays parked, which still satisfies the phase: it
/// runs no task until [`default_enable`] lets it go.
fn default_disable(cpu: u32) -> Result<(), i32> {
    use narf_scheduler::cpu_lifecycle;
    cpu_lifecycle::cpu_park(narf_scheduler::CpuId(cpu), &lifecycle_cap()).map_err(|_| -16)?;
    let _ = narf_interrupts::affinity::irq_migrate_all_off_cpu(cpu as usize);
    // SAFETY: parked above, between polls, holding no lock.
    let _ = unsafe { cpu_lifecycle::stop_parked(narf_scheduler::CpuId(cpu)) };
    Ok(())
}

/// Default enable hook: restart a stopped CPU (or unpark a
/// merely parked one) and restore its managed IRQs.
fn default_enable(cpu: u32) -> Result<(), i32> {
    use narf_scheduler::cpu_lifecycle;
    // SAFETY: `cpu` was stopped by `default_disable` after parking.
    if !unsafe { cpu_lifecycle::restart_parked(narf_scheduler::CpuId(cpu)) } {
        let _ = cpu_lifecycle::cpu_unpark(narf_scheduler::CpuId(cpu), &lifecycle_cap());
    }
    let _ = narf_interrupts::affinity::irq_affinity_online_cpu(cpu as usize);
    Ok(())
}

/// `perf_event_init_cpu`, for a CPU that was stopped.
fn perf_cpu_up(cpu: u32) {
    if STOPPED.load(Ordering::Acquire) && narf_lib::smp::is_online(cpu) {
        narf_lib::perf::cpu_up(cpu as usize);
    }
}

fn hook(slot: &AtomicUsize) -> Option<CpuHotplugHook> {
    let v = slot.load(Ordering::Acquire);
    // SAFETY: slot only holds a CpuHotplugHook from set_hotplug_hooks.
    (v != 0).then(|| unsafe { core::mem::transmute::<usize, CpuHotplugHook>(v) })
}

/// What brings the CPUs back that the phase in progress disabled.
fn enable_fn() -> CpuHotplugHook {
    let default = if STOPPED.load(Ordering::Acquire) {
        default_enable
    } else {
        unpark
    };
    hook(&ENABLE_HOOK).unwrap_or(default)
}

/// Before the other CPUs are parked: wait until no other task runs a firmware
/// method, and let none begin one ([`narf_aml::sync::stop_evaluations`]).
/// `-EBUSY` when one does not end within the time that freezing the tasks may
/// take.
pub(crate) fn stop_firmware_methods() -> Result<(), i32> {
    let limit = u64::from(crate::freezer::freeze_timeout_msecs());
    narf_aml::sync::stop_evaluations(limit).map_err(|_| -16)
}

/// `disable_nonboot_cpus()`: disable every nonboot CPU in plan
/// order; a refusal rolls back the CPUs already disabled.
/// With no hooks installed the default scheduler-lifecycle
/// executor above runs the phase.
///
/// `unplug` tells whether Linux takes the CPUs offline here, which ends the perf
/// events of each. It does for a suspend to RAM. In suspend-to-idle they stay
/// online: with `unplug` off they are parked and not stopped, and perf does not
/// see it.
///
/// No CPU is disabled under a task that sleeps in a firmware method, for which
/// the platform's sleep methods would wait. Tasks of the CPUs that are down get
/// to run one again after [`enable_nonboot_cpus`].
pub fn disable_nonboot_cpus(unplug: bool) -> Result<(), i32> {
    stop_firmware_methods()?;
    let result = disable_cpus(unplug);
    match result {
        Ok(()) => narf_aml::sync::cpus_are_parked(),
        Err(_) => narf_aml::sync::allow_evaluations(),
    }
    result
}

fn disable_cpus(unplug: bool) -> Result<(), i32> {
    let default = if unplug { default_disable } else { park };
    let disable = hook(&DISABLE_HOOK).unwrap_or(default);
    STOPPED.store(unplug, Ordering::Release);
    // One that was taken offline before is down already.
    let online: Vec<u32> = if unplug {
        (0..narf_lib::smp::cpu_count())
            .filter(|&cpu| narf_lib::smp::is_online(cpu))
            .collect()
    } else {
        cpus_with_tasks()
    };
    let boot = narf_arch::current_cpu_id().raw() as u32;
    let plan = plan(&online, boot);
    let mut done = Vec::new();
    for cpu in &plan.disable_order {
        if unplug {
            // `perf_event_exit_cpu`.
            narf_lib::perf::cpu_down(*cpu as usize, true);
        }
        if let Err(e) = disable(*cpu) {
            perf_cpu_up(*cpu);
            let enable = enable_fn();
            for cpu in plan.rollback(*cpu) {
                let _ = enable(cpu);
                perf_cpu_up(cpu);
            }
            return Err(e);
        }
        done.push(*cpu);
    }
    *DISABLED.lock() = done.into();
    PHASE_ACTIVE.store(true, Ordering::Release);
    Ok(())
}

/// `enable_nonboot_cpus()`: re-enable in reverse disable order.
/// Idempotent when the phase never ran.
pub fn enable_nonboot_cpus() {
    if !PHASE_ACTIVE.swap(false, Ordering::AcqRel) {
        return;
    }
    let disabled = core::mem::take(&mut *DISABLED.lock());
    let enable = enable_fn();
    for cpu in disabled.iter().rev() {
        let _ = enable(*cpu);
        perf_cpu_up(*cpu);
    }
    narf_aml::sync::allow_evaluations();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_enable_order() {
        let p = plan(&[0, 1, 2, 3], 0);
        assert_eq!(p.disable_order, [3, 2, 1]);
        assert_eq!(p.enable_order(), [1, 2, 3]);
        assert_eq!(p.boot_cpu, 0);
    }

    #[test]
    fn boot_cpu_not_first_and_duplicates() {
        let p = plan(&[2, 2, 5, 7], 5);
        assert_eq!(p.disable_order, [7, 2]);
    }

    #[test]
    fn rollback_reenables_done_in_reverse() {
        let p = plan(&[0, 1, 2, 3], 0);
        assert_eq!(p.rollback(2), [3], "only CPU3 was disabled");
        assert_eq!(p.rollback(1), [2, 3]);
        assert_eq!(p.rollback(3), Vec::<u32>::new());
    }

    #[test]
    fn pm_test_levels() {
        assert_eq!(
            PmTestLevel::parse("processors\n"),
            Some(PmTestLevel::Processors)
        );
        assert_eq!(PmTestLevel::parse("bogus"), None);
        assert!(PmTestLevel::Core.after_cpu_phase());
        assert!(!PmTestLevel::Devices.after_cpu_phase());
        assert_eq!(PmTestLevel::Processors.label(), "processors");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_nonboot_cpu() -> TestResult {
        let p = plan(&[0, 1, 2], 0);
        if p.disable_order != [2, 1] || p.enable_order() != [1, 2] {
            return TestResult::Fail("nonboot cpu plan wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/pm-test", smoke_nonboot_cpu);

    /// Firmware methods stop with the CPUs, and go on when these are back or
    /// when one of them refused.
    fn smoke_nonboot_cpu_stops_firmware_methods() -> TestResult {
        fn accept(_cpu: u32) -> Result<(), i32> {
            Ok(())
        }
        fn refuse(_cpu: u32) -> Result<(), i32> {
            Err(-16)
        }
        /// Whether a sleep could stop the methods now, i.e. none has.
        fn allowed() -> bool {
            let ok = narf_aml::sync::stop_evaluations(1_000).is_ok();
            if ok {
                narf_aml::sync::allow_evaluations();
            }
            ok
        }
        if cpus_with_tasks().len() < 2 {
            return TestResult::Skip("only the boot CPU is up");
        }
        if !allowed() {
            return TestResult::Skip("a task of the booted system runs a firmware method");
        }
        let hooks = [&DISABLE_HOOK, &ENABLE_HOOK].map(|slot| slot.load(Ordering::Acquire));
        set_hotplug_hooks(refuse, accept);
        let refused = disable_nonboot_cpus(false);
        let after_refusal = allowed();
        set_hotplug_hooks(accept, accept);
        let disabled = disable_nonboot_cpus(false);
        let while_down = allowed();
        enable_nonboot_cpus();
        let after = allowed();
        DISABLE_HOOK.store(hooks[0], Ordering::Release);
        ENABLE_HOOK.store(hooks[1], Ordering::Release);

        if refused != Err(-16) || !after_refusal {
            return TestResult::Fail("a CPU that refused left firmware methods stopped");
        }
        if disabled.is_err() || while_down {
            return TestResult::Fail("CPUs went down with firmware methods allowed on them");
        }
        if !after {
            return TestResult::Fail("firmware methods stayed stopped after the CPUs came back");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/pm-test", smoke_nonboot_cpu_stops_firmware_methods);
}
