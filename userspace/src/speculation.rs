// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1994 Linus Torvalds
// Copyright (C) 2018 ARM Ltd, All Rights Reserved.
// Copyright (C) 2020 Google LLC
// Linux sources for portions of this file:
// - arch/x86/kernel/cpu/bugs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/bugs.c
//   Original authors: Linus Torvalds
// - arch/x86/kernel/process.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/process.c
// - arch/arm64/kernel/proton-pack.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/arm64/kernel/proton-pack.c
//   Original authors: Will Deacon, Marc Zyngier
// Related Linux source (v7.1-rc5): arch/arm64/kernel/process.c,
// kernel/sys.c, kernel/seccomp.c, include/uapi/linux/prctl.h.
// Modified for NARF, 2026-12-08. The prctl get and set rules, the seccomp
// opt-in and the execve handling are adapted from those files; the task
// flag storage and its publication to the scheduler are NARF's own.

//! Per-task speculation control: `prctl(PR_GET_SPECULATION_CTRL)` and
//! `prctl(PR_SET_SPECULATION_CTRL)` (Linux
//! `Documentation/userspace-api/spec_ctrl.rst`).
//!
//! A task's Speculative Store Bypass state is three flags, Linux's
//! `PFA_SPEC_SSB_DISABLE`, `PFA_SPEC_SSB_FORCE_DISABLE` and
//! `PFA_SPEC_SSB_NOEXEC`, kept in [`Task::spec_flags`]. They are copied to a
//! new task by `fork`/`clone` ([`inherit`]), kept by `execve` except that
//! `PR_SPEC_DISABLE_NOEXEC` ends there ([`exec`]), and set by the kernel for
//! a task entering seccomp when the system runs
//! `spec_store_bypass_disable=seccomp` ([`seccomp_mitigate`]).
//!
//! On x86_64 the disable flag is mirrored into the scheduler's `TIF_SSBD`
//! (`narf_scheduler::TaskCputime::set_ssbd`), which the context switch
//! turns into `SPEC_CTRL.SSBD` while the task runs. What a task may ask for
//! depends on the system's mode (`narf_arch::x86_64::spec_ctrl::SsbMode`).
//!
//! On aarch64 NARF enters EL0 with `PSTATE.SSBS` clear for every task, which
//! is Linux's `ssbd=force-on` policy: the mitigation is always on where the
//! CPU has SSBS, a task may ask for what it already has and may not turn it
//! off. Linux's default policy there, `ssbd=kernel`, lets tasks run with
//! `PSTATE.SSBS` set unless they opt in; NARF does not implement it.

use core::sync::atomic::Ordering;

use crate::errno::{ENODEV, ENXIO, EPERM, ERANGE};
use crate::task::{with_task_ref, Task};

pub const PR_GET_SPECULATION_CTRL: u64 = 52;
pub const PR_SET_SPECULATION_CTRL: u64 = 53;

/// `which`: Speculative Store Bypass.
pub const PR_SPEC_STORE_BYPASS: u64 = 0;
/// `which`: indirect branch speculation.
pub const PR_SPEC_INDIRECT_BRANCH: u64 = 1;
/// `which`: L1D flush on context switch out of the task.
pub const PR_SPEC_L1D_FLUSH: u64 = 2;

pub const PR_SPEC_NOT_AFFECTED: u64 = 0;
pub const PR_SPEC_PRCTL: u64 = 1 << 0;
pub const PR_SPEC_ENABLE: u64 = 1 << 1;
pub const PR_SPEC_DISABLE: u64 = 1 << 2;
pub const PR_SPEC_FORCE_DISABLE: u64 = 1 << 3;
pub const PR_SPEC_DISABLE_NOEXEC: u64 = 1 << 4;

/// `PFA_SPEC_SSB_DISABLE`: Speculative Store Bypass is disabled for the task.
pub(crate) const SSB_DISABLE: u8 = 1 << 0;
/// `PFA_SPEC_SSB_FORCE_DISABLE`: and the task can never enable it again.
pub(crate) const SSB_FORCE_DISABLE: u8 = 1 << 1;
/// `PFA_SPEC_SSB_NOEXEC`: the disable ends at the task's next `execve`.
pub(crate) const SSB_NOEXEC: u8 = 1 << 2;

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86 {
    use super::*;
    use narf_arch::x86_64::spec_ctrl::{SsbMode, SsbStatus};

    /// The per-task part of a `PR_SPEC_STORE_BYPASS` answer, in the order
    /// `ssb_prctl_get` tests the flags.
    fn ssb_task_state(flags: u8) -> u64 {
        if flags & SSB_FORCE_DISABLE != 0 {
            PR_SPEC_FORCE_DISABLE
        } else if flags & SSB_NOEXEC != 0 {
            PR_SPEC_DISABLE_NOEXEC
        } else if flags & SSB_DISABLE != 0 {
            PR_SPEC_DISABLE
        } else {
            PR_SPEC_ENABLE
        }
    }

    /// Linux `ssb_prctl_get`.
    pub(crate) fn ssb_get(flags: u8, ssb: SsbStatus) -> u64 {
        match ssb.mode {
            SsbMode::None if ssb.bug => PR_SPEC_ENABLE,
            SsbMode::None => PR_SPEC_NOT_AFFECTED,
            SsbMode::Disable => PR_SPEC_DISABLE,
            SsbMode::Prctl | SsbMode::Seccomp => PR_SPEC_PRCTL | ssb_task_state(flags),
        }
    }

    /// Linux `ssb_prctl_set`: the task's flags after `ctrl`, or the errno.
    pub(crate) fn ssb_set(flags: u8, mode: SsbMode, ctrl: u64) -> Result<u8, i64> {
        if !mode.per_task() {
            return Err(ENXIO);
        }
        match ctrl {
            // Speculation that was force-disabled cannot be enabled again.
            PR_SPEC_ENABLE if flags & SSB_FORCE_DISABLE != 0 => Err(EPERM),
            PR_SPEC_ENABLE => Ok(flags & !(SSB_DISABLE | SSB_NOEXEC)),
            PR_SPEC_DISABLE => Ok((flags | SSB_DISABLE) & !SSB_NOEXEC),
            PR_SPEC_FORCE_DISABLE => Ok((flags | SSB_DISABLE | SSB_FORCE_DISABLE) & !SSB_NOEXEC),
            PR_SPEC_DISABLE_NOEXEC if flags & SSB_FORCE_DISABLE != 0 => Err(EPERM),
            PR_SPEC_DISABLE_NOEXEC => Ok(flags | SSB_DISABLE | SSB_NOEXEC),
            _ => Err(ERANGE),
        }
    }

    /// Linux `ib_prctl_get` for the configuration NARF runs: no IBPB between
    /// tasks (`spectre_v2_user_ibpb == NONE`), and STIBP either always on
    /// (`STRICT`, `stibp`) or absent (`NONE`). Neither is under task
    /// control, so the answer never carries `PR_SPEC_PRCTL`.
    pub(crate) fn ib_get(spectre_v2: bool, stibp: bool) -> u64 {
        if !spectre_v2 {
            PR_SPEC_NOT_AFFECTED
        } else if stibp {
            PR_SPEC_DISABLE
        } else {
            PR_SPEC_ENABLE
        }
    }

    /// Linux `ib_prctl_set` for the same configuration: a request for what
    /// the system already does succeeds and changes nothing, the opposite
    /// request is refused.
    pub(crate) fn ib_set(stibp: bool, ctrl: u64) -> Result<(), i64> {
        match ctrl {
            PR_SPEC_ENABLE if stibp => Err(EPERM),
            PR_SPEC_ENABLE => Ok(()),
            PR_SPEC_DISABLE | PR_SPEC_FORCE_DISABLE if stibp => Ok(()),
            PR_SPEC_DISABLE | PR_SPEC_FORCE_DISABLE => Err(EPERM),
            _ => Err(ERANGE),
        }
    }

    /// STIBP is set in the boot CPU's verified baseline.
    pub(super) fn stibp_always_on() -> bool {
        narf_arch::speculation::x86_controls(0).is_some_and(|controls| controls.stibp)
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) mod arm64 {
    use super::*;

    /// Linux `ssbd_prctl_get` with the mitigation forced on. `mitigated`:
    /// the CPU has SSBS, so the forced-on mitigation is in effect
    /// (`SPECTRE_MITIGATED`); without it the state is `SPECTRE_VULNERABLE`.
    pub(crate) fn ssb_get(mitigated: bool) -> u64 {
        if mitigated {
            PR_SPEC_NOT_AFFECTED
        } else {
            PR_SPEC_ENABLE
        }
    }

    /// Linux `ssbd_prctl_set` with the mitigation forced on
    /// (`spectre_v4_mitigations_on()`): speculation cannot be enabled, nor
    /// disabled until `execve` only.
    pub(crate) fn ssb_set(flags: u8, ctrl: u64) -> Result<u8, i64> {
        match ctrl {
            PR_SPEC_ENABLE | PR_SPEC_DISABLE_NOEXEC => Err(EPERM),
            PR_SPEC_FORCE_DISABLE => Ok((flags | SSB_DISABLE | SSB_FORCE_DISABLE) & !SSB_NOEXEC),
            PR_SPEC_DISABLE => Ok((flags | SSB_DISABLE) & !SSB_NOEXEC),
            _ => Err(ERANGE),
        }
    }
}

/// Linux `task_update_spec_tif`: make the scheduler's `TIF_SSBD` agree with
/// the task's disable flag, and apply it to this CPU if the task is the one
/// running. Another task picks it up when it is next switched in.
fn publish(task: &Task) {
    #[cfg(target_arch = "x86_64")]
    {
        // Two writers can race here only when seccomp TSYNC opts a sibling
        // in while it changes its own state. Whoever stores last re-reads
        // the flags, so the mirror settles on the final value.
        loop {
            let flags = task.spec_flags.load(Ordering::Acquire);
            task.cputime.set_ssbd(flags & SSB_DISABLE != 0);
            if task.spec_flags.load(Ordering::Acquire) == flags {
                break;
            }
        }
        narf_scheduler::cputime::refresh_ssbd();
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = task;
}

/// Replace `task`'s flags with `next(flags)` and publish the result.
fn update(task: &Task, next: impl Fn(u8) -> Result<u8, i64>) -> Result<(), i64> {
    let mut flags = task.spec_flags.load(Ordering::Acquire);
    loop {
        let new = next(flags)?;
        match task
            .spec_flags
            .compare_exchange_weak(flags, new, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => break,
            Err(seen) => flags = seen,
        }
    }
    publish(task);
    Ok(())
}

/// `PR_SPEC_STORE_BYPASS` for task `tid`: Linux `ssb_prctl_set` (x86) /
/// `ssbd_prctl_set` (arm64).
fn ssb_prctl_set(tid: u64, ctrl: u64) -> Result<(), i64> {
    let set = |task: &Task| {
        update(task, |flags| {
            #[cfg(target_arch = "x86_64")]
            {
                x86::ssb_set(flags, narf_arch::x86_64::spec_ctrl::ssb_status().mode, ctrl)
            }
            #[cfg(target_arch = "aarch64")]
            {
                arm64::ssb_set(flags, ctrl)
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = (flags, ctrl);
                Err(ENODEV)
            }
        })
    };
    // Every user task registers before its first syscall; a caller with no
    // task has no state to control.
    with_task_ref(tid, set).unwrap_or(Err(ENXIO))
}

/// `prctl(PR_GET_SPECULATION_CTRL, which)` for task `tid`: Linux
/// `arch_prctl_spec_ctrl_get`. The value on success is the state mask.
pub(crate) fn prctl_get(tid: u64, which: u64) -> Result<u64, i64> {
    match which {
        PR_SPEC_STORE_BYPASS => {
            #[cfg(target_arch = "x86_64")]
            {
                let flags =
                    with_task_ref(tid, |task| task.spec_flags.load(Ordering::Acquire)).unwrap_or(0);
                Ok(x86::ssb_get(
                    flags,
                    narf_arch::x86_64::spec_ctrl::ssb_status(),
                ))
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = tid;
                Ok(arm64::ssb_get(narf_arch::aarch64::ssbs::caps() >= 1))
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = tid;
                Err(ENODEV)
            }
        }
        #[cfg(target_arch = "x86_64")]
        PR_SPEC_INDIRECT_BRANCH => Ok(x86::ib_get(
            narf_arch::x86_64::spec_ctrl::spectre_v2_bug_present(),
            x86::stibp_always_on(),
        )),
        // Linux `l1d_flush_prctl_get` without the opt-in L1D flush
        // (`l1d_flush=on`), which NARF does not have.
        #[cfg(target_arch = "x86_64")]
        PR_SPEC_L1D_FLUSH => Ok(PR_SPEC_FORCE_DISABLE),
        _ => Err(ENODEV),
    }
}

/// What Linux's `arch_prctl_spec_ctrl_get(task, which)` returns for task
/// `tid`, as an `int`: the state mask, or the negated errno. This is the
/// value `task_seccomp` (`fs/proc/array.c`) turns into the
/// `Speculation_Store_Bypass:` and `SpeculationIndirectBranch:` lines of
/// `/proc/<pid>/status`.
pub(crate) fn status_value(tid: u64, which: u64) -> i64 {
    match prctl_get(tid, which) {
        Ok(state) => state as i64,
        Err(errno) => -errno,
    }
}

/// `prctl(PR_SET_SPECULATION_CTRL, which, ctrl)` for task `tid`: Linux
/// `arch_prctl_spec_ctrl_set`.
pub(crate) fn prctl_set(tid: u64, which: u64, ctrl: u64) -> Result<(), i64> {
    match which {
        PR_SPEC_STORE_BYPASS => ssb_prctl_set(tid, ctrl),
        #[cfg(target_arch = "x86_64")]
        PR_SPEC_INDIRECT_BRANCH => x86::ib_set(x86::stibp_always_on(), ctrl),
        // Linux `l1d_flush_prctl_set` without the opt-in L1D flush.
        #[cfg(target_arch = "x86_64")]
        PR_SPEC_L1D_FLUSH => Err(EPERM),
        _ => Err(ENODEV),
    }
}

/// `copy_process`: a new task starts with its creator's speculation-control
/// state. Linux copies `atomic_flags` and the thread flags with the task;
/// `flags` are the creator's [`Task::spec_flags`].
pub(crate) fn inherit(child: &Task, flags: u8) {
    child.spec_flags.store(flags, Ordering::Release);
    publish(child);
}

/// `execve` committed for task `tid`: `PR_SPEC_DISABLE_NOEXEC` ends here.
/// Linux `arch_setup_new_exec` clears `TIF_SSBD` and both flags on x86, and
/// re-enables speculation through `arch_prctl_spec_ctrl_set` on arm64. Every
/// other state survives the exec.
pub(crate) fn exec(tid: u64) {
    with_task_ref(tid, |task| {
        if task.spec_flags.load(Ordering::Acquire) & SSB_NOEXEC == 0 {
            return;
        }
        let _ = update(task, |flags| {
            Ok(if flags & SSB_NOEXEC != 0 {
                flags & !(SSB_DISABLE | SSB_NOEXEC)
            } else {
                flags
            })
        });
    });
}

/// Task `tid` entered seccomp without `SECCOMP_FILTER_FLAG_SPEC_ALLOW`:
/// Linux `arch_seccomp_spec_mitigate`. Under
/// `spec_store_bypass_disable=seccomp` the kernel force-disables Speculative
/// Store Bypass for it. arm64 has no such hook.
pub(crate) fn seccomp_mitigate(tid: u64) {
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::spec_ctrl::ssb_status().mode
        == narf_arch::x86_64::spec_ctrl::SsbMode::Seccomp
    {
        let _ = ssb_prctl_set(tid, PR_SPEC_FORCE_DISABLE);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = tid;
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::abi_test_support::{
        a1, a2, call, kernel_test_in, with_setup, Syscall, TestResult, FAKE_TASK,
    };
    #[cfg(target_arch = "x86_64")]
    use crate::abi_test_support::{a3, set_task};
    // Syscall returns carry the negated errno.
    use crate::errno::wire;

    /// The per-architecture state machines, for every mode, without a task.
    fn smoke_spec_ssb_state_machine() -> TestResult {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::spec_ctrl::{SsbMode, SsbStatus};
            let status = |mode, bug| SsbStatus { mode, bug };
            // Linux `ssb_prctl_get`.
            if x86::ssb_get(0, status(SsbMode::None, false)) != PR_SPEC_NOT_AFFECTED
                || x86::ssb_get(0, status(SsbMode::None, true)) != PR_SPEC_ENABLE
                || x86::ssb_get(0, status(SsbMode::Disable, true)) != PR_SPEC_DISABLE
                // Per-task flags do not show through a system-wide mode.
                || x86::ssb_get(SSB_DISABLE, status(SsbMode::None, true)) != PR_SPEC_ENABLE
            {
                return TestResult::Fail("PR_SPEC_STORE_BYPASS misreports a system-wide mode");
            }
            for mode in [SsbMode::Prctl, SsbMode::Seccomp] {
                for (flags, want) in [
                    (0, PR_SPEC_ENABLE),
                    (SSB_DISABLE, PR_SPEC_DISABLE),
                    (SSB_DISABLE | SSB_NOEXEC, PR_SPEC_DISABLE_NOEXEC),
                    (SSB_DISABLE | SSB_FORCE_DISABLE, PR_SPEC_FORCE_DISABLE),
                ] {
                    if x86::ssb_get(flags, status(mode, true)) != PR_SPEC_PRCTL | want {
                        return TestResult::Fail("PR_SPEC_STORE_BYPASS misreports a task's state");
                    }
                }
                // Linux `ssb_prctl_set`, from each state.
                let noexec = SSB_DISABLE | SSB_NOEXEC;
                let forced = SSB_DISABLE | SSB_FORCE_DISABLE;
                for (flags, ctrl, want) in [
                    (0, PR_SPEC_ENABLE, Ok(0)),
                    (0, PR_SPEC_DISABLE, Ok(SSB_DISABLE)),
                    (0, PR_SPEC_FORCE_DISABLE, Ok(forced)),
                    (0, PR_SPEC_DISABLE_NOEXEC, Ok(noexec)),
                    (SSB_DISABLE, PR_SPEC_ENABLE, Ok(0)),
                    (SSB_DISABLE, PR_SPEC_DISABLE_NOEXEC, Ok(noexec)),
                    // DISABLE and FORCE_DISABLE both outlive an exec.
                    (noexec, PR_SPEC_DISABLE, Ok(SSB_DISABLE)),
                    (noexec, PR_SPEC_FORCE_DISABLE, Ok(forced)),
                    (noexec, PR_SPEC_ENABLE, Ok(0)),
                    // FORCE_DISABLE is sticky.
                    (forced, PR_SPEC_ENABLE, Err(EPERM)),
                    (forced, PR_SPEC_DISABLE_NOEXEC, Err(EPERM)),
                    (forced, PR_SPEC_DISABLE, Ok(forced)),
                    (forced, PR_SPEC_FORCE_DISABLE, Ok(forced)),
                    (0, PR_SPEC_NOT_AFFECTED, Err(ERANGE)),
                    (0, PR_SPEC_PRCTL, Err(ERANGE)),
                    (0, PR_SPEC_ENABLE | PR_SPEC_DISABLE, Err(ERANGE)),
                    (forced, 1 << 5, Err(ERANGE)),
                ] {
                    if x86::ssb_set(flags, mode, ctrl) != want {
                        return TestResult::Fail("PR_SPEC_STORE_BYPASS transition differs");
                    }
                }
            }
            // Outside the per-task modes nothing can be set, and the mode is
            // checked before the control value.
            for mode in [SsbMode::None, SsbMode::Disable] {
                for ctrl in [
                    PR_SPEC_ENABLE,
                    PR_SPEC_DISABLE,
                    PR_SPEC_FORCE_DISABLE,
                    0,
                    99,
                ] {
                    if x86::ssb_set(0, mode, ctrl) != Err(ENXIO) {
                        return TestResult::Fail(
                            "PR_SPEC_STORE_BYPASS set outside a per-task mode",
                        );
                    }
                }
            }
            // Linux `ib_prctl_get` / `ib_prctl_set` with STIBP always on, and
            // with no user-mode indirect-branch control at all.
            if x86::ib_get(false, true) != PR_SPEC_NOT_AFFECTED
                || x86::ib_get(true, true) != PR_SPEC_DISABLE
                || x86::ib_get(true, false) != PR_SPEC_ENABLE
                || x86::ib_set(true, PR_SPEC_ENABLE) != Err(EPERM)
                || x86::ib_set(true, PR_SPEC_DISABLE) != Ok(())
                || x86::ib_set(true, PR_SPEC_FORCE_DISABLE) != Ok(())
                || x86::ib_set(false, PR_SPEC_ENABLE) != Ok(())
                || x86::ib_set(false, PR_SPEC_DISABLE) != Err(EPERM)
                || x86::ib_set(false, PR_SPEC_FORCE_DISABLE) != Err(EPERM)
                || x86::ib_set(true, PR_SPEC_DISABLE_NOEXEC) != Err(ERANGE)
                || x86::ib_set(false, 0) != Err(ERANGE)
            {
                return TestResult::Fail("PR_SPEC_INDIRECT_BRANCH differs from ib_prctl_*");
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // Linux `ssbd_prctl_get` / `ssbd_prctl_set` with the mitigation
            // forced on: it cannot be turned off, or on until exec only.
            let forced = SSB_DISABLE | SSB_FORCE_DISABLE;
            if arm64::ssb_get(true) != PR_SPEC_NOT_AFFECTED
                || arm64::ssb_get(false) != PR_SPEC_ENABLE
                || arm64::ssb_set(0, PR_SPEC_ENABLE) != Err(EPERM)
                || arm64::ssb_set(0, PR_SPEC_DISABLE_NOEXEC) != Err(EPERM)
                || arm64::ssb_set(0, PR_SPEC_DISABLE) != Ok(SSB_DISABLE)
                || arm64::ssb_set(0, PR_SPEC_FORCE_DISABLE) != Ok(forced)
                || arm64::ssb_set(forced, PR_SPEC_DISABLE) != Ok(forced)
                || arm64::ssb_set(0, PR_SPEC_PRCTL) != Err(ERANGE)
                || arm64::ssb_set(0, 0) != Err(ERANGE)
            {
                return TestResult::Fail("PR_SPEC_STORE_BYPASS differs from ssbd_prctl_*");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/speculation", smoke_spec_ssb_state_machine);

    const GET: u64 = PR_GET_SPECULATION_CTRL;
    const SET: u64 = PR_SET_SPECULATION_CTRL;
    const SSB: u64 = PR_SPEC_STORE_BYPASS;

    fn get(which: u64) -> Option<i64> {
        call(Syscall::Prctl.raw(), a1(GET, which))
    }

    fn set(which: u64, ctrl: u64) -> Option<i64> {
        call(Syscall::Prctl.raw(), a2(SET, which, ctrl))
    }

    /// A task's flags and, on x86_64, whether its `TIF_SSBD` is set.
    type TaskState = (u8, bool);

    fn state_of(tid: u64) -> Option<TaskState> {
        with_task_ref(tid, |task| {
            #[cfg(target_arch = "x86_64")]
            let tif = task.cputime.ssbd();
            #[cfg(not(target_arch = "x86_64"))]
            let tif = false;
            (task.spec_flags.load(Ordering::Acquire), tif)
        })
    }

    /// Start a case from a task with no speculation-control state.
    fn clear(tid: u64) {
        let _ = with_task_ref(tid, |task| inherit(task, 0));
    }

    /// Run `body` with the system in Speculative Store Bypass `mode`, and
    /// the calling task's state cleared before and after.
    #[cfg(target_arch = "x86_64")]
    fn in_mode(
        mode: narf_arch::x86_64::spec_ctrl::SsbMode,
        bug: bool,
        body: impl FnOnce() -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        use narf_arch::x86_64::spec_ctrl::{SsbStatus, __set_ssb_status_for_test};
        let booted = __set_ssb_status_for_test(SsbStatus { mode, bug });
        clear(FAKE_TASK);
        let result = body();
        clear(FAKE_TASK);
        __set_ssb_status_for_test(booted);
        result
    }

    /// prctl(2) drives the Linux state machine in the per-task modes, each
    /// step is visible through PR_GET_SPECULATION_CTRL, and the disable
    /// flag reaches the scheduler's TIF_SSBD.
    #[cfg(target_arch = "x86_64")]
    fn smoke_abi_prctl_ssb_per_task() -> TestResult {
        use narf_arch::x86_64::spec_ctrl::SsbMode;
        let prctl = PR_SPEC_PRCTL as i64;
        let steps: &[(u64, i64, u64, bool)] = &[
            // (ctrl, return, state reported afterwards, TIF_SSBD afterwards)
            (PR_SPEC_DISABLE, 0, PR_SPEC_DISABLE, true),
            (PR_SPEC_ENABLE, 0, PR_SPEC_ENABLE, false),
            (PR_SPEC_DISABLE_NOEXEC, 0, PR_SPEC_DISABLE_NOEXEC, true),
            // A plain disable replaces the until-exec one.
            (PR_SPEC_DISABLE, 0, PR_SPEC_DISABLE, true),
            (PR_SPEC_DISABLE_NOEXEC, 0, PR_SPEC_DISABLE_NOEXEC, true),
            (PR_SPEC_ENABLE, 0, PR_SPEC_ENABLE, false),
            // Unknown controls change nothing.
            (0, wire::ERANGE, PR_SPEC_ENABLE, false),
            (PR_SPEC_PRCTL, wire::ERANGE, PR_SPEC_ENABLE, false),
            (
                PR_SPEC_ENABLE | PR_SPEC_DISABLE,
                wire::ERANGE,
                PR_SPEC_ENABLE,
                false,
            ),
            (1 << 5, wire::ERANGE, PR_SPEC_ENABLE, false),
            // FORCE_DISABLE is sticky: nothing takes it back.
            (PR_SPEC_FORCE_DISABLE, 0, PR_SPEC_FORCE_DISABLE, true),
            (PR_SPEC_ENABLE, wire::EPERM, PR_SPEC_FORCE_DISABLE, true),
            (
                PR_SPEC_DISABLE_NOEXEC,
                wire::EPERM,
                PR_SPEC_FORCE_DISABLE,
                true,
            ),
            (PR_SPEC_DISABLE, 0, PR_SPEC_FORCE_DISABLE, true),
            (PR_SPEC_FORCE_DISABLE, 0, PR_SPEC_FORCE_DISABLE, true),
        ];
        with_setup(|| {
            for mode in [SsbMode::Prctl, SsbMode::Seccomp] {
                in_mode(mode, true, || {
                    if get(SSB) != Some(prctl | PR_SPEC_ENABLE as i64) {
                        return Err("a new task must report PR_SPEC_PRCTL | PR_SPEC_ENABLE");
                    }
                    for &(ctrl, ret, state, tif) in steps {
                        if set(SSB, ctrl) != Some(ret) {
                            return Err("PR_SET_SPECULATION_CTRL returned the wrong value");
                        }
                        if get(SSB) != Some(prctl | state as i64) {
                            return Err("PR_GET_SPECULATION_CTRL does not report the task's state");
                        }
                        if state_of(FAKE_TASK).map(|(_, tif)| tif) != Some(tif) {
                            return Err("TIF_SSBD does not follow the task's disable flag");
                        }
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("syscall_abi/speculation", smoke_abi_prctl_ssb_per_task);

    /// Outside the per-task modes PR_GET reports the system's state and
    /// PR_SET is refused with ENXIO, as `ssb_prctl_set` refuses it.
    #[cfg(target_arch = "x86_64")]
    fn smoke_abi_prctl_ssb_system_modes() -> TestResult {
        use narf_arch::x86_64::spec_ctrl::SsbMode;
        with_setup(|| {
            for (mode, bug, want) in [
                (SsbMode::None, true, PR_SPEC_ENABLE),
                (SsbMode::None, false, PR_SPEC_NOT_AFFECTED),
                (SsbMode::Disable, true, PR_SPEC_DISABLE),
            ] {
                in_mode(mode, bug, || {
                    if get(SSB) != Some(want as i64) {
                        return Err("PR_SPEC_STORE_BYPASS misreports a system-wide mode");
                    }
                    for ctrl in [
                        PR_SPEC_ENABLE,
                        PR_SPEC_DISABLE,
                        PR_SPEC_FORCE_DISABLE,
                        PR_SPEC_DISABLE_NOEXEC,
                        0,
                    ] {
                        if set(SSB, ctrl) != Some(wire::ENXIO) {
                            return Err("PR_SPEC_STORE_BYPASS was set outside a per-task mode");
                        }
                    }
                    if state_of(FAKE_TASK) != Some((0, false)) || get(SSB) != Some(want as i64) {
                        return Err("a refused PR_SET_SPECULATION_CTRL changed the task");
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("syscall_abi/speculation", smoke_abi_prctl_ssb_system_modes);

    /// fork/clone copy the creator's state (flags and TIF_SSBD) to the new
    /// task; execve keeps it, except that PR_SPEC_DISABLE_NOEXEC ends there.
    #[cfg(target_arch = "x86_64")]
    fn smoke_abi_ssb_fork_inherits_exec_clears_noexec() -> TestResult {
        use narf_arch::x86_64::spec_ctrl::SsbMode;
        const CHILD: u64 = FAKE_TASK + 44;
        let prctl = PR_SPEC_PRCTL as i64;
        let noexec = SSB_DISABLE | SSB_NOEXEC;
        let forced = SSB_DISABLE | SSB_FORCE_DISABLE;
        // (parent's request, the child's state at birth, after its execve)
        let cases: &[(u64, TaskState, TaskState, u64)] = &[
            (PR_SPEC_ENABLE, (0, false), (0, false), PR_SPEC_ENABLE),
            (
                PR_SPEC_DISABLE,
                (SSB_DISABLE, true),
                (SSB_DISABLE, true),
                PR_SPEC_DISABLE,
            ),
            (
                PR_SPEC_DISABLE_NOEXEC,
                (noexec, true),
                (0, false),
                PR_SPEC_ENABLE,
            ),
            (
                PR_SPEC_FORCE_DISABLE,
                (forced, true),
                (forced, true),
                PR_SPEC_FORCE_DISABLE,
            ),
        ];
        with_setup(|| {
            in_mode(SsbMode::Prctl, true, || {
                for &(ctrl, born, execed, reported) in cases {
                    clear(FAKE_TASK);
                    if set(SSB, ctrl) != Some(0) {
                        return Err("the parent could not set its own state");
                    }
                    // `copy_process`, in the parent's context.
                    let child = crate::task::Task::new_registered(CHILD, CHILD);
                    let at_birth = state_of(CHILD);
                    // The exec'ing task is the child.
                    exec(CHILD);
                    let after_exec = state_of(CHILD);
                    set_task(CHILD);
                    let seen = get(SSB);
                    // A child born force-disabled cannot enable itself.
                    let enable = set(SSB, PR_SPEC_ENABLE);
                    set_task(FAKE_TASK);
                    let parent = state_of(FAKE_TASK);
                    drop(child);
                    crate::task::release_task(CHILD);
                    if at_birth != Some(born) {
                        return Err("fork did not copy the parent's speculation state");
                    }
                    if after_exec != Some(execed) {
                        return Err("execve kept PR_SPEC_DISABLE_NOEXEC or dropped another state");
                    }
                    if seen != Some(prctl | reported as i64) {
                        return Err("the child reports a state it does not have");
                    }
                    let sticky = ctrl == PR_SPEC_FORCE_DISABLE;
                    if enable != Some(if sticky { wire::EPERM } else { 0 }) {
                        return Err("an inherited FORCE_DISABLE was not sticky in the child");
                    }
                    // The child's exec is not the parent's.
                    if parent != Some(born) {
                        return Err("the child's execve changed its parent");
                    }
                }
                Ok(())
            })
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "syscall_abi/speculation",
        smoke_abi_ssb_fork_inherits_exec_clears_noexec
    );

    /// One `RET ALLOW` classic-BPF instruction and its `sock_fprog`.
    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *const [u8; 8],
    }

    /// `spec_store_bypass_disable=seccomp`: a task entering seccomp is
    /// force-disabled unless its filter carries SECCOMP_FILTER_FLAG_SPEC_ALLOW;
    /// under `prctl` seccomp leaves the task alone.
    #[cfg(target_arch = "x86_64")]
    fn smoke_abi_ssb_seccomp_mitigation() -> TestResult {
        use narf_arch::x86_64::spec_ctrl::SsbMode;
        const SECCOMP_SET_MODE_STRICT: u64 = 0;
        const SECCOMP_SET_MODE_FILTER: u64 = 1;
        const SPEC_ALLOW: u64 = crate::seccomp::SECCOMP_FILTER_FLAG_SPEC_ALLOW as u64;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        // BPF_RET | BPF_K, SECCOMP_RET_ALLOW.
        let mut insn = [0u8; 8];
        insn[0] = 0x06;
        insn[4..8].copy_from_slice(&0x7fff_0000u32.to_ne_bytes());
        let fprog = Fprog {
            len: 1,
            filter: &insn,
        };
        let fprog = &fprog as *const Fprog as u64;
        let forced = SSB_DISABLE | SSB_FORCE_DISABLE;
        // (mode, seccomp operation, flags, the task's state afterwards)
        let cases: &[(SsbMode, u64, u64, TaskState)] = &[
            (SsbMode::Seccomp, SECCOMP_SET_MODE_STRICT, 0, (forced, true)),
            (SsbMode::Seccomp, SECCOMP_SET_MODE_FILTER, 0, (forced, true)),
            (
                SsbMode::Seccomp,
                SECCOMP_SET_MODE_FILTER,
                SPEC_ALLOW,
                (0, false),
            ),
            (SsbMode::Prctl, SECCOMP_SET_MODE_STRICT, 0, (0, false)),
            (SsbMode::Prctl, SECCOMP_SET_MODE_FILTER, 0, (0, false)),
        ];
        with_setup(|| {
            for (case, &(mode, op, flags, want)) in cases.iter().enumerate() {
                let tid = FAKE_TASK + 45 + case as u64;
                in_mode(mode, true, || {
                    let task = crate::task::Task::new_registered(tid, tid);
                    set_task(tid);
                    let nnp = call(Syscall::Prctl.raw(), a3(PR_SET_NO_NEW_PRIVS, 1, 0, 0));
                    let entered = call(
                        Syscall::Seccomp.raw(),
                        a2(
                            op,
                            flags,
                            if op == SECCOMP_SET_MODE_FILTER {
                                fprog
                            } else {
                                0
                            },
                        ),
                    );
                    set_task(FAKE_TASK);
                    let state = state_of(tid);
                    crate::seccomp::__test_reset_task(tid);
                    drop(task);
                    crate::task::release_task(tid);
                    if nnp != Some(0) || entered != Some(0) {
                        return Err("the fixture task could not enter seccomp");
                    }
                    if state != Some(want) {
                        return Err("seccomp entry left the wrong Speculative Store Bypass state");
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("syscall_abi/speculation", smoke_abi_ssb_seccomp_mitigation);

    /// `/proc/<pid>/status` prints `status_value`: what
    /// PR_GET_SPECULATION_CTRL would return to that task, or the negated
    /// errno, for the task named and not for the caller.
    #[cfg(target_arch = "x86_64")]
    fn smoke_proc_status_speculation_values() -> TestResult {
        use narf_arch::x86_64::spec_ctrl::SsbMode;
        const IB: u64 = PR_SPEC_INDIRECT_BRANCH;
        // Never registered: a task with no speculation-control state.
        const STRANGER: u64 = FAKE_TASK + 61;
        let prctl = PR_SPEC_PRCTL as i64;
        with_setup(|| {
            in_mode(SsbMode::Prctl, true, || {
                if status_value(FAKE_TASK, SSB) != prctl | PR_SPEC_ENABLE as i64 {
                    return Err("a task that asked for nothing is not `thread vulnerable`");
                }
                if set(SSB, PR_SPEC_FORCE_DISABLE) != Some(0) {
                    return Err("PR_SPEC_FORCE_DISABLE was refused in prctl mode");
                }
                if status_value(FAKE_TASK, SSB) != prctl | PR_SPEC_FORCE_DISABLE as i64
                    || Some(status_value(FAKE_TASK, SSB)) != get(SSB)
                {
                    return Err("the status value is not what PR_GET_SPECULATION_CTRL returns");
                }
                if status_value(STRANGER, SSB) != prctl | PR_SPEC_ENABLE as i64 {
                    return Err("the status value is the caller's, not the named task's");
                }
                Ok(())
            })?;
            in_mode(SsbMode::Disable, true, || {
                if status_value(FAKE_TASK, SSB) != PR_SPEC_DISABLE as i64 {
                    return Err("mode `on` is not `globally mitigated`");
                }
                Ok(())
            })?;
            in_mode(SsbMode::None, true, || {
                if status_value(FAKE_TASK, SSB) != PR_SPEC_ENABLE as i64 {
                    return Err("an unmitigated system is not `vulnerable`");
                }
                Ok(())
            })?;
            in_mode(SsbMode::None, false, || {
                if status_value(FAKE_TASK, SSB) != PR_SPEC_NOT_AFFECTED as i64 {
                    return Err("an unaffected CPU is not `not vulnerable`");
                }
                Ok(())
            })?;
            if Some(status_value(FAKE_TASK, IB)) != get(IB) {
                return Err("SpeculationIndirectBranch is not PR_SPEC_INDIRECT_BRANCH's answer");
            }
            if status_value(FAKE_TASK, 99) != -ENODEV {
                return Err("an unknown control is not the negated errno");
            }
            Ok(())
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "syscall_abi/speculation",
        smoke_proc_status_speculation_values
    );

    /// aarch64 runs with the mitigation forced on: a task may ask for what
    /// it has, and that request is inherited; it may not turn it off.
    #[cfg(target_arch = "aarch64")]
    fn smoke_abi_prctl_ssb_forced_on() -> TestResult {
        const CHILD: u64 = FAKE_TASK + 44;
        with_setup(|| {
            clear(FAKE_TASK);
            let want = if narf_arch::aarch64::ssbs::caps() >= 1 {
                PR_SPEC_NOT_AFFECTED
            } else {
                PR_SPEC_ENABLE
            };
            let result = (|| {
                if get(SSB) != Some(want as i64) {
                    return Err("PR_SPEC_STORE_BYPASS misreports the forced-on mitigation");
                }
                if set(SSB, PR_SPEC_ENABLE) != Some(wire::EPERM)
                    || set(SSB, PR_SPEC_DISABLE_NOEXEC) != Some(wire::EPERM)
                    || set(SSB, 0) != Some(wire::ERANGE)
                    || state_of(FAKE_TASK) != Some((0, false))
                {
                    return Err("a forced-on mitigation was turned off or bounded by exec");
                }
                if set(SSB, PR_SPEC_FORCE_DISABLE) != Some(0)
                    || set(SSB, PR_SPEC_DISABLE) != Some(0)
                    || state_of(FAKE_TASK) != Some((SSB_DISABLE | SSB_FORCE_DISABLE, false))
                    || get(SSB) != Some(want as i64)
                {
                    return Err("asking for the mitigation that is already on failed");
                }
                let child = crate::task::Task::new_registered(CHILD, CHILD);
                let born = state_of(CHILD);
                exec(CHILD);
                let execed = state_of(CHILD);
                drop(child);
                crate::task::release_task(CHILD);
                if born != state_of(FAKE_TASK) || execed != born {
                    return Err("fork or execve dropped the task's speculation state");
                }
                // Only PR_SPEC_STORE_BYPASS exists on arm64.
                if get(PR_SPEC_INDIRECT_BRANCH) != Some(wire::ENODEV)
                    || get(PR_SPEC_L1D_FLUSH) != Some(wire::ENODEV)
                    || set(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE) != Some(wire::ENODEV)
                {
                    return Err("arm64 has no indirect-branch or L1D speculation control");
                }
                Ok(())
            })();
            clear(FAKE_TASK);
            result
        })
    }
    #[cfg(target_arch = "aarch64")]
    kernel_test_in!("syscall_abi/speculation", smoke_abi_prctl_ssb_forced_on);
}
