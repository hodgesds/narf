// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: the utilisation clamps of a task, as
//! `sched_setattr` and `sched_getattr` have them (`kernel/sched/syscalls.c`,
//! `uclamp_validate`, `__setscheduler_uclamp`, `uclamp_fork`).
//!
//! What the clamps do is tested in the scheduler. The tasks here never run, but
//! have the scheduler's record of a user task, which the clamps are in.
use crate::abi_futex_pi_tests::{check, Thread};
use crate::abi_test_support::*;
use narf_scheduler::uclamp::{self, ClampSysctl};
use narf_scheduler::TaskId;

const SCHED_OTHER: u32 = 0;
const SCHED_FIFO: u32 = 1;
const RESET_ON_FORK: u64 = 0x01;
const KEEP_ALL: u64 = 0x08 | 0x10;
const CLAMP_MIN: u64 = 0x20;
const CLAMP_MAX: u64 = 0x40;
const CLAMP: u64 = CLAMP_MIN | CLAMP_MAX;

/// `SCHED_ATTR_SIZE_VER1`.
const SIZE: usize = 56;

/// `sched_setattr`, on the caller for 0.
fn setattr(tid: u32, policy: u32, flags: u64, priority: u32, clamps: [i32; 2]) -> Option<i64> {
    let mut attr = [0u8; SIZE];
    attr[0..4].copy_from_slice(&(SIZE as u32).to_ne_bytes());
    attr[4..8].copy_from_slice(&policy.to_ne_bytes());
    attr[8..16].copy_from_slice(&flags.to_ne_bytes());
    attr[20..24].copy_from_slice(&priority.to_ne_bytes());
    attr[48..52].copy_from_slice(&clamps[0].to_ne_bytes());
    attr[52..56].copy_from_slice(&clamps[1].to_ne_bytes());
    let args = a3(u64::from(tid), attr.as_ptr() as u64, 0, 0);
    call(Syscall::SchedSetattr.raw(), args)
}

/// Ask for clamps and leave the rest alone.
fn clamp(tid: u32, flags: u64, clamps: [i32; 2]) -> Option<i64> {
    setattr(tid, SCHED_OTHER, flags | KEEP_ALL, 0, clamps)
}

/// `sched_util_min` and `sched_util_max` of `sched_getattr`.
fn asked(thread: &Thread) -> Option<[u32; 2]> {
    let mut attr = [0xAAu8; SIZE];
    let at = attr.as_mut_ptr() as u64;
    let args = a3(u64::from(thread.tid), at, SIZE as u64, 0);
    if call(Syscall::SchedGetattr.raw(), args) != Some(0) {
        return None;
    }
    let field =
        |at: usize| u32::from_ne_bytes([attr[at], attr[at + 1], attr[at + 2], attr[at + 3]]);
    (field(0) == SIZE as u32).then(|| [field(48), field(52)])
}

/// [`with_setup`], and no clamps left behind.
fn with_clamps(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        uclamp::__test_reset();
        let result = body();
        uclamp::__test_reset();
        narf_scheduler::__test_clear_need_resched(narf_lib::percpu::current_cpu());
        result
    })
}

fn smoke_abi_uclamp_setattr_getattr() -> TestResult {
    with_clamps(|| {
        let thread = Thread::new(0x5c01);
        let tid = thread.tid;
        check(
            asked(&thread) == Some([0, 1024]) && !uclamp::used(),
            "a task that never asked has clamps",
        )?;
        check(
            clamp(tid, CLAMP, [300, 800]) == Some(0) && asked(&thread) == Some([300, 800]),
            "sched_setattr did not set both clamps",
        )?;
        check(uclamp::used(), "a clamp of a task does not count")?;
        // The value without a flag is not looked at.
        check(
            clamp(tid, CLAMP_MIN, [100, 5000]) == Some(0) && asked(&thread) == Some([100, 800]),
            "sched_setattr with one flag did not leave the other clamp alone",
        )?;
        for (flags, clamps) in [
            (CLAMP_MIN, [1025, 0]),
            (CLAMP_MAX, [0, 1025]),
            (CLAMP_MIN, [-2, 0]),
            (CLAMP, [600, 500]),
            // Against the one that the task has.
            (CLAMP_MIN, [801, 0]),
            (CLAMP_MAX, [0, 99]),
        ] {
            check(
                clamp(tid, flags, clamps) == Some(EINVAL),
                "a clamp out of range or a minimum above the maximum was not -EINVAL",
            )?;
        }
        check(
            asked(&thread) == Some([100, 800]),
            "a refused sched_setattr changed the clamps",
        )?;
        // -1 goes back to what nobody asked for.
        check(
            clamp(tid, CLAMP_MAX, [0, -1]) == Some(0) && asked(&thread) == Some([100, 1024]),
            "-1 did not reset the maximum",
        )?;
        check(
            clamp(tid, CLAMP, [-1, 700]) == Some(0) && asked(&thread) == Some([0, 700]),
            "-1 did not reset the minimum",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_uclamp_setattr_getattr);

/// A realtime task that asked for nothing has the default of
/// `kernel.sched_util_clamp_min_rt_default`, and loses it with its policy. A clamp
/// that was asked for stays (`uclamp_reset`).
fn smoke_abi_uclamp_follows_the_policy() -> TestResult {
    with_clamps(|| {
        let thread = Thread::new(0x5c02);
        let tid = thread.tid;
        let policy = |policy: u32, priority: u32| setattr(tid, policy, 0, priority, [0; 2]);
        check(
            policy(SCHED_FIFO, 10) == Some(0) && asked(&thread) == Some([1024, 1024]),
            "a realtime task does not ask for all of a CPU",
        )?;
        check(
            uclamp::set_sysctl(ClampSysctl::MinRtDefault, 400)
                && asked(&thread) == Some([400, 1024]),
            "a realtime task does not follow its default",
        )?;
        check(
            policy(SCHED_OTHER, 0) == Some(0) && asked(&thread) == Some([0, 1024]),
            "a task kept the default for realtime ones",
        )?;
        check(
            setattr(tid, SCHED_FIFO, CLAMP_MIN, 10, [256, 0]) == Some(0)
                && uclamp::set_sysctl(ClampSysctl::MinRtDefault, 500)
                && asked(&thread) == Some([256, 1024]),
            "the default for realtime tasks replaced what one asked for",
        )?;
        check(
            policy(SCHED_OTHER, 0) == Some(0) && asked(&thread) == Some([256, 1024]),
            "a clamp that was asked for went with the policy",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_uclamp_follows_the_policy);

/// `uclamp_fork`, and `sched_reset_on_fork` with it.
fn smoke_abi_uclamp_fork() -> TestResult {
    with_clamps(|| {
        let parent = Thread::new(0x5c03);
        let child = Thread::new(0x5c04);
        let reset = Thread::new(0x5c05);
        let fork = |child: &Thread| crate::handlers::__test_sched_fork(parent.id(), child.id());
        check(
            clamp(parent.tid, CLAMP, [300, 800]) == Some(0),
            "sched_setattr failed",
        )?;
        fork(&child);
        check(
            asked(&child) == Some([300, 800]),
            "a child does not ask for what its parent does",
        )?;
        check(
            setattr(parent.tid, SCHED_OTHER, RESET_ON_FORK, 0, [0; 2]) == Some(0),
            "SCHED_FLAG_RESET_ON_FORK was refused",
        )?;
        fork(&reset);
        check(
            asked(&reset) == Some([0, 1024]) && asked(&parent) == Some([300, 800]),
            "sched_reset_on_fork did not reset the clamps of the child alone",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_uclamp_fork);

/// The system's values hold what a task asked for, and leave the number that it
/// reads back (`uclamp_eff_get`).
fn smoke_abi_uclamp_system_limits() -> TestResult {
    with_clamps(|| {
        let thread = Thread::new(0x5c06);
        let effective = || uclamp::effective(TaskId(thread.id()));
        check(
            clamp(thread.tid, CLAMP, [300, 800]) == Some(0) && effective() == (300, 800),
            "a task does not get what it asks for",
        )?;
        check(
            uclamp::set_sysctl(ClampSysctl::Min, 200)
                && uclamp::set_sysctl(ClampSysctl::Max, 512)
                && effective() == (200, 512),
            "the clamps of the system do not hold a task",
        )?;
        check(
            asked(&thread) == Some([300, 800]),
            "sched_getattr does not show what the task asked for",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_uclamp_system_limits);

/// `user_check_sched_setscheduler`: anybody may set the clamps of their own
/// tasks, and nobody without a privilege those of others.
fn smoke_abi_uclamp_permission() -> TestResult {
    with_clamps(|| {
        let own = Thread::new(0x5c07);
        let foreign = Thread::new(0x5c08);
        own.run(|| {
            drop_to_unprivileged_uid()?;
            check(
                clamp(0, CLAMP, [1024, 1024]) == Some(0),
                "a user may not set the clamps of their own task",
            )?;
            check(
                clamp(foreign.tid, CLAMP, [0, 100]) == Some(EPERM),
                "a user set the clamps of somebody else's task",
            )
        })?;
        check(
            asked(&own) == Some([1024, 1024]) && asked(&foreign) == Some([0, 1024]),
            "the clamps are not those of the calls that passed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_uclamp_permission);
