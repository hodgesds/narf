// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: the signals of an init process
//! (`SIGNAL_UNKILLABLE` in `kernel/signal.c` and `kernel/fork.c`).
//!
//! The caller is the first process of [`with_groups`]. The second one is the
//! init of a pid namespace, or, with [`INIT_PID`], of the system.

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, LEADER_TASK, OTHER_PID, OTHER_SIB_TASK, OTHER_TASK, SIB_TASK,
};
use crate::handlers::{
    __test_clone_parent_link, __test_set_sigaction, __test_signal_reset, force_sig_action,
    raise_group_signal, set_signal_mask_for_task, set_signal_unkillable, sig_bit,
    signal_pending_of, signal_unkillable, task_is_exiting, zap_thread, GroupSigInfo, INIT_PID,
    SI_USER,
};
use crate::syscall::{SyscallArgs, SyscallReturn, TrapContext};
use core::sync::atomic::Ordering;

const SIGKILL: u32 = 9;
const SIGUSR1: u32 = 10;
const SIGSEGV: u32 = 11;
const SIGTERM: u32 = 15;
const SIGSTOP: u32 = 19;
const SIGTSTP: u32 = 20;

/// Anything but SIG_DFL and SIG_IGN.
const HANDLER: u64 = 0x40_0000;

/// [`with_groups`], where the second process is an init.
fn with_init(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_groups(|| {
        set_signal_unkillable(OTHER_TASK, true);
        set_task(LEADER_TASK);
        body()
    })
}

/// Whether `task` has `signum` pending, which nobody has any longer then.
fn took(task: u64, signum: u32) -> bool {
    let pending = signal_pending_of(task) & sig_bit(signum) != 0;
    __test_signal_reset();
    pending
}

fn kill_other(signum: u32) -> bool {
    call(Syscall::Kill.raw(), a1(OTHER_PID, u64::from(signum))) == Some(0)
}

/// `sig_task_ignored`: what init has no handler for is dropped as it is sent,
/// and the sender does not hear of it.
fn smoke_abi_init_gets_no_signal_without_a_handler() -> TestResult {
    with_init(|| {
        if !signal_unkillable(OTHER_SIB_TASK) || signal_unkillable(SIB_TASK) {
            return Err("the protection is the process's, for all of its threads");
        }
        for signum in [SIGKILL, SIGUSR1, SIGSEGV, SIGTERM, SIGSTOP, SIGTSTP] {
            if !kill_other(signum) {
                return Err("a signal that init drops is no error");
            }
            if signal_pending_of(OTHER_TASK) != 0 || signal_pending_of(OTHER_SIB_TASK) != 0 {
                return Err("init got a signal that it has no handler for");
            }
        }
        __test_set_sigaction(OTHER_TASK, SIGTERM as usize, HANDLER);
        if !kill_other(SIGTERM) || !took(OTHER_TASK, SIGTERM) {
            return Err("init did not get a signal that it handles");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_init_gets_no_signal_without_a_handler
);

/// `force` of `send_signal_locked`: only the kernel and an ancestor namespace
/// kill or stop the init of a namespace. Any other signal of theirs is dropped
/// as well.
fn smoke_abi_init_of_a_namespace_is_killed_from_outside() -> TestResult {
    with_init(|| {
        for signum in [SIGKILL, SIGSTOP] {
            let _ = raise_group_signal(OTHER_TASK, signum, GroupSigInfo::Sender(SI_USER));
            if took(OTHER_TASK, signum) {
                return Err("a process of its namespace killed or stopped init");
            }
            let _ = raise_group_signal(OTHER_TASK, signum, GroupSigInfo::Kernel);
            if !took(OTHER_TASK, signum) {
                return Err("the kernel could not kill or stop init");
            }
        }
        let _ = raise_group_signal(OTHER_TASK, SIGTERM, GroupSigInfo::Kernel);
        if took(OTHER_TASK, SIGTERM) {
            return Err("init got a SIGTERM that it has no handler for");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_init_of_a_namespace_is_killed_from_outside
);

/// `is_global_init`: nobody kills or stops pid 1. It can still exit and exec,
/// which end its other threads with SIGKILL (`zap_other_threads`).
fn smoke_abi_init_of_the_system_is_never_killed() -> TestResult {
    const TASK: u64 = 0xF300;
    with_setup(|| {
        if crate::handlers::pid_to_task_raw(INIT_PID).is_some() {
            return Err("the test needs pid 1 for itself");
        }
        crate::task::release_task(TASK);
        let _ = crate::task::Task::new_registered(TASK, INIT_PID);
        crate::handlers::register_pid_task_mapping(INIT_PID, TASK);
        let result = (|| {
            if !signal_unkillable(TASK) {
                return Err("pid 1 is not protected");
            }
            for signum in [SIGKILL, SIGSTOP] {
                for info in [GroupSigInfo::Kernel, GroupSigInfo::Sender(SI_USER)] {
                    let _ = raise_group_signal(TASK, signum, info);
                    if took(TASK, signum) {
                        return Err("pid 1 was killed or stopped");
                    }
                }
            }
            if call(Syscall::Kill.raw(), a1(INIT_PID, u64::from(SIGKILL))) != Some(0) {
                return Err("kill(1, SIGKILL) is no error");
            }
            if took(TASK, SIGKILL) {
                return Err("kill(1, SIGKILL) killed pid 1");
            }
            zap_thread(TASK);
            if !took(TASK, SIGKILL) {
                return Err("a thread of pid 1 survives the exit of its process");
            }
            Ok(())
        })();
        crate::task::release_task(TASK);
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_init_of_the_system_is_never_killed);

/// `do_exit`: the kernel panics with the status of the system's init when the
/// last thread of it has exited, and not for any other process.
fn smoke_abi_init_of_the_system_must_not_exit() -> TestResult {
    use crate::handlers::{
        exit_code_of_system_init as code, stage_pending_termination, take_pending_termination,
    };
    with_groups(|| {
        let _ = take_pending_termination(INIT_PID);
        let exit_code = |task: u64, status: i32| {
            let _ =
                crate::task::with_task_ref(task, |t| t.exit_code.store(status, Ordering::Release));
        };
        exit_code(LEADER_TASK, 1 << 8);
        exit_code(SIB_TASK, 2 << 8);
        let result = (|| {
            if code(INIT_PID, LEADER_TASK, false).is_some() {
                return Err("another thread of init is still there");
            }
            if code(INIT_PID, SIB_TASK, true) != Some(2 << 8) {
                return Err("the last thread's exit(2) code is the one to report");
            }
            stage_pending_termination(INIT_PID, 3 << 8);
            if code(INIT_PID, SIB_TASK, true) != Some(3 << 8) {
                return Err("exit_group(2) has a code for the process");
            }
            if code(OTHER_PID, OTHER_TASK, true).is_some() {
                return Err("that is another process, or the init of a namespace");
            }
            Ok(())
        })();
        let _ = take_pending_termination(INIT_PID);
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_init_of_the_system_must_not_exit);

#[derive(Default)]
struct ToUser(SyscallArgs);

impl TrapContext for ToUser {
    fn args(&self) -> &SyscallArgs {
        &self.0
    }
    fn set_return(&mut self, _: SyscallReturn) {}
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _: u64) {}
    fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn returning_to_user(&self) -> bool {
        true
    }
}

/// `get_signal`: a signal that was blocked when it was sent is dropped at the
/// end too. It neither ends init nor interrupts a system call of its.
fn smoke_abi_init_drops_a_signal_it_unblocks() -> TestResult {
    with_init(|| {
        for unkillable in [true, false] {
            set_signal_unkillable(OTHER_TASK, unkillable);
            set_signal_mask_for_task(OTHER_TASK, sig_bit(SIGTERM));
            if !kill_other(SIGTERM) || signal_pending_of(OTHER_TASK) & sig_bit(SIGTERM) == 0 {
                return Err("a blocked signal has to wait, whatever it does");
            }
            set_task(OTHER_TASK);
            set_signal_mask_for_task(OTHER_TASK, 0);
            if crate::handlers::has_interrupting_signal(OTHER_TASK) == unkillable {
                return Err("only a signal with an action interrupts a system call");
            }
            let _ = crate::default_signal_delivery(
                &mut ToUser::default(),
                crate::handlers::SYSCALL_NUM_NONE,
            );
            if task_is_exiting(OTHER_TASK) == unkillable {
                return Err("SIGTERM ends a process, but not init");
            }
            if took(OTHER_TASK, SIGTERM) {
                return Err("the signal is still pending");
            }
            set_task(LEADER_TASK);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_init_drops_a_signal_it_unblocks);

/// `force_sig_info_to_task`: a fault ends init like any other process, unless
/// it handles the signal or is being debugged.
fn smoke_abi_init_is_not_protected_from_its_own_fault() -> TestResult {
    with_init(|| {
        __test_set_sigaction(OTHER_TASK, SIGSEGV as usize, HANDLER);
        if force_sig_action(OTHER_TASK, SIGSEGV, false).is_none() || !signal_unkillable(OTHER_TASK)
        {
            return Err("a fault that init handles took its protection away");
        }
        __test_set_sigaction(OTHER_TASK, SIGSEGV as usize, 0);
        crate::ptrace::__test_set_tracer(OTHER_TASK, Some(LEADER_TASK));
        let _ = force_sig_action(OTHER_TASK, SIGSEGV, false);
        let kept = signal_unkillable(OTHER_TASK);
        crate::ptrace::__test_set_tracer(OTHER_TASK, None);
        if !kept {
            return Err("a fault under a debugger left init without protection");
        }
        let _ = force_sig_action(OTHER_TASK, SIGSEGV, false);
        if signal_unkillable(OTHER_TASK) {
            return Err("init survives a fault that it does not handle");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_init_is_not_protected_from_its_own_fault
);

/// `copy_process`: init has no siblings, for nobody would reap them.
fn smoke_abi_init_clones_no_sibling() -> TestResult {
    const CLONE_PARENT: u64 = 0x8000;
    with_init(|| {
        let parent = crate::handlers::__test_parent_of_set_with_signal;
        parent(OTHER_PID, LEADER_TASK, 17);
        if __test_clone_parent_link(OTHER_TASK, CLONE_PARENT, 0) != Err(crate::errno::EINVAL as u64)
        {
            return Err("init cloned a sibling");
        }
        set_signal_unkillable(OTHER_TASK, false);
        if __test_clone_parent_link(OTHER_TASK, CLONE_PARENT, 0) != Ok((LEADER_TASK, 17)) {
            return Err("CLONE_PARENT failed for an ordinary process");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_init_clones_no_sibling);

/// `copy_process` with `is_child_reaper`: the first process of a namespace is
/// its init. What it can do to its init does not include killing it, and what
/// the namespace above can does.
#[cfg(feature = "container")]
fn smoke_abi_init_of_a_new_pid_namespace() -> TestResult {
    use crate::pid_ns::prepare_clone;

    const INIT: u64 = 0xF300;
    const CHILD: u64 = 0xF301;
    const PARENT: u64 = 0xF302;
    with_setup(|| {
        crate::pid_ns::__test_reset();
        let start = |parent: u64, task: u64, new_pid: bool| {
            let plan = prepare_clone(parent, &[], new_pid, None).map_err(|_| "prepare_clone")?;
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, plan.outer());
            plan.install(task);
            crate::handlers::register_pid_task_mapping(plan.outer(), task);
            Ok::<_, &'static str>(plan.outer())
        };
        let mut pids = alloc::vec::Vec::new();
        let result = (|| {
            pids.push(start(FAKE_TASK, PARENT, false)?);
            pids.push(start(PARENT, INIT, true)?);
            pids.push(start(INIT, CHILD, false)?);
            if !signal_unkillable(INIT) || signal_unkillable(CHILD) || signal_unkillable(PARENT) {
                return Err("the first process of a namespace is its init, and no other is");
            }
            set_task(CHILD);
            if call(Syscall::Kill.raw(), a1(INIT_PID, u64::from(SIGKILL))) != Some(0)
                || took(INIT, SIGKILL)
            {
                return Err("a process killed the init of its namespace");
            }
            set_task(PARENT);
            if call(Syscall::Kill.raw(), a1(pids[1], u64::from(SIGKILL))) != Some(0)
                || !took(INIT, SIGKILL)
            {
                return Err("the namespace above could not kill the init");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        for task in [CHILD, INIT, PARENT] {
            crate::task::release_task(task);
        }
        for pid in pids {
            crate::release_pid(crate::ProcessId(pid));
        }
        crate::pid_ns::__test_reset();
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_abi_init_of_a_new_pid_namespace);
