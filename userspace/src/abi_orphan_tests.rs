// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: who waits for a process whose parent is gone
//! (`forget_original_parent` in `kernel/exit.c`), and for one whose parent does
//! not care (`do_notify_parent` in `kernel/signal.c`).

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, LEADER_TASK, OTHER_PID, OTHER_SIB_TASK, OTHER_TASK, SIB_TASK,
};
use crate::handlers::{
    __test_orphanize_children_of, __test_parent_link, __test_parent_of_set_with_signal,
    __test_set_sigaction_flags, exec_reset_exit_signals, on_child_exit, set_signal_mask_for_task,
    sig_bit, signal_pending_of, INIT_PID, SA_NOCLDWAIT,
};

const SIGCHLD: u8 = 17;
const SIGUSR1: u8 = 10;
const ECHILD: i64 = -10;
const PR_SET_CHILD_SUBREAPER: u64 = 36;

/// The child of the process that exits.
const KID_TASK: u64 = 0xF310;
const KID_PID: u64 = 0xF311;

fn wait_any() -> Option<i64> {
    const WNOHANG: u64 = 1;
    call(Syscall::Wait4.raw(), a2(u64::MAX, 0, WNOHANG))
}

/// [`with_groups`], where the second process is the child of the first one and has
/// a child of its own.
fn with_family(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_groups(|| {
        crate::task::release_task(KID_TASK);
        let _ = crate::task::Task::new_registered(KID_TASK, KID_PID);
        crate::handlers::register_pid_task_mapping(KID_PID, KID_TASK);
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGCHLD);
        __test_parent_of_set_with_signal(KID_PID, OTHER_TASK, SIGUSR1);
        set_task(LEADER_TASK);
        let result = body();
        crate::task::release_task(KID_TASK);
        result
    })
}

/// "Our parent doesn't care": with SIG_IGN or SA_NOCLDWAIT for SIGCHLD there is no
/// zombie, and a wait finds no child. Only SA_NOCLDWAIT still gets the signal.
fn smoke_abi_orphan_parent_that_ignores_sigchld_has_no_zombies() -> TestResult {
    const HANDLER: u64 = 0x40_0000;
    const SIG_DFL: u64 = 0;
    const SIG_IGN: u64 = 1;
    let exit_with = |handler: u64, flags: u32, exit_signal: u8| {
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, exit_signal);
        __test_set_sigaction_flags(LEADER_TASK, SIGCHLD as usize, handler, flags);
        on_child_exit(OTHER_PID, OTHER_TASK);
        let pending = signal_pending_of(LEADER_TASK) & sig_bit(u32::from(SIGCHLD)) != 0;
        crate::handlers::__test_signal_reset();
        pending
    };
    with_family(|| {
        // Blocked, it would be kept although it is ignored.
        set_signal_mask_for_task(LEADER_TASK, sig_bit(u32::from(SIGCHLD)));
        if exit_with(SIG_IGN, 0, SIGCHLD) {
            return Err("an ignored SIGCHLD was sent");
        }
        if __test_parent_link(OTHER_PID).is_some() || wait_any() != Some(ECHILD) {
            return Err("SIG_IGN left a zombie");
        }
        if !exit_with(HANDLER, SA_NOCLDWAIT, SIGCHLD) {
            return Err("SA_NOCLDWAIT held the signal back");
        }
        if __test_parent_link(OTHER_PID).is_some() || wait_any() != Some(ECHILD) {
            return Err("SA_NOCLDWAIT left a zombie");
        }
        // It counts for a SIGCHLD left at its default too.
        exit_with(SIG_DFL, SA_NOCLDWAIT, SIGCHLD);
        if __test_parent_link(OTHER_PID).is_some() || wait_any() != Some(ECHILD) {
            return Err("SA_NOCLDWAIT with SIG_DFL left a zombie");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_orphan_parent_that_ignores_sigchld_has_no_zombies
);

/// It is about children that report with SIGCHLD. Others stay for a wait.
fn smoke_abi_orphan_parent_ignores_only_sigchld() -> TestResult {
    const SIG_IGN: u64 = 1;
    const WCLONE_WNOHANG: u64 = 0x8000_0001;
    with_family(|| {
        __test_set_sigaction_flags(LEADER_TASK, SIGCHLD as usize, SIG_IGN, 0);
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGUSR1);
        on_child_exit(OTHER_PID, OTHER_TASK);
        if call(Syscall::Wait4.raw(), a2(u64::MAX, 0, WCLONE_WNOHANG)) != Some(OTHER_PID as i64) {
            return Err("a child with another exit signal was not kept for a wait");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_orphan_parent_ignores_only_sigchld);

/// "Check if it has changed security domain": after an exec of the parent its
/// children tell it with SIGCHLD, whichever thread has them by then. A wait
/// still knows them by the signal they were made with, and those that the new
/// program makes keep theirs. A child's own exec makes it a child with SIGCHLD.
fn smoke_abi_orphan_exit_signal_ends_with_the_parents_program() -> TestResult {
    const SIG_IGN: u64 = 1;
    const WCLONE_WNOHANG: u64 = 0x8000_0001;
    let bit = |signum: u8| sig_bit(u32::from(signum));
    let exit = || {
        on_child_exit(OTHER_PID, OTHER_TASK);
        let pending = signal_pending_of(LEADER_TASK) & (bit(SIGCHLD) | bit(SIGUSR1));
        crate::handlers::__test_signal_reset();
        pending
    };
    let reap = || call(Syscall::Wait4.raw(), a2(u64::MAX, 0, WCLONE_WNOHANG));
    with_family(|| {
        set_signal_mask_for_task(LEADER_TASK, bit(SIGCHLD) | bit(SIGUSR1));
        __test_parent_of_set_with_signal(OTHER_PID, SIB_TASK, SIGUSR1);
        // The thread that made it is gone, as it is before an exec goes on.
        crate::task::mark_zombie(SIB_TASK);
        exec_reset_exit_signals(LEADER_TASK);
        __test_orphanize_children_of(SIB_TASK);
        if __test_parent_link(OTHER_PID) != Some((LEADER_TASK, SIGUSR1)) {
            return Err("the child changed with its parent's program");
        }
        if exit() != bit(SIGCHLD) {
            return Err("the new program got the signal chosen by the old one");
        }
        if reap() != Some(OTHER_PID as i64) {
            return Err("a wait does not know the child any more");
        }
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGUSR1);
        set_signal_mask_for_task(LEADER_TASK, bit(SIGCHLD) | bit(SIGUSR1));
        if exit() != bit(SIGUSR1) || reap() != Some(OTHER_PID as i64) {
            return Err("a child of the new program lost its signal");
        }
        // Told with SIGCHLD, it is not kept for a parent that ignores that.
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGUSR1);
        __test_set_sigaction_flags(LEADER_TASK, SIGCHLD as usize, SIG_IGN, 0);
        exec_reset_exit_signals(LEADER_TASK);
        if exit() != 0 || __test_parent_link(OTHER_PID).is_some() {
            return Err("a child was kept for a parent that ignores SIGCHLD");
        }
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGUSR1);
        exec_reset_exit_signals(OTHER_TASK);
        if __test_parent_link(OTHER_PID) != Some((LEADER_TASK, SIGCHLD)) {
            return Err("a child's own exec kept its exit signal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_orphan_exit_signal_ends_with_the_parents_program
);

/// `signal->is_child_subreaper` is the process's, whichever thread asked for it.
/// The orphan goes to a thread that is not exiting itself.
fn smoke_abi_orphan_goes_to_the_subreaper_process() -> TestResult {
    with_family(|| {
        set_task(SIB_TASK);
        if call(Syscall::Prctl.raw(), a1(PR_SET_CHILD_SUBREAPER, 1)) != Some(0) {
            return Err("PR_SET_CHILD_SUBREAPER failed");
        }
        crate::task::release_task(OTHER_SIB_TASK);
        __test_orphanize_children_of(OTHER_TASK);
        if __test_parent_link(KID_PID) != Some((LEADER_TASK, SIGCHLD)) {
            return Err("the orphan did not go to the subreaper");
        }
        // The next exit of a parent finds the subreaper's leader gone.
        __test_parent_of_set_with_signal(KID_PID, OTHER_TASK, SIGCHLD);
        crate::task::mark_zombie(LEADER_TASK);
        __test_orphanize_children_of(OTHER_TASK);
        if __test_parent_link(KID_PID) != Some((SIB_TASK, SIGCHLD)) {
            return Err("the orphan went to a thread that has exited");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_orphan_goes_to_the_subreaper_process
);

/// `pid_ns->child_reaper`: without a subreaper, pid 1 gets the orphan. Nobody can
/// wait for it if there is no pid 1.
fn smoke_abi_orphan_goes_to_pid_1() -> TestResult {
    const INIT_TASK: u64 = 0xF312;
    with_family(|| {
        if crate::handlers::pid_to_task_raw(INIT_PID).is_some() {
            return Err("the test needs pid 1 for itself");
        }
        crate::task::release_task(OTHER_SIB_TASK);
        let _ = crate::task::Task::new_registered(INIT_TASK, INIT_PID);
        crate::handlers::register_pid_task_mapping(INIT_PID, INIT_TASK);
        __test_orphanize_children_of(OTHER_TASK);
        let link = __test_parent_link(KID_PID);
        __test_orphanize_children_of(INIT_TASK);
        let last = __test_parent_link(KID_PID);
        crate::task::mark_zombie(INIT_TASK);
        crate::handlers::release_reaped_task(INIT_PID);
        if link != Some((INIT_TASK, SIGCHLD)) {
            return Err("the orphan did not go to pid 1");
        }
        if last.is_some() {
            return Err("the orphan of pid 1 has a parent");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_orphan_goes_to_pid_1);

/// `find_new_reaper` and `zap_pid_ns_processes`: orphans stay in their pid
/// namespace, and go with its init.
#[cfg(feature = "container")]
fn smoke_abi_orphan_stays_in_its_pid_namespace() -> TestResult {
    use crate::pid_ns::prepare_clone;

    const SIGKILL: u32 = 9;
    const SIGHUP: i32 = 1;
    const ENOMEM: u64 = 12;
    const INIT: u64 = 0xF320;
    const MID: u64 = 0xF321;
    const LEAF: u64 = 0xF322;
    with_setup(|| {
        crate::pid_ns::__test_reset();
        let mut pids = alloc::vec::Vec::new();
        let mut start = |parent: u64, task: u64, new_pid: bool| {
            let plan = prepare_clone(parent, &[], new_pid, None).map_err(|_| "prepare_clone")?;
            let pid = plan.outer();
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            plan.install(task);
            crate::handlers::register_pid_task_mapping(pid, task);
            __test_parent_of_set_with_signal(pid, parent, SIGCHLD);
            pids.push(pid);
            Ok::<_, &'static str>(pid)
        };
        let result = (|| {
            // The process above the namespace would like to have the orphan.
            if call(Syscall::Prctl.raw(), a1(PR_SET_CHILD_SUBREAPER, 1)) != Some(0) {
                return Err("PR_SET_CHILD_SUBREAPER failed");
            }
            let init = start(FAKE_TASK, INIT, true)?;
            start(INIT, MID, false)?;
            let leaf = start(MID, LEAF, false)?;
            __test_orphanize_children_of(MID);
            if __test_parent_link(leaf) != Some((INIT, SIGCHLD)) {
                return Err("the orphan did not go to the init of its namespace");
            }
            let late = prepare_clone(INIT, &[], false, None).map_err(|_| "prepare_clone")?;
            if late.is_closed() {
                return Err("the namespace is closed before its init exits");
            }
            let ns = crate::pid_ns::ns_of(INIT).ok_or("init has no namespace")?;
            ns.reboot
                .store(SIGHUP as u32, core::sync::atomic::Ordering::Release);
            crate::task::mark_zombie(INIT);
            __test_orphanize_children_of(INIT);
            crate::handlers::zap_pid_ns_processes(init, INIT);
            if __test_parent_link(leaf).is_some() {
                return Err("an orphan left its namespace when init exited");
            }
            for task in [MID, LEAF] {
                if signal_pending_of(task) & sig_bit(SIGKILL) == 0 {
                    return Err("a process outlives the init of its namespace");
                }
            }
            if !late.is_closed() {
                return Err("a fork did not notice that the namespace ended");
            }
            late.rollback();
            if prepare_clone(MID, &[], false, None).err() != Some(ENOMEM) {
                return Err("a fork into the namespace of a dead init did not fail");
            }
            on_child_exit(init, INIT);
            let mut status = 0i32;
            let reaped = call(
                Syscall::Wait4.raw(),
                a2(init, &mut status as *mut i32 as u64, 0),
            );
            if reaped != Some(init as i64) || status != SIGHUP {
                return Err("init did not die of the signal that stands for a restart");
            }
            Ok(())
        })();
        for task in [LEAF, MID, INIT] {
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
kernel_test_in!("syscall_abi", smoke_abi_orphan_stays_in_its_pid_namespace);
