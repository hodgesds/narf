// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: who may signal whom
//! (`kernel/signal.c::check_kill_permission`).
//!
//! The caller is the leader of the first process of [`with_groups`], and the
//! target the second process there.

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, ABSENT, GROUP_PID, LEADER_TASK, OTHER_PID, OTHER_SIB_TASK, OTHER_SIB_TID,
    OTHER_TASK, SIB_TASK, SIB_TID,
};
use crate::handlers::{
    __test_orphanize_children_of, __test_parent_of_set_with_signal, __test_set_caps,
    __test_set_pgid, __test_set_sid, __test_signal_reset, clear_signal_pending, sig_bit,
    signal_pending_of, take_sigqueue_info, CAP_KILL,
};

const SIGUSR1: u32 = 10;
const SIGCONT: u32 = 18;
const INVALID: u32 = 65;

const USER: u32 = 1000;
const STRANGER: u32 = 2000;

/// Give `task` these real, effective and saved users, and no capability.
fn run_as(task: u64, uid: u32, euid: u32, suid: u32) {
    crate::cred::update(task, |cred| {
        cred.ids.uid = uid;
        cred.ids.euid = euid;
        cred.ids.suid = suid;
    });
    __test_set_caps(task, 0, 0);
}

fn all_ids(task: u64, uid: u32) {
    run_as(task, uid, uid, uid);
}

/// Let the caller be `USER` and its target `STRANGER`.
fn as_strangers() {
    set_task(LEADER_TASK);
    all_ids(LEADER_TASK, USER);
    all_ids(SIB_TASK, USER);
    all_ids(OTHER_TASK, STRANGER);
    all_ids(OTHER_SIB_TASK, STRANGER);
}

fn kill(pid: i64, signum: u32) -> Option<i64> {
    call(Syscall::Kill.raw(), a1(pid as u64, u64::from(signum)))
}

/// Whether the target has `signum` pending, which it has no longer then.
fn took(signum: u32) -> bool {
    let pending = signal_pending_of(OTHER_TASK) & sig_bit(signum) != 0;
    __test_signal_reset();
    pending
}

/// `kill_ok_by_cred`: the caller's effective or real user is the target's saved
/// or real one. Whom the target acts for does not count.
fn smoke_abi_kill_permission_by_user() -> TestResult {
    // The caller's real and effective user, the target's three, and whether the
    // caller may.
    let cases = [
        ((USER, USER), (USER, USER, USER), true),
        ((USER, USER), (STRANGER, STRANGER, STRANGER), false),
        // A set-user-ID program that its user started, before and after it took
        // on its real user for good.
        ((USER, USER), (USER, STRANGER, STRANGER), true),
        ((USER, USER), (STRANGER, STRANGER, USER), true),
        ((USER, USER), (STRANGER, USER, STRANGER), false),
        ((STRANGER, USER), (USER, USER, USER), true),
        ((USER, STRANGER), (USER, USER, USER), true),
        // Root is nothing special without the capability.
        ((0, 0), (USER, USER, USER), false),
        ((USER, USER), (0, 0, 0), false),
    ];
    with_groups(|| {
        set_task(LEADER_TASK);
        for ((uid, euid), (target_uid, target_euid, target_suid), allowed) in cases {
            run_as(LEADER_TASK, uid, euid, euid);
            run_as(OTHER_TASK, target_uid, target_euid, target_suid);
            let want = Some(if allowed { 0 } else { EPERM });
            if kill(OTHER_PID as i64, 0) != want {
                return Err("the null signal does not tell whether the caller may signal");
            }
            if kill(OTHER_PID as i64, SIGUSR1) != want {
                return Err("kill does not go by the users of the two processes");
            }
            if took(SIGUSR1) != allowed {
                return Err("the signal's delivery does not match what kill returned");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_by_user);

/// CAP_KILL alone is enough, and no other capability is.
fn smoke_abi_kill_permission_by_capability() -> TestResult {
    with_groups(|| {
        as_strangers();
        __test_set_caps(LEADER_TASK, !(1 << CAP_KILL), u64::MAX);
        if kill(OTHER_PID as i64, SIGUSR1) != Some(EPERM) || took(SIGUSR1) {
            return Err("a capability other than CAP_KILL let the caller signal");
        }
        __test_set_caps(LEADER_TASK, 1 << CAP_KILL, 1 << CAP_KILL);
        if kill(OTHER_PID as i64, SIGUSR1) != Some(0) || !took(SIGUSR1) {
            return Err("CAP_KILL did not let the caller signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_by_capability);

/// Threads of a process may always signal each other, though only one of them
/// changed its user.
fn smoke_abi_kill_permission_within_a_process() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        all_ids(LEADER_TASK, USER);
        all_ids(SIB_TASK, STRANGER);
        let args = a2(GROUP_PID, SIB_TID, u64::from(SIGUSR1));
        if call(Syscall::Tgkill.raw(), args) != Some(0) {
            return Err("a thread may not signal another of its process");
        }
        if kill(GROUP_PID as i64, 0) != Some(0) || kill(SIB_TID as i64, 0) != Some(0) {
            return Err("a process may not signal itself");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_within_a_process);

/// SIGCONT goes to any process of the caller's session, and no other signal
/// does. The session is that of the process, whichever thread asks.
fn smoke_abi_kill_permission_sigcont_in_session() -> TestResult {
    with_groups(|| {
        as_strangers();
        __test_set_sid(LEADER_TASK, LEADER_TASK);
        __test_set_sid(OTHER_TASK, OTHER_TASK);
        if kill(OTHER_PID as i64, SIGCONT) != Some(EPERM) {
            return Err("SIGCONT reached a stranger in another session");
        }
        __test_set_sid(OTHER_TASK, LEADER_TASK);
        for caller in [LEADER_TASK, SIB_TASK] {
            set_task(caller);
            if kill(OTHER_PID as i64, SIGCONT) != Some(0) {
                return Err("SIGCONT did not reach a stranger in the same session");
            }
            if kill(OTHER_PID as i64, SIGUSR1) != Some(EPERM)
                || kill(OTHER_PID as i64, 0) != Some(EPERM)
            {
                return Err("the session let another signal than SIGCONT through");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_sigcont_in_session);

/// Every call that signals by number asks, and in the same order: ESRCH for no
/// target, EINVAL for no signal, then EPERM.
fn smoke_abi_kill_permission_in_every_call() -> TestResult {
    let mut info = [0u8; 128];
    info[8..12].copy_from_slice(&(-1i32).to_ne_bytes()); // SI_QUEUE
    let mut by = |how: usize, pid: u64, signum: u32| {
        info[0..4].copy_from_slice(&signum.to_ne_bytes());
        let (signum, info) = (u64::from(signum), info.as_ptr() as u64);
        match how {
            0 => call(Syscall::Kill.raw(), a1(pid, signum)),
            1 => call(Syscall::Tkill.raw(), a1(pid, signum)),
            2 => call(Syscall::Tgkill.raw(), a2(OTHER_PID, pid, signum)),
            3 => call(Syscall::RtSigqueueinfo.raw(), a2(pid, signum, info)),
            _ => call(
                Syscall::RtTgsigqueueinfo.raw(),
                a3(OTHER_PID, pid, signum, info),
            ),
        }
    };
    with_groups(|| {
        as_strangers();
        for how in 0..5 {
            if by(how, ABSENT, INVALID) != Some(ESRCH) {
                return Err("a missing target was not reported before the bad signal");
            }
            if by(how, OTHER_PID, INVALID) != Some(EINVAL) {
                return Err("a bad signal was not reported before the missing permission");
            }
            for signum in [0, SIGUSR1] {
                if by(how, OTHER_PID, signum) != Some(EPERM) {
                    return Err("a call signals a process that the caller may not signal");
                }
            }
            if took(SIGUSR1) {
                return Err("a refused signal was delivered");
            }
        }
        // The credentials are those of the thread that the number names.
        all_ids(OTHER_TASK, USER);
        for how in 0..5 {
            if by(how, OTHER_PID, SIGUSR1) != Some(0) || !took(SIGUSR1) {
                return Err("a call does not signal a process of the same user");
            }
            if by(how, OTHER_SIB_TID, 0) != Some(EPERM) {
                return Err("a thread with another user was signalled");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_in_every_call);

/// A pidfd is no permission by itself.
fn smoke_abi_kill_permission_pidfd() -> TestResult {
    with_groups(|| {
        as_strangers();
        let pidfd = match call(Syscall::PidfdOpen.raw(), a1(OTHER_PID, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("pidfd_open of another process failed"),
        };
        let send = |signum: u32| {
            call(
                Syscall::PidfdSendSignal.raw(),
                a3(pidfd, u64::from(signum), 0, 0),
            )
        };
        let refused = [send(INVALID), send(0), send(SIGUSR1)];
        let delivered = took(SIGUSR1);
        all_ids(OTHER_TASK, USER);
        let allowed = [send(0), send(SIGUSR1)];
        let _ = call(Syscall::Close.raw(), a0(pidfd));
        if refused != [Some(EINVAL), Some(EPERM), Some(EPERM)] || delivered {
            return Err("pidfd_send_signal signals a process that the caller may not signal");
        }
        if allowed != [Some(0); 2] || !took(SIGUSR1) {
            return Err("pidfd_send_signal does not signal a process of the same user");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_pidfd);

/// `__kill_pgrp_info`: 0 if one member could be signalled, and else the error.
fn smoke_abi_kill_permission_process_group() -> TestResult {
    const EMPTY: u64 = 0xF3F8;
    with_groups(|| {
        as_strangers();
        let group = -(GROUP_PID as i64);
        let others = -(OTHER_PID as i64);
        __test_set_pgid(OTHER_TASK, OTHER_TASK);
        if [0, SIGUSR1].map(|signum| kill(others, signum)) != [Some(EPERM); 2] {
            return Err("a group of only strangers was signalled");
        }
        if kill(others, INVALID) != Some(EINVAL) || kill(-(EMPTY as i64), 0) != Some(ESRCH) {
            return Err("a bad signal or a missing group is not reported as such");
        }
        // The caller is in the group too.
        __test_set_pgid(OTHER_TASK, LEADER_TASK);
        for target in [0, group] {
            if kill(target, SIGUSR1) != Some(0) {
                return Err("a group with one process that the caller may signal failed");
            }
            if signal_pending_of(LEADER_TASK) & sig_bit(SIGUSR1) == 0 {
                return Err("the process that may be signalled got nothing");
            }
            if took(SIGUSR1) {
                return Err("a stranger was signalled because it is in the group");
            }
        }
        all_ids(OTHER_TASK, USER);
        if kill(group, SIGUSR1) != Some(0) || !took(SIGUSR1) {
            return Err("a group of one user was not signalled");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_process_group);

/// `kill(-1)` passes over those that the caller may not signal, even if they are
/// all there are.
fn smoke_abi_kill_permission_everybody() -> TestResult {
    with_groups(|| {
        as_strangers();
        if kill(-1, SIGUSR1) != Some(0) {
            return Err("kill(-1) reports the processes that it may not signal");
        }
        if signal_pending_of(LEADER_TASK) & sig_bit(SIGUSR1) != 0 {
            return Err("kill(-1) signalled its caller");
        }
        if took(SIGUSR1) {
            return Err("kill(-1) signalled a stranger");
        }
        all_ids(OTHER_TASK, USER);
        if kill(-1, SIGUSR1) != Some(0) || !took(SIGUSR1) {
            return Err("kill(-1) did not signal a process of the same user");
        }
        if kill(-1, INVALID) != Some(EINVAL) {
            return Err("kill(-1) accepted a bad signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_everybody);

/// The parent-death signal is from the parent (`SEND_SIG_NOINFO`), so a child
/// that the parent may not signal does not get it.
fn smoke_abi_kill_permission_parent_death_signal() -> TestResult {
    const PR_SET_PDEATHSIG: u64 = 1;
    const SIGCHLD: u8 = 17;
    with_groups(|| {
        as_strangers();
        set_task(OTHER_TASK);
        let args = a1(PR_SET_PDEATHSIG, u64::from(SIGUSR1));
        if call(Syscall::Prctl.raw(), args) != Some(0) {
            return Err("PR_SET_PDEATHSIG failed");
        }
        // Another task than the parent does the work here.
        set_task(FAKE_TASK);
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGCHLD);
        __test_orphanize_children_of(LEADER_TASK);
        if took(SIGUSR1) {
            return Err("a parent signalled a child that it may not signal");
        }
        all_ids(OTHER_TASK, USER);
        __test_parent_of_set_with_signal(OTHER_PID, LEADER_TASK, SIGCHLD);
        __test_orphanize_children_of(LEADER_TASK);
        if signal_pending_of(OTHER_TASK) & sig_bit(SIGUSR1) == 0 {
            return Err("the parent-death signal did not arrive");
        }
        // `si_code` SI_USER, no value, and the pid of the parent.
        let info = take_sigqueue_info(crate::handlers::shared_pending_key(OTHER_TASK), SIGUSR1);
        clear_signal_pending(OTHER_TASK, SIGUSR1);
        __test_signal_reset();
        if info != Some((0, 0, GROUP_PID as u32)) {
            return Err("the parent-death signal does not name the parent");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_kill_permission_parent_death_signal);
