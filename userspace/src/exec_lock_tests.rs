// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who waits for an exec, and for whom an exec waits. Nothing here has a stack
//! to sleep on, so a wait ends at once as after a signal: with the errno of a
//! killed task, or, where the call is to be restarted, with no result.

use super::*;
use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, GROUP_PID, LEADER_TASK, OTHER_PID, OTHER_TASK, SIB_TASK, SIB_TID,
};
use crate::ptrace::{is_task_traced, PTRACE_ATTACH, PTRACE_SEIZE, PTRACE_TRACEME};
use narf_filesystem::procfs::ProcTaskOps as _;
use narf_filesystem::FsError;

/// What [`call`] says of a call that set no result.
const RESTARTED: Option<i64> = Some(0xDEAD);

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn guard(task: u64) -> Result<CredGuard, &'static str> {
    CredGuard::lock_interruptible(task).map_err(|_| "the credential guard is held")
}

fn ptrace(request: u64, pid: u64) -> Option<i64> {
    call(Syscall::Ptrace.raw(), a3(request, pid, 0, 0))
}

/// One holder of the credential guard for all threads of a process, and none
/// for other processes. The update lock has one holder, or several who share
/// it; one who gave up waiting for it is not waited for.
fn smoke_exec_locks_exclude() -> TestResult {
    with_groups(|| {
        let exec = guard(SIB_TASK)?;
        check(
            CredGuard::lock_killable(LEADER_TASK).is_err(),
            "two threads of a process hold the credential guard",
        )?;
        drop(guard(OTHER_TASK)?);

        let first = UpdateGuard::share(LEADER_TASK).map_err(|_| "could not share")?;
        let second = UpdateGuard::share(SIB_TASK).map_err(|_| "could not share twice")?;
        check(
            exec.start_update().is_err(),
            "an update began while others looked",
        )?;
        drop(first);
        check(
            exec.start_update().is_err(),
            "an update began while another one looked",
        )?;
        drop(UpdateGuard::share(LEADER_TASK).map_err(|_| "an update given up is waited for")?);
        drop(second);

        let update = exec.start_update().map_err(|_| "could not update")?;
        check(
            UpdateGuard::share(LEADER_TASK).is_err(),
            "somebody looked during an update",
        )?;
        drop(UpdateGuard::share(OTHER_TASK).map_err(|_| "an update stops other processes")?);
        drop(update);
        drop(UpdateGuard::share(LEADER_TASK).map_err(|_| "an update did not end")?);
        // Another task may release what the exec took.
        set_task(LEADER_TASK);
        drop(exec);
        guard(LEADER_TASK).map(drop)
    })
}
kernel_test_in!("syscall_abi", smoke_exec_locks_exclude);

/// A thread gets no tracer while a thread of its process is in an exec, and
/// can have one afterwards. What needs no look at the credential is refused
/// without a wait.
fn smoke_exec_keeps_tracers_out() -> TestResult {
    with_groups(|| {
        crate::ptrace::ptrace_init();
        let result = (|| {
            let exec = guard(SIB_TASK)?;
            for pid in [GROUP_PID, SIB_TID] {
                for request in [PTRACE_SEIZE, PTRACE_ATTACH] {
                    check(
                        ptrace(request, pid) == RESTARTED && !is_task_traced(pid),
                        "a tracer attached in the middle of an exec",
                    )?;
                }
            }
            check(
                ptrace(PTRACE_SEIZE, OTHER_PID) == Some(0),
                "the exec of one process keeps the tracer of another out",
            )?;
            set_task(LEADER_TASK);
            check(
                ptrace(PTRACE_TRACEME, 0) == RESTARTED && !is_task_traced(GROUP_PID),
                "PTRACE_TRACEME went on during another thread's exec",
            )?;
            check(
                ptrace(PTRACE_SEIZE, SIB_TID) == Some(EPERM),
                "an attach to a thread of the own process is not EPERM",
            )?;
            set_task(FAKE_TASK);
            drop(exec);
            check(
                ptrace(PTRACE_SEIZE, SIB_TID) == Some(0) && is_task_traced(SIB_TID),
                "no tracer can attach after the exec",
            )?;
            // The attach is over: the thread can exec.
            guard(SIB_TASK).map(drop)
        })();
        set_task(FAKE_TASK);
        crate::ptrace::ptrace_init();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_exec_keeps_tracers_out);

/// An execve waits for an attach in progress before it works out a credential.
/// It leaves both locks free, whether it fails or gets to the new program.
fn smoke_execve_takes_and_releases_the_locks() -> TestResult {
    let image = crate::abi_execve_pagein_tests::build_exec_elf(1, 1, 1);
    let no_image = [b'x'; 128];
    with_memfs(
        "/exec-lock",
        "exec-lock",
        &[("prog", image.as_slice()), ("text", &no_image)],
        || {
            // The harness has no user task to enter a new image with, so an
            // exec that succeeds ends in -ENOSYS.
            for (path, end) in [
                (&b"/exec-lock/text\0"[..], ENOEXEC),
                (&b"/exec-lock/prog\0"[..], ENOSYS),
            ] {
                let exec = || call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0));
                let attach = guard(FAKE_TASK)?;
                check(
                    exec() == RESTARTED,
                    "an exec did not wait for the attach of a tracer",
                )?;
                drop(attach);
                check(exec() == Some(end), "wrong end of an exec")?;
                let attach = guard(FAKE_TASK)?;
                drop(
                    attach
                        .start_update()
                        .map_err(|_| "the update lock is held")?,
                );
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_execve_takes_and_releases_the_locks);

/// While an exec changes what the process is, nobody gets its memory, a
/// descriptor, an event or an address of it; before and after that they do, or
/// are told what they lack.
fn smoke_exec_update_keeps_accesses_out() -> TestResult {
    with_groups(|| {
        let mut byte = [0u8; 1];
        let iov = [byte.as_mut_ptr() as u64, 1u64];
        let pidfd = match call(Syscall::PidfdOpen.raw(), a1(OTHER_PID, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("pidfd_open failed"),
        };
        let attr = narf_linux_perf_uapi::PerfEventAttr {
            type_: narf_linux_perf_uapi::PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<narf_linux_perf_uapi::PerfEventAttr>() as u32,
            config: narf_linux_perf_uapi::PERF_COUNT_SW_TASK_CLOCK,
            ..Default::default()
        };
        let mut robust = [0u64; 2];
        let robust = robust.as_mut_ptr() as u64;
        // An address space and a descriptor 900 are not there.
        let vm = a5(OTHER_PID, iov.as_ptr() as u64, 1, iov.as_ptr() as u64, 1, 0);
        let calls = [
            (Syscall::ProcessVmReadv, vm, ESRCH),
            (Syscall::ProcessVmWritev, vm, ESRCH),
            (Syscall::PidfdGetfd, a2(pidfd, 900, 0), EBADF),
            (Syscall::GetRobustList, a2(OTHER_PID, robust, robust + 8), 0),
        ];
        let perf = || {
            call(
                Syscall::PerfEventOpen.raw(),
                a4(
                    &attr as *const _ as u64,
                    OTHER_PID,
                    -1i64 as u64,
                    -1i64 as u64,
                    0,
                ),
            )
        };
        let mem = || crate::handlers::proc_mem_open(OTHER_PID).err();
        let maps = |check| crate::proc_task::PROC_TASK_OPS.mm(OTHER_PID, check).err();

        // An exec that has not got that far keeps nobody waiting.
        let exec = guard(OTHER_TASK)?;
        for updating in [false, true, false] {
            let update = updating
                .then(|| exec.start_update())
                .transpose()
                .map_err(|_| "the update lock is held")?;
            for (number, args, end) in calls {
                check(
                    call(number.raw(), args) == Some(if updating { EINTR } else { end }),
                    "wrong end of an access to a process in an exec",
                )?;
            }
            let opened = perf();
            check(
                if updating {
                    opened == Some(EINTR)
                } else {
                    opened.is_some_and(|fd| fd >= 0)
                },
                "wrong end of perf_event_open on a process in an exec",
            )?;
            if let Some(fd) = opened.filter(|&fd| fd >= 0) {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            for error in [mem(), maps(true)] {
                check(
                    if updating {
                        matches!(error, Some(FsError::Interrupted))
                    } else {
                        matches!(error, Some(FsError::NoSuchProcess))
                    },
                    "wrong end of an open of a file on the memory of a process in an exec",
                )?;
            }
            check(
                matches!(maps(false), Some(FsError::NoSuchProcess)),
                "a look that checks no access waited for an exec",
            )?;
            drop(update);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_exec_update_keeps_accesses_out);

/// `SECCOMP_FILTER_FLAG_TSYNC` changes no thread in the middle of an exec. A
/// filter for the calling thread alone does not wait.
fn smoke_exec_keeps_seccomp_tsync_out() -> TestResult {
    // ret ALLOW
    let prog = [0x06 | (u64::from(crate::seccomp::SECCOMP_RET_ALLOW) << 32)];
    let result = with_groups(|| {
        let fprog = [1u64, prog.as_ptr() as u64];
        let filter = |flags: u64| {
            set_task(LEADER_TASK);
            let ret = call(Syscall::Seccomp.raw(), a2(1, flags, fprog.as_ptr() as u64));
            set_task(FAKE_TASK);
            ret
        };
        let exec = guard(SIB_TASK)?;
        check(
            filter(1) == Some(EINVAL) && crate::seccomp::mode_of(SIB_TASK) == 0,
            "TSYNC changed a thread in the middle of an exec",
        )?;
        check(filter(0) == Some(0), "a filter for one thread failed")?;
        drop(exec);
        check(
            filter(1) == Some(0) && crate::seccomp::mode_of(SIB_TASK) == 2,
            "TSYNC did not reach the other thread",
        )
    });
    for task in [LEADER_TASK, SIB_TASK] {
        crate::seccomp::release_task(task);
    }
    result
}
kernel_test_in!("syscall_abi", smoke_exec_keeps_seccomp_tsync_out);
