// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what `clone3(2)` makes starts with the CPUs
//! and the memory nodes of its cgroup (`cpuset_fork`).

use alloc::string::ToString;
use core::ffi::CStr;

use narf_filesystem::cgroupfs::{
    attach_by_path, attach_to_root, task_exited, task_released, thread_exited,
};
use narf_scheduler::{CpuId, CpuSet, TaskId};

use crate::abi_test_support::*;
use crate::fd::{O_RDONLY, O_WRONLY};
use crate::handlers::linux_id_to_task_raw;

const CONTROL: &CStr = c"/sys/fs/cgroup/cgroup.subtree_control";
const DIR: &CStr = c"/sys/fs/cgroup/t_cpuset_clone";
const CPUS: &CStr = c"/sys/fs/cgroup/t_cpuset_clone/cpuset.cpus";
const MEMS: &CStr = c"/sys/fs/cgroup/t_cpuset_clone/cpuset.mems";

const SIGCHLD: u64 = 17;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
/// CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD.
const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000;

fn write(path: &CStr, text: &str) -> bool {
    let Some(fd) = call_open(path.as_ptr() as u64, u64::from(O_WRONLY)).filter(|fd| *fd >= 0)
    else {
        return false;
    };
    let wrote = call(
        Syscall::Write.raw(),
        a2(fd as u64, text.as_ptr() as u64, text.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    wrote.is_some_and(|n| n > 0)
}

/// `clone3` with `flags`, and into the cgroup open at `cgroup`: the Linux id of
/// the child and its task.
fn clone3(flags: u64, cgroup: u64) -> Result<(u64, u64), &'static str> {
    let mut args = [0u64; 11];
    args[0] = flags;
    if flags & THREAD == THREAD {
        args[5] = 0x7fff_fff0_0000;
        args[6] = 0x1_0000;
    } else {
        args[4] = SIGCHLD;
    }
    args[10] = cgroup;
    let size = core::mem::size_of_val(&args) as u64;
    let id = call(Syscall::Clone3.raw(), a1(args.as_ptr() as u64, size))
        .filter(|id| *id > 0)
        .ok_or("clone3 failed")? as u64;
    let task = linux_id_to_task_raw(id).ok_or("a new task has no entry")?;
    Ok((id, task))
}

/// Forget what [`clone3`] made. It has not run: it may run on the test's own CPU
/// only.
fn forget(id: u64, task: u64) {
    thread_exited(id);
    task_exited(id);
    task_released(id);
    narf_scheduler::clear_task_mems_allowed(task);
    crate::fd::detach(task);
    crate::handlers::__test_fs_release(task);
    #[cfg(feature = "container")]
    crate::namespaces::release_task(task);
    crate::handlers::__test_forget_thread(task);
    let _ = crate::task::release_task(task);
}

fn smoke_abi_cgroup_cpuset_holds_what_clone_makes() -> TestResult {
    let Some(node) = narf_memory::memory_blocks()
        .iter()
        .find(|block| block.online && block.node < 64)
        .map(|block| block.node)
    else {
        return TestResult::Skip("no memory block is registered");
    };
    let here = CpuId(narf_lib::percpu::current_cpu() as u32);
    let one = CpuSet::single(here);
    let mut built_in = true;
    let body = || -> Result<(), &'static str> {
        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        crate::handlers::__test_thread_group_live_reset();
        if !write(CONTROL, "+cpuset") {
            built_in = false;
            return Ok(());
        }
        let _ = call_rmdir(DIR.as_ptr() as u64);
        let held = |task: u64| {
            narf_scheduler::task_affinity(TaskId(task)) == Some(one)
                && narf_scheduler::task_mems_allowed(task) == 1 << node
        };
        let outcome = (|| {
            if call_mkdir(DIR.as_ptr() as u64, 0o755) != Some(0)
                || !write(CPUS, &here.0.to_string())
                || !write(MEMS, &node.to_string())
            {
                return Err("setting up the cpuset failed");
            }
            attach_by_path("/t_cpuset_clone", FAKE_TASK)
                .map_err(|_| "attaching the harness task failed")?;
            let (id, task) = clone3(THREAD, 0)?;
            let at_start = held(task);
            forget(id, task);
            if !at_start {
                return Err("a new thread is outside the cpuset of its process");
            }
            // Its placement comes before it has a task that can be reached.
            attach_to_root(FAKE_TASK);
            let dir = call_open(DIR.as_ptr() as u64, u64::from(O_RDONLY))
                .filter(|fd| *fd >= 0)
                .ok_or("opening the cgroup failed")? as u64;
            let into = clone3(CLONE_INTO_CGROUP, dir);
            let _ = call(Syscall::Close.raw(), a0(dir));
            let (id, task) = into?;
            let at_start = held(task);
            forget(id, task);
            if !at_start {
                return Err("a child cloned into a cgroup is outside its cpuset");
            }
            Ok(())
        })();
        narf_scheduler::__reset_queues_for_test();
        crate::handlers::__test_thread_group_live_reset();
        task_exited(FAKE_TASK);
        task_released(FAKE_TASK);
        narf_scheduler::clear_task_mems_allowed(FAKE_TASK);
        let _ = call_rmdir(DIR.as_ptr() as u64);
        let _ = write(CONTROL, "-cpuset");
        outcome
    };
    // A scheduler test may have taken the hook out.
    narf_scheduler::install_cgroup_affinity_hook(narf_scheduler::apply_affinity);
    let result =
        narf_scheduler::cgroup::with_process_task_resolver_for_test(linux_id_to_task_raw, || {
            with_setup(body)
        });
    if built_in {
        result
    } else {
        TestResult::Skip("the cpuset controller is not built in")
    }
}
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_cpuset_holds_what_clone_makes
);
