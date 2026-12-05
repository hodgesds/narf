// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Exercises the NARF filesystem contract and Linux fs/resctrl task-group ABI.
use super::*;
use crate::handlers;
use core::str;
use narf_kernel_test::TestResult;
use narf_scheduler::block_on_spin as run;

const OWNER: u64 = 0x7200_5101;
const THREAD: u64 = 0x7200_5102;
const CHILD: u64 = 0x7200_5103;
const LINUX_TID: u64 = 71002;
const CHILD_TID: u64 = 71003;

fn exercise(per_cpu: bool) -> Result<(), &'static str> {
    let hw = hardware::Hardware::fixture(per_cpu);
    let policy = Arc::new(Policy {
        root_before: hw.masks(0).map_err(|_| "fixture masks")?,
        hw,
        busy: AtomicBool::new(false),
        programmed: AtomicBool::new(false),
        groups: IrqSafeSpinLock::new(BTreeMap::new()),
    });
    let fs = nodes::Mount(policy.clone());
    let root = fs.root();
    handlers::__test_set_caps(OWNER, 0, 0);
    if !matches!(
        run(root.mkdir("restricted")),
        Err(FsError::OperationNotPermitted)
    ) {
        return Err("unprivileged mkdir");
    }
    handlers::__test_set_caps(OWNER, 1 << 21, 1 << 21);
    let dir = run(root.mkdir("work")).map_err(|_| "mkdir work")?;
    if !matches!(run(root.mkdir("extra")), Err(FsError::NoSpace)) {
        return Err("exhausted CLOSIDs");
    }
    let schemata = root
        .lookup_dir("work")
        .ok_or("lookup work")?
        .lookup("schemata")
        .ok_or("lookup schemata")?;
    run(schemata.write(0, b"L3:0=f;7=f0\n")).map_err(|_| "program both domains")?;
    let expected = if per_cpu {
        [0xf, 0xf0, 0xf, 0xf0]
    } else {
        [0xf, 0xf0, 0xff, 0xff]
    };
    if policy.hw.observed(1) != expected {
        return Err("wrong per-domain programming targets");
    }
    let mut bytes = [0; 128];
    let n = run(schemata.read(0, &mut bytes)).map_err(|_| "read schemata")?;
    if &bytes[..n] != b"L3:0=f;7=f0\n" {
        return Err("hardware readback");
    }
    policy.hw.fail_once(1, 0xc0);
    if run(schemata.write(0, b"L3:0=3;7=c0\n")).is_ok() || policy.hw.observed(1) != expected {
        return Err("partial hardware change visible after failed VFS write");
    }
    let tasks = dir.lookup("tasks").ok_or("tasks")?;
    run(tasks.write(0, b"71002\n")).map_err(|_| "assign visible tid")?;
    let child = handlers::with_test_task_id(
        || THREAD,
        || crate::task::Task::new_registered(CHILD, CHILD_TID),
    );
    handlers::__test_register_thread(CHILD_TID, CHILD, CHILD_TID);
    let assigned = crate::task::task_get(THREAD)
        .ok_or("assigned thread")?
        .cputime
        .cache_allocation
        .load(Ordering::Acquire);
    if assigned == 0 || child.cputime.cache_allocation.load(Ordering::Acquire) != assigned {
        return Err("fork inheritance");
    }
    run(tasks.write(0, b"71002,71003\n")).map_err(|_| "comma-separated TIDs")?;
    let n = run(tasks.read(0, &mut bytes)).map_err(|_| "read tasks")?;
    if &bytes[..n] != b"71002\n71003\n" {
        return Err("group tasks and inherited child");
    }
    crate::task::release_task(CHILD);
    let n = run(tasks.read(0, &mut bytes)).map_err(|_| "read after task exit")?;
    if &bytes[..n] != b"71002\n" {
        return Err("exited child still listed");
    }
    run(root.rmdir("work")).map_err(|_| "remove populated group")?;
    if cache::effective_class(assigned) != 0
        || policy.hw.observed(1) != [0xff; 4]
        || !matches!(run(schemata.read(0, &mut bytes)), Err(FsError::NotFound))
    {
        return Err("retirement or stale open file");
    }
    let next = run(root.mkdir("reused")).map_err(|_| "reuse retired class")?;
    let next_tasks = next.lookup("tasks").ok_or("new tasks")?;
    if run(next_tasks.read(0, &mut bytes)).map_err(|_| "read reused class")? != 0 {
        return Err("stale member joined reused class");
    }
    let root_tasks = root.lookup("tasks").ok_or("root tasks")?;
    let mut list = alloc::vec::Vec::new();
    loop {
        let n =
            run(root_tasks.read(list.len() as u64, &mut bytes)).map_err(|_| "root task list")?;
        if n == 0 {
            break;
        }
        list.extend_from_slice(&bytes[..n]);
    }
    if !str::from_utf8(&list)
        .map_err(|_| "root list utf8")?
        .lines()
        .any(|tid| tid == "71002")
    {
        return Err("member did not return to root");
    }
    run(next_tasks.write(0, b"71002")).map_err(|_| "assign reused group")?;
    let root_schemata = root.lookup("schemata").ok_or("root schemata")?;
    run(root_schemata.write(0, b"L3:0=f0")).map_err(|_| "program root")?;
    let after_unmount = policy.hw.observe_unmount();
    drop(fs);
    drop(policy);
    if after_unmount() != [[0xff; 2]; 4]
        || cache::active()
        || MOUNTED.load(Ordering::Acquire)
        || !matches!(run(next_tasks.read(0, &mut bytes)), Err(FsError::NoDevice))
    {
        return Err("unmount failed to return a populated policy to its original state");
    }
    Ok(())
}

fn smoke_resctrl_vfs() -> TestResult {
    let mut outcome = Ok(());
    for per_cpu in [false, true] {
        let Ok(lease) = Transaction::start(&MOUNTED) else {
            return TestResult::Skip("native resctrl is mounted");
        };
        // The normal Policy destructor releases this lease.
        core::mem::forget(lease);
        let _thread = crate::task::Task::new_registered(THREAD, LINUX_TID);
        handlers::__test_register_thread(LINUX_TID, THREAD, LINUX_TID);
        outcome = handlers::with_test_task_id(|| OWNER, || exercise(per_cpu));
        for id in [CHILD, THREAD] {
            crate::task::release_task(id);
            handlers::__test_forget_thread(id);
        }
        handlers::__test_set_caps(OWNER, 0, 0);
        if outcome.is_err() {
            break;
        }
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
narf_kernel_test::kernel_test_in!("userspace/resctrl", smoke_resctrl_vfs);
