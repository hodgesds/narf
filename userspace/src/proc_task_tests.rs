// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What [`crate::proc_task`] answers, through the files of `/proc/<pid>/` and
//! `/proc/<pid>/task/<tid>/`. The fixture is a process of two threads and an
//! unrelated process.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::abi_proc2_tests::{
    with_thread_group, TgView, TG_GROUP, TG_LEADER_TASK, TG_OTHER_PID, TG_OTHER_TASK,
    TG_THREAD_TASK,
};
use crate::abi_test_support::*;

const O_WRONLY: u64 = 1;
const EACCES_: i64 = -13;

/// [`with_thread_group`] with the hooks that the boot installs
/// (`cross_crate_init` in narf-frame).
fn with_threads(
    namespaced: bool,
    body: impl FnOnce(&TgView) -> Result<(), &'static str>,
) -> TestResult {
    use crate::handlers as h;
    use narf_filesystem::procfs;
    let _before = procfs::__TestTaskHooks::save();
    procfs::install_proc_ext_hooks(
        h::fd_path_of,
        h::rlimits_of,
        h::proc_environ_of,
        h::proc_auxv_of,
    );
    procfs::install_proc_write_hooks(
        h::proc_set_comm,
        h::proc_oom_adj_of,
        h::proc_set_oom_adj,
        h::proc_coredump_filter_of,
        h::proc_set_coredump_filter,
        h::proc_oom_score_of,
    );
    procfs::install_proc_mem_hook(h::proc_mem_open);
    procfs::install_thread_comm_hooks(h::proc_thread_comm, h::proc_set_thread_comm);
    procfs::set_thread_stat_hook(h::proc_thread_stat);
    procfs::set_thread_sched_snapshot_hook(h::proc_thread_sched_snapshot);
    procfs::set_sched_snapshot_hook(h::proc_sched_snapshot);
    procfs::set_personality_hook(h::personality_of_pid);
    procfs::install_mountinfo_hook(h::proc_ns_mountinfo);
    procfs::install_mountinfo_generation_hook(h::proc_ns_mountinfo_generation);
    #[cfg(feature = "container")]
    procfs::install_ns_proc_hooks(
        h::proc_ns_readlink,
        h::proc_ns_mountinfo,
        h::proc_ns_idmap_open,
        h::proc_ns_idmap_owners,
    );
    with_thread_group(namespaced, body)
}

/// The fixture's second thread, counted as clone counts one.
struct Counted;

impl Counted {
    fn new() -> Self {
        crate::handlers::thread_group_live_inc(TG_GROUP);
        Self
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        crate::handlers::thread_group_live_dec(TG_GROUP);
    }
}

fn unprivileged(task: u64, uid: u32) {
    crate::handlers::__test_set_fsids(task, uid, uid);
    crate::handlers::__test_set_caps(task, 0, 0);
}

fn open(path: &str, flags: u64) -> Result<u64, i64> {
    let path = alloc::format!("{path}\0");
    match call_open(path.as_ptr() as u64, flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        Some(error) => Err(error),
        None => Err(i64::MIN),
    }
}

/// The whole file, or the errno of the open or the read.
fn cat(path: &str) -> Result<String, i64> {
    let fd = open(path, 0)?;
    let mut text = Vec::new();
    let result = loop {
        let mut part = [0u8; 1024];
        match call(
            Syscall::Read.raw(),
            a2(fd, part.as_mut_ptr() as u64, part.len() as u64),
        ) {
            Some(0) => break Ok(()),
            Some(n) if n > 0 => text.extend_from_slice(&part[..n as usize]),
            error => break Err(error.unwrap_or(i64::MIN)),
        }
    };
    let _ = call(Syscall::Close.raw(), a0(fd));
    result.map(|()| String::from_utf8_lossy(&text).into_owned())
}

/// `echo -n text > path`: 0, or the errno of the open or the write.
fn echo(path: &str, text: &str) -> i64 {
    let fd = match open(path, O_WRONLY) {
        Ok(fd) => fd,
        Err(error) => return error,
    };
    let wrote = call(
        Syscall::Write.raw(),
        a2(fd, text.as_ptr() as u64, text.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd));
    match wrote {
        Some(n) if n == text.len() as i64 => 0,
        Some(n) if n < 0 => n,
        _ => i64::MIN,
    }
}

fn is(path: &str, want: &str) -> bool {
    cat(path).is_ok_and(|text| text == want)
}

/// The directories of the leader and of the second thread.
fn thread_dirs(view: &TgView) -> (String, String) {
    let tasks = alloc::format!("{}/{}/task", view.base, view.pid);
    (
        alloc::format!("{tasks}/{}", view.pid),
        alloc::format!("{tasks}/{}", view.tid),
    )
}

/// Every name in `tid_base_stuff` that NARF has opens in a thread's directory,
/// and says what the process's file says where the state is shared.
fn smoke_proc_task_thread_directory_has_linux_files() -> TestResult {
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let (_, thread) = thread_dirs(view);
        let process = alloc::format!("{}/{}", view.base, view.pid);
        for name in [
            "mountinfo",
            "mounts",
            "cgroup",
            "sched",
            "limits",
            "personality",
            "status",
            "stat",
            "statm",
            "maps",
            "smaps",
            "smaps_rollup",
            "numa_maps",
            "comm",
            "cmdline",
            "environ",
            "auxv",
            "wchan",
            "schedstat",
            "io",
            "oom_score",
            "oom_adj",
            "oom_score_adj",
            "loginuid",
            "sessionid",
            #[cfg(feature = "container")]
            "uid_map",
            #[cfg(feature = "container")]
            "gid_map",
            #[cfg(feature = "container")]
            "projid_map",
            #[cfg(feature = "container")]
            "setgroups",
            "children",
            "arch_status",
            "cpu_resctrl_groups",
            "ksm_stat",
            "ksm_merging_pages",
            "pagemap",
            "mem",
        ] {
            let path = alloc::format!("{thread}/{name}");
            let fd = open(&path, 0).map_err(|_| name)?;
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        for name in [
            "mountinfo",
            "mounts",
            "cgroup",
            "limits",
            "personality",
            #[cfg(feature = "container")]
            "uid_map",
        ] {
            let text = cat(&alloc::format!("{thread}/{name}")).map_err(|_| name)?;
            if text.is_empty() || !is(&alloc::format!("{process}/{name}"), &text) {
                return Err(name);
            }
        }
        // Only a process has these, and only a thread has `children`.
        for path in [
            alloc::format!("{thread}/mountstats"),
            alloc::format!("{thread}/coredump_filter"),
            alloc::format!("{thread}/timerslack_ns"),
            alloc::format!("{thread}/task"),
            alloc::format!("{process}/children"),
        ] {
            if open(&path, 0) != Err(ENOENT) {
                return Err("a file is in a directory that Linux has it not in");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_proc_task_thread_directory_has_linux_files
);

/// What the link `path` says, or the errno.
fn readlink(path: &str) -> Result<String, i64> {
    let path = alloc::format!("{path}\0");
    let mut text = [0u8; 256];
    match call_readlink(
        path.as_ptr() as u64,
        text.as_mut_ptr() as u64,
        text.len() as u64,
    ) {
        Some(n) if n >= 0 => Ok(String::from_utf8_lossy(&text[..n as usize]).into_owned()),
        error => Err(error.unwrap_or(i64::MIN)),
    }
}

/// `mounts_open_common`, `proc_root_link` and `proc_cwd_link`: a task that has
/// exited and is not reaped yet has no mount namespace and no `fs`. It is not
/// shown those of the initial namespace.
fn smoke_proc_task_exited_task_has_no_mounts() -> TestResult {
    use core::sync::atomic::Ordering;
    with_threads(false, |view| {
        narf_filesystem::procfs::install_proc_path_hooks(
            crate::handlers::proc_exe_path,
            crate::handlers::proc_cwd_path,
            crate::handlers::proc_root_path,
        );
        set_task(TG_LEADER_TASK);
        let process = alloc::format!("{}/{TG_OTHER_PID}", view.base);
        const LISTS: [&str; 3] = ["mountinfo", "mounts", "mountstats"];
        for name in LISTS {
            if !cat(&alloc::format!("{process}/{name}")).is_ok_and(|text| !text.is_empty()) {
                return Err("a live process shows no mounts");
            }
        }
        if readlink(&alloc::format!("{process}/root")).as_deref() != Ok("/") {
            return Err("a live process shows no root");
        }
        let task = crate::task::task_get(TG_OTHER_TASK).ok_or("fixture task")?;
        task.state
            .store(crate::task::TASK_ZOMBIE, Ordering::Release);
        for name in LISTS {
            if cat(&alloc::format!("{process}/{name}")) != Err(EINVAL) {
                return Err(name);
            }
        }
        for name in ["root", "cwd"] {
            if readlink(&alloc::format!("{process}/{name}")) != Err(ENOENT) {
                return Err(name);
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_exited_task_has_no_mounts);

/// The same through the reader's PID namespace.
#[cfg(feature = "container")]
fn smoke_proc_task_files_use_the_readers_numbers() -> TestResult {
    with_threads(true, |view| {
        let _counted = Counted::new();
        set_task(TG_THREAD_TASK);
        let (leader, thread) = thread_dirs(view);
        let sched = cat(&alloc::format!("{thread}/sched")).map_err(|_| "sched")?;
        if !sched
            .lines()
            .next()
            .is_some_and(|line| line.contains(&alloc::format!("({}, #threads: 2)", view.tid)))
        {
            return Err("sched names the thread as the reader does");
        }
        // A child is listed by its number there, and not at all without one.
        let inner = crate::pid_ns::ns_visible_inner(TG_THREAD_TASK, TG_OTHER_PID);
        crate::handlers::__test_inject_parent_of(TG_OTHER_PID, TG_LEADER_TASK);
        let children = cat(&alloc::format!("{leader}/children"));
        if inner.is_some() || children.as_deref() != Ok("") {
            return Err("a child outside of the reader's namespace is listed");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_proc_task_files_use_the_readers_numbers);

/// `get_children_pid`: what each thread created, in order.
fn smoke_proc_task_children_belong_to_the_thread() -> TestResult {
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let (leader, thread) = thread_dirs(view);
        let path = |dir: &str| alloc::format!("{dir}/children");
        if !is(&path(&leader), "") || !is(&path(&thread), "") {
            return Err("no children yet");
        }
        const SECOND: u64 = TG_OTHER_PID + 0x10;
        crate::handlers::__test_inject_parent_of(SECOND, TG_THREAD_TASK);
        crate::handlers::__test_inject_parent_of(TG_OTHER_PID, TG_THREAD_TASK);
        if !is(&path(&thread), &alloc::format!("{TG_OTHER_PID} {SECOND} ")) {
            return Err("the thread's children, each followed by a space");
        }
        if !is(&path(&leader), "") {
            return Err("the leader did not create them");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_children_belong_to_the_thread);

/// `__set_oom_adj`: anyone may raise the value of a process of theirs, and lower
/// it no further than what somebody with CAP_SYS_RESOURCE set last.
fn smoke_proc_task_oom_score_adj_rules() -> TestResult {
    with_threads(false, |view| {
        let process = alloc::format!("{}/{}", view.base, view.pid);
        let (_, thread) = thread_dirs(view);
        let adj = alloc::format!("{process}/oom_score_adj");
        let legacy = alloc::format!("{process}/oom_adj");
        set_task(TG_LEADER_TASK);
        if echo(&adj, "100") != 0 || !is(&alloc::format!("{thread}/oom_score_adj"), "100\n") {
            return Err("the threads of a process share its oom_score_adj");
        }
        if echo(&adj, "1001") != EINVAL || echo(&adj, "-1001") != EINVAL {
            return Err("out of range has to be EINVAL");
        }
        for task in [TG_LEADER_TASK, TG_THREAD_TASK] {
            unprivileged(task, 1000);
        }
        if echo(&adj, "300") != 0 || echo(&adj, "100") != 0 {
            return Err("up, and down to the privileged minimum, is free");
        }
        if echo(&adj, "99") != EACCES_ || !is(&adj, "100\n") {
            return Err("below the minimum needs CAP_SYS_RESOURCE");
        }
        // "-17 is OOM_DISABLE, 15 is the old maximum": 15 stands for 1000, and
        // the old file allows no way down at all.
        if echo(&legacy, "15") != 0 || !is(&adj, "1000\n") || !is(&legacy, "15\n") {
            return Err("oom_adj 15 is oom_score_adj 1000");
        }
        if echo(&legacy, "14") != EACCES_ {
            return Err("oom_adj may not go down without CAP_SYS_RESOURCE");
        }
        crate::handlers::__test_set_caps(TG_LEADER_TASK, 1 << 24, 1 << 24);
        if echo(&adj, "-1000") != 0 || !is(&alloc::format!("{process}/oom_score"), "0\n") {
            return Err("-1000 exempts the process, and its score is 0");
        }
        if !is(&legacy, "-17\n") {
            return Err("oom_adj shows OOM_DISABLE for -1000");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_oom_score_adj_rules);

/// `copy_signal`, and `process_shares_mm` in `__set_oom_adj`: a fork copies the
/// settings, and a process in the same mm gets what is written later too.
fn smoke_proc_task_settings_follow_fork_and_mm() -> TestResult {
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let dir = |pid: u64| alloc::format!("{}/{pid}", view.base);
        let (own, other) = (dir(view.pid), dir(TG_OTHER_PID));
        let adj = |dir: &str| alloc::format!("{dir}/oom_score_adj");
        let filter = |dir: &str| alloc::format!("{dir}/coredump_filter");
        if !is(&filter(&own), "00000033\n") {
            return Err("the default dump filter is 0x33");
        }
        if echo(&adj(&own), "250") != 0 || echo(&filter(&own), "0x7ff") != 0 {
            return Err("a write failed");
        }
        if !is(&filter(&own), "000001ff\n") {
            return Err("the filter has nine bits");
        }
        if !is(&adj(&other), "0\n") {
            return Err("another process got the value");
        }
        crate::proc_task::fork(TG_LEADER_TASK, TG_OTHER_TASK);
        if !is(&adj(&other), "250\n") || !is(&filter(&other), "000001ff\n") {
            return Err("a new process starts with its parent's settings");
        }
        if echo(&adj(&own), "0") != 0 || !is(&adj(&other), "250\n") {
            return Err("after the fork each has its own");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_settings_follow_fork_and_mm);

/// `audit_set_loginuid`: unset it is free, set it needs CAP_AUDIT_CONTROL, and
/// each login is a new session. Only the task itself may write.
fn smoke_proc_task_loginuid_and_sessionid() -> TestResult {
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let (leader, thread) = thread_dirs(view);
        let file = |dir: &str, name: &str| alloc::format!("{dir}/{name}");
        let login = file(&leader, "loginuid");
        let session = file(&leader, "sessionid");
        if !is(&login, "4294967295") || !is(&session, "4294967295") {
            return Err("nobody logged in yet");
        }
        unprivileged(TG_LEADER_TASK, 1000);
        if echo(&file(&thread, "loginuid"), "1000") != -1 {
            return Err("one thread wrote another's loginuid");
        }
        if echo(&login, "1000") != 0 || !is(&login, "1000") {
            return Err("the first login needs no privilege");
        }
        let first: u32 = cat(&session)
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or("no session number")?;
        if first == u32::MAX || !is(&file(&thread, "loginuid"), "4294967295") {
            return Err("the login belongs to the one task");
        }
        if echo(&login, "1001") != -1 || echo(&login, "4294967295") != -1 {
            return Err("to change it needs CAP_AUDIT_CONTROL");
        }
        // A child inherits both.
        crate::handlers::proc_identity_fork(TG_LEADER_TASK, TG_OTHER_TASK);
        let child = alloc::format!("{}/{TG_OTHER_PID}", view.base);
        if !is(&file(&child, "loginuid"), "1000")
            || !is(&file(&child, "sessionid"), &first.to_string())
        {
            return Err("a child stays in its parent's session");
        }
        crate::handlers::__test_set_caps(TG_LEADER_TASK, 1 << 30, 1 << 30);
        if echo(&login, "1001") != 0 || is(&session, &first.to_string()) {
            return Err("another login is another session");
        }
        if echo(&login, "4294967295") != 0 || !is(&session, "4294967295") {
            return Err("-1 logs out");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_loginuid_and_sessionid);

/// `comm_write`: "if (same_thread_group(current, p))", else EINVAL.
fn smoke_proc_task_comm_is_the_processs_own() -> TestResult {
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let (leader, thread) = thread_dirs(view);
        let comm = |dir: &str| alloc::format!("{dir}/comm");
        if echo(&comm(&thread), "a-name-that-is-too-long") != 0
            || !is(&comm(&thread), "a-name-that-is-\n")
        {
            return Err("a process names its threads, with 15 bytes");
        }
        if !is(&comm(&leader), "tgleader\n") {
            return Err("the leader's name changed with the thread's");
        }
        set_task(TG_OTHER_TASK);
        if echo(&comm(&thread), "taken") != EINVAL
            || echo(&alloc::format!("{}/{TG_GROUP}/comm", view.base), "taken") != EINVAL
        {
            return Err("a process named another one");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_comm_is_the_processs_own);

/// What `ptrace_may_access` guards stays closed to another user: EACCES at
/// open(2) for the mm's files, EPERM or EACCES at the read for the rest.
fn smoke_proc_task_private_files_need_access() -> TestResult {
    /// The address space of the leader, as others see it.
    struct Own(narf_scheduler::TaskId);
    impl Drop for Own {
        fn drop(&mut self) {
            narf_scheduler::exit_mm(self.0);
        }
    }
    with_threads(false, |view| {
        // SAFETY: paging is on, and nothing ever runs in it.
        let space = unsafe { narf_memory::AddressSpace::new_for_user() }
            .map_err(|_| "an address space for the leader")?;
        let own = Own(narf_scheduler::TaskId(TG_LEADER_TASK));
        narf_scheduler::__test_register_user_address_space(own.0, &alloc::sync::Arc::new(space));
        let (_, thread) = thread_dirs(view);
        unprivileged(TG_LEADER_TASK, 1000);
        unprivileged(TG_THREAD_TASK, 1000);
        unprivileged(TG_OTHER_TASK, 2000);
        set_task(TG_OTHER_TASK);
        for name in ["maps", "smaps", "smaps_rollup", "numa_maps"] {
            if cat(&alloc::format!("{thread}/{name}")) != Err(EACCES_) {
                return Err(name);
            }
        }
        for name in [
            "environ",
            "auxv",
            "pagemap",
            "syscall",
            "io",
            "stack",
            "personality",
        ] {
            if cat(&alloc::format!("{thread}/{name}")).is_ok() {
                return Err(name);
            }
        }
        for name in [
            "status",
            "stat",
            "statm",
            "sched",
            "mountinfo",
            "cgroup",
            "loginuid",
        ] {
            if cat(&alloc::format!("{thread}/{name}")).is_err() {
                return Err(name);
            }
        }
        // One of the process's own may, and so may CAP_SYS_PTRACE.
        set_task(TG_LEADER_TASK);
        if cat(&alloc::format!("{thread}/environ")).is_err() {
            return Err("a thread reads its process's environment");
        }
        set_task(TG_OTHER_TASK);
        crate::handlers::__test_set_fsids(TG_OTHER_TASK, 2000, 2000);
        const DAC_OVERRIDE: u64 = 1 << 1;
        const SYS_PTRACE: u64 = 1 << 19;
        // environ and syscall are 0400 files, so another user also needs a
        // capability that gets past the mode.
        for (caps, maps, environ) in [
            (DAC_OVERRIDE, false, false),
            (SYS_PTRACE, true, false),
            (DAC_OVERRIDE | SYS_PTRACE, true, true),
        ] {
            crate::handlers::__test_set_caps(TG_OTHER_TASK, caps, caps);
            for (name, readable) in [("maps", maps), ("environ", environ), ("syscall", environ)] {
                if cat(&alloc::format!("{thread}/{name}")).is_ok() != readable {
                    return Err("CAP_SYS_PTRACE is for the process, CAP_DAC_OVERRIDE for the mode");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_private_files_need_access);

/// `task_prio` and its parts: fields 18, 19, 40 and 41 of stat, and the end of
/// sched.
fn smoke_proc_task_priority_by_policy() -> TestResult {
    const SCHED_FIFO: u64 = 1;
    with_threads(false, |view| {
        set_task(TG_THREAD_TASK);
        let (_, thread) = thread_dirs(view);
        let shown = || -> Result<[i64; 4], &'static str> {
            let stat = cat(&alloc::format!("{thread}/stat")).map_err(|_| "stat")?;
            let fields: Vec<&str> = stat
                .rsplit(')')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            let field = |number: usize| -> Result<i64, &'static str> {
                fields
                    .get(number - 3)
                    .and_then(|text| text.parse().ok())
                    .ok_or("a field of stat is missing")
            };
            Ok([field(18)?, field(19)?, field(40)?, field(41)?])
        };
        if shown()? != [20, 0, 0, 0] {
            return Err("a normal task: priority 20, nice 0");
        }
        if call(Syscall::Setpriority.raw(), a2(0, 0, 5)) != Some(0) || shown()? != [25, 5, 0, 0] {
            return Err("nice 5 is priority 25");
        }
        let priority = 10i32;
        if call(
            Syscall::SchedSetScheduler.raw(),
            a2(0, SCHED_FIFO, &raw const priority as u64),
        ) != Some(0)
            || shown()? != [-11, 5, 10, 1]
        {
            return Err("SCHED_FIFO 10 is priority -11");
        }
        let sched = cat(&alloc::format!("{thread}/sched")).map_err(|_| "sched")?;
        let value = |name: &str| {
            sched
                .lines()
                .find(|line| line.split(':').next().map(str::trim) == Some(name))
                .and_then(|line| line.rsplit(':').next())
                .map(|text| String::from(text.trim()))
        };
        if value("policy").as_deref() != Some("1") || value("prio").as_deref() != Some("89") {
            return Err("sched shows p->prio, 99 - 10");
        }
        let own = crate::proc_task::priority_of(TG_LEADER_TASK);
        if (own.prio, own.nice, own.rt_priority, own.policy) != (120, 0, 0, 0) {
            return Err("one thread's policy is not the other's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_priority_by_policy);

/// `proc_projid_map_write`: no capability, from the namespace or its parent,
/// and once.
#[cfg(feature = "container")]
fn smoke_proc_task_projid_map() -> TestResult {
    use crate::namespaces::{IdMapEntry, IdMapWriteError, UserNamespace};
    with_threads(false, |view| {
        set_task(TG_LEADER_TASK);
        let map = alloc::format!("{}/{}/projid_map", view.base, view.pid);
        if !is(&map, "         0          0 4294967295\n") {
            return Err("the first namespace maps every project id to itself");
        }
        if echo(&map, "0 0 1") != -1 {
            return Err("the first namespace's map cannot be written");
        }
        let top = crate::namespaces::current_user_ns(TG_LEADER_TASK);
        let child = UserNamespace::new_child(top.clone(), 1000);
        let grandchild = UserNamespace::new_child(child.clone(), 1000);
        let entry = |inner_start, outer_start, count| {
            alloc::vec![IdMapEntry {
                inner_start,
                outer_start,
                count,
            }]
        };
        if child.write_projid_map(entry(0, 500, 10), &grandchild)
            != Err(IdMapWriteError::Permission)
        {
            return Err("a namespace below wrote the map");
        }
        if child.write_projid_map(entry(0, 500, 10), &top).is_err()
            || child.render_projid_map(&top) != "         0        500         10\n"
        {
            return Err("the parent writes the map");
        }
        if child.write_projid_map(entry(0, 600, 10), &child) != Err(IdMapWriteError::Permission) {
            return Err("a map is written once");
        }
        // Ids that the parent itself has no mapping for.
        if grandchild.write_projid_map(entry(0, 10, 1), &child) != Err(IdMapWriteError::Permission)
        {
            return Err("a map reached past its parent's");
        }
        if grandchild.write_projid_map(entry(0, 5, 2), &child).is_err()
            || grandchild.render_projid_map(&top) != "         0        505          2\n"
        {
            return Err("a map is shown as the reader numbers the ids");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_proc_task_projid_map);

/// `task_mem`, `task_sig` and `task_context_switch_counts` in status, for the
/// thread that the directory names.
fn smoke_proc_task_status_is_the_threads() -> TestResult {
    with_threads(false, |view| {
        let _counted = Counted::new();
        set_task(TG_LEADER_TASK);
        let (leader, thread) = thread_dirs(view);
        let value = |dir: &str, name: &str| -> Option<String> {
            cat(&alloc::format!("{dir}/status"))
                .ok()?
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(":\t"))
                .map(|text| String::from(text.trim()))
        };
        // SIGUSR1 to the thread, SIGUSR2 to the process, both blocked.
        crate::handlers::raise_signal_pending(TG_THREAD_TASK, 10);
        if value(&thread, "SigPnd").as_deref() != Some("0000000000000200")
            || value(&leader, "SigPnd").as_deref() != Some("0000000000000000")
        {
            return Err("SigPnd is the thread's own");
        }
        for (name, want) in [("Pid", view.tid), ("Tgid", view.pid), ("Threads", 2)] {
            if value(&thread, name) != Some(want.to_string()) {
                return Err(name);
            }
        }
        unprivileged(TG_THREAD_TASK, 1000);
        // Real, effective, saved, filesystem. `unprivileged` leaves the saved one.
        if value(&thread, "Uid").as_deref() != Some("1000\t1000\t0\t1000")
            || value(&leader, "Uid").as_deref() != Some("0\t0\t0\t0")
        {
            return Err("Uid lists the thread's four ids");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_status_is_the_threads);

/// `commit_creds`: a thread that takes another user or group makes the whole
/// process private to root and loses its own parent-death signal. One that gives
/// up rights, or enters a user namespace of its own, does not.
fn smoke_proc_task_new_ids_are_not_dumpable() -> TestResult {
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_GET_PDEATHSIG: u64 = 2;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const KEEP: u64 = u32::MAX as u64;
    const USER: u64 = 1000;
    let prctl = |option: u64, value: u64| call(Syscall::Prctl.raw(), a1(option, value));
    // Whether the process may be dumped, as its other thread sees it, and the
    // parent-death signal of the caller.
    let after = |change: &dyn Fn() -> Option<i64>| {
        set_task(TG_THREAD_TASK);
        let _ = prctl(PR_SET_DUMPABLE, 1);
        let _ = prctl(PR_SET_PDEATHSIG, 10);
        let changed = change();
        let mut signal = 0u32;
        let _ = prctl(PR_GET_PDEATHSIG, &raw mut signal as u64);
        set_task(TG_LEADER_TASK);
        (changed, prctl(PR_GET_DUMPABLE, 0), signal)
    };
    with_threads(false, |_| {
        let same = (Some(0), Some(1), 10);
        let lost = (Some(0), Some(0), 0);
        if after(&|| call(Syscall::Setresuid.raw(), a2(0, 0, 0))) != same {
            return Err("an unchanged user made the process private");
        }
        if after(&|| call(Syscall::Setresuid.raw(), a2(KEEP, KEEP, USER))) != same {
            return Err("the saved user alone does not matter");
        }
        if after(&|| call(Syscall::Setresgid.raw(), a2(KEEP, USER, KEEP))) != lost {
            return Err("a new effective group did not make the process private");
        }
        if after(&|| call(Syscall::Setfsuid.raw(), a0(USER))) != lost {
            return Err("a new file system user did not make the process private");
        }
        if after(&|| call(Syscall::SetUid.raw(), a0(USER))) != lost {
            return Err("a new user did not make the process private");
        }
        // Setting it again is the program's right.
        if prctl(PR_SET_DUMPABLE, 1) != Some(0) || prctl(PR_GET_DUMPABLE, 0) != Some(1) {
            return Err("PR_SET_DUMPABLE is refused afterwards");
        }
        // Only the process of the thread is concerned.
        set_task(TG_OTHER_TASK);
        if prctl(PR_GET_DUMPABLE, 0) != Some(1) {
            return Err("another process became private");
        }
        #[cfg(feature = "container")]
        {
            const CLONE_NEWUSER: u64 = 0x1000_0000;
            unprivileged(TG_OTHER_TASK, 1000);
            let _ = prctl(PR_SET_PDEATHSIG, 10);
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0)
                || prctl(PR_GET_DUMPABLE, 0) != Some(1)
            {
                return Err("a user namespace of its own made the process private");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_proc_task_new_ids_are_not_dumpable);
