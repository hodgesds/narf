// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `perf_event_open` with `PERF_FLAG_PID_CGROUP`: a CPU event that counts
//! only while a task of the cgroup (or of one below it) runs on that CPU
//! (`perf_cgroup_connect`, `perf_cgroup_match`).

use super::*;
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_CGROUP, PERF_ATTR_FLAG_DISABLED, PERF_ATTR_FLAG_SAMPLE_ID_ALL,
    PERF_FLAG_PID_CGROUP, PERF_RECORD_CGROUP, PERF_SAMPLE_CGROUP, PERF_SAMPLE_TID,
};

const PARENT: &[u8] = b"/sys/fs/cgroup/t_perfcg\0";
const CHILD: &[u8] = b"/sys/fs/cgroup/t_perfcg/c\0";
const ROOT: &[u8] = b"/sys/fs/cgroup\0";

fn open_path(path: &[u8]) -> Result<i64, &'static str> {
    match call_open(path.as_ptr() as u64, crate::fd::O_RDONLY as u64) {
        Some(fd) if fd >= 0 => Ok(fd),
        _ => Err("opening a directory failed"),
    }
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn perf_open(attr: &PerfEventAttr, pid: i64, cpu: i64, group: i64, flags: u64) -> Option<i64> {
    call(
        Syscall::PerfEventOpen.raw(),
        SyscallArgs {
            arg0: attr as *const _ as u64,
            arg1: pid as u64,
            arg2: cpu as u64,
            arg3: group as u64,
            arg4: flags,
            ..SyscallArgs::default()
        },
    )
}

fn sw_attr(config: u64) -> PerfEventAttr {
    PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        flags: PERF_ATTR_FLAG_DISABLED,
        ..PerfEventAttr::default()
    }
}

fn read_count(fd: i64) -> Result<u64, &'static str> {
    let mut buf = [0u64; 1];
    match call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, 8),
    ) {
        Some(8) => Ok(buf[0]),
        _ => Err("perf event read did not return one u64 count"),
    }
}

/// The count, `time_enabled` and `time_running` of an event opened with both
/// times in its `read_format`.
fn read_times(fd: i64) -> Result<[u64; 3], &'static str> {
    let mut buf = [0u64; 3];
    match call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, 24),
    ) {
        Some(24) => Ok(buf),
        _ => Err("perf event read did not return count and times"),
    }
}

/// Let `ns` pass on the clock of the events.
fn spin_ns(ns: u64) {
    let start = narf_time::local_clock();
    while narf_time::local_clock().saturating_sub(start) < ns {
        core::hint::spin_loop();
    }
}

fn enable(fd: i64) -> Result<(), &'static str> {
    if call(
        Syscall::Ioctl.raw(),
        a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
    ) != Some(0)
    {
        return Err("PERF_EVENT_IOC_ENABLE failed");
    }
    Ok(())
}

/// Make the two test cgroups, run `body` with the parent's fd, then put the
/// test task back in the root and remove them.
fn with_cgroups(body: impl FnOnce(i64) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let _ = call_rmdir(CHILD.as_ptr() as u64);
        let _ = call_rmdir(PARENT.as_ptr() as u64);
        if call_mkdir(PARENT.as_ptr() as u64, 0o755) != Some(0)
            || call_mkdir(CHILD.as_ptr() as u64, 0o755) != Some(0)
        {
            return Err("mkdir of the test cgroups failed");
        }
        let cg = open_path(PARENT)?;
        let outcome = body(cg);
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        close(cg);
        let _ = call_rmdir(CHILD.as_ptr() as u64);
        let _ = call_rmdir(PARENT.as_ptr() as u64);
        outcome
    })
}

/// What `perf_cgroup_connect` and its callers accept and refuse.
fn smoke_perf_cgroup_event_open_rules() -> TestResult {
    with_cgroups(|cg| {
        let cpu = narf_lib::percpu::current_cpu() as i64;
        let attr = sw_attr(PERF_COUNT_SW_DUMMY);
        // "if ((flags & PERF_FLAG_PID_CGROUP) && (pid == -1 || cpu == -1))".
        if perf_open(&attr, cg, -1, -1, PERF_FLAG_PID_CGROUP) != Some(EINVAL) {
            return Err("a cgroup event on every CPU was not EINVAL");
        }
        // An fd that is not a cgroup2 directory, or no fd at all: EBADF.
        let not_cgroup = open_path(b"/\0")?;
        let refused = perf_open(&attr, not_cgroup, cpu, -1, PERF_FLAG_PID_CGROUP);
        close(not_cgroup);
        if refused != Some(EBADF) {
            return Err("a cgroup event on a directory outside cgroupfs was not EBADF");
        }
        if perf_open(&attr, 9999, cpu, -1, PERF_FLAG_PID_CGROUP) != Some(EBADF) {
            return Err("a cgroup event on a closed fd was not EBADF");
        }
        // css_tryget_online_from_dir: ENOENT once the cgroup is gone.
        let removed = open_path(CHILD)?;
        let _ = call_rmdir(CHILD.as_ptr() as u64);
        let refused = perf_open(&attr, removed, cpu, -1, PERF_FLAG_PID_CGROUP);
        close(removed);
        if refused != Some(ENOENT) {
            return Err("a cgroup event on a removed cgroup was not ENOENT");
        }

        let before = crate::perf_event::cgroup_event_count_for_test();
        let leader = perf_open(&attr, cg, cpu, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup event did not open")?;
        if crate::perf_event::cgroup_event_count_for_test() != before + 1 {
            close(leader);
            return Err("an open cgroup event was not counted for the switch hook");
        }
        let outcome = (|| {
            // A member with a cgroup must be in the leader's
            // (`group_leader->cgrp != cgrp`). One without is an event of the
            // same CPU context, and joins.
            match perf_open(&attr, cg, cpu, leader, PERF_FLAG_PID_CGROUP) {
                Some(fd) if fd >= 0 => close(fd),
                _ => return Err("a member in the leader's cgroup was refused"),
            }
            let root = open_path(ROOT)?;
            let other = perf_open(&attr, root, cpu, leader, PERF_FLAG_PID_CGROUP);
            close(root);
            if other != Some(EINVAL) {
                return Err("a member in another cgroup was not EINVAL");
            }
            match perf_open(&attr, -1, cpu, leader, 0) {
                Some(fd) if fd >= 0 => close(fd),
                _ => return Err("a CPU event did not join a cgroup event's group"),
            }
            let cpu_leader = perf_open(&attr, -1, cpu, -1, 0)
                .filter(|fd| *fd >= 0)
                .ok_or("a CPU event did not open")?;
            let joined = perf_open(&attr, cg, cpu, cpu_leader, PERF_FLAG_PID_CGROUP);
            close(cpu_leader);
            if joined != Some(EINVAL) {
                return Err("a cgroup event joined a CPU event's group");
            }
            Ok(())
        })();
        close(leader);
        if crate::perf_event::cgroup_event_count_for_test() != before {
            return Err("a closed cgroup event stayed counted for the switch hook");
        }
        outcome
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_cgroup_event_open_rules);

/// A cgroup event counts a software event of a task only while the task is
/// in its cgroup or a cgroup below it; an event on the root counts every
/// task.
fn smoke_perf_cgroup_event_counts_members() -> TestResult {
    with_cgroups(|cg| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu();
        let attr = sw_attr(PERF_COUNT_SW_PAGE_FAULTS_MIN);
        let fd = perf_open(&attr, cg, cpu as i64, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup page-fault event did not open")?;
        let root = open_path(ROOT)?;
        let root_fd = perf_open(&attr, root, cpu as i64, -1, PERF_FLAG_PID_CGROUP);
        close(root);
        let Some(root_fd) = root_fd.filter(|fd| *fd >= 0) else {
            close(fd);
            return Err("a root cgroup event did not open");
        };
        let outcome = (|| {
            enable(fd)?;
            enable(root_fd)?;
            let drive = || {
                narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS_MIN);
            };
            // In the root: only the root's event counts.
            if crate::perf_event::event_tracks_task_for_test(fd as u32, FAKE_TASK) {
                return Err("a task in the root was in a child cgroup's event");
            }
            drive();
            if read_count(fd)? != 0 || read_count(root_fd)? != 1 {
                return Err("a root task's fault was not counted by the root event alone");
            }
            // In the cgroup.
            narf_filesystem::cgroupfs::attach_by_path("/t_perfcg", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")?;
            if !crate::perf_event::event_tracks_task_for_test(fd as u32, FAKE_TASK) {
                return Err("a member task was not in its cgroup's event");
            }
            drive();
            if read_count(fd)? != 1 || read_count(root_fd)? != 2 {
                return Err("a member's fault was not counted");
            }
            // Below it: still counted (`cgroup_is_descendant`).
            narf_filesystem::cgroupfs::attach_by_path("/t_perfcg/c", FAKE_TASK)
                .map_err(|_| "moving the test task into the child cgroup failed")?;
            drive();
            if read_count(fd)? != 2 || read_count(root_fd)? != 3 {
                return Err("a descendant's fault was not counted by the ancestor's event");
            }
            // Another task outside the cgroup never counts here.
            narf_lib::perf::note_sw_event(FAKE_TASK + 1, PERF_COUNT_SW_PAGE_FAULTS_MIN);
            if read_count(fd)? != 2 {
                return Err("a task outside the cgroup was counted");
            }
            // Out again.
            narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
            narf_filesystem::cgroupfs::task_released(FAKE_TASK);
            drive();
            if read_count(fd)? != 2 {
                return Err("a task that left the cgroup was still counted");
            }
            Ok(())
        })();
        close(fd);
        close(root_fd);
        outcome
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_cgroup_event_counts_members);

/// A cgroup `cpu-clock` counts the time its tasks run on its CPU: nothing
/// while the enabling task is outside the cgroup, and time once it is in. A
/// reset that a switch-out overlaps leaves it at 0.
fn smoke_perf_cgroup_event_clock_follows_members() -> TestResult {
    with_cgroups(|cg| {
        let cpu = narf_lib::percpu::current_cpu() as i64;
        let attr = PerfEventAttr {
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            ..sw_attr(PERF_COUNT_SW_CPU_CLOCK)
        };
        let spin = || spin_ns(2_000_000);

        // Enabled while the task is outside: no context, no time.
        let outside = perf_open(&attr, cg, cpu, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup cpu-clock event did not open")?;
        let outcome = (|| {
            enable(outside)?;
            spin();
            let [count, enabled, running] = read_times(outside)?;
            if count != 0 || enabled != 0 || running != 0 {
                return Err("a cgroup clock ran with no task of its cgroup");
            }
            Ok(())
        })();
        close(outside);
        outcome?;

        narf_filesystem::cgroupfs::attach_by_path("/t_perfcg/c", FAKE_TASK)
            .map_err(|_| "moving the test task into the child cgroup failed")?;
        let inside = perf_open(&attr, cg, cpu, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup cpu-clock event did not open")?;
        let outcome = (|| {
            if narf_lib::percpu::current_cpu() as i64 != cpu {
                return Ok(());
            }
            enable(inside)?;
            spin();
            let [count, enabled, running] = read_times(inside)?;
            if count == 0 || running == 0 || running > enabled {
                return Err("a cgroup clock did not count its member's time");
            }
            if count > running {
                return Err("a cgroup clock counted more than its running time");
            }

            // A switch-out reads the clock, a reset comes in, and only then
            // does the context leave: the running time ends before the reset.
            let switched_at = narf_time::local_clock();
            spin();
            if call(
                Syscall::Ioctl.raw(),
                a2(inside as u64, PERF_EVENT_IOC_RESET, 0),
            ) != Some(0)
            {
                return Err("PERF_EVENT_IOC_RESET failed");
            }
            if !crate::perf_event::cgroup_ctx_out_at_for_test(inside as u32, switched_at) {
                return Err("no task context held the cgroup clock");
            }
            if read_times(inside)?[0] != 0 {
                return Err("a cgroup clock wrapped below its reset");
            }
            if call(
                Syscall::Ioctl.raw(),
                a2(inside as u64, PERF_EVENT_IOC_DISABLE, 0),
            ) != Some(0)
            {
                return Err("PERF_EVENT_IOC_DISABLE failed");
            }
            if read_times(inside)?[0] != 0 {
                return Err("disabling a cgroup clock folded a wrapped count");
            }
            Ok(())
        })();
        close(inside);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_cgroup_event_clock_follows_members
);

/// An event of the CPU in the group of a cgroup event is on only with its
/// leader, but it is enabled all the time, as an event of its CPU is.
fn smoke_perf_cgroup_group_has_a_cpu_member() -> TestResult {
    with_cgroups(|cg| {
        let cpu = narf_lib::percpu::current_cpu() as i64;
        let attr = PerfEventAttr {
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            ..sw_attr(PERF_COUNT_SW_CPU_CLOCK)
        };
        let leader = perf_open(&attr, cg, cpu, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup cpu-clock event did not open")?;
        let Some(member) = perf_open(&attr, -1, cpu, leader, 0).filter(|fd| *fd >= 0) else {
            close(leader);
            return Err("a CPU event did not join a cgroup event's group");
        };
        let outcome = (|| {
            enable(leader)?;
            enable(member)?;
            spin_ns(1_000_000);
            // The test task is in the root, outside the cgroup.
            if read_times(leader)? != [0; 3] {
                return Err("a cgroup clock ran with no task of its cgroup");
            }
            let [count, enabled, running] = read_times(member)?;
            if count != 0 || running != 0 {
                return Err("a CPU member counted without its cgroup leader");
            }
            if enabled < 1_000_000 {
                return Err("a CPU member was not enabled with no task of the cgroup");
            }
            if call(
                Syscall::Ioctl.raw(),
                a2(member as u64, PERF_EVENT_IOC_DISABLE, 0),
            ) != Some(0)
            {
                return Err("PERF_EVENT_IOC_DISABLE failed");
            }
            let stopped = read_times(member)?[1];
            spin_ns(100_000);
            if read_times(member)?[1] != stopped {
                return Err("a disabled CPU member was still enabled");
            }
            Ok(())
        })();
        close(member);
        close(leader);
        outcome
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_cgroup_group_has_a_cpu_member);

/// Moving the running task to another cgroup switches the CPU's cgroup events
/// at once (`perf_cgroup_attach`), without a task switch.
fn smoke_perf_cgroup_move_switches_events() -> TestResult {
    /// Take this CPU's timer interrupt, which runs the mux timer, until `done`,
    /// for at most a second.
    fn interrupt_until(
        done: impl Fn() -> Result<bool, &'static str>,
    ) -> Result<bool, &'static str> {
        let end = narf_time::monotonic_ns() + 1_000_000_000;
        loop {
            narf_time::hrtimer::hrtimer_interrupt();
            if done()? {
                return Ok(true);
            }
            if narf_time::monotonic_ns() > end {
                return Ok(false);
            }
        }
    }
    with_cgroups(|cg| {
        crate::perf_event::install_cgroup_hooks();
        let attach = |path: &str| {
            narf_filesystem::cgroupfs::attach_by_path(path, FAKE_TASK)
                .map_err(|_| "moving the test task failed")
        };
        attach("/")?;
        let cpu = narf_lib::percpu::current_cpu();
        let attr = PerfEventAttr {
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            ..sw_attr(PERF_COUNT_SW_CPU_CLOCK)
        };
        let fd = perf_open(&attr, cg, cpu as i64, -1, PERF_FLAG_PID_CGROUP)
            .filter(|fd| *fd >= 0)
            .ok_or("a cgroup cpu-clock event did not open")?;
        let moves = || -> Result<(), &'static str> {
            spin_ns(20_000);
            if read_times(fd)? != [0; 3] {
                return Err("a cgroup clock ran with no task of its cgroup");
            }
            attach("/t_perfcg/c")?;
            if !interrupt_until(|| Ok(read_times(fd)?[0] != 0))? {
                return Err("a cgroup event stayed off when a task moved in");
            }
            attach("/")?;
            let is_off = || -> Result<bool, &'static str> {
                let before = read_times(fd)?;
                spin_ns(20_000);
                Ok(read_times(fd)? == before)
            };
            if !interrupt_until(is_off)? {
                return Err("a cgroup event stayed on when its task moved out");
            }
            Ok(())
        };
        let outcome = enable(fd).and_then(|()| {
            // No task switch of the scheduler's own comes in between.
            narf_lib::sync::without_interrupts(|| {
                if narf_lib::percpu::current_cpu() != cpu {
                    return Ok(());
                }
                crate::perf_event::on_task_switch(FAKE_TASK, true);
                let outcome = moves();
                crate::perf_event::on_task_switch(FAKE_TASK, false);
                outcome
            })
        });
        close(fd);
        outcome
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_cgroup_move_switches_events);

/// #4100: `PERF_SAMPLE_CGROUP` is accepted and renders the sampled
/// task's cgroup id (captured at sample time) after the IP field.
fn smoke_perf_sample_cgroup_renders_task_cgroup() -> TestResult {
    with_cgroups(|_cg| {
        narf_filesystem::cgroupfs::attach_by_path("/t_perfcg/c", FAKE_TASK)
            .map_err(|_| "moving the test task into the child cgroup failed")?;
        let want = narf_filesystem::cgroupfs::cgroup_by_path("/t_perfcg/c")
            .map(|cg| cg.cgroup_id())
            .ok_or("child cgroup vanished")?;
        let attr = PerfEventAttr {
            sample_type: 1 | PERF_SAMPLE_CGROUP, // PERF_SAMPLE_IP | CGROUP
            ..sw_attr(PERF_COUNT_SW_DUMMY)
        };
        let cpu = narf_lib::percpu::current_cpu() as i64;
        let fd = perf_open(&attr, 0, cpu, -1, 0)
            .filter(|fd| *fd >= 0)
            .ok_or("PERF_SAMPLE_CGROUP event did not open")?;
        let outcome = (|| {
            let ops = crate::fd::with_table(FAKE_TASK, |t| {
                t.get(fd as u32).map(|entry| entry.ops.clone())
            })
            .flatten()
            .ok_or("perf fd absent from the fd table")?;
            let ring = ops
                .mmap_backing(0, 3 * 4096)
                .map_err(|_| "perf sample mmap failed")?;
            let frames = ring.frames.clone();
            enable(fd)?;
            if !crate::perf_event::sample_fd_for_test(fd as u32, FAKE_TASK, 0x1234) {
                return Err("sample_fd_for_test did not sample");
            }
            // SAFETY: ops owns the metadata frame; data_head at +1024.
            let data_head = unsafe {
                core::ptr::read_volatile(
                    narf_memory::PhysAddr::new(frames[0] + 1024).kernel_ptr::<u64>(),
                )
            };
            if data_head != 24 {
                return Err("PERF_SAMPLE_CGROUP record has the wrong wire size");
            }
            // SAFETY: the record starts at data page 0.
            let record = unsafe {
                core::slice::from_raw_parts(
                    narf_memory::PhysAddr::new(frames[1]).kernel_ptr::<u8>(),
                    24,
                )
            };
            if u32::from_ne_bytes(record[0..4].try_into().unwrap()) != 9
                || u64::from_ne_bytes(record[8..16].try_into().unwrap()) != 0x1234
                || u64::from_ne_bytes(record[16..24].try_into().unwrap()) != want
            {
                return Err("PERF_SAMPLE_CGROUP did not render the task's cgroup id");
            }
            Ok(())
        })();
        close(fd);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_sample_cgroup_renders_task_cgroup
);

fn write_file(path: &[u8], text: &[u8]) -> Result<(), &'static str> {
    let fd = call_open(path.as_ptr() as u64, crate::fd::O_WRONLY as u64)
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file for writing failed")?;
    let written = call(
        Syscall::Write.raw(),
        a2(fd as u64, text.as_ptr() as u64, text.len() as u64),
    );
    close(fd);
    if written != Some(text.len() as i64) {
        return Err("writing a cgroup file failed");
    }
    Ok(())
}

fn read_number(path: &[u8]) -> Result<u64, &'static str> {
    // The CPUs keep some of what a cgroup is charged for the next charge.
    narf_memory::kmem::__drain_for_test();
    let fd = call_open(path.as_ptr() as u64, crate::fd::O_RDONLY as u64)
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file failed")?;
    let mut buf = [0u8; 32];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    close(fd);
    let len = read.filter(|len| *len > 0).ok_or("reading failed")? as usize;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or("a cgroup file did not hold a number")
}

/// An event is charged to the memory cgroup of the task that opens it for as
/// long as it exists: `memory.max` refuses one with ENOMEM, and the bytes go
/// back to that cgroup whoever closes the last descriptor.
fn smoke_perf_event_memory_is_charged_to_its_opener() -> TestResult {
    const CONTROL: &[u8] = b"/sys/fs/cgroup/cgroup.subtree_control\0";
    const CURRENT: &[u8] = b"/sys/fs/cgroup/t_perfcg/memory.current\0";
    const MAX: &[u8] = b"/sys/fs/cgroup/t_perfcg/memory.max\0";

    let mut built_in = true;
    let result = with_cgroups(|_cg| {
        if write_file(CONTROL, b"+memory").is_err() {
            built_in = false;
            return Ok(());
        }
        let outcome = (|| {
            narf_filesystem::cgroupfs::attach_by_path("/t_perfcg", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")?;
            let attr = sw_attr(PERF_COUNT_SW_CPU_CLOCK);
            let open = || {
                narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
                let fd = perf_open(&attr, 0, -1, -1, 0);
                narf_memory::install_cgroup_pid_provider(|| None);
                fd.unwrap_or(i64::MIN)
            };
            let before = read_number(CURRENT)?;
            let fd = open();
            if fd < 0 {
                return Err("an event did not open below memory.max");
            }
            let held = read_number(CURRENT);
            // No task of the cgroup closes it.
            close(fd);
            if held? <= before {
                return Err("an open event was not charged to its opener's cgroup");
            }
            if read_number(CURRENT)? != before {
                return Err("a closed event did not return its charge to the cgroup");
            }
            write_file(MAX, b"0")?;
            let refused = open();
            write_file(MAX, b"max")?;
            if refused != ENOMEM {
                return Err("an event past memory.max was not ENOMEM");
            }
            if read_number(CURRENT)? != before {
                return Err("a refused event left a charge behind");
            }
            Ok(())
        })();
        narf_scheduler::install_memory_pid_provider();
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let _ = write_file(CONTROL, b"-memory");
        outcome
    });
    if built_in {
        result
    } else {
        TestResult::Skip("the memory controller is not built in")
    }
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_event_memory_is_charged_to_its_opener
);

/// The id a sample takes is a copy in the task, which its overflow handler
/// reads without a lock. Every move of the task renews it.
fn smoke_perf_task_cgroup_id_follows_moves() -> TestResult {
    with_cgroups(|_cg| {
        crate::perf_event::install_cgroup_hooks();
        let copy = || crate::task::cgroup_id_for_test(FAKE_TASK);
        let id = |path: &str| {
            narf_filesystem::cgroupfs::cgroup_by_path(path)
                .map(|cg| cg.cgroup_id())
                .ok_or("a test cgroup vanished")
        };
        for (path, cgroup) in [
            ("/t_perfcg", id("/t_perfcg")?),
            ("/t_perfcg/c", id("/t_perfcg/c")?),
            ("/", id("/")?),
        ] {
            narf_filesystem::cgroupfs::attach_by_path(path, FAKE_TASK)
                .map_err(|_| "moving the test task failed")?;
            if copy() != Some(cgroup) {
                return Err("a task's copy of its cgroup id did not follow a move");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_task_cgroup_id_follows_moves);

/// An event with `attr.cgroup` gets a `PERF_RECORD_CGROUP` with the id and the
/// path of every new cgroup, and nothing when it did not ask
/// (`perf_event_cgroup_output`). `name_to_handle_at` gives the same id for the
/// directory, which is how perf finds the cgroups that were there before.
fn smoke_perf_cgroup_record_for_a_new_cgroup() -> TestResult {
    const NEW: &[u8] = b"/sys/fs/cgroup/t_perfcg/newcgroup\0";
    const NEW_PATH: &[u8] = b"/t_perfcg/newcgroup\0";
    const HANDLE_BYTES: u32 = 8;
    let handle_of = |path: &[u8]| -> Result<u64, &'static str> {
        const AT_FDCWD: i64 = -100;
        // struct file_handle { handle_bytes, handle_type }, and 8 bytes of it.
        let mut handle = [u64::from(HANDLE_BYTES), 0];
        let mut mount_id = 0i32;
        let result = call(
            Syscall::NameToHandleAt.raw(),
            SyscallArgs {
                arg0: AT_FDCWD as u64,
                arg1: path.as_ptr() as u64,
                arg2: handle.as_mut_ptr() as u64,
                arg3: &mut mount_id as *mut i32 as u64,
                arg4: 0,
                ..SyscallArgs::default()
            },
        );
        if result != Some(0) || handle[0] as u32 != HANDLE_BYTES {
            return Err("name_to_handle_at on a cgroup directory failed");
        }
        Ok(handle[1])
    };
    with_cgroups(|_cg| {
        crate::perf_event::install_cgroup_hooks();
        let cpu = narf_lib::percpu::current_cpu() as i64;
        let open = |flags: u64| {
            let attr = PerfEventAttr {
                sample_type: PERF_SAMPLE_TID,
                flags: PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_SAMPLE_ID_ALL | flags,
                ..sw_attr(PERF_COUNT_SW_DUMMY)
            };
            perf_open(&attr, -1, cpu, -1, 0)
                .filter(|fd| *fd >= 0)
                .ok_or("a dummy event did not open")
        };
        let ring = |fd: i64| {
            crate::fd::with_table(FAKE_TASK, |t| {
                t.get(fd as u32).map(|entry| entry.ops.clone())
            })
            .flatten()
            .ok_or("perf fd absent from the fd table")?
            .mmap_backing(0, 2 * 4096)
            .map_err(|_| "perf mmap failed")
        };
        let asked = open(PERF_ATTR_FLAG_CGROUP)?;
        let other = match open(0) {
            Ok(fd) => fd,
            Err(why) => {
                close(asked);
                return Err(why);
            }
        };
        let outcome = (|| {
            let (asked_ring, other_ring) = (ring(asked)?, ring(other)?);
            enable(asked)?;
            enable(other)?;
            if narf_lib::percpu::current_cpu() as i64 != cpu {
                return Ok(());
            }
            if call_mkdir(NEW.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir of a cgroup failed");
            }
            let id = narf_filesystem::cgroupfs::cgroup_by_path("/t_perfcg/newcgroup")
                .map(|cg| cg.cgroup_id())
                .ok_or("the new cgroup vanished")?;
            let word = |phys: u64, offset: u64| {
                let word = narf_memory::PhysAddr::new(phys + offset).kernel_ptr::<u64>();
                // SAFETY: the rings hold their pages, and `offset` is aligned
                // and within the page at `phys`.
                unsafe { core::ptr::read_volatile(word) }
            };
            const DATA_HEAD: u64 = 1024;
            if word(other_ring.frames[0], DATA_HEAD) != 0 {
                return Err("an event without attr.cgroup got a record");
            }
            // The header, the id, the path in 24 bytes, and the pid and tid.
            let size = 8 + 8 + 24 + 8;
            let data = asked_ring.frames[1];
            let header = word(data, 0);
            if word(asked_ring.frames[0], DATA_HEAD) != size
                || header as u32 != PERF_RECORD_CGROUP
                || (header >> 32) as u16 != 0
                || header >> 48 != size
            {
                return Err("a new cgroup did not make one PERF_RECORD_CGROUP");
            }
            if word(data, 8) != id {
                return Err("PERF_RECORD_CGROUP has the wrong id");
            }
            for (index, byte) in NEW_PATH.iter().chain([0; 4].iter()).enumerate() {
                let at = 16 + index as u64;
                if (word(data, at & !7) >> (8 * (at & 7))) as u8 != *byte {
                    return Err("PERF_RECORD_CGROUP has the wrong path");
                }
            }
            if handle_of(NEW)? != id {
                return Err("name_to_handle_at gave a cgroup another id");
            }
            let root = narf_filesystem::cgroupfs::root_cgroup_id().ok_or("no root cgroup")?;
            if handle_of(b"/sys/fs/cgroup/\0")? != root {
                return Err("name_to_handle_at gave the root cgroup another id");
            }
            Ok(())
        })();
        close(asked);
        close(other);
        let _ = call_rmdir(NEW.as_ptr() as u64);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_cgroup_record_for_a_new_cgroup
);
