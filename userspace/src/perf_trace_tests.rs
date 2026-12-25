// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors

//! Tracepoint events from the hit to the count and the ring, on the test's own
//! task.

use super::{unobserved, Tp, MIGRATED_PID, NEXT_PID};
use crate::abi_test_support::*;
use alloc::vec::Vec;
use narf_lib::tracepoint::{self, format, syscalls, TaskInfo, STATE_INTERRUPTIBLE};
use narf_linux_perf_uapi::PerfEventAttr;

const ENABLE: u64 = 0x2400;
const SET_FILTER: u64 = 0x4008_2406;

/// Open the disabled event `id` on the test's task, sampling its records or not
/// at all.
fn open(id: u16, samples: bool, group: Option<u32>) -> Result<u32, &'static str> {
    let attr = PerfEventAttr {
        type_: 2, // PERF_TYPE_TRACEPOINT
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config: u64::from(id),
        sample_period_or_freq: u64::from(samples),
        sample_type: 1 | (1 << 10), // PERF_SAMPLE_IP | PERF_SAMPLE_RAW
        flags: u64::from(group.is_none()),
        ..PerfEventAttr::default()
    };
    let group = group.map_or(-1i32 as u64, u64::from);
    let args = a3(&attr as *const _ as u64, 0, -1i32 as u64, group);
    match call(Syscall::PerfEventOpen.raw(), args) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("a tracepoint event was not opened"),
    }
}

fn ioctl(fd: u32, command: u64, argument: u64) -> Option<i64> {
    let args = a2(u64::from(fd), command, argument);
    call(Syscall::Ioctl.raw(), args)
}

fn open_enabled(id: u16, samples: bool) -> Result<u32, &'static str> {
    let fd = open(id, samples, None)?;
    if ioctl(fd, ENABLE, 0) != Some(0) {
        return Err("a tracepoint event was not enabled");
    }
    Ok(fd)
}

fn close(fd: u32) {
    let _ = call(Syscall::Close.raw(), a0(u64::from(fd)));
}

fn count(fd: u32) -> Option<u64> {
    let mut value = 0u64;
    let args = a2(u64::from(fd), core::ptr::addr_of_mut!(value) as u64, 8);
    (call(Syscall::Read.raw(), args) == Some(8)).then_some(value)
}

/// The address and the raw data of the samples that `emit` makes for `fd`.
fn samples(fd: u32, emit: impl FnOnce()) -> Result<Vec<(u64, Vec<u8>)>, &'static str> {
    let ops = crate::fd::with_table(FAKE_TASK, |table| {
        table.get(fd).map(|entry| entry.ops.clone())
    })
    .flatten()
    .ok_or("the event's descriptor is gone")?;
    let ring = ops
        .mmap_backing(0, 2 * 4096)
        .map_err(|_| "the event's ring was not mapped")?;
    emit();
    crate::perf_event::drain_irq_samples();
    let head = narf_memory::PhysAddr::new(ring.frames[0] + 1024).kernel_ptr::<u64>();
    // SAFETY: `ops` and `ring` keep the ring's first page.
    let head = unsafe { core::ptr::read_volatile(head) } as usize;
    if head > 4096 {
        return Err("more was sampled than the ring holds");
    }
    let data = narf_memory::PhysAddr::new(ring.frames[1]).kernel_ptr::<u8>();
    // SAFETY: as above for its second page, which has `head` bytes of records.
    let mut data = unsafe { core::slice::from_raw_parts(data, head) };
    let mut found = Vec::new();
    while let Some((header, _)) = data.split_first_chunk::<8>() {
        let ty = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        let size = usize::from(u16::from_ne_bytes([header[6], header[7]]));
        if ty != 9 || size < 20 || size > data.len() {
            return Err("the ring has something else than samples");
        }
        let (record, rest) = data.split_at(size);
        let mut ip = [0u8; 8];
        ip.copy_from_slice(&record[8..16]);
        let raw = u32::from_ne_bytes([record[16], record[17], record[18], record[19]]) as usize;
        if 20 + raw != size {
            return Err("the raw data of a sample is not the rest of it");
        }
        found.push((u64::from_ne_bytes(ip), record[20..].to_vec()));
        data = rest;
    }
    Ok(found)
}

/// The raw data of the samples that `emit` makes for `fd`.
fn records(fd: u32, emit: impl FnOnce()) -> Result<Vec<Vec<u8>>, &'static str> {
    let samples = samples(fd, emit)?;
    Ok(samples.into_iter().map(|(_, raw)| raw).collect())
}

/// The number in the field `name` of a record of the event `id`.
fn field(id: u16, record: &[u8], name: &str) -> Option<u64> {
    let format = format::describe(id)?;
    let field = format.fields.iter().find(|field| field.name == name)?;
    let mut bytes = [0u8; 8];
    bytes
        .get_mut(..field.size)?
        .copy_from_slice(record.get(field.offset..field.offset + field.size)?);
    Some(u64::from_ne_bytes(bytes))
}

fn no_memory(_: u64, _: &mut [u8]) -> bool {
    false
}

fn enter(nr: u32) {
    syscalls::enter(i64::from(nr), &[1, 2, 3, 4, 5, 6], true, no_memory);
}

/// The record of `raw_syscalls:sys_enter` in a sample, common fields included.
fn smoke_perf_trace_sample_has_the_record() -> TestResult {
    with_setup(|| {
        let id = Tp::SysEnter.id();
        let fd = open_enabled(id, true)?;
        let records = records(fd, || enter(77))?;
        let [record] = records.as_slice() else {
            return Err("one hit did not make one sample");
        };
        // perf_trace_*(): "ALIGN(size + sizeof(u32), sizeof(u64)) - sizeof(u32)".
        if record.len() != 68 {
            return Err("the raw data has not the size that Linux gives it");
        }
        let args = 16..64;
        let told: Vec<u8> = (1u64..=6).flat_map(u64::to_ne_bytes).collect();
        if record[..2] != id.to_ne_bytes()
            || record[4..8] != (FAKE_TASK as i32).to_ne_bytes()
            || record[8..16] != 77u64.to_ne_bytes()
            || record[args] != told[..]
        {
            return Err("the record of a system call's entry is wrong");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_sample_has_the_record);

/// The address of a sample is that of the code that hit the tracepoint, and not
/// of the tracepoint's own (`perf_fetch_caller_regs`).
fn smoke_perf_trace_sample_is_at_the_site() -> TestResult {
    #[inline(never)]
    fn site() {
        syscalls::enter(3, &[0; 6], true, no_memory);
        // Keep the call above from being a tail call, which leaves no frame.
        core::hint::black_box(());
    }
    with_setup(|| {
        let fd = open_enabled(Tp::SysEnter.id(), true)?;
        let seen = samples(fd, site)?;
        close(fd);
        let [(ip, _)] = seen.as_slice() else {
            return Err("one hit did not make one sample");
        };
        if ip.wrapping_sub(site as *const () as u64) > 4096 {
            return Err("a sample is not at the site of its tracepoint");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_sample_is_at_the_site);

/// Where the reader looks for its own pid is where the events have a pid.
fn smoke_perf_trace_knows_events_of_the_reader() -> TestResult {
    for (event, name, offset) in [
        (Tp::SchedSwitch, "next_pid", NEXT_PID),
        (Tp::SchedMigrateTask, "pid", MIGRATED_PID),
    ] {
        let format = format::describe(event.id());
        let field = format
            .iter()
            .flat_map(|format| &format.fields)
            .find(|field| field.name == name);
        if field.map(|field| field.offset) != Some(offset) {
            return TestResult::Fail("an event has a pid elsewhere");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_knows_events_of_the_reader
);

/// Each system call from user mode is one entry and one exit, in all events that
/// tell of it.
#[cfg(target_arch = "x86_64")]
fn smoke_perf_trace_counts_system_calls() -> TestResult {
    with_setup(|| {
        let getpid = Syscall::GetPid.raw() as u16;
        let events = [
            (Tp::SysEnter.id(), 4),
            (Tp::SysExit.id(), 4),
            (syscalls::enter_id(getpid), 3),
            (syscalls::exit_id(getpid), 3),
        ];
        let mut fds = Vec::new();
        for (id, _) in events {
            fds.push(open_enabled(id, false)?);
        }
        let exits = open_enabled(syscalls::exit_id(getpid), true)?;
        let own = call(Syscall::GetPid.raw(), a0(0)).ok_or("getpid failed")?;
        let records = records(exits, || {
            for call in [
                Syscall::GetPid,
                Syscall::GetPid,
                Syscall::Yield,
                Syscall::GetPid,
            ] {
                let mut state = narf_scheduler::UserState {
                    rax: u64::from(call.raw()),
                    rip: 0x4000,
                    rflags: 0x202,
                    valid: 1,
                    ..Default::default()
                };
                let _ = crate::kernel_syscall_entry_plain_with_state(
                    call.raw(),
                    &SyscallArgs::default(),
                    core::ptr::addr_of_mut!(state).cast(),
                );
            }
        })?;
        if records.len() != 3
            || !records
                .iter()
                .all(|record| field(syscalls::exit_id(getpid), record, "ret") == Some(own as u64))
        {
            return Err("the exits of getpid do not tell what it returned");
        }
        for ((_, expected), &fd) in events.iter().zip(&fds) {
            if count(fd) != Some(*expected) {
                return Err("an event did not count every system call once");
            }
            close(fd);
        }
        close(exits);
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_counts_system_calls);

/// `PERF_EVENT_IOC_SET_FILTER`: what it lets through, and its errors.
fn smoke_perf_trace_filter() -> TestResult {
    with_setup(|| {
        let set = |fd: u32, text: &core::ffi::CStr| ioctl(fd, SET_FILTER, text.as_ptr() as u64);
        let fd = open_enabled(Tp::SysEnter.id(), false)?;
        if set(fd, c"id ==") != Some(EINVAL) || set(fd, c"nothing == 1") != Some(EINVAL) {
            return Err("a filter that makes no sense was taken");
        }
        if set(fd, c"id == 5 || (id > 7 && id < 9)") != Some(0) {
            return Err("a filter was refused");
        }
        for nr in 0..12 {
            enter(nr);
        }
        if count(fd) != Some(2) {
            return Err("the filter let the wrong records through");
        }
        if set(fd, c"id == 6") != Some(EEXIST) {
            return Err("an event took a second filter");
        }
        close(fd);
        let own = open_enabled(Tp::SysEnter.id(), false)?;
        enter(1);
        if count(own) != Some(1) {
            return Err("the filter of one event was another's");
        }
        close(own);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_filter);

/// A hit within a hit is dropped, and the CPU counts again after it.
fn smoke_perf_trace_does_not_recurse() -> TestResult {
    with_setup(|| {
        let fd = open_enabled(Tp::SysEnter.id(), false)?;
        unobserved(|| enter(1));
        if count(fd) != Some(0) {
            return Err("a hit within a hit was counted");
        }
        unobserved(|| unobserved(|| ()));
        enter(1);
        if count(fd) != Some(1) {
            return Err("the recursion guard stayed on");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_does_not_recurse);

/// What a task counted stays when it leaves the event, and nothing that it does
/// later is added.
fn smoke_perf_trace_ends_with_the_context_of_the_task() -> TestResult {
    with_setup(|| {
        let fd = open_enabled(Tp::SysEnter.id(), false)?;
        enter(1);
        super::leave(FAKE_TASK);
        enter(1);
        let counted = count(fd);
        close(fd);
        if counted != Some(1) {
            return Err("a task counted for an event that it had left");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_ends_with_the_context_of_the_task
);

/// `sched_switch` is an event of the task that leaves the CPU.
fn smoke_perf_trace_sched_switch_is_of_who_leaves() -> TestResult {
    with_setup(|| {
        let own = TaskInfo {
            task: FAKE_TASK,
            pid: 41,
            tgid: 40,
            prio: 120,
            comm: tracepoint::comm_bytes(b"sleeper"),
        };
        let other = TaskInfo {
            task: FAKE_TASK + 1,
            pid: 51,
            ..own
        };
        let switches = open_enabled(Tp::SchedSwitch.id(), true)?;
        let seen = records(switches, || {
            tracepoint::sched_switch(&own, STATE_INTERRUPTIBLE, &other);
            tracepoint::sched_switch(&other, STATE_INTERRUPTIBLE, &own);
        })?;
        let [left] = seen.as_slice() else {
            return Err("a task was not sampled once for its one sleep");
        };
        let id = Tp::SchedSwitch.id();
        // common_pid
        let of_who_leaves = left.get(4..8) == Some(&41i32.to_ne_bytes()[..]);
        if !of_who_leaves
            || field(id, left, "prev_pid") != Some(41)
            || field(id, left, "prev_state") != Some(1)
            || field(id, left, "next_pid") != Some(51)
        {
            return Err("the record of a sleep is wrong");
        }
        close(switches);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_sched_switch_is_of_who_leaves
);

/// A tracepoint event in a group is on while the leader is.
fn smoke_perf_trace_group_follows_its_leader() -> TestResult {
    with_setup(|| {
        let leader = open(Tp::SysExit.id(), false, None)?;
        let member = open(Tp::SysEnter.id(), false, Some(leader))?;
        enter(1);
        if count(member) != Some(0) {
            return Err("a member counted with its leader off");
        }
        if ioctl(leader, ENABLE, 0) != Some(0) {
            return Err("the leader was not enabled");
        }
        enter(1);
        if count(member) != Some(1) {
            return Err("a member did not start with its leader");
        }
        close(member);
        close(leader);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_group_follows_its_leader
);

/// The process layer's events name the task by its pid and its name.
fn smoke_perf_trace_tells_of_names_and_signals() -> TestResult {
    with_setup(|| {
        const SIGNAL: u32 = 10;
        let scheduled = narf_scheduler::alloc_user_task_id();
        let task = scheduled.raw();
        crate::task_events::note_ids(task, 77, 70);
        let _ = crate::task_events::note_name(task, "before");
        let renames = open_enabled(Tp::TaskRename.id(), true)?;
        let renamed = records(renames, || {
            let names = crate::task_events::note_name(task, "a name of 17 chars");
            crate::task_events::renamed(task, names);
        })?;
        let signals = open_enabled(Tp::SignalGenerate.id(), true)?;
        let sent = records(signals, || {
            for _ in 0..2 {
                crate::handlers::raise_signal_pending(task, SIGNAL);
            }
        })?;
        crate::handlers::clear_signal_pending(task, SIGNAL);
        narf_scheduler::release_user_scheduling(scheduled);
        close(renames);
        close(signals);
        let [rename] = renamed.as_slice() else {
            return Err("a new name did not make one event");
        };
        if rename.get(8..44) != Some(&b"\x4d\0\0\0before\0\0\0\0\0\0\0\0\0\0a name of 17 ch\0"[..])
        {
            return Err("task_rename has the wrong names");
        }
        let id = Tp::SignalGenerate.id();
        let results: Vec<_> = sent
            .iter()
            .map(|record| (field(id, record, "pid"), field(id, record, "result")))
            .collect();
        // TRACE_SIGNAL_DELIVERED, TRACE_SIGNAL_ALREADY_PENDING. The default
        // action ends the process, so the signal is not ignored.
        if results != [(Some(77), Some(0)), (Some(77), Some(2))] {
            return Err("signal_generate does not tell what became of a signal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_tells_of_names_and_signals
);

/// A program of type `BPF_PROG_TYPE_TRACEPOINT` reaches every fixed field.
fn smoke_perf_trace_fixed_fields_fit_a_program() -> TestResult {
    let longest = tracepoint::ids()
        .filter_map(format::describe)
        .map(|format| format.fields_end())
        .max();
    match longest {
        Some(bytes) if bytes <= 8 * narf_bpf::interp::MAX_HOOK_CTX_WORDS => TestResult::Pass,
        _ => TestResult::Fail("an event has more fields than its programs can read"),
    }
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_trace_fixed_fields_fit_a_program
);

/// What a call returns that never set a result is 0, not an error.
fn smoke_perf_trace_exit_of_a_bare_context() -> TestResult {
    struct Bare(SyscallArgs);
    impl TrapContext for Bare {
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
    }
    with_setup(|| {
        let id = Tp::SysExit.id();
        let fd = open_enabled(id, true)?;
        let bare = Bare(SyscallArgs::default());
        let seen = records(fd, || {
            crate::task_events::syscall_exited(&bare, 7, true, None);
            crate::task_events::syscall_exited(&bare, 8, true, Some((-512i64) as u64));
        })?;
        close(fd);
        let told: Vec<_> = seen
            .iter()
            .map(|record| (field(id, record, "id"), field(id, record, "ret")))
            .collect();
        if told != [(Some(7), Some(0)), (Some(8), Some((-512i64) as u64))] {
            return Err("sys_exit does not tell what a call returned");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_trace_exit_of_a_bare_context);
