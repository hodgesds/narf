// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`perf_event_open` PERF_FLAG_FD_OUTPUT /
//   PERF_FLAG_FD_NO_GROUP, `perf_event_alloc` and `perf_get_aux_event`,
//   `perf_event_set_clock`, `perf_poll`, `perf_iterate_sb`,
//   `perf_event_task_match`, `__perf_event_overflow`, `perf_mmap_close`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - kernel/events/ring_buffer.c (`perf_output_wakeup`,
//   `perf_output_put_handle`, `__perf_output_begin`, `ring_buffer_init`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/ring_buffer.c
// Linux kernel credits: see LICENSES.md.

//! What `perf_event_open` takes besides the attr, and when a ring's readers
//! hear about it, against Linux: `PERF_FLAG_FD_OUTPUT` and
//! `PERF_FLAG_FD_NO_GROUP`, the AUX attr bits no NARF PMU can serve,
//! `use_clockid`, the watermark / `wakeup_events` wakeups with `rb->poll`
//! taken by `poll`, the SIGIO reason an overflow leaves, side-band records
//! by CPU, and the last unmap of a ring under `event->mmap_mutex`.

use super::*;
use alloc::sync::Arc;
use narf_filesystem::{FileOps, MmapBacking, POLL_HUP, POLL_IN, POLL_RDNORM};
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_AUX_OUTPUT, PERF_ATTR_FLAG_COMM, PERF_ATTR_FLAG_DISABLED,
    PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_PINNED, PERF_ATTR_FLAG_SAMPLE_ID_ALL,
    PERF_ATTR_FLAG_USE_CLOCKID, PERF_ATTR_FLAG_WATERMARK, PERF_AUX_ACTION_PAUSE,
    PERF_AUX_ACTION_RESUME, PERF_AUX_ACTION_START_PAUSED, PERF_COUNT_SW_DUMMY,
    PERF_FLAG_FD_NO_GROUP, PERF_FLAG_FD_OUTPUT, PERF_RECORD_COMM, PERF_RECORD_EXIT,
    PERF_RECORD_FORK, PERF_SAMPLE_IP, PERF_SAMPLE_TIME, PERF_TYPE_SOFTWARE,
};

const RING: usize = 2 * 4096;
/// A PERF_RECORD_SAMPLE of `PERF_SAMPLE_IP` alone: header and IP.
const SAMPLE: u64 = 16;
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const PERF_EVENT_IOC_REFRESH: u64 = 0x2402;

/// A software dummy event sampling the IP, with `attr` adjustments.
fn dummy(adjust: impl FnOnce(&mut PerfEventAttr)) -> PerfEventAttr {
    let mut attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        sample_type: PERF_SAMPLE_IP,
        ..PerfEventAttr::default()
    };
    adjust(&mut attr);
    attr
}

/// `perf_event_open(attr, pid, cpu, group_fd, flags)`.
fn open(attr: &PerfEventAttr, pid: i32, cpu: i32, group_fd: i32, flags: u64) -> Option<i64> {
    call(
        Syscall::PerfEventOpen.raw(),
        SyscallArgs {
            arg0: attr as *const _ as u64,
            arg1: pid as u64,
            arg2: cpu as u64,
            arg3: group_fd as u64,
            arg4: flags,
            ..SyscallArgs::default()
        },
    )
}

fn open_fd(attr: &PerfEventAttr, cpu: i32, group_fd: i32, flags: u64) -> Result<u32, &'static str> {
    match open(attr, 0, cpu, group_fd, flags) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("perf_event_open failed"),
    }
}

fn ops_of(fd: u32) -> Result<Arc<dyn FileOps>, &'static str> {
    crate::fd::with_table(FAKE_TASK, |t| t.get(fd).map(|entry| entry.ops.clone()))
        .flatten()
        .ok_or("perf fd was absent from the fd table")
}

fn map(fd: u32) -> Result<MmapBacking, &'static str> {
    ops_of(fd)?
        .mmap_backing(0, RING)
        .map_err(|_| "perf mmap failed")
}

fn word(backing: &MmapBacking, page: usize, offset: u64) -> u64 {
    // SAFETY: `backing` holds the ring; `offset` is a naturally aligned word
    // in its page `page`.
    unsafe {
        core::ptr::read_volatile(
            narf_memory::PhysAddr::new(backing.frames[page] + offset).kernel_ptr::<u64>(),
        )
    }
}

fn head(backing: &MmapBacking) -> u64 {
    word(backing, 0, 1024)
}

/// Consume the ring up to `tail` (`data_tail`, which userspace writes).
fn set_tail(backing: &MmapBacking, tail: u64) {
    // SAFETY: as `word`; `data_tail` is the user page's word at 1032.
    unsafe {
        core::ptr::write_volatile(
            narf_memory::PhysAddr::new(backing.frames[0] + 1032).kernel_mut_ptr::<u64>(),
            tail,
        );
    }
}

fn sample(fd: u32) -> Result<(), &'static str> {
    if crate::perf_event::sample_fd_for_test(fd, FAKE_TASK, 0x4000) {
        Ok(())
    } else {
        Err("a sample was not taken")
    }
}

fn poll(fd: u32) -> Result<u32, &'static str> {
    Ok(ops_of(fd)?.poll_readiness())
}

fn close(fd: u32) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

/// PERF_FLAG_FD_OUTPUT sends the new event's records to the ring of the
/// event `group_fd` names, which must have one; PERF_FLAG_FD_NO_GROUP keeps
/// the new event out of that event's group, so it may be pinned. A group
/// member must inherit as its leader does.
fn smoke_abi_perf_open_fd_output_and_no_group() -> TestResult {
    with_setup(|| {
        let plain = dummy(|_| {});
        let leader = open_fd(&plain, -1, -1, 0)?;
        if open(&plain, 0, -1, leader as i32, PERF_FLAG_FD_OUTPUT) != Some(EINVAL) {
            return Err("FD_OUTPUT to an event without a ring was not EINVAL");
        }
        if open(
            &plain,
            0,
            -1,
            4000,
            PERF_FLAG_FD_OUTPUT | PERF_FLAG_FD_NO_GROUP,
        ) != Some(EBADF)
        {
            return Err("FD_NO_GROUP did not still need a perf group_fd");
        }
        let ring = map(leader)?;
        let member = open_fd(&plain, -1, leader as i32, PERF_FLAG_FD_OUTPUT)?;
        // A member is scheduled through its leader; this one is enabled with
        // it, and its records land in the leader's ring.
        if call(
            Syscall::Ioctl.raw(),
            a2(member as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("enabling the FD_OUTPUT member failed");
        }
        sample(member)?;
        if head(&ring) != SAMPLE {
            return Err("FD_OUTPUT did not send the new event's records to group_fd's ring");
        }
        let pinned = dummy(|attr| attr.flags = PERF_ATTR_FLAG_PINNED);
        if open(&pinned, 0, -1, leader as i32, 0) != Some(EINVAL) {
            return Err("a pinned group member was accepted");
        }
        let loner = open_fd(
            &pinned,
            -1,
            leader as i32,
            PERF_FLAG_FD_OUTPUT | PERF_FLAG_FD_NO_GROUP,
        )?;
        sample(loner)?;
        if head(&ring) != 2 * SAMPLE {
            return Err("FD_OUTPUT|FD_NO_GROUP did not send records to group_fd's ring");
        }
        let inherit = dummy(|attr| attr.flags = PERF_ATTR_FLAG_INHERIT);
        if open(&inherit, 0, -1, leader as i32, 0) != Some(EINVAL) {
            return Err("a member that inherits unlike its leader was accepted");
        }
        drop(ring);
        for fd in [loner, member, leader] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_open_fd_output_and_no_group
);

/// No NARF PMU has an AUX area: `aux_output` and `aux_start_paused` are
/// EOPNOTSUPP, as `perf_event_alloc` makes them without
/// PERF_PMU_CAP_AUX_OUTPUT / AUX_PAUSE, and an event that needs an AUX event
/// to write into (`aux_sample_size`, `aux_pause`, `aux_resume`) finds none:
/// EINVAL. The rest of the `aux_action` word is reserved.
fn smoke_abi_perf_open_aux_bits() -> TestResult {
    with_setup(|| {
        let cases: [(PerfEventAttr, i64, &str); 6] = [
            (
                dummy(|attr| attr.flags = PERF_ATTR_FLAG_AUX_OUTPUT),
                EOPNOTSUPP,
                "aux_output",
            ),
            (
                dummy(|attr| attr.__reserved_3 = PERF_AUX_ACTION_START_PAUSED),
                EOPNOTSUPP,
                "aux_start_paused",
            ),
            (
                dummy(|attr| attr.__reserved_3 = PERF_AUX_ACTION_PAUSE),
                EINVAL,
                "aux_pause",
            ),
            (
                dummy(|attr| attr.__reserved_3 = PERF_AUX_ACTION_PAUSE | PERF_AUX_ACTION_RESUME),
                EINVAL,
                "aux_pause with aux_resume",
            ),
            (
                dummy(|attr| attr.aux_sample_size = 4096),
                EINVAL,
                "aux_sample_size",
            ),
            (
                dummy(|attr| attr.__reserved_3 = 1 << 3),
                EINVAL,
                "a reserved aux_action bit",
            ),
        ];
        for (attr, errno, what) in cases {
            if open(&attr, 0, -1, -1, 0) != Some(errno) {
                return Err(what);
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_open_aux_bits);

/// `use_clockid`: the five clocks Linux offers, of which only
/// CLOCK_MONOTONIC and CLOCK_MONOTONIC_RAW for a PMU that may sample in NMI;
/// a group shares one clock; SET_OUTPUT refuses to mix clocks, the default
/// and CLOCK_MONOTONIC_RAW included; and records carry the event's clock.
fn smoke_abi_perf_use_clockid() -> TestResult {
    with_setup(|| {
        let clocked = |clockid: i32| {
            dummy(move |attr| {
                attr.flags = PERF_ATTR_FLAG_USE_CLOCKID;
                attr.clockid = clockid;
                attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TIME;
            })
        };
        if open(&clocked(99), 0, -1, -1, 0) != Some(EINVAL) {
            return Err("an unknown clockid was accepted");
        }
        for (type_, clockid, ok) in [
            (PERF_TYPE_SOFTWARE, CLOCK_REALTIME, true),
            (PERF_TYPE_SOFTWARE, 7, true),
            (PERF_TYPE_SOFTWARE, 11, true),
            (
                narf_linux_perf_uapi::PERF_TYPE_TRACEPOINT,
                CLOCK_MONOTONIC,
                true,
            ),
            (
                narf_linux_perf_uapi::PERF_TYPE_TRACEPOINT,
                CLOCK_REALTIME,
                false,
            ),
            (narf_linux_perf_uapi::PERF_TYPE_HARDWARE, 7, false),
            (
                narf_linux_perf_uapi::PERF_TYPE_RAW,
                CLOCK_MONOTONIC_RAW,
                true,
            ),
        ] {
            let attr = PerfEventAttr {
                type_,
                ..clocked(clockid)
            };
            if crate::perf_event::clock_for_test(&attr).is_ok() != ok {
                return Err("perf_event_set_clock took or refused the wrong clock for its PMU");
            }
        }

        let wall = open_fd(&clocked(CLOCK_REALTIME), -1, -1, 0)?;
        let ring = map(wall)?;
        let before = narf_time::now_wall();
        sample(wall)?;
        let after = narf_time::now_wall();
        let ns = |w: narf_time::WallInstant| w.secs as u64 * 1_000_000_000 + u64::from(w.nanos);
        let time = word(&ring, 1, 16);
        if time < ns(before) || time > ns(after) {
            return Err("a CLOCK_REALTIME event's sample time was not CLOCK_REALTIME");
        }
        if open(&dummy(|_| {}), 0, -1, wall as i32, 0) != Some(EINVAL) {
            return Err("a group member on another clock was accepted");
        }
        let same = open_fd(&clocked(CLOCK_REALTIME), -1, wall as i32, 0)?;
        close(same);
        let default = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        if call(
            Syscall::Ioctl.raw(),
            a2(default as u64, PERF_EVENT_IOC_SET_OUTPUT, wall as u64),
        ) != Some(EINVAL)
        {
            return Err("SET_OUTPUT mixed clocks in one ring");
        }
        let raw = open_fd(&clocked(CLOCK_MONOTONIC_RAW), -1, -1, 0)?;
        let raw_ring = map(raw)?;
        if call(
            Syscall::Ioctl.raw(),
            a2(default as u64, PERF_EVENT_IOC_SET_OUTPUT, raw as u64),
        ) != Some(EINVAL)
        {
            return Err("SET_OUTPUT took CLOCK_MONOTONIC_RAW for the default clock");
        }
        let realtime = open_fd(&clocked(CLOCK_REALTIME), -1, -1, 0)?;
        if call(
            Syscall::Ioctl.raw(),
            a2(realtime as u64, PERF_EVENT_IOC_SET_OUTPUT, wall as u64),
        ) != Some(0)
        {
            return Err("SET_OUTPUT between events on one clock failed");
        }

        // A side-band record's sample_id_all time is the event's clock too.
        let mono = open_fd(
            &dummy(|attr| {
                attr.flags =
                    PERF_ATTR_FLAG_USE_CLOCKID | PERF_ATTR_FLAG_COMM | PERF_ATTR_FLAG_SAMPLE_ID_ALL;
                attr.clockid = CLOCK_MONOTONIC;
                attr.sample_type = PERF_SAMPLE_TIME;
            }),
            -1,
            -1,
            0,
        )?;
        let mono_ring = map(mono)?;
        let before = narf_time::monotonic_ns();
        crate::perf_event::on_comm(FAKE_TASK, "clk");
        let after = narf_time::monotonic_ns();
        let size = (word(&mono_ring, 1, 0) >> 48) & 0xffff;
        let time = word(&mono_ring, 1, size - 8);
        if word(&mono_ring, 1, 0) as u32 != PERF_RECORD_COMM || time < before || time > after {
            return Err("a CLOCK_MONOTONIC event's COMM record did not carry CLOCK_MONOTONIC");
        }
        drop((ring, raw_ring, mono_ring));
        for fd in [mono, realtime, raw, default, wall] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_use_clockid);

/// `perf_poll`: EPOLLHUP with no ring; then one EPOLLIN|EPOLLRDNORM per
/// wakeup of the ring, which the poll takes. Records wake the ring every
/// `rb->watermark` bytes (half the data area by default, or
/// `wakeup_watermark`), or every `wakeup_events` samples. An event sent to
/// the ring polls the same `rb->poll`, and the last unmap leaves them all
/// polling EPOLLHUP.
fn smoke_abi_perf_wakeup_and_poll() -> TestResult {
    with_setup(|| {
        let half = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        if poll(half)? != POLL_HUP {
            return Err("an event without a ring did not poll EPOLLHUP");
        }
        let ring = map(half)?;
        if poll(half)? != 0 {
            return Err("an empty ring polled ready");
        }
        // 2048 bytes is the watermark: the 129th 16-byte sample passes it.
        for _ in 0..128 {
            sample(half)?;
        }
        if poll(half)? != 0 {
            return Err("a ring woke its readers before the default watermark");
        }
        sample(half)?;
        if poll(half)? != POLL_IN | POLL_RDNORM || poll(half)? != 0 {
            return Err("passing the watermark did not leave one EPOLLIN for poll to take");
        }
        // Read so far: the next 128 samples fit in the data area.
        set_tail(&ring, head(&ring));
        let source = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        if call(
            Syscall::Ioctl.raw(),
            a2(source as u64, PERF_EVENT_IOC_SET_OUTPUT, half as u64),
        ) != Some(0)
        {
            return Err("SET_OUTPUT failed");
        }
        for _ in 0..128 {
            sample(source)?;
        }
        if poll(source)? != POLL_IN | POLL_RDNORM || poll(half)? != 0 {
            return Err("an event sent to a ring did not poll that ring's rb->poll");
        }
        drop(ring);
        if poll(half)? != POLL_HUP || poll(source)? != POLL_HUP {
            return Err("the last unmap did not leave the ring's events polling EPOLLHUP");
        }
        close(source);
        close(half);

        let counted = open_fd(
            &dummy(|attr| attr.wakeup_events_or_watermark = 2),
            -1,
            -1,
            0,
        )?;
        let ring = map(counted)?;
        sample(counted)?;
        if poll(counted)? != 0 {
            return Err("wakeup_events=2 woke after one sample");
        }
        sample(counted)?;
        if poll(counted)? != POLL_IN | POLL_RDNORM {
            return Err("wakeup_events=2 did not wake after two samples");
        }
        drop(ring);
        close(counted);

        let marked = open_fd(
            &dummy(|attr| {
                attr.flags = PERF_ATTR_FLAG_WATERMARK;
                attr.wakeup_events_or_watermark = 64;
            }),
            -1,
            -1,
            0,
        )?;
        let ring = map(marked)?;
        for _ in 0..4 {
            sample(marked)?;
        }
        if poll(marked)? != 0 {
            return Err("a 64-byte watermark woke at 64 bytes");
        }
        sample(marked)?;
        if poll(marked)? != POLL_IN | POLL_RDNORM {
            return Err("a 64-byte watermark did not wake past 64 bytes");
        }
        drop(ring);
        close(marked);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_wakeup_and_poll);

/// `__perf_event_overflow` leaves `pending_kill` for the SIGIO of the
/// event's O_ASYNC owners: POLL_IN for an overflow, POLL_HUP for the one
/// that uses up a PERF_EVENT_IOC_REFRESH budget; the delivery takes it.
/// The exit of the event's task makes it poll EPOLLHUP (`is_event_hup`).
fn smoke_abi_perf_overflow_kill_and_exit_hup() -> TestResult {
    with_setup(|| {
        let attr = dummy(|attr| attr.sample_period_or_freq = 1);
        let fd = open_fd(&attr, -1, -1, 0)?;
        let ops = ops_of(fd)?;
        let ring = map(fd)?;
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_REFRESH, 2),
        ) != Some(0)
        {
            return Err("PERF_EVENT_IOC_REFRESH failed");
        }
        sample(fd)?;
        if crate::perf_event::take_pending_kill(ops.as_ref()) != Some(Some(1))
            || crate::perf_event::take_pending_kill(ops.as_ref()) != Some(None)
        {
            return Err("an overflow did not leave POLL_IN for SIGIO, once");
        }
        sample(fd)?;
        if crate::perf_event::take_pending_kill(ops.as_ref()) != Some(Some(6)) {
            return Err("the overflow that used up the refresh budget did not leave POLL_HUP");
        }
        if poll(fd)? & POLL_HUP != 0 {
            return Err("a refresh budget running out made poll report EPOLLHUP");
        }
        crate::perf_event::on_thread_exit(FAKE_TASK, FAKE_TASK);
        if poll(fd)? != POLL_HUP {
            return Err("the exit of the event's task did not make it poll EPOLLHUP");
        }
        drop(ring);
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_overflow_kill_and_exit_hup
);

/// `perf_iterate_sb`: a side-band record made on a CPU goes to the CPU-wide
/// events of that CPU and to the current task's events whose CPU is -1 or
/// that one. FORK and EXIT records go to every event that asked for COMM,
/// MMAP or TASK records (`perf_event_task_match`).
fn smoke_abi_perf_sideband_by_cpu() -> TestResult {
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let comm = dummy(|attr| attr.flags = PERF_ATTR_FLAG_COMM);
        let here = match open(&comm, -1, cpu, -1, 0) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("a CPU-wide COMM event could not be opened"),
        };
        let any_cpu = open_fd(&comm, -1, -1, 0)?;
        let rings = [map(here)?, map(any_cpu)?];
        let elsewhere = (0..narf_lib::smp::cpu_id_bound() as i32)
            .find(|&other| other != cpu && narf_lib::smp::is_online(other as u32));
        let other = match elsewhere {
            Some(other) => Some((
                open_fd(&comm, other, -1, 0)?,
                match open(&comm, -1, other, -1, 0) {
                    Some(fd) if fd >= 0 => fd as u32,
                    _ => return Err("a CPU-wide event on another CPU could not be opened"),
                },
            )),
            None => None,
        };
        let other_rings = match other {
            Some((task_fd, cpu_fd)) => Some([map(task_fd)?, map(cpu_fd)?]),
            None => None,
        };
        crate::perf_event::on_comm(FAKE_TASK, "sb");
        if rings
            .iter()
            .any(|ring| word(ring, 1, 0) as u32 != PERF_RECORD_COMM)
        {
            return Err("a COMM record missed this CPU's CPU-wide event or a CPU -1 task event");
        }
        if other_rings
            .as_ref()
            .is_some_and(|rings| rings.iter().any(|ring| head(ring) != 0))
        {
            return Err("a COMM record went to an event of another CPU");
        }
        let start = head(&rings[1]);
        crate::perf_event::on_fork(FAKE_TASK, FAKE_TASK + 1, FAKE_TASK, FAKE_TASK + 1);
        if word(&rings[1], 1, start) as u32 != PERF_RECORD_FORK {
            return Err("a COMM-only event did not get the FORK record");
        }
        // The exit of a task the task event does not follow is not its
        // record; this CPU's CPU-wide event gets it.
        let (cpu_start, task_start) = (head(&rings[0]), head(&rings[1]));
        crate::perf_event::on_thread_exit(FAKE_TASK + 1, FAKE_TASK + 1);
        if word(&rings[0], 1, cpu_start) as u32 != PERF_RECORD_EXIT || head(&rings[1]) != task_start
        {
            return Err("an EXIT record went to the wrong events");
        }
        drop((rings, other_rings));
        if let Some((task_fd, cpu_fd)) = other {
            close(task_fd);
            close(cpu_fd);
        }
        close(any_cpu);
        close(here);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_sideband_by_cpu);

/// `perf_iterate_ctx` skips an event below INACTIVE: a disabled (OFF) event
/// takes no side-band record until it is enabled.
fn smoke_abi_perf_sideband_needs_inactive() -> TestResult {
    with_setup(|| {
        const PERF_EVENT_IOC_ENABLE: u64 = 0x2400;
        let comm = dummy(|attr| attr.flags = PERF_ATTR_FLAG_COMM | PERF_ATTR_FLAG_DISABLED);
        let fd = open_fd(&comm, -1, -1, 0)?;
        let ring = map(fd)?;
        crate::perf_event::on_comm(FAKE_TASK, "off");
        crate::perf_event::on_fork(FAKE_TASK, FAKE_TASK + 1, FAKE_TASK, FAKE_TASK + 1);
        if head(&ring) != 0 {
            return Err("a disabled event took a side-band record");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("PERF_EVENT_IOC_ENABLE failed");
        }
        crate::perf_event::on_comm(FAKE_TASK, "on");
        if word(&ring, 1, 0) as u32 != PERF_RECORD_COMM {
            return Err("an enabled event did not take the COMM record");
        }
        drop(ring);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_sideband_needs_inactive);

/// `perf_mmap_close` takes the ring off under `event->mmap_mutex`. A last
/// unmap that finds the mutex held leaves the close to its holder, which
/// takes the ring off before it lets go.
fn smoke_abi_perf_last_unmap_under_mmap_mutex() -> TestResult {
    with_setup(|| {
        let fd = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        let ring = map(fd)?;
        let held = crate::perf_event::with_mmap_mutex_for_test(fd, || {
            drop(ring);
            crate::perf_event::own_ring_attached_for_test(fd)
        })
        .ok_or("the event's mmap_mutex could not be taken")?;
        if !held {
            return Err("the last unmap took the ring off while another held mmap_mutex");
        }
        if crate::perf_event::own_ring_attached_for_test(fd) {
            return Err("the mmap_mutex holder did not take the closed ring off");
        }
        if poll(fd)? != POLL_HUP {
            return Err("an event whose ring was closed did not poll EPOLLHUP");
        }
        let ring = map(fd)?;
        drop(ring);
        if crate::perf_event::own_ring_attached_for_test(fd) {
            return Err("an uncontended last unmap did not take the ring off");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_last_unmap_under_mmap_mutex
);

/// `perf_poll` reads `event->rb` under `event->mmap_mutex`. A last unmap
/// that is waiting for the mutex has not taken the ring off yet, so a poll
/// that gets the mutex first still finds the ring; the close is done as
/// that poll lets the mutex go.
fn smoke_abi_perf_poll_under_mmap_mutex() -> TestResult {
    with_setup(|| {
        let fd = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        let ring = map(fd)?;
        crate::perf_event::with_bare_mmap_mutex_for_test(fd, || drop(ring))
            .ok_or("the event's mmap_mutex could not be taken")?;
        if !crate::perf_event::own_ring_attached_for_test(fd) {
            return Err("a last unmap took the ring off while another held mmap_mutex");
        }
        if poll(fd)? != 0 {
            return Err("poll did not find the ring a waiting close had not taken off");
        }
        if crate::perf_event::own_ring_attached_for_test(fd) {
            return Err("poll's unlock of mmap_mutex did not finish the waiting close");
        }
        if poll(fd)? != POLL_HUP {
            return Err("an event whose ring was closed did not poll EPOLLHUP");
        }
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_poll_under_mmap_mutex);

/// `arch_perf_update_userpage`: the page carries the clock the event's
/// times are kept in. `time_zero` plus the counter user space reads, scaled
/// by `time_mult` / `time_shift`, is that clock, and `time_offset` is
/// `time_zero` less the moment `time_enabled` / `time_running` were taken.
/// `cap_user_time_zero` is cleared on x86 for an event with its own clock.
fn smoke_abi_perf_userpage_time() -> TestResult {
    with_setup(|| {
        const CAP_USER_TIME: u64 = 1 << 3;
        const CAP_USER_TIME_ZERO: u64 = 1 << 4;
        const CAP_USER_TIME_SHORT: u64 = 1 << 5;
        let calibrated = narf_time::cyc_to_ns_mult_shift() != (1, 0);
        let before = narf_time::local_clock();
        let fd = open_fd(&dummy(|_| {}), -1, -1, 0)?;
        let ring = map(fd)?;
        let word = |offset| {
            crate::perf_event::user_page_word_for_test(fd, offset).ok_or("the user page is gone")
        };
        let caps = word(40)?;
        if (caps & CAP_USER_TIME != 0) != calibrated {
            return Err("cap_user_time does not say whether perf's clock can be read");
        }
        if calibrated {
            let shape = word(48)?;
            let shift = ((shape >> 16) & 0xffff) as u32;
            let mult = (shape >> 32) as u32;
            let (offset, zero) = (word(56)?, word(64)?);
            let after = narf_time::local_clock();
            if shift > 31 || caps & CAP_USER_TIME_ZERO == 0 {
                return Err("the user page clock is not one Linux user space can use");
            }
            let counter = narf_time::user_counter_epoch().wrapping_add(narf_time::now_cycles());
            let local = narf_time::local_clock();
            let derived =
                zero.wrapping_add(((u128::from(counter) * u128::from(mult)) >> shift) as u64);
            // An interrupt may come between the two reads.
            if derived.abs_diff(local) > 1_000_000 {
                return Err("time_zero and the counter do not give perf's clock");
            }
            let taken = zero.wrapping_sub(offset);
            if taken < before || taken > after {
                return Err("time_offset is not time_zero less the page's time");
            }
            if cfg!(target_arch = "aarch64")
                && (caps & CAP_USER_TIME_SHORT == 0 || word(88)? != u64::MAX)
            {
                return Err("arm64's user page lacks cap_user_time_short");
            }
        }
        let own_clock = open_fd(
            &dummy(|attr| {
                attr.flags |= PERF_ATTR_FLAG_USE_CLOCKID;
                attr.clockid = CLOCK_MONOTONIC;
            }),
            -1,
            -1,
            0,
        )?;
        let own_ring = map(own_clock)?;
        let own_caps = crate::perf_event::user_page_word_for_test(own_clock, 40)
            .ok_or("the user page is gone")?;
        let want_zero = calibrated && cfg!(target_arch = "aarch64");
        if (own_caps & CAP_USER_TIME_ZERO != 0) != want_zero {
            return Err("cap_user_time_zero of an event with its own clock is not Linux's");
        }
        drop((ring, own_ring));
        close(own_clock);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_userpage_time);
