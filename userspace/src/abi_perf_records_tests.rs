// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The side-band records, groups seen from a member, sampling on what the
//! kernel does itself, hardware breakpoints and the ioctls that change an open
//! event, against Linux `kernel/events/core.c` (`perf_event_switch_output`,
//! `perf_event_namespaces_output`, `perf_event_ksymbol_output`,
//! `perf_event_bpf_output`, `perf_event_read_event`, `perf_read_group`,
//! `perf_event_for_each`, `perf_swevent_event`, `_perf_ioctl`) and
//! `kernel/events/hw_breakpoint.c`.

use super::*;
use narf_filesystem::MmapBacking;
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_CONTEXT_SWITCH, PERF_ATTR_FLAG_INHERIT_STAT, PERF_ATTR_FLAG_KSYMBOL,
    PERF_ATTR_FLAG_NAMESPACES, PERF_RECORD_BPF_EVENT, PERF_RECORD_KSYMBOL,
    PERF_RECORD_MISC_SWITCH_OUT, PERF_RECORD_NAMESPACES, PERF_RECORD_READ, PERF_RECORD_SAMPLE,
    PERF_RECORD_SWITCH, PERF_RECORD_SWITCH_CPU_WIDE, PERF_SAMPLE_ADDR, PERF_SAMPLE_IP,
    PERF_SAMPLE_READ,
};

const PERF_EVENT_IOC_SET_FILTER: u64 = 0x4008_2406;
const PERF_EVENT_IOC_QUERY_BPF: u64 = 0xc008_240a;
const PERF_EVENT_IOC_MODIFY_ATTRIBUTES: u64 = 0x4008_240b;
const PERF_IOC_FLAG_GROUP: u64 = 1;

fn attr_of(type_: u32, config: u64, flags: u64) -> PerfEventAttr {
    PerfEventAttr {
        type_,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        flags,
        ..PerfEventAttr::default()
    }
}

fn dummy(flags: u64) -> PerfEventAttr {
    attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_DUMMY, flags)
}

fn open(attr: &PerfEventAttr, pid: i32, cpu: i32, group: i32) -> Option<i64> {
    call(
        Syscall::PerfEventOpen.raw(),
        a3(
            attr as *const _ as u64,
            pid as u64,
            cpu as u64,
            group as u64,
        ),
    )
}

fn open_fd(attr: &PerfEventAttr, pid: i32, cpu: i32, group: i32) -> Result<u64, &'static str> {
    match open(attr, pid, cpu, group) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("perf_event_open failed"),
    }
}

fn ioctl(fd: u64, command: u64, arg: u64) -> Option<i64> {
    call(Syscall::Ioctl.raw(), a2(fd, command, arg))
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn read_words<const N: usize>(fd: u64) -> Option<[u64; N]> {
    let mut words = [0u64; N];
    let size = core::mem::size_of_val(&words) as u64;
    (call(Syscall::Read.raw(), a2(fd, words.as_mut_ptr() as u64, size)) == Some(size as i64))
        .then_some(words)
}

fn map(fd: u64) -> Result<MmapBacking, &'static str> {
    crate::fd::with_table(FAKE_TASK, |t| {
        t.get(fd as u32).map(|entry| entry.ops.clone())
    })
    .flatten()
    .ok_or("perf fd was absent from the fd table")?
    .mmap_backing(0, 3 * 4096)
    .map_err(|_| "perf mmap failed")
}

/// The word at `offset` of page `page` of a ring.
fn word(ring: &MmapBacking, page: usize, offset: u64) -> u64 {
    // SAFETY: `ring` holds its pages; `offset` is an aligned word of one.
    unsafe {
        core::ptr::read_volatile(
            narf_memory::PhysAddr::new(ring.frames[page] + offset).kernel_ptr::<u64>(),
        )
    }
}

fn head(ring: &MmapBacking) -> u64 {
    word(ring, 0, 1024)
}

/// The type, `misc` and size of the record at `offset`.
fn header(ring: &MmapBacking, offset: u64) -> (u32, u16, u64) {
    let header = word(ring, 1, offset);
    (header as u32, (header >> 32) as u16, header >> 48)
}

/// A context switch is a `PERF_RECORD_SWITCH` to an event of the task and a
/// `PERF_RECORD_SWITCH_CPU_WIDE`, with who is on the other side, to one of the
/// CPU.
fn smoke_abi_perf_switch_records() -> TestResult {
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let attr = dummy(PERF_ATTR_FLAG_CONTEXT_SWITCH);
        let own = open_fd(&attr, 0, -1, -1)?;
        let own_ring = map(own)?;
        crate::perf_event::on_task_switch(FAKE_TASK, false);
        crate::perf_event::on_task_switch(FAKE_TASK, true);
        crate::perf_event::drain_irq_samples();
        let (out, back) = (header(&own_ring, 0), header(&own_ring, 8));
        if (out.0, out.2) != (PERF_RECORD_SWITCH, 8)
            || out.1 & PERF_RECORD_MISC_SWITCH_OUT == 0
            || back != (PERF_RECORD_SWITCH, 0, 8)
        {
            return Err("a task's switches are not two PERF_RECORD_SWITCH");
        }
        drop(own_ring);
        close(own);

        let wide = open_fd(&attr, -1, cpu, -1)?;
        let wide_ring = map(wide)?;
        // No switch of the scheduler's own comes in between.
        narf_lib::sync::without_interrupts(|| {
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            crate::perf_event::on_task_switch(FAKE_TASK + 1, true);
        });
        crate::perf_event::drain_irq_samples();
        let mut at = 0;
        let mut found = false;
        while at < head(&wide_ring) && at < 4096 {
            let (kind, misc, size) = header(&wide_ring, at);
            if (kind, size) != (PERF_RECORD_SWITCH_CPU_WIDE, 16) {
                return Err("a CPU's switch is not a PERF_RECORD_SWITCH_CPU_WIDE");
            }
            let other = word(&wide_ring, 1, at + 8) >> 32;
            found |= misc & PERF_RECORD_MISC_SWITCH_OUT != 0
                && other == u64::from((FAKE_TASK + 1) as u32);
            at += size;
        }
        drop(wide_ring);
        close(wide);
        if !found {
            return Err("the task that came was not in the record of the one that left");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_switch_records);

/// A CPU that goes idle tells who it left at once, and the idle task is in both
/// switches. Many switches between two drains lose nothing.
fn smoke_abi_perf_switch_to_idle_and_in_a_row() -> TestResult {
    const ROUNDS: u64 = 100;
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let attr = dummy(PERF_ATTR_FLAG_CONTEXT_SWITCH);
        let wide = open_fd(&attr, -1, cpu, -1)?;
        let ring = map(wide)?;
        // { header; next_prev_pid, next_prev_tid }: OUT or not, and the other tid.
        let told = |from: u64| {
            let mut ends = alloc::vec::Vec::new();
            let mut at = from;
            while at < head(&ring).min(4096) {
                let (_, misc, size) = header(&ring, at);
                let out = misc & PERF_RECORD_MISC_SWITCH_OUT != 0;
                ends.push((out, word(&ring, 1, at + 8) >> 32));
                at += size.max(8);
            }
            (ends, at)
        };
        let me = u64::from(FAKE_TASK as u32);
        // No switch of the scheduler's own comes in between.
        narf_lib::sync::without_interrupts(|| {
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            crate::perf_event::on_idle();
        });
        crate::perf_event::drain_irq_samples();
        let (left, at) = told(0);
        narf_lib::sync::without_interrupts(|| {
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            crate::perf_event::on_idle();
            crate::perf_event::on_task_switch(FAKE_TASK, true);
        });
        crate::perf_event::drain_irq_samples();
        let (back, _) = told(at);
        drop(ring);
        close(wide);
        if !left.windows(2).any(|ends| ends == [(true, 0), (false, me)]) {
            return Err("a CPU that went idle did not tell of the task that left it");
        }
        let round = [(true, 0), (false, me), (true, me), (false, 0)];
        if !back.windows(4).any(|ends| ends == round) {
            return Err("the idle task is not in the switches to it and from it");
        }

        let own = open_fd(&attr, 0, -1, -1)?;
        let own_ring = map(own)?;
        narf_lib::sync::without_interrupts(|| {
            for _ in 0..ROUNDS {
                crate::perf_event::on_task_switch(FAKE_TASK, false);
                crate::perf_event::on_task_switch(FAKE_TASK, true);
            }
        });
        crate::perf_event::drain_irq_samples();
        let written = head(&own_ring);
        let last = header(&own_ring, (2 * ROUNDS - 1) * 8);
        drop(own_ring);
        close(own);
        if written != 2 * ROUNDS * 8 || last != (PERF_RECORD_SWITCH, 0, 8) {
            return Err("many switches in a row lost some of their records");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_switch_to_idle_and_in_a_row
);

/// `perf_event_namespaces_output` has the device and inode of each of the seven
/// namespaces.
fn smoke_abi_perf_namespaces_record() -> TestResult {
    with_setup(|| {
        let fd = open_fd(&dummy(PERF_ATTR_FLAG_NAMESPACES), 0, -1, -1)?;
        let ring = map(fd)?;
        crate::perf_event::on_namespaces(FAKE_TASK);
        let found = (header(&ring, 0), word(&ring, 1, 16), head(&ring));
        drop(ring);
        close(fd);
        if found != ((PERF_RECORD_NAMESPACES, 0, 136), 7, 136) {
            return Err("PERF_RECORD_NAMESPACES is not laid out as Linux's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_namespaces_record);

/// Loading a program tells `attr.ksymbol` and `attr.bpf_event` events of it, in
/// that order.
fn smoke_abi_perf_bpf_records() -> TestResult {
    const BPF_PROG_LOAD: u64 = 5;
    const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
    with_setup(|| {
        let fd = open_fd(
            &dummy(PERF_ATTR_FLAG_KSYMBOL | PERF_ATTR_FLAG_BPF_EVENT),
            0,
            -1,
            -1,
        )?;
        let ring = map(fd)?;
        // r0 = 0; exit
        let mut insns = [0u8; 16];
        insns[0] = 0xb7;
        insns[8] = 0x95;
        let license = b"GPL\0";
        let mut load = [0u8; 160];
        load[..4].copy_from_slice(&BPF_PROG_TYPE_RAW_TRACEPOINT.to_le_bytes());
        load[4..8].copy_from_slice(&2u32.to_le_bytes());
        load[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_le_bytes());
        load[16..24].copy_from_slice(&(license.as_ptr() as u64).to_le_bytes());
        let program = match call(
            Syscall::Bpf.raw(),
            a2(BPF_PROG_LOAD, load.as_ptr() as u64, load.len() as u64),
        ) {
            Some(program) if program >= 0 => program as u64,
            _ => return Err("BPF_PROG_LOAD of a trivial program failed"),
        };
        let symbol = header(&ring, 0);
        let event = header(&ring, symbol.2);
        // PERF_BPF_EVENT_PROG_LOAD
        let kind = word(&ring, 1, symbol.2 + 8) as u16;
        close(program);
        drop(ring);
        close(fd);
        if symbol.0 != PERF_RECORD_KSYMBOL
            || (event.0, event.2) != (PERF_RECORD_BPF_EVENT, 24)
            || kind != 1
        {
            return Err("a loaded program did not make a KSYMBOL and a BPF_EVENT record");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_bpf_records);

/// With `attr.inherit_stat` a thread that inherited the event leaves what it
/// counted in a `PERF_RECORD_READ` when it exits.
fn smoke_abi_perf_read_record() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let child = FAKE_TASK + 1;
        let attr = attr_of(
            PERF_TYPE_SOFTWARE,
            PERF_COUNT_SW_PAGE_FAULTS_MAJ,
            PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_INHERIT_STAT,
        );
        let fd = open_fd(&attr, 0, cpu, -1)?;
        let ring = map(fd)?;
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        narf_lib::perf::note_sw_event(child, PERF_COUNT_SW_PAGE_FAULTS_MAJ);
        narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS_MAJ);
        crate::perf_event::on_thread_exit(child, child);
        let found = (header(&ring, 0), word(&ring, 1, 16));
        let total = read_words::<1>(fd);
        drop(ring);
        close(fd);
        if found != ((PERF_RECORD_READ, 0, 24), 1) {
            return Err("a thread's count is not in a PERF_RECORD_READ");
        }
        if total != Some([2]) {
            return Err("the event lost what its child counted");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_read_record);

/// With `PERF_FORMAT_GROUP` that record has what the thread counted for each
/// event of the group (`perf_output_read_group`).
fn smoke_abi_perf_read_record_of_a_group() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let child = FAKE_TASK + 1;
        let major = PerfEventAttr {
            read_format: PERF_FORMAT_GROUP,
            ..attr_of(
                PERF_TYPE_SOFTWARE,
                PERF_COUNT_SW_PAGE_FAULTS_MAJ,
                PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_INHERIT_STAT,
            )
        };
        let minor = PerfEventAttr {
            config: PERF_COUNT_SW_PAGE_FAULTS_MIN,
            ..major
        };
        let leader = open_fd(&major, 0, cpu, -1)?;
        let member = open_fd(&minor, 0, cpu, leader as i32)?;
        let ring = map(leader)?;
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        narf_lib::perf::note_sw_event(child, PERF_COUNT_SW_PAGE_FAULTS_MAJ);
        for _ in 0..2 {
            narf_lib::perf::note_sw_event(child, PERF_COUNT_SW_PAGE_FAULTS_MIN);
        }
        crate::perf_event::on_thread_exit(child, child);
        let found = header(&ring, 0);
        let values = [16, 24, 32].map(|at| word(&ring, 1, at));
        drop(ring);
        close(member);
        close(leader);
        if found != (PERF_RECORD_READ, 0, 40) || values != [2, 1, 2] {
            return Err("a PERF_RECORD_READ has not the counts of the group");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_read_record_of_a_group
);

/// A software event with a period samples what it counts, with the address and
/// the registers of what caused it, and one that excludes that mode does not
/// count it (`perf_exclude_event`), whether it is of a task or of a CPU.
fn smoke_abi_perf_software_events_sample() -> TestResult {
    const IP: u64 = 0x1234_5000;
    const ADDR: u64 = 0x7000;
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let sampled = PerfEventAttr {
            sample_period_or_freq: 2,
            sample_type: PERF_SAMPLE_IP | PERF_SAMPLE_ADDR,
            ..attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_ALIGNMENT_FAULTS, 0)
        };
        let kernel_only = attr_of(
            PERF_TYPE_SOFTWARE,
            PERF_COUNT_SW_ALIGNMENT_FAULTS,
            PERF_ATTR_FLAG_EXCLUDE_USER,
        );
        let fd = open_fd(&sampled, 0, -1, -1)?;
        let kernel_fd = open_fd(&kernel_only, 0, -1, -1)?;
        let user_only = PerfEventAttr {
            flags: PERF_ATTR_FLAG_EXCLUDE_KERNEL,
            ..kernel_only
        };
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let cpu_kernel_fd = open_fd(&kernel_only, -1, cpu, -1)?;
        let cpu_user_fd = open_fd(&user_only, -1, cpu, -1)?;
        let ring = map(fd)?;
        let state = narf_interrupts::InterruptedUserState {
            user: true,
            abi: 1,
            ip: IP,
            sp: 0,
            regs: [0; 34],
        };
        for _ in 0..5 {
            narf_interrupts::with_interrupted_state(IP, Some(&state), || {
                narf_lib::perf::with_event_address(ADDR, || {
                    narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_ALIGNMENT_FAULTS);
                });
            });
        }
        crate::perf_event::drain_irq_samples();
        let samples = head(&ring);
        let first = (header(&ring, 0), word(&ring, 1, 8), word(&ring, 1, 16));
        let counts = (read_words::<1>(fd), read_words::<1>(kernel_fd));
        let cpu_counts = (read_words::<1>(cpu_user_fd), read_words::<1>(cpu_kernel_fd));
        drop(ring);
        close(cpu_user_fd);
        close(cpu_kernel_fd);
        close(kernel_fd);
        close(fd);
        if counts != (Some([5]), Some([0])) {
            return Err("a software event counted what it excludes, or not what it takes");
        }
        if cpu_counts != (Some([5]), Some([0])) {
            return Err("a CPU's software event does not count the mode it is for");
        }
        // PERF_RECORD_MISC_USER
        if samples != 48 || first != ((PERF_RECORD_SAMPLE, 2, 24), IP, ADDR) {
            return Err("a software event did not sample every second occurrence");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_software_events_sample
);

/// `perf_event_read_group` starts with the leader whichever member is read, and
/// `PERF_IOC_FLAG_GROUP` on a member acts on the whole group. A member stays off
/// for as long as its leader is.
fn smoke_abi_perf_group_from_a_member() -> TestResult {
    with_setup(|| {
        let format = PerfEventAttr {
            read_format: PERF_FORMAT_GROUP | PERF_FORMAT_ID,
            ..dummy(0)
        };
        let leader = open_fd(&format, 0, -1, -1)?;
        let member = open_fd(&format, 0, -1, leader as i32)?;
        let id = |fd: u64| -> Option<u64> {
            let mut id = 0u64;
            (ioctl(fd, PERF_EVENT_IOC_ID, core::ptr::from_mut(&mut id) as u64) == Some(0))
                .then_some(id)
        };
        let (Some(leader_id), Some(member_id)) = (id(leader), id(member)) else {
            return Err("PERF_EVENT_IOC_ID failed");
        };
        let expected = Some([2, 0, leader_id, 0, member_id]);
        if read_words::<5>(leader) != expected || read_words::<5>(member) != expected {
            return Err("a group read does not start with the leader");
        }
        let runs = |fd: u64| crate::perf_event::sample_fd_for_test(fd as u32, FAKE_TASK, 0x4000);
        if ioctl(member, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) != Some(0)
            || runs(leader)
            || runs(member)
        {
            return Err("PERF_IOC_FLAG_GROUP on a member did not disable the group");
        }
        if ioctl(member, PERF_EVENT_IOC_ENABLE, 0) != Some(0) || runs(member) {
            return Err("a member counts while its leader is off");
        }
        if ioctl(leader, PERF_EVENT_IOC_ENABLE, 0) != Some(0) || !runs(leader) || !runs(member) {
            return Err("an enabled member did not start with its leader");
        }
        close(member);
        close(leader);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_group_from_a_member
);

/// What `_perf_ioctl` answers for a filter, a query and a change that the event
/// does not take.
fn smoke_abi_perf_ioctl_errnos() -> TestResult {
    with_setup(|| {
        let software = open_fd(&dummy(0), 0, -1, -1)?;
        let filter = b"common_pid != 0\0";
        let text = filter.as_ptr() as u64;
        if ioctl(software, PERF_EVENT_IOC_SET_FILTER, text) != Some(EINVAL) {
            return Err("SET_FILTER of a software event is not EINVAL");
        }
        let query = [4u32, 0, 0, 0, 0, 0];
        if ioctl(software, PERF_EVENT_IOC_QUERY_BPF, query.as_ptr() as u64) != Some(EINVAL) {
            return Err("QUERY_BPF of an event that is no tracepoint is not EINVAL");
        }
        let other = attr_of(0, 0, 0);
        let same = dummy(0);
        let change = |attr: &PerfEventAttr| {
            ioctl(
                software,
                PERF_EVENT_IOC_MODIFY_ATTRIBUTES,
                attr as *const _ as u64,
            )
        };
        if change(&other) != Some(EINVAL) || change(&same) != Some(EOPNOTSUPP) {
            return Err("MODIFY_ATTRIBUTES took an event that is no breakpoint");
        }
        close(software);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_ioctl_errnos);

/// Hardware breakpoints: what is refused and with which errno, that four fit
/// and are given back, what a hit counts, and `PERF_EVENT_IOC_MODIFY_ATTRIBUTES`.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_breakpoints() -> TestResult {
    use narf_linux_perf_uapi::{
        HW_BREAKPOINT_W, HW_BREAKPOINT_X, PERF_ATTR_FLAG_DISABLED, PERF_TYPE_BREAKPOINT,
    };
    with_setup(|| {
        let watch = |bp_type: u32, addr: u64, len: u64| PerfEventAttr {
            bp_type,
            bp_addr_or_config1: addr,
            bp_len_or_config2: len,
            ..attr_of(PERF_TYPE_BREAKPOINT, 0, 0)
        };
        for (attr, what) in [
            (watch(0, 0x1_0000, 8), "an empty breakpoint was accepted"),
            (
                watch(HW_BREAKPOINT_W, 0x1_0001, 8),
                "a breakpoint across an alignment boundary was accepted",
            ),
            (
                watch(HW_BREAKPOINT_X, 0x1_0000, 1),
                "an instruction breakpoint of another length than long was accepted",
            ),
            (
                watch(HW_BREAKPOINT_W, 0xffff_8000_0000_0000, 8),
                "a breakpoint on a kernel address was accepted",
            ),
        ] {
            if open(&attr, 0, -1, -1) != Some(EINVAL) {
                return Err(what);
            }
        }
        let write = open_fd(&watch(HW_BREAKPOINT_W, 0x1_0000, 8), 0, -1, -1)?;
        let execute = open_fd(&watch(HW_BREAKPOINT_X, 0x2_0000, 8), 0, -1, -1)?;
        // The event's number in the registers is its place among the task's.
        let state = narf_scheduler::UserState::default();
        let hit = |numbers: u8, step: bool| {
            narf_lib::sync::without_interrupts(|| {
                crate::perf_event::on_user_breakpoints(numbers, step, &state)
            })
        };
        // A write traps after the access and an instruction before it; a step
        // that comes with an instruction breakpoint puts it off.
        let resumes = (hit(1, false), hit(2, false), hit(2, true));
        if resumes != (false, true, false) {
            return Err("RF is not set for just the instruction breakpoint");
        }
        let counts = (read_words::<1>(write), read_words::<1>(execute));
        if counts != (Some([1]), Some([1])) {
            return Err("a breakpoint did not count its hits");
        }
        // `sig_data` can change with the breakpoint
        // (`perf_event_modify_copy_attr`).
        let modified = PerfEventAttr {
            sig_data: 7,
            ..watch(HW_BREAKPOINT_W, 0x3_0000, 4)
        };
        let differs = PerfEventAttr {
            sample_type: PERF_SAMPLE_IP,
            ..modified
        };
        let change = |attr: &PerfEventAttr| {
            ioctl(
                write,
                PERF_EVENT_IOC_MODIFY_ATTRIBUTES,
                attr as *const _ as u64,
            )
        };
        if change(&differs) != Some(EINVAL) || change(&modified) != Some(0) {
            return Err("a change of more than the breakpoint was taken, or one of it refused");
        }
        let _ = hit(1, false);
        if read_words::<1>(write) != Some([2]) {
            return Err("a changed breakpoint stopped counting");
        }
        let disabled = PerfEventAttr {
            flags: PERF_ATTR_FLAG_DISABLED,
            ..watch(HW_BREAKPOINT_W, 0x4_0000, 8)
        };
        let more = [
            open_fd(&disabled, 0, -1, -1)?,
            open_fd(&disabled, 0, -1, -1)?,
        ];
        if open(&disabled, 0, -1, -1) != Some(-crate::errno::ENOSPC) {
            return Err("a fifth breakpoint of a task was not ENOSPC");
        }
        close(more[0]);
        let again = open_fd(&disabled, 0, -1, -1)?;
        for fd in [again, more[1], execute, write] {
            close(fd);
        }
        if narf_lib::sync::without_interrupts(|| {
            crate::perf_event::on_user_breakpoints(0xf, false, &state)
        }) {
            return Err("a closed breakpoint is still installed");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_breakpoints);

/// Breakpoints of an arm64 CPU: which exception is for which event, that
/// breakpoints and watchpoints are counted apart, and that one which becomes the
/// other needs a register of that kind (`modify_bp_slot`).
#[cfg(target_arch = "aarch64")]
fn smoke_abi_perf_arm64_breakpoints() -> TestResult {
    use narf_arch::aarch64::debug;
    use narf_linux_perf_uapi::{HW_BREAKPOINT_W, HW_BREAKPOINT_X, PERF_TYPE_BREAKPOINT};
    const ENOSPC: i64 = -crate::errno::ENOSPC;
    with_setup(|| {
        let watch = |bp_type: u32, addr: u64| PerfEventAttr {
            bp_type,
            bp_addr_or_config1: addr,
            bp_len_or_config2: 8,
            ..attr_of(PERF_TYPE_BREAKPOINT, 0, 0)
        };
        if open(&watch(HW_BREAKPOINT_W, 0x1_0001), 0, -1, -1) != Some(EINVAL) {
            return Err("a watchpoint of more than eight aligned bytes was accepted");
        }
        let (breakpoints, _, _) = debug::slots();
        let write = open_fd(&watch(HW_BREAKPOINT_W, 0x1_0000), 0, -1, -1)?;
        let mut execute = alloc::vec![open_fd(&watch(HW_BREAKPOINT_X, 0x2_0000), 0, -1, -1)?];
        let hits = narf_lib::sync::without_interrupts(|| {
            let hits = [
                debug::breakpoints_at(0x2_0000),
                debug::watchpoints_at(0x1_0004, true),
                debug::watchpoints_at(0x1_0004, false),
                debug::breakpoints_at(0x2_0004),
            ];
            hit_breakpoints(hits[0].perf);
            hits.map(|hits| (hits.perf.count_ones(), hits.task))
        });
        if hits != [(1, false), (1, false), (0, false), (0, false)] {
            return Err("an exception is not for the breakpoint that is there");
        }
        let counts = (read_words::<1>(write), read_words::<1>(execute[0]));
        if counts != (Some([0]), Some([1])) {
            return Err("a hit was not counted by its event alone");
        }
        while let Some(fd @ 0..) = open(&watch(HW_BREAKPOINT_X, 0x2_0000), 0, -1, -1) {
            execute.push(fd as u64);
        }
        if execute.len() != breakpoints {
            return Err("a task has not as many breakpoints as the CPU, beside its watchpoint");
        }
        let becomes = watch(HW_BREAKPOINT_X, 0x3_0000);
        let change = || {
            ioctl(
                write,
                PERF_EVENT_IOC_MODIFY_ATTRIBUTES,
                &becomes as *const _ as u64,
            )
        };
        let full = change();
        if let Some(fd) = execute.pop() {
            close(fd);
        }
        let free = change();
        execute.push(write);
        let more = open(&watch(HW_BREAKPOINT_X, 0x2_0000), 0, -1, -1);
        for fd in execute {
            close(fd);
        }
        if (full, free, more) != (Some(ENOSPC), Some(0), Some(ENOSPC)) {
            return Err("a watchpoint became a breakpoint without a register for it");
        }
        if debug::breakpoints_at(0x3_0000) != debug::Hits::default() {
            return Err("a closed breakpoint is still installed");
        }
        Ok(())
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_arm64_breakpoints);

/// The running task hits the perf breakpoints `numbers` of this CPU.
fn hit_breakpoints(numbers: u32) {
    #[cfg(target_arch = "x86_64")]
    let hit = || {
        let state = narf_scheduler::UserState::default();
        let _ = crate::perf_event::on_user_breakpoints(numbers as u8, false, &state);
    };
    #[cfg(target_arch = "aarch64")]
    let hit = || {
        let state = narf_interrupts::InterruptedUserState {
            user: true,
            abi: 1,
            ip: 0,
            sp: 0,
            regs: [0; 34],
        };
        crate::perf_event::on_user_breakpoints(numbers, &state);
    };
    narf_lib::sync::without_interrupts(hit);
}

/// Each task that inherited a breakpoint has its own count of the hits, for the
/// `PERF_RECORD_READ` at its end.
fn smoke_abi_perf_breakpoint_hits_of_a_thread() -> TestResult {
    use narf_linux_perf_uapi::{HW_BREAKPOINT_W, PERF_TYPE_BREAKPOINT};
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let child = FAKE_TASK + 1;
        let attr = PerfEventAttr {
            bp_type: HW_BREAKPOINT_W,
            bp_addr_or_config1: 0x1_0000,
            bp_len_or_config2: 8,
            ..attr_of(
                PERF_TYPE_BREAKPOINT,
                0,
                PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_INHERIT_STAT,
            )
        };
        let fd = open_fd(&attr, 0, cpu, -1)?;
        let ring = map(fd)?;
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        narf_lib::sync::without_interrupts(|| {
            let hit = || hit_breakpoints(1);
            hit();
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            crate::perf_event::on_task_switch(child, true);
            hit();
            hit();
            crate::perf_event::on_task_switch(child, false);
            crate::perf_event::on_task_switch(FAKE_TASK, true);
        });
        crate::perf_event::on_thread_exit(child, child);
        let found = (header(&ring, 0), word(&ring, 1, 16));
        let total = read_words::<1>(fd);
        drop(ring);
        close(fd);
        if found != ((PERF_RECORD_READ, 0, 24), 2) {
            return Err("a thread's hits are not in its PERF_RECORD_READ");
        }
        if total != Some([3]) {
            return Err("a breakpoint does not count the hits of every task");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_breakpoint_hits_of_a_thread
);

/// `perf_callchain_deferred_output`: an event of the task gets the frames under
/// their cookie, and so does one of its CPU that is among `pmu_sb_events`.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_deferred_callchain_record() -> TestResult {
    use narf_linux_perf_uapi::{PERF_ATTR_FLAG_DEFER_OUTPUT, PERF_RECORD_CALLCHAIN_DEFERRED};
    const COOKIE: u64 = 0x5_0000_0001;
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let own = open_fd(&dummy(PERF_ATTR_FLAG_DEFER_OUTPUT), 0, -1, -1)?;
        let own_ring = map(own)?;
        let wide_attr = dummy(PERF_ATTR_FLAG_DEFER_OUTPUT | PERF_ATTR_FLAG_NAMESPACES);
        let heard = PerfEventAttr {
            flags: PERF_ATTR_FLAG_DEFER_OUTPUT | PERF_ATTR_FLAG_KSYMBOL,
            ..wide_attr
        };
        let wide = open_fd(&heard, -1, cpu, -1)?;
        let wide_ring = map(wide)?;
        // attr.namespaces is not one of the bits of is_sb_event.
        let deaf = open_fd(&wide_attr, -1, cpu, -1)?;
        let deaf_ring = map(deaf)?;
        crate::perf_event::deferred::tell_for_test(COOKIE, &[0x40_1000, 0x40_2000]);
        let record = |ring: &MmapBacking| {
            let words = [8, 16, 24, 32].map(|at| word(ring, 1, at));
            (header(ring, 0), words, head(ring))
        };
        let expected = (
            (
                PERF_RECORD_CALLCHAIN_DEFERRED,
                narf_linux_perf_uapi::PERF_RECORD_MISC_USER,
                40,
            ),
            [COOKIE, 2, 0x40_1000, 0x40_2000],
            40,
        );
        let found = (record(&own_ring), record(&wide_ring), head(&deaf_ring));
        drop((own_ring, wide_ring, deaf_ring));
        for fd in [own, wide, deaf] {
            close(fd);
        }
        if found.0 != expected {
            return Err("a task's event did not get its deferred call chain");
        }
        if (found.1, found.2) != (expected, 0) {
            return Err("a deferred call chain went to the wrong events of the CPU");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_deferred_callchain_record
);

/// `perf_event_text_poke_output`: the address, both lengths and both texts,
/// filled up to a whole word.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_text_poke_record() -> TestResult {
    use narf_linux_perf_uapi::{
        PERF_ATTR_FLAG_TEXT_POKE, PERF_RECORD_MISC_KERNEL, PERF_RECORD_TEXT_POKE,
    };
    const ADDR: u64 = 0xffff_ffff_8000_1000;
    with_setup(|| {
        let fd = open_fd(&dummy(PERF_ATTR_FLAG_TEXT_POKE), 0, -1, -1)?;
        let ring = map(fd)?;
        let other = open_fd(&dummy(0), 0, -1, -1)?;
        let other_ring = map(other)?;
        crate::perf_event::text_poke_for_test(ADDR, &[1, 2, 3, 4], &[5, 6, 7, 8]);
        let found = (
            header(&ring, 0),
            [8, 16, 24].map(|at| word(&ring, 1, at)),
            head(&ring),
        );
        let unasked = head(&other_ring);
        drop((ring, other_ring));
        close(fd);
        close(other);
        let expected = (
            (PERF_RECORD_TEXT_POKE, PERF_RECORD_MISC_KERNEL, 32),
            [ADDR, 0x0403_0201_0004_0004, 0x0807_0605],
            32,
        );
        if found != expected || unasked != 0 {
            return Err("PERF_RECORD_TEXT_POKE is not laid out as Linux's");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("syscall_abi/perf_records", smoke_abi_perf_text_poke_record);

/// `perf_try_init_event` looks at the registers once the PMU has the event: a
/// tracepoint that does not exist is `EINVAL` first, and the bits count whether
/// they are sampled or not.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_extended_registers_come_last() -> TestResult {
    use narf_linux_perf_uapi::{PERF_SAMPLE_BRANCH_ANY, PERF_SAMPLE_BRANCH_STACK};
    const XMM0: u64 = 1 << 32;
    /// No tracepoint has this id.
    const MISSING: u64 = 0xffff;
    with_setup(|| {
        let extended = PerfEventAttr {
            sample_regs_intr: XMM0,
            ..dummy(0)
        };
        let missing = PerfEventAttr {
            sample_regs_intr: XMM0,
            ..attr_of(narf_linux_perf_uapi::PERF_TYPE_TRACEPOINT, MISSING, 0)
        };
        let branches = PerfEventAttr {
            sample_type: PERF_SAMPLE_BRANCH_STACK,
            branch_sample_type: PERF_SAMPLE_BRANCH_ANY,
            ..missing
        };
        for (attr, errno) in [
            (&extended, crate::errno::EOPNOTSUPP),
            (&missing, crate::errno::EINVAL),
            (&branches, crate::errno::EOPNOTSUPP),
        ] {
            if open(attr, 0, -1, -1) != Some(-errno) {
                return Err("extended registers were refused in another order than Linux's");
            }
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_extended_registers_come_last
);

/// `find_get_context`: a target that has given up its events is `ESRCH`, also
/// for an event that does not fit its group.
fn smoke_abi_perf_exited_target_comes_first() -> TestResult {
    use narf_linux_perf_uapi::PERF_ATTR_FLAG_USE_CLOCKID;
    const CLOCK_MONOTONIC: i32 = 1;
    with_setup(|| {
        let leader = open_fd(&dummy(0), 0, -1, -1)?;
        let other_clock = PerfEventAttr {
            clockid: CLOCK_MONOTONIC,
            ..dummy(PERF_ATTR_FLAG_USE_CLOCKID)
        };
        if open(&other_clock, 0, -1, leader as i32) != Some(-crate::errno::EINVAL) {
            close(leader);
            return Err("a group took an event with another clock");
        }
        let exited = |on: bool| {
            crate::task::with_task_ref(FAKE_TASK, |task| {
                task.perf_exited
                    .store(on, core::sync::atomic::Ordering::SeqCst);
            })
        };
        let marked = exited(true);
        let result = open(&other_clock, 0, -1, leader as i32);
        let _ = exited(false);
        close(leader);
        if marked.is_some() && result != Some(-crate::errno::ESRCH) {
            return Err("a target that has exited was not ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_exited_target_comes_first
);

/// A `PERF_SAMPLE_READ` has the counts of the group at the overflow, whatever
/// is counted before the sample is written (`perf_output_read_group`).
fn smoke_abi_perf_sample_read_is_of_the_overflow() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let sampled = PerfEventAttr {
            sample_period_or_freq: 1,
            sample_type: PERF_SAMPLE_READ,
            read_format: PERF_FORMAT_GROUP,
            ..attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS_MAJ, 0)
        };
        let counted = attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS_MIN, 0);
        let leader = open_fd(&sampled, 0, cpu, -1)?;
        let member = open_fd(&counted, 0, cpu, leader as i32)?;
        let ring = map(leader)?;
        // No drain of the samples comes in between.
        narf_lib::sync::without_interrupts(|| {
            for _ in 0..3 {
                narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS_MIN);
                narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS_MAJ);
            }
        });
        crate::perf_event::drain_irq_samples();
        let samples = [0u64, 32, 64].map(|at| {
            let words = [8, 16, 24].map(|word_at| word(&ring, 1, at + word_at));
            (header(&ring, at).0, words)
        });
        drop(ring);
        close(member);
        close(leader);
        if samples != [1, 2, 3].map(|count| (PERF_RECORD_SAMPLE, [2, count, count])) {
            return Err("a sample has not the counts of its own overflow");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_sample_read_is_of_the_overflow
);

/// `perf_event_throttle` stops every event of the group: a CPU's software event
/// and its clock count nothing of what comes before the next tick.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_throttled_group_stands_still() -> TestResult {
    with_setup(|| {
        let cpu = narf_lib::percpu::current_cpu() as i32;
        let faults = attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS_MAJ, 0);
        let clock = attr_of(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK, 0);
        let faults_fd = open_fd(&faults, -1, cpu, -1)?;
        let clock_fd = open_fd(&clock, -1, cpu, -1)?;
        let counted = [faults_fd, clock_fd].map(|fd| {
            crate::perf_event::counted_around_throttle_for_test(fd as u32, || {
                narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS_MAJ);
                let start = narf_time::local_clock();
                while narf_time::local_clock() == start {
                    core::hint::spin_loop();
                }
            })
        });
        close(faults_fd);
        close(clock_fd);
        if counted[0] != Some((0, 1)) {
            return Err("a CPU's software event did not stop with its throttled group");
        }
        if !matches!(counted[1], Some((0, 1..))) {
            return Err("a clock did not stop with its throttled group");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_records",
    smoke_abi_perf_throttled_group_stands_still
);
