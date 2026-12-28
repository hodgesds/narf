// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `bpf(2)` and perf events: programs of an event's overflows, the array of
//! events that programs write to, and links to events.
//!
//! No counter overflows here. `bpf_allows_for_test` runs an event's program as
//! the handler of its overflow does.

use super::*;
use crate::perf_event::bpf_allows_for_test as allows;
use alloc::string::String;
use alloc::vec::Vec;
use narf_bpf::prog::{BPF_PROG_TYPE_PERF_EVENT, BPF_PROG_TYPE_TRACEPOINT, PERF_REGS_WORDS};
use narf_lib::tracepoint::Tp;
use narf_linux_perf_uapi::{
    PERF_COUNT_SW_BPF_OUTPUT, PERF_COUNT_SW_CONTEXT_SWITCHES, PERF_COUNT_SW_DUMMY,
};

const BPF_MAP_TYPE_PERF_EVENT_ARRAY: u32 = 4;
const BPF_MAP_TYPE_STACK_TRACE: u32 = 7;
const BPF_F_STACK_BUILD_ID: u32 = 1 << 5;
const BPF_F_PRESERVE_ELEMS: u32 = 1 << 11;
const BPF_PERF_EVENT: u32 = 41;
const BPF_LINK_TYPE_PERF_EVENT: u32 = 7;
const PERF_LINK_INFO_LEN: u32 = 48;
/// `PERF_EVENT_IOC_ENABLE`.
const IOC_ENABLE: u64 = 0x2400;
/// Linux's own, which these commands let out.
const ENOTSUPP: i64 = -524;

fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let mut bytes = [0u8; 8];
    bytes[0] = code;
    bytes[1] = (src << 4) | dst;
    bytes[2..4].copy_from_slice(&off.to_le_bytes());
    bytes[4..].copy_from_slice(&imm.to_le_bytes());
    bytes
}

fn exit() -> [u8; 8] {
    insn(0x95, 0, 0, 0, 0)
}

/// `call name`, for one of NARF's kfuncs.
fn kfunc(name: &str) -> [u8; 8] {
    insn(0x85, 0, 2, 0, narf_bpf::kfunc::id_for(name))
}

/// `return r0 == 0;`, for what a kfunc left there.
fn succeeded() -> [[u8; 8]; 5] {
    [
        insn(0x15, 0, 0, 2, 0),
        insn(0xb7, 0, 0, 0, 0),
        exit(),
        insn(0xb7, 0, 0, 0, 1),
        exit(),
    ]
}

/// `return ctx->sample_period - ctx->addr;`
fn period_is_not_addr() -> Vec<u8> {
    let at = |word: usize| (8 * word) as i16;
    [
        insn(0x79, 0, 1, at(PERF_REGS_WORDS), 0),
        insn(0x79, 2, 1, at(PERF_REGS_WORDS + 1), 0),
        insn(0x1f, 0, 2, 0, 0),
        exit(),
    ]
    .concat()
}

/// `long data = 0x0abcdef0; return !bpf_perf_event_output(ctx, map, index,
/// &data, 8);`
fn output_to(map: i64, index: i32) -> Vec<u8> {
    let mut code = [
        insn(0x7a, 10, 0, -8, 0x0abc_def0),
        insn(0x18, 2, 1, 0, map as i32),
        insn(0, 0, 0, 0, 0),
        insn(0xb7, 3, 0, 0, index),
        insn(0xbf, 4, 10, 0, 0),
        insn(0x07, 4, 0, 0, -8),
        insn(0xb7, 5, 0, 0, 8),
        kfunc("bpf_perf_event_output"),
    ]
    .concat();
    code.extend_from_slice(&succeeded().concat());
    code
}

/// `struct bpf_perf_event_value value; return !bpf_perf_event_read_value(map,
/// index, &value, 24);`
fn read_of(map: i64, index: i32) -> Vec<u8> {
    let mut code = [
        insn(0x7a, 10, 0, -8, 0),
        insn(0x7a, 10, 0, -16, 0),
        insn(0x7a, 10, 0, -24, 0),
        insn(0x18, 1, 1, 0, map as i32),
        insn(0, 0, 0, 0, 0),
        insn(0xb7, 2, 0, 0, index),
        insn(0xbf, 3, 10, 0, 0),
        insn(0x07, 3, 0, 0, -24),
        insn(0xb7, 4, 0, 0, 24),
        kfunc("bpf_perf_event_read_value"),
    ]
    .concat();
    code.extend_from_slice(&succeeded().concat());
    code
}

/// `return ctx->addr == addr;`
fn addr_is(addr: i32) -> Vec<u8> {
    let mut code = [
        insn(0x79, 0, 1, (8 * (PERF_REGS_WORDS + 1)) as i16, 0),
        insn(0x17, 0, 0, 0, addr),
    ]
    .concat();
    code.extend_from_slice(&succeeded().concat());
    code
}

/// `u64 entry = 0; return bpf_get_stack(ctx, &entry, 8, BPF_F_USER_STACK) ==
/// -EFAULT;`
fn lacks_user_stack() -> Vec<u8> {
    let mut code = [
        insn(0x7a, 10, 0, -8, 0),
        insn(0xbf, 2, 10, 0, 0),
        insn(0x07, 2, 0, 0, -8),
        insn(0xb7, 3, 0, 0, 8),
        insn(0xb7, 4, 0, 0, 1 << 8),
        kfunc("bpf_get_stack"),
        insn(0x07, 0, 0, 0, 14),
    ]
    .concat();
    code.extend_from_slice(&succeeded().concat());
    code
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn ioctl(fd: i64, command: u64, argument: u64) -> Option<i64> {
    let args = a2(fd as u64, command, argument);
    call(Syscall::Ioctl.raw(), args)
}

/// A new event of the test's task, disabled.
fn event(ty: u32, config: u64) -> Result<i64, &'static str> {
    open_event_of_type(ty, config)
        .map(i64::from)
        .ok_or("an event was not opened")
}

fn loaded(ty: u32, insns: &[u8]) -> Result<i64, &'static str> {
    load_prog(ty, insns)
        .filter(|fd| *fd >= 0)
        .ok_or("a program was not loaded")
}

fn made(fd: Option<i64>) -> Result<i64, &'static str> {
    fd.filter(|fd| *fd >= 0).ok_or("a map was not made")
}

/// One command on the element `key` of a map of 4-byte keys and values.
fn on_element(cmd: u64, map: i64, key: u32, value: u32, flags: u64) -> Option<i64> {
    let (key, mut value) = (key, value);
    elem(
        cmd,
        map,
        &raw const key as u64,
        &raw mut value as u64,
        flags,
    )
}

fn put_event(map: i64, key: u32, event: i64) -> Option<i64> {
    on_element(BPF_MAP_UPDATE_ELEM, map, key, event as u32, BPF_ANY)
}

fn delete(map: i64, key: u32) -> Option<i64> {
    on_element(BPF_MAP_DELETE_ELEM, map, key, 0, 0)
}

/// `bpf_overflow_handler`: a program of the event sees the period and the
/// address, and its value decides what the overflow comes to. One that another
/// program keeps from running drops the overflow.
fn smoke_abi_bpf_perf_event_program_decides() -> TestResult {
    with_setup(|| {
        let ev = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &period_is_not_addr())?;
        let other = loaded(BPF_PROG_TYPE_TRACING, &ret_imm(1))?;
        if allows(ev as u32, 5, 5) != Some(true) {
            return Err("an event without a program dropped an overflow");
        }
        if ioctl(ev, PERF_EVENT_IOC_SET_BPF, other as u64) != Some(EINVAL) {
            return Err("an event took a program of another type");
        }
        if ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog as u64) != Some(0) {
            return Err("an event refused a program of its type");
        }
        // "if (event->prog) return -EEXIST;" comes before the type.
        if ioctl(ev, PERF_EVENT_IOC_SET_BPF, other as u64) != Some(EEXIST) {
            return Err("an event with a program did not say EEXIST");
        }
        close(prog);
        if allows(ev as u32, 5, 5) != Some(false) || allows(ev as u32, 5, 6) != Some(true) {
            return Err("the program's value did not decide about the overflow");
        }
        let nested = narf_lib::sync::without_interrupts(|| {
            let _active = narf_bpf::perf::activate();
            allows(ev as u32, 5, 6)
        });
        if nested != Some(false) || allows(ev as u32, 5, 6) != Some(true) {
            return Err("an overflow within a program was not dropped");
        }
        // PERF_EVENT_IOC_QUERY_BPF is about tracepoints.
        let mut query = [1u32, 0, 0];
        if ioctl(ev, 0xc008_240a, query.as_mut_ptr() as u64) != Some(EINVAL) {
            return Err("QUERY_BPF answered for an event that is no tracepoint's");
        }

        // The other way round: a tracepoint takes no program of this type.
        let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &ret_imm(1))?;
        let hits = event(PERF_TYPE_TRACEPOINT_, u64::from(Tp::SchedSwitch.id()))?;
        if ioctl(hits, PERF_EVENT_IOC_SET_BPF, prog as u64) != Some(EINVAL) {
            return Err("a tracepoint took a perf event program");
        }
        for fd in [ev, other, prog, hits] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_event_program_decides
);

/// What `perf_event_prog_type` programs need to load, and that they have no test
/// run.
fn smoke_abi_bpf_perf_event_program_load() -> TestResult {
    with_setup(|| {
        // Past the end of struct bpf_perf_event_data.
        let mut past = [insn(0x79, 0, 1, 0, 0), exit()].concat();
        past[2..4].copy_from_slice(&((8 * (PERF_REGS_WORDS + 2)) as i16).to_le_bytes());
        if load_prog(BPF_PROG_TYPE_PERF_EVENT, &past) != Some(EINVAL) {
            return Err("a perf event program read past its context");
        }
        let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &ret_imm(1))?;
        let mut attr = [0u8; ATTR_LEN];
        put_u32(&mut attr, 0, prog as u32);
        if bpf(BPF_PROG_TEST_RUN, &attr) != Some(ENOTSUPP) {
            return Err("a perf event program had a test run");
        }
        // A program type that asks for no more than CAP_BPF still needs
        // CAP_PERFMON to read events.
        let map = made(create_map(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1))?;
        with_caps_only(1000, &[CAP_BPF]);
        let refused = load_prog(BPF_PROG_TYPE_SOCKET_FILTER, &read_of(map, 0));
        restore_bpf_privilege();
        if refused != Some(EINVAL) {
            return Err("reading events did not take CAP_PERFMON");
        }
        // And to output the address in a pointer: here r10 is at r10 - 8.
        let number = output_to(map, 0);
        let mut pointer = number.clone();
        pointer[..8].copy_from_slice(&insn(0x7b, 10, 10, -8, 0));
        with_caps_only(1000, &[CAP_BPF]);
        let refused = load_prog(BPF_PROG_TYPE_SOCKET_FILTER, &pointer);
        let taken = load_prog(BPF_PROG_TYPE_SOCKET_FILTER, &number);
        restore_bpf_privilege();
        if refused != Some(EINVAL) {
            return Err("a pointer's output did not take CAP_PERFMON");
        }
        close(made(taken)?);
        close(loaded(BPF_PROG_TYPE_SOCKET_FILTER, &pointer)?);
        close(map);
        close(prog);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_event_program_load
);

/// At a context switch there is no telling whose user mode is in place, so a
/// program is refused the stack of it. Another event's program of a task without a
/// user mode gets an empty one.
fn smoke_abi_bpf_perf_switch_program_stack() -> TestResult {
    with_setup(|| {
        for (config, lacks) in [
            (PERF_COUNT_SW_CONTEXT_SWITCHES, true),
            (PERF_COUNT_SW_DUMMY, false),
        ] {
            let ev = event(PERF_TYPE_SOFTWARE_, config)?;
            let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &lacks_user_stack())?;
            if ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog as u64) != Some(0) {
                return Err("a software event refused a program");
            }
            if allows(ev as u32, 1, 0) != Some(lacks) {
                return Err("the user stack at a switch is not an error, or another is");
            }
            close(prog);
            close(ev);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_switch_program_stack
);

/// What `emit` leaves in a new ring of the event `fd`.
fn ring_after(
    fd: i64,
    emit: impl FnOnce() -> Result<(), &'static str>,
) -> Result<Vec<u8>, &'static str> {
    /// For another CPU that is at it already.
    const PATIENCE_NS: u64 = 1_000_000_000;
    let ops = crate::fd::with_table(FAKE_TASK, |table| {
        table.get(fd as u32).map(|entry| entry.ops.clone())
    })
    .flatten()
    .ok_or("the event's descriptor is gone")?;
    let ring = ops
        .mmap_backing(0, 2 * 4096)
        .map_err(|_| "the event's ring was not mapped")?;
    emit()?;
    let head = narf_memory::PhysAddr::new(ring.frames[0] + 1024).kernel_ptr::<u64>();
    let since = narf_time::monotonic_ns();
    let len = loop {
        crate::perf_event::drain_irq_samples();
        // SAFETY: `ops` and `ring` keep the ring's first page.
        let len = unsafe { core::ptr::read_volatile(head) } as usize;
        if len != 0 || narf_time::monotonic_ns().saturating_sub(since) > PATIENCE_NS {
            break len;
        }
        core::hint::spin_loop();
    };
    if len > 4096 {
        return Err("more was sampled than the ring holds");
    }
    let data = narf_memory::PhysAddr::new(ring.frames[1]).kernel_ptr::<u8>();
    // SAFETY: as above for its second page, which has `len` bytes of records.
    Ok(unsafe { core::slice::from_raw_parts(data, len) }.to_vec())
}

/// `bpf_perf_event_output` and `bpf_perf_event_read_value`, from a program to the
/// ring of the event that the map has at the index.
fn smoke_abi_bpf_perf_event_output() -> TestResult {
    with_setup(|| {
        let map = made(create_map(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 2))?;
        let output = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_BPF_OUTPUT)?;
        if ioctl(output, IOC_ENABLE, 0) != Some(0) || put_event(map, 1, output) != Some(0) {
            return Err("an event was not put in the array");
        }
        // Whether the program that calls it had success.
        let succeeds = |insns: &[u8]| {
            let ev = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
            let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, insns)?;
            let set = ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog as u64);
            let answer = allows(ev as u32, 1, 0);
            close(prog);
            close(ev);
            if set != Some(0) {
                return Err("an event refused a program of its type");
            }
            answer.ok_or("the event is gone")
        };
        // No ring yet, no element, and past the end of the map.
        for index in [1, 0, 2] {
            if succeeds(&output_to(map, index))? {
                return Err("bpf_perf_event_output had nowhere to go and did");
            }
        }
        let mut sample = ring_after(output, || {
            if succeeds(&output_to(map, 1))? {
                Ok(())
            } else {
                Err("bpf_perf_event_output failed")
            }
        })?;
        // PERF_RECORD_SAMPLE with a size of data that makes a whole number of
        // words with itself.
        let mut expected = Vec::new();
        expected.extend_from_slice(&9u32.to_ne_bytes());
        expected.extend_from_slice(&[0, 0, 24, 0]);
        expected.extend_from_slice(&12u32.to_ne_bytes());
        expected.extend_from_slice(&0x0abc_def0u64.to_ne_bytes());
        expected.extend_from_slice(&[0; 4]);
        // Not the mode of the CPU.
        if let Some(misc) = sample.get_mut(4..6) {
            misc.fill(0);
        }
        if sample != expected {
            return Err("the program's sample is not what the ring has");
        }

        if !succeeds(&read_of(map, 1))? || succeeds(&read_of(map, 0))? {
            return Err("bpf_perf_event_read_value did not find the event");
        }
        // Only an event for output takes any.
        let clock = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        if put_event(map, 0, clock) != Some(0) || succeeds(&output_to(map, 0))? {
            return Err("bpf_perf_event_output wrote to a counting event");
        }
        for fd in [clock, output, map] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/bpf_perf", smoke_abi_bpf_perf_event_output);

/// The running task hits the first perf breakpoint of this CPU in user mode.
fn hit_breakpoint() {
    #[cfg(target_arch = "x86_64")]
    let hit = || {
        let state = narf_scheduler::UserState::default();
        let _ = crate::perf_event::on_user_breakpoints(1, false, &state);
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
        crate::perf_event::on_user_breakpoints(1, &state);
    };
    narf_lib::sync::without_interrupts(hit);
}

/// A program of a breakpoint event runs at a hit and is told the first byte that
/// is watched, which is not what an arm64 register holds.
fn smoke_abi_bpf_perf_breakpoint_program() -> TestResult {
    use narf_linux_perf_uapi::{PerfEventAttr, HW_BREAKPOINT_W, PERF_TYPE_BREAKPOINT};
    const WATCHED: u64 = 0x1_0004;
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: PERF_TYPE_BREAKPOINT,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            sample_period_or_freq: 1,
            sample_type: 1 << 3, // PERF_SAMPLE_ADDR
            bp_type: HW_BREAKPOINT_W,
            bp_addr_or_config1: WATCHED,
            bp_len_or_config2: 4,
            ..PerfEventAttr::default()
        };
        let ev = call(
            Syscall::PerfEventOpen.raw(),
            a3(&raw const attr as u64, 0, -1i32 as u64, -1i32 as u64),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("a breakpoint event was not opened")?;
        let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &addr_is(WATCHED as i32))?;
        if ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog as u64) != Some(0) {
            return Err("a breakpoint event refused a program");
        }
        // A program that is told anything else drops the hit.
        let sample = ring_after(ev, || {
            hit_breakpoint();
            Ok(())
        })?;
        if sample.len() != 16 || sample[8..] != WATCHED.to_ne_bytes() {
            return Err("the program of a breakpoint event was not told what is watched");
        }
        close(prog);
        close(ev);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_breakpoint_program
);

/// `perf_event_array_map_ops` and its errors.
fn smoke_abi_bpf_perf_event_array_commands() -> TestResult {
    with_setup(|| {
        const KIND: u32 = BPF_MAP_TYPE_PERF_EVENT_ARRAY;
        // array_map_alloc_check and fd_array_map_alloc_check.
        for (key, value, entries, flags) in [
            (8, 4, 4, 0),
            (4, 8, 4, 0),
            (4, 4, 0, 0),
            (4, 4, 4, BPF_F_NO_PREALLOC),
            (4, 4, 4, BPF_F_MMAPABLE),
            (4, 4, 4, BPF_F_STACK_BUILD_ID),
        ] {
            if create_map_flags(KIND, key, value, entries, flags) != Some(EINVAL) {
                return Err("an array of events was made with bad attributes");
            }
        }
        if create_map_flags(BPF_MAP_TYPE_ARRAY, 4, 4, 4, BPF_F_PRESERVE_ELEMS) != Some(EINVAL) {
            return Err("BPF_F_PRESERVE_ELEMS made another map");
        }
        let map = made(create_map(KIND, 4, 4, 2))?;
        let ev = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        let update =
            |key, value: i64, flags| on_element(BPF_MAP_UPDATE_ELEM, map, key, value as u32, flags);
        let wrong = [
            (update(0, ev, BPF_NOEXIST), EINVAL),
            (update(0, ev, BPF_EXIST), EINVAL),
            (update(2, ev, BPF_ANY), E2BIG),
            (update(0, map, BPF_ANY), EBADF),
            (update(0, 4095, BPF_ANY), EBADF),
            (delete(map, 0), ENOENT),
            (delete(map, 2), E2BIG),
            (on_element(BPF_MAP_LOOKUP_ELEM, map, 0, 0, 0), ENOTSUPP),
            (
                on_element(BPF_MAP_LOOKUP_AND_DELETE_ELEM, map, 0, 0, 0),
                ENOTSUPP,
            ),
        ];
        if wrong.iter().any(|(got, want)| *got != Some(*want)) {
            return Err("a command on an array of events has another errno");
        }
        for cmd in [
            BPF_MAP_LOOKUP_BATCH,
            BPF_MAP_LOOKUP_AND_DELETE_BATCH,
            BPF_MAP_UPDATE_BATCH,
            BPF_MAP_DELETE_BATCH,
        ] {
            let mut attr = [0u8; ATTR_LEN];
            put_u32(&mut attr, BA_MAP_FD, map as u32);
            if bpf(cmd, &attr) != Some(ENOTSUPP) {
                return Err("an array of events has batches");
            }
        }
        // An element is replaced, and found by its index.
        if update(1, ev, BPF_ANY) != Some(0)
            || update(1, ev, BPF_ANY) != Some(0)
            || delete(map, 1) != Some(0)
            || delete(map, 1) != Some(ENOENT)
        {
            return Err("an element of an array of events was not set and removed");
        }
        // BPF_MAP_FREEZE: "map is read-only from the syscall side".
        if freeze_map(map) != Some(0) || update(1, ev, BPF_ANY) != Some(EPERM) {
            return Err("a frozen array of events was changed");
        }
        close(ev);
        close(map);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_event_array_commands
);

/// `perf_event_fd_array_release`: an element goes with the file that it was set
/// through, whoever else has the map, unless `BPF_F_PRESERVE_ELEMS` keeps it.
fn smoke_abi_bpf_perf_event_array_lifetime() -> TestResult {
    with_setup(|| {
        const AT: &str = "/bpf-perf-array";
        const MAP_FLAGS: usize = 20;
        let ev = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        for (flags, left) in [(0, Some(ENOENT)), (BPF_F_PRESERVE_ELEMS, Some(0))] {
            let map = made(create_map_flags(
                BPF_MAP_TYPE_PERF_EVENT_ARRAY,
                4,
                4,
                2,
                flags,
            ))?;
            let mut info = [0u8; INFO_BUF];
            if obj_info(map, &mut info, MAP_INFO_LEN as u32).0 != Some(0)
                || info_u32(&info, MAP_FLAGS) != flags
            {
                return Err("the map does not tell its flags");
            }
            let second = made(fd_by_id(BPF_MAP_GET_FD_BY_ID, map_id_of(map)?))?;
            if put_event(map, 0, ev) != Some(0) || put_event(second, 1, ev) != Some(0) {
                return Err("an event was not put in the array");
            }
            // A pin is no file.
            with_bpffs(AT, || {
                let pinned = obj_pin(map, &CPath::new("/bpf-perf-array/m"));
                close(map);
                if pinned != Some(0) {
                    return Err("an array of events was not pinned");
                }
                if delete(second, 0) != left {
                    return Err("an element did not go, or stay, as its file closed");
                }
                Ok(())
            })?;
            if delete(second, 1) != Some(0) {
                return Err("an element went with a file that it was not set through");
            }
            close(second);
        }
        close(ev);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_perf_event_array_lifetime
);

/// `stack_trace_map_ops`, for what a syscall may do.
fn smoke_abi_bpf_stack_map_commands() -> TestResult {
    with_setup(|| {
        const KIND: u32 = BPF_MAP_TYPE_STACK_TRACE;
        for (value, flags) in [
            (0, 0),
            (12, 0),
            (8 * 4096, 0),
            (8, BPF_F_STACK_BUILD_ID),
            (8, BPF_F_NO_PREALLOC),
            (8, BPF_F_PRESERVE_ELEMS),
        ] {
            if create_map_flags(KIND, 4, value, 8, flags) != Some(EINVAL) {
                return Err("a stack map was made with bad attributes");
            }
        }
        close(made(create_map_flags(
            KIND,
            4,
            64,
            8,
            BPF_F_STACK_BUILD_ID,
        ))?);
        let map = made(create_map(KIND, 4, 8, 8))?;
        let (key, mut value) = (3u32, 0u64);
        let (key_at, value_at) = (&raw const key as u64, &raw mut value as u64);
        let found = [
            elem(BPF_MAP_LOOKUP_ELEM, map, key_at, value_at, 0),
            elem(BPF_MAP_LOOKUP_AND_DELETE_ELEM, map, key_at, value_at, 0),
            elem(BPF_MAP_DELETE_ELEM, map, key_at, 0, 0),
            elem(BPF_MAP_GET_NEXT_KEY, map, 0, value_at, 0),
        ];
        if found.iter().any(|answer| *answer != Some(ENOENT)) {
            return Err("an empty stack map has a stack");
        }
        if elem(BPF_MAP_UPDATE_ELEM, map, key_at, value_at, BPF_ANY) != Some(EINVAL) {
            return Err("a syscall put a stack in a stack map");
        }
        close(map);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/bpf_perf", smoke_abi_bpf_stack_map_commands);

/// `link_attr` for a perf event, with a cookie.
fn perf_link_attr(prog: i64, event: i64, cookie: u64) -> [u8; ATTR_LEN] {
    let mut attr = link_attr(prog as u32, event as u32, BPF_PERF_EVENT);
    put_u64(&mut attr, 16, cookie);
    attr
}

/// What `/proc/<pid>/fdinfo` adds for the test's file `fd`.
fn fdinfo_of(fd: i64) -> Option<String> {
    let ops = crate::fd::with_table(FAKE_TASK, |table| {
        table.get(fd as u32).map(|entry| entry.ops.clone())
    })
    .flatten()?;
    let mut text = String::new();
    ops.show_fdinfo(&mut text);
    Some(text)
}

/// `bpf_perf_link_attach` and the link that it makes, for an event with a program
/// of its overflows.
fn smoke_abi_bpf_perf_event_link() -> TestResult {
    with_setup(|| {
        const COOKIE: u64 = 0x1122_3344_5566_7788;
        let ev = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        let prog = loaded(BPF_PROG_TYPE_PERF_EVENT, &period_is_not_addr())?;
        let tracing = loaded(BPF_PROG_TYPE_TRACING, &ret_imm(1))?;
        let create = |attr: &[u8; ATTR_LEN]| bpf(BPF_LINK_CREATE, attr);
        let good = perf_link_attr(prog, ev, COOKIE);
        let mut flagged = good;
        put_u32(&mut flagged, 12, 1);
        let mut tailed = good;
        put_u32(&mut tailed, 64, 1);
        let elsewhere = link_attr(prog as u32, fresh_probe(), BPF_TRACE_FENTRY);
        for (attr, errno) in [
            (flagged, EINVAL),
            (tailed, EINVAL),
            (elsewhere, EINVAL),
            (perf_link_attr(tracing, ev, 0), EINVAL),
            (perf_link_attr(4095, ev, 0), EBADF),
            (perf_link_attr(prog, 4095, 0), EBADF),
            (perf_link_attr(prog, prog, 0), EBADF),
        ] {
            if create(&attr) != Some(errno) {
                return Err("a link to an event was not refused, or with another errno");
            }
        }
        let link = create(&good).ok_or("bpf() not Ok")?;
        if link < 0 {
            return Err("a link to an event was refused");
        }
        if create(&good) != Some(EEXIST) {
            return Err("an event took a second link");
        }
        if allows(ev as u32, 5, 5) != Some(false) || allows(ev as u32, 5, 6) != Some(true) {
            return Err("the link's program does not run");
        }

        let mut info = [0u8; INFO_BUF];
        let (answer, len) = obj_info(link, &mut info, PERF_LINK_INFO_LEN);
        if answer != Some(0) || len != PERF_LINK_INFO_LEN {
            return Err("the link does not tell about itself");
        }
        let id = info_u32(&info, LI_ID);
        let prog_id = id_of(prog)?;
        // BPF_PERF_EVENT_EVENT, then config, type and cookie.
        if info_u32(&info, LI_TYPE) != BPF_LINK_TYPE_PERF_EVENT
            || info_u32(&info, LI_PROG_ID) != prog_id
            || info_u32(&info, LI_UNION) != 6
            || info_u64(&info, 24) != PERF_COUNT_SW_DUMMY
            || info_u32(&info, 32) != PERF_TYPE_SOFTWARE_
            || info_u64(&info, 40) != COOKIE
        {
            return Err("the link tells something else about itself");
        }
        let text = fdinfo_of(link).ok_or("the link's descriptor is gone")?;
        let has = |line: String| text.contains(&line);
        if !has(alloc::format!(
            "link_type:\tperf\nlink_id:\t{id}\nprog_tag:\t"
        )) || !has(alloc::format!("\nprog_id:\t{prog_id}\ntype:\t1\n"))
            || !text.ends_with(&alloc::format!(
                "config:\t9\nevent_type:\tevent\ncookie:\t{COOKIE}\n"
            ))
        {
            return Err("the link's fdinfo is not Linux's");
        }

        // The walk by id finds it, and so does its id.
        if next_id(BPF_LINK_GET_NEXT_ID, id - 1) != (Some(0), id)
            || !id_resolves(BPF_LINK_GET_FD_BY_ID, id)
        {
            return Err("the link's id does not lead to it");
        }
        // bpf_perf_link_lops has neither an update_prog nor a detach.
        let update = |new: i64| {
            let mut attr = [0u8; ATTR_LEN];
            put_u32(&mut attr, 0, link as u32);
            put_u32(&mut attr, 4, new as u32);
            bpf(BPF_LINK_UPDATE, &attr)
        };
        let mut detach = [0u8; ATTR_LEN];
        put_u32(&mut detach, 0, link as u32);
        if update(prog) != Some(EINVAL)
            || update(4095) != Some(EBADF)
            || bpf(BPF_LINK_DETACH, &detach) != Some(EOPNOTSUPP)
        {
            return Err("a link to an event was updated or detached");
        }

        // The event lives on with the link, and the program goes with it.
        close(link);
        if id_resolves(BPF_LINK_GET_FD_BY_ID, id) || allows(ev as u32, 5, 5) != Some(true) {
            return Err("a closed link left its program");
        }
        if ioctl(ev, PERF_EVENT_IOC_SET_BPF, prog as u64) != Some(0) {
            return Err("an event takes no program after a link");
        }
        for fd in [ev, prog, tracing] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/bpf_perf", smoke_abi_bpf_perf_event_link);

/// A link of a tracepoint's program, whose info has the name, and
/// `BPF_TASK_FD_QUERY` for every kind of descriptor.
fn smoke_abi_bpf_tracepoint_link_and_fd_query() -> TestResult {
    with_setup(|| {
        const NAME: &[u8] = b"sched_switch\0";
        let hits = event(PERF_TYPE_TRACEPOINT_, u64::from(Tp::SchedSwitch.id()))?;
        let prog = loaded(BPF_PROG_TYPE_TRACEPOINT, &ret_imm(1))?;
        let link = bpf(BPF_LINK_CREATE, &perf_link_attr(prog, hits, 3)).ok_or("bpf() not Ok")?;
        if link < 0 {
            return Err("a link to a tracepoint was refused");
        }
        // The name's length alone, the name, and a part of it.
        let mut name = [0xaau8; 32];
        for (room, answer) in [(0u32, 0), (32, 0), (6, ENOSPC)] {
            let mut info = [0u8; INFO_BUF];
            if room != 0 {
                put_info_u64(&mut info, 24, name.as_mut_ptr() as u64);
                put_info_u32(&mut info, 32, room);
            }
            if obj_info(link, &mut info, PERF_LINK_INFO_LEN).0 != Some(answer) {
                return Err("a tracepoint's link has another errno for its name");
            }
            // An error leaves the caller's struct alone.
            let told = [
                info_u32(&info, LI_UNION),
                info_u32(&info, 32),
                info_u64(&info, 40) as u32,
            ];
            let wanted = if answer == 0 {
                [5, 13, 3]
            } else {
                [0, room, 0]
            };
            if told != wanted {
                return Err("a tracepoint's link tells something else about itself");
            }
            match room {
                32 if name[..NAME.len()] != *NAME => return Err("the link has another name"),
                6 if name[..6] != *b"sched\0" => return Err("the link's name was cut otherwise"),
                _ => {}
            }
        }
        let mut info = [0u8; INFO_BUF];
        put_info_u32(&mut info, 32, 4);
        if obj_info(link, &mut info, PERF_LINK_INFO_LEN).0 != Some(EINVAL) {
            return Err("a name's length without a place for it was not EINVAL");
        }
        if !fdinfo_of(link).is_some_and(|text| {
            text.ends_with("\ntp_name:\tsched_switch\nevent_type:\ttracepoint\ncookie:\t3\n")
        }) {
            return Err("the link's fdinfo is not Linux's");
        }

        let query = |fd: i64| {
            let mut attr = task_fd_query_attr(FAKE_TASK as u32, fd as u32);
            let answer = bpf_mut(BPF_TASK_FD_QUERY, &mut attr);
            (answer, get_u32(&attr, 24))
        };
        let clock = event(PERF_TYPE_SOFTWARE_, PERF_COUNT_SW_DUMMY)?;
        let bare = query(clock).0;
        let overflows = loaded(BPF_PROG_TYPE_PERF_EVENT, &ret_imm(1))?;
        if ioctl(clock, PERF_EVENT_IOC_SET_BPF, overflows as u64) != Some(0) {
            return Err("an event refused a program of its type");
        }
        if query(hits) != (Some(0), id_of(prog)?)
            || bare != Some(ENOENT)
            || query(clock).0 != Some(EOPNOTSUPP)
            || query(link).0 != Some(ENOTSUPP)
            || query(prog).0 != Some(ENOTSUPP)
            || query(4095).0 != Some(EBADF)
        {
            return Err("BPF_TASK_FD_QUERY has another answer for a descriptor");
        }
        for fd in [link, clock, overflows, prog, hits] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/bpf_perf",
    smoke_abi_bpf_tracepoint_link_and_fd_query
);
