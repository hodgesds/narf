// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - kernel/events/core.c (`perf_event_set_output`, `perf_mmap_rb`,
//   `_perf_ioctl` PERF_EVENT_IOC_SET_OUTPUT / PAUSE_OUTPUT)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/core.c
// - kernel/events/ring_buffer.c (`__perf_output_begin`,
//   `ring_buffer_has_space`, `rb_toggle_paused`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/events/ring_buffer.c
// Linux kernel credits: see LICENSES.md.

//! Where a perf event's records go and how the ring takes them, against
//! Linux: `PERF_EVENT_IOC_SET_OUTPUT`'s refusals and its chains, the `EBUSY`
//! of mapping a ring an event was sent to, a ring shared by `PAUSE_OUTPUT`,
//! the byte `CIRC_SPACE` always leaves free, read-only (overwrite) rings and
//! `write_backward` events.

use super::*;
use alloc::sync::Arc;
use narf_filesystem::{FileOps, FsError, MmapBacking};
use narf_lib::tcb_arena::TcbArc;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_WRITE_BACKWARD, PERF_COUNT_SW_DUMMY, PERF_SAMPLE_IP,
    PERF_TYPE_SOFTWARE,
};

const RING: usize = 2 * 4096;
const DATA: u64 = 4096;
/// A PERF_RECORD_SAMPLE of `PERF_SAMPLE_IP` alone: header and IP.
const SAMPLE: u64 = 16;
const PROT_READ: u32 = 1;

/// An enabled software event of this task on `cpu` (-1: any), sampling the
/// IP, with `PERF_FORMAT_LOST` and the given extra attr flags.
fn open_event(flags: u64, cpu: i32) -> Result<u32, &'static str> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_DUMMY,
        sample_type: PERF_SAMPLE_IP,
        read_format: PERF_FORMAT_LOST,
        flags,
        ..PerfEventAttr::default()
    };
    match call(
        Syscall::PerfEventOpen.raw(),
        a3(&attr as *const _ as u64, 0, cpu as u64, -1i32 as u64),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("perf_event_open(dummy sampler) failed"),
    }
}

fn ops_of(fd: u32) -> Result<TcbArc<dyn FileOps>, &'static str> {
    crate::fd::with_table(FAKE_TASK, |t| t.get(fd).map(|entry| entry.ops.clone()))
        .flatten()
        .ok_or("perf fd was absent from the fd table")
}

fn set_output(fd: u32, output: u64) -> Option<i64> {
    call(
        Syscall::Ioctl.raw(),
        a2(fd as u64, PERF_EVENT_IOC_SET_OUTPUT, output),
    )
}

fn word(backing: &MmapBacking, offset: u64) -> u64 {
    // SAFETY: `backing` holds the ring, whose metadata page this is; the
    // offset is a naturally aligned field in it.
    unsafe {
        core::ptr::read_volatile(
            narf_memory::PhysAddr::new(backing.frames[0] + offset).kernel_ptr::<u64>(),
        )
    }
}

fn set_tail(backing: &MmapBacking, tail: u64) {
    // SAFETY: as `word`; `data_tail` is the field userspace writes.
    unsafe {
        core::ptr::write_volatile(
            narf_memory::PhysAddr::new(backing.frames[0] + 1032).kernel_mut_ptr::<u64>(),
            tail,
        );
    }
}

fn head(backing: &MmapBacking) -> u64 {
    word(backing, 1024)
}

/// The type of the record at data offset `offset` (masked into the ring).
fn record_type(backing: &MmapBacking, offset: u64) -> u32 {
    let at = offset & (DATA - 1);
    // SAFETY: `at` lies in the single data page that `backing` holds.
    unsafe {
        core::ptr::read_volatile(narf_memory::PhysAddr::new(backing.frames[1] + at).kernel_ptr())
    }
}

/// One sample of this task through `fd`'s event, which must be enabled.
fn sample(fd: u32) -> Result<(), &'static str> {
    if crate::perf_event::sample_fd_for_test(fd, FAKE_TASK, 0x4000) {
        Ok(())
    } else {
        Err("a sample was not taken")
    }
}

/// `event->lost_samples`, as `read(2)` with `PERF_FORMAT_LOST` gives it.
fn lost(fd: u32) -> Result<u64, &'static str> {
    let mut values = [0u64; 2];
    match call(
        Syscall::Read.raw(),
        a2(fd as u64, values.as_mut_ptr() as u64, 16),
    ) {
        Some(16) => Ok(values[1]),
        _ => Err("read(PERF_FORMAT_LOST) failed"),
    }
}

fn close(fd: u32) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

/// A writable ring never fills its last byte (`CIRC_SPACE`): 255 16-byte
/// samples fit a 4 KiB data page, the 256th is lost and counted, and the
/// next one to find room carries a `PERF_RECORD_LOST` ahead of it. A ring
/// mapped without `PROT_WRITE` overwrites: it ignores `data_tail` and loses
/// nothing.
fn smoke_abi_perf_ring_space_and_overwrite() -> TestResult {
    with_setup(|| {
        let fd = open_event(0, -1)?;
        let ops = ops_of(fd)?;
        let ring = ops.mmap_backing(0, RING).map_err(|_| "perf mmap failed")?;
        for _ in 0..256 {
            sample(fd)?;
        }
        if head(&ring) != 255 * SAMPLE || lost(fd)? != 1 {
            return Err("a ring was filled to its last byte, or a loss was not counted");
        }
        set_tail(&ring, head(&ring));
        sample(fd)?;
        if record_type(&ring, 255 * SAMPLE) != 2 || head(&ring) != 255 * SAMPLE + 24 + SAMPLE {
            return Err("the lost sample was not reported ahead of the next one");
        }
        drop(ring);
        close(fd);

        let fd = open_event(0, -1)?;
        let ops = ops_of(fd)?;
        let ring = ops
            .mmap_shared_backing(0, RING, PROT_READ)
            .map_err(|_| "read-only perf mmap failed")?;
        // A repeat mapping, even a writable one, keeps the ring as it was.
        let again = ops.mmap_backing(0, RING).map_err(|_| "perf remap failed")?;
        for _ in 0..300 {
            sample(fd)?;
        }
        if head(&ring) != 300 * SAMPLE || lost(fd)? != 0 {
            return Err("an overwrite ring refused records or counted them lost");
        }
        drop((ring, again));
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_ring_space_and_overwrite);

/// A `write_backward` event writes each record below the last: `data_head`
/// falls from 0 and every record starts at it. Its writable ring keeps one
/// byte free as a forward one does; a read-only one overwrites. Events may
/// not share a ring across the two directions.
fn smoke_abi_perf_ring_write_backward() -> TestResult {
    with_setup(|| {
        let fd = open_event(PERF_ATTR_FLAG_WRITE_BACKWARD, -1)?;
        let ops = ops_of(fd)?;
        let ring = ops
            .mmap_backing(0, RING)
            .map_err(|_| "backward perf mmap failed")?;
        sample(fd)?;
        if head(&ring) != 0u64.wrapping_sub(SAMPLE) {
            return Err("a backward record did not move data_head down");
        }
        if record_type(&ring, head(&ring)) != 9 {
            return Err("a backward record does not start at data_head");
        }
        for _ in 0..255 {
            sample(fd)?;
        }
        if head(&ring) != 0u64.wrapping_sub(255 * SAMPLE) || lost(fd)? != 1 {
            return Err("a backward ring was filled to its last byte");
        }
        let forward = open_event(0, -1)?;
        if set_output(forward, fd as u64) != Some(EINVAL) {
            return Err("a forward event was sent to a backward ring");
        }
        close(forward);
        drop(ring);
        close(fd);

        let fd = open_event(PERF_ATTR_FLAG_WRITE_BACKWARD, -1)?;
        let ops = ops_of(fd)?;
        let ring = ops
            .mmap_shared_backing(0, RING, PROT_READ)
            .map_err(|_| "read-only backward perf mmap failed")?;
        for _ in 0..300 {
            sample(fd)?;
        }
        if head(&ring) != 0u64.wrapping_sub(300 * SAMPLE) || lost(fd)? != 0 {
            return Err("a backward overwrite ring refused records");
        }
        drop(ring);
        close(fd);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_ring_write_backward);

/// `perf_event_set_output`'s refusals: EBADF for what is not a perf event,
/// EINVAL for the event itself, another CPU, no ring to send to, or a
/// source with its own mapping (for -1 too). A chain resolves to the ring at
/// its end; mapping a ring an event was sent to is EBUSY at its size and
/// EINVAL at another; pausing through either event pauses the one ring; and
/// after that ring's last mapping the event maps a ring of its own.
fn smoke_abi_perf_set_output_rules() -> TestResult {
    with_setup(|| {
        let owner = open_event(0, -1)?;
        let middle = open_event(0, -1)?;
        let source = open_event(0, -1)?;
        let mut pipe = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let pipe_fd = i32::from_ne_bytes(pipe[..4].try_into().unwrap()) as u64;
        if set_output(source, pipe_fd) != Some(EBADF) || set_output(source, 4000) != Some(EBADF) {
            return Err("SET_OUTPUT to something other than a perf event was not EBADF");
        }
        let _ = call(Syscall::Close.raw(), a0(pipe_fd));
        let _ = call(Syscall::Close.raw(), a0(pipe_fd + 1));
        if set_output(source, u64::MAX) != Some(0) {
            return Err("SET_OUTPUT -1 on a plain event failed");
        }
        if set_output(source, source as u64) != Some(EINVAL) {
            return Err("an event was sent to itself");
        }
        if set_output(source, owner as u64) != Some(EINVAL) {
            return Err("an event was sent to an event without a ring");
        }
        let cpu_bound = open_event(0, narf_lib::percpu::current_cpu() as i32)?;
        let cpu_ops = ops_of(cpu_bound)?;
        let cpu_ring = cpu_ops
            .mmap_backing(0, RING)
            .map_err(|_| "cpu-bound mmap failed")?;
        if set_output(source, cpu_bound as u64) != Some(EINVAL) {
            return Err("an event was sent to a ring of another CPU");
        }
        drop(cpu_ring);
        close(cpu_bound);

        let owner_ops = ops_of(owner)?;
        let owner_ring = owner_ops
            .mmap_backing(0, RING)
            .map_err(|_| "owner mmap failed")?;
        if set_output(owner, u64::MAX) != Some(EINVAL)
            || set_output(owner, middle as u64) != Some(EINVAL)
        {
            return Err("an event with an active mapping was redirected");
        }
        // source -> middle -> owner's ring.
        if set_output(middle, owner as u64) != Some(0)
            || set_output(source, middle as u64) != Some(0)
        {
            return Err("SET_OUTPUT to a mapped ring, or along a chain, failed");
        }
        sample(source)?;
        if head(&owner_ring) != SAMPLE {
            return Err("a chained SET_OUTPUT did not reach the ring at its end");
        }
        let source_ops = ops_of(source)?;
        if !matches!(source_ops.mmap_backing(0, RING), Err(FsError::Busy))
            || !matches!(
                source_ops.mmap_backing(0, 3 * 4096),
                Err(FsError::InvalidData)
            )
        {
            return Err("mapping a ring an event was sent to was not EBUSY / EINVAL");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(source as u64, PERF_EVENT_IOC_PAUSE_OUTPUT, 1),
        ) != Some(0)
        {
            return Err("PAUSE_OUTPUT through a redirected event failed");
        }
        sample(owner)?;
        if head(&owner_ring) != SAMPLE || lost(owner)? != 1 {
            return Err("PAUSE_OUTPUT did not pause the shared ring");
        }
        let _ = call(
            Syscall::Ioctl.raw(),
            a2(owner as u64, PERF_EVENT_IOC_PAUSE_OUTPUT, 0),
        );
        // perf_mmap_close of the ring's last mapping detaches every event
        // writing to it.
        drop(owner_ring);
        sample(source)?;
        if lost(source)? != 0 || set_output(middle, owner as u64) != Some(EINVAL) {
            return Err("an event was still sent to a ring after its last mapping");
        }
        let own = source_ops
            .mmap_backing(0, RING)
            .map_err(|_| "an event sent to a closed ring could not map its own")?;
        sample(source)?;
        if head(&own) != SAMPLE {
            return Err("the event's records did not go to its own new ring");
        }
        drop(own);
        for fd in [owner, middle, source] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_set_output_rules);

/// An event sent to another's ring holds neither: the other event goes with
/// its last descriptor and mapping, and the one that was sent stays usable.
fn smoke_abi_perf_set_output_does_not_hold_the_target() -> TestResult {
    with_setup(|| {
        let owner = open_event(0, -1)?;
        let source = open_event(0, -1)?;
        let owner_ops = ops_of(owner)?;
        let gone = Arc::downgrade(&owner_ops);
        let ring = owner_ops
            .mmap_backing(0, RING)
            .map_err(|_| "owner mmap failed")?;
        if set_output(source, owner as u64) != Some(0) {
            return Err("SET_OUTPUT to a mapped ring failed");
        }
        sample(source)?;
        if head(&ring) != SAMPLE {
            return Err("a record did not reach the ring it was sent to");
        }
        drop(ring);
        close(owner);
        drop(owner_ops);
        if gone.upgrade().is_some() {
            return Err("an event stayed open for the events sent to its ring");
        }
        // Its records go nowhere, and it may have a ring of its own.
        sample(source)?;
        let source_ops = ops_of(source)?;
        let own = source_ops
            .mmap_backing(0, RING)
            .map_err(|_| "an event whose target is gone could not map its own ring")?;
        sample(source)?;
        if head(&own) != SAMPLE {
            return Err("the event's records did not go to its own ring");
        }
        drop(own);
        close(source);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_set_output_does_not_hold_the_target
);
