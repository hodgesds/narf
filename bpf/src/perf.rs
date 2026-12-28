// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2011-2015 PLUMgrid, http://plumgrid.com
// Copyright (c) 2016 Facebook
// Linux sources for portions of this file:
// - kernel/trace/bpf_trace.c (GPL-2.0-only)
// - kernel/bpf/stackmap.c (GPL-2.0-only)
// - kernel/bpf/verifier.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The flags, the order of the checks and the
// errors of bpf_perf_event_output, bpf_perf_event_read, _read_value,
// bpf_perf_prog_read_value, bpf_get_stackid, bpf_get_stack and
// bpf_get_attach_cookie, and which program type may call which, are adapted from
// those files. NARF's versions are kfuncs, and reach events and registers
// through a [`Site`].

//! What programs do with perf events and call stacks.
//!
//! This crate knows neither perf events nor how to walk a stack: `narf-userspace`
//! does, which depends on this one. It hands a program that it runs a [`Site`],
//! the place where the program was called, and sets [`PerfOps`] for all others.
//!
//! Everything here may run in an NMI. It takes no lock, allocates nothing and
//! drops no last reference.

use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use narf_bpf_verifier::kfunc::{ArgDesc, ArgFlags, Context, PtrKind, TypeKey, TypeKind};
use narf_bpf_verifier::{KfuncCallSite, ValidityDomain};
use narf_filesystem::FileOps;
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::OnceLock;

use crate::map::{map_of, BpfMap, MapKind};
use crate::prog;
use crate::types::{fnv1a32_nonzero, BpfType, Trusted};

pub(crate) const ENOENT: i64 = 2;
pub(crate) const E2BIG: i64 = 7;
pub(crate) const ENOMEM: i64 = 12;
pub(crate) const EFAULT: i64 = 14;
pub(crate) const EEXIST: i64 = 17;
pub(crate) const EINVAL: i64 = 22;

/// `PERF_MAX_STACK_DEPTH`, for a program whose site says nothing else.
const MAX_STACK_DEPTH: u32 = 127;

// ── Where a program runs ────────────────────────────────────────────

/// Which addresses a program asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    Kernel,
    User,
    /// What the sample at hand holds: both parts, each after its
    /// `PERF_CONTEXT_*` mark (`data->callchain`).
    Sample,
}

/// The place where a program was called. Its methods run in whatever context
/// the program does.
pub trait Site {
    /// The addresses of `chain`, innermost first: `each` gets the index and the
    /// address of no more than `max` of them. Returns how many.
    fn stack(&self, chain: Chain, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32;

    /// Whether [`Chain::User`] can be told here: with `false`, nobody knows the
    /// registers of the task's user mode.
    fn knows_user(&self) -> bool {
        true
    }

    /// Whether the event at hand samples its call chain, which then is
    /// [`Chain::Sample`].
    fn samples_chain(&self) -> bool {
        false
    }

    /// `perf_event_output`: a sample of `event`, a file that
    /// [`PerfOps::admit`] took, with `raw` in it. The error is a positive
    /// errno.
    fn output(&self, event: &dyn FileOps, raw: &mut Raw<'_>) -> Result<(), i64>;

    /// The count and times of the event that the program is attached to.
    fn own_value(&self) -> Result<[u64; 3], i64> {
        Err(EINVAL)
    }

    /// `bpf_cookie` of the attachment.
    fn cookie(&self) -> u64 {
        0
    }
}

/// The kernel's perf events, as this crate needs them.
pub trait PerfOps: Sync {
    /// `perf_event_fd_array_get_ptr`: whether `file` is an event that a perf
    /// event array can hold.
    fn admit(&self, file: &TcbArc<dyn FileOps>) -> Result<(), i64>;

    /// `perf_event_read_local` of a file that [`Self::admit`] took: the count,
    /// and the times it was enabled and ran.
    fn read(&self, event: &dyn FileOps) -> Result<[u64; 3], i64>;

    /// The code that runs now, for a program without a site of its own.
    fn here(&self) -> &dyn Site;
}

static OPS: OnceLock<&'static dyn PerfOps> = OnceLock::new();

/// Set the [`PerfOps`], once.
pub fn set_ops(ops: &'static dyn PerfOps) {
    let _ = OPS.set(ops);
}

pub(crate) fn ops() -> Option<&'static dyn PerfOps> {
    OPS.get().copied()
}

/// What the [`Site`] of a program without any does: a kernel without perf.
struct Nowhere;

impl Site for Nowhere {
    fn stack(&self, _: Chain, _: u32, _: &mut dyn FnMut(u32, u64)) -> u32 {
        0
    }

    fn output(&self, _: &dyn FileOps, _: &mut Raw<'_>) -> Result<(), i64> {
        Err(EINVAL)
    }
}

/// The site of a run, and the longest stack that it may ask for.
#[derive(Clone, Copy)]
struct Place<'a> {
    site: &'a dyn Site,
    max_stack: u32,
}

/// What a CPU keeps of the programs that it runs. It is written at every run, so
/// no two CPUs share a cache line.
#[repr(align(64))]
struct Cpu {
    /// The place of the program that runs, or null.
    place: AtomicPtr<Place<'static>>,
    /// `bpf_prog_active`.
    active: AtomicU32,
}

static CPUS: [Cpu; MAX_CPUS] = [const {
    Cpu {
        place: AtomicPtr::new(core::ptr::null_mut()),
        active: AtomicU32::new(0),
    }
}; MAX_CPUS];

/// A program's run, which does not see the place of the one that it
/// interrupted.
#[derive(Debug)]
pub(crate) struct Run {
    cpu: usize,
    before: *mut (),
}

impl Run {
    /// For a caller that stays on its CPU until the result is dropped.
    pub(crate) fn begin() -> Self {
        let cpu = current_cpu();
        let before = CPUS.get(cpu).map_or(core::ptr::null_mut(), |cpu| {
            cpu.place.swap(core::ptr::null_mut(), Ordering::Relaxed)
        });
        crate::nmi::begin_run();
        Self {
            cpu,
            before: before.cast(),
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(cpu) = CPUS.get(self.cpu) {
            cpu.place.store(self.before.cast(), Ordering::Relaxed);
        }
    }
}

/// Run `program` at `site`. For a caller that has begun a [`Run`].
pub(crate) fn at<R>(site: &dyn Site, max_stack: u32, program: impl FnOnce() -> R) -> R {
    let here = Place { site, max_stack };
    let Some(Cpu { place, .. }) = CPUS.get(current_cpu()) else {
        return program();
    };
    let before = place.swap(
        (&raw const here).cast::<Place<'static>>().cast_mut(),
        Ordering::Relaxed,
    );
    let result = program();
    // `here` goes away, and nobody else on this CPU keeps it: a program that
    // interrupted this one has put it back.
    place.store(before, Ordering::Relaxed);
    result
}

/// The place of the program that runs here, or null.
fn place_here() -> *mut Place<'static> {
    CPUS.get(current_cpu())
        .map_or(core::ptr::null_mut(), |cpu| {
            cpu.place.load(Ordering::Relaxed)
        })
}

/// Whether the program that runs here is one of a tracepoint or an event, called
/// wherever these happen.
pub(crate) fn traces_here() -> bool {
    !place_here().is_null()
}

/// Pass `f` the site of the program that runs here, and its longest stack.
fn with_site<R>(f: impl FnOnce(&dyn Site, u32) -> R) -> R {
    let place = place_here();
    // SAFETY: not null while the call of `at` that stored it goes on, on this
    // CPU, and the program that calls this is inside of it.
    if let Some(place) = unsafe { place.as_ref() } {
        return f(place.site, place.max_stack);
    }
    match ops() {
        Some(ops) => f(ops.here(), MAX_STACK_DEPTH),
        None => f(&Nowhere, MAX_STACK_DEPTH),
    }
}

// ── bpf_prog_active ─────────────────────────────────────────────────

/// This CPU runs a program of a tracepoint or a perf event, so it runs no other
/// one of these meanwhile (`bpf_prog_active`).
#[derive(Debug)]
#[must_use = "the CPU is free for the next program when this is dropped"]
pub struct Active {
    cpu: usize,
    _not_send: PhantomData<*const ()>,
}

/// `__this_cpu_inc_return(bpf_prog_active) == 1`, or `None`. The caller stays on
/// its CPU until the result is dropped.
pub fn activate() -> Option<Active> {
    let cpu = current_cpu();
    // Whoever comes between the two finds it raised or leaves it as it was.
    let active = &CPUS.get(cpu)?.active;
    if active.fetch_add(1, Ordering::Acquire) != 0 {
        active.fetch_sub(1, Ordering::Release);
        return None;
    }
    Some(Active {
        cpu,
        _not_send: PhantomData,
    })
}

impl Drop for Active {
    fn drop(&mut self) {
        CPUS[self.cpu].active.fetch_sub(1, Ordering::Release);
    }
}

// ── bpf_perf_event_output ───────────────────────────────────────────

/// `BPF_F_INDEX_MASK`.
const INDEX_MASK: u64 = 0xffff_ffff;
/// `BPF_F_CURRENT_CPU`.
const CURRENT_CPU: u32 = u32::MAX;
/// `BPF_F_CTXLEN_MASK`.
const CTXLEN_MASK: u64 = 0xf_ffff << 32;

/// What `PERF_SAMPLE_RAW` of an output holds (`struct perf_raw_record`).
pub struct Raw<'a> {
    data: &'a [u8],
    packet_len: usize,
    /// Fills its argument with the packet's first bytes.
    packet: &'a mut dyn FnMut(&mut [u8]) -> bool,
}

impl core::fmt::Debug for Raw<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Raw")
            .field("data", &self.data.len())
            .field("packet", &self.packet_len)
            .finish()
    }
}

impl<'a> Raw<'a> {
    /// `data`, and after it `packet_len` bytes that `packet` copies.
    pub fn new(
        data: &'a [u8],
        packet_len: usize,
        packet: &'a mut dyn FnMut(&mut [u8]) -> bool,
    ) -> Self {
        Self {
            data,
            packet_len,
            packet,
        }
    }

    /// Its bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.data.len() + self.packet_len
    }

    /// Copy it to `to`, which has [`Self::size`] bytes.
    pub fn copy_to(&mut self, to: &mut [u8]) {
        let (data, packet) = to.split_at_mut(self.data.len().min(to.len()));
        data.copy_from_slice(&self.data[..data.len()]);
        if !packet.is_empty() && !(self.packet)(packet) {
            // __output_custom of a copy that failed leaves out the rest.
            packet.fill(0);
        }
    }
}

/// `get_map_perf_counter` and `__bpf_perf_event_output`, up to the event: pass
/// `f` the one at `index` of `map`.
fn with_event<R>(
    map: &BpfMap,
    index: u32,
    f: impl FnOnce(&dyn FileOps) -> Result<R, i64>,
) -> Result<R, i64> {
    let array = map.perf_events().ok_or(EINVAL)?;
    let index = if index == CURRENT_CPU {
        current_cpu() as u32
    } else {
        index
    };
    if index >= map.attr().max_entries {
        return Err(E2BIG);
    }
    array.with(index, f).ok_or(ENOENT)?
}

/// A result as the program gets it.
fn answer(result: Result<i64, i64>) -> i64 {
    result.unwrap_or_else(|errno| -errno)
}

/// `bpf_event_output` with the flags checked already.
fn output(map: &BpfMap, index: u32, raw: &mut Raw<'_>) -> i64 {
    answer(with_event(map, index, |event| {
        with_site(|site, _| site.output(event, raw)).map(|()| 0)
    }))
}

/// `bpf_xdp_event_output` and `bpf_skb_event_output`: the flags may ask for the
/// first bytes of the packet, which has `len` and of which `packet` copies.
pub(crate) fn output_with_packet(
    map: &BpfMap,
    flags: u64,
    data: &[u8],
    len: usize,
    packet: &mut dyn FnMut(&mut [u8]) -> bool,
) -> i64 {
    if flags & !(CTXLEN_MASK | INDEX_MASK) != 0 {
        return -EINVAL;
    }
    let wanted = ((flags & CTXLEN_MASK) >> 32) as usize;
    if wanted > len {
        return -EFAULT;
    }
    output(map, flags as u32, &mut Raw::new(data, wanted, packet))
}

// ── Call stacks ─────────────────────────────────────────────────────

/// `BPF_F_SKIP_FIELD_MASK`.
const SKIP_FIELD_MASK: u64 = 0xff;
/// `BPF_F_USER_STACK`.
const USER_STACK: u64 = 1 << 8;
/// `BPF_F_FAST_STACK_CMP`.
pub(crate) const FAST_STACK_CMP: u64 = 1 << 9;
/// `BPF_F_REUSE_STACKID`.
pub(crate) const REUSE_STACKID: u64 = 1 << 10;
/// `BPF_F_USER_BUILD_ID`.
const USER_BUILD_ID: u64 = 1 << 11;

/// `PERF_CONTEXT_USER`.
const CONTEXT_USER: u64 = (-512i64) as u64;

/// `sizeof(struct bpf_stack_build_id)`.
pub(crate) const BUILD_ID_BYTES: usize = 32;
/// `BPF_STACK_BUILD_ID_IP`: "with ip".
pub(crate) const BUILD_ID_IP: u32 = 2;

/// The stack that a program asked for.
pub(crate) struct Stack<'a> {
    site: &'a dyn Site,
    chain: Chain,
    /// Entries to leave out.
    skip: u32,
    /// The entries of `chain` that are its own.
    end: u32,
    max_stack: u32,
}

impl<'a> Stack<'a> {
    /// The one that `flags` ask for: `bpf_get_stackid_pe` and
    /// `bpf_get_stack_pe`, which use the sample's own chain if it has one.
    /// `EFAULT` for the user's part of a place that does not know it.
    pub(crate) fn of(site: &'a dyn Site, max_stack: u32, flags: u64) -> Result<Self, i64> {
        let user = flags & USER_STACK != 0;
        if user && !site.knows_user() {
            return Err(EFAULT);
        }
        let skip = (flags & SKIP_FIELD_MASK) as u32;
        if !site.samples_chain() {
            return Ok(Self {
                site,
                chain: if user { Chain::User } else { Chain::Kernel },
                skip,
                end: u32::MAX,
                max_stack,
            });
        }
        // count_kernel_ip.
        let mut kernel = None;
        let all = site.stack(Chain::Sample, u32::MAX, &mut |index, address| {
            if address == CONTEXT_USER && kernel.is_none() {
                kernel = Some(index);
            }
        });
        let kernel = kernel.unwrap_or(all);
        let (skip, end) = if user {
            (skip + kernel, all)
        } else {
            (skip, kernel)
        };
        if u64::from(skip) > SKIP_FIELD_MASK {
            return Err(EFAULT);
        }
        Ok(Self {
            site,
            chain: Chain::Sample,
            skip,
            end,
            max_stack,
        })
    }

    /// Pass `each` the addresses after those to leave out, with their index, no
    /// more than `room` of them. Returns how many there are, or `None` if the
    /// stack ends before.
    pub(crate) fn walk(&self, room: usize, each: &mut dyn FnMut(usize, u64)) -> Option<usize> {
        let skip = self.skip;
        // stack_map_calculate_max_depth.
        let max = u32::try_from(room)
            .unwrap_or(u32::MAX)
            .saturating_add(skip)
            .min(self.max_stack)
            .min(self.end);
        let found = self.site.stack(self.chain, max, &mut |index, address| {
            if index >= skip {
                each((index - skip) as usize, address);
            }
        });
        found.checked_sub(skip).map(|found| found as usize)
    }
}

/// `bpf_get_stack`, but for clearing `buf` on an error.
fn get_stack(buf: &mut [u8], flags: u64) -> Result<i64, i64> {
    if flags & !(SKIP_FIELD_MASK | USER_STACK | USER_BUILD_ID) != 0 {
        return Err(EINVAL);
    }
    let build_id = flags & USER_BUILD_ID != 0;
    if build_id && flags & USER_STACK == 0 {
        return Err(EINVAL);
    }
    let size = if build_id { BUILD_ID_BYTES } else { 8 };
    if buf.len() % size != 0 {
        return Err(EINVAL);
    }
    let found = with_site(|site, max_stack| {
        let stack = Stack::of(site, max_stack, flags)?;
        let found = stack.walk(buf.len() / size, &mut |index, address| {
            let Some(entry) = buf.get_mut(index * size..(index + 1) * size) else {
                return;
            };
            if build_id {
                // stack_map_get_build_id_offset, for a mapping that it cannot
                // look at: "bpf_stack_build_id status = IP".
                entry.fill(0);
                entry[..4].copy_from_slice(&BUILD_ID_IP.to_ne_bytes());
            }
            entry[size - 8..].copy_from_slice(&address.to_ne_bytes());
        });
        found.ok_or(EFAULT)
    })?;
    let copied = (found * size).min(buf.len());
    buf[copied..].fill(0);
    Ok(copied as i64)
}

/// Write the count and times that `value` has to `buf`, or clear it.
fn give_value(buf: &mut [u8], value: impl FnOnce() -> Result<[u64; 3], i64>) -> i64 {
    // "if (unlikely(size != sizeof(struct bpf_perf_event_value))) goto clear;",
    // with err = -EINVAL.
    let value = if buf.len() == 24 {
        value()
    } else {
        Err(EINVAL)
    };
    match value {
        Ok(words) => {
            for (to, word) in buf.chunks_exact_mut(8).zip(words) {
                to.copy_from_slice(&word.to_ne_bytes());
            }
            0
        }
        Err(errno) => {
            buf.fill(0);
            -errno
        }
    }
}

/// `get_map_perf_counter`.
fn read_event(map: &BpfMap, flags: u64) -> Result<[u64; 3], i64> {
    if flags & !INDEX_MASK != 0 {
        return Err(EINVAL);
    }
    with_event(map, flags as u32, |event| ops().ok_or(EINVAL)?.read(event))
}

// ── The kfuncs ──────────────────────────────────────────────────────

/// The context of a program of any type, for a kfunc that leaves it alone. The
/// value is never dereferenced: the interpreter's contexts have no address.
#[derive(Copy, Clone, Debug)]
pub struct AnyCtx(u64);

// SAFETY: stores the register verbatim and never dereferences it.
unsafe impl BpfType for AnyCtx {
    const DESC: ArgDesc = ArgDesc {
        kind: TypeKind::Ptr {
            kind: PtrKind::Ctx,
            key: TypeKey::NONE,
        },
        domain: ValidityDomain::NonPreemptible,
        flags: ArgFlags::READONLY,
    };
    const LEGAL_IN_RET: bool = false;
    #[inline]
    unsafe fn from_raw(raw: u64, _next: u64) -> Self {
        Self(raw)
    }
    #[inline]
    fn into_raw(self) -> u64 {
        self.0
    }
}

crate::kfunc! {
    /// `bpf_perf_event_output(ctx, map, flags, data, size)`: a sample of the
    /// `PERF_COUNT_SW_BPF_OUTPUT` event at an index of the perf event array
    /// `map`, with `data` as its `PERF_SAMPLE_RAW`.
    ///
    /// The low half of `flags` is the index, `BPF_F_CURRENT_CPU` for that of
    /// this CPU. XDP, socket filter and SK_SKB programs may ask for the first
    /// bytes of their packet after `data` (`BPF_F_CTXLEN_MASK`): for them the
    /// interpreter takes the call, since only it has the packet.
    ///
    /// Returns 0, `-EINVAL` for other flags and for a map or an event of another
    /// kind, `-E2BIG` for an index past the end, `-ENOENT` for an empty one,
    /// `-EOPNOTSUPP` for an event that is not of this CPU, `-EFAULT` for more
    /// than the packet has, `-EBUSY` when it interrupted another one, `-E2BIG`
    /// also for a sample of 64 KiB or more, which no record can hold, and
    /// `-ENOSPC` when the ring has no room, is paused or is not there.
    #[context(Atomic)]
    pub fn bpf_perf_event_output(
        ctx: AnyCtx,
        map: Trusted<BpfMap>,
        flags: u64,
        data: &[u8],
        _size: u64,
    ) -> i64 {
        let _ = ctx;
        if flags & !INDEX_MASK != 0 {
            return -EINVAL;
        }
        // SAFETY: see `map_of`.
        let map = unsafe { map_of(&map) };
        output(map, flags as u32, &mut Raw::new(data, 0, &mut |_| true))
    }

    /// `bpf_perf_event_read(map, flags)`: the count of the event at an index of
    /// the perf event array `map`, as [`bpf_perf_event_output`] finds it. A
    /// count can look like an error, which [`bpf_perf_event_read_value`] tells
    /// apart.
    #[context(Atomic)]
    pub fn bpf_perf_event_read(map: Trusted<BpfMap>, flags: u64) -> i64 {
        // SAFETY: see `map_of`.
        let map = unsafe { map_of(&map) };
        answer(read_event(map, flags).map(|[count, _, _]| count as i64))
    }

    /// `bpf_perf_event_read_value(map, flags, buf, size)`: the count of the
    /// event, and the times it was enabled and ran, as a
    /// `struct bpf_perf_event_value`. An error leaves `buf` all zeros.
    #[context(Atomic)]
    pub fn bpf_perf_event_read_value(
        map: Trusted<BpfMap>,
        flags: u64,
        buf: &mut [u8],
        _size: u64,
    ) -> i64 {
        // SAFETY: see `map_of`.
        let map = unsafe { map_of(&map) };
        give_value(buf, || read_event(map, flags))
    }

    /// `bpf_perf_prog_read_value(ctx, buf, size)`: as
    /// [`bpf_perf_event_read_value`], for the event that the program is attached
    /// to.
    #[context(Atomic)]
    pub fn bpf_perf_prog_read_value(ctx: AnyCtx, buf: &mut [u8], _size: u64) -> i64 {
        let _ = ctx;
        give_value(buf, || with_site(|site, _| site.own_value()))
    }

    /// `bpf_get_stackid(ctx, map, flags)`: keep the kernel's or, with
    /// `BPF_F_USER_STACK`, the user's part of the call stack in the stack map
    /// `map`, and return the key.
    #[context(Atomic)]
    pub fn bpf_get_stackid(ctx: AnyCtx, map: Trusted<BpfMap>, flags: u64) -> i64 {
        let _ = ctx;
        if flags & !(SKIP_FIELD_MASK | USER_STACK | FAST_STACK_CMP | REUSE_STACKID) != 0 {
            return -EINVAL;
        }
        // SAFETY: see `map_of`.
        let map = unsafe { map_of(&map) };
        let Some(stacks) = map.stacks() else {
            return -EINVAL;
        };
        answer(with_site(|site, _| {
            let stack = Stack::of(site, stacks.max_stack(), flags)?;
            stacks.keep(&stack, flags).map(i64::from)
        }))
    }

    /// `bpf_get_stack(ctx, buf, size, flags)`: write a part of the call stack to
    /// `buf`, as [`bpf_get_stackid`] keeps it, and return its bytes. The rest of
    /// `buf` is cleared, and with an error all of it.
    #[context(Atomic)]
    pub fn bpf_get_stack(ctx: AnyCtx, buf: &mut [u8], _size: u64, flags: u64) -> i64 {
        let _ = ctx;
        let result = get_stack(buf, flags);
        if result.is_err() {
            buf.fill(0);
        }
        answer(result)
    }

    /// `bpf_get_attach_cookie(ctx)`: the `bpf_cookie` that the link was created
    /// with, 0 without one.
    #[context(Atomic)]
    pub fn bpf_get_attach_cookie(ctx: AnyCtx) -> u64 {
        let _ = ctx;
        with_site(|site, _| site.cookie())
    }
}

// ── Who may call what ───────────────────────────────────────────────

const fn id_of(name: &str) -> i32 {
    fnv1a32_nonzero(name) as i32
}

pub(crate) const OUTPUT_ID: i32 = id_of("bpf_perf_event_output");
const READ_ID: i32 = id_of("bpf_perf_event_read");
const READ_VALUE_ID: i32 = id_of("bpf_perf_event_read_value");
const PROG_READ_VALUE_ID: i32 = id_of("bpf_perf_prog_read_value");
const GET_STACKID_ID: i32 = id_of("bpf_get_stackid");
const GET_STACK_ID: i32 = id_of("bpf_get_stack");
const GET_ATTACH_COOKIE_ID: i32 = id_of("bpf_get_attach_cookie");
const MAP_KFUNCS: [i32; 9] = [
    id_of("narf_map_lookup"),
    id_of("narf_map_update"),
    id_of("narf_map_delete"),
    id_of("bpf_redirect_map"),
    id_of("narf_ringbuf_output"),
    id_of("narf_ringbuf_query"),
    id_of("narf_ringbuf_reserve"),
    id_of("bpf_sk_redirect_map"),
    id_of("bpf_msg_redirect_map"),
];

/// Whether `id` walks a call stack (`prog->call_get_stack`).
pub(crate) fn walks_stack(id: i32) -> bool {
    id == GET_STACKID_ID || id == GET_STACK_ID
}

/// Whether `id` is one that `bpf_base_func_proto` keeps from a loader without
/// `CAP_PERFMON`.
pub(crate) fn reads_events(id: i32) -> bool {
    id == READ_ID || id == READ_VALUE_ID
}

/// `BPF_PROG_TYPE_RAW_TRACEPOINT` and `BPF_PROG_TYPE_TRACING`.
const RAW_TRACEPOINT: u32 = 17;
const TRACING: u32 = 26;

/// Whether the `func_proto` of this program type has `id`.
fn type_has(prog_type: u32, id: i32) -> bool {
    let traces = matches!(
        prog_type,
        prog::BPF_PROG_TYPE_TRACEPOINT | prog::BPF_PROG_TYPE_PERF_EVENT | RAW_TRACEPOINT | TRACING
    );
    match id {
        OUTPUT_ID => {
            traces
                || matches!(
                    prog_type,
                    prog::BPF_PROG_TYPE_XDP
                        | prog::BPF_PROG_TYPE_SOCKET_FILTER
                        | prog::BPF_PROG_TYPE_CGROUP_DEVICE
                        | crate::sockmap::BPF_PROG_TYPE_SK_MSG
                        | crate::sockmap::BPF_PROG_TYPE_SK_SKB
                )
        }
        PROG_READ_VALUE_ID => prog_type == prog::BPF_PROG_TYPE_PERF_EVENT,
        GET_STACKID_ID | GET_STACK_ID | GET_ATTACH_COOKIE_ID => traces,
        _ => true,
    }
}

/// Whether `id` takes a map of this kind (`check_map_func_compatibility`), as
/// far as the kinds of this module go.
fn takes(id: i32, kind: MapKind) -> bool {
    match id {
        OUTPUT_ID | READ_ID | READ_VALUE_ID => kind == MapKind::PerfEventArray,
        GET_STACKID_ID => kind == MapKind::StackTrace,
        _ => !matches!(kind, MapKind::PerfEventArray | MapKind::StackTrace),
    }
}

/// What `check_helper_call` refuses of the calls in a program: a helper that its
/// type does not have, a GPL one in a program of another license, and one that
/// takes no map of the kinds that the program names. The first such call.
///
/// Which of its maps a call gets is not known here, so one that gets the wrong
/// one of several returns an error instead.
pub(crate) fn refused_call<'a>(
    calls: &'a [KfuncCallSite],
    prog_type: Option<u32>,
    gpl: bool,
    kinds: &[MapKind],
) -> Option<&'a KfuncCallSite> {
    calls.iter().find(|call| {
        let id = call.id;
        // bpf_get_stackid_proto_pe has "gpl_only = false", unlike that of the
        // other program types.
        let gpl_only = matches!(
            id,
            OUTPUT_ID | READ_ID | READ_VALUE_ID | PROG_READ_VALUE_ID | GET_STACK_ID
        ) || (id == GET_STACKID_ID
            && prog_type != Some(prog::BPF_PROG_TYPE_PERF_EVENT));
        // Programs of the kernel's own have no type and no license.
        let refused =
            prog_type.is_some_and(|prog_type| !type_has(prog_type, id) || (gpl_only && !gpl));
        let takes_map = matches!(id, OUTPUT_ID | READ_ID | READ_VALUE_ID | GET_STACKID_ID)
            || MAP_KFUNCS.contains(&id);
        refused || (takes_map && !kinds.is_empty() && !kinds.iter().any(|&kind| takes(id, kind)))
    })
}

/// `check_map_prog_compatibility`: "Sleepable programs can only use array, hash,
/// ringbuf and local storage maps".
pub(crate) fn sleeps_with(context: Context, kinds: &[MapKind]) -> bool {
    context == Context::Sleepable
        && kinds
            .iter()
            .any(|kind| matches!(kind, MapKind::PerfEventArray | MapKind::StackTrace))
}
