// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015 ARM Limited
// Linux sources for portions of this file:
// - kernel/events/callchain.c (GPL-2.0)
// - kernel/events/core.c (GPL-2.0)
// - arch/x86/events/core.c (GPL-2.0-only)
// - arch/arm64/kernel/stacktrace.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The order, marks and limits of a call chain
// (get_perf_callchain), the walks of the user's frames (perf_callchain_user,
// perf_callchain_user32, arch_stack_walk_user) and the size of a stack dump
// (perf_sample_ustack_size) are adapted from those files. Linux writes the
// sample from the interrupt; NARF stages what only the interrupt can see and
// writes the record in the drain task.

//! What a sample needs of the interrupted context: the registers, the call
//! chain and the copy of the user stack.
//!
//! [`PendingContext::capture`] runs in the interrupt, or on x86 in the NMI. It
//! takes locks only by trying them, allocates nothing and cannot fault. Both
//! chains are walked by frame pointer, up to the most frames that an event of
//! the overflow asks for. A user frame costs a read of its two words; only
//! `PERF_SAMPLE_STACK_USER` copies a block. The drain then gives each event its
//! share ([`SampledContext::callchain`], [`SampledContext::user_stack_dump`]).

use super::*;
use core::cell::UnsafeCell;
use narf_interrupts::InterruptedUserState;
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_DEFER_CALLCHAIN, PERF_CONTEXT_KERNEL, PERF_CONTEXT_USER,
    PERF_CONTEXT_USER_DEFERRED, PERF_RECORD_MISC_EXACT_IP, PERF_SAMPLE_REGS_ABI_32,
};
use narf_memory::AddressSpace;

#[path = "perf_callchain_bpf.rs"]
pub(super) mod program;

/// The addresses that a staged sample holds in itself: the kernel's and the
/// user's part at the default `kernel.perf_event_max_stack`.
const INLINE_FRAMES: usize = 254;

/// The most addresses of one sample. The size in a record's header has 16 bits,
/// and this many leave room for the other fields.
const RECORD_FRAMES: usize = 8000;

/// The smallest of the buffers for longer chains and for stack copies.
const SMALLEST_BUFFER: usize = 8 * 1024;
/// Buffer sizes, each twice the one before; the last is the most that a record
/// can hold.
const BUFFER_SIZES: usize = 4;
/// Every pool has this much memory, so fewer buffers of a larger size.
const POOL_BYTES: usize = 64 * SMALLEST_BUFFER;

/// One CPU's buffers of one size. The memory comes with the first event that
/// can need it and stays, as the staging rings do.
struct BufferPool {
    memory: AtomicPtr<u64>,
    /// A bit for each buffer that a staged sample owns.
    taken: AtomicU64,
}

static BUFFER_POOLS: [[BufferPool; BUFFER_SIZES]; SAMPLE_CPU_SLOTS] = [const {
    [const {
        BufferPool {
            memory: AtomicPtr::new(core::ptr::null_mut()),
            taken: AtomicU64::new(0),
        }
    }; BUFFER_SIZES]
}; SAMPLE_CPU_SLOTS];

/// The size class of a buffer for `bytes`.
fn size_class(bytes: usize) -> Option<usize> {
    (0..BUFFER_SIZES).find(|&class| bytes <= SMALLEST_BUFFER << class)
}

/// A buffer out of one CPU's pools, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Buffer(u16);

impl Buffer {
    /// All-zero bytes, as in a slot that was never used.
    const NONE: Self = Self(0);

    /// Take a buffer for `bytes`, or a larger one, from the pools of `cpu`, the
    /// running CPU. Lock-free: an interrupt and an NMI over it may both be here.
    fn claim(cpu: usize, bytes: usize) -> Option<Self> {
        let pools = BUFFER_POOLS.get(cpu)?;
        (size_class(bytes)?..BUFFER_SIZES).find_map(|class| Self::claim_from(&pools[class], class))
    }

    /// Take a buffer from `pool`, which has those of `class`.
    fn claim_from(pool: &BufferPool, class: usize) -> Option<Self> {
        if pool.memory.load(Ordering::Acquire).is_null() {
            return None;
        }
        let all = u64::MAX >> (64 - (64 >> class));
        loop {
            let free = !pool.taken.load(Ordering::Relaxed) & all;
            if free == 0 {
                return None;
            }
            let index = free.trailing_zeros();
            let bit = 1u64 << index;
            if pool.taken.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
                return Some(Self((class * 64) as u16 + index as u16 + 1));
            }
        }
    }

    /// `(size class, index in the pool)`.
    fn place(self) -> Option<(usize, usize)> {
        let place = usize::from(self.0.checked_sub(1)?);
        Some((place / 64, place % 64))
    }

    /// Where the buffer starts and how many words it has.
    fn words(self, cpu: usize) -> Option<(*mut u64, usize)> {
        let (class, index) = self.place()?;
        let memory = BUFFER_POOLS.get(cpu)?[class].memory.load(Ordering::Acquire);
        let words = (SMALLEST_BUFFER << class) / 8;
        // `claim` found the pool's memory, which is never taken back.
        (!memory.is_null()).then(|| (memory.wrapping_add(index * words), words))
    }

    /// Give the buffer back to the pools of `cpu`.
    fn release(self, cpu: usize) {
        if let (Some((class, index)), Some(pools)) = (self.place(), BUFFER_POOLS.get(cpu)) {
            pools[class]
                .taken
                .fetch_and(!(1u64 << index), Ordering::Release);
        }
    }
}

/// Allocate, on every CPU that can run, the buffers that samples for `needs`
/// take. For `perf_event_open`; `false` when there is no memory.
pub(super) fn ensure_buffers(needs: Needs) -> bool {
    // Events that share an overflow share the sample, each part of its chain as
    // long as the one that wants most of it. This covers that if each does it.
    let longest = usize::from(needs.settled(0).user_frames.max(needs.kernel_frames));
    let chain = (2 * longest).min(RECORD_FRAMES);
    let chain = (chain > INLINE_FRAMES).then_some(chain * 8);
    let stack = (needs.user_stack != 0).then_some(usize::from(needs.user_stack));
    [chain, stack]
        .into_iter()
        .flatten()
        .all(|bytes| size_class(bytes).is_some_and(ensure_pools))
}

/// Allocate every CPU's pool of one size class.
fn ensure_pools(class: usize) -> bool {
    let Ok(layout) = core::alloc::Layout::from_size_align(POOL_BYTES, 8) else {
        return false;
    };
    for pools in BUFFER_POOLS.iter().take(narf_lib::smp::cpu_id_bound()) {
        let slot = &pools[class].memory;
        if !slot.load(Ordering::Acquire).is_null() {
            continue;
        }
        // SAFETY: `layout` has a non-zero size.
        let memory = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<u64>();
        if memory.is_null() {
            return false;
        }
        if slot
            .compare_exchange(
                core::ptr::null_mut(),
                memory,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // SAFETY: allocated above with `layout`, never published.
            unsafe { alloc::alloc::dealloc(memory.cast(), layout) };
        }
    }
    true
}

/// What the samples of an event, or of all the events that share an overflow,
/// take from the interrupted context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Needs {
    /// Frames of the kernel's part of the chain, 0 without one.
    kernel_frames: u16,
    /// Frames of the user's part.
    user_frames: u16,
    /// Frames of the user's part that [`deferred`] walks later if it can, at
    /// most [`RECORD_FRAMES`].
    deferred_frames: u16,
    /// Bytes of the user stack.
    user_stack: u16,
    /// The registers that the task entered the kernel with.
    user_regs: bool,
    /// Something of [`SampledPages`].
    pages: bool,
    /// `PERF_SAMPLE_READ`.
    reads: bool,
}

impl Needs {
    /// What the samples of an event with this `attr` hold.
    pub(super) fn of(attr: &PerfEventAttr) -> Self {
        let sampled = |bit: u64| attr.sample_type & bit != 0;
        let frames = |exclusion: u64| {
            if sampled(PERF_SAMPLE_CALLCHAIN) && attr.flags & exclusion == 0 {
                attr.sample_max_stack
            } else {
                0
            }
        };
        let user_frames = frames(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER);
        // perf_callchain: "defer_user".
        let (user_frames, deferred_frames) =
            if deferred::ENABLED && attr.flags & PERF_ATTR_FLAG_DEFER_CALLCHAIN != 0 {
                (0, user_frames.min(RECORD_FRAMES as u16))
            } else {
                (user_frames, 0)
            };
        Self {
            kernel_frames: frames(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL),
            user_frames,
            deferred_frames,
            user_stack: if sampled(PERF_SAMPLE_STACK_USER) {
                attr.sample_stack_user as u16
            } else {
                0
            },
            user_regs: sampled(
                PERF_SAMPLE_CALLCHAIN
                    | PERF_SAMPLE_REGS_USER
                    | PERF_SAMPLE_REGS_INTR
                    | PERF_SAMPLE_STACK_USER,
            ),
            pages: sampled(pages::SAMPLED),
            reads: sampled(PERF_SAMPLE_READ),
        }
    }

    /// The registers and the call stacks of programs that ask for up to `depth`
    /// addresses, or for a sample of another event.
    pub(super) fn of_stacks(depth: u32) -> Self {
        let frames = u16::try_from(depth).unwrap_or(u16::MAX).max(127);
        Self {
            kernel_frames: frames,
            user_frames: frames,
            user_regs: true,
            ..Self::default()
        }
    }

    /// Both this and `other`.
    pub(super) fn and(self, other: Self) -> Self {
        Self {
            kernel_frames: self.kernel_frames.max(other.kernel_frames),
            user_frames: self.user_frames.max(other.user_frames),
            deferred_frames: self.deferred_frames.max(other.deferred_frames),
            user_stack: self.user_stack.max(other.user_stack),
            user_regs: self.user_regs || other.user_regs,
            pages: self.pages || other.pages,
            reads: self.reads || other.reads,
        }
    }

    /// Whether some event samples its counts.
    pub(super) fn reads(self) -> bool {
        self.reads
    }

    /// What the page tables say of a sample of the running task at `ip` that is
    /// about `addr`, if it is wanted.
    pub(super) fn pages(self, ip: u64, addr: u64) -> SampledPages {
        if self.pages {
            SampledPages::of(ip, addr)
        } else {
            SampledPages::default()
        }
    }

    /// Whether a sample holds more of the context than its address.
    pub(super) fn any(self) -> bool {
        self.user_regs
    }

    /// Without the registers and the memory of the program, for when another
    /// task's are in place already.
    pub(super) fn without_user(self) -> Self {
        Self {
            user_frames: 0,
            deferred_frames: 0,
            user_stack: 0,
            user_regs: false,
            ..self
        }
    }

    /// The cookie of the user's part if some event wants it later, 0 when it is
    /// to be taken now after all. For the running task, which has a user mode.
    fn request_deferred(self) -> u64 {
        if self.deferred_frames == 0 {
            0
        } else {
            deferred::request()
        }
    }

    /// What is to be taken now, when the user's part comes later under `cookie`
    /// or, with 0, does not.
    fn settled(self, cookie: u64) -> Self {
        let now = if cookie == 0 { self.deferred_frames } else { 0 };
        Self {
            user_frames: self.user_frames.max(now),
            deferred_frames: 0,
            ..self
        }
    }

    /// In one word, for an atomic that the interrupt reads.
    pub(super) fn pack(self) -> u64 {
        u64::from(self.kernel_frames)
            | (u64::from(self.user_frames) << 16)
            | (u64::from(self.user_stack) << 32)
            | (u64::from(self.user_regs) << 48)
            | (u64::from(self.deferred_frames) << 49)
            | (u64::from(self.pages) << 62)
            | (u64::from(self.reads) << 63)
    }

    /// The inverse of [`Self::pack`].
    pub(super) fn unpack(word: u64) -> Self {
        Self {
            kernel_frames: word as u16,
            user_frames: (word >> 16) as u16,
            user_stack: (word >> 32) as u16,
            user_regs: (word >> 48) & 1 != 0,
            // No more than RECORD_FRAMES, which take 13 bits.
            deferred_frames: (word >> 49) as u16 & 0x1fff,
            pages: (word >> 62) & 1 != 0,
            reads: word >> 63 != 0,
        }
    }

    /// The addresses to keep for a sample of the kernel or of user mode.
    fn chain_frames(self, kernel_mode: bool) -> usize {
        let kernel = if kernel_mode {
            usize::from(self.kernel_frames)
        } else {
            0
        };
        (kernel + usize::from(self.user_frames)).min(RECORD_FRAMES)
    }
}

/// The interrupted context of a staged sample. All-zero bytes are a valid,
/// empty one.
struct StagedContext {
    interrupted: InterruptedUserState,
    /// The registers of the interrupted task's user mode, when the kernel was
    /// interrupted.
    user: InterruptedUserState,
    has_interrupted: bool,
    has_user: bool,
    kernel_frames: u16,
    user_frames: u16,
    stack_bytes: u32,
    /// Under which the user's part of the chain comes later, 0 without one.
    cookie: u64,
    /// The interrupt came in user mode, whatever [`Self::interrupted`] says
    /// since [`Self::set_ip`].
    chain_user: bool,
    /// `PERF_EFLAGS_EXACT`.
    exact: bool,
    /// What the PMU told of the sample.
    pmu: PmuSample,
    /// Where the chain is, if not in `chain`.
    chain_buffer: Buffer,
    stack_buffer: Buffer,
    chain: [u64; INLINE_FRAMES],
}

/// The context of a [`PendingSample`].
pub(super) struct PendingContext(UnsafeCell<StagedContext>);

// SAFETY: PendingSample::state grants one producer or consumer exclusive
// access; the content is published by its Release transition to state 2.
unsafe impl Sync for PendingContext {}

impl PendingContext {
    /// Fill in the context that the interrupt or NMI being handled on `cpu`,
    /// the running CPU, interrupted, with what the PMU told of the sample.
    /// `false`, and nothing is kept, when no buffer is free for it.
    ///
    /// # Safety
    /// The caller owns the slot (state 1).
    pub(super) unsafe fn capture(&self, cpu: usize, needs: Needs, pmu: Option<&PmuSample>) -> bool {
        // SAFETY: the caller's contract makes this the only reference.
        let staged = unsafe { &mut *self.0.get() };
        if !staged.capture(cpu, needs, narf_scheduler::try_current_address_space) {
            return false;
        }
        if let Some(pmu) = pmu {
            staged.pmu = *pmu;
            if let Some(ip) = pmu.precise_ip() {
                staged.set_ip(ip);
            }
        }
        true
    }

    /// The staged context, taken on `cpu` at `ip`.
    ///
    /// # Safety
    /// The caller owns the slot (state 1) while the result lives, with a
    /// context that [`Self::capture`] filled in and not given back yet.
    pub(super) unsafe fn view(&self, cpu: usize, ip: u64) -> SampledContext<'_> {
        // SAFETY: the caller's contract: nothing writes to it meanwhile.
        let staged = unsafe { &*self.0.get() };
        let frames = match staged.chain_buffer.words(cpu) {
            // SAFETY: the staged sample owns the buffer, with this many words.
            Some((start, words)) => unsafe { core::slice::from_raw_parts(start, words) },
            None => &staged.chain[..],
        };
        let (kernel_frames, rest) = frames.split_at(usize::from(staged.kernel_frames));
        let user_stack = match staged.stack_buffer.words(cpu) {
            // SAFETY: as above; `capture` copied no more than fits.
            Some((start, _)) => unsafe {
                core::slice::from_raw_parts(start.cast::<u8>(), staged.stack_bytes as usize)
            },
            None => &[],
        };
        let interrupted = staged.has_interrupted.then_some(&staged.interrupted);
        SampledContext {
            ip,
            addr: 0,
            interrupted,
            user: interrupted
                .filter(|state| state.user)
                .or(staged.has_user.then_some(&staged.user)),
            kernel_frames,
            user_frames: &rest[..usize::from(staged.user_frames)],
            deferred: cookie_part(&staged.cookie),
            user_stack,
            chain_user: staged.chain_user,
            exact: staged.exact,
            pmu: Some(&staged.pmu),
            pages: SampledPages::default(),
            reads: &[],
            period: 0,
        }
    }

    /// Give back the buffers of a context taken on `cpu`.
    ///
    /// # Safety
    /// The caller owns the slot (state 1), and no [`Self::view`] is left.
    pub(super) unsafe fn release(&self, cpu: usize) {
        // SAFETY: the caller's contract makes this the only reference.
        unsafe { &mut *self.0.get() }.release(cpu);
    }
}

impl StagedContext {
    fn release(&mut self, cpu: usize) {
        for buffer in [&mut self.chain_buffer, &mut self.stack_buffer] {
            core::mem::replace(buffer, Buffer::NONE).release(cpu);
        }
    }

    /// [`PendingContext::capture`], with the running task's address space from
    /// `current_space`, which is asked only when something is to be read there.
    fn capture(
        &mut self,
        cpu: usize,
        needs: Needs,
        current_space: impl FnOnce() -> Option<Arc<AddressSpace>>,
    ) -> bool {
        self.chain_buffer = Buffer::NONE;
        self.stack_buffer = Buffer::NONE;
        self.kernel_frames = 0;
        self.user_frames = 0;
        self.stack_bytes = 0;
        self.has_interrupted = false;
        self.has_user = false;
        if let Some(state) = narf_interrupts::interrupted_state() {
            self.interrupted = state;
            self.has_interrupted = true;
        }
        let kernel_mode = !(self.has_interrupted && self.interrupted.user);
        self.chain_user = !kernel_mode;
        self.exact = false;
        self.pmu = PmuSample::NONE;
        if kernel_mode && needs.user_regs && self.has_interrupted {
            if let Some(user) = crate::user_task::interrupted_task_user_regs(self.interrupted.sp) {
                self.user = user;
                self.has_user = true;
            }
        }
        let user = if !kernel_mode {
            Some(&self.interrupted)
        } else if self.has_user {
            Some(&self.user)
        } else {
            None
        };

        self.cookie = if user.is_some() {
            needs.request_deferred()
        } else {
            0
        };
        let needs = needs.settled(self.cookie);
        let wanted = needs.chain_frames(kernel_mode);
        if wanted > INLINE_FRAMES {
            match Buffer::claim(cpu, wanted * 8) {
                Some(buffer) => self.chain_buffer = buffer,
                None => return false,
            }
        }
        if user.is_some() && needs.user_stack != 0 {
            match Buffer::claim(cpu, usize::from(needs.user_stack)) {
                Some(buffer) => self.stack_buffer = buffer,
                None => {
                    self.release(cpu);
                    return false;
                }
            }
        }

        let frames = match self.chain_buffer.words(cpu) {
            // SAFETY: claimed above, so this sample's own.
            Some((start, words)) => unsafe { core::slice::from_raw_parts_mut(start, words) },
            None => &mut self.chain[..],
        };
        let frames = &mut frames[..wanted];
        let mut len = 0;
        let kernel_limit = usize::from(needs.kernel_frames).min(wanted);
        if kernel_mode && kernel_limit != 0 {
            let fp = if self.has_interrupted {
                frame_pointer(&self.interrupted)
            } else {
                0
            };
            narf_scheduler::unwind::walk_kernel(narf_interrupts::interrupted_ip(), fp, |address| {
                frames[len] = address;
                len += 1;
                len < kernel_limit
            });
        }
        let kernel_len = len;
        self.kernel_frames = kernel_len as u16;
        let Some(user) = user else {
            return true;
        };
        let user_limit = (kernel_len + usize::from(needs.user_frames)).min(wanted);
        if user_limit == kernel_len && needs.user_stack == 0 {
            return true;
        }
        // Interrupts, not only NMIs, may have landed on a holder of the locks
        // that this takes: a lock that is not free leaves the walk at its first
        // address and the copy empty. The space is the running task's, which
        // cannot go meanwhile, so the reference is not the last one.
        let space = current_space();
        let mut reader = space.as_deref().and_then(AddressSpace::nofault_reader);
        if user_limit != kernel_len {
            walk_user(
                user,
                &mut |at, frame| {
                    reader
                        .as_mut()
                        .is_some_and(|reader| reader.read(at, frame) == frame.len())
                },
                &mut |address| {
                    frames[len] = address;
                    len += 1;
                    len < user_limit
                },
            );
            self.user_frames = (len - kernel_len) as u16;
        }
        if let (Some((start, _)), Some(reader)) = (self.stack_buffer.words(cpu), reader.as_mut()) {
            // SAFETY: claimed above for this many bytes, so this sample's own.
            let stack = unsafe {
                core::slice::from_raw_parts_mut(start.cast::<u8>(), usize::from(needs.user_stack))
            };
            self.stack_bytes = reader.read(user.sp, stack) as u32;
        }
        true
    }
}

impl StagedContext {
    /// `set_linear_ip` and `PERF_EFLAGS_EXACT`: the sample is of the
    /// instruction at `ip`, and so of the mode that this is code of. The rest of
    /// the registers, and the call chain, stay those of the interrupt: "rip
    /// recorded by IbsOpRip will not be consistent with rsp and rbp recorded as
    /// part of interrupt regs."
    fn set_ip(&mut self, ip: u64) {
        self.exact = true;
        if !self.has_interrupted {
            return;
        }
        let user = ip >> 63 == 0;
        if self.interrupted.user && !user {
            // perf_sample_regs_user: the task's own registers.
            self.user = self.interrupted;
            self.has_user = true;
        }
        self.interrupted.ip = ip;
        self.interrupted.user = user;
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::segments::{KERNEL_CS, USER_CS};
            self.interrupted.regs[8] = ip;
            self.interrupted.regs[10] = u64::from(if user { USER_CS } else { KERNEL_CS });
        }
    }
}

/// Where a tracepoint was hit: the frame pointer to start from, and how many
/// return addresses from there on are the tracepoint's own.
#[derive(Clone, Copy, Debug)]
pub(super) struct Site {
    pub(super) frame: u64,
    pub(super) skip: usize,
}

impl Site {
    /// Pass `visit` the call chain, from the instruction after the hit on.
    fn walk(self, mut visit: impl FnMut(u64) -> bool) {
        // The walk begins with the address that it is given.
        let mut own = self.skip + 1;
        narf_scheduler::unwind::walk_kernel(0, self.frame, |address| {
            if own != 0 {
                own -= 1;
                return true;
            }
            visit(address)
        });
    }

    /// `CALLER_ADDR0`, 0 if there is no frame to tell it from.
    pub(super) fn ip(self) -> u64 {
        let mut ip = 0;
        self.walk(|address| {
            ip = address;
            false
        });
        ip
    }

    /// `perf_arch_fetch_caller_regs`.
    fn caller_regs(self, ip: u64) -> InterruptedUserState {
        let mut regs = [0; 34];
        #[cfg(target_arch = "x86_64")]
        {
            regs[7] = self.frame;
            regs[8] = ip;
            regs[10] = u64::from(narf_arch::x86_64::segments::KERNEL_CS);
        }
        #[cfg(target_arch = "aarch64")]
        {
            /// `PSR_MODE_EL1h`.
            const EL1H: u64 = 5;
            regs[29] = self.frame;
            regs[31] = self.frame;
            regs[32] = ip;
            regs[33] = EL1H;
        }
        InterruptedUserState {
            user: false,
            abi: 1,
            ip,
            sp: self.frame,
            regs,
        }
    }
}

/// The words of `dump`'s largest size.
const DUMP_WORDS: usize = (u16::MAX as usize).div_ceil(8);

/// The context of one tracepoint hit, for all the events that sample it. A CPU
/// has these for itself and fills one in with interrupts masked. All-zero bytes
/// are a valid, empty one.
pub(super) struct TraceContext {
    /// `perf_fetch_caller_regs`, or the registers of the task's user mode when
    /// the event is about that.
    interrupted: InterruptedUserState,
    user: InterruptedUserState,
    has_user: bool,
    kernel_frames: usize,
    user_frames: usize,
    dump_bytes: usize,
    /// Under which the user's part comes later, 0 without one.
    cookie: u64,
    /// The kernel's part and right after it the user's.
    frames: [u64; RECORD_FRAMES],
    dump: [u64; DUMP_WORDS],
}

/// The part of a [`TraceContext`] that one event samples, and what is left of
/// it in the staged record.
#[derive(Clone, Copy, Debug)]
pub(super) struct Share<'a> {
    pub(super) interrupted: Option<&'a InterruptedUserState>,
    pub(super) user: Option<&'a InterruptedUserState>,
    pub(super) kernel_frames: &'a [u64],
    pub(super) user_frames: &'a [u64],
    /// As [`cookie_part`] has it.
    pub(super) deferred: &'a [u64],
    pub(super) user_stack: &'a [u8],
}

impl Share<'_> {
    pub(super) const EMPTY: Self = Self {
        interrupted: None,
        user: None,
        kernel_frames: &[],
        user_frames: &[],
        deferred: &[],
        user_stack: &[],
    };
}

/// The cookie of a user's part that comes later, or nothing for 0.
pub(super) fn cookie_part(cookie: &u64) -> &[u64] {
    if *cookie == 0 {
        &[]
    } else {
        core::slice::from_ref(cookie)
    }
}

/// How many words [`state_words`] makes.
pub(super) const STATE_WORDS: usize = 38;

/// `state` as words of a staged record.
pub(super) fn state_words(state: &InterruptedUserState) -> [u64; STATE_WORDS] {
    let mut words = [0; STATE_WORDS];
    words[0] = u64::from(state.user);
    words[1] = state.abi;
    words[2] = state.ip;
    words[3] = state.sp;
    words[4..].copy_from_slice(&state.regs);
    words
}

/// The inverse of [`state_words`].
pub(super) fn state_of_words(words: &[u64; STATE_WORDS]) -> InterruptedUserState {
    let mut regs = [0; 34];
    regs.copy_from_slice(&words[4..]);
    InterruptedUserState {
        user: words[0] != 0,
        abi: words[1],
        ip: words[2],
        sp: words[3],
        regs,
    }
}

/// The user registers of the running task, for code with the frame pointer
/// `frame` on this CPU (`perf_get_regs_user`).
pub(super) fn running_user_regs(frame: u64) -> Option<InterruptedUserState> {
    match narf_interrupts::interrupted_state() {
        Some(state) if state.user => Some(state),
        Some(state) => crate::user_task::interrupted_task_user_regs(state.sp),
        None => crate::user_task::interrupted_task_user_regs(frame),
    }
}

impl TraceContext {
    /// Fill in what `needs` asks for of the running code, which hit a
    /// tracepoint at `site`. `user_mode`: the event is about the task's user
    /// mode. For any context but an NMI.
    pub(super) fn capture(&mut self, needs: Needs, site: Site, ip: u64, user_mode: bool) {
        self.kernel_frames = 0;
        self.user_frames = 0;
        self.dump_bytes = 0;
        self.cookie = 0;
        self.has_user = false;
        self.interrupted = site.caller_regs(ip);
        if let Some(user) = running_user_regs(site.frame) {
            self.user = user;
            self.has_user = true;
            if user_mode {
                self.interrupted = user;
            }
        }
        let mut len = 0;
        let kernel_limit = usize::from(needs.kernel_frames).min(RECORD_FRAMES);
        if !user_mode && kernel_limit != 0 {
            let frames = &mut self.frames;
            site.walk(|address| {
                frames[len] = address;
                len += 1;
                len < kernel_limit
            });
            self.kernel_frames = len;
        }
        self.capture_user(needs);
    }

    /// The part of [`Self::capture`] that is about the user mode in `user`, once
    /// the kernel's part is there. For an NMI too.
    fn capture_user(&mut self, needs: Needs) {
        if !self.has_user {
            return;
        }
        self.cookie = needs.request_deferred();
        let needs = needs.settled(self.cookie);
        let mut len = self.kernel_frames;
        let user_limit = (len + usize::from(needs.user_frames)).min(RECORD_FRAMES);
        if user_limit == len && needs.user_stack == 0 {
            return;
        }
        // The locks that this takes may be held by the very code that hit the
        // tracepoint, so it only tries them, as an interrupt does.
        let space = narf_scheduler::try_current_address_space();
        let Some(mut reader) = space.as_deref().and_then(AddressSpace::nofault_reader) else {
            if user_limit != len {
                self.frames[len] = self.user.ip;
                self.user_frames = 1;
            }
            return;
        };
        if user_limit != len {
            let frames = &mut self.frames;
            walk_user(
                &self.user,
                &mut |at, frame| reader.read(at, frame) == frame.len(),
                &mut |address| {
                    frames[len] = address;
                    len += 1;
                    len < user_limit
                },
            );
            self.user_frames = len - self.kernel_frames;
        }
        if needs.user_stack != 0 {
            // SAFETY: the words are this context's own, and any bytes are valid
            // ones. `user_stack` has 16 bits, for which `DUMP_WORDS` has room.
            let dump = unsafe {
                core::slice::from_raw_parts_mut(
                    self.dump.as_mut_ptr().cast::<u8>(),
                    usize::from(needs.user_stack),
                )
            };
            self.dump_bytes = reader.read(self.user.sp, dump);
        }
    }

    /// `perf_instruction_pointer` of the hit.
    pub(super) fn ip(&self) -> u64 {
        self.interrupted.ip
    }

    /// What of it an event with `needs` samples.
    pub(super) fn share(&self, needs: Needs) -> Share<'_> {
        if !needs.user_regs {
            return Share::EMPTY;
        }
        let deferred: &[u64] = if needs.deferred_frames == 0 {
            &[]
        } else {
            cookie_part(&self.cookie)
        };
        let needs = needs.settled(self.cookie);
        let kernel = self.kernel_frames.min(usize::from(needs.kernel_frames));
        let user = self.user_frames.min(usize::from(needs.user_frames));
        // SAFETY: `capture` wrote these bytes, which are all in `dump`.
        let dump = unsafe {
            core::slice::from_raw_parts(
                self.dump.as_ptr().cast::<u8>(),
                self.dump_bytes.min(usize::from(needs.user_stack)),
            )
        };
        Share {
            interrupted: Some(&self.interrupted),
            user: self.has_user.then_some(&self.user),
            kernel_frames: &self.frames[..kernel],
            user_frames: &self.frames[self.kernel_frames..][..user],
            deferred,
            user_stack: dump,
        }
    }
}

/// The frame pointer among `state`'s registers.
pub(super) fn frame_pointer(state: &InterruptedUserState) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        state.regs[6]
    }
    #[cfg(target_arch = "aarch64")]
    {
        state.regs[29]
    }
}

/// Whether the user mode that `state` is of runs 32-bit code (Linux
/// `!user_64bit_mode`).
pub(super) fn is_compat(state: &InterruptedUserState) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        state.regs[10] != u64::from(narf_arch::x86_64::segments::USER_CS)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = state;
        false
    }
}

/// Pass `visit` the call chain of the user mode that `user` holds the registers
/// of, the interrupted instruction first, until it returns `false`. `read` fills
/// its buffer from a user address, or returns `false` and ends the walk.
///
/// The frames come from the program, so they may well form a loop: `visit` has
/// to end the walk at some number of them.
fn walk_user(
    user: &InterruptedUserState,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    visit: &mut dyn FnMut(u64) -> bool,
) {
    if !visit(user.ip) {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if is_compat(user) {
        // perf_callchain_user32. The program may have its stack in a TLS
        // segment, whose descriptors are this CPU's while the task runs.
        use narf_arch::x86_64::segments;
        let tls = segments::cpu_tls();
        let code = segments::segment_base(user.regs[10] as u16, &tls);
        let stack = segments::segment_base(user.regs[11] as u16, &tls);
        let mut fp = stack.wrapping_add(frame_pointer(user)) as u32;
        let mut frame = [0u8; 8];
        while read(u64::from(fp), &mut frame) {
            let [n0, n1, n2, n3, r0, r1, r2, r3] = frame;
            if !visit(code + u64::from(u32::from_ne_bytes([r0, r1, r2, r3]))) {
                return;
            }
            fp = (stack as u32).wrapping_add(u32::from_ne_bytes([n0, n1, n2, n3]));
        }
        return;
    }
    let mut fp = frame_pointer(user);
    let mut frame = [[0u8; 8]; 2];
    loop {
        // arch_stack_walk_user: "while (fp && !(fp & 0x7))". x86 takes any.
        if cfg!(target_arch = "aarch64") && (fp == 0 || fp & 7 != 0) {
            return;
        }
        if !read(fp, frame.as_flattened_mut()) {
            return;
        }
        let [next, address] = frame.map(u64::from_ne_bytes);
        if !visit(return_address(address)) {
            return;
        }
        // unwind_user_frame: "Frame pointers should strictly progress back up
        // the stack (towards higher addresses)." x86 has no such rule.
        if cfg!(target_arch = "aarch64") && next <= fp {
            return;
        }
        fp = next;
    }
}

/// A return address out of a frame record, without the pointer authentication
/// code it may be signed with (Linux `ptrauth_strip_user_insn_pac`).
fn return_address(address: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        // GENMASK(54, vabits_actual), with 48-bit user addresses.
        const PAC: u64 = 0x7F << 48;
        address & !PAC
    }
    #[cfg(target_arch = "x86_64")]
    {
        address
    }
}

/// What a sample says of the context that it was taken in.
#[derive(Clone, Copy, Debug)]
pub(super) struct SampledContext<'a> {
    ip: u64,
    /// `perf_sample_data::addr`: the address that the event is about, 0 for an
    /// event without one.
    addr: u64,
    /// The registers at the sample, of the kernel or of user mode.
    interrupted: Option<&'a InterruptedUserState>,
    /// The registers of the task's user mode (`perf_sample_data::regs_user`);
    /// `None` for a task without one.
    user: Option<&'a InterruptedUserState>,
    kernel_frames: &'a [u64],
    user_frames: &'a [u64],
    /// As [`cookie_part`] has it.
    deferred: &'a [u64],
    user_stack: &'a [u8],
    /// Whether the call chain is one of user mode alone.
    chain_user: bool,
    /// `ip` is that of the sampled instruction, without skid.
    exact: bool,
    /// What the PMU told, if one took the sample.
    pmu: Option<&'a PmuSample>,
    /// What the page tables said when it was taken.
    pages: SampledPages,
    /// `PERF_SAMPLE_READ` of the one event that the sample is for next, as of
    /// the overflow; nothing if it is to be read now.
    reads: &'a [u64],
    /// `perf_sample_data::period`, of the one event that the sample is for next.
    pub(super) period: u64,
}

/// Whose addresses, and the addresses.
type ChainPart<'a> = Option<(u64, &'a [u64])>;

impl<'a> SampledContext<'a> {
    /// Kernel code at `ip`, of which nothing else is known.
    pub(super) fn kernel_at(ip: &'a u64) -> Self {
        Self {
            ip: *ip,
            addr: 0,
            interrupted: None,
            user: None,
            kernel_frames: core::slice::from_ref(ip),
            user_frames: &[],
            deferred: &[],
            user_stack: &[],
            chain_user: false,
            exact: false,
            pmu: None,
            pages: SampledPages::default(),
            reads: &[],
            period: 0,
        }
    }

    /// A tracepoint hit at `ip` that was staged with `share`.
    pub(super) fn of_share(ip: u64, share: Share<'a>) -> Self {
        Self {
            ip,
            addr: 0,
            interrupted: share.interrupted,
            user: share.user,
            kernel_frames: share.kernel_frames,
            user_frames: share.user_frames,
            deferred: share.deferred,
            user_stack: share.user_stack,
            // As get_perf_callchain has it from the same registers.
            chain_user: share.interrupted.is_some_and(|state| state.user),
            exact: false,
            pmu: None,
            pages: SampledPages::default(),
            reads: &[],
            period: 0,
        }
    }

    /// The PMU's part of the sample.
    pub(super) fn pmu(&self) -> &'a PmuSample {
        static NONE: PmuSample = PmuSample::NONE;
        self.pmu.unwrap_or(&NONE)
    }

    /// The same for an event about `addr`.
    pub(super) fn with_addr(self, addr: u64) -> Self {
        Self { addr, ..self }
    }

    /// The same with what [`Needs::pages`] told.
    pub(super) fn with_pages(self, pages: SampledPages) -> Self {
        Self { pages, ..self }
    }

    /// The same for an event that read the words `reads`.
    pub(super) fn with_reads(self, reads: &'a [u64]) -> Self {
        Self { reads, ..self }
    }

    /// `PERF_SAMPLE_READ`, or nothing if it is to be read now.
    pub(super) fn reads(&self) -> &'a [u64] {
        self.reads
    }

    /// `perf_sample_data::phys_addr`: the PMU's own, or that of the address.
    pub(super) fn phys_addr(&self) -> u64 {
        match self.pmu().phys_addr() {
            0 => self.pages.phys_addr,
            known => known,
        }
    }

    /// `perf_sample_data::data_page_size`
    pub(super) fn data_page_size(&self) -> u64 {
        self.pages.data_page_size
    }

    /// `perf_sample_data::code_page_size`, of the address that the event gets.
    pub(super) fn code_page_size(&self, attr: &PerfEventAttr) -> u64 {
        if self.hides_kernel(attr) {
            0
        } else {
            self.pages.code_page_size
        }
    }

    /// `perf_sample_data::addr`: of the breakpoint that was hit, or of the memory
    /// access that the PMU tells of.
    pub(super) fn addr(&self) -> u64 {
        if self.addr != 0 {
            self.addr
        } else {
            self.pmu().addr()
        }
    }

    /// Whether the sample was taken in user mode (Linux `user_mode(regs)`).
    fn user_mode(&self) -> bool {
        self.interrupted.is_some_and(|state| state.user)
    }

    /// `perf_misc_flags`: which mode the sample is of, and whether its address
    /// is exact.
    pub(super) fn misc(&self) -> u16 {
        let mode = if self.user_mode() {
            PERF_RECORD_MISC_USER
        } else {
            PERF_RECORD_MISC_KERNEL
        };
        if self.exact {
            mode | PERF_RECORD_MISC_EXACT_IP
        } else {
            mode
        }
    }

    /// `perf_instruction_pointer`: 0 when an event that excludes the kernel
    /// overflowed there after all, as its interrupt came late.
    pub(super) fn reported_ip(&self, attr: &PerfEventAttr) -> u64 {
        if self.hides_kernel(attr) {
            0
        } else {
            self.ip
        }
    }

    /// Whether the interrupted registers are the kernel's and `attr` excludes
    /// the kernel.
    fn hides_kernel(&self, attr: &PerfEventAttr) -> bool {
        attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL != 0 && !self.user_mode()
    }

    /// The parts of the event's call chain (`get_perf_callchain`): each a mark
    /// and the addresses it is for. Marks count towards `max_contexts` and
    /// addresses, both parts together, towards `sample_max_stack`. After a mark
    /// that has no room come no more addresses either. In place of the user's
    /// part, an event with `defer_callchain` gets the cookie of the record that
    /// will have it, which counts as a mark.
    ///
    /// The user's part is always that of the sampled task: a sample taken while
    /// another task than the event's ran is not this event's to report, so
    /// Linux's `crosstask` cannot be.
    pub(super) fn callchain(
        &self,
        attr: &PerfEventAttr,
        max_contexts: usize,
    ) -> [ChainPart<'a>; 2] {
        let included = |exclusion: u64| attr.flags & exclusion == 0;
        let mut room = usize::from(attr.sample_max_stack).min(RECORD_FRAMES);
        let mut contexts = max_contexts;
        let mut part = |present: bool, mark: u64, frames: &'a [u64]| {
            if !present || contexts == 0 {
                return None;
            }
            contexts -= 1;
            let left = if mark == PERF_CONTEXT_USER_DEFERRED {
                &mut contexts
            } else {
                &mut room
            };
            let frames = &frames[..frames.len().min(*left)];
            *left -= frames.len();
            Some((mark, frames))
        };
        let defers = attr.flags & PERF_ATTR_FLAG_DEFER_CALLCHAIN != 0 && !self.deferred.is_empty();
        let (user_mark, user_frames) = if defers {
            (PERF_CONTEXT_USER_DEFERRED, self.deferred)
        } else {
            (PERF_CONTEXT_USER, self.user_frames)
        };
        [
            part(
                !self.chain_user && included(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL),
                PERF_CONTEXT_KERNEL,
                self.kernel_frames,
            ),
            part(
                self.user.is_some() && included(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER),
                user_mark,
                user_frames,
            ),
        ]
    }

    /// `PERF_SAMPLE_REGS_USER`: the ABI and the registers, `None` for a task
    /// without a user mode (`PERF_SAMPLE_REGS_ABI_NONE`).
    pub(super) fn regs_user(&self) -> Option<(u64, &'a InterruptedUserState)> {
        self.user.map(|state| (self.regs_abi(), state))
    }

    /// `PERF_SAMPLE_REGS_INTR`: the ABI and the registers at the sample, the
    /// kernel's too unless `attr` excludes the kernel (`perf_sample_regs_intr`).
    pub(super) fn regs_intr(
        &self,
        attr: &PerfEventAttr,
    ) -> Option<(u64, &'a InterruptedUserState)> {
        self.interrupted
            .filter(|_| !self.hides_kernel(attr))
            .map(|state| (self.regs_abi(), state))
    }

    /// `perf_reg_abi`: that of the task's user mode. x86 goes by the CS that
    /// the task entered the kernel with. A kernel thread's is 0, which is not
    /// that of 64-bit code.
    fn regs_abi(&self) -> u64 {
        let compat = match self.user {
            Some(user) => is_compat(user),
            None => cfg!(target_arch = "x86_64"),
        };
        if compat {
            PERF_SAMPLE_REGS_ABI_32
        } else {
            PERF_SAMPLE_REGS_ABI_64
        }
    }

    /// `PERF_SAMPLE_STACK_USER`: how many bytes the dump takes in the record,
    /// and the bytes that could be read, for a record that has `other_bytes`
    /// besides the dump and its two sizes.
    pub(super) fn user_stack_dump(
        &self,
        attr: &PerfEventAttr,
        other_bytes: usize,
    ) -> (usize, &'a [u8]) {
        let Some(user) = self.user else {
            return (0, &[]);
        };
        let size = user_stack_size(attr.sample_stack_user as usize, other_bytes, user);
        (size, &self.user_stack[..self.user_stack.len().min(size)])
    }
}

/// `perf_sample_ustack_size`: the `requested` size, less what lies beyond the
/// end of the address space and what the 16-bit size of a record with
/// `other_bytes` more has no room for.
fn user_stack_size(requested: usize, other_bytes: usize, user: &InterruptedUserState) -> usize {
    const RECORD_MAX: usize = u16::MAX as usize;
    /// The static size before the dump and the dynamic size after it.
    const SIZES: usize = 16;
    // perf_ustack_task_size.
    let task_size = if is_compat(user) {
        AddressSpace::COMPAT32_TASK_SIZE
    } else {
        AddressSpace::USER_HALF_END
    };
    if user.sp == 0 || user.sp >= task_size {
        return 0;
    }
    let below_end = usize::try_from(task_size - user.sp).unwrap_or(RECORD_MAX);
    // Whole words, so that the record stays aligned for a stack pointer that
    // is not.
    let size = requested.min(below_end) & !7;
    if size + other_bytes + SIZES <= RECORD_MAX {
        return size;
    }
    RECORD_MAX.saturating_sub(other_bytes + SIZES) & !7
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::{Region, RegionPerms, VirtAddr};

    const BASE: u64 = 0x0000_0071_3500_0000;
    const IP: u64 = 0x40_0000;

    /// User registers at [`IP`] with this stack and frame pointer.
    fn user_state(sp: u64, fp: u64) -> InterruptedUserState {
        let mut regs = [0; 34];
        #[cfg(target_arch = "x86_64")]
        {
            regs[6] = fp;
            regs[7] = sp;
            regs[8] = IP;
            regs[10] = u64::from(narf_arch::x86_64::segments::USER_CS);
            regs[11] = u64::from(narf_arch::x86_64::segments::USER_DS);
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs[29] = fp;
            regs[31] = sp;
            regs[32] = IP;
        }
        InterruptedUserState {
            user: true,
            abi: 1,
            ip: IP,
            sp,
            regs,
        }
    }

    fn attr(flags: u64, max_stack: u16, stack: u32) -> PerfEventAttr {
        PerfEventAttr {
            sample_type: PERF_SAMPLE_CALLCHAIN | PERF_SAMPLE_STACK_USER,
            sample_max_stack: max_stack,
            sample_stack_user: stack,
            flags,
            ..PerfEventAttr::default()
        }
    }

    /// The walk of `user` over the words of `memory` at `base`, as far as
    /// `limit` addresses.
    fn walk(user: &InterruptedUserState, base: u64, memory: &[u8], limit: usize) -> Vec<u64> {
        let mut found = Vec::new();
        walk_user(
            user,
            &mut |at, frame| {
                let bytes = at
                    .checked_sub(base)
                    .and_then(|from| usize::try_from(from).ok())
                    .and_then(|from| memory.get(from..from.checked_add(frame.len())?));
                bytes.map(|bytes| frame.copy_from_slice(bytes)).is_some()
            },
            &mut |address| {
                found.push(address);
                found.len() < limit
            },
        );
        found
    }

    /// The user's frames are followed to the first that cannot be read, and a
    /// loop of them ends at the limit.
    fn smoke_perf_callchain_user_walk() -> TestResult {
        let mut memory = [0u8; 0x40];
        for (word, value) in [0x1020, 0xAAA, 0, 0, 0x1100, 0xBBB].into_iter().enumerate() {
            memory[word * 8..word * 8 + 8].copy_from_slice(&u64::to_ne_bytes(value));
        }
        let user = user_state(0x1000, 0x1000);
        if walk(&user, 0x1000, &memory, 127) != [IP, 0xAAA, 0xBBB] {
            return TestResult::Fail("the callers are not the return addresses of the frames");
        }
        if walk(&user, 0x1000, &memory, 2) != [IP, 0xAAA] {
            return TestResult::Fail("a walk went past its limit");
        }
        if walk(&user_state(0x1000, 0x1038), 0x1000, &memory, 127) != [IP] {
            return TestResult::Fail("half a frame was used");
        }
        // Back to the first frame: arm64 only goes up, x86 goes round.
        memory[0x20..0x28].copy_from_slice(&0x1000u64.to_ne_bytes());
        let round = walk(&user, 0x1000, &memory, 6);
        let expected: &[u64] = if cfg!(target_arch = "x86_64") {
            &[IP, 0xAAA, 0xBBB, 0xAAA, 0xBBB, 0xAAA]
        } else {
            &[IP, 0xAAA, 0xBBB]
        };
        if round != expected {
            return TestResult::Fail("a loop of frames was not walked as Linux does");
        }
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::segments::USER32_CS;
            let mut memory = [0u8; 0x20];
            for (word, value) in [0x1010u32, 0xAAA, 0, 0, 0, 0xBBB].into_iter().enumerate() {
                memory[word * 4..word * 4 + 4].copy_from_slice(&value.to_ne_bytes());
            }
            let mut user = user_state(0x1000, 0x1000);
            user.regs[10] = u64::from(USER32_CS);
            if walk(&user, 0x1000, &memory, 127) != [IP, 0xAAA, 0xBBB] {
                return TestResult::Fail("a 32-bit task's frames were not walked");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_callchain_user_walk);

    /// Marks, exclusions and limits of the chain that an event gets.
    fn smoke_perf_callchain_parts() -> TestResult {
        // perf_reg_abi of a kernel thread, by its CS on x86.
        const KERNEL_THREAD_ABI: u64 = if cfg!(target_arch = "x86_64") {
            PERF_SAMPLE_REGS_ABI_32
        } else {
            PERF_SAMPLE_REGS_ABI_64
        };
        let user = user_state(0x1000, 0);
        let mut kernel = user;
        kernel.user = false;
        let in_kernel = SampledContext {
            ip: 1,
            addr: 0,
            interrupted: Some(&kernel),
            user: Some(&user),
            kernel_frames: &[1, 2, 3],
            user_frames: &[4, 5, 6],
            deferred: &[],
            user_stack: &[],
            chain_user: false,
            exact: false,
            pmu: None,
            pages: SampledPages::default(),
            reads: &[],
            period: 0,
        };
        let in_user = SampledContext {
            interrupted: Some(&user),
            kernel_frames: &[],
            chain_user: true,
            ..in_kernel
        };
        let kernel_thread = SampledContext {
            user: None,
            user_frames: &[],
            ..in_kernel
        };
        const NO_KERNEL: u64 = PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL;
        const NO_USER: u64 = PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER;
        const K: u64 = PERF_CONTEXT_KERNEL;
        const U: u64 = PERF_CONTEXT_USER;
        type Case<'a> = (&'a SampledContext<'a>, u64, u16, usize, [ChainPart<'a>; 2]);
        let cases: [Case<'_>; 13] = [
            (
                &in_kernel,
                0,
                127,
                8,
                [Some((K, &[1, 2, 3])), Some((U, &[4, 5, 6]))],
            ),
            (&in_kernel, NO_USER, 127, 8, [Some((K, &[1, 2, 3])), None]),
            (&in_kernel, NO_KERNEL, 127, 8, [None, Some((U, &[4, 5, 6]))]),
            (&in_kernel, NO_KERNEL | NO_USER, 127, 8, [None, None]),
            // Addresses count together, marks do not.
            (
                &in_kernel,
                0,
                4,
                8,
                [Some((K, &[1, 2, 3])), Some((U, &[4]))],
            ),
            (&in_kernel, 0, 2, 8, [Some((K, &[1, 2])), Some((U, &[]))]),
            (&in_kernel, NO_KERNEL, 2, 8, [None, Some((U, &[4, 5]))]),
            (&in_kernel, 0, 0, 8, [Some((K, &[])), Some((U, &[]))]),
            // No address without its mark.
            (&in_kernel, 0, 127, 1, [Some((K, &[1, 2, 3])), None]),
            (&in_kernel, 0, 127, 0, [None, None]),
            (&in_user, 0, 127, 8, [None, Some((U, &[4, 5, 6]))]),
            (&in_user, NO_USER, 127, 8, [None, None]),
            (&kernel_thread, 0, 127, 8, [Some((K, &[1, 2, 3])), None]),
        ];
        for (context, flags, max_stack, max_contexts, expected) in cases {
            if context.callchain(&attr(flags, max_stack, 0), max_contexts) != expected {
                return TestResult::Fail("a call chain is not what get_perf_callchain gives");
            }
        }
        let no_kernel = attr(PERF_ATTR_FLAG_EXCLUDE_KERNEL, 127, 0);
        if in_kernel.reported_ip(&no_kernel) != 0
            || in_kernel.regs_intr(&no_kernel).is_some()
            || in_kernel.regs_user().is_none()
            || in_kernel.misc() != PERF_RECORD_MISC_KERNEL
            || in_user.reported_ip(&no_kernel) != 1
            || in_user.regs_intr(&no_kernel).is_none()
            || in_user.misc() != PERF_RECORD_MISC_USER
            || in_kernel.regs_intr(&attr(0, 127, 0)).is_none()
            || kernel_thread.regs_user().is_some()
            || !matches!(
                kernel_thread.regs_intr(&attr(0, 127, 0)),
                Some((KERNEL_THREAD_ABI, _))
            )
        {
            return TestResult::Fail("the registers and the IP are not those of the right mode");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_callchain_parts);

    /// `perf_sample_ustack_size`, and what an event needs of a sample.
    fn smoke_perf_user_stack_size() -> TestResult {
        let end = AddressSpace::USER_HALF_END;
        for (requested, other_bytes, sp, expected) in [
            (4096, 200, 0x1000, 4096),
            (4096, 200, 0, 0),
            (4096, 200, end, 0),
            (4096, 200, end - 64, 64),
            (4096, 200, end - 60, 56),
            // Up to a record of 65528 bytes with the two sizes.
            (65528, 0, 0x1000, 65512),
            (65528, 200, 0x1000, 65312),
            (65304, 200, 0x1000, 65304),
            (8, 65520, 0x1000, 0),
            (8, 80_000, 0x1000, 0),
        ] {
            if user_stack_size(requested, other_bytes, &user_state(sp, 0)) != expected {
                return TestResult::Fail("a stack dump has the wrong size");
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut user = user_state(AddressSpace::COMPAT32_TASK_SIZE - 16, 0);
            if user_stack_size(4096, 0, &user) != 4096 {
                return TestResult::Fail("a 64-bit task's stack ended at 4 GiB");
            }
            user.regs[10] = u64::from(narf_arch::x86_64::segments::USER32_CS);
            if user_stack_size(4096, 0, &user) != 16 {
                return TestResult::Fail("a 32-bit task's stack did not end at 4 GiB");
            }
        }
        let long = Needs::of(&attr(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL, 300, 16));
        let short = Needs::of(&attr(0, 100, 4096));
        let both = long.and(short);
        if both.kernel_frames != 100
            || both.user_frames != 300
            || both.user_stack != 4096
            || !both.user_regs
            || Needs::unpack(both.pack()) != both
            || Needs::unpack(0) != Needs::of(&PerfEventAttr::default())
        {
            return TestResult::Fail("events that share an overflow do not share its sample");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_user_stack_size);

    /// `defer_callchain`: the event gets the mark and the cookie, both of which
    /// count as marks, while others get the frames; without a cookie the frames
    /// are taken after all.
    fn smoke_perf_callchain_deferred_parts() -> TestResult {
        const COOKIE: u64 = 0x5_0000_0001;
        let deferring = attr(PERF_ATTR_FLAG_DEFER_CALLCHAIN, 300, 0);
        let needs = Needs::of(&deferring).and(Needs::of(&attr(0, 100, 0)));
        let user_frames = if deferred::ENABLED { 100 } else { 300 };
        if Needs::unpack(needs.pack()) != needs
            || needs.settled(COOKIE).user_frames != user_frames
            || needs.settled(0).user_frames != 300
            || needs.kernel_frames != 300
            || Needs::of(&attr(PERF_ATTR_FLAG_DEFER_CALLCHAIN, u16::MAX, 0))
                .settled(0)
                .chain_frames(false)
                != RECORD_FRAMES
        {
            return TestResult::Fail("a deferred chain is not taken as long as it has to be");
        }
        let user = user_state(0x1000, 0);
        let mut kernel = user;
        kernel.user = false;
        let share = Share {
            interrupted: Some(&kernel),
            user: Some(&user),
            kernel_frames: &[1, 2],
            user_frames: &[4],
            deferred: cookie_part(&COOKIE),
            user_stack: &[],
        };
        let sample = SampledContext::of_share(1, share);
        let kernel_part: ChainPart<'_> = Some((PERF_CONTEXT_KERNEL, &[1, 2]));
        let later: ChainPart<'_> = Some((PERF_CONTEXT_USER_DEFERRED, &[COOKIE]));
        let cut: ChainPart<'_> = Some((PERF_CONTEXT_USER_DEFERRED, &[]));
        let now: [ChainPart<'_>; 2] = [kernel_part, Some((PERF_CONTEXT_USER, &[4]))];
        let not_deferred = SampledContext::of_share(
            1,
            Share {
                deferred: cookie_part(&0),
                ..share
            },
        );
        if sample.callchain(&deferring, 8) != [kernel_part, later]
            || sample.callchain(&deferring, 2) != [kernel_part, cut]
            || sample.callchain(&deferring, 1) != [kernel_part, None]
            || sample.callchain(&attr(0, 100, 0), 8) != now
            || not_deferred.callchain(&deferring, 8) != now
        {
            return TestResult::Fail("a deferred chain is not announced as in get_perf_callchain");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_callchain_deferred_parts);

    /// Each buffer has one owner, and a pool without a free one says so.
    fn smoke_perf_sample_buffers() -> TestResult {
        const LARGEST: usize = SMALLEST_BUFFER << (BUFFER_SIZES - 1);
        let cpu = narf_lib::percpu::current_cpu();
        if !ensure_pools(BUFFER_SIZES - 1) {
            return TestResult::Skip("no memory for the buffers");
        }
        if Buffer::claim(cpu, LARGEST + 1).is_some() || Buffer::NONE.words(cpu).is_some() {
            return TestResult::Fail("a buffer that does not exist was found");
        }
        let taken: Vec<_> = core::iter::from_fn(|| Buffer::claim(cpu, LARGEST)).collect();
        let mut starts: Vec<_> = (taken.iter())
            .filter_map(|buffer| buffer.words(cpu))
            .map(|(start, words)| (start as usize, words))
            .collect();
        starts.sort_unstable();
        let apart = (starts.windows(2)).all(|pair| pair[1].0 - pair[0].0 >= LARGEST);
        let sized = starts.iter().all(|&(_, words)| words * 8 == LARGEST);
        for buffer in &taken {
            buffer.release(cpu);
        }
        if taken.len() != POOL_BYTES / LARGEST || !apart || !sized {
            return TestResult::Fail("the pool did not give out all its buffers, each once");
        }
        let Some(again) = Buffer::claim(cpu, LARGEST) else {
            return TestResult::Fail("a buffer that was given back is not free");
        };
        again.release(cpu);
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_sample_buffers);

    /// A never-used context, as [`ensure_sample_rings`] allocates it.
    fn empty_context() -> Option<Box<PendingContext>> {
        let layout = core::alloc::Layout::new::<PendingContext>();
        // SAFETY: the layout has a non-zero size.
        let context = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<PendingContext>();
        // SAFETY: from the global allocator with the type's own layout, and
        // all-zero bytes are an empty context.
        (!context.is_null()).then(|| unsafe { Box::from_raw(context) })
    }

    /// An address space with one page at [`BASE`] that holds two frames, the
    /// second of which leads to the page after it.
    fn stack_space() -> Option<Arc<AddressSpace>> {
        // The second is signed on arm64, by a program that uses PAC.
        let signature = if cfg!(target_arch = "aarch64") {
            0x35 << 48
        } else {
            0
        };
        let phys = narf_memory::alloc_frame().ok()?.start_address();
        for word in 0..512u64 {
            let value = match word {
                0x40 => BASE + 0x300,
                0x41 => 0x40_1000,
                0x60 => BASE + 0x1000,
                0x61 => 0x40_2000 | signature,
                _ => word,
            };
            // SAFETY: the fresh frame is exclusively owned and direct-mapped.
            unsafe { phys.kernel_mut_ptr::<u64>().add(word as usize).write(value) };
        }
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let space = unsafe { AddressSpace::new_for_user() }.ok()?;
        // The region owns the frame from here on and frees it.
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
                phys: alloc::vec![phys].into(),
            })
            .ok()?;
        Some(Arc::new(space))
    }

    /// A sample of user mode holds its frames and as much of its stack as is
    /// there; one whose space is locked, the interrupted address alone; and a
    /// buffer goes back when the sample is done with.
    fn smoke_perf_callchain_capture() -> TestResult {
        let cpu = narf_lib::percpu::current_cpu();
        let (Some(context), Some(space)) = (empty_context(), stack_space()) else {
            return TestResult::Skip("no memory for the fixture");
        };
        // Longer than a slot holds, and more stack than the page has.
        let event = attr(0, 300, 16 * 1024);
        let needs = Needs::of(&event);
        if !ensure_buffers(needs) {
            return TestResult::Skip("no memory for the buffers");
        }
        let state = user_state(BASE + 0x100, BASE + 0x200);
        let capture = |space: Option<Arc<AddressSpace>>| {
            narf_interrupts::with_interrupted_state(IP, Some(&state), || {
                // SAFETY: nothing else has a reference to the test's context.
                unsafe { &mut *context.0.get() }.capture(cpu, needs, || space)
            })
        };
        let check = |frames: &[u64], stack_bytes: usize| {
            // SAFETY: captured above, and not given back yet.
            let sample = unsafe { context.view(cpu, IP) };
            let (size, stack) = sample.user_stack_dump(&event, 0);
            sample.callchain(&event, 8) == [None, Some((PERF_CONTEXT_USER, frames))]
                && size == 16 * 1024
                && stack.len() == stack_bytes
                && stack
                    .chunks_exact(8)
                    .next()
                    .is_none_or(|word| word == 0x20u64.to_ne_bytes())
                && sample.regs_user().is_some_and(|(abi, state)| {
                    abi == PERF_SAMPLE_REGS_ABI_64 && state.sp == BASE + 0x100
                })
        };
        let mut verdict = TestResult::Pass;
        if !capture(Some(Arc::clone(&space))) || !check(&[IP, 0x40_1000, 0x40_2000], 0xF00) {
            verdict = TestResult::Fail("a sample does not hold the user's frames and stack");
        }
        // SAFETY: as above; no view is left.
        unsafe { context.release(cpu) };
        let locked = space.nofault_reader();
        if locked.is_none() || !capture(Some(Arc::clone(&space))) || !check(&[IP], 0) {
            verdict = TestResult::Fail("a sample waited for, or went without, the region lock");
        }
        drop(locked);
        // SAFETY: as above.
        unsafe { context.release(cpu) };
        // SAFETY: nothing else has a reference to the test's context.
        let staged = unsafe { &*context.0.get() };
        if staged.chain_buffer != Buffer::NONE || staged.stack_buffer != Buffer::NONE {
            verdict = TestResult::Fail("a sample kept its buffers");
        }
        verdict
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_callchain_capture);

    /// set_linear_ip: an address that the PMU knows decides the mode of the
    /// sample, and the call chain stays that of the interrupt.
    fn smoke_perf_exact_ip() -> TestResult {
        const KERNEL_IP: u64 = 0xffff_ffff_8100_0000;
        let cpu = narf_lib::percpu::current_cpu();
        let Some(context) = empty_context() else {
            return TestResult::Skip("no memory for the fixture");
        };
        let event = attr(0, 8, 0);
        let state = user_state(BASE + 0x100, BASE + 0x200);
        let captured = narf_interrupts::with_interrupted_state(IP, Some(&state), || {
            // SAFETY: nothing else has a reference to the test's context.
            let staged = unsafe { &mut *context.0.get() };
            let captured = staged.capture(cpu, Needs::of(&event), || None);
            staged.set_ip(KERNEL_IP);
            captured
        });
        // SAFETY: captured above, with nothing to give back.
        let sample = unsafe { context.view(cpu, KERNEL_IP) };
        let chain: [ChainPart<'_>; 2] = [None, Some((PERF_CONTEXT_USER, &[IP]))];
        if !captured
            || sample.misc() != PERF_RECORD_MISC_KERNEL | PERF_RECORD_MISC_EXACT_IP
            || sample.reported_ip(&event) != KERNEL_IP
            || !(sample.regs_intr(&event))
                .is_some_and(|(_, regs)| regs.ip == KERNEL_IP && !regs.user)
            || !(sample.regs_user()).is_some_and(|(_, regs)| regs.ip == IP && regs.user)
        {
            return TestResult::Fail("a sample with an exact address is not of its code");
        }
        if sample.callchain(&event, 8) != chain {
            return TestResult::Fail("the call chain followed the exact address");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_exact_ip);

    /// A sample for which no buffer is free is lost, and counted for the event
    /// that took it. The buffer of a staged one is free again once the drain is
    /// done with it, also when its event is gone.
    fn smoke_perf_sample_without_buffer_is_lost() -> TestResult {
        const LARGEST: usize = SMALLEST_BUFFER << (BUFFER_SIZES - 1);
        // No event has this id.
        const ID: u64 = u64::MAX - 1;
        if !ensure_sample_rings() || !ensure_pools(BUFFER_SIZES - 1) {
            return TestResult::Skip("no memory for the samples");
        }
        let needs = Needs {
            user_stack: 65528,
            ..Needs::default()
        };
        let state = user_state(BASE, BASE);
        // On one CPU, and with no drain of its samples but the test's own.
        narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            let Some(rings) = sample_rings(cpu) else {
                return TestResult::Fail("the running CPU has no ring for samples");
            };
            let sample = || {
                narf_interrupts::with_interrupted_state(IP, Some(&state), || {
                    capture_clock_sample(cpu, ID, 1, false, needs, PerfClock::Local)
                })
            };
            let lost = || {
                let mut lost = 0;
                rings.sample_losses.take(|id, count| {
                    if id == ID {
                        lost += count;
                    }
                });
                lost
            };
            let claim_all =
                || -> Vec<_> { core::iter::from_fn(|| Buffer::claim(cpu, LARGEST)).collect() };
            let release_all = |buffers: &[Buffer]| {
                for buffer in buffers {
                    buffer.release(cpu);
                }
                buffers.len()
            };

            let taken = claim_all();
            let staged = sample();
            let free = release_all(&taken);
            if free == 0 {
                return TestResult::Skip("samples of other events have all the buffers");
            }
            if staged || lost() != 1 {
                return TestResult::Fail("a sample without a buffer was not counted as lost");
            }
            let staged = sample() && lost() == 0;
            let left = release_all(&claim_all());
            drain_irq_samples_active(&CpuMask::single(cpu));
            if !staged || left + 1 != free {
                return TestResult::Fail("a sample with a free buffer was not staged in it");
            }
            if release_all(&claim_all()) != free {
                return TestResult::Fail("a sample that was drained kept its buffer");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_sample_without_buffer_is_lost);
}
