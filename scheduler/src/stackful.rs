// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stackful kernel tasks.
//!
//! Spec: `scheduler/specification/preemption.md`.
//!
//! Wraps an arena-boxed future with a dedicated kernel stack
//! plus a saved `KernelContext`, so the future's `poll()` runs on
//! the task's own stack instead of the executor's. Timer traps can switch the
//! live continuation back to the executor on x86_64 and aarch64.
//!
//! With this in place, the executor can `kernel_switch` into a
//! task; the task polls its future to either `Ready` (done) or
//! `Pending` (yield); on yield, the task `kernel_switch`'es back
//! to the executor's saved context.
//!
//! ## Lifecycle
//!
//! 1. `KernelTask::new(future, stack_bytes)` — allocate a stack
//!    and seed `KernelContext::fresh` with the trampoline entry
//!    + a pointer to the task itself in r15 (x86_64) or x19 (aarch64).
//! 2. Executor calls `KernelTask::poll_to_yield(&mut self, exec_ctx)`:
//!    - Records `exec_ctx` so the task knows where to switch back.
//!    - Calls `kernel_switch(exec_ctx, &task.ctx)`.
//!    - Eventually returns when the task yields or completes.
//!    - Returns `Poll::Ready` if done, `Poll::Pending` otherwise.
//! 3. Task drop: stack, future, context all drop together.
//!
//! ## Stack layout
//!
//! ```text
//!  stack_top  ─►  ┌─────────────┐
//!                 │   padding   │  (16-byte alignment for the
//!                 │             │   ABI before any function call)
//!                 ├─────────────┤
//!  initial rsp ─► │   ...       │
//!                 │  task body  │
//!                 │  frames     │
//!                 │   ...       │
//!                 │             │  (~16 KiB default)
//!  stack_bottom─► └─────────────┘
//! ```
//!
//! Stack overflow: every task stack is a guarded, virtually mapped
//! [`KernelStack`] (`narf_memory::kstack`, Linux `CONFIG_VMAP_STACK`). The
//! VA below the stack is never mapped, so an overflow faults on the guard and
//! the trap layer reports it ("kernel stack overflow") instead of the stack
//! silently writing into the frame below. The low-end canary stays as a
//! cheap second check and as the high-water baseline.

#![allow(dead_code)]

extern crate alloc;

use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::{TcbArc, TcbBox};

use narf_memory::kmem::{KernelCharge, KernelItem};
use narf_memory::kstack::KernelStack;

#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::kernel_ctx::{kernel_switch, KernelContext};
#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::trap_frame::TrapFrame as Aarch64TrapFrame;
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::kernel_ctx::{kernel_switch, KernelContext};
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::trap_frame::TrapFrame;

/// Default time slice for preemptive tasks. 10 ms ≈ 33 M cycles on
/// a 3.3 GHz Zen2. Matches Linux's `CONFIG_HZ_100`-ish granularity
/// and is short enough that one busy-looping task can't hold the
/// CPU long enough to be visible.
pub const DEFAULT_SLICE_CYCLES: u64 = 33_000_000;
/// Default work allowance for the opt-in instruction quantum. The independent
/// time ceiling remains `DEFAULT_SLICE_CYCLES`; neither value is a conversion
/// of the other or a claim about application-level progress.
pub const DEFAULT_SLICE_INSTRUCTIONS: u64 = 1_000_000;

/// Default vector the trap handler dispatches preemption on.
/// Matches `narf_interrupts::VECTOR_TIMER` (32) — re-declared
/// here to avoid the dep cycle. With the clockevent registry
/// (Phase 3) the actual tick vector is read at runtime from
/// `narf_time::clockevent::TICK_VECTOR`; this constant is the
/// fallback used when no backend has been selected yet (early
/// boot, legacy paths).
pub const PREEMPT_VECTOR: u64 = 32;

/// Read the selected tick vector at runtime. Falls back to
/// `PREEMPT_VECTOR` (32) when no clockevent backend has been
/// selected yet — preserves pre-Phase-3 behaviour during early
/// boot and on platforms where the registry isn't yet wired.
#[cfg(target_arch = "x86_64")]
#[inline]
fn current_preempt_vector() -> u64 {
    let v = narf_time::clockevent::TICK_VECTOR.load(Ordering::Acquire);
    if v == 0 {
        PREEMPT_VECTOR
    } else {
        v as u64
    }
}

/// Default per-task kernel stack size. Under the own-stack
/// model the ENTIRE syscall/trap path of a user task runs on this
/// stack — with interrupts enabled, so an IRQ handler's frames land
/// on top of whatever depth the syscall body already reached. The
/// kernel has several multi-KiB monolithic frames (fork/clone spawn
/// plumbing, ext2 block staging, pty open), and 16 KiB measurably
/// overflowed during `fork(2)` (the wl_xdg slab-canary corruption —
/// see STACK_CANARY below, which now catches any recurrence with
/// attribution).
///
/// 64 KiB, sized from measurement, not by analogy with Linux's 16 KiB: a
/// 16 GiB QEMU soak with 64 KiB stacks and a release-time high-water probe
/// saw most stackful-task stacks peak at 4–12 KiB, over 7,000 at 20–32 KiB,
/// 61 beyond 32 KiB and the deepest at 49,792 bytes — so 32 KiB (which the
/// soak also overflowed, silently, before stacks had guards) cannot hold the
/// real paths, and 64 KiB leaves ~14 KiB over the deepest observed. NARF's
/// own-stack model puts a whole syscall, its futures' poll frames and the
/// trap frames of IRQs taken mid-syscall on this one stack, and Rust frames
/// carry large by-value futures/structs that Linux's C frames do not. The
/// guard (`narf_memory::kstack`) turns anything deeper into a reported fault;
/// `note_released_stack_depth` reports new depth maxima with the deepest
/// return addresses so the heavy paths can be slimmed and this lowered.
pub const DEFAULT_KERNEL_STACK_BYTES: usize = 64 * 1024;

/// Stack-overflow tripwire: number of canary words at the LOW end of
/// every `KernelTask` stack. A stack that grows past its bottom must
/// push through these words first (pushes descend contiguously), so a
/// clobbered canary = the stack overflowed into the heap object below
/// it. Checked on every executor switch-back (`poll_to_yield`) so the
/// overflow is reported with task attribution instead of surfacing
/// later as unexplained heap corruption (the wl_xdg slab free-block
/// canary trip: `sys_fork`'s ~14 KiB inlined frame + syscall depth
/// overran the 16 KiB own-stack into an adjacent 128 B slab page).
const STACK_CANARY_WORDS: usize = 8;

/// Recognisable in raw memory dumps ("SAFE STACK" flavored).
const STACK_CANARY: u64 = 0x5AFE_57AC_0F10_D511;

/// Kernel-stack reuse cache. A `fork`/`exit` storm otherwise churns an order-3
/// (32 KiB) block through the buddy per task, which both consumes AND fragments
/// it until a later order-3 kernel-stack allocation finds no contiguous run and
/// the infallible `vec![0u8; 32K]` in `with_stack_size` hits
/// `handle_alloc_error` — an observed kernel panic ("memory allocation of 32768
/// bytes failed") under a 16-worker stress-ng `fork` run. Recycling makes the
/// steady state reuse the same frames (no buddy op, no new fragmentation).
///
/// Two tiers, mirroring the slab's per-CPU magazine + central list so the hot
/// path takes no shared lock:
///
///   per-CPU magazine (lock-free under `without_interrupts`)
///        ↕ overflow / refill
///   global depot (bounded `IrqSafeSpinLock`)
///        ↕
///   buddy (fresh alloc / final free)
///
/// A stack is allocated on the forking CPU but recycled on whichever CPU runs
/// its RCU reclaim, so the per-CPU tier wins the common same-CPU
/// fork→exit→fork case while the depot absorbs cross-CPU drift and bounds total
/// cached memory (a fork bomb cannot hoard through the cache).
///
/// SECURITY: a freed stack is zeroed BEFORE it enters either tier
/// (`recycle_kernel_stack`), so no exiting task's kernel data lingers in the
/// cache and a reused stack hands the next task only zeros + a freshly re-armed
/// overflow canary. Recycling happens ONLY on the RCU-confirmed-dead path
/// (`StackfulAdapter::drop` → `KernelTask::mark_stack_recyclable`); a
/// `KernelTask` freed by any other path frees its stack straight to the buddy,
/// so a still-referenced stack can never be handed back out.
// (History: stacks were heap blocks then. They are now guarded `KernelStack`s
// built from order-0 frames, so fragmentation no longer fails them; what the
// cache saves is the per-page map/unmap and global TLB invalidation.)
// Kept deliberately small: the cache holds whole 64 KiB stacks, and a
// fork/exit storm already hovers near memory exhaustion, so a large cache would
// sequester megabytes that the storm needs and tip it into OOM sooner (observed
// — a 16 MiB cache OOM'd a sweep a 4 MiB one survived). A couple per CPU plus a
// modest depot covers the hot working set (≈ live child count) without hoarding.
const STACK_MAG_SIZE: usize = 2;
const STACK_DEPOT_CAP: usize = 32;

struct StackSlots<const N: usize> {
    slots: [Option<KernelStack>; N],
    len: usize,
}
impl<const N: usize> StackSlots<N> {
    const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
        }
    }
    /// Store `stack`, or hand it back (`Some`) when full.
    #[inline]
    fn push(&mut self, stack: KernelStack) -> Option<KernelStack> {
        if self.len >= N {
            return Some(stack);
        }
        self.slots[self.len] = Some(stack);
        self.len += 1;
        None
    }
    #[inline]
    fn pop(&mut self) -> Option<KernelStack> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.slots[self.len].take()
    }
    /// The stacks that lie on `node`; all of them for `None`.
    fn count_on(&self, node: Option<usize>) -> usize {
        (self.slots[..self.len].iter().flatten())
            .filter(|stack| node.is_none_or(|node| stack.node() == node))
            .count()
    }
    /// [`Self::pop`] for one of [`Self::count_on`].
    fn pop_on(&mut self, node: Option<usize>) -> Option<KernelStack> {
        let at = (self.slots[..self.len].iter()).rposition(|slot| {
            let stack = slot.as_ref();
            stack.is_some_and(|stack| node.is_none_or(|node| stack.node() == node))
        })?;
        self.slots.swap(at, self.len - 1);
        self.pop()
    }
}

#[repr(align(64))]
struct CpuStackMag {
    inner: UnsafeCell<StackSlots<STACK_MAG_SIZE>>,
}
impl CpuStackMag {
    const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(StackSlots::new()),
        }
    }
}
// SAFETY: each CPU touches only its own magazine, always under
// `without_interrupts` (so no same-CPU IRQ re-enters it); no other CPU ever
// dereferences the cell.
unsafe impl Sync for CpuStackMag {}

static STACK_MAGS: [CpuStackMag; narf_lib::percpu::MAX_CPUS] =
    [const { CpuStackMag::new() }; narf_lib::percpu::MAX_CPUS];
static STACK_DEPOT: narf_lib::sync::IrqSafeSpinLock<StackSlots<STACK_DEPOT_CAP>> =
    narf_lib::sync::IrqSafeSpinLock::new(StackSlots::new());

/// Obtain a `stack_bytes` kernel stack: this CPU's magazine first, then the
/// global depot, then a fresh zeroed guarded mapping. Cached stacks were
/// already zeroed at free, so there is no scrub here (off the hot path);
/// `with_stack_size` re-arms the overflow canary either way. Non-default sizes
/// always allocate fresh. A cached stack keeps its mapping and its guards:
/// the cache holds `KernelStack` handles, not memory (Linux keeps
/// `NR_CACHED_STACKS` vmapped stacks per CPU the same way).
fn try_acquire_kernel_stack(
    stack_bytes: usize,
) -> Result<KernelStack, narf_memory::kstack::KstackError> {
    if stack_bytes == DEFAULT_KERNEL_STACK_BYTES {
        // Tier 1: this CPU's magazine — no shared lock on the hot path.
        let local = narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
            // SAFETY: per-CPU cell, IRQs masked → sole accessor on this CPU.
            let mag = unsafe { &mut *STACK_MAGS[cpu].inner.get() };
            mag.pop()
        });
        // Tier 2: global depot.
        // The depot's lock is let go before the stack is counted.
        let depot = || STACK_DEPOT.lock().pop();
        if let Some(stack) = local.or_else(depot) {
            count_spare_stack(&stack, false);
            return Ok(stack);
        }
    }
    // Tier 3: fresh (also the only path for non-default sizes).
    KernelStack::alloc(stack_bytes)
}

/// Run `f` with rights that reach a domain-keyed stack: FRAME +
/// TCB + the stack's domain, restored afterwards. The executor
/// runs at neutral FRAME+TCB rights, which deny a domain stack's
/// key, so every frame-side touch of such a stack — canary arm /
/// check, high-water scan, backtrace word reads — must enter this
/// explicit scope or fault. This is not a silent widening: the
/// scope names exactly the stack being inspected, touches nothing
/// else, and restores the caller's rights on the same CPU.
/// PKS only: on PCID the stack slot is shared and unkeyed, and a
/// CR3 swap per canary check would be pure cost; on aarch64 domain
/// stacks do not exist.
fn with_domain_stack_access<R>(domain: Option<narf_lib::id::DomainId>, f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(domain) = domain.filter(|d| d.raw() != 0) {
            if narf_arch::x86_64::pks::is_active() {
                // SAFETY: PKS is live; caller runs on a FRAME/TCB
                // stack (executor, spawner, or the task itself) and
                // `f` touches only FRAME memory plus this stack.
                let saved = unsafe { narf_arch::x86_64::pks::enter_irq_scope(domain.raw()) };
                let out = f();
                // SAFETY: matching entry above, same CPU.
                unsafe { narf_arch::x86_64::pks::exit_domain(saved) };
                return out;
            }
        }
    }
    let _ = domain;
    f()
}

/// [`try_acquire_kernel_stack`] for a task that has to exist: infallible like
/// the heap allocation it replaces, and the panic names why.
fn acquire_kernel_stack(stack_bytes: usize) -> KernelStack {
    try_acquire_kernel_stack(stack_bytes)
        .unwrap_or_else(|e| panic!("kernel stack allocation ({stack_bytes} bytes) failed: {e:?}"))
}

/// Obtain a stack for a task declared in `domain` (#4011 S5
/// domain-stack wiring): a fresh domain-keyed stack, never a
/// cached FRAME stack, so the task keeps a usable stack inside
/// its domain scope and a trap taken on it pushes onto pages its
/// scope allows. FRAME tasks take the ordinary cached path.
/// Where the architecture cannot key a stack (aarch64 MTE-tagged
/// SP switching does not exist) or the domain is outside the key
/// budget, this falls back to an ordinary stack — the task's
/// domain is then logical only, exactly as before. Domain stacks
/// are never recycled into the FRAME cache (see
/// `recycle_kernel_stack`).
fn try_acquire_kernel_stack_in_domain(
    stack_bytes: usize,
    domain: narf_lib::id::DomainId,
) -> Result<KernelStack, narf_memory::kstack::KstackError> {
    if domain == narf_lib::id::DomainId::FRAME {
        return try_acquire_kernel_stack(stack_bytes);
    }
    match KernelStack::alloc_in_domain(stack_bytes, domain) {
        Ok(stack) => Ok(stack),
        Err(
            narf_memory::kstack::KstackError::DomainUnsupported
            | narf_memory::kstack::KstackError::BadDomain,
        ) => try_acquire_kernel_stack(stack_bytes),
        Err(e) => Err(e),
    }
}

/// The options of the task that a thread of a program is.
pub(crate) fn user_task_options() -> crate::StackfulOptions {
    crate::StackfulOptions {
        no_preempt: true,
        user_preempt: true,
        // The task's kernel-side work (syscall traps, ABI ring
        // dispatch) runs in USERSPACE_K — the same value the
        // authority is initialized with below, so
        // `current_domain()` and dispatch agree.
        domain: narf_lib::id::DomainId::USERSPACE_K,
        ..Default::default()
    }
}

/// The kernel stack of a thread that `fork` or `clone` is to make
/// (`alloc_thread_stack_node`). The memory cgroup of the task that makes it is charged
/// for it until the thread is gone, or this is dropped.
#[derive(Debug)]
pub struct UserStack {
    stack: KernelStack,
    memory: [KernelCharge; 2],
}

/// What `fork` charges for objects that it makes later, some with locks held: the task, its
/// memory map, its descriptor table. As much is ready before anything is made.
const NEW_TASK_BYTES: u64 = 8 * narf_memory::PAGE_SIZE;

impl UserStack {
    /// `None` when there is no memory, or no room below a `memory.max` after reclaim: the
    /// call fails with `ENOMEM`. Call it with no lock held; it may sleep.
    pub fn new() -> Option<Self> {
        let opts = user_task_options();
        let stack = try_acquire_kernel_stack_in_domain(opts.stack_bytes, opts.domain).ok()?;
        let bytes = stack
            .len()
            .next_multiple_of(narf_memory::PAGE_SIZE as usize) as u64;
        let memory = [
            KernelCharge::waiting_on(KernelItem::Stack, stack.node(), bytes)?,
            KernelCharge::waiting(
                KernelItem::SlabUnreclaimable,
                size_of::<KernelTask>() as u64,
            )?,
        ];
        narf_memory::kmem::charge_first(NEW_TASK_BYTES).then_some(Self { stack, memory })
    }
}

/// Return a default-size kernel stack to the cache after zeroing it, or let it
/// free to the buddy. Per-CPU magazine first, global depot on overflow, buddy
/// when both are full (the final `Box` drop happens outside every lock). MUST
/// only be called once the stack is provably unreferenced — i.e. from the RCU
/// reclaim of a `KernelTask` marked recyclable (see `KernelTask::drop`).
///
/// `used` is the stack's high-water mark (`KernelTask::stack_high_water`):
/// every word below it, canary aside, is still zero, so only the top `used`
/// bytes and the canary words need the scrub.
fn recycle_kernel_stack(mut stack: KernelStack, used: usize) {
    if stack.len() != DEFAULT_KERNEL_STACK_BYTES || stack.domain().is_some() {
        // Non-default, or domain-keyed: unmaps and frees here. A
        // domain stack in the FRAME cache would hand the next
        // FRAME task a stack its scopes may deny.
        return;
    }
    // SECURITY: scrub before the stack enters any tier.
    let len = stack.len();
    stack[len - used.min(len)..].fill(0);
    stack[..STACK_CANARY_WORDS * 8].fill(0);
    // Counted as cached before it becomes reachable, so a concurrent pop's
    // decrement never runs ahead of it; undone below if it frees instead.
    count_spare_stack(&stack, true);

    // Tier 1: this CPU's magazine.
    let overflow = narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
        // SAFETY: per-CPU cell, IRQs masked → sole accessor on this CPU.
        let mag = unsafe { &mut *STACK_MAGS[cpu].inner.get() };
        mag.push(stack)
    });
    let Some(stack) = overflow else {
        return; // cached in this CPU's magazine
    };
    // Tier 2: global depot. The lock is released at the end of this statement;
    // if the depot is full too, the handed-back `Box` drops below, freeing to
    // the buddy outside the lock.
    let buddy = STACK_DEPOT.lock().push(stack);
    if let Some(stack) = buddy {
        count_spare_stack(&stack, false);
    } else if !STACK_SHRINKER_REGISTERED.swap(true, Ordering::AcqRel) {
        // First stack parked in the depot: let reclaim and drop_caches
        // empty it. Registration writes a fixed array; it never allocates.
        narf_memory::reclaim::register_shrinker(narf_memory::reclaim::Shrinker {
            name: "kstack-depot",
            holds: narf_memory::reclaim::Holds::Other,
            count: stack_depot_count,
            scan: stack_depot_scan,
        });
    }
}

/// Bytes of zeroed, still-mapped stacks parked in the per-CPU magazines and
/// the depot.
static KSTACK_CACHED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// `stack` goes into the magazines or the depot, or out of them.
fn count_spare_stack(stack: &KernelStack, spare: bool) {
    if spare {
        KSTACK_CACHED_BYTES.fetch_add(stack.len(), Ordering::Relaxed);
    } else {
        KSTACK_CACHED_BYTES.fetch_sub(stack.len(), Ordering::Relaxed);
    }
    stack.set_spare(spare);
}

/// `(live, cached)` kernel-stack bytes for `/proc/meminfo`'s `KernelStack`
/// and stack-cache lines: every mapped stack (`kstack::mapped_bytes`) is
/// either cached here or owned by a live task.
pub fn kernel_stack_bytes() -> (usize, usize) {
    let cached = KSTACK_CACHED_BYTES.load(Ordering::Relaxed);
    (
        narf_memory::kstack::mapped_bytes().saturating_sub(cached),
        cached,
    )
}

static STACK_SHRINKER_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Base pages per default-size kernel stack.
const STACK_PAGES: usize = DEFAULT_KERNEL_STACK_BYTES / 4096;

/// Shrinker `count`: base pages of stacks in the global depot, on one node if the
/// pass is for one. The per-CPU magazines (Linux's per-CPU cached vmapped stacks)
/// stay.
fn stack_depot_count(ctx: &narf_memory::reclaim::ReclaimCtx) -> usize {
    STACK_DEPOT.lock().count_on(ctx.node) * STACK_PAGES
}

/// Shrinker `scan`: unmap and free depot stacks, at most `nr_pages` pages'
/// worth. Each is taken under the depot lock and dropped after it.
fn stack_depot_scan(ctx: &narf_memory::reclaim::ReclaimCtx, nr_pages: usize) -> usize {
    let mut freed = 0usize;
    while freed + STACK_PAGES <= nr_pages {
        let Some(stack) = STACK_DEPOT.lock().pop_on(ctx.node) else {
            break;
        };
        count_spare_stack(&stack, false);
        drop(stack);
        freed += STACK_PAGES;
    }
    freed
}

/// Deepest released-stack high-water mark seen since boot.
static STACK_DEPTH_MAX: AtomicUsize = AtomicUsize::new(0);
/// Depth maxima below this are routine and not reported.
const STACK_DEPTH_REPORT_BYTES: usize = 24 * 1024;

/// Report a released stack that set a new depth record past
/// `STACK_DEPTH_REPORT_BYTES`, with the return addresses left at its deepest
/// point (the frames of the deepest call chain stay in the stack after it
/// unwinds; symbolise `+off` with addr2line). Runs at release, never on the
/// path that went deep, so it cannot perturb it. Feeds the stack sizing in
/// `DEFAULT_KERNEL_STACK_BYTES`.
/// The kernel image's text range, for telling return addresses from data.
/// Hosted builds (the btrfs host harness) link without the kernel linker
/// script, so there is no text range and nothing is reported as one.
#[cfg(target_os = "none")]
pub(crate) fn kernel_text_range() -> (u64, u64) {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    (
        core::ptr::addr_of!(__text_start) as u64,
        core::ptr::addr_of!(__text_end) as u64,
    )
}

#[cfg(not(target_os = "none"))]
pub(crate) fn kernel_text_range() -> (u64, u64) {
    (0, 0)
}

fn note_released_stack_depth(stack: &KernelStack, used: usize) {
    if used < STACK_DEPTH_REPORT_BYTES || used <= STACK_DEPTH_MAX.fetch_max(used, Ordering::Relaxed)
    {
        return;
    }
    let (ts, te) = kernel_text_range();
    narf_console::klog!(
        "KSTACK-DEPTH record: {} of {} bytes (stack {:#x}); deepest return addresses:",
        used,
        stack.len(),
        stack.base()
    );
    let deepest = stack.len() - used.min(stack.len());
    let mut shown = 0;
    let mut off = deepest & !7;
    while off + 8 <= stack.len() && shown < 16 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&stack[off..off + 8]);
        let v = u64::from_ne_bytes(w);
        if (ts..te).contains(&v) {
            narf_console::klog!(
                "KSTACK-DEPTH   [top-{:#x}] {:#x} (+{:#x})",
                stack.len() - off,
                v,
                v - ts
            );
            shown += 1;
        }
        off += 8;
    }
}

// ── Kernel-stack overflow: test expectation + recovery ───────────────
//
// An overflow is fatal: the trap layer's report (`frame/kstack_overflow.rs`)
// panics. The only exception is a kernel test that deliberately overflows a
// task it owns: it arms the expected stack base, and the report then retires
// that task (`exit_current_stackful`) instead of panicking, so the test can
// assert the guard fired. Arming exists only in kernel-test builds; in every
// other build `overflow_test_recovery` always answers `None`.

/// Stack base a kernel test expects to overflow (0 = none armed).
static OVERFLOW_EXPECT_BASE: AtomicU64 = AtomicU64::new(0);
/// Guard address of the last expected overflow (0 = none seen yet).
static OVERFLOW_SEEN_FAULT: AtomicU64 = AtomicU64::new(0);

/// Arm (`base != 0`) or disarm (`0`) the overflow expectation.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __arm_overflow_expectation(base: u64) {
    // Arming clears the last observation; disarming keeps it for the test.
    if base != 0 {
        OVERFLOW_SEEN_FAULT.store(0, Ordering::Release);
    }
    OVERFLOW_EXPECT_BASE.store(base, Ordering::Release);
}

/// Guard address the last expected overflow faulted on, if one was seen.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __overflow_seen() -> Option<u64> {
    match OVERFLOW_SEEN_FAULT.load(Ordering::Acquire) {
        0 => None,
        f => Some(f),
    }
}

/// Called by the trap layer after it reported an overflow of the stack
/// `[base, top)` at guard address `fault`. Returns the `(pc, sp)` to resume at
/// when a kernel test armed exactly this overflow (consuming the expectation);
/// `None` otherwise, and the caller panics. The resume point runs on the top
/// of the overflowed stack — whose contents are dead, the task never returns
/// to them — and retires the task.
pub fn overflow_test_recovery(base: u64, top: u64, fault: u64) -> Option<(u64, u64)> {
    if base == 0
        || OVERFLOW_EXPECT_BASE
            .compare_exchange(base, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return None;
    }
    OVERFLOW_SEEN_FAULT.store(fault.max(1), Ordering::Release);
    #[cfg(target_arch = "x86_64")]
    {
        // Function-entry alignment: rsp ≡ 8 (mod 16), as after a `call`.
        Some((overflow_test_recover as usize as u64, (top & !0xF) - 8))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Some((overflow_test_recover as usize as u64, top & !0xF))
    }
}

/// Resume point of an expected overflow: re-arm the canary the recursion ran
/// through, then retire the task exactly like a direct exit.
extern "C" fn overflow_test_recover() -> ! {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: the overflowed task is current on this CPU; its continuation
        // is abandoned, so this is the only code touching it.
        unsafe { (*p).rearm_stack_canary() };
    }
    // SAFETY: kernel mode, on the current task's own stack (its top).
    unsafe { exit_current_stackful() }
}

/// One cache-line-isolated CPU-local value. Scheduler context transitions
/// update these slots at handoff frequency, so adjacent CPUs must not share a
/// coherence line even when the contained atomic is only one machine word.
#[repr(align(64))]
struct CacheLineCell<T>(T);

impl<T> core::ops::Deref for CacheLineCell<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Per-CPU currently-running stackful task. Set by
/// `poll_to_yield` immediately before `kernel_switch`-in;
/// cleared after the switch-back. The trap-handler hook reads
/// this (indexed by the trapped CPU's id) to decide whether
/// the interrupted code is a stackful task eligible for
/// preemption.
///
/// SMP-correct: each CPU has its own slot. Without this, two
/// CPUs concurrently polling stackful tasks would race on a
/// single shared slot and try_preempt could observe the other
/// CPU's task pointer — a real fault waiting to happen.
struct PerCpuTaskPtr {
    inner: [CacheLineCell<AtomicPtr<KernelTask>>; narf_lib::percpu::MAX_CPUS],
}
static CURRENT_STACKFUL_TASK: PerCpuTaskPtr = PerCpuTaskPtr {
    inner: [const { CacheLineCell(AtomicPtr::new(core::ptr::null_mut())) };
        narf_lib::percpu::MAX_CPUS],
};

/// Per-CPU flag: the most recent `poll_to_yield` on this CPU returned
/// `Poll::Pending` because the task was INVOLUNTARILY PREEMPTED (a LAPIC-timer
/// tick via `try_preempt`), NOT because it cooperatively yielded at an `.await`
/// boundary. Set at the tail of `poll_to_yield`; read-and-cleared by the
/// executor via [`take_preempted_return`] before it announces a QSBR quiescent
/// state.
///
/// The distinction is a QSBR-correctness invariant: a cooperative `.await`
/// yield is a genuine quiescent point (the task holds no RCU references across
/// it — see rcu/ §3.7), but a preemption is an arbitrary-PC context switch. A
/// preempted task's continuation — saved in `task.ctx` and re-polled later —
/// may hold raw references (e.g. into RCU-deferred memory) that never went
/// through `pin()`, so `report_quiescent`'s `active_readers` gate can't see
/// them. Announcing quiescence there would let a grace period complete and free
/// an object the suspended task still points at. The executor therefore
/// suppresses `report_quiescent` on a preemption return.
struct PerCpuBool {
    inner: [CacheLineCell<AtomicBool>; narf_lib::percpu::MAX_CPUS],
}
static PREEMPTED_RETURN: PerCpuBool = PerCpuBool {
    inner: [const { CacheLineCell(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS],
};

/// A task on this CPU switched out from an IRQ-masked exception continuation.
/// This is separate from `KernelTask::resume_irqs_masked`: a direct-handoff
/// target can return through its root task's executor continuation, so the
/// executor-side unmask decision belongs to the receiving CPU.
static MASKED_EXCEPTION_RETURN: PerCpuBool = PerCpuBool {
    inner: [const { CacheLineCell(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS],
};

/// Short syscalls can take every tick in the kernel. Request one report at
/// this CPU's next safe return to user mode, even if the task switches first.
/// Both accesses are local with IRQs masked. The bit carries no RCU data.
static RCU_USER_RETURN_DUE: PerCpuBool = PerCpuBool {
    inner: [const { CacheLineCell(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS],
};

/// Nestable CPU-local preemption depth. Interrupt masking remains the
/// architecture's protection for IRQ-safe spin locks; this counter covers
/// longer task-context critical sections that must remain interruptible but
/// must not be involuntarily switched to another task. A cache line of its own
/// for each CPU, as Linux's per-CPU `__preempt_count` has: every pipe or socket
/// wake of a kernel task and every voluntary switch writes it.
static PREEMPT_DEPTH: [CacheLineCell<AtomicU32>; narf_lib::percpu::MAX_CPUS] =
    [const { CacheLineCell(AtomicU32::new(0)) }; narf_lib::percpu::MAX_CPUS];

/// RAII token returned by [`preempt_disable`]. It is deliberately `!Send`:
/// dropping it on another CPU would decrement the wrong CPU-local depth.
#[must_use = "dropping the guard immediately re-enables preemption"]
#[derive(Debug)]
pub struct PreemptGuard {
    cpu: usize,
    _not_send: PhantomData<*mut ()>,
}

impl Drop for PreemptGuard {
    fn drop(&mut self) {
        let previous = PREEMPT_DEPTH[self.cpu].fetch_sub(1, Ordering::Release);
        assert!(previous != 0, "scheduler preempt-disable underflow");
    }
}

/// Disable involuntary task switching on this CPU until the returned guard is
/// dropped. Calls nest; timer/IRQ delivery itself remains enabled.
#[inline]
pub fn preempt_disable() -> PreemptGuard {
    // Masked for the lookup and the count alone. The timer could move the
    // caller between the two, and the count would hold the CPU it left. It does
    // not switch a CPU that is counted, so from there on the caller stays.
    narf_lib::sync::without_interrupts(|| {
        let cpu = this_cpu();
        let previous = PREEMPT_DEPTH[cpu].fetch_add(1, Ordering::Acquire);
        assert!(previous != u32::MAX, "scheduler preempt-disable overflow");
        PreemptGuard {
            cpu,
            _not_send: PhantomData,
        }
    })
}

/// Plain-spinlock holder pinning, installed into `narf_lib::sync` at
/// scheduler init: `disable` bumps this CPU's preempt depth (masked,
/// so the depth lands on the CPU the holder then stays on), the
/// matching re-enable drops it. A plain lock leaves IRQs on, so
/// without this its holder could be preempted and resumed on another
/// CPU, stranding the per-CPU held-lock count on the CPU it left —
/// the allocator would then believe no lock is held and run inline
/// reclaim under it. Linux `spin_lock` disables preemption for the
/// same reason.
pub(crate) fn plain_lock_preempt(disable: bool) {
    narf_lib::sync::without_interrupts(|| {
        let cpu = this_cpu();
        if disable {
            let previous = PREEMPT_DEPTH[cpu].fetch_add(1, Ordering::Acquire);
            assert!(previous != u32::MAX, "scheduler preempt-disable overflow");
        } else {
            let previous = PREEMPT_DEPTH[cpu].fetch_sub(1, Ordering::Release);
            assert!(previous != 0, "scheduler preempt-disable underflow");
        }
    })
}

/// Current CPU's nesting depth, exposed for assertions and diagnostics.
///
/// A caller that is itself preemptible can be moved between the lookup and the
/// load, and see another CPU's depth. So only zero is taken at face value.
#[inline]
pub fn preempt_count() -> u32 {
    let depth = || PREEMPT_DEPTH[this_cpu()].load(Ordering::Acquire);
    match depth() {
        0 => 0,
        _ => narf_lib::sync::without_interrupts(depth),
    }
}

#[inline]
fn preempt_enabled() -> bool {
    preempt_count() == 0
}

/// A part of the task that has the stack this runs on, or `None` on the
/// executor's own. It goes where the task goes: every switch, a direct transfer
/// included, changes the current task of the CPU.
///
/// Call it with interrupts masked, or the caller may leave the CPU whose
/// current task is read. The part stays valid for as long as the task's stack
/// has a frame on it.
fn current_part<T>(part: impl FnOnce(&KernelTask) -> &T) -> Option<core::ptr::NonNull<T>> {
    let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if task.is_null() {
        return None;
    }
    // SAFETY: CURRENT names the running task, and its in-flight poll keeps it
    // alive.
    Some(core::ptr::NonNull::from(part(unsafe { &*task })))
}

/// [`current_part`]: how many live
/// [`NestedBlock`](crate::sleep_pumps::NestedBlock)s it has.
pub(crate) fn current_nested_blocks() -> Option<core::ptr::NonNull<AtomicU32>> {
    current_part(|task| &task.nested_blocks)
}

/// [`current_part`]: how many live
/// [`HolderMark`](crate::device_lock::HolderMark)s it has.
pub(crate) fn current_lock_holds() -> Option<core::ptr::NonNull<AtomicU32>> {
    current_part(|task| &task.lock_holds)
}

/// [`current_part`]: the sleeping locks it holds.
pub(crate) fn current_sleeping_locks(
) -> Option<core::ptr::NonNull<narf_lib::lockdep::SleepingStack>> {
    current_part(|task| &task.sleeping_locks)
}

/// [`current_part`]: what is kept for a module's callback.
pub(crate) fn current_callback_state(
) -> Option<core::ptr::NonNull<crate::callback_state::CallbackState>> {
    current_part(|task| &task.callback)
}

/// [`current_part`]: the callbacks that run on it.
pub(crate) fn current_callback_runs() -> Option<core::ptr::NonNull<crate::callback_gate::StackRuns>>
{
    current_part(|task| &task.callback_runs)
}

/// Whether the task of `cell` has a stack of its own, is not running, and has a
/// lock there that others may wait for: one that it took with a
/// [`NestedBlock`](crate::sleep_pumps::NestedBlock) or a
/// [`HolderMark`](crate::device_lock::HolderMark). The caller owns the task's
/// slot.
pub(crate) fn off_cpu_lock_holder(cell: &crate::WakeCell) -> bool {
    let task = cell.stackful.load(Ordering::Acquire);
    if task.is_null() {
        return false;
    }
    // SAFETY: the caller's slot owns the task, and the cell's pointer to it is
    // cleared before that lets it go.
    let task = unsafe { &*task };
    task.nested_blocks.load(Ordering::Acquire) != 0 || task.lock_holds.load(Ordering::Acquire) != 0
}

/// Whether the timer may switch the caller out in the kernel: a task with a
/// stack of its own runs here, and it did not opt out as every user task does
/// for its system calls (`no_preempt`). Without such a task there is nothing for
/// [`try_preempt`] to switch, so [`preempt_disable`] would protect nothing.
pub(crate) fn current_preemptible_in_kernel() -> bool {
    // Masked, so that the caller stays on the CPU whose current task is read.
    narf_lib::sync::without_interrupts(|| {
        let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if task.is_null() {
            return false;
        }
        // SAFETY: CURRENT names the running task, and its in-flight poll keeps
        // it alive while this CPU cannot leave it.
        let task = unsafe { &*task };
        !task.no_preempt.load(Ordering::Acquire)
    })
}

/// A stackful continuation gave up its CPU while holding state that belongs
/// to that CPU.
///
/// Three kinds of state are counted on the CPU that took them: QSBR read
/// guards (`narf_rcu::pin`), preempt-disable depth ([`preempt_disable`]),
/// and IRQ-safe spinlocks held. A continuation that parks or yields with
/// any of them held leaves its CPU pinned, unpreemptible, or locked while
/// other tasks run there, and, once an idle CPU takes the sleeping task,
/// runs without that protection itself -- for a spinlock, whoever needs
/// it (the wake, reclaim or completion path included) spins or sleeps
/// behind a holder that is itself asleep: the `might_sleep` deadlock.
/// `ReadGuard`, [`PreemptGuard`] and the spinlock guards are `!Send`,
/// which protects `async fn` state machines; a stackful continuation is
/// switched as a stack and is never checked by the compiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParkViolation {
    /// Task that gave up the CPU.
    pub task: u64,
    /// CPU it gave up.
    pub cpu: u32,
    /// QSBR read guards live on that CPU at that moment.
    pub rcu_readers: usize,
    /// Preempt-disable depth of that CPU at that moment.
    pub preempt_depth: u32,
    /// IRQ-safe spinlocks held on that CPU at that moment.
    pub spinlocks_held: u32,
    /// Source location that requested the park or yield.
    pub site: &'static core::panic::Location<'static>,
}

/// `[nr, arg0..arg5, user_sp, user_pc]` of the system call `task` is in, if
/// the installer can tell; the frame `/proc/<pid>/syscall` prints.
pub type ParkSyscallHook = fn(task: u64, syscall: &mut [u64; 9]) -> bool;

static PARK_SYSCALL_HOOK: AtomicUsize = AtomicUsize::new(0);
static PARK_VIOLATION_HOOK: AtomicUsize = AtomicUsize::new(0);
static PARK_VIOLATIONS: AtomicU64 = AtomicU64::new(0);
/// Park sites already reported, by `Location` address: a hot path that
/// violates the rule says so once, not once per park.
#[cfg(not(feature = "kernel-test"))]
static PARK_VIOLATION_SITES: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];
#[cfg(feature = "kernel-test")]
static PARK_VIOLATION_EXPECTED: AtomicBool = AtomicBool::new(false);

/// Let the park-violation report name the system call the task is in.
pub fn set_park_syscall_hook(hook: ParkSyscallHook) {
    PARK_SYSCALL_HOOK.store(hook as usize, Ordering::Release);
}

/// Replace the built-in one-line report with `hook`. It runs on the parking
/// task's own stack, before the switch, once per park site.
pub fn set_park_violation_hook(hook: fn(&ParkViolation)) {
    PARK_VIOLATION_HOOK.store(hook as usize, Ordering::Release);
}

/// Parks and yields seen so far with CPU-local state held.
pub fn park_violation_count() -> u64 {
    PARK_VIOLATIONS.load(Ordering::Relaxed)
}

/// Under `kernel-test` a violation is a hard failure. A test that provokes
/// one on purpose arms this first; it is then only counted.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_expect_park_violation(expected: bool) {
    PARK_VIOLATION_EXPECTED.store(expected, Ordering::Release);
}

/// What `cpu` holds that a continuation leaving it must not take along:
/// `(QSBR read guards, preempt-disable depth, IRQ-safe spinlocks held)`,
/// or `None` when it holds none of them. Loads of this CPU's own
/// counters only. The switch holds one
/// preempt-disable guard itself (see [`yield_current_stackful_from`]), which it
/// drops before it leaves; that one is not counted.
///
/// A nested executor round (`poll_one_round_nested`) runs inside another
/// kernel frame, and whatever that frame holds is counted on this CPU too
/// without belonging to the task parking inside the round. It stays on this
/// CPU with its frame, so there is nothing to report and no way to tell the
/// two apart; nested rounds are skipped.
#[inline]
fn cpu_local_state_held(cpu: usize) -> Option<(usize, u32, u32)> {
    let rcu_readers = narf_rcu::reader_nesting();
    let preempt_depth = PREEMPT_DEPTH[cpu].load(Ordering::Relaxed).saturating_sub(1);
    // Counted on both architectures now; the caller runs on `cpu`.
    let spinlocks_held = narf_lib::sync::irq_safe_locks_held().unwrap_or(0);
    if (rcu_readers == 0 && preempt_depth == 0 && spinlocks_held == 0)
        || crate::in_nested_round(cpu)
    {
        return None;
    }
    Some((rcu_readers, preempt_depth, spinlocks_held))
}

/// Whether preempting the interrupted continuation now would switch it out
/// inside a QSBR read section, or holding an IRQ-safe spinlock.
///
/// A preempted task is requeued and may be stolen, so it can resume on another
/// CPU and drop its guard there. Unlike a voluntary park this is nobody's bug:
/// read sections do not disable preemption, and a holder that re-enabled
/// IRQs inside its spinlock section can take the tick. The timer simply
/// does not switch until the section ends, which is how Linux's
/// non-preemptible RCU treats `rcu_read_lock()` and its preempt count
/// treats a held spinlock; the reschedule request stays pending and the
/// next tick acts on it. The callers check the preempt-disable depth, and take the
/// memalloc scopes of the task along.
#[inline]
fn preempt_would_carry_cpu_local_state() -> bool {
    narf_rcu::reader_nesting() != 0
        || narf_lib::sync::irq_safe_locks_held().is_some_and(|held| held != 0)
}

#[cold]
#[inline(never)]
fn report_park_violation(violation: ParkViolation) {
    PARK_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "kernel-test")]
    {
        if PARK_VIOLATION_EXPECTED.load(Ordering::Acquire) {
            return;
        }
        panic!(
            "task {} gave up cpu {} holding CPU-local state: {} QSBR read guard(s), \
             preempt-disable depth {}, {} IRQ-safe spinlock(s) (requested at {})",
            violation.task,
            violation.cpu,
            violation.rcu_readers,
            violation.preempt_depth,
            violation.spinlocks_held,
            violation.site
        );
    }
    #[cfg(not(feature = "kernel-test"))]
    {
        let site = core::ptr::from_ref(violation.site) as usize;
        for seen in &PARK_VIOLATION_SITES {
            match seen.compare_exchange(0, site, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(recorded) if recorded == site => return,
                Err(_) => {}
            }
        }
        let hook = PARK_VIOLATION_HOOK.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: only `set_park_violation_hook` stores here, from a
            // `fn(&ParkViolation)`.
            let hook = unsafe { core::mem::transmute::<usize, fn(&ParkViolation)>(hook) };
            hook(&violation);
            return;
        }
        let mut syscall = [0u64; 9];
        let hook = PARK_SYSCALL_HOOK.load(Ordering::Acquire);
        let named = hook != 0 && {
            // SAFETY: only `set_park_syscall_hook` stores here, from a
            // `ParkSyscallHook`.
            let hook = unsafe { core::mem::transmute::<usize, ParkSyscallHook>(hook) };
            hook(violation.task, &mut syscall)
        };
        narf_console::klog!(
            "BUG: scheduler: task {} gave up cpu {} holding CPU-local state: {} QSBR read \
             guard(s), preempt-disable depth {}, {} IRQ-safe spinlock(s); requested at {}; \
             syscall nr={} user_pc={:#x}{}",
            violation.task,
            violation.cpu,
            violation.rcu_readers,
            violation.preempt_depth,
            violation.spinlocks_held,
            violation.site,
            syscall[0],
            syscall[8],
            if named { "" } else { " (syscall not known)" }
        );
    }
}

/// Read-and-clear this CPU's "last poll_to_yield returned via preemption" flag.
/// Returns `true` iff the most recent stackful poll on this CPU yielded because
/// it was involuntarily preempted (not a cooperative `.await`). The executor
/// calls this immediately after a poll returns to decide whether the poll
/// boundary was a true QSBR quiescent state. See [`PREEMPTED_RETURN`].
#[inline]
pub fn take_preempted_return() -> bool {
    let cpu = this_cpu();
    PREEMPTED_RETURN.inner[cpu].swap(false, Ordering::AcqRel)
}

// ── Per-task-own-stack user execution model (Stage 2-4) ─────────────
//
// OFF (default) = legacy longjmp/synthetic-frame user-task path. ON = user
// tasks run on their OWN kernel stack with TSS.rsp0/gs:[8] pointed at it, so a
// trap/syscall lands on that stack and preemption/park is a clean
// `kernel_switch` (no longjmp). Flipped at boot once validated; the old path is
// then deleted (Stage 5).
static USE_OWN_STACK: AtomicBool = AtomicBool::new(false);

/// Enable the per-task-own-stack user execution model. Call once at boot after
/// the kernel-stack hook + FPU hooks are installed.
pub fn enable_user_own_stack() {
    USE_OWN_STACK.store(true, Ordering::Release);
}

/// Whether the per-task-own-stack model is active.
#[inline]
pub fn user_own_stack_enabled() -> bool {
    USE_OWN_STACK.load(Ordering::Acquire)
}

/// Restore the own-stack latch to its kernel-test initial state.
///
/// Production boot enables this mode once and never turns it off. Verification
/// needs an explicit reset because distributed tests may exercise the legacy
/// longjmp path after a smoke that installed the production own-stack hooks.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __reset_user_own_stack_for_test() {
    USE_OWN_STACK.store(false, Ordering::Release);
    for direct in &DIRECT_HANDOFF {
        direct.active.store(false, Ordering::Release);
        direct.root.store(core::ptr::null_mut(), Ordering::Release);
        direct
            .returned_root
            .store(core::ptr::null_mut(), Ordering::Release);
        direct.returns.store(0, Ordering::Release);
        // SAFETY: distributed tests reset scheduler state only while the
        // executor is quiescent, before another smoke starts polling tasks.
        let _ = unsafe { direct.root_as.take() };
        direct.foreign_cycles.store(0, Ordering::Release);
        let target = direct.target.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !target.is_null() {
            // SAFETY: the direct-target slot owns one Arc strong reference.
            let cell = unsafe { crate::WakeRef::from_raw(target) };
            crate::release_direct_handoff_target(&cell, false);
        }
    }
}

// Hooks for saving/restoring the CURRENT user task's FPU (x87/SSE) across a
// `kernel_switch` out/in. The FPU area lives in userspace (`UserTaskFuture`),
// so the scheduler drives it through these hooks rather than reaching across
// the crate boundary. Installed by `narf_userspace` at boot. `0` = not wired.
static USER_FPU_SAVE_HOOK: AtomicUsize = AtomicUsize::new(0);
static USER_FPU_RESTORE_HOOK: AtomicUsize = AtomicUsize::new(0);
static USER_PERF_SWITCH_HOOK: AtomicUsize = AtomicUsize::new(0);
static USER_PERF_IDLE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Mirrors CR0.TS for the scheduler-owned deferred user-FPU protocol. All
/// transitions of that bit after own-stack user execution begins go through
/// `arm_user_fpu_trap`, `materialize_current_user_fpu`, or
/// `handle_user_fpu_unavailable`, so the common already-armed switch avoids a
/// serialising CR0 read/write pair.
#[cfg(target_arch = "x86_64")]
static USER_FPU_TRAP_ARMED: [CacheLineCell<AtomicBool>; narf_lib::percpu::MAX_CPUS] =
    [const { CacheLineCell(AtomicBool::new(false)) }; narf_lib::percpu::MAX_CPUS];

#[cfg(target_arch = "x86_64")]
#[inline]
fn arm_user_fpu_trap(cpu: usize) {
    // Only the running task and its synchronous #NM handler mutate this CPU's
    // slot; neither can execute concurrently with the other. Avoid a locked
    // read-modify-write on every context switch when TS is already armed.
    if !USER_FPU_TRAP_ARMED[cpu].load(Ordering::Relaxed) {
        // SAFETY: scheduler execution is CPL0 and frame installs the matching
        // user #NM handler before enabling own-stack user tasks.
        unsafe { narf_arch::x86_64::cr::set_task_switched() };
        USER_FPU_TRAP_ARMED[cpu].store(true, Ordering::Relaxed);
    }
}

#[cfg(target_arch = "x86_64")]
fn clear_user_fpu_trap_for_kernel_on(cpu: usize) {
    // Clear hardware unconditionally: this is also the repair boundary for an
    // architecture-level CR0 writer that ran before scheduler tracking was
    // installed. Every in-tree post-boot CLTS user must use the scheduler's
    // materialization API, keeping the software mirror and CR0.TS synchronized.
    // SAFETY: callers run at CPL0 with local interrupts disabled.
    unsafe { narf_arch::x86_64::cr::clear_task_switched() };
    USER_FPU_TRAP_ARMED[cpu].store(false, Ordering::Relaxed);
}

#[cfg(target_arch = "x86_64")]
fn clear_user_fpu_trap_for_kernel() {
    narf_lib::sync::without_interrupts(|| clear_user_fpu_trap_for_kernel_on(this_cpu()));
}

/// Scope CR0.TS to one outer executor run. The kernel target is soft-float,
/// so TS may remain armed between task polls; clearing it at the outer boundary
/// prevents an explicit kernel-FPU user or architecture test from inheriting
/// scheduler state after `run_until_empty` returns.
#[cfg(target_arch = "x86_64")]
pub(crate) struct ExecutorFpuTrapGuard;

#[cfg(target_arch = "x86_64")]
impl Drop for ExecutorFpuTrapGuard {
    fn drop(&mut self) {
        clear_user_fpu_trap_for_kernel();
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn executor_fpu_trap_guard() -> ExecutorFpuTrapGuard {
    clear_user_fpu_trap_for_kernel();
    ExecutorFpuTrapGuard
}

/// Wire the user-FPU save/restore hooks (userspace installs FXSAVE/FXRSTOR of
/// the running user task's FPU area).
pub fn set_user_fpu_hooks(save: fn(), restore: fn()) {
    USER_FPU_SAVE_HOOK.store(save as usize, Ordering::Release);
    USER_FPU_RESTORE_HOOK.store(restore as usize, Ordering::Release);
}

/// Install the userspace-owned task PMU context-switch hook.
///
/// The hook runs in executor context, with no scheduler queue lock held,
/// immediately before (`running = true`) and after (`running = false`) the
/// stackful continuation executes. This makes hardware counters follow a task
/// across preemption and CPU migration without counting executor or peer-task
/// work.
pub fn set_user_perf_switch_hook(hook: fn(u64, bool)) {
    USER_PERF_SWITCH_HOOK.store(hook as usize, Ordering::Release);
}

/// Install what perf does when a CPU goes idle (`perf_event_switch` for the
/// switch to the idle task). It runs with interrupts masked, after the last look
/// for work, and leaves what it finds to do to `narf_lib::deferred_wake`.
pub fn set_user_perf_idle_hook(hook: fn()) {
    USER_PERF_IDLE_HOOK.store(hook as usize, Ordering::Release);
}

/// This CPU goes idle.
#[inline]
pub(crate) fn user_perf_idle() {
    if !narf_lib::perf::enabled() {
        return;
    }
    let hook = USER_PERF_IDLE_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_user_perf_idle_hook` writes this slot.
        let hook: fn() = unsafe { core::mem::transmute(hook) };
        hook();
    }
}

/// Whether the task that each CPU last told the perf hook of leaving it was
/// taken off it while it could have gone on.
static PERF_SWITCH_PREEMPTED: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// For the hook of [`set_user_perf_switch_hook`], when a task leaves the
/// current CPU: whether it is still runnable (`task->on_rq`), taken off by a
/// preemption.
pub fn perf_switch_preempted() -> bool {
    PERF_SWITCH_PREEMPTED[this_cpu()].load(Ordering::Relaxed)
}

#[inline]
fn user_perf_switch(task: u64, running: bool, kernel_task: &KernelTask) {
    #[cfg(feature = "instruction-quantum")]
    instruction_switch(kernel_task, running);
    // The userspace perf registry owns this global fast gate and toggles it on
    // the same 0<->1 live-event transitions that make the switch hook useful.
    // Keep ordinary task switches to one predictable load/branch rather than
    // paying an indirect cross-crate call merely to repeat the same empty test.
    if !narf_lib::perf::enabled() {
        return;
    }
    let hook = USER_PERF_SWITCH_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        if !running {
            let preempted = kernel_task.preempted.load(Ordering::Relaxed);
            PERF_SWITCH_PREEMPTED[this_cpu()].store(preempted, Ordering::Relaxed);
        }
        // SAFETY: only `set_user_perf_switch_hook` writes this slot.
        let hook: fn(u64, bool) = unsafe { core::mem::transmute(hook) };
        hook(task, running);
    }
}

/// Drive `fut` to completion on a dedicated stackful task.
///
/// The distinction that matters: `block_on` polls a future *inline on the
/// caller's stack*, so no `kernel_switch` happens and
/// [`current_stack_range`] answers `None`. Anything testing or relying on
/// per-task stack state needs a real task, and building one means touching
/// `KernelTask::new`, a `KernelContext` and a waker — arch-specific pieces
/// that do not belong in every caller.
///
/// Polls until `Ready`, bounded: a future that parks forever would otherwise
/// spin here, and this deliberately provides no wakeups.
///
/// # Panics
/// Never. Returns early if the future has not completed within the bound.
pub fn run_on_stackful_task<F>(fut: F) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    const MAX_POLLS: usize = 64;
    let mut task = KernelTask::new(fut);
    let mut exec_ctx = KernelContext::default();
    let waker = KernelTask::no_op_waker();
    for _ in 0..MAX_POLLS {
        // SAFETY: the task and context are owned here and polled by no one
        // else for the duration of this call.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } == Poll::Ready(()) {
            return true;
        }
    }
    false
}

/// Run `f` to completion on a fresh `stack_bytes` kernel stack, on this CPU,
/// before returning — the boot CPU's `kernel_init`.
///
/// Linux runs `do_initcalls` in the `kernel_init` kthread, on an ordinary
/// kernel-thread stack, never on the boot CPU's bootstrap stack: that stack is
/// fixed, small, and sits next to boot data (here, on aarch64, the boot page
/// tables — an initcall that overran it cleared kernel-image L2 descriptors).
/// This gives the initcalls the same kind of stack a kernel task gets, from
/// the same allocator — with its overflow canary, and the guard page once
/// task stacks are vmapped — and its depth is measured.
///
/// It is not an executor task: `CURRENT_TASK` stays 0, so the `block_on`
/// family remains usable exactly as on the caller's stack, and the boot
/// sequence stays synchronous. Preemption is off, as it is for the caller. If
/// the body parks its continuation (a sync wait inside), the continuation is
/// simply resumed again until it completes.
///
/// Returns the deepest the body went, in bytes from the stack top (measured
/// from paint laid below the initial frame).
///
/// # Panics
/// If the body overran the stack's canary (`check_stack_canary`).
pub fn run_on_kernel_stack<F>(stack_bytes: usize, f: F) -> usize
where
    F: FnOnce() + Send + 'static,
{
    const PAINT: u8 = 0xA5;
    // The initial frame `KernelTask` builds lives in the top page.
    const FRAME_RESERVE: usize = 4096;
    let mut body = Some(f);
    let mut task = KernelTask::with_stack_size(
        core::future::poll_fn(move |_| {
            if let Some(f) = body.take() {
                f();
            }
            Poll::Ready(())
        }),
        stack_bytes,
    );
    task.set_no_preempt(true);
    let paint_from = STACK_CANARY_WORDS * 8;
    let paint_to = task.stack.len().saturating_sub(FRAME_RESERVE);
    if paint_from < paint_to {
        task.stack[paint_from..paint_to].fill(PAINT);
    }
    let mut exec_ctx = KernelContext::default();
    let waker = KernelTask::no_op_waker();
    // SAFETY: the task and context are owned here and polled by no one else.
    while unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
        core::hint::spin_loop();
    }
    task.check_stack_canary();
    let untouched = task.stack[paint_from..paint_to]
        .iter()
        .take_while(|byte| **byte == PAINT)
        .count();
    task.stack.len() - paint_from - untouched
}

/// Run `f` to completion on a fresh domain-keyed stack, on this
/// CPU, before returning — the synchronous pilot-dispatch shape
/// (`frame_close::dispatch_pilot`). The task reports FRAME (no
/// scope is open yet); `f` enters its gated scope itself, which
/// verifies the executing stack is keyed to the domain. The fresh
/// context is seeded with transition rights (see `on_stack`) so
/// the trampoline's first push survives the neutralising switch.
/// Preemption is off for the task, as in [`run_on_kernel_stack`].
pub fn run_on_domain_stack<F>(stack_bytes: usize, domain: narf_lib::id::DomainId, f: F)
where
    F: FnOnce() + Send + 'static,
{
    let mut body = Some(f);
    let mut task = KernelTask::with_stack_size_in_domain(
        core::future::poll_fn(move |_| {
            if let Some(f) = body.take() {
                f();
            }
            Poll::Ready(())
        }),
        stack_bytes,
        domain,
    );
    task.set_no_preempt(true);
    let mut exec_ctx = KernelContext::default();
    let waker = KernelTask::no_op_waker();
    // SAFETY: the task and context are owned here and polled by no one else.
    while unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
        core::hint::spin_loop();
    }
    task.check_stack_canary();
}

/// The current stackful task's kernel stack as `(bottom, top)`, or `None`
/// when this CPU is not running one (the executor's own stack, or before the
/// first switch-in).
///
/// Exists so a caller that wants to write into the *dead* part of the stack —
/// below the live `SP` — can clamp to the real bottom instead of guessing. The
/// page under the bottom is not mapped, so an unclamped walk downwards faults
/// rather than being merely wrong.
#[must_use]
pub fn current_stack_range() -> Option<(usize, usize)> {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: in-flight task on this CPU; `stack` is owned by the task and
    // outlives the borrow, which does not escape.
    unsafe {
        let stack: &[u8] = &(*p).stack;
        let base = stack.as_ptr() as usize;
        Some((base, base + stack.len()))
    }
}

/// Publish the CURRENT stackful task's user FP/SIMD save area. Called by the
/// userspace `UserTaskFuture::poll` on first entry; stored per-task so a
/// kernel_switch resume + a task exit never read a stale/freed area.
pub fn set_current_user_fpu(area: *mut u8) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: in-flight task on this CPU.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            {
                let previous = (*p).user_fpu.swap(area, Ordering::AcqRel);
                if previous != area {
                    (*p).user_fpu_live.store(false, Ordering::Release);
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            (*p).user_fpu.store(area, Ordering::Release);
        }
    }
}

/// Arm deferred FP/SIMD restore for the current x86 user task.
///
/// The task-owned image is already current in memory at this boundary. Setting
/// CR0.TS makes the first subsequent user FP/SIMD instruction raise `#NM`,
/// where [`handle_user_fpu_unavailable`] restores the image. A task that does
/// no FP/SIMD work during this slice avoids both XSAVE and XRSTOR.
#[cfg(target_arch = "x86_64")]
pub fn arm_current_user_fpu() {
    let cpu = this_cpu();
    let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if task.is_null() {
        return;
    }
    // SAFETY: CURRENT names the live task on this CPU.
    user_fpu_restore_task(cpu, unsafe { &*task });
}

/// Give `task`, which runs on this CPU, this PKRU.
#[cfg(target_arch = "x86_64")]
fn set_user_pkru(task: &KernelTask, pkru: u32) {
    task.user_pkru.store(pkru, Ordering::Release);
    if narf_arch::x86_64::pku::enabled() {
        // SAFETY: scheduler code runs in CPL0, and CR4.PKE is set.
        unsafe { narf_arch::x86_64::pku::write(pkru) };
    }
}

/// The PKRU that the current user task starts with: its parent's, for a child
/// or a new thread (`copy_thread`). Call it before its first entry to user
/// mode.
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_pkru(pkru: u32) {
    narf_lib::sync::without_interrupts(|| {
        let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if !task.is_null() {
            // SAFETY: CURRENT names the in-flight task on this CPU.
            set_user_pkru(unsafe { &*task }, pkru);
        }
    })
}

/// The per-task user debug state of this architecture.
#[cfg(target_arch = "x86_64")]
pub type UserDebug = narf_arch::x86_64::debugreg::TaskDebug;
#[cfg(target_arch = "aarch64")]
pub type UserDebug = narf_arch::aarch64::debug::TaskDebug;

/// Run `f` on the current user task's hardware-debug state, then make what it
/// left live on this CPU: the breakpoints and watchpoints ptrace gave it, its
/// stepping (x86_64: virtual DR6 and block stepping too). None without a
/// current task.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn with_current_user_debug<R>(f: impl FnOnce(&UserDebug) -> R) -> Option<R> {
    narf_lib::sync::without_interrupts(|| {
        let cpu = this_cpu();
        let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if task.is_null() {
            return None;
        }
        // SAFETY: CURRENT names the in-flight task on this CPU.
        let task = unsafe { &*task };
        let out = f(&task.user_debug);
        // SAFETY: kernel privilege with interrupts masked, on this CPU.
        unsafe { task.user_debug.switch_in(cpu) };
        Some(out)
    })
}

/// Record in the current user task's virtual DR6 the breakpoints `bits` that a
/// kernel-mode #DB reported (`ptrace_triggered`). Unlike
/// [`with_current_user_debug`] it leaves the debug registers alone: that #DB
/// is handled with DR7 clear.
#[cfg(target_arch = "x86_64")]
pub fn note_current_user_breakpoints(bits: u64) {
    narf_lib::sync::without_interrupts(|| {
        let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if !task.is_null() {
            // SAFETY: CURRENT names the in-flight task on this CPU.
            let task = unsafe { &*task };
            task.user_debug.note_triggered(bits);
        }
    })
}

/// Reset the current x86 user task's FP/SIMD state for a successful `execve`.
///
/// Linux's `fpu_flush_thread()` makes every user xstate component architectural
/// initial state at exec. The task keeps the same scheduler slot and save-area
/// pointer across NARF's inline own-stack exec path, so pointer publication
/// alone cannot identify this transition. Replace the saved image explicitly,
/// discard the old live-register ownership, and return to lazy first use.
#[cfg(target_arch = "x86_64")]
pub fn reset_current_user_fpu() -> bool {
    narf_lib::sync::without_interrupts(|| {
        let cpu = this_cpu();
        let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if task.is_null() {
            return false;
        }
        // SAFETY: CURRENT names the in-flight task and pins the userspace-owned,
        // FPU_AREA_SIZE-byte, 64-byte-aligned area through this synchronous
        // operation. A zero XSAVE header requests architectural initial state;
        // the seeded legacy controls also make the FXSAVE fallback valid.
        let task = unsafe { &*task };
        // PKRU is eager task state, not part of CR0.TS-governed lazy FPU
        // state. Reset it even for an unusually early exec before a user FPU
        // area has been published.
        // `pkru_flush_thread`.
        set_user_pkru(task, narf_arch::x86_64::pku::INIT);
        let area = task.user_fpu.load(Ordering::Acquire);
        if area.is_null() {
            return false;
        }
        // SAFETY: `area` is the non-null, aligned FPU_AREA_SIZE-byte allocation
        // pinned by the current task as established above.
        unsafe {
            core::ptr::write_bytes(area, 0, narf_arch::x86_64::xsave::FPU_AREA_SIZE);
            area.write(0x7f);
            area.add(1).write(0x03); // FCW = 0x037f
            area.add(24).write(0x80);
            area.add(25).write(0x1f); // MXCSR = 0x1f80
        }
        task.user_fpu_live.store(false, Ordering::Release);
        arm_user_fpu_trap(cpu);
        true
    })
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn materialize_user_fpu(cpu: usize, task: &KernelTask) -> bool {
    let area = task.user_fpu.load(Ordering::Acquire);
    if area.is_null() {
        return false;
    }

    let live = task.user_fpu_live.load(Ordering::Acquire);
    // Clearing TS is deliberately unconditional once an image exists. This is
    // a cold trap/signal boundary and it also repairs a stale hardware bit
    // before privileged FXSAVE/FXRSTOR. The task memory image is authoritative
    // exactly while `live` is false.
    USER_FPU_TRAP_ARMED[cpu].store(false, Ordering::Relaxed);
    // SAFETY: the current task exclusively owns this CPU's user register file;
    // `area` is its live, aligned FPU area and the caller is in CPL0 with
    // ordinary interrupts masked by trap/syscall entry.
    unsafe {
        narf_arch::x86_64::cr::clear_task_switched();
        if !live {
            // XRSTOR can restore the PKRU component from an older FPU image.
            // The register is the task's since it was switched in, and the
            // task may have changed it since: WRPKRU does not trap while CR0.TS
            // is set.
            let pkru = narf_arch::x86_64::pku::enabled().then(|| narf_arch::x86_64::pku::read());
            narf_arch::x86_64::xsave::fpu_restore(area);
            if let Some(pkru) = pkru {
                narf_arch::x86_64::pku::write(pkru);
            }
            task.user_fpu_live.store(true, Ordering::Release);
        }
    }
    true
}

/// Make the current x86 user task's FP/SIMD image live in hardware.
///
/// Signal-frame construction and any other privileged observer of the user
/// register file must call this before FXSAVE. If deferred restore is armed,
/// this clears CR0.TS, restores the task-owned image, and marks it live so the
/// next switch-out saves any handler changes. When no current own-stack user
/// FPU image is published, it still clears CR0.TS and the scheduler mirror as
/// one operation, then returns false. This is the only supported in-tree
/// boundary for privileged code that needs the user FP/SIMD register file.
#[cfg(target_arch = "x86_64")]
pub fn materialize_current_user_fpu() -> bool {
    narf_lib::sync::without_interrupts(|| {
        let cpu = this_cpu();
        let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if task.is_null() {
            clear_user_fpu_trap_for_kernel_on(cpu);
            return false;
        }
        // SAFETY: CURRENT names the in-flight task and pins its owner future
        // and aligned FPU area until this synchronous kernel boundary returns.
        let materialized = materialize_user_fpu(cpu, unsafe { &*task });
        if !materialized {
            clear_user_fpu_trap_for_kernel_on(cpu);
        }
        materialized
    })
}

/// Resolve a user-mode x86 `#NM` raised by the deferred-restore policy.
/// Returns false when no own-stack user FPU image is published, in which case
/// the frame must treat the exception as a genuine fault.
#[cfg(target_arch = "x86_64")]
pub fn handle_user_fpu_unavailable() -> bool {
    let cpu = this_cpu();
    let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if task.is_null() {
        return false;
    }
    if !USER_FPU_TRAP_ARMED[cpu].load(Ordering::Relaxed) {
        return false;
    }
    // SAFETY: CURRENT names the in-flight task and keeps its owner future (and
    // therefore its aligned FPU area) alive until this trap returns.
    materialize_user_fpu(cpu, unsafe { &*task })
}

#[cfg(feature = "native-ring")]
pub(crate) fn update_current_authority_domain(domain: u8) -> bool {
    let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if p.is_null() {
        return false;
    }
    // SAFETY: called with preemption pinned from the current domain scope.
    let task = unsafe { &*p };
    if let Some(owner) = task.authority.as_ref() {
        if owner.task_id() != crate::current_task_id() {
            return false;
        }
    } else if crate::current_task_id() != crate::TaskId::NONE {
        return false;
    }
    task.domain_byte.store(domain, Ordering::Release);
    true
}

/// Publish an owner-defined context pointer on the CURRENT stackful task.
/// The scheduler stores but never dereferences it; [`current_user_context`]
/// returns it only while that same task is current on the calling CPU.
///
/// # Safety
/// `context` must remain valid until the current [`KernelTask`] is destroyed,
/// or until the caller replaces it with another pointer having that lifetime.
/// The task's pinned future is the intended owner.
pub unsafe fn set_current_user_context(context: *mut ()) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` names the in-flight task on this CPU. The caller owns
        // the pointee-lifetime obligation documented above.
        unsafe { (*p).user_context.store(context, Ordering::Release) };
    }
}

/// Owner-defined context for the CURRENT stackful task, or null when no task
/// is current or that task has not published a context.
#[inline]
pub fn current_user_context() -> *mut () {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `p` names the current task and remains alive through this run;
    // adapter reclamation is additionally RCU-deferred for stale observers.
    unsafe { (*p).user_context.load(Ordering::Acquire) }
}

/// Publish the current AArch64 task's TPIDR_EL0 value so a direct
/// `kernel_switch` resume can restore TLS without re-polling its future.
#[cfg(target_arch = "aarch64")]
pub fn set_current_user_tls_base(tls_base: u64) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` names the in-flight task on this CPU.
        unsafe {
            (*p).user_fs_base.store(tls_base, Ordering::Relaxed);
            (*p).user_tls_valid.store(true, Ordering::Release);
        }
    }
}

/// Publish the CURRENT stackful task's user address-space CR3. Called by the
/// userspace `UserTaskFuture::poll` right after `address_space.activate()` (and
/// the inline execve re-activate) so `poll_to_yield` can restore it on every
/// kernel_switch resume — see the `user_cr3` field doc.
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_cr3(cr3: u64) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: in-flight task on this CPU.
        unsafe { (*p).user_cr3.store(cr3, Ordering::Release) };
    }
}

/// Publish the CURRENT stackful task's user `FS_BASE` (TLS) MSR value. Called by
/// the userspace `UserTaskFuture::poll` and the `arch_prctl(ARCH_SET_FS)` handler
/// whenever they (re)apply FS_BASE, so a kernel_switch resume can restore it
/// per-task (see the `user_fs_base` field doc).
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_fs_base(fs_base: u64) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: in-flight task on this CPU.
        unsafe {
            (*p).user_fs_base.store(fs_base, Ordering::Relaxed);
            (*p).user_tls_valid.store(true, Ordering::Release);
        }
    }
}

/// Publish the CURRENT stackful task's user GS base. Called by
/// `arch_prctl(ARCH_SET_GS)`, the first poll (fork/clone inheritance) and
/// execve (reset to 0) after they write `IA32_KERNEL_GS_BASE`, so the value is
/// in the per-task slot even before the next switch-out saves it.
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_gs_base(gs_base: u64) {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: in-flight task on this CPU.
        unsafe { (*p).user_gs_base.store(gs_base, Ordering::Relaxed) };
    }
}

// ── IA-32 user segment state (Linux `thread.tls_array`, `ds/es/fsindex/
//    gsindex`; `arch/x86/kernel/tls.c`, `process_64.c`) ───────────────

/// Install `desc` in the CURRENT task's TLS slot `slot` (0..=2, GDT index
/// 12 + `slot`) and in the running CPU's GDT, then reload every data
/// segment register naming that slot — Linux `set_tls_desc` +
/// `do_set_thread_area` for `p == current`. The descriptor must already be
/// validated (`segments::tls_desc_okay` / `fill_ldt`); 0 empties the slot.
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_tls_desc(slot: usize, desc: u64) {
    use narf_arch::x86_64::segments;
    if slot >= segments::GDT_ENTRY_TLS_ENTRIES {
        return;
    }
    // Interrupts masked (Linux `get_cpu`): no preemption or migration between
    // the slot write, the GDT load and the selector refresh.
    narf_lib::sync::without_interrupts(|| {
        let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        let mut tls = if p.is_null() {
            segments::cpu_tls()
        } else {
            // SAFETY: CURRENT names the in-flight task on this CPU.
            task_user_tls(unsafe { &*p })
        };
        tls[slot] = desc;
        if !p.is_null() {
            // SAFETY: as above.
            unsafe { (*p).user_tls[slot].store(desc, Ordering::Relaxed) };
        }
        let modified = (((segments::GDT_ENTRY_TLS_MIN + slot) << 3) | 3) as u16;
        // SAFETY: CPL0 with the kernel GS live (syscall context) and IRQs
        // masked; `tls` is what this CPU's slots hold after `load_tls`.
        unsafe {
            segments::load_tls(&tls);
            segments::reload_selector_users(modified, &tls);
        }
        if !p.is_null() {
            // A GS refresh replaced the user GS base with the descriptor's;
            // keep the per-task slot current, as `set_current_user_gs_base`.
            // SAFETY: CPL0, kernel GS live; CURRENT is the in-flight task.
            unsafe {
                (*p).user_gs_base.store(
                    narf_arch::x86_64::user_mode::user_gs_base(),
                    Ordering::Relaxed,
                );
            }
        }
    });
}

/// The CURRENT task's three TLS descriptors (Linux `thread.tls_array`), or
/// the running CPU's slots when no stackful task is current.
#[cfg(target_arch = "x86_64")]
pub fn current_user_tls() -> [u64; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES] {
    narf_lib::sync::without_interrupts(|| {
        let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if p.is_null() {
            narf_arch::x86_64::segments::cpu_tls()
        } else {
            // SAFETY: CURRENT names the in-flight task on this CPU.
            task_user_tls(unsafe { &*p })
        }
    })
}

/// The CURRENT task's segment state as fork/clone must copy it (Linux
/// `copy_thread` after `save_fsgs`): its TLS descriptors and its live
/// DS/ES/FS/GS selectors.
#[cfg(target_arch = "x86_64")]
pub fn current_user_segments() -> (
    [u64; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES],
    narf_arch::x86_64::segments::UserSelectors,
) {
    (
        current_user_tls(),
        narf_arch::x86_64::segments::read_user_selectors(),
    )
}

/// Make `tls` and `sel` the CURRENT task's segment state and load them on
/// this CPU: a fork/clone child's first entry applies its parent's copy,
/// execve applies the empty state. The caller writes the FS/GS bases
/// afterwards (a selector load replaces the base with the descriptor's).
#[cfg(target_arch = "x86_64")]
pub fn set_current_user_segments(
    tls: [u64; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES],
    sel: narf_arch::x86_64::segments::UserSelectors,
) {
    narf_lib::sync::without_interrupts(|| {
        let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if !p.is_null() {
            // SAFETY: CURRENT names the in-flight task on this CPU.
            let task = unsafe { &*p };
            for (cell, desc) in task.user_tls.iter().zip(tls.iter()) {
                cell.store(*desc, Ordering::Relaxed);
            }
            task.user_sel.store(sel.pack(), Ordering::Relaxed);
        }
        // SAFETY: CPL0 with the kernel GS live and IRQs masked; the
        // selectors are checked against the slots just loaded.
        unsafe {
            narf_arch::x86_64::segments::load_tls(&tls);
            narf_arch::x86_64::segments::load_user_selectors(sel, &tls);
        }
    });
}

/// A task's three TLS descriptors (GDT slots 12..=14).
#[cfg(target_arch = "x86_64")]
type UserTls = [u64; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES];

/// `task`'s TLS descriptors.
#[cfg(target_arch = "x86_64")]
fn task_user_tls(task: &KernelTask) -> UserTls {
    let mut tls: UserTls = [0; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES];
    for (desc, cell) in tls.iter_mut().zip(task.user_tls.iter()) {
        *desc = cell.load(Ordering::Relaxed);
    }
    tls
}

/// The segment half of Linux `__switch_to` for `task`, which is about to
/// run on this CPU: its TLS descriptors into the GDT slots (`load_TLS`),
/// then its DS/ES/FS/GS (`load_seg_legacy`; GS through the `swapgs`
/// bracket). The caller writes the FS/GS bases afterwards, since a selector
/// load replaces the base with the descriptor's.
#[cfg(target_arch = "x86_64")]
fn load_user_segments(task: &KernelTask) {
    let tls = task_user_tls(task);
    let sel =
        narf_arch::x86_64::segments::UserSelectors::unpack(task.user_sel.load(Ordering::Relaxed));
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: every switch path runs at CPL0 with the kernel GS live;
        // IRQs are masked across the slot writes and the GS bracket, and the
        // selectors are checked against the slots just loaded.
        unsafe {
            narf_arch::x86_64::segments::load_tls(&tls);
            narf_arch::x86_64::segments::load_user_selectors(sel, &tls);
        }
    });
}

/// Put `task`'s whole user segment state back on this CPU: descriptors,
/// selectors, then the GS base and (once published) the FS base. For the
/// outer task of a nested poll, whose state the inner task's switch-in
/// replaced while the outer continuation is still in the kernel.
#[cfg(target_arch = "x86_64")]
fn restore_user_segment_state(task: &KernelTask) {
    load_user_segments(task);
    // SAFETY: CPL0 with the kernel GS live; this task's own saved values.
    unsafe {
        narf_arch::x86_64::user_mode::set_user_gs_base(task.user_gs_base.load(Ordering::Relaxed));
    }
    if task.user_tls_valid.load(Ordering::Acquire) {
        let fs_base = task.user_fs_base.load(Ordering::Relaxed);
        // SAFETY: as above; a canonical base this task published.
        unsafe { narf_arch::x86_64::user_mode::set_user_fs_base(fs_base) };
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn user_fpu_save_task(cpu: usize, task: &KernelTask) {
    // CR4.FSGSBASE lets userspace update its own thread pointer without an
    // arch_prctl syscall. Snapshot the live value at the same switch-out
    // boundary as FP state so a later resume or migration cannot overwrite a
    // user WRFSBASE update or inherit another thread's TLS base.
    // SAFETY: CURRENT names the live task and this function runs at CPL0.
    let fs_base = unsafe { narf_arch::x86_64::user_mode::user_fs_base_for_cpu(cpu) };
    task.user_fs_base.store(fs_base, Ordering::Relaxed);
    task.user_tls_valid.store(true, Ordering::Release);
    // Same for the user GS base, parked in IA32_KERNEL_GS_BASE while the
    // kernel's GS is live: a WRGSBASE since the last switch-in is only there.
    // SAFETY: CPL0 on a scheduler path, so the kernel GS is the live one.
    let gs_base = unsafe { narf_arch::x86_64::user_mode::user_gs_base() };
    task.user_gs_base.store(gs_base, Ordering::Relaxed);
    // And the selectors (Linux `save_fsgs` / `savesegment`): user code loads
    // them without a syscall (i386 glibc's `mov gs, 0x63`), and the kernel
    // never changes them on the way in, so the live registers are the task's.
    task.user_sel.store(
        narf_arch::x86_64::segments::read_user_selectors().pack(),
        Ordering::Relaxed,
    );
    // PKRU is user task state but is not guarded by CR0.TS: a task can execute
    // WRPKRU before it uses FP/SIMD. Save it even when the lazy FPU image was
    // never materialized, otherwise its rights would leak to the next task.
    if narf_arch::x86_64::pku::enabled() {
        // SAFETY: scheduler switch-out runs in CPL0 and CR4.PKE is set.
        let pkru = unsafe { narf_arch::x86_64::pku::read() };
        task.user_pkru.store(pkru, Ordering::Release);
    }
    // Its hardware breakpoints and block stepping are its alone: take them
    // off this CPU (`arch_uninstall_hw_breakpoint`, `__switch_to_xtra`).
    // SAFETY: CPL0 on `cpu`, the CPU this switch-out runs on.
    unsafe { narf_arch::x86_64::debugreg::switch_out(cpu) };
    let area = task.user_fpu.load(Ordering::Acquire);
    let live = task.user_fpu_live.load(Ordering::Acquire);
    // A task that never consumed FP/SIMD after its last deferred resume has no
    // live register state to fold. Its memory image is already current.
    if !area.is_null() && live {
        // SAFETY: `area` is the in-flight task's FpuArea (≥FPU_AREA_SIZE,
        // 64-aligned; set by the userspace poll); CR4.OSFXSR/OSXSAVE is on.
        unsafe {
            narf_arch::x86_64::xsave::fpu_save(area);
        }
        // `save_fpregs_to_fpstate`: "AVX512 state is tracked here because its
        // use is known to slow the max clock speed of the core."
        //
        // SAFETY: `fpu_save` just filled this area.
        if unsafe { narf_arch::x86_64::xsave::saved_avx512(area) } {
            if let Some(cputime) = task_wake_cell(task).and_then(|cell| cell.cputime.as_ref()) {
                cputime.note_avx512(narf_time::now_cycles());
            }
        }
        task.user_fpu_live.store(false, Ordering::Release);
    }
    if !area.is_null() {
        // If this task used FP/SIMD, XSAVE above ran with TS clear and this
        // transition arms the next slice. If it did not, the per-CPU bit was
        // already armed and this is only a local atomic check.
        arm_user_fpu_trap(cpu);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn user_fpu_save_task(cpu: usize, task: &KernelTask) {
    // Its step, breakpoints and watchpoints are its alone: take them off this
    // CPU before another task can return to EL0 on it.
    // SAFETY: EL1 on `cpu`, the CPU this switch-out runs on.
    unsafe { narf_arch::aarch64::debug::switch_out(cpu) };
    let area = task.user_fpu.load(Ordering::Acquire);
    if area.is_null() {
        return;
    }
    let tls_base: u64;
    // EL0 may write TPIDR_EL0 directly, without a syscall. Snapshot its
    // live value at the same switch-out boundary as FP/SIMD state so a
    // later migration cannot restore a stale creation-time value.
    // SAFETY: TPIDR_EL0 is readable at EL1; `area` is the live, aligned
    // UserFpState owned by this current task and FPEN is enabled.
    unsafe {
        core::arch::asm!(
            "mrs {tls_base}, tpidr_el0",
            tls_base = out(reg) tls_base,
            options(nomem, nostack, preserves_flags),
        );
        task.user_fs_base.store(tls_base, Ordering::Relaxed);
        task.user_tls_valid.store(true, Ordering::Release);
        narf_arch::aarch64::save_user_fp_state(area);
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn user_fpu_save() {
    let cpu = this_cpu();
    let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !task.is_null() {
        // SAFETY: CURRENT names the in-flight task on this CPU.
        user_fpu_save_task(cpu, unsafe { &*task });
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn user_fpu_save() {}

#[cfg(target_arch = "x86_64")]
#[inline]
fn user_fpu_restore_task(cpu: usize, task: &KernelTask) {
    // Restore PKRU eagerly, before the user task can execute RDPKRU/WRPKRU.
    // Deferred XSAVE restore below may subsequently load an older component,
    // and materialize_user_fpu rewrites this authoritative per-task value
    // immediately after XRSTOR. This happens before the FPU-area check:
    // WRPKRU does not require a lazily allocated SIMD image.
    if narf_arch::x86_64::pku::enabled() {
        let pkru = task.user_pkru.load(Ordering::Acquire);
        // SAFETY: scheduler switch-in runs in CPL0 and CR4.PKE is set.
        unsafe { narf_arch::x86_64::pku::write(pkru) };
    }
    // And its hardware breakpoints and block stepping, eagerly too: a data
    // breakpoint needs no FP/SIMD instruction to fire.
    // SAFETY: CPL0 on `cpu`, the CPU this switch-in runs on.
    unsafe { task.user_debug.switch_in(cpu) };
    if task.user_fpu.load(Ordering::Acquire).is_null() {
        return;
    }
    let live = task.user_fpu_live.load(Ordering::Acquire);
    debug_assert!(
        !live,
        "cannot arm deferred FPU restore while live state is unsaved"
    );
    arm_user_fpu_trap(cpu);
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn user_fpu_restore_task(cpu: usize, task: &KernelTask) {
    // And back on for it.
    // SAFETY: EL1 on `cpu`, the CPU this switch-in runs on.
    unsafe { task.user_debug.switch_in(cpu) };
    let area = task.user_fpu.load(Ordering::Acquire);
    if !area.is_null() {
        // SAFETY: same live task-owned UserFpState invariant as save.
        unsafe { narf_arch::aarch64::restore_user_fp_state(area) };
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn user_fpu_restore() {
    let cpu = this_cpu();
    let task = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if !task.is_null() {
        // SAFETY: CURRENT names the in-flight task on this CPU.
        user_fpu_restore_task(cpu, unsafe { &*task });
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn user_fpu_restore() {}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn task_wake_cell(task: &KernelTask) -> Option<&crate::WakeCell> {
    let ptr = task.wake_cell_ptr.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `wake_cell_ptr` is published only after `wake_cell` owns the
    // matching Arc. Unbind clears this pointer before current-task publication
    // is withdrawn, and the owning Arc stays inside KernelTask until its
    // RCU-deferred destruction. The returned borrow is bounded by `task`.
    Some(unsafe { &*ptr })
}

/// Whether `task` is about to stop on its way to user mode: see
/// [`crate::WakeCell`]'s `at_user`.
#[inline]
fn stops_at_user(task: &KernelTask, stops: bool) {
    if let Some(cell) = task_wake_cell(task) {
        cell.at_user.store(stops, Ordering::Release);
    }
}

/// The task of `cell` is about to be dispatched with nothing left of its
/// `cpu.max`. It may own what others wait for, so it goes on inside the kernel, and
/// comes back to the executor where it would return to user mode, whether or not a
/// tick comes before (`task_throttle_setup_work`).
#[cfg(feature = "cgroup")]
pub(crate) fn stop_at_user(cell: &crate::WakeCell) {
    let task = cell.stackful.load(Ordering::Acquire);
    if !task.is_null() {
        // SAFETY: the caller is the executor that holds the task's slot, which
        // keeps the task alive.
        unsafe { (*task).need_resched.store(true, Ordering::Release) };
    }
}

/// `task` is about to switch out on its own stack: see
/// [`crate::WakeCell::stamp_depart`]. Every switch-out that can be resumed
/// calls this, after the wake that keeps a preempted task runnable.
#[inline]
fn stamp_depart(task: &KernelTask) {
    if let Some(cell) = task_wake_cell(task) {
        cell.stamp_depart();
    }
}

/// Switch CPU-time accounting to `next`'s continuation, charging `next`'s
/// own accumulator unless it stopped inside a nested poll of another task.
/// Returns the outgoing continuation's context word, for it to keep.
#[inline]
fn cputime_switch_to(next: &KernelTask) -> crate::cputime::ContextWord {
    let task = task_wake_cell(next)
        .and_then(|cell| cell.cputime.as_deref())
        .map_or(core::ptr::null(), |t| {
            t as *const crate::cputime::TaskCputime
        });
    crate::cputime::context_swap(next.cputime_ctx.load(Ordering::Relaxed), task)
}

/// Restore the wake a preemption swallowed, on the preempted continuation's
/// resume.
///
/// A tick preemption marks the task runnable by setting its slot's wake bit,
/// and the dispatch that resumes the continuation consumes that bit. The bit is
/// a single flag, so it also absorbed every wake that landed while the task ran
/// or sat preempted: the inner future's own `yield_now` self-wake, or a waker it
/// registered just before the tick fired. The resumed code then finishes that
/// poll with `Pending` and parks with the bit clear, and nothing re-polls the
/// future although it asked to be. The virtio-net RX forwarder parked this way
/// inside its `yield_now`, with completions waiting in its ring, and the guest
/// network stopped for good.
///
/// Linux never loses a wakeup to preemption: a preempted task stays
/// `TASK_RUNNING`, and a `try_to_wake_up` that raced it is still in effect when
/// it next calls `schedule()`. Setting the bit again on resume gives the same
/// guarantee: the next voluntary `Pending` is followed by a re-poll. The cost
/// is at most one extra poll per preemption, which a future must tolerate.
///
/// The task runs on this CPU, so it needs no kick: the executor checks the bit
/// when the task yields, exactly as for a self-wake during a poll.
pub(crate) fn rearm_wake_after_preempt(task: &KernelTask) {
    if let Some(cell) = task_wake_cell(task) {
        cell.flag.store(true, Ordering::Release);
        return;
    }
    // Not bound to an executor slot yet: go through the installed waker.
    let waker = task.current_waker.lock();
    if let Some(w) = waker.as_ref() {
        w.wake_by_ref();
    }
}

/// Run `f` on the wake cell of the task running on this CPU. `None` when no
/// task runs on a stack of its own here.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn with_current_wake_cell<R>(f: impl FnOnce(&crate::WakeCell) -> R) -> Option<R> {
    // With interrupts masked the caller is not preempted, so this CPU's current
    // task stays the one that runs here.
    narf_lib::sync::without_interrupts(|| {
        let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if task.is_null() {
            return None;
        }
        // SAFETY: CURRENT names the synchronously running task. Its in-flight
        // poll pins both KernelTask and the Arc stored in `wake_cell` until
        // this function returns.
        task_wake_cell(unsafe { &*task }).map(f)
    })
}

/// The running task's [`crate::cputime::TaskCputime::contribution`], which is
/// nothing when it runs without an account. `None` for a realtime or deadline
/// task, and when no task runs on a stack of its own here.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn current_fair_contribution() -> Option<(u64, u64)> {
    let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if task.is_null() {
        return None;
    }
    // SAFETY: CURRENT names the synchronously running task, which its
    // in-flight poll pins until this function returns.
    let task = unsafe { &*task };
    if task
        .user_scheduling
        .as_ref()
        .is_some_and(|control| control.is_rt_or_dl())
    {
        return None;
    }
    let contribution = task_wake_cell(task)
        .and_then(|cell| cell.cputime.as_deref())
        .map_or((0, 0), crate::cputime::TaskCputime::contribution);
    Some(contribution)
}

/// Continue the running task on `target`: Linux `stop_one_cpu` with
/// `migration_cpu_stop`, which `sched_exec` uses. The task asks to be requeued
/// there ([`crate::take_exec_request`]) and gives up this CPU; it comes back
/// from this call on `target`, unless the executor found its affinity or the
/// CPU's state changed. The caller must be where the task could sleep, and must
/// not be preemptible otherwise. Returns whether the CPU changed.
///
/// What a task carries between CPUs is saved by the switch-out
/// ([`yield_current_stackful_from`]) and loaded by the switch-in
/// ([`KernelTask::poll_to_yield`]), as for every task that an idle CPU takes
/// from another one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn migrate_current(target: u32) -> bool {
    let source = this_cpu();
    if target as usize == source || target as usize >= narf_lib::percpu::MAX_CPUS {
        return false;
    }
    // A task that another one switched to directly is still in this CPU's
    // queue: its first yield only takes it back to the executor, and the
    // request is served when the executor has run it itself.
    for _ in 0..2 {
        let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
        if task.is_null() {
            return false;
        }
        // SAFETY: CURRENT names the synchronously running task. The poll in
        // flight, which this call is part of, pins it and its wake cell on
        // whatever CPU it goes on.
        let Some(cell) = task_wake_cell(unsafe { &*task }) else {
            return false;
        };
        cell.exec_cpu.store(target, Ordering::Release);
        cooperative_yield();
        // Still there: no executor requeued the task. Do not leave the request
        // for a later, unrelated yield.
        let served = cell.exec_cpu.swap(crate::NO_EXEC_CPU, Ordering::AcqRel) != target;
        // An idle CPU may have been faster and taken the task itself.
        if served || this_cpu() != source {
            break;
        }
    }
    this_cpu() != source
}

#[cfg(target_arch = "x86_64")]
unsafe fn prepare_direct_arch_state(task: &KernelTask) {
    let top = ((task.stack.as_ptr() as u64) + task.stack.len() as u64) & !0xFu64;
    crate::retarget_kernel_stack(top);
    // TLS slots and selectors first: a selector load replaces the base the
    // writes below then set.
    load_user_segments(task);
    // SAFETY: CPL0 with the kernel GS live; the value is the task's own user
    // GS base (zero until it sets one), which only `swapgs` on the way out
    // makes visible.
    unsafe {
        narf_arch::x86_64::user_mode::set_user_gs_base(task.user_gs_base.load(Ordering::Relaxed));
    }
    if task.user_tls_valid.load(Ordering::Acquire) {
        // SAFETY: the task published this canonical user TLS base while its
        // address space was active.
        unsafe {
            narf_arch::x86_64::user_mode::set_user_fs_base(
                task.user_fs_base.load(Ordering::Relaxed),
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn prepare_direct_arch_state(task: &KernelTask) {
    if task.user_tls_valid.load(Ordering::Acquire) {
        // SAFETY: the task published this TPIDR_EL0 value while current.
        unsafe {
            narf_arch::aarch64::set_user_tls_base(task.user_fs_base.load(Ordering::Relaxed));
        }
    }
}

/// Stack a blocking task must still have below it to fold staged wakes on
/// its own stack. The fold moves task slots by value through a few frames,
/// and a block can sit at the bottom of the deepest call chains the kernel
/// has (see [`DEFAULT_KERNEL_STACK_BYTES`]). Below this the executor folds,
/// on a stack that is shallow at that point.
const FOLD_STACK_RESERVE: usize = 16 * 1024;

/// Kernel stack left below the caller's frame. The caller must be running on
/// `task`'s stack; a frame anywhere else reads as no room.
#[inline]
fn stack_room(task: &KernelTask) -> usize {
    let marker = 0u8;
    let here = core::ptr::from_ref(&marker) as u64;
    let (base, top) = task.stack_bounds();
    if here < base || here >= top {
        0
    } else {
        (here - base) as usize
    }
}

#[inline]
fn direct_handoff_gate_open(cpu: usize, source: *mut KernelTask) -> bool {
    let direct_state = &DIRECT_HANDOFF[cpu];
    if direct_state.active.load(Ordering::Acquire) {
        return false;
    }
    let returned_root = direct_state.returned_root.load(Ordering::Acquire);
    returned_root.is_null()
        || (returned_root == source
            && direct_state.returns.load(Ordering::Acquire) < MAX_DIRECT_ROOT_RETURNS)
}

/// Try one transfer inside a bounded task-to-task batch. The target stays
/// resident in READY under `direct_claimed`; only the fixed root may start the
/// next transfer, and the batch must cross the executor after 64 returns.
///
/// The target is the exact wakee of a synchronous wake, the peer a
/// `sched_yield` selects, or, for a task that blocks with neither, the head of
/// the run queue or the queued blocking-I/O wakee the policy prefers to it:
/// the blocking task picks its successor and switches to it without an
/// executor round in between.
///
/// Per-task state that follows the running task is switched in
/// [`prepare_direct_arch_state`], the one place both this transfer and the
/// return to the root go through. State added for a task (Linux
/// `__switch_to_xtra`, `arch/x86/kernel/process.c`) belongs there and in the
/// executor's resume path, `poll_to_yield`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe fn try_direct_handoff(
    cpu: usize,
    source: *mut KernelTask,
    source_ctx: *mut KernelContext,
    select_yield_peer: bool,
) -> bool {
    // A root may continue its bounded batch after a direct return. A nested
    // stackful pump has a different source pointer and must pass through the
    // executor; the same is true after the fixed return budget is exhausted.
    let direct_state = &DIRECT_HANDOFF[cpu];
    if !direct_handoff_gate_open(cpu, source) {
        return false;
    }
    // A block picks its successor from `READY`. Fold what was woken before
    // the block first, as the executor round would have: a wake issued
    // earlier in this same system call is still staged. This runs with
    // interrupts enabled (a masked park never comes here) and after the
    // source withdrew its current-task publication, so no preemption can
    // move the fold to another CPU.
    // SAFETY: caller supplies the live current stackful task.
    let source_ref = unsafe { &*source };
    let blocking = !select_yield_peer
        && task_wake_cell(source_ref).is_some_and(|cell| {
            cell.direct_eligible.load(Ordering::Acquire) && !cell.flag.load(Ordering::Acquire)
        });
    if blocking && stack_room(source_ref) >= FOLD_STACK_RESERVE {
        debug_assert!(
            narf_arch::interrupts_enabled(),
            "wake fold before a block entered with interrupts masked"
        );
        crate::fold_wakes_before_block(cpu);
    }
    narf_lib::sync::without_interrupts(|| {
        let urgent = crate::take_urgent_wake_cell(cpu);
        let fallback = |cell: &crate::WakeRef| crate::fallback_urgent_wake(cell);
        // SAFETY: caller supplies the live current stackful task.
        let source_ref = unsafe { &*source };
        let Some(source_cell) = task_wake_cell(source_ref) else {
            if let Some(cell) = urgent.as_ref() {
                fallback(cell);
            }
            return false;
        };
        if !source_cell.direct_eligible.load(Ordering::Acquire) {
            if let Some(cell) = urgent.as_ref() {
                fallback(cell);
            }
            return false;
        }
        // Set: a preemption or a yield, which leaves the source runnable.
        // Clear: a block, and any wake from here on is a wake of the root.
        let source_runnable = source_cell.flag.load(Ordering::Acquire);
        let target = if let Some(cell) = urgent {
            let Some(target) = crate::claim_direct_handoff_target(cpu, &cell) else {
                // Restore the ordinary home wake after an exact direct claim
                // declines (remote target, policy, budget, or first run).
                fallback(&cell);
                return false;
            };
            target
        } else if select_yield_peer {
            let Some(target) = crate::claim_direct_yield_target(cpu, source_cell.task) else {
                return false;
            };
            target
        } else if source_runnable {
            // Still runnable: a preemption or a cooperative yield. Its place
            // in the queue is the executor's to decide.
            return false;
        } else {
            // A genuine block with no exact wakee. Pick the next task here,
            // on the blocking task's stack, when the executor's pick would
            // choose the same one without its full scan.
            let Some(target) = crate::claim_direct_block_target(cpu, source_cell.task) else {
                return false;
            };
            target
        };
        // A claimed target this transfer cannot enter goes back to the
        // executor: as its exact next choice, or, when the policy preferred
        // it for its blocking-I/O wake, with the mark that makes the
        // executor's pick put the same question to the policy and charge
        // the answer.
        let decline = |target: &crate::DirectHandoffTarget| {
            if target.reason == crate::policy::DispatchReason::Wakeup {
                crate::blocking::restore(cpu, &target.cell);
                crate::release_direct_handoff_target(&target.cell, true);
            } else {
                crate::release_direct_handoff_target(&target.cell, true);
                fallback(&target.cell);
            }
        };
        // SAFETY: the run-queue claim keeps this non-null stackful target
        // allocation alive and excludes executor dispatch until release.
        let target_ref = unsafe { &*target.task };
        if target.task == source
            // Kernel-only roots may hand to kernel-only targets; user roots
            // may hand to user targets. Mixing the two would require exposing
            // the executor's incoming hardware root to this path.
            || source_ref.user_context.load(Ordering::Acquire).is_null()
                != target_ref.user_context.load(Ordering::Acquire).is_null()
            || target_ref.completed.load(Ordering::Acquire)
        {
            decline(&target);
            return false;
        }

        let root_exec = source_ref.exec_ctx.load(Ordering::Acquire);
        if root_exec.is_null() {
            decline(&target);
            return false;
        }
        // The claim gives this transfer the target to itself, so it takes
        // the target's address space as a dispatch would; the return puts
        // back the one the target stops on.
        let target_mm = target.cell.mm.take();
        let root_as = match crate::activate_direct_task(target.id, target_mm) {
            Ok(root_as) => root_as,
            Err(target_mm) => {
                target.cell.mm.put(target_mm);
                decline(&target);
                return false;
            }
        };

        crate::core_sched::switched_to(cpu, &target.cell);

        let root_sched = crate::current_sched_snapshot(cpu);
        // The root's slot stays in its executor's frame while the target
        // runs, so no run-queue scan finds it. Keep what a wake-preemption
        // decision needs to weigh it against the target once it is woken:
        // see `runnable_direct_root`. A nested poll leaves another task's
        // snapshot published; the root is then not offered as a peer.
        let root_sched_valid = root_sched.id.raw() == source_cell.task;
        if root_sched_valid {
            let started = source_ref.tsc_started.load(Ordering::Acquire);
            let ran = if started == 0 {
                0
            } else {
                narf_time::now_cycles().saturating_sub(started)
            };
            direct_state.root_vruntime.store(
                root_sched
                    .vruntime
                    .wrapping_add(crate::eevdf::calc_delta_fair(
                        ran,
                        crate::eevdf::weight(
                            root_sched.class,
                            root_sched.priority,
                            root_sched.cgroup.weight,
                        ),
                    )),
                Ordering::Relaxed,
            );
            direct_state
                .root_class
                .store(root_sched.class.rank(), Ordering::Relaxed);
            direct_state
                .root_priority
                .store(root_sched.priority.raw(), Ordering::Relaxed);
            direct_state
                .root_batch
                .store(root_sched.batch, Ordering::Relaxed);
            direct_state
                .root_boost
                .store(root_sched.boost_level, Ordering::Relaxed);
        }
        direct_state
            .root_sched_valid
            .store(root_sched_valid, Ordering::Relaxed);
        crate::publish_sched_snapshot(cpu, target.sched);
        crate::bump_vfloor(cpu, target.sched.class, target.sched.vruntime);

        // SAFETY: source is the uniquely running task whose continuation this
        // switch saves; no executor can access its off-queue slot concurrently.
        source_ref.store_running(&Running::current());
        target_ref.exec_ctx.store(root_exec, Ordering::Release);
        stamp_slice_start(target_ref, cpu);
        // SAFETY: this entire handoff publication runs on `cpu` with
        // interrupts masked, and the inactive gate proves the slot is empty.
        let previous_root_as = unsafe { direct_state.root_as.replace(root_as) };
        debug_assert!(
            previous_root_as.is_none(),
            "direct handoff replaced a live root address space"
        );
        direct_state.root.store(source, Ordering::Release);
        direct_state.target_wakeup.store(
            target.reason == crate::policy::DispatchReason::Wakeup,
            Ordering::Relaxed,
        );
        let target_raw = crate::WakeRef::into_raw(target.cell.clone()).cast_mut();
        let old = direct_state.target.swap(target_raw, Ordering::AcqRel);
        debug_assert!(old.is_null(), "nested direct target publication");
        direct_state.active.store(true, Ordering::Release);
        // A wake that found the blocking root still published as this CPU's
        // running task took it for a wake of the runner: it marked no
        // runnable peer and raised no notification, leaving both to the
        // executor the root was about to return to. The root is published
        // off the CPU now, so a wake from here on does both itself. This
        // check is for the one that came just before: store the identity,
        // fence, then load the wake bit, against the waker's swap of the
        // wake bit followed by its load of the identity. Linux closes the
        // same window with `p->on_rq` and `p->on_cpu` in `try_to_wake_up`
        // (`kernel/sched/core.c`).
        if !source_runnable {
            // The root sleeps from here, with its slot in its executor's frame
            // and not in the parked map.
            source_cell.slept.store(true, Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::SeqCst);
            if source_cell.flag.load(Ordering::SeqCst) {
                crate::note_runnable_peer(cpu as u32, source_cell.task);
                crate::notify_wake_cpu(cpu as u32);
            }
        }

        user_perf_switch(source_cell.task, false, source_ref);
        user_perf_switch(target.id, true, target_ref);
        source_ref
            .cputime_ctx
            .store(cputime_switch_to(target_ref), Ordering::Relaxed);
        let _ = target_ref.running().put();
        // SAFETY: target AS/TLS/stack state was validated and published above.
        unsafe { prepare_direct_arch_state(target_ref) };
        user_fpu_restore_task(cpu, target_ref);
        guard_switch_into("direct_handoff:target.ctx", &target_ref.ctx);
        #[cfg(any(test, feature = "kernel-test"))]
        DIRECT_HANDOFF_COUNT.fetch_add(1, Ordering::Relaxed);
        // A task-to-task switch is a scheduling point even though it bypasses
        // the executor loop.
        crate::note_sched_pass(cpu);
        // SAFETY: source and target contexts are distinct, live save slots;
        // the target returns either to `root_exec` or directly to this exact
        // root continuation, never to a third task stack.
        unsafe { kernel_switch(source_ctx, &target_ref.ctx) };
        // A direct target may have switched straight back to this source. Its
        // resident-slot claim can be dropped only after that final switch has
        // completed; the executor-return path performs the same operation from
        // `poll_to_yield`, making this a no-op for the ordinary return.
        // An ordinary return may later re-dispatch this source on another CPU;
        // never use the captured old CPU to clean up a newer handoff there.
        let resumed_cpu = this_cpu();
        // A direct return retains the root's dispatch. An executor return
        // publishes a fresh snapshot (possibly on a different CPU); keep it.
        if crate::CURRENT_SCHED[resumed_cpu].id.load(Ordering::Relaxed) != source_cell.task {
            crate::publish_sched_snapshot(resumed_cpu, root_sched);
        }
        if DIRECT_HANDOFF[resumed_cpu]
            .returned_root
            .load(Ordering::Acquire)
            == source
        {
            complete_direct_return(resumed_cpu);
        }
        true
    })
}

/// Restore the root task's software identity/address-space view immediately
/// before the direct target switches to either the root task or its executor
/// continuation.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe fn finish_direct_handoff(cpu: usize, current: *mut KernelTask, preempted: bool) {
    let direct_state = &DIRECT_HANDOFF[cpu];
    if !direct_state.active.swap(false, Ordering::AcqRel) {
        return;
    }
    let root = direct_state
        .root
        .swap(core::ptr::null_mut(), Ordering::AcqRel);
    assert!(!root.is_null(), "direct handoff lost root continuation");
    // SAFETY: active handoff publication pins both root and current tasks.
    let current_ref = unsafe { &*current };
    // SAFETY: DIRECT_HANDOFF_ROOT holds the off-queue root whose executor
    // continuation cannot drop it before this target switches back.
    let root_ref = unsafe { &*root };
    let now = narf_time::now_cycles();
    let ran = now.saturating_sub(current_ref.tsc_started.load(Ordering::Acquire));
    let target = direct_state.target.load(Ordering::Acquire);
    assert!(!target.is_null(), "direct handoff lost target wake cell");
    // SAFETY: the per-CPU target slot owns a strong Arc reference until the
    // root executor completes the return.
    unsafe {
        (*target)
            .direct_runtime_cycles
            .fetch_add(ran, Ordering::AcqRel)
    };
    // The executor reports each dispatch it charges to the policy. This run
    // had no executor round, so it is reported from here: interrupts are
    // masked and no queue lock is held, as that hook requires.
    let reason = if direct_state.target_wakeup.swap(false, Ordering::Relaxed) {
        crate::policy::DispatchReason::Wakeup
    } else {
        crate::policy::DispatchReason::Policy
    };
    // SAFETY: same owned target-cell reference established above.
    let target_id = crate::TaskId(unsafe { (*target).task });
    crate::policy::account_direct_runtime(cpu, target_id, ran, reason);
    // The root resumes the same slice. Exclude the cycles just charged to
    // the target from the elapsed time that preemption checks will see.
    let root_started = root_ref.tsc_started.load(Ordering::Acquire);
    if root_started != 0 {
        root_ref
            .tsc_started
            .store(root_started.wrapping_add(ran), Ordering::Release);
    }
    // The target just executed even though its slot stayed resident in READY;
    // publish the same cache-hot timestamp an ordinary poll return records.
    // SAFETY: `target` is the strong Arc-backed WakeCell published for the
    // active direct target and remains owned until completion of this return.
    unsafe { (*target).last_run_cycles.store(now, Ordering::Release) };
    direct_state
        .foreign_cycles
        .fetch_add(ran, Ordering::Relaxed);
    // SAFETY: current is the uniquely running direct target.
    current_ref.store_running(&Running::current());
    if current_ref.completed.load(Ordering::Acquire) {
        // SAFETY: same owned target-cell reference established above.
        unsafe { (*target).flag.store(true, Ordering::Release) };
    }

    let root_cell = task_wake_cell(root_ref).expect("direct root lost wake cell");
    root_cell.last_run_cycles.store(now, Ordering::Release);
    // SAFETY: every caller restores the root on this owning CPU with
    // interrupts masked before another direct chain may start.
    let root_as = unsafe { direct_state.root_as.take() };
    let stopped_on = crate::activate_direct_task(root_cell.task, root_as)
        .expect("direct handoff could not restore root address space");
    // What the target stopped on, which an execve during the run replaced,
    // is what the next switch to it must load. The claim is still held, so
    // no other switch can look for it before it is here.
    // SAFETY: same owned target-cell reference established above.
    unsafe { (*target).mm.put(stopped_on) };
    let _ = root_ref.running().put();
    // SAFETY: same owned target-cell reference established above.
    user_perf_switch(unsafe { (*target).task }, false, current_ref);
    user_perf_switch(root_cell.task, true, root_ref);
    // Only now, since the first of the two looks at the target's flag.
    if preempted {
        current_ref.preempted.store(false, Ordering::Release);
        root_ref.preempted.store(true, Ordering::Release);
    }
    // Whether the next switch lands in the root itself or in its executor
    // continuation, the root's own accounting context is the one to resume.
    current_ref
        .cputime_ctx
        .store(cputime_switch_to(root_ref), Ordering::Relaxed);
}

/// Return an active direct target to its exact runnable root task.
///
/// The root is pinned off-queue by its in-flight executor poll, so it cannot use
/// the resident-slot claim path. An urgent publication, when present, must name
/// that exact root; otherwise the root's own runnable WakeCell is authoritative.
/// At most 64 such returns are allowed per root poll; the next yield must visit
/// the executor, bounding fairness latency and preventing a fixed-pair chain
/// from starving unrelated work or RCU quiescent states.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe fn try_direct_return_to_root(
    cpu: usize,
    current: *mut KernelTask,
    current_ctx: *mut KernelContext,
) -> bool {
    if !direct_handoff_active(cpu) || !crate::class_fifo_uniform(cpu) {
        return false;
    }
    narf_lib::sync::without_interrupts(|| {
        let direct_state = &DIRECT_HANDOFF[cpu];
        let root = direct_state.root.load(Ordering::Acquire);
        if root.is_null() {
            return false;
        }
        // A boosted root goes back through the executor, which charges its run
        // so far and decides whether the next one is boosted.
        if direct_state.root_sched_valid.load(Ordering::Relaxed)
            && direct_state.root_boost.load(Ordering::Relaxed) != 0
        {
            return false;
        }
        // SAFETY: an active handoff pins the off-queue root until either this
        // return or the ordinary executor-return path completes.
        let root_ref = unsafe { &*root };
        let Some(root_cell) = task_wake_cell(root_ref) else {
            return false;
        };
        let urgent = match crate::take_urgent_for_root(cpu, root_cell.task) {
            Ok(urgent) => urgent,
            Err(()) => return false,
        };
        if let Some(cell) = urgent {
            if !core::ptr::eq(cell.as_ptr(), root_cell) {
                // A target other than the root still takes the bounded executor
                // path. Restore its exact hint and kick its authoritative home;
                // the original wake may have deferred that kick for a possible
                // cross-CPU claim on this CPU.
                crate::fallback_urgent_wake(&cell);
                return false;
            }
        }
        if !root_cell.flag.swap(false, Ordering::AcqRel) {
            // Neither a stale urgent publication nor a consumed self-wake may
            // make the pinned root runnable.
            return false;
        }

        let previous = direct_state.returned_root.load(Ordering::Acquire);
        if previous.is_null() {
            direct_state.returned_root.store(root, Ordering::Release);
        } else {
            assert_eq!(previous, root, "direct return changed chain root");
        }
        let returns = direct_state.returns.fetch_add(1, Ordering::AcqRel) + 1;
        assert!(returns <= MAX_DIRECT_ROOT_RETURNS);
        // SAFETY: current is the live direct target, and the active handoff
        // pins root/current plus both context save slots.
        unsafe { finish_direct_handoff(cpu, current, false) };
        // The direct target installed its own kernel-stack target and TLS.
        // Restore both for the root before its continuation can reach userspace.
        // SAFETY: root remains pinned by the in-flight executor poll.
        unsafe { prepare_direct_arch_state(root_ref) };
        // Restore eager FPSIMD state on aarch64, or arm x86's deferred restore,
        // before the root's first resumed instruction.
        user_fpu_restore_task(cpu, root_ref);
        guard_switch_into("direct_handoff:root.ctx", &root_ref.ctx);
        #[cfg(any(test, feature = "kernel-test"))]
        DIRECT_RETURN_COUNT.fetch_add(1, Ordering::Relaxed);
        // SAFETY: current/root contexts are distinct live save slots. The
        // switch resumes the root immediately after its source->target switch.
        unsafe { kernel_switch(current_ctx, &root_ref.ctx) };
        true
    })
}

/// Drop the target claim only after the target's final switch has completed,
/// either in the resumed exact root or in the root executor. A remote thief can
/// then select the resident slot without racing that switch-out window.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn complete_direct_return(cpu: usize) {
    // A direct target can synchronously pump and poll another stackful task.
    // That inner poll also returns through `poll_to_yield`, but it is not the
    // root executor continuation and must not release the outer target claim.
    // `finish_direct_handoff` clears ACTIVE before either legitimate return.
    if direct_handoff_active(cpu) {
        return;
    }
    // The no-handoff executor path is overwhelmingly common. Avoid a locked
    // RMW merely to rediscover an empty slot.
    let direct_state = &DIRECT_HANDOFF[cpu];
    if direct_state.target.load(Ordering::Acquire).is_null() {
        return;
    }
    let ptr = direct_state
        .target
        .swap(core::ptr::null_mut(), Ordering::AcqRel);
    if ptr.is_null() {
        return;
    }
    // SAFETY: the slot owned exactly one strong reference.
    let cell = unsafe { crate::WakeRef::from_raw(ptr) };
    let task = cell.stackful.load(Ordering::Acquire);
    let completed = if task.is_null() {
        false
    } else {
        // SAFETY: the cell's stackful pointer remains live until adapter drop;
        // the direct claim is still held at this point.
        let task = unsafe { &*task };
        let completed = task.completed.load(Ordering::Acquire);
        if completed {
            // A terminal direct return abandons the inner poll's Context.
            // The final switch has completed, so its owning waker can now be
            // destroyed before the resident slot is released for reaping.
            task.drop_active_poll_waker();
        }
        completed
    };
    crate::release_direct_handoff_target(&cell, completed);
}

/// Clear the bounded-batch fairness gate only after this root poll has actually
/// reached its executor continuation.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn complete_direct_root_poll(cpu: usize, root: *mut KernelTask) {
    let direct_state = &DIRECT_HANDOFF[cpu];
    if direct_state.returned_root.load(Ordering::Acquire) != root {
        return;
    }
    if direct_state
        .returned_root
        .compare_exchange(
            root,
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        direct_state.returns.store(0, Ordering::Release);
    }
}

/// Top (16-byte-aligned) of the CURRENT stackful task's kernel stack on this
/// CPU, or 0 if none. The own-stack user entry resets RSP/SP_EL1 to this before
/// returning to userspace so the kernel exception stack is empty while it runs.
pub fn current_stackful_stack_top() -> u64 {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return 0;
    }
    // SAFETY: `p` is the in-flight task on this CPU (set by poll_to_yield),
    // alive for the duration of its run; `stack` is a stable heap allocation.
    let task = unsafe { &*p };
    ((task.stack.as_ptr() as u64) + task.stack.len() as u64) & !0xFu64
}

/// `(high-water bytes, stack bytes)` of the stackful task running on this
/// CPU, or `None` outside one. See [`KernelTask::stack_high_water`].
pub fn current_stackful_high_water() -> Option<(usize, usize)> {
    let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` is the in-flight task on this CPU, alive while it runs.
    let task = unsafe { &*p };
    Some((task.stack_high_water(), task.stack.len()))
}

/// Per-CPU storage for the cooperative executor's resume context.
///
/// `StackfulAdapter::poll` switches into a stackful task and the task
/// switches back to *this* context when it yields/preempts. Previously
/// each poll put the `KernelContext` in a STACK LOCAL on the executor
/// stack and published its address into `KernelTask::exec_ctx`. That
/// address is only valid for the duration of the poll — once the poll
/// returns the frame is reclaimed and reused. A late/racy switch-back
/// read of `exec_ctx` could then land on a since-overwritten executor
/// stack slot whose `.rip` offset now held a pushed RPL-3 selector,
/// and `kernel_switch` would restore that as the resume rip → the
/// recurring #UD at rip=0x3/0x2b in the executor dispatch loop.
///
/// Moving the resume context into persistent per-CPU storage removes
/// the transient-stack-frame aliasing: the pointer the task holds
/// always targets live, stable memory whose `.rip` is a real saved
/// return address (or zero), never reused-stack garbage.
///
/// SAFETY / correctness: each CPU touches only its own slot, and
/// `StackfulAdapter`s are only ever polled by the TOP-LEVEL executor
/// (`run_until_empty`/`run_forever`) — never nested inside another
/// stackful task's future — so on any one CPU at most one
/// `poll_to_yield` save↔switch-back pair is in flight at a time. The
/// slot is freshly written by `kernel_switch`'s save half on every
/// `poll_to_yield` entry before the task runs, so no task relies on
/// its contents persisting across the task's own suspension.
struct PerCpuExecCtx {
    inner: [CacheLineCell<UnsafeCell<KernelContext>>; narf_lib::percpu::MAX_CPUS],
}
// SAFETY: each CPU accesses only `inner[its-own-cpu]`, non-re-entrantly
// (no nested stackful polls), so there is never concurrent or aliasing
// access to a single slot despite the shared-static `&`.
unsafe impl Sync for PerCpuExecCtx {}
static EXEC_CTX: PerCpuExecCtx = PerCpuExecCtx {
    inner: [const { CacheLineCell(UnsafeCell::new(KernelContext::zeroed())) };
        narf_lib::percpu::MAX_CPUS],
};

/// Bounded direct-handoff state. A fixed root may alternate with one exact
/// urgent wakee at a time, but no target may extend the task-stack chain and
/// the 65th root yield must cross the executor.
const MAX_DIRECT_ROOT_RETURNS: u32 = 64;

/// Cache-line-isolated state for one CPU's bounded direct-transfer chain.
/// Every field is written only by that CPU while a chain is active; keeping
/// them together prevents independent semaphore pairs from bouncing shared
/// array cache lines.
#[repr(C, align(64))]
struct DirectHandoffState {
    active: AtomicBool,
    /// Whether `root_vruntime`, `root_class` and `root_priority` describe the
    /// root of this handoff; see [`runnable_direct_root`].
    root_sched_valid: AtomicBool,
    root_class: core::sync::atomic::AtomicU8,
    root_priority: core::sync::atomic::AtomicI8,
    /// The target was picked for its blocking-I/O wake: its run is charged
    /// to the policy as a wake dispatch when it ends.
    target_wakeup: AtomicBool,
    root_batch: AtomicBool,
    /// Its [`crate::policy::SchedRow::boost_level`] when it was dispatched.
    root_boost: core::sync::atomic::AtomicU8,
    _active_pad: [u8; 1],
    root: AtomicPtr<KernelTask>,
    root_as: DirectRootAsCell,
    target: AtomicPtr<crate::WakeCell>,
    returned_root: AtomicPtr<KernelTask>,
    foreign_cycles: AtomicU64,
    /// The root's virtual runtime as it switched to its target: the value it
    /// was dispatched with plus what it has run since.
    root_vruntime: AtomicU64,
    returns: AtomicU32,
    _pad: [u8; 4],
}

/// Address-space owner displaced by a direct handoff on one CPU.
///
/// This is deliberately not an `IrqSafeSpinLock`: every production access is
/// made by the owning CPU while interrupts are masked, from initial handoff
/// publication through root restoration. Kernel-test reset accesses it only
/// after the executor is quiescent. Keeping that invariant local avoids two
/// nested IRQ-save/spin-lock pairs per exact task-to-task exchange.
struct DirectRootAsCell(UnsafeCell<Option<Arc<narf_memory::AddressSpace>>>);

// SAFETY: the cell is partitioned per CPU. Production accesses require the
// owning CPU with interrupts masked; the only cross-CPU-capable access is the
// quiescent kernel-test reset. The contained Arc is never borrowed from the
// cell: ownership is moved in or out in one non-preemptible section.
unsafe impl Sync for DirectRootAsCell {}

impl DirectRootAsCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(None))
    }

    /// Replace the CPU-local owner, returning the previously stored owner.
    ///
    /// # Safety
    /// The caller must be the owning CPU with interrupts masked, or must have
    /// quiesced every executor CPU during kernel-test reset.
    unsafe fn replace(
        &self,
        owner: Option<Arc<narf_memory::AddressSpace>>,
    ) -> Option<Arc<narf_memory::AddressSpace>> {
        // SAFETY: upheld by the caller; no reference escapes this operation.
        unsafe { core::mem::replace(&mut *self.0.get(), owner) }
    }

    /// Take the CPU-local owner.
    ///
    /// # Safety
    /// Same exclusivity requirement as [`Self::replace`].
    unsafe fn take(&self) -> Option<Arc<narf_memory::AddressSpace>> {
        // SAFETY: forwarded from this method's contract.
        unsafe { self.replace(None) }
    }
}

impl DirectHandoffState {
    const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            root_sched_valid: AtomicBool::new(false),
            root_class: core::sync::atomic::AtomicU8::new(0),
            root_priority: core::sync::atomic::AtomicI8::new(0),
            target_wakeup: AtomicBool::new(false),
            root_batch: AtomicBool::new(false),
            root_boost: core::sync::atomic::AtomicU8::new(0),
            _active_pad: [0; 1],
            root: AtomicPtr::new(core::ptr::null_mut()),
            root_as: DirectRootAsCell::new(),
            target: AtomicPtr::new(core::ptr::null_mut()),
            returned_root: AtomicPtr::new(core::ptr::null_mut()),
            foreign_cycles: AtomicU64::new(0),
            root_vruntime: AtomicU64::new(0),
            returns: AtomicU32::new(0),
            _pad: [0; 4],
        }
    }
}

const _: () = assert!(core::mem::size_of::<DirectHandoffState>() == 64);

static DIRECT_HANDOFF: [DirectHandoffState; narf_lib::percpu::MAX_CPUS] =
    [const { DirectHandoffState::new() }; narf_lib::percpu::MAX_CPUS];

#[cfg(any(test, feature = "kernel-test"))]
static DIRECT_HANDOFF_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(any(test, feature = "kernel-test"))]
static DIRECT_RETURN_COUNT: AtomicU64 = AtomicU64::new(0);

#[inline]
fn direct_handoff_active(cpu: usize) -> bool {
    DIRECT_HANDOFF[cpu].active.load(Ordering::Acquire)
}

/// The root of `cpu`'s direct handoff as a wake-preemption peer of the target
/// running there, once a wake has made it runnable. `None` when no handoff is
/// active, the root is still blocked, or the caller is not on `cpu`.
///
/// The root's slot stays in its executor's frame for the whole handoff, so a
/// wake for it stages nothing in the wake list and no run-queue scan sees it.
/// It is a runnable task of this CPU all the same, and the decision whether
/// it preempts the target is the one a wake of any queued task gets (Linux
/// `try_to_wake_up` -> `wakeup_preempt`, `kernel/sched/core.c`). The row
/// carries the class and priority the root was dispatched with and its
/// virtual runtime as it switched away. A dispatched, direct-eligible task
/// has budget left, so it is offered as eligible.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn runnable_direct_root(cpu: usize) -> Option<crate::policy::SchedRow> {
    let direct_state = DIRECT_HANDOFF.get(cpu)?;
    if !direct_state.active.load(Ordering::Acquire) {
        return None;
    }
    // A handoff begins and ends on its own CPU with interrupts masked, so
    // masking them here holds the state, and the root it pins, still.
    narf_lib::sync::without_interrupts(|| {
        if this_cpu() != cpu
            || !direct_state.active.load(Ordering::Acquire)
            || !direct_state.root_sched_valid.load(Ordering::Relaxed)
        {
            return None;
        }
        let root = direct_state.root.load(Ordering::Acquire);
        if root.is_null() {
            return None;
        }
        // SAFETY: an active handoff pins its off-queue root until the target
        // switches away, which happens on this CPU and cannot while
        // interrupts are masked here.
        let root = unsafe { &*root };
        let cell = task_wake_cell(root)?;
        if !cell.flag.load(Ordering::Acquire) {
            return None;
        }
        Some(crate::policy::SchedRow {
            wake_reason: None,
            handle: crate::policy::TaskHandle::from_id(crate::TaskId(cell.task)),
            class: crate::priority::SchedClass::from_rank(
                direct_state.root_class.load(Ordering::Relaxed),
            ),
            priority: crate::priority::Priority(direct_state.root_priority.load(Ordering::Relaxed)),
            batch: direct_state.root_batch.load(Ordering::Relaxed),
            eligibility: crate::BudgetEligibility::Eligible,
            runnable: true,
            addr_space: !root.user_context.load(Ordering::Acquire).is_null(),
            vruntime: direct_state.root_vruntime.load(Ordering::Relaxed),
            cgroup: crate::priority::CgroupCpuConfig::default(),
            // Direct handoff is ordinary-class only; never a DL task.
            dl_deadline_cycles: None,
            // The root's request slice is not published with its snapshot;
            // a direct-eligible root is an ordinary task, so the EEVDF
            // base horizon is its request to within the custom/base
            // slice it may carry — bounded by the protected slice the
            // wake decision already honours.
            slice_cycles: crate::EEVDF_BASE_SLICE,
            boost_level: direct_state.root_boost.load(Ordering::Relaxed),
        })
    })
}

/// Cycles included in the root adapter's wall interval but executed by its
/// direct wakee. The executor subtracts these before charging root vruntime.
#[inline]
pub(crate) fn take_direct_foreign_cycles() -> u64 {
    DIRECT_HANDOFF[this_cpu()]
        .foreign_cycles
        .swap(0, Ordering::AcqRel)
}

#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
fn direct_handoff_count() -> u64 {
    DIRECT_HANDOFF_COUNT.load(Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
fn direct_return_count() -> u64 {
    DIRECT_RETURN_COUNT.load(Ordering::Acquire)
}

/// Per-CPU save target for the FINAL `kernel_switch` of an exiting task
/// (`exit_current_stackful`). The exit's abandoned continuation must be
/// saved SOMEWHERE (the save half is unconditional), but it must NOT be
/// saved into the dying task's own `ctx`: the executor observes
/// `completed` and drops the `Box<KernelTask>` immediately after the
/// switch, so the box must never again be a write target once
/// `completed` is published. Nothing ever switches into this scratch —
/// the continuation it captures is dead by construction.
struct PerCpuScratchCtx {
    inner: [CacheLineCell<UnsafeCell<KernelContext>>; narf_lib::percpu::MAX_CPUS],
}
// SAFETY: each CPU writes only `inner[its-own-cpu]`, and only from
// `exit_current_stackful` (one exiting task at a time per CPU); the slot
// is write-only dead storage, never read or switched into.
unsafe impl Sync for PerCpuScratchCtx {}
static EXIT_SCRATCH_CTX: PerCpuScratchCtx = PerCpuScratchCtx {
    inner: [const { CacheLineCell(UnsafeCell::new(KernelContext::zeroed())) };
        narf_lib::percpu::MAX_CPUS],
};

#[inline]
fn this_cpu() -> usize {
    let c = narf_lib::percpu::current_cpu();
    if c < narf_lib::percpu::MAX_CPUS {
        c
    } else {
        0
    }
}

/// `set_task_cpu`: the task of `last_cpu` (`u32::MAX` before it first ran) comes
/// to `cpu`, where only that CPU calls this. Writes nothing if it was there
/// before. Returns whether it comes from another CPU.
#[inline]
pub(crate) fn note_cpu(
    last_cpu: &AtomicU32,
    cpu: u32,
    cputime: Option<&crate::cputime::TaskCputime>,
) -> bool {
    let before = last_cpu.load(Ordering::Relaxed);
    if before == cpu {
        return false;
    }
    last_cpu.store(cpu, Ordering::Release);
    let migrated = before != u32::MAX;
    if let Some(cputime) = cputime.filter(|_| migrated) {
        cputime.note_migration();
    }
    migrated
}

/// Stamp the start of `task`'s slice on `cpu`. Single definition for every
/// resume/dispatch path (direct handoff, poll_to_yield, preempt-resume, yield-
/// resume) so the slice window has exactly one origin — the analogue of Linux
/// resetting the runqueue clock at pick. Under the `hrtick` feature this is also
/// where the per-task one-shot slice timer is (re)armed, so there is one hook
/// instead of eight.
#[inline]
fn stamp_slice_start(task: &KernelTask, cpu: usize) {
    // Before the clock: an interrupt between the two then counts as one the
    // slice contains, and is never taken for the task's own time.
    task.slice_irq_start.store(
        crate::accounting::interrupt_cycles(this_cpu()),
        Ordering::Release,
    );
    let now = narf_time::now_cycles();
    stamp_slice_start_at(task, cpu, now, now);
}

/// A direct return continues the root's adjusted slice, with the interrupt
/// sample that it started with, while dispatch and
/// wake-delay accounting still use the actual time of this resume.
#[inline]
fn stamp_slice_start_at(task: &KernelTask, cpu: usize, now: u64, slice_start: u64) {
    task.wake_preempt_at.store(0, Ordering::Release);
    task.tsc_started.store(slice_start, Ordering::Release);
    // Count the dispatch in the task's own accounting (Linux
    // `sched_info.pcount`, `/proc/<pid>/schedstat`'s third field). The
    // aggregate per-CPU counter is healthy, but the per-task count used to
    // be folded only by the legacy longjmp poll tail, which the own-stack
    // model never reaches — so it read 0 for every live thread and
    // schbench divided runqueue_ns by it (#2400).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if let Some(cell) = task_wake_cell(task) {
        if let Some(cputime) = cell.cputime.as_ref() {
            cputime.note_dispatch(now);
        }
        // Feed the wait-time accumulators (Linux `sched_info_arrive`):
        // the wake-arrival stamp (`WakeCell::wake_cyc`, stamped on every
        // false→true wake transition) minus dispatch time is the time this
        // task spent runnable but waiting for a CPU. The executor poll
        // loop already feeds this through `wake_race_dispatch`, but every
        // stackful resume path lands here instead — direct handoff, poll
        // entry, preempt-resume, yield-resume — so without this feed those
        // dispatches never charged their wait, and a direct handoff left
        // the stamp live for the next executor dispatch to over-count
        // (its waited span then covered the whole handoff run as well).
        // Taking the stamp consumes it exactly once: a zero take means
        // the executor loop already fed this dispatch (or no wake
        // preceded it), so skip both accumulators and keep the per-CPU
        // `pcount` — which `schedstat::note_dispatch` also bumps — exact.
        let w = cell.take_wake_stamp();
        if w != 0 {
            let waited = now.saturating_sub(w);
            if let Some(cputime) = cell.cputime.as_ref() {
                cputime.note_run_delay(waited);
            }
            crate::schedstat::note_dispatch(waited);
        }
        // After the stamp, which may have ended a sleep.
        cell.boost.arrive(cpu, now);
    }
    #[cfg(feature = "instruction-quantum")]
    {
        // Capture the mode with its baseline. A rolling policy replacement
        // cannot make an in-flight slice interpret an old baseline in a new
        // unit. Its next entry picks up the new mode and a fresh local sample.
        task.instruction_slice_active
            .store(false, Ordering::Release);
        let start = if crate::active_quantum_unit() == crate::QuantumUnit::Instructions {
            Some(crate::instructions::sample().expect("instruction quantum CPU is not prepared"))
        } else {
            None
        };
        let active = start.is_some();
        task.instruction_used.store(0, Ordering::Relaxed);
        *task.instruction_started.lock() = start;
        task.instruction_slice_active
            .store(active, Ordering::Release);
    }
    // pmu: in Cycles mode also snapshot APERF, so the slice is measured in actual
    // (frequency-invariant) work-cycles consumed this slice rather than wall-time.
    #[cfg(feature = "pmu")]
    if crate::active_quantum_unit() == crate::QuantumUnit::Cycles {
        task.work_started
            .store(crate::pmu::read_work_cycles(), Ordering::Release);
    }
    // hrtick (Linux CONFIG_SCHED_HRTICK): (re)arm the per-task one-shot slice
    // timer so the task is preempted precisely at slice exhaustion instead of at
    // the next coarse periodic tick. Compiled out (and `cpu` unused) by default.
    let migrated = if let Some(control) = task.user_scheduling.as_ref() {
        let cputime = task_wake_cell(task).and_then(|cell| cell.cputime.as_deref());
        note_cpu(&control.last_cpu, cpu as u32, cputime)
    } else {
        note_cpu(&task.last_cpu, cpu as u32, None)
    };
    // For the switch hook, which runs next.
    narf_lib::perf::slice_starts(migrated);
    #[cfg(feature = "hrtick")]
    crate::hrtick::arm(cpu, slice_start, task.slice_cycles.load(Ordering::Acquire));
}

/// Attribute only this continuation's execution. Direct handoffs and nested
/// stackful polls pause the source before entering a peer and resume it with
/// its already-consumed allowance, so peer work never spends its quantum.
#[cfg(feature = "instruction-quantum")]
fn instruction_switch(task: &KernelTask, running: bool) {
    instruction_switch_using(task, running, crate::instructions::sample);
}

#[cfg(feature = "instruction-quantum")]
fn instruction_switch_using(
    task: &KernelTask,
    running: bool,
    sample: impl FnOnce() -> Option<crate::instructions::Sample>,
) {
    if !task.instruction_slice_active.load(Ordering::Acquire) {
        return;
    }
    let mut start = task.instruction_started.lock();
    if running {
        *start = sample();
        if start.is_none() {
            task.instruction_used.store(u64::MAX, Ordering::Release);
        }
    } else if let Some(previous) = start.take() {
        let elapsed = sample()
            .and_then(|now| now.elapsed_since(previous))
            .unwrap_or(u64::MAX);
        let used = task.instruction_used.load(Ordering::Relaxed);
        task.instruction_used
            .store(used.saturating_add(elapsed), Ordering::Release);
    }
}

#[cfg(feature = "instruction-quantum")]
fn instruction_elapsed_using(
    task: &KernelTask,
    sample: impl FnOnce() -> Option<crate::instructions::Sample>,
) -> Option<u64> {
    let start = task.instruction_started.lock();
    let elapsed = sample()?.elapsed_since((*start)?)?;
    Some(
        task.instruction_used
            .load(Ordering::Acquire)
            .saturating_add(elapsed),
    )
}

/// Whether the running task has exhausted its slice, honoring the active
/// [`crate::QuantumUnit`]. Nanos (default): compare the TSC-elapsed cycles the
/// caller already computed. Cycles (`pmu`): compare APERF work-cycles consumed
/// since the slice start against the same numeric `slice` — now a
/// frequency-invariant WORK budget rather than a wall-time one. Compiled to the
/// plain `tsc_elapsed >= slice` when `pmu` is off (byte-identical default).
#[inline]
fn slice_expired_unit_aware(task: &KernelTask, tsc_elapsed: u64, slice: u64) -> bool {
    if let Some(control) = task.user_scheduling.as_ref().filter(|c| c.is_rt_or_dl()) {
        if control.is_fifo() || control.is_deadline() {
            // FIFO has no quantum; DL expiry is the CBS budget window
            // (the `tick_preemption_required` hard end), not the RR
            // quantum in `rr_remaining` (zero for DL).
            return false;
        }
        let irq = crate::accounting::interrupt_cycles(this_cpu())
            .saturating_sub(task.slice_irq_start.load(Ordering::Acquire));
        return tsc_elapsed.saturating_sub(irq) >= control.rr_remaining.load(Ordering::Acquire);
    }
    #[cfg(feature = "instruction-quantum")]
    if task.instruction_slice_active.load(Ordering::Acquire) {
        if tsc_elapsed >= slice {
            return true;
        }
        // A mismatched CPU or unavailable clock cannot manufacture a huge
        // credit: request a safe reschedule instead of subtracting counters
        // from different CPUs. Every actual re-entry stamps its own baseline.
        let elapsed = instruction_elapsed_using(task, crate::instructions::sample);
        return elapsed.is_none_or(|instructions| {
            crate::instructions::expired(
                tsc_elapsed,
                slice,
                instructions,
                task.instruction_limit.load(Ordering::Acquire),
            )
        });
    }
    #[cfg(feature = "pmu")]
    if crate::active_quantum_unit() == crate::QuantumUnit::Cycles {
        let work_elapsed = crate::pmu::read_work_cycles()
            .saturating_sub(task.work_started.load(Ordering::Acquire));
        return work_elapsed >= slice;
    }
    let _ = task;
    tsc_elapsed >= slice
}

/// A `KernelContext` is only ever switched *into* after a `kernel_switch`
/// SAVE half populated it (`rip` = a real return-PC, `rsp` = a live kernel
/// stack) or `KernelContext::fresh` set a trampoline entry + stack top. A
/// near-null / non-canonical / mis-aligned `rip`/`rsp` therefore means the
/// context was corrupted (the own-stack nesting / work-steal handoff race
/// the scheduler has historically hit). Switching into it would `jmp` to a
/// wild address — the classic intermittent RIP≈0 #UD. Catch it at the
/// switch point and panic cleanly WITH attribution instead.
#[cfg(target_arch = "x86_64")]
#[inline]
fn ctx_looks_sane(ctx: &KernelContext) -> bool {
    let canon =
        |a: u64| a >= 0x1000 && !(0x0000_8000_0000_0000..0xFFFF_8000_0000_0000).contains(&a);
    canon(ctx.rip) && canon(ctx.rsp) && ctx.rsp & 0x7 == 0
}

/// Validate a context immediately before `kernel_switch`-ing into it.
/// `label` names the switch site so a fired guard pinpoints which half
/// (task `ctx` vs executor `exec_ctx`) was corrupt.
#[cfg(target_arch = "x86_64")]
#[inline]
fn guard_switch_into(label: &str, ctx: &KernelContext) {
    if !ctx_looks_sane(ctx) {
        panic!(
            "CTXGUARD {label} cpu={}: refusing kernel_switch into corrupt context — \
             rip={:#018x} rsp={:#018x} rbp={:#018x} rbx={:#018x} r12={:#018x} r15={:#018x}",
            this_cpu(),
            ctx.rip,
            ctx.rsp,
            ctx.rbp,
            ctx.rbx,
            ctx.r12,
            ctx.r15,
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn poison_context(ctx: *mut KernelContext) {
    // SAFETY: caller owns the live context save slot.
    unsafe { (&raw mut (*ctx).rip).write(0) };
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn poison_context(ctx: *mut KernelContext) {
    // SAFETY: caller owns the live context save slot.
    unsafe { (&raw mut (*ctx).pc).write(0) };
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn guard_switch_into(label: &str, ctx: &KernelContext) {
    if ctx.pc < 0x1000 || ctx.sp < 0x1000 || ctx.sp & 0xF != 0 {
        panic!(
            "CTXGUARD {label} cpu={}: refusing kernel_switch into corrupt context — \
             pc={:#018x} sp={:#018x} x29={:#018x} x19={:#018x}",
            this_cpu(),
            ctx.pc,
            ctx.sp,
            ctx.x29,
            ctx.x19,
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
const fn zeroed_trap_frame() -> TrapFrame {
    TrapFrame {
        domain_state: 0,
        domain_kind: 0,
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: 0,
        rdi: 0,
        rsi: 0,
        rdx: 0,
        rcx: 0,
        rbx: 0,
        rax: 0,
        vector: 0,
        error_code: 0,
        rip: 0,
        cs: 0,
        rflags: 0,
        rsp: 0,
        ss: 0,
    }
}

/// The part of a task's context that the CPU keeps in per-CPU words: whose
/// memory is allocated, and which module's code runs. `kernel_switch` knows
/// nothing of it, so every switch between tasks moves it by hand.
struct Running {
    routing: narf_arch::AllocRouting,
    module: narf_arch::ModuleContext,
}

impl Running {
    /// What is in force on this CPU.
    fn current() -> Self {
        Self {
            routing: narf_arch::current_routing(),
            module: narf_arch::module_context(),
        }
    }

    /// Put it in force on this CPU; returns what was.
    fn put(&self) -> Self {
        Self {
            routing: narf_arch::replace_routing(self.routing),
            module: narf_arch::replace_module_context(self.module),
        }
    }
}

/// A future + the kernel-side context to run it on its own stack.
///
/// Built around an arena-boxed future so existing async functions
/// continue to compile against this without rewrite. The
/// "stackful" aspect is the *poll* layer: the executor switches
/// to a dedicated stack before calling `future.poll(cx)`.
pub struct KernelTask {
    user_scheduling: Option<TcbArc<crate::user_policy::UserControl>>,
    /// The CPU's interrupt cycles when this slice started, so that the time
    /// interrupts took since then is not counted as the task's.
    slice_irq_start: AtomicU64,
    /// The CPU a kernel task last ran on, `u32::MAX` before it first did. A user
    /// task has it in `user_scheduling`.
    last_cpu: AtomicU32,
    /// Live [`NestedBlock`](crate::sleep_pumps::NestedBlock)s taken on this
    /// stack. Here and not on the CPU: a holder that sleeps can go on elsewhere,
    /// and its waits there are the ones that must poll no task.
    nested_blocks: AtomicU32,
    /// Live [`HolderMark`](crate::device_lock::HolderMark)s of this stack.
    lock_holds: AtomicU32,
    /// The sleeping locks held on this stack, in a kernel that checks their order.
    sleeping_locks: narf_lib::lockdep::SleepingStack,
    /// The callbacks that run on this stack, for who waits until they are over.
    callback_runs: crate::callback_gate::StackRuns,
    /// What is kept for a module's callback that runs on this stack.
    callback: crate::callback_state::CallbackState,
    /// The future being driven. Pinned in a Box so its address is
    /// stable across poll calls.
    future: crate::tcb::ArenaFuture,
    /// Per-task kernel stack: a guarded vmapped [`KernelStack`] (unmapped VA
    /// below and above). Size captured at `new()` time; stacks don't grow.
    stack: KernelStack,
    /// Who is charged for the stack and for this, until the task is gone
    /// (`exit_task_stack_account`).
    _stack_memory: [KernelCharge; 2],
    /// Set only on the RCU-confirmed-dead reclaim path
    /// (`StackfulAdapter::drop`). When set, `Drop` returns `stack` to the
    /// per-CPU stack cache for reuse; when clear (a `KernelTask` freed by any
    /// other path — a stack that may still be referenced), `Drop` frees `stack`
    /// straight to the buddy. See the stack-cache security note.
    recyclable_stack: AtomicBool,
    /// The wait-queue entry this task has linked from its own stack, if any
    /// ([`record_stack_wait`]). Detached by `StackfulAdapter::drop` when the
    /// task is dropped without resuming, before the stack is retired.
    stack_wait: AtomicPtr<StackWait>,
    /// Saved register state. Initialised by `KernelContext::fresh`
    /// to land the first kernel_switch on `trampoline_entry`.
    ctx: KernelContext,
    /// The domain `current_domain()` should report while this task runs.
    ///
    /// The *hardware* enforcement state already rides in `ctx`: `kernel_switch`
    /// saves and restores `domain_state` on x86 and `domain_sctlr`/`domain_gcr`
    /// on aarch64. This byte does not, so without carrying it here a task
    /// preempted inside a domain scope leaves `current_domain()` answering with
    /// that domain for whatever runs next — which picks the wrong
    /// `domain_heap` window and misfires `block::encrypted`'s assertion,
    /// silently in both cases.
    #[cfg(feature = "native-ring")]
    domain_byte: TcbArc<crate::authority::DomainState>,
    #[cfg(not(feature = "native-ring"))]
    domain_byte: core::sync::atomic::AtomicU8,
    /// The shared-allocation windows this task has open while it is off the
    /// CPU, the other half of its [`narf_arch::AllocRouting`]. A direct handoff
    /// goes from one task's stack to the next one's without the executor, so
    /// the executor's slot cannot hold them.
    alloc_windows: core::sync::atomic::AtomicU8,
    /// The task's [`narf_arch::ModuleContext`] while it is off the CPU: an
    /// export that a module called can sleep.
    module_callback: AtomicU64,
    module_init: AtomicU64,
    #[cfg(feature = "native-ring")]
    authority: Option<TcbArc<crate::CallerAuthority>>,
    /// Declared domain whose hardware scope `task_body_rust`
    /// enters around each poll (`StackfulOptions::declared_domain`),
    /// or `None` for a task that only reports a domain. Spawn-time
    /// only, like `set_active_domain`. The stack stays FRAME-keyed
    /// for a declared task; see `domain_scope::StackfulDomainScope`.
    declared_domain: Option<narf_lib::id::DomainId>,
    /// The windows that the future holds open inside the declared scope from
    /// one poll to the next.
    declared_windows: crate::domain_scope::CarriedWindows,
    /// Pointer to the executor's `KernelContext`. The executor
    /// stores its own ctx address here before switching in; the
    /// task reads it back to know where to switch when yielding.
    /// AtomicPtr because the task and executor are on different
    /// stacks but the same CPU at any one time (phase 1b is BSP
    /// single-CPU).
    exec_ctx: AtomicPtr<KernelContext>,
    /// True once the future returns `Poll::Ready`. The trampoline
    /// loop checks this after yielding; if the executor schedules
    /// the task again after completion (shouldn't happen, but
    /// defensive), the trampoline just spins.
    completed: AtomicBool,
    /// TSC cycle count when the current `poll_to_yield` began.
    /// The trap handler hook compares against this to decide
    /// whether the task's slice has expired. Updated by
    /// `poll_to_yield` each entry.
    tsc_started: AtomicU64,
    /// APERF snapshot at slice start, for `QuantumUnit::Cycles` work-cycle
    /// accounting (frequency-invariant). Stamped alongside `tsc_started` only
    /// when the active quantum unit is Cycles. Present only under `pmu`.
    #[cfg(feature = "pmu")]
    work_started: AtomicU64,
    /// Captured instruction-mode slice and CPU-local accounting baseline.
    /// Never read a newly installed mode against a previous slice's sample.
    #[cfg(feature = "instruction-quantum")]
    instruction_slice_active: AtomicBool,
    #[cfg(feature = "instruction-quantum")]
    instruction_started: narf_lib::sync::IrqSafeSpinLock<Option<crate::instructions::Sample>>,
    #[cfg(feature = "instruction-quantum")]
    instruction_used: AtomicU64,
    #[cfg(feature = "instruction-quantum")]
    instruction_limit: AtomicU64,
    /// Per-task time slice in TSC cycles. Default
    /// `DEFAULT_SLICE_CYCLES`. Set via `with_slice_cycles` at
    /// spawn time for drivers that need bigger slices.
    slice_cycles: AtomicU64,
    /// Sticky Linux-style reschedule request for an own-stack user task whose
    /// timer tick landed in its non-preemptible syscall continuation. The tick
    /// makes the scheduling decision; syscall exit only consumes this bit.
    need_resched: AtomicBool,
    /// Deferred policy reconsideration, owned by this dispatch (TSC deadline).
    wake_preempt_at: AtomicU64,
    /// Opt-out: when true the trap-handler hook skips preempting
    /// this task. Use for drivers that hold hardware locks across
    /// an `.await`-free critical section.
    no_preempt: AtomicBool,
    /// Separate userspace policy. User tasks can be time-sliced at CPL3/EL0
    /// while kernel-mode syscall continuations remain run-to-completion
    /// (`no_preempt = true`).
    user_preempt: AtomicBool,
    /// Set true by the trap-handler hook when it rewrites the
    /// frame.rip to preempt_yield_stub. Read by
    /// `kernel_switch` resume path to choose `kernel_switch`-restore
    /// vs IRET-restore.
    preempted: AtomicBool,
    /// This task parked from an interrupt-gate continuation whose live IRQ
    /// mask must remain disabled until the exact trap resumes. The executor
    /// temporarily unmasks IRQs after the switch-out so an I/O completion can
    /// wake the task, then masks them again immediately before switch-in.
    ///
    /// A masked park always visits the executor; direct task-to-task transfer
    /// would otherwise run the wakee with the fault handler's IRQ mask.
    resume_irqs_masked: AtomicBool,
    /// Executor-supplied waker, plumbed in by `poll_to_yield` on
    /// each entry. `task_body_rust` builds a `Context` around this
    /// waker so the inner future's `cx.waker().wake_by_ref()` (e.g.
    /// from `yield_now()`) re-arms the correct executor slot. With
    /// a no-op waker, `yield_now` quietly drops the wake call and
    /// the slot's `awake` flag never flips back to true — the task
    /// returns Pending and then sits dormant forever.
    /// `IrqSafeSpinLock<Option<Waker>>` so the trap-handler hook
    /// can read without panicking on a poisoned lock, and the
    /// kernel-stack body can swap in a fresh waker per entry.
    current_waker: narf_lib::sync::IrqSafeSpinLock<Option<Waker>>,
    /// Owning waker used by the currently active inner-future poll.
    ///
    /// This must live in the `KernelTask`, not in `task_body_rust`'s stack
    /// frame. [`exit_current_stackful`] deliberately abandons that Rust
    /// continuation, so destructors for stack locals never run. Keeping an
    /// owning `Waker` local there leaked one scheduler `WakeCell` Arc for
    /// every directly exited userspace task. Normal poll return and the
    /// executor's direct-exit switch-back each clear this slot; `Drop` is the
    /// defensive third path.
    active_poll_waker: UnsafeCell<MaybeUninit<Waker>>,
    /// Initialization state for `active_poll_waker`. Release publication
    /// follows the write; the mutually exclusive destroy paths claim it with
    /// an acquire-release swap before running `Waker::drop` exactly once.
    active_poll_waker_live: AtomicBool,
    /// Per-task user FP/SIMD area pointer, published by the userspace
    /// `UserTaskFuture::poll` on first entry. Lives HERE (not in a per-CPU slot)
    /// because in the own-stack model a task resumes via `kernel_switch` (not a
    /// re-poll), so the save/restore must read the CURRENT task's area — a
    /// per-CPU slot would go stale (last task to poll) or dangle after a task
    /// exits and its `Box` is freed, fxrstor-ing freed memory.
    user_fpu: AtomicPtr<u8>,
    /// True only while this task's x86 FP/SIMD image is live in the executing
    /// CPU's register file. Deferred restore sets it from the user `#NM`
    /// handler; every switch-out saves and clears it before migration is
    /// possible. A false value means the task-owned memory image is current.
    #[cfg(target_arch = "x86_64")]
    user_fpu_live: AtomicBool,
    /// User PKRU is eager task state, separate from the lazy FP/SIMD image:
    /// WRPKRU may execute before any instruction that observes CR0.TS.
    #[cfg(target_arch = "x86_64")]
    user_pkru: AtomicU32,
    /// User hardware breakpoints, virtual DR6 and block stepping: eager task
    /// state like PKRU, armed at switch-in and taken off at switch-out.
    #[cfg(target_arch = "x86_64")]
    user_debug: narf_arch::x86_64::debugreg::TaskDebug,
    /// User software step, breakpoints and watchpoints, armed at switch-in
    /// and taken off at switch-out.
    #[cfg(target_arch = "aarch64")]
    user_debug: narf_arch::aarch64::debug::TaskDebug,
    /// Opaque owner-defined context for the current stackful task. Userspace
    /// publishes its refcounted `Task` here so syscall paths can recover their
    /// task-local state without consulting a process-wide registry lock.
    ///
    /// The scheduler never dereferences this pointer. It is valid whenever
    /// this `KernelTask` is current because the pinned future owns the backing
    /// reference; adapter teardown clears current-task publication before RCU
    /// defers destruction of both the future and this field.
    user_context: AtomicPtr<()>,
    /// CPU-time context this continuation had when it last switched out
    /// (`cputime::ContextWord`): a task preempted inside an idle bracket or a
    /// softirq handler takes that context with it instead of leaving it on the
    /// CPU for whatever runs next. Written and read only around this task's
    /// own switches, which the run-queue claim serializes.
    cputime_ctx: AtomicUsize,
    /// Per-task user address-space CR3, published by the userspace
    /// `UserTaskFuture::poll` (and the inline execve path) once the AS is
    /// activated. In the own-stack model a preempted/parked task resumes via
    /// `kernel_switch` (NOT a re-poll), so nothing re-activates its AS — without
    /// re-loading CR3 before switching the task back in, it would resume under
    /// whatever AS the executor last ran (e.g. another task that ran in between)
    /// and every user-memory access (signal-frame write, iretq fetch) would land
    /// in the wrong page tables. `poll_to_yield` reloads this before each switch
    /// into the task. 0 = not yet entered user mode (first poll activates it).
    user_cr3: AtomicU64,
    /// Per-task user `FS_BASE` (the TLS / thread-pointer MSR), published by the
    /// userspace `UserTaskFuture::poll` and the `arch_prctl(ARCH_SET_FS)` handler.
    /// Same resume-bypass rationale as `user_cr3`: under own-stack a preempted/
    /// parked task resumes via `kernel_switch` (NOT a re-poll), so the poll-time
    /// `set_user_fs_base` never re-runs. Without reloading FS_BASE before switching
    /// the task back in, a multithreaded process resumes a thread on ANOTHER
    /// thread's TLS — the executor left the FS_BASE MSR set to the last
    /// freshly-polled task's value — and the thread's first `fs:[0]` TCB read
    /// faults at NULL (looping forever if it caught SIGSEGV with a handler that
    /// itself reads TLS — the SMP `chroot_run` runaway-SIGSEGV hang).
    /// `poll_to_yield` reloads this before each switch into the task. Zero is a
    /// valid TLS base, so `user_tls_valid` records whether it was published.
    user_fs_base: AtomicU64,
    /// Set after `user_fs_base` has been published at least once. This must be
    /// distinct from the value: both AArch64 TPIDR_EL0 and x86 FS_BASE may
    /// legitimately be zero, and skipping that restore leaks another task's
    /// thread pointer across a direct context-switch resume.
    user_tls_valid: AtomicBool,
    /// Per-task user GS base (x86_64). Linux keeps one per thread
    /// (`thread.gsbase`), set by `arch_prctl(ARCH_SET_GS)` or `WRGSBASE`,
    /// inherited by fork/clone and zeroed by execve. While the task is in the
    /// kernel it lives in `IA32_KERNEL_GS_BASE` (after `swapgs`), so it is
    /// saved from there at every switch-out and written back at every
    /// switch-in. Zero is the correct initial value for every task, so unlike
    /// `user_fs_base` it needs no "published" flag: restoring it
    /// unconditionally is what keeps another task's value from leaking in.
    #[cfg(target_arch = "x86_64")]
    user_gs_base: AtomicU64,
    /// The task's IA-32 TLS descriptors for GDT slots 12..=14 (Linux
    /// `thread.tls_array`), written by `set_thread_area`
    /// ([`set_current_user_tls_desc`]) and loaded into the running CPU's GDT
    /// on every switch-in (`load_TLS`). Zero (empty) for a fresh task.
    #[cfg(target_arch = "x86_64")]
    user_tls: [AtomicU64; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES],
    /// The task's DS/ES/FS/GS selectors (Linux `thread.ds`, `es`, `fsindex`,
    /// `gsindex`), `UserSelectors::pack`ed: saved from the live registers at
    /// every switch-out, reloaded at every switch-in before the FS/GS bases.
    /// Zero (all null) for a fresh task, as for a 64-bit Linux task.
    #[cfg(target_arch = "x86_64")]
    user_sel: AtomicU64,
    /// Owning scheduler wake cell. Its raw `stackful` back-pointer is cleared
    /// synchronously before this task is retired, while this Arc keeps the
    /// cell and direct address-space owner alive across a handoff.
    wake_cell: narf_lib::sync::IrqSafeSpinLock<Option<crate::WakeRef>>,
    /// Borrow-only hot-path view of `wake_cell`. Direct handoff already pins
    /// the root/target KernelTask, so taking the ownership lock and cloning the
    /// Arc at each switch would add three unnecessary locked/refcounted pairs.
    /// Published after the Arc owner and cleared before task unpublication.
    wake_cell_ptr: AtomicPtr<crate::WakeCell>,
}

// SAFETY: A `KernelTask` runs on one CPU at a time (the executor switches
// into it, and it yields before another CPU can poll it). Its interior
// mutability is atomics + a `current_waker` IrqSafeSpinLock. Under SMP a
// raw `*mut KernelTask` is published in `CURRENT_STACKFUL_TASK` and read
// cross-CPU (try_preempt, syscall-exit, user-state publish); the lifetime
// of that raw access is made sound by deferring the task's reclamation
// through RCU (see `impl Drop for StackfulAdapter`), so the memory outlives
// any stale cross-CPU pointer. Send: a task's `Box` is moved between per-CPU
// ready queues by the work-stealer.
unsafe impl Send for KernelTask {}
// SAFETY: Same as the `Send` impl — one-CPU-at-a-time execution plus atomic /
// locked interior mutability; cross-CPU raw-pointer reads are kept sound by
// RCU-deferred reclamation.
unsafe impl Sync for KernelTask {}

impl core::fmt::Debug for KernelTask {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KernelTask")
            .field("stack_bytes", &self.stack.len())
            .field("ctx", &self.ctx)
            .field("completed", &self.completed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl KernelTask {
    /// Allocate a stack + initial context for `future`. The first
    /// `poll_to_yield` call hands control to `trampoline_entry`,
    /// which calls `task_body_rust` with `self` in `r15`.
    pub fn new<F>(future: F) -> TcbBox<Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self::with_stack_size(future, DEFAULT_KERNEL_STACK_BYTES)
    }

    /// Same as `new` but with a custom stack size. Must be ≥ 4 KiB
    /// (one page), ≤ `KSTACK_MAX_BYTES` (128 KiB) and 16-byte aligned.
    /// Caller-driven for drivers that genuinely need deeper stacks.
    pub fn with_stack_size<F>(future: F, stack_bytes: usize) -> TcbBox<Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        assert!(
            stack_bytes <= narf_memory::kstack::KSTACK_MAX_BYTES,
            "kernel stack must be ≤ 128 KiB"
        );

        // Allocate the stack on the heap so it's stable across
        // moves (we're going to point r15 at the task itself, and
        // rsp at this stack — both pointers must stay valid). Reuses a
        // recycled default-size stack when available (see STACK_CACHE) so a
        // fork storm does not churn an order-3 buddy block per task.
        Self::on_stack(future, acquire_kernel_stack(stack_bytes))
    }

    /// Same as `with_stack_size` for a task declared in `domain`:
    /// its stack is domain-keyed where the architecture supports
    /// it (see `try_acquire_kernel_stack_in_domain`).
    pub fn with_stack_size_in_domain<F>(
        future: F,
        stack_bytes: usize,
        domain: narf_lib::id::DomainId,
    ) -> TcbBox<Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        assert!(
            stack_bytes <= narf_memory::kstack::KSTACK_MAX_BYTES,
            "kernel stack must be ≤ 128 KiB"
        );
        let stack = try_acquire_kernel_stack_in_domain(stack_bytes, domain).unwrap_or_else(|e| {
            panic!("kernel stack allocation ({stack_bytes} bytes) failed: {e:?}")
        });
        Self::on_stack(future, stack)
    }

    /// The task for `future` on `stack`, which is zeroed as
    /// [`try_acquire_kernel_stack`] hands it out. Inlined, so that a large
    /// `future` is not copied once more on the way.
    #[inline(always)]
    fn on_stack<F>(future: F, mut stack: KernelStack) -> TcbBox<Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        assert!(stack.len() >= 4096, "kernel stack must be ≥ 4 KiB");
        assert!(
            stack.len() & 0xF == 0,
            "kernel stack must be 16-byte aligned"
        );

        // Arm the overflow tripwire at the LOW end of the stack. See
        // STACK_CANARY: a stack overrunning its bottom pushes through
        // these words before it reaches the heap object below. A
        // domain-keyed stack may be spawned from another domain's
        // scope, whose rights deny its key; widen to FRAME + TCB +
        // the stack's domain for the canary write and restore.
        with_domain_stack_access(stack.domain(), || {
            for i in 0..STACK_CANARY_WORDS {
                stack[i * 8..(i + 1) * 8].copy_from_slice(&STACK_CANARY.to_ne_bytes());
            }
        });

        // We'll fill in ctx after the Box exists (need its
        // address). Start with a placeholder.
        let mut me = TcbBox::new(KernelTask {
            user_scheduling: None,
            slice_irq_start: AtomicU64::new(0),
            last_cpu: AtomicU32::new(u32::MAX),
            nested_blocks: AtomicU32::new(0),
            lock_holds: AtomicU32::new(0),
            sleeping_locks: narf_lib::lockdep::SleepingStack::new(),
            callback_runs: crate::callback_gate::StackRuns::new(),
            callback: crate::callback_state::CallbackState::new(),
            future: crate::tcb::ArenaFuture::new(future),
            stack,
            _stack_memory: [KernelCharge::NONE; 2],
            // Default: free the stack to the buddy on drop. Set true only on
            // the RCU reclaim path, which is the sole point the stack is
            // provably unreferenced and thus safe to recycle.
            recyclable_stack: AtomicBool::new(false),
            stack_wait: AtomicPtr::new(core::ptr::null_mut()),
            // A fresh task has no scope open, so it reports FRAME.
            #[cfg(feature = "native-ring")]
            domain_byte: TcbArc::new(crate::authority::DomainState::new(
                narf_lib::id::DomainId::FRAME,
                true,
            )),
            #[cfg(not(feature = "native-ring"))]
            domain_byte: core::sync::atomic::AtomicU8::new(narf_lib::id::DomainId::FRAME.raw()),
            alloc_windows: core::sync::atomic::AtomicU8::new(0),
            module_callback: AtomicU64::new(0),
            module_init: AtomicU64::new(0),
            #[cfg(feature = "native-ring")]
            authority: None,
            declared_domain: None,
            declared_windows: crate::domain_scope::CarriedWindows::new(),
            // `KernelContext::default()` is a real register struct on x86_64
            // and a unit struct elsewhere; the allow covers the unit-struct
            // arches where clippy would otherwise flag the constructor.
            #[allow(clippy::default_constructed_unit_structs)]
            ctx: KernelContext::default(),
            exec_ctx: AtomicPtr::new(core::ptr::null_mut()),
            completed: AtomicBool::new(false),
            tsc_started: AtomicU64::new(0),
            #[cfg(feature = "pmu")]
            work_started: AtomicU64::new(0),
            #[cfg(feature = "instruction-quantum")]
            instruction_slice_active: AtomicBool::new(false),
            #[cfg(feature = "instruction-quantum")]
            instruction_started: narf_lib::sync::IrqSafeSpinLock::new(None),
            #[cfg(feature = "instruction-quantum")]
            instruction_used: AtomicU64::new(0),
            #[cfg(feature = "instruction-quantum")]
            instruction_limit: AtomicU64::new(DEFAULT_SLICE_INSTRUCTIONS),
            slice_cycles: AtomicU64::new(DEFAULT_SLICE_CYCLES),
            need_resched: AtomicBool::new(false),
            wake_preempt_at: AtomicU64::new(0),
            no_preempt: AtomicBool::new(false),
            user_preempt: AtomicBool::new(false),
            preempted: AtomicBool::new(false),
            resume_irqs_masked: AtomicBool::new(false),
            current_waker: narf_lib::sync::IrqSafeSpinLock::new(None),
            active_poll_waker: UnsafeCell::new(MaybeUninit::uninit()),
            active_poll_waker_live: AtomicBool::new(false),
            user_fpu: AtomicPtr::new(core::ptr::null_mut()),
            #[cfg(target_arch = "x86_64")]
            user_fpu_live: AtomicBool::new(false),
            #[cfg(target_arch = "x86_64")]
            user_pkru: AtomicU32::new(narf_arch::x86_64::pku::INIT),
            #[cfg(target_arch = "x86_64")]
            user_debug: narf_arch::x86_64::debugreg::TaskDebug::new(),
            #[cfg(target_arch = "aarch64")]
            user_debug: narf_arch::aarch64::debug::TaskDebug::new(),
            user_context: AtomicPtr::new(core::ptr::null_mut()),
            cputime_ctx: AtomicUsize::new(crate::cputime::FRESH_CONTEXT),
            user_cr3: AtomicU64::new(0),
            user_fs_base: AtomicU64::new(0),
            #[cfg(target_arch = "x86_64")]
            user_gs_base: AtomicU64::new(0),
            #[cfg(target_arch = "x86_64")]
            user_tls: [const { AtomicU64::new(0) };
                narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES],
            #[cfg(target_arch = "x86_64")]
            user_sel: AtomicU64::new(0),
            user_tls_valid: AtomicBool::new(false),
            wake_cell: narf_lib::sync::IrqSafeSpinLock::new(None),
            wake_cell_ptr: AtomicPtr::new(core::ptr::null_mut()),
        });

        // Stack top = highest byte addr + 1, then mask down to
        // 16-byte alignment. The ABI requires rsp be 16-byte
        // aligned just before a `call` instruction (which then
        // pushes the 8-byte return address, making it 8-byte
        // aligned at the callee's prologue). Our trampoline runs
        // without a `call` — `kernel_switch` does a `jmp rcx` to
        // it — so the entry sees rsp as 16-aligned, which is what
        // the SysV ABI wants for a fresh function entry.
        let stack_top =
            (me.stack.as_mut_ptr() as u64).wrapping_add(me.stack.len() as u64) & !0xFu64;

        // Smuggle the task pointer in via r15 (callee-saved
        // register, survives the asm restore). The trampoline
        // moves it to rdi for the Rust-side call.
        let task_ptr_as_u64 = &*me as *const KernelTask as u64;

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            me.ctx = KernelContext::fresh(
                stack_top,
                trampoline_entry as usize as u64,
                task_ptr_as_u64,
                me.stack.domain().map(|d| d.raw()),
            );
        }
        let _ = (stack_top, task_ptr_as_u64);

        me
    }

    /// Verify the stack-overflow tripwire at the low end of this
    /// task's stack. Panics with attribution if any canary word was
    /// overwritten — the task's kernel stack grew past its bottom and
    /// scribbled the heap object physically below it. Detecting it
    /// here (every executor switch-back) names the culprit while the
    /// task is still identifiable, instead of leaving a slab canary
    /// to trip minutes later in an unrelated context.
    pub fn check_stack_canary(&self) {
        if let Some((i, got)) = self.stack_canary_clobbered() {
            let base = self.stack.as_ptr() as u64;
            let cpu = this_cpu();
            panic!(
                "KERNEL TASK STACK OVERFLOW: canary word {} at {:#x} clobbered \
                 ({:#018x} != {:#018x}) — stack [{:#x},{:#x}) ({} KiB) overran its \
                 bottom into the heap below; task {} on cpu {}; {}",
                i,
                base + (i as u64) * 8,
                got,
                STACK_CANARY,
                base,
                base + self.stack.len() as u64,
                self.stack.len() / 1024,
                crate::current_task_id_on(cpu).raw(),
                cpu,
                OverflowEvidence { task: self },
            );
        }
    }

    /// The stack word at byte offset `at`, if it lies inside the stack.
    fn stack_word(&self, at: u64) -> Option<u64> {
        let base = self.stack.as_ptr() as u64;
        let off = at.checked_sub(base)? as usize;
        let end = off.checked_add(8)?;
        if end > self.stack.len() {
            return None;
        }
        // Frame-side read of a possibly domain-keyed stack (panic
        // evidence, backtrace): enter the stack's scope for it.
        with_domain_stack_access(self.stack.domain(), || {
            let mut w = [0u8; 8];
            w.copy_from_slice(&self.stack[off..end]);
            Some(u64::from_ne_bytes(w))
        })
    }

    /// First clobbered canary word at the low end of the stack, as
    /// `(word_index, found_value)`, or `None` when the tripwire is
    /// intact. Split from `check_stack_canary` so the smoke test can
    /// exercise the detector without panicking.
    fn stack_canary_clobbered(&self) -> Option<(usize, u64)> {
        // Runs on the executor at neutral rights after every
        // switch-back; a domain stack's canary is behind its key.
        with_domain_stack_access(self.stack.domain(), || {
            for i in 0..STACK_CANARY_WORDS {
                let mut w = [0u8; 8];
                w.copy_from_slice(&self.stack[i * 8..(i + 1) * 8]);
                if u64::from_ne_bytes(w) != STACK_CANARY {
                    return Some((i, u64::from_ne_bytes(w)));
                }
            }
            None
        })
    }

    /// Deepest bytes of this task's stack ever written: stacks start zeroed
    /// (fresh mappings and recycled stacks alike), so the lowest non-zero word
    /// above the canary marks the high-water mark. Linux `stack_not_used`
    /// (`CONFIG_DEBUG_STACK_USAGE`) measures the same way. A stack whose canary
    /// is gone reports its full length.
    pub fn stack_high_water(&self) -> usize {
        if self.stack_canary_clobbered().is_some() {
            return self.stack.len();
        }
        let words = self.stack.len() / 8;
        with_domain_stack_access(self.stack.domain(), || {
            for i in STACK_CANARY_WORDS..words {
                let mut w = [0u8; 8];
                w.copy_from_slice(&self.stack[i * 8..(i + 1) * 8]);
                if u64::from_ne_bytes(w) != 0 {
                    return self.stack.len() - i * 8;
                }
            }
            0
        })
    }

    /// Bounds `[base, top)` of this task's kernel stack.
    pub fn stack_bounds(&self) -> (u64, u64) {
        (self.stack.base(), self.stack.top())
    }

    /// Re-write the low-end canary words (the overflow test's recovery: its
    /// deliberate overflow ran through them before reaching the guard).
    fn rearm_stack_canary(&mut self) {
        let domain = self.stack.domain();
        with_domain_stack_access(domain, || {
            for i in 0..STACK_CANARY_WORDS {
                self.stack[i * 8..(i + 1) * 8].copy_from_slice(&STACK_CANARY.to_ne_bytes());
            }
        });
    }

    /// Resume the task. Switches to its stack and lets it run
    /// until it yields or completes. Returns `Poll::Ready` on
    /// completion, `Poll::Pending` otherwise.
    ///
    /// `exec_ctx` is the executor's `KernelContext`. The task
    /// will switch back into it when yielding. The reference's
    /// lifetime covers the duration of this call.
    ///
    /// # Safety
    /// - The task may move only between completed calls: its dedicated stack
    ///   and saved context move with it, while this call rebinds `exec_ctx`,
    ///   TSS.rsp0, CR3, FS_BASE, and per-CPU publication before switch-in.
    /// - No concurrent `poll_to_yield` for the same task. The
    ///   AtomicPtr/AtomicBool make in-CPU re-entry detectable
    ///   in debug builds; the precondition is the caller's.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn poll_to_yield(
        &mut self,
        exec_ctx: &mut KernelContext,
        waker: &Waker,
    ) -> Poll<()> {
        #[cfg(feature = "native-ring")]
        if self.authority.is_none() {
            if let Some(owner) = crate::authority::clone_poll_owner() {
                self.domain_byte = owner.domain.clone();
                self.authority = Some(owner);
            }
        }

        // A completed task's saved `ctx` is a CONSUMED continuation — its
        // final switch-out already ran (`exit_current_stackful` additionally
        // poisons `ctx.rip`). Never switch into it: report Ready so the
        // caller drops the slot. This makes a poll of an already-completed
        // task (a stale wake racing the exit on another CPU) a clean no-op
        // instead of a resume of dead state.
        if self.completed.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        // Stash the executor's waker so the inner future's
        // `cx.waker().wake_by_ref()` (e.g. from `yield_now()`)
        // re-arms the correct slot — see `task_body_rust`.
        {
            let mut current = self.current_waker.lock();
            if !current
                .as_ref()
                .is_some_and(|installed| installed.will_wake(waker))
            {
                *current = Some(waker.clone());
            }
        }
        // Publish exec_ctx so the task can find it on yield.
        self.exec_ctx.store(exec_ctx as *mut _, Ordering::Release);
        // Record when this slice started — the trap-handler
        // preempt hook reads `tsc_started` to decide whether
        // we've used our slice.
        if let Some(control) = self.user_scheduling.as_ref() {
            let configured = control.slice.load(Ordering::Acquire);
            if !control.is_rt_or_dl() {
                // No custom `sched_setattr` slice: `sched/base_slice_ns`.
                let slice = if configured == 0 {
                    crate::boost::dispatched_slice(this_cpu())
                        .unwrap_or_else(crate::tunables::base_slice_cycles)
                } else {
                    configured
                };
                if self.slice_cycles.load(Ordering::Relaxed) != slice {
                    self.slice_cycles.store(slice, Ordering::Release);
                }
            }
        }
        stamp_slice_start(self, this_cpu());
        // CURRENT_STACKFUL_TASK is SET to the running task by task_body_rust
        // (at the top of each poll iter) and CLEARED by it before each yield.
        // The executor side must not *set* it to the task (that would let a
        // timer tick preempt an already-yielded task and overwrite its ctx).
        // But it MUST snapshot + restore the value that was live on entry:
        // `poll_to_yield` can run NESTED — a stackful task doing a synchronous
        // in-kernel wait ticks `sleep_pumps` → `scheduler_step_pump` →
        // `poll_one_round`, which polls another stackful task through this very
        // function. That inner task's `task_body_rust` clears CURRENT to null
        // on its yield; without restoring it, the OUTER task resumes its
        // sync-wait with CURRENT == null and every subsequent
        // `current_stackful_waker()` / `try_preempt` sees "no task running" —
        // so an own-stack blocking syscall (epoll_wait) can't register its
        // wake, breaks out of `own_stack_park`, and busy-re-executes forever
        // (observed: redis after startup wedged the single executor, starving
        // netserve). Restoring the snapshot after the switch-back is null for
        // the top-level executor (preserving the "null while the executor
        // runs" invariant) and the outer task for a nested poll.
        let saved_current = {
            let cpu = this_cpu();
            CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire)
        };
        if !saved_current.is_null() {
            // A nested scheduler pump is running on an outer stackful task's
            // kernel continuation. Save that task's live user FP/TLS state
            // before the inner task can install or consume its own registers.
            // SAFETY: `saved_current` is the synchronously executing outer
            // task on this CPU and remains pinned across the nested poll.
            user_fpu_save_task(this_cpu(), unsafe { &*saved_current });
            #[cfg(feature = "instruction-quantum")]
            // SAFETY: the pinned outer continuation remains live across the nested poll.
            instruction_switch(unsafe { &*saved_current }, false);
        }
        // SAFETY: ctx + exec_ctx both live for the duration of
        // this call; the task's stack was allocated by us and is
        // still alive; the trampoline_entry symbol is in this
        // crate's code segment.
        // Per-task-own-stack model: point TSS.rsp0 + SYSCALL gs:[8] at THIS
        // task's own kernel stack before switching in, so a trap/syscall from
        // the task lands on its own stack (and `try_preempt_user` can preempt
        // it with a clean kernel_switch). Restored to the per-CPU baseline on
        // switch-back. Harmless for kernel-only stackful tasks (they take no
        // CPL3 trap and a CPL0 trap doesn't reload rsp0).
        let own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        // Snapshot the rsp0 live on entry. For the top-level executor this is the
        // per-CPU baseline; for a NESTED poll (a running stackful task pumping
        // `poll_one_round` from a sync wait) it is the OUTER task's own stack
        // top. Restored verbatim on switch-back instead of `retarget(0)` — which
        // would force the baseline and leave the outer user task's later
        // syscalls landing on the executor stack, corrupting the saved switch
        // context (observed as a wild-`rip` #UD/#PF right after redis's first
        // epoll park, once the CURRENT_STACKFUL_TASK clobber above was fixed).
        let saved_rsp0 = if own_stack {
            crate::current_kernel_stack_top()
        } else {
            0
        };
        if own_stack {
            let top = ((self.stack.as_ptr() as u64) + self.stack.len() as u64) & !0xFu64;
            crate::retarget_kernel_stack(top);
            // Re-activate the task's user address space before switching in. A
            // task that yielded/was-preempted resumes via kernel_switch (NOT a
            // re-poll), so this is the only point that restores its CR3 — without
            // it the task would run under whatever AS the executor last used
            // (e.g. a different task polled in between), faulting on every
            // user-memory access. Skipped on the first poll (cr3==0): the poll
            // itself activates the AS and publishes it via set_current_user_cr3.
            let cr3 = self.user_cr3.load(Ordering::Acquire);
            if cr3 != 0 {
                // The outer scheduler normally activated this same address
                // space before polling the adapter. MOV CR3 remains
                // serialising even when the value is unchanged, so compare
                // the live root+PCID first. Bit 63 is a write-only NOFLUSH
                // hint and is therefore excluded from the identity test.
                let current: u64;
                // SAFETY: ring-0 CR3 read with no memory operand.
                unsafe {
                    core::arch::asm!(
                        "mov {v}, cr3",
                        v = out(reg) current,
                        options(nomem, nostack, preserves_flags),
                    );
                }
                if (current & !(1u64 << 63)) != (cr3 & !(1u64 << 63)) {
                    // SAFETY: `cr3` is a CR3 value snapshotted from a prior
                    // `address_space.activate()` of this task's live AS;
                    // reloading it restores that mapping (kernel half is
                    // global in every AS).
                    // Nonzero process tags exist only after the global PCIDE
                    // gate closes; avoid even a cached CR4 probe here.
                    let value = if cr3 & 0xFFF != 0 {
                        cr3 | (1u64 << 63)
                    } else {
                        cr3
                    };
                    // SAFETY: `cr3` was captured from this live task's prior
                    // activation; nonzero low bits imply the global PCIDE gate.
                    unsafe {
                        narf_arch::x86_64::cr::write_cr3(value);
                    }
                }
            }
            // Restore the task's user FS_BASE (TLS) MSR too — same resume-bypass
            // rationale as CR3 above. A multithreaded task resumes via
            // kernel_switch, NOT a re-poll, so without this it runs on whatever
            // FS_BASE the last freshly-polled task installed and its first user
            // TLS access (`fs:[0]`) faults. Skipped only until the task publishes
            // a value; zero itself is valid and must overwrite another task's
            // FS_BASE.
            // The user GS base likewise: unconditional, since zero is every
            // task's initial value and skipping it would hand this task the
            // previous task's GS.
            // The TLS slots and selectors go first (Linux `load_TLS` before
            // the segment loads): a selector load replaces the base the
            // writes here then set.
            load_user_segments(self);
            // SAFETY: CPL0 with the kernel GS live; this task's own value.
            unsafe {
                narf_arch::x86_64::user_mode::set_user_gs_base(
                    self.user_gs_base.load(Ordering::Relaxed),
                );
            }
            if self.user_tls_valid.load(Ordering::Acquire) {
                let fs_base = self.user_fs_base.load(Ordering::Relaxed);
                // SAFETY: `fs_base` is a canonical user vaddr published from this
                // task's poll-time `set_user_fs_base` (stage_tls / arch_prctl).
                unsafe {
                    narf_arch::x86_64::user_mode::set_user_fs_base(fs_base);
                }
            }
        }
        // Snapshot the shared per-CPU EXEC_CTX slot's CONTENTS. `poll_to_yield`
        // can run NESTED — a stackful task doing a synchronous in-kernel wait
        // ticks sleep_pumps → poll_one_round, which polls ANOTHER stackful task
        // (the virtio-net forwarder) through this same function. All nesting
        // levels share the single per-CPU `EXEC_CTX` slot (made persistent by
        // 902f31cf to dodge transient-stack-frame aliasing). The inner poll's
        // `kernel_switch` SAVE overwrites the slot with the INNER executor
        // continuation; when the inner task switches back, the slot still holds
        // a stale inner continuation, so when the OUTER task later parks it
        // switches to that dead frame → a wild-rip #GP/#UD (observed exactly at
        // redis's first epoll park, after it nest-polled the forwarder during
        // startup: the park read exec_ctx.rsp on redis's OWN stack instead of
        // the boot stack). Save the slot on entry and restore it on switch-back
        // so the shared slot behaves per-nesting-level. Cheap (~72-byte struct).
        // SAFETY: `exec_ctx` is a live `&mut KernelContext` (the per-CPU EXEC_CTX
        // slot) valid for this call; reading a `Copy`-layout POD struct from it
        // is sound and leaves the source intact.
        let prev_exec = unsafe { core::ptr::read(exec_ctx as *const KernelContext) };
        guard_switch_into("poll_to_yield:self.ctx", &self.ctx);
        let perf_task = crate::current_task_id().raw();
        user_perf_switch(perf_task, true, self);
        // SAFETY: Valid memory or trusted environment
        // The reported domain, the open shared-allocation windows and the
        // module whose code runs follow the task, the way the hardware
        // enforcement state already does inside `ctx`. Restored before the
        // switch and re-captured after, so a task preempted inside a scope or
        // a window does not leave the allocator answering with its domain for
        // whoever runs next.
        let dispatcher = self.running().put();
        let resume_irqs_masked = self.resume_irqs_masked.load(Ordering::Acquire);
        if resume_irqs_masked {
            debug_assert!(
                narf_arch::interrupts_enabled(),
                "masked trap continuation entered from an IRQ-masked executor"
            );
            // SAFETY: the task's saved continuation came from an interrupt
            // gate and therefore requires IRQs masked until it returns through
            // that gate. No task code runs between this mask and the switch.
            unsafe { narf_arch::disable_interrupts() };
        }
        let exec_cputime = cputime_switch_to(self);
        // SAFETY: both contexts and the task-owned stack remain live across
        // this switch; `exec_ctx` is this CPU's exclusive persistent slot.
        unsafe { kernel_switch(exec_ctx as *mut _, &self.ctx) };
        self.cputime_ctx.store(
            crate::cputime::context_restore(exec_cputime),
            Ordering::Relaxed,
        );
        let resumed_cpu = this_cpu();
        if MASKED_EXCEPTION_RETURN.inner[resumed_cpu].swap(false, Ordering::AcqRel) {
            // A task just parked from a masked trap. The trap continuation is
            // saved on its private stack, so the executor may service the IRQ
            // that will complete and wake its pending I/O.
            // SAFETY: top-level executors run with IRQs enabled; the per-CPU
            // return flag is published only after observing them masked in the
            // task that switched to this executor.
            unsafe { narf_arch::enable_interrupts() };
        }
        if resume_irqs_masked && !narf_arch::interrupts_enabled() {
            // The masked continuation did not re-park masked (it completed,
            // or yielded with IRQs enabled), so no MASKED_EXCEPTION_RETURN
            // was published for this return — and the switch above restored
            // the executor context this call saved AFTER masking for the
            // resume, so the executor would inherit the continuation's IRQ
            // mask and silently stop servicing IRQs on this CPU. The entry
            // contract is an IRQ-enabled executor (debug_asserted where this
            // call masks for the resume); restore it.
            // SAFETY: no task context is live on this CPU after the switch
            // back, and the executor continuation resumed here was entered
            // with IRQs enabled.
            unsafe { narf_arch::enable_interrupts() };
        }
        complete_direct_return(resumed_cpu);
        complete_direct_root_poll(resumed_cpu, self as *mut KernelTask);
        // Both a voluntary yield and an involuntary preemption resume here,
        // so one capture covers both: the CPU still holds the task's routing.
        // Restore the dispatcher's, not FRAME: a nested poll
        // from inside a scoped task's synchronous wait (sleep
        // pumps) must hand the outer task its domain back, and a
        // scoped executor/work item must not be un-scoped by
        // polling a stackful task. At the top level the dispatcher
        // reports FRAME.
        self.store_running(&dispatcher.put());
        // ── We are resumed here when the task yields back ──
        // Stack-overflow tripwire: catch a task whose kernel stack
        // grew past its bottom during the slice that just ended,
        // with attribution, before the scribbled heap is touched
        // further (see check_stack_canary).
        self.check_stack_canary();
        user_perf_switch(perf_task, false, self);
        // Restore the EXEC_CTX slot contents that were live before this poll, so
        // a nested poll leaves the OUTER task's saved continuation intact (see
        // the snapshot comment above).
        // SAFETY: `exec_ctx` is the same live `&mut KernelContext` written above;
        // writing back the snapshotted POD value is sound (no aliasing — we hold
        // the only reference on this single-CPU cooperative path).
        unsafe { core::ptr::write(exec_ctx as *mut KernelContext, prev_exec) };
        if own_stack {
            // Restore the rsp0 that was live on entry (baseline at top level, the
            // outer task's stack top when nested) — NOT an unconditional baseline.
            crate::retarget_kernel_stack(saved_rsp0);
        }
        // Restore the CURRENT_STACKFUL_TASK that was live before this poll. The
        // just-yielded task cleared it to null; for a nested poll this puts the
        // OUTER (still-running) task back so its sync-wait keeps a valid
        // identity (see the snapshot comment above). For the top-level executor
        // the saved value is null, so the invariant is preserved.
        {
            let cpu = this_cpu();
            CURRENT_STACKFUL_TASK.inner[cpu].store(saved_current, Ordering::Release);
            if !saved_current.is_null() {
                // Arm x86 deferred restore or eagerly restore AArch64 FPSIMD
                // before the outer kernel continuation resumes.
                // SAFETY: same pinned outer-task invariant as the save above.
                user_fpu_restore_task(cpu, unsafe { &*saved_current });
                // The inner switch-in loaded the inner task's TLS slots,
                // selectors and bases; the outer task returns to user mode
                // from here, so it needs its own back (saved on entry).
                #[cfg(target_arch = "x86_64")]
                // SAFETY: same pinned outer-task invariant as the save above.
                restore_user_segment_state(unsafe { &*saved_current });
                #[cfg(feature = "instruction-quantum")]
                // SAFETY: the same pinned outer continuation is resuming on this CPU.
                instruction_switch(unsafe { &*saved_current }, true);
            }
        }
        self.exec_ctx
            .store(core::ptr::null_mut(), Ordering::Release);
        // Publish whether this return was an involuntary preemption so the
        // executor can suppress its QSBR quiescent-state announcement (a
        // preemption is not a quiescent point — the suspended continuation may
        // hold raw RCU references). `try_preempt` set `preempted` before
        // switching out; consume it here so a later cooperative yield of the
        // same task isn't mis-reported as a preemption. See `PREEMPTED_RETURN`.
        let was_preempted = self.preempted.swap(false, Ordering::AcqRel);
        {
            let cpu = this_cpu();
            PREEMPTED_RETURN.inner[cpu].store(was_preempted, Ordering::Release);
        }
        if self.completed.load(Ordering::Acquire) {
            // A direct exit abandons `task_body_rust` while its Context still
            // borrows this value. Destroy it only after the task has switched
            // back here and can no longer access that abandoned continuation.
            self.drop_active_poll_waker();
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Resume the task on its dedicated AArch64 stack until it yields,
    /// completes, or is preempted back into `exec_ctx`.
    ///
    /// # Safety
    /// The task, its stack, and `exec_ctx` must remain live for the complete
    /// switch round trip, and the same task must not be polled concurrently.
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn poll_to_yield(
        &mut self,
        exec_ctx: &mut KernelContext,
        waker: &Waker,
    ) -> Poll<()> {
        #[cfg(feature = "native-ring")]
        if self.authority.is_none() {
            if let Some(owner) = crate::authority::clone_poll_owner() {
                self.domain_byte = owner.domain.clone();
                self.authority = Some(owner);
            }
        }

        if self.completed.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        {
            let mut current = self.current_waker.lock();
            if !current
                .as_ref()
                .is_some_and(|installed| installed.will_wake(waker))
            {
                *current = Some(waker.clone());
            }
        }
        self.exec_ctx.store(exec_ctx as *mut _, Ordering::Release);
        let cpu = this_cpu();
        // Unlike on x86_64, neither the base slice nor one set with
        // `sched_setattr` is enforced here yet, but only the default one. The
        // boost policy depends on its slices.
        if self
            .user_scheduling
            .as_ref()
            .is_some_and(|c| !c.is_rt_or_dl())
        {
            let slice = crate::boost::dispatched_slice(cpu).unwrap_or(DEFAULT_SLICE_CYCLES);
            if self.slice_cycles.load(Ordering::Relaxed) != slice {
                self.slice_cycles.store(slice, Ordering::Release);
            }
        }
        stamp_slice_start(self, cpu);
        let saved_current = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if !saved_current.is_null() {
            // SAFETY: `saved_current` is the synchronously executing outer
            // task on this CPU and remains pinned across the nested poll.
            user_fpu_save_task(cpu, unsafe { &*saved_current });
            #[cfg(feature = "instruction-quantum")]
            // SAFETY: the pinned outer continuation remains live across this nested poll.
            instruction_switch(unsafe { &*saved_current }, false);
        }
        if self.user_tls_valid.load(Ordering::Acquire) {
            let tls_base = self.user_fs_base.load(Ordering::Relaxed);
            // SAFETY: value was published after programming TPIDR_EL0 for this
            // task and points into its active address space. The scheduler has
            // already activated that address space before polling the adapter.
            unsafe { narf_arch::aarch64::set_user_tls_base(tls_base) };
        }
        // SAFETY: this CPU exclusively owns the persistent executor slot for
        // this call; the POD copy preserves a nested pump's outer continuation.
        let previous = unsafe { core::ptr::read(exec_ctx as *const KernelContext) };
        guard_switch_into("poll_to_yield:self.ctx", &self.ctx);
        let perf_task = crate::current_task_id().raw();
        user_perf_switch(perf_task, true, self);
        // SAFETY: both contexts and the task-owned stack remain live.
        // The reported domain, the open shared-allocation windows and the
        // module whose code runs follow the task, the way the hardware
        // enforcement state already does inside `ctx`. Restored before the
        // switch and re-captured after, so a task preempted inside a scope or
        // a window does not leave the allocator answering with its domain for
        // whoever runs next.
        let dispatcher = self.running().put();
        // SAFETY: both contexts and the task-owned stack remain live, and this
        // CPU exclusively owns the executor context for the switch round trip.
        let resume_irqs_masked = self.resume_irqs_masked.load(Ordering::Acquire);
        if resume_irqs_masked {
            debug_assert!(
                narf_arch::interrupts_enabled(),
                "masked exception continuation entered from an IRQ-masked executor"
            );
            // SAFETY: mirrors the x86 interrupt-gate continuation contract.
            unsafe { narf_arch::disable_interrupts() };
        }
        let exec_cputime = cputime_switch_to(self);
        // SAFETY: both contexts and the task-owned stack remain live, and this
        // CPU exclusively owns the executor context for the switch round trip.
        unsafe { kernel_switch(exec_ctx as *mut _, &self.ctx) };
        self.cputime_ctx.store(
            crate::cputime::context_restore(exec_cputime),
            Ordering::Relaxed,
        );
        let resumed_cpu = this_cpu();
        if MASKED_EXCEPTION_RETURN.inner[resumed_cpu].swap(false, Ordering::AcqRel) {
            // SAFETY: the masked exception continuation is suspended on its
            // private stack; the executor must accept the completion IRQ.
            unsafe { narf_arch::enable_interrupts() };
        }
        if resume_irqs_masked && !narf_arch::interrupts_enabled() {
            // The masked continuation did not re-park masked (it completed,
            // or yielded with IRQs enabled), so no MASKED_EXCEPTION_RETURN
            // was published for this return — and the switch above restored
            // the executor context this call saved AFTER masking for the
            // resume (kernel_switch carries DAIF with the context), so the
            // executor would inherit the continuation's IRQ mask and
            // silently stop servicing IRQs on this CPU. The entry contract
            // is an IRQ-enabled executor (debug_asserted where this call
            // masks for the resume); restore it.
            // SAFETY: no task context is live on this CPU after the switch
            // back, and the executor continuation resumed here was entered
            // with IRQs enabled.
            unsafe { narf_arch::enable_interrupts() };
        }
        complete_direct_return(resumed_cpu);
        complete_direct_root_poll(resumed_cpu, self as *mut KernelTask);
        // Both a voluntary yield and an involuntary preemption resume here,
        // so one capture covers both: the CPU still holds the task's routing.
        // Restore the dispatcher's, not FRAME: a nested poll
        // from inside a scoped task's synchronous wait (sleep
        // pumps) must hand the outer task its domain back, and a
        // scoped executor/work item must not be un-scoped by
        // polling a stackful task. At the top level the dispatcher
        // reports FRAME.
        self.store_running(&dispatcher.put());
        self.check_stack_canary();
        user_perf_switch(perf_task, false, self);
        // SAFETY: same exclusive per-CPU slot as above.
        unsafe { core::ptr::write(exec_ctx as *mut KernelContext, previous) };
        CURRENT_STACKFUL_TASK.inner[resumed_cpu].store(saved_current, Ordering::Release);
        if !saved_current.is_null() {
            // SAFETY: same pinned outer-task invariant as the save above.
            user_fpu_restore_task(resumed_cpu, unsafe { &*saved_current });
            #[cfg(feature = "instruction-quantum")]
            // SAFETY: the same pinned outer continuation is resuming on this CPU.
            instruction_switch(unsafe { &*saved_current }, true);
        }
        self.exec_ctx
            .store(core::ptr::null_mut(), Ordering::Release);
        PREEMPTED_RETURN.inner[cpu].store(
            self.preempted.swap(false, Ordering::AcqRel),
            Ordering::Release,
        );
        if self.completed.load(Ordering::Acquire) {
            self.drop_active_poll_waker();
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Mark this task as non-preemptible. The trap-handler hook
    /// will skip it regardless of slice expiry. Use for drivers
    /// that hold hardware locks across an `.await`-free region.
    pub fn set_no_preempt(&self, v: bool) {
        self.no_preempt.store(v, Ordering::Release);
    }

    /// What the CPU has to know of the task while it runs. Read before a
    /// switch to it.
    fn running(&self) -> Running {
        Running {
            routing: narf_arch::AllocRouting::new(
                self.domain_byte.load(Ordering::Relaxed),
                self.alloc_windows.load(Ordering::Relaxed),
            ),
            module: narf_arch::ModuleContext {
                callback: self.module_callback.load(Ordering::Relaxed),
                init: self.module_init.load(Ordering::Relaxed),
            },
        }
    }

    /// Keep `running` for the task's next run. Called on the CPU that it
    /// leaves.
    fn store_running(&self, running: &Running) {
        self.domain_byte
            .store(running.routing.domain(), Ordering::Relaxed);
        self.alloc_windows
            .store(running.routing.windows(), Ordering::Relaxed);
        self.module_callback
            .store(running.module.callback, Ordering::Relaxed);
        self.module_init
            .store(running.module.init, Ordering::Relaxed);
    }

    /// Set the domain this task reports (`current_domain()`) while it
    /// runs. Spawn-time only in practice: `StackfulOptions::domain`
    /// stamps it at construction (`spawn_user` → `USERSPACE_K`);
    /// after that the byte is owned by the switch save/restore and
    /// by domain-scope entry/exit. Only ever set before the task's
    /// first poll — changing it under a running task would desync
    /// the byte from the task's shared caller-authority state.
    pub fn set_active_domain(&self, domain: narf_lib::id::DomainId) {
        self.domain_byte.store(domain.raw(), Ordering::Release);
    }

    /// Declare the domain whose hardware scope each poll runs in
    /// (`StackfulOptions::declared_domain`). Spawn-time only:
    /// `task_body_rust` reads it at the top of every poll, and
    /// changing it under a parked continuation would desync the
    /// scope guard live on the task stack from the declaration.
    pub fn set_declared_domain(&mut self, domain: Option<narf_lib::id::DomainId>) {
        self.declared_domain = domain;
    }

    /// Enable or disable own-stack CPL3 timer preemption independently of
    /// arbitrary CPL0 kernel preemption.
    pub fn set_user_preempt(&self, v: bool) {
        self.user_preempt.store(v, Ordering::Release);
    }

    /// Set the per-task TSC time slice. Default is
    /// `DEFAULT_SLICE_CYCLES`. Larger slices reduce preemption
    /// overhead at the cost of latency.
    pub fn set_slice_cycles(&self, cycles: u64) {
        self.slice_cycles.store(cycles, Ordering::Release);
    }

    /// Set the retired-instruction allowance independently of the time ceiling.
    #[cfg(feature = "instruction-quantum")]
    pub fn set_instruction_limit(&self, limit: u64) {
        self.instruction_limit.store(limit, Ordering::Release);
    }

    /// Build a no-op `Waker` for tasks that don't have a real
    /// cross-task wake mechanism yet. Phase 1b doesn't need
    /// wakers (the executor re-polls every round); phase 2 will
    /// integrate with the existing `Slot::awake` flag.
    fn no_op_waker() -> Waker {
        use core::task::{RawWaker, RawWakerVTable};
        const VTABLE: RawWakerVTable = RawWakerVTable::new(
            |_| RawWaker::new(core::ptr::null(), &VTABLE),
            |_| {},
            |_| {},
            |_| {},
        );
        // SAFETY: VTABLE is 'static; the data ptr is null but
        // never dereferenced by the no-op callbacks.
        // SAFETY: Valid memory or trusted environment
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }
}

impl KernelTask {
    fn bind_wake_cell(&self, cell: crate::WakeRef) {
        let me = self as *const KernelTask as *mut KernelTask;
        let cell_ptr = cell.as_ptr().cast_mut();
        cell.stackful.store(me, Ordering::Release);
        *self.wake_cell.lock() = Some(cell);
        self.wake_cell_ptr.store(cell_ptr, Ordering::Release);
    }

    /// Authorise `Drop` to recycle this task's stack into the per-CPU stack
    /// cache. Only the RCU reclaim path (`StackfulAdapter::drop`) calls this,
    /// after which the grace period guarantees the stack is unreferenced.
    fn mark_stack_recyclable(&self) {
        self.recyclable_stack.store(true, Ordering::Release);
    }

    fn unbind_wake_cell(&self) {
        let me = self as *const KernelTask as *mut KernelTask;
        self.wake_cell_ptr
            .store(core::ptr::null_mut(), Ordering::Release);
        if let Some(cell) = self.wake_cell.lock().as_ref() {
            let _ = cell.stackful.compare_exchange(
                me,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            cell.direct_claimed.store(false, Ordering::Release);
        }
    }

    /// Move the waker for one active inner-future poll into task-owned storage.
    ///
    /// The returned pointer remains valid until that poll returns normally or
    /// commits to [`exit_current_stackful`]. A task can have only one active
    /// poll, including while its continuation is involuntarily preempted.
    fn install_active_poll_waker(&self, waker: Waker) -> *const Waker {
        assert!(
            !self.active_poll_waker_live.load(Ordering::Acquire),
            "stackful task entered a second inner poll while its first poll waker was live"
        );
        // SAFETY: one-CPU-at-a-time task execution makes this the sole writer,
        // and the false live flag proves no initialized value needs dropping.
        let slot = unsafe { &mut *self.active_poll_waker.get() };
        let installed = slot.write(waker) as *mut Waker as *const Waker;
        self.active_poll_waker_live.store(true, Ordering::Release);
        installed
    }

    /// Destroy the active poll's owning waker, if any, exactly once.
    fn drop_active_poll_waker(&self) {
        if self.active_poll_waker_live.swap(false, Ordering::AcqRel) {
            // SAFETY: the release-published live state follows initialization,
            // and swap(false) gives this path sole ownership of the value.
            unsafe { core::ptr::drop_in_place((*self.active_poll_waker.get()).as_mut_ptr()) };
        }
    }

    /// Clear every per-CPU `CURRENT_STACKFUL_TASK` slot that still names
    /// this task, so no CPU can newly load a pointer to it (and none can
    /// try to preempt a task that is done executing). `StackfulAdapter`'s
    /// reclaim path calls this SYNCHRONOUSLY before handing the box to RCU
    /// for deferred free; `Drop` calls it again as a backstop. O(MAX_CPUS).
    fn clear_current_slots(&self) {
        let me = self as *const KernelTask as *mut KernelTask;
        for slot in CURRENT_STACKFUL_TASK.inner.iter() {
            // Only clear a slot that names THIS task; leave others.
            let _ = slot.compare_exchange(
                me,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }
}

/// What a task whose stack overflowed still has to say for itself, for the
/// overflow panic — reporting only, read from the task's own stack:
///
/// * where it last switched out (saved `rip`/`rsp`/`rbp`), and the chain of
///   return addresses from that `rbp`, followed only while each frame lies
///   inside the stack (meaningful where frame pointers are kept);
/// * the words just above the canary: the deepest frames the overflow left
///   behind are still there after the task unwound. Symbolise both against
///   `nm -n` of the kernel image.
struct OverflowEvidence<'a> {
    task: &'a KernelTask,
}

impl core::fmt::Display for OverflowEvidence<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let task = self.task;
        let ctx = &task.ctx;
        #[cfg(target_arch = "x86_64")]
        let (rip, rsp, rbp) = (ctx.rip, ctx.rsp, ctx.rbp);
        #[cfg(not(target_arch = "x86_64"))]
        let (rip, rsp, rbp) = (0u64, 0u64, 0u64);
        let _ = ctx;
        write!(f, "saved rip={rip:#x} rsp={rsp:#x} rbp={rbp:#x}; frames:")?;
        let mut frame = rbp;
        for _ in 0..16 {
            let (Some(next), Some(ret)) = (task.stack_word(frame), task.stack_word(frame + 8))
            else {
                break;
            };
            write!(f, " {ret:#x}")?;
            if next <= frame {
                break;
            }
            frame = next;
        }
        let deepest = task.stack.as_ptr() as u64 + (STACK_CANARY_WORDS as u64) * 8;
        write!(f, "; words above the canary:")?;
        for i in 0..32u64 {
            match task.stack_word(deepest + i * 8) {
                Some(word) => write!(f, " {word:#x}")?,
                None => break,
            }
        }
        Ok(())
    }
}

/// A wait-queue entry a stackful task links from its own kernel stack while
/// it parks (Linux's on-stack `wait_queue_entry`), described so the
/// scheduler can unlink it if the task never resumes.
///
/// A Linux task always resumes to `finish_wait` before its stack goes. A
/// NARF stackful task need not: a budget `Kill` or a revoked budget cap drops
/// the slot, and the stack is retired without its frames unwinding. Without
/// this record a queue would keep a pointer into that retired stack.
#[derive(Debug)]
pub struct StackWait {
    data: *const (),
    detach: unsafe fn(*const ()),
}

impl StackWait {
    /// # Safety
    /// `detach(data)` must unlink the entry `data` names from every queue,
    /// so that afterwards no queue holds a pointer into this stack. It may
    /// run on any CPU, once, after the owning task has stopped running and
    /// while its stack is still mapped, and must not block on the task.
    pub const unsafe fn new(data: *const (), detach: unsafe fn(*const ())) -> Self {
        Self { data, detach }
    }
}

/// While alive, the current stackful task's linked on-stack wait is the
/// [`StackWait`] it was made from; dropping it clears the record.
#[derive(Debug)]
pub struct StackWaitRecord<'a> {
    task: *const KernelTask,
    _wait: PhantomData<&'a StackWait>,
}

impl Drop for StackWaitRecord<'_> {
    fn drop(&mut self) {
        // SAFETY: the record was made on, and is dropped on, this running
        // task, which is therefore alive.
        unsafe {
            (*self.task)
                .stack_wait
                .store(core::ptr::null_mut(), Ordering::Release)
        };
    }
}

/// Record `wait`, which lives on the current stackful task's own stack, as
/// that task's linked on-stack wait until the returned record drops. `None`
/// (nothing recorded) outside a stackful task. A task has one at a time.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn record_stack_wait(wait: Pin<&StackWait>) -> Option<StackWaitRecord<'_>> {
    let task = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if task.is_null() {
        return None;
    }
    let raw = core::ptr::from_ref(wait.get_ref()).cast_mut();
    // SAFETY: `task` is this CPU's in-flight task, so it is alive.
    let previous = unsafe { (*task).stack_wait.swap(raw, Ordering::AcqRel) };
    debug_assert!(previous.is_null(), "nested on-stack waits");
    Some(StackWaitRecord {
        task,
        _wait: PhantomData,
    })
}

/// Whether the current stackful task has a wait recorded ([`record_stack_wait`]), and so
/// cannot begin another in the middle of that.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn waits_on_its_stack() -> bool {
    narf_lib::sync::without_interrupts(|| {
        current_part(|task| &task.stack_wait).is_some_and(|wait| {
            // SAFETY: a part of the task that runs here.
            !unsafe { wait.as_ref() }.load(Ordering::Acquire).is_null()
        })
    })
}

/// No stackful executor: nothing parks on its own stack.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn waits_on_its_stack() -> bool {
    false
}

/// No stackful executor: nothing parks on its own stack.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn record_stack_wait(_wait: Pin<&StackWait>) -> Option<StackWaitRecord<'_>> {
    None
}

impl KernelTask {
    /// Unlink what is still linked from this task's stack: a wait entry, and
    /// the callbacks it was in. Runs only once the task has stopped running
    /// for good, before the stack goes.
    fn detach_from_stack(&self) {
        self.callback_runs.abandon();
        let wait = self
            .stack_wait
            .swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !wait.is_null() {
            // SAFETY: a recorded `StackWait` lives on this task's stack,
            // which is still mapped; its contract allows exactly this call.
            unsafe { ((*wait).detach)((*wait).data) };
        }
    }
}

impl Drop for KernelTask {
    /// Backstop: guarantee no per-CPU `CURRENT_STACKFUL_TASK` slot outlives
    /// this task pointing at it. The reclaim path (`StackfulAdapter::drop`)
    /// clears the slots synchronously and defers the memory free through
    /// RCU, so by the time this runs the slots are already clear; re-clear
    /// here in case a `KernelTask` is ever freed by some other path.
    fn drop(&mut self) {
        self.detach_from_stack();
        self.unbind_wake_cell();
        self.drop_active_poll_waker();
        self.clear_current_slots();
        // Recycle the stack (mapping and guards included) to the per-CPU cache
        // instead of unmapping it and freeing its frames — ONLY when this drop is the
        // RCU-confirmed-dead reclaim (`recyclable_stack` set by
        // `StackfulAdapter::drop`), the sole point the stack is provably
        // unreferenced by any CPU. Any other free path (the backstop for a
        // task freed without going through RCU) leaves the flag clear, so the
        // stack drops here and frees to the buddy — never handed back out while
        // a stale `rsp` might still point into it. `mem::take` leaves an empty,
        // non-allocating placeholder so the field's own drop is a no-op.
        let used = self.stack_high_water();
        note_released_stack_depth(&self.stack, used);
        let stack = core::mem::take(&mut self.stack);
        if self.recyclable_stack.load(Ordering::Acquire) {
            recycle_kernel_stack(stack, used);
        }
        // else: `stack` unmaps and frees its frames as it drops here.
    }
}

// ── Task entry trampoline + Rust-side body ─────────────────────────
//
// `trampoline_entry` is the address `KernelContext::fresh` sets
// as `rip`. On the first `kernel_switch` into the task, the asm
// `jmp rcx` lands here with `r15 = task pointer` (the smuggled
// arg). We move it to `rdi` and call into Rust.
//
// SAFETY: this entry runs WITHOUT a return address on the stack
// — the rsp the asm restored points at the freshly-allocated
// stack's top. There's nowhere to return to, so the body must
// never return. `unreachable_unchecked` would also work; we
// halt-spin defensively if Rust's panic-on-return-from-! is
// ever bypassed.

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn trampoline_entry() -> ! {
    use core::arch::naked_asm;
    naked_asm!(
        // r15 = task ptr (smuggled by KernelContext::fresh).
        // Move to rdi for the SysV calling convention.
        "mov rdi, r15",
        // Re-establish 16-byte alignment for the ABI. The CPU is
        // currently at "16-aligned rsp" (no return PC has been
        // pushed). A `call` here would push 8 bytes, landing
        // body at "8-byte rsp pre-prologue", which is fine.
        "call {body}",
        // Body should never return — if it does, halt.
        "ud2",
        body = sym task_body_rust,
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn trampoline_entry() -> ! {
    use core::arch::naked_asm;
    naked_asm!(
        "mov x0, x19",
        "bl {body}",
        "brk #0",
        body = sym task_body_rust,
    );
}

/// The body of every stackful kernel task. Polls the future,
/// yields back to the executor when it returns Pending, marks
/// `completed = true` when it returns Ready then yields one
/// last time (so the executor can drop the task).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
extern "C" fn task_body_rust(task: *mut KernelTask) -> ! {
    // SAFETY: `task` was set by `KernelTask::new` from a `Box::leak`-
    // equivalent (we own the box via `Box<KernelTask>`; the executor
    // holds it during the switch + we get a &mut here as the only
    // active reference on this stack).
    // SAFETY: Valid memory or trusted environment
    let task = unsafe { &mut *task };
    let task_ptr: *mut KernelTask = task as *mut _;

    loop {
        // Take ownership of CURRENT_STACKFUL_TASK on whatever
        // CPU we're on. This is the ONLY place CURRENT gets
        // set — by the task itself, while it's actually
        // executing — so try_preempt's view of "who's running"
        // is precise: between the .store(self) below and the
        // .store(null) before kernel_switch, the task is on
        // this CPU and preemptable. Outside that window
        // CURRENT[cpu] is null and try_preempt no-ops.
        //
        // `set_cpu` is captured here for the matching clear at the bottom
        // of this iteration. A task can be preempted and resumed on a
        // different CPU (work-stealing) mid-iteration, so by clear time
        // EITHER this slot OR the current CPU's slot may name us; the
        // loop-bottom clear compare_exchanges BOTH so no slot outlives
        // this iteration naming the task, and no other task's arming is
        // ever nulled by mistake.
        let set_cpu = this_cpu();
        CURRENT_STACKFUL_TASK.inner[set_cpu].store(task_ptr, Ordering::Release);

        let waker = {
            let waker_guard = task.current_waker.lock();
            match waker_guard.as_ref() {
                Some(w) => w.clone(),
                None => KernelTask::no_op_waker(),
            }
        };
        let waker = task.install_active_poll_waker(waker);
        // Declared-domain scope for this poll, entered and dropped
        // on the task's own stack. It holds no preemption pin, so
        // the future may park, yield synchronously, sleep or be
        // preempted inside it: rights/byte/TCO are task context
        // and travel through kernel_switch (see
        // domain_scope::StackfulDomainScope). Dropped here, before
        // the yield back, so the executor never inherits it.
        let result = {
            let _declared_scope = task
                .declared_domain
                .map(crate::domain_scope::StackfulDomainScope::enter_declared);
            let _windows = task.declared_windows.resume();
            // SAFETY: `install_active_poll_waker` initialized this stable,
            // task-owned slot. This lexical scope ends the `Context` borrow
            // before the normal-return destroy below.
            let mut cx = Context::from_waker(unsafe { &*waker });
            task.future.poll(&mut cx)
        };
        task.drop_active_poll_waker();
        match result {
            Poll::Ready(()) => {
                task.completed.store(true, Ordering::Release);
                // Fall through and yield one last time — the
                // executor checks `completed` after we yield and
                // drops the slot.
            }
            Poll::Pending => {}
        }
        // Clear CURRENT_STACKFUL_TASK before yielding so a
        // timer tick landing between this clear and the
        // kernel_switch below (or while we're switched out)
        // doesn't preempt a task that's no longer executing.
        // Both the slot this iteration armed (`set_cpu`) and the slot of
        // the CPU we now run on can name us: a mid-iteration preempt +
        // work-steal migrates the task, and the preempt-resume republishes
        // it on the destination CPU. Clear whichever still names us — and
        // ONLY if it names us (compare_exchange): an unconditional store
        // to `set_cpu`'s slot after a migration would null a DIFFERENT
        // task's arming on the origin CPU, hiding that task from
        // preemption and from every `current_stackful_*` lookup.
        // While a slot names us the timer may still move us, and the clear
        // would miss the CPU we end up on: stay here until it is done.
        let stay = preempt_disable();
        let _ = CURRENT_STACKFUL_TASK.inner[set_cpu].compare_exchange(
            task_ptr,
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        let clear_cpu = this_cpu();
        if clear_cpu != set_cpu {
            let _ = CURRENT_STACKFUL_TASK.inner[clear_cpu].compare_exchange(
                task_ptr,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        drop(stay);
        // Yield back to the executor. We pull the exec_ctx pointer
        // out atomically — the executor populated it just before
        // switching us in.
        let exec_ctx = task.exec_ctx.load(Ordering::Acquire);
        if exec_ctx.is_null() {
            // Shouldn't happen — the executor is required to set
            // exec_ctx before switching in. Halt-spin defensively.
            loop {
                core::hint::spin_loop();
            }
        }
        stamp_depart(task);
        // SAFETY: exec_ctx outlives this call (executor's stack
        // is alive in its `poll_to_yield`).
        // SAFETY: exec_ctx non-null (checked above).
        guard_switch_into("try_preempt:exec_ctx", unsafe { &*exec_ctx });
        if direct_handoff_active(this_cpu()) {
            let cpu = this_cpu();
            narf_lib::sync::without_interrupts(|| {
                // SAFETY: task_ptr is the live direct target.
                unsafe { finish_direct_handoff(cpu, task_ptr, false) };
                // SAFETY: task + root executor contexts remain live.
                unsafe { kernel_switch(&mut task.ctx, exec_ctx) };
            });
        } else {
            // SAFETY: Valid memory or trusted environment
            unsafe { kernel_switch(&mut task.ctx, exec_ctx) };
        }
        // ── We resume here when the executor switches us back ──
        if task.completed.load(Ordering::Acquire) {
            // Defensive: the executor should have dropped us
            // after `completed` was observed; if not, spin
            // rather than re-poll a completed future (UB per
            // the Future contract).
            loop {
                core::hint::spin_loop();
            }
        }
    }
}

// ── Trap-handler hook ─────────────────────────────────────────────
//
// Called from `narf_frame::x86_64::trap::rust_trap_handler` at the
// top of vector-32 (LAPIC timer) dispatch. If a stackful task is
// currently running on this CPU AND its slice has expired AND
// preemption isn't opt-ed out AND the trap source is CPL=0, save
// the full trap frame into the task and rewrite `frame.rip` to
// point at `preempt_yield_stub`. The existing trap-exit IRET
// then lands on the stub instead of the original task code.
//
// Returns `true` iff the frame was rewritten (caller can short-
// circuit any further work after that).

/// Selector + DPL test: CPL=0 means the kernel was interrupted
/// while running, which is the only case we preempt. CPL=3 means
/// a user task was running — user preemption goes through the
/// existing user_task::poll machinery, not this hook.
#[inline]
const fn cpl_zero(cs: u64) -> bool {
    (cs & 3) == 0
}

/// Decide whether a timer tick that cannot preempt a user task's kernel-mode
/// continuation should leave a sticky reschedule request for syscall exit.
/// `tick_required` carries the core slice/budget decision; `fair_sibling`
/// carries the earlier fair-quantum starvation bound.
#[inline]
fn deferred_user_resched_decision(
    started: u64,
    slice: u64,
    elapsed: u64,
    tick_required: bool,
    fair_sibling: bool,
) -> bool {
    started != 0 && (tick_required || (elapsed >= slice / FAIR_QUANTUM_DIV && fair_sibling))
}

/// Pure deferred wake-preemption deadline check: due only when the
/// feature is on and the deadline has been reached. `at == 0` is no
/// deadline (a real deadline is a dispatch start plus a positive
/// elapsed bound, so it is never zero in practice).
fn wake_preempt_due_at(at: u64, now: u64, enabled: bool) -> bool {
    enabled && at != 0 && now >= at
}

/// Consume `task`'s deferred wake-preemption deadline if the tick has
/// reached it. The deadline was armed by `finish_user_return` from an
/// `After(elapsed)` policy decision; without this tick check a task
/// that then runs pure userspace (no syscall/trap return to recheck
/// it) would keep the CPU until slice expiry, long past the protected
/// slice the decision named. Consuming publishes a reschedule request
/// through the caller's normal tick path — the executor pick remains
/// authoritative over who runs next. With WAKEUP_PREEMPTION off the
/// deadline is dropped, never fired.
fn consume_wake_preempt_due(task: &KernelTask, now: u64) -> bool {
    let at = task.wake_preempt_at.load(Ordering::Acquire);
    if at == 0 {
        return false;
    }
    if !crate::wake_preempt_enabled() {
        task.wake_preempt_at.store(0, Ordering::Release);
        return false;
    }
    if wake_preempt_due_at(at, now, true) {
        task.wake_preempt_at.store(0, Ordering::Release);
        return true;
    }
    false
}

/// The tick found that `task` has used up its slice and that nothing else can
/// run here, so it stays on the CPU without a new dispatch. Let the CPU's
/// virtual-time floor follow it ([`crate::advance_lone_vfloor`]).
///
/// The time counted is at most what the executor charges when the task leaves:
/// that count starts earlier, before the poll, and leaves out the same
/// interrupts. A direct root's `tsc_started` already excludes its targets.
#[inline]
fn note_lone_run(task: &KernelTask, cpu: usize, current: u64, now: u64) {
    let started = task.tsc_started.load(Ordering::Acquire);
    if started == 0 {
        return;
    }
    let interrupts = crate::accounting::interrupt_cycles(cpu)
        .saturating_add(crate::accounting::interrupt_in_progress_cycles(cpu, now))
        .saturating_sub(task.slice_irq_start.load(Ordering::Acquire));
    crate::advance_lone_vfloor(
        current,
        now.saturating_sub(started).saturating_sub(interrupts),
    );
}

/// Reuse NARF's bounded user-tick path (github.com/hodgesds/narf,
/// scheduler/src/lib.rs at 6d7d1c5d63). It excludes nested executor rounds
/// and live readers, and hands callbacks to the worker without running them.
#[inline]
fn report_deferred_user_tick(cpu: usize) {
    let due = &RCU_USER_RETURN_DUE.inner[cpu];
    if due.load(Ordering::Relaxed) {
        due.store(false, Ordering::Relaxed);
        crate::rcu_user_tick();
    }
}

/// An IRQ interrupted a user task in CPL0/EL1. A timer tick requests a
/// CPU-local RCU report independently of the task's Linux-style
/// `TIF_NEED_RESCHED`. A realtime interrupt on arm64 can also request a switch.
#[inline]
fn defer_user_work_from_irq(task: &KernelTask, now: u64, tick: bool) {
    if !task.user_preempt.load(Ordering::Acquire) {
        return;
    }
    if tick {
        RCU_USER_RETURN_DUE.inner[this_cpu()].store(true, Ordering::Relaxed);
    }
    if task.need_resched.load(Ordering::Acquire) {
        return;
    }
    let started = task.tsc_started.load(Ordering::Acquire);
    if started == 0 {
        return;
    }
    let slice = task.slice_cycles.load(Ordering::Acquire);
    let elapsed = now.saturating_sub(started);
    let current = crate::current_task_id().raw();
    let slice_expired = slice_expired_unit_aware(task, elapsed, slice);
    // A remote wake or policy request is authoritative even when this tick
    // interrupted a syscall. Honor it at the same safe exit as slice expiry,
    // instead of waiting for a later user-mode tick or the fair-share floor.
    let requested = crate::need_resched_pending(this_cpu())
        || rt_reconsider(task, this_cpu())
        || consume_wake_preempt_due(task, now);
    let tick_required = crate::tick_preemption_required(current, now, slice_expired || requested);
    if slice_expired && !tick_required {
        note_lone_run(task, this_cpu(), current, now);
    }
    // `tick_preemption_required` already probes runnable work for an expired
    // ordinary slice. Probe separately only for the earlier fair quantum.
    let fair_sibling = !task
        .user_scheduling
        .as_ref()
        .is_some_and(|c| c.is_rt_or_dl())
        && !tick_required
        && !slice_expired
        && elapsed >= slice / FAIR_QUANTUM_DIV
        && crate::has_other_runnable_work(current);
    if deferred_user_resched_decision(started, slice, elapsed, tick_required, fair_sibling) {
        task.need_resched.store(true, Ordering::Release);
        crate::clear_need_resched(this_cpu());
    }
}

/// RT has no fair-share quantum, but deferred completions, policy updates and
/// expired sleepers must still reach the executor. FIFO retains its order.
fn rt_reconsider(task: &KernelTask, cpu: usize) -> bool {
    crate::user_policy::request_pending(cpu)
        || (task
            .user_scheduling
            .as_ref()
            .is_some_and(|c| c.is_rt_or_dl())
            && crate::has_other_runnable_work(crate::current_task_id().raw()))
}

/// IRQ-tail RT reschedule request. CPL0 callers only publish the safe
/// syscall-exit hint; CPL3 callers may switch after EOI and IRQ accounting.
pub fn realtime_irq_pending() -> bool {
    let cpu = this_cpu();
    let ptr = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if ptr.is_null() {
        return false;
    }
    // SAFETY: current in-flight poll pins this task on this CPU.
    let task = unsafe { &*ptr };
    // Class summaries retain bits after a thread blocks/exits. Only actual
    // RT requests may turn an ordinary device IRQ into early preemption.
    let pending = rt_reconsider(task, cpu);
    if pending && task.user_preempt.load(Ordering::Acquire) {
        task.need_resched.store(true, Ordering::Release);
    }
    pending
}

/// Continuous RT CPU service, including the currently running dispatch.
pub fn current_realtime_runtime_ns() -> u64 {
    let cpu = this_cpu();
    let ptr = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: the in-flight poll on this CPU pins its KernelTask.
    let task = unsafe { &*ptr };
    let Some(control) = task.user_scheduling.as_ref().filter(|c| c.is_rt_or_dl()) else {
        return 0;
    };
    let elapsed = narf_time::now_cycles().saturating_sub(task.tsc_started.load(Ordering::Acquire));
    let irq = crate::accounting::interrupt_cycles(cpu)
        .saturating_sub(task.slice_irq_start.load(Ordering::Acquire));
    narf_time::cycles_to_ns(
        control
            .continuous_cycles
            .load(Ordering::Relaxed)
            .saturating_add(elapsed.saturating_sub(irq)),
    )
}

/// Inspect a trap frame at LAPIC timer entry; if a stackful task
/// is currently CPU-bound and has used its slice, yield to the
/// executor right here from inside the trap handler.
///
/// Design (replaces the earlier IRET-rewrite stub approach):
///
/// 1. The task is mid-execution when the timer fires.
/// 2. CPU pushes a trap frame onto the task's own kernel stack.
/// 3. common_trap pushes GPRs + calls rust_trap_handler.
/// 4. rust_trap_handler calls `try_preempt` (this fn).
/// 5. We arm the executor's slot waker (so the slot gets re-
///    polled), then call `kernel_switch(&mut task.ctx, exec_ctx)`.
///    The save half stores trap_handler's current state into
///    task.ctx — INCLUDING the IF=0 state (long-mode interrupt
///    gate cleared IF on trap entry).
/// 6. Control transfers to the executor's continuation. The
///    executor runs other tasks (init, shell, peer pumps).
/// 7. Eventually the executor (or any caller) does
///    `kernel_switch(?, &task.ctx)` to come back. The load half
///    restores trap_handler's rsp/rip/IF=0 state — we resume
///    right here, inside `try_preempt`, with IF=0.
/// 8. We return to trap_handler. common_trap pops GPRs from the
///    UNTOUCHED trap frame on the task's stack, runs `add rsp,
///    16` and `iretq`, restoring the task's pre-trap rsp/rip/
///    rflags. Task runs again at the instruction that was
///    interrupted.
///
/// No frame rewrite, no synthetic stub, no lossy-stack reset.
/// The trap frame's the persistence mechanism; kernel_switch is
/// the yield mechanism. They cooperate naturally.
///
/// # Safety
/// - Must be called from within `rust_trap_handler` with the
///   actual on-stack TrapFrame. Caller passes `&mut TrapFrame`
///   that's part of the trap.S-pushed frame.
/// - `narf-frame`'s TrapFrame layout must match scheduler's
///   `TrapFrame` declared above — there's a const-assert in
///   `narf-frame` that enforces this.
/// - Caller must have done EOI BEFORE calling this — once we
///   yield to the executor, no more IRQs from this vector can
///   fire until the LAPIC's in-service bit clears.
#[cfg(target_arch = "x86_64")]
pub unsafe fn try_preempt(frame: &mut TrapFrame) -> bool {
    if frame.vector != current_preempt_vector() {
        return false;
    }
    // Every tick, whatever it interrupted: wakes staged on a CPU that is not
    // reaching its executor are offered to an idle CPU (Linux
    // `sched_balance_trigger`). None of the early returns below changes that.
    crate::kick_idle_balance_from_tick();
    crate::cputime::load_tick();
    if !cpl_zero(frame.cs) {
        return false; // trapped from user mode; not our path
    }
    let cpu = this_cpu();
    let task_ptr = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if task_ptr.is_null() {
        return false; // no stackful task currently polling on this CPU
    }
    // SAFETY: CURRENT_STACKFUL_TASK is only set by an in-progress
    // `poll_to_yield` whose caller still holds the Box alive; the
    // pointer remains valid until poll_to_yield clears it.
    // SAFETY: Valid memory or trusted environment
    // Read the slice window early (cheap) so the policy's tick hook can run
    // BEFORE the preemptibility check — Linux `task_tick` accounts regardless of
    // whether the switch can happen right now.
    // SAFETY: `task_ptr` was loaded from CURRENT_STACKFUL_TASK above and is
    // non-null; per the invariant noted there, the Box it points at is kept
    // alive by the in-progress poll_to_yield, so the atomic reads below
    // dereference a live `KernelTask`.
    // SAFETY: Valid memory or trusted environment
    let started = unsafe { (*task_ptr).tsc_started.load(Ordering::Acquire) };
    let now = narf_time::now_cycles();
    let elapsed = now.saturating_sub(started);
    let current_id = crate::current_task_id().raw();
    // Linux `task_tick`: the policy's per-tick hook for the running task — only
    // for policies that use it (one bool load skips it for the in-tree ZSTs; the
    // gate covers the DECISION hook only, never the resched STATE below). It may
    // advance eligibility and call `resched_current()` to request a yield.
    if crate::policy_wants_tick() {
        crate::scheduler_on_tick(current_id, elapsed);
    }
    // SAFETY: Same live-`KernelTask` invariant as above.
    let no_preempt = unsafe { (*task_ptr).no_preempt.load(Ordering::Acquire) };
    // `preempt_disable` puts off the switch and not the tick: Linux `sched_tick`
    // runs `task_tick` whatever `preempt_count` is. A kernel task has no exit to
    // user mode to defer to. What asks for the switch, its spent slice or the
    // CPU's NEED_RESCHED, stays, and the next tick finds it.
    if no_preempt || !preempt_enabled() {
        // A user task's syscall continuation is deliberately non-preemptible.
        // Make the timer decision now and defer only the context switch, just
        // as Linux sets TIF_NEED_RESCHED for its exit-to-user loop. A resched
        // the hook requested above persists in NEED_RESCHED and is honored there.
        // SAFETY: task_ptr is the live current task established above.
        defer_user_work_from_irq(unsafe { &*task_ptr }, now, true);
        return false;
    }
    // SAFETY: Same live-`KernelTask` invariant as above.
    let slice = unsafe { (*task_ptr).slice_cycles.load(Ordering::Acquire) };
    // SAFETY: task_ptr is the live current task established above.
    let slice_expired = slice_expired_unit_aware(unsafe { &*task_ptr }, elapsed, slice);
    // Honor a policy/waker reschedule request (Linux TIF_NEED_RESCHED) alongside
    // slice expiry. Peek here; if we commit to the switch below we consume it via
    // `clear_need_resched` (Linux clear_tsk_need_resched). If we DON'T preempt
    // (nothing else runnable) it stays set for the next check.
    // SAFETY: CURRENT names the live task pinned by this CPU's in-flight poll.
    let task = unsafe { &*task_ptr };
    let need_resched = crate::need_resched_pending(cpu)
        || rt_reconsider(task, cpu)
        || consume_wake_preempt_due(task, now);
    if !crate::tick_preemption_required(current_id, now, slice_expired || need_resched) {
        if slice_expired {
            note_lone_run(task, cpu, current_id, now);
        }
        return false;
    }
    if preempt_would_carry_cpu_local_state() {
        return false;
    }
    // SAFETY: Same live-`KernelTask` invariant as above.
    let exec_ctx = unsafe { (*task_ptr).exec_ctx.load(Ordering::Acquire) };
    if exec_ctx.is_null() {
        return false; // no executor to switch to
    }
    // Committed to switch: consume NEED_RESCHED so a stale flag (set by a remote
    // wake to this running CPU, IPI skipped) does not re-fire the preempt on
    // every subsequent tick until we idle.
    crate::clear_need_resched(cpu);

    // Own-stack invariant tripwire. A CPL0 timer tick that preempts THIS task
    // must have landed on the task's OWN kernel stack: `poll_to_yield`
    // retargets TSS.rsp0 to it, and a CPL0→CPL0 trap pushes onto the current
    // rsp (= this task's stack). If `frame` is NOT inside the current task's
    // stack, the rsp0 / own-stack handoff desynced and we are about to
    // save-and-switch off a trap frame sitting on the WRONG (executor) stack —
    // zeroing/garbaging its return slots is precisely the intermittent RIP≈0
    // #UD. Catch it with attribution instead of silently corrupting.
    let frame_addr = frame as *const TrapFrame as u64;
    // SAFETY: live KernelTask per the CURRENT_STACKFUL_TASK invariant above;
    // `stack` is a `KernelStack` whose base/len bound the task's kernel stack.
    let task_ref: &KernelTask = unsafe { &*task_ptr };
    let stk_base = task_ref.stack.as_ptr() as u64;
    let stk_top = stk_base + task_ref.stack.len() as u64;
    if frame_addr < stk_base || frame_addr >= stk_top {
        panic!(
            "CTXGUARD try_preempt cpu={}: preempt trap frame {:#018x} is OUTSIDE the \
             current task's kernel stack [{:#018x},{:#018x}) — rsp0/own-stack desync; \
             frame.rip={:#018x} frame.cs={:#x}",
            cpu, frame_addr, stk_base, stk_top, frame.rip, frame.cs,
        );
    }

    // Arm the executor's slot waker so we get re-polled when the
    // executor runs out of other ready tasks. Without this, the
    // slot's `awake` flag stays at the false the last poll
    // cleared it to, and we'd be dormant forever (the inner
    // future never finished, so it never called wake_by_ref).
    // SAFETY: Same live-`KernelTask` invariant as above; `current_waker` is an
    // IrqSafeSpinLock, so locking it from this IRQ context is sound.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let waker_guard = (*task_ptr).current_waker.lock();
        if let Some(w) = waker_guard.as_ref() {
            w.wake_by_ref();
        }
        drop(waker_guard);
    }

    // Mark for debug visibility (consumed by the smoke tests).
    // SAFETY: Same live-`KernelTask` invariant as above.
    unsafe {
        (*task_ptr).preempted.store(true, Ordering::Release);
    }

    // CPU time needs nothing here: the executor side of the switch below
    // (`poll_to_yield`) closes this task's span and keeps its context word.

    // Save the user FPU before another task clobbers XMM/x87/AVX. This CPL0
    // tick preempted the current task IN THE KERNEL — but if it is a USER task
    // that trapped in for a syscall, its live SIMD state is still in the
    // hardware registers (the kernel is `+soft-float` and never touches them),
    // exactly as after a CPL3 preempt. Without this save, the executor polls
    // other user tasks whose `fpu_restore` overwrites the registers, and when
    // this task's syscall resumes and `iretq`s back to user its in-flight
    // `memcpy`/`memset` runs on another task's XMM/YMM — a torn heap/stack
    // write that glibc later detects as corruption and `abort()`s (SIGABRT).
    // `user_fpu_save` no-ops for a pure kernel task (its `user_fpu` is null).
    // Must run BEFORE clearing CURRENT: `user_fpu_save` resolves the area via
    // CURRENT_STACKFUL_TASK, so a cleared slot would silently skip the save.
    // Mirrors the CPL3 `try_preempt_user` path.
    user_fpu_save();
    // What the task's allocations may do is its own; interrupts are off until it is
    // switched out, and after it is back.
    let scopes = narf_memory::context::leave_scopes();
    // Clear CURRENT so timer ticks during the switch-out window
    // don't try to preempt a task that's no longer executing on
    // this CPU. task_body_rust re-publishes CURRENT at the top
    // of its next poll iter.
    CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);

    // Save trap_handler's continuation into task.ctx; switch to
    // executor. The kernel_switch save half stores rbx/rbp/r12-r15,
    // rsp+8 (post-call rsp), the return PC (next instruction
    // after the kernel_switch call), AND current RFLAGS (which
    // includes IF=0 since we're in a trap handler).
    // SAFETY: Same live-`KernelTask` invariant; taking a raw pointer to its
    // `ctx` field does not dereference beyond the live allocation.
    // SAFETY: Valid memory or trusted environment
    let task_ctx_ptr = unsafe { &raw mut (*task_ptr).ctx };
    // SAFETY: same live task.
    stamp_depart(unsafe { &*task_ptr });
    crate::task_trace::note_preempted(cpu);
    if direct_handoff_active(cpu) {
        // SAFETY: timer entry already masks interrupts and task_ptr is current.
        unsafe { finish_direct_handoff(cpu, task_ptr, true) };
    }
    // SAFETY: `task_ctx_ptr` points at this task's `KernelContext` (save slot)
    // and `exec_ctx` is the non-null executor context published by the
    // in-progress poll_to_yield; kernel_switch saves the current callee-saved
    // state / RFLAGS into the former and restores the latter.
    // SAFETY: exec_ctx non-null (executor published it).
    guard_switch_into("preempt_trap:exec_ctx", unsafe { &*exec_ctx });
    // SAFETY: Valid memory or trusted environment
    unsafe { kernel_switch(task_ctx_ptr, exec_ctx) };
    narf_memory::context::return_to_scopes(scopes);

    // ── Resumed here when the executor switches back into this
    //    task. Re-publish CURRENT for whichever CPU we now run
    //    on (SMP may have migrated us between yields) and
    //    restart the slice counter so we're measured from now.
    //
    // Critical: we re-publish in the preempt-resume path
    // because the iretq below will return to the task's
    // pre-trap RIP — NOT to task_body_rust's loop top. So
    // task_body_rust's CURRENT.store(self) at the next iter
    // won't run until the task cooperatively yields. Without
    // re-publishing here, subsequent timer ticks see
    // CURRENT=null and never preempt — the task busy-loop runs
    // forever until it yields on its own.
    let cpu = this_cpu();
    // SAFETY: We were resumed by the executor switching back into this task, so
    // its Box is still alive (poll_to_yield has not returned). Re-publishing
    // CURRENT and restarting the slice counter dereferences that live task.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        CURRENT_STACKFUL_TASK.inner[cpu].store(task_ptr, Ordering::Release);
        stamp_slice_start(&*task_ptr, cpu);
    }
    // The dispatch that resumed us consumed the wake bit; give back any wake it
    // absorbed before the interrupted poll can return `Pending`.
    // SAFETY: same live task as the re-publication above.
    rearm_wake_after_preempt(unsafe { &*task_ptr });
    // Restore this task's user FPU, clobbered by whatever ran while we were
    // switched out. Must run AFTER re-publishing CURRENT above (which
    // `user_fpu_restore` reads to resolve the area) and before the `iretq`
    // that returns to the interrupted kernel/user RIP. No-op for kernel tasks.
    user_fpu_restore();
    true
}

/// Whether an AArch64 exception level is eligible for tick preemption.
#[cfg(target_arch = "aarch64")]
#[inline]
fn aarch64_preempt_mode_allowed(
    spsr: u64,
    own_stack: bool,
    user_preempt: bool,
    no_preempt: bool,
) -> bool {
    if (spsr & 0xF) == 0 {
        own_stack && user_preempt
    } else {
        !no_preempt
    }
}

/// AArch64 generic-timer equivalent of [`try_preempt`]. The vector prologue
/// has already preserved the complete EL1/EL0 return frame on the task's own
/// stack; this function switches the live trap continuation back to the
/// executor and later resumes it unchanged.
///
/// # Safety
/// `frame` must be the live vector frame on the current stack, and the
/// GIC interrupt must have been EOI'd before this call.
#[cfg(target_arch = "aarch64")]
pub unsafe fn try_preempt_aarch64(frame: &Aarch64TrapFrame) -> bool {
    // SAFETY: forwards the caller's live frame after GIC EOI.
    unsafe { try_preempt_aarch64_irq(frame, true) }
}

/// IRQ-tail variant; `tick` controls periodic policy accounting.
///
/// # Safety
/// Same live-frame and completed-EOI requirements as `try_preempt_aarch64`.
#[cfg(target_arch = "aarch64")]
pub unsafe fn try_preempt_aarch64_irq(frame: &Aarch64TrapFrame, tick: bool) -> bool {
    if tick {
        // See `try_preempt`: the tick-side idle-balance kick is independent
        // of whether this CPU can be preempted right now.
        crate::kick_idle_balance_from_tick();
        crate::cputime::load_tick();
    }
    let cpu = this_cpu();
    let task_ptr = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if task_ptr.is_null() {
        return false;
    }
    // SAFETY: CURRENT names the task whose in-flight poll keeps its Box live.
    let task = unsafe { &*task_ptr };
    let from_user = (frame.spsr & 0xF) == 0;
    let now = narf_time::now_cycles();
    let started = task.tsc_started.load(Ordering::Acquire);
    let elapsed = now.saturating_sub(started);
    let current_id = crate::current_task_id().raw();
    // Linux `task_tick`: per-tick policy hook, gated to the policies that use it
    // (the DECISION hook only — the resched STATE below is honored regardless).
    // It comes before the checks of whether the task can be switched out now,
    // as in `try_preempt`.
    if tick && crate::policy_wants_tick() {
        crate::scheduler_on_tick(current_id, elapsed);
    }
    let mode_allowed = aarch64_preempt_mode_allowed(
        frame.spsr,
        USE_OWN_STACK.load(Ordering::Acquire),
        task.user_preempt.load(Ordering::Acquire),
        task.no_preempt.load(Ordering::Acquire),
    );
    // A system call, or preemption is off: the switch is put off and the
    // decision is not, see `try_preempt`.
    if !mode_allowed || !preempt_enabled() {
        if !from_user {
            defer_user_work_from_irq(task, now, tick);
        }
        return false;
    }
    let slice = task.slice_cycles.load(Ordering::Acquire);
    let slice_expired = slice_expired_unit_aware(task, elapsed, slice);
    // Honor a policy/waker reschedule request alongside slice expiry (peek;
    // consumed at the commit below).
    // SAFETY: CURRENT names the live task pinned by this CPU's in-flight poll.
    let task = unsafe { &*task_ptr };
    let need_resched = crate::need_resched_pending(cpu)
        || rt_reconsider(task, cpu)
        || consume_wake_preempt_due(task, now);
    if !crate::tick_preemption_required(current_id, now, slice_expired || need_resched) {
        if slice_expired {
            note_lone_run(task, cpu, current_id, now);
        }
        return false;
    }
    if preempt_would_carry_cpu_local_state() {
        return false;
    }
    let exec_ctx = task.exec_ctx.load(Ordering::Acquire);
    if exec_ctx.is_null() {
        return false;
    }
    // Committed to switch: consume NEED_RESCHED (see try_preempt).
    crate::clear_need_resched(cpu);
    let frame_addr = frame as *const Aarch64TrapFrame as usize;
    let stack_base = task.stack.as_ptr() as usize;
    let stack_top = stack_base + task.stack.len();
    if frame_addr < stack_base || frame_addr >= stack_top {
        panic!(
            "CTXGUARD try_preempt_aarch64 cpu={cpu}: vector frame {frame_addr:#018x} \
             outside task stack [{stack_base:#018x},{stack_top:#018x})"
        );
    }
    {
        let waker = task.current_waker.lock();
        if let Some(waker) = waker.as_ref() {
            waker.wake_by_ref();
        }
    }
    task.preempted.store(true, Ordering::Release);
    if from_user {
        stops_at_user(task, true);
        user_fpu_save();
    }
    // As in `try_preempt`.
    let scopes = narf_memory::context::leave_scopes();
    CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
    // SAFETY: CURRENT_STACKFUL_TASK names the task whose in-flight
    // poll_to_yield call exclusively owns this context save slot.
    let task_ctx = unsafe { &raw mut (*task_ptr).ctx };
    stamp_depart(task);
    if !from_user {
        crate::task_trace::note_preempted(cpu);
    }
    if direct_handoff_active(cpu) {
        // SAFETY: exception entry masks interrupts and task_ptr is current.
        unsafe { finish_direct_handoff(cpu, task_ptr, true) };
    }
    // SAFETY: exec_ctx was published by the in-flight poll_to_yield call and
    // stays live until this trap continuation switches back into the task.
    guard_switch_into("try_preempt_aarch64:exec_ctx", unsafe { &*exec_ctx });
    // SAFETY: task_ctx and the executor context remain live across this swap.
    unsafe { kernel_switch(task_ctx, exec_ctx) };
    narf_memory::context::return_to_scopes(scopes);
    let resumed_cpu = this_cpu();
    CURRENT_STACKFUL_TASK.inner[resumed_cpu].store(task_ptr, Ordering::Release);
    // SAFETY: the task is still owned by the in-flight poll_to_yield.
    unsafe {
        stamp_slice_start(&*task_ptr, resumed_cpu);
    }
    if !from_user {
        // An EL1 preemption interrupted a poll in progress: give back any wake
        // the resuming dispatch consumed (see `rearm_wake_after_preempt`).
        rearm_wake_after_preempt(task);
    }
    if from_user {
        user_fpu_restore();
    }
    true
}

/// Per-task-own-stack CPL=3 timer preemption — the clean replacement for the
/// longjmp-based `handlers::timer_preempt_user_task`. The user task ran on its
/// OWN kernel stack (`TSS.rsp0`), so the timer trap's frame is already sitting
/// untouched on that stack; we just save the user FPU, `kernel_switch` to the
/// executor (which leaves the trap frame in place), and on resume re-establish
/// FPU ownership (lazy for never-used tasks, eager otherwise) and return true —
/// `common_trap` then pops GPRs + `iretq`s back to the exact interrupted user
/// instruction. No longjmp, no synthetic resume frame.
///
/// Returns false (no preemption) unless the own-stack model is on, the trap is
/// a user-mode (CPL=3) scheduler-tick, a stackful task is current, its slice is
/// spent, and an executor context is published.
///
/// # Safety
/// Called only from the LAPIC-timer trap handler, after EOI, with `frame`
/// pointing at the live trap frame on the current task's kernel stack.
#[cfg(target_arch = "x86_64")]
pub unsafe fn try_preempt_user(frame: &mut TrapFrame) -> bool {
    // SAFETY: forwards the caller's live own-stack trap frame.
    unsafe { try_preempt_user_inner(frame, frame.vector == current_preempt_vector()) }
}

#[cfg(target_arch = "x86_64")]
unsafe fn try_preempt_user_inner(frame: &mut TrapFrame, tick: bool) -> bool {
    if !USE_OWN_STACK.load(Ordering::Acquire) {
        return false;
    }
    if !tick && !realtime_irq_pending() {
        return false;
    }
    if (frame.cs & 3) != 3 {
        return false; // kernel-mode trap → that's `try_preempt`'s job
    }
    if !preempt_enabled() {
        return false;
    }
    let cpu = this_cpu();
    let task_ptr = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if task_ptr.is_null() {
        return false; // no user task currently on this CPU
    }
    // SAFETY: `task_ptr` is the in-flight task on this CPU; the Box is kept
    // alive by the executor's `poll_to_yield` across the user-mode round-trip.
    let user_preempt = unsafe { (*task_ptr).user_preempt.load(Ordering::Acquire) };
    if !user_preempt {
        return false;
    }
    // SAFETY: live `task_ptr` as established above.
    let started = unsafe { (*task_ptr).tsc_started.load(Ordering::Acquire) };
    let now = narf_time::now_cycles();
    let elapsed = now.saturating_sub(started);
    let current_id = crate::current_task_id().raw();
    // Linux `task_tick`: per-tick policy hook, gated to the policies that use it
    // (the DECISION hook only — the resched STATE below is honored regardless).
    if tick && crate::policy_wants_tick() {
        crate::scheduler_on_tick(current_id, elapsed);
    }
    // SAFETY: live `task_ptr` as established above.
    let slice = unsafe { (*task_ptr).slice_cycles.load(Ordering::Acquire) };
    // SAFETY: task_ptr is the live current task established above.
    let slice_expired = slice_expired_unit_aware(unsafe { &*task_ptr }, elapsed, slice);
    // Honor a policy/waker reschedule request alongside slice expiry (peek;
    // consumed at the commit below).
    // SAFETY: CURRENT names the live task pinned by this CPU's in-flight poll.
    let task = unsafe { &*task_ptr };
    let need_resched = crate::need_resched_pending(cpu)
        || rt_reconsider(task, cpu)
        || consume_wake_preempt_due(task, now);
    if !crate::tick_preemption_required(current_id, now, slice_expired || need_resched) {
        if slice_expired {
            note_lone_run(task, cpu, current_id, now);
        }
        return false;
    }
    // SAFETY: live `task_ptr` as established above.
    let exec_ctx = unsafe { (*task_ptr).exec_ctx.load(Ordering::Acquire) };
    if exec_ctx.is_null() {
        return false;
    }
    // Committed to switch: consume NEED_RESCHED (see try_preempt).
    crate::clear_need_resched(cpu);
    // Own-stack invariant tripwire (CPL3 side). The user task ran on its OWN
    // kernel stack via TSS.rsp0 (poll_to_yield retargets it), so a CPL3→CPL0
    // timer trap lands its frame at rsp0 = this task's stack top. If `frame`
    // is NOT inside the current task's stack, rsp0 desynced and the trap frame
    // sits on the WRONG (executor) stack — the same rsp0/own-stack corruption
    // as the CPL0 path (see try_preempt). Catch it with attribution.
    let frame_addr = frame as *const TrapFrame as u64;
    // SAFETY: live KernelTask per the CURRENT_STACKFUL_TASK invariant above.
    let task_ref: &KernelTask = unsafe { &*task_ptr };
    let stk_base = task_ref.stack.as_ptr() as u64;
    let stk_top = stk_base + task_ref.stack.len() as u64;
    if frame_addr < stk_base || frame_addr >= stk_top {
        panic!(
            "CTXGUARD try_preempt_user cpu={}: user-preempt trap frame {:#018x} is OUTSIDE \
             the current task's kernel stack [{:#018x},{:#018x}) — rsp0/own-stack desync; \
             frame.rip={:#018x} frame.cs={:#x}",
            cpu, frame_addr, stk_base, stk_top, frame.rip, frame.cs,
        );
    }
    // Re-arm the slot waker so the executor re-polls us next round.
    // SAFETY: live task; `current_waker` is an IrqSafeSpinLock.
    unsafe {
        let g = (*task_ptr).current_waker.lock();
        if let Some(w) = g.as_ref() {
            w.wake_by_ref();
        }
        drop(g);
    }
    // This Pending return suspended an arbitrary continuation. The executor
    // must not report a QSBR quiescent state for the slot.
    // SAFETY: `task_ptr` names the live current task (same pointer used above).
    unsafe {
        (*task_ptr).preempted.store(true, Ordering::Release);
    }
    // SAFETY: same live task.
    stops_at_user(unsafe { &*task_ptr }, true);
    // Save the user FPU before another task clobbers XMM/x87, and clear CURRENT
    // so a tick during the switch-out window can't re-preempt us.
    user_fpu_save();
    CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
    // SAFETY: `task.ctx` is the save slot, `exec_ctx` the live executor ctx;
    // kernel_switch saves the trap-handler continuation and resumes the executor.
    let task_ctx_ptr = unsafe { &raw mut (*task_ptr).ctx };
    // SAFETY: same live task.
    stamp_depart(unsafe { &*task_ptr });
    if direct_handoff_active(cpu) {
        // SAFETY: timer entry masks interrupts and task_ptr is current.
        unsafe { finish_direct_handoff(cpu, task_ptr, true) };
    }
    // SAFETY: `task_ctx_ptr` is the save slot, `exec_ctx` the live executor ctx.
    guard_switch_into("preempt_yield:exec_ctx", unsafe { &*exec_ctx });
    // SAFETY: `task_ctx_ptr` is the save slot, `exec_ctx` the live executor ctx;
    // kernel_switch saves the trap-handler continuation and resumes the executor.
    unsafe { kernel_switch(task_ctx_ptr, exec_ctx) };
    // ── Resumed here when the executor switches back into this task ──
    let cpu = this_cpu();
    // SAFETY: still our live task (poll_to_yield has not returned).
    unsafe {
        CURRENT_STACKFUL_TASK.inner[cpu].store(task_ptr, Ordering::Release);
        stamp_slice_start(&*task_ptr, cpu);
    }
    user_fpu_restore();
    let _ = frame;
    true // common_trap pops GPRs + iretq → user resumes at the interrupted RIP
}

/// Switch the CURRENT stackful (user) task OUT to its executor via
/// `kernel_switch`, saving the syscall/yield continuation on the task's own
/// kernel stack; returns when the executor switches back in. The
/// per-task-own-stack replacement for the longjmp-based voluntary yield / park
/// (sys_yield, futex/wait/console park). No-op if no stackful task is current.
///
/// # Safety
/// Called from a syscall handler running in kernel mode on the current task's
/// own kernel stack, with a stackful task current on this CPU.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub unsafe fn yield_current_stackful() {
    let stay = preempt_disable();
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return;
    }
    // This public entry is the genuine blocking syscall path. Preemption and
    // sched_yield have separate private entries and must not reset RT timeout.
    // SAFETY: CURRENT names the live task pinned by this CPU's in-flight poll.
    if let Some(control) = unsafe { &*p }
        .user_scheduling
        .as_ref()
        .filter(|c| c.is_rt_or_dl())
    {
        control.blocked.store(true, Ordering::Release);
    }
    // SAFETY: CURRENT names the live in-flight task on this CPU.
    unsafe { yield_current_stackful_from(cpu, p, false, stay) };
}

/// Switch a previously-resolved current task to its executor.
///
/// `stay` was taken before `cpu` and `p` were looked up. A kernel task can be
/// preempted, and moved: without it the timer could put the task on another CPU
/// at any point up to the switch, which would then clear the current task of
/// the CPU it left and continue on that CPU's executor stack.
///
/// # Safety
/// `p` must be the live `CURRENT_STACKFUL_TASK` for `cpu`, and the caller must
/// execute on that CPU in kernel mode on the task's own stack.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
unsafe fn yield_current_stackful_from(
    cpu: usize,
    p: *mut KernelTask,
    select_yield_peer: bool,
    stay: PreemptGuard,
) {
    #[cfg(target_arch = "x86_64")]
    debug_assert!(
        !narf_arch::x86_64::smap::guarded_copy_armed(),
        "context switch attempted inside guarded x86 user copy"
    );
    #[cfg(target_arch = "aarch64")]
    debug_assert!(
        !narf_arch::aarch64::uaccess::guarded_copy_armed(),
        "context switch attempted inside guarded aarch64 user copy"
    );
    // SAFETY: in-flight task on this CPU.
    let exec_ctx = unsafe { (*p).exec_ctx.load(Ordering::Acquire) };
    if exec_ctx.is_null() {
        return;
    }
    // Every voluntary switch-out comes through here, and the sleeping task
    // may be resumed by any allowed CPU. It must not take this CPU's read
    // guards or preempt-disable depth with it (see `ParkViolation`).
    if let Some((rcu_readers, preempt_depth, spinlocks_held)) = cpu_local_state_held(cpu) {
        report_park_violation(ParkViolation {
            task: crate::current_task_id_on(cpu).raw(),
            cpu: cpu as u32,
            rcu_readers,
            preempt_depth,
            spinlocks_held,
            site: core::panic::Location::caller(),
        });
    }
    let masked_trap_park = !narf_arch::interrupts_enabled();
    if masked_trap_park {
        // The interrupt-gate continuation itself stays masked. The executor
        // side observes this publication after the switch, unmasks IRQs while
        // the task sleeps, and masks them again before resuming this exact
        // continuation.
        // SAFETY: `p` is the uniquely running task on this CPU.
        unsafe { (*p).resume_irqs_masked.store(true, Ordering::Release) };
        MASKED_EXCEPTION_RETURN.inner[cpu].store(true, Ordering::Release);
    }
    // What the task's allocations may do is its own (Linux `current->flags`). Those of
    // a frame around a nested round are off the CPU meanwhile (`nested_round`).
    let scopes = narf_memory::context::leave_scopes();
    // Reuse the task/cpu identity validated above. No migration is possible
    // until kernel_switch hands control to the executor.
    // SAFETY: `p` is the live current task required by this function's contract.
    user_fpu_save_task(cpu, unsafe { &*p });
    CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
    // Any switch satisfies a deferred syscall-exit reschedule request. Clear
    // it before handing control away so a blocking syscall does not inherit a
    // stale request into the fresh slice in which it later resumes. Only now,
    // because a tick defers its decision to whatever task is current.
    // SAFETY: p is the live task required by this function's contract.
    unsafe { (*p).need_resched.store(false, Ordering::Release) };
    // The timer does not switch a CPU without a current task, so this one stays
    // here from now on. The guard is this CPU's and must not cross the switch.
    drop(stay);
    // SAFETY: p is a valid non-null pointer to the active user task.
    let ctx = unsafe { &raw mut (*p).ctx };
    // SAFETY: same live task.
    stamp_depart(unsafe { &*p });
    // First try the bounded exact-wake transfer. An ordinary source may enter
    // one resident target; that target may return directly only to its exact
    // off-queue root. Every other case visits the executor.
    // SAFETY: p is the live current task and ctx its exclusive context save
    // slot; both remain pinned across the complete switch round trip.
    let direct = if masked_trap_park
        // An evicted CPU picks again, whoever is next.
        || crate::core_sched::must_leave(cpu)
        || unsafe { &*p }
            .user_scheduling
            .as_ref()
            .is_some_and(|c| c.is_rt_or_dl())
    {
        // A direct transfer inherits the current CPU's IRQ mask. Never let a
        // wakee run with a page-fault handler's interrupt-gate mask; the
        // executor is the boundary that safely unmasks completion IRQs.
        false
    } else if direct_handoff_active(cpu) {
        // SAFETY: forwarded from this function's live-current-task contract.
        unsafe { try_direct_return_to_root(cpu, p, ctx) }
    } else {
        // SAFETY: forwarded from this function's live-current-task contract.
        unsafe { try_direct_handoff(cpu, p, ctx, select_yield_peer) }
    };
    if !direct {
        if direct_handoff_active(cpu) {
            // We are the direct target returning to the root executor. Keep
            // IRQs masked across identity/root restoration and the final
            // switch so no trap can observe a mixed task/AS publication.
            narf_lib::sync::without_interrupts(|| {
                // SAFETY: p is the live direct target on this CPU.
                unsafe { finish_direct_handoff(cpu, p, false) };
                // SAFETY: exec_ctx non-null (checked above); root published it.
                guard_switch_into("yield_current_stackful:exec_ctx", unsafe { &*exec_ctx });
                // SAFETY: ctx + exec_ctx are distinct live contexts.
                unsafe { kernel_switch(ctx, exec_ctx) };
            });
        } else {
            // SAFETY: exec_ctx non-null (checked above); the executor populated it.
            guard_switch_into("yield_current_stackful:exec_ctx", unsafe { &*exec_ctx });
            // SAFETY: ctx + exec_ctx live; kernel_switch saves our continuation
            // and resumes the executor, returning here when re-dispatched.
            unsafe { kernel_switch(ctx, exec_ctx) };
        }
    }
    // ── Resumed ──
    // Once it is the current task again the timer may move it: stay until this
    // CPU's state is the task's. The slice starts first, so that a tick does not
    // take the time the task slept for a slice that it used up.
    let _stay = preempt_disable();
    let cpu = this_cpu();
    // SAFETY: still our live task.
    unsafe {
        let task = &*p;
        if direct && DIRECT_HANDOFF[cpu].returned_root.load(Ordering::Acquire) == p {
            let slice_start = task.tsc_started.load(Ordering::Acquire);
            stamp_slice_start_at(task, cpu, narf_time::now_cycles(), slice_start);
        } else {
            stamp_slice_start(task, cpu);
        }
        CURRENT_STACKFUL_TASK.inner[cpu].store(p, Ordering::Release);
        if masked_trap_park {
            (*p).resume_irqs_masked.store(false, Ordering::Release);
        }
    }
    narf_memory::context::return_to_scopes(scopes);
    // The task may have migrated while switched out, so use the freshly-read
    // resume CPU with the same still-live task.
    // SAFETY: the in-flight poll owns `p` across this complete switch round trip.
    user_fpu_restore_task(cpu, unsafe { &*p });
}

/// Cooperatively yield the current stackful task to the executor, re-arming
/// its slot waker first so it is re-polled promptly. Returns `true` if a yield
/// happened, `false` if there is no stackful task on this CPU (the caller
/// should fall back to a plain spin — there is nothing to yield to).
///
/// The right primitive for a CONTENDED in-kernel spin-wait whose lock holder
/// may be a DESCHEDULED task homed on THIS CPU (a `SleepingLock`'s): a pure
/// `spin_loop` there monopolizes the CPU the holder needs to run on and
/// livelocks (the `no_park_backstop` thundering-herd convoy). Yielding hands the
/// CPU to the executor so it can run the holder, which then releases the lock;
/// on re-poll the caller retries. Uses the same re-arm-then-`yield_current_stackful`
/// switch-out as `maybe_resched_syscall_exit` / the own-stack park paths — the
/// well-tested cooperative path, NOT `no_preempt`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub fn cooperative_yield() -> bool {
    if narf_lib::panic_cpu::on_this_cpu() {
        // No task runs any more after a panic.
        return false;
    }
    let stay = preempt_disable();
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return false;
    }
    // SAFETY: `p` is the in-flight stackful task on this CPU (poll_to_yield keeps
    // its Box alive); `current_waker` is an IrqSafeSpinLock.
    unsafe {
        // Re-arm the slot waker so the executor keeps us Ready + re-polls us
        // after the siblings (incl. the lock holder) run. Without this the
        // just-cleared `awake` flag would leave us dormant forever.
        let g = (*p).current_waker.lock();
        if let Some(w) = g.as_ref() {
            w.wake_by_ref();
        }
    }
    // SAFETY: proven safe from syscall / in-kernel context — own_stack_park and
    // maybe_resched_syscall_exit switch out through the same path.
    unsafe { yield_current_stackful_from(cpu, p, false, stay) };
    true
}

/// Handle Linux-compatible `sched_yield(2)` for the current own-stack task.
///
/// Returns `false` when there is no fully-published stackful task and the
/// caller should use its legacy fallback. Otherwise returns `true`, eliding the
/// context switch when the conservative runnable-work probe finds no peer and
/// using the bounded direct-transfer path for an eligible local peer.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub fn sched_yield_current() -> bool {
    let stay = preempt_disable();
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return false;
    }
    // Linux `do_sched_yield`: `schedstat_inc(rq->yld_count)`.
    crate::schedstat::note_yield();
    let current = crate::current_task_id_on(cpu).raw();
    if current == crate::TaskId::NONE.raw() {
        return false;
    }
    if !crate::has_other_runnable_work_on(cpu, current) {
        return true;
    }

    // The running continuation already owns its control: ordinary yield must
    // not take the global user-control map or update RT-only atomics.
    // SAFETY: this CPU's in-flight poll pins p.
    if let Some(control) = unsafe { &*p }.user_scheduling.as_ref() {
        control.mark_yield();
    }
    // Re-arm the executor slot before ceding, matching cooperative_yield.
    // SAFETY: `p` is the live in-flight task loaded from this CPU's slot.
    unsafe {
        {
            let waker = (*p).current_waker.lock();
            if let Some(waker) = waker.as_ref() {
                waker.wake_by_ref();
            }
        }
        // Linux's yield_task_fair forfeits the caller's turn and schedule()
        // immediately selects a runnable peer. Let the switch boundary select
        // and claim one eligible local peer under a single authoritative queue
        // lock after first honoring any exact synchronous-wake publication.
        yield_current_stackful_from(cpu, p, true, stay);
    }
    true
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn sched_yield_current() -> bool {
    false
}

/// Per-CPU "yield at the next syscall exit" request, set by syscall handlers
/// that detect producer/consumer back-pressure (e.g. `rt_sigqueueinfo` onto a
/// target whose signal queue is already backlogged — stress-ng --sigrt's
/// parent outrunning its children). Consumed by `maybe_resched_syscall_exit`,
/// which then yields REGARDLESS of the time slice: the flooding sender
/// donates its CPU so the consumers drain, the cooperative-scheduler
/// analogue of CFS preempting a producer that has outrun its consumers.
/// A rare mis-attribution (the requesting task is preempted before its own
/// syscall tail runs, so ANOTHER task's tail consumes the flag) costs one
/// spurious-but-harmless yield.
#[repr(align(64))]
struct PerCpuBackpressureCell {
    value: core::sync::atomic::AtomicBool,
}

struct PerCpuBackpressure {
    // These flags are written and consumed at syscall frequency. Keep each CPU
    // on its own cache line so independent producer/consumer pairs do not turn
    // the hint into a cross-core coherence lock.
    inner: [PerCpuBackpressureCell; narf_lib::percpu::MAX_CPUS],
}
static BACKPRESSURE_YIELD: PerCpuBackpressure = PerCpuBackpressure {
    inner: [const {
        PerCpuBackpressureCell {
            value: core::sync::atomic::AtomicBool::new(false),
        }
    }; narf_lib::percpu::MAX_CPUS],
};

/// Request a cooperative yield at the current task's next syscall exit
/// (see [`BACKPRESSURE_YIELD`]). Callable from any syscall handler body;
/// no-op when own-stack scheduling isn't live.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn request_syscall_backpressure_yield() {
    if !USE_OWN_STACK.load(Ordering::Acquire) {
        return;
    }
    let cpu = this_cpu();
    if CURRENT_STACKFUL_TASK.inner[cpu]
        .load(Ordering::Acquire)
        .is_null()
    {
        return;
    }
    BACKPRESSURE_YIELD.inner[cpu]
        .value
        .store(true, Ordering::Release);
}

/// Per-CPU one-shot wake-preemption request. Set by [`note_wake_preempt`] when a
/// wake on this CPU makes a task OTHER than the runner runnable; consumed
/// (swapped false) at the runner's next syscall exit in
/// [`maybe_resched_syscall_exit`].
///
/// Distinct from [`BACKPRESSURE_YIELD`] (a self-throttle: "I produced too much")
/// and from the cross-CPU `NEED_RESCHED` (the halt-commit Dekker channel): this
/// is the LOCAL "a peer just woke, cede to it" hint — the own-stack analogue of
/// Linux setting `TIF_NEED_RESCHED` on the current rq inside `resched_curr`.
static WAKE_PREEMPT: PerCpuBackpressure = PerCpuBackpressure {
    inner: [const {
        PerCpuBackpressureCell {
            value: core::sync::atomic::AtomicBool::new(false),
        }
    }; narf_lib::percpu::MAX_CPUS],
};

/// Per-CPU one-shot override for a wake that represents a synchronous handoff
/// rather than ordinary readiness. Unlike [`WAKE_PREEMPT`], this bypasses the
/// policy's batching window, but only when another task is actually runnable
/// on this CPU at the syscall-exit check.
static URGENT_WAKE_PREEMPT: PerCpuBackpressure = PerCpuBackpressure {
    inner: [const {
        PerCpuBackpressureCell {
            value: core::sync::atomic::AtomicBool::new(false),
        }
    }; narf_lib::percpu::MAX_CPUS],
};

/// Ask the running task to cede at its next syscall exit because `woken` just
/// became runnable on this CPU (Linux `wakeup_preempt`). No-op unless the
/// `wake_preempt` feature is enabled, own-stack scheduling is live, and there is
/// a running task. A SELF-wake (the runner woke itself) is filtered — a task
/// must not preempt itself, and self-wakes are how a park loop re-checks its own
/// predicate. Cheap and IRQ-safe: a gated load plus one atomic store.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn note_wake_preempt(woken: u64) {
    if !crate::wake_preempt_enabled() || !USE_OWN_STACK.load(Ordering::Acquire) {
        return;
    }
    let cpu = this_cpu();
    if CURRENT_STACKFUL_TASK.inner[cpu]
        .load(Ordering::Acquire)
        .is_null()
    {
        return;
    }
    if crate::current_task_id().raw() == woken {
        return;
    }
    WAKE_PREEMPT.inner[cpu].value.store(true, Ordering::Release);
}

/// Record an urgent synchronous handoff to `woken`.
///
/// This is the Linux-style wakeup-preemption hint for operations such as a
/// successful `FUTEX_WAKE`: the caller has dequeued a real blocked waiter, so
/// protecting the syscall-dense waker for the normal RUN_TO_PARITY batching
/// window only adds handoff latency. Unlike generic wake-preemption, this
/// narrow path is always live: it ignores self-wakes and yields only if the
/// exact dequeued waiter is runnable locally. Remote wakees are kicked on their
/// authoritative CPU and follow ordinary executor dispatch.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn note_urgent_wake_preempt(woken: u64) {
    request_urgent_wake_preempt(woken, false);
}

/// The caller has published an exact, awake, local direct-eligible WakeCell.
/// This is a scheduling hint only: the direct claim still validates the owning
/// queue and policy. Avoid re-discovering that handle through a task-id scan.
pub(crate) fn note_local_urgent_wake_preempt(woken: u64) {
    request_urgent_wake_preempt(woken, true);
}

fn request_urgent_wake_preempt(woken: u64, local_handle: bool) {
    if !USE_OWN_STACK.load(Ordering::Acquire) {
        return;
    }
    let cpu = this_cpu();
    if CURRENT_STACKFUL_TASK.inner[cpu]
        .load(Ordering::Acquire)
        .is_null()
    {
        return;
    }
    if crate::current_task_id().raw() == woken {
        return;
    }
    if !local_handle && !crate::task_runnable_on_current_cpu(woken) {
        return;
    }
    URGENT_WAKE_PREEMPT.inner[cpu]
        .value
        .store(true, Ordering::Release);
    if !local_handle {
        crate::hint_urgent_next(woken);
    }
}

/// Test-only hook: take (read + clear) a pending urgent-wake preemption
/// request on `cpu`. Lets a pipe test prove its synchronous handoff never
/// asks the waker to yield (#2710): the handoff path (`wake_urgent_task`)
/// records no such request, while `wake_preempt_task` does.
#[doc(hidden)]
pub fn __take_urgent_wake_preempt_for_test(cpu: usize) -> bool {
    URGENT_WAKE_PREEMPT
        .inner
        .get(cpu)
        .map(|cell| cell.value.swap(false, Ordering::AcqRel))
        .unwrap_or(false)
}

/// Divisor of a task's time slice at which it becomes eligible for an EARLY
/// fair-share yield — but only when a sibling is actually waiting. At the
/// default 10 ms slice this is ≈2.5 ms. A task with no sibling waiting still
/// runs to its full slice; this only bounds how long a CPU hog holds the core
/// while a runnable peer starves.
const FAIR_QUANTUM_DIV: u64 = 4;

/// Consume a normally-clear syscall-exit hint without writing its cache line
/// on the cold path. A producer racing a false load leaves the hint set for the
/// next syscall exit, exactly like a producer racing immediately after the old
/// unconditional exchange.
#[inline(always)]
fn consume_syscall_exit_hint(hint: &AtomicBool) -> bool {
    hint.load(Ordering::Acquire) && hint.swap(false, Ordering::AcqRel)
}

/// Pure final decision for [`maybe_resched_syscall_exit`]. Time-based slice,
/// budget, and fair-quantum decisions arrive as the task-local
/// `deferred_resched` bit set by the scheduler tick; wake terms are evaluated
/// only after a wake publishes a hint. Keeping this final step pure pins that
/// each independent reason is sufficient to cede.
fn syscall_exit_yield_decision(
    deferred_resched: bool,
    backpressure: bool,
    wake_preempt_sibling: bool,
    urgent_wake_sibling: bool,
) -> bool {
    deferred_resched || backpressure || wake_preempt_sibling || urgent_wake_sibling
}

/// Linux `TIF_NEED_RESCHED`-at-syscall-exit analogue. The scheduler tick only
/// preempts a task it interrupts at CPL=3 (`try_preempt_user`'s CPL gate), so a
/// *syscall-dense* task — one whose user-mode gaps between syscalls are far
/// shorter than the syscall bodies — is essentially never sliced and starves
/// every sibling on its CPU until it voluntarily blocks. Linux re-checks the
/// spent time slice on the way out of every syscall by checking the sticky
/// `TIF_NEED_RESCHED` bit set by the tick. NARF follows that shape: a CPL0/EL1
/// tick records the slice, budget, or fair-quantum decision in the current
/// task, and this path consumes it before returning to user mode.
///
/// Called at the tail of the `syscall`-instruction dispatch (a real user frame
/// is returning to CPL=3). If this task's slice is spent it yields NOW — staying
/// Ready by re-arming its slot waker first (same as `try_preempt_user`), so the
/// executor re-polls it after servicing its siblings. The normally-clear path
/// performs atomic loads only; it reads the cycle clock and consults EEVDF only
/// after an actual ordinary-wake hint. No-op unless own-stack scheduling is
/// live and a stackful task is current.
///
/// # Safety
/// Must be called at the tail of the `syscall` dispatch on the current task's
/// own kernel stack, with a real user frame about to return to CPL=3 and no
/// kernel locks held — the yield switches to the executor via the same
/// `kernel_switch` the own-stack park paths use.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub unsafe fn maybe_resched_syscall_exit() {
    if !USE_OWN_STACK.load(Ordering::Acquire) {
        return;
    }
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return;
    }
    // SAFETY: `p` is the in-flight stackful task on this CPU (poll_to_yield
    // keeps its Box alive across the user round-trip).
    let policy_resched =
        crate::need_resched_pending(cpu) && crate::NEED_RESCHED[cpu].swap(false, Ordering::AcqRel);
    // SAFETY: p is pinned by this CPU's in-flight own-stack poll.
    let deferred_resched = unsafe { consume_syscall_exit_hint(&(*p).need_resched) }
        | crate::user_policy::take_request(cpu)
        | policy_resched
        | crate::core_sched::must_leave(cpu);
    // Both hints are cold in the ordinary syscall path.  Avoid an
    // unconditional RMW when they are clear: the per-CPU byte arrays share
    // cache lines, so `swap(false)` made independent CPUs contend on every
    // syscall even though no yield had been requested.  A request racing the
    // false load remains sticky for the next syscall exit, just as one racing
    // immediately after the old swap did.
    let backpressure = consume_syscall_exit_hint(&BACKPRESSURE_YIELD.inner[cpu].value);
    // Wake-preemption request (gated `wake_preempt`; set by `note_wake_preempt`
    // when this task woke a peer). The eligibility-correct policy lives in the
    // EEVDF scheduler; this consume site only carries the request into the pure
    // decision fn. Sticky until an actual yield (cleared below) so a spinning
    // waker's request isn't dropped before the policy fires.
    // WAKEUP_PREEMPTION off also drops a hint published before it was
    // turned off, so re-enabling cannot fire a stale request. The
    // urgent synchronous-handoff hint below is a separate channel.
    let wake_preempt = if crate::wake_preempt_enabled() {
        WAKE_PREEMPT.inner[cpu].value.load(Ordering::Acquire)
    } else {
        WAKE_PREEMPT.inner[cpu]
            .value
            .store(false, Ordering::Release);
        false
    };
    // Urgent handoffs are one-shot. Consume the hint at this syscall exit; a
    // remote wake or a wakee that already ran must not leak urgency into a
    // later unrelated syscall.
    let urgent_wake = consume_syscall_exit_hint(&URGENT_WAKE_PREEMPT.inner[cpu].value);
    // SAFETY: `p` is the live in-flight task established above.
    unsafe {
        // NOTE: deliberately NOT gated on `no_preempt`. User tasks keep CPL0
        // timer preemption disabled, but this is precisely a cooperative yield
        // at the completed syscall boundary. The timer already made the slice,
        // budget, and fair-quantum decision and published `need_resched`.
        let mut urgent_wake_sibling = false;
        let mut wake_preempt_sibling = false;
        if !deferred_resched && !backpressure && (urgent_wake || wake_preempt) {
            let started = (*p).tsc_started.load(Ordering::Acquire);
            if started != 0 {
                let current_id = crate::current_task_id().raw();
                // An exact synchronous handoff only needs the runnable probe;
                // avoid reading the cycle clock on this hottest wake path.
                urgent_wake_sibling = urgent_wake && crate::has_other_runnable_work(current_id);
                if !urgent_wake_sibling && wake_preempt {
                    let slice = (*p).slice_cycles.load(Ordering::Acquire);
                    let elapsed = narf_time::now_cycles().saturating_sub(started);
                    // If the slice elapsed between ticks, a live peer is enough
                    // to cede. Otherwise ask the installed policy whether the
                    // freshly-woken task defeats RUN_TO_PARITY protection.
                    wake_preempt_sibling = if elapsed >= slice {
                        crate::has_other_runnable_work(current_id)
                    } else {
                        crate::wake_preempt_policy_check(current_id, elapsed)
                    };
                }
            }
        }
        if !syscall_exit_yield_decision(
            deferred_resched,
            backpressure,
            wake_preempt_sibling,
            urgent_wake_sibling,
        ) {
            return;
        }
        // We are ceding: clear the sticky wake-preemption request so it doesn't
        // carry into the next slice / a different task on this CPU.
        WAKE_PREEMPT.inner[cpu]
            .value
            .store(false, Ordering::Release);
        // Re-arm the slot waker so the executor keeps us Ready and re-polls us
        // after the siblings run (mirrors try_preempt_user's pre-yield re-arm).
        {
            let g = (*p).current_waker.lock();
            if let Some(w) = g.as_ref() {
                w.wake_by_ref();
            }
        }
        // Yields via kernel_switch to the executor; returns here (with a fresh
        // tsc_started) when re-polled. Proven safe from syscall context — the
        // own-stack park paths (own_stack_park / wait4) switch out the same way.
        // A user task's system call is not preempted (`no_preempt`), so `cpu`
        // and `p` are still right.
        stops_at_user(&*p, true);
        yield_current_stackful_from(cpu, p, false, preempt_disable());
        // The dispatch has cleared it, if there was one.
        stops_at_user(&*p, false);
    }
}

/// Fold the wakes published for `cpu` into its run queue, on the running
/// task's stack as it returns to user mode. Returns whether any of them is a
/// new runnable peer of that task, which is what asks for a wake-preemption
/// decision.
///
/// A woken root of this CPU's direct handoff counts although the fold moved
/// nothing for it: see [`runnable_direct_root`]. One exception is the exact
/// synchronous wake issued on this CPU, whose waker is expected to block and
/// then switches to the root itself (`try_direct_return_to_root`). Linux
/// `preempt_sync` (`kernel/sched/fair.c`) likewise leaves a `WF_SYNC` waker
/// its CPU. Such a root is still a peer in every decision another wake or
/// the end of the protected slice asks for.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn fold_user_return_wakes(cpu: usize) -> bool {
    let activated = crate::activate_pending_wakes(cpu);
    activated != 0
        || runnable_direct_root(cpu)
            .is_some_and(|root| !crate::local_exact_wake_names(cpu, root.handle.task_id().raw()))
}

/// Finish an own-stack return to user mode with interrupts masked. A wake IPI
/// received during a syscall stays pending until here. Queue growth and policy
/// callbacks run with interrupts enabled on the task stack, after hard-IRQ
/// accounting/EOI; the final masked recheck closes the late-IPI return window.
///
/// # Safety
/// Called only immediately before an architecture return to user mode, on the
/// current task's kernel stack, after dropping all locks and hard-IRQ guards.
/// The caller must keep interrupts masked through the final register restore.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub unsafe fn finish_user_return() {
    if !USE_OWN_STACK.load(Ordering::Acquire) {
        return;
    }
    loop {
        let cpu = this_cpu();
        let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if p.is_null() {
            return;
        }
        // SAFETY: the in-flight own-stack poll pins p until this return ends.
        let task = unsafe { &*p };
        if !task.user_preempt.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: all exit work has completed and the caller restores user IF.
        unsafe { narf_arch::disable_interrupts() };
        // The interrupted kernel code may have held raw RCU references.
        // It has unwound here. Check for wakes after the report can queue work.
        report_deferred_user_tick(cpu);
        let deferred = narf_lib::deferred_wake::has_pending_local();
        let mut notified = crate::wake_notification_pending(cpu);
        // The last word on who is in user mode beside whom (`core_sched`): with
        // interrupts masked, an eviction after this load interrupts user mode.
        let requested = crate::need_resched_pending(cpu)
            || task.need_resched.load(Ordering::Acquire)
            || crate::core_sched::must_leave(cpu);
        let reconsider_at = task.wake_preempt_at.load(Ordering::Acquire);
        let reconsider = reconsider_at != 0 && narf_time::now_cycles() >= reconsider_at;
        if !deferred && !notified && !requested && !reconsider {
            return;
        }
        // SAFETY: on the task stack after EOI, with no locks/IRQ guards held.
        // User tasks prohibit involuntary kernel-mode preemption.
        unsafe { narf_arch::enable_interrupts() };
        if deferred {
            narf_lib::deferred_wake::drain_and_wake();
            if this_cpu() != cpu {
                // A foreign waker may yield; ownership after resume is local
                // to the new CPU, not the CPU whose deferred batch we took.
                continue;
            }
            notified |= crate::wake_notification_pending(cpu);
        }
        let woken = notified && fold_user_return_wakes(cpu);
        // Linux wakeup_preempt_fair skips a second decision when rescheduling
        // is already requested. Activation still runs first, so the executor
        // sees every published wake before selecting the next task.
        let resched_pending =
            crate::need_resched_pending(cpu) || task.need_resched.load(Ordering::Acquire);
        if resched_pending || !crate::wake_preempt_enabled() {
            // WAKEUP_PREEMPTION off: wakes are still folded above so the
            // executor sees them, but no wake-preemption decision is
            // taken and no deferred deadline is armed or kept.
            task.wake_preempt_at.store(0, Ordering::Release);
        } else if woken || reconsider {
            let started = task.tsc_started.load(Ordering::Acquire);
            let elapsed = narf_time::now_cycles().saturating_sub(started);
            let decision =
                crate::wake_preempt_policy_decision(crate::current_task_id().raw(), elapsed);
            let deadline = match decision {
                crate::policy::WakePreemption::Now => {
                    crate::resched_current();
                    0
                }
                crate::policy::WakePreemption::After(at) if at > elapsed => {
                    started.saturating_add(at)
                }
                _ => 0,
            };
            task.wake_preempt_at.store(deadline, Ordering::Release);
        }
        // SAFETY: same completed own-stack return boundary as this function.
        unsafe { maybe_resched_syscall_exit() };
        // A switch can migrate this task. Re-read CPU and current ownership.
    }
}

/// The part of [`finish_user_return`] for a task that enters user mode without
/// returning to it: its first entry, and the entry into the program of an exec.
/// A task that was evicted from its core since it was dispatched
/// (`core_sched`), or has used up its `cpu.max`, goes back to the executor first.
///
/// Returns with interrupts masked, and the caller enters user mode without
/// unmasking them: an eviction from here on interrupts user mode.
///
/// # Safety
/// As [`finish_user_return`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub unsafe fn settle_core_before_user_entry() {
    loop {
        // SAFETY: the caller goes on to an entry that restores the user's
        // interrupt state.
        unsafe { narf_arch::disable_interrupts() };
        let cpu = this_cpu();
        let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if p.is_null() || !USE_OWN_STACK.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: the in-flight own-stack poll pins the current task.
        let requested = unsafe { (*p).need_resched.load(Ordering::Acquire) };
        if !requested && !crate::core_sched::must_leave(cpu) {
            return;
        }
        // SAFETY: on the task's own stack with no lock held, per the contract.
        unsafe {
            narf_arch::enable_interrupts();
            maybe_resched_syscall_exit();
        }
    }
}

/// Whether the current task has to pass through the executor before it runs
/// guest code: the scheduler's part of Linux `xfer_to_guest_mode_work_pending`,
/// which `kvm_vcpu_exit_request` asks with interrupts masked right before the
/// entry. A request that comes after that ends the guest's turn by its
/// interrupt. The caller then leaves for the executor and says so with
/// [`resched_requests_served`], or it would be told to go for ever.
///
/// A wake that nobody has looked at yet counts too, and a timer softirq that
/// has not run: Linux takes in both on the way out of the interrupt that brings
/// them, here the executor does. That interrupt is over, so nothing else would
/// end the guest's turn for them.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn guest_entry_must_wait() -> bool {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        // Nothing to switch from: a kernel test, or a boot without own stacks.
        return false;
    }
    crate::core_sched::must_leave(cpu)
        || crate::need_resched_pending(cpu)
        || crate::user_policy::request_pending(cpu)
        || crate::wake_notification_pending(cpu)
        || narf_lib::deferred_wake::has_pending_local()
        || narf_time::softirq_pending_local()
        // SAFETY: the in-flight own-stack poll pins the current task.
        || unsafe { (*p).need_resched.load(Ordering::Acquire) }
}

/// The current task is on its way to the executor, which is what those asked for
/// whom [`guest_entry_must_wait`] speaks (Linux `__schedule` clears
/// `TIF_NEED_RESCHED`). What comes after this call counts again. The mark of an
/// eviction stays: only the next pick clears it.
///
/// Between two turns of its guest the task holds nothing that others wait for, so
/// `cpu.max` may keep it out as on the way to user mode
/// (`xfer_to_guest_mode_handle_work` runs `throttle_cfs_rq_work` too). The next
/// dispatch ends that.
pub fn resched_requests_served() {
    let cpu = this_cpu();
    crate::clear_need_resched(cpu);
    let _ = crate::user_policy::take_request(cpu);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if !p.is_null() {
            // SAFETY: the in-flight own-stack poll pins the current task.
            stops_at_user(unsafe { &*p }, true);
        }
    }
}

/// Take in the wakes that this CPU has been told of since its executor last did,
/// for a task that is about to ask [`guest_entry_must_wait`]. The mark of a wake
/// outlasts it when the task is queued already, for up to a round of the
/// executor, and would keep the guest out all that time. A wake that does bring
/// work has the executor pick again, as any interrupt during the guest's turn
/// does.
///
/// Called on the task's own stack, with interrupts enabled and no lock held.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline(never)]
pub fn settle_wakes_before_guest() {
    if CURRENT_STACKFUL_TASK.inner[this_cpu()]
        .load(Ordering::Acquire)
        .is_null()
    {
        return;
    }
    if narf_lib::deferred_wake::has_pending_local() {
        narf_lib::deferred_wake::drain_and_wake();
    }
    // A foreign waker may have yielded, so not before.
    let cpu = this_cpu();
    if crate::wake_notification_pending(cpu) && fold_user_return_wakes(cpu) {
        crate::resched_current();
    }
}

/// Clone the executor slot-`Waker` of the CURRENT stackful task on this CPU
/// (the one `poll_to_yield` stashed). The own-stack park path registers THIS
/// waker with the relevant event source (timer wheel / futex queue / serial
/// IRQ / wait-child) so firing it sets the task's `awake` flag and the executor
/// re-polls — the per-task-own-stack analog of the longjmp poll's `cx.waker()`.
/// `None` if no stackful task is current (e.g. kernel-test context).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn current_stackful_waker() -> Option<Waker> {
    // Moved between the two lookups, a kernel task would get the waker of
    // whichever task runs on the CPU it left, and never be woken itself.
    let _stay = preempt_disable();
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    if p.is_null() {
        return None;
    }
    // SAFETY: in-flight task on this CPU; `current_waker` is an IrqSafeSpinLock.
    unsafe { (*p).current_waker.lock().as_ref().cloned() }
}

/// Unsupported architectures have no stackful executor, so there is never a
/// current stackful task — the own-stack durable-wake arming callers make
/// (`poll`/`epoll`) simply see `None` and fall through to the legacy park.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn current_stackful_waker() -> Option<Waker> {
    None
}

/// Address spaces that outlive their tasks (`/proc/narf/mm_orphans`): the
/// current task is about to abandon its kernel stack — exit, or exec entering
/// the new image at the stack top — so no destructor of a local still live
/// on it will ever run. Hand the live part, `[rsp, top)`, to
/// [`narf_memory::as_origin::scan_abandoned_stack`], which records every
/// registered `Arc<AddressSpace>` found there and the frame that held it.
/// Returns whether one was found. Runs once per exit or exec, never on a hot
/// path; a no-op outside a stackful task.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub fn note_abandoned_stack() -> bool {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
    if p.is_null() {
        return false;
    }
    // SAFETY: `p` is this CPU's in-flight task.
    let (base, top) = unsafe { (*p).stack_bounds() };
    let rsp: u64;
    // SAFETY: reads the stack pointer only.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags))
    };
    if rsp < base || rsp >= top {
        return false;
    }
    // SAFETY: `[rsp, top)` is the live part of this task's own mapped stack.
    unsafe {
        narf_memory::as_origin::scan_abandoned_stack(
            rsp & !7,
            top & !7,
            crate::current_task_id().raw(),
            core::ptr::addr_of!(__text_start) as u64,
            core::ptr::addr_of!(__text_end) as u64,
        )
    }
}

/// [`note_abandoned_stack`] at a task exit, with the exiting space's strong
/// count.
#[cfg(target_arch = "x86_64")]
fn note_exit_address_space() {
    let (root, strong) = {
        let active = crate::active_user_as_slot().lock();
        match active.as_ref() {
            Some(space) => (space.root.raw(), Arc::strong_count(space)),
            None => (0, 0),
        }
    };
    let held = note_abandoned_stack();
    if root != 0 {
        narf_memory::as_origin::note_exit(root, strong, held);
    }
}

/// Mark the CURRENT stackful task complete and `kernel_switch` out — never
/// returns (the executor observes `completed` and drops the task). The
/// per-task-own-stack replacement for the longjmp-based task exit.
///
/// # Safety
/// Called in kernel mode from the exit path on the current task's own stack.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub unsafe fn exit_current_stackful() -> ! {
    let cpu = this_cpu();
    let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    if !p.is_null() {
        note_exit_address_space();
    }
    if !p.is_null() {
        // SAFETY: in-flight task on this CPU.
        unsafe {
            // Poison the saved ctx BEFORE publishing `completed`: the exit
            // continuation never resumes, so `ctx` must never be switched
            // into again. `poll_to_yield`'s completed-guard already refuses
            // to switch into a completed task; the zeroed `rip` makes any
            // path that slips past it trip `guard_switch_into` with
            // attribution instead of resuming a consumed continuation.
            poison_context(&raw mut (*p).ctx);
            (*p).completed.store(true, Ordering::Release);
            let exec_ctx = (*p).exec_ctx.load(Ordering::Acquire);
            // The scopes of a task end with it, whatever of its stack is given up here.
            let _ = narf_memory::context::leave_scopes();
            CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
            if !exec_ctx.is_null() {
                // Save the abandoned continuation into this CPU's dead
                // scratch slot, NOT the dying task's `ctx`: the executor
                // drops the `Box<KernelTask>` right after observing
                // `completed`, and the box must never be a save target once
                // `completed` is published (see EXIT_SCRATCH_CTX).
                let scratch = EXIT_SCRATCH_CTX.inner[cpu].get();
                if direct_handoff_active(cpu) {
                    narf_lib::sync::without_interrupts(|| {
                        // A completed target has no continuation to resume.
                        // Reuse the ordinary bounded root-return checks, but
                        // save only into dead scratch storage so ctx remains
                        // poisoned. Success never returns to this exit frame.
                        if try_direct_return_to_root(cpu, p, scratch) {
                            panic!("completed direct target resumed from exit scratch");
                        }
                        // SAFETY: p is the completed live direct target.
                        finish_direct_handoff(cpu, p, false);
                        // SAFETY: exec_ctx non-null; root executor populated it.
                        guard_switch_into("exit_current_stackful:exec_ctx", &*exec_ctx);
                        // SAFETY: scratch is write-only and exec_ctx is live.
                        kernel_switch(scratch, exec_ctx);
                    });
                } else {
                    // SAFETY: exec_ctx non-null (checked); executor populated it.
                    guard_switch_into("exit_current_stackful:exec_ctx", &*exec_ctx);
                    kernel_switch(scratch, exec_ctx);
                }
            }
            // A completed task must never be switched back into.
            panic!(
                "exit_current_stackful cpu={cpu}: executor switched back into a \
                 COMPLETED task (or exec_ctx was null at exit) — slot-drop \
                 ordering violated"
            );
        }
    }
    // No stackful task current at an exit site: this CPU has lost its
    // executor continuation and can never reschedule — going quiet here
    // used to be a silent spin-loop that presented as "task N never
    // scheduled again". Panic with attribution instead.
    panic!("exit_current_stackful cpu={cpu}: no CURRENT stackful task at exit — lost executor continuation");
}

/// Fallback stub for architectures without the stackful executor.
///
/// # Safety
/// This function is not supported on architectures without stackful switching
/// and will panic.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub unsafe fn exit_current_stackful() -> ! {
    unreachable!("own-stack is not supported on this architecture");
}

// The earlier preempt_yield_stub + preempt_yield_stub_body +
// PENDING_YIELD_TASK design (IRET-rewrite) has been retired —
// see `try_preempt` above. The new design switches directly from
// inside the trap handler via kernel_switch, relying on the
// existing trap-handler return path (common_trap pops GPRs +
// iretq) to resume the task at its pre-trap RIP when the
// executor switches back in. No frame rewrite, no synthetic
// stub, no lossy-stack reset.

// ── Cooperative-executor adapter ──────────────────────────────────
//
// Wraps a `KernelTask` in a `Future` so the existing
// `run_until_empty` cooperative executor can drive it without
// any restructuring. The adapter's `poll()` allocates an
// `exec_ctx` on the cooperative executor's stack, switches into
// the stackful task, and forwards whatever the task returned.
//
// Phase 1c: this plumbing alone does NOT preempt busy-loops —
// if the inner future busy-loops on the task's stack we still
// wedge. Phase 2 (timer-driven preemption) is what wins; this
// adapter sets up the structural slot the timer ISR will use to
// find the task and save its trap-frame state into.

/// Future that drives a `KernelTask` from inside the cooperative
/// executor. Spawned via `spawn_stackful` — `Future` impl below
/// just calls `poll_to_yield` and forwards the result.
pub struct StackfulAdapter {
    // `ManuallyDrop` so the reclaim path can move the `Box<KernelTask>` out
    // and hand it to RCU for deferred free instead of dropping it inline —
    // see `impl Drop for StackfulAdapter`.
    inner: core::mem::ManuallyDrop<TcbBox<KernelTask>>,
}

impl Drop for StackfulAdapter {
    /// Reclaim the inner `KernelTask` through RCU, not synchronously. A raw
    /// `*mut KernelTask` loaded from a per-CPU `CURRENT_STACKFUL_TASK` slot
    /// on another CPU (in `try_preempt` / syscall-exit / user-state publish)
    /// must not be freed until that CPU passes a quiescent point, or it would
    /// write a `kernel_switch` save / trap frame through freed memory (the
    /// executor-dispatch rip≈0x3 use-after-free). We clear the slots
    /// synchronously (so no CPU newly derefs the task), then defer the
    /// memory free one grace period; the executor's per-round
    /// `narf_rcu::advance_epoch_if_pending` keeps that grace period
    /// finite.
    fn drop(&mut self) {
        // SAFETY: `inner` is live here and never touched after this take
        // (the field's own drop glue is a no-op under `ManuallyDrop`).
        let task = unsafe { core::mem::ManuallyDrop::take(&mut self.inner) };
        // A task dropped mid-park (budget kill, revoked cap) never unwinds:
        // unlink what is on its stack while that is still mapped.
        task.detach_from_stack();
        task.unbind_wake_cell();
        task.clear_current_slots();
        // This is the RCU-deferred reclaim: after the grace period below the
        // stack is provably unreferenced by any CPU, so authorise `Drop` to
        // recycle it into the per-CPU stack cache instead of freeing it to the
        // buddy. No other `KernelTask` free path sets this, so a stack can only
        // re-enter the cache once it is safe.
        task.mark_stack_recyclable();
        // The task payload and its future are arena storage; the
        // RCU deferral wraps the arena box in a heap box purely
        // as the retire vehicle (the wrapper/header allocation
        // is the RCU crate's, named in the census).
        narf_rcu::retire_box(narf_lib::sync::shared_box(task));
    }
}

impl core::fmt::Debug for StackfulAdapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StackfulAdapter")
            .field("inner", &self.inner)
            .finish()
    }
}

impl StackfulAdapter {
    pub fn new<F>(future: F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self {
            inner: core::mem::ManuallyDrop::new(KernelTask::new(future)),
        }
    }

    /// Construct with explicit options (slice + CPL0/CPL3 preemption policy +
    /// stack size). Used by `spawn_stackful_with_options`.
    /// Caller must invoke `apply_options` after construction to
    /// commit the options to the inner task — kept as a
    /// separate step so the StackfulOptions struct can stay
    /// `Copy`.
    pub fn with_options<F>(future: F, opts: crate::StackfulOptions) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // A declared-domain task keeps a FRAME stack: FRAME is
        // open inside its scope, and a domain-keyed stack would
        // need seeded fresh-context rights to survive its first
        // push under neutral dispatcher rights. The reported
        // domain (opts.domain, e.g. USERSPACE_K) keeps its keyed
        // stack exactly as before.
        let stack_domain = if opts.declared_domain.is_some() {
            narf_lib::id::DomainId::FRAME
        } else {
            opts.domain
        };
        Self::configured(
            KernelTask::with_stack_size_in_domain(future, opts.stack_bytes, stack_domain),
            opts,
        )
    }

    /// [`Self::with_options`] that gives `future` back when there is no memory
    /// for a stack.
    pub(crate) fn try_with_options<F>(future: F, opts: crate::StackfulOptions) -> Result<Self, F>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let stack_domain = if opts.declared_domain.is_some() {
            narf_lib::id::DomainId::FRAME
        } else {
            opts.domain
        };
        match try_acquire_kernel_stack_in_domain(opts.stack_bytes, stack_domain) {
            Ok(stack) => Ok(Self::configured(KernelTask::on_stack(future, stack), opts)),
            Err(_) => Err(future),
        }
    }

    fn configured(mut task: TcbBox<KernelTask>, opts: crate::StackfulOptions) -> Self {
        task.set_declared_domain(opts.declared_domain);
        let inner = core::mem::ManuallyDrop::new(task);
        let me = Self { inner };
        // Cache opts on the adapter for `apply_options` — keep
        // a simple atomic-set pattern; opts are tiny.
        me.inner.set_slice_cycles(opts.slice_cycles);
        #[cfg(feature = "instruction-quantum")]
        me.inner.set_instruction_limit(opts.instruction_limit);
        me.inner.set_no_preempt(opts.no_preempt);
        me.inner.set_user_preempt(opts.user_preempt);
        me.inner
            .set_active_domain(opts.declared_domain.unwrap_or(opts.domain));
        me
    }

    /// The thread of a program for `future`, on `stack` or, if the kernel starts it by
    /// itself, on one that nobody is charged for.
    pub(crate) fn with_user_scheduling<F>(
        future: F,
        stack: Option<UserStack>,
        control: TcbArc<crate::user_policy::UserControl>,
    ) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let opts = user_task_options();
        let mut adapter = match stack {
            Some(UserStack { stack, memory }) => {
                let mut task = KernelTask::on_stack(future, stack);
                task._stack_memory = memory;
                Self::configured(task, opts)
            }
            None => Self::with_options(future, opts),
        };
        adapter.inner.user_scheduling = Some(control);
        adapter
    }

    /// Apply any pending option changes that haven't been
    /// committed to the inner KernelTask. `with_options` already
    /// applies on construction; this method is a no-op kept for
    /// API symmetry with future mutator paths.
    pub fn apply_options(&mut self) {
        // Currently a no-op (with_options applies inline). Kept
        // so callers in `lib.rs` have a stable post-construction
        // hook.
    }
}

impl Future for StackfulAdapter {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: `Self` is structurally pinned, but we never
        // move `inner` (it's behind a `Box`); we re-borrow as
        // `&mut` to call `poll_to_yield`. The exec_ctx lives on
        // the executor's stack frame for the duration of this
        // poll — the task switches back before `poll` returns,
        // so exec_ctx never escapes.
        //
        // Pass `cx.waker()` into poll_to_yield. It plumbs through
        // KernelTask::current_waker → the Context that
        // task_body_rust uses to poll the inner future. That
        // way, when the inner future does `yield_now().await`
        // (which calls cx.waker().wake_by_ref() before returning
        // Pending), the executor's slot.awake flag flips and we
        // get re-polled next round. NO unconditional re-arm
        // here — only re-arm if the inner future asks for it,
        // otherwise busy-looping pumps would starve everyone else.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            // SAFETY: `StackfulAdapter` has no structurally-pinned fields we
            // move out of here — `inner` stays behind its `Box` and we only
            // take a `&mut` to call `poll_to_yield`, so the pin guarantee on
            // `self` is upheld.
            // SAFETY: Valid memory or trusted environment
            let this = unsafe { self.get_unchecked_mut() };
            // End the lock guard's temporary scope before `bind_wake_cell`
            // takes the same lock.
            let needs_wake_cell = this.inner.wake_cell.lock().is_none();
            if needs_wake_cell {
                if let Some(cell) = crate::scheduler_wake_cell(cx.waker()) {
                    this.inner.bind_wake_cell(cell);
                }
            }
            // Use this CPU's PERSISTENT resume-context slot, not a
            // stack local. The task stashes this pointer in its
            // `exec_ctx` and switches back to it on yield/preempt; a
            // stack-local address would dangle once this poll returns
            // and a late switch-back could restore selector garbage as
            // the resume rip (see EXEC_CTX). The slot is single-CPU and
            // non-re-entrant (top-level executor only).
            let cpu = this_cpu();
            // SAFETY: only this CPU touches `EXEC_CTX.inner[cpu]`, and
            // StackfulAdapters are never polled nested, so there is no
            // concurrent or aliasing `&mut` to this slot. The borrow ends
            // when `poll_to_yield` returns (the task has switched back).
            let exec_ctx: &mut KernelContext = unsafe { &mut *EXEC_CTX.inner[cpu].get() };
            // SAFETY: Valid memory or trusted environment
            unsafe { this.inner.poll_to_yield(exec_ctx, cx.waker()) }
        }
    }
}

// Tests are inline below — same gating as the kernel_ctx smokes.

/// Guarded-stack tests (`scheduler/kstack`): a real overflow must end on the
/// guard and be reported, and the wake path's measured stack cost.
#[cfg(feature = "kernel-test")]
pub mod kstack_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// One ~256-byte frame per level, kept alive by `black_box`, with work
    /// after the call so it cannot become a loop.
    #[inline(never)]
    fn recurse(depth: u64, stop: u64, at_bottom: &mut dyn FnMut()) -> u64 {
        let frame = core::hint::black_box([depth; 32]);
        if depth == stop {
            at_bottom();
            return frame[1];
        }
        recurse(depth + 1, stop, at_bottom).wrapping_add(core::hint::black_box(frame[3]))
    }

    /// Recurses until the stack runs out.
    struct Overflow;
    impl Future for Overflow {
        type Output = ();
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            core::hint::black_box(recurse(0, u64::MAX, &mut || {}));
            Poll::Ready(())
        }
    }

    /// A task that recurses off the bottom of its stack must fault on the
    /// guard below it and be reported (here: retired, because the test armed
    /// the expectation; otherwise the report panics). Before guard pages the
    /// same recursion wrote straight into the frame below the stack.
    fn smoke_kstack_overflow_faults_on_guard() -> TestResult {
        let mut task = KernelTask::new(Overflow);
        let (base, _top) = task.stack_bounds();
        __arm_overflow_expectation(base);
        #[allow(clippy::default_constructed_unit_structs)]
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: single-threaded test; the task is driven only from here.
        let result = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        __arm_overflow_expectation(0);
        let Some(fault) = __overflow_seen() else {
            return TestResult::Fail("overflow was not reported by the guard fault");
        };
        if fault >= base || base - fault > narf_memory::kstack::KSTACK_MAX_BYTES as u64 {
            return TestResult::Fail("reported fault is not in the guard below the stack");
        }
        if result != Poll::Ready(()) {
            return TestResult::Fail("overflowed task was not retired");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/kstack", smoke_kstack_overflow_faults_on_guard);

    static PARKED_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<Waker>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    static PLAIN_HW: AtomicUsize = AtomicUsize::new(0);
    static WAKE_HW: AtomicUsize = AtomicUsize::new(0);
    static STACK_LEN: AtomicUsize = AtomicUsize::new(0);

    /// Parks once, recording its scheduler waker; completes when woken.
    struct ParkOnce(bool);
    impl Future for ParkOnce {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            if this.0 {
                return Poll::Ready(());
            }
            *PARKED_WAKER.lock() = Some(cx.waker().clone());
            this.0 = true;
            Poll::Pending
        }
    }

    /// Recursion depth used for both runs: ~14 KiB of the default stack.
    const DEPTH: u64 = 48;

    /// The wake path run at depth on a task stack, the way a wake from an
    /// interrupt landing on a deep syscall stack runs: IRQs masked, real
    /// scheduler waker of a parked task, full `wake_by_ref` → placement path.
    /// Its cost is the high-water difference against the same recursion
    /// without the wake, each on a fresh zeroed stack. The wake must leave at
    /// least a quarter of the stack free.
    fn smoke_kstack_wake_path_headroom() -> TestResult {
        crate::__reset_queues_for_test();
        *PARKED_WAKER.lock() = None;
        crate::spawn(ParkOnce(false));
        crate::spawn_stackful(async {
            crate::yield_now().await;
            core::hint::black_box(recurse(0, DEPTH, &mut || {}));
            if let Some((hw, len)) = current_stackful_high_water() {
                PLAIN_HW.store(hw, Ordering::Release);
                STACK_LEN.store(len, Ordering::Release);
            }
        });
        crate::spawn_stackful(async {
            crate::yield_now().await;
            crate::yield_now().await;
            let waker = PARKED_WAKER.lock().take();
            core::hint::black_box(recurse(0, DEPTH, &mut || {
                if let Some(w) = waker.as_ref() {
                    narf_lib::sync::without_interrupts(|| w.wake_by_ref());
                }
            }));
            if let Some((hw, _)) = current_stackful_high_water() {
                WAKE_HW.store(hw, Ordering::Release);
            }
        });
        crate::run_until_empty();
        let (plain, wake, len) = (
            PLAIN_HW.load(Ordering::Acquire),
            WAKE_HW.load(Ordering::Acquire),
            STACK_LEN.load(Ordering::Acquire),
        );
        narf_console::klog!(
            "[kstack] wake path at depth: plain {} B, with wake {} B, wake cost {} B, stack {} B",
            plain,
            wake,
            wake.saturating_sub(plain),
            len
        );
        if plain == 0 || wake == 0 || len == 0 {
            return TestResult::Fail("high-water marks not recorded");
        }
        if wake <= plain {
            return TestResult::Fail("wake at depth used no stack: not measured");
        }
        if wake > len - len / 4 {
            return TestResult::Fail("wake path at depth left under a quarter of the stack");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/kstack", smoke_kstack_wake_path_headroom);
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    #[cfg(feature = "instruction-quantum")]
    fn smoke_instruction_slice_preserves_credit_across_peer_execution() -> TestResult {
        use crate::instructions::Sample;
        let task = KernelTask::new(async {});
        task.instruction_slice_active.store(true, Ordering::Release);
        *task.instruction_started.lock() = Some(Sample::for_test(100));
        instruction_switch_using(&task, false, || Some(Sample::for_test(140)));
        instruction_switch_using(&task, true, || Some(Sample::for_test(1140)));
        if instruction_elapsed_using(&task, || Some(Sample::for_test(1160))) != Some(60) {
            return TestResult::Fail(
                "peer execution spent or refunded the source instruction allowance",
            );
        }
        instruction_switch_using(&task, false, || None);
        if task.instruction_used.load(Ordering::Acquire) != u64::MAX {
            return TestResult::Fail("missing clock manufactured instruction credit");
        }
        task.instruction_slice_active
            .store(false, Ordering::Release);
        if slice_expired_unit_aware(&task, 0, 100) {
            return TestResult::Fail("inactive instruction state changed a time-mode slice");
        }
        TestResult::Pass
    }
    #[cfg(feature = "instruction-quantum")]
    kernel_test_in!(
        "scheduler/instructions",
        smoke_instruction_slice_preserves_credit_across_peer_execution
    );

    fn smoke_preempt_disable_nests_and_unwinds() -> TestResult {
        let before = preempt_count();
        {
            let outer = preempt_disable();
            if preempt_count() != before + 1 {
                return TestResult::Fail("outer preempt depth not published");
            }
            {
                let inner = preempt_disable();
                if preempt_count() != before + 2 {
                    return TestResult::Fail("nested preempt depth not published");
                }
                drop(inner);
            }
            if preempt_count() != before + 1 {
                return TestResult::Fail("nested preempt depth did not unwind");
            }
            drop(outer);
        }
        if preempt_count() != before {
            return TestResult::Fail("preempt depth leaked after guard drop");
        }
        TestResult::Pass
    }

    #[cfg(target_arch = "aarch64")]
    fn smoke_aarch64_preempt_mode_policy_separates_el0_el1() -> TestResult {
        // EL0 requires both own-stack lifetime and explicit user eligibility;
        // the CPL0-style no_preempt flag intentionally does not suppress it.
        if aarch64_preempt_mode_allowed(0, false, true, false)
            || aarch64_preempt_mode_allowed(0, true, false, false)
            || !aarch64_preempt_mode_allowed(0, true, true, true)
        {
            return TestResult::Fail("EL0 preemption eligibility mismatch");
        }
        // EL1h is controlled only by no_preempt, preserving run-to-completion
        // syscalls for user tasks while allowing explicitly preemptible kthreads.
        if !aarch64_preempt_mode_allowed(5, false, false, false)
            || aarch64_preempt_mode_allowed(5, true, true, true)
        {
            return TestResult::Fail("EL1 preemption eligibility mismatch");
        }
        TestResult::Pass
    }

    /// A future that increments a counter and returns Ready
    /// immediately. Used to verify the stackful path completes
    /// a trivial future in one shot.
    struct TrivialFuture {
        counter: &'static AtomicU32,
    }
    impl Future for TrivialFuture {
        type Output = ();
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.counter.fetch_add(1, Ordering::Release);
            Poll::Ready(())
        }
    }

    /// Drive a trivial future to completion via the stackful
    /// path. Verifies kernel_switch round-trips the executor ↔
    /// task transitions correctly.
    fn smoke_stackful_trivial_future_completes() -> TestResult {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        COUNTER.store(0, Ordering::Release);
        let mut task = KernelTask::new(TrivialFuture { counter: &COUNTER });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: single-threaded test; no preemption.
        let result = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if result != Poll::Ready(()) {
            return TestResult::Fail("expected Ready on first poll");
        }
        if COUNTER.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("counter not bumped");
        }
        TestResult::Pass
    }

    /// An exception continuation must remain IRQ-masked while its task is
    /// parked, but the executor must run IRQ-enabled so the completion source
    /// can wake it. Exercise the real stack switch in both directions.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_masked_exception_park_restores_irq_states() -> TestResult {
        use core::sync::atomic::AtomicBool;

        static RESUMED_MASKED: AtomicBool = AtomicBool::new(false);

        struct MaskedPark;
        impl Future for MaskedPark {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                // Model an interrupt-gate page-fault continuation.
                // SAFETY: the scheduler boundary below restores this exact
                // task masked; the test unmasks before completing.
                unsafe { narf_arch::disable_interrupts() };
                // SAFETY: task_body_rust published this task and its executor
                // context before polling the future.
                unsafe { yield_current_stackful() };
                RESUMED_MASKED.store(!narf_arch::interrupts_enabled(), Ordering::Release);
                // Production returns through iret/eret, which restores the
                // saved user interrupt state. This synthetic future has no
                // exception epilogue, so restore it explicitly.
                // SAFETY: balances the test-only disable above.
                unsafe { narf_arch::enable_interrupts() };
                Poll::Ready(())
            }
        }

        if !narf_arch::interrupts_enabled() {
            return TestResult::Skip("test executor started with IRQs masked");
        }
        RESUMED_MASKED.store(false, Ordering::Release);
        let mut task = KernelTask::new(MaskedPark);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // SAFETY: single test-owned task and executor context.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("masked task did not park");
        }
        if !narf_arch::interrupts_enabled() {
            return TestResult::Fail("executor inherited masked exception IRQ state");
        }
        // SAFETY: resumes the same live task continuation.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("masked task did not complete after resume");
        }
        if !RESUMED_MASKED.load(Ordering::Acquire) {
            return TestResult::Fail("exception continuation resumed with IRQs enabled");
        }
        if !narf_arch::interrupts_enabled() {
            return TestResult::Fail("completed task leaked a masked IRQ state");
        }
        TestResult::Pass
    }

    /// A cooperative stack switch must carry hardware-domain state with the
    /// task while restoring the executor's prior neutral state. This exercises
    /// the same architecture primitive used by involuntary preemption after a
    /// trap prologue has neutralised rights.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_switch_preserves_domain_state() -> TestResult {
        use core::sync::atomic::AtomicBool;
        use narf_arch::x86_64::{pcid, pks, Pks};
        use narf_arch::DomainPrimitive;
        use narf_lib::id::DomainId;

        static RESUMED_CONFINED: AtomicBool = AtomicBool::new(false);

        // The body drives `Pks::` primitives directly, so it needs the PKS
        // backend specifically — not merely *some* domain backend. Accepting
        // PCID here let the test run on a CPU without PKS, where those calls
        // are inert: the confinement it then asserts could never be observed.
        // A PCID equivalent would have to compare CR3/PCID across the switch;
        // there is no such test yet.
        if !pks::is_active() {
            let _ = pcid::is_active();
            return TestResult::Skip("PKS backend not active (this test drives PKS directly)");
        }

        struct DomainYield {
            phase: u8,
            saved: Option<pks::SavedPkrs>,
        }

        impl Future for DomainYield {
            type Output = ();

            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                if self.phase == 0 {
                    // SAFETY: the kernel test runs at CPL0; FRAME remains
                    // accessible and the saved value is restored below.
                    self.saved = Some(unsafe {
                        Pks::enter_domain(DomainId::FRAME.raw(), DomainId::BPF.raw())
                    });
                    self.phase = 1;
                    return Poll::Pending;
                }

                let resumed_confined = if pks::is_active() {
                    // SAFETY: PKS is live by the branch condition.
                    let bpf = unsafe { pks::get_rights(DomainId::BPF.raw()) };
                    // SAFETY: same precondition.
                    let caps = unsafe { pks::get_rights(DomainId::CAPS.raw()) };
                    bpf == pks::DomainRights::ALLOW_ALL && caps.no_access
                } else {
                    // PCID(domain) = domain + 1.
                    // SAFETY: CPL0 kernel test.
                    (unsafe { narf_arch::x86_64::cr::read_cr3() } & 0xfff)
                        == DomainId::BPF.raw() as u64 + 1
                };
                RESUMED_CONFINED.store(resumed_confined, Ordering::Release);

                if let Some(saved) = self.saved.take() {
                    // SAFETY: balances the first poll's enter on the resumed
                    // task continuation.
                    unsafe { Pks::exit_domain(saved) };
                }
                Poll::Ready(())
            }
        }

        // SAFETY: active backend established above.
        let executor_before = unsafe { Pks::save() };
        RESUMED_CONFINED.store(false, Ordering::Release);
        let mut task = KernelTask::new(DomainYield {
            phase: 0,
            saved: None,
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // SAFETY: single test-owned task/context, no concurrent poll.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("domain task did not yield");
        }
        // SAFETY: active backend; the executor must have recovered its entry
        // state rather than inheriting BPF confinement.
        if unsafe { Pks::save() } != executor_before {
            return TestResult::Fail("executor inherited task domain state");
        }

        // SAFETY: same live task/context as the first switch round-trip.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("domain task did not complete after resume");
        }
        if !RESUMED_CONFINED.load(Ordering::Acquire) {
            return TestResult::Fail("task domain state was not restored on resume");
        }
        // SAFETY: active backend.
        if unsafe { Pks::save() } != executor_before {
            return TestResult::Fail("task domain state leaked after completion");
        }
        TestResult::Pass
    }

    /// A future that returns Pending the first N times, then
    /// Ready. Verifies the executor ↔ task switch cycle works
    /// across multiple yields.
    struct CountdownFuture {
        remaining: u32,
        counter: &'static AtomicU32,
    }
    impl Future for CountdownFuture {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.counter.fetch_add(1, Ordering::Release);
            if self.remaining == 0 {
                Poll::Ready(())
            } else {
                self.remaining -= 1;
                Poll::Pending
            }
        }
    }

    fn smoke_stackful_multi_yield_then_complete() -> TestResult {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        COUNTER.store(0, Ordering::Release);
        let mut task = KernelTask::new(CountdownFuture {
            remaining: 3,
            counter: &COUNTER,
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // First three polls should be Pending, fourth Ready.
        for expected_count in 1..=3 {
            // SAFETY: same.
            let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
            if r != Poll::Pending {
                return TestResult::Fail("expected Pending while counter < 4");
            }
            if COUNTER.load(Ordering::Acquire) != expected_count {
                return TestResult::Fail("counter mismatch on Pending iteration");
            }
        }
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Ready(()) {
            return TestResult::Fail("expected Ready after countdown");
        }
        if COUNTER.load(Ordering::Acquire) != 4 {
            return TestResult::Fail("final counter wrong");
        }
        TestResult::Pass
    }

    /// A cooperative-yield primitive must hand the CPU to a runnable sibling.
    /// Two own-stack tasks that each record their id then yield must therefore
    /// INTERLEAVE — the first task's yield lets the second run before the first
    /// runs again. Driven by real executor rounds so task identity and the
    /// runnable-peer hint match production.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn yield_interleaves_siblings(yield_fn: fn() -> bool, direct_user_tasks: bool) -> TestResult {
        extern crate alloc;
        use alloc::sync::Arc;
        use core::future::Future;
        use core::pin::Pin;
        use core::sync::atomic::AtomicUsize;
        use core::task::{Context, Poll};
        use narf_memory::AddressSpace;

        // The user fixture drives run_until_empty, whose resident set must be
        // this finite graph. Stage::Late pumps or a previous smoke's sleepers
        // would otherwise keep that call waiting after both yielders finish.
        crate::__reset_queues_for_test();

        const N: usize = 4;
        static ORDER: [AtomicU32; 2 * N] = [const { AtomicU32::new(0xff) }; 2 * N];
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        static DONE: AtomicUsize = AtomicUsize::new(0);
        SEQ.store(0, Ordering::Release);
        DONE.store(0, Ordering::Release);
        for slot in ORDER.iter() {
            slot.store(0xff, Ordering::Release);
        }

        struct Yielder {
            id: u32,
            remaining: usize,
            yield_fn: fn() -> bool,
        }
        impl Future for Yielder {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                while self.remaining > 0 {
                    let seq = SEQ.fetch_add(1, Ordering::AcqRel);
                    if seq < ORDER.len() {
                        ORDER[seq].store(self.id, Ordering::Release);
                    }
                    self.remaining -= 1;
                    // Hands the CPU to the sibling; the executor re-polls us
                    // (resume here) after the sibling runs.
                    let _ = (self.yield_fn)();
                }
                DONE.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }

        if direct_user_tasks {
            // `spawn_user` is the production path that marks ordinary user
            // tasks direct-eligible. A shared empty user root is sufficient:
            // these fixture futures never enter EL0 or touch user memory.
            // SAFETY: kernel tests execute with paging enabled.
            let address_space = Arc::new(
                unsafe { AddressSpace::new_for_user() }.expect("alloc yield test user AS"),
            );
            crate::spawn_user(
                crate::alloc_task_id(),
                Yielder {
                    id: 0,
                    remaining: N,
                    yield_fn,
                },
                crate::TaskSpec::unthrottled(),
                Arc::clone(&address_space),
            );
            crate::spawn_user(
                crate::alloc_task_id(),
                Yielder {
                    id: 1,
                    remaining: N,
                    yield_fn,
                },
                crate::TaskSpec::unthrottled(),
                address_space,
            );
        } else {
            crate::spawn_stackful(Yielder {
                id: 0,
                remaining: N,
                yield_fn,
            });
            crate::spawn_stackful(Yielder {
                id: 1,
                remaining: N,
                yield_fn,
            });
        }
        // Drive BOTH tasks to actual completion so neither is left suspended
        // mid-yield in the run queue.  The nested pump deliberately skips
        // address-space-bearing tasks, so the direct-user fixture must use the
        // outer executor just like a production user task does.
        if direct_user_tasks {
            crate::run_until_empty();
        } else {
            for _ in 0..512 {
                crate::poll_one_round();
                if DONE.load(Ordering::Acquire) == 2 {
                    break;
                }
            }
        }

        if DONE.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("yielding tasks did not complete");
        }
        let first = ORDER[0].load(Ordering::Acquire);
        let second = ORDER[1].load(Ordering::Acquire);
        if first == 0xff || second == 0xff {
            return TestResult::Fail("a yielding task never recorded");
        }
        // The first task's yield must have run the sibling before it ran again.
        if first == second {
            return TestResult::Fail("yield did not hand off to the sibling");
        }
        TestResult::Pass
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_stackful_cooperative_yield_interleaves_siblings() -> TestResult {
        yield_interleaves_siblings(super::cooperative_yield, false)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_sched_yield_current_interleaves_siblings() -> TestResult {
        let handoffs_before = direct_handoff_count();
        match yield_interleaves_siblings(super::sched_yield_current, true) {
            TestResult::Pass => {}
            other => return other,
        }
        if direct_handoff_count() <= handoffs_before {
            return TestResult::Fail("sched_yield did not use a direct local peer handoff");
        }
        TestResult::Pass
    }

    /// Stack-overflow tripwire detector: a fresh task's low-end
    /// canary is intact; scribbling any canary word (what a stack
    /// overrunning its bottom does on its way into the heap below)
    /// must be reported. Regression guard for the wl_xdg heap
    /// corruption (sys_fork's ~14 KiB frame overran the 16 KiB
    /// own-stack into an adjacent slab page — the detector is what
    /// turns that into an attributed panic instead of a slab canary
    /// trip minutes later).
    fn smoke_stack_canary_detects_bottom_scribble() -> TestResult {
        let mut task = KernelTask::new(async {});
        if task.stack_canary_clobbered().is_some() {
            return TestResult::Fail("fresh task's stack canary not intact");
        }
        // Simulate the first word an overflowing push sequence hits:
        // the HIGHEST canary word (pushes descend from the top).
        let hi = (STACK_CANARY_WORDS - 1) * 8;
        task.stack[hi..hi + 8].copy_from_slice(&0xdead_beef_dead_beefu64.to_ne_bytes());
        match task.stack_canary_clobbered() {
            Some((i, got)) if i == STACK_CANARY_WORDS - 1 && got == 0xdead_beef_dead_beef => {
                TestResult::Pass
            }
            Some(_) => TestResult::Fail("detector reported the wrong word"),
            None => TestResult::Fail("scribbled stack canary not detected"),
        }
    }

    // ── try_preempt filter coverage ─────────────────────────────────
    //
    // Build a synthetic trap-frame on the test's stack with the
    // various combinations of (vector, cs, no_preempt, slice
    // elapsed) and verify try_preempt's return matches the rules.
    // None of these should ever reach the kernel_switch — they
    // should ALL early-return false. (Real switching is exercised
    // by the round-trip test below.)

    #[cfg(target_arch = "x86_64")]
    fn zero_trap_frame() -> TrapFrame {
        zeroed_trap_frame()
    }

    /// Wrong vector → no preempt. try_preempt is gated on vector
    /// 32 (LAPIC timer) only; other IRQs and exceptions don't
    /// trigger the slice check.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_skips_non_preempt_vector() -> TestResult {
        let mut frame = zero_trap_frame();
        frame.vector = 33; // anything other than 32
        frame.cs = 0x08; // CPL=0
                         // Doesn't matter what CURRENT_STACKFUL_TASK holds — the
                         // vector check fires first.
                         // SAFETY: Valid memory or trusted environment
        let result = unsafe { try_preempt(&mut frame) };
        if result {
            return TestResult::Fail("preempted on vector != 32");
        }
        TestResult::Pass
    }

    /// User-mode trap (CPL=3) → no preempt. User-task preemption
    /// is the executor's job, not the stackful hook's.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_skips_user_mode() -> TestResult {
        let mut frame = zero_trap_frame();
        frame.vector = PREEMPT_VECTOR;
        frame.cs = 0x1b; // user CS (RPL=3)
                         // SAFETY: Valid memory or trusted environment
        let result = unsafe { try_preempt(&mut frame) };
        if result {
            return TestResult::Fail("preempted a CPL=3 trap");
        }
        TestResult::Pass
    }

    /// No stackful task on this CPU → no preempt. CURRENT_STACKFUL_TASK
    /// starts null; verify the early-return is taken cleanly.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_skips_when_no_task() -> TestResult {
        let cpu = this_cpu();
        // Belt + braces: explicitly null. Other tests may have
        // left state behind on the same CPU's slot.
        CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
        let mut frame = zero_trap_frame();
        frame.vector = PREEMPT_VECTOR;
        frame.cs = 0x08;
        // SAFETY: Valid memory or trusted environment
        let result = unsafe { try_preempt(&mut frame) };
        if result {
            return TestResult::Fail("preempted with no current task");
        }
        TestResult::Pass
    }

    fn smoke_rt_irq_does_not_promote_ordinary_wakes_after_rt() -> TestResult {
        crate::__reset_queues_for_test();
        let task = KernelTask::new(core::future::pending::<()>());
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        let cpu = this_cpu();
        let pending = narf_lib::sync::without_interrupts(|| {
            let previous = CURRENT_STACKFUL_TASK.inner[cpu].swap(task_ptr, Ordering::AcqRel);
            crate::publish_possible_class(cpu, crate::SchedClass::Realtime.rank());
            crate::resched_current();
            let pending = realtime_irq_pending();
            CURRENT_STACKFUL_TASK.inner[cpu].store(previous, Ordering::Release);
            crate::clear_need_resched(cpu);
            pending
        });
        crate::__reset_queues_for_test();
        if pending {
            TestResult::Fail("stale RT class summary promoted an ordinary IRQ wake")
        } else {
            TestResult::Pass
        }
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_rt_irq_does_not_promote_ordinary_wakes_after_rt
    );

    /// A guest is not entered over a wake that came right before the entry, on
    /// this CPU's list or in its deferred queue. One whose task is queued
    /// already keeps the guest out only until it is looked at.
    fn smoke_guest_entry_waits_for_wakes() -> TestResult {
        /// What [`guest_entry_must_wait`] said: with a wake on the list, after
        /// it was looked at, with a deferred wake, and after that one.
        fn ask() -> Option<[bool; 4]> {
            crate::activate_pending_wakes(this_cpu());
            resched_requests_served();
            if guest_entry_must_wait() {
                return None;
            }
            crate::notify_wake_cpu(this_cpu() as u32);
            let listed = guest_entry_must_wait();
            settle_wakes_before_guest();
            let settled = guest_entry_must_wait();
            let queued = narf_lib::deferred_wake::try_push_one(Waker::noop().clone()).is_ok();
            let deferred = queued && guest_entry_must_wait();
            settle_wakes_before_guest();
            let last = guest_entry_must_wait();
            // Another CPU's timer can come due with interrupts masked here
            // (`timer_migration`); then the answers say nothing about wakes.
            if narf_time::softirq_pending_local() {
                return None;
            }
            Some([listed, settled, deferred, last])
        }

        crate::__reset_queues_for_test();
        // One dispatch, or the mark of a cookie that another test has just made
        // would keep the guest out (`core_sched::must_leave`).
        crate::spawn_with_spec(
            async {},
            crate::TaskSpec {
                affinity: crate::affinity::Affinity::pinned(crate::affinity::CpuId(
                    this_cpu() as u32
                )),
                ..crate::TaskSpec::default()
            },
        );
        crate::run_until_empty();
        let task = KernelTask::new(core::future::pending::<()>());
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        // An interrupt may leave something else to do before they are masked.
        let answers = (0..64).find_map(|_| {
            narf_lib::deferred_wake::drain_and_wake();
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
            narf_lib::sync::without_interrupts(|| {
                let cpu = this_cpu();
                let previous = CURRENT_STACKFUL_TASK.inner[cpu].swap(task_ptr, Ordering::AcqRel);
                let answers = ask();
                CURRENT_STACKFUL_TASK.inner[cpu].store(previous, Ordering::Release);
                answers
            })
        });
        crate::__reset_queues_for_test();
        match answers {
            Some([true, false, true, false]) => TestResult::Pass,
            Some([false, ..] | [_, _, false, _]) => {
                TestResult::Fail("a guest would be entered over a wake")
            }
            Some(_) => TestResult::Fail("a wake that was looked at keeps the guest out"),
            None => TestResult::Fail("the CPU always had something else to do"),
        }
    }
    kernel_test_in!("scheduler/stackful", smoke_guest_entry_waits_for_wakes);

    /// Slice not expired → no preempt. Set tsc_started=now and
    /// slice_cycles huge; try_preempt should observe insufficient
    /// elapsed time and return false WITHOUT touching the wheel
    /// or doing a kernel_switch.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_respects_slice_budget() -> TestResult {
        // Build a fresh task. We only inspect the early-return path
        // — we don't actually let try_preempt go past the budget
        // check (the kernel_switch later would invalidate the test's
        // assumption that try_preempt returns to it).
        struct Forever;
        impl Future for Forever {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let task = KernelTask::new(Forever);
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        stamp_slice_start(&task, this_cpu());
        task.slice_cycles.store(u64::MAX / 2, Ordering::Release);
        let cpu = this_cpu();
        CURRENT_STACKFUL_TASK.inner[cpu].store(task_ptr, Ordering::Release);

        let mut frame = zero_trap_frame();
        frame.vector = PREEMPT_VECTOR;
        frame.cs = 0x08;
        // SAFETY: Valid memory or trusted environment
        let result = unsafe { try_preempt(&mut frame) };

        // Clean up before checking — keep the global pristine.
        CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);

        if result {
            return TestResult::Fail("preempted before slice expired");
        }
        TestResult::Pass
    }

    /// no_preempt opt-out → never preempt. Drivers holding HW
    /// locks across a critical section can set this to keep the
    /// timer from yanking the CPU away.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_respects_no_preempt_flag() -> TestResult {
        struct Forever;
        impl Future for Forever {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let task = KernelTask::new(Forever);
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        task.no_preempt.store(true, Ordering::Release);
        // Slice WOULD be expired (started ago, slice tiny) — only
        // the no_preempt flag should save us.
        task.tsc_started.store(0, Ordering::Release);
        task.slice_cycles.store(1, Ordering::Release);
        let cpu = this_cpu();
        CURRENT_STACKFUL_TASK.inner[cpu].store(task_ptr, Ordering::Release);

        let mut frame = zero_trap_frame();
        frame.vector = PREEMPT_VECTOR;
        frame.cs = 0x08;
        // SAFETY: Valid memory or trusted environment
        let result = unsafe { try_preempt(&mut frame) };

        CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);

        if result {
            return TestResult::Fail("preempted despite no_preempt=true");
        }
        TestResult::Pass
    }

    /// `preempt_disable` puts off the switch and not the tick (Linux
    /// `sched_tick` runs `task_tick` whatever `preempt_count` is): the policy is
    /// told of it, and a user task finds the reschedule request when it leaves
    /// the kernel.
    #[cfg(target_arch = "x86_64")]
    fn smoke_try_preempt_counts_a_tick_with_preemption_off() -> TestResult {
        static POLICY_TICKS: AtomicU32 = AtomicU32::new(0);
        #[derive(Copy, Clone, Debug)]
        struct CountsTicks;
        impl crate::Scheduler for CountsTicks {
            fn name(&self) -> &'static str {
                "counts-ticks"
            }
            fn pick_next(
                &self,
                _cpu: crate::CpuId,
                _queue: &crate::RunQueue<'_>,
            ) -> Option<crate::TaskHandle> {
                None
            }
            fn on_tick(&self, _ctx: &crate::CpuSchedContext, _queue: &crate::RunQueue<'_>) {
                POLICY_TICKS.fetch_add(1, Ordering::Relaxed);
            }
        }

        crate::__reset_queues_for_test();
        let cap: narf_capabilities::Cap<crate::SchedPolicy, narf_capabilities::Grant> =
            narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, CountsTicks).is_err() {
            return TestResult::Fail("install_scheduler(CountsTicks) failed");
        }
        let cpu = this_cpu();
        crate::clear_budget_window(cpu);
        // Something else can run, so the request below is worth a switch.
        crate::spawn(core::future::pending::<()>());
        let task = KernelTask::new(core::future::pending::<()>());
        task.set_user_preempt(true);
        task.set_slice_cycles(u64::MAX / 2);
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        let mut frame = zero_trap_frame();
        frame.vector = PREEMPT_VECTOR;
        frame.cs = 0x08;
        let saved = crate::current_sched_snapshot(cpu);
        // Masked, so that no real tick is counted.
        let (switched, ticks) = narf_lib::sync::without_interrupts(|| {
            let mut running = saved;
            running.id = crate::current_task_id();
            crate::publish_sched_snapshot(cpu, running);
            stamp_slice_start(&task, cpu);
            let previous = CURRENT_STACKFUL_TASK.inner[cpu].swap(task_ptr, Ordering::AcqRel);
            crate::resched_current();
            let before = POLICY_TICKS.load(Ordering::Relaxed);
            let stay = preempt_disable();
            let mut switched = false;
            // The hook is left out while another CPU holds this one's policy or
            // queue lock, so more than one tick may be needed.
            for _ in 0..1000 {
                // SAFETY: a zeroed frame of the timer's vector, as in the tests
                // above; the task has no executor to switch to.
                switched |= unsafe { try_preempt(&mut frame) };
                if POLICY_TICKS.load(Ordering::Relaxed) != before {
                    break;
                }
                core::hint::spin_loop();
            }
            drop(stay);
            CURRENT_STACKFUL_TASK.inner[cpu].store(previous, Ordering::Release);
            (switched, POLICY_TICKS.load(Ordering::Relaxed) - before)
        });
        crate::publish_sched_snapshot(cpu, saved);
        crate::clear_need_resched(cpu);
        crate::__reset_queues_for_test();
        if switched {
            return TestResult::Fail("the tick switched a CPU that has preemption off");
        }
        if ticks == 0 {
            return TestResult::Fail("the policy was not told of a tick with preemption off");
        }
        if !task.need_resched.load(Ordering::Acquire) {
            return TestResult::Fail("a tick with preemption off lost the reschedule request");
        }
        TestResult::Pass
    }

    /// The timer switches a kernel task out in the kernel, and neither a user
    /// task in its system call nor a CPU without a current task.
    fn smoke_preemptible_in_kernel_follows_the_current_task() -> TestResult {
        let task = KernelTask::new(core::future::pending::<()>());
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        let seen = narf_lib::sync::without_interrupts(|| {
            let slot = &CURRENT_STACKFUL_TASK.inner[this_cpu()];
            let previous = slot.swap(task_ptr, Ordering::AcqRel);
            let kernel = current_preemptible_in_kernel();
            task.set_no_preempt(true);
            let user = current_preemptible_in_kernel();
            slot.store(core::ptr::null_mut(), Ordering::Release);
            let none = current_preemptible_in_kernel();
            slot.store(previous, Ordering::Release);
            (kernel, user, none)
        });
        if seen != (true, false, false) {
            return TestResult::Fail("a preemptible task was not told from the others");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_preemptible_in_kernel_follows_the_current_task
    );

    /// A future that keeps Pending indefinitely until a static
    /// flag flips. Used to model a CPU-bound task that needs
    /// preemption to yield control.
    struct WaitOnFlag {
        flag: &'static AtomicBool,
        polls: &'static AtomicU32,
    }
    impl Future for WaitOnFlag {
        type Output = ();
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.polls.fetch_add(1, Ordering::AcqRel);
            if self.flag.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    /// poll_to_yield round-trip preserves task state across yields.
    /// Polls Pending, switches back to executor, polls again, and
    /// confirms the future's internal counter advanced — i.e., the
    /// stackful task's state survived the round trip and reached
    /// the inner future on each entry.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_pending_round_trips_preserve_state() -> TestResult {
        static FLAG: AtomicBool = AtomicBool::new(false);
        static POLLS: AtomicU32 = AtomicU32::new(0);
        FLAG.store(false, Ordering::Release);
        POLLS.store(0, Ordering::Release);

        let mut task = KernelTask::new(WaitOnFlag {
            flag: &FLAG,
            polls: &POLLS,
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // Poll N times: should always be Pending, and counter
        // advances one per poll.
        for expected in 1..=8 {
            // SAFETY: Valid memory or trusted environment
            let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
            if r != Poll::Pending {
                return TestResult::Fail("expected Pending while flag false");
            }
            if POLLS.load(Ordering::Acquire) != expected {
                return TestResult::Fail("inner future not entered on every round-trip");
            }
        }

        // Flip the flag; next poll should return Ready.
        FLAG.store(true, Ordering::Release);
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Ready(()) {
            return TestResult::Fail("expected Ready after flag set");
        }
        TestResult::Pass
    }

    /// The QSBR quiescent-state gate. `poll_to_yield` publishes, per CPU,
    /// whether a `Poll::Pending` return was an involuntary preemption so the
    /// executor can suppress `report_quiescent` (a preemption is not a
    /// quiescent point — the suspended continuation may hold raw RCU
    /// references). `take_preempted_return` reads-and-clears that signal.
    /// A cooperative yield leaves it false; the `preempted` flag `try_preempt`
    /// sets before switching out surfaces as true exactly once, and is
    /// consumed so a later cooperative yield of the same task isn't
    /// mis-attributed.
    #[cfg(target_arch = "x86_64")]
    fn smoke_preempted_return_gate_reflects_preemption() -> TestResult {
        static FLAG: AtomicBool = AtomicBool::new(false);
        static POLLS: AtomicU32 = AtomicU32::new(0);
        FLAG.store(false, Ordering::Release);
        POLLS.store(0, Ordering::Release);

        // Drain any stale per-CPU signal left by a prior test on this CPU.
        let _ = take_preempted_return();

        let mut task = KernelTask::new(WaitOnFlag {
            flag: &FLAG,
            polls: &POLLS,
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // (1) Cooperative Pending yield: `preempted` stays clear → gate false.
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Pending {
            return TestResult::Fail("expected Pending while flag false");
        }
        if take_preempted_return() {
            return TestResult::Fail("cooperative yield mis-reported as preemption");
        }

        // (2) Simulate the observable effect of `try_preempt` (preempted=true)
        // ahead of the next yield; `poll_to_yield`'s tail must surface it.
        task.preempted.store(true, Ordering::Release);
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Pending {
            return TestResult::Fail("expected Pending while flag still false");
        }
        if !take_preempted_return() {
            return TestResult::Fail("preemption not surfaced to the quiescent gate");
        }
        // (3) One-shot: the second read is false (read-and-clear).
        if take_preempted_return() {
            return TestResult::Fail("preemption signal not cleared on read");
        }
        // `poll_to_yield` must have consumed `preempted` so a later cooperative
        // yield of the same task isn't mis-attributed as a preemption.
        if task.preempted.load(Ordering::Acquire) {
            return TestResult::Fail("poll_to_yield did not consume the preempted flag");
        }
        TestResult::Pass
    }

    /// A wake that a preemption absorbs must still re-poll the task.
    ///
    /// The task wakes itself the way `yield_now` does, and a tick then
    /// preempts it before its poll returns `Pending`. The preemption sets the
    /// same wake bit, and the dispatch that resumes the continuation consumes
    /// it, so without `rearm_wake_after_preempt` the poll ends with the bit
    /// clear and the task never runs again. The virtio-net RX forwarder hung
    /// exactly this way inside its periodic `yield_now`.
    ///
    /// The preemption is real: `try_preempt` runs on the task's own stack with
    /// a timer-vector CPL0 frame, a one-cycle slice and a runnable companion
    /// on this CPU, so it switches to the executor and is resumed by it.
    #[cfg(target_arch = "x86_64")]
    fn smoke_preempt_keeps_a_pending_self_wake() -> TestResult {
        static PREEMPTED: AtomicBool = AtomicBool::new(false);
        static DONE: AtomicBool = AtomicBool::new(false);
        static STOP: AtomicBool = AtomicBool::new(false);
        // Lets a failing run wake the stranded task so it completes instead of
        // pinning the run queue for every later test.
        static RESCUE: narf_lib::sync::IrqSafeSpinLock<Option<Waker>> =
            narf_lib::sync::IrqSafeSpinLock::new(None);
        PREEMPTED.store(false, Ordering::Release);
        DONE.store(false, Ordering::Release);
        STOP.store(false, Ordering::Release);

        // Keeps `has_other_runnable_work` true so the tick may preempt.
        struct Companion;
        impl Future for Companion {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if STOP.load(Ordering::Acquire) {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        struct WakeThenPreempt {
            woke: bool,
        }
        impl Future for WakeThenPreempt {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.woke {
                    DONE.store(true, Ordering::Release);
                    return Poll::Ready(());
                }
                self.woke = true;
                *RESCUE.lock() = Some(cx.waker().clone());
                // `yield_now`: ask to be polled again...
                cx.waker().wake_by_ref();
                // ...and take the timer tick before returning `Pending`.
                let mut frame = zero_trap_frame();
                frame.vector = current_preempt_vector();
                frame.cs = 0x08;
                // SAFETY: `frame` lives on this task's own stack, as a CPL0
                // timer frame does, and this task is the CPU's current
                // stackful task inside its executor poll. Interrupts stay
                // masked across the switch as they are in the timer trap.
                let preempted =
                    narf_lib::sync::without_interrupts(|| unsafe { try_preempt(&mut frame) });
                PREEMPTED.store(preempted, Ordering::Release);
                Poll::Pending
            }
        }

        crate::spawn_stackful(Companion);
        crate::spawn_stackful_with_options(
            WakeThenPreempt { woke: false },
            crate::StackfulOptions {
                slice_cycles: 1,
                ..Default::default()
            },
        );
        for _ in 0..64 {
            crate::poll_one_round();
            if DONE.load(Ordering::Acquire) {
                break;
            }
        }
        let lost = !DONE.load(Ordering::Acquire);
        STOP.store(true, Ordering::Release);
        let w = RESCUE.lock().take();
        if let Some(w) = w {
            w.wake_by_ref();
        }
        for _ in 0..8 {
            crate::poll_one_round();
        }
        if !PREEMPTED.load(Ordering::Acquire) {
            return TestResult::Fail("the synthetic timer tick did not preempt the task");
        }
        if lost {
            return TestResult::Fail("a self-wake absorbed by a preemption never re-polled");
        }
        TestResult::Pass
    }

    /// Verify a stackful task's stack pointer is on its OWN
    /// allocated stack, not the executor's. Catches a regression
    /// where someone might "optimize" by sharing the executor stack.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_runs_on_dedicated_stack() -> TestResult {
        use core::sync::atomic::AtomicU64;
        static TASK_RSP: AtomicU64 = AtomicU64::new(0);
        static TASK_STACK_BASE: AtomicU64 = AtomicU64::new(0);
        static TASK_STACK_TOP: AtomicU64 = AtomicU64::new(0);

        struct CaptureRsp;
        impl Future for CaptureRsp {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let rsp: u64;
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    core::arch::asm!("mov {0}, rsp", out(reg) rsp,
                        options(nomem, nostack, preserves_flags));
                }
                TASK_RSP.store(rsp, Ordering::Release);
                Poll::Ready(())
            }
        }
        TASK_RSP.store(0, Ordering::Release);

        let task = KernelTask::new(CaptureRsp);
        // Snapshot expected stack range from the box.
        let base = task.stack.as_ptr() as u64;
        let top = base + task.stack.len() as u64;
        TASK_STACK_BASE.store(base, Ordering::Release);
        TASK_STACK_TOP.store(top, Ordering::Release);
        let mut task = task;
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Ready(()) {
            return TestResult::Fail("expected Ready");
        }

        let observed_rsp = TASK_RSP.load(Ordering::Acquire);
        let base = TASK_STACK_BASE.load(Ordering::Acquire);
        let top = TASK_STACK_TOP.load(Ordering::Acquire);
        if observed_rsp < base || observed_rsp > top {
            return TestResult::Fail("task rsp wasn't on the allocated stack");
        }
        TestResult::Pass
    }

    /// The own-stack handoff must retarget the architecture's user-entry
    /// stack for the duration of the task and restore the previous per-CPU
    /// stack afterward. This specifically covers boot-time wiring of the
    /// setter/getter hooks: the xAPIC fallback once skipped both hooks because
    /// they were accidentally nested in the x2APIC-only IPI block.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_own_stack_retargets_kernel_entry_stack() -> TestResult {
        use core::sync::atomic::AtomicU64;

        static OBSERVED_TOP: AtomicU64 = AtomicU64::new(0);

        struct CaptureKernelStackTop;
        impl Future for CaptureKernelStackTop {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                OBSERVED_TOP.store(crate::current_kernel_stack_top(), Ordering::Release);
                Poll::Ready(())
            }
        }

        let baseline = crate::current_kernel_stack_top();
        if baseline == 0 {
            return TestResult::Fail("kernel-stack getter hook is not installed");
        }

        OBSERVED_TOP.store(0, Ordering::Release);
        let mut task = KernelTask::new(CaptureKernelStackTop);
        let expected_top = ((task.stack.as_ptr() as u64) + task.stack.len() as u64) & !0xFu64;
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        let saved_own_stack = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        // SAFETY: single-threaded kernel smoke; the task, context, and waker
        // remain live for the complete switch round trip.
        let result = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);

        if result != Poll::Ready(()) {
            return TestResult::Fail("own-stack capture task did not complete");
        }
        if OBSERVED_TOP.load(Ordering::Acquire) != expected_top {
            return TestResult::Fail("kernel-entry stack was not retargeted to the task stack");
        }
        if crate::current_kernel_stack_top() != baseline {
            return TestResult::Fail("kernel-entry stack baseline was not restored");
        }
        TestResult::Pass
    }

    /// `set_current_user_fs_base` must publish the user FS_BASE (TLS pointer)
    /// into the CURRENTLY-running stackful task's own per-task `user_fs_base`
    /// slot — the value `poll_to_yield` reloads on a later kernel_switch
    /// resume. This is the foundation of the own-stack/SMP TLS fix: a
    /// multithreaded task resumes via kernel_switch (NOT a re-poll), so the
    /// poll-time `set_user_fs_base` is bypassed; without the per-task slot a
    /// resumed thread runs on another thread's TLS and faults on `fs:[0]`.
    /// Mirrors the `user_cr3` publish.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_fs_base_published_to_current_task() -> TestResult {
        use core::sync::atomic::AtomicU64;
        const FS: u64 = 0x0000_7fab_cd00_0000;
        static SEEN: AtomicU64 = AtomicU64::new(0);

        struct PublishFs;
        impl Future for PublishFs {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                // task_body_rust set CURRENT_STACKFUL_TASK to us before this
                // poll, so the publish targets THIS task's slot.
                set_current_user_fs_base(FS);
                let cpu = this_cpu();
                let p = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
                if !p.is_null() {
                    // SAFETY: the in-flight task on this CPU during its own poll.
                    SEEN.store(
                        unsafe { (*p).user_fs_base.load(Ordering::Acquire) },
                        Ordering::Release,
                    );
                }
                Poll::Ready(())
            }
        }
        SEEN.store(0, Ordering::Release);

        let mut task = KernelTask::new(PublishFs);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: standard stackful poll, same as the sibling smokes.
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Ready(()) {
            return TestResult::Fail("expected Ready");
        }
        if SEEN.load(Ordering::Acquire) != FS {
            return TestResult::Fail("fs_base not published to the current task slot");
        }
        // Persisted on the task's own KernelTask slot — exactly what
        // poll_to_yield reloads on the next switch-in.
        if task.user_fs_base.load(Ordering::Acquire) != FS {
            return TestResult::Fail("fs_base did not persist on the per-task slot");
        }
        TestResult::Pass
    }

    /// End-to-end: under own-stack, `poll_to_yield` must RELOAD the task's
    /// published FS_BASE into the IA32_FS_BASE MSR before switching the task
    /// back in. Models the SMP bug directly: the task publishes its TLS base
    /// and yields; the test then CLOBBERS the MSR (as a peer task's fresh poll
    /// would); on resume the task reads IA32_FS_BASE and must observe ITS OWN
    /// base, not the clobbered one. Skipped when own-stack is off (the reload
    /// only lives on that path; the longjmp model re-publishes via re-poll).
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_fs_base_reloaded_on_kernel_switch_resume() -> TestResult {
        use core::sync::atomic::{AtomicU32, AtomicU64};
        const FS: u64 = 0x0000_7fcc_dd00_0000;
        const CLOBBER: u64 = 0x0000_1111_2222_0000;
        const IA32_FS_BASE: u32 = 0xC000_0100;
        static PHASE: AtomicU32 = AtomicU32::new(0);
        static OBSERVED: AtomicU64 = AtomicU64::new(0);

        // The reload lives only on the own-stack poll_to_yield path. Enable it
        // for the duration and restore the prior setting afterwards so the rest
        // of the suite is unaffected. (The kernel-stack getter hook is wired in
        // bare_main before tests run, so the own-stack rsp0 save/restore in
        // poll_to_yield is valid here.)
        let saved_own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        USE_OWN_STACK.store(true, Ordering::Release);

        struct FsResume;
        impl Future for FsResume {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                let ph = PHASE.fetch_add(1, Ordering::AcqRel);
                if ph == 0 {
                    // Publish our TLS base, then yield so the executor regains
                    // control (and the test can trash the MSR).
                    set_current_user_fs_base(FS);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                // Resumed via kernel_switch — poll_to_yield must have reloaded
                // FS_BASE for us. Read it straight from the MSR.
                // SAFETY: rdmsr of IA32_FS_BASE is unconditional at CPL=0.
                let v = unsafe { narf_arch::x86_64::msr::rdmsr(IA32_FS_BASE) };
                OBSERVED.store(v, Ordering::Release);
                Poll::Ready(())
            }
        }
        PHASE.store(0, Ordering::Release);
        OBSERVED.store(0, Ordering::Release);

        let mut task = KernelTask::new(FsResume);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: standard stackful poll.
        let r1 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // A peer task's fresh poll would leave a different FS_BASE in the MSR;
        // simulate that here.
        // SAFETY: writing IA32_FS_BASE is unconditional at CPL=0; the kernel
        // uses GS (not FS) for per-CPU state, so trashing FS_BASE is inert.
        unsafe { narf_arch::x86_64::msr::wrmsr(IA32_FS_BASE, CLOBBER) };
        // SAFETY: standard stackful poll.
        let r2 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // Restore a benign FS_BASE + the own-stack flag regardless of outcome.
        // SAFETY: as above.
        unsafe { narf_arch::x86_64::msr::wrmsr(IA32_FS_BASE, 0) };
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);

        if r1 != Poll::Pending {
            return TestResult::Fail("first poll should yield Pending");
        }
        if r2 != Poll::Ready(()) {
            return TestResult::Fail("resume should complete");
        }
        if OBSERVED.load(Ordering::Acquire) != FS {
            return TestResult::Fail("FS_BASE not reloaded on kernel_switch resume");
        }
        TestResult::Pass
    }

    /// The switch-out save captures the user GS base from
    /// `IA32_KERNEL_GS_BASE` (where it sits while the kernel's GS is live), so a
    /// `WRGSBASE` the task did in user mode, with no syscall, survives the
    /// switch. Linux saves `gsbase` the same way in `save_fsgs`.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_gs_base_saved_at_switch_out() -> TestResult {
        const GS: u64 = 0x0000_7fee_1234_5000;
        let task = KernelTask::new(core::future::ready(()));
        // As if user code ran WRGSBASE: the value is only in the MSR.
        // SAFETY: CPL0 test context, kernel GS live; the inactive slot is
        // restored below.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(GS) };
        user_fpu_save_task(this_cpu(), &task);
        // SAFETY: as above.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(0) };
        if task.user_gs_base.load(Ordering::Acquire) != GS {
            return TestResult::Fail("switch-out did not save the live user GS base");
        }
        TestResult::Pass
    }

    /// PKRU is eager user state, not a component conditional on allocating a
    /// lazy XSAVE area. A task can execute WRPKRU before its first FP/SIMD
    /// instruction, so switching back to such a task must still restore its
    /// value rather than inheriting the previous task's register.
    /// A task's hardware breakpoints are on the CPU while it runs and off it
    /// when it does not: armed at switch-in, DR7 clear at switch-out.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_debug_follows_the_task() -> TestResult {
        use narf_arch::x86_64::debugreg;

        let task = KernelTask::new(core::future::ready(()));
        // An instruction breakpoint (R/W 00, LEN 00) on a user page the
        // kernel never executes, enabled globally, slot 1.
        let dr7 = (2 << 2) | 0x200;
        task.user_debug.set_breakpoints([0, 0x1000, 0, 0], dr7);
        let cpu = this_cpu();
        let (armed, live, addr) = narf_lib::sync::without_interrupts(|| {
            user_fpu_restore_task(cpu, &task);
            let seen = (
                debugreg::armed(),
                debugreg::__test_read_dr(7) & !0x400,
                debugreg::__test_read_dr(1),
            );
            user_fpu_save_task(cpu, &task);
            seen
        });
        let after = (debugreg::armed(), debugreg::__test_read_dr(7) & !0x400);
        if (armed, live, addr) != (dr7, dr7, 0x1000) {
            return TestResult::Fail("switch-in did not arm the task's breakpoints");
        }
        if after != (0, 0) {
            return TestResult::Fail("switch-out left the task's breakpoints armed");
        }
        TestResult::Pass
    }

    /// AArch64: a task's breakpoints and stepping are on the CPU while it
    /// runs (`MDSCR_EL1.MDE`/`SS`, its slots) and off it when it does not.
    #[cfg(target_arch = "aarch64")]
    fn smoke_user_debug_follows_the_task() -> TestResult {
        use narf_arch::aarch64::debug;

        let task = KernelTask::new(core::future::ready(()));
        // An EL0-only (PMC 0b10) A64 breakpoint (BAS 0b1111), enabled.
        let bcr = 1 | (2 << 1) | (0xf << 5);
        if !debug::prepare() {
            return TestResult::Skip("no memory for the breakpoints of the CPUs");
        }
        task.user_debug.set_slots(&[(0x1000, bcr)], &[]);
        task.user_debug.set_step(true);
        let cpu = this_cpu();
        let (on, off) = narf_lib::sync::without_interrupts(|| {
            user_fpu_restore_task(cpu, &task);
            let on = debug::__test_read();
            user_fpu_save_task(cpu, &task);
            (on, debug::__test_read())
        });
        const MDE_SS: u64 = (1 << 15) | 1;
        if on.0 & MDE_SS != MDE_SS || on.1 != 0x1000 || on.2 & 0x1ff != bcr as u64 {
            return TestResult::Fail("switch-in did not arm the task's breakpoint and step");
        }
        if off.0 & MDE_SS != 0 || off.2 & 1 != 0 {
            return TestResult::Fail("switch-out left the task's breakpoint or step armed");
        }
        TestResult::Pass
    }

    #[cfg(target_arch = "x86_64")]
    fn smoke_user_pkru_restores_without_fpu_area() -> TestResult {
        use narf_arch::x86_64::pku;

        if !pku::enabled() {
            return TestResult::Skip("PKU is not enabled on this CPU");
        }
        let task = KernelTask::new(core::future::ready(()));
        // Key 1 is not assigned to any kernel mapping. Flip both of its PKRU
        // access-disable bits so the expected value differs from the live
        // register without affecting the kernel's key-0 mappings.
        // SAFETY: this test runs only after CPUID/CR4 enablement confirms that
        // RDPKRU is available on the boot CPU.
        let before = unsafe { pku::read() };
        let expected = before ^ 0x0c;
        task.user_pkru.store(expected, Ordering::Release);
        // SAFETY: `before` was read from this CPU's PKRU immediately above.
        unsafe { pku::write(before) };

        user_fpu_restore_task(this_cpu(), &task);
        // SAFETY: the same PKU availability check guards this RDPKRU.
        let observed = unsafe { pku::read() };
        // SAFETY: restore this CPU's original PKRU before leaving the test.
        unsafe { pku::write(before) };

        if observed != expected {
            return TestResult::Fail("PKRU restore was skipped without an FPU area");
        }
        TestResult::Pass
    }

    /// Under own-stack, `poll_to_yield` must write the task's own user GS base
    /// back before switching it in: the task sets GS and yields, a peer
    /// clobbers the MSR, and on resume the task must see ITS value. A second,
    /// fresh task that never set GS must see 0, not the clobber — the
    /// unconditional restore is what stops one task's GS leaking into another.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_gs_base_reloaded_on_kernel_switch_resume() -> TestResult {
        use core::sync::atomic::{AtomicU32, AtomicU64};
        const GS: u64 = 0x0000_7fcc_ee00_0000;
        const CLOBBER: u64 = 0x0000_1111_3333_0000;
        static PHASE: AtomicU32 = AtomicU32::new(0);
        static OBSERVED: AtomicU64 = AtomicU64::new(0);
        static FRESH: AtomicU64 = AtomicU64::new(u64::MAX);

        let saved_own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        USE_OWN_STACK.store(true, Ordering::Release);

        struct GsResume;
        impl Future for GsResume {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if PHASE.fetch_add(1, Ordering::AcqRel) == 0 {
                    set_current_user_gs_base(GS);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                // SAFETY: CPL0, kernel GS live.
                OBSERVED.store(
                    unsafe { narf_arch::x86_64::user_mode::user_gs_base() },
                    Ordering::Release,
                );
                Poll::Ready(())
            }
        }
        struct GsFresh;
        impl Future for GsFresh {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                // SAFETY: CPL0, kernel GS live.
                FRESH.store(
                    unsafe { narf_arch::x86_64::user_mode::user_gs_base() },
                    Ordering::Release,
                );
                Poll::Ready(())
            }
        }
        PHASE.store(0, Ordering::Release);
        OBSERVED.store(0, Ordering::Release);
        FRESH.store(u64::MAX, Ordering::Release);

        let mut task = KernelTask::new(GsResume);
        let mut fresh = KernelTask::new(GsFresh);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: standard stackful poll.
        let r1 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: CPL0, kernel GS live — a peer's value left in the MSR.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(CLOBBER) };
        // SAFETY: standard stackful poll.
        let r2 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: as above.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(CLOBBER) };
        // SAFETY: standard stackful poll.
        let r3 = unsafe { fresh.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: as above.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(0) };
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);

        if r1 != Poll::Pending || r2 != Poll::Ready(()) || r3 != Poll::Ready(()) {
            return TestResult::Fail("unexpected poll results");
        }
        if OBSERVED.load(Ordering::Acquire) != GS {
            return TestResult::Fail("user GS base not restored on kernel_switch resume");
        }
        if FRESH.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("a fresh task inherited another task's user GS base");
        }
        TestResult::Pass
    }

    /// Signal capture and sigreturn must materialize a deferred x86 user-FPU
    /// image before privileged FXSAVE/FXRSTOR. If a handler is preempted and
    /// returns without touching SIMD, the restored interrupted image must
    /// remain scheduler-owned and survive the next switch and user `#NM`.
    #[cfg(target_arch = "x86_64")]
    fn smoke_user_fpu_lazy_restore_round_trip() -> TestResult {
        use core::sync::atomic::AtomicU64;

        const SENTINEL: u64 = 0x4e41_5246_4650_5531;
        const HANDLER: u64 = 0x4e41_5246_4841_4e44;
        static FAILURE: AtomicU32 = AtomicU32::new(0);
        static OBSERVED: AtomicU64 = AtomicU64::new(0);

        #[repr(C, align(64))]
        struct TestFpuArea([u8; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);

        impl TestFpuArea {
            fn reset() -> Self {
                let mut area = Self([0; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);
                area.0[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
                area.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
                area
            }
        }

        struct LazyFpu {
            area: Box<TestFpuArea>,
        }

        impl Future for LazyFpu {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let this = self.get_mut();
                let area = &mut *this.area as *mut TestFpuArea as *mut u8;
                set_current_user_fpu(area);
                arm_current_user_fpu();
                // SAFETY: this kernel smoke executes at CPL0.
                if unsafe { narf_arch::x86_64::cr::read_cr0() } & narf_arch::x86_64::cr::CR0_TS == 0
                {
                    FAILURE.store(1, Ordering::Release);
                    return Poll::Ready(());
                }
                // The task changes PKRU before its first FP instruction. That
                // does not trap, and the restore must not undo it.
                let pkru = narf_arch::x86_64::pku::enabled().then(|| {
                    // SAFETY: CR4.PKE is set, and key 1 is in use by no mapping.
                    unsafe {
                        let before = narf_arch::x86_64::pku::read();
                        narf_arch::x86_64::pku::write(before ^ 0x0c);
                        before
                    }
                });
                if !materialize_current_user_fpu() {
                    FAILURE.store(2, Ordering::Release);
                    return Poll::Ready(());
                }
                if let Some(before) = pkru {
                    // SAFETY: as above.
                    let after = unsafe { narf_arch::x86_64::pku::read() };
                    // SAFETY: as above.
                    unsafe { narf_arch::x86_64::pku::write(before) };
                    if after != before ^ 0x0c {
                        FAILURE.store(14, Ordering::Release);
                        return Poll::Ready(());
                    }
                }
                // SAFETY: materialization cleared CR0.TS for this kernel
                // smoke and restored the reset task image.
                if unsafe { narf_arch::x86_64::cr::read_cr0() } & narf_arch::x86_64::cr::CR0_TS != 0
                {
                    FAILURE.store(5, Ordering::Release);
                    return Poll::Ready(());
                }
                // SAFETY: the handler above cleared CR0.TS and restored the
                // reset image; XMM0 is available and intentionally clobbered.
                unsafe {
                    core::arch::asm!(
                        "movq xmm0, {value}",
                        value = in(reg) SENTINEL,
                        options(nostack, preserves_flags),
                    );
                }
                let mut signal_frame = TestFpuArea::reset();
                // SAFETY: the materialization boundary left CR0.TS clear and
                // `signal_frame` is a live, 64-byte-aligned FXSAVE target.
                unsafe {
                    core::arch::asm!(
                        "fxsave64 [{area}]",
                        area = in(reg) signal_frame.0.as_mut_ptr(),
                        options(nostack, preserves_flags),
                    );
                }
                let mut captured = [0u8; 8];
                captured.copy_from_slice(&signal_frame.0[160..168]);
                if u64::from_le_bytes(captured) != SENTINEL {
                    FAILURE.store(6, Ordering::Release);
                    return Poll::Ready(());
                }
                // Model a handler clobber followed by preemption. The switch
                // saves the handler image, marks the task image deferred, and
                // arms TS. A handler that uses no SIMD after resume enters
                // rt_sigreturn in exactly this state.
                // SAFETY: materialization left CR0.TS clear; this smoke owns
                // the current task register image and intentionally replaces
                // XMM0 with the simulated handler value.
                unsafe {
                    core::arch::asm!(
                        "movq xmm0, {value}",
                        value = in(reg) HANDLER,
                        options(nostack, preserves_flags),
                    );
                }
                user_fpu_save();
                // SAFETY: this kernel smoke executes at CPL0.
                if unsafe { narf_arch::x86_64::cr::read_cr0() } & narf_arch::x86_64::cr::CR0_TS == 0
                {
                    FAILURE.store(3, Ordering::Release);
                    return Poll::Ready(());
                }
                if !materialize_current_user_fpu() {
                    FAILURE.store(4, Ordering::Release);
                    return Poll::Ready(());
                }
                // Model rt_sigreturn replacing the materialized handler image
                // with the interrupted image. Scheduler bookkeeping remains
                // live because materialization preceded the FXRSTOR.
                // SAFETY: `signal_frame` is the valid aligned FXSAVE image
                // captured above, and materialization left CR0.TS clear.
                unsafe {
                    core::arch::asm!(
                        "fxrstor64 [{area}]",
                        area = in(reg) signal_frame.0.as_ptr(),
                        options(nostack, preserves_flags),
                    );
                }
                user_fpu_save();
                if !handle_user_fpu_unavailable() {
                    FAILURE.store(7, Ordering::Release);
                    return Poll::Ready(());
                }
                let value: u64;
                // SAFETY: the simulated post-sigreturn switch and #NM restored
                // this task's saved interrupted image and left CR0.TS clear.
                unsafe {
                    core::arch::asm!(
                        "movq {value}, xmm0",
                        value = out(reg) value,
                        options(nostack, preserves_flags),
                    );
                }
                OBSERVED.store(value, Ordering::Release);
                // Model successful inline exec on the same KernelTask and
                // save-area allocation. Linux fpu_flush_thread() discards the
                // pre-exec register image; the replacement image must start at
                // architectural x87/SSE state and regain lazy first use.
                if !reset_current_user_fpu() {
                    FAILURE.store(8, Ordering::Release);
                    return Poll::Ready(());
                }
                // SAFETY: this kernel smoke executes at CPL0.
                if unsafe { narf_arch::x86_64::cr::read_cr0() } & narf_arch::x86_64::cr::CR0_TS == 0
                {
                    FAILURE.store(9, Ordering::Release);
                    return Poll::Ready(());
                }
                if !handle_user_fpu_unavailable() {
                    FAILURE.store(10, Ordering::Release);
                    return Poll::Ready(());
                }
                let reset_xmm: u64;
                let mut reset_mxcsr = 0u32;
                let mut reset_fcw = 0u16;
                // SAFETY: the synthetic #NM above restored the canonical reset
                // image and cleared CR0.TS; the output pointers are valid.
                unsafe {
                    core::arch::asm!(
                        "movq {value}, xmm0",
                        value = out(reg) reset_xmm,
                        options(nostack, preserves_flags),
                    );
                    core::arch::asm!(
                        "stmxcsr [{out}]",
                        out = in(reg) &mut reset_mxcsr,
                        options(nostack, preserves_flags),
                    );
                    core::arch::asm!(
                        "fnstcw [{out}]",
                        out = in(reg) &mut reset_fcw,
                        options(nostack, preserves_flags),
                    );
                }
                if reset_xmm != 0 {
                    FAILURE.store(11, Ordering::Release);
                    return Poll::Ready(());
                }
                if reset_mxcsr != 0x1f80 {
                    FAILURE.store(12, Ordering::Release);
                    return Poll::Ready(());
                }
                if reset_fcw != 0x037f {
                    FAILURE.store(13, Ordering::Release);
                    return Poll::Ready(());
                }
                user_fpu_save();
                Poll::Ready(())
            }
        }

        FAILURE.store(0, Ordering::Release);
        OBSERVED.store(0, Ordering::Release);
        clear_user_fpu_trap_for_kernel();
        let mut task = KernelTask::new(LazyFpu {
            area: Box::new(TestFpuArea::reset()),
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: task, stack, and executor context live for the round trip.
        let result = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        clear_user_fpu_trap_for_kernel();

        if result != Poll::Ready(()) {
            return TestResult::Fail("lazy-FPU smoke did not complete");
        }
        match FAILURE.load(Ordering::Acquire) {
            0 => {}
            1 => return TestResult::Fail("deferred FPU restore did not set CR0.TS"),
            2 => return TestResult::Fail("signal capture did not materialize the task FPU image"),
            3 => return TestResult::Fail("FPU switch-out did not re-arm CR0.TS"),
            4 => return TestResult::Fail("sigreturn did not materialize deferred handler state"),
            5 => return TestResult::Fail("signal materialization left CR0.TS armed"),
            6 => return TestResult::Fail("signal FXSAVE captured stale XMM state"),
            7 => return TestResult::Fail("post-sigreturn simulated user #NM was not handled"),
            8 => return TestResult::Fail("exec FPU reset did not find the current task image"),
            9 => return TestResult::Fail("exec FPU reset did not restore lazy first use"),
            10 => return TestResult::Fail("exec-reset FPU image did not materialize"),
            11 => return TestResult::Fail("exec inherited pre-exec XMM state"),
            12 => return TestResult::Fail("exec-reset MXCSR was not architectural default"),
            13 => return TestResult::Fail("exec-reset x87 FCW was not architectural default"),
            14 => return TestResult::Fail("the lazy FPU restore undid a WRPKRU"),
            _ => return TestResult::Fail("unexpected lazy-FPU smoke failure"),
        }
        if OBSERVED.load(Ordering::Acquire) != SENTINEL {
            return TestResult::Fail("lazy FPU restore lost the task's XMM state");
        }
        TestResult::Pass
    }

    /// A synchronous scheduler pump may poll an inner stackful task while an
    /// outer user task is stopped in a syscall. The nested switch must save
    /// the outer live register file and re-arm its deferred restore before the
    /// outer continuation returns to user mode.
    #[cfg(target_arch = "x86_64")]
    fn smoke_nested_stackful_poll_preserves_outer_fpu() -> TestResult {
        use core::sync::atomic::AtomicU64;

        const OUTER: u64 = 0x4e41_5246_4f55_5445;
        const INNER: u64 = 0x4e41_5246_494e_4e52;
        static FAILURE: AtomicU32 = AtomicU32::new(0);
        static OBSERVED: AtomicU64 = AtomicU64::new(0);

        #[repr(C, align(64))]
        struct TestFpuArea([u8; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);

        impl TestFpuArea {
            fn reset() -> Self {
                let mut area = Self([0; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);
                area.0[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
                area.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
                area
            }
        }

        struct InnerFpu {
            area: Box<TestFpuArea>,
        }

        impl Future for InnerFpu {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let this = self.get_mut();
                set_current_user_fpu(this.area.0.as_mut_ptr());
                arm_current_user_fpu();
                if !materialize_current_user_fpu() {
                    FAILURE.store(1, Ordering::Release);
                    return Poll::Ready(());
                }
                // SAFETY: materialization cleared CR0.TS and made this inner
                // task's register image live.
                unsafe {
                    core::arch::asm!(
                        "movq xmm0, {value}",
                        value = in(reg) INNER,
                        options(nostack, preserves_flags),
                    );
                }
                user_fpu_save();
                Poll::Ready(())
            }
        }

        struct OuterFpu {
            area: Box<TestFpuArea>,
        }

        impl Future for OuterFpu {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let this = self.get_mut();
                set_current_user_fpu(this.area.0.as_mut_ptr());
                arm_current_user_fpu();
                if !materialize_current_user_fpu() {
                    FAILURE.store(2, Ordering::Release);
                    return Poll::Ready(());
                }
                // SAFETY: materialization cleared CR0.TS and made the outer
                // task's register image live.
                unsafe {
                    core::arch::asm!(
                        "movq xmm0, {value}",
                        value = in(reg) OUTER,
                        options(nostack, preserves_flags),
                    );
                }

                let mut inner = KernelTask::new(InnerFpu {
                    area: Box::new(TestFpuArea::reset()),
                });
                let mut nested_exec = KernelContext::default();
                let waker = KernelTask::no_op_waker();
                // SAFETY: the inner task and its executor context are owned by
                // this outer poll and cannot be polled concurrently.
                if unsafe { inner.poll_to_yield(&mut nested_exec, &waker) } != Poll::Ready(()) {
                    FAILURE.store(3, Ordering::Release);
                    return Poll::Ready(());
                }
                if FAILURE.load(Ordering::Acquire) != 0 {
                    return Poll::Ready(());
                }

                // Model the first outer user SIMD instruction after the
                // syscall's nested scheduler pump returns.
                if !handle_user_fpu_unavailable() {
                    FAILURE.store(4, Ordering::Release);
                    return Poll::Ready(());
                }
                let value: u64;
                // SAFETY: the simulated #NM restored the outer task and left
                // CR0.TS clear.
                unsafe {
                    core::arch::asm!(
                        "movq {value}, xmm0",
                        value = out(reg) value,
                        options(nostack, preserves_flags),
                    );
                }
                OBSERVED.store(value, Ordering::Release);
                user_fpu_save();
                Poll::Ready(())
            }
        }

        FAILURE.store(0, Ordering::Release);
        OBSERVED.store(0, Ordering::Release);
        clear_user_fpu_trap_for_kernel();
        let mut outer = KernelTask::new(OuterFpu {
            area: Box::new(TestFpuArea::reset()),
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: the task and executor context are exclusively owned here.
        let result = unsafe { outer.poll_to_yield(&mut exec_ctx, &waker) };
        clear_user_fpu_trap_for_kernel();

        if result != Poll::Ready(()) {
            return TestResult::Fail("outer nested-FPU smoke did not complete");
        }
        match FAILURE.load(Ordering::Acquire) {
            0 => {}
            1 => return TestResult::Fail("inner FPU image did not materialize"),
            2 => return TestResult::Fail("outer FPU image did not materialize"),
            3 => return TestResult::Fail("inner stackful task did not complete"),
            4 => return TestResult::Fail("outer deferred restore was not armed"),
            _ => return TestResult::Fail("unexpected nested-FPU smoke failure"),
        }
        if OBSERVED.load(Ordering::Acquire) != OUTER {
            return TestResult::Fail("nested stackful poll leaked the inner task's XMM state");
        }
        TestResult::Pass
    }

    /// `fill_ldt` of glibc's TLS request: base 0x12345678, 4 GiB, DPL-3 data.
    #[cfg(target_arch = "x86_64")]
    const IA32_TLS_DESC: u64 = 0x12DF_F334_5678_FFFF;
    #[cfg(target_arch = "x86_64")]
    const IA32_TLS_BASE: u64 = 0x1234_5678;
    /// The selector i386 glibc loads into GS for slot 12.
    #[cfg(target_arch = "x86_64")]
    const IA32_TLS_SEL: u16 = 0x63;

    /// Put this CPU back to "no user TLS": empty slots, null GS, zero base.
    #[cfg(target_arch = "x86_64")]
    fn ia32_tls_reset_cpu() {
        narf_lib::sync::without_interrupts(|| {
            // SAFETY: CPL0 with the kernel GS live and IRQs masked; the null
            // selector always loads.
            unsafe {
                narf_arch::x86_64::segments::load_gs_index(0);
                narf_arch::x86_64::segments::load_tls(&[0; 3]);
                narf_arch::x86_64::user_mode::set_user_gs_base(0);
            }
        });
    }

    /// IA-32 TLS follows the task (Linux `__switch_to`: `save_fsgs` on the
    /// way out, `load_TLS` then `load_seg_legacy` / the FSGSBASE base write on
    /// the way in). The task installs a slot-12 descriptor and loads GS =
    /// 0x63; a peer then leaves empty slots, a null GS and another base on the
    /// CPU; the resumed task must find its descriptor in the GDT, its selector
    /// in GS and the descriptor's base as its user GS base.
    #[cfg(target_arch = "x86_64")]
    fn smoke_ia32_tls_follows_task_across_switch() -> TestResult {
        use narf_arch::x86_64::segments;
        static PHASE: AtomicU32 = AtomicU32::new(0);
        static FAILURE: AtomicU32 = AtomicU32::new(0);

        struct TlsTask;
        impl Future for TlsTask {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if PHASE.fetch_add(1, Ordering::AcqRel) == 0 {
                    set_current_user_tls_desc(0, IA32_TLS_DESC);
                    if segments::cpu_tls()[0] != IA32_TLS_DESC {
                        FAILURE.store(1, Ordering::Release);
                        return Poll::Ready(());
                    }
                    // What i386 code does after set_thread_area: mov gs, 0x63.
                    // SAFETY: CPL0 with the kernel GS live; slot 12 holds the
                    // descriptor, so the selector loads.
                    unsafe { segments::load_gs_index(IA32_TLS_SEL) };
                    // The save a user task's preempt or park takes on its way
                    // out (a plain kernel-future yield takes none).
                    user_fpu_save();
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let mut failure = 0;
                if segments::cpu_tls()[0] != IA32_TLS_DESC {
                    failure |= 2;
                }
                if segments::read_user_selectors().gs != IA32_TLS_SEL {
                    failure |= 4;
                }
                // SAFETY: CPL0 with the kernel GS live.
                if unsafe { narf_arch::x86_64::user_mode::user_gs_base() } != IA32_TLS_BASE {
                    failure |= 8;
                }
                FAILURE.store(failure, Ordering::Release);
                set_current_user_tls_desc(0, 0);
                Poll::Ready(())
            }
        }

        let saved_own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        USE_OWN_STACK.store(true, Ordering::Release);
        PHASE.store(0, Ordering::Release);
        FAILURE.store(0, Ordering::Release);
        let mut task = KernelTask::new(TlsTask);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: standard stackful poll; the task is exclusively owned here.
        let r1 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // A peer task's switch-in leaves its own state on the CPU.
        ia32_tls_reset_cpu();
        narf_lib::sync::without_interrupts(|| {
            // SAFETY: CPL0 with the kernel GS live.
            unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(0xBAD0_0000) };
        });
        // SAFETY: as above.
        let r2 = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        ia32_tls_reset_cpu();
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);

        match FAILURE.load(Ordering::Acquire) {
            0 => {}
            1 => return TestResult::Fail("set_current_user_tls_desc did not load slot 12"),
            f if f & 2 != 0 => return TestResult::Fail("switch-in did not reload the TLS slot"),
            f if f & 4 != 0 => {
                return TestResult::Fail("switch-in did not restore the GS selector")
            }
            _ => return TestResult::Fail("switch-in did not restore the TLS GS base"),
        }
        if r1 != Poll::Pending || r2 != Poll::Ready(()) {
            return TestResult::Fail("unexpected poll results");
        }
        TestResult::Pass
    }

    /// A nested scheduler pump (an outer task stopped in a syscall polls an
    /// inner one) switches the inner task's segment state in; the outer
    /// continuation must get its own TLS slot, GS selector and GS base back
    /// before it can return to user mode.
    #[cfg(target_arch = "x86_64")]
    fn smoke_ia32_tls_survives_nested_poll() -> TestResult {
        use narf_arch::x86_64::segments;
        static FAILURE: AtomicU32 = AtomicU32::new(0);

        struct OuterTls;
        impl Future for OuterTls {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                set_current_user_tls_desc(0, IA32_TLS_DESC);
                if segments::cpu_tls()[0] != IA32_TLS_DESC {
                    FAILURE.store(1, Ordering::Release);
                    return Poll::Ready(());
                }
                // SAFETY: CPL0 with the kernel GS live; slot 12 is loadable.
                unsafe { segments::load_gs_index(IA32_TLS_SEL) };
                let mut inner = KernelTask::new(core::future::ready(()));
                let mut nested_exec = KernelContext::default();
                let waker = KernelTask::no_op_waker();
                // SAFETY: the inner task and its executor context are owned by
                // this outer poll and cannot be polled concurrently.
                if unsafe { inner.poll_to_yield(&mut nested_exec, &waker) } != Poll::Ready(()) {
                    FAILURE.store(16, Ordering::Release);
                    return Poll::Ready(());
                }
                let mut failure = 0;
                if segments::cpu_tls()[0] != IA32_TLS_DESC {
                    failure |= 2;
                }
                if segments::read_user_selectors().gs != IA32_TLS_SEL {
                    failure |= 4;
                }
                // SAFETY: CPL0 with the kernel GS live.
                if unsafe { narf_arch::x86_64::user_mode::user_gs_base() } != IA32_TLS_BASE {
                    failure |= 8;
                }
                FAILURE.store(failure, Ordering::Release);
                set_current_user_tls_desc(0, 0);
                Poll::Ready(())
            }
        }

        let saved_own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        USE_OWN_STACK.store(true, Ordering::Release);
        FAILURE.store(0, Ordering::Release);
        let mut outer = KernelTask::new(OuterTls);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: the task and executor context are exclusively owned here.
        let result = unsafe { outer.poll_to_yield(&mut exec_ctx, &waker) };
        ia32_tls_reset_cpu();
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);

        if result != Poll::Ready(()) {
            return TestResult::Fail("outer nested-TLS smoke did not complete");
        }
        match FAILURE.load(Ordering::Acquire) {
            0 => TestResult::Pass,
            1 => TestResult::Fail("set_current_user_tls_desc did not load slot 12"),
            16 => TestResult::Fail("inner stackful task did not complete"),
            f if f & 2 != 0 => TestResult::Fail("a nested poll left the inner task's TLS slot"),
            f if f & 4 != 0 => TestResult::Fail("a nested poll left the inner task's GS selector"),
            _ => TestResult::Fail("a nested poll left the inner task's GS base"),
        }
    }

    /// AArch64 equivalent of the FS_BASE resume gate: TPIDR_EL0 belongs to the
    /// task, not the CPU, and must be restored before a saved continuation is
    /// switched back in on a CPU whose prior task left another TLS pointer.
    #[cfg(target_arch = "aarch64")]
    fn smoke_zero_user_tls_base_reloaded_on_kernel_switch_resume() -> TestResult {
        use core::sync::atomic::{AtomicU32, AtomicU64};
        const TLS: u64 = 0;
        const CLOBBER: u64 = 0x0000_0007_6543_2000;
        static PHASE: AtomicU32 = AtomicU32::new(0);
        static OBSERVED: AtomicU64 = AtomicU64::new(0);

        struct TlsResume {
            fp: Box<narf_arch::aarch64::UserFpState>,
        }
        impl Future for TlsResume {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                let this = self.get_mut();
                if PHASE.fetch_add(1, Ordering::AcqRel) == 0 {
                    set_current_user_fpu(this.fp.as_mut_ptr());
                    // EL0 is allowed to write TPIDR_EL0 without entering the
                    // kernel. Model that direct write, then exercise the
                    // production switch-out capture.
                    // SAFETY: this kernel smoke executes at EL1; TPIDR_EL0 is
                    // an architecturally writable per-task register, and TLS
                    // is the deliberately modelled test value.
                    unsafe { narf_arch::aarch64::set_user_tls_base(TLS) };
                    user_fpu_save();
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let value: u64;
                // SAFETY: TPIDR_EL0 is readable at EL1 without side effects.
                unsafe {
                    core::arch::asm!(
                        "mrs {value}, tpidr_el0",
                        value = out(reg) value,
                        options(nomem, nostack, preserves_flags),
                    );
                }
                OBSERVED.store(value, Ordering::Release);
                Poll::Ready(())
            }
        }

        PHASE.store(0, Ordering::Release);
        OBSERVED.store(u64::MAX, Ordering::Release);
        let mut task = KernelTask::new(TlsResume {
            fp: Box::new(narf_arch::aarch64::UserFpState::zeroed()),
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: ordinary exclusive stackful task round trips.
        let first = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: simulate a different task's TLS state on this CPU.
        unsafe { narf_arch::aarch64::set_user_tls_base(CLOBBER) };
        // SAFETY: `task`, its dedicated stack, and `exec_ctx` remain live and
        // exclusively borrowed after the first completed switch round trip;
        // no concurrent poll of this task exists in the smoke.
        let second = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: leave a benign kernel-test value behind.
        unsafe { narf_arch::aarch64::set_user_tls_base(0) };

        if first != Poll::Pending || second != Poll::Ready(()) {
            return TestResult::Fail("AArch64 zero-TLS resume task did not round trip");
        }
        if OBSERVED.load(Ordering::Acquire) != TLS {
            return TestResult::Fail("zero TPIDR_EL0 not restored before kernel_switch resume");
        }
        TestResult::Pass
    }

    /// Multiple stackful tasks can be created and polled
    /// independently in sequence, each on its own stack. Catches
    /// state-bleed bugs between distinct KernelTask instances.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_multiple_independent_tasks() -> TestResult {
        static COUNTER_A: AtomicU32 = AtomicU32::new(0);
        static COUNTER_B: AtomicU32 = AtomicU32::new(0);
        COUNTER_A.store(0, Ordering::Release);
        COUNTER_B.store(0, Ordering::Release);

        let mut task_a = KernelTask::new(TrivialFuture {
            counter: &COUNTER_A,
        });
        let mut task_b = KernelTask::new(TrivialFuture {
            counter: &COUNTER_B,
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // Interleaved polls — each task uses its own ctx + stack.
        // SAFETY: Valid memory or trusted environment
        let ra = unsafe { task_a.poll_to_yield(&mut exec_ctx, &waker) };
        // SAFETY: Valid memory or trusted environment
        let rb = unsafe { task_b.poll_to_yield(&mut exec_ctx, &waker) };
        if ra != Poll::Ready(()) || rb != Poll::Ready(()) {
            return TestResult::Fail("one of the tasks didn't complete");
        }
        if COUNTER_A.load(Ordering::Acquire) != 1 || COUNTER_B.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("counters bled between tasks");
        }
        TestResult::Pass
    }

    /// Stack pointers of two concurrently-instantiated stackful
    /// tasks are distinct (different allocations). Pre-empt
    /// machinery is per-task and would corrupt state if two tasks
    /// shared a stack.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_distinct_stacks_across_tasks() -> TestResult {
        struct NoopReady;
        impl Future for NoopReady {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let a = KernelTask::new(NoopReady);
        let b = KernelTask::new(NoopReady);
        let a_base = a.stack.as_ptr() as usize;
        let a_top = a_base + a.stack.len();
        let b_base = b.stack.as_ptr() as usize;
        let b_top = b_base + b.stack.len();

        // Disjoint ranges.
        if a_top > b_base && a_base < b_top {
            return TestResult::Fail("stacks overlap between tasks");
        }
        TestResult::Pass
    }

    /// `set_no_preempt` flips the flag the trap-handler hook
    /// reads. Visible via the public observation of the task's
    /// own state.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_no_preempt_setter_round_trips() -> TestResult {
        struct NoopPending;
        impl Future for NoopPending {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let task = KernelTask::new(NoopPending);
        if task.no_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("no_preempt should default false");
        }
        if task.user_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("user_preempt should default false");
        }
        task.set_no_preempt(true);
        if !task.no_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("set_no_preempt(true) didn't stick");
        }
        task.set_no_preempt(false);
        if task.no_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("set_no_preempt(false) didn't stick");
        }
        task.set_user_preempt(true);
        if !task.user_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("set_user_preempt(true) didn't stick");
        }
        task.set_user_preempt(false);
        if task.user_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("set_user_preempt(false) didn't stick");
        }
        TestResult::Pass
    }

    /// `set_slice_cycles` mutates the per-task slice budget.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_slice_cycles_setter_round_trips() -> TestResult {
        struct NoopPending;
        impl Future for NoopPending {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let task = KernelTask::new(NoopPending);
        if task.slice_cycles.load(Ordering::Acquire) != DEFAULT_SLICE_CYCLES {
            return TestResult::Fail("default slice mismatch");
        }
        task.set_slice_cycles(123_456);
        if task.slice_cycles.load(Ordering::Acquire) != 123_456 {
            return TestResult::Fail("set_slice_cycles didn't stick");
        }
        TestResult::Pass
    }

    /// A task that runs on past its slice because nothing else can run brings
    /// its class's virtual-time floor along, at its own weight and without the
    /// time interrupts took. It does not while a peer waits.
    fn smoke_lone_runner_carries_vruntime_floor() -> TestResult {
        const START: u64 = 5_000_000;
        const RAN: u64 = 1 << 20;
        use crate::SchedClass::{Default as Fair, Realtime};
        let cpu = this_cpu();
        let saved = crate::current_sched_snapshot(cpu);
        let current = crate::current_task_id();
        let task = KernelTask::new(core::future::pending::<()>());
        task.set_user_preempt(true);
        task.set_slice_cycles(RAN / 2);
        crate::__reset_queues_for_test();
        let publish = |id: crate::TaskId, class: crate::SchedClass, priority: crate::Priority| {
            for floor in &crate::VFLOOR[cpu].0 {
                floor.store(0, Ordering::Relaxed);
            }
            crate::publish_sched_snapshot(
                cpu,
                crate::policy::CurrentTask {
                    id,
                    class,
                    priority,
                    batch: false,
                    vruntime: START,
                    vdeadline: START,
                    cgroup: crate::priority::CgroupCpuConfig::default(),
                    boost_level: 0,
                },
            );
        };
        // Interrupts stay masked, so that `RAN` and the interrupt time are
        // exactly what the test sets.
        let verdict = narf_lib::sync::without_interrupts(|| {
            // Start the slice `RAN` cycles ago, with up to `interrupts` of them
            // taken by interrupts. Returns the time now, and how many were.
            let begin = |interrupts: u64| {
                stamp_slice_start(&task, cpu);
                let now = task.tsc_started.load(Ordering::Acquire);
                task.tsc_started
                    .store(now.saturating_sub(RAN), Ordering::Release);
                let sample = task.slice_irq_start.load(Ordering::Acquire);
                let interrupts = interrupts.min(sample);
                task.slice_irq_start
                    .store(sample - interrupts, Ordering::Release);
                (now, interrupts)
            };
            let normal = crate::Priority::NORMAL;
            for (class, priority, interrupts) in [
                (Fair, normal, 0),
                (Fair, normal, RAN / 4),
                (Fair, crate::Priority(5), 0),
                (Realtime, normal, 0),
            ] {
                publish(current, class, priority);
                let (now, interrupts) = begin(interrupts);
                note_lone_run(&task, cpu, current.raw(), now);
                let weight = crate::eevdf::weight(class, priority, 100);
                let ran = crate::eevdf::calc_delta_fair(RAN - interrupts, weight);
                if crate::vfloor(cpu, class) != START + ran {
                    return Err("the floor did not follow a task that ran alone");
                }
                let other = if class == Fair { Realtime } else { Fair };
                if crate::vfloor(cpu, other) != 0 {
                    return Err("a task moved the floor of another class");
                }
            }

            // Another task's snapshot says nothing about this one.
            publish(crate::TaskId(current.raw().wrapping_add(1)), Fair, normal);
            let (now, _) = begin(0);
            note_lone_run(&task, cpu, current.raw(), now);
            if crate::vfloor(cpu, Fair) != 0 {
                return Err("the floor moved by a stale snapshot");
            }

            // Through the tick. It asks for a switch when something else can
            // run, which an interrupt on another CPU may bring about, and moves
            // the floor when it does not.
            crate::clear_budget_window(cpu);
            crate::clear_need_resched(cpu);
            for peer in [false, true] {
                publish(current, Fair, normal);
                crate::publish_runnable_peer(cpu, peer);
                task.need_resched.store(false, Ordering::Release);
                let (now, _) = begin(0);
                defer_user_work_from_irq(&task, now, true);
                let switch = task.need_resched.load(Ordering::Acquire);
                if peer && !switch {
                    return Err("the tick kept a task on past its slice beside a peer");
                }
                let expected = if switch { 0 } else { START + RAN };
                if crate::vfloor(cpu, Fair) != expected {
                    return Err("the tick moved the floor without the task running on alone");
                }
            }
            Ok(())
        });
        crate::clear_need_resched(cpu);
        crate::__reset_queues_for_test();
        crate::publish_sched_snapshot(cpu, saved);
        match verdict {
            Ok(()) => TestResult::Pass,
            Err(reason) => TestResult::Fail(reason),
        }
    }
    kernel_test_in!("scheduler/policy", smoke_lone_runner_carries_vruntime_floor);

    /// A CPU running short syscalls may take every timer IRQ in kernel mode.
    /// Advance a real epoch so we can distinguish a report from a request.
    fn smoke_kernel_tick_waits_for_user_return() -> TestResult {
        fn retire() {
            {
                let guard = narf_rcu::pin();
                narf_rcu::defer_drop(narf_rcu::Owned::new(0u64), &guard);
            }
            narf_rcu::advance_epoch_if_pending();
        }
        let task = KernelTask::new(core::future::pending::<()>());
        task.set_user_preempt(true);
        // Even a task already due to switch must request the CPU's report.
        task.need_resched.store(true, Ordering::Release);
        narf_rcu::report_quiescent();
        let result = narf_lib::sync::without_interrupts(|| {
            let cpu = this_cpu();
            report_deferred_user_tick(cpu);
            retire();
            let before = narf_rcu::__test_last_quiescent(cpu);
            defer_user_work_from_irq(&task, narf_time::now_cycles(), false);
            report_deferred_user_tick(cpu);
            if narf_rcu::__test_last_quiescent(cpu) != before {
                return TestResult::Fail("non-timer IRQ requested an RCU report");
            }
            for _ in 0..2 {
                defer_user_work_from_irq(&task, narf_time::now_cycles(), true);
            }
            if narf_rcu::__test_last_quiescent(cpu) != before {
                return TestResult::Fail("tick in kernel mode published a quiescent state");
            }
            report_deferred_user_tick(cpu);
            let after = narf_rcu::__test_last_quiescent(cpu);
            if after <= before || after == u64::MAX {
                return TestResult::Fail("return to user mode missed the deferred RCU report");
            }
            retire();
            report_deferred_user_tick(cpu);
            if narf_rcu::__test_last_quiescent(cpu) != after {
                return TestResult::Fail("two ticks were not coalesced at user return");
            }
            let _guard = narf_rcu::pin();
            defer_user_work_from_irq(&task, narf_time::now_cycles(), true);
            report_deferred_user_tick(cpu);
            if narf_rcu::__test_last_quiescent(cpu) != after {
                return TestResult::Fail("deferred tick reported through a live reader");
            }
            TestResult::Pass
        });
        narf_rcu::report_quiescent();
        result
    }
    kernel_test_in!(
        "scheduler/rcu_idle",
        smoke_kernel_tick_waits_for_user_return
    );

    /// Linux-style deferred syscall-exit policy: the timer publishes a sticky
    /// task-local request after a core slice/budget decision or after the fair
    /// quantum with a sibling. Syscall exit then treats that bit, backpressure,
    /// and either wake-preemption result as independent reasons to cede.
    fn smoke_kernel_tick_honors_reschedule_request() -> TestResult {
        crate::__reset_queues_for_test();
        let cpu = this_cpu();
        crate::clear_budget_window(cpu);
        crate::spawn(core::future::pending::<()>());
        let task = KernelTask::new(core::future::pending::<()>());
        task.set_user_preempt(true);
        task.set_slice_cycles(u64::MAX / 2);
        stamp_slice_start(&task, cpu);
        crate::resched_current();
        defer_user_work_from_irq(&task, narf_time::now_cycles(), true);
        let requested = task.need_resched.load(Ordering::Acquire);
        let consumed = !crate::need_resched_pending(cpu);
        crate::clear_need_resched(cpu);

        // A deferred wake-preemption deadline (`After` from
        // finish_user_return) is checked on the tick: due publishes
        // the sticky reschedule request and clears the deadline, so a
        // pure-userspace runner cedes at the protected-slice end
        // instead of at slice expiry.
        let saved_enabled = crate::wake_preempt_enabled();
        crate::enable_wake_preempt();
        task.need_resched.store(false, Ordering::Release);
        task.wake_preempt_at
            .store(narf_time::now_cycles(), Ordering::Release);
        defer_user_work_from_irq(&task, narf_time::now_cycles(), true);
        let due_requested = task.need_resched.load(Ordering::Acquire)
            && task.wake_preempt_at.load(Ordering::Acquire) == 0;

        // WAKEUP_PREEMPTION off drops the deadline without firing it.
        task.need_resched.store(false, Ordering::Release);
        crate::disable_wake_preempt();
        task.wake_preempt_at
            .store(narf_time::now_cycles(), Ordering::Release);
        defer_user_work_from_irq(&task, narf_time::now_cycles(), true);
        let disabled_dropped = !task.need_resched.load(Ordering::Acquire)
            && task.wake_preempt_at.load(Ordering::Acquire) == 0;
        if saved_enabled {
            crate::enable_wake_preempt();
        }
        crate::clear_need_resched(cpu);
        crate::__reset_queues_for_test();
        if !requested || !consumed {
            return TestResult::Fail("kernel-mode tick did not defer the core reschedule request");
        }
        if !due_requested {
            return TestResult::Fail("tick did not honor the deferred wake-preempt deadline");
        }
        if !disabled_dropped {
            return TestResult::Fail("disabled wake-preemption fired a deferred deadline");
        }
        TestResult::Pass
    }

    #[cfg(target_arch = "x86_64")]
    fn smoke_syscall_exit_fair_yield_policy() -> TestResult {
        use super::{
            deferred_user_resched_decision as defer, syscall_exit_yield_decision as decide,
            FAIR_QUANTUM_DIV,
        };
        let slice = 40_000u64;
        let q = slice / FAIR_QUANTUM_DIV; // fair-quantum threshold

        if defer(0, slice, slice, true, true) {
            return TestResult::Fail("unstamped slice must not publish reschedule");
        }
        if defer(1, slice, q - 1, false, true) {
            return TestResult::Fail("below fair quantum must not publish reschedule");
        }
        if defer(1, slice, q, false, false) {
            return TestResult::Fail("fair quantum without sibling must keep running");
        }
        if !defer(1, slice, q, false, true) {
            return TestResult::Fail("fair quantum plus sibling must request reschedule");
        }
        if !defer(1, slice, 1, true, false) {
            return TestResult::Fail("core tick decision must request reschedule");
        }
        if defer(1, slice, slice, false, false) {
            return TestResult::Fail("expired slice without tick decision must keep running");
        }

        if !decide(false, true, false, false) {
            return TestResult::Fail("backpressure must yield");
        }
        if !decide(true, false, false, false) {
            return TestResult::Fail("deferred tick request must yield");
        }
        if !decide(false, false, true, false) {
            return TestResult::Fail("eligible wake-preempt must yield");
        }
        if !decide(false, false, false, true) {
            return TestResult::Fail("urgent wake handoff must yield");
        }
        if decide(false, false, false, false) {
            return TestResult::Fail("clear syscall-exit state must keep running");
        }
        TestResult::Pass
    }

    /// A clear syscall-exit hint stays clear, while a published hint is
    /// consumed exactly once. This pins the semantics of the read-mostly fast
    /// path that avoids cross-CPU cache-line writes when no yield is pending.
    #[cfg(target_arch = "x86_64")]
    fn smoke_syscall_exit_hint_is_one_shot() -> TestResult {
        use super::consume_syscall_exit_hint;

        let hint = AtomicBool::new(false);
        if consume_syscall_exit_hint(&hint) {
            return TestResult::Fail("clear syscall-exit hint was consumed");
        }
        if hint.load(Ordering::Acquire) {
            return TestResult::Fail("clear syscall-exit hint changed state");
        }

        hint.store(true, Ordering::Release);
        if !consume_syscall_exit_hint(&hint) {
            return TestResult::Fail("published syscall-exit hint was missed");
        }
        if consume_syscall_exit_hint(&hint) || hint.load(Ordering::Acquire) {
            return TestResult::Fail("syscall-exit hint was not one-shot");
        }
        TestResult::Pass
    }

    /// The executor-supplied waker is plumbed into the inner
    /// future's Context. yield-style futures that call
    /// `cx.waker().wake_by_ref()` need this — without it they
    /// silently drop wakes onto the no-op fallback.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_inner_waker_is_executor_waker() -> TestResult {
        use alloc::sync::Arc;
        use alloc::task::Wake;
        use core::task::Waker;
        static OBSERVED_WAKER_DATA: AtomicU64 = AtomicU64::new(0);

        struct CountingWaker {
            wakes: AtomicU32,
        }
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::AcqRel);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::AcqRel);
            }
        }

        struct CaptureWakerData;
        impl Future for CaptureWakerData {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                // We can't directly inspect the inner Waker's data
                // ptr, but we CAN call wake_by_ref on it. If the
                // executor-supplied waker plumbed through, our
                // wake counter advances.
                cx.waker().wake_by_ref();
                Poll::Ready(())
            }
        }

        let observer = Arc::new(CountingWaker {
            wakes: AtomicU32::new(0),
        });
        let waker: Waker = observer.clone().into();
        // SAFETY: u64 cast of the Arc data ptr is a stable diagnostic.
        OBSERVED_WAKER_DATA.store(Arc::as_ptr(&observer) as u64, Ordering::Release);

        let mut task = KernelTask::new(CaptureWakerData);
        let mut exec_ctx = KernelContext::default();
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };

        if observer.wakes.load(Ordering::Acquire) == 0 {
            return TestResult::Fail("inner future's waker didn't reach the executor's waker");
        }
        TestResult::Pass
    }

    /// StackfulAdapter::with_options applies both preemption policies, the
    /// slice, and stack size to the inner KernelTask.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_adapter_applies_options() -> TestResult {
        struct NoopPending;
        impl Future for NoopPending {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let opts = crate::StackfulOptions {
            slice_cycles: 42_000_000,
            instruction_limit: 123_456,
            no_preempt: true,
            user_preempt: true,
            stack_bytes: 32 * 1024,
            domain: narf_lib::id::DomainId::FRAME,
            declared_domain: None,
        };
        let adapter = StackfulAdapter::with_options(NoopPending, opts);
        if adapter.inner.slice_cycles.load(Ordering::Acquire) != 42_000_000 {
            return TestResult::Fail("slice_cycles not applied");
        }
        #[cfg(feature = "instruction-quantum")]
        if adapter.inner.instruction_limit.load(Ordering::Acquire) != 123_456 {
            return TestResult::Fail("instruction_limit not applied");
        }
        if !adapter.inner.no_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("no_preempt not applied");
        }
        if !adapter.inner.user_preempt.load(Ordering::Acquire) {
            return TestResult::Fail("user_preempt not applied");
        }
        if adapter.inner.stack.len() != 32 * 1024 {
            return TestResult::Fail("stack_bytes not applied");
        }
        TestResult::Pass
    }

    /// StackfulOptions::default matches the publicly-documented
    /// defaults. Drivers spawning with `..Default::default()`
    /// need this contract.
    fn smoke_stackful_options_defaults_match_constants() -> TestResult {
        let opts = crate::StackfulOptions::default();
        if opts.slice_cycles != DEFAULT_SLICE_CYCLES {
            return TestResult::Fail("default slice_cycles drifted");
        }
        if opts.instruction_limit != DEFAULT_SLICE_INSTRUCTIONS {
            return TestResult::Fail("default instruction_limit drifted");
        }
        if opts.no_preempt {
            return TestResult::Fail("default no_preempt should be false");
        }
        if opts.user_preempt {
            return TestResult::Fail("default user_preempt should be false");
        }
        if opts.stack_bytes != DEFAULT_KERNEL_STACK_BYTES {
            return TestResult::Fail("default stack_bytes drifted");
        }
        TestResult::Pass
    }

    /// KernelTask::with_stack_size honours the requested size and
    /// allocates a 16-byte-aligned stack.
    #[cfg(target_arch = "x86_64")]
    fn smoke_kernel_task_stack_size_round_trips() -> TestResult {
        struct NoopPending;
        impl Future for NoopPending {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        for &size in &[4096usize, 16 * 1024, 32 * 1024, 64 * 1024] {
            let task = KernelTask::with_stack_size(NoopPending, size);
            if task.stack.len() != size {
                return TestResult::Fail("stack length mismatch");
            }
            if (task.stack.as_ptr() as usize) & 0xF != 0 {
                return TestResult::Fail("stack base not 16-aligned");
            }
        }
        TestResult::Pass
    }

    /// `yield_now()` returns Pending + self-wake on first poll,
    /// then Ready on the second. Core cooperative-yield primitive
    /// every async driver depends on.
    #[cfg(target_arch = "x86_64")]
    fn smoke_yield_now_pending_then_ready() -> TestResult {
        use alloc::sync::Arc;
        use alloc::task::Wake;
        use core::task::Waker;

        struct CountingWaker {
            wakes: AtomicU32,
        }
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::AcqRel);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::AcqRel);
            }
        }

        let observer = Arc::new(CountingWaker {
            wakes: AtomicU32::new(0),
        });
        let waker: Waker = observer.clone().into();
        let mut cx = Context::from_waker(&waker);

        let mut y = crate::yield_now();
        let r1 = Pin::new(&mut y).poll(&mut cx);
        if r1 != Poll::Pending {
            return TestResult::Fail("first poll of yield_now should be Pending");
        }
        if observer.wakes.load(Ordering::Acquire) == 0 {
            return TestResult::Fail("yield_now didn't re-arm its waker on first poll");
        }
        let r2 = Pin::new(&mut y).poll(&mut cx);
        if r2 != Poll::Ready(()) {
            return TestResult::Fail("second poll of yield_now should be Ready");
        }
        TestResult::Pass
    }

    /// Multi-task concurrency through the cooperative executor:
    /// spawn N stackful tasks each counting up to M; pump
    /// poll_one_round repeatedly; verify every task hits its
    /// target without lost updates or cross-task interference.
    /// Exercises the full path: spawn_stackful → executor queue
    /// → StackfulAdapter::poll → poll_to_yield → kernel_switch
    /// → task_body_rust → inner future → yield_now → switch back.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_multi_stackful_via_executor() -> TestResult {
        const TASKS: usize = 4;
        const TARGET: u32 = 5;
        static COUNTERS: [AtomicU32; TASKS] = [
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
        ];
        for c in COUNTERS.iter() {
            c.store(0, Ordering::Release);
        }

        struct Counter {
            idx: usize,
            target: u32,
            seen: u32,
        }
        impl Future for Counter {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.seen >= self.target {
                    return Poll::Ready(());
                }
                COUNTERS[self.idx].fetch_add(1, Ordering::AcqRel);
                self.seen += 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(Counter {
                idx: i,
                target: TARGET,
                seen: 0,
            });
        }

        // Drive the executor enough rounds that every counter
        // reaches its target. With TASKS=4 and TARGET=5, 4*5=20
        // poll-completions needed. poll_one_round walks every
        // ready slot once. 64 rounds is plenty of headroom even
        // if other boot tasks share the queue.
        for _ in 0..64 {
            crate::poll_one_round();
            if COUNTERS.iter().all(|c| c.load(Ordering::Acquire) >= TARGET) {
                break;
            }
        }

        for (i, c) in COUNTERS.iter().enumerate() {
            let v = c.load(Ordering::Acquire);
            if v != TARGET {
                let _ = i;
                let _ = v;
                return TestResult::Fail(
                    "one of the concurrent stackful tasks didn't reach its target",
                );
            }
        }
        TestResult::Pass
    }

    /// Concurrency without preempt (no_preempt=true on every
    /// task): tasks still round-robin via the cooperative yield
    /// path (`yield_now().await`). Validates that the wake re-
    /// arms the executor slot for tasks that opt out of timer
    /// preemption.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_no_preempt_still_round_robins() -> TestResult {
        static A: AtomicU32 = AtomicU32::new(0);
        static B: AtomicU32 = AtomicU32::new(0);
        A.store(0, Ordering::Release);
        B.store(0, Ordering::Release);

        struct YieldCount {
            counter: &'static AtomicU32,
            remaining: u32,
        }
        impl Future for YieldCount {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                self.counter.fetch_add(1, Ordering::AcqRel);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        let opts = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        crate::spawn_stackful_with_options(
            YieldCount {
                counter: &A,
                remaining: 3,
            },
            opts,
        );
        crate::spawn_stackful_with_options(
            YieldCount {
                counter: &B,
                remaining: 3,
            },
            opts,
        );

        for _ in 0..32 {
            crate::poll_one_round();
            if A.load(Ordering::Acquire) >= 3 && B.load(Ordering::Acquire) >= 3 {
                break;
            }
        }
        if A.load(Ordering::Acquire) != 3 || B.load(Ordering::Acquire) != 3 {
            return TestResult::Fail(
                "no_preempt tasks didn't round-robin to completion via cooperative yield",
            );
        }
        TestResult::Pass
    }

    // ── Allocator concurrency: multiple tasks Box/Vec/alloc ─────────
    //
    // Stress the global allocator from multiple spawned tasks
    // round-robining through poll_one_round. Catches per-CPU
    // magazine bleed under task-switch pressure, double-free /
    // missed-free bugs in slab metadata, and Box/Vec drops at
    // unusual call sites (the stackful task's stack instead of
    // the executor's). One CPU at any instant but interleaved
    // at every yield point — much closer to real-world pump
    // workloads than single-threaded smokes.

    /// N stackful tasks each Box::new + drop a fixed-size payload
    /// in a loop, recording allocations + verifying byte
    /// integrity on each iteration. Verifies the slab path
    /// across task-switch boundaries.
    #[cfg(target_arch = "x86_64")]
    fn smoke_alloc_concurrency_box_round_trip() -> TestResult {
        const TASKS: usize = 4;
        const ITERS_PER_TASK: u32 = 32;
        static COUNTS: [AtomicU32; TASKS] = [
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
        ];
        static FAULT: AtomicBool = AtomicBool::new(false);
        for c in COUNTS.iter() {
            c.store(0, Ordering::Release);
        }
        FAULT.store(false, Ordering::Release);

        struct Allocator {
            idx: usize,
            remaining: u32,
        }
        impl Future for Allocator {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                // Fill the box with a recognisable per-task
                // pattern so a misalloc that hands out an
                // already-live block would corrupt it.
                let pattern = (self.idx as u8).wrapping_mul(17).wrapping_add(0x42);
                let buf: alloc::boxed::Box<[u8; 256]> = alloc::boxed::Box::new([pattern; 256]);
                // Sanity check that all bytes survived the
                // allocation untouched. (Realistically we'd only
                // catch live-block reuse here — but that IS the
                // bug worth flagging.)
                for &b in buf.iter() {
                    if b != pattern {
                        FAULT.store(true, Ordering::Release);
                        break;
                    }
                }
                drop(buf);
                COUNTS[self.idx].fetch_add(1, Ordering::AcqRel);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(Allocator {
                idx: i,
                remaining: ITERS_PER_TASK,
            });
        }

        // 4 tasks × 32 iters = 128 polls. 256 rounds is ample
        // headroom even with other boot tasks sharing the queue.
        for _ in 0..256 {
            crate::poll_one_round();
            if COUNTS
                .iter()
                .all(|c| c.load(Ordering::Acquire) >= ITERS_PER_TASK)
            {
                break;
            }
        }

        if FAULT.load(Ordering::Acquire) {
            return TestResult::Fail("allocator handed out a live block under concurrent pressure");
        }
        for c in COUNTS.iter() {
            if c.load(Ordering::Acquire) != ITERS_PER_TASK {
                return TestResult::Fail("a task didn't reach its alloc iter target");
            }
        }
        TestResult::Pass
    }

    /// N stackful tasks each push N elements onto a `Vec`, drop
    /// the Vec, and repeat. Stresses the realloc + grow path of
    /// the global allocator across task switches.
    #[cfg(target_arch = "x86_64")]
    fn smoke_alloc_concurrency_vec_grow_drop() -> TestResult {
        const TASKS: usize = 3;
        const VECS_PER_TASK: u32 = 16;
        const PUSHES_PER_VEC: usize = 128;
        static COUNTS: [AtomicU32; TASKS] =
            [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
        static FAULT: AtomicBool = AtomicBool::new(false);
        for c in COUNTS.iter() {
            c.store(0, Ordering::Release);
        }
        FAULT.store(false, Ordering::Release);

        struct Grower {
            idx: usize,
            remaining: u32,
        }
        impl Future for Grower {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                let mut v: alloc::vec::Vec<u32> = alloc::vec::Vec::with_capacity(8);
                for k in 0..PUSHES_PER_VEC {
                    v.push((self.idx as u32) * 1_000_000 + k as u32);
                }
                // Verify the contents survived the grow path's
                // realloc + memcpy.
                for (k, &x) in v.iter().enumerate() {
                    if x != (self.idx as u32) * 1_000_000 + k as u32 {
                        FAULT.store(true, Ordering::Release);
                        break;
                    }
                }
                drop(v);
                COUNTS[self.idx].fetch_add(1, Ordering::AcqRel);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(Grower {
                idx: i,
                remaining: VECS_PER_TASK,
            });
        }

        for _ in 0..256 {
            crate::poll_one_round();
            if COUNTS
                .iter()
                .all(|c| c.load(Ordering::Acquire) >= VECS_PER_TASK)
            {
                break;
            }
        }

        if FAULT.load(Ordering::Acquire) {
            return TestResult::Fail("Vec content corrupted across concurrent grows");
        }
        for c in COUNTS.iter() {
            if c.load(Ordering::Acquire) != VECS_PER_TASK {
                return TestResult::Fail("a Vec-grow task didn't reach its iter target");
            }
        }
        TestResult::Pass
    }

    /// Mixed pattern: some tasks Box, some Vec, varying sizes
    /// across the size-class boundaries so the slab's class
    /// dispatch is exercised. Sizes intentionally span 32, 64,
    /// 256, 1024, 4096 to hit multiple magazines.
    #[cfg(target_arch = "x86_64")]
    fn smoke_alloc_concurrency_mixed_sizes() -> TestResult {
        const TASKS: usize = 5;
        const ITERS_PER_TASK: u32 = 16;
        static COUNTS: [AtomicU32; TASKS] = [
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
        ];
        static FAULT: AtomicBool = AtomicBool::new(false);
        for c in COUNTS.iter() {
            c.store(0, Ordering::Release);
        }
        FAULT.store(false, Ordering::Release);

        // Sizes deliberately chosen to span the slab class
        // boundaries our allocator typically uses.
        const SIZES: [usize; 5] = [32, 64, 256, 1024, 4096];

        struct Mixed {
            idx: usize,
            remaining: u32,
        }
        impl Future for Mixed {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                let size = SIZES[self.idx];
                let pattern = (self.idx as u8).wrapping_add(0x37);
                let v: alloc::vec::Vec<u8> = alloc::vec![pattern; size];
                if v.iter().any(|&b| b != pattern) {
                    FAULT.store(true, Ordering::Release);
                }
                drop(v);
                COUNTS[self.idx].fetch_add(1, Ordering::AcqRel);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(Mixed {
                idx: i,
                remaining: ITERS_PER_TASK,
            });
        }

        for _ in 0..256 {
            crate::poll_one_round();
            if COUNTS
                .iter()
                .all(|c| c.load(Ordering::Acquire) >= ITERS_PER_TASK)
            {
                break;
            }
        }

        if FAULT.load(Ordering::Acquire) {
            return TestResult::Fail("mixed-size concurrent alloc corrupted bytes");
        }
        for c in COUNTS.iter() {
            if c.load(Ordering::Acquire) != ITERS_PER_TASK {
                return TestResult::Fail("a mixed-size alloc task didn't complete");
            }
        }
        TestResult::Pass
    }

    // ── Spawn-flavour coverage ───────────────────────────────────────
    //
    // These tests all run sequentially on the BSP — kernel-test
    // is single-CPU at the test-runner granularity. Multiple
    // tasks interleave via poll_one_round; only one task runs at
    // any instant. Exercises the GLOBAL ready queue (not isolated
    // KernelTask + poll_to_yield), so spawn/queue/dequeue paths
    // are covered.

    /// Plain spawn() (cooperative, no dedicated stack): N tasks
    /// each count up via Pending + wake_by_ref. Verifies the
    /// stackless executor path round-robins correctly under load
    /// without needing the stackful machinery.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_plain_spawn_round_robin() -> TestResult {
        const TASKS: usize = 4;
        const TARGET: u32 = 6;
        static COUNTERS: [AtomicU32; TASKS] = [
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
        ];
        for c in COUNTERS.iter() {
            c.store(0, Ordering::Release);
        }

        struct Counter {
            idx: usize,
            target: u32,
            seen: u32,
        }
        impl Future for Counter {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.seen >= self.target {
                    return Poll::Ready(());
                }
                COUNTERS[self.idx].fetch_add(1, Ordering::AcqRel);
                self.seen += 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn(Counter {
                idx: i,
                target: TARGET,
                seen: 0,
            });
        }
        for _ in 0..64 {
            crate::poll_one_round();
            if COUNTERS.iter().all(|c| c.load(Ordering::Acquire) >= TARGET) {
                break;
            }
        }
        for c in COUNTERS.iter() {
            if c.load(Ordering::Acquire) != TARGET {
                return TestResult::Fail("plain-spawn task didn't reach target");
            }
        }
        TestResult::Pass
    }

    /// Mixed cohort: some plain spawn, some spawn_stackful, all
    /// driven by the same executor. The executor must round-robin
    /// fairly between them without preferring one type. Catches a
    /// regression where the StackfulAdapter::poll path consumes a
    /// disproportionate share of executor time (e.g. unconditional
    /// re-arm bug we already fixed — this is a regression guard).
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_mixed_spawn_types() -> TestResult {
        static PLAIN_DONE: AtomicU32 = AtomicU32::new(0);
        static STACK_DONE: AtomicU32 = AtomicU32::new(0);
        PLAIN_DONE.store(0, Ordering::Release);
        STACK_DONE.store(0, Ordering::Release);

        struct Once {
            counter: &'static AtomicU32,
        }
        impl Future for Once {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                self.counter.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }

        for _ in 0..3 {
            crate::spawn(Once {
                counter: &PLAIN_DONE,
            });
            crate::spawn_stackful(Once {
                counter: &STACK_DONE,
            });
        }
        for _ in 0..32 {
            crate::poll_one_round();
            if PLAIN_DONE.load(Ordering::Acquire) >= 3 && STACK_DONE.load(Ordering::Acquire) >= 3 {
                break;
            }
        }
        if PLAIN_DONE.load(Ordering::Acquire) != 3 {
            return TestResult::Fail("plain-spawn tasks didn't all complete in mixed cohort");
        }
        if STACK_DONE.load(Ordering::Acquire) != 3 {
            return TestResult::Fail("spawn_stackful tasks didn't all complete in mixed cohort");
        }
        TestResult::Pass
    }

    /// Spawn-during-spawn: a task spawns another task during its
    /// poll. The newly-spawned task lands at the back of the
    /// queue and is polled in a SUBSEQUENT round (per the
    /// "snapshot queue_len at round start" rule in run_until_empty
    /// / poll_one_round). Without that rule, a task that spawns
    /// itself recursively would starve everyone else.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_spawn_during_spawn() -> TestResult {
        const CHILDREN: u32 = 8;
        static PARENT_DONE: AtomicBool = AtomicBool::new(false);
        static CHILD_DONE: AtomicU32 = AtomicU32::new(0);
        PARENT_DONE.store(false, Ordering::Release);
        CHILD_DONE.store(0, Ordering::Release);

        struct Child;
        impl Future for Child {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                CHILD_DONE.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }

        struct Parent;
        impl Future for Parent {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                for _ in 0..CHILDREN {
                    crate::spawn(Child);
                }
                PARENT_DONE.store(true, Ordering::Release);
                Poll::Ready(())
            }
        }

        crate::spawn(Parent);
        for _ in 0..64 {
            crate::poll_one_round();
            if PARENT_DONE.load(Ordering::Acquire) && CHILD_DONE.load(Ordering::Acquire) >= CHILDREN
            {
                break;
            }
        }
        if !PARENT_DONE.load(Ordering::Acquire) {
            return TestResult::Fail("parent task didn't run");
        }
        if CHILD_DONE.load(Ordering::Acquire) != CHILDREN {
            return TestResult::Fail("children spawned by parent didn't all complete");
        }
        TestResult::Pass
    }

    /// Spawn_stackful inside spawn_stackful: a stackful task
    /// spawns another stackful task during its poll. Same
    /// guarantee as plain spawn-during-spawn but exercises the
    /// stackful adapter's nested-allocation path.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_stackful_spawns_stackful() -> TestResult {
        const CHILDREN: u32 = 6;
        static CHILD_COUNT: AtomicU32 = AtomicU32::new(0);
        static PARENT_DONE: AtomicBool = AtomicBool::new(false);
        CHILD_COUNT.store(0, Ordering::Release);
        PARENT_DONE.store(false, Ordering::Release);

        struct Child;
        impl Future for Child {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                CHILD_COUNT.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }
        struct Parent;
        impl Future for Parent {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                for _ in 0..CHILDREN {
                    crate::spawn_stackful(Child);
                }
                PARENT_DONE.store(true, Ordering::Release);
                Poll::Ready(())
            }
        }

        crate::spawn_stackful(Parent);
        for _ in 0..128 {
            crate::poll_one_round();
            if PARENT_DONE.load(Ordering::Acquire)
                && CHILD_COUNT.load(Ordering::Acquire) >= CHILDREN
            {
                break;
            }
        }
        if !PARENT_DONE.load(Ordering::Acquire) {
            return TestResult::Fail("stackful parent didn't run");
        }
        if CHILD_COUNT.load(Ordering::Acquire) != CHILDREN {
            return TestResult::Fail("stackful children didn't all complete");
        }
        TestResult::Pass
    }

    /// FIFO guarantee under single-CPU sequential polling. With
    /// N tasks spawned in order, the FIRST poll round should
    /// visit them in spawn order. Verifies the ready queue is a
    /// FIFO (not a stack) and that the round_len snapshot bounds
    /// visits per round correctly.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_spawn_fifo_order() -> TestResult {
        static ORDER: [AtomicU32; 4] = [
            AtomicU32::new(u32::MAX),
            AtomicU32::new(u32::MAX),
            AtomicU32::new(u32::MAX),
            AtomicU32::new(u32::MAX),
        ];
        static TICKET: AtomicU32 = AtomicU32::new(0);
        for s in ORDER.iter() {
            s.store(u32::MAX, Ordering::Release);
        }
        TICKET.store(0, Ordering::Release);

        struct Marker {
            idx: usize,
        }
        impl Future for Marker {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let ticket = TICKET.fetch_add(1, Ordering::AcqRel);
                ORDER[self.idx].store(ticket, Ordering::Release);
                Poll::Ready(())
            }
        }

        for i in 0..4 {
            crate::spawn(Marker { idx: i });
        }
        for _ in 0..8 {
            crate::poll_one_round();
            if ORDER.iter().all(|s| s.load(Ordering::Acquire) != u32::MAX) {
                break;
            }
        }
        // Spawn order: 0, 1, 2, 3 → ticket order should match.
        for (i, slot) in ORDER.iter().enumerate() {
            let t = slot.load(Ordering::Acquire);
            if t as usize != i {
                return TestResult::Fail("ready queue isn't FIFO across spawn order");
            }
        }
        TestResult::Pass
    }

    // ── RCU under multi-task pressure ───────────────────────────────
    //
    // RCU's existing 24 single-thread smokes cover the data
    // structure. These tests exercise the scheduler-RCU
    // integration: pins held across `.await`, defer_drop'd
    // payloads reclaimed only after all readers report
    // quiescent, atomic publish/swap under interleaved task
    // pressure. All run sequentially on the BSP but with
    // multiple tasks taking turns via poll_one_round.

    /// N tasks each repeatedly pin a QSBR read section, briefly
    /// observe shared data, then report quiescent and yield.
    /// Verifies pin/unpin nests correctly across task switches
    /// (each task has its own per-CPU pin counter; switching
    /// tasks on the same CPU must not corrupt the count).
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_rcu_qsbr_pin_under_task_switches() -> TestResult {
        const TASKS: usize = 4;
        const ITERS: u32 = 16;
        static COUNTS: [AtomicU32; TASKS] = [
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
            AtomicU32::new(0),
        ];
        for c in COUNTS.iter() {
            c.store(0, Ordering::Release);
        }

        struct Pinner {
            idx: usize,
            remaining: u32,
        }
        impl Future for Pinner {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                {
                    let g = narf_rcu::pin();
                    // Observation: any data read here would be
                    // safe to dereference. For this smoke we just
                    // bump the counter while pinned.
                    COUNTS[self.idx].fetch_add(1, Ordering::AcqRel);
                    drop(g);
                }
                narf_rcu::report_quiescent();
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(Pinner {
                idx: i,
                remaining: ITERS,
            });
        }
        for _ in 0..256 {
            crate::poll_one_round();
            if COUNTS.iter().all(|c| c.load(Ordering::Acquire) >= ITERS) {
                break;
            }
        }
        for c in COUNTS.iter() {
            if c.load(Ordering::Acquire) != ITERS {
                return TestResult::Fail("RCU pinner task didn't complete its iterations");
            }
        }
        TestResult::Pass
    }

    /// One writer task publishes payloads via rcu::Atomic::store
    /// (with defer_drop semantics implicit); multiple readers
    /// load + observe. After all complete + sync, retired
    /// payloads' Drop must have run. Catches a regression where
    /// the scheduler doesn't drive quiescent reporting between
    /// task switches and retired payloads leak.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_rcu_atomic_publish_under_readers() -> TestResult {
        use alloc::sync::Arc;
        use narf_rcu::{Atomic, Owned};
        const READERS: usize = 3;
        const WRITES: u32 = 8;
        static DROPS: AtomicU32 = AtomicU32::new(0);
        static READS: [AtomicU32; READERS] =
            [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
        DROPS.store(0, Ordering::Release);
        for r in READS.iter() {
            r.store(0, Ordering::Release);
        }

        // Start from a clean grace period. A prior smoke's scheduler activity
        // (e.g. `cooperative_yield` kernel_switches) can leave this CPU's QSBR
        // epoch mid-flight, which would stall THIS test's defer_drop reclamation
        // and read as a false "leak". Report a quiescent state and advance the
        // epoch a few times, then `sync()` to force any straggler grace period
        // to completion, so the scenario below begins on a settled epoch.
        for _ in 0..8 {
            narf_rcu::report_quiescent();
            narf_rcu::advance_epoch_if_pending();
        }
        narf_rcu::sync();

        struct Payload {
            magic: u64,
        }
        impl Drop for Payload {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::AcqRel);
            }
        }

        // Atomic::new isn't const, so wrap in Arc and clone into
        // each task's capture. Same 'static-lifetime semantics
        // via refcount.
        let atomic: Arc<Atomic<Payload>> = Arc::new(Atomic::new(Payload { magic: 0xA11C }));

        struct Reader {
            idx: usize,
            remaining: u32,
            atomic: Arc<Atomic<Payload>>,
        }
        impl Future for Reader {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                {
                    let g = narf_rcu::pin();
                    let s = self.atomic.load(&g);
                    if s.as_ref().is_some() {
                        READS[self.idx].fetch_add(1, Ordering::AcqRel);
                    }
                }
                narf_rcu::report_quiescent();
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        struct Writer {
            remaining: u32,
            atomic: Arc<Atomic<Payload>>,
        }
        impl Future for Writer {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    return Poll::Ready(());
                }
                let val = (WRITES - self.remaining) as u64;
                let g = narf_rcu::pin();
                self.atomic.store(Owned::new(Payload { magic: val }), &g);
                drop(g);
                narf_rcu::report_quiescent();
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..READERS {
            crate::spawn_stackful(Reader {
                idx: i,
                remaining: 16,
                atomic: atomic.clone(),
            });
        }
        crate::spawn_stackful(Writer {
            remaining: WRITES,
            atomic: atomic.clone(),
        });

        for _ in 0..512 {
            crate::poll_one_round();
            narf_rcu::report_quiescent();
            if READS.iter().all(|r| r.load(Ordering::Acquire) >= 16) {
                break;
            }
        }

        narf_rcu::sync();
        let drops = DROPS.load(Ordering::Acquire);
        if drops == 0 {
            return TestResult::Fail("no retired payloads dropped — leak in defer_drop chain");
        }
        for r in READS.iter() {
            if r.load(Ordering::Acquire) == 0 {
                return TestResult::Fail("a reader task observed no payloads");
            }
        }
        TestResult::Pass
    }

    /// Pin held across a yield_now().await: the read guard is
    /// !Send so an `async fn` capturing it across `.await` would
    /// fail to compile (which is the design intent — protects
    /// against deadlock). This test verifies the contract by
    /// explicitly DROPPING the guard before yielding, which is
    /// the correct pattern. Catches a regression where someone
    /// accidentally makes ReadGuard Send + Sync.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_rcu_pin_drop_before_yield() -> TestResult {
        static ITER_COUNT: AtomicU32 = AtomicU32::new(0);
        ITER_COUNT.store(0, Ordering::Release);

        async fn body() {
            for _ in 0..8 {
                // Acquire + use + drop guard inside its own
                // scope so it can't be live across the .await.
                {
                    let _g = narf_rcu::pin();
                    ITER_COUNT.fetch_add(1, Ordering::AcqRel);
                }
                narf_rcu::report_quiescent();
                crate::yield_now().await;
            }
        }

        crate::spawn_stackful(body());
        for _ in 0..64 {
            crate::poll_one_round();
            if ITER_COUNT.load(Ordering::Acquire) >= 8 {
                break;
            }
        }
        if ITER_COUNT.load(Ordering::Acquire) != 8 {
            return TestResult::Fail("RCU-pin-then-yield body didn't complete");
        }
        TestResult::Pass
    }

    // ── Clone / user-task spawn concurrency ────────────────────────
    //
    // sys_clone and sys_fork have their own kernel-test
    // coverage (smoke_userspace_clone_*, smoke_userspace_fork_*
    // — 10+ tests in narf-userspace). What's NOT directly
    // covered there: the SCHEDULER side of multi-task spawn_user
    // under concurrent pressure. These tests model that by
    // exercising the underlying TaskId allocation + ready-queue
    // semantics that user-task spawn relies on.

    // ── Capability primitives under multi-task pressure ────────────
    //
    // The 16 single-thread capability smokes cover the data
    // structure. These probe the multi-task surface — cap
    // bootstrap under concurrent spawn, revoke + check_live
    // race semantics.

    /// N tasks each bootstrap a fresh capability of the same
    /// kind; verify every returned slot index is distinct.
    /// Catches a regression where `Cap::bootstrap_with`'s table slot
    /// allocation hands out the same index to two concurrent
    /// callers.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_cap_bootstrap_unique_slots() -> TestResult {
        use alloc::sync::Arc;
        use narf_capabilities::{Cap, CapKind, CapType, Write};
        use narf_lib::sync::IrqSafeSpinLock;

        struct TestObj;
        impl CapType for TestObj {
            const KIND: CapKind = CapKind::Endpoint;
        }

        const TASKS: usize = 8;
        let collected: Arc<IrqSafeSpinLock<alloc::vec::Vec<u32>>> =
            Arc::new(IrqSafeSpinLock::new(alloc::vec::Vec::new()));
        static DONE: AtomicU32 = AtomicU32::new(0);
        DONE.store(0, Ordering::Release);

        struct Booter {
            collected: Arc<IrqSafeSpinLock<alloc::vec::Vec<u32>>>,
        }
        impl Future for Booter {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let cap: Cap<TestObj, Write> =
                    Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
                        .expect("creator-gated mint (#1538)");
                let slot_idx = cap.slot().index;
                self.collected.lock().push(slot_idx);
                cap.revoke();
                DONE.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }

        for _ in 0..TASKS {
            crate::spawn_stackful(Booter {
                collected: collected.clone(),
            });
        }
        for _ in 0..32 {
            crate::poll_one_round();
            if (DONE.load(Ordering::Acquire) as usize) >= TASKS {
                break;
            }
        }
        if (DONE.load(Ordering::Acquire) as usize) != TASKS {
            return TestResult::Fail("cap bootstrap tasks didn't all complete");
        }
        let mut slots = collected.lock().clone();
        let before = slots.len();
        slots.sort();
        slots.dedup();
        if slots.len() != before {
            return TestResult::Fail(
                "Cap::bootstrap_with returned duplicate slot index to two callers",
            );
        }
        TestResult::Pass
    }

    /// Revoke observed by clone: spawn task A holding a Cap +
    /// task B that revokes a clone of it. After both complete,
    /// the original cap must report not-live (revoke bumps the
    /// kind epoch, which invalidates every Cap of that kind).
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_cap_revoke_observed_by_peer() -> TestResult {
        use alloc::sync::Arc;
        use narf_capabilities::{Cap, CapKind, CapType, Write};
        use narf_lib::sync::IrqSafeSpinLock;

        struct TestObj;
        impl CapType for TestObj {
            const KIND: CapKind = CapKind::Endpoint;
        }

        // Build cap on this thread; share via Arc<Mutex<Option>>
        // so the revoker can take() it (Cap::revoke consumes).
        let cap: Cap<TestObj, Write> =
            Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
        let cap_clone = cap; // Cap is Copy
        let revoker_slot: Arc<IrqSafeSpinLock<Option<Cap<TestObj, Write>>>> =
            Arc::new(IrqSafeSpinLock::new(Some(cap_clone)));
        static LIVE_BEFORE: AtomicBool = AtomicBool::new(false);
        static LIVE_AFTER: AtomicBool = AtomicBool::new(true);
        static DONE_OBS: AtomicBool = AtomicBool::new(false);
        static DONE_REV: AtomicBool = AtomicBool::new(false);
        LIVE_BEFORE.store(false, Ordering::Release);
        LIVE_AFTER.store(true, Ordering::Release);
        DONE_OBS.store(false, Ordering::Release);
        DONE_REV.store(false, Ordering::Release);

        struct Observer {
            cap: Cap<TestObj, Write>,
        }
        impl Future for Observer {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if !DONE_REV.load(Ordering::Acquire) {
                    if self.cap.is_live() {
                        LIVE_BEFORE.store(true, Ordering::Release);
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                LIVE_AFTER.store(self.cap.is_live(), Ordering::Release);
                DONE_OBS.store(true, Ordering::Release);
                Poll::Ready(())
            }
        }

        struct Revoker {
            slot: Arc<IrqSafeSpinLock<Option<Cap<TestObj, Write>>>>,
        }
        impl Future for Revoker {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                let c = self.slot.lock().take();
                if let Some(c) = c {
                    c.revoke();
                }
                DONE_REV.store(true, Ordering::Release);
                Poll::Ready(())
            }
        }

        crate::spawn_stackful(Observer { cap });
        crate::spawn_stackful(Revoker {
            slot: revoker_slot.clone(),
        });

        for _ in 0..64 {
            crate::poll_one_round();
            if DONE_OBS.load(Ordering::Acquire) && DONE_REV.load(Ordering::Acquire) {
                break;
            }
        }
        if !LIVE_BEFORE.load(Ordering::Acquire) {
            return TestResult::Fail("cap wasn't observed live before revoke");
        }
        if LIVE_AFTER.load(Ordering::Acquire) {
            return TestResult::Fail("cap observed live AFTER revoke from peer task");
        }
        TestResult::Pass
    }

    // ── Timer wheel under multi-task pressure ──────────────────────
    //
    // The wheel has 7 single-thread tests in time/src/tests.rs
    // (register, refresh, cancel, fire_due, generations). What's
    // not covered: many tasks concurrently registering deadlines
    // and the wheel handing them all distinct slots / firing
    // them at the right time.

    /// N tasks each await a short sleep_cycles + then complete.
    /// Verifies the timer wheel can hand out distinct slots
    /// under concurrent registration pressure and fire them on
    /// the LAPIC-driven drain path (timer_wheel::register +
    /// fire_due-from-on_timer_tick we added).
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_timer_wheel_many_sleepers_fire() -> TestResult {
        const TASKS: usize = 6;
        static DONE: AtomicU32 = AtomicU32::new(0);
        DONE.store(0, Ordering::Release);

        async fn sleeper() {
            // 1_000_000 cycles ≈ 300 µs on a 3.3 GHz CPU —
            // well below the LAPIC slice but long enough to
            // ensure the wheel actually has to fire us, not
            // just immediately return Ready on the first poll.
            narf_time::sleep_cycles(1_000_000).await;
            DONE.fetch_add(1, Ordering::AcqRel);
        }

        for _ in 0..TASKS {
            crate::spawn_stackful(sleeper());
        }
        // Drive rounds until every sleeper finished or 1 s passed. The
        // sleepers park on hrtimers now (no self-wake polling), so a fixed
        // round count can finish before their ~300 µs deadline; each round
        // expires this CPU's due timers.
        let end = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(1_000_000_000));
        while narf_time::now_cycles() < end {
            crate::poll_one_round();
            if (DONE.load(Ordering::Acquire) as usize) >= TASKS {
                break;
            }
        }
        if (DONE.load(Ordering::Acquire) as usize) != TASKS {
            return TestResult::Fail("not all timer-wheel sleepers fired");
        }
        TestResult::Pass
    }

    /// N tasks contend for AtomicPool leases; never observe a
    /// double-lease (same item handed to two callers). Verifies
    /// the IrqSafeSpinLock + Vec::pop hot path under interleaved
    /// task pressure.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_atomic_pool_no_double_lease() -> TestResult {
        use narf_memory::atomic_pool::AtomicPool;

        // Each pool item carries a unique id; tasks lease,
        // record the id, drop, repeat. If two tasks ever lease
        // the same id at the same time, we set DOUBLE.
        const POOL_SIZE: usize = 4;
        const TASKS: usize = 4;
        const ITERS: u32 = 16;

        let pool: &'static AtomicPool<u32> =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(AtomicPool::new(POOL_SIZE, {
                let mut next = 0u32;
                move || {
                    let id = next;
                    next += 1;
                    id
                }
            })));
        static IN_USE: [AtomicBool; POOL_SIZE] = [
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
            AtomicBool::new(false),
        ];
        static DOUBLE: AtomicBool = AtomicBool::new(false);
        static DONE: AtomicU32 = AtomicU32::new(0);
        for s in IN_USE.iter() {
            s.store(false, Ordering::Release);
        }
        DOUBLE.store(false, Ordering::Release);
        DONE.store(0, Ordering::Release);

        struct Leaser {
            pool: &'static AtomicPool<u32>,
            remaining: u32,
        }
        impl Future for Leaser {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    DONE.fetch_add(1, Ordering::AcqRel);
                    return Poll::Ready(());
                }
                let item = match self.pool.try_get() {
                    Some(i) => i,
                    None => {
                        // Pool exhausted by peers; retry next round.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                };
                let id = *item as usize;
                if id >= POOL_SIZE {
                    DOUBLE.store(true, Ordering::Release);
                    return Poll::Ready(());
                }
                if IN_USE[id].swap(true, Ordering::AcqRel) {
                    // We saw IN_USE already true → another task
                    // has this same item — double-lease bug.
                    DOUBLE.store(true, Ordering::Release);
                    return Poll::Ready(());
                }
                // Brief use, then release.
                IN_USE[id].store(false, Ordering::Release);
                drop(item);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for _ in 0..TASKS {
            crate::spawn_stackful(Leaser {
                pool,
                remaining: ITERS,
            });
        }
        for _ in 0..512 {
            crate::poll_one_round();
            if (DONE.load(Ordering::Acquire) as usize) >= TASKS {
                break;
            }
        }
        if DOUBLE.load(Ordering::Acquire) {
            return TestResult::Fail("AtomicPool handed the same item to two concurrent leasers");
        }
        if (DONE.load(Ordering::Acquire) as usize) != TASKS {
            return TestResult::Fail("pool-stress tasks didn't all finish");
        }
        TestResult::Pass
    }

    /// Distinct task IDs across many concurrent spawns. spawn()
    /// returns a TaskId; if the allocation racy, two
    /// concurrent calls could hand out the same id. Verifies
    /// uniqueness across a burst.
    #[cfg(target_arch = "x86_64")]
    fn smoke_concurrency_task_ids_unique_across_spawns() -> TestResult {
        const N: usize = 32;
        let mut ids = alloc::vec::Vec::with_capacity(N);
        struct Noop;
        impl Future for Noop {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        for _ in 0..N {
            let id = crate::spawn(Noop);
            ids.push(id);
        }
        // Sort + dedup: dedup() in place collapses adjacent
        // equal elements. After sort, a length change after
        // dedup means duplicates existed.
        let before = ids.len();
        ids.sort();
        ids.dedup();
        if ids.len() != before {
            return TestResult::Fail("two spawn() calls returned the same TaskId");
        }
        // Drain.
        for _ in 0..32 {
            crate::poll_one_round();
        }
        TestResult::Pass
    }

    /// Multi-task vmalloc CAS contention: N tasks each request a
    /// distinct VA range; ranges must be disjoint. vmalloc uses
    /// compare_exchange_weak on the cursor; this exercises that
    /// path under interleaved poll pressure. (Bump-pointer
    /// allocator: free is a no-op so this leaks VA, but the test
    /// budget is small enough not to exhaust the 4 GiB pool.)
    #[cfg(target_arch = "x86_64")]
    fn smoke_alloc_concurrency_vmalloc_cas_disjoint() -> TestResult {
        use narf_memory::vmalloc;
        const TASKS: usize = 4;
        const ITERS: u32 = 8;
        static BASES: [AtomicU64; TASKS * (ITERS as usize)] = [
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
        ];
        static COMPLETED: AtomicU32 = AtomicU32::new(0);
        for s in BASES.iter() {
            s.store(0, Ordering::Release);
        }
        COMPLETED.store(0, Ordering::Release);

        struct VmStress {
            idx: usize,
            remaining: u32,
        }
        impl Future for VmStress {
            type Output = ();
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                if self.remaining == 0 {
                    COMPLETED.fetch_add(1, Ordering::AcqRel);
                    return Poll::Ready(());
                }
                let r = match vmalloc::alloc(4096) {
                    Ok(r) => r,
                    Err(_) => return Poll::Ready(()), // exhausted; bail
                };
                let iter_idx = (ITERS - self.remaining) as usize;
                let slot = self.idx * (ITERS as usize) + iter_idx;
                BASES[slot].store(r.base, Ordering::Release);
                vmalloc::free(r);
                self.remaining -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        for i in 0..TASKS {
            crate::spawn_stackful(VmStress {
                idx: i,
                remaining: ITERS,
            });
        }

        for _ in 0..256 {
            crate::poll_one_round();
            if COMPLETED.load(Ordering::Acquire) as usize >= TASKS {
                break;
            }
        }
        if (COMPLETED.load(Ordering::Acquire) as usize) != TASKS {
            return TestResult::Fail("vmalloc concurrency tasks didn't all finish");
        }

        // All recorded bases must be page-aligned and pairwise
        // distinct. The bump cursor + atomic CAS guarantee this.
        let mut seen = alloc::vec::Vec::new();
        for slot in BASES.iter() {
            let b = slot.load(Ordering::Acquire);
            if b == 0 {
                continue; // task bailed via Exhausted; tolerated.
            }
            if b & 0xFFF != 0 {
                return TestResult::Fail("vmalloc returned non-page-aligned base under contention");
            }
            if seen.contains(&b) {
                return TestResult::Fail("vmalloc returned the same base to two callers");
            }
            seen.push(b);
        }
        TestResult::Pass
    }

    /// Spawn-allocator stress: each task's Box::pin(future) at
    /// spawn time also runs through the allocator. With many
    /// tasks spawned concurrently then drained, this exercises
    /// the spawn path's allocation pattern (which is a frequent
    /// real-world case — driver IRQ wakers re-spawning task
    /// continuations, etc).
    #[cfg(target_arch = "x86_64")]
    fn smoke_alloc_concurrency_many_spawns_finish() -> TestResult {
        const TASKS: usize = 16;
        static COMPLETED: AtomicU32 = AtomicU32::new(0);
        COMPLETED.store(0, Ordering::Release);

        struct OneShot;
        impl Future for OneShot {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                COMPLETED.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        }

        for _ in 0..TASKS {
            crate::spawn_stackful(OneShot);
        }

        for _ in 0..64 {
            crate::poll_one_round();
            if COMPLETED.load(Ordering::Acquire) as usize >= TASKS {
                break;
            }
        }

        let final_count = COMPLETED.load(Ordering::Acquire);
        if (final_count as usize) != TASKS {
            return TestResult::Fail(
                "not all bulk-spawned tasks completed — allocator or queue dropped one",
            );
        }
        TestResult::Pass
    }

    /// task_body_rust manages CURRENT_STACKFUL_TASK directly: it
    /// sets the slot at the top of each poll iter and clears it
    /// before yielding. Verify that after a Ready return the slot
    /// is null on this CPU.
    #[cfg(target_arch = "x86_64")]
    fn smoke_current_task_cleared_after_poll() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let cpu = this_cpu();
        CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);

        let mut task = KernelTask::new(ReadyImmediately);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };

        let after = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        if !after.is_null() {
            return TestResult::Fail(
                "CURRENT_STACKFUL_TASK not cleared on this CPU after Ready return",
            );
        }
        TestResult::Pass
    }

    /// One dispatch through `poll_to_yield` counts once in the task's own
    /// accounting (Linux `sched_info.pcount`, `/proc/<pid>/schedstat`'s
    /// third field). Regression test for #2400: the count used to be folded
    /// only by the legacy longjmp poll tail, which the own-stack model never
    /// reaches, so a live thread's pcount stayed 0 and schbench divided
    /// runqueue_ns by it.
    #[cfg(target_arch = "x86_64")]
    fn smoke_slice_start_counts_a_dispatch() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let cpu = this_cpu();
        let cputime = TcbArc::new(crate::cputime::TaskCputime::new());
        let cell = crate::new_wake_cell_with_cputime(
            crate::TaskId(24001),
            cpu as u32,
            false,
            cputime.clone(),
        );
        let mut task = KernelTask::new(ReadyImmediately);
        task.bind_wake_cell(cell);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // SAFETY: same as smoke_current_task_cleared_after_poll.
        let _ = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        task.unbind_wake_cell();
        if cputime.dispatches() != 1 {
            return TestResult::Fail(
                "a dispatched task's schedstat pcount did not count the dispatch",
            );
        }
        TestResult::Pass
    }

    /// One wake→dispatch cycle through `stamp_slice_start` feeds both wait
    /// accumulators (Linux `sched_info_arrive`): the task's own run delay
    /// (`/proc/<pid>/schedstat`'s second field) and the CPU's (`/proc/
    /// schedstat` `run_delay`). The stamp is consumed exactly once — a
    /// second slice start with no new wake charges nothing further, so
    /// the legacy longjmp tail (which never feeds these fields) cannot
    /// double-charge them either.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_slice_start_feeds_wait_time() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let cpu = this_cpu();
        let cputime = TcbArc::new(crate::cputime::TaskCputime::new());
        let cell = crate::new_wake_cell_with_cputime(
            crate::TaskId(24002),
            cpu as u32,
            false,
            cputime.clone(),
        );
        // Age the wake-arrival stamp the cell constructor took, so the
        // waited span is unmistakably nonzero.
        let end = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(2_000_000));
        while narf_time::now_cycles() < end {
            core::hint::spin_loop();
        }
        let task = KernelTask::new(ReadyImmediately);
        task.bind_wake_cell(cell.clone());
        let task_before = cputime.run_delay_ns();
        let cpu_before = crate::schedstat::cpu_schedstat(cpu);
        stamp_slice_start(&task, cpu);
        // The stamp is consumed: a later take finds nothing to feed.
        if cell.take_wake_stamp() != 0 {
            task.unbind_wake_cell();
            return TestResult::Fail("stamp_slice_start left the wake-arrival stamp live");
        }
        // Per-CPU counters are monotone and shared, so only lower bounds
        // are asserted on them; the per-task counter is exact.
        let waited = cputime.run_delay_ns() - task_before;
        if waited < 500_000 {
            return TestResult::Fail("a wake→dispatch cycle did not charge the task's wait time");
        }
        let cpu_after = crate::schedstat::cpu_schedstat(cpu);
        if cpu_after.run_delay_ns <= cpu_before.run_delay_ns {
            return TestResult::Fail("a wake→dispatch cycle did not charge the CPU's wait time");
        }
        if cpu_after.pcount < cpu_before.pcount + 1 {
            return TestResult::Fail("a wake→dispatch cycle did not count the CPU dispatch");
        }
        // A second slice start with no new wake charges nothing further.
        stamp_slice_start(&task, cpu);
        task.unbind_wake_cell();
        if cputime.run_delay_ns() != task_before + waited {
            return TestResult::Fail("a slice start with no new wake re-charged the wait time");
        }
        TestResult::Pass
    }

    /// The executor poll loop's feed and `stamp_slice_start`'s feed
    /// partition one wake: whichever consumes the stamp first owns it, and
    /// the other must add nothing. Otherwise a stackful task dispatched by
    /// the loop would have its wait charged twice (once per feed).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_slice_start_does_not_double_count_executor_dispatch() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let cpu = this_cpu();
        let cputime = TcbArc::new(crate::cputime::TaskCputime::new());
        let cell = crate::new_wake_cell_with_cputime(
            crate::TaskId(24003),
            cpu as u32,
            false,
            cputime.clone(),
        );
        let end = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(2_000_000));
        while narf_time::now_cycles() < end {
            core::hint::spin_loop();
        }
        let task = KernelTask::new(ReadyImmediately);
        task.bind_wake_cell(cell.clone());
        let cpu_before = crate::schedstat::cpu_schedstat(cpu);
        // The executor loop's feed, as `run_until_empty` performs it.
        crate::wake_race_dispatch(&cell, cpu);
        let fed_by_loop = cputime.run_delay_ns();
        if fed_by_loop < 500_000 {
            task.unbind_wake_cell();
            return TestResult::Fail(
                "the executor loop's feed did not charge the task's wait time",
            );
        }
        // The stackful slice start for the same dispatch must add nothing.
        stamp_slice_start(&task, cpu);
        task.unbind_wake_cell();
        if cputime.run_delay_ns() != fed_by_loop {
            return TestResult::Fail("stamp_slice_start re-charged a wait the executor loop fed");
        }
        let cpu_after = crate::schedstat::cpu_schedstat(cpu);
        if cpu_after.run_delay_ns < cpu_before.run_delay_ns + 500_000 {
            return TestResult::Fail("the executor loop's feed did not charge the CPU's wait time");
        }
        if cpu_after.pcount < cpu_before.pcount + 1 {
            return TestResult::Fail("the executor loop's feed did not count the CPU dispatch");
        }
        TestResult::Pass
    }

    /// The wait for a CPU starts where the task stops running (Linux
    /// `sched_info_depart`). A wake while it ran started none — a task woken
    /// by its own timer was charged its whole run as a wait — and a runnable
    /// task that stops waits even when no wake stamped it, as after
    /// `rearm_wake_after_preempt`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_wait_time_starts_at_switch_out() -> TestResult {
        use alloc::sync::Arc;
        struct RunnableWhileRunning {
            cell: crate::WakeRef,
            woken: bool,
            stopped: Arc<AtomicU64>,
        }
        impl Future for RunnableWhileRunning {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                if self.woken {
                    // The stamp and the bit alone: the rest of a wake marks a
                    // runnable peer on this CPU, which would outlive the test.
                    self.cell.publish_wake(Ordering::Release);
                } else {
                    self.cell.flag.store(true, Ordering::Release);
                }
                narf_time::busy_wait_cycles(narf_time::ns_to_cycles(5_000_000));
                self.stopped
                    .store(narf_time::now_cycles(), Ordering::Release);
                Poll::Pending
            }
        }
        const WAIT_NS: u64 = 2_000_000;
        let cpu = this_cpu();
        for woken in [true, false] {
            let cputime = TcbArc::new(crate::cputime::TaskCputime::new());
            let cell = crate::new_wake_cell_with_cputime(
                crate::TaskId(24004),
                cpu as u32,
                false,
                cputime.clone(),
            );
            let stopped = Arc::new(AtomicU64::new(0));
            let mut task = KernelTask::new(RunnableWhileRunning {
                cell: cell.clone(),
                woken,
                stopped: stopped.clone(),
            });
            task.bind_wake_cell(cell.clone());
            let mut exec_ctx = KernelContext::default();
            let waker = KernelTask::no_op_waker();
            // SAFETY: same as smoke_current_task_cleared_after_poll.
            let _ = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
            let before = cputime.run_delay_ns();
            narf_time::busy_wait_cycles(narf_time::ns_to_cycles(WAIT_NS));
            crate::wake_race_dispatch(&cell, cpu);
            let waited = cputime.run_delay_ns() - before;
            let off_cpu = narf_time::cycles_to_ns(
                narf_time::now_cycles().saturating_sub(stopped.load(Ordering::Acquire)),
            );
            task.unbind_wake_cell();
            // Two conversions from cycles round separately.
            if waited > off_cpu + 1 {
                return TestResult::Fail("time a task spent running was charged as a wait");
            }
            if waited + 1 < WAIT_NS {
                return TestResult::Fail("a runnable task's wait after its switch-out was lost");
            }
        }
        TestResult::Pass
    }

    /// The executor's poll end stamps the departure of a stackless task only.
    /// A stackful one stamped its own; the root of a direct handoff did so
    /// before its target ran, and a wake since then started a real wait.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_poll_end_keeps_stackful_wait_start() -> TestResult {
        let cell = crate::new_wake_cell_with_cputime(
            crate::TaskId(24005),
            this_cpu() as u32,
            false,
            TcbArc::new(crate::cputime::TaskCputime::new()),
        );
        cell.flag.store(true, Ordering::Release);
        let task = KernelTask::new(core::future::pending());
        task.bind_wake_cell(cell.clone());
        cell.wake_cyc.store(1, Ordering::Relaxed);
        cell.note_poll_end(narf_time::now_cycles());
        let stackful = cell.take_wake_stamp();
        task.unbind_wake_cell();
        cell.wake_cyc.store(1, Ordering::Relaxed);
        cell.note_poll_end(narf_time::now_cycles());
        let stackless = cell.take_wake_stamp();
        cell.flag.store(false, Ordering::Release);
        cell.note_poll_end(narf_time::now_cycles());
        if stackful != 1 {
            return TestResult::Fail("the poll end moved a stackful task's wait start");
        }
        if stackless <= 1 {
            return TestResult::Fail(
                "a runnable stackless task's wait began before its poll ended",
            );
        }
        if cell.take_wake_stamp() != 0 {
            return TestResult::Fail("a task that is not runnable started a wait");
        }
        TestResult::Pass
    }

    /// Owner context follows `CURRENT_STACKFUL_TASK`, not the CPU that first
    /// polled a task. This is the property syscall task-local lookup relies on
    /// across work stealing and direct `kernel_switch` resume.
    fn smoke_current_user_context_is_task_local() -> TestResult {
        let cpu = this_cpu();
        let saved = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
        let first = KernelTask::new(core::future::pending());
        let second = KernelTask::new(core::future::pending());
        let first_ptr = &*first as *const KernelTask as *mut KernelTask;
        let second_ptr = &*second as *const KernelTask as *mut KernelTask;
        let mut first_context = 1u8;
        let mut second_context = 2u8;

        CURRENT_STACKFUL_TASK.inner[cpu].store(first_ptr, Ordering::Release);
        // SAFETY: both stack markers outlive the publication and are cleared
        // before this function returns.
        unsafe { set_current_user_context((&mut first_context as *mut u8).cast()) };
        CURRENT_STACKFUL_TASK.inner[cpu].store(second_ptr, Ordering::Release);
        // SAFETY: as above for the second live task-local marker.
        unsafe { set_current_user_context((&mut second_context as *mut u8).cast()) };

        CURRENT_STACKFUL_TASK.inner[cpu].store(first_ptr, Ordering::Release);
        let first_seen = current_user_context();
        CURRENT_STACKFUL_TASK.inner[cpu].store(second_ptr, Ordering::Release);
        let second_seen = current_user_context();
        CURRENT_STACKFUL_TASK.inner[cpu].store(core::ptr::null_mut(), Ordering::Release);
        let null_seen = current_user_context();
        CURRENT_STACKFUL_TASK.inner[cpu].store(saved, Ordering::Release);

        if first_seen != (&mut first_context as *mut u8).cast()
            || second_seen != (&mut second_context as *mut u8).cast()
            || !null_seen.is_null()
        {
            return TestResult::Fail("current user context did not follow its stackful task");
        }
        TestResult::Pass
    }

    /// Dropping a `KernelTask` must clear every per-CPU
    /// `CURRENT_STACKFUL_TASK` slot that still points at it. This is the
    /// backstop against a slot stranded by a work-steal migration
    /// (set on CPU A, resumed/cleared on CPU B): without it, a timer
    /// tick on CPU A after the task's `Box` is freed would drive
    /// `try_preempt` to write through freed memory (the rip≈0x3 UAF).
    #[cfg(target_arch = "x86_64")]
    fn smoke_drop_clears_stranded_current_slots() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        // Simulate a stranded slot: arm several CPUs' slots at this
        // task's pointer, as a mid-poll migration would leave behind,
        // then drop the task and require every slot to be cleared.
        let task = KernelTask::new(ReadyImmediately);
        let task_ptr = &*task as *const KernelTask as *mut KernelTask;
        let n = CURRENT_STACKFUL_TASK.inner.len();
        // Strand slot 0, the current CPU, and the last slot; leave a
        // decoy pointer in another slot to prove only matching slots
        // are cleared.
        // The decoy is parked in *another* CPU's live slot, so that CPU can
        // take a preempt tick and dereference it before the cleanup below.
        // It therefore has to be a real, live `KernelTask`: a poison constant
        // only survived because the low identity map made `0xdead_beef`
        // readable, and dereferencing it now faults.
        let decoy_task = KernelTask::new(ReadyImmediately);
        let decoy = &*decoy_task as *const KernelTask as *mut KernelTask;
        CURRENT_STACKFUL_TASK.inner[0].store(task_ptr, Ordering::Release);
        CURRENT_STACKFUL_TASK.inner[this_cpu() % n].store(task_ptr, Ordering::Release);
        CURRENT_STACKFUL_TASK.inner[n - 1].store(task_ptr, Ordering::Release);
        let decoy_idx = if n >= 2 { 1 } else { 0 };
        if decoy_idx != 0 && decoy_idx != n - 1 && decoy_idx != this_cpu() % n {
            CURRENT_STACKFUL_TASK.inner[decoy_idx].store(decoy, Ordering::Release);
        }

        drop(task);

        for (i, slot) in CURRENT_STACKFUL_TASK.inner.iter().enumerate() {
            let v = slot.load(Ordering::Acquire);
            if v == task_ptr {
                return TestResult::Fail(
                    "Drop left a CURRENT_STACKFUL_TASK slot pointing at the freed task",
                );
            }
            if i == decoy_idx && decoy_idx != 0 && decoy_idx != n - 1 && v != decoy {
                // Reset before failing to avoid leaking the decoy.
                slot.store(core::ptr::null_mut(), Ordering::Release);
                return TestResult::Fail("Drop wrongly cleared a non-matching slot");
            }
        }
        // Clean up the decoy so it can't confuse later tests / a real
        // preempt tick.
        CURRENT_STACKFUL_TASK.inner[decoy_idx].store(core::ptr::null_mut(), Ordering::Release);
        TestResult::Pass
    }

    /// Dropping a `StackfulAdapter` must (1) clear any per-CPU slot that
    /// names its `KernelTask` SYNCHRONOUSLY — so no CPU can newly load the
    /// pointer — and (2) defer the actual memory free through RCU rather
    /// than freeing inline, so a raw pointer already loaded on another CPU
    /// keeps pointing at valid memory until a grace period elapses. This is
    /// the reclaim contract that closes the cross-CPU executor-dispatch
    /// rip≈0x3 use-after-free.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stackful_adapter_drop_defers_reclaim() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let adapter = StackfulAdapter::new(ReadyImmediately);
        // Address of the inner KernelTask (what CURRENT_STACKFUL_TASK holds).
        let task_ptr = &**adapter.inner as *const KernelTask as *mut KernelTask;
        let n = CURRENT_STACKFUL_TASK.inner.len();
        CURRENT_STACKFUL_TASK.inner[0].store(task_ptr, Ordering::Release);
        CURRENT_STACKFUL_TASK.inner[this_cpu() % n].store(task_ptr, Ordering::Release);

        drop(adapter);

        // (1) Slots cleared synchronously on drop.
        for slot in CURRENT_STACKFUL_TASK.inner.iter() {
            if slot.load(Ordering::Acquire) == task_ptr {
                return TestResult::Fail(
                    "StackfulAdapter drop left a CURRENT_STACKFUL_TASK slot set",
                );
            }
        }
        // (2) Drive a grace period so the RCU-deferred free actually runs
        // (and this test doesn't leak the KernelTask). No panic / double-free
        // through the deferred-drop path is itself part of what we're testing.
        narf_rcu::report_quiescent();
        narf_rcu::advance_epoch_if_pending();
        narf_rcu::report_quiescent();
        TestResult::Pass
    }

    /// Re-polling an already-completed task must return `Ready` WITHOUT
    /// switching into its saved ctx: a completed task's ctx is a consumed
    /// continuation (and `exit_current_stackful` poisons its `rip`), so a
    /// stale wake that races the exit on another CPU must degrade to a
    /// clean drop, never a resume of dead state.
    #[cfg(target_arch = "x86_64")]
    fn smoke_completed_task_repoll_is_ready_without_switch() -> TestResult {
        struct ReadyImmediately;
        impl Future for ReadyImmediately {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Ready(())
            }
        }
        let mut task = KernelTask::new(ReadyImmediately);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        // First poll drives the future to completion.
        // SAFETY: standard stackful poll, same as the sibling smokes.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("expected Ready on first poll");
        }
        // Poison the resume context the way exit_current_stackful does; a
        // second poll that (wrongly) switched in would trip the CTXGUARD
        // panic, so a clean Ready return proves no switch happened.
        task.ctx.rip = 0;
        // SAFETY: same as above; the completed-guard must return early.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("re-poll of a completed task must return Ready");
        }
        TestResult::Pass
    }

    /// `exit_current_stackful` must (1) complete the task and hand control
    /// back to the executor's context, (2) poison the task's saved `ctx.rip`
    /// so the consumed exit continuation can never be switched into, and
    /// (3) leave the per-CPU CURRENT slot clear. The final context save
    /// goes to the per-CPU scratch slot — the dying task's own `ctx` is
    /// never a save target once `completed` is published, which is what
    /// keeps the executor's immediate `Box<KernelTask>` drop sound.
    #[cfg(target_arch = "x86_64")]
    fn smoke_exit_current_stackful_poisons_ctx_and_completes() -> TestResult {
        use alloc::sync::Arc;
        use alloc::task::Wake;

        struct ExitWaker;
        impl Wake for ExitWaker {
            fn wake(self: Arc<Self>) {}
        }

        struct ExitsViaPrimitive;
        impl Future for ExitsViaPrimitive {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                // SAFETY: runs at CPL0 on this stackful task's own stack,
                // with the task current on this CPU (task_body_rust armed
                // CURRENT before polling us) — the primitive's contract.
                unsafe { exit_current_stackful() }
            }
        }
        let mut task = KernelTask::new(ExitsViaPrimitive);
        let mut exec_ctx = KernelContext::default();
        let observer = Arc::new(ExitWaker);
        let waker: Waker = observer.clone().into();
        // SAFETY: standard stackful poll; the future diverges into
        // exit_current_stackful, which switches back to `exec_ctx`.
        let r = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
        if r != Poll::Ready(()) {
            return TestResult::Fail("exit_current_stackful must complete the task");
        }
        if !task.completed.load(Ordering::Acquire) {
            return TestResult::Fail("completed flag not set by exit_current_stackful");
        }
        if task.ctx.rip != 0 {
            return TestResult::Fail("exit_current_stackful did not poison ctx.rip");
        }
        let cpu = this_cpu();
        if !CURRENT_STACKFUL_TASK.inner[cpu]
            .load(Ordering::Acquire)
            .is_null()
        {
            return TestResult::Fail("CURRENT slot not cleared by exit_current_stackful");
        }
        if task.active_poll_waker_live.load(Ordering::Acquire) {
            return TestResult::Fail("direct exit left the active poll waker initialized");
        }
        // `current_waker` owns another clone until the task is destroyed. Once
        // both the task and caller's Waker are gone, only the observer should
        // remain. Before the active-slot fix, the abandoned continuation kept
        // one additional Arc strong reference forever.
        drop(task);
        drop(waker);
        if Arc::strong_count(&observer) != 1 {
            return TestResult::Fail("direct exit leaked the inner-poll waker");
        }
        TestResult::Pass
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum DirectExitCase {
        RunnableRoot,
        ParkedRoot,
        ThirdTaskHint,
        HigherClass,
    }

    fn direct_exit_fixture(case: DirectExitCase) -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        struct State {
            target_waker: IrqSafeSpinLock<Option<Waker>>,
            root_waker: IrqSafeSpinLock<Option<Waker>>,
            target: AtomicPtr<KernelTask>,
            observer_ran: AtomicBool,
            checked: AtomicBool,
            failed: AtomicBool,
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        let state = Arc::new(State {
            target_waker: IrqSafeSpinLock::new(None),
            root_waker: IrqSafeSpinLock::new(None),
            target: AtomicPtr::new(core::ptr::null_mut()),
            observer_ran: AtomicBool::new(false),
            checked: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        });
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let child = state.clone();
        let target = crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                // Real plain kernel continuations model eligible user tasks;
                // only their cached direct-eligibility opt-in is test-specific.
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("target wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                if child.target.load(Ordering::Acquire).is_null() {
                    child.target.store(
                        CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire),
                        Ordering::Release,
                    );
                    *child.target_waker.lock() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let observer = child.clone();
                let observer_id = crate::spawn_with_spec(
                    async move {
                        observer.observer_ran.store(true, Ordering::Release);
                        if case != DirectExitCase::RunnableRoot {
                            let wake = observer.root_waker.lock().take();
                            if let Some(wake) = wake {
                                wake.wake();
                            }
                        }
                    },
                    crate::TaskSpec {
                        class: if case == DirectExitCase::HigherClass {
                            crate::SchedClass::Interactive
                        } else {
                            crate::SchedClass::Default
                        },
                        ..crate::TaskSpec::unthrottled()
                    },
                );
                if case == DirectExitCase::ThirdTaskHint {
                    crate::hint_urgent_next(observer_id.raw());
                }
                // SAFETY: this is the current own-stack task. Its inner poll
                // owns an active waker, and exit must abandon that continuation.
                unsafe { exit_current_stackful() }
            }),
            options,
        );
        let parent = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                *parent.root_waker.lock() = Some(cx.waker().clone());
                let wake = parent.target_waker.lock().take().expect("target armed");
                crate::wake_preempt_task(wake, target.raw());
                if case == DirectExitCase::ParkedRoot {
                    // Deliberately leave the root's runnable flag clear.
                    // SAFETY: this is the current task on its own stack, with
                    // its executor continuation pinned across the switch.
                    unsafe { yield_current_stackful() };
                } else if !cooperative_yield() {
                    parent.failed.store(true, Ordering::Release);
                }
                if crate::current_sched_snapshot(this_cpu()).id.raw() != cell.task {
                    parent.failed.store(true, Ordering::Release);
                }
                let observer_ran = parent.observer_ran.load(Ordering::Acquire);
                if observer_ran == (case == DirectExitCase::RunnableRoot) {
                    parent.failed.store(true, Ordering::Release);
                }
                if case == DirectExitCase::RunnableRoot {
                    let target = parent.target.load(Ordering::Acquire);
                    // SAFETY: the completed target remains resident on this
                    // CPU's pinned queue; no executor can reap it during the
                    // immediately resumed root's uninterrupted continuation.
                    let target = unsafe { &*target };
                    #[cfg(target_arch = "x86_64")]
                    let poisoned = target.ctx.rip == 0;
                    #[cfg(target_arch = "aarch64")]
                    let poisoned = target.ctx.pc == 0;
                    if !target.completed.load(Ordering::Acquire)
                        || target.active_poll_waker_live.load(Ordering::Acquire)
                        || !poisoned
                    {
                        parent.failed.store(true, Ordering::Release);
                    }
                }
                parent.checked.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        let entries = direct_handoff_count();
        let returns = direct_return_count();
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let entered = direct_handoff_count() > entries;
        let returned = direct_return_count() > returns;
        let failed = state.failed.load(Ordering::Acquire);
        let checked = state.checked.load(Ordering::Acquire);
        let observer_ran = state.observer_ran.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        if !entered || !checked || !observer_ran {
            TestResult::Fail("direct-exit fixture did not complete its handoff and observer")
        } else if failed || returned != (case == DirectExitCase::RunnableRoot) {
            TestResult::Fail("terminal handoff violated root eligibility, poison, or waker cleanup")
        } else {
            TestResult::Pass
        }
    }

    /// A slot that needs more than default-class FIFO selection closes the
    /// direct transfer and the O(1) pick only while it is published on the
    /// CPU. No queue reset runs between its departure and the checks: the
    /// count must fall on its own.
    fn smoke_direct_handoff_resumes_after_exception_leaves() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        const BOUND: usize = 64;
        struct State {
            target_waker: IrqSafeSpinLock<Option<Waker>>,
            target_runs: AtomicU32,
            exception_ran: AtomicBool,
            failure: AtomicU32,
            finished: AtomicBool,
        }
        impl State {
            fn fail(&self, code: u32) {
                let _ = self
                    .failure
                    .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
            }
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        let cpu = this_cpu();
        if !crate::class_fifo_uniform(cpu) {
            return TestResult::Fail("an empty CPU did not start with the uniform FIFO shape");
        }
        let pinned = crate::affinity::Affinity::pinned(crate::affinity::CpuId(cpu as u32));
        let state = Arc::new(State {
            target_waker: IrqSafeSpinLock::new(None),
            target_runs: AtomicU32::new(0),
            exception_ran: AtomicBool::new(false),
            failure: AtomicU32::new(0),
            finished: AtomicBool::new(false),
        });
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let child = state.clone();
        let target = crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("target wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                // Arm before counting the run, so the root never sees a run
                // whose waker is not yet published.
                *child.target_waker.lock() = Some(cx.waker().clone());
                // The third run is the direct transfer; it parks again, so
                // the task completes on an ordinary executor dispatch.
                if child.target_runs.fetch_add(1, Ordering::AcqRel) < 3 {
                    Poll::Pending
                } else {
                    *child.target_waker.lock() = None;
                    Poll::Ready(())
                }
            }),
            options,
        );
        let parent = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                let cpu = this_cpu();
                if parent.target_runs.load(Ordering::Acquire) != 1 {
                    parent.fail(1);
                    return Poll::Ready(());
                }
                // A niced slot becomes runnable on this CPU.
                let ran = parent.clone();
                crate::spawn_with_spec(
                    async move {
                        if crate::class_fifo_uniform(this_cpu()) {
                            ran.fail(2);
                        }
                        ran.exception_ran.store(true, Ordering::Release);
                    },
                    crate::TaskSpec {
                        priority: crate::priority::Priority(-20),
                        affinity: pinned,
                        ..crate::TaskSpec::unthrottled()
                    },
                );
                if crate::class_fifo_uniform(cpu) {
                    parent.fail(3);
                }
                let refused = direct_handoff_count();
                let wake = parent.target_waker.lock().take().expect("target armed");
                crate::wake_preempt_task(wake, target.raw());
                if !cooperative_yield() {
                    parent.fail(4);
                }
                // The niced slot was queued: nothing may run ahead of it.
                if direct_handoff_count() != refused {
                    parent.fail(5);
                }
                // It outranks this task, so it has run and gone by now. Give
                // the target its turn to park again as well.
                for _ in 0..BOUND {
                    if parent.target_runs.load(Ordering::Acquire) >= 2 {
                        break;
                    }
                    let _ = cooperative_yield();
                }
                if !parent.exception_ran.load(Ordering::Acquire)
                    || parent.target_runs.load(Ordering::Acquire) != 2
                {
                    parent.fail(6);
                    return Poll::Ready(());
                }
                if !crate::class_fifo_uniform(cpu) {
                    parent.fail(7);
                }
                let before = direct_handoff_count();
                let wake = parent
                    .target_waker
                    .lock()
                    .take()
                    .expect("target armed again");
                crate::wake_preempt_task(wake, target.raw());
                if !cooperative_yield() {
                    parent.fail(8);
                }
                if direct_handoff_count() == before {
                    parent.fail(9);
                }
                if parent.target_runs.load(Ordering::Acquire) != 3 {
                    parent.fail(10);
                }
                let wake = parent.target_waker.lock().take();
                if let Some(wake) = wake {
                    wake.wake();
                }
                parent.finished.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        crate::run_until_empty();
        // The O(1) pick: two ordinary slots on the CPU that held the niced one.
        let fast = crate::policy::class_fifo_fast_pick_count();
        for _ in 0..2 {
            crate::spawn_with_spec(
                async {},
                crate::TaskSpec {
                    affinity: pinned,
                    ..crate::TaskSpec::unthrottled()
                },
            );
        }
        let uniform = crate::class_fifo_uniform(cpu);
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let fast_picks = crate::policy::class_fifo_fast_pick_count().wrapping_sub(fast);
        let failure = state.failure.load(Ordering::Acquire);
        let finished = state.finished.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        match failure {
            0 => {}
            1 => return TestResult::Fail("root ran before the target armed its waker"),
            2 => return TestResult::Fail("a running niced slot left the FIFO shape uniform"),
            3 => return TestResult::Fail("a queued niced slot left the FIFO shape uniform"),
            4 | 8 => return TestResult::Fail("root could not yield"),
            5 => return TestResult::Fail("a direct transfer ran ahead of a queued niced slot"),
            6 => return TestResult::Fail("the niced slot or the target did not run in turn"),
            7 => return TestResult::Fail("the FIFO shape stayed closed after the niced slot left"),
            9 => return TestResult::Fail("no direct transfer after the niced slot left"),
            10 => return TestResult::Fail("the direct transfer did not run the exact wakee"),
            _ => return TestResult::Fail("unexpected FIFO shape recovery failure"),
        }
        if !finished {
            return TestResult::Fail("FIFO shape recovery root did not finish");
        }
        if !uniform || fast_picks == 0 {
            return TestResult::Fail("the O(1) pick did not resume after the niced slot left");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_direct_handoff_resumes_after_exception_leaves
    );

    /// What is queued beside the peer when the root of [`block_pick_fixture`]
    /// blocks.
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum BlockPick {
        /// Only the peer: the block switches straight to it.
        Head,
        /// A niced slot, which outranks the peer.
        Exception,
        /// A slot carrying a blocking-I/O wake, which the policy prefers,
        /// and which is not a task a direct transfer can enter.
        BlockingWakee,
        /// Only the peer, and its wake is still staged when the root
        /// blocks: the block folds it and switches straight to the peer.
        StagedWake,
    }

    /// A task that blocks with no exact wakee switches straight to the head
    /// of the run queue. When something the executor would pick ahead of the
    /// head is queued as well, the block must go through the executor so that
    /// its pick keeps its ordering.
    fn block_pick_fixture(case: BlockPick) -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        struct State {
            peer_waker: IrqSafeSpinLock<Option<Waker>>,
            root_waker: IrqSafeSpinLock<Option<Waker>>,
            peer_runs: AtomicU32,
            peer_ran_direct: AtomicBool,
            exception_ran: AtomicBool,
            exception_first: AtomicBool,
            failure: AtomicU32,
            finished: AtomicBool,
        }
        impl State {
            fn fail(&self, code: u32) {
                let _ = self
                    .failure
                    .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
            }
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        // A reschedule request sends a block through the executor. Start from
        // none, whatever an earlier test left behind.
        crate::__test_clear_need_resched(this_cpu());
        let pinned = crate::affinity::Affinity::pinned(crate::affinity::CpuId(this_cpu() as u32));
        let state = Arc::new(State {
            peer_waker: IrqSafeSpinLock::new(None),
            root_waker: IrqSafeSpinLock::new(None),
            peer_runs: AtomicU32::new(0),
            peer_ran_direct: AtomicBool::new(false),
            exception_ran: AtomicBool::new(false),
            exception_first: AtomicBool::new(false),
            failure: AtomicU32::new(0),
            finished: AtomicBool::new(false),
        });
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let child = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("peer wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                *child.peer_waker.lock() = Some(cx.waker().clone());
                match child.peer_runs.fetch_add(1, Ordering::AcqRel) {
                    0 => Poll::Pending,
                    1 => {
                        child
                            .peer_ran_direct
                            .store(direct_handoff_active(this_cpu()), Ordering::Release);
                        // The root blocked inside a shared-allocation window,
                        // which is the root's alone.
                        if narf_arch::current_routing().windows() != 0 {
                            child.fail(10);
                        }
                        child.exception_first.store(
                            child.exception_ran.load(Ordering::Acquire),
                            Ordering::Release,
                        );
                        let wake = child.root_waker.lock().take();
                        match wake {
                            Some(wake) => wake.wake(),
                            None => child.fail(1),
                        }
                        Poll::Pending
                    }
                    _ => {
                        *child.peer_waker.lock() = None;
                        Poll::Ready(())
                    }
                }
            }),
            options,
        );
        let parent = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                let wake_peer = |state: &State| {
                    let wake = state.peer_waker.lock().clone();
                    match wake {
                        Some(wake) => wake.wake(),
                        None => state.fail(2),
                    }
                };
                if parent.peer_runs.load(Ordering::Acquire) != 1 {
                    parent.fail(3);
                    return Poll::Ready(());
                }
                // An ordinary wake, with no exact-wakee hint. One trip
                // through the executor folds it into the run queue, behind
                // this task, so the peer is the queue head when this task
                // runs again.
                wake_peer(&parent);
                if case == BlockPick::StagedWake {
                    // No trip through the executor: the wake is still staged
                    // when this task blocks, as it is for a task that wakes
                    // its peer and blocks inside one system call.
                    if !crate::wake_list_pending(this_cpu()) {
                        parent.fail(9);
                    }
                } else if !cooperative_yield() || parent.peer_runs.load(Ordering::Acquire) != 1 {
                    parent.fail(4);
                    return Poll::Ready(());
                }
                let ran = parent.clone();
                let other = async move { ran.exception_ran.store(true, Ordering::Release) };
                match case {
                    BlockPick::Head | BlockPick::StagedWake => {}
                    BlockPick::Exception => {
                        crate::spawn_with_spec(
                            other,
                            crate::TaskSpec {
                                priority: crate::priority::Priority(-20),
                                affinity: pinned,
                                ..crate::TaskSpec::unthrottled()
                            },
                        );
                    }
                    BlockPick::BlockingWakee => {
                        // An ordinary slot behind the peer, woken as a socket
                        // read would wake it.
                        let id = crate::spawn_with_spec(
                            other,
                            crate::TaskSpec {
                                affinity: pinned,
                                ..crate::TaskSpec::unthrottled()
                            },
                        );
                        let ready = crate::READY[this_cpu()].lock();
                        let slot = ready
                            .as_ref()
                            .and_then(|queue| queue.iter().find(|slot| slot.id == id));
                        match slot {
                            Some(slot) => slot.awake.blocking_wake.store(true, Ordering::Release),
                            None => parent.fail(8),
                        }
                    }
                }
                // The wake-scan gate is open, as a socket wake leaves it
                // until a pick finds no wakee queued. An open gate does not
                // send the block through the executor; a queued wakee that
                // the block cannot switch to does.
                crate::blocking::mark_possible(this_cpu());
                *parent.root_waker.lock() = Some(cx.waker().clone());
                let before = direct_handoff_count();
                // SAFETY: this is the current task on its own stack, with its
                // executor continuation pinned across the switch. Its runnable
                // flag is clear, so this is a genuine block.
                narf_lib::sync::with_shared_alloc(|| unsafe {
                    yield_current_stackful();
                    if narf_arch::current_routing().windows() != 1 {
                        parent.fail(11);
                    }
                });
                if parent.peer_runs.load(Ordering::Acquire) != 2 {
                    parent.fail(5);
                }
                let direct = direct_handoff_count() != before
                    && parent.peer_ran_direct.load(Ordering::Acquire);
                let expect_direct = matches!(case, BlockPick::Head | BlockPick::StagedWake);
                if direct != expect_direct {
                    parent.fail(6);
                }
                if !expect_direct && !parent.exception_first.load(Ordering::Acquire) {
                    parent.fail(7);
                }
                wake_peer(&parent);
                parent.finished.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let failure = state.failure.load(Ordering::Acquire);
        let finished = state.finished.load(Ordering::Acquire);
        let peer_runs = state.peer_runs.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        match failure {
            0 => {}
            1 => return TestResult::Fail("the peer ran before the root blocked"),
            2 => return TestResult::Fail("the peer did not publish its waker"),
            3 => return TestResult::Fail("root ran before the peer parked"),
            4 => return TestResult::Fail("the peer ran before the root reached its block"),
            5 => return TestResult::Fail("the peer did not run while the root was blocked"),
            6 if case == BlockPick::Head => {
                return TestResult::Fail("a block did not switch directly to the queue head")
            }
            6 if case == BlockPick::StagedWake => {
                return TestResult::Fail(
                    "a block did not fold the wake staged before it and switch to the wakee",
                )
            }
            6 => {
                return TestResult::Fail(
                    "a block switched directly past a slot that outranks the head",
                )
            }
            7 => {
                return TestResult::Fail("the slot that outranks the queue head did not run first")
            }
            8 => return TestResult::Fail("the spawned wakee was not in the run queue"),
            9 => return TestResult::Fail("the wake before the block was not staged"),
            10 => {
                return TestResult::Fail("a task inherited the shared window of the one before it")
            }
            11 => return TestResult::Fail("a blocked task came back without its shared window"),
            _ => return TestResult::Fail("unexpected block pick failure"),
        }
        if !finished || peer_runs != 3 {
            return TestResult::Fail("block pick fixture did not run to completion");
        }
        TestResult::Pass
    }

    fn smoke_block_switches_directly_to_queue_head() -> TestResult {
        block_pick_fixture(BlockPick::Head)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_block_switches_directly_to_queue_head
    );

    fn smoke_block_defers_to_queued_exception() -> TestResult {
        block_pick_fixture(BlockPick::Exception)
    }
    kernel_test_in!("scheduler/stackful", smoke_block_defers_to_queued_exception);

    fn smoke_block_defers_to_queued_blocking_wakee() -> TestResult {
        block_pick_fixture(BlockPick::BlockingWakee)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_block_defers_to_queued_blocking_wakee
    );

    fn smoke_block_folds_staged_wake_before_pick() -> TestResult {
        block_pick_fixture(BlockPick::StagedWake)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_block_folds_staged_wake_before_pick
    );

    /// `execve` in a task that runs as a direct target. The task's slot stays
    /// in its run queue for the whole direct run, so nothing about that run
    /// passes through the executor: the next direct switch to the task must
    /// still enter the address space the exec installed, as Linux
    /// `context_switch` loads `next->mm` whatever path chose `next`.
    ///
    /// Run 1 of the target is direct and replaces its address space; run 2 is
    /// direct again and must be on the replacement, in the software record
    /// and in hardware.
    fn smoke_exec_in_direct_target_keeps_new_address_space() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;
        use narf_memory::AddressSpace;

        #[cfg(target_arch = "x86_64")]
        const ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;
        #[cfg(target_arch = "aarch64")]
        const ROOT_MASK: u64 = 0x0000_ffff_ffff_f000;

        struct State {
            target_waker: IrqSafeSpinLock<Option<Waker>>,
            root_waker: IrqSafeSpinLock<Option<Waker>>,
            target_runs: AtomicU32,
            failure: AtomicU32,
            finished: AtomicBool,
        }
        impl State {
            fn fail(&self, code: u32) {
                let _ = self
                    .failure
                    .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
            }
        }
        /// Whether `space` is this CPU's running address space, both as the
        /// fault path reads it and as the hardware has it loaded.
        fn runs_on(space: &Arc<AddressSpace>) -> bool {
            // SAFETY: the kernel-test executor runs at CPL0/EL1.
            let loaded = unsafe { crate::read_active_address_space_root() };
            loaded & ROOT_MASK == space.root.as_u64() & ROOT_MASK
                && crate::current_address_space().is_some_and(|active| Arc::ptr_eq(&active, space))
        }

        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        // A reschedule request sends a block through the executor.
        crate::__test_clear_need_resched(this_cpu());
        // The displaced address space is torn down inline: its reclaimer
        // work would queue a worker ahead of the target.
        crate::__set_deferred_as_teardowns_for_test(crate::MAX_DEFERRED_AS_TEARDOWNS);

        // SAFETY: paging is live in the kernel-test environment.
        let alloc_as =
            || Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc fixture AS"));
        let (root_mm, old_mm, new_mm) = (alloc_as(), alloc_as(), alloc_as());
        let old_weak = Arc::downgrade(&old_mm);
        let new_weak = Arc::downgrade(&new_mm);
        let spec = || crate::TaskSpec {
            affinity: crate::affinity::Affinity::pinned(crate::affinity::CpuId(this_cpu() as u32)),
            ..crate::TaskSpec::unthrottled()
        };
        let state = Arc::new(State {
            target_waker: IrqSafeSpinLock::new(None),
            root_waker: IrqSafeSpinLock::new(None),
            target_runs: AtomicU32::new(0),
            failure: AtomicU32::new(0),
            finished: AtomicBool::new(false),
        });

        let target = crate::alloc_task_id();
        let child = state.clone();
        let mut spaces = Some((old_mm.clone(), new_mm.clone()));
        crate::spawn_user(
            target,
            core::future::poll_fn(move |cx| {
                let run = child.target_runs.fetch_add(1, Ordering::AcqRel);
                let direct = direct_handoff_active(this_cpu());
                if run >= 3 {
                    // The finished task is freed an RCU grace period later,
                    // this future with it. Let go of the fixture's own
                    // references now, so that the leak check below sees only
                    // the scheduler's.
                    spaces = None;
                }
                let Some((before_exec, after_exec)) = spaces.as_ref() else {
                    *child.target_waker.lock() = None;
                    return Poll::Ready(());
                };
                match run {
                    0 => {
                        *child.target_waker.lock() = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    1 => {
                        if !direct {
                            child.fail(1);
                        }
                        if !runs_on(before_exec) {
                            child.fail(2);
                        }
                        // `exec_mmap`: the old address space stays referenced
                        // until the new root is loaded.
                        let previous = crate::replace_address_space(target, after_exec.clone());
                        if after_exec.activate().is_err() || !runs_on(after_exec) {
                            child.fail(3);
                        }
                        drop(previous);
                    }
                    _ => {
                        if !runs_on(after_exec) {
                            child.fail(4);
                        }
                        if !direct {
                            child.fail(5);
                        }
                    }
                }
                let wake = child.root_waker.lock().take();
                match wake {
                    Some(wake) => wake.wake(),
                    None => child.fail(6),
                }
                Poll::Pending
            }),
            spec(),
            old_mm.clone(),
        );
        let parent = state.clone();
        let root_space = root_mm.clone();
        crate::spawn_user(
            crate::alloc_task_id(),
            core::future::poll_fn(move |cx| {
                let wake_target = || {
                    let wake = parent.target_waker.lock().clone();
                    match wake {
                        Some(wake) => wake.wake(),
                        None => parent.fail(7),
                    }
                };
                for run in 1..=2 {
                    if parent.target_runs.load(Ordering::Acquire) != run {
                        parent.fail(8);
                        return Poll::Ready(());
                    }
                    wake_target();
                    *parent.root_waker.lock() = Some(cx.waker().clone());
                    // SAFETY: this is the current task on its own stack, with
                    // its executor continuation pinned across the switch. Its
                    // runnable flag is clear, so this is a genuine block.
                    unsafe { yield_current_stackful() };
                    if !runs_on(&root_space) {
                        parent.fail(9);
                    }
                }
                wake_target();
                parent.finished.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            spec(),
            root_mm.clone(),
        );

        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let failure = state.failure.load(Ordering::Acquire);
        let finished = state.finished.load(Ordering::Acquire);
        let runs = state.target_runs.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        crate::__set_deferred_as_teardowns_for_test(0);
        drop((root_mm, old_mm, new_mm));
        match failure {
            0 => {}
            1 => return TestResult::Fail("the block did not switch directly to the target"),
            2 => return TestResult::Fail("the target did not start on its own address space"),
            3 => return TestResult::Fail("the exec did not install the new address space"),
            4 => {
                return TestResult::Fail("a direct switch after exec entered the old address space")
            }
            5 => return TestResult::Fail("the target was not switched to directly after its exec"),
            6 => return TestResult::Fail("the root did not publish its waker"),
            7 => return TestResult::Fail("the target did not publish its waker"),
            8 => return TestResult::Fail("the target did not run once per wake"),
            9 => return TestResult::Fail("the root lost its address space across a direct switch"),
            _ => return TestResult::Fail("unexpected direct exec failure"),
        }
        if !finished || runs != 4 {
            return TestResult::Fail("direct exec fixture did not run to completion");
        }
        if old_weak.upgrade().is_some() {
            return TestResult::Fail("the pre-exec address space outlived the task");
        }
        if new_weak.upgrade().is_some() {
            return TestResult::Fail("the replacement address space outlived the task");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_exec_in_direct_target_keeps_new_address_space
    );

    /// A block switches straight to a queued task that carries a
    /// blocking-I/O wake when the policy prefers it, ahead of the queue head,
    /// and the run is charged to the policy's wake credit as the executor
    /// charges the same dispatch.
    fn smoke_block_switches_directly_to_blocking_wakee() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        struct State {
            wakers: [IrqSafeSpinLock<Option<Waker>>; 2],
            root_waker: IrqSafeSpinLock<Option<Waker>>,
            runs: [AtomicU32; 2],
            /// Which of the two peers was given the blocking-I/O wake: the
            /// one that is not the queue head.
            wakee: AtomicU32,
            /// How long the wakee runs, in cycles: twice the whole credit,
            /// so that no ordinary run before the root looks at the credit
            /// again can repay what the wakee's run was charged.
            burn: AtomicU64,
            wakee_ran_direct: AtomicBool,
            wakee_ran_first: AtomicBool,
            failure: AtomicU32,
            finished: AtomicBool,
        }
        impl State {
            fn fail(&self, code: u32) {
                let _ = self
                    .failure
                    .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
            }
            fn runs(&self) -> [u32; 2] {
                [
                    self.runs[0].load(Ordering::Acquire),
                    self.runs[1].load(Ordering::Acquire),
                ]
            }
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        crate::__test_clear_need_resched(this_cpu());
        let state = Arc::new(State {
            wakers: [IrqSafeSpinLock::new(None), IrqSafeSpinLock::new(None)],
            root_waker: IrqSafeSpinLock::new(None),
            runs: [AtomicU32::new(0), AtomicU32::new(0)],
            wakee: AtomicU32::new(u32::MAX),
            burn: AtomicU64::new(0),
            wakee_ran_direct: AtomicBool::new(false),
            wakee_ran_first: AtomicBool::new(false),
            failure: AtomicU32::new(0),
            finished: AtomicBool::new(false),
        });
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let mut ids = [crate::TaskId::NONE; 2];
        for (index, id) in ids.iter_mut().enumerate() {
            let child = state.clone();
            *id = crate::spawn_stackful_with_options(
                core::future::poll_fn(move |cx| {
                    let cell = crate::scheduler_wake_cell(cx.waker()).expect("peer wake cell");
                    cell.direct_eligible.store(true, Ordering::Release);
                    *child.wakers[index].lock() = Some(cx.waker().clone());
                    let run = child.runs[index].fetch_add(1, Ordering::AcqRel);
                    if run == 0 {
                        return Poll::Pending;
                    }
                    if run == 1 && child.wakee.load(Ordering::Acquire) == index as u32 {
                        child
                            .wakee_ran_direct
                            .store(direct_handoff_active(this_cpu()), Ordering::Release);
                        child.wakee_ran_first.store(
                            child.runs[1 - index].load(Ordering::Acquire) == 1,
                            Ordering::Release,
                        );
                        // Give the run a length for the policy to charge.
                        let burn = child.burn.load(Ordering::Acquire).max(1);
                        let start = narf_time::now_cycles();
                        while narf_time::now_cycles().saturating_sub(start) < burn {
                            core::hint::spin_loop();
                        }
                        let wake = child.root_waker.lock().take();
                        match wake {
                            Some(wake) => wake.wake(),
                            None => child.fail(1),
                        }
                        return Poll::Pending;
                    }
                    *child.wakers[index].lock() = None;
                    Poll::Ready(())
                }),
                options,
            );
        }
        let parent = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cpu = this_cpu();
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                let wake = |index: usize| {
                    let wake = parent.wakers[index].lock().clone();
                    match wake {
                        Some(wake) => wake.wake(),
                        None => parent.fail(2),
                    }
                };
                if parent.runs() != [1, 1] {
                    parent.fail(3);
                    return Poll::Ready(());
                }
                // Ordinary wakes. One trip through the executor folds both
                // peers into the run queue behind this task.
                wake(0);
                wake(1);
                if !cooperative_yield() || parent.runs() != [1, 1] {
                    parent.fail(4);
                    return Poll::Ready(());
                }
                // Mark the peer behind the queue head as a socket read would
                // have woken it, and leave the wake-scan gate open with it.
                let marked = {
                    let ready = crate::READY[cpu].lock();
                    ready.as_ref().and_then(|queue| {
                        let front = queue.front()?.id;
                        let head = ids.iter().position(|id| *id == front)?;
                        let slot = queue.iter().find(|slot| slot.id == ids[1 - head])?;
                        slot.awake.blocking_wake.store(true, Ordering::Release);
                        Some(1 - head)
                    })
                };
                let Some(wakee) = marked else {
                    parent.fail(5);
                    return Poll::Ready(());
                };
                parent.wakee.store(wakee as u32, Ordering::Release);
                crate::blocking::mark_possible(cpu);
                let credit = crate::policy::blocking_credit(cpu);
                parent
                    .burn
                    .store((credit.max(0) as u64).saturating_mul(2), Ordering::Release);
                *parent.root_waker.lock() = Some(cx.waker().clone());
                let before = direct_handoff_count();
                // SAFETY: this is the current task on its own stack, with its
                // executor continuation pinned across the switch. Its runnable
                // flag is clear, so this is a genuine block.
                unsafe { yield_current_stackful() };
                if direct_handoff_count() == before
                    || !parent.wakee_ran_direct.load(Ordering::Acquire)
                {
                    parent.fail(6);
                }
                if !parent.wakee_ran_first.load(Ordering::Acquire) {
                    parent.fail(7);
                }
                if crate::policy::blocking_credit(cpu) >= credit {
                    parent.fail(8);
                }
                wake(wakee);
                parent.finished.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let failure = state.failure.load(Ordering::Acquire);
        let finished = state.finished.load(Ordering::Acquire);
        let runs = state.runs();
        crate::__reset_queues_for_test();
        match failure {
            0 => {}
            1 => return TestResult::Fail("the wakee ran before the root blocked"),
            2 => return TestResult::Fail("a peer did not publish its waker"),
            3 => return TestResult::Fail("root ran before both peers parked"),
            4 => return TestResult::Fail("a peer ran before the root reached its block"),
            5 => return TestResult::Fail("the peers were not queued behind one another"),
            6 => return TestResult::Fail(
                "a block did not switch directly to the blocking-I/O wakee the policy preferred",
            ),
            7 => return TestResult::Fail("the queue head ran before the preferred wakee"),
            8 => {
                return TestResult::Fail(
                    "the wakee's direct run was not charged to the policy's wake credit",
                )
            }
            _ => return TestResult::Fail("unexpected blocking wakee failure"),
        }
        if !finished || runs[0] + runs[1] != 5 {
            return TestResult::Fail("blocking wakee fixture did not run to completion");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_block_switches_directly_to_blocking_wakee
    );

    /// A task whose block switched straight to the queue head is still in
    /// its executor's frame when a wake reaches it. The wake counts at the
    /// head's next return to user mode all the same, and the fair rule
    /// weighs the two as it would had the woken task been queued: the head
    /// keeps its protected slice and gives way after it.
    fn smoke_woken_direct_root_preempts_target() -> TestResult {
        use crate::policy::WakePreemption;
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        struct State {
            peer_waker: IrqSafeSpinLock<Option<Waker>>,
            root_waker: IrqSafeSpinLock<Option<Waker>>,
            peer_runs: AtomicU32,
            peer_done: AtomicBool,
            root_resumed: AtomicBool,
            failure: AtomicU32,
            finished: AtomicBool,
        }
        impl State {
            fn fail(&self, code: u32) {
                let _ = self
                    .failure
                    .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
            }
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        crate::__test_clear_need_resched(this_cpu());
        let state = Arc::new(State {
            peer_waker: IrqSafeSpinLock::new(None),
            root_waker: IrqSafeSpinLock::new(None),
            peer_runs: AtomicU32::new(0),
            peer_done: AtomicBool::new(false),
            root_resumed: AtomicBool::new(false),
            failure: AtomicU32::new(0),
            finished: AtomicBool::new(false),
        });
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let child = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("peer wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                *child.peer_waker.lock() = Some(cx.waker().clone());
                match child.peer_runs.fetch_add(1, Ordering::AcqRel) {
                    0 => Poll::Pending,
                    1 => {
                        // Running as the direct target of the root's block.
                        let cpu = this_cpu();
                        let me = crate::current_task_id().raw();
                        // Longer than any slice, and than the root has run.
                        let long = u64::MAX / 4;
                        if !direct_handoff_active(cpu) {
                            child.fail(5);
                        }
                        // The root is blocked: there is no peer to weigh.
                        if fold_user_return_wakes(cpu)
                            || crate::wake_preempt_policy_decision(me, long)
                                != WakePreemption::KeepRunning
                        {
                            child.fail(6);
                        }
                        let wake = child.root_waker.lock().take();
                        // Its slot is not parked, so only the wake cell can say
                        // that it slept and has to be placed again.
                        if !wake
                            .as_ref()
                            .and_then(crate::scheduler_wake_cell)
                            .is_some_and(|cell| cell.slept.load(Ordering::Relaxed))
                        {
                            child.fail(13);
                        }
                        match wake {
                            Some(wake) => wake.wake(),
                            None => child.fail(1),
                        }
                        // What the return to user mode does next: the wake
                        // raised this CPU's notification, and the fold
                        // counts the woken root.
                        if !crate::wake_notification_pending(cpu) || !fold_user_return_wakes(cpu) {
                            child.fail(7);
                        }
                        // The peer keeps its protected slice.
                        if crate::wake_preempt_policy_decision(me, 0) == WakePreemption::Now {
                            child.fail(8);
                        }
                        // Past the slice, and ahead of the root, it gives way.
                        if crate::wake_preempt_policy_decision(me, long) != WakePreemption::Now {
                            child.fail(9);
                        }
                        // Cede as the return to user mode does on that
                        // answer. The root runs before this poll goes on.
                        let before = direct_return_count();
                        if !cooperative_yield()
                            || !child.root_resumed.load(Ordering::Acquire)
                            || direct_return_count() == before
                        {
                            child.fail(10);
                        }
                        child.peer_done.store(true, Ordering::Release);
                        *child.peer_waker.lock() = None;
                        Poll::Ready(())
                    }
                    _ => {
                        child.fail(11);
                        *child.peer_waker.lock() = None;
                        Poll::Ready(())
                    }
                }
            }),
            options,
        );
        let parent = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                if parent.peer_runs.load(Ordering::Acquire) != 1 {
                    parent.fail(2);
                    return Poll::Ready(());
                }
                // An ordinary wake. One trip through the executor folds it
                // into the run queue, so the peer is the queue head when
                // this task runs again.
                let wake = parent.peer_waker.lock().clone();
                match wake {
                    Some(wake) => wake.wake(),
                    None => parent.fail(3),
                }
                if !cooperative_yield() || parent.peer_runs.load(Ordering::Acquire) != 1 {
                    parent.fail(4);
                    return Poll::Ready(());
                }
                *parent.root_waker.lock() = Some(cx.waker().clone());
                // SAFETY: this is the current task on its own stack, with its
                // executor continuation pinned across the switch. Its runnable
                // flag is clear, so this is a genuine block.
                unsafe { yield_current_stackful() };
                // Resumed by the peer's yield, with the peer still in its
                // poll.
                if parent.peer_runs.load(Ordering::Acquire) != 2
                    || parent.peer_done.load(Ordering::Acquire)
                {
                    parent.fail(12);
                }
                parent.root_resumed.store(true, Ordering::Release);
                parent.finished.store(true, Ordering::Release);
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let failure = state.failure.load(Ordering::Acquire);
        let finished = state.finished.load(Ordering::Acquire);
        let peer_done = state.peer_done.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        match failure {
            0 => {}
            1 => return TestResult::Fail("the root did not publish its waker"),
            2 => return TestResult::Fail("root ran before the peer parked"),
            3 => return TestResult::Fail("the peer did not publish its waker"),
            4 => return TestResult::Fail("the peer ran before the root reached its block"),
            5 => return TestResult::Fail("the root's block did not switch directly to the peer"),
            6 => return TestResult::Fail("a blocked root was weighed against its target"),
            7 => {
                return TestResult::Fail(
                    "a wake of the root was not counted at its target's return to user mode",
                )
            }
            8 => return TestResult::Fail("a woken root preempted its target's protected slice"),
            9 => {
                return TestResult::Fail("a woken root did not preempt its target after the slice")
            }
            10 => {
                return TestResult::Fail("the target's yield did not resume the woken root first")
            }
            12 => return TestResult::Fail("the root resumed only after its target finished"),
            13 => return TestResult::Fail("a root that blocked was not marked as asleep"),
            _ => return TestResult::Fail("unexpected root wake preemption failure"),
        }
        if !finished || !peer_done {
            return TestResult::Fail("root wake preemption fixture did not run to completion");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_woken_direct_root_preempts_target
    );

    fn smoke_direct_exit_returns_to_runnable_root() -> TestResult {
        direct_exit_fixture(DirectExitCase::RunnableRoot)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_direct_exit_returns_to_runnable_root
    );

    fn smoke_direct_exit_keeps_root_parked() -> TestResult {
        direct_exit_fixture(DirectExitCase::ParkedRoot)
    }
    kernel_test_in!("scheduler/stackful", smoke_direct_exit_keeps_root_parked);

    fn smoke_direct_exit_preserves_third_task_hint() -> TestResult {
        direct_exit_fixture(DirectExitCase::ThirdTaskHint)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_direct_exit_preserves_third_task_hint
    );

    fn smoke_direct_exit_defers_to_higher_class() -> TestResult {
        direct_exit_fixture(DirectExitCase::HigherClass)
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_direct_exit_defers_to_higher_class
    );

    fn smoke_direct_return_defers_to_new_higher_class() -> TestResult {
        use alloc::sync::Arc;
        use core::sync::atomic::AtomicBool;
        use narf_capabilities::{Cap, Grant};
        use narf_lib::sync::IrqSafeSpinLock;

        struct State {
            wake: IrqSafeSpinLock<Option<Waker>>,
            phase: AtomicU32,
            high_ran: AtomicBool,
            failed: AtomicBool,
        }
        crate::__reset_queues_for_test();
        let cap: Cap<crate::SchedPolicy, Grant> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("install_scheduler(Class) failed");
        }
        let state = Arc::new(State {
            wake: IrqSafeSpinLock::new(None),
            phase: AtomicU32::new(0),
            high_ran: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        });
        let target_state = state.clone();
        let options = crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        };
        let target = crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                // Both fixtures own real kernel continuations with plain normal
                // metadata; opt them into the cache normally enabled for users.
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("target wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                if target_state.phase.load(Ordering::Acquire) == 0 {
                    *target_state.wake.lock() = Some(cx.waker().clone());
                    target_state.phase.store(1, Ordering::Release);
                    return Poll::Pending;
                }
                let high = target_state.clone();
                crate::spawn_with_spec(
                    async move {
                        high.high_ran.store(true, Ordering::Release);
                    },
                    crate::TaskSpec {
                        class: crate::SchedClass::Interactive,
                        ..crate::TaskSpec::unthrottled()
                    },
                );
                target_state.phase.store(3, Ordering::Release);
                if !cooperative_yield() || !target_state.high_ran.load(Ordering::Acquire) {
                    target_state.failed.store(true, Ordering::Release);
                }
                Poll::Ready(())
            }),
            options,
        );
        let root = state.clone();
        crate::spawn_stackful_with_options(
            core::future::poll_fn(move |cx| {
                let cell = crate::scheduler_wake_cell(cx.waker()).expect("root wake cell");
                cell.direct_eligible.store(true, Ordering::Release);
                if root.phase.load(Ordering::Acquire) != 1 {
                    root.failed.store(true, Ordering::Release);
                }
                let wake = root.wake.lock().take().expect("target armed");
                root.phase.store(2, Ordering::Release);
                crate::wake_preempt_task(wake, target.raw());
                if !cooperative_yield() || !root.high_ran.load(Ordering::Acquire) {
                    root.failed.store(true, Ordering::Release);
                }
                Poll::Ready(())
            }),
            options,
        );
        let saved = USE_OWN_STACK.swap(true, Ordering::AcqRel);
        let before = direct_handoff_count();
        crate::run_until_empty();
        USE_OWN_STACK.store(saved, Ordering::Release);
        let entered = direct_handoff_count() > before;
        let failed = state.failed.load(Ordering::Acquire);
        let high_ran = state.high_ran.load(Ordering::Acquire);
        crate::__reset_queues_for_test();
        if !entered {
            TestResult::Fail("priority fixture never entered direct handoff")
        } else if failed || !high_ran {
            TestResult::Fail("direct return bypassed newly runnable higher-class work")
        } else {
            TestResult::Pass
        }
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_direct_return_defers_to_new_higher_class
    );

    /// A synchronous wake followed by a source park must enter the exact
    /// resident wakee without first returning through the executor. If that
    /// wakee parks while the off-queue root remains runnable, it returns
    /// straight to the root's saved continuation without requiring a redundant
    /// root wake. A second exchange covers the explicit urgent-root-wake path;
    /// both stay inside the same bounded fixed-root batch.
    fn smoke_direct_handoff_runs_exact_wakee() -> TestResult {
        #[cfg(target_arch = "x86_64")]
        const ROOT_FPU: u64 = 0x524f_4f54_4650_5531;
        #[cfg(target_arch = "x86_64")]
        const TARGET_FPU: u64 = 0x5441_5247_4650_5531;
        #[cfg(target_arch = "x86_64")]
        const TARGET_FPU_AFTER: u64 = 0x5441_5247_4650_5532;

        #[cfg(target_arch = "x86_64")]
        #[repr(C, align(64))]
        struct DirectFpuArea([u8; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);

        #[cfg(target_arch = "x86_64")]
        impl DirectFpuArea {
            fn reset() -> Self {
                let mut area = Self([0; narf_arch::x86_64::xsave::FPU_AREA_SIZE]);
                area.0[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
                area.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
                area
            }
        }

        #[cfg(target_arch = "x86_64")]
        fn direct_fpu_write(value: u64) {
            // SAFETY: the caller materialized the current task's aligned image,
            // which clears CR0.TS and gives this task the SIMD register file.
            unsafe {
                core::arch::asm!(
                    "movq xmm0, {value}",
                    value = in(reg) value,
                    options(nostack, preserves_flags),
                );
            }
        }

        #[cfg(target_arch = "x86_64")]
        fn direct_fpu_install(area: &mut DirectFpuArea, value: u64) -> bool {
            set_current_user_fpu(area.0.as_mut_ptr());
            arm_current_user_fpu();
            if !materialize_current_user_fpu() {
                return false;
            }
            direct_fpu_write(value);
            true
        }

        #[cfg(target_arch = "x86_64")]
        fn direct_fpu_expect(expected: u64) -> bool {
            if !materialize_current_user_fpu() {
                return false;
            }
            let observed: u64;
            // SAFETY: materialization above restored this task's image and
            // cleared CR0.TS; reading XMM0 does not modify task state.
            unsafe {
                core::arch::asm!(
                    "movq {observed}, xmm0",
                    observed = out(reg) observed,
                    options(nostack, preserves_flags),
                );
            }
            observed == expected
        }

        static TARGET_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<Waker>> =
            narf_lib::sync::IrqSafeSpinLock::new(None);
        static ROOT_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<Waker>> =
            narf_lib::sync::IrqSafeSpinLock::new(None);
        static ROOT_TASK: AtomicU64 = AtomicU64::new(0);
        static PHASE: AtomicU32 = AtomicU32::new(0);
        static FAILURE: AtomicU32 = AtomicU32::new(0);

        fn fail(code: u32) {
            let _ = FAILURE.compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
        }

        fn current_direct_identity() -> Option<(u64, Waker, u64)> {
            let p = CURRENT_STACKFUL_TASK.inner[this_cpu()].load(Ordering::Acquire);
            if p.is_null() {
                return None;
            }
            // SAFETY: CURRENT names the live task executing this test future.
            let task = unsafe { &*p };
            let cell = task.wake_cell.lock().clone()?;
            cell.direct_eligible.store(true, Ordering::Release);
            let waker = task.current_waker.lock().clone()?;
            Some((cell.task, waker, task.tsc_started.load(Ordering::Acquire)))
        }

        struct Target {
            addr_space: Arc<narf_memory::AddressSpace>,
            #[cfg(target_arch = "x86_64")]
            fpu: Box<DirectFpuArea>,
        }
        impl Future for Target {
            type Output = ();

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                let _this = self.get_mut();
                if PHASE.load(Ordering::Acquire) == 0 {
                    if current_direct_identity().is_none() {
                        fail(1);
                    }
                    if !crate::current_address_space()
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &_this.addr_space))
                    {
                        fail(20);
                    }
                    #[cfg(target_arch = "x86_64")]
                    if !direct_fpu_install(&mut _this.fpu, TARGET_FPU) {
                        fail(2);
                    }
                    *TARGET_WAKER.lock() = Some(cx.waker().clone());
                    PHASE.store(1, Ordering::Release);
                    #[cfg(target_arch = "x86_64")]
                    // This synthetic kernel future published a user FPU image,
                    // so model the real own-stack user's switch-out boundary
                    // before returning Pending through task_body_rust.
                    user_fpu_save();
                    return Poll::Pending;
                }
                if PHASE.load(Ordering::Acquire) != 2 {
                    fail(3);
                }
                if !crate::current_address_space()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &_this.addr_space))
                {
                    fail(21);
                }
                // A nested stackful poll returns through the same completion
                // hook while this target is active. It must leave the outer
                // target claim intact for finish_direct_handoff.
                let cpu = this_cpu();
                let claimed = DIRECT_HANDOFF[cpu].target.load(Ordering::Acquire);
                complete_direct_return(cpu);
                if claimed.is_null()
                    || DIRECT_HANDOFF[cpu].target.load(Ordering::Acquire) != claimed
                {
                    fail(4);
                }
                #[cfg(target_arch = "x86_64")]
                {
                    if !direct_fpu_expect(TARGET_FPU) {
                        fail(5);
                    }
                    direct_fpu_write(TARGET_FPU_AFTER);
                }
                PHASE.store(3, Ordering::Release);
                if !cooperative_yield() || PHASE.load(Ordering::Acquire) != 4 {
                    fail(7);
                }
                #[cfg(target_arch = "x86_64")]
                if !direct_fpu_expect(TARGET_FPU_AFTER) {
                    fail(8);
                }
                let root_waker = ROOT_WAKER.lock().clone();
                let root_task = ROOT_TASK.load(Ordering::Acquire);
                let Some(root_waker) = root_waker else {
                    fail(6);
                    return Poll::Ready(());
                };
                PHASE.store(5, Ordering::Release);
                crate::wake_urgent_task(&root_waker, root_task);
                if !cooperative_yield() || PHASE.load(Ordering::Acquire) != 6 {
                    fail(24);
                }
                #[cfg(target_arch = "x86_64")]
                if !direct_fpu_expect(TARGET_FPU_AFTER) {
                    fail(30);
                }
                PHASE.store(7, Ordering::Release);
                Poll::Ready(())
            }
        }

        crate::__reset_queues_for_test();
        PHASE.store(0, Ordering::Release);
        FAILURE.store(0, Ordering::Release);
        *TARGET_WAKER.lock() = None;
        *ROOT_WAKER.lock() = None;
        ROOT_TASK.store(0, Ordering::Release);
        let handoffs_before = direct_handoff_count();
        let returns_before = direct_return_count();
        // SAFETY: paging is live in the distributed kernel-test environment.
        let target_as = Arc::new(
            unsafe { narf_memory::AddressSpace::new_for_user() }.expect("alloc direct target AS"),
        );
        // SAFETY: as above; this root must remain distinct from the target.
        let root_as = Arc::new(
            unsafe { narf_memory::AddressSpace::new_for_user() }.expect("alloc direct root AS"),
        );
        let target = crate::spawn_user(
            crate::alloc_task_id(),
            Target {
                addr_space: Arc::clone(&target_as),
                #[cfg(target_arch = "x86_64")]
                fpu: Box::new(DirectFpuArea::reset()),
            },
            crate::TaskSpec::unthrottled(),
            Arc::clone(&target_as),
        );
        #[cfg(target_arch = "x86_64")]
        let mut root_fpu = Box::new(DirectFpuArea::reset());
        let root_expected = Arc::clone(&root_as);
        crate::spawn_user(
            crate::alloc_task_id(),
            async move {
                let Some((root_task, root_waker, slice_start)) = current_direct_identity() else {
                    fail(9);
                    return;
                };
                if !crate::current_address_space()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &root_expected))
                {
                    fail(22);
                }
                #[cfg(target_arch = "x86_64")]
                if !direct_fpu_install(&mut root_fpu, ROOT_FPU) {
                    fail(10);
                    return;
                }
                ROOT_TASK.store(root_task, Ordering::Release);
                *ROOT_WAKER.lock() = Some(root_waker);
                if PHASE.load(Ordering::Acquire) != 1 {
                    fail(11);
                    return;
                }
                let wake = TARGET_WAKER.lock().clone();
                let Some(wake) = wake else {
                    fail(12);
                    return;
                };
                let target_cell = crate::scheduler_wake_cell(&wake).expect("target wake cell");
                let before = target_cell.direct_runtime_cycles.load(Ordering::Acquire);
                PHASE.store(2, Ordering::Release);
                crate::wake_urgent_task(&wake, target.raw());
                if !cooperative_yield() {
                    fail(13);
                }
                if PHASE.load(Ordering::Acquire) != 3 {
                    fail(14);
                }
                if !crate::current_address_space()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &root_expected))
                {
                    fail(23);
                }
                #[cfg(target_arch = "x86_64")]
                if !direct_fpu_expect(ROOT_FPU) {
                    fail(15);
                }
                let cpu = this_cpu();
                let root = CURRENT_STACKFUL_TASK.inner[cpu].load(Ordering::Acquire);
                if root.is_null()
                    || DIRECT_HANDOFF[cpu].returned_root.load(Ordering::Acquire) != root
                {
                    fail(16);
                } else {
                    let charged = target_cell
                        .direct_runtime_cycles
                        .load(Ordering::Acquire)
                        .wrapping_sub(before);
                    // SAFETY: CURRENT names this running root continuation.
                    let resumed_start = unsafe { (*root).tsc_started.load(Ordering::Acquire) };
                    if charged == 0 || resumed_start.wrapping_sub(slice_start) != charged {
                        fail(31);
                    }
                }
                let returns = DIRECT_HANDOFF[cpu].returns.load(Ordering::Acquire);
                if returns != 1 {
                    fail(17);
                }
                if !direct_handoff_gate_open(cpu, root) {
                    fail(18);
                }
                DIRECT_HANDOFF[cpu]
                    .returns
                    .store(MAX_DIRECT_ROOT_RETURNS, Ordering::Release);
                if direct_handoff_gate_open(cpu, root) {
                    fail(19);
                }
                DIRECT_HANDOFF[cpu]
                    .returns
                    .store(returns, Ordering::Release);
                PHASE.store(4, Ordering::Release);
                let wake = TARGET_WAKER.lock().clone();
                let Some(wake) = wake else {
                    fail(25);
                    return;
                };
                crate::wake_urgent_task(&wake, target.raw());
                if !cooperative_yield() {
                    fail(26);
                    return;
                }
                if PHASE.load(Ordering::Acquire) != 5 {
                    fail(27);
                }
                #[cfg(target_arch = "x86_64")]
                if !direct_fpu_expect(ROOT_FPU) {
                    fail(28);
                }
                if DIRECT_HANDOFF[this_cpu()].returns.load(Ordering::Acquire) != 2 {
                    fail(29);
                }
                PHASE.store(6, Ordering::Release);
            },
            crate::TaskSpec::unthrottled(),
            Arc::clone(&root_as),
        );
        crate::run_until_empty();
        *TARGET_WAKER.lock() = None;
        *ROOT_WAKER.lock() = None;

        match FAILURE.load(Ordering::Acquire) {
            0 => {}
            1 => return TestResult::Fail("direct target identity was not published"),
            2 => return TestResult::Fail("direct target FPU image did not materialize"),
            3 => return TestResult::Fail("direct target ran outside the requested phase"),
            4 => return TestResult::Fail("nested completion released the direct target claim"),
            5 => return TestResult::Fail("source-to-target transfer lost target FPU state"),
            6 => return TestResult::Fail("direct target could not recover the root waker"),
            7 => return TestResult::Fail("direct target did not resume after the root poll"),
            8 => return TestResult::Fail("executor resume lost the target FPU state"),
            9 => return TestResult::Fail("direct root identity was not published"),
            10 => return TestResult::Fail("direct root FPU image did not materialize"),
            11 => return TestResult::Fail("direct root ran before target initialization"),
            12 => return TestResult::Fail("direct root could not recover the target waker"),
            13 => return TestResult::Fail("direct root could not yield to the target"),
            14 => {
                return TestResult::Fail("target-to-root transfer did not resume the root directly")
            }
            15 => return TestResult::Fail("target-to-root transfer lost root FPU state"),
            16 => return TestResult::Fail("direct-root fairness gate was not published"),
            17 => return TestResult::Fail("direct-root return count was not advanced once"),
            18 => return TestResult::Fail("direct-root batch closed before its bound"),
            19 => return TestResult::Fail("direct-root batch remained open at its bound"),
            20 => {
                return TestResult::Fail("target executor poll published the wrong address space")
            }
            21 => return TestResult::Fail("source-to-target transfer lost target address space"),
            22 => return TestResult::Fail("root executor poll published the wrong address space"),
            23 => return TestResult::Fail("target-to-root transfer lost root address space"),
            24 => return TestResult::Fail("urgent-root return did not resume the target later"),
            25 => {
                return TestResult::Fail("root could not recover target waker for second handoff")
            }
            26 => return TestResult::Fail("root could not begin the second direct handoff"),
            27 => return TestResult::Fail("explicit urgent wake did not resume the root directly"),
            28 => return TestResult::Fail("second target-to-root transfer lost root FPU state"),
            29 => return TestResult::Fail("direct-root return count did not advance twice"),
            30 => return TestResult::Fail("second executor resume lost target FPU state"),
            31 => return TestResult::Fail("direct target runtime also counted against root slice"),
            _ => return TestResult::Fail("unexpected direct-transfer smoke failure"),
        }
        if PHASE.load(Ordering::Acquire) != 7 {
            return TestResult::Fail("direct wakee/source ordering was not preserved");
        }
        if direct_handoff_count() <= handoffs_before {
            return TestResult::Fail("exact urgent wake did not use direct task transfer");
        }
        if direct_return_count() <= returns_before {
            return TestResult::Fail("runnable root did not return task-to-task");
        }
        let direct = &DIRECT_HANDOFF[this_cpu()];
        if !direct.returned_root.load(Ordering::Acquire).is_null()
            || direct.returns.load(Ordering::Acquire) != 0
        {
            return TestResult::Fail("direct-root fairness gate escaped its executor poll");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "scheduler/stackful",
        smoke_preempt_disable_nests_and_unwinds
    );

    /// A `NestedBlock` belongs to the task that took it, not to the CPU it was
    /// on: it holds wherever that task goes on, and does not hold for the next
    /// task of the CPU it left.
    fn smoke_nested_block_goes_with_its_task() -> TestResult {
        use crate::sleep_pumps::{block_nested, nested_blocked};
        let slot = &CURRENT_STACKFUL_TASK.inner[this_cpu()];
        let saved = slot.load(Ordering::Acquire);
        let holder = KernelTask::new(core::future::pending());
        let other = KernelTask::new(core::future::pending());
        let holder_ptr = &*holder as *const KernelTask as *mut KernelTask;
        let other_ptr = &*other as *const KernelTask as *mut KernelTask;
        slot.store(core::ptr::null_mut(), Ordering::Release);
        let clean = !nested_blocked();

        slot.store(holder_ptr, Ordering::Release);
        let block = block_nested();
        let held = nested_blocked();
        // The holder sleeps. Another task runs, and then the executor.
        slot.store(other_ptr, Ordering::Release);
        let other_blocked = nested_blocked();
        slot.store(core::ptr::null_mut(), Ordering::Release);
        let executor_blocked = nested_blocked();
        // It goes on, as it would on any CPU: the count is not looked up by one.
        slot.store(holder_ptr, Ordering::Release);
        let still_held = nested_blocked();
        drop(block);
        let released = !nested_blocked() && holder.nested_blocks.load(Ordering::Acquire) == 0;
        // The executor's own count, which stays with its CPU, holds for a task
        // that is polled on top of it.
        slot.store(core::ptr::null_mut(), Ordering::Release);
        let block = block_nested();
        slot.store(other_ptr, Ordering::Release);
        let below = nested_blocked();
        slot.store(core::ptr::null_mut(), Ordering::Release);
        drop(block);
        slot.store(saved, Ordering::Release);

        if !clean {
            return TestResult::Fail("a NestedBlock was already live on this CPU");
        }
        if !held || !still_held {
            return TestResult::Fail("the holder's waits may poll tasks");
        }
        if other_blocked || executor_blocked {
            return TestResult::Fail("the block stayed on the CPU the holder left");
        }
        if !released {
            return TestResult::Fail("the release did not reach the holder's count");
        }
        if !below {
            return TestResult::Fail("a block of the executor does not hold on top of it");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/stackful", smoke_nested_block_goes_with_its_task);

    /// A held plain spinlock pins its holder: preemption is off for
    /// the guard's whole life, so the per-CPU held-lock count the
    /// allocator consults cannot be stranded by migration.
    fn smoke_plain_lock_pins_its_holder() -> TestResult {
        use narf_lib::sync::{plain_spinlocks_held, IrqsEnabled, SpinLock};
        let depth_before = preempt_count();
        let held_before = plain_spinlocks_held();
        let lock = SpinLock::new(());
        let guard = lock.lock(IrqsEnabled);
        if preempt_count() != depth_before + 1 {
            return TestResult::Fail("plain lock did not disable preemption");
        }
        if plain_spinlocks_held() != held_before.map(|held| held + 1) {
            return TestResult::Fail("plain lock was not counted on its CPU");
        }
        drop(guard);
        if preempt_count() != depth_before {
            return TestResult::Fail("plain lock leaked its preemption pin");
        }
        // The same pin for a lock word of a crate below: the holder stays, and
        // is no spin lock holder to the allocator.
        let pin = narf_lib::sync::pin_holder();
        if preempt_count() != depth_before + 1 || plain_spinlocks_held() != held_before {
            return TestResult::Fail("a holder's pin did not only disable preemption");
        }
        drop(pin);
        if preempt_count() != depth_before {
            return TestResult::Fail("a holder's pin was not taken back");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/stackful", smoke_plain_lock_pins_its_holder);
    kernel_test_in!("scheduler/stackful", smoke_direct_handoff_runs_exact_wakee);

    /// The reported domain follows a task across a yield, and does not follow
    /// the CPU.
    ///
    /// The *hardware* enforcement state has always been carried:
    /// `KernelContext` holds `domain_state` on x86 and
    /// `domain_sctlr`/`domain_gcr` on aarch64, and `kernel_switch` saves and
    /// restores it — `smoke_stackful_switch_preserves_domain_state` covers
    /// that. The byte behind `current_domain()` was not in either context, so
    /// it was the one piece of domain state a switch leaked.
    ///
    /// Silent when broken, which is why it is asserted rather than reasoned
    /// about: nothing faults, but `domain_heap::alloc` picks the wrong window
    /// for the next task's allocation and `block::encrypted`'s constructor
    /// assertion reads a domain that is not its own and passes.
    ///
    /// Drives `narf_arch` directly rather than `modules::domain::enter`: this
    /// is a property of the switch, and reaching for the module layer would
    /// point the scheduler at a crate that depends on it.
    fn smoke_domain_byte_follows_the_task_across_a_yield() -> TestResult {
        use core::sync::atomic::{AtomicU8, Ordering};
        use narf_lib::id::DomainId;

        static AFTER_YIELD: AtomicU8 = AtomicU8::new(0xFF);
        const SCOPED: u8 = 15;

        struct YieldInScope {
            polled: bool,
        }

        impl Future for YieldInScope {
            type Output = ();

            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                if !self.polled {
                    self.polled = true;
                    // Enter and yield without leaving -- the situation an
                    // involuntary preemption creates.
                    let _ = narf_arch::enter_domain_scope(SCOPED);
                    return Poll::Pending;
                }
                AFTER_YIELD.store(narf_arch::current_domain_byte(), Ordering::Release);
                narf_arch::set_routing(narf_arch::AllocRouting::NEUTRAL);
                Poll::Ready(())
            }
        }

        // Driven through `KernelTask` + `poll_to_yield`, the way the
        // neighbouring domain-state test is, because that is the only path
        // that performs a real `kernel_switch`.
        //
        // An earlier version used `block_on`, which polls the future inline on
        // the caller's stack. No switch happened, so the byte was preserved
        // trivially and the test passed whether or not the fix was present --
        // it asserted nothing about the thing it named.
        let before = narf_arch::current_domain_byte();
        AFTER_YIELD.store(0xFF, Ordering::Release);
        let mut task = KernelTask::new(YieldInScope { polled: false });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();

        // SAFETY: single test-owned task/context, no concurrent poll.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("task did not yield");
        }
        // The executor must not have inherited the task's domain.
        let executor_after_yield = narf_arch::current_domain_byte();

        // SAFETY: same live task/context as the first round-trip.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("task did not complete after resume");
        }
        let observed = AFTER_YIELD.load(Ordering::Acquire);

        if before != DomainId::FRAME.raw() {
            return TestResult::Fail("test did not start in FRAME");
        }
        if executor_after_yield != DomainId::FRAME.raw() {
            return TestResult::Fail("the executor inherited the task's domain across the yield");
        }
        // Resuming with the domain it yielded holding is what makes a scope
        // survive a yield at all.
        if observed != SCOPED {
            return TestResult::Fail("a task did not resume with the domain it yielded holding");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("the scoped domain leaked out of the task");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_domain_byte_follows_the_task_across_a_yield
    );

    /// A task that is switched out inside a shared-allocation window and
    /// inside a module's callback has both again when it runs on, and the
    /// executor has neither in between.
    fn smoke_switch_carries_window_and_module() -> TestResult {
        use core::sync::atomic::{AtomicBool, Ordering};

        static KEPT: AtomicBool = AtomicBool::new(false);
        const MODULE: u64 = 0x4d4f44;
        KEPT.store(false, Ordering::Release);
        let mut task = KernelTask::new(async {
            let outer = narf_arch::swap_module_callback(MODULE);
            let window = narf_lib::sync::with_shared_alloc(|| {
                cooperative_yield();
                narf_arch::current_routing().windows() == 1
            });
            let module = narf_arch::swap_module_callback(outer) == MODULE;
            KEPT.store(window && module && outer == 0, Ordering::Release);
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        let clean = || {
            narf_arch::current_routing() == narf_arch::AllocRouting::NEUTRAL
                && narf_arch::module_context() == narf_arch::ModuleContext::default()
        };
        if !clean() {
            return TestResult::Fail("test did not start as the kernel");
        }
        // SAFETY: single test-owned task/context, no concurrent poll.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("task did not yield synchronously");
        }
        if !clean() {
            return TestResult::Fail("the executor inherited a task's window or module");
        }
        // SAFETY: same live task/context as the first round-trip.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("task did not complete after resume");
        }
        if !KEPT.load(Ordering::Acquire) {
            return TestResult::Fail("a task lost its window or module across a switch");
        }
        if !clean() {
            return TestResult::Fail("a finished task left its window or module behind");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/stackful", smoke_switch_carries_window_and_module);

    /// A declared stackful task runs each poll in its domain, the
    /// scope spans a synchronous yield inside the poll (the park /
    /// EC-sleep shape a pump exists for), a nested different domain
    /// restores the declared one, and the dispatcher is back in
    /// FRAME between polls. The byte is asserted because it is
    /// what allocation ownership reads; the hardware rights ride
    /// the same switch (`smoke_stackful_switch_preserves_domain_state`).
    fn smoke_declared_stackful_scope_spans_sync_yield() -> TestResult {
        use core::sync::atomic::{AtomicU8, Ordering};
        use narf_lib::id::DomainId;

        static SEEN: AtomicU8 = AtomicU8::new(0);
        // bit0: in DRIVER_3 at poll entry; bit1: still DRIVER_3
        // after the synchronous yield; bit2: nested KEYS entered;
        // bit3: back in DRIVER_3 after the nested scope.
        SEEN.store(0, Ordering::Release);
        let mut task = KernelTask::new(async {
            if narf_arch::current_domain_byte() == DomainId::DRIVER_3.raw() {
                SEEN.fetch_or(1, Ordering::AcqRel);
            }
            // Synchronous switch out and back, mid-poll, with the
            // declared scope guard live on this stack.
            cooperative_yield();
            if narf_arch::current_domain_byte() == DomainId::DRIVER_3.raw() {
                SEEN.fetch_or(2, Ordering::AcqRel);
            }
            {
                let _keys = crate::domain_scope::BuiltinDomainScope::enter(DomainId::KEYS);
                if narf_arch::current_domain_byte() == DomainId::KEYS.raw() {
                    SEEN.fetch_or(4, Ordering::AcqRel);
                }
            }
            if narf_arch::current_domain_byte() == DomainId::DRIVER_3.raw() {
                SEEN.fetch_or(8, Ordering::AcqRel);
            }
        });
        task.set_declared_domain(Some(DomainId::DRIVER_3));
        task.set_active_domain(DomainId::DRIVER_3);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("test did not start in FRAME");
        }
        // SAFETY: single test-owned task/context, no concurrent poll.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("declared task did not yield synchronously");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("declared domain leaked to the dispatcher");
        }
        // SAFETY: same live task/context as the first round-trip.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("declared task did not complete after resume");
        }
        if SEEN.load(Ordering::Acquire) != 0b1111 {
            return TestResult::Fail("declared scope did not span the yield / nest");
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("declared domain leaked after completion");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_declared_stackful_scope_spans_sync_yield
    );

    /// What the allocations of a task may do goes with it when it gives up the CPU
    /// in the middle of reclaim, and is not left to who runs there next.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_memalloc_scope_goes_with_the_task() -> TestResult {
        use core::sync::atomic::{AtomicU8, Ordering};
        use narf_memory::context::{
            explicit_alloc_flags, in_memalloc_scope, AllocFlags, MemallocScope,
        };

        // bit0: in reclaim before the switch; bit1: after it; bit2: also after an
        // inner scope; bit3: none left at the end.
        static SEEN: AtomicU8 = AtomicU8::new(0);
        SEEN.store(0, Ordering::Release);
        let mut task = KernelTask::new(async {
            let reclaims = || explicit_alloc_flags().contains(AllocFlags::MEMALLOC);
            let see = |bit: u8, seen: bool| {
                SEEN.fetch_or(u8::from(seen) << bit, Ordering::AcqRel);
            };
            let scope = MemallocScope::reclaim();
            see(0, reclaims());
            {
                let _inner = MemallocScope::atomic();
                cooperative_yield();
                see(1, reclaims() && explicit_alloc_flags().is_atomic());
            }
            see(2, reclaims() && !explicit_alloc_flags().is_atomic());
            drop(scope);
            see(
                3,
                !in_memalloc_scope() && explicit_alloc_flags() == AllocFlags::NONE,
            );
        });
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        if in_memalloc_scope() {
            return TestResult::Fail("the test starts inside a scope");
        }
        // SAFETY: single test-owned task/context, no concurrent poll.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Pending {
            return TestResult::Fail("the task did not give up the CPU");
        }
        let left = in_memalloc_scope() || explicit_alloc_flags() != AllocFlags::NONE;
        // SAFETY: same live task/context as the first round-trip.
        if unsafe { task.poll_to_yield(&mut exec_ctx, &waker) } != Poll::Ready(()) {
            return TestResult::Fail("the task did not complete");
        }
        if left {
            return TestResult::Fail("the scope of a task stayed on the CPU");
        }
        if SEEN.load(Ordering::Acquire) != 0b1111 || in_memalloc_scope() {
            return TestResult::Fail("a task came back without its scopes");
        }
        TestResult::Pass
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_memalloc_scope_goes_with_the_task
    );

    /// Tasks that are polled on top of a wait allocate as they would elsewhere, and the
    /// waiter goes on in its own scope.
    fn smoke_nested_round_leaves_the_scopes_of_the_waiter() -> TestResult {
        use narf_memory::context::{in_memalloc_scope, MemallocScope};

        if in_memalloc_scope() {
            return TestResult::Fail("the test starts inside a scope");
        }
        let scope = MemallocScope::reclaim();
        let on_top = crate::nested_round(in_memalloc_scope);
        let after = in_memalloc_scope();
        drop(scope);
        if on_top {
            return TestResult::Fail("a task on top of a wait allocates like the waiter");
        }
        if !after || in_memalloc_scope() {
            return TestResult::Fail("the waiter did not go on in its scope");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/stackful",
        smoke_nested_round_leaves_the_scopes_of_the_waiter
    );
    #[cfg(target_arch = "aarch64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_aarch64_preempt_mode_policy_separates_el0_el1
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_adapter_drop_defers_reclaim
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_completed_task_repoll_is_ready_without_switch
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_user_fpu_lazy_restore_round_trip);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/pku", smoke_user_pkru_restores_without_fpu_area);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!("scheduler/stackful", smoke_user_debug_follows_the_task);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_nested_stackful_poll_preserves_outer_fpu
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_exit_current_stackful_poisons_ctx_and_completes
    );

    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_trivial_future_completes
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_masked_exception_park_restores_irq_states
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_switch_preserves_domain_state
    );
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stack_canary_detects_bottom_scribble
    );
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_multi_yield_then_complete
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_cooperative_yield_interleaves_siblings
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_sched_yield_current_interleaves_siblings
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_try_preempt_skips_non_preempt_vector
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_try_preempt_skips_user_mode);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_try_preempt_skips_when_no_task);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_try_preempt_respects_slice_budget
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_try_preempt_respects_no_preempt_flag
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_try_preempt_counts_a_tick_with_preemption_off
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_pending_round_trips_preserve_state
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_preempted_return_gate_reflects_preemption
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/preempt", smoke_preempt_keeps_a_pending_self_wake);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_stackful_runs_on_dedicated_stack);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_user_own_stack_retargets_kernel_entry_stack
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_multiple_independent_tasks
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_distinct_stacks_across_tasks
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_no_preempt_setter_round_trips
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_slice_cycles_setter_round_trips
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_syscall_exit_fair_yield_policy);
    kernel_test_in!(
        "scheduler/stackful",
        smoke_kernel_tick_honors_reschedule_request
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_syscall_exit_hint_is_one_shot);

    /// A task that is dispatched with nothing left of its `cpu.max` has to stop
    /// where it would return to user mode.
    #[cfg(feature = "cgroup")]
    fn smoke_spent_cpu_max_stops_at_user_mode() -> TestResult {
        let cell = crate::new_wake_cell(crate::TaskId(24003), this_cpu() as u32, false);
        // Before its first poll a cell has no task.
        stop_at_user(&cell);
        let task = KernelTask::new(core::future::pending::<()>());
        task.bind_wake_cell(cell.clone());
        let before = task.need_resched.load(Ordering::Acquire);
        stop_at_user(&cell);
        let asked = task.need_resched.load(Ordering::Acquire);
        task.unbind_wake_cell();
        if before || !asked {
            return TestResult::Fail("a task with no time left was not asked to stop");
        }
        TestResult::Pass
    }
    #[cfg(feature = "cgroup")]
    kernel_test_in!("scheduler/stackful", smoke_spent_cpu_max_stops_at_user_mode);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_inner_waker_is_executor_waker
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_current_task_cleared_after_poll);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_slice_start_counts_a_dispatch);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!("scheduler/stackful", smoke_slice_start_feeds_wait_time);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_slice_start_does_not_double_count_executor_dispatch
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!("scheduler/stackful", smoke_wait_time_starts_at_switch_out);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_poll_end_keeps_stackful_wait_start
    );
    kernel_test_in!(
        "scheduler/stackful",
        smoke_current_user_context_is_task_local
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_drop_clears_stranded_current_slots
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_stackful_adapter_applies_options);
    kernel_test_in!(
        "scheduler/stackful",
        smoke_stackful_options_defaults_match_constants
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_kernel_task_stack_size_round_trips
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_yield_now_pending_then_ready);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_multi_stackful_via_executor
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_no_preempt_still_round_robins
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_alloc_concurrency_box_round_trip);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_alloc_concurrency_vec_grow_drop);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_alloc_concurrency_mixed_sizes);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_alloc_concurrency_many_spawns_finish
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_alloc_concurrency_vmalloc_cas_disjoint
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_plain_spawn_round_robin
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_concurrency_mixed_spawn_types);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_concurrency_spawn_during_spawn);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_stackful_spawns_stackful
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_concurrency_spawn_fifo_order);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_rcu_qsbr_pin_under_task_switches
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_rcu_atomic_publish_under_readers
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_rcu_pin_drop_before_yield
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_task_ids_unique_across_spawns
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_cap_bootstrap_unique_slots
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_cap_revoke_observed_by_peer
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_timer_wheel_many_sleepers_fire
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_concurrency_atomic_pool_no_double_lease
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_user_fs_base_published_to_current_task
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_user_fs_base_reloaded_on_kernel_switch_resume
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/stackful", smoke_user_gs_base_saved_at_switch_out);
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_user_gs_base_reloaded_on_kernel_switch_resume
    );
    #[cfg(target_arch = "aarch64")]
    kernel_test_in!(
        "scheduler/stackful",
        smoke_zero_user_tls_base_reloaded_on_kernel_switch_resume
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "scheduler/ia32-tls",
        smoke_ia32_tls_follows_task_across_switch
    );
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("scheduler/ia32-tls", smoke_ia32_tls_survives_nested_poll);

    static STACK_WAIT_DETACHES: AtomicU32 = AtomicU32::new(0);

    unsafe fn count_stack_wait_detach(_data: *const ()) {
        STACK_WAIT_DETACHES.fetch_add(1, Ordering::AcqRel);
    }

    /// Parks with an on-stack wait recorded and never resumes: the record
    /// is leaked exactly as a dropped-mid-park task leaks its frames.
    /// `keep` false releases the record before parking (the resumed case).
    struct ParkWithStackWait {
        keep: bool,
        parked: bool,
    }

    impl Future for ParkWithStackWait {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if !self.parked {
                self.parked = true;
                // SAFETY: the counter neither dereferences `data` nor blocks.
                let wait: &'static StackWait = Box::leak(Box::new(unsafe {
                    StackWait::new(core::ptr::null(), count_stack_wait_detach)
                }));
                match record_stack_wait(Pin::static_ref(wait)) {
                    Some(record) if self.keep => core::mem::forget(record),
                    Some(record) => drop(record),
                    None => STACK_WAIT_DETACHES.store(u32::MAX, Ordering::Release),
                }
            }
            Poll::Pending
        }
    }

    /// A stackful task dropped while parked with a linked on-stack wait —
    /// a budget `Kill` or a revoked cap never resumes it — has that wait
    /// detached exactly once, on both drop paths, and a released record
    /// leaves nothing to detach.
    fn smoke_stack_wait_detached_when_task_dropped_mid_park() -> TestResult {
        let saved_own_stack = USE_OWN_STACK.load(Ordering::Acquire);
        USE_OWN_STACK.store(true, Ordering::Release);
        let mut exec_ctx = KernelContext::default();
        let waker = KernelTask::no_op_waker();
        let mut counts = [0u32; 3];
        for (case, keep) in [true, false].into_iter().enumerate() {
            STACK_WAIT_DETACHES.store(0, Ordering::Release);
            let mut task = KernelTask::new(ParkWithStackWait {
                keep,
                parked: false,
            });
            // SAFETY: standard stackful poll; the task is exclusively owned.
            let parked = unsafe { task.poll_to_yield(&mut exec_ctx, &waker) };
            drop(task);
            counts[case] = if parked == Poll::Pending {
                STACK_WAIT_DETACHES.load(Ordering::Acquire)
            } else {
                u32::MAX - 1
            };
        }
        // The executor's own drop path: StackfulAdapter, RCU-deferred free.
        STACK_WAIT_DETACHES.store(0, Ordering::Release);
        let mut adapter = Box::pin(StackfulAdapter::new(ParkWithStackWait {
            keep: true,
            parked: false,
        }));
        let parked = adapter.as_mut().poll(&mut Context::from_waker(&waker));
        drop(adapter);
        counts[2] = if parked == Poll::Pending {
            STACK_WAIT_DETACHES.load(Ordering::Acquire)
        } else {
            u32::MAX - 1
        };
        USE_OWN_STACK.store(saved_own_stack, Ordering::Release);
        match counts {
            [1, 0, 1] => TestResult::Pass,
            [u32::MAX, ..] | [_, u32::MAX, _] | [.., u32::MAX] => {
                TestResult::Fail("a stackful task's poll was not current for record_stack_wait")
            }
            [0, ..] | [.., 0] => {
                TestResult::Fail("a task dropped mid-park left its on-stack wait linked")
            }
            [_, n, _] if n != 0 => TestResult::Fail("a released stack-wait record was detached"),
            _ => TestResult::Fail("an on-stack wait was not detached exactly once"),
        }
    }
    kernel_test_in!(
        "scheduler/stackful/stack_wait",
        smoke_stack_wait_detached_when_task_dropped_mid_park
    );
}
