// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `interrupts/alloc_smp`: two CPUs in two protection domains use every
//! allocator against each other and both get through.
//!
//! Here and not in `memory`, because the frees end in TLB shootdowns: a CPU
//! that waits for the other one's answer while that one waits for a lock is
//! the hang this looks for.

use alloc::alloc::{alloc, dealloc};
use core::alloc::Layout;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock};
use narf_lib::tcb_arena::TcbVec;
use narf_memory::{deferred_free, domain_heap, heap, slab, tcb_arena, vmalloc};
use narf_scheduler::{Affinity, CpuId, TaskSpec};

const ROUNDS: usize = 256;
/// The arena keeps what it takes, so it grows in the first rounds only.
const GROWING_ROUNDS: usize = 32;
const DOMAINS: [DomainId; 2] = [DomainId::DRIVER_0, DomainId::DRIVER_1];
/// A size class, a whole page and a large block.
const SIZES: [usize; 3] = [64, 4096, 3 * 4096];
/// More than a module window unmaps on free, and a vmalloc range.
const WINDOW_BYTES: usize = 512 * 1024;
const RANGE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct Block(NonNull<u8>, Layout);
// SAFETY: a heap block that whoever holds this value owns.
unsafe impl Send for Block {}

/// What the two sides pass each other, under one lock that both hold while
/// they allocate and free.
struct Meeting {
    registry: TcbVec<usize>,
    left_for: [Option<Block>; 2],
}

static MEETING: IrqSafeSpinLock<Meeting> = IrqSafeSpinLock::new(Meeting {
    registry: TcbVec::new(),
    left_for: [None; 2],
});
static FINISHED: AtomicUsize = AtomicUsize::new(0);
static SERVED: AtomicUsize = AtomicUsize::new(0);
/// Taken with interrupts masked, which its type does not expect.
static GROWING: SpinLock<()> = SpinLock::new(());
/// How often the arena took new pages with [`GROWING`] held.
static GREW: AtomicUsize = AtomicUsize::new(0);

/// Run `f` as code of `domain`: the global allocator routes by it. The domain
/// is recorded per CPU, so this one is kept for the scope.
fn in_domain<R>(domain: DomainId, f: impl FnOnce() -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        let previous = narf_arch::enter_domain_scope(domain.raw());
        let result = f();
        narf_arch::exit_domain_scope(previous);
        result
    })
}

fn free(block: Option<Block>) {
    if let Some(Block(at, layout)) = block {
        // SAFETY: from `alloc` with this layout, and taken out of the only
        // place that named it.
        unsafe { dealloc(at.as_ptr(), layout) };
    }
}

fn one_side(side: usize) {
    let domain = DOMAINS[side];
    let window = Layout::from_size_align(WINDOW_BYTES, 64).expect("layout");
    for round in 0..ROUNDS {
        let layout = Layout::from_size_align(SIZES[round % SIZES.len()], 16).expect("layout");
        // SAFETY: a valid layout of nonzero size.
        let block = in_domain(domain, || NonNull::new(unsafe { alloc(layout) }));
        let heavy = round % 8 == side;
        let range = heavy.then(|| vmalloc::valloc(RANGE_BYTES)).flatten();
        let buffer = heavy.then(|| domain_heap::alloc(window, domain)).flatten();
        if block.is_some() {
            SERVED.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut meeting = MEETING.lock();
            meeting.registry.push(round);
            if meeting.registry.len() == 300 {
                meeting.registry = TcbVec::new();
            }
            // The other domain's block is freed from this one's scope.
            let theirs = meeting.left_for[side].take();
            in_domain(domain, || free(theirs));
            let mine = block.map(|at| Block(at, layout));
            let unclaimed = core::mem::replace(&mut meeting.left_for[1 - side], mine);
            in_domain(domain, || free(unclaimed));
            if let Some(range) = range {
                // SAFETY: from `valloc` with this size, freed once.
                unsafe { vmalloc::vfree(range, RANGE_BYTES) };
            }
            if let Some(buffer) = buffer {
                // SAFETY: from this heap with this layout, freed once.
                unsafe { domain_heap::free(buffer, window) };
            }
        }
        // The arena keys new pages under a plain lock, which flushes the other
        // side's TLB while that side waits for the lock with interrupts masked.
        if round < GROWING_ROUNDS {
            narf_lib::sync::without_interrupts(|| {
                let _growing = GROWING.lock(IrqsEnabled);
                if heavy {
                    GREW.fetch_add(usize::from(tcb_arena::take_new_pages()), Ordering::Relaxed);
                }
            });
        }
        // What the executor's maintenance does between two tasks.
        heap::drain_deferred_irq_frees();
        if heavy {
            slab::refill_atomic_reserve();
            slab::domain::drain_deferred(domain);
            deferred_free::drain();
        }
    }
    FINISHED.fetch_add(1, Ordering::AcqRel);
}

/// The two sides run on two other CPUs, so a pair that hangs fails the test
/// here instead of the whole run.
fn smoke_two_domains_allocate_against_each_other() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    let mut others = live.without(me).iter();
    let (Some(first), Some(second)) = (others.next(), others.next()) else {
        return TestResult::Skip("needs two CPUs besides this one");
    };
    slab::domain::mark_domains_ready();
    let was_enabled = slab::domain::enabled();
    slab::domain::set_enabled(true);
    FINISHED.store(0, Ordering::Release);
    SERVED.store(0, Ordering::Release);
    GREW.store(0, Ordering::Release);
    for (side, cpu) in [first, second].into_iter().enumerate() {
        narf_scheduler::spawn_with_spec(
            async move { one_side(side) },
            TaskSpec {
                affinity: Affinity::pinned(CpuId(cpu as u32)),
                ..TaskSpec::kernel_any()
            },
        );
    }
    let deadline = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(30_000_000_000));
    while FINISHED.load(Ordering::Acquire) != 2 && narf_time::now_cycles() < deadline {
        // This CPU's answers to their shootdowns, should it run masked.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    slab::domain::set_enabled(was_enabled);
    if FINISHED.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("two domains' allocators wait for each other");
    }
    let left = {
        let mut meeting = MEETING.lock();
        meeting.registry = TcbVec::new();
        core::mem::take(&mut meeting.left_for)
    };
    left.into_iter().for_each(free);
    if SERVED.load(Ordering::Acquire) < ROUNDS {
        return TestResult::Fail("most of the allocations were refused");
    }
    if narf_lib::tcb_arena::tcb_arena_installed() && GREW.load(Ordering::Acquire) == 0 {
        return TestResult::Fail("the arena took no new pages under the lock");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/alloc_smp",
    smoke_two_domains_allocate_against_each_other
);
