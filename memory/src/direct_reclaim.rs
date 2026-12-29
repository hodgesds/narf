// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: mm/page_alloc.c (`__alloc_pages_direct_reclaim`), mm/vmscan.c
// (`try_to_free_pages`, `throttle_direct_reclaim`, `shrink_zones`,
// `user_proactive_reclaim`), mm/memcontrol.c (`try_charge_memcg`).

//! Reclaim by the task that needs the memory.
//!
//! An allocation of user memory that is refused leaves a request for kswapd and gives
//! its caller a [`ReclaimTicket`]. Once the caller has let go of every spinlock, and
//! before it waits for kswapd, it takes some pages back itself with
//! [`direct_reclaim`]. So the tasks that use memory up pay for it, on as many CPUs as
//! they run on.
//!
//! What the caller's context forbids holds here too: there is no reclaim under a
//! spinlock, in an interrupt, in an atomic scope, or inside reclaim itself. In a
//! `GFP_NOIO` scope nothing is written, in that and in a `GFP_NOFS` scope no cache is
//! asked that enters a filesystem ([`ReclaimFlags::NO_FS`]), and [`Caller::may_swap`]
//! says whether the caller may write at all. For user memory the
//! OOM killer stays with kswapd, which asks for it only when a task still waits.
//!
//! An allocation of the kernel in a task that may sleep does the same
//! ([`crate::slowpath`]), and there the caller can hold locks whose holders sleep.
//!
//! Memory of the kernel whose amount a program decides
//! ([`crate::frame::AllocContext::KernelAboveMin`]) is refused at the `min` mark too. Such
//! an allocation takes clean pages of files back in place and asks once more
//! ([`reclaim_in_place`]). So does the kernel heap before it fails where the caller holds
//! no spinlock but cannot wait, also for the shared
//! memory that code of a driver's domain asks for, but not for what is that domain's own.
//! `GlobalAlloc` does not say what its caller holds, and a cache may grow a table under the
//! very lock that its shrinker takes; but those are spinlocks, which are counted, and with
//! one held nothing is reclaimed. In place only the caches of files are asked, whose
//! shrinkers wait for no lock of theirs, and nothing that sleeps is waited for.
//!
//! The caches are not the caller's, who can be code of any protection domain, or the
//! kernel itself in a page fault that such code took. So reclaim runs with the rights of
//! the kernel and allocates as the kernel, whoever needs the memory: the hooks that say
//! whether a task may reclaim see to that.
//!
//! [`reclaim_proactively`] is for a program that wants memory freed though nobody is
//! short of it.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::buddy::Zone;
use crate::frame::MAX_NUMA_NODES;
use crate::reclaim::{
    free_by, reclaim_alone, swappiness, watermark_min_node, ReclaimCtx, ReclaimFlags, ReclaimTicket,
};
use crate::vmstat::{count_event, VmEvent};

/// Pages a task takes back before it tries again (`SWAP_CLUSTER_MAX`).
const BATCH: usize = 32;

/// The task that is to reclaim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// It may take anonymous memory too, write that to swap and wait (`__GFP_IO`): it
    /// holds no lock that the way to a swap device could need, or the end of an address
    /// space whose last user went meanwhile.
    pub may_swap: bool,
    /// It is a thread of the kernel (`PF_KTHREAD`), which others may wait for, so it is
    /// not held up when memory runs very low. Nor is a task a second time in one
    /// allocation of the kernel.
    pub kernel_thread: bool,
}

/// `throttle_direct_reclaim`: not even half of what `node` keeps in reserve is free, so
/// whoever is not kswapd waits for it instead of using up more (`allow_direct_reclaim`).
fn is_throttled(node: usize) -> bool {
    let reserve = watermark_min_node(node);
    reserve != 0 && crate::frame::node_free(node) as u64 <= reserve / 2
}

/// Take pages back for an allocation that was refused with `ticket`: from the memory
/// cgroup that is full, or from the nodes that the allocation can use, the one of the
/// ticket first. Returns how many were freed. 0: wait for kswapd to complete the ticket.
///
/// Call it with no spinlock held; it may write to a swap device and sleep.
#[inline(never)]
pub fn direct_reclaim(ticket: ReclaimTicket, caller: Caller) -> usize {
    // Linux counts by the highest zone that the allocation can use, which for user
    // memory is `ZONE_MOVABLE`.
    reclaim_counted(ticket, caller, Zone::Normal, VmEvent::AllocstallMovable)
}

/// [`direct_reclaim`] for memory of the kernel that has to be in `zone` or below
/// ([`crate::slowpath`]).
pub(crate) fn reclaim_for_kernel(ticket: ReclaimTicket, caller: Caller, zone: Zone) -> usize {
    let stall = match zone {
        Zone::Dma32 => VmEvent::AllocstallDma32,
        Zone::Normal => VmEvent::AllocstallNormal,
    };
    reclaim_counted(ticket, caller, zone, stall)
}

fn reclaim_counted(ticket: ReclaimTicket, caller: Caller, zone: Zone, stall: VmEvent) -> usize {
    // With what the context itself forbids: an interrupt, or a spinlock held.
    let context = crate::context::alloc_flags();
    if !context.may_reclaim() {
        return 0;
    }
    let caller = Caller {
        may_swap: caller.may_swap && context.may_start_io(),
        ..caller
    };
    if ticket.memcg {
        return crate::memcg::reclaim_where_full(caller.may_swap);
    }
    if !caller.kernel_thread && is_throttled(ticket.node) {
        count_event(VmEvent::PgscanDirectThrottle, 1);
        return 0;
    }
    count_event(stall, 1);
    let mut flags = ReclaimFlags::DIRECT;
    if !caller.may_swap {
        // It can hold a lock that who has the page mapped needs.
        flags = flags.union(ReclaimFlags::NO_UNMAP);
    }
    if !caller.may_swap || !crate::swap::has_free_slots() {
        flags = flags.union(ReclaimFlags::NO_SWAP);
    }
    let enters_fs = context.may_enter_fs();
    if !enters_fs {
        flags = flags.union(ReclaimFlags::NO_FS);
    }
    crate::slowpath::as_reclaim(enters_fs, || reclaim_on_nodes(ticket, zone, flags))
}

/// The passes of [`direct_reclaim`], node by node until a batch is free.
fn reclaim_on_nodes(ticket: ReclaimTicket, zone: Zone, flags: ReclaimFlags) -> usize {
    let mut left = crate::frame::online_node_mask() | 1;
    if let Some(nodes) = ticket.constraint.nodes() {
        left &= nodes;
    }
    let mut node = ticket.node.min(MAX_NUMA_NODES - 1);
    let mut freed = 0;
    while left != 0 && freed < BATCH {
        if (left >> node) & 1 == 0 {
            node = left.trailing_zeros() as usize;
        }
        left &= !(1 << node);
        let ctx = ReclaimCtx {
            flags,
            zone,
            ..ReclaimCtx::for_node(node, BATCH - freed)
        };
        freed += shrink_node(&ctx, swappiness());
    }
    freed
}

/// Whose allocation is to reclaim in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InPlaceFor {
    /// One of pages that its user can do without. Few places make it.
    Pages,
    /// One of the kernel heap, which any code makes at any depth.
    Heap,
    /// One of these that has pages unmapped from programs, which takes more stack
    /// ([`crate::reclaim::zone_reclaim_mode`]).
    Unmapping,
}

type InPlaceHook = fn(InPlaceFor, &mut dyn FnMut());
static IN_PLACE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what runs reclaim, with the rights of the kernel, if the caller may reclaim in
/// the middle of what it does: it may sleep, since preemption is on and it is in no RCU
/// section and in no interrupt, and it has stack enough left. Without it
/// [`run_in_place`] does nothing. Returns the one that was there, if any.
pub fn set_in_place_hook(hook: InPlaceHook) -> Option<InPlaceHook> {
    let before = IN_PLACE_HOOK.swap(hook as usize, Ordering::AcqRel);
    // SAFETY: only this stores there, an `InPlaceHook`.
    (before != 0).then(|| unsafe { core::mem::transmute::<usize, InPlaceHook>(before) })
}

/// Run `reclaim` for an allocation of the caller, if that may reclaim where it is
/// ([`set_in_place_hook`]).
pub(crate) fn run_in_place(what: InPlaceFor, reclaim: &mut dyn FnMut()) {
    let hook = IN_PLACE_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_in_place_hook` stores there, an `InPlaceHook`.
        let hook: InPlaceHook = unsafe { core::mem::transmute(hook) };
        hook(what, reclaim);
    }
}

/// An allocation of the kernel near `node` was refused. If its caller may sleep, holds no
/// spinlock, does not reclaim already and has stack enough left, take a batch of clean
/// pages of files back that nobody has mapped, on `node` or else anywhere. Returns how
/// many.
///
/// It may be called with locks held that sleep: it only takes from caches that nobody has
/// locked, and neither waits nor writes nor unmaps.
#[cold]
#[inline(never)]
pub(crate) fn reclaim_in_place(node: usize, what: InPlaceFor) -> usize {
    // With what the context itself forbids: an interrupt, a spinlock held, or reclaim
    // that goes on already.
    if !crate::context::alloc_flags().may_reclaim() {
        return 0;
    }
    let mut freed = 0;
    run_in_place(what, &mut || freed = take_clean_files(node));
    freed
}

/// [`reclaim_in_place`], now.
fn take_clean_files(node: usize) -> usize {
    count_event(VmEvent::AllocstallNormal, 1);
    let _scope = crate::context::MemallocScope::reclaim();
    let flags = ReclaimFlags::DIRECT
        .union(ReclaimFlags::NO_SWAP)
        .union(ReclaimFlags::NO_UNMAP);
    let near = ReclaimCtx {
        flags,
        ..ReclaimCtx::for_node(node.min(MAX_NUMA_NODES - 1), BATCH)
    };
    match clean_files_pass(&near) {
        0 => clean_files_pass(&ReclaimCtx {
            flags: flags.union(ReclaimFlags::GLOBAL),
            ..ReclaimCtx::global(BATCH)
        }),
        freed => freed,
    }
}

/// A pass of a test in place of those of [`take_clean_files`]; 0 for none.
static PASS_OF_TEST: AtomicUsize = AtomicUsize::new(0);

/// Test-only: have `pass` run in place of the passes that take clean pages of files for an
/// allocation. It returns how many pages it freed.
pub(crate) fn __set_in_place_pass_for_test(pass: Option<fn(&ReclaimCtx) -> usize>) {
    PASS_OF_TEST.store(pass.map_or(0, |pass| pass as usize), Ordering::Release);
}

/// One pass of [`take_clean_files`].
fn clean_files_pass(ctx: &ReclaimCtx) -> usize {
    if cfg!(feature = "kernel-test") {
        let pass = PASS_OF_TEST.load(Ordering::Acquire);
        if pass != 0 {
            // SAFETY: only `__set_in_place_pass_for_test` stores there, such a function.
            let pass: fn(&ReclaimCtx) -> usize = unsafe { core::mem::transmute(pass) };
            return pass(ctx);
        }
    }
    crate::vmscan::shrink(ctx, swappiness()).freed
}

/// One pass over `node`, for a program that asked for it (`user_proactive_reclaim`), for
/// `pages` pages or a batch if that is more, by its own `swappiness` if it gave one.
/// Returns how many were freed; `None` when another task reclaims there.
///
/// Call it with no lock held; it may write to a swap device and sleep.
pub fn reclaim_proactively(node: usize, pages: usize, swappiness: Option<u64>) -> Option<usize> {
    if node >= MAX_NUMA_NODES || !crate::context::alloc_flags().may_enter_fs() {
        return None;
    }
    let swappiness = swappiness.unwrap_or_else(crate::reclaim::swappiness);
    let flags = if swappiness != 0 && crate::swap::has_free_slots() {
        ReclaimFlags::PROACTIVE
    } else {
        ReclaimFlags::PROACTIVE.union(ReclaimFlags::NO_SWAP)
    };
    let ctx = ReclaimCtx {
        flags,
        ..ReclaimCtx::for_node(node, pages.max(BATCH))
    };
    crate::slowpath::as_reclaim(true, || {
        reclaim_alone(node, || shrink_node(&ctx, swappiness))
    })
}

/// One pass over the node of `ctx`: the lists of pages by `swappiness`, and the caches of
/// objects. Returns how many pages went, up to the target: they go in clusters, and it can be
/// a few more.
fn shrink_node(ctx: &ReclaimCtx, swappiness: u64) -> usize {
    free_by(ctx, swappiness).min(ctx.target_pages)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::reclaim::{Constraint, Holds, Shrinker};
    use crate::vmstat::events;
    use core::sync::atomic::AtomicU32;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// How many passes there were over the cache of the test, and the flags and the node
    /// of the first one.
    static PASSES: AtomicUsize = AtomicUsize::new(0);
    static SEEN_FLAGS: AtomicU32 = AtomicU32::new(0);
    static SEEN_NODE: AtomicUsize = AtomicUsize::new(0);

    const CACHE: &str = "direct-reclaim-test";
    const USER: Caller = Caller {
        may_swap: false,
        kernel_thread: false,
    };

    /// What a task gets at least: the caches of the kernel have a share in each pass,
    /// whether they give it or not.
    const ENOUGH: usize = BATCH - 2;

    /// More than all other caches have.
    fn count(_ctx: &ReclaimCtx) -> usize {
        1 << 40
    }

    fn scan(ctx: &ReclaimCtx, pages: usize) -> usize {
        if PASSES.fetch_add(1, Ordering::Relaxed) == 0 {
            SEEN_FLAGS.store(ctx.flags.bits(), Ordering::Relaxed);
            SEEN_NODE.store(ctx.node.unwrap_or(usize::MAX), Ordering::Relaxed);
        }
        pages
    }

    /// Run `f` with a cache that gives whatever it is asked for.
    fn with_cache(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
        if !crate::reclaim::__register_shrinker_first_for_test(Shrinker {
            name: CACHE,
            holds: Holds::Heap,
            count,
            scan,
        }) {
            return TestResult::Fail("test shrinker registry was full");
        }
        PASSES.store(0, Ordering::Relaxed);
        let result = f();
        crate::reclaim::__unregister_shrinker_for_test(CACHE);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }

    fn ticket(constraint: Constraint) -> ReclaimTicket {
        ReclaimTicket {
            node: crate::frame::local_node(),
            sequence: 1,
            memcg: false,
            constraint,
        }
    }

    /// Refuse no task for want of free memory while `f` runs, or all of them.
    fn with_reserve<R>(all: bool, f: impl FnOnce() -> R) -> R {
        use crate::reclaim::__test_swap_watermark_min as swap_min;

        let zones = [Zone::Dma32, Zone::Normal];
        let marks = zones.map(|zone| {
            // Four times what there is, or nothing.
            let pages = crate::frame::zone_total(zone) as u64 * 4;
            swap_min(zone, if all { pages } else { 0 })
        });
        let result = f();
        for (zone, mark) in zones.into_iter().zip(marks) {
            swap_min(zone, mark);
        }
        result
    }

    /// A task that needs memory takes a batch of pages back itself, on the nodes that
    /// its allocation may use, and `/proc/vmstat` says so.
    fn smoke_direct_reclaim_frees_for_its_caller() -> TestResult {
        with_cache(|| {
            let node = crate::frame::local_node();
            let before = [VmEvent::AllocstallMovable, VmEvent::SlabsScanned].map(events);
            let freed = with_reserve(false, || direct_reclaim(ticket(Constraint::None), USER));
            let after = [VmEvent::AllocstallMovable, VmEvent::SlabsScanned].map(events);
            if !(ENOUGH..=BATCH).contains(&freed) {
                return Err("a task did not get its pages back itself");
            }
            if after[0] != before[0] + 1 || after[1] <= before[1] {
                return Err("reclaim by a task is not counted");
            }
            let flags = ReclaimFlags::DIRECT
                .union(ReclaimFlags::NO_SWAP)
                .union(ReclaimFlags::NO_UNMAP)
                .bits();
            if SEEN_FLAGS.load(Ordering::Relaxed) != flags {
                return Err("a cache does not see that a task reclaims itself, without swap");
            }
            if SEEN_NODE.load(Ordering::Relaxed) != node {
                return Err("a task did not reclaim on the node that it asked");
            }
            // The allocation can use none of the nodes there are.
            let passes = PASSES.load(Ordering::Relaxed);
            let nowhere = Constraint::Cpuset(0);
            let freed = with_reserve(false, || direct_reclaim(ticket(nowhere), USER));
            if freed != 0 || PASSES.load(Ordering::Relaxed) != passes {
                return Err("a task reclaimed on a node that its allocation cannot use");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/direct_reclaim",
        smoke_direct_reclaim_frees_for_its_caller
    );

    /// No reclaim where the context forbids it: under a spinlock, in a scope that must
    /// not wait, and inside reclaim itself.
    fn smoke_direct_reclaim_keeps_to_its_context() -> TestResult {
        use crate::context::MemallocScope;

        with_cache(|| {
            let stalls = events(VmEvent::AllocstallMovable);
            let try_it = || direct_reclaim(ticket(Constraint::None), USER);
            let freed = with_reserve(false, || {
                static LOCK: narf_lib::sync::IrqSafeSpinLock<()> =
                    narf_lib::sync::IrqSafeSpinLock::new(());
                let held = LOCK.lock();
                let mut freed = try_it();
                drop(held);
                let scopes: [fn() -> MemallocScope; 2] =
                    [MemallocScope::atomic, MemallocScope::reclaim];
                for scope in scopes {
                    let inside = scope();
                    freed += try_it();
                    drop(inside);
                }
                freed
            });
            if freed != 0 || PASSES.load(Ordering::Relaxed) != 0 {
                return Err("a task reclaimed where it must not");
            }
            if events(VmEvent::AllocstallMovable) != stalls {
                return Err("reclaim that did not happen is counted");
            }
            if with_reserve(false, try_it) < ENOUGH {
                return Err("a task does not reclaim once it may");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/direct_reclaim",
        smoke_direct_reclaim_keeps_to_its_context
    );

    /// In a scope of a filesystem reclaim says that it may not enter one, and in one of
    /// I/O neither that nor write, whatever the caller could do. Pages are freed in both.
    fn smoke_direct_reclaim_says_what_its_scope_forbids() -> TestResult {
        use crate::context::MemallocScope;

        let caller = Caller {
            may_swap: true,
            kernel_thread: true,
        };
        let seen = |scope: Option<fn() -> MemallocScope>| {
            PASSES.store(0, Ordering::Relaxed);
            let inside = scope.map(|scope| scope());
            let freed = with_reserve(false, || direct_reclaim(ticket(Constraint::None), caller));
            drop(inside);
            let flags = SEEN_FLAGS.load(Ordering::Relaxed);
            let has = |flag: ReclaimFlags| flags & flag.bits() != 0;
            (
                freed != 0,
                has(ReclaimFlags::NO_FS),
                has(ReclaimFlags::NO_SWAP),
            )
        };
        with_cache(|| {
            let swaps = !crate::swap::has_free_slots();
            if seen(None) != (true, false, swaps) {
                return Err("reclaim without a scope is limited");
            }
            if seen(Some(MemallocScope::nofs)) != (true, true, swaps) {
                return Err("reclaim in a filesystem's scope is not told to stay out of one");
            }
            if seen(Some(MemallocScope::noio)) != (true, true, true) {
                return Err("reclaim in a scope of I/O may start some");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/direct_reclaim",
        smoke_direct_reclaim_says_what_its_scope_forbids
    );

    /// Memory of the kernel that can be refused is only refused once its caller has taken
    /// clean pages of files back itself, and not where that may not reclaim. What may use
    /// the reserve takes none.
    fn smoke_refused_kernel_memory_reclaims_in_place() -> TestResult {
        use crate::frame::{alloc_frame, alloc_frame_above_min, alloc_pages_above_min, free_frame};

        static IN_PLACE: AtomicUsize = AtomicUsize::new(0);
        fn pass(ctx: &ReclaimCtx) -> usize {
            let gentle = ReclaimFlags::DIRECT
                .union(ReclaimFlags::NO_SWAP)
                .union(ReclaimFlags::NO_UNMAP);
            IN_PLACE.fetch_add(usize::from(ctx.flags.contains(gentle)), Ordering::Relaxed);
            ctx.target_pages
        }
        __set_in_place_pass_for_test(Some(pass));
        let passes = |allocate: fn() -> bool| {
            IN_PLACE.store(0, Ordering::Relaxed);
            let refused = with_reserve(true, allocate);
            (refused, IN_PLACE.load(Ordering::Relaxed))
        };
        let page = passes(|| alloc_frame_above_min().map(free_frame).is_err());
        let block = passes(|| match alloc_pages_above_min(1) {
            Ok(block) => {
                crate::frame::free_pages(block, 1);
                false
            }
            Err(_) => true,
        });
        let inside = crate::context::MemallocScope::atomic();
        let atomic = passes(|| alloc_frame_above_min().map(free_frame).is_err());
        drop(inside);
        let reserve = passes(|| alloc_frame().map(free_frame).is_err());
        __set_in_place_pass_for_test(None);
        if !page.0 || page.1 == 0 || !block.0 || block.1 == 0 {
            return TestResult::Fail("refused kernel memory did not reclaim in place");
        }
        if atomic.1 != 0 || reserve.1 != 0 {
            return TestResult::Fail("an allocation reclaimed in place that must not");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/direct_reclaim",
        smoke_refused_kernel_memory_reclaims_in_place
    );

    /// With hardly any memory left a task waits for kswapd; a thread of the kernel goes
    /// on.
    fn smoke_direct_reclaim_is_throttled() -> TestResult {
        with_cache(|| {
            let throttled = events(VmEvent::PgscanDirectThrottle);
            let kernel = Caller {
                kernel_thread: true,
                ..USER
            };
            let (by_task, by_kernel) = with_reserve(true, || {
                (
                    direct_reclaim(ticket(Constraint::None), USER),
                    direct_reclaim(ticket(Constraint::None), kernel),
                )
            });
            if by_task != 0 || events(VmEvent::PgscanDirectThrottle) != throttled + 1 {
                return Err("a task went on although the reserve is all but gone");
            }
            if by_kernel < ENOUGH {
                return Err("a thread of the kernel was held up");
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/direct_reclaim", smoke_direct_reclaim_is_throttled);
}
