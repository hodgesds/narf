// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a task does whose user memory was refused: reclaim, then wait.
//!
//! `memory` reports reserve pressure only after retiring its page claim and
//! dropping allocator/address-space locks. The task then takes some pages back
//! itself ([`narf_memory::direct_reclaim`]) and tries again. When that frees
//! nothing, and every other time in any case, it installs its executor waker here
//! and switches out until kswapd makes (or finishes attempting) progress: so it
//! gives up the CPU, and kswapd sees a waiter, without which it asks for no OOM
//! kill. A page fault must never grow a
//! collection or allocate while handling a trap, so each waiting fault links
//! an entry from its own kernel stack into its node's wait queue, as Linux's
//! `reclaim_throttle` sleeps on `pgdat->reclaim_wait` with an on-stack entry:
//! the queue has no capacity, and every fault the scheduler admitted can park.

use core::cell::{Cell, UnsafeCell};
use core::fmt::Write as _;
use core::pin::Pin;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Waker;

use narf_lib::intrusive::{IntrusiveList, Node};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::direct_reclaim::{direct_reclaim, Caller, InPlaceFor};
use narf_memory::oom::Relief;
use narf_memory::reclaim::{Constraint, ReclaimTicket, RoomFor};
use narf_memory::{AddressSpace, AddressSpaceError, VirtAddr, FRAME_MAX_NUMA_NODES};
use narf_scheduler::domain_scope::KernelWorkScope;
use narf_time::hrtimer::{hrtimer_start_range_ns, ClockId, HrTimer, HrtimerMode, HrtimerRestart};

static RECLAIM_COMPLETED: [AtomicU32; FRAME_MAX_NUMA_NODES] =
    [const { AtomicU32::new(0) }; FRAME_MAX_NUMA_NODES];

/// How many cycles of reclaim a system call waits for below a memory cgroup's
/// limit before it fails (Linux `MAX_RECLAIM_RETRIES`). When the machine is short
/// of memory neither a system call nor a page fault has such a bound.
const MAX_RECLAIM_RETRIES: usize = 16;

/// The least of its stack that a task must have left to reclaim itself: pages may go
/// through several block devices, one above the other. With less it waits for kswapd.
const RECLAIM_STACK: usize = narf_scheduler::stackful::DEFAULT_KERNEL_STACK_BYTES / 2;

/// The same for clean cache that an allocation of the kernel takes back in place, which
/// writes nothing.
const IN_PLACE_STACK: usize = narf_scheduler::stackful::DEFAULT_KERNEL_STACK_BYTES / 4;

/// Wakers a completion takes out of a queue per pass. They are woken after
/// the queue lock drops; the pass repeats until no matching entry is left
/// unwoken, so this bounds lock hold time, not the number of waiters.
const WAKE_BATCH: usize = 16;

struct Waiter {
    ticket: ReclaimTicket,
    /// The task that waits.
    task: u64,
    /// Read only under the node queue lock.
    waker: UnsafeCell<Option<Waker>>,
    /// The completed sequence whose pass last took this entry's waker, so a
    /// completion that wakes in batches visits each entry once.
    woken_for: Cell<u32>,
    /// When it is woken in any case (`monotonic_ns`), [`NO_END`] for not at all.
    until: u64,
}

/// A wait that ends with the cycle of its ticket alone.
const NO_END: u64 = u64::MAX;

/// Per-node queues of parked faults.
static RECLAIM_WAITERS: [IrqSafeSpinLock<IntrusiveList<Waiter>>; FRAME_MAX_NUMA_NODES] =
    [const { IrqSafeSpinLock::new(IntrusiveList::new()) }; FRAME_MAX_NUMA_NODES];

/// One fault's wait-queue entry, pinned on the faulting task's own kernel
/// stack (its frame survives the switch-out).
struct ReclaimWaiter {
    entry: Node<Waiter>,
    /// The node queue the entry is linked into, while linked.
    linked: Cell<Option<usize>>,
}

impl ReclaimWaiter {
    #[cfg(feature = "kernel-test")]
    fn new(ticket: ReclaimTicket, waker: Waker) -> Self {
        Self::until(ticket, waker, NO_END)
    }

    fn until(ticket: ReclaimTicket, waker: Waker, until: u64) -> Self {
        Self {
            entry: Node::new(Waiter {
                ticket,
                task: narf_scheduler::current_task_id().raw(),
                waker: UnsafeCell::new(Some(waker)),
                woken_for: Cell::new(0),
                until,
            }),
            linked: Cell::new(None),
        }
    }

    /// Whether the wait is over at `now` for a task that something woke. A pause goes on
    /// until its time, or until those that end it took its waker: the wake can be from
    /// before it. Whoever waits for a cycle alone looks for itself, at a signal too.
    fn is_over(&self, now: u64) -> bool {
        let waiter = &self.entry.value;
        if waiter.until == NO_END || waiter.until <= now || ticket_completed(waiter.ticket) {
            return true;
        }
        self.linked.get().is_none_or(|node| {
            let _queue = RECLAIM_WAITERS[node].lock();
            // SAFETY: the waker cell is read only under this lock.
            unsafe { (*waiter.waker.get()).is_none() }
        })
    }

    /// Unlink the entry, if linked; its waker drops after the queue lock.
    fn unlink(&self) {
        let Some(node) = self.linked.take() else {
            return;
        };
        let waker = {
            let queue = RECLAIM_WAITERS[node].lock();
            // SAFETY: `linked` says the entry is in exactly this queue, whose
            // lock is held.
            unsafe { queue.unlink(NonNull::from(&self.entry)) };
            // SAFETY: unlinked under the lock; nothing else reaches the cell.
            unsafe { (*self.entry.value.waker.get()).take() }
        };
        drop(waker);
    }

    /// `StackWait` detach for a task dropped while parked here.
    ///
    /// # Safety
    /// `waiter` points at a live, pinned `ReclaimWaiter` whose task no longer
    /// runs.
    unsafe fn detach_raw(waiter: *const ()) {
        // SAFETY: the caller's contract.
        unsafe { (*waiter.cast::<ReclaimWaiter>()).unlink() };
    }
}

/// Owns a linked entry; dropping it unlinks the entry.
struct Registration<'a> {
    waiter: Pin<&'a ReclaimWaiter>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.waiter.unlink();
    }
}

enum RegisterResult<'a> {
    /// A reclaim completion raced registration; retry without sleeping.
    RetryNow,
    /// The waiter is durably visible to every later completion.
    Armed(Registration<'a>),
}

/// Sequence arithmetic over request IDs 1..=2^30-1. At most 2^29 requests
/// may be outstanding on one node, vastly beyond any number of waiters.
fn sequence_reached(completed: u32, target: u32) -> bool {
    const MODULUS: u32 = 0x3fff_ffff;
    const HALF_RANGE: u32 = MODULUS / 2;
    if completed == 0 || target == 0 {
        return false;
    }
    let completed = completed - 1;
    let target = target - 1;
    let distance = completed.wrapping_add(MODULUS).wrapping_sub(target) % MODULUS;
    distance <= HALF_RANGE
}

/// What a live waiter is short of whose request was coalesced into `ticket`'s
/// cycle: the first one for which `short` still holds. User-fault OOM authority
/// expires without one, so a late kswapd pass cannot kill an unrelated process
/// after the original allocator failure was handled or its task exited. A memory
/// cgroup's limit has an OOM killer of its own.
#[allow(dead_code)] // kswapd is compiled out of several test-only frame images.
pub(crate) fn shortage_of_waiters(
    ticket: ReclaimTicket,
    short: fn(Constraint) -> bool,
) -> Option<Constraint> {
    let queue = RECLAIM_WAITERS.get(ticket.node)?.lock();
    let mut cursor = queue.front();
    // Most wait for the same nodes: ask once.
    let mut has_room = None;
    while let Some(entry) = cursor {
        // SAFETY: linked into this queue, whose lock is held; owners unlink
        // under the same lock before their stack frame goes.
        let waiting = unsafe { entry.as_ref().value.ticket };
        if !waiting.memcg
            && has_room != Some(waiting.constraint)
            && sequence_reached(ticket.sequence, waiting.sequence)
        {
            if short(waiting.constraint) {
                return Some(waiting.constraint);
            }
            has_room = Some(waiting.constraint);
        }
        // SAFETY: as above.
        cursor = unsafe { queue.next(entry) };
    }
    None
}

/// The first task that waits in `ticket`'s cycle for memory of the nodes of `constraint`:
/// [`shortage_of_waiters`] has found that they are short of it.
#[allow(dead_code)] // As above.
pub(crate) fn waiter_for(ticket: ReclaimTicket, constraint: Constraint) -> Option<u64> {
    let queue = RECLAIM_WAITERS.get(ticket.node)?.lock();
    let mut cursor = queue.front();
    while let Some(entry) = cursor {
        // SAFETY: as in `shortage_of_waiters`.
        let (waiting, task) = unsafe { (entry.as_ref().value.ticket, entry.as_ref().value.task) };
        if !waiting.memcg
            && waiting.constraint == constraint
            && sequence_reached(ticket.sequence, waiting.sequence)
        {
            return Some(task);
        }
        // SAFETY: as above.
        cursor = unsafe { queue.next(entry) };
    }
    None
}

fn ticket_completed(ticket: ReclaimTicket) -> bool {
    RECLAIM_COMPLETED.get(ticket.node).is_some_and(|completed| {
        sequence_reached(completed.load(Ordering::SeqCst), ticket.sequence)
    })
}

/// Link `waiter` into the queue of its ticket's node.
fn register_waiter(mut waiter: Pin<&mut ReclaimWaiter>) -> RegisterResult<'_> {
    let ticket = waiter.entry.value.ticket;
    let node = ticket.node;
    {
        let queue = RECLAIM_WAITERS[node].lock();
        // SAFETY: a structural pin projection — `entry` is never moved out —
        // and `Registration` (or the stack-wait detach) unlinks it under this
        // lock before its storage goes.
        queue.push_back(unsafe { waiter.as_mut().map_unchecked_mut(|w| &mut w.entry) });
        waiter.linked.set(Some(node));
    }
    let registration = Registration {
        waiter: waiter.into_ref(),
    };
    // SeqCst makes the classic prepare-to-wait ordering explicit: either
    // this load follows completion of the exact request and observes it,
    // or completion follows this load and kswapd's subsequent scan sees
    // the linked entry. There is no scan-before-link + stale-load gap, and
    // an unrelated older cycle cannot satisfy this ticket.
    // A pause is not cut short by pages that are free: they were not what its task needs.
    let is_pause = registration.waiter.entry.value.until != NO_END;
    if ticket_completed(ticket)
        || (!is_pause && !ticket.memcg && narf_memory::reclaim::node_above_high(ticket.node))
    {
        // The cycle finished, or a free already lifted the node
        // above its high watermark and the crossing wake drained
        // before this waiter linked: retry without sleeping.
        drop(registration);
        return RegisterResult::RetryNow;
    }
    RegisterResult::Armed(registration)
}

/// Publish completion of one bounded reclaim/OOM balancing cycle and wake
/// fault waiters whose requests were consumed by that cycle. Gross
/// page-eviction progress and unrelated background cycles are deliberately
/// not published: neither proves that this fault's request has completed.
/// Called only by the matching node's kswapd task context, never by a trap.
///
/// Entries are left linked here. Their owners unlink them after resume, so
/// an entry is never reused while an older owner could still unlink it.
#[cfg_attr(
    any(feature = "boot-smoke", feature = "idt-selftest"),
    allow(dead_code)
)]
pub(crate) fn notify_reclaim_progress(ticket: ReclaimTicket) {
    let (Some(completed), Some(queue)) = (
        RECLAIM_COMPLETED.get(ticket.node),
        RECLAIM_WAITERS.get(ticket.node),
    ) else {
        return;
    };
    completed.store(ticket.sequence, Ordering::SeqCst);
    loop {
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        let mut taken = 0;
        let mut more = false;
        {
            let queue = queue.lock();
            let mut cursor = queue.front();
            while let Some(entry) = cursor {
                // SAFETY: linked into this queue, whose lock is held.
                let waiter = unsafe { &entry.as_ref().value };
                // SAFETY: as above.
                cursor = unsafe { queue.next(entry) };
                if waiter.woken_for.get() == ticket.sequence
                    || !sequence_reached(ticket.sequence, waiter.ticket.sequence)
                {
                    continue;
                }
                if taken == WAKE_BATCH {
                    more = true;
                    break;
                }
                waiter.woken_for.set(ticket.sequence);
                // SAFETY: the waker cell is read only under this lock.
                batch[taken] = unsafe { (*waiter.waker.get()).clone() };
                taken += 1;
            }
        }
        // Do not invoke scheduler wake code while holding a waiter lock.
        for waker in batch.iter_mut().take(taken).filter_map(Option::take) {
            waker.wake();
        }
        if !more {
            return;
        }
    }
}

/// Deferred-work handler (`Work::AllocWaiters`): a free lifted a
/// node's free pages back above its high-watermark share, so wake
/// that node's allocation waiters to retry against the freed
/// memory instead of waiting for a kswapd cycle (and the OOM
/// authority riding on it) that the free made unnecessary. The
/// ticket sequence is NOT completed — no reclaim cycle ran, so no
/// waiter may treat this as one; a waiter that still cannot
/// allocate re-parks on a fresh ticket. Memcg waiters are left
/// parked: free memory above high says nothing about their
/// cgroup's limit. Runs with no lock held (deferred work), wakes
/// outside the queue lock, in batches.
pub(crate) fn wake_waiters_above_high() {
    let mut nodes = narf_memory::reclaim::take_free_above_high_nodes();
    while nodes != 0 {
        let node = nodes.trailing_zeros() as usize;
        nodes &= nodes - 1;
        wake_those(node, |waiter| !waiter.ticket.memcg);
    }
}

/// Wake each waiter of `node` once that `wanted` names. The entries stay
/// linked (owners unlink on resume), and a woken entry's
/// waker is taken so a second round cannot wake it again
/// for the same reason. The owner re-registers a fresh
/// entry if it parks again.
fn wake_those(node: usize, wanted: impl Fn(&Waiter) -> bool) {
    let Some(queue) = RECLAIM_WAITERS.get(node) else {
        return;
    };
    // One pass over the queue per batch round.
    loop {
        let mut batch: [Option<Waker>; WAKE_BATCH] = [const { None }; WAKE_BATCH];
        let mut taken = 0;
        let mut more = false;
        {
            let queue = queue.lock();
            let mut cursor = queue.front();
            while let Some(entry) = cursor {
                // SAFETY: linked into this queue, whose lock is held.
                let waiter = unsafe { &entry.as_ref().value };
                // SAFETY: as above.
                cursor = unsafe { queue.next(entry) };
                // SAFETY: the waker cell is read only under this lock.
                let waker = unsafe { &*waiter.waker.get() };
                if waker.is_none() || !wanted(waiter) {
                    continue;
                }
                if taken == WAKE_BATCH {
                    more = true;
                    break;
                }
                // SAFETY: as above; taking it marks this entry
                // woken.
                batch[taken] = unsafe { (*waiter.waker.get()).take() };
                taken += 1;
            }
        }
        for waker in batch.iter_mut().take(taken).filter_map(Option::take) {
            waker.wake();
        }
        if !more {
            break;
        }
    }
}

/// How often the ends of the pauses on a node are looked at while there are any.
const PAUSE_TICK_NS: u64 = 1_000_000;

/// Ends the pauses of [`pause`] on each node whose kswapd is not done by then (the
/// timeout of `reclaim_throttle`). A static, since a timer of the task's own would have
/// to be allocated.
static PAUSE_ENDS: [HrTimer; FRAME_MAX_NUMA_NODES] =
    [const { HrTimer::new(end_pauses, ClockId::Monotonic, HrtimerMode::REL_HARD) };
        FRAME_MAX_NUMA_NODES];

/// Whoever links a pause calls this after that: either the callback that runs sees the
/// entry, or its timer is off the queue by now and is started again.
fn start_pause_timer(node: usize) {
    if let Some(timer) = PAUSE_ENDS.get(node).filter(|timer| !timer.is_queued()) {
        // SAFETY: a static.
        unsafe { hrtimer_start_range_ns(timer, PAUSE_TICK_NS, 0, HrtimerMode::REL_HARD) };
    }
}

fn end_pauses(timer: &HrTimer) -> HrtimerRestart {
    if let Some(node) = PAUSE_ENDS
        .iter()
        .position(|other| core::ptr::eq(other, timer))
    {
        let now = narf_time::monotonic_ns();
        wake_those(node, |waiter| waiter.until <= now);
        if has_pauses(node) {
            start_pause_timer(node);
        }
    }
    HrtimerRestart::NoRestart
}

/// Whether anybody waits on `node` who is to be woken at some time.
fn has_pauses(node: usize) -> bool {
    let queue = RECLAIM_WAITERS[node].lock();
    let mut cursor = queue.front();
    while let Some(entry) = cursor {
        // SAFETY: linked into this queue, whose lock is held.
        let waiter = unsafe { &entry.as_ref().value };
        // SAFETY: the waker cell is read only under this lock.
        if waiter.until != NO_END && unsafe { (*waiter.waker.get()).is_some() } {
            return true;
        }
        // SAFETY: as above.
        cursor = unsafe { queue.next(entry) };
    }
    false
}

/// Whether the caller may sleep. A BPF program's load from a user buffer and an
/// interrupt that looks at the user stack fault where they may not.
fn may_sleep() -> bool {
    narf_scheduler::stackful::preempt_count() == 0
        && narf_rcu::reader_nesting() == 0
        && !narf_lib::context::in_irq()
}

/// Park the current stackful task until reclaim advances. `false` is the safe
/// fallback outside stackful execution, and where the caller may not sleep.
fn park_until_reclaim(ticket: ReclaimTicket) -> bool {
    park(ticket, NO_END)
}

/// [`park_until_reclaim`], until `until` at the latest. With such an end `false` also says
/// that the cycle was over before the task slept.
fn park(ticket: ReclaimTicket, until: u64) -> bool {
    if !may_sleep() {
        return false;
    }
    let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
        return false;
    };
    if ticket.node >= FRAME_MAX_NUMA_NODES {
        return false;
    }
    let mut waiter = core::pin::pin!(ReclaimWaiter::until(ticket, waker, until));
    let registered = register_waiter(waiter.as_mut());
    match registered {
        RegisterResult::RetryNow => until == NO_END,
        RegisterResult::Armed(registration) => {
            if until != NO_END {
                start_pause_timer(ticket.node);
            }
            // SAFETY: `detach_raw` unlinks exactly this pinned entry and does
            // not block; the scheduler calls it only once this task has
            // stopped for good, while its stack (and so `waiter`) is mapped.
            let stack_wait = core::pin::pin!(unsafe {
                narf_scheduler::stackful::StackWait::new(
                    core::ptr::from_ref(registration.waiter.get_ref()).cast(),
                    ReclaimWaiter::detach_raw,
                )
            });
            let record = narf_scheduler::stackful::record_stack_wait(stack_wait.as_ref());
            // Waiting for reclaim to free memory is a memory stall
            // (`psi_memstall_enter` around the reclaim throttle).
            let stall = narf_scheduler::psi::memstall_enter();
            // The allocation path already cancelled its demand ticket and
            // returned through every address-space/allocator lock. The active
            // mempolicy slot is also cleared by `try_demand_page` below.
            loop {
                // SAFETY: current_stackful_waker proved a live stackful task on
                // this CPU; yielding from its kernel trap continuation is the same
                // scheduler boundary used by blocking syscalls.
                unsafe { narf_scheduler::stackful::yield_current_stackful() };
                // The task may have been woken before it slept, as by the pause before
                // this one.
                if registration.waiter.is_over(narf_time::monotonic_ns()) {
                    break;
                }
            }
            drop(stall);
            drop(record);
            drop(registration);
            true
        }
    }
}

/// What is left of the stack of the current task; 0 for one without its own.
fn stack_left() -> usize {
    let marker = 0u8;
    let here = core::ptr::from_ref(&marker) as usize;
    match narf_scheduler::stackful::current_stack_range() {
        Some((bottom, top)) if (bottom..top).contains(&here) => here - bottom,
        _ => 0,
    }
}

/// Run `reclaim`, with which an allocation of the kernel takes clean cache back in place, if
/// its caller may sleep, and a task with a stack of its own has enough of it left. How much
/// there is of another stack is not known, which will not do for the heap: that is asked at
/// any depth.
///
/// The caches belong to whoever mounted a filesystem, and the caller can be in the domain of
/// a driver, which does not reach what others allocated.
pub(crate) fn reclaim_in_place(what: InPlaceFor, reclaim: &mut dyn FnMut()) {
    let has_stack = match narf_scheduler::stackful::current_stack_range() {
        Some(_) if what == InPlaceFor::Unmapping => stack_left() >= RECLAIM_STACK,
        Some(_) => stack_left() >= IN_PLACE_STACK,
        None => what == InPlaceFor::Pages,
    };
    if may_sleep() && has_stack {
        let _kernel = KernelWorkScope::enter();
        reclaim();
    }
}

/// Run `f`, which reclaims for a caller that may sleep and so depends on no state of its
/// CPU, as the kernel and with interrupts on. The page fault can be one of a system call
/// that copies, and so of a driver in its own domain, with whose rights the memory of
/// others cannot be reached.
///
/// A page fault begins with interrupts off, and Linux turns them on for the rest
/// of it too: other CPUs wait for this one to invalidate its translations. On aarch64
/// the hardware does that, and `f` does not swap, so there they stay as they are.
fn as_the_kernel<R>(f: impl FnOnce() -> R) -> R {
    let masked = cfg!(target_arch = "x86_64") && !narf_arch::interrupts_enabled();
    if masked {
        // SAFETY: as [`park_until_reclaim`], which lets interrupts in on this CPU while
        // the task is switched out: the trap frame is on the task's own stack, and no
        // lock is held.
        unsafe { narf_arch::enable_interrupts() };
    }
    let result = {
        let _kernel = KernelWorkScope::enter();
        f()
    };
    if masked {
        // SAFETY: back to how the caller had them.
        unsafe { narf_arch::disable_interrupts() };
    }
    result
}

/// `__alloc_pages_direct_reclaim` and its part of `try_charge_memcg`: take pages back
/// for the allocation that was refused with `ticket`. Returns whether to try it again at
/// once. `may_swap`: the task holds no lock that writing to a swap device may need.
#[inline(never)]
fn reclaim_here(ticket: ReclaimTicket, may_swap: bool) -> bool {
    if !may_sleep() || stack_left() < RECLAIM_STACK {
        return false;
    }
    let kernel_thread = narf_scheduler::stackful::current_user_context().is_null();
    let caller = Caller {
        // The swap device may wait for what a thread of the kernel does.
        may_swap: may_swap && !kernel_thread,
        kernel_thread,
    };
    let stall = narf_scheduler::psi::memstall_enter();
    let freed = as_the_kernel(|| direct_reclaim(ticket, caller));
    drop(stall);
    freed != 0
}

/// The least of its stack that a task must have left to wait for memory in the middle of
/// what it does. It takes caches back meanwhile, and may have to choose a process to kill.
const WAIT_STACK: usize = IN_PLACE_STACK;

/// Whether there are kswapds. The test builds have none, and before they are there no
/// allocation of the kernel waits.
static KSWAPD_RUNS: AtomicBool = AtomicBool::new(false);

/// The kswapd of a node begins.
#[cfg_attr(
    any(
        feature = "kernel-test",
        feature = "boot-smoke",
        feature = "idt-selftest"
    ),
    allow(dead_code)
)]
pub(crate) fn kswapd_runs() {
    KSWAPD_RUNS.store(true, Ordering::Release);
}

/// What a task does whose allocation of kernel memory was refused, wherever it is
/// ([`narf_memory::slowpath`]).
pub(crate) static KERNEL_MEMORY: narf_memory::slowpath::Waiter = narf_memory::slowpath::Waiter {
    may_wait: may_wait_in_place,
    is_dying: || {
        narf_userspace::handlers::current_task_fatal_signal_pending()
            || narf_userspace::handlers::current_process_exiting()
    },
    is_realtime: narf_scheduler::current_is_realtime,
    reclaim: reclaim_for_the_kernel,
    pause,
    resched: let_others_run,
    writes: narf_userspace::oom::unwritten_file_pages,
    kill: kill_for_the_kernel,
    now: narf_time::monotonic_ns,
    // Driver code that allocates cannot read what the kernel has in other domains.
    report: |trouble, request| {
        as_the_kernel(|| narf_userspace::alloc_report::report(trouble, request));
    },
};

/// The caller can be anywhere in the kernel. That it holds no spinlock was seen to.
fn may_wait_in_place() -> bool {
    KSWAPD_RUNS.load(Ordering::Acquire)
        && may_sleep()
        && !narf_lib::context::in_trap_handler()
        // A system call on aarch64 runs with interrupts off, and sleeps so.
        && (cfg!(target_arch = "aarch64") || narf_arch::interrupts_enabled())
        // No task of its own stack has 0 left.
        && stack_left() >= WAIT_STACK
        && !narf_scheduler::stackful::waits_on_its_stack()
}

fn reclaim_for_the_kernel(reclaim: &mut dyn FnMut(Caller)) {
    // There is enough of the stack for caches: [`may_wait_in_place`].
    let kernel_thread = narf_scheduler::stackful::current_user_context().is_null();
    let caller = Caller {
        may_swap: stack_left() >= RECLAIM_STACK && !kernel_thread,
        kernel_thread,
    };
    let stall = narf_scheduler::psi::memstall_enter();
    as_the_kernel(|| reclaim(caller));
    drop(stall);
}

/// Sleep until the cycle of `ticket` is over, or there is memory again, or for `ms`
/// milliseconds. Others get the CPU in any case.
fn pause(ticket: ReclaimTicket, ms: u64) {
    let until = narf_time::monotonic_ns().saturating_add(ms.saturating_mul(1_000_000));
    if park(ticket, until) {
        pass_on_a_wake();
    } else {
        let_others_run();
    }
}

/// `cond_resched`: on aarch64 nobody takes the CPU from a task in a system call.
fn let_others_run() {
    narf_scheduler::stackful::cooperative_yield();
    pass_on_a_wake();
}

/// The caller may be in the middle of a poll that has left its waker somewhere: the wake
/// that a pause has used up may have been for that.
fn pass_on_a_wake() {
    if let Some(waker) = narf_scheduler::stackful::current_stackful_waker() {
        waker.wake();
    }
}

fn kill_for_the_kernel(request: narf_memory::slowpath::Request) -> Relief {
    let relief = as_the_kernel(|| narf_memory::oom::kill_for_kernel(request));
    say_if_killed(relief);
    relief
}

/// Say in the log that a process was killed for memory.
pub(crate) fn say_if_killed(relief: Relief) {
    if let Relief::Killed(pid) = relief {
        let _ = writeln!(
            narf_console::Writer,
            "  oom: Killed process pid={pid} to relieve memory pressure"
        );
    }
}

/// With the value 4 of `vm.zone_reclaim_mode`, before a task allocates for `what`
/// ([`narf_memory::reclaim::make_room_first`]): have it unmap and swap out on its own
/// node, if that is low on memory. The allocation cannot do it itself, since it holds
/// locks. A thread of the kernel swaps nothing out: the swap device may wait for what it
/// does. A device's own code that gets here with a spinlock held does nothing at all.
#[cold]
#[inline(never)]
pub(crate) fn make_room_on_own_node(what: RoomFor) {
    if !may_sleep() || narf_memory::context::may_hold_spinlock() || stack_left() < RECLAIM_STACK {
        return;
    }
    // Nor does a task in a scope that keeps reclaim from I/O.
    let may_swap = !narf_scheduler::stackful::current_user_context().is_null()
        && narf_memory::context::alloc_flags().may_start_io();
    as_the_kernel(|| narf_memory::reclaim::make_room_outside(what, may_swap));
}

/// [`narf_memory::reclaim::make_room_first`] for the page at `vaddr`.
fn make_room_for_page(aspace: &AddressSpace, vaddr: VirtAddr) {
    narf_memory::reclaim::make_room_first(RoomFor::Page {
        space: aspace.identity(),
        va: vaddr.as_u64(),
    });
}

/// Between two tries of an allocation: `reclaim` every other time, beginning with the
/// first, which says whether to try again at once, and `wait` otherwise.
fn reclaim_or_wait(
    reclaimed: &mut bool,
    reclaim: impl FnOnce() -> bool,
    wait: impl FnOnce() -> bool,
) -> bool {
    *reclaimed = !*reclaimed;
    (*reclaimed && reclaim()) || wait()
}

fn try_demand_page(
    aspace: &AddressSpace,
    vaddr: VirtAddr,
    write: bool,
) -> Result<(), AddressSpaceError> {
    narf_userspace::publish_mempolicy_for_fault(vaddr.as_u64());
    // SAFETY: callers are the architecture page-fault/data-abort paths with
    // the faulting task's address-space root active and the kernel RAM mapping
    // live. This helper changes only retry/parking around the existing call.
    // The faulting task's id rides along so the resolution counts as a
    // minor/major fault for that task.
    let result = unsafe {
        aspace.demand_alloc_page_for_fault(
            vaddr,
            write,
            narf_userspace::handlers::current_task_id(),
        )
    };
    narf_userspace::clear_mempolicy_for_fault();
    result
}

fn retry_after_pressure(
    mut attempt: impl FnMut() -> Result<(), AddressSpaceError>,
    mut wait: impl FnMut(ReclaimTicket) -> bool,
    mut signalled: impl FnMut(ReclaimTicket) -> bool,
) -> Result<(), AddressSpaceError> {
    let mut result = attempt();
    loop {
        let Err(AddressSpaceError::ReclaimPressure(ticket)) = result else {
            return result;
        };
        // Other tasks may take what reclaim freed, any number of times. Linux
        // tries on (`__alloc_pages_slowpath`, `try_charge_memcg`), or fails the
        // fault, which user mode then repeats; it never sends SIGSEGV. A cycle
        // that frees nothing ends in an OOM kill.
        // A fatal signal (notably SIGKILL from stress-ng's timeout/OOM parent)
        // must break a task out of reclaim backpressure. The signal path kicks
        // the scheduler slot, so `yield_current_stackful` below resumes, but a
        // standard signal is coalesced and therefore provides only that ONE
        // wake. Retrying and parking on a fresh ticket here strands the task
        // until kswapd happens to complete every remaining retry.
        if signalled(ticket) || !wait(ticket) || signalled(ticket) {
            return result;
        }
        result = attempt();
    }
}

/// Resolve one demand fault, reclaiming and parking only for reserve pressure and at a
/// memory cgroup's limit, and retrying after that until there is
/// room or the task is killed. No-stackful paths terminate immediately; none
/// busy-yield.
///
/// The access can be a system call's copy: its buffer may have been swapped out
/// to get a cgroup under its limit, and `EFAULT` for a valid buffer would be
/// wrong. The trap suspends the copy's per-CPU recovery first
/// (`suspend_guarded_copy`). Where the access may not sleep, the pressure is
/// returned and the copy fails.
///
/// `user`: the access was made in user mode, so that any signal ends the wait;
/// see [`refused_for_now`]. The task then holds no lock at all, and may swap pages out
/// itself; for a system call that copies, kswapd does that when memory runs out. The
/// access of a process that is
/// exiting reclaims and waits only once: its memory may be what the others wait for
/// (`task_is_dying` in `try_charge_memcg`).
///
/// `write`: the access was a store.
pub(crate) fn demand_page(
    aspace: &AddressSpace,
    vaddr: VirtAddr,
    user: bool,
    write: bool,
) -> Result<(), AddressSpaceError> {
    let mut asked = 0u32;
    let mut reclaimed = false;
    make_room_for_page(aspace, vaddr);
    let result = retry_after_pressure(
        || try_demand_page(aspace, vaddr, write),
        |ticket| {
            reclaim_or_wait(
                &mut reclaimed,
                || reclaim_here(ticket, user),
                || park_until_reclaim(ticket),
            )
        },
        |_| wait_is_over(user, &mut asked),
    );
    if result.is_ok() {
        throttle_over_high();
        // The page tables for it were made with locks held, whatever `memory.max` is.
        // Past that the task waits for room here, or is killed for want of it.
        let _ = narf_memory::kmem::make_up_for_tables();
    }
    result
}

/// Whether the wait of a fault is over; asked before and after every wait. See
/// [`demand_page`].
fn wait_is_over(user: bool, asked: &mut u32) -> bool {
    *asked += 1;
    narf_userspace::handlers::current_task_fatal_signal_pending()
        || (user && narf_userspace::handlers::current_task_signal_pending())
        || (*asked > 4 && narf_userspace::handlers::current_process_exiting())
}

/// Give the task that writes to a shared private page at `vaddr` its own copy
/// (`wp_page_copy`), and wait for memory, on the nodes that the mapping's policy
/// allows, as [`demand_page`] does. The trap suspends a guarded copy first here too.
///
/// A page of a shared file is stored to in place, unless the file does not have it
/// any more: then it is out of the mapping afterwards, and the access that is made
/// again finds the one that took its place.
pub(crate) fn split_shared_page(
    aspace: &AddressSpace,
    vaddr: VirtAddr,
    user: bool,
) -> Result<(), AddressSpaceError> {
    let mut asked = 0u32;
    let mut reclaimed = false;
    make_room_for_page(aspace, vaddr);
    let split = retry_after_pressure(
        || {
            // SAFETY: callers are the architecture's write-fault paths: the direct
            // map, the frame allocator and the share counts are up, and `aspace` is
            // the active user address space.
            unsafe { aspace.cow_split_on_write(vaddr) }
        },
        |ticket| {
            reclaim_or_wait(
                &mut reclaimed,
                || reclaim_here(ticket, user),
                || park_until_reclaim(ticket),
            )
        },
        |_| wait_is_over(user, &mut asked),
    );
    narf_filesystem::page_cache::unmap_left_pages();
    split
}

/// Whether [`demand_page`] or [`split_shared_page`] ended for want of memory, of
/// the machine's or below a cgroup's limit. For a user access the trap then
/// delivers what signals there are and has the access made again, as Linux goes
/// back to user mode between two tries (`pagefault_out_of_memory`): without room,
/// and without a process to kill, a task must still be open to Ctrl-C. It is never
/// a SIGSEGV, also when the signal that ended the wait is gone by then.
pub(crate) fn refused_for_now(result: Result<(), AddressSpaceError>) -> bool {
    matches!(result, Err(AddressSpaceError::ReclaimPressure(_)))
}

/// `mem_cgroup_handle_over_high`: memory this fault was given took a cgroup
/// over its `memory.high`, so the task waits for one cycle of the reclaim that
/// asked for. That slows down the task that allocates. Call it with no lock
/// held and no guarded copy armed.
pub(crate) fn throttle_over_high() {
    if let Some(ticket) = narf_memory::memcg::take_high_wait() {
        if !narf_userspace::handlers::current_task_fatal_signal_pending() {
            let _ = park_until_reclaim(ticket);
        }
    }
}

/// `narf_memory`'s wait for a cgroup below its limit, or for free memory above
/// the reserve, for user memory that the kernel touches or prepares on a task's
/// behalf without a page fault. Reclaims itself first, as [`demand_page`]. Returns
/// whether to try again after `waits` waits before this one. `may_swap`: the caller
/// holds no lock that writing to a swap device may need.
pub(crate) fn wait_at_limit(ticket: ReclaimTicket, waits: u32, may_swap: bool) -> bool {
    let killed = narf_userspace::handlers::current_task_fatal_signal_pending;
    // A single page is tried for until there is one or the task is killed
    // (`__alloc_pages_slowpath`). A bound near the number of rounds after which
    // kswapd asks for a kill would fail the call just before that. See
    // `demand_page` on an exiting process.
    let give_up = (ticket.memcg && waits as usize >= MAX_RECLAIM_RETRIES)
        || (waits > 1 && narf_userspace::handlers::current_process_exiting());
    if give_up || killed() {
        return false;
    }
    let mut reclaimed = waits % 2 != 0;
    let again = reclaim_or_wait(
        &mut reclaimed,
        || reclaim_here(ticket, may_swap),
        || park_until_reclaim(ticket),
    );
    again && !killed()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{RawWaker, RawWakerVTable};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static WAKES: AtomicUsize = AtomicUsize::new(0);

    /// Reclaim for an allocation that a driver's domain makes is work of the kernel: it
    /// allocates as that does, and the domain is back afterwards.
    fn smoke_reclaim_in_place_runs_as_the_kernel() -> TestResult {
        use narf_arch::{current_routing, AllocRouting};
        use narf_lib::id::DomainId;

        let mut seen = None;
        let before = narf_arch::enter_domain_scope(DomainId::DRIVER_1.raw());
        reclaim_in_place(InPlaceFor::Pages, &mut || seen = Some(current_routing()));
        let after = current_routing();
        narf_arch::exit_domain_scope(before);
        match seen {
            None => TestResult::Skip("the tests may not reclaim here"),
            Some(AllocRouting::NEUTRAL)
                if after == AllocRouting::new(DomainId::DRIVER_1.raw(), 0) =>
            {
                TestResult::Pass
            }
            Some(AllocRouting::NEUTRAL) => {
                TestResult::Fail("the domain of the caller is another one after reclaim")
            }
            Some(_) => TestResult::Fail("reclaim allocates from the domain of its caller"),
        }
    }
    kernel_test_in!(
        "frame/reclaim_wait",
        smoke_reclaim_in_place_runs_as_the_kernel
    );

    /// With the value 4 of `vm.zone_reclaim_mode` a page fault has room made first for the
    /// page it is for, whether a program or a system call made the access.
    #[cfg(target_arch = "x86_64")]
    fn smoke_reclaim_makes_room_for_any_fault() -> TestResult {
        use core::sync::atomic::AtomicU64;
        use narf_memory::reclaim::{set_make_room_hook, set_zone_reclaim_mode, zone_reclaim_mode};

        /// Nothing is mapped there.
        const VA: u64 = 0x5e00_0000;
        static SPACE: AtomicU64 = AtomicU64::new(0);
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn note(what: RoomFor) {
            let space = SPACE.load(Ordering::Relaxed);
            if what == (RoomFor::Page { space, va: VA }) {
                ASKED.fetch_add(1, Ordering::Relaxed);
            }
        }

        // SAFETY: the kernel page tables and the direct map are up, and no CPU loads this
        // address space.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no memory for an address space");
        };
        SPACE.store(space.identity(), Ordering::Relaxed);
        let mode = zone_reclaim_mode();
        let Some(before) = set_make_room_hook(note) else {
            return TestResult::Fail("nothing makes room for a task");
        };
        let asked = |mode, user| {
            set_zone_reclaim_mode(mode);
            ASKED.store(0, Ordering::Relaxed);
            let resolved = demand_page(&space, VirtAddr::new(VA), user, false).is_ok();
            (resolved, ASKED.load(Ordering::Relaxed))
        };
        let seen = [asked(1, true), asked(5, true), asked(5, false)];
        set_zone_reclaim_mode(mode);
        set_make_room_hook(before);
        if seen != [(false, 0), (false, 1), (false, 1)] {
            return TestResult::Fail("no room is made first for the page of a fault");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("frame/reclaim_wait", smoke_reclaim_makes_room_for_any_fault);

    /// A refused task reclaims itself first and tries again at once if that freed
    /// something. The next time it waits, however much it could free, and it waits at
    /// once when it freed nothing.
    fn smoke_reclaim_wait_takes_turns() -> TestResult {
        use core::cell::RefCell;

        let run = |frees: bool| {
            let steps = RefCell::new(alloc::vec::Vec::new());
            let mut tries = 0;
            let mut reclaimed = false;
            let result = retry_after_pressure(
                || {
                    tries += 1;
                    match tries {
                        5 => Ok(()),
                        _ => Err(AddressSpaceError::ReclaimPressure(next_ticket(0))),
                    }
                },
                |_| {
                    reclaim_or_wait(
                        &mut reclaimed,
                        || {
                            steps.borrow_mut().push('r');
                            frees
                        },
                        || {
                            steps.borrow_mut().push('w');
                            true
                        },
                    )
                },
                |_| false,
            );
            (result, steps.into_inner())
        };
        if run(true) != (Ok(()), alloc::vec!['r', 'w', 'r', 'w']) {
            return TestResult::Fail("a task that frees memory does not reclaim and wait in turn");
        }
        if run(false) != (Ok(()), alloc::vec!['r', 'w', 'w', 'r', 'w', 'w']) {
            return TestResult::Fail("a task that frees nothing does not wait at once");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/reclaim_wait", smoke_reclaim_wait_takes_turns);

    unsafe fn clone_raw(data: *const ()) -> RawWaker {
        RawWaker::new(data, &TEST_VTABLE)
    }
    unsafe fn wake_raw(_data: *const ()) {
        WAKES.fetch_add(1, Ordering::Relaxed);
    }
    unsafe fn wake_by_ref_raw(_data: *const ()) {
        WAKES.fetch_add(1, Ordering::Relaxed);
    }
    unsafe fn drop_raw(_data: *const ()) {}

    static TEST_VTABLE: RawWakerVTable =
        RawWakerVTable::new(clone_raw, wake_raw, wake_by_ref_raw, drop_raw);

    fn counting_waker() -> Waker {
        // SAFETY: TEST_VTABLE never dereferences the inert data pointer and
        // owns no resource requiring destruction.
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &TEST_VTABLE)) }
    }

    fn next_ticket(node: usize) -> ReclaimTicket {
        let current = RECLAIM_COMPLETED[node].load(Ordering::Relaxed);
        ReclaimTicket {
            node,
            sequence: if current == 0x3fff_ffff {
                1
            } else {
                current + 1
            },
            memcg: false,
            constraint: Constraint::None,
        }
    }

    fn smoke_reclaim_wait_registration_is_lost_wake_free() -> TestResult {
        const NODE: usize = FRAME_MAX_NUMA_NODES - 1;
        WAKES.store(0, Ordering::Relaxed);
        let ticket = next_ticket(NODE);
        let mut waiter = core::pin::pin!(ReclaimWaiter::new(ticket, counting_waker()));
        let registration = match register_waiter(waiter.as_mut()) {
            RegisterResult::Armed(registration) => registration,
            RegisterResult::RetryNow => {
                return TestResult::Fail("reclaim waiter could not register")
            }
        };
        // An overlapping cycle on another node cannot satisfy this request.
        notify_reclaim_progress(next_ticket(NODE - 1));
        if WAKES.load(Ordering::Relaxed) != 0 {
            drop(registration);
            return TestResult::Fail("unrelated reclaim completion woke a waiter");
        }
        notify_reclaim_progress(ticket);
        if WAKES.load(Ordering::Relaxed) != 1 {
            drop(registration);
            return TestResult::Fail("reclaim progress did not wake an armed fault waiter");
        }
        drop(registration);

        // Completion before prepare-to-wait must force an immediate retry,
        // not leave a waker installed for a cycle that already ended.
        let completed = next_ticket(NODE);
        notify_reclaim_progress(completed);
        let mut late = core::pin::pin!(ReclaimWaiter::new(completed, counting_waker()));
        match register_waiter(late.as_mut()) {
            RegisterResult::RetryNow => {}
            RegisterResult::Armed(registration) => {
                drop(registration);
                return TestResult::Fail("stale generation armed a sleeping waiter");
            }
        }
        if late.linked.get().is_some() {
            return TestResult::Fail("a retried waiter stayed linked");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame", smoke_reclaim_wait_registration_is_lost_wake_free);

    /// A free that lifts the node above its high watermark wakes
    /// its allocation waiters without completing their reclaim
    /// ticket (no cycle ran, so no OOM authority is consumed).
    fn smoke_free_above_high_wakes_waiters() -> TestResult {
        const NODE: usize = FRAME_MAX_NUMA_NODES - 1;
        WAKES.store(0, Ordering::Relaxed);
        let _ = narf_memory::reclaim::take_free_above_high_nodes();
        let ticket = next_ticket(NODE);
        let mut waiter = core::pin::pin!(ReclaimWaiter::new(ticket, counting_waker()));
        let registration = match register_waiter(waiter.as_mut()) {
            RegisterResult::Armed(registration) => registration,
            RegisterResult::RetryNow => {
                return TestResult::Fail("reclaim waiter could not register")
            }
        };
        narf_memory::reclaim::__test_note_free_above_high(NODE);
        wake_waiters_above_high();
        let wakes = WAKES.load(Ordering::Relaxed);
        let completed = ticket_completed(ticket);
        drop(registration);
        if wakes != 1 {
            return TestResult::Fail("free above high did not wake the waiter");
        }
        if completed {
            return TestResult::Fail("free above high completed the reclaim ticket");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/reclaim_wait", smoke_free_above_high_wakes_waiters);

    /// More fault waiters than the old fixed table held (one slot per task
    /// the scheduler could admit) all park on one reclaim cycle and all wake
    /// when it completes. Linux parks a reclaim-throttled task on a wait
    /// queue (`reclaim_throttle` → `pgdat->reclaim_wait`), which has no
    /// capacity; with task admission sized from RAM neither may this.
    fn smoke_reclaim_wait_has_no_waiter_capacity() -> TestResult {
        const NODE: usize = FRAME_MAX_NUMA_NODES - 1;
        const WAITERS: usize = 1100;
        WAKES.store(0, Ordering::Relaxed);
        let ticket = next_ticket(NODE);
        let mut waiters = (0..WAITERS)
            .map(|_| alloc::boxed::Box::pin(ReclaimWaiter::new(ticket, counting_waker())))
            .collect::<alloc::vec::Vec<_>>();
        let mut registrations = alloc::vec::Vec::with_capacity(WAITERS);
        for waiter in waiters.iter_mut() {
            match register_waiter(waiter.as_mut()) {
                RegisterResult::Armed(registration) => registrations.push(registration),
                RegisterResult::RetryNow => {
                    drop(registrations);
                    return TestResult::Fail("an unfinished reclaim cycle forced a retry");
                }
            }
        }
        notify_reclaim_progress(ticket);
        let woken = WAKES.load(Ordering::Relaxed);
        // Entries stay linked until their owners resume; publishing the same
        // completed sequence again must not wake any of them twice.
        notify_reclaim_progress(ticket);
        let rewoken = WAKES.load(Ordering::Relaxed) - woken;
        let any_waiter = shortage_of_waiters(ticket, |_| true).is_some();
        let none_short = shortage_of_waiters(ticket, |_| false).is_none();
        let waits = waiter_for(ticket, Constraint::None);
        drop(registrations);
        if woken != WAITERS {
            return TestResult::Fail("reclaim progress did not wake every waiter");
        }
        if rewoken != 0 {
            return TestResult::Fail("one completion woke an entry twice");
        }
        if !any_waiter || shortage_of_waiters(ticket, |_| true).is_some() {
            return TestResult::Fail("shortage_of_waiters did not track the linked waiters");
        }
        if !none_short {
            return TestResult::Fail("a waiter that could go on is short of memory");
        }
        if waits != Some(narf_scheduler::current_task_id().raw())
            || waiter_for(ticket, Constraint::None).is_some()
        {
            return TestResult::Fail("the task that waits is not known, or one that does not is");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "frame/reclaim_wait",
        smoke_reclaim_wait_has_no_waiter_capacity
    );

    /// A pause ends at its time, other waits go on, and the timer has no more to do once
    /// no pause is left.
    fn smoke_reclaim_wait_pause_has_an_end() -> TestResult {
        const NODE: usize = FRAME_MAX_NUMA_NODES - 1;
        WAKES.store(0, Ordering::Relaxed);
        let ticket = next_ticket(NODE);
        // The timer does not run for these: nobody has started it.
        let mut pause = core::pin::pin!(ReclaimWaiter::until(ticket, counting_waker(), 1_000));
        let mut wait = core::pin::pin!(ReclaimWaiter::new(ticket, counting_waker()));
        let pause = register_waiter(pause.as_mut());
        let wait = register_waiter(wait.as_mut());
        // Whether each goes on although something else woke its task before the time.
        let sleeps_on = |armed: &RegisterResult<'_>| match armed {
            RegisterResult::RetryNow => false,
            RegisterResult::Armed(registration) => !registration.waiter.is_over(999),
        };
        let early = [sleeps_on(&pause), sleeps_on(&wait)];
        let mut seen = [(0, false); 2];
        for (now, seen) in [999, 1_000].into_iter().zip(&mut seen) {
            wake_those(NODE, |waiter| waiter.until <= now);
            *seen = (WAKES.load(Ordering::Relaxed), has_pauses(NODE));
        }
        let ended = !sleeps_on(&pause);
        drop((pause, wait));
        if seen != [(0, true), (1, false)] {
            return TestResult::Fail("not just the pause ended, or not at its time");
        }
        if early != [true, false] || !ended {
            return TestResult::Fail("a wake from before ended the pause, or none did");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/reclaim_wait", smoke_reclaim_wait_pause_has_an_end);

    /// A kill is for the nodes that a waiter cannot do without: those that still
    /// have nothing, and not a memory cgroup's limit.
    fn smoke_reclaim_wait_kill_goes_by_the_waiters_nodes() -> TestResult {
        const NODE: usize = FRAME_MAX_NUMA_NODES - 1;
        let ticket = next_ticket(NODE);
        let bound = Constraint::MemoryPolicy(1 << NODE);
        let short = |tickets: [ReclaimTicket; 2]| {
            let [first, second] = tickets;
            let mut first = core::pin::pin!(ReclaimWaiter::new(first, counting_waker()));
            let mut second = core::pin::pin!(ReclaimWaiter::new(second, counting_waker()));
            let first = register_waiter(first.as_mut());
            let second = register_waiter(second.as_mut());
            let found = shortage_of_waiters(ticket, |what| what != Constraint::None);
            drop((first, second));
            found
        };
        let limited = ReclaimTicket {
            constraint: bound,
            ..ticket
        };
        // Only the second one is short.
        if short([ticket, limited]) != Some(bound) {
            return TestResult::Fail("a full node was not found behind another waiter");
        }
        let at_limit = ReclaimTicket {
            memcg: true,
            ..limited
        };
        if short([ticket, at_limit]).is_some() {
            return TestResult::Fail("a cgroup's limit counts as a shortage of the machine");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "frame/reclaim_wait",
        smoke_reclaim_wait_kill_goes_by_the_waiters_nodes
    );

    fn smoke_reclaim_wait_goes_on_until_there_is_room() -> TestResult {
        let ticket = ReclaimTicket {
            node: 0,
            sequence: 1,
            memcg: false,
            constraint: Constraint::None,
        };
        // Neither the machine's shortage nor a cgroup's limit fails a fault,
        // however often others are faster.
        for memcg in [false, true] {
            let mut attempts = 0usize;
            let result = retry_after_pressure(
                || {
                    attempts += 1;
                    if attempts <= 3 * MAX_RECLAIM_RETRIES {
                        Err(AddressSpaceError::ReclaimPressure(ReclaimTicket {
                            memcg,
                            ..ticket
                        }))
                    } else {
                        Ok(())
                    }
                },
                |_| true,
                |_| false,
            );
            if result.is_err() {
                return TestResult::Fail("a fault gave up while memory was short");
            }
            // Should a signal end it, user mode makes the access again.
            if !refused_for_now(Err(AddressSpaceError::ReclaimPressure(ReclaimTicket {
                memcg,
                ..ticket
            }))) {
                return TestResult::Fail("a shortage of memory counts as a bad access");
            }
        }
        if refused_for_now(Ok(())) || refused_for_now(Err(AddressSpaceError::Unmapped)) {
            return TestResult::Fail("a settled fault counts as refused for now");
        }

        let mut nonpressure_attempts = 0usize;
        let mut waited = false;
        let result = retry_after_pressure(
            || {
                nonpressure_attempts += 1;
                Err(AddressSpaceError::Unmapped)
            },
            |_| {
                waited = true;
                true
            },
            |_| false,
        );
        if result != Err(AddressSpaceError::Unmapped) || nonpressure_attempts != 1 || waited {
            return TestResult::Fail("a genuine unmapped fault entered reclaim backpressure");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame", smoke_reclaim_wait_goes_on_until_there_is_room);

    fn smoke_reclaim_wait_fatal_signal_aborts_after_single_wake() -> TestResult {
        let ticket = ReclaimTicket {
            node: 0,
            sequence: 1,
            memcg: false,
            constraint: Constraint::None,
        };
        let fatal = core::cell::Cell::new(false);
        let mut attempts = 0usize;
        let mut waits = 0usize;
        let result = retry_after_pressure(
            || {
                attempts += 1;
                Err(AddressSpaceError::ReclaimPressure(ticket))
            },
            |_| {
                waits += 1;
                // Model SIGKILL waking the parked stackful continuation.
                fatal.set(true);
                true
            },
            |_| fatal.get(),
        );
        if result == Err(AddressSpaceError::ReclaimPressure(ticket)) && attempts == 1 && waits == 1
        {
            TestResult::Pass
        } else {
            TestResult::Fail("fatal signal retried reclaim after its one wake")
        }
    }
    kernel_test_in!(
        "frame",
        smoke_reclaim_wait_fatal_signal_aborts_after_single_wake
    );

    fn smoke_reclaim_no_wait_never_parks_or_retries() -> TestResult {
        let ticket = ReclaimTicket {
            node: 0,
            sequence: 1,
            memcg: false,
            constraint: Constraint::None,
        };
        let mut attempts = 0usize;
        let mut waits = 0usize;
        let result = retry_after_pressure(
            || {
                attempts += 1;
                Err(AddressSpaceError::ReclaimPressure(ticket))
            },
            // As `park_until_reclaim` where the fault may not sleep.
            |_| {
                waits += 1;
                false
            },
            |_| false,
        );
        if result == Err(AddressSpaceError::ReclaimPressure(ticket)) && attempts == 1 && waits == 1
        {
            TestResult::Pass
        } else {
            TestResult::Fail("a fault that may not sleep was retried")
        }
    }
    kernel_test_in!("frame", smoke_reclaim_no_wait_never_parks_or_retries);
}

/// Reclaim fault-waiter core: no waiters is a no-op, a ticket at or behind
/// the served ticket wakes immediately, a zero timeout parks until the next
/// reclaim cycle, and a bounded timeout parks with a deadline so a stuck
/// node cannot hang a fault forever.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimFaultWaiterInput {
    /// waiters.
    pub waiters: u32,
    /// ticket.
    pub ticket: u64,
    /// served ticket.
    pub served_ticket: u64,
    /// timeout ms.
    pub timeout_ms: u64,
}

/// Outcome of the fault waiter wake decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimFaultWaiterDecision {
    /// Wake.
    Wake,
    /// Park.
    Park,
    /// ParkWithTimeout.
    ParkWithTimeout,
    /// NoWaiters.
    NoWaiters,
}

/// Decide the reclaim waiter outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_reclaim_fault_waiter(input: ReclaimFaultWaiterInput) -> ReclaimFaultWaiterDecision {
    if input.waiters == 0 {
        return ReclaimFaultWaiterDecision::NoWaiters;
    }
    if input.ticket <= input.served_ticket {
        return ReclaimFaultWaiterDecision::Wake;
    }
    if input.timeout_ms == 0 {
        return ReclaimFaultWaiterDecision::Park;
    }
    ReclaimFaultWaiterDecision::ParkWithTimeout
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn reclaim_fault_waiter_decision_code(decision: ReclaimFaultWaiterDecision) -> u32 {
    match decision {
        ReclaimFaultWaiterDecision::Wake => 0,
        ReclaimFaultWaiterDecision::Park => 1,
        ReclaimFaultWaiterDecision::ParkWithTimeout => 2,
        ReclaimFaultWaiterDecision::NoWaiters => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn reclaim_fault_waiter_is_refusal(decision: ReclaimFaultWaiterDecision) -> bool {
    let _ = decision;
    false
}

#[cfg(feature = "kernel-test")]
mod reclaim_fault_waiter_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_reclaim_fault_waiter_wave3700() -> TestResult {
        if decide_reclaim_fault_waiter(ReclaimFaultWaiterInput {
            waiters: 0,
            ticket: 1,
            served_ticket: 0,
            timeout_ms: 100,
        }) != ReclaimFaultWaiterDecision::NoWaiters
        {
            return TestResult::Fail("reclaim-waiter decision wrong");
        }
        if decide_reclaim_fault_waiter(ReclaimFaultWaiterInput {
            waiters: 2,
            ticket: 3,
            served_ticket: 3,
            timeout_ms: 100,
        }) != ReclaimFaultWaiterDecision::Wake
        {
            return TestResult::Fail("reclaim-waiter decision wrong");
        }
        if decide_reclaim_fault_waiter(ReclaimFaultWaiterInput {
            waiters: 2,
            ticket: 4,
            served_ticket: 3,
            timeout_ms: 0,
        }) != ReclaimFaultWaiterDecision::Park
        {
            return TestResult::Fail("reclaim-waiter decision wrong");
        }
        if decide_reclaim_fault_waiter(ReclaimFaultWaiterInput {
            waiters: 2,
            ticket: 4,
            served_ticket: 3,
            timeout_ms: 100,
        }) != ReclaimFaultWaiterDecision::ParkWithTimeout
        {
            return TestResult::Fail("reclaim-waiter decision wrong");
        }
        if reclaim_fault_waiter_decision_code(ReclaimFaultWaiterDecision::Wake) != 0 {
            return TestResult::Fail("reclaim-waiter decision code wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/src", smoke_reclaim_fault_waiter_wave3700);
}
