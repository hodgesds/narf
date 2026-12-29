// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: mm/page_alloc.c (`__alloc_pages_slowpath`, `should_reclaim_retry`,
// `should_compact_retry`, `__alloc_pages_may_oom`, `fs_reclaim_acquire`), mm/oom_kill.c
// (`out_of_memory`), include/linux/sched/mm.h (`might_alloc`).

//! What an allocation of the kernel does when memory is short.
//!
//! `GlobalAlloc` has no place for the flags of Linux, so the context stands for them
//! ([`crate::context`]). A task that may sleep has what `GFP_KERNEL` gives there: its
//! allocation stops at the `min` mark, takes pages back itself, waits while others get
//! on, asks for the OOM killer, and begins again. A block of up to
//! `1 <<` [`COSTLY_ORDER`] pages does not fail as long as there is something to be had
//! from any of that; a larger one is tried once more after one round.
//!
//! Whoever may not sleep does not come here: an interrupt, the holder of a spinlock or
//! of anything else that keeps the CPU, a plain task on the stack of the executor, and
//! work that runs on top of a waiting task. They have the pages below the `min` mark,
//! which is what the others leave alone for them. So has reclaim itself, down to the
//! last page.
//!
//! A task with a real-time or a deadline policy has the upper half of the reserve before it
//! waits, for memory of the kernel and of programs (`alloc_flags_slowpath`).
//!
//! What reclaim for the allocation may enter is said by the scopes around it.
//!
//! | Scope | Clean pages | Swap | Caches of filesystems, OOM killer |
//! |---|---|---|---|
//! | none | yes | yes | yes |
//! | `NO_FS` | yes | yes | no |
//! | `NO_IO` | yes | no | no |
//!
//! **Where the OOM killer is not asked** the allocation goes on until others have made
//! room, as in Linux (`out_of_memory`). Those others may be waiting for what the caller
//! holds, and here the memory of a process that was killed comes back only when its tasks
//! have ended, for which they may need the same. So after [`OTHERS_NS`], as long as a
//! process has to end before the next one is taken, the caller has a page of the reserve.
//!
//! **With nobody left to kill** the kernel panics, as Linux does: nothing would ever
//! change. As long as somebody who was killed still has memory that is not so. If one has
//! not ended in its time, it may be waiting for what the caller holds: then the caller has
//! a page of the reserve too, or is refused if there is none.
//!
//! **Locks.** The caller may hold locks whose holders sleep, but none that reclaim
//! waits for, and that goes unnoticed until memory is short. So a kernel that checks the
//! order of locks takes a class of them, `fs_reclaim`, for every pass of reclaim that may
//! enter a filesystem, and for a moment in each allocation that could begin one
//! ([`might_reclaim`]). A lock that is held in the second and taken in the first closes
//! a circle, whether memory is short or not.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::buddy::Zone;
use crate::context::{self, AllocFlags, MemallocScope};
use crate::direct_reclaim::{reclaim_for_kernel, Caller};
use crate::frame::{AllocContext, FrameAllocError, PhysFrame};
use crate::oom::{ReclaimRetries, Relief};
use crate::reclaim::{could_reclaim_enough, request_reclaim_ticket_in, Constraint, ReclaimTicket};

/// The largest block that reclaim is repeated for (`PAGE_ALLOC_COSTLY_ORDER`).
pub const COSTLY_ORDER: u8 = 3;

/// Rounds that free pages, but not a block of the size that is wanted, before the OOM
/// killer is asked (`MAX_COMPACT_RETRIES`).
const MAX_COMPACT_RETRIES: u32 = 16;

/// How long a round waits that got nowhere (`schedule_timeout_uninterruptible(1)`), and
/// one that got nowhere while pages of files are being written
/// (`VMSCAN_THROTTLE_WRITEBACK`).
const PAUSE_MS: u64 = 1;
const WRITES_MS: u64 = 100;

/// How often a task that is killed, or exits, waits for a page of the reserve.
const PAUSES_OF_THE_DYING: u32 = 100;

/// How long an allocation that nobody is killed for leaves it to others to make room. A
/// process that was killed has as long to end.
const OTHERS_NS: u64 = crate::oom::VICTIM_NS;

/// How long an allocation may take before the log says so, and how long the log then says
/// nothing of others (`ALLOC_STALL_WARN_MSECS`). As long it says nothing of others after
/// one that failed (`nopage_rs` in `warn_alloc`).
const STALL_NS: u64 = 10_000_000_000;

/// An allocation as the log tells of it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub order: u8,
    /// The restrictions it runs under.
    pub flags: AllocFlags,
    /// Only memory below 4 GiB will do.
    pub low: bool,
    /// The task whose allocation it is, if that is not the one that runs; 0 if it is, or if
    /// nobody knows.
    pub task: u64,
}

/// What the log is told of an allocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// It has taken so many seconds (`check_alloc_stall_warn`).
    Stall(u64),
    /// It failed (`warn_alloc`).
    Failure,
    /// Nobody is left to kill for it (`out_of_memory`). That is the end of the kernel, but
    /// not in a test.
    Deadlock,
}

/// What this crate, which knows no tasks, has the one whose allocation was refused do.
#[derive(Copy, Clone, Debug)]
pub struct Waiter {
    /// Whether it may sleep where it is.
    pub may_wait: fn() -> bool,
    /// Whether it was killed or exits, so that its memory comes back once it goes on
    /// (`task_will_free_mem`).
    pub is_dying: fn() -> bool,
    /// Whether it has a real-time or a deadline policy (`rt_or_dl_task`). Asked under any
    /// lock.
    pub is_realtime: fn() -> bool,
    /// Reclaim with the rights of the kernel, as far as its stack allows.
    pub reclaim: fn(&mut dyn FnMut(Caller)),
    /// Sleep until the cycle of the ticket is over, for so many milliseconds at most.
    pub pause: fn(ReclaimTicket, u64),
    /// Let others have the CPU between two rounds (`cond_resched`).
    pub resched: fn(),
    /// The pages of files that are not written yet, and those written since boot.
    pub writes: fn() -> (usize, u64),
    /// Have a process killed for an allocation, unless there is memory by now.
    pub kill: fn(Request) -> Relief,
    /// Nanoseconds since boot.
    pub now: fn() -> u64,
    /// Tell the log of an allocation.
    pub report: fn(Trouble, Request),
}

static WAITER: AtomicPtr<Waiter> = AtomicPtr::new(core::ptr::null_mut());

/// Install what a task waits with. Before that no allocation of the kernel waits.
/// Returns the one that was there, for a test to put back.
pub fn install_waiter(waiter: Option<&'static Waiter>) -> Option<&'static Waiter> {
    let waiter = waiter.map_or(core::ptr::null_mut(), |waiter| {
        core::ptr::from_ref(waiter).cast_mut()
    });
    // SAFETY: only this stores there, null or a `&'static Waiter`.
    unsafe { WAITER.swap(waiter, Ordering::AcqRel).as_ref() }
}

/// What the caller can wait for memory with, if it may.
pub(crate) fn waiter() -> Option<&'static Waiter> {
    if !context::alloc_flags().may_wait() {
        return None;
    }
    // SAFETY: as in `install_waiter`.
    let waiter = unsafe { WAITER.load(Ordering::Acquire).as_ref() }?;
    (waiter.may_wait)().then_some(waiter)
}

/// Whether the caller may wait for memory, and is killed or exits.
pub(crate) fn is_dying() -> bool {
    waiter().is_some_and(|waiter| (waiter.is_dying)())
}

/// Whether the one that reclaims was killed or exits. Unlike [`is_dying`] it may be asked
/// inside of a pass.
pub(crate) fn reclaimer_is_dying() -> bool {
    // SAFETY: as in `install_waiter`.
    unsafe { WAITER.load(Ordering::Acquire).as_ref() }.is_some_and(|waiter| (waiter.is_dying)())
}

/// Nanoseconds since boot, 0 before anybody can wait.
pub(crate) fn now() -> u64 {
    // SAFETY: as in `install_waiter`.
    unsafe { WAITER.load(Ordering::Acquire).as_ref() }.map_or(0, |waiter| (waiter.now)())
}

/// Whether the caller may sleep, but is a task with a real-time or a deadline policy.
pub(crate) fn is_realtime() -> bool {
    // SAFETY: as in `install_waiter`.
    let waiter = unsafe { WAITER.load(Ordering::Acquire).as_ref() };
    context::alloc_flags().may_wait() && waiter.is_some_and(|waiter| (waiter.is_realtime)())
}

/// What is to be had.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Wanted {
    /// The node to begin on.
    pub node: usize,
    pub order: u8,
    /// Only memory below 4 GiB will do, on a machine with more. No process is killed for
    /// that (`ac->highest_zoneidx < ZONE_NORMAL`).
    pub low: bool,
}

type Answer = Result<PhysFrame, FrameAllocError>;

/// When the log was last told of an allocation that takes long, and of one that failed; 0
/// before that.
static STALL_SAID_AT: AtomicU64 = AtomicU64::new(0);
static FAILURE_SAID_AT: AtomicU64 = AtomicU64::new(0);

/// Tell the log of an allocation, if it has not heard of one for [`STALL_NS`] at `now`.
fn say_seldom(waiter: &Waiter, said_at: &AtomicU64, now: u64, trouble: Trouble, request: Request) {
    let said = said_at.load(Ordering::Relaxed);
    let is_due = said == 0 || now.saturating_sub(said) >= STALL_NS;
    // Of several at once one says it.
    if is_due
        && said_at
            .compare_exchange(said, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        report(waiter, trouble, request);
    }
}

fn report(waiter: &Waiter, trouble: Trouble, request: Request) {
    let _scope = MemallocScope::reclaim();
    (waiter.report)(trouble, request);
}

/// `check_alloc_stall_warn`
fn say_if_stalled(waiter: &Waiter, began: u64, request: Request) {
    let now = (waiter.now)();
    let stalled = now.saturating_sub(began);
    if stalled >= STALL_NS {
        let trouble = Trouble::Stall(stalled / 1_000_000_000);
        say_seldom(waiter, &STALL_SAID_AT, now, trouble, request);
    }
}

/// `answer`, the last one, of which the log hears if it is a refusal (`warn_alloc`).
fn say_if_failed(waiter: &Waiter, request: Request, answer: Answer) -> Answer {
    if answer.is_err() {
        let now = (waiter.now)();
        say_seldom(waiter, &FAILURE_SAID_AT, now, Trouble::Failure, request);
    }
    answer
}

/// `__alloc_pages_slowpath`: `attempt` was refused or would be, so make room until it is
/// not.
#[cold]
#[inline(never)]
pub(crate) fn alloc(
    waiter: &Waiter,
    wanted: Wanted,
    attempt: &mut dyn FnMut(AllocContext) -> Answer,
) -> Answer {
    let request = Request {
        order: wanted.order,
        flags: context::alloc_flags(),
        low: wanted.low,
        task: 0,
    };
    let answer = alloc_or_give_up(waiter, wanted, request, attempt);
    say_if_failed(waiter, request, answer)
}

fn alloc_or_give_up(
    waiter: &Waiter,
    wanted: Wanted,
    request: Request,
    attempt: &mut dyn FnMut(AllocContext) -> Answer,
) -> Answer {
    let Wanted { node, order, low } = wanted;
    let costly = order > COSTLY_ORDER;
    let zone = if low { Zone::Dma32 } else { Zone::Normal };
    let may_kill = request.flags.may_enter_fs() && !low;
    let mut retries = ReclaimRetries::new();
    let mut without_a_block = 0;
    let mut pauses = None;
    // `throttle_direct_reclaim` has a task wait for kswapd when hardly anything is left,
    // and then reclaim all the same: without that its rounds would say nothing of what
    // there is to free. A large block has no second round to do that in.
    let mut has_waited = costly;
    let began = (waiter.now)();
    loop {
        let ticket = match attempt(AllocContext::KernelWaits) {
            Err(FrameAllocError::ReservePressure(ticket)) => Some(ticket),
            Err(FrameAllocError::Exhausted) => {
                request_reclaim_ticket_in(node, zone, 1 << order, may_kill && !costly)
            }
            answer => return answer,
        };
        let Some(ticket) = ticket else {
            return attempt(AllocContext::Kernel);
        };
        if let Some(left) = &mut pauses {
            // `oom_reserves_allowed`: the sooner it is gone the better.
            let answer = attempt(AllocContext::Kernel);
            if answer.is_ok() || *left == 0 {
                return answer;
            }
            *left -= 1;
            sleep(waiter, ticket, PAUSE_MS);
            continue;
        }
        say_if_stalled(waiter, began, request);
        let mut freed = 0;
        (waiter.reclaim)(&mut |caller| {
            let caller = Caller {
                kernel_thread: caller.kernel_thread || has_waited,
                ..caller
            };
            freed = reclaim_for_kernel(ticket, caller, zone);
        });
        if costly {
            return attempt(AllocContext::KernelWaits);
        }
        if (waiter.is_dying)() {
            pauses = Some(PAUSES_OF_THE_DYING);
            continue;
        }
        has_waited = freed == 0;
        if freed != 0 {
            without_a_block += 1;
            // For a page it is enough that others may have been faster. Pages were moved
            // together for a block, which may help the next time (`should_compact_retry`).
            if (order == 0 && !low) || without_a_block <= MAX_COMPACT_RETRIES {
                retries.restart();
                // Others may take all that is freed here, for long.
                resched(waiter);
                continue;
            }
        } else {
            // `should_reclaim_retry`
            let (unwritten, written) = (waiter.writes)();
            if retries.again(could_reclaim_enough(Constraint::None, unwritten), written) {
                sleep(
                    waiter,
                    ticket,
                    if unwritten != 0 { WRITES_MS } else { PAUSE_MS },
                );
                continue;
            }
        }
        if low {
            return attempt(AllocContext::KernelWaits);
        }
        if may_kill {
            // Reclaim or others may have made one (`__alloc_pages_may_oom`).
            if let Ok(frame) = attempt(AllocContext::KernelWaits) {
                return Ok(frame);
            }
            match kill(waiter, request) {
                Relief::Killed(_) | Relief::Underway => {}
                Relief::Overdue | Relief::Disabled => return attempt(AllocContext::Kernel),
                Relief::NoVictim => {
                    // The last look before the end.
                    if let Ok(frame) = attempt(AllocContext::KernelWaits) {
                        return Ok(frame);
                    }
                    report(waiter, Trouble::Deadlock, request);
                    return attempt(AllocContext::Kernel);
                }
            }
        } else if (waiter.now)().saturating_sub(began) >= OTHERS_NS {
            if let Ok(frame) = attempt(AllocContext::Kernel) {
                return Ok(frame);
            }
        }
        without_a_block = 0;
        retries.restart();
        sleep(waiter, ticket, PAUSE_MS);
    }
}

fn sleep(waiter: &Waiter, ticket: ReclaimTicket, ms: u64) {
    let _scope = MemallocScope::reclaim();
    (waiter.pause)(ticket, ms);
}

fn resched(waiter: &Waiter) {
    let _scope = MemallocScope::reclaim();
    (waiter.resched)();
}

fn kill(waiter: &Waiter, request: Request) -> Relief {
    let _scope = MemallocScope::reclaim();
    (waiter.kill)(request)
}

/// The lock class `fs_reclaim`. The list of the sleeping locks that a stack holds
/// belongs to the scheduler.
#[derive(Copy, Clone, Debug)]
pub struct ReclaimClass {
    /// Run something with the class held.
    pub hold: fn(&mut dyn FnMut()),
    /// Take it for a moment, if the caller holds a sleeping lock.
    pub touch: fn(),
}

static RECLAIM_CLASS: AtomicPtr<ReclaimClass> = AtomicPtr::new(core::ptr::null_mut());

/// Install the class, in a kernel that checks the order of locks.
pub fn install_reclaim_class(class: &'static ReclaimClass) {
    RECLAIM_CLASS.store(core::ptr::from_ref(class).cast_mut(), Ordering::Release);
}

fn reclaim_class() -> Option<&'static ReclaimClass> {
    // SAFETY: only `install_reclaim_class` stores there, a `&'static ReclaimClass`.
    unsafe { RECLAIM_CLASS.load(Ordering::Acquire).as_ref() }
}

/// `might_alloc`: the caller allocates, and if memory were short it might reclaim. Says
/// nothing for one that may not, or whose reclaim enters no filesystem.
#[inline]
pub fn might_reclaim() {
    if narf_lib::lockdep::CHECKED {
        might_reclaim_checked();
    }
}

#[inline(never)]
fn might_reclaim_checked() {
    let flags = context::alloc_flags();
    if flags.may_enter_fs() && !flags.contains(AllocFlags::NO_WAIT) {
        if let Some(class) = reclaim_class() {
            (class.touch)();
        }
    }
}

/// Run one pass of reclaim, with the class held if it may enter a filesystem
/// (`fs_reclaim_acquire`). What it allocates does not reclaim again.
pub fn as_reclaim<R>(enters_fs: bool, pass: impl FnOnce() -> R) -> R {
    let mut pass = Some(pass);
    let mut result = None;
    let mut run = || {
        let _scope = MemallocScope::reclaim();
        result = pass.take().map(|pass| pass());
    };
    let class = (narf_lib::lockdep::CHECKED && enters_fs).then(reclaim_class);
    match class.flatten() {
        Some(class) => (class.hold)(&mut run),
        None => run(),
    }
    result.expect("the pass ran")
}

#[cfg(feature = "kernel-test")]
mod tests {
    use core::sync::atomic::{AtomicU32, AtomicUsize};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::reclaim::{__test_swap_watermark_min as swap_min, user_memory_is_short};

    static RECLAIMS: AtomicU32 = AtomicU32::new(0);
    static PAUSES: AtomicU32 = AtomicU32::new(0);
    static KILLS: AtomicU32 = AtomicU32::new(0);
    static DEADLOCKS: AtomicU32 = AtomicU32::new(0);
    static FAILURES: AtomicU32 = AtomicU32::new(0);

    /// One that counts, frees nothing and has nobody to ask for a kill.
    const COUNTS: Waiter = Waiter {
        may_wait: || true,
        is_dying: || false,
        is_realtime: || false,
        reclaim: |_| {
            RECLAIMS.fetch_add(1, Ordering::Relaxed);
        },
        pause: |_, _| {
            PAUSES.fetch_add(1, Ordering::Relaxed);
        },
        resched: || {},
        writes: || (0, 0),
        kill: |_| {
            KILLS.fetch_add(1, Ordering::Relaxed);
            Relief::Disabled
        },
        now: || 0,
        report: |trouble, _| {
            let count = match trouble {
                Trouble::Deadlock => &DEADLOCKS,
                Trouble::Failure => &FAILURES,
                Trouble::Stall(_) => return,
            };
            count.fetch_add(1, Ordering::Relaxed);
        },
    };

    const PAGE: Wanted = Wanted {
        node: 0,
        order: 0,
        low: false,
    };

    /// Ask for `wanted`, which is there once `attempt` says so. Returns whether there was
    /// one, and how many attempts, passes of reclaim, pauses and kills it took.
    fn ask(
        waiter: &Waiter,
        wanted: Wanted,
        mut there: impl FnMut(AllocContext) -> bool,
    ) -> (bool, [u32; 4]) {
        for count in [&RECLAIMS, &PAUSES, &KILLS] {
            count.store(0, Ordering::Relaxed);
        }
        let mut attempts = 0;
        let answer = alloc(waiter, wanted, &mut |ctx| {
            attempts += 1;
            if there(ctx) {
                Ok(PhysFrame::new(crate::PhysAddr::new(0x1000)))
            } else {
                Err(FrameAllocError::Exhausted)
            }
        });
        let count = |count: &AtomicU32| count.load(Ordering::Relaxed);
        (
            answer.is_ok(),
            [attempts, count(&RECLAIMS), count(&PAUSES), count(&KILLS)],
        )
    }

    /// A page of the kernel does not fail while there is a process to kill, however long
    /// that takes, and does not come out of the reserve.
    fn smoke_slowpath_goes_on_until_there_is_a_page() -> TestResult {
        static VICTIMS: AtomicU32 = AtomicU32::new(0);
        VICTIMS.store(0, Ordering::Relaxed);
        let kills = Waiter {
            kill: |_| {
                KILLS.fetch_add(1, Ordering::Relaxed);
                VICTIMS.fetch_add(1, Ordering::Relaxed);
                Relief::Killed(2)
            },
            ..COUNTS
        };
        let mut reserve = false;
        let (got, [_, reclaims, pauses, kills]) = ask(&kills, PAGE, |ctx| {
            reserve |= ctx != AllocContext::KernelWaits;
            VICTIMS.load(Ordering::Relaxed) == 3
        });
        if !got || kills != 3 {
            return TestResult::Fail("a page was refused although others could be killed for it");
        }
        if reclaims < 3 || pauses < 3 {
            return TestResult::Fail(
                "a process was killed without reclaim before, or a wait after",
            );
        }
        if reserve {
            return TestResult::Fail("the reserve was used while the task could wait");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slowpath",
        smoke_slowpath_goes_on_until_there_is_a_page
    );

    /// With nobody left to kill the kernel ends, and only then. Where a process that was
    /// killed does not end, or where there is no OOM killer, it is a page of the reserve or
    /// none.
    fn smoke_slowpath_ends_without_a_victim() -> TestResult {
        let kills: [fn(Request) -> Relief; 3] = [
            |_| Relief::Overdue,
            |_| Relief::Disabled,
            |_| Relief::NoVictim,
        ];
        for (kill, ends) in kills.into_iter().zip([0, 0, 1]) {
            let waiter = Waiter { kill, ..COUNTS };
            DEADLOCKS.store(0, Ordering::Relaxed);
            let (got, _) = ask(&waiter, PAGE, |ctx| ctx == AllocContext::Kernel);
            if DEADLOCKS.load(Ordering::Relaxed) != ends {
                return TestResult::Fail("the kernel ends for the wrong want of a victim");
            }
            if !got {
                return TestResult::Fail("the reserve is not the last resort");
            }
            if ask(&waiter, PAGE, |_| false).0 {
                return TestResult::Fail("a page came from nowhere");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_ends_without_a_victim);

    /// The log hears of an allocation that takes very long, and not more often than it
    /// may take.
    fn smoke_slowpath_tells_of_a_stall() -> TestResult {
        static NOW: AtomicU64 = AtomicU64::new(0);
        static SAID: AtomicU32 = AtomicU32::new(0);
        static SECONDS: AtomicU64 = AtomicU64::new(0);
        const START: u64 = 1_000 * STALL_NS;
        NOW.store(START, Ordering::Relaxed);
        SAID.store(0, Ordering::Relaxed);
        let before = STALL_SAID_AT.swap(0, Ordering::Relaxed);
        let waits = Waiter {
            // Each pause takes two fifths of the time.
            pause: |_, _| {
                NOW.fetch_add(STALL_NS * 2 / 5, Ordering::Relaxed);
            },
            now: || NOW.load(Ordering::Relaxed),
            report: |trouble, request| {
                let expected = Request {
                    flags: AllocFlags::NO_FS,
                    ..Request::default()
                };
                if let (Trouble::Stall(seconds), true) = (trouble, request == expected) {
                    SAID.fetch_add(1, Ordering::Relaxed);
                    SECONDS.store(seconds, Ordering::Relaxed);
                }
            },
            ..COUNTS
        };
        let took = |fifths: u64| {
            let until = NOW.load(Ordering::Relaxed) + fifths * STALL_NS / 5;
            let _scope = MemallocScope::nofs();
            // No page of the reserve for it, which would end the wait.
            ask(&waits, PAGE, |ctx| {
                ctx != AllocContext::Kernel && NOW.load(Ordering::Relaxed) >= until
            });
            SAID.swap(0, Ordering::Relaxed)
        };
        let said = [took(4), took(12)];
        STALL_SAID_AT.store(before, Ordering::Relaxed);
        // The second is said to take 12 seconds, and is over before that can be said again.
        if said != [0, 1] || SECONDS.load(Ordering::Relaxed) != 12 {
            return TestResult::Fail("the log heard of the wrong stalls");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_tells_of_a_stall);

    /// The log hears of an allocation that failed, and of no other for a while.
    fn smoke_slowpath_tells_of_a_failure() -> TestResult {
        static NOW: AtomicU64 = AtomicU64::new(0);
        const START: u64 = 1_000 * STALL_NS;
        let fails = Waiter {
            now: || NOW.load(Ordering::Relaxed),
            ..COUNTS
        };
        let before = FAILURE_SAID_AT.swap(0, Ordering::Relaxed);
        FAILURES.store(0, Ordering::Relaxed);
        let said = [(0, false), (0, true), (1, false), (STALL_NS, false)].map(|(after, there)| {
            NOW.store(START + after, Ordering::Relaxed);
            ask(&fails, PAGE, |_| there);
            FAILURES.swap(0, Ordering::Relaxed)
        });
        FAILURE_SAID_AT.store(before, Ordering::Relaxed);
        if said != [1, 0, 0, 1] {
            return TestResult::Fail("the log heard of the wrong failures");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_tells_of_a_failure);

    /// Reclaim is not repeated for a large block, and nobody killed for one. One of the
    /// largest size that is no such block is worth a kill.
    fn smoke_slowpath_large_block_has_one_round() -> TestResult {
        let block = |order| ask(&COUNTS, Wanted { order, ..PAGE }, |_| false);
        if block(COSTLY_ORDER + 1) != (false, [2, 1, 0, 0]) {
            return TestResult::Fail("not one round of reclaim for a large block");
        }
        let (_, [.., kills]) = block(COSTLY_ORDER);
        if kills != 1 {
            return TestResult::Fail("a small block was given up like a large one");
        }
        // Pages below 4 GiB are waited for, but not killed for.
        let low = Wanted { low: true, ..PAGE };
        let (got, [_, reclaims, _, kills]) = ask(&COUNTS, low, |_| false);
        if got || reclaims == 0 || kills != 0 {
            return TestResult::Fail("a process was killed for low memory");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_large_block_has_one_round);

    /// Who holds something of a filesystem or of a device kills nobody and leaves it to
    /// others to make room, for as long as that takes a process that was killed. Then it
    /// goes on with the reserve, and not before, since they may be waiting for it.
    fn smoke_slowpath_scopes_kill_nobody() -> TestResult {
        static NOW: AtomicU64 = AtomicU64::new(0);
        // Each pause is a tenth of the time.
        let waits = Waiter {
            pause: |_, _| {
                PAUSES.fetch_add(1, Ordering::Relaxed);
                NOW.fetch_add(OTHERS_NS / 10, Ordering::Relaxed);
            },
            now: || NOW.load(Ordering::Relaxed),
            ..COUNTS
        };
        for scope in [MemallocScope::nofs, MemallocScope::noio] {
            let inside = scope();
            // Others make room after some pauses.
            let start = NOW.load(Ordering::Relaxed);
            let mut reserve = false;
            let (helped, _) = ask(&waits, PAGE, |ctx| {
                reserve |= ctx == AllocContext::Kernel;
                ctx != AllocContext::Kernel && NOW.load(Ordering::Relaxed) - start >= OTHERS_NS / 2
            });
            // Nobody does.
            let (got, [_, reclaims, pauses, kills]) =
                ask(&waits, PAGE, |ctx| ctx == AllocContext::Kernel);
            drop(inside);
            if !helped || reserve {
                return TestResult::Fail("a scope did not wait for others to make room");
            }
            if !got || reclaims == 0 || pauses < 10 {
                return TestResult::Fail("a scope did without reclaim or without the reserve");
            }
            if kills != 0 {
                return TestResult::Fail("a process was killed in a scope that forbids it");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_scopes_kill_nobody);

    /// What a refused page asks kswapd for: to have somebody killed if nothing can be freed,
    /// but not in a scope that forbids it.
    fn smoke_slowpath_scopes_ask_for_no_kill() -> TestResult {
        use crate::frame::{alloc_frame_on_inner_ctx, free_frame, reclaim_node, zone_total};
        use crate::reclaim::take_reclaim_request;

        const ZONES: [Zone; 2] = [Zone::Dma32, Zone::Normal];
        let node = reclaim_node(crate::frame::current_cpu_node());
        let asks = |ctx| {
            let _ = take_reclaim_request(node);
            // More than there is.
            let marks = ZONES.map(|zone| swap_min(zone, zone_total(zone) as u64 * 4));
            let refused = alloc_frame_on_inner_ctx(node, ctx).map(free_frame).is_err();
            for (zone, mark) in ZONES.into_iter().zip(marks) {
                swap_min(zone, mark);
            }
            let request = take_reclaim_request(node);
            (refused && request.ticket.is_some()).then_some(request.oom_authorized)
        };
        let outside = asks(AllocContext::KernelWaits);
        let inside = [MemallocScope::nofs, MemallocScope::noio].map(|scope| {
            let _scope = scope();
            asks(AllocContext::KernelWaits)
        });
        if outside != Some(true) {
            return TestResult::Fail("a refused page asked for no kill");
        }
        if inside != [Some(false); 2] {
            return TestResult::Fail("a refused page asked for a kill in a scope");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_scopes_ask_for_no_kill);

    /// A task that is killed gets the reserve after one round, so that it can end.
    fn smoke_slowpath_lets_the_dying_end() -> TestResult {
        let dying = Waiter {
            is_dying: || true,
            ..COUNTS
        };
        let (got, [_, reclaims, _, kills]) = ask(&dying, PAGE, |ctx| ctx == AllocContext::Kernel);
        if !got || reclaims != 1 || kills != 0 {
            return TestResult::Fail("a task that was killed did not get the reserve at once");
        }
        if ask(&dying, PAGE, |_| false).0 {
            return TestResult::Fail("a page came from nowhere");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_lets_the_dying_end);

    /// Whoever may sleep waits for a page above the `min` mark, also for one that a program
    /// asks for. Under a spinlock, in an
    /// atomic scope, in one for work on top of others and inside reclaim the reserve is
    /// there at once.
    fn smoke_slowpath_is_for_those_who_may_sleep() -> TestResult {
        use crate::frame::{alloc_frame, alloc_frame_above_min, free_frame, zone_total};

        const ZONES: [Zone; 2] = [Zone::Dma32, Zone::Normal];
        static MARKS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
        static CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
        fn lower() {
            for (zone, mark) in ZONES.into_iter().zip(&MARKS) {
                swap_min(zone, mark.load(Ordering::Relaxed) as u64);
            }
        }
        /// Reclaim makes room.
        static HELPS: Waiter = Waiter {
            // Tasks on other CPUs go on as ever.
            may_wait: || narf_lib::percpu::current_cpu() == CPU.load(Ordering::Relaxed),
            reclaim: |_| {
                RECLAIMS.fetch_add(1, Ordering::Relaxed);
                lower();
            },
            ..COUNTS
        };
        let rounds = |allocate: fn() -> Answer| {
            RECLAIMS.store(0, Ordering::Relaxed);
            for (zone, mark) in ZONES.into_iter().zip(&MARKS) {
                // More than there is.
                let before = swap_min(zone, zone_total(zone) as u64 * 4);
                mark.store(before as usize, Ordering::Relaxed);
            }
            let page = allocate().map(free_frame);
            lower();
            page.ok().map(|()| RECLAIMS.load(Ordering::Relaxed))
        };
        CPU.store(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
        let before = install_waiter(Some(&HELPS));
        let waits = [rounds(alloc_frame), rounds(alloc_frame_above_min)];
        let mut at_once = [None; 4];
        {
            static LOCK: narf_lib::sync::IrqSafeSpinLock<()> =
                narf_lib::sync::IrqSafeSpinLock::new(());
            let _held = LOCK.lock();
            at_once[0] = Some(waiter().is_none());
        }
        let scopes: [fn() -> MemallocScope; 3] = [
            MemallocScope::atomic,
            MemallocScope::no_wait,
            MemallocScope::reclaim,
        ];
        for (seen, scope) in at_once[1..].iter_mut().zip(scopes) {
            let inside = scope();
            *seen = Some(rounds(alloc_frame) == Some(0));
            drop(inside);
        }
        install_waiter(before);
        CPU.store(usize::MAX, Ordering::Relaxed);
        if waits != [Some(1); 2] {
            return TestResult::Fail("a page of the kernel was not reclaimed for before it came");
        }
        if at_once != [Some(true); 4] {
            return TestResult::Fail("somebody waits for memory who may not");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_slowpath_is_for_those_who_may_sleep);

    /// With half of the reserve left a task with a real-time policy has a page at once,
    /// where another one reclaims first, or is refused.
    fn smoke_slowpath_realtime_has_half_of_the_reserve() -> TestResult {
        use core::sync::atomic::AtomicBool;

        use crate::frame::{alloc_frame, alloc_user_frame, free_frame, zone_free};

        const ZONES: [Zone; 2] = [Zone::Dma32, Zone::Normal];
        static MARKS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
        static CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
        static REALTIME: AtomicBool = AtomicBool::new(false);
        fn is_here() -> bool {
            narf_lib::percpu::current_cpu() == CPU.load(Ordering::Relaxed)
        }
        fn lower() {
            for (zone, mark) in ZONES.into_iter().zip(&MARKS) {
                swap_min(zone, mark.load(Ordering::Relaxed));
            }
        }
        static HELPS: Waiter = Waiter {
            may_wait: is_here,
            is_realtime: || is_here() && REALTIME.load(Ordering::Relaxed),
            reclaim: |_| {
                RECLAIMS.fetch_add(1, Ordering::Relaxed);
                lower();
            },
            ..COUNTS
        };
        // Whether a page for a program came, one for the kernel, and after how many passes
        // of reclaim.
        let pages = || {
            RECLAIMS.store(0, Ordering::Relaxed);
            for (zone, mark) in ZONES.into_iter().zip(&MARKS) {
                // What is free is below it and above half of it.
                let before = swap_min(zone, zone_free(zone) as u64 * 3 / 2);
                mark.store(before, Ordering::Relaxed);
            }
            let of_a_program = alloc_user_frame().map(free_frame).is_ok();
            let of_the_kernel = alloc_frame().map(free_frame).is_ok();
            lower();
            (
                of_a_program,
                of_the_kernel,
                RECLAIMS.load(Ordering::Relaxed),
            )
        };
        CPU.store(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
        let before = install_waiter(Some(&HELPS));
        let others = pages();
        REALTIME.store(true, Ordering::Relaxed);
        let realtime = pages();
        REALTIME.store(false, Ordering::Relaxed);
        install_waiter(before);
        CPU.store(usize::MAX, Ordering::Relaxed);
        if others != (false, true, 1) {
            return TestResult::Fail("the reserve is open to everybody");
        }
        if realtime != (true, true, 0) {
            return TestResult::Fail("a real-time task has no part of the reserve");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slowpath",
        smoke_slowpath_realtime_has_half_of_the_reserve
    );

    /// With hardly anything left a task waits for kswapd first, and then reclaims itself:
    /// a round that only waited is no sign that nothing can be freed.
    fn smoke_slowpath_reclaims_after_it_was_held_up() -> TestResult {
        use crate::vmstat::{events, VmEvent};

        const ZONES: [Zone; 2] = [Zone::Dma32, Zone::Normal];
        /// How many attempts are refused.
        const ROUNDS: u32 = 3;
        let reclaims = Waiter {
            reclaim: |reclaim| {
                reclaim(Caller {
                    may_swap: false,
                    kernel_thread: false,
                });
            },
            kill: |_| Relief::Underway,
            ..COUNTS
        };
        // More than there is, so that less than half of it is free.
        let marks = ZONES.map(|zone| swap_min(zone, crate::frame::zone_total(zone) as u64 * 4 + 4));
        let short = user_memory_is_short(Constraint::None);
        let before = events(VmEvent::PgscanDirectThrottle);
        let mut refused = 0;
        let (got, _) = ask(&reclaims, PAGE, |_| {
            refused += 1;
            refused > ROUNDS
        });
        let held_up = events(VmEvent::PgscanDirectThrottle).wrapping_sub(before);
        for (zone, mark) in ZONES.into_iter().zip(marks) {
            swap_min(zone, mark);
        }
        if !short {
            return TestResult::Skip("the marks do not count here");
        }
        if !got || held_up == 0 {
            return TestResult::Fail("a task was not held up with hardly any memory left");
        }
        if held_up >= u64::from(ROUNDS) {
            return TestResult::Fail("a task that was held up did not reclaim afterwards");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slowpath",
        smoke_slowpath_reclaims_after_it_was_held_up
    );

    /// The scope of a future holds in each of its polls, and not between them.
    fn smoke_memalloc_scope_of_a_future() -> TestResult {
        use core::future::Future;
        use core::task::{Context, Poll, Waker};

        let inside = || context::explicit_alloc_flags().contains(AllocFlags::NO_FS);
        let mut polls = 0;
        let mut future = core::pin::pin!(context::nofs(core::future::poll_fn(|_| {
            polls += 1;
            match (inside(), polls) {
                (false, _) => Poll::Ready(false),
                (true, 1) => Poll::Pending,
                (true, _) => Poll::Ready(true),
            }
        })));
        let mut cx = Context::from_waker(Waker::noop());
        let first = future.as_mut().poll(&mut cx);
        if first != Poll::Pending || inside() {
            return TestResult::Fail("the scope of a future is not there, or stays");
        }
        if future.as_mut().poll(&mut cx) != Poll::Ready(true) || inside() {
            return TestResult::Fail("a later poll of a future is out of its scope");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/slowpath", smoke_memalloc_scope_of_a_future);
}
