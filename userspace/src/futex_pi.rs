// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.4): kernel/futex/pi.c,
// kernel/futex/requeue.c, kernel/futex/core.c (`exit_pi_state_list`),
// kernel/locking/rtmutex.c (`task_blocks_on_rt_mutex`,
// `rt_mutex_adjust_prio_chain`), kernel/locking/rtmutex_api.c (the proxy locks),
// kernel/sched/core.c (`rt_mutex_setprio`), kernel/sched/syscalls.c
// (`__setscheduler_dl_pi`).

//! PI futexes: FUTEX_LOCK_PI, FUTEX_TRYLOCK_PI and FUTEX_UNLOCK_PI, and the two
//! with which a condition variable hands its waiters over to a PI mutex,
//! FUTEX_WAIT_REQUEUE_PI and FUTEX_CMP_REQUEUE_PI.
//!
//! The word of a PI futex names its owner, so the kernel knows who to wait for:
//! a waiter lends the owner its real-time priority, or what it has reserved as a
//! deadline task ([`Boost`]), a circle of waiters is found (EDEADLK), and an owner
//! that dies leaves the lock to the first waiter.
//! That one, or the one that an unlock names in the word, still has to take it.
//! Until it runs, a task of higher priority may come first (`rt_mutex_steal`),
//! and then writes its own name.
//!
//! A [`PiFutex`] is Linux's `futex_pi_state` with the `rt_mutex` in it. It means
//! something while at least one locker is attached, from the moment it found
//! the lock taken until its call is over. Without one the word says it all.
//!
//! What differs is how word and state are kept in step. Linux changes both
//! under spinlocks, with page faults disabled, and retries after a fault. A user
//! access here can sleep, so both are changed under [`PiFutex::word`], which can
//! be held across one. It belongs to this futex alone: a word whose page takes
//! long to come in holds up nobody else. An exiting owner does not take it. It
//! only gives the lock away ([`exit`]); the new owner then writes the word.
//!
//! A FUTEX_WAIT_REQUEUE_PI ([`RequeueWaiter`]) says at once for which PI futex
//! it will wait, and only `word` of that one lets anybody move it there
//! ([`requeue`]). The waiter takes `word`, too, before it gives up. So it finds
//! out whether it was moved, or even got the lock, and it needs none of the
//! states in which Linux has waiter and requeue wait for each other
//! (`Q_REQUEUE_PI_IN_PROGRESS`, `Q_REQUEUE_PI_WAIT`).
//!
//! Lock order: `word`, then `state`, then [`TaskPi::links`], [`TaskPi::boost`]
//! and the waker of a [`RequeueWaiter`]. The scheduler's settings are changed
//! under a lock that comes before `state` ([`rt_mutex_setprio`]). The bucket locks
//! of the futex queue are taken on their own.

use crate::handlers::{
    cmpxchg_user_u32, current_task_id, futex_arrivals, futex_bucket_index, futex_bump_counter_key,
    futex_gen_key, futex_key_is_foreign_to, futex_next_requeue_pi, futex_queue_pi,
    futex_queue_requeue_pi, futex_read_user_word, futex_requeue_pi, futex_top_waiter,
    futex_unqueue_pi, futex_wait_seqlock_read_key, poll_blocking, rank_of, rt_mutex_setprio,
    task_of_visible_tid, tid_seen_by, FutexKey, FutexTopWaiter,
};
use crate::task::with_task_ref;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use core::task::Waker;
use narf_lib::errno::{EAGAIN, EDEADLK, EFAULT, EINVAL, EPERM, ESRCH};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::deadline::{last_deadline, DeadlineLoan};
use narf_scheduler::TaskId;

mod requeue_tests;

const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// `max_lock_depth`.
const MAX_LOCK_DEPTH: usize = 1024;

/// The place of a task among the waiters for a lock (`struct rt_waiter_node`):
/// what it runs at, with what others lend it. The greatest comes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rank {
    /// `DEFAULT_PRIO`: it is neither a real-time nor a deadline task, and has
    /// nothing to lend.
    Ordinary,
    /// Its real-time priority.
    Realtime(u8),
    /// Its absolute deadline: the earliest one comes first
    /// (`rt_waiter_node_less`).
    Deadline(Reverse<u64>),
}

impl Rank {
    /// 0 is no real-time priority.
    pub(crate) fn realtime(priority: u8) -> Self {
        match priority {
            0 => Self::Ordinary,
            _ => Self::Realtime(priority),
        }
    }

    fn lends(self) -> bool {
        self > Self::Ordinary
    }
}

/// What a task has from the most important waiter for its locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Boost {
    /// `pi_top_task`.
    waiter: u64,
    rank: Rank,
    /// `dl.pi_se`, if that is not the task's own: it is a deadline task with
    /// this. None if the waiter is no deadline task, or if the task itself is one
    /// with an earlier deadline.
    pub(crate) loan: Option<DeadlineLoan>,
}

impl Boost {
    /// The boosting conditions of `rt_mutex_setprio`: what `task` has from `top`,
    /// where it had `had` before. `deadline` says whether its own policy is
    /// SCHED_DEADLINE.
    ///
    /// Linux replenishes the task again at each change among the waiters for any
    /// of its locks. Here another waiter has to be the first one, or its deadline
    /// another one: else a new waiter that does not matter would put the deadline
    /// off that the first one waits for.
    pub(crate) fn new(
        task: u64,
        deadline: bool,
        had: Option<Self>,
        top: Option<(u64, Rank)>,
    ) -> Option<Self> {
        let (waiter, rank) = top?;
        let lender = TaskId(waiter);
        if let Some(had) = had.filter(|had| (had.waiter, had.rank) == (waiter, rank)) {
            // Perhaps with other parameters.
            let loan = had.loan.map(|loan| loan.follow(lender));
            return Some(Self { loan, ..had });
        }
        let earlier = || last_deadline(lender) < last_deadline(TaskId(task));
        let loan = match rank {
            Rank::Deadline(_) if !deadline || earlier() => DeadlineLoan::from_task(lender),
            _ => None,
        };
        Some(Self { waiter, rank, loan })
    }

    /// `__setscheduler_dl_pi`: the task gets another policy, or other parameters.
    /// If that is not SCHED_DEADLINE, it is a deadline task only by what it is
    /// lent, and begins with that anew.
    pub(crate) fn with_policy(self, deadline: bool) -> Self {
        let loan = match self.rank {
            Rank::Deadline(_) if !deadline => DeadlineLoan::from_task(TaskId(self.waiter)),
            _ => None,
        };
        Self {
            loan: loan.or(self.loan),
            ..self
        }
    }

    /// The real-time priority in it, 0 for none.
    pub(crate) fn priority(&self) -> u8 {
        match self.rank {
            Rank::Realtime(priority) => priority,
            _ => 0,
        }
    }
}

/// The part of `task_struct` that belongs here.
pub(crate) struct TaskPi {
    /// `pi_lock`.
    links: IrqSafeSpinLock<Links>,
    /// [`normal_priority`].
    normal: AtomicU8,
    boost: IrqSafeSpinLock<Option<Boost>>,
}

struct Links {
    /// `futex_state == FUTEX_STATE_DEAD`: nobody may attach to this task.
    dead: bool,
    /// `pi_state_list`: the contended futexes it owns.
    owned: TcbChunks<Arc<PiFutex>>,
    /// The futex that its FUTEX_LOCK_PI is attached to. While it is among the
    /// waiters there, this is `pi_blocked_on`.
    locking: Option<Arc<PiFutex>>,
    /// Its FUTEX_WAIT_REQUEUE_PI.
    requeue: Option<Arc<RequeueWaiter>>,
}

impl TaskPi {
    pub(crate) const fn new() -> Self {
        Self {
            links: IrqSafeSpinLock::new(Links {
                dead: false,
                owned: TcbChunks::new(),
                locking: None,
                requeue: None,
            }),
            normal: AtomicU8::new(0),
            boost: IrqSafeSpinLock::new(None),
        }
    }
}

/// What a deadline task has in place of a real-time priority: `normal_prio` is -1,
/// and that of the highest real-time priority 0.
pub(crate) const NORMAL_DEADLINE: u8 = 100;

/// `min(normal_prio, MAX_RT_PRIO)`, the other way round: the real-time priority
/// that `task` asked for, not what it was lent, [`NORMAL_DEADLINE`] for a deadline
/// task, and 0 for all others. Every futex wait is queued by it. For the current
/// task this takes no lock.
pub(crate) fn normal_priority(task: u64) -> u8 {
    with_task_ref(task, |task| task.futex_pi.normal.load(Ordering::Acquire)).unwrap_or(0)
}

/// For those that record the scheduling policy of `task`.
pub(crate) fn set_normal_priority(task: u64, priority: u8) {
    with_task_ref(task, |task| {
        task.futex_pi.normal.store(priority, Ordering::Release)
    });
}

/// `None` if the task is gone.
fn with_links<R>(task: u64, f: impl FnOnce(&mut Links) -> R) -> Option<R> {
    with_task_ref(task, |task| f(&mut task.futex_pi.links.lock()))
}

/// How many tasks have a boost, so that nobody looks for one in vain.
static BOOSTED: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn boost_of(task: u64) -> Option<Boost> {
    if BOOSTED.load(Ordering::Acquire) == 0 {
        return None;
    }
    with_task_ref(task, |task| *task.futex_pi.boost.lock()).flatten()
}

/// Only for those that change the scheduler's settings, which take turns.
pub(crate) fn set_boost(task: u64, boost: Option<Boost>) {
    let old = with_task_ref(task, |task| {
        core::mem::replace(&mut *task.futex_pi.boost.lock(), boost)
    });
    match (old, boost) {
        (Some(None), Some(_)) => {
            BOOSTED.fetch_add(1, Ordering::AcqRel);
        }
        (Some(Some(_)), None) => {
            BOOSTED.fetch_sub(1, Ordering::AcqRel);
        }
        _ => {}
    }
}

/// `task_top_pi_waiter`: the most important waiter for `task`'s locks, if it has
/// anything to lend.
pub(crate) fn top_waiter(task: u64) -> Option<(u64, Rank)> {
    let futexes = with_links(task, |links| {
        // A lock that was handed to it just now is not among the owned yet.
        let locking = links.locking.iter();
        let futexes = locking.chain(&links.owned);
        futexes.cloned().collect::<TcbChunks<_>>()
    });
    let top = |futex: &Arc<PiFutex>| {
        let state = futex.state.lock();
        let first = state.waiters.first().filter(|w| w.rank.lends())?;
        (state.holder == Some(task)).then_some((first.task, first.rank))
    };
    let futexes = futexes.unwrap_or_default();
    // The one that was there first, of several that are equal.
    let more = |top: (u64, Rank), next: (u64, Rank)| if next.1 > top.1 { next } else { top };
    futexes.iter().filter_map(top).reduce(more)
}

struct PiFutex {
    key: FutexKey,
    /// Held while the user word and `state` are changed together.
    word: Mutex<()>,
    state: IrqSafeSpinLock<State>,
}

struct State {
    /// The lockers that use this state (`futex_pi_state::refcount`). Each has an
    /// entry in the futex queue, too, for FUTEX_WAKE and the like to find. A
    /// requeue in progress uses it as well.
    attached: usize,
    /// `futex_pi_state::owner`, whom the word names. None once it has died.
    owner: Option<u64>,
    /// `rt_mutex_owner`. It is another one than `owner` from the moment it took
    /// the lock until it has written the word. None while the lock waits for
    /// the first waiter to take it.
    holder: Option<u64>,
    /// By rank, and then in the order in which they came.
    waiters: TcbChunks<Waiter>,
}

struct Waiter {
    task: u64,
    /// As of the last [`reposition`] (`rt_mutex_waiter::tree`).
    rank: Rank,
    waker: Option<Waker>,
}

impl State {
    fn enqueue(&mut self, waiter: Waiter) {
        let at = (self.waiters).partition_point(|other| other.rank >= waiter.rank);
        self.waiters.insert(at, waiter);
    }

    fn dequeue(&mut self, task: u64) -> Option<Waiter> {
        let at = self.waiters.iter().position(|w| w.task == task)?;
        Some(self.waiters.remove(at))
    }

    /// `try_to_take_rt_mutex` for a task that is not among the waiters, which
    /// has to be more important than all of those (`rt_mutex_steal`).
    fn try_take_new(&mut self, task: u64, rank: Rank) -> bool {
        let first = self.waiters.first();
        let taken = self.holder.is_none() && first.is_none_or(|first| rank > first.rank);
        if taken {
            self.holder = Some(task);
        }
        taken
    }

    /// `try_to_take_rt_mutex` for a waiter. True as well if it has the lock.
    fn try_take(&mut self, task: u64) -> bool {
        let first = self.waiters.first().map(|first| first.task);
        if self.holder.is_none() && first == Some(task) {
            self.waiters.remove(0);
            self.holder = Some(task);
        }
        self.holder == Some(task)
    }

    /// `rt_mutex_unlock`, if `task` has the lock. The caller wakes the first
    /// waiter if it is its turn.
    fn release(&mut self, task: u64) -> Option<Waker> {
        self.holder = self.holder.filter(|&holder| holder != task);
        self.turn()
    }

    fn turn(&self) -> Option<Waker> {
        let first = self.waiters.first().filter(|_| self.holder.is_none())?;
        first.waker.clone()
    }
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

struct Shard(IrqSafeSpinLock<BTreeMap<FutexKey, (usize, Arc<PiFutex>)>>);

const SHARDS: usize = 64;
static FUTEXES: [Shard; SHARDS] = [const { Shard(IrqSafeSpinLock::new(BTreeMap::new())) }; SHARDS];

fn shard(key: FutexKey) -> &'static Shard {
    &FUTEXES[futex_bucket_index(key) % SHARDS]
}

/// A use of the [`PiFutex`] for a key, which exists while it has one.
struct Handle(Arc<PiFutex>);

impl Handle {
    fn get(key: FutexKey) -> Self {
        let mut futexes = shard(key).0.lock();
        let (users, futex) = futexes.entry(key).or_insert_with(|| {
            let futex = PiFutex {
                key,
                word: Mutex::new(()),
                state: IrqSafeSpinLock::new(State {
                    attached: 0,
                    owner: None,
                    holder: None,
                    waiters: TcbChunks::new(),
                }),
            };
            (0, Arc::new(futex))
        });
        *users += 1;
        Self(futex.clone())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let mut futexes = shard(self.0.key).0.lock();
        if let Some((users, _)) = futexes.get_mut(&self.0.key) {
            *users -= 1;
            if *users == 0 {
                futexes.remove(&self.0.key);
            }
        }
    }
}

/// What [`PiFutex::lock_atomic`] achieved.
enum Atomic {
    /// The lock. There is a state only if the caller asked for one.
    Acquired,
    /// A use of the state, with which the task can wait.
    Attached,
    /// Somebody changed the word. Start again.
    Changed,
}

/// Where the word of a PI futex is: an address in the current address space. User
/// space may change it at any time.
pub(crate) trait Word: Copy {
    fn read(self) -> Result<u32, i64>;

    /// `futex_cmpxchg_value_locked`: the value that was there.
    fn cmpxchg(self, old: u32, new: u32) -> Result<u32, i64>;
}

impl Word for u64 {
    fn read(self) -> Result<u32, i64> {
        futex_read_user_word(self).ok_or(EFAULT)
    }

    fn cmpxchg(self, old: u32, new: u32) -> Result<u32, i64> {
        // SAFETY: `get_futex_key` accepted the address: aligned and in the user
        // half. This is a system call of a task that has the address space.
        unsafe { cmpxchg_user_u32(self, old, new) }.map_err(|_| EFAULT)
    }
}

/// `task_pid_vnr`: the word's name for `task`.
fn vnr(task: u64) -> u32 {
    tid_seen_by(current_task_id(), task) as u32 & FUTEX_TID_MASK
}

impl PiFutex {
    /// `futex_top_waiter`, and the check that what waits there are PI lockers:
    /// "Userspace might have messed up non-PI and PI futexes".
    fn contended(&self) -> Result<bool, i64> {
        if futex_top_waiter(self.key) == FutexTopWaiter::Plain {
            return Err(EINVAL);
        }
        Ok(self.state.lock().attached > 0)
    }

    fn lock_word(&self) -> MutexGuard<'_, ()> {
        loop {
            if let Some(guard) = poll_blocking(self.word.lock()) {
                return guard;
            }
        }
    }

    /// `pi_state_update_owner`.
    fn set_owner(self: &Arc<Self>, state: &mut State, owner: Option<u64>) {
        if state.owner == owner {
            return;
        }
        if let Some(old) = state.owner.take() {
            with_links(old, |links| {
                links.owned.retain(|futex| !Arc::ptr_eq(futex, self))
            });
        }
        if let Some(new) = owner {
            with_links(new, |links| links.owned.push(self.clone()));
            state.owner = owner;
        }
    }

    /// `futex_lock_pi_atomic`: take a free lock for `task`, or attach to whoever
    /// has it. `word` is held. With `set_waiters` others are about to wait for a
    /// lock that was free: the word says so, and there is a use of the state
    /// then, too.
    fn lock_atomic(
        self: &Arc<Self>,
        uaddr: impl Word,
        task: u64,
        set_waiters: bool,
    ) -> Result<Atomic, i64> {
        let uval = uaddr.read()?;
        let tid = vnr(task);
        if uval & FUTEX_TID_MASK == tid {
            return Err(EDEADLK);
        }
        if self.contended()? {
            return self.attach_to_state(uaddr, uval);
        }
        // "No waiter and user TID is 0": take it over, with a bit that says its
        // last owner died.
        let (newval, acquired) = match uval & FUTEX_TID_MASK {
            0 if set_waiters => (uval & FUTEX_OWNER_DIED | tid | FUTEX_WAITERS, true),
            0 => (uval & FUTEX_OWNER_DIED | tid, true),
            // The owner's unlock has to come to the kernel from now on.
            _ => (uval | FUTEX_WAITERS, false),
        };
        if uaddr.cmpxchg(uval, newval)? != uval {
            return Ok(Atomic::Changed);
        }
        if acquired {
            // A task that the executor dropped just now has died with the lock.
            if set_waiters && !self.attach_first(task) {
                self.state.lock().attached = 1;
            }
            return Ok(Atomic::Acquired);
        }
        self.attach_to_owner(uaddr, newval)
    }

    /// `attach_to_pi_owner`, for the first locker.
    ///
    /// Linux turns a locker away while the owner is on its way out, and has it
    /// wait for the end of that. Here it may attach as long as the owner has
    /// not given its locks away ([`exit`]), and then gets this one, too.
    ///
    /// A private futex belongs to one address space, so a word that names a task
    /// of another one is refused (EPERM).
    fn attach_to_owner(self: &Arc<Self>, uaddr: impl Word, uval: u32) -> Result<Atomic, i64> {
        let owner = task_of_visible_tid(u64::from(uval & FUTEX_TID_MASK));
        if owner.is_some_and(|owner| futex_key_is_foreign_to(self.key, owner)) {
            return Err(EPERM);
        }
        if owner.is_some_and(|owner| self.attach_first(owner)) {
            return Ok(Atomic::Attached);
        }
        // `handle_exit_race`: the dying owner may have marked the word just now.
        if uaddr.read()? != uval {
            return Ok(Atomic::Changed);
        }
        Err(ESRCH)
    }

    /// `__attach_to_pi_owner`, unless that task is dead.
    fn attach_first(self: &Arc<Self>, owner: u64) -> bool {
        let mut state = self.state.lock();
        let alive = with_links(owner, |links| {
            if !links.dead {
                links.owned.push(self.clone());
            }
            !links.dead
        });
        if alive != Some(true) {
            return false;
        }
        state.attached = 1;
        state.owner = Some(owner);
        state.holder = Some(owner);
        true
    }

    /// `attach_to_pi_state`, for a locker that finds others waiting. The word
    /// has to be in order.
    fn attach_to_state(&self, uaddr: impl Word, uval: u32) -> Result<Atomic, i64> {
        // An exiting owner marks the word before it leaves the state. So if the
        // word is still the same after a look at the owner, they go together.
        let owner = self.state.lock().owner;
        if uaddr.read()? != uval {
            return Ok(Atomic::Changed);
        }
        let tid = uval & FUTEX_TID_MASK;
        let valid = match owner {
            // The owner died and the next one has not written the word yet.
            None => uval & FUTEX_OWNER_DIED != 0 && tid == 0,
            // The same, and the dying owner has only marked the word so far.
            Some(_) if uval & FUTEX_OWNER_DIED != 0 && tid == 0 => true,
            Some(owner) => tid == vnr(owner),
        };
        if !valid {
            return Err(EINVAL);
        }
        let mut state = self.state.lock();
        if state.owner != owner {
            return Ok(Atomic::Changed);
        }
        state.attached += 1;
        Ok(Atomic::Attached)
    }

    /// `__futex_queue`, for a `task` that has a use of the state.
    fn queue(self: &Arc<Self>, task: u64) {
        with_links(task, |links| links.locking = Some(self.clone()));
        futex_queue_pi(self.key, task);
    }

    /// `fixup_pi_state_owner`: make the word name `task`, which has the lock now
    /// or is about to take it, unless it does. `word` is held.
    fn fixup_owner(self: &Arc<Self>, uaddr: u64, task: u64) -> Result<(), i64> {
        let owner = self.state.lock().owner;
        let written = match owner == Some(task) {
            true => Ok(()),
            false => Self::write_owner(uaddr, task, owner.is_none()),
        };
        // Also if the word cannot be written: "At best we can make the kernel
        // state consistent but user state will be most likely hosed".
        let mut state = self.state.lock();
        self.set_owner(&mut state, Some(task));
        let lends = state.waiters.first().is_some_and(|w| w.rank.lends());
        drop(state);
        if lends {
            adjust_chain(Some(task));
        }
        written
    }

    fn write_owner(uaddr: u64, task: u64, died: bool) -> Result<(), i64> {
        let mut named = vnr(task) | FUTEX_WAITERS;
        if died {
            named |= FUTEX_OWNER_DIED;
        }
        let mut uval = uaddr.read()?;
        loop {
            let seen = uaddr.cmpxchg(uval, uval & FUTEX_OWNER_DIED | named)?;
            if seen == uval {
                return Ok(());
            }
            uval = seen;
        }
    }

    /// `futex_unqueue_pi`: `task`'s call is over, and `state` with the last one:
    /// the word alone says who has the lock then.
    fn detach(self: &Arc<Self>, state: IrqSafeSpinLockGuard<'_, State>, task: u64) {
        self.put(state);
        futex_unqueue_pi(self.key, task);
        with_links(task, |links| links.locking = None);
    }

    /// `put_pi_state`.
    fn put(self: &Arc<Self>, mut state: IrqSafeSpinLockGuard<'_, State>) {
        state.attached -= 1;
        if state.attached == 0 {
            self.set_owner(&mut state, None);
            state.holder = None;
        }
    }

    fn is_held_by(&self, task: u64) -> bool {
        self.state.lock().holder == Some(task)
    }

    /// The deadlock check of `task_blocks_on_rt_mutex`, for a `task` among the
    /// waiters: whoever has the lock waits, perhaps through others, for a lock of
    /// this task.
    fn deadlocks(&self, task: u64) -> bool {
        // The links are read one after the other, and a waiter may leave
        // meanwhile. What was there before and after the same moment was there
        // at that moment.
        self.closes_circle(task) && self.closes_circle(task)
    }

    fn closes_circle(&self, task: u64) -> bool {
        let mut holder = self.state.lock().holder;
        for _ in 0..MAX_LOCK_DEPTH {
            let Some(next) = holder else {
                return false;
            };
            if next == task {
                // Or it took the lock just now.
                return !self.is_held_by(task);
            }
            let Some(futex) = with_links(next, |links| links.locking.clone()).flatten() else {
                return false;
            };
            let state = futex.state.lock();
            if !state.waiters.iter().any(|w| w.task == next) {
                return false;
            }
            holder = state.holder;
        }
        // "Maximum lock depth reached".
        true
    }

    /// Take `task`, which is gone, off this futex. If it had the lock, or was to
    /// get it, the next one may take it.
    fn abandon(self: &Arc<Self>, task: u64) {
        let mut state = self.state.lock();
        let left = state.dequeue(task);
        if state.holder == Some(task) || state.owner == Some(task) {
            self.set_owner(&mut state, None);
        }
        let next = state.release(task);
        let holder = state.holder;
        self.detach(state, task);
        wake(next);
        if left.is_some_and(|left| left.rank.lends()) {
            adjust_chain(holder);
        }
    }
}

/// Let others run before another attempt at a word that somebody keeps changing.
fn cond_resched() {
    if narf_scheduler::stackful::current_stackful_waker().is_some() {
        let _ = poll_blocking(narf_scheduler::yield_now());
    }
}

/// `futex_lock_pi` up to the point where it sleeps: the current task has the
/// lock (`None`), cannot get it, or waits for it.
pub(crate) fn lock(uaddr: u64, key: FutexKey, trylock: bool) -> Result<Option<Waiting>, i64> {
    let task = current_task_id();
    let futex = Handle::get(key);
    let word = loop {
        let word = futex.0.lock_word();
        match futex.0.lock_atomic(uaddr, task, false)? {
            Atomic::Acquired => return Ok(None),
            Atomic::Attached => {
                futex.0.queue(task);
                break word;
            }
            Atomic::Changed => {}
        }
        drop(word);
        cond_resched();
    };
    let mut state = futex.0.state.lock();
    // Read under the lock: [`reposition`] sees to every change after this.
    let rank = rank_of(task);
    let taken = state.try_take_new(task, rank);
    if !taken && !trylock {
        state.enqueue(Waiter {
            task,
            rank,
            waker: None,
        });
    }
    let holder = state.holder;
    drop(state);
    if taken || trylock {
        let result = match taken {
            true => futex.0.fixup_owner(uaddr, task),
            false => Err(EAGAIN),
        };
        futex.0.detach(futex.0.state.lock(), task);
        return result.map(|()| None);
    }
    // Only now, with the waiter in the queue: an unlock that found nobody would
    // free the word.
    drop(word);
    if rank.lends() {
        adjust_chain(holder);
    }
    Ok(Some(Waiting { futex, uaddr, task }))
}

/// A locker that waits for its turn.
#[must_use = "a locker that waits has to be taken off the futex again"]
pub(crate) struct Waiting {
    futex: Handle,
    uaddr: u64,
    task: u64,
}

impl Waiting {
    /// Whether it has the lock. It takes it if it is its turn.
    pub(crate) fn granted(&self) -> bool {
        self.futex.0.state.lock().try_take(self.task)
    }

    /// Have `waker` called when it is its turn.
    pub(crate) fn arm(&self, waker: &Waker) {
        let mut state = self.futex.0.state.lock();
        if let Some(waiter) = state.waiters.iter_mut().find(|w| w.task == self.task) {
            waiter.waker = Some(waker.clone());
        }
    }

    /// Whether it would wait forever ([`PiFutex::deadlocks`]).
    pub(crate) fn deadlocks(&self) -> bool {
        self.futex.0.deadlocks(self.task)
    }

    /// The end of `futex_lock_pi`, however the wait ended: whether the lock was
    /// granted after all.
    pub(crate) fn finish(self) -> Result<bool, i64> {
        let futex = &self.futex.0;
        let word = futex.lock_word();
        // `rt_mutex_cleanup_proxy_lock`: "do an unconditional try-lock". So if
        // it is this one's turn, it does not leave without the lock.
        let mut state = futex.state.lock();
        let granted = state.try_take(self.task);
        let left = state.dequeue(self.task);
        let holder = state.holder;
        // `fixup_pi_owner`: "if we didn't get the lock; check if anybody stole it
        // from us. In that case, we need to fix up the uval to point to them". Or
        // to the one that is about to.
        let robbed = !granted && state.owner == Some(self.task);
        let named = match robbed {
            true => holder.or(state.waiters.first().map(|first| first.task)),
            false => granted.then_some(self.task),
        };
        drop(state);
        let result = match named {
            Some(named) => futex.fixup_owner(self.uaddr, named).map(|()| granted),
            None => Ok(false),
        };
        futex.detach(futex.state.lock(), self.task);
        drop(word);
        if !granted && left.is_some_and(|left| left.rank.lends()) {
            adjust_chain(holder);
        }
        result
    }
}

/// Where a FUTEX_WAIT_REQUEUE_PI is (`futex_q::requeue_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Place {
    /// On its first futex.
    First,
    /// `Q_REQUEUE_PI_IGNORE`: it is leaving that, or the executor dropped it.
    Gone,
    /// `Q_REQUEUE_PI_DONE`: attached to the PI futex, as FUTEX_LOCK_PI is.
    Moved,
    /// `Q_REQUEUE_PI_LOCKED`: the word of the PI futex names it, and it has
    /// nothing left to do.
    Locked,
}

/// A FUTEX_WAIT_REQUEUE_PI, for those that move it (`futex_q` and its
/// `rt_waiter`). Until then its entry in the futex queue has this.
pub(crate) struct RequeueWaiter {
    task: u64,
    /// The futex that it waits on first.
    key: FutexKey,
    /// `requeue_pi_key`: the only one it can be moved to.
    futex: Arc<PiFutex>,
    /// Leaves [`Place::First`] once, and with `word` of `futex` held except by
    /// [`forget_task`].
    place: AtomicU8,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

impl RequeueWaiter {
    fn place(&self) -> Place {
        match self.place.load(Ordering::Acquire) {
            place if place == Place::First as u8 => Place::First,
            place if place == Place::Moved as u8 => Place::Moved,
            place if place == Place::Locked as u8 => Place::Locked,
            _ => Place::Gone,
        }
    }

    /// False if it has left its first futex already.
    fn leave_for(&self, place: Place) -> bool {
        let (first, place) = (Place::First as u8, place as u8);
        let swap = self
            .place
            .compare_exchange(first, place, Ordering::AcqRel, Ordering::Acquire);
        swap.is_ok()
    }

    fn waker(&self) -> Option<Waker> {
        self.waker.lock().clone()
    }

    /// The waker stays: a wake that comes too early must not be the last one.
    fn wake(&self) {
        if let Some(waker) = self.waker() {
            waker.wake();
        }
    }
}

/// `futex_wait_requeue_pi` up to the point where it sleeps. The current task
/// waits on `key`, whose word is at `uaddr`, if that still holds `val`, for a
/// FUTEX_CMP_REQUEUE_PI to the PI futex `key2`, whose word it has at `uaddr2`.
pub(crate) fn wait_requeue(
    (uaddr, key): (u64, FutexKey),
    val: u32,
    (uaddr2, key2): (u64, FutexKey),
) -> Result<RequeueWaiting, i64> {
    let task = current_task_id();
    let seen = futex_wait_seqlock_read_key(key, || futex_read_user_word(uaddr));
    let (generation, word) = seen.ok_or(EFAULT)?;
    if word != val {
        return Err(EAGAIN);
    }
    if key == key2 {
        return Err(EINVAL);
    }
    let futex = Handle::get(key2);
    let waiter = Arc::new(RequeueWaiter {
        task,
        key,
        futex: futex.0.clone(),
        place: AtomicU8::new(Place::First as u8),
        waker: IrqSafeSpinLock::new(None),
    });
    with_links(task, |links| links.requeue = Some(waiter.clone()));
    futex_queue_requeue_pi(key, task, waiter.clone());
    let waiting = RequeueWaiting {
        waiter,
        waiting: Waiting {
            futex,
            uaddr: uaddr2,
            task,
        },
    };
    // A requeue that was too early to find this waiter has changed the
    // generation, and whoever asked for it the word before ("Lost wakes" in
    // `futex_block`).
    if futex_gen_key(key) != generation {
        let word = uaddr.read();
        // If another one did find it, the wait goes on there.
        if word != Ok(val) && waiting.leave() {
            with_links(task, |links| links.requeue = None);
            return Err(word.err().unwrap_or(EAGAIN));
        }
    }
    Ok(waiting)
}

/// The current task's FUTEX_WAIT_REQUEUE_PI.
#[must_use = "a waiter has to be taken off the futexes again"]
pub(crate) struct RequeueWaiting {
    waiter: Arc<RequeueWaiter>,
    /// The wait for the lock, once it was moved there.
    waiting: Waiting,
}

/// How a FUTEX_WAIT_REQUEUE_PI ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequeueEnd {
    /// With the lock.
    Locked,
    /// It waited for the lock in vain.
    NotLocked,
    /// Nobody requeued it.
    NotMoved,
}

impl RequeueWaiting {
    pub(crate) fn granted(&self) -> bool {
        match self.waiter.place() {
            Place::Locked => true,
            Place::Moved => self.waiting.granted(),
            // The lock may be this task's all the same: if it waits without
            // having unlocked it.
            Place::First | Place::Gone => false,
        }
    }

    /// Have `waker` called when it may take the lock.
    pub(crate) fn arm(&self, waker: &Waker) {
        *self.waiter.waker.lock() = Some(waker.clone());
        // If it was moved before, with another one.
        self.waiting.arm(waker);
    }

    /// `futex_requeue_pi_wakeup_sync`: leave the first futex. False if the task
    /// was moved or has the lock.
    fn leave(&self) -> bool {
        // After a requeue that may be moving it just now.
        let _word = self.waiting.futex.0.lock_word();
        let left = self.waiter.leave_for(Place::Gone);
        if left {
            futex_unqueue_pi(self.waiter.key, self.waiter.task);
        }
        left
    }

    /// The end of `futex_wait_requeue_pi`, however the wait ended.
    pub(crate) fn finish(self) -> Result<RequeueEnd, i64> {
        let task = self.waiter.task;
        // Whoever gave it the lock may still be at work for others, and have
        // `word`. That is no reason to wait.
        let end = if self.waiter.place() != Place::Locked && self.leave() {
            Ok(RequeueEnd::NotMoved)
        } else if self.waiter.place() == Place::Locked {
            Ok(RequeueEnd::Locked)
        } else {
            self.waiting.finish().map(|granted| match granted {
                true => RequeueEnd::Locked,
                false => RequeueEnd::NotLocked,
            })
        };
        with_links(task, |links| links.requeue = None);
        end
    }
}

/// `futex_requeue` with `requeue_pi`. If the word at `uaddr` holds `cmpval`, move
/// the first waiter on `key` and up to `nr_requeue` more to the PI futex `key2`,
/// whose word is at `uaddr2`. The first one gets the lock if it is free.
///
/// "Return: >=0 - on success, the number of tasks requeued or woken". Except that
/// it is 1 if the last one found the lock free at that moment: the result of
/// `rt_mutex_start_proxy_lock` stays in Linux's `ret`.
pub(crate) fn requeue(
    (uaddr, key): (u64, FutexKey),
    cmpval: u32,
    (uaddr2, key2): (impl Word, FutexKey),
    nr_requeue: usize,
) -> Result<usize, i64> {
    let futex = Handle::get(key2);
    // For those that are about to wait ([`wait_requeue`]).
    futex_bump_counter_key(key);
    loop {
        let word = futex.0.lock_word();
        let moved = futex
            .0
            .requeue_from((uaddr, key), cmpval, uaddr2, nr_requeue)?;
        drop(word);
        if let Some(moved) = moved {
            return Ok(moved);
        }
        cond_resched();
    }
}

impl PiFutex {
    /// An attempt at [`requeue`], with `word` held. `None` if somebody changed
    /// the word at `uaddr2` meanwhile.
    fn requeue_from(
        self: &Arc<Self>,
        (uaddr, key): (u64, FutexKey),
        cmpval: u32,
        uaddr2: impl Word,
        nr_requeue: usize,
    ) -> Result<Option<usize>, i64> {
        // Those that wait at the moment of the comparison, and nobody later.
        let mut arrivals = futex_arrivals(key);
        loop {
            if uaddr.read()? != cmpval {
                return Err(EAGAIN);
            }
            let before = core::mem::replace(&mut arrivals, futex_arrivals(key));
            if before == arrivals {
                break;
            }
        }
        // `futex_proxy_trylock_atomic`, which looks at the word even if nobody
        // waits.
        uaddr2.read()?;
        let Some(first) = self.next_to_requeue(key, arrivals)? else {
            return Ok(Some(0));
        };
        let mut moved = 0;
        match self.lock_atomic(uaddr2, first.task, nr_requeue > 0)? {
            Atomic::Changed => return Ok(None),
            Atomic::Acquired => {
                futex_unqueue_pi(key, first.task);
                first.leave_for(Place::Locked);
                first.wake();
                moved = 1;
                if nr_requeue == 0 {
                    return Ok(Some(moved));
                }
            }
            Atomic::Attached => {}
        }
        let mut last_took = false;
        let result = loop {
            // "Requeue nr_requeue waiters and possibly one more in the case of
            // requeue_pi if we couldn't acquire the lock atomically."
            if moved > nr_requeue {
                break Ok(Some(moved));
            }
            match self.next_to_requeue(key, arrivals) {
                Ok(None) => break Ok(Some(moved)),
                Ok(Some(waiter)) => match self.requeue_one(&waiter) {
                    Ok(Some(took)) => {
                        moved += 1;
                        last_took = took;
                    }
                    Ok(None) => {}
                    Err(errno) => break Err(errno),
                },
                Err(errno) => break Err(errno),
            }
        };
        // What was moved before an error stays moved.
        self.put(self.state.lock());
        result.map(|moved| moved.map(|moved| if last_took { 1 } else { moved }))
    }

    fn next_to_requeue(
        &self,
        key: FutexKey,
        arrivals: u64,
    ) -> Result<Option<Arc<RequeueWaiter>>, i64> {
        match futex_next_requeue_pi(key, arrivals)? {
            // "Ensure we requeue to the expected futex."
            Some(waiter) if waiter.futex.key != self.key => Err(EINVAL),
            waiter => Ok(waiter),
        }
    }

    /// `rt_mutex_start_proxy_lock` and what comes after it: `waiter` waits for
    /// this futex from now on, or took the lock if nobody has it and its rank
    /// allows that. Returns which. `word` is held, and the caller has a use of the
    /// state. `None` if the executor dropped the waiter.
    fn requeue_one(self: &Arc<Self>, waiter: &RequeueWaiter) -> Result<Option<bool>, i64> {
        let task = waiter.task;
        let mut state = self.state.lock();
        if state.holder == Some(task) {
            return Err(EDEADLK);
        }
        state.attached += 1;
        with_links(task, |links| links.locking = Some(self.clone()));
        // As in [`lock`].
        let rank = rank_of(task);
        let taken = state.try_take_new(task, rank);
        if !taken {
            state.enqueue(Waiter {
                task,
                rank,
                waker: waiter.waker(),
            });
        }
        let holder = state.holder;
        drop(state);
        if self.deadlocks(task) {
            let mut state = self.state.lock();
            // "Let the waiter sort it out" if it got the lock meanwhile.
            if state.dequeue(task).is_some() {
                self.detach(state, task);
                if rank.lends() {
                    adjust_chain(holder);
                }
                return Err(EDEADLK);
            }
        }
        futex_requeue_pi(waiter.key, self.key, task);
        if !waiter.leave_for(Place::Moved) {
            self.abandon(task);
            return Ok(None);
        }
        // Or its turn came before it could know that it was moved. Then that wake
        // came to nothing.
        if taken || self.state.lock().holder.is_none() {
            waiter.wake();
        } else if rank.lends() {
            adjust_chain(holder);
        }
        Ok(Some(taken))
    }
}

/// `futex_unlock_pi`.
pub(crate) fn unlock(uaddr: u64, key: FutexKey) -> Result<(), i64> {
    let task = current_task_id();
    let tid = vnr(task);
    if uaddr.read()? & FUTEX_TID_MASK != tid {
        return Err(EPERM);
    }
    let futex = Handle::get(key);
    loop {
        let word = futex.0.lock_word();
        let uval = uaddr.read()?;
        if uval & FUTEX_TID_MASK != tid {
            return Err(EPERM);
        }
        let mut next = None;
        if futex.0.contended()? {
            let state = futex.0.state.lock();
            // "User space fiddled with the futex value".
            if state.owner != Some(task) {
                return Err(EINVAL);
            }
            next = state.waiters.first().map(|waiter| waiter.task);
        }
        let Some(next) = next else {
            // "We have no kernel internal state, i.e. no waiters in the
            // kernel." And "if uval has changed, let user space handle it".
            return match uaddr.cmpxchg(uval, 0)? == uval {
                true => Ok(()),
                false => Err(EAGAIN),
            };
        };
        // `wake_futex_pi`: "The WAITERS bit is always kept enabled while there
        // is PI state around. We cleanup the owner died bit, because we are the
        // owner."
        let seen = uaddr.cmpxchg(uval, FUTEX_WAITERS | vnr(next))?;
        if seen != uval {
            if seen & FUTEX_TID_MASK != uval {
                return Err(EINVAL);
            }
            // A locker set FUTEX_WAITERS.
            drop(word);
            cond_resched();
            continue;
        }
        // It may not be the first any more, but the word names it. It is still
        // there, as a waiter leaves with `word` only. Except one that the
        // executor dropped ([`forget_task`]), after which the word is wrong, as
        // after the death of an owner.
        let mut state = futex.0.state.lock();
        let named = state.waiters.iter().any(|waiter| waiter.task == next);
        futex.0.set_owner(&mut state, named.then_some(next));
        let next = state.release(task);
        let lent = state.waiters.first().is_some_and(|w| w.rank.lends());
        drop(state);
        wake(next);
        if lent {
            adjust_chain(Some(task));
        }
        return Ok(());
    }
}

/// `exit_pi_state_list`, after the walk over the robust list: `task` is at the
/// end of its exit and will own nothing any more.
pub(crate) fn exit(task: u64) {
    with_links(task, |links| links.dead = true);
    release_owned(task);
}

/// [`exit`] for a task that goes on with another program.
pub(crate) fn release_owned(task: u64) {
    let Some(owned) = with_links(task, |links| core::mem::take(&mut links.owned)) else {
        return;
    };
    for futex in owned {
        let mut state = futex.state.lock();
        // Or its last waiter has just left.
        if state.owner != Some(task) {
            continue;
        }
        futex.set_owner(&mut state, None);
        let next = state.release(task);
        drop(state);
        wake(next);
    }
    if boost_of(task).is_some() {
        rt_mutex_setprio(task);
    }
}

/// [`exit`] for a task that the executor dropped, perhaps in the middle of
/// FUTEX_LOCK_PI or FUTEX_WAIT_REQUEUE_PI.
pub(crate) fn forget_task(task: u64) {
    let futex = match with_links(task, |links| links.requeue.take()).flatten() {
        Some(waiter) => {
            // A requeue that is moving it just now sees this and takes its part
            // back ([`PiFutex::requeue_one`]).
            if waiter.leave_for(Place::Gone) {
                futex_unqueue_pi(waiter.key, task);
            }
            if waiter.place() == Place::Moved {
                waiter.futex.abandon(task);
            }
            Some(waiter.futex.clone())
        }
        None => {
            let futex = with_links(task, |links| links.locking.take()).flatten();
            futex.inspect(|futex| futex.abandon(task))
        }
    };
    // The use that its call had.
    drop(futex.map(Handle));
    exit(task);
}

/// `rt_mutex_adjust_pi`: the policy, the priority or the reservation of `task` is
/// another one now. If it waits, its place in the queue and what it lends go by
/// that.
pub(crate) fn priority_changed(task: u64) {
    adjust_chain(reposition(task));
}

/// Put `task` where its rank belongs among the waiters. If that changed anything,
/// or it may have something else to lend, who has the lock. If nobody has, it is
/// perhaps another one's turn to take it.
fn reposition(task: u64) -> Option<u64> {
    let futex = with_links(task, |links| links.locking.clone()).flatten()?;
    let mut state = futex.state.lock();
    // Read under the lock, so that the last one to get here has the latest.
    let rank = rank_of(task);
    let at = state.waiters.iter().position(|w| w.task == task)?;
    if state.waiters[at].rank == rank {
        // A deadline task that sleeps keeps its deadline when its parameters
        // change, or those that it is lent. Linux's holder has a pointer to them.
        let deadline = at == 0 && matches!(rank, Rank::Deadline(_));
        return state.holder.filter(|_| deadline);
    }
    let first = state.waiters[0].task;
    let mut waiter = state.waiters.remove(at);
    waiter.rank = rank;
    state.enqueue(waiter);
    let next = state.turn().filter(|_| state.waiters[0].task != first);
    let holder = state.holder;
    drop(state);
    wake(next);
    holder
}

/// `rt_mutex_adjust_prio_chain`: the waiters for `task`'s locks changed, so what it
/// runs at may, too, and with it what whoever it waits for does.
fn adjust_chain(task: Option<u64>) {
    let mut next = task;
    for _ in 0..MAX_LOCK_DEPTH {
        let Some(task) = next else {
            return;
        };
        if !rt_mutex_setprio(task) {
            return;
        }
        next = reposition(task);
    }
}
