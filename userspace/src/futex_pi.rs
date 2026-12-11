// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5, ecd997b0189a): kernel/futex/pi.c,
// kernel/futex/core.c (`exit_pi_state_list`), kernel/locking/rtmutex.c
// (`task_blocks_on_rt_mutex`, `rt_mutex_adjust_prio_chain`).

//! PI futexes: FUTEX_LOCK_PI, FUTEX_TRYLOCK_PI and FUTEX_UNLOCK_PI.
//!
//! The word of a PI futex names its owner, so the kernel knows who to wait for:
//! a waiter lends the owner its real-time priority, a circle of waiters is
//! found (EDEADLK), and an owner that dies hands the lock to the first waiter.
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
//! Lock order: `word`, then `state`, then [`TaskPi::links`]. The scheduler's
//! settings are changed under a lock that comes before `state`
//! ([`rt_mutex_setprio`]).

use crate::handlers::{
    cmpxchg_user_u32, current_task_id, futex_bucket_index, futex_queue_pi, futex_read_user_word,
    futex_top_waiter, futex_unqueue_pi, poll_blocking, rt_mutex_setprio, rt_priority_of,
    task_of_visible_tid, tid_seen_by, FutexKey, FutexTopWaiter,
};
use crate::task::with_task_ref;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use core::task::Waker;
use narf_lib::errno::{EAGAIN, EDEADLK, EFAULT, EINVAL, EPERM, ESRCH};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// `max_lock_depth`.
const MAX_LOCK_DEPTH: usize = 1024;

/// The part of `task_struct` that belongs here.
pub(crate) struct TaskPi {
    /// `pi_lock`.
    links: IrqSafeSpinLock<Links>,
    /// The highest real-time priority among the waiters for this task's locks,
    /// 0 for none.
    boost: AtomicU8,
}

struct Links {
    /// `futex_state == FUTEX_STATE_DEAD`: nobody may attach to this task.
    dead: bool,
    /// `pi_state_list`: the contended futexes it owns.
    owned: Vec<Arc<PiFutex>>,
    /// The futex that its FUTEX_LOCK_PI is attached to. While it is among the
    /// waiters there, this is `pi_blocked_on`.
    locking: Option<Arc<PiFutex>>,
}

impl TaskPi {
    pub(crate) const fn new() -> Self {
        Self {
            links: IrqSafeSpinLock::new(Links {
                dead: false,
                owned: Vec::new(),
                locking: None,
            }),
            boost: AtomicU8::new(0),
        }
    }
}

/// `None` if the task is gone.
fn with_links<R>(task: u64, f: impl FnOnce(&mut Links) -> R) -> Option<R> {
    with_task_ref(task, |task| f(&mut task.futex_pi.links.lock()))
}

/// How many tasks have a boost, so that nobody looks for one in vain.
static BOOSTED: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn boost_of(task: u64) -> u8 {
    if BOOSTED.load(Ordering::Acquire) == 0 {
        return 0;
    }
    with_task_ref(task, |task| task.futex_pi.boost.load(Ordering::Acquire)).unwrap_or(0)
}

/// Only for [`rt_mutex_setprio`], which has its callers take turns.
pub(crate) fn set_boost(task: u64, boost: u8) {
    let old = with_task_ref(task, |task| {
        task.futex_pi.boost.swap(boost, Ordering::AcqRel)
    });
    match (old, boost) {
        (Some(0), 1..) => {
            BOOSTED.fetch_add(1, Ordering::AcqRel);
        }
        (Some(1..), 0) => {
            BOOSTED.fetch_sub(1, Ordering::AcqRel);
        }
        _ => {}
    }
}

/// `task_top_pi_waiter`: the priority that the waiters for `task`'s locks lend
/// it.
pub(crate) fn top_waiter_priority(task: u64) -> u8 {
    let futexes = with_links(task, |links| {
        // A lock that was handed to it just now is not among the owned yet.
        let locking = links.locking.iter();
        locking.chain(&links.owned).cloned().collect::<Vec<_>>()
    });
    let top = |futex: &Arc<PiFutex>| {
        let state = futex.state.lock();
        let lends = state.holder == Some(task);
        state.waiters.first().filter(|_| lends).map(|w| w.priority)
    };
    let futexes = futexes.unwrap_or_default();
    futexes.iter().filter_map(top).max().unwrap_or(0)
}

struct PiFutex {
    key: FutexKey,
    /// Held while the user word and `state` are changed together.
    word: Mutex<()>,
    state: IrqSafeSpinLock<State>,
}

struct State {
    /// The lockers that use this state (`futex_pi_state::refcount`). Each has an
    /// entry in the futex queue, too, for FUTEX_WAKE and the like to find.
    attached: usize,
    /// `futex_pi_state::owner`, whom the word names. None once it has died.
    owner: Option<u64>,
    /// `rt_mutex_owner`. This is already the next one while `owner` has died
    /// and the next one has not written the word yet. None only if nobody
    /// waits.
    holder: Option<u64>,
    /// By priority, and then in the order in which they came.
    waiters: Vec<Waiter>,
}

struct Waiter {
    task: u64,
    /// `__waiter_prio`: real-time priorities count, all others are equal (0).
    priority: u8,
    waker: Option<Waker>,
}

impl State {
    fn enqueue(&mut self, waiter: Waiter) {
        let at = (self.waiters).partition_point(|other| other.priority >= waiter.priority);
        self.waiters.insert(at, waiter);
    }

    fn dequeue(&mut self, task: u64) -> Option<Waiter> {
        let at = self.waiters.iter().position(|w| w.task == task)?;
        Some(self.waiters.remove(at))
    }

    /// `rt_mutex_unlock`: the first waiter has the lock. The caller wakes it.
    fn hand_over(&mut self) -> Option<Waiter> {
        let first = self.waiters.first().map(|first| first.task);
        self.hand_to(first)
    }

    fn hand_to(&mut self, next: Option<u64>) -> Option<Waiter> {
        let next = next.and_then(|next| self.dequeue(next));
        self.holder = next.as_ref().map(|next| next.task);
        next
    }
}

fn wake(waiter: Option<Waiter>) {
    if let Some(waker) = waiter.and_then(|waiter| waiter.waker) {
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
                    waiters: Vec::new(),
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
    Acquired,
    Attached,
    /// Somebody changed the word. Start again.
    Changed,
}

fn read_word(uaddr: u64) -> Result<u32, i64> {
    futex_read_user_word(uaddr).ok_or(EFAULT)
}

/// `futex_cmpxchg_value_locked`: the value that was there.
fn cmpxchg_word(uaddr: u64, old: u32, new: u32) -> Result<u32, i64> {
    // SAFETY: `get_futex_key` accepted the address: aligned and in the user
    // half. This is a system call of a task that has the address space.
    unsafe { cmpxchg_user_u32(uaddr, old, new) }.map_err(|_| EFAULT)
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

    /// `futex_lock_pi_atomic`: take a free lock, or attach `task` to whoever
    /// has it. `word` is held.
    fn lock_atomic(self: &Arc<Self>, uaddr: u64, task: u64) -> Result<Atomic, i64> {
        let uval = read_word(uaddr)?;
        let tid = vnr(task);
        if uval & FUTEX_TID_MASK == tid {
            return Err(EDEADLK);
        }
        if self.contended()? {
            return self.attach_to_state(uaddr, uval, task);
        }
        // "No waiter and user TID is 0": take it over, with a bit that says its
        // last owner died.
        let (newval, acquired) = match uval & FUTEX_TID_MASK {
            0 => (uval & FUTEX_OWNER_DIED | tid, true),
            // The owner's unlock has to come to the kernel from now on.
            _ => (uval | FUTEX_WAITERS, false),
        };
        if cmpxchg_word(uaddr, uval, newval)? != uval {
            return Ok(Atomic::Changed);
        }
        if acquired {
            return Ok(Atomic::Acquired);
        }
        self.attach_to_owner(uaddr, newval, task)
    }

    /// `attach_to_pi_owner`, for the first locker.
    ///
    /// Linux turns a locker away while the owner is on its way out, and has it
    /// wait for the end of that. Here it may attach as long as the owner has
    /// not given its locks away ([`exit`]), and then gets this one, too.
    fn attach_to_owner(self: &Arc<Self>, uaddr: u64, uval: u32, task: u64) -> Result<Atomic, i64> {
        let owner = task_of_visible_tid(u64::from(uval & FUTEX_TID_MASK));
        if owner.is_some_and(|owner| self.attach_first(owner)) {
            self.queue(task);
            return Ok(Atomic::Attached);
        }
        // `handle_exit_race`: the dying owner may have marked the word just now.
        if read_word(uaddr)? != uval {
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
    fn attach_to_state(self: &Arc<Self>, uaddr: u64, uval: u32, task: u64) -> Result<Atomic, i64> {
        // An exiting owner marks the word before it leaves the state. So if the
        // word is still the same after a look at the owner, they go together.
        let owner = self.state.lock().owner;
        if read_word(uaddr)? != uval {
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
        drop(state);
        self.queue(task);
        Ok(Atomic::Attached)
    }

    fn queue(self: &Arc<Self>, task: u64) {
        with_links(task, |links| links.locking = Some(self.clone()));
        futex_queue_pi(self.key, task);
    }

    /// `fixup_pi_owner`, for a locker that has the lock now: make the word name
    /// it, unless the last owner's unlock did. `word` is held.
    fn fixup_owner(self: &Arc<Self>, uaddr: u64, task: u64) -> Result<(), i64> {
        let owner = self.state.lock().owner;
        if owner == Some(task) {
            return Ok(());
        }
        let mut named = vnr(task) | FUTEX_WAITERS;
        if owner.is_none() {
            named |= FUTEX_OWNER_DIED;
        }
        let write = || -> Result<(), i64> {
            let mut uval = read_word(uaddr)?;
            loop {
                let seen = cmpxchg_word(uaddr, uval, uval & FUTEX_OWNER_DIED | named)?;
                if seen == uval {
                    return Ok(());
                }
                uval = seen;
            }
        };
        let written = write();
        // Also if the word cannot be written: "At best we can make the kernel
        // state consistent but user state will be most likely hosed".
        let mut state = self.state.lock();
        self.set_owner(&mut state, Some(task));
        let lends = state.waiters.first().is_some_and(|w| w.priority > 0);
        drop(state);
        if lends {
            adjust_chain(Some(task));
        }
        written
    }

    /// `futex_unqueue_pi`: `task`'s call is over, and `state` with the last one:
    /// the word alone says who has the lock then.
    fn detach(self: &Arc<Self>, mut state: IrqSafeSpinLockGuard<'_, State>, task: u64) {
        state.attached -= 1;
        if state.attached == 0 {
            self.set_owner(&mut state, None);
            state.holder = None;
        }
        drop(state);
        futex_unqueue_pi(self.key, task);
        with_links(task, |links| links.locking = None);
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
        match futex.0.lock_atomic(uaddr, task)? {
            Atomic::Acquired => return Ok(None),
            Atomic::Attached => break word,
            Atomic::Changed => {}
        }
        drop(word);
        cond_resched();
    };
    let mut state = futex.0.state.lock();
    // Read under the lock: [`requeue`] sees to every change after this.
    let priority = rt_priority_of(task);
    let taken = state.holder.is_none();
    if taken {
        state.holder = Some(task);
    } else if !trylock {
        state.enqueue(Waiter {
            task,
            priority,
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
    if priority > 0 {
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
    pub(crate) fn granted(&self) -> bool {
        self.futex.0.state.lock().holder == Some(self.task)
    }

    /// Have `waker` called when the lock is granted.
    pub(crate) fn arm(&self, waker: &Waker) {
        let mut state = self.futex.0.state.lock();
        if let Some(waiter) = state.waiters.iter_mut().find(|w| w.task == self.task) {
            waiter.waker = Some(waker.clone());
        }
    }

    /// The deadlock check of `task_blocks_on_rt_mutex`: whoever has the lock
    /// waits, perhaps through others, for a lock of this task.
    pub(crate) fn deadlocks(&self) -> bool {
        // The links are read one after the other, and a waiter may leave
        // meanwhile. What was there before and after the same moment was there
        // at that moment.
        self.closes_circle() && self.closes_circle()
    }

    fn closes_circle(&self) -> bool {
        let mut holder = self.futex.0.state.lock().holder;
        for _ in 0..MAX_LOCK_DEPTH {
            let Some(task) = holder else {
                return false;
            };
            if task == self.task {
                // Or the lock was granted just now.
                return !self.granted();
            }
            let Some(next) = with_links(task, |links| links.locking.clone()).flatten() else {
                return false;
            };
            let state = next.state.lock();
            if !state.waiters.iter().any(|w| w.task == task) {
                return false;
            }
            holder = state.holder;
        }
        // "Maximum lock depth reached".
        true
    }

    /// The end of `futex_lock_pi`, however the wait ended: whether the lock was
    /// granted after all.
    pub(crate) fn finish(self) -> Result<bool, i64> {
        let futex = &self.futex.0;
        let word = futex.lock_word();
        // `rt_mutex_cleanup_proxy_lock`.
        let mut state = futex.state.lock();
        let left = state.dequeue(self.task);
        if state.holder.is_none() {
            state.holder = Some(self.task);
        }
        let holder = state.holder;
        drop(state);
        let granted = holder == Some(self.task);
        let result = match granted {
            true => futex.fixup_owner(self.uaddr, self.task).map(|()| true),
            false => Ok(false),
        };
        futex.detach(futex.state.lock(), self.task);
        drop(word);
        if !granted && left.is_some_and(|left| left.priority > 0) {
            adjust_chain(holder);
        }
        result
    }
}

/// `futex_unlock_pi`.
pub(crate) fn unlock(uaddr: u64, key: FutexKey) -> Result<(), i64> {
    let task = current_task_id();
    let tid = vnr(task);
    if read_word(uaddr)? & FUTEX_TID_MASK != tid {
        return Err(EPERM);
    }
    let futex = Handle::get(key);
    loop {
        let word = futex.0.lock_word();
        let uval = read_word(uaddr)?;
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
            return match cmpxchg_word(uaddr, uval, 0)? == uval {
                true => Ok(()),
                false => Err(EAGAIN),
            };
        };
        // `wake_futex_pi`: "The WAITERS bit is always kept enabled while there
        // is PI state around. We cleanup the owner died bit, because we are the
        // owner."
        let seen = cmpxchg_word(uaddr, uval, FUTEX_WAITERS | vnr(next))?;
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
        let mut next = state.hand_to(Some(next));
        let named = state.holder;
        futex.0.set_owner(&mut state, named);
        if named.is_none() {
            next = state.hand_over();
        }
        let holder = state.holder;
        let lends = state.waiters.first().is_some_and(|w| w.priority > 0);
        drop(state);
        let lent = next.as_ref().is_some_and(|next| next.priority > 0);
        if lends {
            adjust_chain(holder);
        }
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
        let next = state.hand_over();
        drop(state);
        wake(next);
    }
    if boost_of(task) != 0 {
        rt_mutex_setprio(task);
    }
}

/// [`exit`] for a task that the executor dropped, perhaps in the middle of
/// FUTEX_LOCK_PI.
pub(crate) fn forget_task(task: u64) {
    if let Some(futex) = with_links(task, |links| links.locking.take()).flatten() {
        let mut state = futex.state.lock();
        let mut next = None;
        if state.dequeue(task).is_none() && state.holder == Some(task) {
            futex.set_owner(&mut state, None);
            next = state.hand_over();
        }
        futex.detach(state, task);
        wake(next);
        // The use that its call had.
        drop(Handle(futex));
    }
    exit(task);
}

/// `rt_mutex_adjust_pi`: the priority of `task` is another one now. If it waits,
/// its place in the queue and what it lends go by that.
pub(crate) fn priority_changed(task: u64) {
    adjust_chain(requeue(task));
}

/// Put `task` where its priority belongs among the waiters. If that changed
/// anything, who has the lock.
fn requeue(task: u64) -> Option<u64> {
    let futex = with_links(task, |links| links.locking.clone()).flatten()?;
    let mut state = futex.state.lock();
    // Read under the lock, so that the last one to get here has the latest.
    let priority = rt_priority_of(task);
    let at = state.waiters.iter().position(|w| w.task == task)?;
    if state.waiters[at].priority == priority {
        return None;
    }
    let mut waiter = state.waiters.remove(at);
    waiter.priority = priority;
    state.enqueue(waiter);
    state.holder
}

/// `rt_mutex_adjust_prio_chain`: the waiters for `task`'s locks changed, so its
/// priority may, too, and with it that of whoever it waits for.
fn adjust_chain(task: Option<u64>) {
    let mut next = task;
    for _ in 0..MAX_LOCK_DEPTH {
        let Some(task) = next else {
            return;
        };
        if !rt_mutex_setprio(task) {
            return;
        }
        next = requeue(task);
    }
}
