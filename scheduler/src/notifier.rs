// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/notifier.c.

//! Callback lists that are walked with nothing locked: [`NotifierChain`].
//!
//! A `Vec` of callbacks under a spin lock is easy to walk with the lock still
//! held. Then every callback runs with interrupts masked, may not sleep, and
//! hangs its CPU if it subscribes, unsubscribes or raises the event again. The
//! chain takes its lock only to find the next callback.
//!
//! Linux has `atomic_notifier_head`, walked under RCU, and
//! `blocking_notifier_head`, walked under an rwsem. Both let a callback run
//! while another one is being added, and both wait for running callbacks when one
//! is taken off, as this does ([`CallbackGate`]).

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use crate::callback_gate::CallbackGate;

/// Names one callback of a chain, to take it off again.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NotifierId(u64);

struct Entry<F: ?Sized> {
    id: u64,
    gate: CallbackGate,
    call: F,
}

type Shared<E> = TcbArc<Entry<dyn Fn(&E) + Send + Sync>>;

struct Entries<E: 'static> {
    /// The id of the last callback registered; the first gets 1.
    last: u64,
    /// In the order of their ids.
    list: TcbVec<Shared<E>>,
}

/// Callbacks for an event `E`, called in the order they were registered.
///
/// The list and the closures are in the shared arena, so any domain may
/// register and any may call. What a closure captures stays where it was.
pub struct NotifierChain<E: 'static> {
    entries: IrqSafeSpinLock<Entries<E>>,
}

impl<E: 'static> NotifierChain<E> {
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            entries: IrqSafeSpinLock::new(Entries {
                last: 0,
                list: TcbVec::new(),
            }),
        }
    }

    /// Add a callback at the end. May be called from a callback of this chain;
    /// the new one then gets the next event, not this one.
    pub fn register<F>(&self, call: F) -> NotifierId
    where
        F: Fn(&E) + Send + Sync + 'static,
    {
        let mut entries = self.entries.lock();
        let id = entries.last + 1;
        let entry: Shared<E> = TcbArc::new(Entry {
            id,
            gate: CallbackGate::new(),
            call,
        });
        entries.last = id;
        entries.list.push(entry);
        NotifierId(id)
    }

    /// Take a callback off. False if it is gone already.
    ///
    /// Nobody is in the callback any more when this returns, nor enters it, if
    /// the caller may sleep and has no lock. Otherwise somebody may still be in it,
    /// and so may be the caller, whom this does not wait for:
    /// [`CallbackGate::close_and_wait`]. What the closure owns lives until all are
    /// through.
    #[track_caller]
    pub fn unregister(&self, id: NotifierId) -> bool {
        let gone = {
            let mut entries = self.entries.lock();
            let index = entries.list.iter().position(|entry| entry.id == id.0);
            index.map(|index| entries.list.remove(index))
        };
        let Some(gone) = gone else {
            return false;
        };
        gone.gate.close_and_wait();
        // The closure is dropped here, unlocked: what it owns may do anything.
        true
    }

    /// Call every callback that was registered when this began, and is still
    /// when its turn comes. No lock is held around a callback: it may sleep if
    /// the caller may, and use the chain.
    pub fn call(&self, event: &E) {
        let end = self.entries.lock().last;
        let mut done = 0;
        while let Some(entry) = self.after(done, end) {
            // Taken off in this moment, it is not called.
            let _ = entry.gate.run(|| (entry.call)(event));
            done = entry.id;
        }
    }

    /// The first callback with an id above `done`, if it is at most `end`.
    fn after(&self, done: u64, end: u64) -> Option<Shared<E>> {
        self.entries
            .lock()
            .list
            .iter()
            .find(|entry| entry.id > done)
            .filter(|entry| entry.id <= end)
            .cloned()
    }

    /// How many callbacks there are.
    pub fn len(&self) -> usize {
        self.entries.lock().list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Take every callback off, as [`Self::unregister`] does one.
    #[track_caller]
    pub fn clear(&self) {
        let gone = core::mem::take(&mut self.entries.lock().list);
        for entry in gone.iter() {
            entry.gate.close();
        }
        for entry in gone.iter() {
            entry.gate.close_and_wait();
        }
    }
}

impl<E: 'static> Default for NotifierChain<E> {
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

impl<E: 'static> core::fmt::Debug for NotifierChain<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotifierChain")
            .field("callbacks", &self.len())
            .finish()
    }
}

mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The callbacks of a chain run in order, with its lock released: one that
    /// raises the event again, or registers another, hung its CPU when the list
    /// was walked under the lock.
    fn smoke_notifier_callback_may_use_the_chain() -> TestResult {
        static CHAIN: NotifierChain<u32> = NotifierChain::new();
        static ORDER: AtomicU32 = AtomicU32::new(0);
        static LATE: AtomicU32 = AtomicU32::new(0);
        static LOCKED: AtomicU32 = AtomicU32::new(0);
        CHAIN.clear();
        ORDER.store(0, Ordering::Relaxed);
        LATE.store(0, Ordering::Relaxed);
        LOCKED.store(0, Ordering::Relaxed);
        let held = narf_lib::sync::irq_safe_locks_held().unwrap_or(0);
        CHAIN.register(move |&event| {
            if narf_lib::sync::irq_safe_locks_held().unwrap_or(0) != held {
                LOCKED.fetch_add(1, Ordering::Relaxed);
            }
            if event == 1 {
                CHAIN.register(|_| {
                    LATE.fetch_add(1, Ordering::Relaxed);
                });
                CHAIN.call(&2);
            }
            ORDER.store(
                ORDER.load(Ordering::Relaxed) * 10 + event,
                Ordering::Relaxed,
            );
        });
        CHAIN.call(&1);
        let (order, late) = (ORDER.load(Ordering::Relaxed), LATE.load(Ordering::Relaxed));
        let count = CHAIN.len();
        CHAIN.clear();
        if LOCKED.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("a callback ran with the chain locked");
        }
        if order != 21 {
            return TestResult::Fail("the event raised in a callback was not delivered in it");
        }
        // Registered during event 1: it gets event 2, raised after, only.
        if late != 1 || count != 2 {
            return TestResult::Fail("a callback got the event it was registered in");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/notifier",
        smoke_notifier_callback_may_use_the_chain
    );

    /// A callback taken off by an earlier one of the same event is not called,
    /// and what it owns is dropped with the chain unlocked.
    fn smoke_notifier_unregister_in_a_callback() -> TestResult {
        static CHAIN: NotifierChain<()> = NotifierChain::new();
        static VICTIM: IrqSafeSpinLock<Option<NotifierId>> = IrqSafeSpinLock::new(None);
        static CALLED: AtomicU32 = AtomicU32::new(0);
        static DROPPED: AtomicU32 = AtomicU32::new(0);
        #[derive(Debug)]
        struct Owned;
        impl Drop for Owned {
            fn drop(&mut self) {
                // Takes the chain's lock.
                DROPPED.fetch_add(1 + CHAIN.len() as u32, Ordering::Relaxed);
            }
        }
        CHAIN.clear();
        CALLED.store(0, Ordering::Relaxed);
        DROPPED.store(0, Ordering::Relaxed);
        CHAIN.register(|()| {
            let victim = VICTIM.lock().take();
            if let Some(id) = victim {
                CHAIN.unregister(id);
            }
        });
        let owned = Owned;
        let id = CHAIN.register(move |()| {
            let _ = &owned;
            CALLED.fetch_add(1, Ordering::Relaxed);
        });
        CHAIN.call(&());
        *VICTIM.lock() = Some(id);
        CHAIN.call(&());
        let again = CHAIN.unregister(id);
        CHAIN.clear();
        if CALLED.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("a callback that was taken off was called");
        }
        if again {
            return TestResult::Fail("a callback was taken off twice");
        }
        if DROPPED.load(Ordering::Relaxed) != 2 {
            return TestResult::Fail("the closure was not dropped once, after it left the list");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/notifier",
        smoke_notifier_unregister_in_a_callback
    );

    /// Who takes a callback off may let go of what it works on. A callback that
    /// another task was in went on after that.
    fn smoke_notifier_unregister_waits_for_the_callback() -> TestResult {
        static CHAIN: NotifierChain<()> = NotifierChain::new();
        static INSIDE: AtomicU32 = AtomicU32::new(0);
        static OVER: AtomicU32 = AtomicU32::new(0);
        static SEEN: AtomicU32 = AtomicU32::new(0);
        static ID: IrqSafeSpinLock<Option<NotifierId>> = IrqSafeSpinLock::new(None);
        let _on = crate::tests::InterruptsOn::new();
        CHAIN.clear();
        INSIDE.store(0, Ordering::Release);
        OVER.store(0, Ordering::Release);
        SEEN.store(0, Ordering::Release);
        *ID.lock() = Some(CHAIN.register(|()| {
            INSIDE.store(1, Ordering::Release);
            // Until the other task is about to take it off, and a little longer.
            let deadline = narf_time::Deadline::after_ms(2_000);
            while INSIDE.load(Ordering::Acquire) == 1 && !deadline.expired() {
                crate::device_lock::give_way();
            }
            for _ in 0..3 {
                crate::device_lock::give_way();
            }
            OVER.store(1, Ordering::Release);
        }));
        crate::__reset_queues_for_test();
        crate::spawn_stackful(async { CHAIN.call(&()) });
        crate::spawn(async {
            while INSIDE.load(Ordering::Acquire) == 0 {
                crate::yield_now().await;
            }
            INSIDE.store(2, Ordering::Release);
            let id = ID.lock().take();
            let gone = id.is_some_and(|id| CHAIN.unregister(id));
            let seen = u32::from(gone) + OVER.load(Ordering::Acquire);
            SEEN.store(seen, Ordering::Release);
        });
        crate::run_until_empty();
        CHAIN.clear();
        if SEEN.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("the callback still ran when it was taken off");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/notifier",
        smoke_notifier_unregister_waits_for_the_callback
    );
}
