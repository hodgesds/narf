// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bucket queue with reusable, generation-checked waiter slots. Whoever inserts
//! a waiter says where: at the end, or before another one.
//!
//! Links are slot indexes, so growing the arena cannot invalidate them.
//! The owning futex bucket lock serializes every operation. A saved handle
//! cannot remove a later waiter that reused its slot.
//!
//! Arrivals are counted, so that an operation which has to let go of the lock
//! can still tell those that waited when it began from those that came later.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Handle {
    index: usize,
    generation: u64,
}

struct Slot<T> {
    generation: u64,
    /// [`Queue::arrivals`] when it arrived, itself included.
    arrival: u64,
    prev: Option<usize>,
    // Queue successor while occupied, free-list successor otherwise.
    next: Option<usize>,
    value: Option<T>,
}

/// Private storage allocated and retired without the IRQ-safe bucket lock.
/// Slot indices and generations survive a change of backing allocation.
/// Based on NARF userspace/src/handlers/futex_queue.rs at 6d7d1c5d63.
pub(super) struct Spare<T>(Vec<Slot<T>>);

impl<T> Spare<T> {
    pub(super) fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) fn reserve(
        &mut self,
        slots: usize,
    ) -> Result<(), alloc::collections::TryReserveError> {
        debug_assert!(self.0.is_empty());
        self.0.try_reserve_exact(slots)
    }
}

pub(super) struct Queue<T> {
    live: usize,
    slots: Vec<Slot<T>>,
    head: Option<usize>,
    tail: Option<usize>,
    free: Option<usize>,
    arrivals: u64,
}

impl<T> Queue<T> {
    pub(super) const fn new() -> Self {
        Self {
            live: 0,
            slots: Vec::new(),
            head: None,
            tail: None,
            free: None,
            arrivals: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.live
    }

    /// Called under the bucket lock. Include free-list entries when sizing
    /// the available space. On failure tell the caller how much to prepare
    /// before taking the lock again. On success leave the old buffer in spare.
    pub(super) fn make_room(&mut self, count: usize, spare: &mut Spare<T>) -> Result<(), usize> {
        let need = self.live.saturating_add(count);
        if need <= self.slots.capacity() {
            return Ok(());
        }
        if need > spare.0.capacity() {
            return Err(need.max(self.slots.capacity().saturating_mul(2)).max(4));
        }
        // need exceeds even the current capacity, so append cannot grow.
        debug_assert!(spare.0.is_empty());
        spare.0.append(&mut self.slots);
        core::mem::swap(&mut self.slots, &mut spare.0);
        Ok(())
    }

    /// How many have arrived so far.
    pub(super) fn arrivals(&self) -> u64 {
        self.arrivals
    }

    /// Whether the entry was here when [`Self::arrivals`] was `arrivals`.
    pub(super) fn arrived_by(&self, handle: Handle, arrivals: u64) -> bool {
        self.get(handle).is_some() && self.slots[handle.index].arrival <= arrivals
    }

    /// The entry waits on another futex from now on.
    pub(super) fn renew_arrival(&mut self, handle: Handle) {
        if self.get(handle).is_some() {
            self.arrivals += 1;
            self.slots[handle.index].arrival = self.arrivals;
        }
    }

    fn handle(&self, index: usize) -> Handle {
        Handle {
            index,
            generation: self.slots[index].generation,
        }
    }

    pub(super) fn front(&self) -> Option<Handle> {
        self.head.map(|i| self.handle(i))
    }

    pub(super) fn next(&self, handle: Handle) -> Option<Handle> {
        self.get(handle)?;
        self.slots[handle.index].next.map(|i| self.handle(i))
    }

    pub(super) fn get(&self, handle: Handle) -> Option<&T> {
        let slot = self.slots.get(handle.index)?;
        (slot.generation == handle.generation)
            .then_some(slot.value.as_ref())
            .flatten()
    }

    pub(super) fn get_mut(&mut self, handle: Handle) -> Option<&mut T> {
        let slot = self.slots.get_mut(handle.index)?;
        (slot.generation == handle.generation)
            .then_some(slot.value.as_mut())
            .flatten()
    }

    pub(super) fn push_back(&mut self, value: T) -> Handle {
        self.insert(value, self.tail, None)
    }

    /// Insert before the first one that is `later`, or at the end.
    pub(super) fn push_before(&mut self, value: T, later: impl Fn(&T) -> bool) -> Handle {
        let (mut prev, mut next) = (None, self.head);
        while let Some(index) = next {
            let slot = &self.slots[index];
            if later(slot.value.as_ref().expect("futex queue link")) {
                break;
            }
            (prev, next) = (next, slot.next);
        }
        self.insert(value, prev, next)
    }

    fn insert(&mut self, value: T, prev: Option<usize>, next: Option<usize>) -> Handle {
        debug_assert!(self.live < self.slots.capacity());
        self.live += 1;
        self.arrivals += 1;
        let arrival = self.arrivals;
        let index = if let Some(index) = self.free {
            let slot = &mut self.slots[index];
            self.free = slot.next;
            slot.generation = slot
                .generation
                .checked_add(1)
                .expect("futex slot generation exhausted");
            slot.arrival = arrival;
            slot.prev = prev;
            slot.next = next;
            slot.value = Some(value);
            index
        } else {
            let index = self.slots.len();
            self.slots.push(Slot {
                generation: 1,
                arrival,
                prev,
                next,
                value: Some(value),
            });
            index
        };
        match prev {
            Some(prev) => self.slots[prev].next = Some(index),
            None => self.head = Some(index),
        }
        match next {
            Some(next) => self.slots[next].prev = Some(index),
            None => self.tail = Some(index),
        }
        self.handle(index)
    }

    pub(super) fn remove(&mut self, handle: Handle) -> Option<T> {
        let slot = self.slots.get_mut(handle.index)?;
        if slot.generation != handle.generation {
            return None;
        }
        let value = slot.value.take()?;
        self.live -= 1;
        let (prev, next) = (slot.prev, slot.next);
        slot.prev = None;
        slot.next = self.free;
        self.free = Some(handle.index);
        if let Some(prev) = prev {
            self.slots[prev].next = next;
        } else {
            self.head = next;
        }
        if let Some(next) = next {
            self.slots[next].prev = prev;
        } else {
            self.tail = prev;
        }
        Some(value)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Handle, &T)> {
        let mut next = self.head;
        core::iter::from_fn(move || {
            let index = next?;
            let slot = &self.slots[index];
            next = slot.next;
            Some((
                self.handle(index),
                slot.value.as_ref().expect("futex queue link"),
            ))
        })
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut next = self.front();
        while let Some(handle) = next {
            next = self.next(handle);
            if !keep(self.get(handle).expect("futex queue link")) {
                self.remove(handle);
            }
        }
    }
}
