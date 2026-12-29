// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which class of locks was taken with which other one held.

use core::panic::Location;

use super::report::{Kind, Place, Report, Step, Taken, STEPS};
use super::{CLASSES, IN_IRQ};

/// Orders there can be (Linux `MAX_LOCKDEP_ENTRIES`). Order 0 is no order.
const ORDERS: usize = 1 << 15;
/// Heads of the lists that find a class by its place in the source.
const HEADS: usize = 4096;
/// Reports kept for [`Graph::take_report`]. Of more, the first ones stay.
const REPORTS: usize = 16;

/// A class of locks. The lists end with 0.
#[derive(Clone, Copy)]
struct Class {
    site: Place,
    nest: u8,
    /// The next class of the same [`HEADS`] list.
    next: u16,
    /// The first order from it, and the first one to it.
    after: u16,
    before: u16,
    /// The search that got here last, and the order it came by.
    seen: u32,
    by: u16,
    /// Where it was first used in the way of [`IN_IRQ`], and in the other one.
    in_irq_at: Place,
    irqs_on_at: Place,
}

/// `to` was taken with `from` held.
#[derive(Clone, Copy)]
struct Order {
    from: u16,
    to: u16,
    /// The next one from the same class, and the next one to the same class.
    next_after: u16,
    next_before: u16,
    held_at: Place,
    taken_at: Place,
    /// Reported as wrong: known, so that it is not reported twice, and not
    /// followed, or everything would contradict it from then on.
    refused: bool,
}

/// A [`Report`] as it is kept, small because it is made on the stack of whoever
/// takes a lock. An order stays what it is once it is noted.
#[derive(Clone, Copy)]
struct Note {
    kind: Kind,
    held: Taken,
    taken: Taken,
    /// The orders of the path.
    path: [u16; STEPS],
    steps: usize,
}

pub(super) struct Graph {
    classes: [Class; CLASSES],
    class_count: usize,
    heads: [u16; HEADS],
    orders: [Order; ORDERS],
    order_count: usize,
    /// The classes a search still has to look at. Each is in it once.
    queue: [u16; CLASSES],
    search: u32,
    notes: [Note; REPORTS],
    note_count: usize,
}

impl Graph {
    pub(super) const fn new() -> Self {
        const NO_CLASS: Class = Class {
            site: None,
            nest: 0,
            next: 0,
            after: 0,
            before: 0,
            seen: 0,
            by: 0,
            in_irq_at: None,
            irqs_on_at: None,
        };
        const NO_ORDER: Order = Order {
            from: 0,
            to: 0,
            next_after: 0,
            next_before: 0,
            held_at: None,
            taken_at: None,
            refused: false,
        };
        const NO_TAKEN: Taken = Taken {
            made: None,
            nest: 0,
            at: None,
        };
        const NO_NOTE: Note = Note {
            kind: Kind::Again,
            held: NO_TAKEN,
            taken: NO_TAKEN,
            path: [0; STEPS],
            steps: 0,
        };
        // All zero, so that a static one takes no room in the image.
        Self {
            classes: [NO_CLASS; CLASSES],
            class_count: 0,
            heads: [0; HEADS],
            orders: [NO_ORDER; ORDERS],
            order_count: 0,
            queue: [0; CLASSES],
            search: 0,
            notes: [NO_NOTE; REPORTS],
            note_count: 0,
        }
    }

    /// The class of the locks made at `site`, new or not. `None` if there is no
    /// room for a new one.
    pub(super) fn class(&mut self, site: &'static Location<'static>, nest: u8) -> Option<u16> {
        // By what it says and not by its address: the compiler makes a copy of
        // a place for each crate that a generic function is compiled in.
        let head = (site.line() as usize)
            .wrapping_mul(31)
            .wrapping_add(site.column() as usize)
            .wrapping_mul(31)
            .wrapping_add(site.file().len())
            .wrapping_mul(31)
            .wrapping_add(usize::from(nest))
            % HEADS;
        let mut at = self.heads[head];
        while at != 0 {
            let class = &self.classes[usize::from(at)];
            if class.nest == nest && class.site.is_some_and(|other| *other == *site) {
                return Some(at);
            }
            at = class.next;
        }
        let new = self.class_count + 1;
        if new == CLASSES {
            return None;
        }
        self.class_count = new;
        let class = &mut self.classes[new];
        class.site = Some(site);
        class.nest = nest;
        class.next = self.heads[head];
        self.heads[head] = new as u16;
        Some(new as u16)
    }

    /// The class was used this way for the first time.
    pub(super) fn used(&mut self, class: u16, bit: u8, at: Place) {
        let class = &mut self.classes[usize::from(class)];
        if bit == IN_IRQ {
            class.in_irq_at = at;
        } else {
            class.irqs_on_at = at;
        }
    }

    /// Whether this very order is known.
    pub(super) fn has(&self, from: u16, to: u16) -> bool {
        let mut at = self.classes[usize::from(from)].after;
        while at != 0 {
            let order = &self.orders[usize::from(at)];
            if order.to == to {
                return true;
            }
            at = order.next_after;
        }
        false
    }

    /// Note an order. `None` if there is no room.
    pub(super) fn add(
        &mut self,
        from: u16,
        to: u16,
        held_at: Place,
        taken_at: Place,
    ) -> Option<u16> {
        let new = self.order_count + 1;
        if new == ORDERS {
            return None;
        }
        self.order_count = new;
        let number = new as u16;
        let after = &mut self.classes[usize::from(from)].after;
        let next_after = core::mem::replace(after, number);
        let before = &mut self.classes[usize::from(to)].before;
        let next_before = core::mem::replace(before, number);
        self.orders[new] = Order {
            from,
            to,
            next_after,
            next_before,
            held_at,
            taken_at,
            refused: false,
        };
        Some(number)
    }

    /// The order was reported: do not follow it.
    pub(super) fn withdraw(&mut self, order: u16) {
        self.orders[usize::from(order)].refused = true;
    }

    /// The nearest class that `goal` accepts of those that the orders lead to from
    /// `start`, itself included. Backwards, of those that lead to it. A search in
    /// breadth, as Linux's `__bfs`.
    pub(super) fn reach(
        &mut self,
        start: u16,
        forward: bool,
        goal: impl Fn(u16) -> bool,
    ) -> Option<u16> {
        self.search = self.search.wrapping_add(1);
        let search = self.search;
        let first = &mut self.classes[usize::from(start)];
        first.seen = search;
        first.by = 0;
        self.queue[0] = start;
        let (mut head, mut tail) = (0, 1);
        while head < tail {
            let class = self.queue[head];
            head += 1;
            if goal(class) {
                return Some(class);
            }
            let class = self.classes[usize::from(class)];
            let mut at = if forward { class.after } else { class.before };
            while at != 0 {
                let order = self.orders[usize::from(at)];
                let other = if forward { order.to } else { order.from };
                let next = &mut self.classes[usize::from(other)];
                if !order.refused && next.seen != search {
                    next.seen = search;
                    next.by = at;
                    self.queue[tail] = other;
                    tail += 1;
                }
                at = if forward {
                    order.next_after
                } else {
                    order.next_before
                };
            }
        }
        None
    }

    fn lock(&self, class: u16, at: Place) -> Taken {
        let class = &self.classes[usize::from(class)];
        Taken {
            made: class.site,
            nest: class.nest,
            at,
        }
    }

    /// The orders that lead from one class to another, and how many they are.
    fn path(&mut self, from: u16, to: u16) -> ([u16; STEPS], usize) {
        let mut path = [0; STEPS];
        if from == to || self.reach(from, true, |class| class == to).is_none() {
            return (path, 0);
        }
        // The search left the way back in `by`. The start has none.
        let back = |class: u16| match self.classes[usize::from(class)].by {
            0 => None,
            order => Some(order),
        };
        let steps = core::iter::successors(back(to), |order| {
            back(self.orders[usize::from(*order)].from)
        });
        let count = steps.clone().count();
        for (at, order) in steps.enumerate() {
            if let Some(step) = path.get_mut(count - 1 - at) {
                *step = order;
            }
        }
        (path, count)
    }

    /// Taking `to` with `from` held is wrong. Report it, once. False if there is no
    /// room to note that it was.
    pub(super) fn refuse(
        &mut self,
        kind: Kind,
        from: u16,
        to: u16,
        held_at: Place,
        taken_at: &'static Location<'static>,
    ) -> bool {
        if self.has(from, to) {
            return true;
        }
        let (path, steps) = self.path(to, from);
        self.note(Note {
            kind,
            held: self.lock(from, held_at),
            taken: self.lock(to, Some(taken_at)),
            path,
            steps,
        });
        let Some(order) = self.add(from, to, held_at, Some(taken_at)) else {
            return false;
        };
        self.withdraw(order);
        true
    }

    /// `safe` is a class that interrupt handlers wait for, `exposed` one that is
    /// held with interrupts on, and the orders lead from one to the other.
    pub(super) fn report_usage(&mut self, kind: Kind, safe: u16, exposed: u16) {
        let (path, steps) = self.path(safe, exposed);
        let handler = self.classes[usize::from(safe)].in_irq_at;
        let open = self.classes[usize::from(exposed)].irqs_on_at;
        self.note(Note {
            kind,
            held: self.lock(safe, handler),
            taken: self.lock(exposed, open),
            path,
            steps,
        });
    }

    /// A table is full, and nothing is checked any more.
    pub(super) fn report_full(&mut self, table: Kind) {
        self.note(Note {
            kind: table,
            held: Taken::default(),
            taken: Taken::default(),
            path: [0; STEPS],
            steps: 0,
        });
    }

    fn note(&mut self, note: Note) {
        if let Some(free) = self.notes.get_mut(self.note_count) {
            *free = note;
            self.note_count += 1;
        }
    }

    pub(super) fn report_count(&self) -> usize {
        self.note_count
    }

    /// The oldest report, if any.
    pub(super) fn take_report(&mut self) -> Option<Report> {
        self.note_count = self.note_count.checked_sub(1)?;
        let note = self.notes[0];
        self.notes.rotate_left(1);
        let mut path = [Step::default(); STEPS];
        for (step, order) in path.iter_mut().zip(note.path).take(note.steps) {
            let order = self.orders[usize::from(order)];
            *step = Step {
                first: self.lock(order.from, order.held_at),
                second: self.lock(order.to, order.taken_at),
            };
        }
        Some(Report {
            kind: note.kind,
            held: note.held,
            taken: note.taken,
            path,
            steps: note.steps,
        })
    }
}
