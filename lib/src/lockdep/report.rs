// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the checker found, and how it says so.

use core::fmt;
use core::panic::Location;

/// A place in the source. `None` for a lock that no constructor made, such as
/// one in zeroed memory.
pub(super) type Place = Option<&'static Location<'static>>;

/// How many steps of a chain a report has.
pub(super) const STEPS: usize = 8;

/// A lock and an acquisition of it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Taken {
    /// Where the lock is made, which names its class.
    pub(super) made: Place,
    /// The nesting level it was taken with.
    pub(super) nest: u8,
    /// Where it was taken.
    pub(super) at: Place,
}

/// An order seen before: `second` was taken with `first` held.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Step {
    pub(super) first: Taken,
    pub(super) second: Taken,
}

/// What is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// The lock itself is held already.
    Again,
    /// Another lock of its class is held.
    SameClass,
    /// The classes were taken the other way round before.
    Order,
    /// Interrupt handlers wait for it, and it is held with interrupts on.
    Interrupt,
    /// The first is one interrupt handlers wait for, the second is held with
    /// interrupts on, and there is an order from the first to the second.
    InterruptOrder,
    /// A lock that keeps the CPU is held, and the second one's holder may sleep.
    Asleep,
    /// One of the checker's tables is full, and it stops: the one of the
    /// classes, of the orders, or of the locks that one CPU holds.
    ManyClasses,
    ManyOrders,
    ManyHeld,
}

/// Something wrong with the order in which locks are taken. Its `Display` is the
/// report, over several lines.
#[derive(Clone, Copy, Debug)]
pub struct Report {
    pub(super) kind: Kind,
    pub(super) held: Taken,
    pub(super) taken: Taken,
    /// The orders seen before that contradict this one.
    pub(super) path: [Step; STEPS],
    /// How many there are, of which `path` has the first ones.
    pub(super) steps: usize,
}

impl fmt::Display for Taken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the lock made at {}", Shown(self.made))?;
        if self.nest != 0 {
            write!(f, " (nested, {})", self.nest)?;
        }
        write!(f, ", taken at {}", Shown(self.at))
    }
}

struct Shown(Place);

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(place) => fmt::Display::fmt(place, f),
            None => f.write_str("an unknown place"),
        }
    }
}

fn full(f: &mut fmt::Formatter<'_>, table: &str) -> fmt::Result {
    write!(
        f,
        "lock order: too many {table}, nothing is checked from here on"
    )
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, held, taken) = match self.kind {
            Kind::Again => (
                "a lock is taken again by its holder, which will wait for itself",
                "held",
                "taken",
            ),
            Kind::SameClass => (
                "two locks of one class are held, and nothing says which comes first \
                 (`lock_nested` for the second, if something does)",
                "held",
                "taken",
            ),
            Kind::Order => (
                "locks are taken in an order that contradicts an earlier one",
                "held",
                "taken",
            ),
            Kind::Interrupt => (
                "a lock that interrupt handlers wait for is held with interrupts on",
                "in a handler",
                "interrupts on",
            ),
            Kind::InterruptOrder => (
                "a lock that interrupt handlers wait for is held while one is taken that is \
                 held elsewhere with interrupts on",
                "in a handler",
                "interrupts on",
            ),
            Kind::Asleep => (
                "a lock whose holder may sleep is waited for by one who keeps the CPU",
                "held",
                "taken",
            ),
            Kind::ManyClasses => return full(f, "classes of locks"),
            Kind::ManyOrders => return full(f, "orders of locks"),
            Kind::ManyHeld => return full(f, "locks held at a time"),
        };
        write!(
            f,
            "lock order: {what}\n  {held}: {}\n  {taken}: {}",
            self.held, self.taken
        )?;
        for step in self.path.iter().take(self.steps) {
            write!(
                f,
                "\n  seen before: {}\n    and with it {}",
                step.first, step.second
            )?;
        }
        if self.steps > STEPS {
            write!(f, "\n  and {} steps more", self.steps - STEPS)?;
        }
        Ok(())
    }
}
