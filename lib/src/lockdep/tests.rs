// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of the checker, on a host and in the kernel. Each makes its own classes
//! of locks, and takes the reports of what it does wrong on purpose.

use core::panic::Location;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{Again, Caller, Checker, HeldStack, Kind, LockMap, Report, DEPTH};
use crate::lockdep;
use crate::sync::{lock_all, IrqSafeSpinLock, IrqsEnabled, SpinLock};

/// The checker the tests of the rules use: the kernel's, or on a host, where other
/// tests run at the same time, one of their own.
fn checker() -> &'static Checker {
    #[cfg(test)]
    {
        static OWN: Checker = Checker::new();
        &OWN
    }
    #[cfg(not(test))]
    &super::CHECKER
}

/// A CPU that is not there.
struct Cpu {
    checker: &'static Checker,
    held: HeldStack<DEPTH>,
    in_irq: bool,
    irqs_on: bool,
}

impl Cpu {
    const fn new(checker: &'static Checker) -> Self {
        Self {
            checker,
            held: HeldStack::new(),
            in_irq: false,
            irqs_on: false,
        }
    }

    #[track_caller]
    fn caller(&self) -> Caller {
        Caller {
            at: Location::caller(),
            in_irq: self.in_irq,
            irqs_on: self.irqs_on,
        }
    }

    #[track_caller]
    fn take_nested(&self, map: &LockMap, nest: u8) {
        let by = self.caller();
        let _ = self.checker.before(self.held.view(), map, nest, by);
        self.checker.taken(self.held.view(), map, nest, true, by);
    }

    #[track_caller]
    fn take(&self, map: &LockMap) {
        self.take_nested(map, 0);
    }

    #[track_caller]
    fn attempt(&self, map: &LockMap) {
        let by = self.caller();
        self.checker.taken(self.held.view(), map, 0, false, by);
    }

    #[track_caller]
    fn take_in_set(&self, maps: &[LockMap]) {
        let by = self.caller();
        for map in maps {
            let _ = self.checker.take_in_set(self.held.view(), map, by);
        }
    }

    fn release(&self, map: &LockMap) {
        self.held.view().release(map);
    }

    /// Take the locks in this order and let them go again.
    #[track_caller]
    fn chain(&self, maps: &[&LockMap]) {
        for map in maps {
            self.take(map);
        }
        for map in maps {
            self.release(map);
        }
    }

    /// The kind of the only report there is.
    fn reported(&self) -> Option<Kind> {
        let first = self.report()?;
        if self.report().is_some() {
            return None;
        }
        Some(first.kind)
    }

    fn report(&self) -> Option<Report> {
        self.checker.with_graph(super::Graph::take_report).flatten()
    }
}

fn fail_unless(ok: bool, why: &'static str) -> Result<(), TestResult> {
    if ok {
        Ok(())
    } else {
        Err(TestResult::Fail(why))
    }
}

fn verdict(result: Result<(), TestResult>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => why,
    }
}

/// Two locks in both orders, and a circle of three. Each is found by one CPU,
/// with nobody else there, and reported once.
fn smoke_lockdep_finds_inverted_orders() -> TestResult {
    let cpu = Cpu::new(checker());
    let (a, b, c) = (LockMap::new(), LockMap::new(), LockMap::new());
    verdict((|| {
        cpu.chain(&[&a, &b]);
        cpu.chain(&[&a, &b]);
        cpu.chain(&[&b, &c]);
        cpu.chain(&[&a, &c]);
        fail_unless(cpu.report().is_none(), "a proper order was refused")?;
        cpu.chain(&[&c, &a]);
        let Some(report) = cpu.report() else {
            return Err(TestResult::Fail(
                "an order that leads in a circle was allowed",
            ));
        };
        fail_unless(
            report.kind == Kind::Order && report.steps >= 1,
            "the circle was reported as something else",
        )?;
        fail_unless(
            report.held.made == c.site && report.taken.made == a.site,
            "the report names other locks",
        )?;
        fail_unless(
            report.path[0].first.made == a.site
                && report.path[report.steps - 1].second.made == c.site,
            "the report does not say what the order contradicts",
        )?;
        cpu.chain(&[&c, &a]);
        fail_unless(cpu.report().is_none(), "the same order was reported twice")?;
        // Refused orders are not built on.
        cpu.chain(&[&a, &b]);
        cpu.chain(&[&b, &a]);
        fail_unless(
            cpu.reported() == Some(Kind::Order),
            "the inversion of two locks was not reported once",
        )
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_finds_inverted_orders);

/// Locks made at one place are one class: which instance was taken does not
/// matter for the order, and two of them at a time need a nesting level.
fn smoke_lockdep_classes_and_nesting() -> TestResult {
    let cpu = Cpu::new(checker());
    let [one, two] = [(); 2].map(|()| LockMap::new());
    let other = LockMap::new();
    verdict((|| {
        fail_unless(one.site == two.site, "one place in the source is two")?;
        cpu.chain(&[&one, &other]);
        cpu.chain(&[&other, &two]);
        fail_unless(
            cpu.reported() == Some(Kind::Order),
            "another lock of the class was taken for another class",
        )?;
        cpu.take(&one);
        cpu.take_nested(&two, 1);
        cpu.release(&one);
        cpu.release(&two);
        cpu.take(&two);
        cpu.take_nested(&one, 1);
        cpu.release(&two);
        cpu.release(&one);
        fail_unless(cpu.report().is_none(), "a declared nesting was refused")?;
        cpu.chain(&[&one, &two]);
        fail_unless(
            cpu.reported() == Some(Kind::SameClass),
            "two locks of a class in no declared order were allowed",
        )
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_classes_and_nesting);

/// An attempt adds no order that leads to it, one that leads from it, and a lock
/// is found to be held already before it is waited for.
fn smoke_lockdep_attempts_and_second_acquisitions() -> TestResult {
    let cpu = Cpu::new(checker());
    let (a, b, c) = (LockMap::new(), LockMap::new(), LockMap::new());
    verdict((|| {
        cpu.chain(&[&a, &b]);
        cpu.take(&b);
        cpu.attempt(&a);
        fail_unless(cpu.report().is_none(), "an attempt was refused")?;
        // Both `a` and what was held before it come before `c`.
        cpu.take(&c);
        cpu.release(&c);
        cpu.release(&a);
        cpu.release(&b);
        cpu.chain(&[&c, &a]);
        fail_unless(
            cpu.reported() == Some(Kind::Order),
            "what was taken under an attempted lock was forgotten",
        )?;
        cpu.chain(&[&c, &b]);
        fail_unless(
            cpu.reported() == Some(Kind::Order),
            "what was held below an attempted lock was forgotten",
        )?;
        cpu.take(&a);
        let again = cpu.checker.before(cpu.held.view(), &a, 0, cpu.caller());
        cpu.release(&a);
        match again {
            Err(Again(Some(_))) => Ok(()),
            _ => Err(TestResult::Fail("a lock was waited for by its holder")),
        }
    })())
}
kernel_test_in!(
    "lib/lockdep",
    smoke_lockdep_attempts_and_second_acquisitions
);

/// A lock that a handler waits for is not held with interrupts on, nor with a
/// lock taken under it that is.
fn smoke_lockdep_interrupt_use() -> TestResult {
    let mut cpu = Cpu::new(checker());
    let (a, b, c, d) = (
        LockMap::new(),
        LockMap::new(),
        LockMap::new(),
        LockMap::new(),
    );
    verdict((|| {
        // `a` in a handler, `b` with interrupts on.
        cpu.in_irq = true;
        cpu.chain(&[&a]);
        cpu.in_irq = false;
        cpu.irqs_on = true;
        cpu.chain(&[&b]);
        // The handler that takes `a` runs on top of the holder of `b`: an order
        // between the two is none of a handler's locks.
        cpu.take(&b);
        cpu.in_irq = true;
        cpu.irqs_on = false;
        cpu.chain(&[&a]);
        cpu.in_irq = false;
        cpu.release(&b);
        fail_unless(cpu.report().is_none(), "two separate locks were refused")?;
        cpu.chain(&[&a, &b]);
        let report = cpu.report();
        fail_unless(
            report.is_some_and(|report| {
                report.kind == Kind::InterruptOrder
                    && report.held.made == a.site
                    && report.taken.made == b.site
                    && report.steps == 1
            }),
            "a lock of a handler was held for one with interrupts on",
        )?;
        // The same found the other way round: the order first, then the use.
        cpu.chain(&[&c, &d]);
        cpu.in_irq = true;
        cpu.chain(&[&c]);
        cpu.in_irq = false;
        fail_unless(cpu.report().is_none(), "a lock of a handler was refused")?;
        cpu.take(&d);
        cpu.checker.exposed(cpu.held.view());
        cpu.release(&d);
        fail_unless(
            cpu.reported() == Some(Kind::InterruptOrder),
            "interrupts came on with a lock that a handler's leads to",
        )?;
        cpu.irqs_on = true;
        cpu.chain(&[&c]);
        cpu.irqs_on = false;
        fail_unless(
            cpu.reported() == Some(Kind::Interrupt),
            "a lock of a handler was held with interrupts on",
        )
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_interrupt_use);

/// Locks may be let go in any order.
fn smoke_lockdep_held_stack() -> TestResult {
    let cpu = Cpu::new(checker());
    let (a, b, c) = (LockMap::new(), LockMap::new(), LockMap::new());
    verdict((|| {
        cpu.take(&a);
        cpu.take(&b);
        cpu.take(&c);
        cpu.release(&b);
        let held = cpu.held.view();
        fail_unless(
            held.len() == 2
                && held.get(0).lock == a.address()
                && held.get(1).lock == c.address()
                && !held.remove(b.address()),
            "letting one lock go changed the others",
        )?;
        cpu.release(&a);
        cpu.release(&c);
        fail_unless(
            held.len() == 0 && cpu.report().is_none(),
            "a lock stayed on the list, or a proper order was refused",
        )
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_held_stack);

/// All locks of a table are held as one, more of them than a CPU can hold one by
/// one. They come in an order with other locks as one of them does.
fn smoke_lockdep_every_lock_of_a_table() -> TestResult {
    let cpu = Cpu::new(checker());
    let table = [(); 2 * DEPTH].map(|()| LockMap::new());
    let other_table = [(); 2 * DEPTH].map(|()| LockMap::new());
    let (outer, inner) = (LockMap::new(), LockMap::new());
    let held = cpu.held.view();
    verdict((|| {
        cpu.take(&outer);
        cpu.take_in_set(&table);
        cpu.take(&inner);
        fail_unless(
            held.len() == 3 && cpu.report().is_none(),
            "a table's locks are not held as one",
        )?;
        // The first goes first, and the last one after a lock taken later.
        for map in &table[..table.len() - 1] {
            cpu.release(map);
        }
        fail_unless(
            held.len() == 3 && held.find(table[0].address()).is_none(),
            "a table was let go before its last lock",
        )?;
        cpu.release(&inner);
        cpu.release(&table[table.len() - 1]);
        fail_unless(
            held.len() == 1 && held.get(0).lock == outer.address(),
            "a table's last lock stayed on the list",
        )?;
        cpu.release(&outer);

        cpu.chain(&[&inner, &table[1]]);
        fail_unless(
            cpu.reported() == Some(Kind::Order),
            "what was taken under a table's locks was forgotten",
        )?;
        // One lock of a table does not go with all of them, whichever is first.
        cpu.take(&table[1]);
        cpu.take_in_set(&table[2..]);
        fail_unless(
            cpu.reported() == Some(Kind::SameClass),
            "all of a table's locks were waited for with one of them held",
        )?;
        for map in &table[1..] {
            cpu.release(map);
        }
        cpu.take_in_set(&other_table[1..]);
        cpu.take(&other_table[0]);
        fail_unless(
            cpu.reported() == Some(Kind::SameClass),
            "one of a table's locks was waited for with the others held",
        )?;
        for map in &other_table {
            cpu.release(map);
        }
        fail_unless(held.len() == 0, "a lock stayed on the list")
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_every_lock_of_a_table);

/// [`lock_all`] holds each lock of its table until it is dropped, and the kernel's
/// checker, whose report would fail the test, has nothing against it.
fn smoke_lock_all_holds_every_lock() -> TestResult {
    const LOCKS: usize = 2 * DEPTH;
    static TABLE: [IrqSafeSpinLock<usize>; LOCKS] = [const { IrqSafeSpinLock::new(0) }; LOCKS];
    verdict((|| {
        let mut all = lock_all(TABLE.each_ref());
        for (at, value) in all.iter_mut().enumerate() {
            **value = at;
        }
        fail_unless(
            TABLE.iter().all(|lock| lock.try_lock().is_none()),
            "a lock of the table is free",
        )?;
        drop(all);
        let mut stored = TABLE.iter().enumerate();
        fail_unless(
            stored.all(|(at, lock)| lock.try_lock().is_some_and(|value| *value == at)),
            "a lock of the table was not let go, or guards another one's value",
        )
    })())
}
kernel_test_in!("lib/lockdep", smoke_lock_all_holds_every_lock);

/// The locks of the kernel itself are seen: the ones in use, their order, and
/// interrupts that come on too early.
fn smoke_lockdep_watches_the_kernels_locks() -> TestResult {
    static OUTER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    static INNER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    static PLAIN: SpinLock<()> = SpinLock::new(());
    fn found(kind: Kind, made: &'static Location<'static>) -> bool {
        lockdep::take_report()
            .is_some_and(|report| report.kind == kind && report.taken.made == Some(made))
    }
    verdict((|| {
        let outer = OUTER.lock();
        let inner = INNER.lock();
        let map = |lock: &'static IrqSafeSpinLock<()>| lock.checked_map();
        fail_unless(
            lockdep::holds(map(&OUTER)) && lockdep::holds(map(&INNER)),
            "a held lock is not on the list",
        )?;
        drop(inner);
        drop(outer);
        fail_unless(
            !lockdep::holds(map(&OUTER)) && !lockdep::holds(map(&INNER)),
            "a lock is on the list after its release",
        )?;
        drop(PLAIN.lock(IrqsEnabled));
        let Some(outer_site) = map(&OUTER).site else {
            return Err(TestResult::Fail("a lock does not know where it is made"));
        };
        // Other CPUs go on, so somebody else's report may come between. That one
        // is lost here, and comes again with the next boot.
        let inner = INNER.lock();
        let outer = OUTER.lock();
        drop(outer);
        drop(inner);
        fail_unless(
            found(Kind::Order, outer_site),
            "an inversion of two of the kernel's locks was not found",
        )?;
        lockdep::pause();
        let outer = OUTER.lock();
        let paused = !lockdep::holds(map(&OUTER));
        lockdep::resume();
        drop(outer);
        fail_unless(paused, "a pause does not stop the checks")
    })())
}
kernel_test_in!("lib/lockdep", smoke_lockdep_watches_the_kernels_locks);

#[cfg(test)]
mod host {
    extern crate std;

    use super::*;
    use std::string::ToString;

    #[test]
    fn rules() {
        for test in [
            smoke_lockdep_finds_inverted_orders,
            smoke_lockdep_classes_and_nesting,
            smoke_lockdep_attempts_and_second_acquisitions,
            smoke_lockdep_interrupt_use,
            smoke_lockdep_held_stack,
            smoke_lockdep_every_lock_of_a_table,
            smoke_lock_all_holds_every_lock,
        ] {
            assert_eq!(test(), TestResult::Pass);
        }
    }

    #[test]
    #[should_panic(expected = "a lock is taken again by its holder")]
    fn a_lock_taken_again_by_its_holder_panics() {
        let lock = IrqSafeSpinLock::new(());
        let _held = lock.lock();
        let _again = lock.lock();
    }

    #[test]
    fn more_locks_than_there_is_room_for_are_said_and_do_no_harm() {
        static CHECKER: Checker = Checker::new();
        let cpu = Cpu::new(&CHECKER);
        let maps = [const { LockMap::new() }; DEPTH + 1];
        for (nest, map) in maps.iter().enumerate() {
            cpu.take_nested(map, nest as u8);
        }
        assert_eq!(cpu.held.view().len(), DEPTH);
        assert_eq!(cpu.reported(), Some(Kind::ManyHeld));
    }

    #[test]
    fn a_report_names_both_locks_and_the_order_before() {
        static CHECKER: Checker = Checker::new();
        let cpu = Cpu::new(&CHECKER);
        let (a, b) = (LockMap::new(), LockMap::new());
        cpu.chain(&[&a, &b]);
        cpu.chain(&[&b, &a]);
        let text = cpu.report().expect("a report").to_string();
        assert!(text.contains("contradicts an earlier one"), "{text}");
        assert!(text.contains("seen before"), "{text}");
        assert!(text.matches("lockdep/tests.rs").count() >= 6, "{text}");
    }

    /// Enough classes and orders to fill lists and to make a long search.
    #[test]
    fn a_long_chain_is_followed_to_its_end() {
        static CHECKER: Checker = Checker::new();
        let cpu = Cpu::new(&CHECKER);
        // One place in the source, and a class for each nesting level.
        let maps: std::vec::Vec<LockMap> = (0..=255).map(|_| LockMap::new()).collect();
        for nest in 0..255u8 {
            cpu.take_nested(&maps[usize::from(nest)], nest);
            cpu.take_nested(&maps[usize::from(nest) + 1], nest + 1);
            cpu.release(&maps[usize::from(nest)]);
            cpu.release(&maps[usize::from(nest) + 1]);
        }
        assert!(cpu.report().is_none());
        cpu.take_nested(&maps[255], 255);
        cpu.take_nested(&maps[0], 0);
        let report = cpu.report().expect("the circle");
        assert_eq!((report.kind, report.steps), (Kind::Order, 255));
        assert!(report.to_string().contains("and 247 steps more"));
    }
}
