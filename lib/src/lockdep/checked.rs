// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The checker. See the documentation of [`crate::lockdep`].

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::panic::Location;
use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};

mod graph;
mod report;
mod tests;

use graph::Graph;
use report::{Kind, Place, Taken};

pub use report::Report;

/// Whether this build checks the order of locks.
pub const CHECKED: bool = true;

/// Classes there can be (Linux `MAX_LOCKDEP_KEYS`). Class 0 is no class.
const CLASSES: usize = 8192;
/// Chains of held classes that are remembered as checked.
const CHAINS: usize = 1 << 16;
/// How many places next to its own a chain may be found in.
const PROBES: usize = 8;
/// Locks that one CPU can hold (Linux `MAX_LOCK_DEPTH`, which counts a task's
/// sleeping locks too).
const DEPTH: usize = 24;
/// Sleeping locks that one stack can hold.
const SLEEPING_DEPTH: usize = 8;

/// The class is one that an interrupt handler waited for.
const IN_IRQ: u8 = 1;
/// The class was held with interrupts on.
const IRQS_ON: u8 = 2;

/// The part of a lock that the checker needs.
#[derive(Debug)]
pub struct LockMap {
    /// Where the lock is made, which is its class.
    site: Place,
    /// The number of that class once the lock was taken, or 0.
    class: AtomicU16,
}

impl LockMap {
    /// The caller is where the lock is made. The `new` of a lock type, and of a
    /// type that is a lock with something around it, passes its own caller on
    /// with `#[track_caller]`.
    // No `Default`: the place of the call is what counts.
    #[allow(clippy::new_without_default)]
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            site: Some(Location::caller()),
            class: AtomicU16::new(0),
        }
    }

    /// For another lock of this one's class.
    pub const fn same_class(&self) -> Self {
        Self {
            site: self.site,
            class: AtomicU16::new(0),
        }
    }

    fn address(&self) -> usize {
        ptr::from_ref(self) as usize
    }
}

/// A lock on a [`HeldStack`].
struct Entry {
    lock: AtomicUsize,
    /// Where it was taken, a `&'static Location`.
    at: AtomicPtr<Location<'static>>,
    /// Its class, and the bits below.
    word: AtomicU32,
    /// How many more locks of a [`SET`] are held.
    more: AtomicUsize,
}

/// It was free, so its holder did not wait for it.
const ATTEMPT: u32 = 1 << 16;
/// An interrupt handler took it.
const HANDLER: u32 = 1 << 17;
/// Interrupts were on when it was taken, or have been since.
const EXPOSED: u32 = 1 << 18;
/// It stands for all the locks of its class that the CPU holds ([`acquire_in_set`]).
/// Its address is that of the first, or 0 once that one was let go.
const SET: u32 = 1 << 19;

/// A copy of an [`Entry`].
#[derive(Clone, Copy)]
struct Held {
    lock: usize,
    at: Place,
    word: u32,
    more: usize,
}

impl Held {
    fn class(self) -> u16 {
        self.word as u16
    }

    fn is(self, bit: u32) -> bool {
        self.word & bit != 0
    }
}

/// The sleeping locks held on one stack.
pub type SleepingStack = HeldStack<SLEEPING_DEPTH>;

/// The locks held by a CPU, or the sleeping locks held on one stack, the last
/// taken at the end. Only its owner writes it, with interrupts masked.
#[derive(Debug)]
pub struct HeldStack<const N: usize> {
    depth: AtomicUsize,
    entries: [Entry; N],
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:#x}", self.lock.load(Ordering::Relaxed))
    }
}

impl<const N: usize> HeldStack<N> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            depth: AtomicUsize::new(0),
            entries: [const {
                Entry {
                    lock: AtomicUsize::new(0),
                    at: AtomicPtr::new(ptr::null_mut()),
                    word: AtomicU32::new(0),
                    more: AtomicUsize::new(0),
                }
            }; N],
        }
    }

    fn view(&self) -> View<'_> {
        View {
            depth: &self.depth,
            entries: &self.entries,
        }
    }
}

/// A [`HeldStack`] of whatever size.
#[derive(Clone, Copy)]
struct View<'a> {
    depth: &'a AtomicUsize,
    entries: &'a [Entry],
}

impl<'a> View<'a> {
    fn len(self) -> usize {
        self.depth.load(Ordering::Relaxed).min(self.entries.len())
    }

    fn get(self, at: usize) -> Held {
        let entry = &self.entries[at];
        // SAFETY: null, or a `&'static Location` that `push` stored.
        let place = unsafe { entry.at.load(Ordering::Relaxed).as_ref() };
        Held {
            lock: entry.lock.load(Ordering::Relaxed),
            at: place,
            word: entry.word.load(Ordering::Relaxed),
            more: entry.more.load(Ordering::Relaxed),
        }
    }

    fn set(self, at: usize, held: Held) {
        let entry = &self.entries[at];
        entry.lock.store(held.lock, Ordering::Relaxed);
        let place = held
            .at
            .map_or(ptr::null_mut(), |at| ptr::from_ref(at).cast_mut());
        entry.at.store(place, Ordering::Relaxed);
        entry.word.store(held.word, Ordering::Relaxed);
        entry.more.store(held.more, Ordering::Relaxed);
    }

    /// The locks held, the last taken first.
    fn newest_first(self) -> impl Iterator<Item = Held> + 'a {
        (0..self.len()).rev().map(move |at| self.get(at))
    }

    fn find(self, lock: usize) -> Option<usize> {
        (0..self.len()).rev().find(|&at| self.get(at).lock == lock)
    }

    /// How many of them were made at the same place as `map`.
    fn made_with(self, map: &LockMap) -> u8 {
        let same = |held: &Held| {
            if held.lock == 0 {
                return false;
            }
            // SAFETY: the address of the `LockMap` of a lock that is held, and
            // whose guard borrows it.
            let other = unsafe { &*(held.lock as *const LockMap) };
            other.site == map.site
        };
        let count = self.newest_first().filter(same).count();
        count.min(usize::from(u8::MAX)) as u8
    }

    /// False if there is no room.
    fn push(self, held: Held) -> bool {
        let depth = self.len();
        if depth == self.entries.len() {
            return false;
        }
        self.set(depth, held);
        self.depth.store(depth + 1, Ordering::Relaxed);
        true
    }

    /// Where the locks of `class` that were taken as a set stand.
    fn set_of(self, class: u16) -> Option<usize> {
        let is_set = |held: Held| held.is(SET) && held.class() == class;
        (0..self.len()).rev().find(|&at| is_set(self.get(at)))
    }

    /// One more lock of the set that was taken last, if that is of `class`.
    fn join(self, class: u16) -> bool {
        let last = self.len().checked_sub(1);
        let Some(at) = last.filter(|&at| self.set_of(class) == Some(at)) else {
            return false;
        };
        let held = self.get(at);
        let more = held.more + 1;
        self.set(at, Held { more, ..held });
        true
    }

    /// `map` is let go. Locks may be let go in any order.
    fn release(self, map: &LockMap) -> bool {
        let lock = map.address();
        let single = |&at: &usize| !self.get(at).is(SET);
        if self.find(lock).filter(single).is_some() {
            return self.remove(lock);
        }
        let Some(at) = self.set_of(map.class.load(Ordering::Relaxed)) else {
            return false;
        };
        let held = self.get(at);
        let Some(more) = held.more.checked_sub(1) else {
            self.remove_at(at);
            return true;
        };
        // Its place may be another lock's by the time the rest is let go.
        let first = if held.lock == lock { 0 } else { held.lock };
        self.set(
            at,
            Held {
                lock: first,
                more,
                ..held
            },
        );
        true
    }

    fn remove(self, lock: usize) -> bool {
        let Some(at) = self.find(lock) else {
            return false;
        };
        self.remove_at(at);
        true
    }

    fn remove_at(self, at: usize) {
        let depth = self.len();
        for next in at + 1..depth {
            self.set(next - 1, self.get(next));
        }
        self.depth.store(depth - 1, Ordering::Relaxed);
    }
}

/// What the caller of a lock is.
#[derive(Clone, Copy)]
struct Caller {
    at: &'static Location<'static>,
    /// An interrupt handler.
    in_irq: bool,
    /// Interrupts are on.
    irqs_on: bool,
}

/// A lock is taken by its holder, who took it there.
struct Again(Place);

/// All that is known. There is one, but for the tests.
struct Checker {
    /// The lock of `graph`: not one of those that are checked.
    busy: AtomicBool,
    graph: UnsafeCell<Graph>,
    /// [`IN_IRQ`] and [`IRQS_ON`] of each class.
    usage: [AtomicU8; CLASSES],
    /// Hashes of the chains that were checked.
    chains: [AtomicU64; CHAINS],
    /// Reports nobody has taken yet.
    reports: AtomicUsize,
    /// A table was full.
    off: AtomicBool,
}

// SAFETY: `graph` is only used with `busy` taken (`with_graph`). What it holds
// may be used on any CPU.
unsafe impl Sync for Checker {}

static CHECKER: Checker = Checker::new();

impl Checker {
    const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            graph: UnsafeCell::new(Graph::new()),
            usage: [const { AtomicU8::new(0) }; CLASSES],
            chains: [const { AtomicU64::new(0) }; CHAINS],
            reports: AtomicUsize::new(0),
            off: AtomicBool::new(false),
        }
    }

    /// Run `f` on the graph. Interrupts are masked: a handler takes locks too.
    /// `None` once the kernel panics, when the CPU that has it may have stopped.
    fn with_graph<R>(&self, f: impl FnOnce(&mut Graph) -> R) -> Option<R> {
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Whoever has it waits for nothing, so this is short.
            crate::panic_cpu::poll_stop();
            if crate::panic_cpu::in_progress() {
                return None;
            }
            spin_loop();
        }
        // SAFETY: `busy` is this CPU's, and no handler runs on top of it.
        let graph = unsafe { &mut *self.graph.get() };
        let result = f(graph);
        self.reports.store(graph.report_count(), Ordering::Relaxed);
        self.busy.store(false, Ordering::Release);
        Some(result)
    }

    /// The class of `map` at a nesting level, or 0.
    fn class(&self, map: &LockMap, nest: u8) -> u16 {
        if nest == 0 {
            let class = map.class.load(Ordering::Relaxed);
            if class != 0 {
                return class;
            }
        }
        let Some(site) = map.site else { return 0 };
        let class = self
            .with_graph(|graph| match graph.class(site, nest) {
                Some(class) => class,
                None => self.full(graph, Kind::ManyClasses),
            })
            .unwrap_or(0);
        if nest == 0 {
            map.class.store(class, Ordering::Relaxed);
        }
        class
    }

    /// Stop, and say why. Returns no class.
    fn full(&self, graph: &mut Graph, table: Kind) -> u16 {
        if !self.off.swap(true, Ordering::Relaxed) {
            graph.report_full(table);
        }
        0
    }

    fn uses(&self, class: u16, bit: u8) -> bool {
        self.usage[usize::from(class)].load(Ordering::Relaxed) & bit != 0
    }

    /// `class` is used in one of the two ways that exclude each other
    /// (`mark_lock_irq`).
    fn mark(&self, class: u16, bit: u8, at: Place) {
        if class == 0 || self.uses(class, bit) {
            return;
        }
        self.with_graph(|graph| {
            let before = self.usage[usize::from(class)].fetch_or(bit, Ordering::Relaxed);
            if before & bit != 0 {
                return;
            }
            graph.used(class, bit, at);
            if (before | bit) & (IN_IRQ | IRQS_ON) == IN_IRQ | IRQS_ON {
                graph.report_usage(Kind::Interrupt, class, class);
            } else if bit == IN_IRQ {
                let unsafe_class = graph.reach(class, true, |class| self.uses(class, IRQS_ON));
                if let Some(other) = unsafe_class {
                    graph.report_usage(Kind::InterruptOrder, class, other);
                }
            } else {
                let safe_class = graph.reach(class, false, |class| self.uses(class, IN_IRQ));
                if let Some(other) = safe_class {
                    graph.report_usage(Kind::InterruptOrder, other, class);
                }
            }
        });
    }

    /// The checks of a lock that the caller waits for if it is not free. The
    /// error is certain to hang: the lock is held already, taken there.
    fn before(&self, held: View<'_>, map: &LockMap, nest: u8, by: Caller) -> Result<(), Again> {
        if let Some(at) = held.find(map.address()) {
            return Err(Again(held.get(at).at));
        }
        let class = self.class(map, nest);
        if class == 0 {
            return Ok(());
        }
        if by.in_irq {
            self.mark(class, IN_IRQ, Some(by.at));
        }
        if held.len() == 0 {
            return Ok(());
        }
        let chain = chain(held, class, by.in_irq);
        if self.checked(chain) {
            return Ok(());
        }
        self.with_graph(|graph| {
            if !self.check(graph, held, class, by) {
                self.full(graph, Kind::ManyOrders);
            }
            self.remember(chain);
        });
        Ok(())
    }

    /// `check_deadlock` and `check_prevs_add`. False if there is no room.
    fn check(&self, graph: &mut Graph, held: View<'_>, class: u16, by: Caller) -> bool {
        for other in held.newest_first() {
            if other.class() == class {
                return graph.refuse(Kind::SameClass, class, class, other.at, by.at);
            }
        }
        for other in held.newest_first() {
            // What the handler interrupted is another matter: `mark`.
            if other.is(HANDLER) != by.in_irq {
                break;
            }
            if other.class() == 0 {
                continue;
            }
            if !self.order(graph, other, class, by) {
                return false;
            }
            // The orders of a lock that was waited for lead on from here.
            if !other.is(ATTEMPT) {
                break;
            }
        }
        true
    }

    /// `check_prev_add`: `class` is taken with `held` held. False if there is no
    /// room.
    fn order(&self, graph: &mut Graph, held: Held, class: u16, by: Caller) -> bool {
        let first = held.class();
        if graph.has(first, class) {
            return true;
        }
        if graph.reach(class, true, |at| at == first).is_some() {
            return graph.refuse(Kind::Order, first, class, held.at, by.at);
        }
        let safe_class = graph.reach(first, false, |class| self.uses(class, IN_IRQ));
        if let Some(safe_class) = safe_class {
            let unsafe_class = graph.reach(class, true, |class| self.uses(class, IRQS_ON));
            if let Some(unsafe_class) = unsafe_class {
                let Some(edge) = graph.add(first, class, held.at, Some(by.at)) else {
                    return false;
                };
                graph.report_usage(Kind::InterruptOrder, safe_class, unsafe_class);
                graph.withdraw(edge);
                return true;
            }
        }
        // An order that follows from others needs no room of its own.
        graph.reach(first, true, |at| at == class).is_some()
            || graph.add(first, class, held.at, Some(by.at)).is_some()
    }

    fn checked(&self, chain: u64) -> bool {
        slots(chain).any(|slot| self.chains[slot].load(Ordering::Relaxed) == chain)
    }

    /// With the graph's lock held.
    fn remember(&self, chain: u64) {
        let free = slots(chain).find(|&slot| self.chains[slot].load(Ordering::Relaxed) == 0);
        // With no room near its place it takes the place of another, which is
        // then checked once more.
        let slot = free.unwrap_or(chain as usize % CHAINS);
        self.chains[slot].store(chain, Ordering::Relaxed);
    }

    /// The caller has the lock now.
    fn taken(&self, held: View<'_>, map: &LockMap, nest: u8, waited: bool, by: Caller) {
        let class = self.class(map, nest);
        let mut word = u32::from(class);
        if !waited {
            word |= ATTEMPT;
        }
        if by.in_irq {
            word |= HANDLER;
        }
        if by.irqs_on {
            word |= EXPOSED;
            self.mark(class, IRQS_ON, Some(by.at));
        }
        let entry = Held {
            lock: map.address(),
            at: Some(by.at),
            word,
            more: 0,
        };
        if !held.push(entry) {
            self.with_graph(|graph| self.full(graph, Kind::ManyHeld));
        }
    }

    /// `map` is waited for and taken as one of a set of its class.
    fn take_in_set(&self, held: View<'_>, map: &LockMap, by: Caller) -> Result<(), Again> {
        let class = self.class(map, 0);
        if held.find(map.address()).is_none() && held.join(class) {
            return Ok(());
        }
        self.before(held, map, 0, by)?;
        let depth = held.len();
        self.taken(held, map, 0, true, by);
        if held.len() > depth {
            let first = held.get(depth);
            let word = first.word | SET;
            held.set(depth, Held { word, ..first });
        }
        Ok(())
    }

    /// Interrupts come on with these locks held (`mark_held_locks`).
    fn exposed(&self, held: View<'_>) {
        for at in 0..held.len() {
            let entry = held.get(at);
            if !entry.is(EXPOSED) {
                held.set(
                    at,
                    Held {
                        word: entry.word | EXPOSED,
                        ..entry
                    },
                );
                self.mark(entry.class(), IRQS_ON, entry.at);
            }
        }
    }
}

/// Where the hash of a chain may be.
fn slots(chain: u64) -> impl Iterator<Item = usize> {
    (0..PROBES).map(move |probe| (chain as usize).wrapping_add(probe) % CHAINS)
}

/// A hash of the classes held and the one to be taken, never 0.
fn chain(held: View<'_>, class: u16, in_irq: bool) -> u64 {
    // The odd constant of Knuth's multiplicative hashing for 64 bits.
    let step = |hash: u64, word: u32| {
        (hash.rotate_left(23) ^ u64::from(word)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    };
    let mut hash = 0x510e_527f_ade6_82d1;
    for at in 0..held.len() {
        hash = step(hash, held.get(at).word & !EXPOSED);
    }
    let last = u32::from(class) | if in_irq { HANDLER } else { 0 };
    hash = step(hash, last);
    // The upper bits are the better ones, the lower ones choose the place.
    (hash ^ (hash >> 32)).max(1)
}

/// What this CPU holds, and whether it checks at the moment.
struct CpuState {
    held: HeldStack<DEPTH>,
    /// How often [`pause`] was called and not undone.
    paused: AtomicU32,
}

impl CpuState {
    const fn new() -> Self {
        Self {
            held: HeldStack::new(),
            paused: AtomicU32::new(0),
        }
    }
}

#[cfg(not(test))]
static CPUS: [CpuState; crate::percpu::MAX_CPUS] =
    [const { CpuState::new() }; crate::percpu::MAX_CPUS];

/// Run `f` on the state of this CPU, with interrupts masked. It is told whether
/// they were on, and whether this is an interrupt handler. One that a test calls
/// with interrupts on is none.
#[cfg(not(test))]
fn on_cpu<R>(f: impl FnOnce(&CpuState, bool, bool) -> R) -> R {
    crate::sync::with_irqs_masked(|irqs_on| {
        let cpu = crate::percpu::current_cpu();
        f(
            &CPUS[cpu],
            irqs_on,
            !irqs_on && crate::context::in_irq_on(cpu),
        )
    })
}

/// Host tests are threads, and all of them CPU 0.
#[cfg(test)]
fn on_cpu<R>(f: impl FnOnce(&CpuState, bool, bool) -> R) -> R {
    extern crate std;
    std::thread_local!(static STATE: CpuState = const { CpuState::new() });
    STATE.with(|state| f(state, false, false))
}

/// [`on_cpu`], unless nothing is to be checked now.
fn checking<R>(
    f: impl FnOnce(&CpuState, Caller) -> R,
    at: &'static Location<'static>,
) -> Option<R> {
    if CHECKER.off.load(Ordering::Relaxed) || crate::panic_cpu::in_progress() {
        return None;
    }
    on_cpu(|cpu, irqs_on, in_irq| {
        if cpu.paused.load(Ordering::Relaxed) != 0 {
            return None;
        }
        let caller = Caller {
            at,
            in_irq,
            irqs_on,
        };
        Some(f(cpu, caller))
    })
}

/// The caller takes `map` for the second time.
#[cold]
#[inline(never)]
#[track_caller]
fn taken_again(map: &LockMap, first: Again) -> ! {
    let report = Report {
        kind: Kind::Again,
        held: Taken {
            made: map.site,
            nest: 0,
            at: first.0,
        },
        taken: Taken {
            made: map.site,
            nest: 0,
            at: Some(Location::caller()),
        },
        path: Default::default(),
        steps: 0,
    };
    panic!("{report}");
}

/// The caller is about to wait for a spin lock, or for another lock that keeps
/// its holder's CPU. `nest` is the nesting level: 0, or what tells the lock from
/// another one of its class that is held, where an order between them is kept by
/// other means (Linux `spin_lock_nested`).
///
/// # Panics
///
/// If this CPU holds the lock already.
#[track_caller]
pub fn before(map: &LockMap, nest: u8) {
    let checked = checking(
        |cpu, by| CHECKER.before(cpu.held.view(), map, nest, by),
        Location::caller(),
    );
    if let Some(Err(first)) = checked {
        taken_again(map, first);
    }
}

/// [`before`] and [`taken`] at once, for a caller that has interrupts masked and
/// so stays on its CPU while it waits.
#[track_caller]
pub fn acquire(map: &LockMap, nest: u8) {
    let checked = checking(
        |cpu, by| {
            let held = cpu.held.view();
            CHECKER.before(held, map, nest, by)?;
            CHECKER.taken(held, map, nest, true, by);
            Ok::<(), Again>(())
        },
        Location::caller(),
    );
    if let Some(Err(first)) = checked {
        taken_again(map, first);
    }
}

/// [`acquire`] for one of a set of locks made at one place, held at the same time
/// and however many. The first is checked as any lock is, and stands for all that
/// follow it with nothing taken in between (Linux `held_lock::references`). The
/// caller says with this that nobody who takes several of them takes them in
/// another order. It takes them at `at`.
#[track_caller]
pub fn acquire_in_set(map: &LockMap, at: &'static Location<'static>) {
    let checked = checking(|cpu, by| CHECKER.take_in_set(cpu.held.view(), map, by), at);
    if let Some(Err(first)) = checked {
        taken_again(map, first);
    }
}

/// The lock is the caller's, who stays on this CPU until [`release`]. `waited`
/// is whether [`before`] was called for it.
#[track_caller]
pub fn taken(map: &LockMap, nest: u8, waited: bool) {
    let _ = checking(
        |cpu, by| CHECKER.taken(cpu.held.view(), map, nest, waited, by),
        Location::caller(),
    );
}

/// The caller let the lock go, and is still on the CPU it took it on. `irqs_on`
/// is whether interrupts come on again after this.
pub fn release(map: &LockMap, irqs_on: bool) {
    // Not `checking`: what was taken before a pause may be let go in it.
    let none_held = on_cpu(|cpu, _, _| {
        let held = cpu.held.view();
        held.release(map);
        if irqs_on && cpu.paused.load(Ordering::Relaxed) == 0 {
            CHECKER.exposed(held);
        }
        held.len() == 0
    });
    if none_held {
        deliver();
    }
}

/// Whether this CPU holds the lock.
pub fn holds(map: &LockMap) -> bool {
    on_cpu(|cpu, _, _| {
        let held = cpu.held.view();
        held.find(map.address()).is_some()
            || held.set_of(map.class.load(Ordering::Relaxed)).is_some()
    })
}

/// How many locks made where this one is the CPU holds: the nesting level for the
/// next of a chain of locks, however long, that has no circles.
pub fn chained(map: &LockMap) -> u8 {
    on_cpu(|cpu, _, _| cpu.held.view().made_with(map))
}

/// [`chained`] for a lock whose holder may sleep, and a caller whose stack holds
/// the sleeping locks `stack`.
pub fn chained_sleeping(stack: &SleepingStack, map: &LockMap) -> u8 {
    on_cpu(|_, _, _| stack.view().made_with(map))
}

/// Whether the caller's stack, which has the sleeping locks `stack`, holds any.
pub fn any_sleeping(stack: &SleepingStack) -> bool {
    stack.view().len() != 0
}

/// The caller, whose stack holds the sleeping locks `stack`, is about to wait for
/// another one. As [`before`].
///
/// # Panics
///
/// If it holds the lock already.
#[track_caller]
pub fn before_sleeping(stack: &SleepingStack, map: &LockMap, nest: u8) {
    let checked = checking(
        |cpu, by| {
            // The lock's holder may be a task of this CPU, which then does not run.
            if let Some(held) = cpu.held.view().newest_first().next() {
                let class = CHECKER.class(map, nest);
                if class != 0 && held.class() != 0 {
                    CHECKER.with_graph(|graph| {
                        graph.refuse(Kind::Asleep, held.class(), class, held.at, by.at)
                    });
                }
            }
            CHECKER.before(stack.view(), map, nest, by)
        },
        Location::caller(),
    );
    if let Some(Err(first)) = checked {
        taken_again(map, first);
    }
}

/// A sleeping lock on the list of the stack it was taken on, until this is
/// dropped there. Not `Send`, as the guard that has it.
#[must_use = "the lock is off the list once this is dropped"]
#[derive(Debug)]
pub struct HeldSleeping<'a> {
    stack: ptr::NonNull<SleepingStack>,
    map: &'a LockMap,
}

/// As [`taken`], for a sleeping lock.
///
/// # Safety
///
/// `stack` is what the caller's stack has, and stays for as long as there is a
/// frame on it.
#[track_caller]
pub unsafe fn taken_sleeping<'a>(
    stack: &SleepingStack,
    map: &'a LockMap,
    nest: u8,
    waited: bool,
) -> HeldSleeping<'a> {
    let _ = checking(
        |_, by| {
            // A handler that interrupts the holder does not wait for it.
            let by = Caller {
                irqs_on: false,
                ..by
            };
            CHECKER.taken(stack.view(), map, nest, waited, by);
        },
        Location::caller(),
    );
    HeldSleeping {
        stack: ptr::NonNull::from(stack),
        map,
    }
}

impl Drop for HeldSleeping<'_> {
    fn drop(&mut self) {
        on_cpu(|_, _, _| {
            // SAFETY: a frame of its stack still has this.
            let stack = unsafe { self.stack.as_ref() };
            stack.view().remove(self.map.address());
        });
    }
}

/// Interrupts are about to come on, other than by the release of a lock that
/// masked them.
pub fn irqs_on() {
    let _ = checking(
        |cpu, _| CHECKER.exposed(cpu.held.view()),
        Location::caller(),
    );
}

/// Check nothing on this CPU until [`resume`]: in an NMI, and in a test that lets
/// a lock go while its own CPU waits for it. The caller stays on the CPU.
pub fn pause() {
    on_cpu(|cpu, _, _| cpu.paused.fetch_add(1, Ordering::Relaxed));
}

/// Undo one [`pause`].
pub fn resume() {
    on_cpu(|cpu, _, _| cpu.paused.fetch_sub(1, Ordering::Relaxed));
}

/// The oldest report nobody has taken yet.
pub fn take_report() -> Option<Report> {
    on_cpu(|_, _, _| CHECKER.with_graph(Graph::take_report)).flatten()
}

/// A `fn(&Report)`, or 0.
static REPORT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Give each report to `hook`, soon after it is made, on a CPU that holds no
/// spin lock then. It is not called while `hook` runs.
pub fn set_report_hook(hook: fn(&Report)) {
    REPORT_HOOK.store(hook as usize, Ordering::Release);
}

fn deliver() {
    static DELIVERING: AtomicBool = AtomicBool::new(false);
    let hook = REPORT_HOOK.load(Ordering::Acquire);
    if hook == 0 || CHECKER.reports.load(Ordering::Relaxed) == 0 || crate::context::in_irq() {
        return;
    }
    if DELIVERING.swap(true, Ordering::Acquire) {
        return;
    }
    // SAFETY: only `set_report_hook` stores here, a `fn(&Report)`.
    let hook: fn(&Report) = unsafe { core::mem::transmute::<usize, fn(&Report)>(hook) };
    while let Some(report) = take_report() {
        hook(&report);
    }
    DELIVERING.store(false, Ordering::Release);
}
