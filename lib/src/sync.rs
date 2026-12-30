// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sync primitives (`SpinLock`, `IrqSafeSpinLock`, `TicketSpinLock`,
//! `IrqSafeTicketSpinLock`, `Once`, `OnceLock`).
//!
//! Spec: `lib/specification/spec.md` §3.1. Typestate IRQ safety (§4): holding
//! a `SpinLockGuard<'_, T, IrqsDisabled>` across code that re-enables IRQs is
//! a compile error. The `IrqsEnabled` vs `IrqsDisabled` split is enforced at
//! type-level here; the IRQ-context token threading lives in `frame/` /
//! `scheduler/` once those crates exist. For Stage 1 we expose both variants
//! plus a locked-state type parameter; consumers pick the variant that matches
//! the call context.

use core::cell::UnsafeCell;
use core::fmt;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
#[cfg(all(not(test), target_os = "none"))]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::lockdep::{self, LockMap};
use crate::tracepoint;

// ──────────────────────────────────────────────────────────────────
// Spin-wait hook — drain work that a masked spinner would otherwise
// stall (TLB shootdowns).
// ──────────────────────────────────────────────────────────────────

/// Optional hook the `IrqSafeSpinLock` busy-wait calls while spinning with
/// IRQs masked. `0` = none.
///
/// The x86_64 TLB-shootdown layer installs `ipi::poll_pending_shootdown` here
/// (from the x2APIC boot block). A CPU spinning on a lock has interrupts
/// disabled, so it can't take a shootdown IPI — a peer broadcasting a shootdown
/// would spin to its ack cap and then *give up*, leaving this CPU with a stale
/// TLB. On a shared address space (threads / migrated user tasks) that's a
/// use-after-unmap. Draining the pending shootdown from the spin loop keeps a
/// masked spinner responsive, so a shootdown is never stranded.
static LOCK_SPIN_HOOK: AtomicUsize = AtomicUsize::new(0);
const MAX_DIAGNOSTIC_CPUS: usize = 16;
static CONTENDED_IRQ_LOCK: [AtomicUsize; MAX_DIAGNOSTIC_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_DIAGNOSTIC_CPUS];

/// Install the spin-wait hook (see [`LOCK_SPIN_HOOK`]). `hook` must be safe to
/// call from any CPL=0 context with IRQs masked. Idempotent.
pub fn set_lock_spin_hook(hook: fn()) {
    LOCK_SPIN_HOOK.store(hook as usize, Ordering::Release);
}

/// Address of the `IrqSafeSpinLock` on which `cpu` is currently spinning.
///
/// This is a diagnostic snapshot for fatal-path watchdogs. A zero value means
/// that the CPU has not crossed the throttled contention threshold, or has
/// since acquired the lock.
pub fn contended_irq_lock(cpu: usize) -> usize {
    CONTENDED_IRQ_LOCK
        .get(cpu)
        .map(|slot| slot.load(Ordering::Acquire))
        .unwrap_or(0)
}

/// Service the work a CPU spinning with interrupts masked would otherwise
/// strand: pending TLB-shootdown requests (the installed hook) and
/// `membarrier` rendezvous. Every spin-wait that can run with IRQs masked must
/// call this — `IrqSafeSpinLock` does, the shootdown sender does, and a
/// device request gate must too: a waiter that cannot take the shootdown IPI
/// and never drains it leaves the sender (who may hold the very gate being
/// waited on) spinning on its ack forever. Linux forbids the shape outright —
/// TLB-flush IPIs WARN under `irqs_disabled()`. A wait that serves only its own
/// kind of request can still deadlock with a wait of another kind, so this
/// serves them all. It may also be called with interrupts on.
#[inline]
pub fn service_masked_spin() {
    run_lock_spin_hook();
}

/// Test-only: install `new` (or nothing) as the spin-wait hook, returning the
/// previous one so a test can restore what boot installed.
#[doc(hidden)]
pub fn __test_swap_lock_spin_hook(new: Option<fn()>) -> Option<fn()> {
    let raw = new.map_or(0, |f| f as usize);
    let prev = LOCK_SPIN_HOOK.swap(raw, Ordering::AcqRel);
    // SAFETY: only `set_lock_spin_hook` / this swap write the cell, always
    // with a valid `fn()` or 0.
    (prev != 0).then(|| unsafe { core::mem::transmute::<usize, fn()>(prev) })
}

/// Service the work a CPU with IRQs masked would otherwise strand: pending
/// TLB-shootdown requests (the installed spin-wait hook) and `membarrier(2)`
/// rendezvous. For a holder of an `IrqSafeSpinLock` that runs a long
/// operation, the counterpart of what the lock's own spin loop does for its
/// waiters: a peer waiting on this CPU's acknowledgement is answered between
/// the operation's steps instead of after all of them. Call from CPL=0 with
/// IRQs masked, at a point where servicing a shootdown is safe (no page
/// table of the current address space half-edited).
#[inline]
pub fn service_masked_work() {
    run_lock_spin_hook();
}

/// One pause of a waiter for a lock that is taken with interrupts on. Nothing
/// checks [`IrqsEnabled`], and the holder may grow a registry, which flushes
/// every CPU's TLB. So this waiter answers as the others do: masked, it would
/// leave the holder waiting for it, and itself for the holder.
#[inline]
fn plain_spin(spins: &mut u32) {
    spin_loop();
    *spins = spins.wrapping_add(1);
    if *spins & 0xFF == 0 {
        run_lock_spin_hook();
    }
}

/// Run the installed spin-wait hook if any. Tiny by design — one acquire load
/// and an early return when nothing is wired (kernel-test, pre-boot, or the
/// xAPIC fallback where shootdowns aren't broadcast).
#[inline(always)]
fn run_lock_spin_hook() {
    // The `membarrier(2)` rendezvous has the same stranding problem the
    // installed shootdown hook solves, and one worse consequence: the sender
    // does not give up. A CPU spinning here with IRQs masked cannot take the
    // barrier IPI, so a peer waiting on its acknowledgement would spin
    // forever. This lives in the crate rather than behind LOCK_SPIN_HOOK
    // because the protocol is arch-neutral and must be drained on aarch64
    // too, which installs no hook. One relaxed load when nothing is pending.
    crate::smp::service_pending_barriers();
    // Nor can it take the interrupt that stops it when another CPU panics.
    crate::panic_cpu::poll_stop();
    let h = LOCK_SPIN_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: only `set_lock_spin_hook` ever writes this cell, always with
        // a valid `fn()` pointer; a non-zero value is therefore callable.
        let f: fn() = unsafe { core::mem::transmute::<usize, fn()>(h) };
        f();
    }
}

// ──────────────────────────────────────────────────────────────────
// IRQ-state typestate markers
// ──────────────────────────────────────────────────────────────────

mod private {
    pub trait Sealed {}
    impl Sealed for super::IrqsEnabled {}
    impl Sealed for super::IrqsDisabled {}
}

/// Marker trait for IRQ-state typestate. Sealed: only `IrqsEnabled` and
/// `IrqsDisabled` implement it.
pub trait IrqState: private::Sealed {}

/// Marker: call site has IRQs enabled.
#[derive(Debug)]
pub struct IrqsEnabled;

/// Marker: call site has IRQs disabled.
#[derive(Debug)]
pub struct IrqsDisabled;

impl IrqState for IrqsEnabled {}
impl IrqState for IrqsDisabled {}

// ──────────────────────────────────────────────────────────────────
// SpinLock<T> — plain spinlock, must be taken with IRQs enabled.
// ──────────────────────────────────────────────────────────────────

/// Plain ticket-free spinlock. Must be acquired with IRQs enabled; taking
/// it with IRQs disabled risks deadlock against an IRQ handler that tries
/// the same lock. Use `IrqSafeSpinLock` from IRQ-possible contexts.
pub struct SpinLock<T: ?Sized> {
    locked: AtomicBool,
    map: LockMap,
    data: UnsafeCell<T>,
}

// SAFETY: `SpinLock` serialises access to `T`; if `T: Send`, the lock is
// `Send + Sync`. We never construct a `&T` alias while the lock is held.
unsafe impl<T: ?Sized + Send> Send for SpinLock<T> {}
// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            map: LockMap::new(),
            data: UnsafeCell::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    /// The value of a lock that nobody else can reach, without taking it.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

/// The wait for a taken spinlock as `lock:contention_begin` and
/// `lock:contention_end` report it (Linux `queued_spin_lock_slowpath`). An
/// acquire that does not wait has no part in it but for one test of a local.
struct Contention {
    /// The lock waited for, once its wait was reported.
    lock: usize,
    waited: bool,
}

impl Contention {
    const NONE: Self = Self {
        lock: 0,
        waited: false,
    };

    /// `lock` is taken: this CPU waits. Only the first call does anything.
    #[inline(always)]
    fn begin(&mut self, lock: *const ()) {
        if !self.waited {
            self.waited = true;
            if tracepoint::contention_enabled() {
                self.lock = lock as usize;
                tracepoint::contention_begin(self.lock, tracepoint::LCB_F_SPIN);
            }
        }
    }

    /// The lock is this CPU's.
    #[inline(always)]
    fn end(self) {
        if self.lock != 0 {
            tracepoint::contention_end(self.lock, 0);
        }
    }
}

impl<T: ?Sized> SpinLock<T> {
    /// Acquire the lock. Caller asserts IRQs are enabled via the zero-sized
    /// witness `IrqsEnabled` — a future `frame/` will mint this from the
    /// per-CPU IRQ-state register as proof.
    #[inline]
    #[track_caller]
    pub fn lock(&self, irqs: IrqsEnabled) -> SpinLockGuard<'_, T, IrqsEnabled> {
        self.lock_nested(irqs, 0)
    }

    /// [`Self::lock`] with another lock made at the same place held, which
    /// something other than this lock puts before it: their addresses, or that
    /// one belongs to the parent of the other. `nest` counts from 1. It changes
    /// nothing about the lock, only what [`crate::lockdep`] makes of the order
    /// (Linux `spin_lock_nested`).
    #[inline]
    #[track_caller]
    pub fn lock_nested(&self, _: IrqsEnabled, nest: u8) -> SpinLockGuard<'_, T, IrqsEnabled> {
        // Pinned before the lock can be won (Linux `__raw_spin_lock`): a
        // holder that the timer takes off the CPU leaves everyone else
        // spinning until it runs again.
        let pin = PreemptPin::new();
        lockdep::before(&self.map, nest);
        let mut wait = Contention::NONE;
        let mut spins: u32 = 0;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                wait.begin(self as *const Self as *const ());
                plain_spin(&mut spins);
            }
        }
        wait.end();
        let held = HeldPlainLock::take(pin);
        lockdep::taken(&self.map, nest, true);
        SpinLockGuard {
            lock: self,
            held,
            _irq: IrqsEnabled,
        }
    }

    /// Raw pointer to the guarded value, without acquiring the lock.
    ///
    /// The only supported use is handing a *stable address* of the
    /// guarded data to code that cannot take the lock — hand-written
    /// asm that runs with no Rust runtime (an S3 wake trampoline, a
    /// CPU bring-up stub). Callers must not form a `&T`/`&mut T`
    /// through it while the lock is held elsewhere.
    ///
    /// This exists so such callers never have to *assume* the guarded
    /// value sits at offset 0 of the lock: neither `SpinLock` nor
    /// `IrqSafeSpinLock` is `repr(C)`, so field order is entirely up
    /// to the compiler and any hard-coded offset is a latent bug.
    #[inline]
    pub const fn as_ptr(&self) -> *mut T {
        self.data.get()
    }

    /// Attempt to acquire without blocking; returns `None` on contention.
    #[inline]
    #[track_caller]
    pub fn try_lock(&self, _: IrqsEnabled) -> Option<SpinLockGuard<'_, T, IrqsEnabled>> {
        let pin = PreemptPin::new();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }
        let held = HeldPlainLock::take(pin);
        lockdep::taken(&self.map, 0, false);
        Some(SpinLockGuard {
            lock: self,
            held,
            _irq: IrqsEnabled,
        })
    }
}

/// RAII guard. The `I: IrqState` parameter propagates the IRQ context under
/// which the lock was acquired, so downstream code cannot accidentally mix
/// them (e.g. acquire under `IrqsEnabled`, then call an `IrqsDisabled`-only
/// helper — compile error).
pub struct SpinLockGuard<'a, T: ?Sized, I: IrqState> {
    lock: &'a SpinLock<T>,
    held: HeldPlainLock,
    _irq: I,
}

impl<T: ?Sized, I: IrqState> fmt::Debug for SpinLockGuard<'_, T, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpinLockGuard").finish_non_exhaustive()
    }
}

// Guards are `!Send`: unlocking must happen on the CPU that locked.
impl<T: ?Sized, I: IrqState> !Send for SpinLockGuard<'_, T, I> {}

impl<T: ?Sized, I: IrqState> Deref for SpinLockGuard<'_, T, I> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: lock is held.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized, I: IrqState> DerefMut for SpinLockGuard<'_, T, I> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock is held exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized, I: IrqState> Drop for SpinLockGuard<'_, T, I> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        lockdep::release(&self.lock.map, false);
        self.held.release();
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for SpinLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpinLock")
            .field("locked", &self.locked.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

// ──────────────────────────────────────────────────────────────────
// IrqSafeSpinLock<T> — disables IRQs across the critical section.
// ──────────────────────────────────────────────────────────────────

/// Spinlock variant that disables IRQs for the duration of the critical
/// section. Required when the lock may be contended between a thread
/// holding it and an IRQ handler running on the same CPU — without IRQ
/// disable, the IRQ handler that tries to take the same lock spins
/// forever waiting for the holder it preempted.
///
/// The IRQ disable is implemented inline against the running CPU's
/// flags register (RFLAGS.IF on x86_64, DAIF.I on aarch64). We do
/// **not** route through a function-pointer hook installed by the
/// arch backend: a CPU-local mask is one instruction per arch with
/// no controller indirection, and a hook would add an indirection
/// without removing complexity. Multi-controller policy (GIC group
/// priorities, APIC TPR-based masking, etc.) is the IRQ
/// dispatcher's job, not the lock's.
pub struct IrqSafeSpinLock<T: ?Sized> {
    inner: SpinLock<T>,
}

// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Send for IrqSafeSpinLock<T> {}
// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Sync for IrqSafeSpinLock<T> {}

impl<T> IrqSafeSpinLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            inner: SpinLock::new(data),
        }
    }

    /// A lock for [`crate::lockdep`] of the class of `other`, not one of its own:
    /// for a type that makes locks for its owner while it runs.
    pub const fn new_like<U: ?Sized>(other: &IrqSafeSpinLock<U>, data: T) -> Self {
        Self {
            inner: SpinLock {
                locked: AtomicBool::new(false),
                map: other.inner.map.same_class(),
                data: UnsafeCell::new(data),
            },
        }
    }

    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }

    /// The value of a lock that nobody else can reach, without taking it.
    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }
}

impl<T: ?Sized> IrqSafeSpinLock<T> {
    /// What the checker of lock orders knows it by, for its tests.
    #[cfg(any(
        test,
        all(
            target_os = "none",
            any(debug_assertions, feature = "lockdep"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    pub(crate) fn checked_map(&self) -> &LockMap {
        &self.inner.map
    }

    /// Raw pointer to the guarded value, without acquiring the lock.
    /// See [`SpinLock::as_ptr`] for the (narrow) supported use and the
    /// reason a hard-coded "offset 0 of the lock" is not one.
    #[inline]
    pub const fn as_ptr(&self) -> *mut T {
        self.inner.as_ptr()
    }

    #[inline]
    #[track_caller]
    pub fn lock(&self) -> IrqSafeSpinLockGuard<'_, T> {
        self.lock_nested(0)
    }

    /// [`Self::lock`] with another lock made at the same place held. See
    /// [`SpinLock::lock_nested`].
    #[inline]
    #[track_caller]
    pub fn lock_nested(&self, nest: u8) -> IrqSafeSpinLockGuard<'_, T> {
        // SAFETY: save+disable inline asm is the canonical local IRQ-
        // disable sequence on each arch; no platform state is touched
        // beyond the IF / DAIF.I bit of the running CPU.
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { irq_save_disable() };
        lockdep::acquire(&self.inner.map, nest);
        self.wait(saved)
    }

    /// [`Self::lock`] with others made at the same place held, however many:
    /// [`crate::lockdep`] counts them as one lock. The caller says with this that
    /// all who hold several of them at a time either take them in one order or
    /// take something else first that keeps the others out. Interrupts are masked
    /// already, and for longer than any of the locks is held: the guard of the
    /// first one, which is often dropped first, must not let them come on again.
    /// [`lock_all`] sees to that for the locks of a table.
    #[inline]
    #[track_caller]
    pub fn lock_in_set(&self) -> IrqSafeSpinLockGuard<'_, T> {
        self.lock_in_set_at(Location::caller())
    }

    #[inline]
    fn lock_in_set_at(&self, at: &'static Location<'static>) -> IrqSafeSpinLockGuard<'_, T> {
        // SAFETY: as in `lock_nested`.
        let saved = unsafe { irq_save_disable() };
        debug_assert!(!saved.enabled(), "a set of locks with interrupts on");
        lockdep::acquire_in_set(&self.inner.map, at);
        self.wait(saved)
    }

    /// Take the lock with interrupts masked and the checker asked.
    #[inline(always)]
    fn wait(&self, saved: IrqSavedState) -> IrqSafeSpinLockGuard<'_, T> {
        // Spin count drives a throttled `run_lock_spin_hook` (every 256 pause
        // iterations): we hold IRQs masked here, so without draining we can't
        // service a peer's TLB-shootdown IPI — see LOCK_SPIN_HOOK. 256 pauses
        // (~µs) is far under a shootdown sender's ack cap, so the peer never
        // stalls, while uncontended locks (no inner spin) pay nothing.
        let mut spins: u32 = 0;
        // Whether this acquire published a contended-lock marker while spinning
        // (see below). Uncontended acquires never do, so they can skip the
        // marker clear — and, crucially, the `current_cpu()` read it needs.
        let mut marked = false;
        let mut wait = Contention::NONE;
        while self
            .inner
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.inner.locked.load(Ordering::Relaxed) {
                wait.begin(self as *const Self as *const ());
                spin_loop();
                spins = spins.wrapping_add(1);
                if spins & 0xFF == 0 {
                    let cpu = crate::percpu::current_cpu();
                    if let Some(slot) = CONTENDED_IRQ_LOCK.get(cpu) {
                        slot.store(self as *const Self as *const () as usize, Ordering::Release);
                        marked = true;
                    }
                    run_lock_spin_hook();
                    crate::panic_cpu::check_lost_lock(spins);
                }
            }
        }
        // Only clear the per-CPU contended marker — and pay the `current_cpu()`
        // read it requires (RDTSCP on x86_64) — if this acquire actually set it
        // while spinning. The common uncontended acquire never spun, so it
        // publishes nothing and skips the read entirely. IRQs are masked for the
        // whole of `lock()`, so the CPU cannot change between marking and
        // clearing. An unconditional read here dominated the profile of
        // allocation-heavy workloads, where nearly every lock is uncontended.
        if marked {
            let cpu = crate::percpu::current_cpu();
            if let Some(slot) = CONTENDED_IRQ_LOCK.get(cpu) {
                slot.store(0, Ordering::Release);
            }
        }
        wait.end();
        IrqSafeSpinLockGuard {
            lock: &self.inner,
            saved,
            held: HeldLock::take(),
            _not_send: core::marker::PhantomData,
        }
    }

    /// [`Self::lock`] for one of a chain of locks made at the same place, each
    /// taken with the one before it held, as a clock's and its parent's. The
    /// caller says with this that the chain has no circles ([`crate::lockdep`]).
    #[inline]
    #[track_caller]
    pub fn lock_chained(&self) -> IrqSafeSpinLockGuard<'_, T> {
        self.lock_nested(self.chain_level())
    }

    /// The level at which [`Self::lock_chained`] takes the lock, for
    /// `lock_nested` of the other locks that each member of the chain has.
    #[inline]
    pub fn chain_level(&self) -> u8 {
        lockdep::chained(&self.inner.map)
    }

    /// Put `value` in and return the one that was there, for the caller to drop
    /// with the lock released. `*lock.lock() = value` drops the old value with
    /// the lock held and interrupts masked, along with whatever locks that drop
    /// takes.
    #[inline]
    #[track_caller]
    pub fn replace(&self, value: T) -> T
    where
        T: Sized,
    {
        core::mem::replace(&mut *self.lock(), value)
    }

    /// Non-blocking acquire. Disables IRQs, attempts the lock exactly
    /// once; on failure restores the caller's IRQ state and returns
    /// `None` instead of spinning with interrupts masked.
    ///
    /// Critical on the work-steal hot path: a blocking `lock()` that
    /// loses the race spins with IRQs disabled, and on x86_64 a CPU with
    /// IRQs masked cannot service an inbound TLB-shootdown IPI — the
    /// shootdown sender then spins to its ack cap (observed: 10M spins
    /// per shootdown, livelocking dynamically-linked user tasks under
    /// `user-task-smp`). `try_lock` keeps the masked window to a single
    /// CAS, so a contended victim queue is skipped rather than spun on.
    #[inline]
    #[track_caller]
    pub fn try_lock(&self) -> Option<IrqSafeSpinLockGuard<'_, T>> {
        // SAFETY: same canonical local IRQ save+disable as `lock`.
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { irq_save_disable() };
        if self
            .inner
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            lockdep::taken(&self.inner.map, 0, false);
            Some(IrqSafeSpinLockGuard {
                lock: &self.inner,
                saved,
                held: HeldLock::take(),
                _not_send: core::marker::PhantomData,
            })
        } else {
            // SAFETY: pairs with the `irq_save_disable` above; we did not
            // take the lock, so restore the caller's IRQ state.
            // SAFETY: Valid memory or trusted environment
            unsafe { irq_restore(saved) };
            None
        }
    }
}

/// Every lock of a table, held at the same time. See [`lock_all`].
#[must_use = "the locks are let go when this is dropped"]
pub struct AllLocked<'a, T, const N: usize> {
    guards: [IrqSafeSpinLockGuard<'a, T>; N],
    /// Last, so that interrupts come on again when no lock is held any more.
    _masked: IrqsMasked,
}

/// Take all of `locks`, which are of one table and in the order of the table. No
/// two callers can wait for each other, since all of them take the locks in that
/// one order. Whoever holds a single lock of the table must not wait for another
/// one of it, as ever.
#[inline]
#[track_caller]
pub fn lock_all<T, const N: usize>(locks: [&IrqSafeSpinLock<T>; N]) -> AllLocked<'_, T, N> {
    let at = Location::caller();
    let masked = IrqsMasked::mask();
    AllLocked {
        guards: locks.map(|lock| lock.lock_in_set_at(at)),
        _masked: masked,
    }
}

impl<'a, T, const N: usize> Deref for AllLocked<'a, T, N> {
    type Target = [IrqSafeSpinLockGuard<'a, T>; N];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guards
    }
}

impl<T, const N: usize> DerefMut for AllLocked<'_, T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guards
    }
}

impl<T, const N: usize> fmt::Debug for AllLocked<'_, T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllLocked").finish_non_exhaustive()
    }
}

/// Guard for [`IrqSafeSpinLock`]. Restores the caller's IRQ state on
/// drop and releases the lock.
///
/// **Intentionally `!Send`** — `_not_send` field forces this guard
/// to live entirely on a single thread / CPU and, more importantly,
/// makes any `async fn` that holds it across `.await` itself
/// `!Send`. That breaks `narf_scheduler::spawn<F: Future + Send>`
/// at compile time, so the cursor-pump / driver-async deadlock
/// pattern from the audit (IrqSafeSpinLock guard held across the
/// IRQ wake the future is waiting for) becomes a build error
/// instead of a run-time hang. Use `narf_lib::mutex::Mutex` when
/// you need to hold a lock across `.await`.
pub struct IrqSafeSpinLockGuard<'a, T: ?Sized> {
    lock: &'a SpinLock<T>,
    saved: IrqSavedState,
    held: HeldLock,
    /// `*const ()` is `!Send`; the marker propagates that to the
    /// guard so any future capturing the guard becomes `!Send`.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl<T: ?Sized> fmt::Debug for IrqSafeSpinLockGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrqSafeSpinLockGuard")
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized> Deref for IrqSafeSpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: lock is held exclusively for the lifetime of the guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for IrqSafeSpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock is held exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for IrqSafeSpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        self.held.release();
        lockdep::release(&self.lock.map, self.saved.enabled());
        // SAFETY: pairs with `irq_save_disable` from the matching lock
        // call; restoring the saved state is always sound.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            irq_restore(self.saved);
        }
    }
}

/// How many plain (IRQ-enabled) spinlocks each CPU holds. Unlike the
/// IRQ-safe locks, a plain `SpinLock`/`TicketSpinLock` leaves IRQs
/// enabled, so the IRQ-mask bit cannot reveal that one is held — yet a
/// holder is exactly as unable to sleep, or to run inline reclaim that
/// may take a lock the holder already owns, as an IRQ-safe holder.
/// Counted on both architectures (plain locks are not on the
/// allocation hot path the way IRQ-safe locks are, so the per-CPU
/// counter write is affordable here). The guard records its CPU:
/// guards are `!Send` and unlocking must happen on the CPU that
/// locked, so take and release count on the same cell.
///
/// That recording is only sound if the holder cannot migrate between
/// take and release: a task preempted while holding a plain lock and
/// resumed on another CPU would leave the count on the CPU it left,
/// and `plain_spinlocks_held` on the CPU it resumed on would read 0 —
/// inline reclaim would then run under a held lock. Linux closes
/// this by disabling preemption in `spin_lock`; so does
/// [`PreemptPin`], through the scheduler-installed hook
/// below (this crate sits below the scheduler). Until the hook is
/// installed no task can be preempted or migrated, so the count is
/// already exact.
#[cfg(all(not(test), target_os = "none"))]
static PLAIN_LOCKS_HELD: [HeldCount; crate::percpu::MAX_CPUS] =
    [const { HeldCount(AtomicU32::new(0)) }; crate::percpu::MAX_CPUS];

/// Scheduler preemption control for plain-lock holders:
/// `hook(true)` disables involuntary switching on this CPU (nesting),
/// `hook(false)` re-enables one level. `0` = not installed yet.
static PLAIN_LOCK_PREEMPT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the preemption hook plain locks pin their holder with
/// (see [`PLAIN_LOCKS_HELD`]). The scheduler installs it at init,
/// before any task can migrate. The hook must mask IRQs while it
/// reads the CPU and bumps the depth, so the depth lands on the CPU
/// the caller then stays on.
pub fn set_plain_lock_preempt_hook(hook: fn(bool)) {
    PLAIN_LOCK_PREEMPT_HOOK.store(hook as usize, Ordering::Release);
}

#[inline(always)]
fn plain_lock_preempt(disable: bool) {
    let hook = PLAIN_LOCK_PREEMPT_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_plain_lock_preempt_hook` writes the cell,
        // always with a valid `fn(bool)`.
        let hook: fn(bool) = unsafe { core::mem::transmute(hook) };
        hook(disable);
    }
}

/// One level of the installed preemption hook: the timer does not take the
/// running task off this CPU until it drops.
struct PreemptPin;

impl PreemptPin {
    #[inline(always)]
    fn new() -> Self {
        plain_lock_preempt(true);
        Self
    }
}

impl Drop for PreemptPin {
    #[inline(always)]
    fn drop(&mut self) {
        plain_lock_preempt(false);
    }
}

/// A plain-lock guard's part in its CPU's held count, and in that
/// CPU's preemption depth.
struct HeldPlainLock {
    #[cfg(all(not(test), target_os = "none"))]
    cpu: usize,
    /// Last, so that it drops after the count is gone: a migration the
    /// moment preemption returns must not carry a stale count with it.
    _pin: PreemptPin,
}

impl HeldPlainLock {
    /// Count the lock that the caller won under `pin`. The holder stays on
    /// this CPU until the guard drops, so the count and every
    /// `plain_spinlocks_held` read by the holder name the same cell.
    #[inline(always)]
    fn take(pin: PreemptPin) -> Self {
        #[cfg(all(not(test), target_os = "none"))]
        {
            let cpu = crate::percpu::current_cpu();
            PLAIN_LOCKS_HELD[cpu].0.fetch_add(1, Ordering::Relaxed);
            Self { cpu, _pin: pin }
        }
        #[cfg(not(all(not(test), target_os = "none")))]
        Self { _pin: pin }
    }

    /// The lock is free again. The pin goes when the guard's fields drop,
    /// right after its `Drop`.
    #[inline(always)]
    fn release(&self) {
        #[cfg(all(not(test), target_os = "none"))]
        PLAIN_LOCKS_HELD[self.cpu].0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keeps the calling task's CPU for it, as the holder of a plain lock is kept:
/// for a lock word of a crate below the scheduler whose holder others spin for.
/// It is not a spin lock to those who ask whether one is held, so the holder may
/// allocate as any task does. Take it before the attempt.
#[must_use = "dropping it lets the caller be preempted again"]
#[derive(Debug)]
pub struct HolderPin(core::marker::PhantomData<*const ()>);

/// See [`HolderPin`].
#[inline]
pub fn pin_holder() -> HolderPin {
    plain_lock_preempt(true);
    HolderPin(core::marker::PhantomData)
}

impl Drop for HolderPin {
    #[inline]
    fn drop(&mut self) {
        plain_lock_preempt(false);
    }
}

/// How many plain [`SpinLock`]s and [`TicketSpinLock`]s this CPU
/// holds, or `None` where that is not counted (host builds).
#[inline]
pub fn plain_spinlocks_held() -> Option<u32> {
    #[cfg(all(not(test), target_os = "none"))]
    {
        let cpu = crate::percpu::current_cpu();
        Some(PLAIN_LOCKS_HELD[cpu].0.load(Ordering::Relaxed))
    }
    #[cfg(not(all(not(test), target_os = "none")))]
    None
}

// ──────────────────────────────────────────────────────────────────
// Shared-allocation window + registry lock
// ──────────────────────────────────────────────────────────────────
//
// The global allocator routes by the caller's current domain
// (FRAME/USERSPACE_K shared, every other domain its own PKS/MTE-keyed
// slab). That is ownership by caller, not by object: a kernel-global
// registry lazily allocated — or a shared `Vec`/`BTreeMap`/`String`
// buffer grown — inside a driver/module/KEYS/BPF domain is keyed to
// that domain, and the foreign reader (FRAME executor, syscall
// neutralisation, trap dispatch, another domain's work) faults on
// the key. See `docs/SHARED_ALLOCATION_CENSUS.md`.
//
// `with_shared_alloc` is the ownership declaration for one
// synchronous stretch: allocations inside it land in shared
// (FRAME-keyed) memory whatever domain is current. It changes only
// what the allocator is routed by; hardware rights are untouched
// (FRAME is reachable inside every admitted scope, so nothing
// widens), and a domain/module/BPF scope opened inside the window
// still routes its own allocations to its domain: a scope sets the
// open windows aside when it starts and puts them back when it ends
// (`narf_arch::routing`). An interrupt taken inside the window does
// the same. The window must not span an `.await` unless a guard that
// the task holds keeps it open (`SharedMutex`): the scheduler then
// carries it with the task. The closure must allocate only the
// shared object it declares. A callback into domain code that opens
// no scope of its own would silently become shared and uncharged.
// The reported domain, the scheduler's authority domain and the
// hardware rights still name the caller's domain, so capability
// checks under the window see the true caller; `current_domain()`
// readers see FRAME and must not make authority decisions from it
// here. Where a typed
// container can carry the ownership instead, prefer
// `narf_memory::SharedAlloc` (the `alloc_shared` seam); this window
// exists for the containers that cannot (`BTreeMap`, `String`,
// `Arc`/`Box` elements constructed at registration).

#[cfg(not(test))]
extern "Rust" {
    fn narf_arch_shared_alloc_enter();
    fn narf_arch_shared_alloc_exit();
}

/// Open one shared-allocation window. Host tests have no domain
/// routing (everything is shared).
#[inline]
pub(crate) fn shared_alloc_enter() {
    #[cfg(not(test))]
    {
        // SAFETY: supplied by narf-arch via `#[no_mangle] pub
        // extern "Rust" fn …`, the same hook pattern as
        // `narf_arch_current_domain`. It bumps one per-CPU depth.
        unsafe { narf_arch_shared_alloc_enter() }
    }
}

/// Close one window opened by [`shared_alloc_enter`].
#[inline]
pub(crate) fn shared_alloc_exit() {
    #[cfg(not(test))]
    {
        // SAFETY: as above; pairs with `shared_alloc_enter`.
        unsafe { narf_arch_shared_alloc_exit() }
    }
}

/// Run `f` with the global allocator routing to shared (FRAME-keyed)
/// memory, whatever domain is current. See the section comment
/// above for the contract: synchronous, no context switch, allocate
/// only the declared shared object.
#[inline]
pub fn with_shared_alloc<R>(f: impl FnOnce() -> R) -> R {
    shared_alloc_enter();
    // Restore on panic too: a leaked window would route the
    // panicking domain's later private allocations shared and
    // uncharged. The guard is a plain value, dropped in order.
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            shared_alloc_exit();
        }
    }
    let _restore = Restore;
    f()
}

/// `Arc::new(value)` in shared memory: for an object that code of
/// another domain clones, drops or calls through, above all one that is
/// about to become an `Arc<dyn Trait>` in a registry. What `value`
/// already holds stays where it was allocated.
#[inline]
pub fn shared_arc<T>(value: T) -> alloc::sync::Arc<T> {
    with_shared_alloc(|| alloc::sync::Arc::new(value))
}

/// `Box::new(value)` in shared memory. See [`shared_arc`].
#[inline]
pub fn shared_box<T>(value: T) -> alloc::boxed::Box<T> {
    with_shared_alloc(|| alloc::boxed::Box::new(value))
}

/// An [`IrqSafeSpinLock`] for kernel-global registries: every
/// allocation made while the guard is held lands in shared
/// (FRAME-keyed) memory, whoever registered first.
///
/// This is the registry-granularity ownership declaration. A plain
/// `IrqSafeSpinLock<Vec<…>>` registry grown by a foreign domain
/// migrates its buffer into that domain's keyed slab and faults for
/// every other reader; converting the static to this type fixes the
/// buffer, its `BTreeMap`/`String` interiors, and any element
/// constructed under the lock, with no call-site change. Elements
/// constructed *before* taking the lock (an `Arc::new` argument)
/// are still caller-keyed — construct those inside
/// [`with_shared_alloc`] or under the guard.
///
/// The guard masks IRQs (inherited) and is `!Send`, so the
/// shared-allocation window cannot span a context switch through
/// the normal spawn surface. Code under the guard that opens a
/// domain/module/BPF scope routes that scope's allocations to its
/// domain as usual. Do not use this for domain-private state whose
/// allocations must stay domain-keyed and quota-charged.
pub struct SharedRegistryLock<T: ?Sized> {
    inner: IrqSafeSpinLock<T>,
}

impl<T> SharedRegistryLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: ?Sized> SharedRegistryLock<T> {
    /// Raw pointer to the guarded value, without acquiring the lock.
    /// Same narrow contract as [`IrqSafeSpinLock::as_ptr`]; note the
    /// shared-allocation window is *not* open through this pointer.
    #[inline]
    pub const fn as_ptr(&self) -> *mut T {
        self.inner.as_ptr()
    }

    #[inline]
    #[track_caller]
    pub fn lock(&self) -> SharedRegistryLockGuard<'_, T> {
        self.lock_nested(0)
    }

    /// [`Self::lock`] with another lock made at the same place held. See
    /// [`SpinLock::lock_nested`].
    #[inline]
    #[track_caller]
    pub fn lock_nested(&self, nest: u8) -> SharedRegistryLockGuard<'_, T> {
        // Acquire first (IRQs masked, no allocation while spinning),
        // then open the window: the byte swap itself allocates
        // nothing, and a contended spin must not run with routing
        // already swapped if the spin hook allocates.
        let guard = self.inner.lock_nested(nest);
        shared_alloc_enter();
        SharedRegistryLockGuard {
            guard: Some(guard),
            window: true,
        }
    }

    /// Lock *without* opening the shared-allocation window, for a
    /// hot path that provably allocates nothing and grows nothing
    /// under the guard (per-frame counter updates on an
    /// already-shared registry buffer). Allocating or growing
    /// under this guard reintroduces the caller-keyed bug for that
    /// allocation; when in doubt use [`Self::lock`].
    #[inline]
    #[track_caller]
    pub fn lock_without_shared_window(&self) -> SharedRegistryLockGuard<'_, T> {
        SharedRegistryLockGuard {
            guard: Some(self.inner.lock()),
            window: false,
        }
    }

    #[inline]
    #[track_caller]
    pub fn try_lock(&self) -> Option<SharedRegistryLockGuard<'_, T>> {
        let guard = self.inner.try_lock()?;
        shared_alloc_enter();
        Some(SharedRegistryLockGuard {
            guard: Some(guard),
            window: true,
        })
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for SharedRegistryLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedRegistryLock").finish_non_exhaustive()
    }
}

/// Guard for [`SharedRegistryLock`]: restores the caller's
/// allocator-routing domain before releasing the lock.
pub struct SharedRegistryLockGuard<'a, T: ?Sized> {
    guard: Option<IrqSafeSpinLockGuard<'a, T>>,
    window: bool,
}

impl<T: ?Sized> fmt::Debug for SharedRegistryLockGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedRegistryLockGuard")
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized> Deref for SharedRegistryLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("guard held until drop")
    }
}

impl<T: ?Sized> DerefMut for SharedRegistryLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("guard held until drop")
    }
}

impl<T: ?Sized> Drop for SharedRegistryLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Restore routing while still holding the lock with IRQs
        // masked, then release: no allocation by this CPU can slip
        // into the wrong heap on either side of the boundary.
        if self.window {
            shared_alloc_exit();
        }
        drop(self.guard.take());
    }
}

/// How many locks that disable IRQs each CPU holds. Counted on both
/// architectures: the IRQ flag alone does not tell a caller that holds a
/// lock from one that may sleep -- an aarch64 system call runs with IRQs
/// off from its entry on, and on x86_64 a masked entry (the kernel-test
/// harness, a trap continuation) is indistinguishable from a held lock,
/// while a holder that re-enables IRQs inside its section looks
/// sleepable. The count is what `context::might_sleep` gates on; the
/// guard remembers its CPU so release needs no second CPU-id read.
#[cfg(all(
    not(test),
    target_os = "none",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static IRQ_LOCKS_HELD: [HeldCount; crate::percpu::MAX_CPUS] =
    [const { HeldCount(AtomicU32::new(0)) }; crate::percpu::MAX_CPUS];

/// A cache line of its own, since every lock of its CPU writes it.
#[cfg(all(not(test), target_os = "none"))]
#[repr(align(64))]
struct HeldCount(AtomicU32);

/// A guard's part in the count of its CPU. It keeps the CPU's id, so that taking
/// the lock and letting it go count on the same one.
struct HeldLock {
    #[cfg(all(
        not(test),
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    cpu: usize,
}

impl HeldLock {
    /// Call it with IRQs off and the lock taken.
    #[inline(always)]
    fn take() -> Self {
        #[cfg(all(
            not(test),
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let cpu = crate::percpu::current_cpu();
            IRQ_LOCKS_HELD[cpu].0.fetch_add(1, Ordering::Relaxed);
            Self { cpu }
        }
        #[cfg(not(all(
            not(test),
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        Self {}
    }

    /// Call it with IRQs still off.
    #[inline(always)]
    fn release(&self) {
        #[cfg(all(
            not(test),
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        IRQ_LOCKS_HELD[self.cpu].0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How many [`IrqSafeSpinLock`]s and [`IrqSafeTicketSpinLock`]s this CPU
/// holds, or `None` where that is not counted (host builds, where many
/// threads share the one notional CPU). Plain locks are counted
/// separately ([`plain_spinlocks_held`]). Ask with IRQs off, or accept
/// that the answer may name the CPU the caller has just left.
#[inline]
pub fn irq_safe_locks_held() -> Option<u32> {
    #[cfg(all(
        not(test),
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let cpu = crate::percpu::current_cpu();
        Some(IRQ_LOCKS_HELD[cpu].0.load(Ordering::Relaxed))
    }
    #[cfg(not(all(
        not(test),
        target_os = "none",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    None
}

// ──────────────────────────────────────────────────────────────────
// Pre-reserved Vec growth for IRQ-safe registries.
//
// Growing a `Vec` under an `IrqSafeSpinLock` runs the heap allocator
// (and, on a slab miss, the frame allocator's slow path) with IRQs
// masked and the registry lock held: a peer that holds a lock the
// allocator's drain/compaction wants and is itself waiting for this
// registry closes a deadlock cycle. These helpers allocate the
// replacement storage with no lock held, then move the live elements
// into it under the lock — a move of already-owned values allocates
// and drops nothing — and free the emptied old storage after the lock
// is released. Linux's shape is `prealloc` + `list_add` under the
// lock; a Vec registry needs the storage swap instead.
// ──────────────────────────────────────────────────────────────────

/// Ensure `lock`'s Vec can take `additional` more elements without
/// allocating under the lock. Allocation happens only with the lock
/// released; the locked section moves elements and swaps storage.
pub fn vec_reserve_outside_lock<T>(lock: &IrqSafeSpinLock<alloc::vec::Vec<T>>, additional: usize) {
    // Bounded: under sustained peer growth the caller's push takes
    // the ordinary allocating path instead of livelocking here.
    for _ in 0..4 {
        let (len, capacity) = {
            let guard = lock.lock();
            (guard.len(), guard.capacity())
        };
        let want = len.saturating_add(additional);
        if capacity >= want {
            return;
        }
        // Geometric growth, allocated unlocked. `want` is the floor:
        // a peer may have grown the Vec while this allocation ran, in
        // which case the recheck below loops with the new length.
        let mut spare = alloc::vec::Vec::new();
        if spare
            .try_reserve_exact(want.max(capacity.saturating_mul(2)).max(4))
            .is_err()
        {
            // Out of heap: leave the Vec as it is. The caller's push
            // then takes the ordinary allocating path (or fails the
            // way it would have without pre-reservation); refusing to
            // grow here must not turn a registry insert into a panic
            // the old code did not have.
            return;
        }
        let old = {
            let mut guard = lock.lock();
            if guard.capacity() >= guard.len().saturating_add(additional) {
                return;
            }
            if spare.capacity() < guard.len().saturating_add(additional) {
                continue;
            }
            spare.extend(guard.drain(..));
            core::mem::replace(&mut *guard, spare)
        };
        // The emptied old storage is freed with no lock held.
        drop(old);
        return;
    }
}

/// Push `item` onto `lock`'s Vec, pre-reserving its storage outside
/// the lock (see [`vec_reserve_outside_lock`]).
pub fn vec_push_pre_reserved<T>(lock: &IrqSafeSpinLock<alloc::vec::Vec<T>>, item: T) {
    vec_reserve_outside_lock(lock, 1);
    lock.lock().push(item);
}

/// Grow `lock`'s Vec to at least `len` elements, filling with clones
/// of `fill`, with the storage allocated outside the lock. A no-op
/// when the Vec is already that long.
pub fn vec_ensure_len_pre_reserved<T: Clone>(
    lock: &IrqSafeSpinLock<alloc::vec::Vec<T>>,
    len: usize,
    fill: &T,
) {
    loop {
        let current = lock.lock().len();
        if current >= len {
            return;
        }
        vec_reserve_outside_lock(lock, len - current);
        let mut guard = lock.lock();
        if guard.len() >= len {
            return;
        }
        if guard.capacity() < len && current != guard.len() {
            // A peer grew the length past the reservation; retry
            // rather than allocate under the lock. (When the length
            // is unchanged the reservation itself failed — out of
            // heap — and the resize below is the old allocating
            // path, not an infinite retry.)
            continue;
        }
        guard.resize(len, fill.clone());
        return;
    }
}

/// Clone `lock`'s Vec into storage reserved outside the lock, so the
/// locked section only clones elements (for `Arc` elements, atomic
/// refcount bumps) and never allocates.
pub fn vec_snapshot_pre_reserved<T: Clone>(
    lock: &IrqSafeSpinLock<alloc::vec::Vec<T>>,
) -> alloc::vec::Vec<T> {
    loop {
        let len = lock.lock().len();
        let mut out = alloc::vec::Vec::new();
        if out.try_reserve_exact(len).is_err() {
            // Fall back to the allocating clone rather than fail a
            // snapshot the old code served.
            return lock.lock().clone();
        }
        let guard = lock.lock();
        if guard.len() > out.capacity() {
            continue;
        }
        out.extend(guard.iter().cloned());
        return out;
    }
}

/// [`vec_reserve_outside_lock`] for a TCB-arena registry: the spare
/// storage is arena-allocated with no lock held, then live elements
/// move into it under the lock.
pub fn tcb_vec_reserve_outside_lock<T>(
    lock: &IrqSafeSpinLock<crate::tcb_arena::TcbVec<T>>,
    additional: usize,
) {
    drop(lock_with_spare(|| lock.lock(), additional));
}

/// A table whose rows lie in one piece, for [`lock_with_spare`].
pub trait Roomy: Sized {
    /// How many rows it has.
    fn rows(&self) -> usize;
    /// How many more fit without an allocation.
    fn spare(&self) -> usize;
    /// An empty one with room for `rows`, `None` where there is no memory.
    fn with_room(rows: usize) -> Option<Self>;
    /// Move all rows to `roomier`, which is empty and has room for them.
    fn move_rows(&mut self, roomier: &mut Self);
}

impl<T> Roomy for alloc::vec::Vec<T> {
    fn rows(&self) -> usize {
        self.len()
    }
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }
    fn with_room(rows: usize) -> Option<Self> {
        let mut roomy = Self::new();
        roomy.try_reserve_exact(rows).ok()?;
        Some(roomy)
    }
    fn move_rows(&mut self, roomier: &mut Self) {
        roomier.append(self);
    }
}

impl<T> Roomy for alloc::collections::VecDeque<T> {
    fn rows(&self) -> usize {
        self.len()
    }
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }
    fn with_room(rows: usize) -> Option<Self> {
        let mut roomy = Self::new();
        roomy.try_reserve_exact(rows).ok()?;
        Some(roomy)
    }
    fn move_rows(&mut self, roomier: &mut Self) {
        roomier.append(self);
    }
}

impl<T> Roomy for crate::tcb_arena::TcbVec<T> {
    fn rows(&self) -> usize {
        self.len()
    }
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }
    fn with_room(rows: usize) -> Option<Self> {
        let mut roomy = Self::new();
        roomy.try_reserve_exact(rows).ok()?;
        Some(roomy)
    }
    fn move_rows(&mut self, roomier: &mut Self) {
        roomier.append(self);
    }
}

impl<T> Roomy for crate::tcb_arena::TcbDeque<T> {
    fn rows(&self) -> usize {
        self.len()
    }
    fn spare(&self) -> usize {
        self.capacity() - self.len()
    }
    fn with_room(rows: usize) -> Option<Self> {
        let mut roomy = Self::new();
        roomy.try_reserve(rows).ok()?;
        Some(roomy)
    }
    fn move_rows(&mut self, roomier: &mut Self) {
        while let Some(row) = self.pop_front() {
            roomier.push_back(row);
        }
    }
}

/// `None` is an empty table.
impl<T: Roomy> Roomy for Option<T> {
    fn rows(&self) -> usize {
        self.as_ref().map_or(0, T::rows)
    }
    fn spare(&self) -> usize {
        self.as_ref().map_or(0, T::spare)
    }
    fn with_room(rows: usize) -> Option<Self> {
        T::with_room(rows).map(Some)
    }
    fn move_rows(&mut self, roomier: &mut Self) {
        if let (Some(table), Some(roomier)) = (self, roomier) {
            table.move_rows(roomier);
        }
    }
}

/// The guard that `lock` takes on a table, once `more` rows fit in it without
/// an allocation. The table grows with the lock free: a program decides how
/// many objects there are, and under a spinlock there may be no memory in one
/// piece for the table of them. Whoever cannot wait for memory (a packet that
/// came in) uses `try_reserve` and does without.
///
/// Where there is no memory at all the guard comes without the room, and the
/// caller's insertion says so in its way.
pub fn lock_with_spare<G>(lock: impl Fn() -> G, more: usize) -> G
where
    G: core::ops::DerefMut,
    G::Target: Roomy,
{
    lock_with_spare_in(lock, |table| table, more)
}

/// [`lock_with_spare`] for the table that `field` picks of what the lock
/// guards. Where that table does not exist yet, `field` picks an empty one.
pub fn lock_with_spare_in<G, T>(
    lock: impl Fn() -> G,
    field: impl Fn(&mut G::Target) -> &mut T,
    more: usize,
) -> G
where
    G: core::ops::DerefMut,
    T: Roomy,
{
    loop {
        let mut guard = lock();
        let table = field(&mut guard);
        if table.spare() >= more {
            return guard;
        }
        let rows = table.rows();
        drop(guard);
        // Twice the size, as a table grows that is pushed to. It is for whoever
        // takes the lock, in any protection domain.
        let room = rows.saturating_add(more).max(rows.saturating_mul(2)).max(4);
        let Some(mut roomier) = with_shared_alloc(|| T::with_room(room)) else {
            return lock();
        };
        let mut guard = lock();
        let table = field(&mut guard);
        if table.spare() < more && table.rows() <= roomier.spare() {
            table.move_rows(&mut roomier);
            core::mem::swap(table, &mut roomier);
        }
        drop(guard);
        // What is left over is freed with the lock free, too.
        drop(roomier);
    }
}

/// What `map` makes of each element of the table under `lock`, in order, into
/// storage reserved outside the lock: the locked section never allocates, as
/// long as `map` does not. A list of any length can be read this way. Under
/// the lock an allocation may not wait or map memory, and in a driver domain
/// the largest that is kept ready for that is 32 KiB.
pub fn collect_pre_reserved<L, T, U>(
    lock: &IrqSafeSpinLock<L>,
    table: impl Fn(&L) -> &[T],
    map: impl Fn(&T) -> U,
) -> alloc::vec::Vec<U> {
    loop {
        let len = table(&lock.lock()).len();
        let mut out = alloc::vec::Vec::new();
        if out.try_reserve_exact(len).is_err() {
            // Fall back to the allocating copy rather than fail a
            // snapshot the old code served.
            return table(&lock.lock()).iter().map(&map).collect();
        }
        let guard = lock.lock();
        let elements = table(&guard);
        if elements.len() > out.capacity() {
            continue;
        }
        out.extend(elements.iter().map(&map));
        return out;
    }
}

/// [`vec_snapshot_pre_reserved`] for a TCB-arena registry.
pub fn tcb_vec_snapshot_pre_reserved<T: Clone>(
    lock: &IrqSafeSpinLock<crate::tcb_arena::TcbVec<T>>,
) -> alloc::vec::Vec<T> {
    collect_pre_reserved(lock, |elements| elements.as_slice(), T::clone)
}

/// [`vec_reserve_outside_lock`] for a [`SharedRegistryLock`]: the
/// spare storage is allocated in shared (FRAME-keyed) memory with no
/// lock held, so the swapped-in buffer stays shared whoever called,
/// instead of migrating into the caller's domain slab.
pub fn vec_reserve_outside_shared_lock<T>(
    lock: &SharedRegistryLock<alloc::vec::Vec<T>>,
    additional: usize,
) {
    for _ in 0..4 {
        let (len, capacity) = {
            let guard = lock.lock();
            (guard.len(), guard.capacity())
        };
        let want = len.saturating_add(additional);
        if capacity >= want {
            return;
        }
        let mut spare = alloc::vec::Vec::new();
        let reserved = with_shared_alloc(|| {
            spare
                .try_reserve_exact(want.max(capacity.saturating_mul(2)).max(4))
                .is_ok()
        });
        if !reserved {
            return;
        }
        let old = {
            let mut guard = lock.lock();
            if guard.capacity() >= guard.len().saturating_add(additional) {
                return;
            }
            if spare.capacity() < guard.len().saturating_add(additional) {
                continue;
            }
            spare.extend(guard.drain(..));
            core::mem::replace(&mut *guard, spare)
        };
        drop(old);
        return;
    }
}

/// [`vec_snapshot_pre_reserved`] for a [`SharedRegistryLock`]. The
/// snapshot buffer is caller-owned, so it is reserved outside the
/// lock in the caller's heap; only the element clones run under the
/// guard.
pub fn vec_snapshot_pre_reserved_shared<T: Clone>(
    lock: &SharedRegistryLock<alloc::vec::Vec<T>>,
) -> alloc::vec::Vec<T> {
    loop {
        let len = lock.lock().len();
        let mut out = alloc::vec::Vec::new();
        if out.try_reserve_exact(len).is_err() {
            // Caller-owned fallback clone: allocate in the caller's
            // heap, not shared, matching the reserved path.
            return lock.lock_without_shared_window().clone();
        }
        let guard = lock.lock();
        if guard.len() > out.capacity() {
            continue;
        }
        out.extend(guard.iter().cloned());
        return out;
    }
}

/// List something about what the spinlock guards that `lock` takes, in a
/// buffer allocated with the lock free: `most` says how many items `fill` adds
/// at the most. An allocation under a spinlock cannot be long, and a list that
/// grows with what programs make (tasks, open files, mappings) may be.
pub fn snapshot_pre_reserved<G: core::ops::Deref, U>(
    lock: impl Fn() -> G,
    most: impl Fn(&G::Target) -> usize,
    fill: impl Fn(&G::Target, &mut alloc::vec::Vec<U>),
) -> alloc::vec::Vec<U> {
    let mut out = alloc::vec::Vec::new();
    let guard = lock_with_room(lock, &mut out, most);
    fill(&guard, &mut out);
    out
}

/// The guard that `lock` takes, once `out` has room for `most` more of what it
/// protects. The room is allocated with the lock free, so what fills `out` with
/// the guard held allocates nothing.
pub fn lock_with_room<G: core::ops::Deref, U>(
    lock: impl Fn() -> G,
    out: &mut alloc::vec::Vec<U>,
    most: impl Fn(&G::Target) -> usize,
) -> G {
    loop {
        let guard = lock();
        let most = most(&guard);
        if most <= out.capacity() - out.len() {
            return guard;
        }
        drop(guard);
        out.reserve(most);
    }
}

/// Opaque saved IRQ state — the value stashed by `irq_save_disable`
/// and consumed by `irq_restore`.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(any(test, not(target_os = "none")), allow(dead_code))]
pub struct IrqSavedState(u64);

impl IrqSavedState {
    /// Whether interrupts were on, and come on again with [`irq_restore`].
    #[inline(always)]
    fn enabled(self) -> bool {
        #[cfg(all(not(test), target_os = "none", target_arch = "x86_64"))]
        {
            // RFLAGS.IF.
            self.0 & (1u64 << 9) != 0
        }
        #[cfg(all(not(test), target_os = "none", target_arch = "aarch64"))]
        {
            // DAIF.I masks them.
            self.0 & (1u64 << 7) == 0
        }
        #[cfg(any(
            test,
            not(target_os = "none"),
            not(any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        false
    }
}

#[cfg(all(not(test), target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn irq_save_disable() -> IrqSavedState {
    let rflags: u64;
    // SAFETY: pushfq pushes RFLAGS to the stack; cli clears IF. We
    // intentionally do NOT pass `nostack` (pushfq adjusts RSP) or
    // `preserves_flags` (cli mutates IF) — those would license
    // miscompiles like the compiler putting a local in the red zone
    // or caching a flag across the cli.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "pushfq",
            "cli",
            "pop {0}",
            out(reg) rflags,
            options(),
        );
    }
    IrqSavedState(rflags)
}

#[cfg(all(not(test), target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn irq_restore(saved: IrqSavedState) {
    // If the caller had IRQs enabled (bit 9 = IF), re-enable. We avoid
    // a full popfq because we don't want to restore arithmetic flags
    // and risk surprising the surrounding code.
    if saved.enabled() {
        // SAFETY: sti just sets IF. Don't claim `preserves_flags` —
        // sti mutates IF — and don't claim `nomem`, since the
        // moment IF flips, an IRQ handler may run and observe
        // memory.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!("sti", options());
        }
    }
}

#[cfg(all(not(test), target_os = "none", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn irq_save_disable() -> IrqSavedState {
    let daif: u64;
    // SAFETY: read DAIF, then mask I (IRQ). Pure local-CPU state.
    // `nomem` is fine (no memory accesses), but DAIFSet mutates
    // PSTATE — don't claim `preserves_flags`.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {0}, DAIF",
            "msr DAIFSet, #0x2",
            out(reg) daif,
            options(nostack),
        );
    }
    IrqSavedState(daif)
}

#[cfg(all(not(test), target_os = "none", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn irq_restore(saved: IrqSavedState) {
    // If the caller had IRQs enabled (DAIF.I clear), unmask. We
    // restore only the I bit; touching the full DAIF would risk
    // re-enabling FIQ/SError/D unintentionally.
    if saved.enabled() {
        // SAFETY: clear DAIF.I. PSTATE-mutating, IRQ may fire after.
        unsafe {
            core::arch::asm!("msr DAIFClr, #0x2", options(nostack));
        }
    }
}

// Host builds (`cargo test`, and std tools such as `narf-btrfs-host` that
// link kernel crates as libraries) run in user mode, where `cli`/`msr DAIFSet`
// fault. A host process has no interrupts to mask, so the save/restore pair is
// a no-op there; the spin lock itself still provides mutual exclusion.
#[cfg(any(
    test,
    not(target_os = "none"),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
#[inline(always)]
unsafe fn irq_save_disable() -> IrqSavedState {
    IrqSavedState(0)
}

// Host builds (`cargo test`, and std tools such as `narf-btrfs-host` that
// link kernel crates as libraries) run in user mode, where `cli`/`msr DAIFSet`
// fault. A host process has no interrupts to mask, so the save/restore pair is
// a no-op there; the spin lock itself still provides mutual exclusion.
#[cfg(any(
    test,
    not(target_os = "none"),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
#[inline(always)]
unsafe fn irq_restore(_: IrqSavedState) {}

/// Run `f` with maskable interrupts disabled on the current CPU,
/// restoring the caller's prior IRQ state (IF / DAIF.I) afterward.
///
/// Use to protect a **CPU-local** critical section that an IRQ handler
/// on the same CPU could otherwise re-enter — e.g. a per-CPU allocator
/// magazine. This is the non-locking sibling of [`IrqSafeSpinLock`]:
/// same save/disable/restore sequence, no spin-lock. Nests correctly
/// with `IrqSafeSpinLock` (an inner lock's restore returns to "still
/// masked"; this call's restore returns to the original state).
///
/// Bounded, non-blocking work only: never `.await`, and wait for another CPU
/// only with [`service_masked_spin`] in the loop. There is no unwinding in the kernel (panic
/// aborts), so a straight-line restore after `f` is sufficient.
#[inline]
pub fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    // SAFETY: save+disable / restore is the canonical local IRQ mask
    // on each arch; it touches only the running CPU's IF / DAIF.I.
    let saved = unsafe { irq_save_disable() };
    let r = f();
    // SAFETY: pairs with the save above.
    unsafe { irq_restore(saved) };
    r
}

/// Maskable interrupts are off on this CPU until this is dropped, which puts
/// them back as they were: [`without_interrupts`] for a section that ends with
/// a guard. The rules for its `f` hold for what runs meanwhile. Drop several in
/// the opposite order of their making.
#[must_use = "interrupts come back when this is dropped"]
pub struct IrqsMasked {
    saved: IrqSavedState,
    /// `!Send`: the state belongs to the CPU that saved it.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl IrqsMasked {
    #[inline]
    pub fn mask() -> Self {
        Self {
            // SAFETY: the canonical local IRQ mask on each arch, put back by
            // `drop` on the same CPU, since this is `!Send`.
            saved: unsafe { irq_save_disable() },
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for IrqsMasked {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: pairs with the save in `mask`.
        unsafe { irq_restore(self.saved) };
    }
}

impl fmt::Debug for IrqsMasked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrqsMasked").finish_non_exhaustive()
    }
}

/// [`without_interrupts`] for the checker of lock orders, whose `f` is told
/// whether they were on.
#[cfg(all(
    not(test),
    target_os = "none",
    any(debug_assertions, feature = "lockdep"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[inline]
pub(crate) fn with_irqs_masked<R>(f: impl FnOnce(bool) -> R) -> R {
    // SAFETY: as in `without_interrupts`.
    let saved = unsafe { irq_save_disable() };
    let r = f(saved.enabled());
    // SAFETY: pairs with the save above.
    unsafe { irq_restore(saved) };
    r
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for IrqSafeSpinLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrqSafeSpinLock").finish_non_exhaustive()
    }
}

// ──────────────────────────────────────────────────────────────────
// TicketSpinLock<T> — FIFO-fair spinlock, must be taken with IRQs enabled.
// ──────────────────────────────────────────────────────────────────

/// FIFO-fair spinlock: waiters take monotonically increasing tickets and
/// are served strictly in ticket order, so a waiter can never be overtaken
/// indefinitely by later arrivals (the starvation mode of the plain
/// ticket-free [`SpinLock`]). Must be acquired with IRQs enabled; taking
/// it with IRQs disabled risks deadlock against an IRQ handler that tries
/// the same lock. Use [`IrqSafeTicketSpinLock`] from IRQ-possible contexts.
///
/// Fairness only: this changes *who* acquires the lock next under
/// contention, not how fast the critical section runs. No throughput gain
/// is claimed for it.
///
/// Ticket counters are `usize` and wrap after 2^64 acquisitions; a wrap
/// can only reorder waiters if more than 2^63 tickets are outstanding at
/// once, which cannot happen (outstanding waiters are bounded by the CPU
/// count).
pub struct TicketSpinLock<T: ?Sized> {
    map: LockMap,
    next_ticket: AtomicUsize,
    now_serving: AtomicUsize,
    data: UnsafeCell<T>,
}

// SAFETY: `TicketSpinLock` serialises access to `T`; if `T: Send`, the lock is
// `Send + Sync`. We never construct a `&T` alias while the lock is held.
unsafe impl<T: ?Sized + Send> Send for TicketSpinLock<T> {}
// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Sync for TicketSpinLock<T> {}

impl<T> TicketSpinLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            map: LockMap::new(),
            next_ticket: AtomicUsize::new(0),
            now_serving: AtomicUsize::new(0),
            data: UnsafeCell::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> TicketSpinLock<T> {
    /// Raw pointer to the guarded value, without acquiring the lock.
    /// See [`SpinLock::as_ptr`] for the (narrow) supported use.
    #[inline]
    pub const fn as_ptr(&self) -> *mut T {
        self.data.get()
    }

    /// Take the next ticket in line. The caller owns the lock only once
    /// `now_serving` reaches the returned ticket.
    #[inline]
    fn take_ticket(&self) -> usize {
        self.next_ticket.fetch_add(1, Ordering::AcqRel)
    }

    /// Spin until `now_serving` reaches `ticket`.
    #[inline]
    fn wait_for_ticket(&self, ticket: usize) {
        let mut wait = Contention::NONE;
        let mut spins: u32 = 0;
        while self.now_serving.load(Ordering::Acquire) != ticket {
            wait.begin(self as *const Self as *const ());
            plain_spin(&mut spins);
        }
        wait.end();
    }

    /// Hand the lock to the next ticket holder.
    #[inline]
    fn release_ticket(&self) {
        self.now_serving.fetch_add(1, Ordering::Release);
    }

    /// Take a ticket only if the lock is free *and* nobody is queued
    /// ahead of us. A contended `try_lock` never jumps the queue: if a
    /// waiter already holds a ticket, this returns `false` even when the
    /// current holder releases before we retry.
    fn try_take_ticket(&self) -> bool {
        loop {
            let serving = self.now_serving.load(Ordering::Acquire);
            let next = self.next_ticket.load(Ordering::Relaxed);
            if serving != next {
                return false;
            }
            match self.next_ticket.compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(_) => continue,
            }
        }
    }

    /// Acquire the lock, in ticket order. Caller asserts IRQs are enabled
    /// via the zero-sized witness `IrqsEnabled`.
    #[inline]
    #[track_caller]
    pub fn lock(&self, _: IrqsEnabled) -> TicketSpinLockGuard<'_, T, IrqsEnabled> {
        // Pinned before the ticket is taken: the queue moves past a ticket
        // only when its owner runs.
        let pin = PreemptPin::new();
        lockdep::before(&self.map, 0);
        let ticket = self.take_ticket();
        self.wait_for_ticket(ticket);
        let held = HeldPlainLock::take(pin);
        lockdep::taken(&self.map, 0, true);
        TicketSpinLockGuard {
            lock: self,
            held,
            _irq: IrqsEnabled,
        }
    }

    /// Attempt to acquire without blocking and without jumping the queue;
    /// returns `None` on contention.
    #[inline]
    #[track_caller]
    pub fn try_lock(&self, _: IrqsEnabled) -> Option<TicketSpinLockGuard<'_, T, IrqsEnabled>> {
        let pin = PreemptPin::new();
        if !self.try_take_ticket() {
            return None;
        }
        let held = HeldPlainLock::take(pin);
        lockdep::taken(&self.map, 0, false);
        Some(TicketSpinLockGuard {
            lock: self,
            held,
            _irq: IrqsEnabled,
        })
    }
}

/// RAII guard for [`TicketSpinLock`]. The `I: IrqState` parameter
/// propagates the IRQ context under which the lock was acquired, exactly
/// as [`SpinLockGuard`] does.
pub struct TicketSpinLockGuard<'a, T: ?Sized, I: IrqState> {
    lock: &'a TicketSpinLock<T>,
    held: HeldPlainLock,
    _irq: I,
}

impl<T: ?Sized, I: IrqState> fmt::Debug for TicketSpinLockGuard<'_, T, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketSpinLockGuard")
            .finish_non_exhaustive()
    }
}

// Guards are `!Send`: unlocking must happen on the CPU that locked.
impl<T: ?Sized, I: IrqState> !Send for TicketSpinLockGuard<'_, T, I> {}

impl<T: ?Sized, I: IrqState> Deref for TicketSpinLockGuard<'_, T, I> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: lock is held.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized, I: IrqState> DerefMut for TicketSpinLockGuard<'_, T, I> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock is held exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized, I: IrqState> Drop for TicketSpinLockGuard<'_, T, I> {
    #[inline]
    fn drop(&mut self) {
        self.lock.release_ticket();
        lockdep::release(&self.lock.map, false);
        self.held.release();
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for TicketSpinLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketSpinLock")
            .field("now_serving", &self.now_serving.load(Ordering::Relaxed))
            .field("next_ticket", &self.next_ticket.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

// ──────────────────────────────────────────────────────────────────
// IrqSafeTicketSpinLock<T> — FIFO-fair spinlock that disables IRQs
// across the critical section.
// ──────────────────────────────────────────────────────────────────

/// FIFO-fair variant of [`IrqSafeSpinLock`]: same IRQ save/disable/restore
/// discipline and the same masked-spin shootdown drain, but waiters are
/// served in ticket order instead of racing a test-and-set. The epoll
/// instance locks use this so a `ctl`/`wait` caller cannot be overtaken
/// indefinitely under contention.
///
/// Fairness only — see [`TicketSpinLock`]. This changes acquisition order
/// under contention, not critical-section speed; no throughput gain is
/// claimed.
pub struct IrqSafeTicketSpinLock<T: ?Sized> {
    inner: TicketSpinLock<T>,
}

// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Send for IrqSafeTicketSpinLock<T> {}
// SAFETY: exclusive access is serialized by the lock; `T: Send` makes sharing the guarded value across tasks sound.
unsafe impl<T: ?Sized + Send> Sync for IrqSafeTicketSpinLock<T> {}

impl<T> IrqSafeTicketSpinLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            inner: TicketSpinLock::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: ?Sized> IrqSafeTicketSpinLock<T> {
    /// Raw pointer to the guarded value, without acquiring the lock.
    /// See [`SpinLock::as_ptr`] for the (narrow) supported use and the
    /// reason a hard-coded "offset 0 of the lock" is not one.
    #[inline]
    pub const fn as_ptr(&self) -> *mut T {
        self.inner.as_ptr()
    }

    #[inline]
    #[track_caller]
    pub fn lock(&self) -> IrqSafeTicketSpinLockGuard<'_, T> {
        self.lock_nested(0)
    }

    /// [`Self::lock`] with another lock made at the same place held, or with one held
    /// that is taken with such a lock held. See [`SpinLock::lock_nested`].
    #[inline]
    #[track_caller]
    pub fn lock_nested(&self, nest: u8) -> IrqSafeTicketSpinLockGuard<'_, T> {
        // SAFETY: save+disable inline asm is the canonical local IRQ-
        // disable sequence on each arch; no platform state is touched
        // beyond the IF / DAIF.I bit of the running CPU.
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { irq_save_disable() };
        lockdep::acquire(&self.inner.map, nest);
        let ticket = self.inner.take_ticket();
        // Spin count drives a throttled `run_lock_spin_hook` (every 256 pause
        // iterations): we hold IRQs masked here, so without draining we can't
        // service a peer's TLB-shootdown IPI — see LOCK_SPIN_HOOK. 256 pauses
        // (~µs) is far under a shootdown sender's ack cap, so the peer never
        // stalls, while uncontended locks (no inner spin) pay nothing.
        let mut spins: u32 = 0;
        // Whether this acquire published a contended-lock marker while spinning
        // (see below). Uncontended acquires never do, so they can skip the
        // marker clear — and, crucially, the `current_cpu()` read it needs.
        let mut marked = false;
        let mut wait = Contention::NONE;
        while self.inner.now_serving.load(Ordering::Acquire) != ticket {
            wait.begin(self as *const Self as *const ());
            spin_loop();
            spins = spins.wrapping_add(1);
            if spins & 0xFF == 0 {
                let cpu = crate::percpu::current_cpu();
                if let Some(slot) = CONTENDED_IRQ_LOCK.get(cpu) {
                    slot.store(self as *const Self as *const () as usize, Ordering::Release);
                    marked = true;
                }
                run_lock_spin_hook();
                crate::panic_cpu::check_lost_lock(spins);
            }
        }
        // Only clear the per-CPU contended marker — and pay the `current_cpu()`
        // read it requires (RDTSCP on x86_64) — if this acquire actually set it
        // while spinning. The common uncontended acquire never spun, so it
        // publishes nothing and skips the read entirely. IRQs are masked for the
        // whole of `lock()`, so the CPU cannot change between marking and
        // clearing.
        if marked {
            let cpu = crate::percpu::current_cpu();
            if let Some(slot) = CONTENDED_IRQ_LOCK.get(cpu) {
                slot.store(0, Ordering::Release);
            }
        }
        wait.end();
        IrqSafeTicketSpinLockGuard {
            lock: &self.inner,
            saved,
            held: HeldLock::take(),
            _not_send: core::marker::PhantomData,
        }
    }

    /// Non-blocking acquire. Disables IRQs, attempts the lock exactly
    /// once; on failure restores the caller's IRQ state and returns
    /// `None` instead of spinning with interrupts masked. Like
    /// [`TicketSpinLock::try_lock`], this never jumps the queue: it fails
    /// when a waiter already holds a ticket, even if the lock itself is
    /// momentarily free.
    #[inline]
    #[track_caller]
    pub fn try_lock(&self) -> Option<IrqSafeTicketSpinLockGuard<'_, T>> {
        // SAFETY: same canonical local IRQ save+disable as `lock`.
        // SAFETY: Valid memory or trusted environment
        let saved = unsafe { irq_save_disable() };
        if self.inner.try_take_ticket() {
            lockdep::taken(&self.inner.map, 0, false);
            Some(IrqSafeTicketSpinLockGuard {
                lock: &self.inner,
                saved,
                held: HeldLock::take(),
                _not_send: core::marker::PhantomData,
            })
        } else {
            // SAFETY: pairs with the `irq_save_disable` above; we did not
            // take the lock, so restore the caller's IRQ state.
            // SAFETY: Valid memory or trusted environment
            unsafe { irq_restore(saved) };
            None
        }
    }
}

/// Guard for [`IrqSafeTicketSpinLock`]. Restores the caller's IRQ state on
/// drop and hands the lock to the next ticket holder.
///
/// **Intentionally `!Send`** — see [`IrqSafeSpinLockGuard`].
pub struct IrqSafeTicketSpinLockGuard<'a, T: ?Sized> {
    lock: &'a TicketSpinLock<T>,
    saved: IrqSavedState,
    held: HeldLock,
    /// `*const ()` is `!Send`; the marker propagates that to the
    /// guard so any future capturing the guard becomes `!Send`.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl<T: ?Sized> fmt::Debug for IrqSafeTicketSpinLockGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrqSafeTicketSpinLockGuard")
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized> Deref for IrqSafeTicketSpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: lock is held exclusively for the lifetime of the guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for IrqSafeTicketSpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock is held exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for IrqSafeTicketSpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.release_ticket();
        self.held.release();
        lockdep::release(&self.lock.map, self.saved.enabled());
        // SAFETY: pairs with the `irq_save_disable` from the matching lock
        // call; restoring the saved state is always sound.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            irq_restore(self.saved);
        }
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for IrqSafeTicketSpinLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrqSafeTicketSpinLock")
            .finish_non_exhaustive()
    }
}

// ──────────────────────────────────────────────────────────────────
// Once / OnceLock — one-shot initialisation.
// ──────────────────────────────────────────────────────────────────

const ONCE_EMPTY: u8 = 0;
const ONCE_RUNNING: u8 = 1;
const ONCE_DONE: u8 = 2;

/// One-shot "has run" gate. For value storage use `OnceLock<T>`.
pub struct Once {
    state: AtomicU8,
}

impl Once {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(ONCE_EMPTY),
        }
    }

    /// Run `init` exactly once, the first time any caller reaches this call.
    /// Other callers spin until initialisation finishes, so `init` must not
    /// sleep, and the timer does not take its caller off the CPU: a waiter
    /// that cannot be preempted would spin where `init` has to go on. Not for
    /// an interrupt handler, which may have interrupted the claimer: like
    /// Linux's `DO_ONCE_SLEEPABLE`, this leaves interrupts on for an `init`
    /// that takes long. [`Self::call_once_irqsafe`] keeps them off.
    pub fn call_once<F: FnOnce()>(&self, init: F) {
        if self.is_completed() {
            return;
        }
        // Before the claim, or the claimer could lose the CPU in between.
        let pin = PreemptPin::new();
        match self.state.compare_exchange(
            ONCE_EMPTY,
            ONCE_RUNNING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                init();
                self.state.store(ONCE_DONE, Ordering::Release);
            }
            Err(ONCE_DONE) => {}
            Err(_) => {
                // Only the claimer has to stay.
                drop(pin);
                while self.state.load(Ordering::Acquire) != ONCE_DONE {
                    // Drain shootdowns in case this wait runs masked (the
                    // caller may hold IRQs off) — same reasoning as the
                    // IrqSafeSpinLock busy-wait. Cheap when nothing is pending.
                    run_lock_spin_hook();
                    spin_loop();
                }
            }
        }
    }

    /// [`Self::call_once`] with interrupts off from the claim to the end of
    /// `init`, as Linux's `DO_ONCE` (`__do_once_start`): a handler that takes
    /// the CPU never finds the claimer that it interrupted, so handlers may
    /// call this too. `init` must be short.
    pub fn call_once_irqsafe<F: FnOnce()>(&self, init: F) {
        if !self.is_completed() {
            without_interrupts(|| self.call_once(init));
        }
    }

    #[inline]
    pub fn is_completed(&self) -> bool {
        self.state.load(Ordering::Acquire) == ONCE_DONE
    }
}

impl Default for Once {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Once {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Once")
            .field("completed", &self.is_completed())
            .finish()
    }
}

/// One-shot cell that stores a value after its first successful `set`.
pub struct OnceLock<T> {
    once: Once,
    data: UnsafeCell<core::mem::MaybeUninit<T>>,
}

// SAFETY: `OnceLock` publishes `T` only through `Release`/`Acquire` on
// `Once::state`; subsequent reads observe the initialised value.
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}
// SAFETY: `OnceLock` publishes `T` only after Release/Acquire on `Once::state`;
// `T: Send` makes moving the value to another task sound.
unsafe impl<T: Send> Send for OnceLock<T> {}

impl<T> OnceLock<T> {
    pub const fn new() -> Self {
        Self {
            once: Once::new(),
            data: UnsafeCell::new(core::mem::MaybeUninit::uninit()),
        }
    }

    /// Set the value; returns `Err(value)` if already initialised.
    ///
    /// The value is stored with interrupts off
    /// ([`Once::call_once_irqsafe`]), so an interrupt handler may use the
    /// cell too.
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut value = Some(value);
        self.once.call_once_irqsafe(|| {
            // SAFETY: we're inside the `call_once` winning branch, so this
            // is the sole writer; no reader can observe the cell until
            // `call_once` stores ONCE_DONE.
            // SAFETY: Valid memory or trusted environment
            unsafe {
                (*self.data.get()).write(value.take().unwrap());
            }
        });
        match value {
            Some(v) => Err(v),
            None => Ok(()),
        }
    }

    /// Return the value if initialised.
    pub fn get(&self) -> Option<&T> {
        if self.once.is_completed() {
            // SAFETY: `Once::is_completed` does an `Acquire` load; if true,
            // the writer's `Release` of `ONCE_DONE` happens-before this read,
            // so the `MaybeUninit` is initialised and stable.
            // SAFETY: Valid memory or trusted environment
            unsafe { Some((*self.data.get()).assume_init_ref()) }
        } else {
            None
        }
    }

    /// Get the value, initialising it with `init` if empty.
    pub fn get_or_init<F: FnOnce() -> T>(&self, init: F) -> &T {
        if !self.once.is_completed() {
            let _ = self.set(init());
        }
        // SAFETY: `set`/`call_once` guarantees initialisation completed.
        self.get().expect("OnceLock not initialised after set")
    }
}

impl<T> Default for OnceLock<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for OnceLock<T> {
    fn drop(&mut self) {
        if self.once.is_completed() {
            // SAFETY: value is initialised and we are the sole owner.
            unsafe {
                (*self.data.get()).assume_init_drop();
            }
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for OnceLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.get() {
            Some(v) => f.debug_tuple("OnceLock").field(v).finish(),
            None => f.debug_struct("OnceLock").field("state", &"empty").finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Host tests run under the std test harness; `std` is available here
    // even though this crate is `#![no_std]` (the threaded FIFO test
    // below needs it).
    extern crate std;

    #[test]
    fn replace_drops_the_old_value_unlocked() {
        static LOCK: IrqSafeSpinLock<Option<LocksOnDrop>> = IrqSafeSpinLock::new(None);
        struct LocksOnDrop;
        impl Drop for LocksOnDrop {
            fn drop(&mut self) {
                assert!(LOCK.try_lock().is_some(), "dropped with the lock held");
            }
        }
        assert!(LOCK.replace(Some(LocksOnDrop)).is_none());
        drop(LOCK.replace(None));
        assert!(LOCK.lock().is_none());
    }

    #[test]
    fn spinlock_basic() {
        let l = SpinLock::new(42u32);
        {
            let mut g = l.lock(IrqsEnabled);
            assert_eq!(*g, 42);
            *g = 7;
        }
        assert_eq!(*l.lock(IrqsEnabled), 7);
    }

    #[test]
    fn try_lock_returns_none_when_held() {
        let l = SpinLock::new(0u32);
        let _g = l.lock(IrqsEnabled);
        assert!(l.try_lock(IrqsEnabled).is_none());
    }

    #[test]
    fn irq_safe_spinlock_compiles_without_token() {
        let l = IrqSafeSpinLock::new(0u32);
        let mut g = l.lock();
        *g = 123;
        drop(g);
        assert_eq!(*l.lock(), 123);
    }

    #[test]
    fn ticket_spinlock_basic() {
        let l = TicketSpinLock::new(42u32);
        {
            let mut g = l.lock(IrqsEnabled);
            assert_eq!(*g, 42);
            *g = 7;
        }
        assert_eq!(*l.lock(IrqsEnabled), 7);
    }

    #[test]
    fn ticket_try_lock_returns_none_when_held() {
        let l = TicketSpinLock::new(0u32);
        let _g = l.lock(IrqsEnabled);
        assert!(l.try_lock(IrqsEnabled).is_none());
    }

    #[test]
    fn ticket_try_lock_does_not_jump_queue() {
        // Tickets are handed out in order and served in order: taking two
        // tickets then releasing them advances `now_serving` 0 -> 1 -> 2,
        // and a try-take only succeeds once no ticket is outstanding.
        let l = TicketSpinLock::new(0u32);
        assert_eq!((l.take_ticket(), l.take_ticket()), (0, 1));
        assert!(!l.try_take_ticket());
        l.release_ticket();
        assert!(!l.try_take_ticket()); // second ticket still outstanding
        l.release_ticket();
        assert!(l.try_take_ticket());
        l.release_ticket();
    }

    #[test]
    fn irq_safe_ticket_spinlock_basic() {
        let l = IrqSafeTicketSpinLock::new(0u32);
        {
            let mut g = l.lock();
            *g = 123;
        }
        assert_eq!(*l.lock(), 123);
        assert!(l.try_lock().is_some());
        let _g = l.lock();
        assert!(l.try_lock().is_none());
    }

    #[test]
    fn irq_safe_ticket_spinlock_fifo_under_contention() {
        // Deterministic FIFO check: the main thread holds the lock while N
        // waiter threads take tickets in a fixed order (enforced by
        // observing `next_ticket` before releasing the next waiter), then
        // releases it. A ticket lock must then grant the lock in exactly
        // that order; a ticket-free TAS lock grants it in arrival-race
        // order instead.
        use core::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::Arc;
        use std::thread;

        const N: usize = 8;
        let lock = Arc::new(IrqSafeTicketSpinLock::new(()));
        let go = Arc::new([const { AtomicBool::new(false) }; N]);
        let order = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new([const { AtomicUsize::new(usize::MAX) }; N]);

        // Hold the lock so every waiter blocks on its ticket.
        let holder = lock.lock();

        let mut handles = std::vec::Vec::new();
        for i in 0..N {
            let l = Arc::clone(&lock);
            let g = Arc::clone(&go);
            let o = Arc::clone(&order);
            let r = Arc::clone(&recorded);
            handles.push(thread::spawn(move || {
                while !g[i].load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                let _guard = l.lock();
                let slot = o.fetch_add(1, Ordering::SeqCst);
                r[slot].store(i, Ordering::Relaxed);
            }));
        }

        // Release waiters one at a time, waiting until each has taken its
        // ticket before releasing the next, so ticket order is exactly
        // 0..N. (This tests module is a child of the parent module, so
        // the private ticket counter is readable here.) The main thread
        // already holds ticket 0, so `next_ticket` starts at 1 and
        // waiter `i` takes ticket `i + 1`; the wait is `<=`, not `==`,
        // because an exact-equality wait can be skipped past if the
        // waiter takes its ticket between two loads.
        for i in 0..N {
            go[i].store(true, Ordering::Release);
            while lock.inner.next_ticket.load(Ordering::Acquire) <= i + 1 {
                std::hint::spin_loop();
            }
        }

        drop(holder);
        for h in handles {
            h.join().expect("waiter thread panicked");
        }
        for (slot, want) in recorded.iter().enumerate() {
            assert_eq!(
                want.load(Ordering::Relaxed),
                slot,
                "ticket lock granted out of order"
            );
        }
    }

    std::thread_local! {
        /// The lock word that [`probe_hook`] looks at, and what it saw.
        static PROBE: core::cell::Cell<Option<*const AtomicBool>> =
            const { core::cell::Cell::new(None) };
        static PINS: core::cell::RefCell<std::vec::Vec<(bool, bool)>> =
            const { core::cell::RefCell::new(std::vec::Vec::new()) };
    }

    /// A preemption hook that notes, for the thread that asked, whether the
    /// watched word was set each time preemption went off or on.
    fn probe_hook(disable: bool) {
        if let Some(word) = PROBE.get() {
            // SAFETY: the thread that set the probe holds the word for the
            // whole test, and clears the probe before it goes.
            let set = unsafe { &*word }.load(Ordering::Acquire);
            PINS.with_borrow_mut(|pins| pins.push((disable, set)));
        }
    }

    fn pins_of(word: &AtomicBool, f: impl FnOnce()) -> std::vec::Vec<(bool, bool)> {
        set_plain_lock_preempt_hook(probe_hook);
        PINS.take();
        PROBE.set(Some(core::ptr::from_ref(word)));
        f();
        PROBE.set(None);
        PINS.take()
    }

    #[test]
    fn a_plain_lock_is_never_held_unpinned() {
        let lock = SpinLock::new(());
        // Off before the lock is won, on again after it is free.
        let pins = pins_of(&lock.locked, || drop(lock.lock(IrqsEnabled)));
        assert_eq!(pins, [(true, false), (false, false)]);
        let pins = pins_of(&lock.locked, || drop(lock.try_lock(IrqsEnabled)));
        assert_eq!(pins, [(true, false), (false, false)]);
        // A try that fails leaves no pin behind.
        let held = lock.lock(IrqsEnabled);
        let pins = pins_of(&lock.locked, || {
            assert!(lock.try_lock(IrqsEnabled).is_none());
        });
        assert_eq!(pins, [(true, true), (false, true)]);
        drop(held);
    }

    #[test]
    fn a_ticket_lock_is_pinned_while_it_waits_and_holds() {
        let lock = TicketSpinLock::new(());
        let word = AtomicBool::new(false);
        let pins = pins_of(&word, || {
            let guard = lock.lock(IrqsEnabled);
            word.store(true, Ordering::Release);
            assert!(lock.try_lock(IrqsEnabled).is_none());
            word.store(false, Ordering::Release);
            drop(guard);
        });
        assert_eq!(
            pins,
            [(true, false), (true, true), (false, true), (false, false)]
        );
    }

    #[test]
    fn a_once_claimer_is_pinned_until_it_is_done() {
        let once = Once::new();
        let running = AtomicBool::new(false);
        let pins = pins_of(&running, || {
            once.call_once(|| running.store(true, Ordering::Release));
            // Done: no claim, no pin.
            once.call_once(|| unreachable!());
        });
        assert_eq!(pins, [(true, false), (false, true)]);
    }

    #[test]
    fn once_runs_exactly_once() {
        use core::sync::atomic::AtomicUsize;
        let o = Once::new();
        let n = AtomicUsize::new(0);
        for _ in 0..5 {
            o.call_once(|| {
                n.fetch_add(1, Ordering::Relaxed);
            });
        }
        assert_eq!(n.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn once_lock_set_then_get() {
        let c: OnceLock<u32> = OnceLock::new();
        assert!(c.get().is_none());
        c.set(99).unwrap();
        assert_eq!(c.get(), Some(&99));
        assert!(c.set(1).is_err());
    }

    #[test]
    fn once_lock_get_or_init() {
        let c: OnceLock<u32> = OnceLock::new();
        assert_eq!(*c.get_or_init(|| 3), 3);
        assert_eq!(*c.get_or_init(|| 4), 3); // init not rerun
    }

    /// Regression: a CPU that waits masked for a lock without a mask of its own
    /// never answered a TLB flush, and the holder that sent it waited for good.
    #[test]
    fn a_waiter_for_a_plain_lock_answers_other_cpus() {
        std::thread_local!(static WAITER: core::cell::Cell<bool> =
            const { core::cell::Cell::new(false) });
        static ANSWERS: AtomicUsize = AtomicUsize::new(0);
        fn answer() {
            if WAITER.get() {
                ANSWERS.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn answered_while_waiting(wait: impl FnOnce() + Send, release: impl FnOnce()) -> bool {
            let before = ANSWERS.load(Ordering::Relaxed);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    WAITER.set(true);
                    wait();
                });
                let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while ANSWERS.load(Ordering::Relaxed) == before && std::time::Instant::now() < end {
                    std::thread::yield_now();
                }
                let answered = ANSWERS.load(Ordering::Relaxed) != before;
                release();
                answered
            })
        }
        let previous = __test_swap_lock_spin_hook(Some(answer));
        let plain = SpinLock::new(());
        let guard = plain.lock(IrqsEnabled);
        let spin = answered_while_waiting(|| drop(plain.lock(IrqsEnabled)), || drop(guard));
        let queued = TicketSpinLock::new(());
        let guard = queued.lock(IrqsEnabled);
        let ticket = answered_while_waiting(|| drop(queued.lock(IrqsEnabled)), || drop(guard));
        __test_swap_lock_spin_hook(previous);
        assert!(spin && ticket, "spin {spin}, ticket {ticket}");
    }

    /// Regression: the elements were moved in a second hold of the lock, so
    /// another CPU found the registry empty in between.
    #[test]
    fn a_tcb_registry_is_never_empty_while_it_grows() {
        use crate::tcb_arena::TcbVec;
        use std::sync::atomic::{AtomicBool, Ordering};
        let lock = IrqSafeSpinLock::new(TcbVec::<u32>::new());
        lock.lock().extend([1, 2, 3]);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..12 {
                    // Twice what it has, so that every round moves it.
                    let more = lock.lock().capacity() * 2;
                    super::tcb_vec_reserve_outside_lock(&lock, more);
                }
                done.store(true, Ordering::Release);
            });
            while !done.load(Ordering::Acquire) {
                assert_eq!(lock.lock().as_slice(), [1, 2, 3]);
            }
        });
        assert_eq!(lock.lock().as_slice(), [1, 2, 3]);
        assert!(lock.lock().capacity() >= 4096);
    }
}
