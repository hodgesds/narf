// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![allow(
    clippy::partialeq_to_none,
    clippy::redundant_guards,
    clippy::nonminimal_bool
)]
//! Subsystem smokes for `narf-lib`.
//!
//! Migrated from `narf-verification` so the primitives validate
//! themselves rather than relying on the mega-harness. Tests register
//! via `narf_kernel_test::kernel_test_in!("lib", _)` so the runner
//! groups output under the lib subsystem.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_typed_id_sanity() -> TestResult {
    use crate::id::{CpuId, DomainId, TaskId};
    if CpuId::new(7).raw() != 7 {
        return TestResult::Fail("CpuId::raw mismatch");
    }
    if DomainId::FRAME.raw() != 0 {
        return TestResult::Fail("FRAME != 0");
    }
    if DomainId::SCRATCH.raw() != 15 {
        return TestResult::Fail("SCRATCH != 15");
    }
    if TaskId::new(0xDEAD).raw() != 0xDEAD {
        return TestResult::Fail("TaskId::raw mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_typed_id_sanity);

fn smoke_spin_lock_cycle() -> TestResult {
    use crate::sync::{IrqsEnabled, SpinLock};
    let l = SpinLock::new(0u32);
    {
        let mut g = l.lock(IrqsEnabled);
        *g = 42;
    }
    if *l.lock(IrqsEnabled) == 42 {
        TestResult::Pass
    } else {
        TestResult::Fail("SpinLock round-trip lost its value")
    }
}
kernel_test_in!("lib", smoke_spin_lock_cycle);

fn smoke_bitmap_first_set() -> TestResult {
    use crate::bitmap::Bitmap;
    let mut b: Bitmap<128> = Bitmap::new();
    b.set(5);
    b.set(70);
    match (b.first_set(), b.count_ones()) {
        (Some(5), 2) => TestResult::Pass,
        _ => TestResult::Fail("Bitmap first_set/count_ones wrong"),
    }
}
kernel_test_in!("lib", smoke_bitmap_first_set);

fn smoke_box_roundtrip() -> TestResult {
    extern crate alloc;
    use alloc::boxed::Box;
    let b: Box<[u32; 4]> = Box::new([1, 2, 3, 4]);
    let sum: u32 = b.iter().sum();
    if sum == 10 {
        TestResult::Pass
    } else {
        TestResult::Fail("Box<[u32;4]> sum wrong")
    }
}
kernel_test_in!("lib", smoke_box_roundtrip);

fn smoke_lib_current_domain_hook() -> TestResult {
    // narf-arch provides `narf_arch_current_domain` as the weak hook
    // `narf-lib` calls. Stage-3 default: 0 == DomainId::FRAME. Any
    // drift here breaks every assert_in_domain / assert_tcb caller.
    use crate::assert::current_domain;
    use crate::id::DomainId;

    if current_domain() != DomainId::FRAME {
        return TestResult::Fail("arch hook returned non-FRAME domain at boot");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_lib_current_domain_hook);

fn smoke_lib_assert_in_domain_passes_on_frame() -> TestResult {
    // The always-on assert variant must not panic when the expected
    // domain matches. Stage-3 default has every task running in FRAME.
    use crate::id::DomainId;
    crate::assert_in_domain!(DomainId::FRAME);
    crate::assert_tcb!();
    TestResult::Pass
}
kernel_test_in!("lib", smoke_lib_assert_in_domain_passes_on_frame);

#[allow(clippy::eq_op)] // bug_on! re-evaluates the (deliberately-false) condition
fn smoke_lib_bug_on_false_is_silent() -> TestResult {
    // bug_on! is a panic-path macro; a false condition must NOT panic.
    // Also implicitly tests the format-args path compiles.
    crate::bug_on!(false, "should not fire");
    crate::bug_on!(1 + 1 != 2, "arithmetic drift: {}", 42);
    TestResult::Pass
}
kernel_test_in!("lib", smoke_lib_bug_on_false_is_silent);

// ── relocated from verification (subsystem 'lib') ──

// ── async Mutex ───────────────────────────────────────────────────

extern crate alloc;

fn smoke_async_mutex_try_lock_round_trip() -> TestResult {
    use crate::mutex::Mutex;
    let m: Mutex<u32> = Mutex::new(7);
    let g = match m.try_lock() {
        Some(g) => g,
        None => return TestResult::Fail("try_lock on free mutex returned None"),
    };
    if *g != 7 {
        return TestResult::Fail("guard read wrong value");
    }
    if m.try_lock().is_some() {
        return TestResult::Fail("try_lock while held should return None");
    }
    drop(g);
    if m.try_lock().is_none() {
        return TestResult::Fail("try_lock after release should succeed");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_async_mutex_try_lock_round_trip);

fn smoke_async_mutex_release_wakes_waiter() -> TestResult {
    use crate::mutex::Mutex;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    struct CountingWaker {
        n: AtomicUsize,
    }
    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
    }

    let m: Mutex<u32> = Mutex::new(0);
    let holder = m.try_lock().unwrap();

    let cw = Arc::new(CountingWaker {
        n: AtomicUsize::new(0),
    });
    let waker: Waker = cw.clone().into();
    let mut cx = Context::from_waker(&waker);

    let mut f = m.lock();
    if !matches!(Pin::new(&mut f).poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("poll on contended lock should be Pending");
    }
    if cw.n.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("no wake expected before release");
    }

    drop(holder);
    if cw.n.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("release must wake exactly one waiter");
    }
    if !matches!(Pin::new(&mut f).poll(&mut cx), Poll::Ready(_)) {
        return TestResult::Fail("woken waiter should grab lock");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_async_mutex_release_wakes_waiter);

fn smoke_async_mutex_fifo_order() -> TestResult {
    use crate::mutex::Mutex;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    struct CW {
        n: AtomicUsize,
    }
    impl Wake for CW {
        fn wake(self: Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mk = || {
        let cw = Arc::new(CW {
            n: AtomicUsize::new(0),
        });
        let w: Waker = cw.clone().into();
        (w, cw)
    };

    let m: Mutex<u32> = Mutex::new(0);
    let holder = m.try_lock().unwrap();
    let (w1, cw1) = mk();
    let (w2, cw2) = mk();
    let mut cx1 = Context::from_waker(&w1);
    let mut cx2 = Context::from_waker(&w2);
    let mut f1 = m.lock();
    let mut f2 = m.lock();
    let _ = Pin::new(&mut f1).poll(&mut cx1);
    let _ = Pin::new(&mut f2).poll(&mut cx2);

    drop(holder);
    if cw1.n.load(Ordering::Relaxed) != 1 || cw2.n.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("first release should wake only first waiter (FIFO)");
    }
    let g1 = match Pin::new(&mut f1).poll(&mut cx1) {
        Poll::Ready(g) => g,
        Poll::Pending => return TestResult::Fail("woken first waiter should be Ready"),
    };
    drop(g1);
    if cw2.n.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("second release should wake second waiter");
    }
    let _g2 = match Pin::new(&mut f2).poll(&mut cx2) {
        Poll::Ready(g) => g,
        Poll::Pending => return TestResult::Fail("second waiter should grab lock"),
    };
    TestResult::Pass
}
kernel_test_in!("lib", smoke_async_mutex_fifo_order);

fn smoke_async_mutex_dropped_waiter_chains() -> TestResult {
    // Release wakes A; A is dropped before re-polling. The Drop impl
    // must hand the lock down the chain so B isn't stranded.
    use crate::mutex::Mutex;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    struct CW {
        n: AtomicUsize,
    }
    impl Wake for CW {
        fn wake(self: Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.n.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mk = || {
        let cw = Arc::new(CW {
            n: AtomicUsize::new(0),
        });
        let w: Waker = cw.clone().into();
        (w, cw)
    };

    let m: Mutex<u32> = Mutex::new(0);
    let holder = m.try_lock().unwrap();
    let (wa, cwa) = mk();
    let (wb, cwb) = mk();
    let mut cxa = Context::from_waker(&wa);
    let mut cxb = Context::from_waker(&wb);
    let mut fa = m.lock();
    let mut fb = m.lock();
    let _ = Pin::new(&mut fa).poll(&mut cxa);
    let _ = Pin::new(&mut fb).poll(&mut cxb);

    drop(holder);
    if cwa.n.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("A should be woken first");
    }
    drop(fa);
    if cwb.n.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("dropping woken-uncompleted waiter must wake next in chain");
    }
    if !matches!(Pin::new(&mut fb).poll(&mut cxb), Poll::Ready(_)) {
        return TestResult::Fail("B should be Ready after chained wake");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_async_mutex_dropped_waiter_chains);

fn smoke_percpu_storage_isolation() -> TestResult {
    // PerCpu<T: Copy> — verify the BSP cell is reachable + iter()
    // yields MAX_CPUS entries. Mutation requires T's interior
    // mutability (e.g. T = AtomicU32 once PerCpu drops the Copy
    // bound, or T = u32 wrapped in a UnsafeCell-bearing newtype);
    // for this smoke the structural surface is what matters.
    use crate::percpu::PerCpu;
    static SEED: PerCpu<u32> = PerCpu::new(0x4242);
    let v = *SEED.this_cpu();
    if v != 0x4242 {
        return TestResult::Fail("PerCpu init didn't propagate to BSP cell");
    }
    let n = SEED.iter().count();
    if n != crate::percpu::MAX_CPUS {
        return TestResult::Fail("PerCpu iter() count mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_percpu_storage_isolation);

fn smoke_zeroed_box_starts_as_zeroes() -> TestResult {
    use crate::zeroed::zeroed_box;
    #[repr(align(64))]
    struct Table([u32; 3000]);
    // The first block goes back filled, so that a heap which reuses it
    // without zeroing it shows up in the second.
    // SAFETY: zero bytes are a valid array of integers.
    let mut first = unsafe { zeroed_box::<Table>() };
    first.0.fill(u32::MAX);
    core::hint::black_box(&mut first);
    drop(first);
    // SAFETY: as above.
    let second = core::hint::black_box(unsafe { zeroed_box::<Table>() });
    if core::ptr::from_ref(&*second).addr() % 64 != 0 {
        return TestResult::Fail("zeroed_box ignored the alignment");
    }
    if second.0.iter().any(|&w| w != 0) {
        return TestResult::Fail("zeroed_box returned memory that is not zero");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_zeroed_box_starts_as_zeroes);

// ── deep narf-lib coverage ────────────────────────────────────────
//
// Closes invariants the existing 12 smokes only touched at the
// headline: Bitmap full API surface, sync::Once / OnceLock, context
// in_irq nesting, IrqSafeSpinLock release path + try_lock.

fn smoke_bitmap_new_empty_state() -> TestResult {
    use crate::bitmap::Bitmap;
    let b: Bitmap<128> = Bitmap::new();
    if b.count_ones() != 0 {
        return TestResult::Fail("fresh bitmap reported non-zero count");
    }
    if b.first_set().is_some() {
        return TestResult::Fail("empty bitmap reported a set bit");
    }
    if b.first_clear() != Some(0) {
        return TestResult::Fail("empty bitmap first_clear != 0");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_bitmap_new_empty_state);

fn smoke_bitmap_set_clear_toggle() -> TestResult {
    use crate::bitmap::Bitmap;
    let mut b: Bitmap<128> = Bitmap::new();
    b.set(0);
    b.set(64);
    b.set(127);
    if !b.get(0) || !b.get(64) || !b.get(127) {
        return TestResult::Fail("set bits not retrievable");
    }
    if b.get(1) || b.get(63) {
        return TestResult::Fail("unset bits read true");
    }
    if b.count_ones() != 3 {
        return TestResult::Fail("count_ones didn't match");
    }
    b.clear(0);
    if b.get(0) {
        return TestResult::Fail("clear didn't clear bit");
    }
    if b.count_ones() != 2 {
        return TestResult::Fail("count_ones didn't decrement on clear");
    }
    if !b.toggle(64) {
        return TestResult::Fail("toggle of a set bit didn't return true");
    }
    if b.get(64) {
        return TestResult::Fail("toggle didn't flip set bit");
    }
    if b.toggle(64) {
        return TestResult::Fail("toggle of newly-cleared bit didn't return false");
    }
    if !b.get(64) {
        return TestResult::Fail("toggle didn't flip cleared bit back on");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_bitmap_set_clear_toggle);

fn smoke_bitmap_iter_set_yields_in_order() -> TestResult {
    use crate::bitmap::Bitmap;
    let mut b: Bitmap<128> = Bitmap::new();
    b.set(3);
    b.set(5);
    b.set(64);
    b.set(127);
    let mut iter = b.iter_set();
    if iter.next() != Some(3) {
        return TestResult::Fail("iter_set order wrong at 3");
    }
    if iter.next() != Some(5) {
        return TestResult::Fail("iter_set order wrong at 5");
    }
    if iter.next() != Some(64) {
        return TestResult::Fail("iter_set order wrong at 64");
    }
    if iter.next() != Some(127) {
        return TestResult::Fail("iter_set order wrong at 127");
    }
    if iter.next() != None {
        return TestResult::Fail("iter_set yielded extra items");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_bitmap_iter_set_yields_in_order);

fn smoke_bitmap_new_full_masks_trailing_bits() -> TestResult {
    use crate::bitmap::Bitmap;
    let b: Bitmap<3> = Bitmap::new_full();
    if !b.get(0) || !b.get(1) || !b.get(2) {
        return TestResult::Fail("new_full didn't set in-range bits");
    }
    if b.get(3) {
        return TestResult::Fail("new_full leaked into out-of-range bit");
    }
    if b.count_ones() != 3 {
        return TestResult::Fail("new_full count_ones wrong");
    }
    if b.first_clear().is_some() {
        return TestResult::Fail("full bitmap reported a clear bit");
    }
    if b.first_set() != Some(0) {
        return TestResult::Fail("first_set on full bitmap != 0");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_bitmap_new_full_masks_trailing_bits);

fn smoke_bitmap_first_clear_finds_gap_in_full_word() -> TestResult {
    use crate::bitmap::Bitmap;
    let mut b: Bitmap<64> = Bitmap::new_full();
    b.clear(13);
    if b.first_clear() != Some(13) {
        return TestResult::Fail("first_clear didn't find the explicit gap");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_bitmap_first_clear_finds_gap_in_full_word);

fn smoke_sync_once_runs_exactly_once() -> TestResult {
    use crate::sync::Once;
    use core::sync::atomic::{AtomicUsize, Ordering};
    let o = Once::new();
    let n = AtomicUsize::new(0);
    if o.is_completed() {
        return TestResult::Fail("fresh Once reports completed");
    }
    for _ in 0..5 {
        o.call_once(|| {
            n.fetch_add(1, Ordering::Relaxed);
        });
    }
    if n.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("Once ran more than once");
    }
    if !o.is_completed() {
        return TestResult::Fail("Once::is_completed false after call_once");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_sync_once_runs_exactly_once);

fn smoke_sync_once_lock_set_get_double_set() -> TestResult {
    use crate::sync::OnceLock;
    let cell: OnceLock<u32> = OnceLock::new();
    if cell.get().is_some() {
        return TestResult::Fail("fresh OnceLock has value");
    }
    if cell.set(42).is_err() {
        return TestResult::Fail("first set returned Err");
    }
    if cell.get() != Some(&42) {
        return TestResult::Fail("get after set returned wrong value");
    }
    match cell.set(99) {
        Ok(()) => return TestResult::Fail("second set succeeded"),
        Err(v) if v == 99 => {}
        Err(_) => return TestResult::Fail("second set returned wrong rejected value"),
    }
    if cell.get() != Some(&42) {
        return TestResult::Fail("double-set mutated stored value");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_sync_once_lock_set_get_double_set);

fn smoke_sync_once_lock_get_or_init() -> TestResult {
    use crate::sync::OnceLock;
    use core::sync::atomic::{AtomicU32, Ordering};
    static INITS: AtomicU32 = AtomicU32::new(0);
    INITS.store(0, Ordering::Relaxed);
    let cell: OnceLock<u32> = OnceLock::new();
    let v1 = *cell.get_or_init(|| {
        INITS.fetch_add(1, Ordering::Relaxed);
        7
    });
    let v2 = *cell.get_or_init(|| {
        INITS.fetch_add(1, Ordering::Relaxed);
        9
    });
    if v1 != 7 || v2 != 7 {
        return TestResult::Fail("get_or_init returned stale value");
    }
    if INITS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("init closure ran more than once");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_sync_once_lock_get_or_init);

fn smoke_context_enter_exit_irq_round_trip() -> TestResult {
    if crate::context::in_irq() {
        return TestResult::Fail("entered test in_irq state");
    }
    crate::context::enter_irq();
    if !crate::context::in_irq() {
        return TestResult::Fail("enter_irq didn't flip in_irq true");
    }
    crate::context::exit_irq();
    if crate::context::in_irq() {
        return TestResult::Fail("exit_irq didn't flip in_irq false");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_context_enter_exit_irq_round_trip);

fn smoke_context_enter_irq_nests() -> TestResult {
    // Two enter_irq + two exit_irq must leave in_irq false. Models
    // nested IRQ handlers (higher-priority arriving during a
    // lower-priority handler).
    if crate::context::in_irq() {
        return TestResult::Fail("entered test in_irq state");
    }
    crate::context::enter_irq();
    crate::context::enter_irq();
    if !crate::context::in_irq() {
        return TestResult::Fail("nested enter didn't keep in_irq true");
    }
    crate::context::exit_irq();
    if !crate::context::in_irq() {
        return TestResult::Fail("inner exit prematurely cleared in_irq");
    }
    crate::context::exit_irq();
    if crate::context::in_irq() {
        return TestResult::Fail("outer exit didn't clear in_irq");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_context_enter_irq_nests);

fn smoke_context_might_sleep_gate_sees_atomic() -> TestResult {
    use crate::context::{atomic_reason, enter_irq, exit_irq, may_sleep, AtomicReason};
    use crate::sync::IrqSafeSpinLock;
    if !may_sleep() {
        return TestResult::Fail("test entry may not sleep");
    }
    enter_irq();
    let in_irq = atomic_reason();
    exit_irq();
    if in_irq != Some(AtomicReason::InIrq) || !may_sleep() {
        return TestResult::Fail("in_irq not reported as atomic");
    }
    // Where locks are counted (both kernel architectures), holding
    // one is atomic even though this test may run with IRQs masked
    // either way -- the distinction the count exists to make.
    let lock = IrqSafeSpinLock::new(());
    let _guard = lock.lock();
    if crate::sync::irq_safe_locks_held().is_some()
        && !matches!(atomic_reason(), Some(AtomicReason::SpinlocksHeld(_)))
    {
        return TestResult::Fail("held IRQ-safe lock not reported as atomic");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_context_might_sleep_gate_sees_atomic);

fn smoke_irq_safe_spin_lock_release_path() -> TestResult {
    // Acquire, mutate, drop, re-acquire and observe. Confirms the
    // lock actually releases (a forgotten release would deadlock).
    use crate::sync::IrqSafeSpinLock;
    let lock = IrqSafeSpinLock::new(0u32);
    {
        let mut g = lock.lock();
        *g = 7;
    }
    if *lock.lock() != 7 {
        return TestResult::Fail("re-acquire didn't see mutation");
    }
    // Second re-acquire is the deadlock-canary path.
    {
        let g = lock.lock();
        if *g != 7 {
            return TestResult::Fail("second re-acquire saw wrong value");
        }
    }
    if *lock.lock() != 7 {
        return TestResult::Fail("post-multiple-acquire reads wrong value");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_irq_safe_spin_lock_release_path);

fn smoke_spin_lock_try_lock_blocked_while_held() -> TestResult {
    // SpinLock (irq-token variant) does have try_lock — exercise it.
    use crate::sync::{IrqsEnabled, SpinLock};
    let lock = SpinLock::new(0u32);
    let g = lock.lock(IrqsEnabled);
    if lock.try_lock(IrqsEnabled).is_some() {
        return TestResult::Fail("try_lock succeeded while lock held");
    }
    drop(g);
    if lock.try_lock(IrqsEnabled).is_none() {
        return TestResult::Fail("try_lock failed after release");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_spin_lock_try_lock_blocked_while_held);

// ── deep id coverage ──────────────────────────────────────────────

fn smoke_id_typed_ids_are_transparent() -> TestResult {
    use crate::id::{CpuId, DomainId, IrqId, NodeId, TaskId};
    use core::mem::size_of;
    if size_of::<CpuId>() != 2 {
        return TestResult::Fail("CpuId size != u16");
    }
    if size_of::<DomainId>() != 1 {
        return TestResult::Fail("DomainId size != u8");
    }
    if size_of::<TaskId>() != 4 {
        return TestResult::Fail("TaskId size != u32");
    }
    if size_of::<NodeId>() != 2 {
        return TestResult::Fail("NodeId size != u16");
    }
    if size_of::<IrqId>() != 4 {
        return TestResult::Fail("IrqId size != u32");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_id_typed_ids_are_transparent);

fn smoke_id_typed_id_new_raw_round_trip() -> TestResult {
    use crate::id::{CpuId, IrqId, TaskId};
    let c = CpuId::new(7);
    if c.raw() != 7 {
        return TestResult::Fail("CpuId round-trip");
    }
    let t = TaskId::new(0xCAFE_BEEF);
    if t.raw() != 0xCAFE_BEEF {
        return TestResult::Fail("TaskId round-trip");
    }
    let i = IrqId::new(u32::MAX);
    if i.raw() != u32::MAX {
        return TestResult::Fail("IrqId round-trip at MAX");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_id_typed_id_new_raw_round_trip);

fn smoke_id_domain_constants_match_security_model() -> TestResult {
    // Pin the security-model §4.1 table. Drift here is a domain
    // assignment break.
    use crate::id::DomainId;
    let pins: &[(DomainId, u8, &str)] = &[
        (DomainId::FRAME, 0, "FRAME"),
        (DomainId::CAPS, 1, "CAPS"),
        (DomainId::MEMORY_MGR, 2, "MEMORY_MGR"),
        (DomainId::SCHED, 3, "SCHED"),
        (DomainId::HOST, 4, "HOST"),
        (DomainId::TRACER, 5, "TRACER"),
        (DomainId::KEYS, 6, "KEYS"),
        (DomainId::ACPI, 7, "ACPI"),
        (DomainId::USERSPACE_K, 8, "USERSPACE_K"),
        (DomainId::DRIVER_0, 9, "DRIVER_0"),
        (DomainId::DRIVER_1, 10, "DRIVER_1"),
        (DomainId::DRIVER_2, 11, "DRIVER_2"),
        (DomainId::DRIVER_3, 12, "DRIVER_3"),
        (DomainId::DRIVER_4, 13, "DRIVER_4"),
        (DomainId::BPF, 14, "BPF"),
        (DomainId::SCRATCH, 15, "SCRATCH"),
    ];
    for &(d, raw, _name) in pins {
        if d.raw() != raw {
            return TestResult::Fail("a DomainId constant drifted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_id_domain_constants_match_security_model);

fn smoke_id_typed_ids_ordering() -> TestResult {
    // Derived PartialOrd / Ord follow the underlying numeric order.
    use crate::id::TaskId;
    if !(TaskId::new(1) < TaskId::new(2)) {
        return TestResult::Fail("TaskId 1 < 2 broken");
    }
    if TaskId::new(5) <= TaskId::new(4) {
        return TestResult::Fail("TaskId 5 <= 4 should be false");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_id_typed_ids_ordering);

// ── hybrid-CPU topology (Intel Alder Lake+) ───────────────────────

fn smoke_percpu_cpu_type_round_trip() -> TestResult {
    // Set / read each CpuType variant for a couple of slots and
    // confirm the encoding round-trips through the AtomicU8 store.
    use crate::percpu::{cpu_type, set_cpu_type, CpuType};
    crate::percpu::__cpu_type_reset_for_test();

    if cpu_type(0) != CpuType::Unknown {
        return TestResult::Fail("fresh registry didn't read Unknown");
    }

    set_cpu_type(0, CpuType::Core);
    set_cpu_type(1, CpuType::Atom);

    if cpu_type(0) != CpuType::Core {
        return TestResult::Fail("Core slot didn't read back");
    }
    if cpu_type(1) != CpuType::Atom {
        return TestResult::Fail("Atom slot didn't read back");
    }
    // Out-of-range id is safe + returns Unknown.
    if cpu_type(u32::MAX) != CpuType::Unknown {
        return TestResult::Fail("out-of-range id should be Unknown");
    }
    // Clean up so other tests start from a known state.
    crate::percpu::__cpu_type_reset_for_test();
    TestResult::Pass
}
kernel_test_in!("lib", smoke_percpu_cpu_type_round_trip);

fn smoke_percpu_cpu_type_from_raw() -> TestResult {
    // Pin the raw byte → CpuType mapping against Linux's
    // X86_CPU_TYPE_INTEL_{ATOM,CORE} defines. Drift here would
    // silently mis-classify P-cores as Unknown on real silicon.
    use crate::percpu::CpuType;
    if CpuType::from_raw(0x20) != CpuType::Atom {
        return TestResult::Fail("0x20 should decode to Atom");
    }
    if CpuType::from_raw(0x40) != CpuType::Core {
        return TestResult::Fail("0x40 should decode to Core");
    }
    if CpuType::from_raw(0x00) != CpuType::Unknown {
        return TestResult::Fail("0x00 should decode to Unknown");
    }
    if CpuType::from_raw(0xFF) != CpuType::Unknown {
        return TestResult::Fail("unknown byte should decode to Unknown");
    }
    if !CpuType::Core.is_p_core() || CpuType::Atom.is_p_core() {
        return TestResult::Fail("is_p_core predicate wrong");
    }
    if !CpuType::Atom.is_e_core() || CpuType::Core.is_e_core() {
        return TestResult::Fail("is_e_core predicate wrong");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_percpu_cpu_type_from_raw);

fn smoke_errno_linux_abi_values() -> TestResult {
    use crate::errno::{self, wire};

    // Base errnos (1..34) match <asm-generic/errno-base.h>
    if errno::EPERM != 1 || errno::ENOENT != 2 || errno::ESRCH != 3 || errno::EINTR != 4 {
        return TestResult::Fail("errno base 1..4 mismatch");
    }
    if errno::EIO != 5 || errno::ENXIO != 6 || errno::E2BIG != 7 || errno::ENOEXEC != 8 {
        return TestResult::Fail("errno base 5..8 mismatch");
    }
    if errno::EBADF != 9 || errno::ECHILD != 10 || errno::EAGAIN != 11 || errno::ENOMEM != 12 {
        return TestResult::Fail("errno base 9..12 mismatch");
    }
    if errno::EACCES != 13 || errno::EFAULT != 14 || errno::EINVAL != 22 || errno::ENOTTY != 25 {
        return TestResult::Fail("errno base 13..25 mismatch");
    }
    if errno::ERANGE != 34 || errno::EDEADLK != 35 || errno::ENOSYS != 38 {
        return TestResult::Fail("errno 34..38 mismatch");
    }

    // Aliases match Linux defines
    if errno::EWOULDBLOCK != errno::EAGAIN {
        return TestResult::Fail("EWOULDBLOCK != EAGAIN");
    }
    if errno::EDEADLOCK != errno::EDEADLK {
        return TestResult::Fail("EDEADLOCK != EDEADLK");
    }
    if errno::EFSBADCRC != errno::EBADMSG {
        return TestResult::Fail("EFSBADCRC != EBADMSG");
    }
    if errno::EFSCORRUPTED != errno::EUCLEAN {
        return TestResult::Fail("EFSCORRUPTED != EUCLEAN");
    }
    if errno::ENOTSUP != errno::EOPNOTSUPP || errno::ENOTSUP != 95 {
        return TestResult::Fail("ENOTSUP != EOPNOTSUPP (95)");
    }

    // High boundary errno
    if errno::EHWPOISON != 133 {
        return TestResult::Fail("EHWPOISON != 133");
    }

    // Kernel-internal errnos match <linux/errno.h>
    if errno::ERESTARTSYS != 512 || errno::ENOIOCTLCMD != 515 || errno::ENOGRACE != 531 {
        return TestResult::Fail("kernel-internal errno mismatch");
    }

    // Wire negations
    if wire::ENOENT != -2 || wire::EBADF != -9 || wire::EINVAL != -22 {
        return TestResult::Fail("wire errno negation mismatch");
    }
    if errno::to_wire(errno::EINVAL) != -22 {
        return TestResult::Fail("to_wire(EINVAL) != -22");
    }

    TestResult::Pass
}
kernel_test_in!("lib", smoke_errno_linux_abi_values);

fn smoke_deferred_wake_presence_survives_reentrant_enqueue() -> TestResult {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Waker;
    struct Again(AtomicUsize);
    impl Wake for Again {
        fn wake(self: Arc<Self>) {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                let _ = crate::deferred_wake::try_push_one(Waker::from(self));
            }
        }
    }
    let state = Arc::new(Again(AtomicUsize::new(0)));
    let waker = Waker::from(state.clone());
    let valid = crate::sync::without_interrupts(|| {
        crate::deferred_wake::drain_and_wake();
        let empty = !crate::deferred_wake::has_pending_local();
        crate::deferred_wake::push_pending_iter([waker]);
        let published = crate::deferred_wake::has_pending_local();
        let first = crate::deferred_wake::drain_and_wake();
        let requeued = crate::deferred_wake::has_pending_local();
        let second = crate::deferred_wake::drain_and_wake();
        empty
            && published
            && first == 1
            && requeued
            && second == 1
            && !crate::deferred_wake::has_pending_local()
    });
    if valid && state.0.load(Ordering::Relaxed) == 2 {
        TestResult::Pass
    } else {
        TestResult::Fail("deferred-wake presence lost a callback's reentrant enqueue")
    }
}
kernel_test_in!(
    "lib/deferred_wake",
    smoke_deferred_wake_presence_survives_reentrant_enqueue
);

/// An async `Mutex` waiter is an uninterruptible kernel wait (Linux
/// `__mutex_lock_common` sleeps in TASK_UNINTERRUPTIBLE): it is recorded
/// for the hung-task detector from its first `Pending`, naming the lock,
/// the `lock()` call site and its waiter id, and leaves the record when it
/// takes the lock or is dropped. An uncontended lock records nothing.
fn smoke_lib_mutex_waiter_recorded_for_hung_task() -> TestResult {
    use crate::hung_task::{for_each_blocked, MUTEX};
    use crate::mutex::Mutex;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};

    struct Nop;
    impl Wake for Nop {
        fn wake(self: Arc<Self>) {}
    }
    let waker: Waker = Arc::new(Nop).into();
    let mut cx = Context::from_waker(&waker);
    let m: Mutex<u32> = Mutex::new(0);
    let addr = core::ptr::from_ref(&m) as usize;
    let records = || {
        let mut out = alloc::vec::Vec::new();
        for_each_blocked(|w| {
            if w.object == addr {
                out.push((w.kind.name, w.site.map(|s| s.line()), w.detail, w.since_ns));
            }
        });
        out
    };

    let holder = m.try_lock().unwrap();
    let line = line!() + 1;
    let mut waiter = m.lock();
    if !matches!(Pin::new(&mut waiter).poll(&mut cx), Poll::Pending) {
        return TestResult::Fail("poll on a held lock should be Pending");
    }
    let first = records();
    let [(kind, site, detail, since)] = first[..] else {
        return TestResult::Fail("a blocked mutex waiter was not recorded exactly once");
    };
    if kind != MUTEX.name || site != Some(line) || detail == 0 || since == 0 {
        return TestResult::Fail("the mutex wait was recorded without its lock() site or waiter");
    }
    // A re-poll is the same wait: one record, the same start.
    let _ = Pin::new(&mut waiter).poll(&mut cx);
    if records() != first {
        return TestResult::Fail("a re-polled wait was recorded as a new one");
    }
    drop(holder);
    if !matches!(Pin::new(&mut waiter).poll(&mut cx), Poll::Ready(_)) {
        return TestResult::Fail("the waiter did not take the released lock");
    }
    if !records().is_empty() {
        return TestResult::Fail("a waiter that took the lock stayed recorded");
    }
    // A cancelled wait leaves too.
    let holder = m.try_lock().unwrap();
    let mut cancelled = m.lock();
    let _ = Pin::new(&mut cancelled).poll(&mut cx);
    drop(cancelled);
    drop(holder);
    if !records().is_empty() {
        return TestResult::Fail("a dropped waiter stayed recorded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "lib/hung_task",
    smoke_lib_mutex_waiter_recorded_for_hung_task
);

fn smoke_tcb_vec_growth_and_retain() -> TestResult {
    // Dynamic TCB arena container: growth copies into a fresh
    // arena buffer (never the caller's heap), retain/remove
    // preserve order, and a pre-install buffer is early-pool
    // storage adopted at install, never heap.
    use crate::tcb_arena::TcbVec;
    let mut v: TcbVec<u32> = TcbVec::new();
    for i in 0..300u32 {
        v.push(i);
    }
    if v.len() != 300 || v[0] != 0 || v[299] != 299 {
        return TestResult::Fail("TcbVec growth lost elements");
    }
    if crate::tcb_arena::tcb_arena_installed() && !v.is_arena_backed() {
        return TestResult::Fail("TcbVec buffer not arena-backed after install");
    }
    v.retain(|x| x % 2 == 0);
    if v.len() != 150 || v[1] != 2 || v.remove(0) != 0 || v[0] != 2 {
        return TestResult::Fail("TcbVec retain/remove wrong");
    }
    let mut slots: TcbVec<u64> = TcbVec::new();
    slots.resize(256, 7);
    slots.resize(512, 9);
    if slots.len() != 512 || slots[255] != 7 || slots[511] != 9 {
        return TestResult::Fail("TcbVec resize wrong");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_tcb_vec_growth_and_retain);

fn smoke_tcb_dyn_payload_and_early_census() -> TestResult {
    // Trait-object registry payloads coerce into the arena
    // types (no caller-keyed Arc/Box behind a registry), weak
    // upgrade survives coercion, migrate_to_arena is a no-op
    // once arena-backed, and the early-pool census is monotone.
    use crate::tcb_arena::{early_pool_stats, TcbArc, TcbBox, TcbVec, TcbWeak};
    trait Greeter: Send + Sync {
        fn value(&self) -> u32;
    }
    struct Answer(u32);
    impl Greeter for Answer {
        fn value(&self) -> u32 {
            self.0
        }
    }
    let arc: TcbArc<dyn Greeter> = TcbArc::new(Answer(42));
    let weak: TcbWeak<dyn Greeter> = TcbArc::downgrade(&arc);
    let boxed: TcbBox<dyn Greeter> = TcbBox::new(Answer(7));
    if arc.value() != 42 || boxed.value() != 7 {
        return TestResult::Fail("TcbArc/TcbBox dyn payload wrong");
    }
    match weak.upgrade() {
        Some(up) if up.value() == 42 && TcbArc::ptr_eq(&up, &arc) => {}
        _ => return TestResult::Fail("TcbWeak<dyn> upgrade wrong"),
    }
    if crate::tcb_arena::tcb_arena_installed()
        && (!arc.is_arena_backed() || !boxed.is_arena_backed())
    {
        return TestResult::Fail("dyn payload not arena-backed after install");
    }
    let mut v: TcbVec<u8> = TcbVec::new();
    v.extend_from_slice(b"registry");
    let backed = v.migrate_to_arena();
    if crate::tcb_arena::tcb_arena_installed() && !backed {
        return TestResult::Fail("migrate_to_arena buffer not arena-backed");
    }
    if v.as_slice() != b"registry" {
        return TestResult::Fail("migrate_to_arena lost elements");
    }
    let (total, live, _at_install) = early_pool_stats();
    if live > total {
        return TestResult::Fail("early-pool census live exceeds total");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_tcb_dyn_payload_and_early_census);

/// A handle that is kept as a raw pointer holds its reference until it is taken
/// back, also for a payload that is aligned more than the counts before it.
fn smoke_tcb_arc_as_a_raw_pointer() -> TestResult {
    use crate::tcb_arena::TcbArc;
    #[repr(align(64))]
    struct Line(u32);
    let Some(arc) = TcbArc::try_new(Line(42)) else {
        return TestResult::Skip("no memory");
    };
    let raw = TcbArc::into_raw(arc.clone());
    if TcbArc::strong_count(&arc) != 2 || raw != TcbArc::as_ptr(&arc) {
        return TestResult::Fail("the raw pointer holds no reference to the payload");
    }
    // SAFETY: `raw` came from `into_raw`, and this takes its reference back.
    let back = unsafe { TcbArc::from_raw(raw) };
    if !TcbArc::ptr_eq(&back, &arc) || back.0 != 42 {
        return TestResult::Fail("another handle came back");
    }
    drop(back);
    if TcbArc::strong_count(&arc) != 1 {
        return TestResult::Fail("a reference was lost or left over");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_tcb_arc_as_a_raw_pointer);

fn smoke_tcb_arc_cyclic_raw_and_unique() -> TestResult {
    // `Arc` parity: a payload under construction cannot be reached
    // through its own weak reference, a raw strong count keeps it
    // alive, and `get_mut` wants the only reference of either kind.
    use crate::tcb_arena::{TcbArc, TcbWeak};
    use core::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Node {
        me: TcbWeak<Node>,
        early: bool,
        value: u32,
    }
    impl Drop for Node {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);
    let node = TcbArc::new_cyclic(|me| Node {
        me: me.clone(),
        early: me.upgrade().is_some(),
        value: 7,
    });
    if node.early {
        return TestResult::Fail("a payload could be reached before it was there");
    }
    match node.me.upgrade() {
        Some(up) if TcbArc::ptr_eq(&up, &node) && up.value == 7 => {}
        _ => return TestResult::Fail("the weak reference of new_cyclic does not upgrade"),
    }
    if (TcbArc::strong_count(&node), TcbArc::weak_count(&node)) != (1, 1) {
        return TestResult::Fail("new_cyclic left the wrong counts");
    }
    let raw = TcbArc::as_ptr(&node);
    // SAFETY: `node` is live; the count is given up right below.
    unsafe { TcbArc::increment_strong_count(raw) };
    let weak = TcbArc::downgrade(&node);
    drop(node);
    if DROPS.load(Ordering::Relaxed) != 0 || weak.upgrade().is_none() {
        return TestResult::Fail("a raw strong count did not keep the payload");
    }
    // SAFETY: the count that was taken above.
    unsafe { TcbArc::decrement_strong_count(raw) };
    if DROPS.load(Ordering::Relaxed) != 1 || weak.upgrade().is_some() {
        return TestResult::Fail("the last strong count did not drop the payload once");
    }

    let mut only = TcbArc::new(1u32);
    let other = only.clone();
    if TcbArc::get_mut(&mut only).is_some() {
        return TestResult::Fail("get_mut with a second strong reference");
    }
    let weak = TcbArc::downgrade(&other);
    drop(other);
    if TcbArc::get_mut(&mut only).is_some() {
        return TestResult::Fail("get_mut with a weak reference");
    }
    drop(weak);
    match TcbArc::get_mut(&mut only) {
        Some(value) => *value = 2,
        None => return TestResult::Fail("get_mut refused the only reference"),
    }
    if (*only, TcbArc::weak_count(&only)) != (2, 0) {
        return TestResult::Fail("get_mut left the wrong state");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_tcb_arc_cyclic_raw_and_unique);

/// A table that gets longer whenever its lock is free must not make the list of
/// its rows grow with the lock held.
fn smoke_lock_with_room_makes_room_unlocked() -> TestResult {
    use crate::sync::{lock_with_room, snapshot_pre_reserved, IrqSafeSpinLock};
    use alloc::vec::Vec;
    use core::cell::Cell;

    let table = IrqSafeSpinLock::new((0..3u32).collect::<Vec<_>>());
    let taken = Cell::new(0);
    let lock = || {
        taken.set(taken.get() + 1);
        // Others add rows before the first two times.
        if taken.get() <= 2 {
            table.lock().extend(0..100);
        }
        table.lock()
    };
    let mut rows = Vec::from([7u32]);
    let guard = lock_with_room(lock, &mut rows, |table| table.len());
    let room = rows.capacity();
    if room - rows.len() < guard.len() || guard.len() != 203 {
        return TestResult::Fail("the lock was given out without room for the rows");
    }
    rows.extend(guard.iter().copied());
    if rows.capacity() != room || rows.len() != 204 || rows[0] != 7 {
        return TestResult::Fail("the list grew with the lock held");
    }
    drop(guard);
    let even = snapshot_pre_reserved(
        || table.lock(),
        |table| table.len(),
        |table, even| even.extend(table.iter().copied().filter(|n| n % 2 == 0)),
    );
    if even.len() != 102 {
        return TestResult::Fail("the snapshot lacks rows");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_lock_with_room_makes_room_unlocked);

/// The rows that a table is to take with its lock held must fit in the memory
/// that it has, and what grows it must lose none.
fn smoke_lock_with_spare_grows_the_table_unlocked() -> TestResult {
    use crate::sync::{lock_with_spare, lock_with_spare_in, IrqSafeSpinLock};
    use crate::tcb_arena::{TcbDeque, TcbVec};
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    let table = IrqSafeSpinLock::new(TcbVec::<u32>::new());
    for round in 0..20u32 {
        let mut rows = lock_with_spare(|| table.lock(), 100);
        let room = rows.capacity();
        rows.extend(100 * round..100 * (round + 1));
        if rows.capacity() != room {
            return TestResult::Fail("the table grew with the lock held");
        }
    }
    if !table.lock().iter().copied().eq(0..2000) {
        return TestResult::Fail("a table that grew lost rows");
    }

    // A table that does not exist yet, and one that is part of another.
    let none = IrqSafeSpinLock::new(None::<Vec<u8>>);
    if lock_with_spare(|| none.lock(), 5)
        .as_ref()
        .is_none_or(|table| table.capacity() < 5 || !table.is_empty())
    {
        return TestResult::Fail("no table was made");
    }
    let queues = IrqSafeSpinLock::new(BTreeMap::<u8, TcbDeque<u8>>::new());
    for n in 0..200 {
        let mut queues =
            lock_with_spare_in(|| queues.lock(), |queues| queues.entry(7).or_default(), 1);
        queues.entry(7).or_default().push_back(n);
    }
    if !queues.lock()[&7].iter().copied().eq(0..200) {
        return TestResult::Fail("a queue that grew is out of order");
    }
    TestResult::Pass
}
kernel_test_in!("lib", smoke_lock_with_spare_grows_the_table_unlocked);
