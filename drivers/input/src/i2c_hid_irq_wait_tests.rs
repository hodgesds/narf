//! I2C-HID IRQ-wait regressions, using the production wait future.
//!
//! Semantic reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! `drivers/hid/i2c-hid/i2c-hid-core.c::{i2c_hid_init_irq,i2c_hid_irq}`,
//! `kernel/irq/manage.c::irq_wait_for_interrupt` and
//! `kernel/sched/wait.c::{prepare_to_wait_event,finish_wait}`. These fixtures
//! exercise parking, durable pre-arm/post-arm delivery and waiter cancellation;
//! no hardware commands or Linux C code are used.

use super::GpioWake;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Default)]
struct CountWake(AtomicU32);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn smoke_i2c_hid_idle_irq_wait_parks() -> TestResult {
    let source = GpioWake::new();
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut waiting = source.wait();
    // Model unrelated scheduler wakeups: idle repolls must not perpetuate them.
    for _ in 0..32 {
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("idle GPIO wait must remain pending");
        }
    }
    if count.0.load(Ordering::Relaxed) != 0 || source.waiters.waiter_count() != 1 {
        return TestResult::Fail("idle wait self-woke or accumulated waiters");
    }
    source.signal();
    if count.0.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("GPIO IRQ did not wake its parked consumer");
    }
    if Pin::new(&mut waiting).poll(&mut cx) != Poll::Ready(()) || source.waiters.waiter_count() != 0
    {
        return TestResult::Fail("IRQ delivery did not complete and disarm");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i2c_hid_idle_irq_wait_parks);

fn smoke_i2c_hid_prearm_and_postarm_irq_are_durable() -> TestResult {
    let source = GpioWake::new();
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    source.signal();
    {
        let mut waiting = source.wait();
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("IRQ arriving before arm was lost");
        }
    }
    let mut waiting = source.wait();
    if Pin::new(&mut waiting).poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("one IRQ was consumed more than once");
    }
    source.signal();
    if count.0.load(Ordering::Relaxed) != 1
        || Pin::new(&mut waiting).poll(&mut cx) != Poll::Ready(())
    {
        return TestResult::Fail("IRQ arriving after arm was lost");
    }
    if source.waiters.waiter_count() != 0 {
        return TestResult::Fail("ready GPIO wait retained its registration");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i2c_hid_prearm_and_postarm_irq_are_durable
);

fn smoke_i2c_hid_cancelled_wait_disarms_and_preserves_irq() -> TestResult {
    let source = GpioWake::new();
    let count = Arc::new(CountWake::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    {
        let mut cancelled = source.wait();
        if Pin::new(&mut cancelled).poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("new GPIO wait should park");
        }
        // A signal may arrive before cancellation and must survive the Drop.
        source.signal();
    }
    if source.waiters.waiter_count() != 0 || Arc::strong_count(&count) != 2 {
        return TestResult::Fail("cancelled GPIO wait retained its waker");
    }
    let observed = count.0.load(Ordering::Relaxed);
    source.signal();
    if count.0.load(Ordering::Relaxed) != observed {
        return TestResult::Fail("cancelled GPIO consumer was woken");
    }
    let mut next = source.wait();
    if Pin::new(&mut next).poll(&mut cx) != Poll::Ready(()) {
        return TestResult::Fail("pending IRQ disappeared during cancellation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/input",
    smoke_i2c_hid_cancelled_wait_disarms_and_preserves_irq
);
