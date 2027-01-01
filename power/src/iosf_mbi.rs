// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - arch/x86/platform/intel/iosf_mbi.c (GPL-2.0-only), Copyright (c) 2013,
//   Intel Corporation.
// Linux kernel credits: see LICENSES.md.

//! The I2C bus to the power chip (PMIC) of a Bay Trail or Cherry Trail, which the
//! P-Unit uses as well.
//!
//! A driver of the I2C controller asks the P-Unit for the bus before it touches
//! the controller ([`PmicBus::block`]) and gives it back afterwards. In between no
//! CPU may enter a deep idle state: the P-Unit would talk to the PMIC for that,
//! and the chip would hang.
//!
//! Linux also has `iosf_mbi_punit_acquire` and a notifier. They are for a driver
//! that sends requests of its own to the P-Unit, as its graphics driver does for
//! these chips. NARF has no such driver.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::task::Poll;

use narf_bus::iosf_mbi::{self, Mailbox, REG_READ, REG_WRITE, UNIT_PMC};
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_lib::waker_list::WakerList;
use narf_power_core::qos::{LatencyRequest, CPU_LATENCY, CPU_LATENCY_DEFAULT_US};
use narf_time::Deadline;

/// `SEMAPHORE_TIMEOUT`.
const TIMEOUT_MS: u64 = 500;
/// `PUNIT_SEMAPHORE_BIT`, `PUNIT_SEMAPHORE_ACQUIRE`.
const GRANTED: u32 = 1 << 0;
const ACQUIRE: u32 = 1 << 1;

/// The semaphore of the P-Unit.
pub trait Semaphore: Send + Sync {
    /// Ask for the bus. False if the request could not be sent.
    fn request(&self) -> bool;
    /// `iosf_mbi_get_sem`: whether the bus is ours.
    fn granted(&self) -> bool;
    /// The first step of `iosf_mbi_reset_semaphore`.
    fn give_back(&self);
}

impl Semaphore for Mailbox {
    fn request(&self) -> bool {
        self.write(UNIT_PMC, REG_WRITE, self.semaphore, ACQUIRE)
            .is_some()
    }
    fn granted(&self) -> bool {
        self.read(UNIT_PMC, REG_READ, self.semaphore)
            .is_some_and(|value| value & GRANTED != 0)
    }
    fn give_back(&self) {
        if self
            .modify(UNIT_PMC, REG_READ, self.semaphore, 0, GRANTED)
            .is_none()
        {
            log(format_args!("Error P-Unit semaphore reset failed"));
        }
    }
}

fn log(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "iosf_mbi: {args}");
}

/// The P-Unit did not give the bus away.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PunitTimeout;

#[derive(Debug, Default)]
struct Users {
    /// `iosf_mbi_pmic_i2c_access_count`.
    count: u32,
    /// The first user is asking for the semaphore, or the last one gives it back.
    changing: bool,
}

impl Users {
    /// Add a user. True for the first one, which has to get the semaphore.
    /// `None` while the semaphore changes hands.
    fn join(&mut self) -> Option<bool> {
        if self.changing {
            return None;
        }
        self.count += 1;
        self.changing = self.count == 1;
        Some(self.changing)
    }
}

/// The bus between the CPU and the P-Unit.
pub struct PmicBus {
    semaphore: Box<dyn Semaphore>,
    users: IrqSafeSpinLock<Users>,
    changed: WakerList,
    /// `iosf_mbi_pm_qos`.
    latency: LatencyRequest,
}

impl core::fmt::Debug for PmicBus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PmicBus")
            .field("users", &*self.users.lock())
            .finish_non_exhaustive()
    }
}

/// The bus of this machine, if it has a mailbox to the P-Unit
/// (`iosf_mbi_available`). There is one for all controllers.
pub fn pmic_bus() -> Option<Arc<PmicBus>> {
    static BUS: OnceLock<Option<Arc<PmicBus>>> = OnceLock::new();
    BUS.get_or_init(|| iosf_mbi::find().map(|mailbox| PmicBus::new(Box::new(mailbox))))
        .clone()
}

/// The P-Unit stays off the bus until this is dropped
/// (`iosf_mbi_unblock_punit_i2c_access`).
#[derive(Debug)]
pub struct PmicAccess(Arc<PmicBus>);

impl PmicBus {
    pub fn new(semaphore: Box<dyn Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            semaphore,
            users: IrqSafeSpinLock::new(Users::default()),
            changed: WakerList::new(),
            latency: CPU_LATENCY.add(),
        })
    }

    /// `cpu_latency_qos_update_request`.
    fn allow_latency(&self, limit_us: i32) {
        if self.latency.update(limit_us) {
            narf_scheduler::wake_up_all_idle_cpus();
        }
    }

    /// `iosf_mbi_block_punit_i2c_access`: get the bus for the CPU. Others may have
    /// it for the CPU already.
    pub async fn block(self: &Arc<Self>) -> Result<PmicAccess, PunitTimeout> {
        let first = core::future::poll_fn(|cx| {
            if let Some(first) = self.users.lock().join() {
                return Poll::Ready(first);
            }
            self.changed.add(cx.waker());
            // It may have changed before the registration.
            match self.users.lock().join() {
                Some(first) => Poll::Ready(first),
                None => Poll::Pending,
            }
        })
        .await;
        // Its drop undoes what follows, also when the caller stops waiting.
        let access = PmicAccess(self.clone());
        if first {
            self.take().await?;
            self.users.lock().changing = false;
            self.changed.wake_all();
        }
        Ok(access)
    }

    async fn take(&self) -> Result<(), PunitTimeout> {
        // No C6 or C7 while the bus is ours.
        self.allow_latency(0);
        if !self.semaphore.request() {
            log(format_args!("Error P-Unit semaphore request failed"));
            return Err(PunitTimeout);
        }
        let limit = Deadline::after_ms(TIMEOUT_MS);
        while !self.semaphore.granted() {
            if limit.expired() {
                log(format_args!("Error P-Unit semaphore timed out, resetting"));
                return Err(PunitTimeout);
            }
            narf_time::usleep_range(1000, 2000).await;
        }
        Ok(())
    }
}

impl Drop for PmicAccess {
    fn drop(&mut self) {
        let bus = &self.0;
        {
            let mut users = bus.users.lock();
            users.count -= 1;
            if users.count > 0 {
                return;
            }
            users.changing = true;
        }
        // iosf_mbi_reset_semaphore.
        bus.semaphore.give_back();
        bus.allow_latency(CPU_LATENCY_DEFAULT_US);
        bus.users.lock().changing = false;
        bus.changed.wake_all();
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_scheduler::block_on_spin;

    /// A P-Unit that gives the bus away when it is asked `after` times.
    #[derive(Default)]
    struct Punit {
        after: u32,
        asked: AtomicU32,
        requests: AtomicU32,
        returns: AtomicU32,
    }

    impl Semaphore for Arc<Punit> {
        fn request(&self) -> bool {
            self.asked.store(0, Ordering::Relaxed);
            self.requests.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn granted(&self) -> bool {
            self.asked.fetch_add(1, Ordering::Relaxed) >= self.after
        }
        fn give_back(&self) {
            self.returns.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Punit {
        fn counts(&self) -> (u32, u32) {
            (
                self.requests.load(Ordering::Relaxed),
                self.returns.load(Ordering::Relaxed),
            )
        }
    }

    fn bus(after: u32) -> (Arc<Punit>, Arc<PmicBus>) {
        let punit = Arc::new(Punit {
            after,
            ..Punit::default()
        });
        let bus = PmicBus::new(Box::new(punit.clone()));
        (punit, bus)
    }

    /// The first user gets the semaphore and the last one gives it back. No CPU
    /// may enter a deep idle state in between.
    fn smoke_punit_semaphore_is_held_once() -> TestResult {
        let (punit, bus) = bus(3);
        let Ok(first) = block_on_spin(bus.block()) else {
            return TestResult::Fail("the semaphore was not waited for");
        };
        let Ok(second) = block_on_spin(bus.block()) else {
            return TestResult::Fail("a second user got no access");
        };
        if punit.counts() != (1, 0) || CPU_LATENCY.limit_us() != 0 {
            return TestResult::Fail("the bus is asked for once, with the CPUs awake");
        }
        drop(first);
        if punit.counts() != (1, 0) {
            return TestResult::Fail("the bus went back under a user");
        }
        drop(second);
        if punit.counts() != (1, 1) || bus.users.lock().changing {
            return TestResult::Fail("the bus did not go back");
        }
        drop(block_on_spin(bus.block()));
        if punit.counts() != (2, 2) {
            return TestResult::Fail("the bus was not asked for again");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/iosf_mbi", smoke_punit_semaphore_is_held_once);

    /// A P-Unit that keeps the bus: the wait ends, and nothing stays blocked.
    fn smoke_punit_semaphore_times_out() -> TestResult {
        let (punit, bus) = bus(u32::MAX);
        if block_on_spin(bus.block()).is_ok() {
            return TestResult::Fail("access without the semaphore");
        }
        let users = bus.users.lock();
        if punit.counts() != (1, 1) || users.count != 0 || users.changing {
            return TestResult::Fail("the failed request was not taken back");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/iosf_mbi", smoke_punit_semaphore_times_out);
}
