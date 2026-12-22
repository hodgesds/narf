// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux counterpart: drivers/base/dd.c (device_attach, really_probe,
// driver_deferred_probe_trigger).
// Linux kernel credits: see LICENSES.md.

//! Which driver a device gets when devices, drivers and providers turn up
//! in any order.
//!
//! Linux holds the device's mutex across a probe, so a second registrar
//! waits. A [`ProbeSlot`] holds no lock: whoever finds the device taken
//! leaves a mark, and the prober offers the device again when it is done.
//! No driver is lost, and none waits for another's probe.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::driver_match::ProbeError;

/// `deferred_trigger_count`.
static TRIGGERS: AtomicU32 = AtomicU32::new(0);

/// A provider may have appeared: call it before a pass of
/// [`ProbeSlot::retry`], so a probe under way that just missed the provider
/// runs again.
pub fn trigger() {
    TRIGGERS.fetch_add(1, Ordering::SeqCst);
}

/// What offering a device to some drivers came to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A driver took the device.
    Bound,
    /// No driver took it, and one waits for a provider
    /// ([`ProbeError::Other`]).
    Waiting,
    /// No driver took it.
    Declined,
}

/// The probe state of one device. The three flags are `SeqCst`: the marks
/// work because each side writes its own flag before it reads the other's.
#[derive(Debug)]
pub struct ProbeSlot {
    /// A probe is running or a driver is bound.
    busy: AtomicBool,
    /// A driver found the device busy.
    again: AtomicBool,
    /// The last probe waits for a provider.
    waiting: AtomicBool,
    /// The wait logged last.
    logged: IrqSafeSpinLock<Option<&'static str>>,
}

impl Default for ProbeSlot {
    fn default() -> Self {
        Self {
            busy: AtomicBool::new(false),
            again: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
            logged: IrqSafeSpinLock::new(None),
        }
    }
}

impl ProbeSlot {
    /// Offer the device to `drivers`, unless a driver has it. `all` lists
    /// every registered driver, for a driver that arrived meanwhile: add a
    /// driver to that list before offering it. `probe` runs with no lock
    /// held and must not offer its own device. Returns whether this call
    /// bound the device.
    pub fn attach<D: Copy>(
        &self,
        drivers: &[D],
        all: impl Fn() -> Vec<D>,
        probe: impl Fn(&[D]) -> Outcome,
    ) -> bool {
        let mut offer = drivers.to_vec();
        loop {
            if self.busy.swap(true, Ordering::SeqCst) {
                self.again.store(true, Ordering::SeqCst);
                if self.busy.load(Ordering::SeqCst) {
                    // The prober sees the mark when it is done.
                    return false;
                }
                continue;
            }
            if self.again.swap(false, Ordering::SeqCst) {
                offer = all();
            }
            let seen = TRIGGERS.load(Ordering::SeqCst);
            let outcome = probe(&offer);
            if outcome == Outcome::Bound {
                return true;
            }
            if outcome == Outcome::Waiting {
                self.waiting.store(true, Ordering::SeqCst);
            }
            self.busy.store(false, Ordering::SeqCst);
            let missed = outcome == Outcome::Waiting
                && TRIGGERS.load(Ordering::SeqCst) != seen
                && self.waiting.swap(false, Ordering::SeqCst);
            if !missed && !self.again.load(Ordering::SeqCst) {
                return false;
            }
            offer = all();
        }
    }

    /// Offer the device again if its last probe waits for a provider.
    /// Returns whether this call bound the device.
    pub fn retry<D: Copy>(
        &self,
        all: impl Fn() -> Vec<D>,
        probe: impl Fn(&[D]) -> Outcome,
    ) -> bool {
        self.waiting.swap(false, Ordering::SeqCst) && self.attach(&all(), &all, probe)
    }

    /// Whether to log `error`: a wait only when it is for something else
    /// than the last one, as every retry repeats it.
    pub fn log_error(&self, error: &ProbeError) -> bool {
        match error {
            ProbeError::Other(what) => self.logged.lock().replace(*what) != Some(*what),
            _ => true,
        }
    }
}

/// A driver that arrives during a probe, a provider that arrives during
/// one, and a plain retry.
fn smoke_probe_slot_late_arrivals() -> narf_kernel_test::TestResult {
    use core::cell::Cell;
    use narf_kernel_test::TestResult;

    // Driver 2 registers while driver 1 declines the device.
    let slot = ProbeSlot::default();
    let calls = Cell::new(0);
    let bound = slot.attach(
        &[1],
        || alloc::vec![1, 2],
        |offer| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 && slot.attach(&[2], || alloc::vec![1, 2], |_| Outcome::Bound) {
                calls.set(100);
            }
            if offer.contains(&2) {
                Outcome::Bound
            } else {
                Outcome::Declined
            }
        },
    );
    if !bound || calls.get() != 2 {
        return TestResult::Fail("driver that arrived during a probe was lost");
    }
    if slot.attach(&[3], || alloc::vec![3], |_| Outcome::Bound) {
        return TestResult::Fail("bound device offered to another driver");
    }

    // The provider registers after the probe looked for it.
    let slot = ProbeSlot::default();
    let calls = Cell::new(0);
    let bound = slot.attach(
        &[1],
        || alloc::vec![1],
        |_| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                trigger();
                Outcome::Waiting
            } else {
                Outcome::Bound
            }
        },
    );
    if !bound {
        return TestResult::Fail("provider that arrived during a probe was missed");
    }

    // No provider yet: the device waits for one retry, then is left alone.
    let slot = ProbeSlot::default();
    if slot.attach(&[1], || alloc::vec![1], |_| Outcome::Waiting)
        || slot.retry(|| alloc::vec![1], |_| Outcome::Declined)
        || slot.retry(|| alloc::vec![1], |_| Outcome::Bound)
    {
        return TestResult::Fail("device that was given up on offered again");
    }
    let wait = ProbeError::Other("provider");
    if !slot.log_error(&wait)
        || slot.log_error(&wait)
        || !slot.log_error(&ProbeError::Other("another"))
        || !slot.log_error(&ProbeError::BadDevice)
    {
        return TestResult::Fail("wait logged more than once, or a failure not at all");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus/probe_slot", smoke_probe_slot_late_arrivals);
