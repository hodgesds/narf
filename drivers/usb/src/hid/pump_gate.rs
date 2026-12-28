// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/hid/usbhid/hid-core.c,
//   drivers/hid/hid-rmi.c
// Linux kernel credits: see LICENSES.md.

//! Who may read a HID interface's interrupt-IN endpoint.
//!
//! Linux has one reader, the completion handler of the interrupt-IN URB,
//! which hands a register read its answer. Here the supervisor's pump polls
//! the endpoint, and so does a register read for the reset or system sleep of
//! an RMI4 pad, for its own answer. Whoever talks to the pad like that holds
//! the gate, so that the pump neither takes that answer nor delivers reports
//! of a pad that is going to sleep. The register reads for a report get their
//! answers from the pump ([`super::rmi_work`]). usbhid closes the gate of an
//! interface that it lets go of ([`super::raw`]).

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Keeps the pump of one interface away while [`Self::hold`] is in force.
#[derive(Debug, Default)]
pub struct PumpGate {
    /// The [`Self::SLEEP`], [`Self::SETUP`] and [`Self::UNBOUND`] holds in
    /// force.
    held: AtomicU32,
    /// The pump is reading.
    pumping: AtomicBool,
}

impl PumpGate {
    /// From the first step of system suspend to the last one of resume.
    pub const SLEEP: u32 = 1 << 0;
    /// While the pad is configured again.
    pub const SETUP: u32 = 1 << 1;
    /// From the unbinding of the interface on.
    pub const UNBOUND: u32 = 1 << 2;

    /// A gate that lets the pump in.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            held: AtomicU32::new(0),
            pumping: AtomicBool::new(false),
        }
    }

    /// The pump asks to read the endpoint; it may until the pass is dropped.
    /// `None` while the gate is held or another pump is reading.
    #[must_use]
    pub fn enter(&self) -> Option<PumpPass<'_>> {
        if self.pumping.swap(true, Ordering::SeqCst) {
            return None;
        }
        // From here on dropping the pass clears `pumping` again.
        let pass = PumpPass(self);
        if self.held(u32::MAX) {
            return None;
        }
        Some(pass)
    }

    /// Keep the pump out for `why`, once it has finished what it is doing.
    /// Not to be called from the pump.
    pub fn hold(&self, why: u32) {
        self.held.fetch_or(why, Ordering::SeqCst);
        while self.pumping.load(Ordering::SeqCst) {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }

    /// Undo [`Self::hold`] for `why`.
    pub fn release(&self, why: u32) {
        self.held.fetch_and(!why, Ordering::SeqCst);
    }

    /// Whether any of the holds in `why` is in force.
    #[must_use]
    pub fn held(&self, why: u32) -> bool {
        self.held.load(Ordering::SeqCst) & why != 0
    }
}

/// The pump's leave to read the endpoint ([`PumpGate::enter`]).
#[derive(Debug)]
pub struct PumpPass<'a>(&'a PumpGate);

impl Drop for PumpPass<'_> {
    fn drop(&mut self) {
        self.0.pumping.store(false, Ordering::SeqCst);
    }
}

mod tests {
    use super::PumpGate;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_usb_touchpad_pump_gate() -> TestResult {
        let gate = PumpGate::new();
        {
            let pass = gate.enter();
            if pass.is_none() || gate.enter().is_some() {
                return TestResult::Fail("one pump at a time must get in");
            }
        }
        gate.hold(PumpGate::SLEEP);
        gate.hold(PumpGate::SETUP);
        if gate.enter().is_some() {
            return TestResult::Fail("a held gate let the pump in");
        }
        gate.release(PumpGate::SETUP);
        if gate.enter().is_some() || !gate.held(PumpGate::SLEEP) {
            return TestResult::Fail("the end of a setup woke a sleeping pad's pump");
        }
        gate.release(PumpGate::SLEEP);
        if gate.enter().is_none() {
            return TestResult::Fail("the pump stayed out after the last release");
        }
        gate.hold(PumpGate::UNBOUND);
        if gate.enter().is_some() {
            return TestResult::Fail("the pump read an interface that was let go of");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/touchpad", smoke_usb_touchpad_pump_gate);
}
