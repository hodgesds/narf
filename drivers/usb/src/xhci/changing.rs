// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which endpoints of a slot take no transfer while a command is under way.
//!
//! Configure Endpoint, Stop Endpoint and Reset Endpoint leave the endpoints alone
//! that they do not name (xHCI 1.2 §4.6.6, §4.6.8, §4.6.9), so transfers on those go
//! on, as `xhci_queue_isoc_tx` and `xhci_queue_bulk_tx` of Linux have it.

/// The endpoints that the command of a slot is about, by their DCI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Changing(u32);

impl Changing {
    /// The command is about the slot itself.
    pub(super) const ALL: Self = Self(u32::MAX);

    pub(super) fn these(dcis: impl IntoIterator<Item = u8>) -> Self {
        let bits = dcis.into_iter().filter(|dci| *dci < 32);
        Self(bits.fold(0, |all, dci| all | 1 << dci))
    }

    pub(super) fn has(self, dci: u8) -> bool {
        dci >= 32 || self.0 & (1 << dci) != 0
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A command keeps transfers from the endpoints that it names and from no other.
    fn smoke_xhci_commands_leave_other_endpoints_alone() -> TestResult {
        let one = Changing::these([3, 5]);
        let changing = [2, 3, 4, 5, 31].map(|dci| one.has(dci));
        if changing != [false, true, false, true, false] {
            return TestResult::Fail("only the named endpoints should wait");
        }
        // What is no endpoint has none to offer.
        if !one.has(32) || Changing::these([40]).has(8) {
            return TestResult::Fail("there are 31 endpoints");
        }
        if (0..32).any(|dci| !Changing::ALL.has(dci)) {
            return TestResult::Fail("a command about the slot concerns all endpoints");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/xhci",
        smoke_xhci_commands_leave_other_endpoints_alone
    );
}
