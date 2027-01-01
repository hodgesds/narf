// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which USB 3 ports count as stuck and when they are reset. Pure decisions;
//! no port is written.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn port(state: PortLinkState, bits: u32) -> u32 {
    op::PORTSC_PP | (state as u32) << op::PORTSC_PLS_SHIFT | bits
}

/// After a sleep a port in polling or compliance mode without a device gets a
/// warm reset with its wake bits off, and no other port does.
fn smoke_xhci_missing_cas_resets_only_stuck_ports() -> TestResult {
    for state in [PortLinkState::Polling, PortLinkState::ComplianceMode] {
        let stuck = port(state, op::PORTSC_WCE | op::PORTSC_CSC);
        if missing_cas_step(stuck) != Some(port(state, op::PORTSC_WPR)) {
            return TestResult::Fail("a stuck port did not get a clean warm reset");
        }
        if missing_cas_step(stuck | op::PORTSC_CCS).is_some()
            || missing_cas_step(stuck | op::PORTSC_CAS).is_some()
        {
            return TestResult::Fail("a port that shows its device was reset");
        }
    }
    for state in [
        PortLinkState::RxDetect,
        PortLinkState::U0,
        PortLinkState::U3Suspended,
    ] {
        if missing_cas_step(port(state, 0)).is_some() {
            return TestResult::Fail("a port that does not hang was reset");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/stuck_ports",
    smoke_xhci_missing_cas_resets_only_stuck_ports
);

/// A port with Cold Attach Status is reset once, and again only after it was
/// free in between. No timer runs without the quirk.
fn smoke_xhci_cold_attached_port_is_reset_once() -> TestResult {
    let cold = port(PortLinkState::RxDetect, op::PORTSC_CAS);
    let free = port(PortLinkState::RxDetect, 0);
    let mut seen = Seen::default();
    if seen.look(&[(1, free), (200, cold)], false, 0) != [200] {
        return TestResult::Fail("a cold attached port was not reset");
    }
    if !seen.look(&[(1, free), (200, cold)], false, 1).is_empty() {
        return TestResult::Fail("a port that stays stuck is reset over and over");
    }
    if !seen.look(&[(1, free), (200, free)], false, 2).is_empty()
        || seen.look(&[(1, free), (200, cold)], false, 3) != [200]
    {
        return TestResult::Fail("a port that hangs again was not reset");
    }
    let compliance = port(PortLinkState::ComplianceMode, 0);
    if !seen.look(&[(1, compliance)], false, 4).is_empty() || seen.check_at.is_some() {
        return TestResult::Fail("a controller without the quirk is polled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/stuck_ports",
    smoke_xhci_cold_attached_port_is_reset_once
);

/// With the quirk the ports are looked at every 2 s, and a port in compliance
/// mode is reset at each check. The checks end once every port was in U0, and
/// start over after a sleep.
fn smoke_xhci_compliance_checks_end_in_u0() -> TestResult {
    let free = port(PortLinkState::RxDetect, 0);
    let compliance = port(PortLinkState::ComplianceMode, 0);
    let up = port(PortLinkState::U0, op::PORTSC_CCS | op::PORTSC_PED);
    let ports = StuckPorts::new();
    let look = |list: &[(u8, u32)], now| {
        let mut seen = ports.0.lock();
        (seen.look(list, true, now), seen.check_at)
    };
    let period = COMPLIANCE_CHECK_NS;
    if look(&[(1, free), (2, free)], 0) != (Vec::new(), Some(period)) {
        return TestResult::Fail("the first look did not start the checks");
    }
    if look(&[(1, up), (2, compliance)], 5) != (alloc::vec![2], Some(period)) {
        return TestResult::Fail("a port in compliance mode was not reset");
    }
    if look(&[(1, free), (2, compliance)], period - 1) != (Vec::new(), Some(period)) {
        return TestResult::Fail("a port was reset again before the check was due");
    }
    if look(&[(1, free), (2, compliance)], period) != (alloc::vec![2], Some(2 * period)) {
        return TestResult::Fail("the check that was due did not reset the port");
    }
    // Port 1 was in U0 before.
    if look(&[(1, free), (2, up)], period + 1) != (Vec::new(), None) {
        return TestResult::Fail("the checks go on after every port was in U0");
    }
    ports.forget();
    if look(&[(1, free), (2, free)], 0) != (Vec::new(), Some(period)) {
        return TestResult::Fail("the checks did not start over after a sleep");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/stuck_ports",
    smoke_xhci_compliance_checks_end_in_u0
);
