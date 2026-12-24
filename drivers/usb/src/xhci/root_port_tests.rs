// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Root port change acknowledgement. The controller raises a Port
//! Status Change Event only when a PORTSC change bit goes from 0 to 1
//! (xHCI 1.2 §4.19.2), so a supervisor woken by those events — not by a
//! periodic PORTSC poll — must clear every change bit it saw, or the
//! next connect or disconnect of that port raises no event at all.
//! Linux clears them through ClearPortFeature(C_*) →
//! `xhci_clear_port_change_bit`, writing the port back in its neutral
//! state (`xhci_port_state_to_neutral`: PED and PR never echoed).
use super::op::{
    PORTSC_CCS, PORTSC_CHG_MASK, PORTSC_CSC, PORTSC_PEC, PORTSC_PED, PORTSC_PLC, PORTSC_PP,
    PORTSC_PR, PORTSC_PRC,
};
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_xhci_root_port_changes_are_acknowledged() -> TestResult {
    // A disconnect: CSC and PEC latched, the link went to RxDetect.
    let unplugged = PORTSC_PP | PORTSC_CSC | PORTSC_PEC | PORTSC_PLC | (5 << 5);
    let Some(write) = root_port_change_ack(unplugged) else {
        return TestResult::Fail(
            "root port change bits left set: the next connect raises no Port Status Change Event",
        );
    };
    if write & PORTSC_CHG_MASK != PORTSC_CSC | PORTSC_PEC | PORTSC_PLC {
        return TestResult::Fail("the ack did not clear exactly the change bits that were set");
    }
    if write & (PORTSC_PED | PORTSC_PR) != 0 || write & PORTSC_PP == 0 {
        return TestResult::Fail("the ack disabled, reset or powered off the port");
    }
    // An enabled port whose connect and reset completed: PED (RW1C)
    // must not be echoed, or the write disables the port.
    let connected = PORTSC_PP | PORTSC_CCS | PORTSC_PED | PORTSC_CSC | PORTSC_PRC;
    match root_port_change_ack(connected) {
        Some(write)
            if write & PORTSC_PED == 0 && write & PORTSC_CHG_MASK == PORTSC_CSC | PORTSC_PRC => {}
        _ => return TestResult::Fail("an enabled port's changes were not acknowledged safely"),
    }
    // Nothing changed: nothing to write.
    if root_port_change_ack(PORTSC_PP | PORTSC_CCS | PORTSC_PED).is_some() {
        return TestResult::Fail("a port without changes was written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/root_port",
    smoke_xhci_root_port_changes_are_acknowledged
);

fn smoke_xhci_warm_reset_for_inactive_and_compliance() -> TestResult {
    use super::op::{
        port_reset_complete, port_reset_kind, port_reset_write_value, PortResetKind, PORTSC_DR,
        PORTSC_LWS, PORTSC_WCE, PORTSC_WPR, PORTSC_WRC,
    };
    // USB3 PLS=Inactive (6) and ComplianceMode (10): warm reset.
    for pls in [6u32, 10] {
        let v = PORTSC_PP | PORTSC_CCS | (pls << 5) | PORTSC_WCE | PORTSC_DR | PORTSC_LWS;
        if port_reset_kind(v, true) != PortResetKind::Warm {
            return TestResult::Fail("Inactive/Compliance USB3 port did not select warm reset");
        }
        let w = port_reset_write_value(v, PortResetKind::Warm);
        if w & PORTSC_WPR == 0 || w & PORTSC_PR != 0 {
            return TestResult::Fail("warm reset write did not set exactly WPR");
        }
        if w & (PORTSC_PED | PORTSC_LWS) != 0 || w & PORTSC_PP == 0 {
            return TestResult::Fail("warm reset write echoed PED/LWS or dropped PP");
        }
        if w & PORTSC_WCE == 0 {
            return TestResult::Fail("warm reset write dropped the wake-enable bit");
        }
        if w & PORTSC_CHG_MASK != PORTSC_PRC | PORTSC_WRC {
            return TestResult::Fail("reset write did not clear stale PRC/WRC latches");
        }
        // Completion: WPR self-cleared and WRC latched.
        if port_reset_complete(PORTSC_WPR | PORTSC_WRC, PortResetKind::Warm)
            || !port_reset_complete(PORTSC_WRC, PortResetKind::Warm)
            || port_reset_complete(PORTSC_PRC, PortResetKind::Warm)
        {
            return TestResult::Fail("warm reset completion predicate is wrong");
        }
    }
    // USB2 port, and USB3 in U0/Polling/RxDetect: hot reset.
    for (v, usb3) in [
        (PORTSC_PP | PORTSC_CCS | (6 << 5), false),
        (PORTSC_PP | PORTSC_CCS, true),
        (PORTSC_PP | PORTSC_CCS | (7 << 5), true),
        (PORTSC_PP | PORTSC_CCS | (5 << 5), true),
    ] {
        if port_reset_kind(v, usb3) != PortResetKind::Hot {
            return TestResult::Fail("non-Inactive/Compliance port selected warm reset");
        }
    }
    let w = port_reset_write_value(PORTSC_PP | PORTSC_CCS | PORTSC_PED, PortResetKind::Hot);
    if w & PORTSC_PR == 0 || w & PORTSC_WPR != 0 || w & PORTSC_PED != 0 {
        return TestResult::Fail("hot reset write is not PR-only with PED clear");
    }
    if !port_reset_complete(PORTSC_PRC, PortResetKind::Hot)
        || port_reset_complete(PORTSC_PR | PORTSC_PRC, PortResetKind::Hot)
    {
        return TestResult::Fail("hot reset completion predicate is wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/root_port",
    smoke_xhci_warm_reset_for_inactive_and_compliance
);

fn smoke_xhci_root_port_suspend_resume() -> TestResult {
    use super::op::{
        port_is_suspended, port_resume_write_value, port_suspend_write_value, PORTSC_LWS,
        PORTSC_PLS_MASK, PORTSC_WCE, PORTSC_WDE, PORTSC_WOE,
    };
    // Enabled U0 port suspends: PLS=U3 + LWS + wake enables,
    // PED/PR never echoed, PP kept.
    let u0 = PORTSC_PP | PORTSC_CCS | PORTSC_PED;
    let Some(w) = port_suspend_write_value(u0) else {
        return TestResult::Fail("enabled U0 root port refused suspend");
    };
    if (w & PORTSC_PLS_MASK) >> 5 != 3
        || w & PORTSC_LWS == 0
        || w & (PORTSC_WCE | PORTSC_WDE | PORTSC_WOE) != (PORTSC_WCE | PORTSC_WDE | PORTSC_WOE)
        || w & (PORTSC_PED | PORTSC_PR) != 0
        || w & PORTSC_PP == 0
    {
        return TestResult::Fail("root suspend write value wrong");
    }
    // No device / disabled / RxDetect / already U3: refuse.
    for v in [
        PORTSC_PP,
        PORTSC_PP | PORTSC_CCS,
        PORTSC_PP | PORTSC_CCS | PORTSC_PED | (5 << 5),
        PORTSC_PP | PORTSC_CCS | PORTSC_PED | (3 << 5),
        PORTSC_PP | PORTSC_CCS | PORTSC_PED | (6 << 5),
    ] {
        if port_suspend_write_value(v).is_some() {
            return TestResult::Fail("unsuspendable root port accepted suspend");
        }
    }
    // Resume: USB3 straight to U0, USB2 via Resume signalling;
    // a non-U3 port refuses.
    let u3 = PORTSC_PP | PORTSC_CCS | PORTSC_PED | (3 << 5);
    if !port_is_suspended(u3) || port_is_suspended(u0) {
        return TestResult::Fail("port_is_suspended wrong");
    }
    match port_resume_write_value(u3, true, false) {
        Some(w) if (w & PORTSC_PLS_MASK) >> 5 == 0 && w & PORTSC_LWS != 0 => {}
        _ => return TestResult::Fail("USB3 resume does not target U0"),
    }
    match port_resume_write_value(u3, false, true) {
        Some(w) if (w & PORTSC_PLS_MASK) >> 5 == 15 => {}
        _ => return TestResult::Fail("USB2 resume does not signal Resume first"),
    }
    // A USB 2 port stays in Resume until the host moves it to U0.
    let resuming = PORTSC_PP | PORTSC_CCS | PORTSC_PED | (15 << 5);
    match port_resume_write_value(resuming, false, false) {
        Some(w) if (w & PORTSC_PLS_MASK) >> 5 == 0 && w & PORTSC_LWS != 0 => {}
        _ => return TestResult::Fail("USB2 resume does not end in U0"),
    }
    if port_resume_write_value(resuming, false, true).is_some() {
        return TestResult::Fail("USB2 resume was signalled twice");
    }
    if port_resume_write_value(u0, true, false).is_some() {
        return TestResult::Fail("resume accepted on a U0 port");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/root_port",
    smoke_xhci_root_port_suspend_resume
);
