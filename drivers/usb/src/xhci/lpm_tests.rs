// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which controllers have U1 and U2, and their timeouts. No register is
//! touched.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Exit latencies of 10 us in U1 and 500 us in U2.
const U1: Latency = Latency {
    mel: 12_580,
    pel: 10_000,
    sel: 10_000,
    exit_us: 10,
};
const U2: Latency = Latency {
    mel: 502_580,
    pel: 500_000,
    sel: 500_000,
    exit_us: 500,
};

/// `XHCI_LPM_SUPPORT`: Intel, Zhaoxin and one controller of VIA. AMD has none.
fn smoke_xhci_lpm_hosts() -> TestResult {
    let wanted = [
        ((0x8086, 0x51ed), Some(LpmHost::Intel)),
        ((0x8086, 0x7ae0), Some(LpmHost::Intel)),
        ((0x1d17, 0x9202), Some(LpmHost::Zhaoxin)),
        ((0x1106, 0x3483), Some(LpmHost::Plain)),
        ((0x1106, 0x3432), None),
        ((0x1022, 0x15b9), None),
        ((0x1b36, 0x000d), None),
    ];
    if wanted
        .iter()
        .any(|&((vendor, device), host)| LpmHost::of(vendor, device) != host)
    {
        return TestResult::Fail("other controllers than in Linux have U1 and U2");
    }
    if !LpmHost::Intel.allows_tier(3)
        || LpmHost::Intel.allows_tier(4)
        || !LpmHost::Zhaoxin.allows_tier(2)
        || LpmHost::Zhaoxin.allows_tier(3)
        || !LpmHost::Plain.allows_tier(7)
    {
        return TestResult::Fail("wrong devices behind hubs have U1 and U2");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/lpm", smoke_xhci_lpm_hosts);

fn smoke_xhci_lpm_timeouts() -> TestResult {
    let intel = |state, latency: &Latency, traffic| {
        LpmHost::Intel.endpoint_timeout(state, latency, traffic)
    };
    let plain = |state, latency: &Latency, traffic| {
        LpmHost::Plain.endpoint_timeout(state, latency, traffic)
    };
    let (u1, u2) = (LowState::U1, LowState::U2);
    // 1 ms, 125 us and 16 ms.
    let slow = Traffic::Periodic(1_000_000);
    let fast = Traffic::Periodic(125_000);
    let rare = Traffic::Periodic(16_000_000);
    if intel(u1, &U1, Traffic::Control) != 30
        || intel(u1, &U1, Traffic::Bulk) != 50
        || intel(u1, &U1, Traffic::Notification(1_000_000)) != 30
        || plain(u1, &U1, Traffic::Bulk) != 10
    {
        return TestResult::Fail("wrong U1 timeout");
    }
    // 105 % of 125 us and of 1 ms are more than a port can count.
    if intel(u1, &U1, slow) != DEVICE_INITIATED || intel(u1, &U1, fast) != DEVICE_INITIATED {
        return TestResult::Fail("a port begins U1 between two transfers");
    }
    // 10 ms, or the interval, in steps of 256 us.
    if intel(u2, &U2, Traffic::Bulk) != 40
        || intel(u2, &U2, slow) != 40
        || intel(u2, &U2, rare) != 63
        || plain(u2, &U2, Traffic::Bulk) != 2
    {
        return TestResult::Fail("wrong U2 timeout");
    }
    // The way to the device takes longer than the interval.
    if intel(u2, &U2, fast) != DISABLED || plain(u2, &U2, fast) != DISABLED {
        return TestResult::Fail("U2 is too slow for the endpoint");
    }
    // 80 us from the device to the host fit into SET_SEL, 300 us do not.
    let far = |sel| Latency { sel, ..U1 };
    if intel(u1, &far(80_000), Traffic::Bulk) != DEVICE_INITIATED
        || intel(u1, &far(300_000), Traffic::Bulk) != DISABLED
    {
        return TestResult::Fail("wrong limit for a device that begins U1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/lpm", smoke_xhci_lpm_timeouts);

/// The kinds of endpoint, the fields of PORTPMSC and the answer of the
/// firmware.
fn smoke_xhci_lpm_decoding() -> TestResult {
    let of = |attributes, interval| Traffic::of(&[7, 5, 0x81, attributes, 0, 4, interval]);
    if of(2, 0) != Traffic::Bulk
        || of(3, 4) != Traffic::Periodic(1_000_000)
        || of(0x13, 1) != Traffic::Notification(125_000)
        || of(1, 0) != Traffic::Periodic(125_000)
    {
        return TestResult::Fail("an endpoint is taken for another kind");
    }
    // Force Link PM Accept, in bit 16, stays.
    let before = 1 << 16 | 0x1234;
    if with_timeout(before, LowState::U1, 0x7f) != 1 << 16 | 0x127f
        || with_timeout(before, LowState::U2, 0xfe) != 1 << 16 | 0xfe34
    {
        return TestResult::Fail("a timeout changes more than its field");
    }
    let bytes = |mask: &[u8]| Value::Buffer(narf_aml::shared_vec_of(mask.iter().copied()));
    if !dsm_has(&Value::Integer(0x21), DSM_DISABLE_U1_U2)
        || !dsm_has(&bytes(&[0x21, 0]), DSM_DISABLE_U1_U2)
        || dsm_has(&bytes(&[0x20]), DSM_DISABLE_U1_U2)
        || dsm_has(&bytes(&[0x01]), DSM_DISABLE_U1_U2)
    {
        return TestResult::Fail("the functions of a _DSM are read wrongly");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/lpm", smoke_xhci_lpm_decoding);
