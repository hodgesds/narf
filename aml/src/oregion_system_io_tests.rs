// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ports that a driver shares with the AML of its device. No test here
//! reads or writes a port.

use core::sync::atomic::AtomicU32;

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Bits 31..16: how often the hook ran. Bits 15..0: the last port.
static SEEN: AtomicU32 = AtomicU32::new(0);

fn saw(port: u16) {
    let runs = SEEN.load(Ordering::SeqCst) >> 16;
    SEEN.store(((runs + 1) << 16) | u32::from(port), Ordering::SeqCst);
}

fn region(path: &str) -> OpRegionInfo {
    OpRegionInfo {
        path: TcbString::copy_from_str(path),
        space: RegionSpace::SystemIO,
        offset: 0xEFA0,
        length: 0x20,
    }
}

/// The hook runs for the ports of the claim in the regions below its device,
/// and for nothing else.
fn system_io_claim_sees_the_aml_of_its_device() -> TestResult {
    SEEN.store(0, Ordering::SeqCst);
    let device = "\\_SB_.TSTP.SBUS";
    claim_system_io(device, 0xEFA0, 0xEFBF, saw, DomainId::DRIVER_3);

    let own = region("\\_SB_.TSTP.SBUS.SMBI");
    let seen = |region: &OpRegionInfo, port| {
        let done = before_system_io(region, port);
        (done.is_ok(), SEEN.load(Ordering::SeqCst))
    };
    let checks = [
        (seen(&own, 0xEFA0), 0x0001_EFA0),
        (seen(&own, 0xEFBF), 0x0002_EFBF),
        // Next to the claim.
        (seen(&own, 0xEF9F), 0x0002_EFBF),
        (seen(&own, 0xEFC0), 0x0002_EFBF),
        // Another device, and one whose name only starts the same.
        (seen(&region("\\_SB_.TSTP.LPCB.SMBI"), 0xEFA0), 0x0002_EFBF),
        (seen(&region("\\_SB_.TSTP.SBUSX"), 0xEFA0), 0x0002_EFBF),
    ];

    SYSTEM_IO_CLAIMS
        .lock()
        .retain(|c| c.device.as_str() != device);
    if checks.iter().any(|&((ok, got), want)| !ok || got != want) {
        return TestResult::Fail("the claim saw other accesses than those of its device");
    }
    if seen(&own, 0xEFA0) != (true, 0x0002_EFBF) {
        return TestResult::Fail("a claim outlived its removal");
    }
    TestResult::Pass
}
kernel_test_in!("aml/system-io", system_io_claim_sees_the_aml_of_its_device);
