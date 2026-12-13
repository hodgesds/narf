// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the BCM2835 PM watchdog: Pi 4 shaped DT parse
//! (Linux `bcm2711.dtsi` watchdog node) and the start/pet/stop
//! register conversation over a recording model.

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{parse_node, Bcm2835Watchdog, DtError, Mmio32};
use crate::class::{WatchdogDevice, WatchdogError};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`,
/// `watchdog@7e100000` with both compatibles and three reg
/// windows (the watchdog uses the first).
fn pi4_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000, //
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000, //
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let reg = be(&[0x7e10_0000, 0x114, 0x7e00_a000, 0x24, 0x7ec1_1000, 0x20]);
    let soc_children = [TreeNode {
        name: "watchdog@7e100000",
        props: &[
            (
                "compatible",
                b"brcm,bcm2711-pm\0brcm,bcm2835-pm-wdt\0" as &[u8],
            ),
            ("reg", &reg[..]),
            ("#power-domain-cells", &one[..]),
            ("#reset-cells", &one[..]),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_bcm2835_wdt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let dt = match parse_node(&blob, "/soc/watchdog@7e100000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("watchdog node did not parse"),
    };
    if dt.reg != 0xfe10_0000 || dt.reg_size != 0x114 {
        return TestResult::Fail("watchdog parse mismatch");
    }
    if parse_node(&blob, "/soc") != Err(DtError::NotOurs) {
        return TestResult::Fail("soc node claimed as watchdog");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/bcm2835", smoke_bcm2835_wdt_parse_pi4);

#[derive(Debug)]
struct Model {
    regs: IrqSafeSpinLock<[u32; 16]>,
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
}

impl Model {
    fn new() -> Self {
        Self {
            regs: IrqSafeSpinLock::new([0; 16]),
            writes: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl Mmio32 for Model {
    fn read32(&self, offset: u64) -> u32 {
        self.regs.lock()[(offset / 4) as usize]
    }
    fn write32(&self, offset: u64, value: u32) {
        self.writes.lock().push((offset, value));
        // The password byte is write-only in effect: reads return
        // the low bits. Model that so status reads are honest.
        self.regs.lock()[(offset / 4) as usize] = value & 0x00ff_ffff;
    }
}

fn smoke_bcm2835_wdt_conversation() -> TestResult {
    let dev = Bcm2835Watchdog::new(Model::new());
    if dev.status().armed {
        return TestResult::Fail("watchdog armed before set_timeout");
    }
    // Out-of-range timeouts write nothing (Linux 1..=15 s).
    if dev.set_timeout(0) != Err(WatchdogError::InvalidTimeout)
        || dev.set_timeout(16) != Err(WatchdogError::InvalidTimeout)
        || !dev.io.writes.lock().is_empty()
    {
        return TestResult::Fail("invalid timeout accepted or wrote registers");
    }
    // Pet before arming invents no timeout.
    dev.pet();
    if !dev.io.writes.lock().is_empty() {
        return TestResult::Fail("pet before arming wrote registers");
    }
    if dev.set_timeout(10).is_err() {
        return TestResult::Fail("10 s timeout refused");
    }
    // Start: WDOG = password | 10<<16, then RSTC full-reset.
    let want = alloc::vec![(0x24, 0x5a00_0000 | (10 << 16)), (0x1c, 0x5a00_0000 | 0x20),];
    if dev.io.writes.lock().clone() != want {
        return TestResult::Fail("start sequence mismatch");
    }
    let status = dev.status();
    if !status.armed || status.timeleft_secs != 10 || status.timed_out {
        return TestResult::Fail("status after start mismatch");
    }
    // Pet re-runs start with the programmed timeout.
    dev.io.writes.lock().clear();
    dev.pet();
    if dev.io.writes.lock().clone() != want {
        return TestResult::Fail("pet sequence mismatch");
    }
    // Stop: RSTC = password | RESET (0x102); status disarmed.
    dev.io.writes.lock().clear();
    dev.stop();
    if dev.io.writes.lock().clone() != alloc::vec![(0x1c, 0x5a00_0000 | 0x102)] {
        return TestResult::Fail("stop sequence mismatch");
    }
    if dev.status().armed || dev.status().timeleft_secs != 0 {
        return TestResult::Fail("status after stop mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/bcm2835", smoke_bcm2835_wdt_conversation);
