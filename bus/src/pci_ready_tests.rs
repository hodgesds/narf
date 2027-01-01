// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The wait below a port against a model of its link. Time is counted, not
//! spent, and no test touches the machine.

use core::cell::Cell;

use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

use super::*;
use crate::device::{BusKind, DeviceId};
use crate::{BusAddr, PcieAddr};

/// A port that can do 8 GT/s and a function below it that can do as much.
struct Link {
    /// The link comes up at `up_at` ms, at the speed of the target.
    up_at: Cell<u64>,
    /// The link only trains from 2.5 GT/s up.
    stubborn: bool,
    /// The function answers this long after the link came up.
    slow: u64,
    now: Cell<u64>,
    target: Cell<u16>,
    retrains: Cell<u32>,
    /// The fastest speed of both ends (a Link Speeds vector).
    speeds: u32,
}

const NEVER: u64 = u64::MAX;

impl Link {
    fn new(speeds: u32, up_at: u64) -> Self {
        Self {
            up_at: Cell::new(up_at),
            stubborn: false,
            slow: 0,
            now: Cell::new(0),
            target: Cell::new(3),
            retrains: Cell::new(0),
            speeds,
        }
    }
    fn up(&self) -> bool {
        self.now.get() >= self.up_at.get()
    }
}

impl LinkIo for Link {
    fn read16(&self, _: &BusDevice, reg: u64) -> Option<u16> {
        Some(match reg {
            exp::LNKSTA if self.up() => LNKSTA_ACTIVE | self.target.get(),
            exp::LNKSTA => LNKSTA_BANDWIDTH,
            exp::LNKCTL2 => self.target.get(),
            _ => 0,
        })
    }
    fn read32(&self, _: &BusDevice, reg: u64) -> Option<u32> {
        Some(match reg {
            exp::LNKCAP => LNKCAP_DLL_REPORTING | self.speeds.ilog2(),
            exp::LNKCAP2 => self.speeds,
            _ => 0,
        })
    }
    fn write16(&self, _: &BusDevice, reg: u64, value: u16) {
        match reg {
            exp::LNKCTL2 => self.target.set(value & LNKCTL2_TARGET),
            exp::LNKCTL if value & LNKCTL_RETRAIN != 0 => {
                self.retrains.set(self.retrains.get() + 1);
                let trains = self.up() || (self.stubborn && self.target.get() == 1);
                self.up_at
                    .set(if trains { self.now.get() + 10 } else { NEVER });
            }
            _ => {}
        }
    }
    fn answers(&self, _: &BusDevice) -> bool {
        self.now.get() >= self.up_at.get().saturating_add(self.slow)
    }
    fn sleep_ms(&self, ms: u64) {
        self.now.set(self.now.get() + ms);
    }
}

fn function(bus: u8) -> BusDevice {
    let addr = PcieAddr::new(0x7f36, bus, 0, 0);
    BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1022,
            device: 0x14ee,
            class: 0x06_04_00,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    }
}

/// 2.5, 5 and 8 GT/s, and 2.5 and 5 GT/s.
const GEN3: u32 = 0x0e;
const GEN2: u32 = 0x06;

fn the_wait_follows_link_and_function() -> TestResult {
    let (port, child) = (function(0), function(1));
    // Above 5 GT/s: 20 ms, the link, then the delay.
    let link = Link::new(GEN3, 30);
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), true);
    kt_assert_eq!(link.now.get(), 130);
    kt_assert_eq!(link.retrains.get(), 0);
    // A function that needs 3 s after its link is waited for.
    let link = Link {
        slow: 3_000,
        ..Link::new(GEN3, 0)
    };
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), true);
    // An empty slot is given up after a second.
    let link = Link::new(GEN3, NEVER);
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), false);
    kt_assert_eq!(link.now.get() < 5_000, true);
    kt_assert_eq!(link.target.get(), 3);
    // Up to 5 GT/s the delay comes first, and a dead link ends the wait.
    let link = Link::new(GEN2, 60);
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), true);
    kt_assert_eq!(link.now.get(), 100);
    let link = Link::new(GEN2, NEVER);
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), false);
    kt_assert_eq!(link.now.get() < 2_000, true);
    TestResult::Pass
}
kernel_test_in!("bus/pci_ready", the_wait_follows_link_and_function);

/// A link that does not come up at 8 GT/s is trained at 2.5 GT/s, and then at
/// 8 GT/s again.
fn a_failed_link_is_trained_again() -> TestResult {
    let (port, child) = (function(0), function(1));
    let link = Link {
        stubborn: true,
        ..Link::new(GEN3, NEVER)
    };
    kt_assert_eq!(wait_below_port(&link, &port, &child, 100), true);
    kt_assert_eq!(link.retrains.get(), 2);
    kt_assert_eq!(link.target.get(), 3);
    TestResult::Pass
}
kernel_test_in!("bus/pci_ready", a_failed_link_is_trained_again);
