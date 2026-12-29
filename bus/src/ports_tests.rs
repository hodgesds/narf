// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who gets which ports. Nothing here reads or writes one.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Ports that no device of a test machine decodes.
const NOBODYS: u16 = 0x9300;

fn held_by<T>(result: Result<T, BarError>, name: &str) -> bool {
    matches!(result, Err(BarError::Busy(holder)) if holder.as_str() == name)
}

/// `request_region`: two drivers that firmware points at the same ports do
/// not both get them, and the second one learns who is there. A probe that
/// failed gives the ports back.
#[cfg(target_arch = "x86_64")]
fn ports_have_one_driver() -> TestResult {
    let Ok(first) = claim_ports(NOBODYS, 8, "first") else {
        return TestResult::Fail("free ports were refused");
    };
    if (first.region().base(), first.region().len()) != (NOBODYS, 8) {
        return TestResult::Fail("the claim has other ports");
    }
    if !held_by(claim_ports(NOBODYS + 7, 2, "second"), "first") {
        return TestResult::Fail("two drivers got one port");
    }
    drop(first);
    if claim_ports(NOBODYS, 8, "second").is_err() {
        return TestResult::Fail("a failed probe kept its ports");
    }
    if !held_by(claim_ports(0x20, 2, "driver"), "pic1") {
        return TestResult::Fail("a driver got the ports of the interrupt controller");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("bus/ports", ports_have_one_driver);

/// `pci_request_region` for an I/O BAR: the function may ask again, and
/// nobody else gets a port of it until the function has left.
#[cfg(target_arch = "x86_64")]
fn an_io_bar_is_held_by_its_function() -> TestResult {
    use crate::{BusAddr, DeviceId, PcieAddr};
    use narf_memory::PhysAddr;

    let addr = PcieAddr {
        segment: 0xFFFE,
        bus: 0,
        device: 3,
        function: 0,
    };
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1234,
            device: 0x5678,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
    };
    let bar = Bar {
        idx: 4,
        kind: BarKind::Io,
        phys: PhysAddr::new(u64::from(NOBODYS) + 0x20),
        size: 0x20,
    };
    for _ in 0..2 {
        match hold_io_bar(&device, &bar) {
            Ok(region) if (region.base(), region.len()) == (NOBODYS + 0x20, 0x20) => {}
            _ => return TestResult::Fail("a function did not get the ports of its BAR"),
        }
    }
    let inside = claim_ports(NOBODYS + 0x3F, 1, "acpi");
    crate::bar::forget_bars(device.addr);
    if !held_by(inside, "fffe:00:03.0") {
        return TestResult::Fail("a port inside a BAR was claimed");
    }
    let Ok(_claim) = claim_ports(NOBODYS + 0x3F, 1, "acpi") else {
        return TestResult::Fail("the BAR of a removed function stayed held");
    };
    if !held_by(hold_io_bar(&device, &bar), "acpi") {
        return TestResult::Fail("a BAR over a claimed port was accepted");
    }
    let memory = Bar {
        kind: BarKind::Mmio32 {
            prefetchable: false,
        },
        ..bar
    };
    if hold_io_bar(&device, &memory).is_ok() {
        return TestResult::Fail("a memory BAR became ports");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("bus/ports", an_io_bar_is_held_by_its_function);

/// aarch64 has no port space, so a description that names a port is refused
/// before a driver uses the number as an address.
#[cfg(not(target_arch = "x86_64"))]
fn there_are_no_ports_to_claim() -> TestResult {
    if claim_ports(NOBODYS, 8, "driver").is_ok() || held_by(claim_ports(0, 1, "driver"), "dma1") {
        return TestResult::Fail("a driver got a port on a machine without any");
    }
    TestResult::Pass
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!("bus/ports", there_are_no_ports_to_claim);

/// An access stays in the region, and so does a part of it.
fn an_access_stays_in_the_region() -> TestResult {
    // SAFETY: no port is accessed.
    let region = unsafe { PortRegion::shared(NOBODYS, 8) };
    if !region.contains(4, 4) || region.contains(5, 4) || region.contains(8, 1) {
        return TestResult::Fail("the end of the region is wrong");
    }
    match region.subregion(4, 4) {
        Some(part) if part.base() == NOBODYS + 4 && !part.contains(4, 1) => {}
        _ => return TestResult::Fail("a part of the region is wrong"),
    }
    if region.subregion(4, 5).is_some() || region.subregion(0, 0).is_some() {
        return TestResult::Fail("a part leaves the region");
    }
    TestResult::Pass
}
kernel_test_in!("bus/ports", an_access_stays_in_the_region);
