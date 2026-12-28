// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pci_save_state` / `pci_restore_state` over config windows in RAM.

use super::{fake_pcie, FakeWindow, RegistryRestore};
use crate::pci_state;
use crate::{BusAddr, BusKind, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

const SEGMENT: u16 = 0x7f34;

fn authority() -> Cap<crate::BusDeviceCap, Write> {
    Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)")
}

/// A capability list with a PCI Express capability of `port_type` at 0x80.
fn pcie_caps(cfg: &FakeWindow, port_type: u32) {
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x0102_0010 | port_type << 20);
}

fn endpoint_and_port_come_back_whole() -> TestResult {
    let (port_cfg, end_cfg) = (FakeWindow::new(4096), FakeWindow::new(4096));
    // SAFETY: both windows outlive the mapping guard.
    let _ecam = unsafe {
        crate::ecam::__test_windows(&[
            (
                narf_memory::PhysAddr::new(port_cfg.phys),
                port_cfg.ptr,
                4096,
            ),
            (narf_memory::PhysAddr::new(end_cfg.phys), end_cfg.ptr, 4096),
        ])
    };
    let port = fake_pcie(SEGMENT, 1, 0x1022, 0x14ee, 0x06_04_00, port_cfg.phys);
    let mut end = fake_pcie(SEGMENT, 0, 0x144d, 0xa80a, 0x01_08_02, end_cfg.phys);
    let addr = PcieAddr::new(SEGMENT, 3, 0, 0);
    end.addr = BusAddr::Pcie(addr);
    end.kind = BusKind::Pcie {
        addr,
        cfg_phys: narf_memory::PhysAddr::new(end_cfg.phys),
    };
    let _registry = RegistryRestore::capture();
    crate::registry::install(alloc::vec![port, end]);

    // Port: type 1, buses 3 to 4, memory and prefetchable windows.
    port_cfg.write32(0x00, 0x14ee_1022);
    port_cfg.write32(0x04, 0x0010_0006);
    port_cfg.write32(0x0c, 1 << 16);
    port_cfg.write32(0x18, 0x0004_0300);
    port_cfg.write32(0x20, 0xdff0_df00);
    port_cfg.write32(0x24, 0x0021_0011);
    port_cfg.write32(0x28, 0x0000_00f0);
    port_cfg.write32(0x3c, 0x0003_00ff);
    pcie_caps(&port_cfg, 4);
    port_cfg.write32(0x88, 0x2037); // Device Control
    port_cfg.write32(0x90, 0x0042); // Link Control: L1
    port_cfg.write32(0x98, 0x0038); // Slot Control
    port_cfg.write32(0x9c, 0x0008); // Root Control: PME interrupt
    port_cfg.write32(0xa8, 0x0400); // Device Control 2: LTR
    port_cfg.write32(0x100, 0x1401_0001); // AER
    port_cfg.write32(0x12c, 0x0000_0007); // Root Error Command
    port_cfg.write32(0x140, 0x1501_001e); // L1 substates
    port_cfg.write32(0x148, 0x4000_000f);
    port_cfg.write32(0x14c, 0x0000_0028);
    port_cfg.write32(0x150, 0x0001_001d); // DPC, the last capability
    port_cfg.write32(0x154, 0x0009_0000);

    end_cfg.write32(0x00, 0xa80a_144d);
    end_cfg.write32(0x04, 0x0010_0406);
    end_cfg.write32(0x0c, 0x0000_0010);
    end_cfg.write32(0x10, 0xdff0_0004);
    end_cfg.write32(0x3c, 0x0000_01ff);
    pcie_caps(&end_cfg, 0);
    end_cfg.write32(0x88, 0x2937);
    end_cfg.write32(0x90, 0x0142);
    end_cfg.write32(0xa8, 0x0400);
    end_cfg.write32(0x100, 0x1101_0018); // LTR
    end_cfg.write32(0x104, 0x1003_1003);
    end_cfg.write32(0x110, 0x1301_001e);
    end_cfg.write32(0x118, 0x4000_000f);
    end_cfg.write32(0x11c, 0x0000_0028);
    end_cfg.write32(0x130, 0x0001_0001); // AER, the last capability
    end_cfg.write32(0x138, 0x0010_0000);

    let cap = authority();
    let (Ok(saved_port), Ok(saved_end)) = (
        pci_state::save_state(&cap, &port),
        pci_state::save_state(&cap, &end),
    ) else {
        return TestResult::Fail("the save of a present function failed");
    };
    // What a soft reset on the way out of D3hot takes away. The capability
    // headers and the read-only words stay.
    let lost_port = [
        0x18, 0x20, 0x24, 0x28, 0x88, 0x90, 0x98, 0x9c, 0xa8, 0x12c, 0x148, 0x14c, 0x154,
    ];
    let lost_end = [0x10, 0x88, 0x90, 0xa8, 0x104, 0x118, 0x11c, 0x138];
    let port_before = lost_port.map(|off| port_cfg.read32(off));
    let end_before = lost_end.map(|off| end_cfg.read32(off));
    port_cfg.write32(0x04, 0x0010_0000);
    end_cfg.write32(0x04, 0x0010_0000);
    lost_port.iter().for_each(|&off| port_cfg.write32(off, 0));
    lost_end.iter().for_each(|&off| end_cfg.write32(off, 0));

    kt_assert_eq!(pci_state::restore_state(&cap, &port, &saved_port), Ok(()));
    // The substates of the port come back with the function below it.
    kt_assert_eq!(port_cfg.read32(0x148), 0);
    kt_assert_eq!(pci_state::restore_state(&cap, &end, &saved_end), Ok(()));
    kt_assert_eq!(lost_port.map(|off| port_cfg.read32(off)), port_before);
    kt_assert_eq!(lost_end.map(|off| end_cfg.read32(off)), end_before);
    kt_assert_eq!(port_cfg.read16(0x04), 0x0006);
    kt_assert_eq!(end_cfg.read16(0x04), 0x0406);
    TestResult::Pass
}
kernel_test_in!("bus/pci", endpoint_and_port_come_back_whole);

fn ptm_is_off_for_the_sleep() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the window outlives the mapping guard.
    let _ecam = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let port = fake_pcie(SEGMENT, 2, 0x8086, 0x9a09, 0x06_04_00, cfg.phys);
    cfg.write32(0x100, 0x0001_001f);
    cfg.write32(0x104, 0x0000_0406);
    cfg.write32(0x108, 0x0000_0403);
    let cap = authority();
    kt_assert_eq!(pci_state::suspend_ptm(&cap, &port), Some(0x0403));
    kt_assert_eq!(cfg.read32(0x108), 0x0400);
    pci_state::resume_ptm(&cap, &port, 0x0403);
    kt_assert_eq!(cfg.read32(0x108), 0x0403);
    cfg.write32(0x108, 0);
    kt_assert_eq!(pci_state::suspend_ptm(&cap, &port), None);
    TestResult::Pass
}
kernel_test_in!("bus/pci", ptm_is_off_for_the_sleep);

/// A bridge above a function that vanished answers all-ones: nothing is kept,
/// so that a later restore writes nothing.
fn a_missing_function_is_not_saved() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the window outlives the mapping guard.
    let _ecam = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let gone = fake_pcie(SEGMENT, 3, 0x144d, 0xa80a, 0x01_08_02, cfg.phys);
    for off in (0..4096).step_by(4) {
        cfg.write32(off, u32::MAX);
    }
    if pci_state::save_state(&authority(), &gone).is_ok() {
        return TestResult::Fail("a function that is gone was saved");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pci", a_missing_function_is_not_saved);
