// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::{fake_pcie, FakeWindow};
use crate::pci::pme::{self, PmeError, WakeState};
use narf_capabilities::{Cap, Read, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

fn native_pme_words_preserve_power_and_current_endpoint_authority() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the owned page remains live until this mapping guard drops.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let endpoint = fake_pcie(0x7f31, 1, 0x14c3, 0x7922, 0x028000, cfg.phys);
    cfg.write32(0x04, 0x0010_0000); // PCI Status.CAP_LIST
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x4803_0001); // PM version3, PME D0+D3hot, capID1
    cfg.write32(0x84, 0xa55a_5c03); // D3hot plus unrelated PMCSR and data word
    let write = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let read: Cap<crate::BusDeviceCap, Read> = match write.derive() {
        Ok(cap) => cap,
        Err(_) => return TestResult::Fail("could not derive current endpoint Read authority"),
    };
    let before = match pme::status(&read, &endpoint) {
        Ok(status) => status,
        Err(_) => return TestResult::Fail("literal PM capability could not be read"),
    };
    if !before.supports(WakeState::D0)
        || !before.supports(WakeState::D3Hot)
        || before.supports(WakeState::D1)
        || before.supports(WakeState::D3Cold)
        || before.enabled
        || before.pending
    {
        return TestResult::Fail("native PME support bits were reinterpreted");
    }
    if pme::arm(&write, &endpoint, WakeState::D1) != Err(PmeError::Unsupported)
        || cfg.read32(0x84) != 0xa55a_5c03
    {
        return TestResult::Fail("unsupported PME state changed endpoint configuration");
    }
    if pme::arm(&write, &endpoint, WakeState::D3Hot) != Ok(()) || cfg.read32(0x84) != 0xa55a_dd03 {
        return TestResult::Fail("PME arm changed power/data fields or omitted W1C status");
    }
    if !pme::armed_by_driver(&endpoint) {
        return TestResult::Fail("the PCI core takes the PME of a driver");
    }
    // This fixture is RAM, not a W1C hardware emulator. The literal one
    // written to bit15 above proves the native acknowledgement intent.
    if pme::arm(&write, &endpoint, WakeState::D0) != Err(PmeError::AlreadyEnabled)
        || cfg.read32(0x84) != 0xa55a_dd03
    {
        return TestResult::Fail("a second PME owner erased the first owner's status");
    }
    if pme::disarm(&write, &endpoint) != Ok(true) || cfg.read32(0x84) != 0xa55a_dc03 {
        return TestResult::Fail("PME terminal cleanup lost status or unrelated PMCSR fields");
    }
    if pme::armed_by_driver(&endpoint) {
        return TestResult::Fail("the driver kept a PME that it gave back");
    }
    write.revoke();
    cfg.write32(0x84, 0xa55a_5c03);
    let revoked = PmeError::Pci(crate::pci::PciError::AuthorityRevoked);
    if pme::arm(&write, &endpoint, WakeState::D0) != Err(revoked)
        || pme::disarm(&write, &endpoint) != Err(revoked)
        || pme::status(&read, &endpoint) != Err(revoked)
        || cfg.read32(0x84) != 0xa55a_5c03
    {
        return TestResult::Fail("revoked endpoint retained PME register access");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pme",
    native_pme_words_preserve_power_and_current_endpoint_authority
);

fn malformed_or_unavailable_native_pm_capabilities_never_arm() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: this fixture owns the exact config page for the guard's life.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let endpoint = fake_pcie(0x7f31, 2, 0x14c3, 0x7922, 0x028000, cfg.phys);
    cfg.write32(0x04, 0x0010_0000);
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0xffff_0001);
    cfg.write32(0x84, 0);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    if pme::arm(&cap, &endpoint, WakeState::D0) != Err(PmeError::Unavailable)
        || cfg.read32(0x84) != 0
    {
        return TestResult::Fail("malformed PM version created a PME source");
    }
    cfg.write32(0x80, 0x4803_0001);
    cfg.write32(0x84, u32::MAX);
    if pme::arm(&cap, &endpoint, WakeState::D0) != Err(PmeError::Unavailable) {
        return TestResult::Fail("an unavailable function was accepted as PME-enabled");
    }
    cfg.write32(0x34, 0xfc);
    cfg.write32(0xfc, 0x4803_0001);
    if pme::arm(&cap, &endpoint, WakeState::D0) != Err(PmeError::Unavailable) {
        return TestResult::Fail("truncated conventional PM capability crossed its boundary");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pme",
    malformed_or_unavailable_native_pm_capabilities_never_arm
);

fn root_port_pme_d3cold_reads_the_bridge_above_the_endpoint() -> TestResult {
    let bridge_cfg = FakeWindow::new(4096);
    let endpoint_cfg = FakeWindow::new(4096);
    // SAFETY: both owned pages remain live until this mapping guard drops.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[
            (
                narf_memory::PhysAddr::new(bridge_cfg.phys),
                bridge_cfg.ptr,
                4096,
            ),
            (
                narf_memory::PhysAddr::new(endpoint_cfg.phys),
                endpoint_cfg.ptr,
                4096,
            ),
        ])
    };
    let _restore_registry = super::RegistryRestore::capture();
    // Root port on bus 0: type-1 header, secondary bus 1, PCIe cap at
    // 0x80 (Root Port type 4) chaining to a PM cap at 0x90 whose PMC
    // advertises PME from D3cold (bit 15) and D3hot (bit 14).
    let bridge = fake_pcie(0x7f32, 1, 0x8086, 0x1234, 0x060400, bridge_cfg.phys);
    bridge_cfg.write32(0x04, 0x0010_0000); // Status.CAP_LIST
    bridge_cfg.write32(0x0c, 0x0001_0000); // header type 1 at 0x0e
    bridge_cfg.write32(0x18, 0x0001_0100); // secondary 1, subordinate 1
    bridge_cfg.write32(0x34, 0x80);
    bridge_cfg.write32(0x80, 0x0040_9010); // EXP id, next 0x90, type 4
    bridge_cfg.write32(0x90, 0xc003_0001); // PM id, PMC version 3 + PME D3hot/D3cold
                                           // Endpoint on bus 1 below it.
    let mut endpoint = fake_pcie(0x7f32, 0, 0x8086, 0x5678, 0x030000, endpoint_cfg.phys);
    let addr = crate::addr::PcieAddr::new(0x7f32, 1, 0, 0);
    endpoint.addr = crate::addr::BusAddr::Pcie(addr);
    endpoint.kind = crate::BusKind::Pcie {
        addr,
        cfg_phys: narf_memory::PhysAddr::new(endpoint_cfg.phys),
    };
    crate::registry::install(alloc::vec![bridge, endpoint]);
    if crate::pci::root_port(&endpoint).map(|b| b.addr) != Some(bridge.addr) {
        return TestResult::Fail("pcie_find_root_port did not name the bridge above");
    }
    if crate::pci::root_port_pme_d3cold(&endpoint) != Some(true) {
        return TestResult::Fail("root port PME-from-D3cold was not read from its PMC");
    }
    // PME from D3hot only: xe's capable check refuses.
    bridge_cfg.write32(0x90, 0x4003_0001);
    if crate::pci::root_port_pme_d3cold(&endpoint) != Some(false) {
        return TestResult::Fail("D3hot-only PME was read as D3cold-capable");
    }
    // No PM capability on the root port: pci_pme_capable is false.
    bridge_cfg.write32(0x80, 0x0040_0010);
    if crate::pci::root_port_pme_d3cold(&endpoint) != Some(false) {
        return TestResult::Fail("a root port without a PM cap claimed PME");
    }
    // A root-bus function has no root port (integrated endpoint).
    if crate::pci::root_port(&bridge).is_some()
        || crate::pci::root_port_pme_d3cold(&bridge).is_some()
    {
        return TestResult::Fail("a root-bus function claimed a root port above it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pme",
    root_port_pme_d3cold_reads_the_bridge_above_the_endpoint
);
