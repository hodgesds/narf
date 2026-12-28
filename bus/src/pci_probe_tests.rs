// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::{fake_pcie, FakeWindow};
use crate::pci::{self, PciError, PciPowerState};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

fn pci_probe_parks_inherited_dma_and_preserves_config() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the owned page outlives this scoped ECAM registration.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let device = fake_pcie(0x7f32, 1, 0x8086, 0x15f3, 0x020000, cfg.phys);
    cfg.write32(0x04, 0x0010_0007);
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x4803_0001);
    cfg.write32(0x84, 0xa55a_0100); // D0, PME enabled, unrelated upper word.
    cfg.write32(0x10, 0xdf10_0000);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    if pci::prepare_memory_probe(&cap, &device) != Ok(Some(PciPowerState::D0))
        || cfg.read32(0x04) != 0x0010_0401
        || cfg.read32(0x84) != 0xa55a_0000 // PME_Enable parked; upper word kept.
        || cfg.read32(0x10) != 0xdf10_0000
        || pci::prepare_memory_probe(&cap, &device) != Ok(Some(PciPowerState::D0))
    {
        return TestResult::Fail("probe did not park mastering/decode while preserving D0 config");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_probe_parks_inherited_dma_and_preserves_config
);

fn pci_probe_d3_exit_waits_and_restores_bars_without_mastering() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: owned fixture remains live until the real ECAM map is restored.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let device = fake_pcie(0x7f32, 2, 0x14c3, 0x0616, 0x028000, cfg.phys);
    cfg.write32(0x04, 0x0010_0006);
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x4803_0001);
    cfg.write32(0x84, 0xa55a_8103);
    cfg.write32(0x10, 0x3030_000c);
    cfg.write32(0x14, 0xfc);
    cfg.write32(0x30, 0xdf00_0000);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let started = narf_time::wall::monotonic_ns();
    let result = pci::prepare_memory_probe(&cap, &device);
    if result != Ok(Some(PciPowerState::D3Hot))
        || narf_time::wall::monotonic_ns().saturating_sub(started) < 10_000_000
        || cfg.read16(0x04) != 0x0400
        || cfg.read32(0x84) != 0xa55a_0000 // PME_Enable parked; upper word kept.
        || cfg.read32(0x10) != 0x3030_000c
        || cfg.read32(0x14) != 0xfc
        || cfg.read32(0x30) != 0xdf00_0000
    {
        return TestResult::Fail("D3 exit lost BAR/config or enabled DMA before ring ownership");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_probe_d3_exit_waits_and_restores_bars_without_mastering
);

fn pci_probe_refuses_missing_or_revoked_functions() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: this one owned configuration page outlives the mapping guard.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let device = fake_pcie(0x7f32, 3, 0x8086, 0x15f3, 0x020000, cfg.phys);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    cfg.write32(0x04, u32::MAX);
    if pci::prepare_memory_probe(&cap, &device) != Err(PciError::NotReady)
        || cfg.read32(0x04) != u32::MAX
    {
        return TestResult::Fail("absent function was accepted or written");
    }
    cfg.write32(0x04, 7); // No PM capability: conventional always-on function.
    if pci::prepare_memory_probe(&cap, &device) != Ok(None) || cfg.read16(0x04) != 0x0401 {
        return TestResult::Fail("function without PM could not be parked");
    }
    cfg.write32(0x04, 7);
    cap.revoke();
    if pci::prepare_memory_probe(&cap, &device) != Err(PciError::AuthorityRevoked)
        || cfg.read32(0x04) != 7
    {
        return TestResult::Fail("revoked probe authority changed configuration");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_probe_refuses_missing_or_revoked_functions
);

fn pci_park_inherited_mastering_only_clears_bme() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the owned page outlives this scoped ECAM registration.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let device = fake_pcie(0x7f32, 4, 0x8086, 0x15f3, 0x020000, cfg.phys);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    // Linux left IO+MEM decode and mastering on, INTx not disabled:
    // parking clears BME alone and reports the park.
    cfg.write32(0x04, 0x0010_0007);
    if pci::park_inherited_mastering(&cap, &device) != Ok(true)
        || cfg.read32(0x04) != 0x0010_0003
        || pci::parked_command(0x0407) != 0x0403
    {
        return TestResult::Fail("inherited mastering park touched decode/INTx or status");
    }
    // Already parked: no write, reported as such.
    if pci::park_inherited_mastering(&cap, &device) != Ok(false) || cfg.read32(0x04) != 0x0010_0003
    {
        return TestResult::Fail("already-parked function was rewritten or misreported");
    }
    // Absent function: refused, never written.
    cfg.write32(0x04, u32::MAX);
    if pci::park_inherited_mastering(&cap, &device) != Err(PciError::NotReady)
        || cfg.read32(0x04) != u32::MAX
    {
        return TestResult::Fail("absent function was accepted or written by park");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_park_inherited_mastering_only_clears_bme
);

fn pci_park_inherited_interrupts_disables_msi_and_msix() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: the owned page outlives this scoped ECAM registration.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let device = fake_pcie(0x7f32, 5, 0x8086, 0x15f3, 0x020000, cfg.phys);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    // Linux left decode+mastering on, CAP_LIST set, MSI enabled
    // (64-bit, per-vector mask, MME=2) and MSI-X enabled unmasked
    // with 8 table entries.
    cfg.write32(0x04, 0x0010_0007);
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x01ab_a005); // MSI cap -> next 0xa0, control 0x01ab
    cfg.write32(0xa0, 0x8007_0011); // MSI-X cap, control 0x8007
    if pci::park_inherited_interrupts(&cap, &device) != Ok(true)
        || cfg.read32(0x80) != 0x01aa_a005
        || cfg.read32(0xa0) != 0x4007_0011
        || cfg.read32(0x04) != 0x0010_0007
        || pci::parked_msi_control(0x01ab) != 0x01aa
        || pci::parked_msix_control(0x8007) != 0x4007
    {
        return TestResult::Fail("inherited MSI/MSI-X park touched caps, size, or command");
    }
    // Already parked: no write, reported as such.
    if pci::park_inherited_interrupts(&cap, &device) != Ok(false)
        || cfg.read32(0x80) != 0x01aa_a005
        || cfg.read32(0xa0) != 0x4007_0011
    {
        return TestResult::Fail("already-parked interrupts were rewritten or misreported");
    }
    // Out of reset, MSI-X is off and unmasked: masked, but nobody armed it.
    cfg.write32(0xa0, 0x0007_0011);
    if pci::park_inherited_interrupts(&cap, &device) != Ok(false) || cfg.read32(0xa0) != 0x4007_0011
    {
        return TestResult::Fail("MSI-X that was never enabled counted as inherited");
    }
    // Probe re-parks a function a previous driver left enabled, and
    // parks mastering/decode + INTx with it.
    cfg.write32(0x80, 0x01ab_a005);
    cfg.write32(0xa0, 0x8007_0011);
    if pci::prepare_memory_probe(&cap, &device) != Ok(None)
        || cfg.read32(0x80) != 0x01aa_a005
        || cfg.read32(0xa0) != 0x4007_0011
        || cfg.read16(0x04) != 0x0401
    {
        return TestResult::Fail("probe did not park inherited MSI/MSI-X with mastering");
    }
    // Absent function: refused, never written.
    cfg.write32(0x04, u32::MAX);
    if pci::park_inherited_interrupts(&cap, &device) != Err(PciError::NotReady)
        || cfg.read32(0x04) != u32::MAX
    {
        return TestResult::Fail("absent function was accepted or written by interrupt park");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_park_inherited_interrupts_disables_msi_and_msix
);

fn pci_mastering_refused_only_under_recorded_stale_translation() -> TestResult {
    use narf_io::iommu::{InheritedTranslation, IommuMode};
    let stale = InheritedTranslation {
        recorded: true,
        units_seen: 1,
        units_translating: 1,
        units_unreadable: 0,
    };
    let unreadable = InheritedTranslation {
        recorded: true,
        units_seen: 0,
        units_translating: 0,
        units_unreadable: 1,
    };
    let clean = InheritedTranslation {
        recorded: true,
        units_seen: 1,
        units_translating: 0,
        units_unreadable: 0,
    };
    let unrecorded = InheritedTranslation::default();
    // Identity over inherited/unreadable translation fails
    // closed; verified passthrough, no audit record, and the
    // modes that reprogram or lack units do not refuse.
    if !stale.mastering_refused(IommuMode::Identity)
        || !unreadable.mastering_refused(IommuMode::Identity)
        || clean.mastering_refused(IommuMode::Identity)
        || unrecorded.mastering_refused(IommuMode::Identity)
        || stale.mastering_refused(IommuMode::PerDomain)
        || stale.mastering_refused(IommuMode::Disabled)
        // Fail-closed entry refuses mastering whatever the record.
        || !clean.mastering_refused(IommuMode::Blocked)
        || !unrecorded.mastering_refused(IommuMode::Blocked)
    {
        return TestResult::Fail("stale-translation mastering verdict drifted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_mastering_refused_only_under_recorded_stale_translation
);

fn bridge_fixture(
    cfg: &FakeWindow,
    segment: u16,
    bus: u8,
    slot: u8,
    function: u8,
    secondary: u8,
    subordinate: u8,
) -> crate::BusDevice {
    let mut device = fake_pcie(segment, slot, 0x1022, 0x14ee, 0x060400, cfg.phys);
    let addr = crate::PcieAddr::new(segment, bus, slot, function);
    device.addr = crate::BusAddr::Pcie(addr);
    device.kind = crate::BusKind::Pcie {
        addr,
        cfg_phys: narf_memory::PhysAddr::new(cfg.phys),
    };
    cfg.write32(0x0c, 1 << 16); // type-1 header
    cfg.write32(
        0x18,
        u32::from(bus) | (u32::from(secondary) << 8) | (u32::from(subordinate) << 16),
    );
    cfg.write32(0x04, 0xa55a_0001); // status + unrelated I/O decode
    device
}

fn pci_probe_memory_forwarding_precedes_the_dma_grant() -> TestResult {
    let _registry = super::RegistryRestore::capture();
    let root = FakeWindow::new(4096);
    let port = FakeWindow::new(4096);
    let endpoint = FakeWindow::new(4096);
    let foreign = FakeWindow::new(4096);
    let unused = FakeWindow::new(4096);
    // SAFETY: all fixture windows remain owned until the mapping drops.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[
            (narf_memory::PhysAddr::new(root.phys), root.ptr, 4096),
            (narf_memory::PhysAddr::new(port.phys), port.ptr, 4096),
            (
                narf_memory::PhysAddr::new(endpoint.phys),
                endpoint.ptr,
                4096,
            ),
            (narf_memory::PhysAddr::new(foreign.phys), foreign.ptr, 4096),
            (narf_memory::PhysAddr::new(unused.phys), unused.ptr, 4096),
        ])
    };
    let a = bridge_fixture(&root, 0x7f32, 0, 2, 2, 1, 2);
    let b = bridge_fixture(&port, 0x7f32, 1, 3, 1, 2, 2);
    let unrelated = bridge_fixture(&foreign, 0x7f33, 0, 2, 2, 2, 2);
    let unconfigured = bridge_fixture(&unused, 0x7f32, 0, 4, 0, 0, 0);
    let mut dev = fake_pcie(0x7f32, 0, 0x17cb, 0x1103, 0x028000, endpoint.phys);
    let addr = crate::PcieAddr::new(0x7f32, 2, 0, 0);
    dev.addr = crate::BusAddr::Pcie(addr);
    dev.kind = crate::BusKind::Pcie {
        addr,
        cfg_phys: narf_memory::PhysAddr::new(endpoint.phys),
    };
    endpoint.write32(0x04, 0x0010_0400);
    // Deliberately reverse the path in the registry; lookup must use bus
    // identities including segment and function, not enumeration order.
    crate::registry::install(alloc::vec![dev, b, unrelated, unconfigured, a]);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    if pci::set_command(&cap, &dev, pci::cmd::MEM_SPACE) != Ok(0x0402)
        || root.read32(0x04) != 0xa55a_0003
        || port.read32(0x04) != 0xa55a_0003
        || foreign.read32(0x04) != 0xa55a_0001
        || unused.read32(0x04) != 0xa55a_0001
        || endpoint.read32(0x04) != 0x0010_0402
    {
        return TestResult::Fail(
            "register identification did not enable only the exact parent memory path",
        );
    }
    if pci::set_command(&cap, &dev, pci::cmd::BUS_MASTER) != Ok(0x0406)
        || root.read32(0x04) != 0xa55a_0007
        || port.read32(0x04) != 0xa55a_0007
        || endpoint.read32(0x04) != 0x0010_0406
        || pci::enable_upstream_bridges(&dev) != 0
    {
        return TestResult::Fail("separate DMA grant did not enable forwarding or preserve status");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_probe_memory_forwarding_precedes_the_dma_grant
);

fn pci_probe_refuses_ambiguous_cyclic_or_unavailable_parents() -> TestResult {
    let _registry = super::RegistryRestore::capture();
    let one = FakeWindow::new(4096);
    let two = FakeWindow::new(4096);
    let endpoint = FakeWindow::new(4096);
    // SAFETY: all scoped RAM windows outlive the ECAM registration.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[
            (narf_memory::PhysAddr::new(one.phys), one.ptr, 4096),
            (narf_memory::PhysAddr::new(two.phys), two.ptr, 4096),
            (
                narf_memory::PhysAddr::new(endpoint.phys),
                endpoint.ptr,
                4096,
            ),
        ])
    };
    let mut dev = fake_pcie(0x7f34, 0, 0x17cb, 0x1103, 0x028000, endpoint.phys);
    let addr = crate::PcieAddr::new(0x7f34, 2, 0, 0);
    dev.addr = crate::BusAddr::Pcie(addr);
    dev.kind = crate::BusKind::Pcie {
        addr,
        cfg_phys: narf_memory::PhysAddr::new(endpoint.phys),
    };
    endpoint.write32(0x04, 0x0010_0400);
    let a = bridge_fixture(&one, 0x7f34, 0, 2, 1, 2, 2);
    let b = bridge_fixture(&two, 0x7f34, 0, 2, 2, 2, 2);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    crate::registry::install(alloc::vec![a, b, dev]);
    if pci::set_command(&cap, &dev, pci::cmd::MEM_SPACE) != Err(PciError::NotReady)
        || one.read32(0x04) != 0xa55a_0001
        || two.read32(0x04) != 0xa55a_0001
        || endpoint.read32(0x04) != 0x0010_0400
    {
        return TestResult::Fail("ambiguous parent enabled a bridge or endpoint");
    }
    let a = bridge_fixture(&one, 0x7f34, 1, 2, 1, 2, 2);
    let b = bridge_fixture(&two, 0x7f34, 2, 2, 2, 1, 2);
    crate::registry::install(alloc::vec![a, b, dev]);
    if pci::set_command(&cap, &dev, pci::cmd::MEM_SPACE) != Err(PciError::NotReady)
        || one.read32(0x04) != 0xa55a_0001
        || two.read32(0x04) != 0xa55a_0001
        || endpoint.read32(0x04) != 0x0010_0400
    {
        return TestResult::Fail("cyclic parent path mutated config");
    }
    crate::registry::install(alloc::vec![a, dev]);
    one.write32(0x04, u32::MAX);
    if pci::set_command(&cap, &dev, pci::cmd::MEM_SPACE) != Err(PciError::NotReady)
        || one.read32(0x04) != u32::MAX
        || endpoint.read32(0x04) != 0x0010_0400
    {
        return TestResult::Fail("unavailable parent command granted endpoint memory");
    }
    one.write32(0x04, 0xa55a_0001);
    cap.revoke();
    if pci::set_command(&cap, &dev, pci::cmd::MEM_SPACE) != Err(PciError::AuthorityRevoked)
        || one.read32(0x04) != 0xa55a_0001
        || endpoint.read32(0x04) != 0x0010_0400
    {
        return TestResult::Fail("revoked endpoint authority changed parent forwarding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-probe",
    pci_probe_refuses_ambiguous_cyclic_or_unavailable_parents
);
