// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The fixups against a register model. No test touches the machine.

use alloc::collections::BTreeMap;
use core::cell::RefCell;

use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

use super::*;

const SEGMENT: u16 = 0x7f35;

/// Configuration bytes of several functions, and SMN words.
#[derive(Default)]
struct Model {
    devices: Vec<BusDevice>,
    bytes: RefCell<BTreeMap<u64, u8>>,
    smn: RefCell<BTreeMap<u32, u32>>,
    ports: RefCell<Vec<(u16, u8)>>,
    writes: RefCell<usize>,
}

fn base_of(dev: &BusDevice) -> u64 {
    pci_cfg::pcie_addr(dev).map_or(0, |a| a.ecam_offset())
}

impl Model {
    fn load(&self, dev: &BusDevice, off: u64, width: u64) -> u32 {
        let base = base_of(dev);
        let bytes = self.bytes.borrow();
        (0..width).fold(0, |v, i| {
            v | u32::from(bytes.get(&(base + off + i)).copied().unwrap_or(0)) << (i * 8)
        })
    }
    fn store(&self, dev: &BusDevice, off: u64, width: u64, value: u32) {
        let base = base_of(dev);
        let mut bytes = self.bytes.borrow_mut();
        for i in 0..width {
            bytes.insert(base + off + i, (value >> (i * 8)) as u8);
        }
        *self.writes.borrow_mut() += 1;
    }
    /// The number of writes since the last call.
    fn writes(&self) -> usize {
        core::mem::take(&mut *self.writes.borrow_mut())
    }
}

impl FixupIo for Model {
    fn read8(&self, dev: &BusDevice, off: u64) -> Option<u8> {
        Some(self.load(dev, off, 1) as u8)
    }
    fn read16(&self, dev: &BusDevice, off: u64) -> Option<u16> {
        Some(self.load(dev, off, 2) as u16)
    }
    fn read32(&self, dev: &BusDevice, off: u64) -> Option<u32> {
        Some(self.load(dev, off, 4))
    }
    fn write8(&self, dev: &BusDevice, off: u64, value: u8) {
        self.store(dev, off, 1, u32::from(value));
    }
    fn write16(&self, dev: &BusDevice, off: u64, value: u16) {
        self.store(dev, off, 2, u32::from(value));
    }
    fn write32(&self, dev: &BusDevice, off: u64, value: u32) {
        self.store(dev, off, 4, value);
    }
    fn smn_read(&self, _: &BusDevice, address: u32) -> Option<u32> {
        self.smn.borrow().get(&address).copied()
    }
    fn smn_write(&self, _: &BusDevice, address: u32, value: u32) -> bool {
        self.smn.borrow_mut().insert(address, value);
        true
    }
    fn outb(&self, port: u16, value: u8) {
        self.ports.borrow_mut().push((port, value));
    }
    fn function(&self, _: &BusDevice, bus: u8, device: u8, function: u8) -> Option<BusDevice> {
        let addr = PcieAddr::new(SEGMENT, bus, device, function);
        self.devices
            .iter()
            .find(|d| pci_cfg::pcie_addr(d) == Some(addr))
            .copied()
    }
    fn upstream(&self, _: &BusDevice) -> Option<BusDevice> {
        self.devices.first().copied()
    }
    fn pcie_type(&self, _: &BusDevice) -> Option<u8> {
        Some(port_type::DOWNSTREAM)
    }
}

fn function(slot: u8, vendor: u16, device: u16, class: u32) -> BusDevice {
    let addr = PcieAddr::new(SEGMENT, 0, slot, 0);
    BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor,
            device,
            class,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    }
}

/// Hawk Point: the enhanced atomic operations go off at boot and, when the
/// firmware turned them on again, after a sleep. Nothing else is written.
fn enhanced_atomics_stay_off() -> TestResult {
    let io = Model::default();
    let root = function(0, AMD, 0x14e8, 0x06_00_00);
    for pass in [Pass::Final, Pass::Resume] {
        io.smn.borrow_mut().insert(0x1124_01d0, 0x0000_0321);
        io.smn.borrow_mut().insert(0x1114_01d0, 0x0000_0021);
        run_on(&io, pass, &root);
        kt_assert_eq!(io.smn_read(&root, 0x1124_01d0), Some(0x0000_0221));
        kt_assert_eq!(io.smn_read(&root, 0x1114_01d0), Some(0x0000_0021));
    }
    io.smn.borrow_mut().insert(0x1124_01d0, 0x100);
    run_on(&io, Pass::ResumeEarly, &root);
    kt_assert_eq!(io.smn_read(&root, 0x1124_01d0), Some(0x100));
    kt_assert_eq!(io.writes(), 0);
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", enhanced_atomics_stay_off);

/// A SATA controller that the firmware put into IDE mode again is an AHCI
/// controller after the resume, and one in AHCI mode is left alone.
fn sata_mode_and_jmicron_layout() -> TestResult {
    let io = Model::default();
    let sata = function(0x11, AMD, 0x7800, 0x01_06_01);
    io.write8(&sata, 0x0a, 0x01);
    io.write8(&sata, 0x40, 0x10);
    run_on(&io, Pass::ResumeEarly, &sata);
    kt_assert_eq!(io.read8(&sata, 0x0a), Some(6));
    kt_assert_eq!(io.read8(&sata, 0x09), Some(1));
    kt_assert_eq!(io.read8(&sata, 0x40), Some(0x10));
    io.writes();
    run_on(&io, Pass::ResumeEarly, &sata);
    kt_assert_eq!(io.writes(), 0);

    let jmb = function(1, JMICRON, 0x2366, 0x01_06_01);
    io.write32(&jmb, 0x40, 0xffff_ffff);
    run_on(&io, Pass::ResumeEarly, &jmb);
    kt_assert_eq!(io.read32(&jmb, 0x40), Some(0xfff2_adff));
    kt_assert_eq!(io.read32(&jmb, 0x80), Some(1 << 24));
    let single = function(2, JMICRON, 0x2362, 0x01_06_01);
    run_on(&io, Pass::Header, &single);
    kt_assert_eq!(io.read32(&single, 0x40), Some(0x0002_a100));
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", sata_mode_and_jmicron_layout);

/// The Ricoh MMC function goes off and the keys are put back; a function that
/// is off already gets no write.
fn ricoh_mmc_goes_off() -> TestResult {
    let io = Model::default();
    let reader = function(3, RICOH, 0xe823, 0x08_80_01);
    io.write8(&reader, 0xca, 0x55);
    run_on(&io, Pass::ResumeEarly, &reader);
    kt_assert_eq!(io.read8(&reader, 0xcb), Some(0x02));
    kt_assert_eq!(io.read8(&reader, 0xca), Some(0x55));
    kt_assert_eq!(io.read8(&reader, 0xe1), Some(0x32));
    kt_assert_eq!(io.read8(&reader, 0xfc), Some(0));
    let cardbus = function(4, RICOH, 0x0476, 0x06_07_00);
    io.write32(&cardbus, 0x44, 0x3e1);
    run_on(&io, Pass::ResumeEarly, &cardbus);
    kt_assert_eq!(io.read8(&cardbus, 0xb7), Some(0x02));
    kt_assert_eq!(io.read32(&cardbus, 0x44), Some(0));
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", ricoh_mmc_goes_off);

/// The boot interrupts of a Xeon and of an HT-1000 go off after a sleep.
fn boot_interrupts_go_off() -> TestResult {
    let io = Model::default();
    let xeon = function(5, INTEL, 0x2f28, 0x08_80_00);
    run_on(&io, Pass::Resume, &xeon);
    kt_assert_eq!(io.read32(&xeon, 0x14c), Some(1 << 25));
    let sb = function(6, SERVERWORKS, 0x0205, 0x06_01_00);
    io.write32(&sb, 0x64, 0x40);
    run_on(&io, Pass::Resume, &sb);
    kt_assert_eq!(io.read32(&sb, 0x64), Some(0x40));
    let ports = io.ports.borrow();
    kt_assert_eq!(ports.len(), 64);
    kt_assert_eq!(ports.first().copied(), Some((0xc00, 0x10)));
    kt_assert_eq!(ports.last().copied(), Some((0xc01, 0)));
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", boot_interrupts_go_off);

/// The HD-audio function of an NVIDIA GPU, and the MSI mapping of a function
/// under a host bridge on HyperTransport and under one that is not.
fn nvidia_functions_come_back() -> TestResult {
    let host = function(0, NVIDIA, 0x0369, 0x05_00_00);
    let gpu = function(2, NVIDIA, 0x1c82, 0x03_00_00);
    let io = Model {
        devices: alloc::vec![host, gpu],
        ..Model::default()
    };
    run_on(&io, Pass::ResumeEarly, &gpu);
    kt_assert_eq!(io.read32(&gpu, 0x488), Some(1 << 25));
    // One HyperTransport capability at 0x40 of each: MSI mapping.
    for dev in [&host, &gpu] {
        io.write16(dev, 0x06, 0x10);
        io.write8(dev, 0x34, 0x40);
        io.write16(dev, 0x40, u16::from(CAP_ID_HT));
        io.write8(dev, 0x43, 0xa8);
    }
    io.write8(&gpu, 0x42, 1);
    // No link configuration on the host: the mapping goes off.
    run_on(&io, Pass::ResumeEarly, &gpu);
    kt_assert_eq!(io.read8(&gpu, 0x42), Some(0));
    // With one, and no mapping there: it goes on.
    io.write16(&host, 0x40, 0x5000 | u16::from(CAP_ID_HT));
    io.write16(&host, 0x50, u16::from(CAP_ID_HT));
    io.write8(&host, 0x53, 0x00);
    run_on(&io, Pass::ResumeEarly, &gpu);
    kt_assert_eq!(io.read8(&gpu, 0x42), Some(1));
    // With the mapping on in the host itself, the function needs none.
    io.write8(&gpu, 0x42, 0);
    io.write8(&host, 0x42, 1);
    run_on(&io, Pass::ResumeEarly, &gpu);
    kt_assert_eq!(io.read8(&gpu, 0x42), Some(0));
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", nvidia_functions_come_back);

/// The Pericom switch stores and forwards while a port of it redirects, and the
/// Apollo Lake port gets its lost capability headers back.
fn switch_mode_and_lost_headers() -> TestResult {
    let upstream = function(7, PERICOM, 0x2404, 0x06_04_00);
    let port = function(8, PERICOM, 0x2404, 0x06_04_00);
    let io = Model {
        devices: alloc::vec![upstream],
        ..Model::default()
    };
    io.write32(&port, 0x100, u32::from(EXT_ACS));
    run_on(&io, Pass::Resume, &port);
    kt_assert_eq!(io.read16(&upstream, 0x74), Some(0));
    io.write16(&port, 0x106, ACS_RR);
    run_on(&io, Pass::Resume, &port);
    kt_assert_eq!(io.read16(&upstream, 0x74), Some(1));

    let apl = function(9, INTEL, 0x5ad6, 0x06_04_00);
    io.write32(&apl, 0x100, 0x1401_000d);
    io.write32(&apl, 0x140, 0x0001_001e);
    let saved = l1ss_link(&io, &apl);
    kt_assert_eq!(
        saved,
        Some(L1ssLink {
            previous: (0x100, 0x1401_000d),
            l1ss: (0x140, 0x0001_001e),
        })
    );
    let kept = core::mem::replace(&mut *APL_L1SS.lock(), saved);
    io.write32(&apl, 0x100, 0);
    io.write32(&apl, 0x140, 0);
    run_on(&io, Pass::Resume, &apl);
    *APL_L1SS.lock() = kept;
    kt_assert_eq!(io.read32(&apl, 0x100), Some(0x1401_000d));
    kt_assert_eq!(io.read32(&apl, 0x140), Some(0x0001_001e));
    TestResult::Pass
}
kernel_test_in!("bus/pci_fixup", switch_mode_and_lost_headers);
