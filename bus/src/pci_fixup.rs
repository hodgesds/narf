// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/pci/quirks.c (GPL-2.0): quirk_cardbus_legacy,
//   quirk_via_vt8237_bypass_apic_deassert, quirk_amd_ide_mode,
//   asus_hides_ac97_lpc, quirk_jmicron_ata, quirk_disable_intel_boot_interrupt,
//   quirk_disable_broadcom_boot_interrupt,
//   quirk_disable_amd_813x_boot_interrupt,
//   quirk_disable_amd_8111_boot_interrupt,
//   quirk_nvidia_ck804_pcie_aer_ext_cap, __nv_msi_ht_cap_quirk,
//   ricoh_mmc_fixup_rl5c476, ricoh_mmc_fixup_r5c832, quirk_nvidia_hda,
//   pci_fixup_pericom_acs_store_forward.
// - arch/x86/pci/fixup.c (GPL-2.0): quirk_amd_nbio_enhanced_atomic,
//   chromeos_save_apl_pci_l1ss_capability,
//   chromeos_fixup_apl_pci_l1ss_capability.
// Linux kernel credits: see LICENSES.md.

//! PCI fixups that write configuration registers, at boot and after a sleep.
//!
//! The firmware programs these registers at boot, some of them wrongly, and it
//! does so again when the system leaves S3. Linux therefore registers each of
//! these fixups twice: once for the boot (`HEADER`, `EARLY` or `FINAL`) and
//! once for the resume (`RESUME_EARLY` or `RESUME`). [`Pass`] names the two
//! boot passes and the two resume passes. Fixups that only change how the
//! kernel treats a function are elsewhere: [`crate::device_link`] and
//! `narf_power`'s `pci_fixup`.
//!
//! NARF finds PCI functions through ECAM alone, on 64-bit processors. The
//! fixups for chipsets that have no ECAM, or that take only 32-bit processors,
//! can match nothing here and are left out: 440FX, 450NX, VIA KT133 to KT266
//! and 686, SiS 5xx and 96x, AMD 762, Cyrix, nForce2, ICH to ICH5, and the
//! hidden SMBus of ICH6 laptops. `quirk_reroute_to_boot_interrupts_intel` sets
//! a field of `struct pci_dev` that a sleep does not change.
//! `pci_amd_enable_64bit_bar` runs only with `pci=big_root_window`, which NARF
//! does not have.
//!
//! LINUX-GAP: `quirk_apple_poweroff_thunderbolt` (suspend_late) cuts the power
//! of the Cactus Ridge controller of a Mac by AML, for S3 only.

extern crate alloc;

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::device::{BusDevice, BusKind, DeviceId};
use crate::pci_cfg::{self, port_type};
use crate::{BusAddr, PcieAddr};

const INTEL: u16 = 0x8086;
const AMD: u16 = 0x1022;
const ATI: u16 = 0x1002;
const NVIDIA: u16 = 0x10de;
const VIA: u16 = 0x1106;
const ASUSTEK: u16 = 0x1043;
const AL: u16 = 0x10b9;
const SERVERWORKS: u16 = 0x1166;
const RICOH: u16 = 0x1180;
const JMICRON: u16 = 0x197b;
const PERICOM: u16 = 0x12d8;

/// `PCI_CLASS_BRIDGE_CARDBUS`, `PCI_BASE_CLASS_DISPLAY`.
const CLASS_CARDBUS: u32 = 0x0607;
const BASE_CLASS_DISPLAY: u32 = 0x03;

const REVISION: u64 = 0x08;
const CLASS_DEVICE: u64 = 0x0a;
/// `PCI_CB_LEGACY_MODE_BASE`.
const CB_LEGACY_MODE_BASE: u64 = 0x44;
/// `PCI_EXT_CAP_ID_L1SS`, `PCI_EXT_CAP_ID_ACS`.
const EXT_L1SS: u32 = 0x1e;
const EXT_ACS: u16 = 0x0d;
/// `PCI_ACS_CTRL`, `PCI_ACS_RR`.
const ACS_CTRL: u64 = 0x06;
const ACS_RR: u16 = 0x04;
/// `PCI_CAP_ID_HT`.
const CAP_ID_HT: u8 = 0x08;
/// `HT_CAPTYPE_SLAVE` and `HT_CAPTYPE_MSI_MAPPING` with the mask of each.
const HT_SLAVE: (u8, u8) = (0x00, 0xe0);
const HT_MSI_MAPPING: (u8, u8) = (0xa8, 0xf8);
/// `HT_MSI_FLAGS`, `HT_MSI_FLAGS_ENABLE`.
const HT_MSI_FLAGS: u64 = 2;
const HT_MSI_ENABLE: u8 = 1;
/// `PCI_FIND_CAP_TTL`.
const CAP_TTL: usize = 48;

/// When a fixup runs (`enum pci_fixup_pass`, without the passes that no fixup
/// here uses).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Pass {
    /// `pci_fixup_early` and `pci_fixup_header`: while the bus is enumerated.
    /// The fixup may change the class of the function, or add functions.
    Header,
    /// `pci_fixup_final`: before a driver binds.
    Final,
    /// `pci_fixup_resume_early`: in the noirq phase, after the state of the
    /// function came back.
    ResumeEarly,
    /// `pci_fixup_resume`: before the driver's `.resume`.
    Resume,
}

/// The registers a fixup works on.
pub trait FixupIo {
    fn read8(&self, dev: &BusDevice, off: u64) -> Option<u8>;
    fn read16(&self, dev: &BusDevice, off: u64) -> Option<u16>;
    fn read32(&self, dev: &BusDevice, off: u64) -> Option<u32>;
    fn write8(&self, dev: &BusDevice, off: u64, value: u8);
    fn write16(&self, dev: &BusDevice, off: u64, value: u16);
    fn write32(&self, dev: &BusDevice, off: u64, value: u32);
    /// `amd_smn_read` and `amd_smn_write` through the root complex `dev`.
    fn smn_read(&self, dev: &BusDevice, address: u32) -> Option<u32>;
    fn smn_write(&self, dev: &BusDevice, address: u32, value: u32) -> bool;
    /// `outb`.
    fn outb(&self, port: u16, value: u8);
    /// The function at `device.function` of bus `bus`, in the segment of `dev`.
    fn function(&self, dev: &BusDevice, bus: u8, device: u8, function: u8) -> Option<BusDevice>;
    /// `pci_upstream_bridge`.
    fn upstream(&self, dev: &BusDevice) -> Option<BusDevice>;
    /// `pci_pcie_type`.
    fn pcie_type(&self, dev: &BusDevice) -> Option<u8>;
}

/// The machine's registers.
#[derive(Copy, Clone, Debug)]
struct Hardware;

impl FixupIo for Hardware {
    fn read8(&self, dev: &BusDevice, off: u64) -> Option<u8> {
        pci_cfg::read8(dev, off)
    }
    fn read16(&self, dev: &BusDevice, off: u64) -> Option<u16> {
        pci_cfg::read16(dev, off)
    }
    fn read32(&self, dev: &BusDevice, off: u64) -> Option<u32> {
        pci_cfg::read32(dev, off)
    }
    fn write8(&self, dev: &BusDevice, off: u64, value: u8) {
        pci_cfg::write8(dev, off, value);
    }
    fn write16(&self, dev: &BusDevice, off: u64, value: u16) {
        pci_cfg::write16(dev, off, value);
    }
    fn write32(&self, dev: &BusDevice, off: u64, value: u32) {
        pci_cfg::write32(dev, off, value);
    }
    fn smn_read(&self, dev: &BusDevice, address: u32) -> Option<u32> {
        match dev.kind {
            BusKind::Pcie { cfg_phys, .. } => crate::amd_smn::read(cfg_phys, address),
            _ => None,
        }
    }
    fn smn_write(&self, dev: &BusDevice, address: u32, value: u32) -> bool {
        match dev.kind {
            BusKind::Pcie { cfg_phys, .. } => crate::amd_smn::write(cfg_phys, address, value),
            _ => false,
        }
    }
    fn outb(&self, port: u16, value: u8) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the only user is the HT-1000 fixup, which found its south
        // bridge and opened the interrupt map at these two ports.
        unsafe {
            narf_arch::x86_64::io_port::outb(port, value);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (port, value);
    }
    fn function(&self, dev: &BusDevice, bus: u8, device: u8, function: u8) -> Option<BusDevice> {
        let segment = pci_cfg::pcie_addr(dev)?.segment;
        let addr = BusAddr::Pcie(PcieAddr::new(segment, bus, device, function));
        crate::registry::devices()
            .into_iter()
            .find(|d| d.addr == addr)
    }
    fn upstream(&self, dev: &BusDevice) -> Option<BusDevice> {
        crate::pci::upstream_bridge(dev)
    }
    fn pcie_type(&self, dev: &BusDevice) -> Option<u8> {
        pci_cfg::pcie_type(dev)
    }
}

/// `pci_fixup_device(pass, dev)`.
pub fn run(pass: Pass, dev: &BusDevice) {
    run_on(&Hardware, pass, dev);
}

/// [`Pass::Header`] for the function that enumeration found at `addr`, before
/// it reads the class and the header type.
pub(crate) fn run_header(addr: PcieAddr, cfg_phys: narf_memory::PhysAddr) {
    let mut dev = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0,
            device: 0,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie { addr, cfg_phys },
    };
    let read = |reg| pci_cfg::read32(&dev, reg).unwrap_or(u32::MAX);
    let (id, class, subsystem) = (read(0x00), read(0x08), read(0x2c));
    dev.id = DeviceId {
        vendor: id as u16,
        device: (id >> 16) as u16,
        class: class >> 8,
        subsystem_vendor: subsystem as u16,
        subsystem_id: (subsystem >> 16) as u16,
    };
    run(Pass::Header, &dev);
}

fn run_on(io: &impl FixupIo, pass: Pass, dev: &BusDevice) {
    use Pass::{Final, Header, Resume, ResumeEarly};
    let id = &dev.id;
    let function = pci_cfg::pcie_addr(dev).map_or(0, |a| a.function);
    if matches!(pass, Final | ResumeEarly) && id.class >> 8 == CLASS_CARDBUS {
        // A CardBus bridge shall not answer as an i82365 as well.
        io.write32(dev, CB_LEGACY_MODE_BASE, 0);
    }
    match (id.vendor, id.device, pass) {
        // PCI_DEVICE_ID_VIA_8237
        (VIA, 0x3227, Header) => show_asus_ac97(io, dev),
        (VIA, 0x3227, Final) => bypass_apic_deassert(io, dev),
        (VIA, 0x3227, ResumeEarly) => {
            bypass_apic_deassert(io, dev);
            show_asus_ac97(io, dev);
        }
        // The SATA controllers of SB600, SB700, Hudson-2 and FCH.
        (ATI, 0x4380 | 0x4390, Header | ResumeEarly)
        | (AMD, 0x7800 | 0x7900, Header | ResumeEarly) => ide_to_ahci(io, dev),
        (JMICRON, 0x2360..=0x2366 | 0x2368 | 0x2369, Header | ResumeEarly) if function == 0 => {
            jmicron_ata(io, dev);
        }
        // PCI_DEVICE_ID_NVIDIA_CK804_PCIE
        (NVIDIA, 0x005d, Final | ResumeEarly) => {
            // Link the AER capability, which some firmware leaves out.
            update8(io, dev, 0xf41, |b| b | 0x20);
            ht_msi_mapping(io, dev, false);
        }
        (NVIDIA, device, Header | ResumeEarly) if id.class >> 16 == BASE_CLASS_DISPLAY => {
            if pass == ResumeEarly {
                ht_msi_mapping(io, dev, false);
            }
            /// The HD-audio function of a GPU from the GeForce 320M on.
            const HDA_ENABLED: u32 = 1 << 25;
            if device >= 0x08a0 {
                if let Some(v) = io.read32(dev, 0x488).filter(|v| v & HDA_ENABLED == 0) {
                    io.write32(dev, 0x488, v | HDA_ENABLED);
                }
            }
        }
        (NVIDIA, _, Final | ResumeEarly) => ht_msi_mapping(io, dev, false),
        (AL, _, Final | ResumeEarly) => ht_msi_mapping(io, dev, true),
        (RICOH, 0x0476, Header | ResumeEarly) if function == 0 => ricoh_mmc_cardbus(io, dev),
        (RICOH, 0x0832 | 0xe822 | 0xe823, Header | ResumeEarly) if function == 0 => {
            ricoh_mmc_firewire(io, dev);
        }
        _ if matches!(pass, Final | Resume) => after_every_reset(io, pass, dev),
        _ => {}
    }
}

/// The fixups that run in [`Pass::Final`] and in [`Pass::Resume`].
fn after_every_reset(io: &impl FixupIo, pass: Pass, dev: &BusDevice) {
    match (dev.id.vendor, dev.id.device) {
        // The boot interrupts of these I/O APICs cannot be masked, and arrive
        // on a second line. PCI_DEVICE_ID_INTEL_ESB_10:
        (INTEL, 0x25ac) => {
            if let Some(v) = io.read16(dev, 0x40) {
                io.write16(dev, 0x40, v | 1 << 14);
            }
        }
        // Xeon E5 and E7, D-1500 and Scalable (INTEL_CIPINTRC_CFG_OFFSET):
        (INTEL, 0x3c28 | 0x0e28 | 0x2f28 | 0x6f28 | 0x2034) => {
            if let Some(v) = io.read32(dev, 0x14c) {
                io.write32(dev, 0x14c, v | 1 << 25);
            }
        }
        // PCI_DEVICE_ID_SERVERWORKS_HT1000SB:
        (SERVERWORKS, 0x0205) => {
            const FEATURE: u64 = 0x64;
            const PIC_REGS_ENABLE: u32 = 1;
            if let Some(v) = io.read32(dev, FEATURE) {
                io.write32(dev, FEATURE, v | PIC_REGS_ENABLE);
                for irq in 0x10..0x10 + 32 {
                    io.outb(0xc00, irq);
                    io.outb(0xc01, 0);
                }
                io.write32(dev, FEATURE, v);
            }
        }
        // PCI_DEVICE_ID_AMD_8131_BRIDGE and _8132_BRIDGE before revision B1:
        (AMD, 0x7450 | 0x7458) => {
            if !matches!(io.read8(dev, REVISION), Some(0x12 | 0x13) | None) {
                if let Some(v) = io.read32(dev, 0x40) {
                    io.write32(dev, 0x40, v & !1);
                }
            }
        }
        // PCI_DEVICE_ID_AMD_8111_SMBUS:
        (AMD, 0x746b) => {
            if io.read16(dev, 0x56).is_some_and(|v| v != 0) {
                io.write16(dev, 0x56, 0);
            }
        }
        // Phoenix and Hawk Point, then Strix, Krackan and Strix Halo.
        (AMD, 0x14e8) => disable_enhanced_atomics(io, dev, &NBIO_7_7),
        (AMD, 0x1507 | 0x1122) => disable_enhanced_atomics(io, dev, &NBIO_7_11),
        (INTEL, 0x5ad6) if pass == Pass::Final => *APL_L1SS.lock() = l1ss_link(io, dev),
        (INTEL, 0x5ad6) => {
            // The firmware of some Chromebooks loses these two headers.
            if let Some(link) = *APL_L1SS.lock() {
                for (off, header) in [link.l1ss, link.previous] {
                    if io.read32(dev, off) != Some(header) {
                        io.write32(dev, off, header);
                    }
                }
            }
        }
        (PERICOM, 0x2404 | 0x2304 | 0x2303 | 0xb304 | 0xb404 | 0x2608) => {
            pericom_store_forward(io, dev);
        }
        _ => {}
    }
}

/// Read, change, and write only what is different.
fn update8(io: &impl FixupIo, dev: &BusDevice, off: u64, change: impl Fn(u8) -> u8) {
    if let Some(old) = io.read8(dev, off) {
        let new = change(old);
        if new != old {
            io.write8(dev, off, new);
        }
    }
}

/// `quirk_via_vt8237_bypass_apic_deassert`: without this bit each level
/// interrupt arrives twice.
fn bypass_apic_deassert(io: &impl FixupIo, dev: &BusDevice) {
    update8(io, dev, 0x5b, |v| v | 0x08);
}

/// `asus_hides_ac97_lpc`: the firmware of the ASUS A8V turns the audio and
/// modem functions off when there is a sound card.
fn show_asus_ac97(io: &impl FixupIo, dev: &BusDevice) {
    if dev.id.subsystem_vendor == ASUSTEK {
        update8(io, dev, 0x50, |v| v & !0xc0);
    }
}

/// `quirk_amd_ide_mode`: the SATA controller works as AHCI, whatever mode the
/// firmware chose.
fn ide_to_ahci(io: &impl FixupIo, dev: &BusDevice) {
    if io.read8(dev, CLASS_DEVICE) != Some(0x01) {
        return;
    }
    if let Some(v) = io.read8(dev, 0x40) {
        // Bit 0 opens the class code for writes.
        io.write8(dev, 0x40, v | 1);
        io.write8(dev, 0x09, 1);
        io.write8(dev, 0x0a, 6);
        io.write8(dev, 0x40, v);
    }
}

/// `quirk_jmicron_ata`: SATA as AHCI on function 0, PATA as IDE on function 1.
fn jmicron_ata(io: &impl FixupIo, dev: &BusDevice) {
    let (Some(conf1), Some(conf5)) = (io.read32(dev, 0x40), io.read32(dev, 0x80)) else {
        return;
    };
    let mut conf1 = conf1 & !0x00cf_f302;
    let mut conf5 = conf5 & !(1 << 24);
    match dev.id.device {
        // One function, AHCI.
        0x2360 | 0x2362 | 0x2364 => conf1 |= 0x0002_a100,
        // Two functions. The second PATA port of the JMB365 and JMB366 has to
        // be sent to the right place.
        device @ (0x2361 | 0x2363 | 0x2365 | 0x2366 | 0x2369) => {
            if matches!(device, 0x2365 | 0x2366) {
                conf5 |= 1 << 24;
            }
            conf1 |= 0x00c2_a1b3;
        }
        // One function, IDE.
        0x2368 => conf1 |= 0x00c0_0000,
        _ => {}
    }
    io.write32(dev, 0x40, conf1);
    io.write32(dev, 0x80, conf5);
}

/// `ricoh_mmc_fixup_rl5c476`: Ricoh's own MMC controller is turned off, so that
/// its SD controller serves MMC cards as well.
fn ricoh_mmc_cardbus(io: &impl FixupIo, dev: &BusDevice) {
    let Some(disable) = io.read8(dev, 0xb7).filter(|v| v & 0x02 == 0) else {
        return;
    };
    let (Some(enable), Some(target)) = (io.read8(dev, 0x8e), io.read8(dev, 0x8d)) else {
        return;
    };
    io.write8(dev, 0x8e, 0xaa);
    io.write8(dev, 0x8d, 0xb7);
    io.write8(dev, 0xb7, disable | 0x02);
    io.write8(dev, 0x8e, enable);
    io.write8(dev, 0x8d, target);
}

/// `ricoh_mmc_fixup_r5c832`: the same through the FireWire function.
fn ricoh_mmc_firewire(io: &impl FixupIo, dev: &BusDevice) {
    if matches!(dev.id.device, 0xe822 | 0xe823) {
        // Some cards need a base clock of 50 MHz instead of 200 MHz.
        for (off, value) in [
            (0xf9, 0xfc),
            (0x150, 0x10),
            (0xf9, 0x00),
            (0xfc, 0x01),
            (0xe1, 0x32),
            (0xfc, 0x00),
        ] {
            io.write8(dev, off, value);
        }
    }
    let Some(disable) = io.read8(dev, 0xcb).filter(|v| v & 0x02 == 0) else {
        return;
    };
    if let Some(enable) = io.read8(dev, 0xca) {
        io.write8(dev, 0xca, 0x57);
        io.write8(dev, 0xcb, disable | 0x02);
        io.write8(dev, 0xca, enable);
    }
}

/// `nbio_7_7_pcie_smn_addrs` and `nbio_7_11_pcie_smn_addrs`.
const NBIO_7_7: [u32; 13] = [
    0x1114_01d0,
    0x1114_11d0,
    0x1114_21d0,
    0x1114_31d0,
    0x1114_41d0,
    0x1124_01d0,
    0x1124_11d0,
    0x1124_21d0,
    0x1124_31d0,
    0x1124_41d0,
    0x1124_51d0,
    0x1134_01d0,
    0x1144_01d0,
];
const NBIO_7_11: [u32; 12] = [
    0x1124_01d0,
    0x1124_11d0,
    0x1124_21d0,
    0x1124_31d0,
    0x1124_41d0,
    0x1124_51d0,
    0x1134_01d0,
    0x1134_11d0,
    0x1134_21d0,
    0x1134_31d0,
    0x1134_41d0,
    0x1134_51d0,
];

/// `quirk_amd_nbio_enhanced_atomic`: with these operations on, 64-bit DMA can
/// be corrupted.
fn disable_enhanced_atomics(io: &impl FixupIo, dev: &BusDevice, ports: &[u32]) {
    /// `RX_ENH_ATOMIC_EN`.
    const ENABLE: u32 = 1 << 8;
    for &port in ports {
        if let Some(v) = io.smn_read(dev, port).filter(|v| v & ENABLE != 0) {
            io.smn_write(dev, port, v & !ENABLE);
        }
    }
}

/// The L1 substates capability of the Apollo Lake port and the capability in
/// front of it: the offset and the header word of each.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct L1ssLink {
    previous: (u64, u32),
    l1ss: (u64, u32),
}

static APL_L1SS: IrqSafeSpinLock<Option<L1ssLink>> = IrqSafeSpinLock::new(None);

/// `chromeos_save_apl_pci_l1ss_capability`.
fn l1ss_link(io: &impl FixupIo, dev: &BusDevice) -> Option<L1ssLink> {
    let mut previous = (0, 0);
    let mut pos = 0x100;
    for _ in 0..(4096 - 256) / 8 {
        let header = io.read32(dev, pos)?;
        if header & 0xffff == EXT_L1SS {
            return (previous.0 != 0 && previous.1 != 0 && header != 0).then_some(L1ssLink {
                previous,
                l1ss: (pos, header),
            });
        }
        previous = (pos, header);
        pos = u64::from(header >> 20) & 0xffc;
        if pos == 0 {
            return None;
        }
    }
    None
}

/// `pci_fixup_pericom_acs_store_forward`: with ACS P2P Request Redirect on a
/// downstream port, the switch has to store and forward (erratum E5).
fn pericom_store_forward(io: &impl FixupIo, dev: &BusDevice) {
    /// `PI7C9X2Gxxx_MODE_REG`, `PI7C9X2Gxxx_STORE_FORWARD_MODE`.
    const MODE: u64 = 0x74;
    const STORE_FORWARD: u16 = 1;
    if io.pcie_type(dev) != Some(port_type::DOWNSTREAM) {
        return;
    }
    let redirect = find_ext_cap(io, dev, EXT_ACS)
        .and_then(|pos| io.read16(dev, pos + ACS_CTRL))
        .is_some_and(|ctrl| ctrl & ACS_RR != 0);
    let Some(upstream) = io.upstream(dev).filter(|_| redirect) else {
        return;
    };
    if let Some(v) = io
        .read16(&upstream, MODE)
        .filter(|v| v & STORE_FORWARD == 0)
    {
        io.write16(&upstream, MODE, v | STORE_FORWARD);
    }
}

fn find_ext_cap(io: &impl FixupIo, dev: &BusDevice, id: u16) -> Option<u64> {
    let mut pos = 0x100;
    for _ in 0..(4096 - 256) / 8 {
        let header = io.read32(dev, pos).filter(|h| *h != 0 && *h != u32::MAX)?;
        if header & 0xffff == u32::from(id) {
            return Some(pos);
        }
        pos = u64::from(header >> 20) & 0xffc;
        if pos < 0x100 {
            return None;
        }
    }
    None
}

/// `pci_find_ht_capability`, and `pci_find_next_ht_capability` for the ones
/// after it: every HyperTransport capability of type `kind`.
fn ht_caps(io: &impl FixupIo, dev: &BusDevice, kind: (u8, u8)) -> Vec<u64> {
    let mut found = Vec::new();
    if io.read16(dev, 0x06).is_none_or(|s| s & 0x10 == 0) {
        return found;
    }
    let mut pos = io.read8(dev, 0x34).unwrap_or(0);
    for _ in 0..CAP_TTL {
        pos &= !3;
        if pos < 0x40 {
            break;
        }
        let at = u64::from(pos);
        let Some(word) = io.read16(dev, at) else {
            break;
        };
        let cap = word as u8;
        if cap == 0xff {
            break;
        }
        if cap == CAP_ID_HT && io.read8(dev, at + 3).is_some_and(|t| t & kind.1 == kind.0) {
            found.push(at);
        }
        pos = (word >> 8) as u8;
    }
    found
}

fn ht_mapping_on(io: &impl FixupIo, dev: &BusDevice, pos: u64) -> bool {
    io.read8(dev, pos + HT_MSI_FLAGS)
        .is_some_and(|f| f & HT_MSI_ENABLE != 0)
}

/// `ht_check_msi_mapping`: whether the function has a mapping of MSI to
/// HyperTransport, and whether one is on.
fn ht_mapping(io: &impl FixupIo, dev: &BusDevice) -> Option<bool> {
    let caps = ht_caps(io, dev, HT_MSI_MAPPING);
    (!caps.is_empty()).then(|| caps.iter().any(|&pos| ht_mapping_on(io, dev, pos)))
}

/// `ht_enable_msi_mapping`, `ht_disable_msi_mapping`.
fn set_ht_mapping(io: &impl FixupIo, dev: &BusDevice, on: bool) {
    for pos in ht_caps(io, dev, HT_MSI_MAPPING) {
        if let Some(flags) = io.read8(dev, pos + HT_MSI_FLAGS) {
            let flags = if on {
                flags | HT_MSI_ENABLE
            } else {
                flags & !HT_MSI_ENABLE
            };
            io.write8(dev, pos + HT_MSI_FLAGS, flags);
        }
    }
}

fn is_ht_host(io: &impl FixupIo, dev: &BusDevice) -> bool {
    !ht_caps(io, dev, HT_SLAVE).is_empty()
}

/// `__nv_msi_ht_cap_quirk`: MSI is mapped to HyperTransport at one place
/// between a function and the processor, and nowhere where the host bridge is
/// not on HyperTransport.
fn ht_msi_mapping(io: &impl FixupIo, dev: &BusDevice, all: bool) {
    let Some(on) = ht_mapping(io, dev) else {
        return;
    };
    let Some(host) = io.function(dev, 0, 0, 0) else {
        return;
    };
    match (is_ht_host(io, &host), on) {
        (true, false) if all => set_ht_mapping(io, dev, true),
        (true, false) => map_below_host(io, dev),
        (false, true) => set_ht_mapping(io, dev, false),
        _ => {}
    }
}

/// `nv_ht_enable_msi_mapping`.
fn map_below_host(io: &impl FixupIo, dev: &BusDevice) {
    let Some(addr) = pci_cfg::pcie_addr(dev) else {
        return;
    };
    let slot = |device| io.function(dev, addr.bus, device, 0);
    let Some(host) = (0..=addr.device)
        .rev()
        .filter_map(slot)
        .find(|d| is_ht_host(io, d))
    else {
        return;
    };
    let itself = host.addr == dev.addr;
    // The end of the chain leaves it to the functions below it.
    if itself && ends_ht_chain(io, &host) && has_mapped_leaf(io, &host, slot) {
        return;
    }
    // `msi_ht_cap_enabled` of the host looks at its first mapping only.
    let mapped = ht_caps(io, &host, HT_MSI_MAPPING)
        .first()
        .is_some_and(|&pos| ht_mapping_on(io, &host, pos));
    if !mapped {
        set_ht_mapping(io, dev, true);
    }
}

/// `is_end_of_ht_chain`.
fn ends_ht_chain(io: &impl FixupIo, dev: &BusDevice) -> bool {
    /// `PCI_HT_CAP_SLAVE_CTRL0`, `PCI_HT_CAP_SLAVE_CTRL1`.
    const CTRL: [u64; 2] = [4, 8];
    let Some(&pos) = ht_caps(io, dev, HT_SLAVE).first() else {
        return false;
    };
    let flags = io.read16(dev, pos + 2).unwrap_or(0);
    let ctrl = if flags & (1 << 10) != 0 {
        CTRL[0]
    } else {
        CTRL[1]
    };
    io.read16(dev, pos + ctrl)
        .is_some_and(|c| c & (1 << 6) != 0)
}

/// `host_bridge_with_leaf`: a function between this host bridge and the next
/// one has a mapping.
fn has_mapped_leaf(
    io: &impl FixupIo,
    host: &BusDevice,
    slot: impl Fn(u8) -> Option<BusDevice>,
) -> bool {
    let first = pci_cfg::pcie_addr(host).map_or(32, |a| a.device + 1);
    (first..32)
        .filter_map(slot)
        .take_while(|d| !is_ht_host(io, d))
        .any(|d| ht_mapping(io, &d).is_some())
}

#[cfg(feature = "kernel-test")]
#[path = "pci_fixup_tests.rs"]
mod tests;
