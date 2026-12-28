// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/pci/quirks.c (GPL-2.0): quirk_d3hot_delay, quirk_radeon_pm,
//   quirk_nvidia_hda_pm, quirk_ryzen_xhci_d3hot, quirk_remove_d3hot_delay,
//   quirk_no_ata_d3, quirk_plx_pex_no_d3, pci_fixup_no_d0_pme,
//   pci_fixup_no_msi_no_pme, pci_fixup_d3cold_delay_1sec.
// - arch/x86/pci/fixup.c (GPL-2.0): pci_fixup_amd_ehci_pme,
//   pci_fixup_amd_fch_xhci_pme, amd_rp_pme_suspend, amd_rp_pme_resume.
// Linux kernel credits: see LICENSES.md.

//! The PCI fixups that change how a function sleeps: how long it needs after
//! a power change, whether it may enter D3 and from which states its PME
//! works.

use narf_bus::BusDevice;

const INTEL: u16 = 0x8086;
const AMD: u16 = 0x1022;
const ATI: u16 = 0x1002;
const NVIDIA: u16 = 0x10de;
const APPLE: u16 = 0x106b;
const VIA: u16 = 0x1106;
const ALI: u16 = 0x10b9;
const SERVERWORKS: u16 = 0x1166;
const PLX: u16 = 0x10b5;
const ASMEDIA: u16 = 0x1b21;
const PERICOM: u16 = 0x12d8;

/// `PCI_CLASS_STORAGE_IDE`, `PCI_CLASS_MULTIMEDIA_HD_AUDIO`.
const CLASS_IDE: u32 = 0x0101;
const CLASS_HD_AUDIO: u32 = 0x0403;

/// `PCI_PM_D3HOT_WAIT` and `PCI_PM_D3COLD_WAIT`.
const D3HOT_WAIT_US: u64 = crate::pci_pm::PCI_PM_D3HOT_WAIT_US;
const D3COLD_WAIT_MS: u64 = 100;

/// PME support bits, D0 to D3cold, of `pme_support`.
const PME_D0: u8 = 1;
pub(crate) const PME_D3: u8 = 1 << 3 | 1 << 4;

/// Intel functions that are ready without a delay after D3hot: C600, Lynx
/// Point H and Cherry Trail.
const NO_D3HOT_DELAY: [u16; 23] = [
    0x0412, 0x0c00, 0x0c0c, 0x8c02, 0x8c18, 0x8c1c, 0x8c20, 0x8c22, 0x8c26, 0x8c2d, 0x8c31, 0x8c3a,
    0x8c3d, 0x8c4e, 0x2280, 0x2298, 0x229c, 0x22b0, 0x22b5, 0x22b7, 0x22b8, 0x22d8, 0x22dc,
];

/// `dev->d3hot_delay`.
pub(crate) fn d3hot_delay_us(dev: &BusDevice) -> u64 {
    let id = &dev.id;
    match (id.vendor, id.device) {
        (INTEL, device) if NO_D3HOT_DELAY.contains(&device) => 0,
        // Needs longer to reset itself on the way to D0.
        (ATI, 0x6741) if (id.subsystem_vendor, id.subsystem_id) == (APPLE, 0x00e2) => 20_000,
        (NVIDIA, _) if id.class >> 8 == CLASS_HD_AUDIO => 20_000,
        (AMD, 0x15e0 | 0x15e1 | 0x1639) => 20_000,
        _ => D3HOT_WAIT_US,
    }
}

/// `dev->d3cold_delay`.
pub(crate) fn d3cold_delay_ms(dev: &BusDevice) -> u64 {
    match (dev.id.vendor, dev.id.device) {
        (0x5555, 0x0004) => 1_000,
        _ => D3COLD_WAIT_MS,
    }
}

/// `PCI_DEV_FLAGS_NO_D3`: the function breaks in D3.
pub(crate) fn no_d3(dev: &BusDevice) -> bool {
    let id = &dev.id;
    match id.vendor {
        SERVERWORKS | ATI | ALI | VIA => id.class >> 8 == CLASS_IDE,
        // The downstream ports of the switch. Its upstream port shares the ID.
        PLX => {
            matches!(id.device, 0x8532 | 0x8533 | 0x8548)
                && narf_bus::pci_state::is_switch_downstream_port(dev)
        }
        _ => false,
    }
}

/// `dev->pme_support` without the states from which PME does not work.
pub(crate) fn pme_support(dev: &BusDevice, advertised: u8) -> u8 {
    let broken = match (dev.id.vendor, dev.id.device) {
        (ASMEDIA, 0x2142) | (AMD, 0x7914) => PME_D0,
        (AMD, 0x7808) => PME_D3,
        (PERICOM, 0x400e | 0x400f) => u8::MAX,
        _ => 0,
    };
    advertised & !broken
}

/// The USB4 host routers of Rembrandt, Phoenix and Hawk Point. In the SoC's
/// deepest sleep the root port above one signals a wakeup by itself, so its
/// PME may not count on D3 for the sleep.
pub(crate) fn breaks_root_port_pme(dev: &BusDevice) -> bool {
    dev.id.vendor == AMD && matches!(dev.id.device, 0x162e | 0x162f | 0x1668 | 0x1669)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_bus::{BusAddr, BusKind, DeviceId, PcieAddr};
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::*;

    fn function(vendor: u16, device: u16, class: u32) -> BusDevice {
        let addr = PcieAddr::new(0x7f52, 1, 0, 0);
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

    fn sleep_fixups_by_id() -> TestResult {
        kt_assert_eq!(
            d3hot_delay_us(&function(0x144d, 0xa80a, 0x01_08_02)),
            10_000
        );
        kt_assert_eq!(d3hot_delay_us(&function(AMD, 0x1639, 0x0c_03_30)), 20_000);
        kt_assert_eq!(
            d3hot_delay_us(&function(NVIDIA, 0x228b, 0x04_03_00)),
            20_000
        );
        kt_assert_eq!(d3hot_delay_us(&function(INTEL, 0x22b5, 0x0c_03_30)), 0);
        kt_assert_eq!(no_d3(&function(VIA, 0x0571, 0x01_01_8a)), true);
        kt_assert_eq!(no_d3(&function(VIA, 0x3483, 0x0c_03_30)), false);
        kt_assert_eq!(pme_support(&function(AMD, 0x7914, 0x0c_03_30), 0x19), 0x18);
        kt_assert_eq!(pme_support(&function(AMD, 0x7808, 0x0c_03_20), 0x1f), 0x07);
        kt_assert_eq!(pme_support(&function(PERICOM, 0x400e, 0x0c_03_10), 0x1f), 0);
        kt_assert_eq!(
            breaks_root_port_pme(&function(AMD, 0x1668, 0x0c_03_40)),
            true
        );
        kt_assert_eq!(
            breaks_root_port_pme(&function(AMD, 0x15c0, 0x0c_03_30)),
            false
        );
        TestResult::Pass
    }
    kernel_test_in!("power/pci_pm", sleep_fixups_by_id);
}
