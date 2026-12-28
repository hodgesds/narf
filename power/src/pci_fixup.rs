// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/pci/quirks.c (GPL-2.0): quirk_d3hot_delay, quirk_radeon_pm,
//   quirk_nvidia_hda_pm, quirk_ryzen_xhci_d3hot, quirk_remove_d3hot_delay,
//   quirk_intel_pcie_pm, quirk_no_ata_d3, quirk_plx_pex_no_d3,
//   pci_fixup_no_d0_pme,
//   pci_fixup_no_msi_no_pme, pci_fixup_d3cold_delay_1sec,
//   quirk_apple_poweroff_thunderbolt.
// - arch/x86/pci/fixup.c (GPL-2.0): pci_fixup_amd_ehci_pme,
//   pci_fixup_amd_fch_xhci_pme, amd_rp_pme_suspend, amd_rp_pme_resume,
//   asus_disable_nvme_d3cold, quirk_tuxeo_rp_d3.
// Linux kernel credits: see LICENSES.md.

//! The PCI fixups that change how a function sleeps: how long it needs after
//! a power change, whether it may enter D3 and from which states its PME
//! works. The one that needs methods of the firmware is here too. The fixups that
//! write registers are in `narf_bus::pci_fixup`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_aml::Value;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};

use crate::acpi_device_pm::{acpi_target_system_state, AcpiFirmware, Firmware};
use crate::pci_acpi::AcpiPciPlatform;
use crate::pci_bridge_d3::text;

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

/// `PCI_CLASS_STORAGE_IDE`, `PCI_CLASS_BRIDGE_PCI`,
/// `PCI_CLASS_MULTIMEDIA_HD_AUDIO`.
const CLASS_IDE: u32 = 0x0101;
const CLASS_PCI_BRIDGE: u32 = 0x0604;
const CLASS_HD_AUDIO: u32 = 0x0403;

/// `PCI_PM_D3HOT_WAIT` and `PCI_PM_D3COLD_WAIT`.
const D3HOT_WAIT_MS: u64 = crate::pci_pm::PCI_PM_D3HOT_WAIT_US / 1_000;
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

/// `pci_pm_d3hot_delay`: the least delay for every function, in ms.
static D3HOT_MIN_MS: AtomicU64 = AtomicU64::new(0);

/// The ports of the Intel 5000 chipsets and of ICH6 (`quirk_intel_pcie_pm`),
/// whose downstream functions have trouble with power changes.
fn slow_chipset(dev: &BusDevice) -> bool {
    dev.id.vendor == INTEL
        && matches!(dev.id.device, 0x25e2..=0x25e7 | 0x25f7..=0x25fa | 0x2601..=0x260b)
}

/// `quirk_intel_pcie_pm`: its effect on the whole machine.
pub(crate) fn note_slow_chipset(dev: &BusDevice) {
    if slow_chipset(dev) {
        D3HOT_MIN_MS.store(120, Ordering::Release);
    }
}

/// `dev->no_d1d2`.
pub(crate) fn no_d1d2(dev: &BusDevice) -> bool {
    slow_chipset(dev)
}

/// The delay of `pci_dev_d3_sleep`: `dev->d3hot_delay`, with what the firmware
/// says in place of the default.
pub(crate) fn d3hot_delay_ms(dev: &BusDevice, firmware: Option<u64>) -> u64 {
    let id = &dev.id;
    let default = firmware.unwrap_or(D3HOT_WAIT_MS);
    let own = match (id.vendor, id.device) {
        (INTEL, device) if NO_D3HOT_DELAY.contains(&device) => 0,
        // Needs longer to reset itself on the way to D0.
        (ATI, 0x6741) if (id.subsystem_vendor, id.subsystem_id) == (APPLE, 0x00e2) => {
            default.max(20)
        }
        (NVIDIA, _) if id.class >> 8 == CLASS_HD_AUDIO => default.max(20),
        (AMD, 0x15e0 | 0x15e1 | 0x1639) => default.max(20),
        _ => default,
    };
    own.max(D3HOT_MIN_MS.load(Ordering::Acquire))
}

/// `dev->d3cold_delay`.
pub(crate) fn d3cold_delay_ms(dev: &BusDevice, firmware: Option<u64>) -> u64 {
    match (dev.id.vendor, dev.id.device) {
        (0x5555, 0x0004) => 1_000,
        _ => firmware.unwrap_or(D3COLD_WAIT_MS),
    }
}

/// The names in the firmware that a fixup asks for.
#[derive(Clone, Debug, Default)]
struct Machine {
    system_vendor: String,
    board_name: String,
    bios_version: String,
}

impl Machine {
    fn read() -> Self {
        use narf_firmware_smbios as smbios;
        let mut system = [smbios::SmbiosSystem::ZERO];
        let mut board = [smbios::SmbiosBaseboard::ZERO];
        let mut bios = [smbios::SmbiosBios::ZERO];
        let mut machine = Self::default();
        if smbios::copy_system(&mut system) > 0 {
            machine.system_vendor = text(&system[0].manufacturer);
        }
        if smbios::copy_baseboard(&mut board) > 0 {
            machine.board_name = text(&board[0].product);
        }
        if smbios::copy_bios(&mut bios) > 0 {
            machine.bios_version = text(&bios[0].version);
        }
        machine
    }

    /// `asus_nvme_broken_d3cold_table`.
    fn breaks_nvme_d3cold(&self) -> bool {
        self.system_vendor.contains("ASUSTeK COMPUTER INC.")
            && ["304", "305", "306", "307"]
                .iter()
                .any(|v| self.bios_version.contains(&format!("B1400CEAE.{v}")))
    }

    /// `quirk_tuxeo_rp_d3_dmi_table`.
    fn hangs_with_ports_in_d3(&self) -> bool {
        self.system_vendor == "TUXEDO"
            && self.board_name == "APX958"
            && self.bios_version == "V1.00A00_20240108"
    }

    /// `x86_apple_machine`.
    fn is_apple(&self) -> bool {
        matches!(
            self.system_vendor.as_str(),
            "Apple Inc." | "Apple Computer, Inc."
        )
    }
}

/// `asus_disable_nvme_d3cold`: the port above the disk of the ASUS B1400 does
/// not get its power back with this firmware.
pub(crate) fn no_d3cold(dev: &BusDevice) -> bool {
    (dev.id.vendor, dev.id.device) == (INTEL, 0x9a09) && Machine::read().breaks_nvme_d3cold()
}

/// `quirk_tuxeo_rp_d3`: the root port above the signal processor, on a machine
/// that hangs when it wakes up with that port in D3.
fn above_tuxedo_processor(dev: &BusDevice) -> bool {
    Machine::read().hangs_with_ports_in_d3()
        && narf_bus::registry::devices()
            .iter()
            .filter(|d| (d.id.vendor, d.id.device) == (AMD, 0x1502))
            .any(|d| narf_bus::pci::root_port(d).is_some_and(|root| root.addr == dev.addr))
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
        AMD if id.class >> 8 == CLASS_PCI_BRIDGE => above_tuxedo_processor(dev),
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

/// `PCI_DEVICE_ID_INTEL_CACTUS_RIDGE_4C`.
const CACTUS_RIDGE_4C: u16 = 0x1547;

/// `quirk_apple_poweroff_thunderbolt`, at the end of the noirq phase: a Mac does
/// not cut the power of its Cactus Ridge controller in S3 by itself. Only the
/// firmware can turn it on again, so this is not for suspend-to-idle.
pub(crate) fn suspend_late(cap: &Cap<BusDeviceCap, Write>, dev: &BusDevice) {
    const ACPI_STATE_S1: u8 = 1;
    if (dev.id.vendor, dev.id.device) != (INTEL, CACTUS_RIDGE_4C)
        || acpi_target_system_state() <= ACPI_STATE_S1
        || !Machine::read().is_apple()
        || !narf_bus::pci_state::is_switch_upstream_port(dev)
    {
        return;
    }
    let platform = AcpiPciPlatform::new(cap, *dev);
    if let Some(bridge) = platform.as_ref().and_then(|p| p.companion()) {
        cut_thunderbolt_power(&Firmware, bridge.path(), |ms| {
            let deadline = narf_time::Deadline::after_ms(ms);
            let _ = narf_scheduler::responsive_spin_until(|| false, deadline);
        });
    }
}

/// The methods are there only on the machines that need them, and only below the
/// controller of the machine, not of a device outside.
fn cut_thunderbolt_power(firmware: &dyn AcpiFirmware, bridge: &str, wait: impl FnOnce(u64)) {
    let method = |name: &str| format!("{bridge}.DSB0.NHI0.{name}");
    let (sxio, sxfp, sxlv) = (method("SXIO"), method("SXFP"), method("SXLV"));
    if ![&sxio, &sxfp, &sxlv].iter().all(|m| firmware.exists(m)) {
        return;
    }
    let run = |method: &str, argument| {
        let _ = firmware.execute(method, &[Value::Integer(argument)]);
    };
    run(&sxio, 1);
    run(&sxfp, 0);
    wait(300);
    run(&sxlv, 0);
    run(&sxio, 0);
    run(&sxlv, 0);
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
        let nvme = function(0x144d, 0xa80a, 0x01_08_02);
        let hda = function(NVIDIA, 0x228b, 0x04_03_00);
        kt_assert_eq!(d3hot_delay_ms(&nvme, None), 10);
        kt_assert_eq!(d3hot_delay_ms(&nvme, Some(2)), 2);
        kt_assert_eq!(
            d3hot_delay_ms(&function(AMD, 0x1639, 0x0c_03_30), Some(2)),
            20
        );
        kt_assert_eq!(d3hot_delay_ms(&hda, None), 20);
        kt_assert_eq!(
            d3hot_delay_ms(&function(INTEL, 0x22b5, 0x0c_03_30), None),
            0
        );
        kt_assert_eq!(d3cold_delay_ms(&nvme, None), 100);
        kt_assert_eq!(d3cold_delay_ms(&nvme, Some(0)), 0);
        kt_assert_eq!(no_d1d2(&function(INTEL, 0x25e2, 0x06_04_00)), true);
        kt_assert_eq!(no_d1d2(&function(INTEL, 0x2640, 0x06_01_00)), false);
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

    fn sleep_fixups_by_machine() -> TestResult {
        let machine = |vendor: &str, board: &str, bios: &str| Machine {
            system_vendor: String::from(vendor),
            board_name: String::from(board),
            bios_version: String::from(bios),
        };
        let asus = |bios| machine("ASUSTeK COMPUTER INC.", "", bios).breaks_nvme_d3cold();
        kt_assert_eq!(asus("B1400CEAE.306"), true);
        kt_assert_eq!(asus("B1400CEAE.308"), false);
        let tuxedo = |bios| machine("TUXEDO", "APX958", bios).hangs_with_ports_in_d3();
        kt_assert_eq!(tuxedo("V1.00A00_20240108"), true);
        kt_assert_eq!(tuxedo("V1.00A00_20240109"), false);
        TestResult::Pass
    }
    kernel_test_in!("power/pci_pm", sleep_fixups_by_machine);

    /// `quirk_apple_poweroff_thunderbolt`: the calls and their order, and none on a
    /// controller without the methods.
    fn thunderbolt_power_of_a_mac() -> TestResult {
        use crate::acpi_device_pm::tests::{exec, Model, Obj};
        const SXIO: &str = "\\_SB.PCI0.P0P2.DSB0.NHI0.SXIO";
        const SXFP: &str = "\\_SB.PCI0.P0P2.DSB0.NHI0.SXFP";
        const SXLV: &str = "\\_SB.PCI0.P0P2.DSB0.NHI0.SXLV";
        let bridge = "\\_SB.PCI0.P0P2";
        let mut waited = 0;
        let some = Model::new(&[(SXIO, Obj::Method), (SXFP, Obj::Method)], &[]);
        cut_thunderbolt_power(&*some, bridge, |ms| waited += ms);
        kt_assert_eq!(some.taken().is_empty() && waited == 0, true);
        let all = Model::new(
            &[
                (SXIO, Obj::Method),
                (SXFP, Obj::Method),
                (SXLV, Obj::Method),
            ],
            &[],
        );
        cut_thunderbolt_power(&*all, bridge, |ms| waited += ms);
        kt_assert_eq!(waited, 300);
        let calls = [
            exec(SXIO, &[1]),
            exec(SXFP, &[0]),
            exec(SXLV, &[0]),
            exec(SXIO, &[0]),
            exec(SXLV, &[0]),
        ];
        kt_assert_eq!(all.taken() == calls, true);
        let machine = |vendor: &str| Machine {
            system_vendor: String::from(vendor),
            ..Machine::default()
        };
        kt_assert_eq!(machine("Apple Inc.").is_apple(), true);
        kt_assert_eq!(machine("Apple").is_apple(), false);
        TestResult::Pass
    }
    kernel_test_in!("power/pci_pm", thunderbolt_power_of_a_mac);
}
