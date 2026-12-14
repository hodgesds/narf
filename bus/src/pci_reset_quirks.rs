// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reset quirks: drivers/pci/quirks.c (pci_dev_reset_methods[],
// pci_dev_specific_reset, nvme_disable_and_flr, delay_250ms_after_flr,
// reset_qualcomm_wlan, quirk_no_bus_reset, quirk_nvidia_no_bus_reset).
// Linux kernel credits: see LICENSES.md.

//! Device reset quirks: the `device_specific` reset method
//! (`pci_dev_specific_reset` over `pci_dev_reset_methods[]`) and the
//! functions a secondary bus reset must not reach
//! (`PCI_DEV_FLAGS_NO_BUS_RESET`).
//!
//! The `device_specific` table carries only the entries for devices
//! NARF drives: NVMe controllers (the NVMe driver binds by class), the
//! WCN6855 (ath11k) and the WCN7850 (ath12k, whose admission probe
//! binds the function). LINUX-GAP: the Intel 82599 VF, Ivy Bridge IGD,
//! Chelsio T4, HiNIC VF and SDX62/SDX65 modem entries are left out: no
//! NARF driver binds those functions. The no-bus-reset list is
//! Linux's whole list: it only refuses a reset.

use crate::device::BusDevice;
use crate::pci_cfg;
use crate::pci_driver_core::PciOpError;
use crate::pci_reset::{reset_flr, sleep_ms};

const VENDOR_INTEL: u16 = 0x8086;
const VENDOR_SAMSUNG: u16 = 0x144d;
const VENDOR_SOLIDIGM: u16 = 0x025e;
const VENDOR_QCOM: u16 = 0x17cb;
const VENDOR_ATHEROS: u16 = 0x168c;
const VENDOR_NVIDIA: u16 = 0x10de;
const VENDOR_CAVIUM: u16 = 0x177d;
const VENDOR_TI: u16 = 0x104c;
const VENDOR_ASMEDIA: u16 = 0x1b21;

/// `PCI_COMMAND_MEMORY`.
const COMMAND_MEMORY: u16 = 0x0002;

type ResetFn = fn(&BusDevice, bool) -> Result<(), PciOpError>;

/// `pci_dev_reset_methods[]`, for the devices NARF drives.
const DEV_RESET_METHODS: [(u16, u16, ResetFn); 6] = [
    (VENDOR_SAMSUNG, 0xa804, nvme_disable_and_flr),
    (VENDOR_INTEL, 0x0953, delay_250ms_after_flr),
    (VENDOR_INTEL, 0x0a54, delay_250ms_after_flr),
    (VENDOR_SOLIDIGM, 0xf1ac, delay_250ms_after_flr),
    (VENDOR_QCOM, 0x1103, reset_qualcomm_wlan),
    (VENDOR_QCOM, 0x1107, reset_qualcomm_wlan),
];

/// `pci_dev_specific_reset`: the first entry matching the function
/// decides; `-ENOTTY` without one.
pub(crate) fn dev_specific_reset(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    DEV_RESET_METHODS
        .iter()
        .find(|(vendor, id, _)| *vendor == device.id.vendor && *id == device.id.device)
        .map_or(Err(PciOpError::NotSupported), |(_, _, reset)| {
            reset(device, probe)
        })
}

/// `PCI_DEV_FLAGS_NO_BUS_RESET`, as `quirk_no_bus_reset` and
/// `quirk_nvidia_no_bus_reset` set it.
pub(crate) fn no_bus_reset(device: &BusDevice) -> bool {
    let (vendor, id) = (device.id.vendor, device.id.device);
    match vendor {
        // GB10 root ports, and the GPUs with `(device & 0xffc0) == 0x2340`.
        VENDOR_NVIDIA => matches!(id, 0x22ce | 0x22d0) || id & 0xffc0 == 0x2340,
        // AR9xxx / QCA988x.
        VENDOR_ATHEROS => matches!(id, 0x0030 | 0x0032 | 0x003c | 0x0033 | 0x0034 | 0x003e),
        // WCN6855, WCN7850, SDX62 / SDX65.
        VENDOR_QCOM => matches!(id, 0x1103 | 0x1107 | 0x0308),
        VENDOR_CAVIUM => id == 0xa100,
        VENDOR_TI => id == 0xb005,
        VENDOR_ASMEDIA => id == 0x1164,
        // DG1.
        VENDOR_INTEL => id == 0x4905,
        _ => false,
    }
}

/// `pci_resource_start(dev, 0)` as the BAR register holds it.
fn bar0_start(device: &BusDevice) -> u64 {
    let Some(lo) = pci_cfg::read32(device, 0x10).filter(|&v| v != u32::MAX) else {
        return 0;
    };
    if lo & 1 != 0 {
        return u64::from(lo & !0x3);
    }
    let mut start = u64::from(lo & !0xf);
    if (lo >> 1) & 3 == 2 {
        start |= u64::from(pci_cfg::read32(device, 0x14).unwrap_or(0)) << 32;
    }
    start
}

/// `nvme_disable_and_flr`: disable the controller (without a shutdown
/// notification) and wait for CSTS.RDY to clear before the FLR, so the
/// FLR does not land on a controller still fetching commands.
fn nvme_disable_and_flr(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    const CLASS_STORAGE_EXPRESS: u32 = 0x01_08_02;
    const REG_CAP: u64 = 0x00;
    const REG_CC: u64 = 0x14;
    const REG_CSTS: u64 = 0x1c;
    const CC_ENABLE: u32 = 1;
    const CC_SHN_MASK: u32 = 3 << 14;
    const CSTS_RDY: u32 = 1;
    if device.id.class != CLASS_STORAGE_EXPRESS
        || reset_flr(device, true).is_err()
        || bar0_start(device) == 0
    {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    // SAFETY: the reset holds the function's device lock, and its driver
    // (if any) has quiesced it in `reset_prepare`.
    let Ok(bar) = (unsafe { crate::bar::map_bar_control(device, 0) }) else {
        return Err(PciOpError::NotSupported);
    };
    if bar.len < REG_CSTS + 4 {
        return Err(PciOpError::NotSupported);
    }
    let cmd = pci_cfg::read16(device, 0x04).unwrap_or(0);
    pci_cfg::write16(device, 0x04, cmd | COMMAND_MEMORY);
    // SAFETY: CAP, CC and CSTS lie inside the mapped BAR (checked above).
    let cc = unsafe { bar.read32(REG_CC) };
    if cc & CC_ENABLE != 0 {
        // SAFETY: as above.
        let cap = unsafe { bar.read32(REG_CAP) };
        // SAFETY: as above.
        unsafe { bar.write32(REG_CC, cc & !(CC_SHN_MASK | CC_ENABLE)) };
        // CAP.TO, in 500 ms units.
        let deadline = narf_time::Deadline::after_ms((u64::from((cap >> 24) & 0xff) + 1) * 500);
        // SAFETY: as above.
        while unsafe { bar.read32(REG_CSTS) } & CSTS_RDY != 0 {
            sleep_ms(100);
            if deadline.expired() {
                break;
            }
        }
    }
    // Linux ignores pcie_flr's result here.
    let _ = reset_flr(device, false);
    Ok(())
}

/// `delay_250ms_after_flr`: an FLR, then 250 ms for controllers that
/// answer config reads before they are ready.
fn delay_250ms_after_flr(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    if probe {
        return reset_flr(device, true);
    }
    let _ = reset_flr(device, false);
    sleep_ms(250);
    Ok(())
}

/// `reset_qualcomm_wlan`: pulse the SoC global reset through BAR 0, wait
/// for the link to answer again, then clear a leftover MHI SYSERR.
fn reset_qualcomm_wlan(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    const SOC_GLOBAL_RESET: u64 = 0x3008;
    const SOC_GLOBAL_RESET_V: u32 = 1;
    const MHICTRL: u64 = 0x38;
    const MHICTRL_RESET_MASK: u32 = 0x2;
    if probe {
        return Ok(());
    }
    // `pdev->current_state != PCI_D0`: the PM control register's state,
    // unreadable counting as not D0.
    if let Some(pm) = pci_cfg::find_cap(device, pci_cfg::CAP_ID_PM) {
        match pci_cfg::read16(device, pm + 4) {
            Some(csr) if csr != u16::MAX && csr & 3 == 0 => {}
            _ => return Err(PciOpError::Invalid),
        }
    }
    let cmd = pci_cfg::read16(device, 0x04).unwrap_or(0);
    // SAFETY: the reset holds the function's device lock, and its driver
    // (if any) has quiesced it in `reset_prepare`.
    let bar = match unsafe { crate::bar::map_bar_control(device, 0) } {
        Ok(bar) if bar.len >= SOC_GLOBAL_RESET + 4 => bar,
        _ => return Err(PciOpError::NoDevice),
    };
    pci_cfg::write16(device, 0x04, cmd | COMMAND_MEMORY);
    let result = (|| {
        // SAFETY: both registers lie inside the mapped BAR (checked above).
        let read = |off| unsafe { bar.read32(off) };
        // SAFETY: as above.
        let write = |off, v| unsafe { bar.write32(off, v) };
        let val = read(SOC_GLOBAL_RESET);
        if val == u32::MAX {
            return Err(PciOpError::NoDevice);
        }
        write(SOC_GLOBAL_RESET, val | SOC_GLOBAL_RESET_V);
        read(SOC_GLOBAL_RESET);
        sleep_ms(10);
        write(SOC_GLOBAL_RESET, val & !SOC_GLOBAL_RESET_V);
        read(SOC_GLOBAL_RESET);
        sleep_ms(10);
        // read_poll_timeout: every 20 ms, up to 5 s, one last read after.
        let deadline = narf_time::Deadline::after_ms(5_000);
        loop {
            if read(SOC_GLOBAL_RESET) != u32::MAX {
                break;
            }
            if deadline.expired() {
                if read(SOC_GLOBAL_RESET) != u32::MAX {
                    break;
                }
                return Err(PciOpError::TimedOut);
            }
            sleep_ms(20);
        }
        write(MHICTRL, MHICTRL_RESET_MASK);
        read(MHICTRL);
        sleep_ms(10);
        Ok(())
    })();
    pci_cfg::write16(device, 0x04, cmd);
    result
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn fixture(vendor: u16, device: u16, class: u32) -> BusDevice {
        let addr = crate::addr::PcieAddr::new(0x7f47, 0, 3, 0);
        BusDevice {
            addr: crate::addr::BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor,
                device,
                class,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                // Unmapped: every config read is absent.
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    /// The `device_specific` probe follows the first matching entry:
    /// the WCN6855 and WCN7850 always probe in; the NVMe entries need
    /// an FLR capability (unreadable here); anything else is `-ENOTTY`.
    fn smoke_pci_reset_quirks_device_specific() -> TestResult {
        for id in [0x1103, 0x1107] {
            if dev_specific_reset(&fixture(VENDOR_QCOM, id, 0x028000), true) != Ok(()) {
                return TestResult::Fail("Qualcomm WLAN must probe device_specific");
            }
        }
        for (vendor, id) in [
            (VENDOR_SAMSUNG, 0xa804),
            (VENDOR_INTEL, 0x0953),
            (VENDOR_SOLIDIGM, 0xf1ac),
            (VENDOR_QCOM, 0x1109),
            (0x1425, 0x4401),
        ] {
            let d = fixture(vendor, id, 0x01_08_02);
            if dev_specific_reset(&d, true) != Err(PciOpError::NotSupported) {
                return TestResult::Fail("device_specific probed in without a usable method");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_reset_quirks_device_specific);

    /// `quirk_no_bus_reset` / `quirk_nvidia_no_bus_reset` membership.
    fn smoke_pci_reset_quirks_no_bus_reset() -> TestResult {
        let marked = [
            (VENDOR_ATHEROS, 0x0030),
            (VENDOR_ATHEROS, 0x003e),
            (VENDOR_QCOM, 0x1103),
            (VENDOR_NVIDIA, 0x2342),
            (VENDOR_NVIDIA, 0x22ce),
            (VENDOR_ASMEDIA, 0x1164),
            (VENDOR_INTEL, 0x4905),
        ];
        let unmarked = [
            (VENDOR_ATHEROS, 0x0031),
            (VENDOR_NVIDIA, 0x2380),
            (VENDOR_INTEL, 0x0953),
            (VENDOR_ASMEDIA, 0x1166),
        ];
        if marked
            .iter()
            .any(|&(v, d)| !no_bus_reset(&fixture(v, d, 0)))
            || unmarked
                .iter()
                .any(|&(v, d)| no_bus_reset(&fixture(v, d, 0)))
        {
            return TestResult::Fail("no-bus-reset list differs from quirks.c");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_reset_quirks_no_bus_reset);
}
