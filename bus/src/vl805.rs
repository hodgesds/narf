// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/linux/pci_ids.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/include/linux/pci_ids.h
//   Original authors: The Linux PCI developers
// - drivers/pci/quirks.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/pci/quirks.c
//   Original authors: The Linux PCI developers
// - drivers/firmware/raspberrypi.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/firmware/raspberrypi.c
//   Original authors: Broadcom; Nicolas Saenz Julienne
// - drivers/usb/host/xhci-pci.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-pci.c
//   Original authors: Sarah Sharp; Mathias Nyman
// Modified for NARF. Attribution updated 2026-12-13.

//! VIA VL805 xHCI firmware-load quirk (Pi 4 USB, tracker #3565).
//!
//! The Pi 4's four USB-A ports are a VIA VL805 xHCI function
//! (`1106:3483`, class `0c0330`) behind the BCM2711 PCIe host
//! ([`crate::brcmstb`]). Enumeration is plain PCI: the host
//! bridge's `setup` asserts PERST#, the link trains, and the
//! downstream walk finds the function on bus 1 — there is no
//! DT or ACPI node for the VL805 itself (Linux binds it by PCI
//! class in `xhci-pci.c`, and so does NARF's class backstop;
//! the explicit ID match in the xHCI driver only pins the
//! binding ahead of the class walk). IRQ delivery is likewise
//! generic: the function's MSI capability is programmed with a
//! vector from the brcmstb internal MSI controller, with the
//! DT `interrupt-map` INTx route (pin A) as fallback — both
//! already wired in the xHCI probe.
//!
//! What is not generic is firmware. A PCI fundamental reset
//! (the PERST# pulse in `brcmstb::setup`) drops the VL805's
//! firmware on boards without a firmware EEPROM; the VideoCore
//! must reload it. Linux does this in a PCI final fixup
//! (`quirk_rpi4_vl805` in `drivers/pci/quirks.c`, calling
//! `rpi_firmware_init_vl805` in `drivers/firmware/raspberrypi.c`):
//! read the firmware-version dword at config offset `0x50`;
//! if it is non-zero the firmware is already running (EEPROM
//! boards, or a faulty `~0` read, which Linux deliberately
//! takes at face value) and nothing is sent. Otherwise send
//! the VideoCore a `RPI_FIRMWARE_NOTIFY_XHCI_RESET` property
//! carrying the function's PCI address, wait 200 µs, and
//! re-read the version. On a machine with no Raspberry Pi
//! firmware node the routine is a no-op, so a VL805 add-in
//! card elsewhere is unaffected.
//!
//! NARF mirrors that shape without a crate cycle: the mailbox
//! driver (`bcm2835_mbox` in `narf-drivers-platform`, which
//! owns the VideoCore property transport) registers a
//! [`FirmwareNotifier`] here when its DT probe finds the
//! firmware node linked to the mailbox; the xHCI probe calls
//! [`init_vl805`] before bring-up. No notifier registered —
//! non-Pi machine, ACPI boot, or a tree that does not state
//! the firmware link/`dma-ranges` — means no notify is sent
//! and bring-up proceeds exactly as before, as Linux proceeds
//! when the firmware node is absent. A notify failure is
//! likewise reported, not fatal to the probe: Linux's fixup
//! ignores the return value and lets xHCI registration fail
//! downstream if the firmware really is missing.
//!
//! Deliberately not in this slice (remainder on #3565):
//! - `XHCI_LPM_SUPPORT`, the other VL805 quirk in
//!   `xhci_pci_quirks`: NARF programs no U1/U2 LPM state
//!   (no PORTPMSC writes) on any controller, so there is
//!   nothing for the flag to enable yet; ports work without
//!   it, as they do in Linux with LPM disabled.
//! - `XHCI_TRB_OVERFETCH` needs no dummy page here: Linux
//!   segments are a full 4 KiB page of TRBs ending on a page
//!   boundary, while NARF transfer rings are 64 TRBs in a
//!   4 KiB allocation, so the VL805's up-to-four-TRB prefetch
//!   past the Link TRB stays inside the allocation. The xHCI
//!   driver const-asserts that geometry
//!   (`probe::transfer_ring_overfetch_safe`).
//! - DMA-address constraint enforcement for the brcmstb
//!   inbound viewport (the 3 GiB wrapper limit): xHCI DMA
//!   allocations are still unmasked, the allocator gap
//!   `brcmstb` already records.
//! - Port power/VBUS sequencing: the Pi 4 DT describes no
//!   regulator or power domain for the VL805 ports and Linux
//!   sequences none; PERST# plus this notify is the whole
//!   reset/power story.

use crate::device::{BusDevice, BusKind};
use narf_lib::sync::IrqSafeSpinLock;

/// `PCI_VENDOR_ID_VIA` (`include/linux/pci_ids.h`).
pub const PCI_VENDOR_ID_VIA: u16 = 0x1106;
/// `PCI_DEVICE_ID_VIA_VL805` (`drivers/usb/host/xhci-pci.c`).
pub const PCI_DEVICE_ID_VIA_VL805: u16 = 0x3483;
/// `VL805_PCI_CONFIG_VERSION_OFFSET`: the firmware-version
/// dword; zero means no firmware is running.
pub const VL805_PCI_CONFIG_VERSION_OFFSET: u64 = 0x50;

/// Whether `(vendor, device)` is a VL805.
pub const fn is_vl805(vendor: u16, device: u16) -> bool {
    vendor == PCI_VENDOR_ID_VIA && device == PCI_DEVICE_ID_VIA_VL805
}

/// The `dev_addr` word of `RPI_FIRMWARE_NOTIFY_XHCI_RESET`:
/// `bus << 20 | PCI_SLOT(devfn) << 15 | PCI_FUNC(devfn) << 12`
/// (Linux `rpi_firmware_init_vl805`). The Pi 4's VL805 at
/// 01:00.0 encodes as `1 << 20`.
pub const fn dev_addr(bus: u8, devfn: u8) -> u32 {
    ((bus as u32) << 20) | (((devfn >> 3) as u32) << 15) | (((devfn & 0x7) as u32) << 12)
}

/// Sends `RPI_FIRMWARE_NOTIFY_XHCI_RESET` for `dev_addr` over
/// the VideoCore property channel. Registered by the mailbox
/// driver; `Err(())` is any transport/firmware failure (the
/// caller logs the outcome, the detail stays with the
/// transport's own error type).
pub type FirmwareNotifier = fn(dev_addr: u32) -> Result<(), ()>;

static NOTIFIER: IrqSafeSpinLock<Option<FirmwareNotifier>> = IrqSafeSpinLock::new(None);

/// Register the firmware notifier. Called once by the mailbox
/// DT probe when the tree states the firmware link and the
/// `dma-ranges` alias the property transport needs; a second
/// registration replaces the first (one VideoCore per SoC).
pub fn register_firmware_notifier(notifier: FirmwareNotifier) {
    *NOTIFIER.lock() = Some(notifier);
}

/// Whether a notifier is registered (diagnostics/fixtures).
pub fn firmware_notifier_registered() -> bool {
    NOTIFIER.lock().is_some()
}

/// What [`init_vl805`] decided, for the probe log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Not a VL805; nothing was read or sent.
    NotVl805,
    /// Firmware already running (version dword non-zero,
    /// including Linux's take-`~0`-at-face-value case).
    AlreadyLoaded { version: u32 },
    /// No firmware notifier registered: not a Pi firmware
    /// machine as far as the tree states, so no notify was
    /// sent (Linux: no firmware node, return 0).
    NoFirmwareInterface,
    /// Notify sent; `version` is the dword re-read after the
    /// startup wait, whatever it now holds.
    Notified { version: u32 },
    /// The notify transaction failed.
    NotifyFailed,
}

/// The pure decision of `rpi_firmware_init_vl805`, split out
/// for fixtures: a non-zero version never notifies, a zero
/// version notifies only when a firmware interface exists.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    AlreadyLoaded,
    Notify,
    NoFirmwareInterface,
}

pub const fn plan(version: u32, notifier_registered: bool) -> Plan {
    if version != 0 {
        Plan::AlreadyLoaded
    } else if notifier_registered {
        Plan::Notify
    } else {
        Plan::NoFirmwareInterface
    }
}

/// `rpi_firmware_init_vl805` for one enumerated function:
/// version check, notify, 200 µs startup wait
/// (`usleep_range(200, 1000)`; the lower bound, as the wait
/// only has to cover firmware startup before the re-read),
/// version re-read. Safe to call on any device; non-VL805
/// functions return [`Outcome::NotVl805`] untouched.
pub fn init_vl805(device: &BusDevice) -> Outcome {
    if !is_vl805(device.id.vendor, device.id.device) {
        return Outcome::NotVl805;
    }
    let version =
        crate::pci_cfg::read32(device, VL805_PCI_CONFIG_VERSION_OFFSET).unwrap_or(u32::MAX);
    let notifier = *NOTIFIER.lock();
    match plan(version, notifier.is_some()) {
        Plan::AlreadyLoaded => Outcome::AlreadyLoaded { version },
        Plan::NoFirmwareInterface => Outcome::NoFirmwareInterface,
        Plan::Notify => {
            let addr = match device.kind {
                BusKind::Pcie { addr, .. } => addr,
                _ => return Outcome::NoFirmwareInterface,
            };
            let Some(notifier) = notifier else {
                return Outcome::NoFirmwareInterface;
            };
            let devfn = (addr.device << 3) | addr.function;
            if notifier(dev_addr(addr.bus, devfn)).is_err() {
                return Outcome::NotifyFailed;
            }
            let _ =
                narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_us(200));
            let version =
                crate::pci_cfg::read32(device, VL805_PCI_CONFIG_VERSION_OFFSET).unwrap_or(u32::MAX);
            Outcome::Notified { version }
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "vl805_tests.rs"]
mod tests;
