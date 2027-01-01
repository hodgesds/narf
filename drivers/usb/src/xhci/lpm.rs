// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_calculate_lpm_timeout and what it
//   calls, xhci_get_timeout_no_hub_lpm, xhci_check_tier_policy,
//   calculate_max_exit_latency.
// - drivers/usb/host/xhci-hub.c (GPL-2.0): xhci_hub_control
//   (USB_PORT_FEAT_U1_TIMEOUT, USB_PORT_FEAT_U2_TIMEOUT).
// - drivers/usb/host/xhci-pci.c (GPL-2.0): xhci_pci_quirks
//   (XHCI_LPM_SUPPORT), xhci_find_lpm_incapable_ports.
// - drivers/usb/host/xhci-port.h (GPL-2.0): PORTPMSC of a USB 3 port.
// - drivers/usb/core/usb-acpi.c (GPL-2.0): usb_acpi_port_lpm_incapable.
//   Original authors: Sarah Sharp; Mathias Nyman
// Linux kernel credits: see LICENSES.md.

//! The controller's part of USB 3 link power management: how long a link stays
//! in U0 before its port moves it to U1 or U2, and the registers for it.
//! `usb3_lpm` does the rest.

use alloc::string::String;

use narf_aml::acpi_scan::{self, AcpiDevice};
use narf_aml::Value;

use super::l1::PORTPMSC;
use super::{Xhci, INTEL_VENDOR, VIA_VENDOR, VIA_VL805};

const ZHAOXIN_VENDOR: u16 = 0x1d17;

/// The device may not leave U0 (`USB3_LPM_DISABLED`).
pub(crate) const DISABLED: u8 = 0;
/// The port lets the device leave U0, but does not begin it itself
/// (`USB3_LPM_DEVICE_INITIATED`).
pub(crate) const DEVICE_INITIATED: u8 = 0xff;
/// `USB3_LPM_U1_MAX_TIMEOUT`, in microseconds.
const U1_MAX_TIMEOUT: u64 = 0x7f;
/// `USB3_LPM_U2_MAX_TIMEOUT`, in steps of 256 us.
const U2_MAX_TIMEOUT: u64 = 0xfe;
const U2_STEP_NS: u64 = 256 * 1000;

/// `UUID_USB_CONTROLLER_DSM` (ce2ee385-00e6-48cb-9f05-2edb927c4899), in the
/// byte order of a `_DSM`.
const PORT_DSM_GUID: [u8; 16] = [
    0x85, 0xe3, 0x2e, 0xce, 0xe6, 0x00, 0xcb, 0x48, 0x9f, 0x05, 0x2e, 0xdb, 0x92, 0x7c, 0x48, 0x99,
];
/// `USB_DSM_DISABLE_U1_U2_FOR_PORT`.
const DSM_DISABLE_U1_U2: u32 = 5;

/// A link state that is quick to leave.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum LowState {
    U1,
    U2,
}

/// How a controller with `XHCI_LPM_SUPPORT` picks the timeouts. No other
/// controller gets U1 or U2.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum LpmHost {
    /// `XHCI_INTEL_HOST`.
    Intel,
    /// `XHCI_ZHAOXIN_HOST`: as Intel, but only on root ports.
    Zhaoxin,
    /// The timeout is the exit latency of the system.
    Plain,
}

/// The exit latencies of one state for the link to a device
/// (`struct usb3_lpm_parameters`), in nanoseconds.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Latency {
    /// Maximum exit latency: for the host to wake the path and get an answer.
    pub(crate) mel: u32,
    /// From when the device begins the exit until its path is awake.
    pub(crate) pel: u32,
    /// From when the device begins the exit until it gets a packet.
    pub(crate) sel: u32,
    /// The exit latency of the device alone, from its BOS, in microseconds.
    pub(crate) exit_us: u16,
}

/// What moves through an endpoint, with the service interval in nanoseconds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Traffic {
    Control,
    Bulk,
    /// An interrupt endpoint that only notifies.
    Notification(u64),
    /// Any other interrupt endpoint, and an isochronous one.
    Periodic(u64),
}

impl Traffic {
    /// From the start of an endpoint descriptor.
    pub(crate) fn of(endpoint: &[u8; 7]) -> Self {
        let (attributes, interval) = (endpoint[3], endpoint[6]);
        // `xhci_service_interval_to_ns`.
        let interval = 125_000u64 << (interval.clamp(1, 16) - 1);
        match attributes & 3 {
            0 => Self::Control,
            2 => Self::Bulk,
            3 if attributes & 0x30 == 0x10 => Self::Notification(interval),
            _ => Self::Periodic(interval),
        }
    }

    pub(crate) fn interval_ns(self) -> Option<u64> {
        match self {
            Self::Control | Self::Bulk => None,
            Self::Notification(ns) | Self::Periodic(ns) => Some(ns),
        }
    }
}

/// `xhci_get_timeout_no_hub_lpm`. The values of the latencies have to fit into
/// SET_SEL.
pub(crate) fn device_initiated(state: LowState, latency: &Latency) -> u8 {
    let max = match state {
        LowState::U1 => 0xff,
        LowState::U2 => 0xffff,
    };
    let us = latency.sel.max(latency.pel).div_ceil(1000);
    if us <= max {
        DEVICE_INITIATED
    } else {
        DISABLED
    }
}

/// `xhci_calculate_intel_u1_timeout`.
fn intel_u1_ns(sel: u64, traffic: Traffic) -> u64 {
    match traffic {
        Traffic::Control | Traffic::Notification(_) => sel * 3,
        Traffic::Bulk => sel * 5,
        Traffic::Periodic(interval) => (interval * 105).div_ceil(100).max(sel * 2),
    }
}

/// `xhci_calculate_intel_u2_timeout`.
fn intel_u2_ns(latency: &Latency, traffic: Traffic) -> u64 {
    10_000_000
        .max(traffic.interval_ns().unwrap_or(0))
        .max(u64::from(latency.exit_us) * 1000)
}

impl LpmHost {
    /// The PCI controllers with `XHCI_LPM_SUPPORT`.
    pub(super) fn of(vendor: u16, device: u16) -> Option<Self> {
        match (vendor, device) {
            (INTEL_VENDOR, _) => Some(Self::Intel),
            (ZHAOXIN_VENDOR, _) => Some(Self::Zhaoxin),
            (VIA_VENDOR, VIA_VL805) => Some(Self::Plain),
            _ => None,
        }
    }

    /// `xhci_check_tier_policy`. The root hub is tier 1.
    pub(crate) fn allows_tier(self, tier: u32) -> bool {
        match self {
            Self::Intel => tier <= 3,
            Self::Zhaoxin => tier <= 2,
            Self::Plain => true,
        }
    }

    /// `xhci_call_host_update_timeout_for_endpoint`: the timeout that one
    /// endpoint wants, as a port takes it.
    pub(crate) fn endpoint_timeout(
        self,
        state: LowState,
        latency: &Latency,
        traffic: Traffic,
    ) -> u8 {
        let too_often = |interval| interval <= u64::from(latency.mel);
        if traffic.interval_ns().is_some_and(too_often) {
            return DISABLED;
        }
        let sel = u64::from(latency.sel);
        let (timeout, max) = match (state, self) {
            (LowState::U1, Self::Plain) => (sel.div_ceil(1000).max(1), U1_MAX_TIMEOUT),
            (LowState::U1, _) => (
                intel_u1_ns(sel, traffic).div_ceil(1000).max(1),
                U1_MAX_TIMEOUT,
            ),
            (LowState::U2, Self::Plain) => (sel.div_ceil(U2_STEP_NS), U2_MAX_TIMEOUT),
            (LowState::U2, _) => (
                intel_u2_ns(latency, traffic).div_ceil(U2_STEP_NS),
                U2_MAX_TIMEOUT,
            ),
        };
        if timeout <= max {
            timeout as u8
        } else {
            device_initiated(state, latency)
        }
    }
}

/// PORTPMSC with another timeout for `state`.
fn with_timeout(portpmsc: u32, state: LowState, timeout: u8) -> u32 {
    let shift = match state {
        LowState::U1 => 0,
        LowState::U2 => 8,
    };
    portpmsc & !(0xff << shift) | u32::from(timeout) << shift
}

/// Whether function 0 of a `_DSM`, which answered `mask`, names `function`
/// (`acpi_check_dsm`).
fn dsm_has(mask: &Value, function: u32) -> bool {
    let wanted = 1 | 1 << function;
    mask.as_integer() & wanted == wanted
}

/// `usb_acpi_get_companion_for_port` for root port `port` of the controller
/// `companion`: the root hub is the child 0 of the controller, and has the
/// ports as children.
fn root_port_object(devices: &[AcpiDevice], companion: &str, port: u8) -> Option<String> {
    let controller = acpi_scan::find(devices, companion)?;
    let hub = acpi_scan::find_child_device(devices, controller, 0, false)?;
    let is_port =
        |device: &&AcpiDevice| device.parent == Some(hub) && device.adr == Some(u64::from(port));
    devices.iter().find(is_port)?.handle.clone()
}

/// `usb_acpi_port_lpm_incapable` for the port `path`.
fn firmware_bars(path: &str) -> bool {
    let call = |function: u32| {
        let none = Value::Package(narf_aml::shared_vec());
        narf_aml::eval::evaluate_dsm(path, PORT_DSM_GUID, 0, u64::from(function), none).ok()
    };
    call(0).is_some_and(|mask| dsm_has(&mask, DSM_DISABLE_U1_U2))
        && matches!(call(DSM_DISABLE_U1_U2), Some(Value::Integer(1)))
}

impl Xhci {
    /// How this controller picks the timeouts, or `None` if no link of it goes
    /// into U1 or U2.
    pub(crate) fn lpm_host(&self) -> Option<LpmHost> {
        self.quirks.usb3_lpm
    }

    /// `lpm_incapable`: the firmware says that U1 and U2 do not work on root
    /// port `port`, because of the retimer there.
    pub(crate) fn root_port_bars_lpm(&self, port: u8) -> bool {
        let Some(companion) = self.function.acpi_companion() else {
            return false;
        };
        let devices = acpi_scan::scanned();
        devices
            .and_then(|devices| root_port_object(&devices, &companion, port))
            .is_some_and(|path| firmware_bars(&path))
    }

    /// Set the timeout of a USB 3 root port. False for any other port.
    pub(crate) fn set_root_port_timeout(&self, port: u8, state: LowState, timeout: u8) -> bool {
        let offset = self.port_reg(port, PORTPMSC);
        let Some(offset) = offset.filter(|_| self.port_protocol(port) == 3) else {
            return false;
        };
        // SAFETY: mapped MMIO; `port_reg` checked the port.
        let before = unsafe { self.mmio.read32(offset) };
        self.write_port_reg(offset, with_timeout(before, state, timeout));
        true
    }
}

#[cfg(feature = "kernel-test")]
#[path = "lpm_tests.rs"]
mod tests;
