// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Hub class driver — clean-room.
//!
//! Reference: **"Universal Serial Bus Specification Revision 2.0"
//! Chapter 11** ("Hub Specification"), USB-IF (free PDF, usb.org).
//! Section numbers below (`§11.x`) refer to that chapter.
//!   <https://www.usb.org/document-library/usb-20-specification>
//!   <https://www.usb.org/document-library/usb-32-revision-11-june-2022>
//!
//! ## Protocol shape
//!
//! Hubs identify by Class 0x09. The interesting verbs are
//! class-specific control requests on the default control
//! endpoint:
//!
//! | bRequest        | wValue          | wIndex   | direction |
//! |-----------------|-----------------|----------|-----------|
//! | GET_DESCRIPTOR  | (Hub<<8)        | 0        | IN        |
//! | SET_FEATURE     | PORT_RESET      | port     | OUT       |
//! | SET_FEATURE     | PORT_POWER      | port     | OUT       |
//! | CLEAR_FEATURE   | C_PORT_RESET    | port     | OUT       |
//! | GET_STATUS      | 0               | port     | IN (4 B)  |
//!
//! `bmRequestType` is `Class | Other | Host-to-Device` (0x23) for
//! port SET/CLEAR FEATURE, and `Class | Other | Device-to-Host`
//! (0xA3) for GET_STATUS. For hub-wide GET_DESCRIPTOR it's
//! `Class | Device | Device-to-Host` (0xA0).
//!
//! ## Stage cut
//!
//! - GET_DESCRIPTOR(Hub) for USB 2.0, or the 12-byte SuperSpeed hub descriptor.
//! - SET_HUB_DEPTH before powering the downstream ports of a SuperSpeed hub.
//! - SET_FEATURE(PORT_POWER) for every downstream port.
//! - GET_STATUS / SET_FEATURE(PORT_RESET) drive the per-port
//!   reset that the xHCI hot-plug walker normally does at the
//!   root-hub level. The same flow applies to children behind a
//!   USB hub.
//!
//! Cascading enumeration (xHCI Address Device for downstream
//! devices) lands when the xHCI driver gains route-string-aware
//! `address_device` (currently it hard-codes the root-hub port).

extern crate alloc;

use alloc::vec::Vec;

use crate::xhci::{self, EndpointConfig, EndpointKind, PortSpeed, Topology, Xhci};

// ── Class triple ───────────────────────────────────────────────────

pub const HUB_INTERFACE_CLASS: u8 = 0x09;

/// High-speed hub device protocol: one shared Transaction Translator.
pub const HUB_PROTOCOL_SINGLE_TT: u8 = 0x01;
/// High-speed hub device protocol: one Transaction Translator per port.
pub const HUB_PROTOCOL_MULTI_TT: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HubRequest {
    kind: u8,
    code: u8,
    value: u16,
    index: u16,
}

// The same attach sequence runs against xHCI and the firmware model. Keep
// requests at the wire boundary so tests observe the selected hub mode.
trait HubTransport: Sync {
    fn read<'a>(
        &'a self,
        slot: u8,
        request: HubRequest,
        data: &'a mut [u8],
    ) -> impl core::future::Future<Output = Result<usize, xhci::XhciError>> + Send + 'a;

    fn write(
        &self,
        slot: u8,
        request: HubRequest,
    ) -> impl core::future::Future<Output = Result<usize, xhci::XhciError>> + Send;

    /// Add the hub's status-change interrupt-IN endpoint to the slot.
    fn configure_status(
        &self,
        slot: u8,
        endpoint: EndpointConfig,
    ) -> impl core::future::Future<Output = Result<(), xhci::XhciError>> + Send;

    /// Submit (or resubmit) the status-change transfer of `len` bytes.
    fn arm_status(&self, slot: u8, dci: u8, len: u32) -> Result<(), xhci::XhciError>;
}

impl HubTransport for Xhci {
    async fn read<'a>(
        &'a self,
        slot: u8,
        request: HubRequest,
        data: &'a mut [u8],
    ) -> Result<usize, xhci::XhciError> {
        self.control_in(
            slot,
            request.kind,
            request.code,
            request.value,
            request.index,
            data,
        )
        .await
    }

    async fn write(&self, slot: u8, request: HubRequest) -> Result<usize, xhci::XhciError> {
        self.control_out(
            slot,
            request.kind,
            request.code,
            request.value,
            request.index,
            &[],
        )
        .await
    }

    async fn configure_status(
        &self,
        slot: u8,
        endpoint: EndpointConfig,
    ) -> Result<(), xhci::XhciError> {
        self.configure_endpoints(slot, &[endpoint]).await
    }

    fn arm_status(&self, slot: u8, dci: u8, len: u32) -> Result<(), xhci::XhciError> {
        self.arm_interrupt_in(slot, dci, len).map(|_| ())
    }
}

#[path = "hub_ssp.rs"]
mod ssp;

#[cfg(feature = "kernel-test")]
#[path = "hub_tests.rs"]
mod tests;

// ── Class-specific request encodings ───────────────────────────────

/// Standard `GET_DESCRIPTOR` (§11.24.2.5) targeting the hub
/// descriptor type.
pub const HUB_DESC_TYPE: u8 = 0x29;
const SS_HUB_DESC_TYPE: u8 = 0x2a;
const SS_HUB_DESC_LEN: usize = 12;
const REQ_SET_HUB_DEPTH: u8 = 12;
/// `USB_PORT_FEAT_LINK_STATE`, with the state in the high byte of the index.
const PORT_LINK_STATE: u16 = 5;
/// `USB_PORT_FEAT_REMOTE_WAKE_MASK`, with the events in the high byte of the
/// index: connect, disconnect and over-current.
const PORT_REMOTE_WAKE_MASK: u16 = 27;
const WAKE_ON_EVERYTHING: u16 = 0b111 << 8;
/// `USB_SS_PORT_LS_U0` and `USB_SS_PORT_LS_U3`, and their place in the port
/// status.
const LINK_U0: u16 = 0;
const LINK_U3: u16 = 3;
/// `USB_SS_PORT_LS_SS_INACTIVE` and `USB_SS_PORT_LS_COMP_MOD`: the link
/// hangs, and only a warm reset frees it.
const LINK_INACTIVE: u16 = 6;
const LINK_COMPLIANCE: u16 = 10;
const PSTAT_LINK_SHIFT: u32 = 5;
const PSTAT_LINK_MASK: u32 = 0xf;

// `bmRequestType` discriminators.
pub const RT_HOST_TO_DEV_CLASS_OTHER: u8 = 0x23;
pub const RT_DEV_TO_HOST_CLASS_OTHER: u8 = 0xA3;
pub const RT_DEV_TO_HOST_CLASS_DEVICE: u8 = 0xA0;

// `bRequest` values (§11.24.2).
pub const REQ_GET_STATUS: u8 = 0x00;
pub const REQ_CLEAR_FEATURE: u8 = 0x01;
pub const REQ_SET_FEATURE: u8 = 0x03;
pub const REQ_GET_DESCRIPTOR: u8 = 0x06;

// Port features (§11.24.2.7.2 Table 11-17).
pub const PORT_CONNECTION: u16 = 0;
pub const PORT_ENABLE: u16 = 1;
pub const PORT_SUSPEND: u16 = 2;
pub const PORT_OVER_CURRENT: u16 = 3;
pub const PORT_RESET: u16 = 4;
pub const PORT_POWER: u16 = 8;
pub const PORT_LOW_SPEED: u16 = 9;
pub const C_PORT_CONNECTION: u16 = 16;
pub const C_PORT_ENABLE: u16 = 17;
pub const C_PORT_SUSPEND: u16 = 18;
pub const C_PORT_OVER_CURRENT: u16 = 19;
pub const C_PORT_RESET: u16 = 20;
/// PORT_TEST (USB 2.0 Table 11-17): put a downstream port into
/// a compliance test mode; wIndex carries the port in the low
/// byte and the test selector in the high byte.
pub const PORT_TEST: u16 = 21;
/// `USB_PORT_FEAT_BH_PORT_RESET`, a warm reset, and the changes of a
/// SuperSpeed port.
const BH_PORT_RESET: u16 = 28;
const C_BH_PORT_RESET: u16 = 29;
const C_PORT_LINK_STATE: u16 = 25;
const C_PORT_CONFIG_ERROR: u16 = 26;

/// `PORT_RESET_TRIES`, `HUB_SHORT_RESET_TIME`, `HUB_BH_RESET_TIME`,
/// `HUB_LONG_RESET_TIME` and `HUB_RESET_TIMEOUT`.
const RESET_TRIES: usize = 5;
const SHORT_RESET_MS: u64 = 10;
const BH_RESET_MS: u64 = 50;
const LONG_RESET_MS: u64 = 200;
const RESET_TIMEOUT_MS: u64 = 800;
/// `DETECT_DISCONNECT_TRIES`, 20 ms apart: a hanging link may only be a device
/// that is being unplugged.
const DETECT_DISCONNECT_TRIES: usize = 5;
const DETECT_DISCONNECT_MS: u64 = 20;

/// How long a request to a port waits for the control endpoint.
const PORT_REQUEST_MS: u64 = 2_000;

/// Compliance test selector for [`PORT_TEST`] (USB 2.0
/// §11.24.2.13 Table 11-24; Linux `include/linux/usb/ch11.h`
/// `USB_TEST_*`). Test equipment only: entering a mode takes
/// the port out of normal operation until a hub reset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum PortTestMode {
    /// Test_J: downstream J state.
    J = 1,
    /// Test_K: downstream K state.
    K = 2,
    /// Test_SE0_NAK: SE0, NAKs IN tokens.
    Se0Nak = 3,
    /// Test_Packet: repeated test packet.
    Packet = 4,
    /// Test_Force_Enable: enable upstream-facing port.
    ForceEnable = 5,
}

/// wIndex for SET_FEATURE(PORT_TEST): selector in bits 15:8,
/// port in bits 7:0. Port 0 is not a downstream port.
pub fn port_test_index(port: u8, mode: PortTestMode) -> Option<u16> {
    if port == 0 {
        return None;
    }
    Some(((mode as u16) << 8) | u16::from(port))
}

// Transaction Translator requests (USB 2.0 §11.24.2.2-11.24.2.4,
// Linux `include/linux/usb/ch11.h` HUB_*_TT). Split-transaction
// errors behind a high-speed hub leave the TT holding a stale
// buffer; Linux clears it with CLEAR_TT_BUFFER on the error path
// (`usb_clear_tt_buffer`, drivers/usb/core/hub.c). NARF had no
// TT request encodings at all (tracker #3747 gap 5).
pub const REQ_CLEAR_TT_BUFFER: u8 = 8;
pub const REQ_RESET_TT: u8 = 9;
pub const REQ_GET_TT_STATE: u8 = 10;
pub const REQ_STOP_TT: u8 = 11;

/// Endpoint type field of CLEAR_TT_BUFFER's wValue (USB 2.0
/// §11.24.2.2 Table 11-15 note: 00 control, 01 isochronous,
/// 10 bulk, 11 interrupt).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum TtEndpointType {
    Control = 0,
    Isochronous = 1,
    Bulk = 2,
    Interrupt = 3,
}

/// One TT class request ready for the control endpoint.
/// `kind` is the bmRequestType, `code` the bRequest.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TtRequest {
    pub kind: u8,
    pub code: u8,
    pub value: u16,
    pub index: u16,
}

/// Build CLEAR_TT_BUFFER for one split-transaction endpoint.
///
/// wValue layout (USB 2.0 §11.24.2.3, Linux `usb_hub_clear_tt_buffer`):
/// direction bit15, endpoint type bits12:11, device address
/// bits10:4, endpoint number bits3:0. wIndex is the TT port
/// (the downstream port for multi-TT hubs, 1 for single-TT).
/// Refuses an address or endpoint number that does not fit, or TT
/// port 0.
pub fn clear_tt_buffer_request(
    device_address: u8,
    endpoint: u8,
    ep_type: TtEndpointType,
    direction_in: bool,
    tt_port: u16,
) -> Option<TtRequest> {
    if device_address > 127 || endpoint > 15 || tt_port == 0 {
        return None;
    }
    let value = ((direction_in as u16) << 15)
        | ((ep_type as u16) << 11)
        | ((device_address as u16) << 4)
        | endpoint as u16;
    Some(TtRequest {
        kind: RT_HOST_TO_DEV_CLASS_OTHER,
        code: REQ_CLEAR_TT_BUFFER,
        value,
        index: tt_port,
    })
}

/// Build RESET_TT / STOP_TT (OUT) or GET_TT_STATE (IN) for a TT
/// port. wValue is 0 for all three (USB 2.0 §11.24.2.3/11.24.2.4);
/// GET_TT_STATE returns the TT state block on the data stage.
pub fn tt_port_request(code: u8, tt_port: u16) -> Option<TtRequest> {
    if tt_port == 0 {
        return None;
    }
    let kind = match code {
        REQ_RESET_TT | REQ_STOP_TT => RT_HOST_TO_DEV_CLASS_OTHER,
        REQ_GET_TT_STATE => RT_DEV_TO_HOST_CLASS_OTHER,
        _ => return None,
    };
    Some(TtRequest {
        kind,
        code,
        value: 0,
        index: tt_port,
    })
}

/// One walk of a hub's downstream ports
/// ([`UsbHub::walk_downstream_ports`]); bit N of each mask is port N.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortWalk {
    /// Ports with a device connected, in port order.
    pub connected: Vec<u8>,
    /// Ports whose status was read.
    pub read: u64,
    /// Ports the hub reports powered.
    pub powered: u64,
    /// Ports reporting `C_PORT_OVER_CURRENT`.
    pub over_current: u64,
    /// Ports that are on (`PORT_ENABLE`).
    pub enabled: u64,
    /// Connected ports that went off since the last walk. The device there
    /// was replaced, or lost its power.
    pub dropped: u64,
    /// Ports reporting `C_PORT_CONNECTION`. A USB 3 port turns itself on, so
    /// the device there may be another one, or need a new address.
    pub reconnected: u64,
}

/// Port change bits (status word bits 16..) the walk acknowledges, with
/// the feature that clears each (Linux `port_event` /
/// `hub_port_connect_change`). Bits 21..23 are the USB 3.x hub's
/// C_BH_PORT_RESET / C_PORT_LINK_STATE / C_PORT_CONFIG_ERROR (USB 3.2
/// §10.16.2.6), reserved zero on a USB 2.0 hub. C_PORT_SUSPEND stays set
/// for the remote-wakeup watch (`suspend_change_set`), which owns it.
const WALK_ACKED_CHANGES: [(u32, u16); 7] = [
    (1 << 16, C_PORT_CONNECTION),
    (1 << 17, C_PORT_ENABLE),
    (1 << 19, C_PORT_OVER_CURRENT),
    (1 << 20, C_PORT_RESET),
    (1 << 21, C_BH_PORT_RESET),
    (1 << 22, C_PORT_LINK_STATE),
    (1 << 23, C_PORT_CONFIG_ERROR),
];
/// Hub features C_HUB_LOCAL_POWER / C_HUB_OVER_CURRENT (§11.24.2,
/// Table 11-17) and the hub-recipient request type.
const C_HUB_LOCAL_POWER: u16 = 0;
const C_HUB_OVER_CURRENT: u16 = 1;
const RT_HOST_TO_DEV_CLASS_DEVICE: u8 = 0x20;
/// Linux `hub->buffer` is 8 bytes: the status-change transfer is
/// `min(wMaxPacketSize, 8)` (`hub_configure`).
const STATUS_BUFFER_BYTES: u16 = 8;

// Port status word bits (§11.24.2.7.1 Table 11-15).
pub const PSTAT_CONNECTION: u16 = 1 << 0;
pub const PSTAT_ENABLE: u16 = 1 << 1;
pub const PSTAT_SUSPEND: u16 = 1 << 2;
pub const PSTAT_OVER_CURRENT: u16 = 1 << 3;
pub const PSTAT_RESET: u16 = 1 << 4;
/// Low Speed Device Attached (§11.24.2.7.1 bit 9). Mutually
/// exclusive with `PSTAT_HIGH_SPEED`; both clear means full-speed.
pub const PSTAT_LOW_SPEED: u16 = 1 << 9;
/// High Speed Device Attached (§11.24.2.7.1 bit 10).
pub const PSTAT_HIGH_SPEED: u16 = 1 << 10;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HubError {
    NotHub,
    Xhci(xhci::XhciError),
    BadDescriptor,
    PortResetTimeout,
    /// The hub sits at `MAX_TOPO_LEVEL` (Linux `hub_probe`: -E2BIG).
    TooDeep,
}

impl From<xhci::XhciError> for HubError {
    fn from(e: xhci::XhciError) -> Self {
        HubError::Xhci(e)
    }
}

/// Fields common to USB 2.0 and SuperSpeed hub descriptors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HubDescriptor {
    /// Number of downstream ports.
    pub num_ports: u8,
    /// Hub characteristics bitmap (§11.23.2.1).
    pub characteristics: u16,
    /// Power-on time in 2 ms units.
    pub poweron_time_2ms: u8,
    /// Hub controller current draw (mA).
    pub controller_current: u8,
    /// `DeviceRemovable`: bit N set when port N's device is not
    /// removable (USB 2.0 §11.23.2.1, USB 3.2 §10.15.2.1). Bit 0 is
    /// reserved.
    pub device_removable: u32,
    /// What a SuperSpeed hub adds to the time that a wakeup from U1 or U2 takes
    /// to the device and back (`usb_set_lpm_mel`), in nanoseconds:
    /// bHubHdrDecLat, and twice wHubDelay.
    pub wakeup_delay_ns: u32,
}

impl HubDescriptor {
    pub fn decode(buf: &[u8]) -> Option<Self> {
        let (&len, &descriptor_type, &ports) = (buf.first()?, buf.get(1)?, buf.get(2)?);
        match descriptor_type {
            HUB_DESC_TYPE if (1..=31).contains(&ports) => {
                // Linux get_hub_descriptor requires the DeviceRemovable bitmap.
                let min = (8 + ports / 8).max(9) as usize;
                if buf.len() < min || (len as usize) < min {
                    return None;
                }
            }
            SS_HUB_DESC_TYPE
                if (1..=15).contains(&ports)
                    && usize::from(len) == SS_HUB_DESC_LEN
                    && buf.len() == SS_HUB_DESC_LEN => {}
            _ => return None,
        }
        let device_removable = if descriptor_type == SS_HUB_DESC_TYPE {
            u32::from(u16::from_le_bytes([buf[10], buf[11]]))
        } else {
            // One bit per port plus the reserved bit 0, in whole bytes.
            buf[7..8 + usize::from(ports / 8)]
                .iter()
                .enumerate()
                .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (8 * i)))
        };
        let wakeup_delay_ns = if descriptor_type == SS_HUB_DESC_TYPE {
            u32::from(buf[7]) * 100 + u32::from(u16::from_le_bytes([buf[8], buf[9]])) * 2
        } else {
            0
        };
        Some(Self {
            num_ports: buf[2],
            characteristics: u16::from_le_bytes([buf[3], buf[4]]),
            poweron_time_2ms: buf[5],
            controller_current: buf[6],
            device_removable,
            wakeup_delay_ns,
        })
    }

    /// Hub Descriptor `wHubCharacteristics[6:5]`, encoded exactly as
    /// xHCI Slot Context `TT Think Time[1:0]`: 0/1/2/3 means
    /// 8/16/24/32 full-speed bit times.
    pub const fn tt_think_time(self) -> u8 {
        ((self.characteristics >> 5) & 0x3) as u8
    }
}

/// One bound hub.
#[derive(Copy, Clone, Debug)]
pub struct UsbHub {
    pub slot_id: u8,
    pub iface_num: u8,
    pub descriptor: HubDescriptor,
    /// Speed negotiated between this hub and its upstream port.
    pub speed: PortSpeed,
    /// Device Descriptor capability; protocol 2 still starts in single-TT
    /// mode until its multiple-TT alternate interface has been selected.
    pub device_protocol: u8,
    pub interface_alt: u8,
    pub interface_protocol: u8,
    /// The status-change interrupt-IN endpoint (USB 2.0 §11.12.1) and
    /// the length of its transfer, from the configuration descriptor;
    /// `None` when the hub offers none or `activate` could not submit it
    /// (then only the supervisor's periodic walk sees port changes).
    pub status: Option<HubStatusEndpoint>,
}

/// A hub's status-change endpoint as submitted (`UsbHub::activate`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HubStatusEndpoint {
    pub endpoint: EndpointConfig,
    pub dci: u8,
    pub len: u16,
}

/// The status-change endpoint of hub interface `iface` alternate `alt`:
/// its first endpoint, which must be interrupt-IN (Linux `hub_probe`:
/// "bogus hub" otherwise).
pub fn status_endpoint(config: &[u8], iface: u8, alt: u8) -> Option<EndpointConfig> {
    let mut offset = 0;
    let mut in_interface = false;
    while offset + 2 <= config.len() {
        let len = config[offset] as usize;
        if len < 2 || offset + len > config.len() {
            return None;
        }
        let d = &config[offset..offset + len];
        match d[1] {
            4 if len >= 9 => {
                in_interface = d[2] == iface && d[3] == alt && d[5] == HUB_INTERFACE_CLASS;
            }
            5 if in_interface && len >= 7 => {
                let ep_addr = d[2];
                if ep_addr & 0x80 == 0 || d[3] & 0x3 != 3 {
                    return None;
                }
                return Some(EndpointConfig {
                    ep_addr,
                    max_packet: u16::from_le_bytes([d[4], d[5]]),
                    kind: EndpointKind::InterruptIn,
                    interval: d[6],

                    companion: None,
                });
            }
            _ => {}
        }
        offset += len;
    }
    None
}

/// Resolve the active hub interface before any class request. USB 2.0
/// configuration selects alternate zero. A high-speed multiple-TT hub must
/// explicitly select its advertised protocol-2 alternate (USB 2.0 §11.23).
fn hub_interface_mode(
    config: &[u8],
    iface: u8,
    device_protocol: u8,
    speed: PortSpeed,
) -> Result<(u8, u8), HubError> {
    let multiple = matches!(speed, PortSpeed::High) && device_protocol == HUB_PROTOCOL_MULTI_TT;
    let mut default = None;
    let mut selected = None;
    let mut offset = 0;
    while offset + 2 <= config.len() {
        let len = config[offset] as usize;
        if len < 2 || offset + len > config.len() {
            return Err(HubError::BadDescriptor);
        }
        let descriptor = &config[offset..offset + len];
        if descriptor[1] == 4
            && len >= 9
            && descriptor[2] == iface
            && descriptor[5] == HUB_INTERFACE_CLASS
        {
            let alternate = descriptor[3];
            let protocol = descriptor[7];
            if alternate == 0 {
                default = Some((alternate, protocol));
            } else if protocol == HUB_PROTOCOL_MULTI_TT {
                selected.get_or_insert((alternate, protocol));
            }
        }
        offset += len;
    }
    let default = default.ok_or(HubError::BadDescriptor)?;
    if multiple {
        selected.ok_or(HubError::BadDescriptor)
    } else {
        Ok(default)
    }
}

/// Walk a Configuration Descriptor tree looking for the first
/// interface whose `bInterfaceClass` is 0x09 (Hub). Returns the
/// interface number.
pub fn find_hub_interface(cfg: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let dtype = cfg[i + 1];
        if dtype == 4 && len >= 9 && cfg[i + 5] == HUB_INTERFACE_CLASS {
            return Some(cfg[i + 2]);
        }
        i += len;
    }
    None
}

impl UsbHub {
    /// Bind to an already-addressed USB hub slot. Issues
    /// GET_DESCRIPTOR(Hub) so `descriptor` is populated, then
    /// powers on every downstream port.
    pub async fn attach(
        xhci_dev: &Xhci,
        slot_id: u8,
        iface_num: u8,
        device_protocol: u8,
        speed: PortSpeed,
        config: &[u8],
    ) -> Result<Self, HubError> {
        let route = xhci_dev
            .slot_route_string(slot_id)
            .ok_or(xhci::XhciError::BadPort)?;
        Self::attach_transport(
            xhci_dev,
            slot_id,
            iface_num,
            device_protocol,
            speed,
            config,
            route,
        )
        .await
    }

    async fn attach_transport(
        transport: &impl HubTransport,
        slot_id: u8,
        iface_num: u8,
        device_protocol: u8,
        speed: PortSpeed,
        config: &[u8],
        route: xhci::Route,
    ) -> Result<Self, HubError> {
        if crate::attach::route_level(route) >= crate::attach::MAX_TOPO_LEVEL {
            return Err(HubError::TooDeep);
        }
        let (mut interface_alt, mut interface_protocol) =
            hub_interface_mode(config, iface_num, device_protocol, speed)?;
        if interface_alt != 0
            && transport
                .write(
                    slot_id,
                    HubRequest {
                        kind: 0x01, // Host-to-device | Standard | Interface.
                        code: 11,   // SET_INTERFACE (USB 2.0 §9.4.10).
                        value: interface_alt as u16,
                        index: iface_num as u16,
                    },
                )
                .await
                .is_err()
        {
            // hub_configure: "Using single TT (err ...)" — a hub that
            // refuses its multi-TT alternate keeps working in alt 0.
            interface_alt = 0;
            interface_protocol = HUB_PROTOCOL_SINGLE_TT;
        }
        let superspeed = matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus);
        let mut desc_buf = [0u8; 16];
        let (desc_type, buf) = if superspeed {
            (SS_HUB_DESC_TYPE, &mut desc_buf[..SS_HUB_DESC_LEN])
        } else {
            (HUB_DESC_TYPE, &mut desc_buf[..])
        };
        let n = transport
            .read(
                slot_id,
                HubRequest {
                    kind: RT_DEV_TO_HOST_CLASS_DEVICE,
                    code: REQ_GET_DESCRIPTOR,
                    value: u16::from(desc_type) << 8,
                    index: 0,
                },
                buf,
            )
            .await?;
        let reply = buf.get(..n).ok_or(HubError::BadDescriptor)?;
        if reply.get(1) != Some(&desc_type) {
            return Err(HubError::BadDescriptor);
        }
        let descriptor = HubDescriptor::decode(reply).ok_or(HubError::BadDescriptor)?;

        if superspeed {
            // The external hub directly on the root port uses route nibble zero.
            let depth = crate::attach::route_tier(route);
            transport
                .write(
                    slot_id,
                    HubRequest {
                        kind: RT_HOST_TO_DEV_CLASS_DEVICE,
                        code: REQ_SET_HUB_DEPTH,
                        value: depth as u16,
                        index: 0,
                    },
                )
                .await?;
        }

        // Power on every downstream port via SET_FEATURE(PORT_POWER).
        for p in 1..=descriptor.num_ports {
            let _ = transport
                .write(
                    slot_id,
                    HubRequest {
                        kind: RT_HOST_TO_DEV_CLASS_OTHER,
                        code: REQ_SET_FEATURE,
                        value: PORT_POWER,
                        index: p as u16,
                    },
                )
                .await;
        }
        // hub_power_on: wait bPwrOn2PwrGood (2 ms units) for power to be
        // good on every port, and at least the 100 ms connect debounce
        // (hub_port_debounce) before the first port status is trusted.
        let settle_ms = (u64::from(descriptor.poweron_time_2ms) * 2).max(100);
        narf_time::sleep_ms(settle_ms).await;

        Ok(UsbHub {
            slot_id,
            iface_num,
            descriptor,
            speed,
            device_protocol,
            interface_alt,
            interface_protocol,
            status: status_endpoint(config, iface_num, interface_alt).map(|endpoint| {
                HubStatusEndpoint {
                    endpoint,
                    dci: endpoint.dci(),
                    len: (endpoint.max_packet & 0x7ff).clamp(1, STATUS_BUFFER_BYTES),
                }
            }),
        })
    }

    /// Submit the hub's status-change transfer once the slot is marked
    /// as a hub (Linux `hub_activate`: `usb_submit_urb(hub->urb)`), so a
    /// port change reaches the supervisor as a Transfer Event (`hub_irq`
    /// → `kick_hub_wq`) instead of waiting for its periodic walk. On
    /// failure the hub keeps working through the walk alone and
    /// `status` is cleared.
    pub async fn activate(&mut self, xhci_dev: &Xhci) -> Result<(), HubError> {
        self.activate_transport(xhci_dev).await
    }

    async fn activate_transport(&mut self, transport: &impl HubTransport) -> Result<(), HubError> {
        let Some(status) = self.status else {
            return Ok(());
        };
        let result = match transport
            .configure_status(self.slot_id, status.endpoint)
            .await
        {
            Ok(()) => transport.arm_status(self.slot_id, status.dci, u32::from(status.len)),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            self.status = None;
            return Err(HubError::Xhci(error));
        }
        Ok(())
    }

    /// Consume a completed status-change transfer: the bitmap of what
    /// changed (bit 0 the hub itself, bit N port N), or `None` when the
    /// hub reported nothing. The transfer is resubmitted, as `hub_irq`
    /// does.
    pub fn take_status_change(&self, xhci_dev: &Xhci) -> Option<u64> {
        let status = self.status?;
        let mut buf = [0u8; STATUS_BUFFER_BYTES as usize];
        let n = match xhci_dev.poll_interrupt_in(
            self.slot_id,
            status.dci,
            &mut buf[..usize::from(status.len)],
        ) {
            Ok(Some(n)) => n.min(usize::from(status.len)),
            _ => return None,
        };
        Some(
            buf[..n]
                .iter()
                .enumerate()
                .fold(0u64, |bits, (i, b)| bits | u64::from(*b) << (8 * i)),
        )
    }

    /// Acknowledge a hub-level change (status-change bit 0): clear
    /// C_HUB_LOCAL_POWER and C_HUB_OVER_CURRENT so the hub stops
    /// reporting it (Linux `hub_event` → `hub_hub_status`).
    pub async fn clear_hub_change(&self, xhci_dev: &Xhci) {
        for feature in [C_HUB_LOCAL_POWER, C_HUB_OVER_CURRENT] {
            let _ = HubTransport::write(
                xhci_dev,
                self.slot_id,
                HubRequest {
                    kind: RT_HOST_TO_DEV_CLASS_DEVICE,
                    code: REQ_CLEAR_FEATURE,
                    value: feature,
                    index: 0,
                },
            )
            .await;
        }
    }

    /// Whether this is a high-speed multiple-TT hub.
    pub const fn is_multi_tt(&self) -> bool {
        matches!(self.speed, PortSpeed::High) && self.interface_protocol == HUB_PROTOCOL_MULTI_TT
    }

    /// The TT port naming the translator serving downstream `port`:
    /// the port itself on a multiple-TT hub, 1 on a single-TT hub
    /// (USB 2.0 §11.24.2.2, Linux `hub_clear_tt_buffer`).
    pub const fn tt_port(&self, port: u8) -> u16 {
        if self.is_multi_tt() {
            port as u16
        } else {
            1
        }
    }

    /// CLEAR_TT_BUFFER for one split-transaction endpoint of the
    /// device at `device_address` behind downstream `port`
    /// (Linux `usb_clear_tt_buffer`): a split error leaves the TT
    /// holding a stale buffer that wedges later splits to the same
    /// endpoint until cleared. `Err(BadDescriptor)` when the
    /// request cannot be encoded (endpoint overflow, port 0 on a
    /// multi-TT hub).
    pub async fn clear_tt_buffer(
        &self,
        xhci_dev: &Xhci,
        port: u8,
        device_address: u8,
        endpoint: u8,
        ep_type: TtEndpointType,
        direction_in: bool,
    ) -> Result<(), HubError> {
        let req = clear_tt_buffer_request(
            device_address,
            endpoint,
            ep_type,
            direction_in,
            self.tt_port(port),
        )
        .ok_or(HubError::BadDescriptor)?;
        let _ = xhci_dev
            .control_out(self.slot_id, req.kind, req.code, req.value, req.index, &[])
            .await?;
        Ok(())
    }

    /// RESET_TT for the translator serving downstream `port`
    /// (USB 2.0 §11.24.2.3): the heavier recovery when clearing
    /// one buffer is not enough.
    pub async fn reset_tt(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        self.tt_port_out(xhci_dev, REQ_RESET_TT, port).await
    }

    /// STOP_TT for the translator serving downstream `port`
    /// (USB 2.0 §11.24.2.3).
    pub async fn stop_tt(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        self.tt_port_out(xhci_dev, REQ_STOP_TT, port).await
    }

    async fn tt_port_out(&self, xhci_dev: &Xhci, code: u8, port: u8) -> Result<(), HubError> {
        let req = tt_port_request(code, self.tt_port(port)).ok_or(HubError::BadDescriptor)?;
        let _ = xhci_dev
            .control_out(self.slot_id, req.kind, req.code, req.value, req.index, &[])
            .await?;
        Ok(())
    }

    /// GET_TT_STATE for the translator serving downstream `port`
    /// (USB 2.0 §11.24.2.4): reads the TT state block into
    /// `buf`, returning the byte count the hub answered with.
    pub async fn get_tt_state(
        &self,
        xhci_dev: &Xhci,
        port: u8,
        buf: &mut [u8],
    ) -> Result<usize, HubError> {
        let req =
            tt_port_request(REQ_GET_TT_STATE, self.tt_port(port)).ok_or(HubError::BadDescriptor)?;
        Ok(xhci_dev
            .control_in(self.slot_id, req.kind, req.code, req.value, req.index, buf)
            .await?)
    }

    /// Build the xHCI route metadata for a child on this hub. Low- and
    /// full-speed children need the parent slot/port and the hub's MTT;
    /// high-speed and faster children use only the route string.
    pub(crate) fn child_topology(
        &self,
        parent_route: xhci::Route,
        parent_tier: u32,
        hub_port: u8,
        child_speed: PortSpeed,
    ) -> Topology {
        let mut topology = Topology::for_downstream(parent_route, parent_tier, hub_port);
        if matches!(self.speed, PortSpeed::High)
            && matches!(child_speed, PortSpeed::Low | PortSpeed::Full)
        {
            topology.parent_hub_slot_id = self.slot_id;
            topology.parent_hub_port = hub_port;
            topology.mtt = self.is_multi_tt();
        }
        topology
    }

    /// Read the 4-byte port status word for `port` (1-indexed).
    pub async fn port_status(&self, xhci_dev: &Xhci, port: u8) -> Result<u32, HubError> {
        self.port_status_transport(xhci_dev, port).await
    }

    async fn port_status_transport(
        &self,
        transport: &impl HubTransport,
        port: u8,
    ) -> Result<u32, HubError> {
        let mut buf = [0u8; 4];
        let n = transport
            .read(
                self.slot_id,
                HubRequest {
                    kind: RT_DEV_TO_HOST_CLASS_OTHER,
                    code: REQ_GET_STATUS,
                    value: 0,
                    index: port as u16,
                },
                &mut buf,
            )
            .await?;
        if n != buf.len() {
            return Err(HubError::BadDescriptor);
        }
        Ok(u32::from_le_bytes(buf))
    }

    /// `hub_port_reset` for the device on `port`, then the time that it needs
    /// before it is addressed.
    pub async fn port_reset(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        self.port_reset_transport(xhci_dev, port, SHORT_RESET_MS, false)
            .await?;
        // hub_port_reset: TRSTRCY (10 ms) plus Linux's extra 40 ms
        // before the device is addressed; full-speed devices often
        // ignore SET_ADDRESS inside the recovery window. A hub with
        // USB_QUIRK_HUB_SLOW_RESET needs 100 ms more.
        let mut recovery_ms = 10 + 40;
        if crate::usb_quirks::of_live(xhci_dev, self.slot_id)
            & crate::usb_quirks::flags::HUB_SLOW_RESET
            != 0
        {
            recovery_ms += 100;
        }
        narf_time::sleep_ms(recovery_ms).await;
        Ok(())
    }

    /// `hub_port_warm_reset_required`: whether `status` shows a SuperSpeed port
    /// that hangs.
    pub(crate) fn needs_warm_reset(&self, status: u32) -> bool {
        self.is_super_speed()
            && [LINK_INACTIVE, LINK_COMPLIANCE]
                .map(u32::from)
                .contains(&link_state(status))
    }

    /// `hub_port_reset`, up to the recovery time. A SuperSpeed port that hangs
    /// gets a warm reset, also if the hot one left it so. `port_only` asks for
    /// one, for a port whose device is gone.
    async fn port_reset_transport(
        &self,
        transport: &impl HubTransport,
        port: u8,
        mut poll_ms: u64,
        port_only: bool,
    ) -> Result<(), HubError> {
        let mut warm = port_only
            || self
                .port_status_transport(transport, port)
                .await
                .is_ok_and(|status| self.needs_warm_reset(status));
        let mut result = Err(HubError::PortResetTimeout);
        for tries_left in (0..RESET_TRIES).rev() {
            let feature = if warm { BH_PORT_RESET } else { PORT_RESET };
            self.port_feature(transport, REQ_SET_FEATURE, feature, port)
                .await?;
            result = match self.wait_port_reset(transport, port, poll_ms).await? {
                PortReset::Enabled => Ok(()),
                PortReset::Disconnected => Err(xhci::XhciError::BadPort.into()),
                PortReset::Bounced => {
                    // The next reset has to see a stable connection.
                    let _ = self
                        .port_feature(transport, REQ_CLEAR_FEATURE, C_PORT_CONNECTION, port)
                        .await;
                    poll_ms = LONG_RESET_MS;
                    continue;
                }
                PortReset::Disabled if tries_left > 0 => {
                    poll_ms = LONG_RESET_MS;
                    continue;
                }
                PortReset::Disabled => Err(HubError::PortResetTimeout),
            };
            let changes = [
                C_PORT_RESET,
                C_BH_PORT_RESET,
                C_PORT_LINK_STATE,
                C_PORT_CONNECTION,
            ];
            let changes = match (self.is_super_speed(), port_only) {
                (false, _) => &changes[..1],
                // The walk over the ports has to see a new device.
                (true, true) => &changes[..3],
                (true, false) => &changes[..],
            };
            for &change in changes {
                let _ = self
                    .port_feature(transport, REQ_CLEAR_FEATURE, change, port)
                    .await;
            }
            // "If a USB 3.0 device migrates from reset to an error state,
            // re-issue the warm reset."
            let hangs = self.is_super_speed()
                && self
                    .port_status_transport(transport, port)
                    .await
                    .is_ok_and(|status| self.needs_warm_reset(status));
            if !hangs {
                return result;
            }
            result = Err(HubError::PortResetTimeout);
            warm = true;
            poll_ms = LONG_RESET_MS;
        }
        result
    }

    /// `hub_port_wait_reset`.
    async fn wait_port_reset(
        &self,
        transport: &impl HubTransport,
        port: u8,
        mut poll_ms: u64,
    ) -> Result<PortReset, HubError> {
        let mut waited = 0;
        loop {
            // First, so that the status is not the one before the reset.
            narf_time::sleep_ms(poll_ms).await;
            waited += poll_ms;
            let status = self.port_status_transport(transport, port).await?;
            let has = |bit: u16| status & u32::from(bit) != 0;
            // "some chips may require additional time to re-establish a
            // connection after the reset is complete"
            let settled = !has(PSTAT_RESET) && has(PSTAT_CONNECTION);
            if !settled && waited < RESET_TIMEOUT_MS {
                if waited > 2 * SHORT_RESET_MS {
                    poll_ms = LONG_RESET_MS;
                }
                continue;
            }
            return Ok(if has(PSTAT_RESET) {
                PortReset::Disabled
            } else if self.needs_warm_reset(status) || !has(PSTAT_CONNECTION) {
                PortReset::Disconnected
            } else if !self.is_super_speed() && status & (1 << 16) != 0 {
                PortReset::Bounced
            } else if has(PSTAT_ENABLE) {
                PortReset::Enabled
            } else {
                PortReset::Disabled
            });
        }
    }

    /// `set_port_feature` and `usb_clear_port_feature`.
    async fn port_feature(
        &self,
        transport: &impl HubTransport,
        code: u8,
        feature: u16,
        port: u8,
    ) -> Result<(), HubError> {
        let request = HubRequest {
            kind: RT_HOST_TO_DEV_CLASS_OTHER,
            code,
            value: feature,
            index: u16::from(port),
        };
        transport.write(self.slot_id, request).await?;
        Ok(())
    }

    /// The part of `port_event` for a port that hangs: a warm reset, unless its
    /// device turns out to be unplugged. Gives the status of the port then.
    /// One that still has a device is left to a new enumeration, which resets
    /// it.
    async fn free_hanging_port(
        &self,
        transport: &impl HubTransport,
        port: u8,
        mut status: u32,
    ) -> u32 {
        for _ in 0..DETECT_DISCONNECT_TRIES {
            narf_time::sleep_ms(DETECT_DISCONNECT_MS).await;
            let Ok(now) = self.port_status_transport(transport, port).await else {
                return status;
            };
            status = now;
            if !self.needs_warm_reset(status) {
                return status;
            }
        }
        if status & u32::from(PSTAT_CONNECTION) != 0 {
            return status;
        }
        let reset = self
            .port_reset_transport(transport, port, BH_RESET_MS, true)
            .await;
        if reset == Err(HubError::PortResetTimeout) {
            // hub_port_disable
            let request = HubRequest {
                kind: RT_HOST_TO_DEV_CLASS_OTHER,
                code: REQ_SET_FEATURE,
                value: PORT_LINK_STATE,
                index: link_state_index(port, LINK_U3),
            };
            let _ = transport.write(self.slot_id, request).await;
        }
        self.port_status_transport(transport, port)
            .await
            .unwrap_or(status)
    }

    /// Suspend a downstream port — host issues
    /// `SET_FEATURE(PORT_SUSPEND)`, the hub gates D+/D- so the
    /// attached device enters Suspend (USB 2.0 §11.5). No polling
    /// is needed since the bit-set is fire-and-forget; the device
    /// goes into Suspend within 3 ms of seeing the J/K bus state.
    /// Re-issue [`port_resume`] to wake it.
    pub async fn port_suspend(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        if self.is_super_speed() {
            return self.enter_u3(xhci_dev, port).await;
        }
        self.port_request(xhci_dev, REQ_SET_FEATURE, PORT_SUSPEND, u16::from(port))
            .await
    }

    /// `hub_port_disable` for a USB 2 port: the device behind it is cut off
    /// until the port is reset.
    pub(crate) async fn port_disable(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        let _ = xhci_dev
            .control_out(
                self.slot_id,
                RT_HOST_TO_DEV_CLASS_OTHER,
                REQ_CLEAR_FEATURE,
                PORT_ENABLE,
                port as u16,
                &[],
            )
            .await?;
        Ok(())
    }

    /// `usb_port_resume`: wake the device on `port`, and give it the time that
    /// it needs before the next request. The change bit of a USB 2 port is
    /// cleared, so that the next one is a wakeup of the device.
    pub async fn port_resume(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        let super_speed = self.is_super_speed();
        let index = u16::from(port);
        let signals = if super_speed {
            self.leave_u3(xhci_dev, port).await?
        } else {
            self.port_request(xhci_dev, REQ_CLEAR_FEATURE, PORT_SUSPEND, index)
                .await?;
            true
        };
        if signals {
            // USB_RESUME_TIMEOUT.
            narf_time::sleep_ms(40).await;
        }
        if !super_speed {
            // The walk over the ports does it if this fails.
            let _ = self
                .port_request(xhci_dev, REQ_CLEAR_FEATURE, C_PORT_SUSPEND, index)
                .await;
        }
        // TRSMRCY.
        narf_time::sleep_ms(10).await;
        Ok(())
    }

    /// `check_ports_changed`.
    pub(crate) async fn has_port_change(&self, xhci_dev: &Xhci) -> bool {
        for port in 1..=self.descriptor.num_ports {
            let status = self.port_status(xhci_dev, port).await;
            if status.is_ok_and(|status| status >> 16 != 0) {
                return true;
            }
        }
        false
    }

    pub(crate) fn is_super_speed(&self) -> bool {
        matches!(self.speed, PortSpeed::Super | PortSpeed::SuperPlus)
    }

    async fn set_port_feature(
        &self,
        xhci_dev: &Xhci,
        feature: u16,
        index: u16,
    ) -> Result<(), HubError> {
        self.port_request(xhci_dev, REQ_SET_FEATURE, feature, index)
            .await
    }

    /// Set or clear a feature of a port. Another task may use the control
    /// endpoint of the hub, so this waits for it for a while.
    async fn port_request(
        &self,
        xhci_dev: &Xhci,
        code: u8,
        feature: u16,
        index: u16,
    ) -> Result<(), HubError> {
        let patience = narf_time::Deadline::after_ms(PORT_REQUEST_MS);
        let kind = RT_HOST_TO_DEV_CLASS_OTHER;
        loop {
            let result = xhci_dev
                .control_out(self.slot_id, kind, code, feature, index, &[])
                .await;
            let Err(error) = result else {
                return Ok(());
            };
            if !xhci_dev.try_again(error, &patience).await {
                return Err(error.into());
            }
        }
    }

    /// `usb_port_suspend` on a SuperSpeed hub: the link of `port` goes to U3.
    pub(crate) async fn enter_u3(&self, xhci_dev: &Xhci, port: u8) -> Result<(), HubError> {
        self.set_port_feature(xhci_dev, PORT_LINK_STATE, link_state_index(port, LINK_U3))
            .await
    }

    /// `usb_port_resume` on a SuperSpeed hub. Whether the link had to be
    /// brought back to U0: the device may have done that. The change bit of the
    /// link state is left to the walk over the ports.
    pub(crate) async fn leave_u3(&self, xhci_dev: &Xhci, port: u8) -> Result<bool, HubError> {
        if !link_in_u3(self.port_status(xhci_dev, port).await?) {
            return Ok(false);
        }
        self.set_port_feature(xhci_dev, PORT_LINK_STATE, link_state_index(port, LINK_U0))
            .await?;
        Ok(true)
    }

    /// `hub_suspend` of a SuperSpeed hub that may wake the system: it does so
    /// for a connect, a disconnect and an over-current on every port.
    pub(crate) async fn wake_from_ports(&self, xhci_dev: &Xhci) {
        for port in 1..=self.descriptor.num_ports {
            let index = u16::from(port) | WAKE_ON_EVERYTHING;
            // One that refuses does not prevent the suspend.
            let _ = self
                .set_port_feature(xhci_dev, PORT_REMOTE_WAKE_MASK, index)
                .await;
        }
    }

    /// Put a downstream port into a compliance test mode
    /// (SET_FEATURE(PORT_TEST), selector in wIndex's high
    /// byte). Test equipment only — the port leaves normal
    /// operation until the hub is reset; no caller in the
    /// enumeration path uses this.
    pub async fn port_test(
        &self,
        xhci_dev: &Xhci,
        port: u8,
        mode: PortTestMode,
    ) -> Result<(), HubError> {
        let index = port_test_index(port, mode).ok_or(HubError::BadDescriptor)?;
        let _ = xhci_dev
            .control_out(
                self.slot_id,
                RT_HOST_TO_DEV_CLASS_OTHER,
                REQ_SET_FEATURE,
                PORT_TEST,
                index,
                &[],
            )
            .await?;
        Ok(())
    }

    /// True iff the downstream port is currently in Suspend state.
    /// Reads PORT_STATUS and inspects `PSTAT_SUSPEND`.
    pub async fn port_is_suspended(&self, xhci_dev: &Xhci, port: u8) -> Result<bool, HubError> {
        let s = self.port_status(xhci_dev, port).await? as u16;
        Ok(s & PSTAT_SUSPEND != 0)
    }

    /// Slot-id accessor — needed by the supervisor for diagnostics
    /// and the hub-port-suspend bookkeeping (which doesn't hold a
    /// reference to the `UsbHub` itself across IRQ wakes).
    pub fn slot_id(&self) -> u8 {
        self.slot_id
    }

    /// Returns the list of downstream ports that report a connected
    /// device (PORT_STATUS.CONNECTION = 1), acknowledging each port's
    /// connect / enable / over-current / reset change bits on the way
    /// (Linux `port_event`): the hub reports a port on its status-change
    /// endpoint for as long as a change bit stays set. `suspended` holds
    /// the ports the host has suspended (bit N = port N), whose
    /// C_PORT_SUSPEND belongs to the remote-wakeup watches.
    pub async fn connected_downstream_ports(&self, xhci_dev: &Xhci, suspended: u64) -> Vec<u8> {
        self.walk_downstream_ports(xhci_dev, suspended)
            .await
            .connected
    }

    /// [`Self::connected_downstream_ports`], also returning what the port
    /// devices ([`crate::usb_port`]) record from each status read.
    pub async fn walk_downstream_ports(&self, xhci_dev: &Xhci, suspended: u64) -> PortWalk {
        self.walk_downstream_ports_transport(xhci_dev, suspended)
            .await
    }

    #[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
    async fn connected_downstream_ports_transport(
        &self,
        transport: &impl HubTransport,
        suspended: u64,
    ) -> Vec<u8> {
        self.walk_downstream_ports_transport(transport, suspended)
            .await
            .connected
    }

    async fn walk_downstream_ports_transport(
        &self,
        transport: &impl HubTransport,
        suspended: u64,
    ) -> PortWalk {
        let mut walk = PortWalk::default();
        // usb_port_is_power_on: PORT_POWER is bit 8 of a USB 2 hub's port
        // status, bit 9 (USB_SS_PORT_STAT_POWER) of a SuperSpeed hub's.
        let power_bit: u32 = if matches!(self.speed, PortSpeed::Super | PortSpeed::SuperPlus) {
            1 << 9
        } else {
            1 << 8
        };
        for p in 1..=self.descriptor.num_ports {
            let Ok(mut s) = self.port_status_transport(transport, p).await else {
                continue;
            };
            let bit = 1u64 << (p & 63);
            if self.needs_warm_reset(s) {
                s = self.free_hanging_port(transport, p, s).await;
            }
            walk.read |= bit;
            if s & power_bit != 0 {
                walk.powered |= bit;
            }
            if s & (1 << 16) != 0 {
                walk.reconnected |= bit;
            }
            if s & (1 << 1) != 0 {
                walk.enabled |= bit;
            }
            // port_event: C_PORT_OVER_CURRENT counts an over-current event.
            if s & (1 << 19) != 0 {
                walk.over_current |= bit;
            }
            // On a port the host considers awake, C_PORT_SUSPEND only says
            // a host resume completed (Linux `port_event` clears it); on a
            // suspended one it is a remote wakeup, left to the watches.
            let awake_resume = s & (1 << 18) != 0 && suspended & bit == 0;
            let acked = WALK_ACKED_CHANGES
                .into_iter()
                .chain(awake_resume.then_some((1 << 18, C_PORT_SUSPEND)));
            for (bit, feature) in acked {
                if s & bit != 0 {
                    let _ = transport
                        .write(
                            self.slot_id,
                            HubRequest {
                                kind: RT_HOST_TO_DEV_CLASS_OTHER,
                                code: REQ_CLEAR_FEATURE,
                                value: feature,
                                index: p as u16,
                            },
                        )
                        .await;
                }
            }
            if (s as u16) & PSTAT_CONNECTION != 0 {
                walk.connected.push(p);
                // hub_port_connect_change, port_event. A device whose link
                // hangs needs a reset, as if it were a new one.
                if (s as u16) & PSTAT_ENABLE == 0 && s & (3 << 16) != 0 || self.needs_warm_reset(s)
                {
                    walk.dropped |= bit;
                }
            }
        }
        walk
    }

    /// Resolve a downstream device's speed after its port reset completes.
    pub async fn port_speed(&self, xhci_dev: &Xhci, port: u8) -> Result<PortSpeed, HubError> {
        self.port_speed_transport(xhci_dev, port).await
    }

    /// The speed of the device on `port` and its link's (Rx, Tx) lanes:
    /// the extended port status' counts on a SuperSpeedPlus hub, one each
    /// otherwise (`hub_port_wait_reset`).
    pub async fn port_link(
        &self,
        xhci_dev: &Xhci,
        port: u8,
    ) -> Result<(PortSpeed, (u8, u8)), HubError> {
        self.port_link_transport(xhci_dev, port).await
    }

    async fn port_speed_transport(
        &self,
        transport: &impl HubTransport,
        port: u8,
    ) -> Result<PortSpeed, HubError> {
        Ok(self.port_link_transport(transport, port).await?.0)
    }

    async fn port_link_transport(
        &self,
        transport: &impl HubTransport,
        port: u8,
    ) -> Result<(PortSpeed, (u8, u8)), HubError> {
        if self.speed == PortSpeed::SuperPlus {
            return ssp::port_link(transport, self.slot_id, port).await;
        }
        let status = self.port_status_transport(transport, port).await? as u16;
        if status & PSTAT_CONNECTION == 0 {
            return Err(xhci::XhciError::BadPort.into());
        }
        // USB 3.x reuses USB 2.0's LOW_SPEED bit for PORT_POWER.
        if self.speed == PortSpeed::Super {
            Ok((PortSpeed::Super, (1, 1)))
        } else if status & PSTAT_HIGH_SPEED != 0 {
            Ok((PortSpeed::High, (1, 1)))
        } else if status & PSTAT_LOW_SPEED != 0 {
            Ok((PortSpeed::Low, (1, 1)))
        } else {
            Ok((PortSpeed::Full, (1, 1)))
        }
    }
}

/// The index of SET_FEATURE(PORT_LINK_STATE) (`hub_set_port_link_state`).
const fn link_state_index(port: u8, state: u16) -> u16 {
    port as u16 | state << 8
}

/// `USB_PORT_STAT_LINK_STATE` of the port status of a SuperSpeed hub.
const fn link_state(status: u32) -> u32 {
    status >> PSTAT_LINK_SHIFT & PSTAT_LINK_MASK
}

/// `port_is_suspended` for a port of a SuperSpeed hub.
pub(crate) const fn link_in_u3(status: u32) -> bool {
    link_state(status) == LINK_U3 as u32
}

/// What `hub_port_wait_reset` found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PortReset {
    /// The device can be addressed.
    Enabled,
    /// -ENOTCONN: no device is there, or its link hangs.
    Disconnected,
    /// -EAGAIN: the connection changed meanwhile.
    Bounced,
    /// -EBUSY: the port did not switch on.
    Disabled,
}

/// Hub transaction-translator recovery for split-transaction errors (census
/// gap 5): no TT or no error is a no-op, the first failures clear the TT
/// buffer while the port stays enabled, a disabled port resets the TT, and
/// exhausting retries escalates to a port reset instead of looping forever.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubTtRecoveryInput {
    /// tt present.
    pub tt_present: bool,
    /// split error.
    pub split_error: bool,
    /// port enabled.
    pub port_enabled: bool,
    /// retries.
    pub retries: u32,
    /// max retries.
    pub max_retries: u32,
}

/// Outcome of the TT error-recovery decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HubTtRecoveryDecision {
    /// ClearTtBuffer.
    ClearTtBuffer,
    /// ResetTt.
    ResetTt,
    /// ResetPort.
    ResetPort,
    /// NoAction.
    NoAction,
}

/// Decide the hub tt recovery outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_hub_tt_recovery(input: HubTtRecoveryInput) -> HubTtRecoveryDecision {
    if !input.tt_present || !input.split_error {
        return HubTtRecoveryDecision::NoAction;
    }
    if input.retries >= input.max_retries {
        return HubTtRecoveryDecision::ResetPort;
    }
    if !input.port_enabled {
        return HubTtRecoveryDecision::ResetTt;
    }
    HubTtRecoveryDecision::ClearTtBuffer
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn hub_tt_recovery_decision_code(decision: HubTtRecoveryDecision) -> u32 {
    match decision {
        HubTtRecoveryDecision::ClearTtBuffer => 0,
        HubTtRecoveryDecision::ResetTt => 1,
        HubTtRecoveryDecision::ResetPort => 2,
        HubTtRecoveryDecision::NoAction => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn hub_tt_recovery_is_refusal(decision: HubTtRecoveryDecision) -> bool {
    let _ = decision;
    false
}

#[cfg(test)]
mod hub_tt_recovery_wave3700_tests {
    use super::*;

    #[test]
    fn hub_tt_recovery_decision_table() {
        assert_eq!(
            decide_hub_tt_recovery(HubTtRecoveryInput {
                tt_present: false,
                split_error: true,
                port_enabled: true,
                retries: 0,
                max_retries: 3
            }),
            HubTtRecoveryDecision::NoAction
        );
        assert_eq!(
            decide_hub_tt_recovery(HubTtRecoveryInput {
                tt_present: true,
                split_error: true,
                port_enabled: true,
                retries: 3,
                max_retries: 3
            }),
            HubTtRecoveryDecision::ResetPort
        );
        assert_eq!(
            decide_hub_tt_recovery(HubTtRecoveryInput {
                tt_present: true,
                split_error: true,
                port_enabled: false,
                retries: 0,
                max_retries: 3
            }),
            HubTtRecoveryDecision::ResetTt
        );
        assert_eq!(
            decide_hub_tt_recovery(HubTtRecoveryInput {
                tt_present: true,
                split_error: true,
                port_enabled: true,
                retries: 1,
                max_retries: 3
            }),
            HubTtRecoveryDecision::ClearTtBuffer
        );
        assert_eq!(
            hub_tt_recovery_decision_code(HubTtRecoveryDecision::ClearTtBuffer),
            0
        );
    }
}
