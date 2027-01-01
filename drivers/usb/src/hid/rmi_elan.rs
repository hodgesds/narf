// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB-HID RMI4 / Elan touchpad bind — clean-room (issue #1681).
//!
//! Bridges the vendor touchpad libraries in `narf_input_driver`
//! (`hid_rmi`, `hid_elan`) onto USB HID over xHCI, so a
//! USB-attached Synaptics RMI4 or Elan touchpad binds the same way
//! the I2C-HID ones do. The libraries already existed on main with
//! no USB caller: this module is the missing `HidIo` / `ElanHidIo`
//! backend plus the attach-cascade bind and the interrupt-IN pump.
//!
//! References (public, non-GPL only except where the NARF
//! libraries already cite Linux line numbers):
//! - **HID Class Specification 1.11** (USB-IF, June 2001) §7.2.1
//!   GET_REPORT, §7.2.2 SET_REPORT — the control-transfer encoding
//!   for Feature / Output reports (`wValue = (type << 8) | id`,
//!   report-id byte stripped from the data stage).
//! - **Linux `drivers/hid/hid-rmi.c`** — report-ID assignments
//!   (0x09 write, 0x0A read-addr, 0x0B read-data, 0x0C attn, 0x0F
//!   set-mode), the `RMI_DEVICE_OUTPUT_SET_REPORT` quirk, and the
//!   `rmi_id[]` device table. Constants are re-exported from
//!   `narf_input_driver::hid_rmi`; nothing is re-derived here.
//! - **Linux `drivers/hid/hid-elan.c`** (verified against
//!   torvalds/linux master 2026-11-06) — `ELAN_TP_USB_INTF = 1`
//!   (the touchpad lives on USB interface 1 on composite devices),
//!   the SET+GET Feature 0x0D parameter cycle, the
//!   `[0x0D, 0x00, 0x03, 0x21, 0x00]` absolute-mode magic, and the
//!   USB report intake: 0x81 single-finger, 0x82 first-finger half
//!   stashed until the 0x83 second-finger half completes the frame
//!   (first present finger from the stashed report's record at
//!   `+3`, second present finger from the 0x83 record at `+1`).
//!   The stash is kept, not consumed (Linux never clears
//!   `prev_report`), so a repeated 0x83 re-emits the pair, and the
//!   32-byte 0x5D multi-finger report decodes on USB too — Linux
//!   `elan_raw_event` dispatches it regardless of bus (issue
//!   #2797).
//! - **xHCI 1.2 §4.8.1** — DCI numbering (`IN = num*2 + 1`,
//!   `OUT = num*2`), as already used by `ctap.rs`.
//!
//! ## Wire model
//!
//! 1. `attach.rs` classifies the device by VID/PID against the
//!    existing `RMI_DEVICE_TABLE` / `ELAN_DEVICE_TABLE` and hands
//!    the config blob here. Elan entries whose table bus is
//!    `I2cHid` never match on USB.
//! 2. The HID interface is located (Elan REQUIRES interface 1, per
//!    Linux `is_not_elan_touchpad` — issue #2796; RMI takes the first
//!    HID interface with an interrupt-IN endpoint), the Report
//!    Descriptor is fetched, and the RMI output-report size is
//!    derived from its Output items (falling back to the endpoint
//!    MPS — both device-derived, never invented).
//! 3. Endpoints are configured, SET_CONFIGURATION +
//!    SET_PROTOCOL(Report) + SET_IDLE run, and the interrupt-IN
//!    endpoint is armed — the same sequence as `hid::touchpad`.
//! 4. The vendor probe runs synchronously through
//!    [`UsbHidIo`]: RMI validates the report IDs and sizes
//!    against the descriptor first, then sets ATTN-report mode,
//!    sets page 0, and walks the PDT (F$01 + F$11/F$12
//!    required) — Linux `rmi_probe` + `rmi_input_configured`
//!    order; a failed probe restores mouse-emulation mode so the
//!    generic-HID fallback never inherits a device left in ATTN
//!    mode (issue #2794). Elan reads max-X / max-Y / resolution
//!    and enables absolute mode.
//! 5. On probe success the binding is registered with MT evdev caps
//!    and the supervisor's pump cycle drains ATTN / Elan reports
//!    into `TouchEvent`s. On RMI probe failure the binder falls back
//!    to generic HID (`hid::generic`) for the same interface — the
//!    device is never dropped by this branch. On Elan probe failure
//!    the binder declines the bind instead (issue #2796 — Linux
//!    `elan_probe` fails into `hid_hw_stop`), and the device falls
//!    through the rest of the attach cascade unbound.
//!
//! ## Sync → async bridge
//!
//! [`HidIo`] / [`ElanHidIo`] are synchronous traits, but the xHCI
//! control path is async. The backend bridges with
//! `narf_scheduler::block_on_spin` — the same bridge `btusb`'s
//! `UsbHciTransport` uses for its sync trait methods, and the only
//! correct one here: the bind runs inside the supervisor's executor
//! poll (`CURRENT_TASK != 0`), where the halting `block_on` would
//! panic, and the awaited futures are IRQ-driven xHCI control
//! transfers that complete without any other task's help. No
//! `IrqSafeSpinLock` is held across a bridged call (the registry
//! lock is taken only when pushing the finished binding; the
//! per-binding transport lock is taken by the pump around
//! register re-reads, which is exactly the lock-held case
//! `block_on_spin` exists for). The probe is a one-shot bind-time
//! operation — a handful of short transfers — so the spin cost is
//! bounded and never on a hot path.
//!
//! ## Remainders (filed as issues, not guessed)
//!
//! - The Linux `HID_GROUP_RMI` catch-all (issue #1718) is
//!   implemented by [`classify_group`]: a Synaptics VID with no
//!   table row still binds as RMI when its report descriptor
//!   carries a Generic Desktop Pointer collection and a
//!   vendor-page (≥ 0xFF00) collection, per Linux
//!   `hid_scan_report()` — unless a Digitizer Contact ID input
//!   assigns it to MULTITOUCH (PTP owns it then) or a Sensor-page
//!   Physical/Application Collection assigns it to SENSOR_HUB
//!   (issue #2794). Group-route devices fall through to the PTP /
//!   generic binders below only when the descriptor lacks the
//!   group signals, never dropped.
//! - F$12 multi-source ATTN reads fetch the object count decoded
//!   at probe time from the F$12 Data-1 register descriptor
//!   ([`RmiProbe::f12_max_objects`], issue #1719), falling back
//!   to 5 objects when the descriptor read fails.
//! - The Elan mute LED (`HAS_LED`) is registered at bind time as
//!   the `elan:red:mute` led-class device
//!   ([`elan::register_mute_led_with_drive`], issue #1720) and
//!   driven only from that device's `set_brightness` callback
//!   (issue #2798), which issues the 0xBC Feature report through
//!   the binding's transport on a mute-state change. Linux only
//!   registers the led-class device and never writes it at bind
//!   time, so no LED write happens during probe — and the pump
//!   never touches the LED: an `EV_LED` write to the input device
//!   never reaches hardware, matching Linux.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_hid::descriptor::{FieldFlags, FieldKind, ReportDescriptor};
use narf_hid::usage::{digitizer, generic_desktop};
use narf_input::rmi4::{PdtEntry, TouchpadReport};
use narf_input::{
    abs, btn,
    evdev::{
        key as evkey, led as evled, prop, DeviceCaps, DeviceId, DeviceNode, MtContactUpdate,
        MtEvdevState, ROUTER,
    },
    mt::{MT_TOOL_FINGER, MT_TOOL_MAX, TRKID_MAX},
    push_global, AxisInfo, InputEvent, TouchEvent, TouchState,
};
use narf_input_driver::{
    hid_elan::{
        self as elan, ElanBus, ElanDeviceParams, ElanFinger, ElanHidIo, ElanQuirks, ElanReport,
    },
    hid_rmi::{self as rmi, AttnReport, DeviceQuirks, HidIo, HidRmiTransport, PhysButtonMap},
    rmi4_core::{
        self, decode_f11_sensor, decode_f12_data1, decode_f12_sensor, decode_f30_buttons,
        f30_build_key_map, f30_control_offsets, find_function, flip_y_axis, read_f01_product_info,
        scan_pdt, F01ProductInfo, F11SensorInfo, F12SensorInfo, F30ButtonMap, F30Query,
        Rmi4Transport, TransportError, F01_DEVICE_CONTROL, F11_2D_TOUCHPAD, F12_2D_TOUCHPAD_NEXT,
        F12_OBJECT_SIZE, F30_GPIO_LED, RMI4_FALLBACK_F11_MAX, RMI4_FALLBACK_F12_MAX,
        RMI4_FALLBACK_MAX_COUNT,
    },
    rmi4_platform::RmiDevicePlatformData,
};
use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock, SpinLockGuard};
use narf_scheduler::workqueue::{self, WorkFn, WorkFuture, WorkRef, WorkStruct};

use crate::attach::{mark_port_activity, AttachOutcome};
use crate::hid::rmi_work::{RmiPort, RmiWork, UsbRmiPort};
use crate::hid::{
    generic,
    identity::{apply_identity, resolve_usb_identity, BindTopology},
    pump_gate::PumpGate,
    touchpad, HidError, HID_REPORT_PROTOCOL, HID_REQ_SET_IDLE, HID_REQ_SET_PROTOCOL,
    STD_REQ_SET_CONFIGURATION,
};
use crate::xhci::{controller_by_id, EndpointConfig, EndpointKind, Xhci};

/// GET_REPORT class request (HID 1.11 §7.2.1).
pub const HID_REQ_GET_REPORT: u8 = 0x01;
/// `bmRequestType` for a Device-to-Host Class request to an
/// interface (USB 2.0 §9.3 table 9-2: 0xA1).
pub const RT_DEV_TO_HOST_CLASS_IFACE: u8 = 0xA1;

/// Elan USB touchpad interface number (Linux `ELAN_TP_USB_INTF`,
/// `hid-elan.c:49`). On composite Elan devices the touchpad lives
/// on interface 1, and Linux refuses the touchpad bind on any
/// other interface (`is_not_elan_touchpad`, `hid-elan.c:51-60`):
/// a single-interface Elan device is not a touchpad. The finder
/// hard-gates on this number for Elan (issue #2796).
pub const ELAN_TP_USB_INTF: u8 = 1;

/// Per-poll buffer size for interrupt-IN reads. RMI ATTN /
/// read-data reports and Elan 8-byte reports are all far smaller;
/// 128 matches the PTP pump's headroom for vendor-extended
/// reports.
pub const RMI_ELAN_IN_BUF_BYTES: usize = 128;

/// Upper bound on a derived RMI output-report size. Real silicon
/// uses 19 or 24 bytes; 256 is a safety cap on the per-write
/// allocation if a malformed descriptor claims a huge Output item.
pub const MAX_OUTPUT_REPORT_SIZE: usize = 256;

/// Bounded wait for one interrupt-IN report inside
/// [`UsbHidIo::poll_input_report`]. A full-speed HID device
/// answers a read-data request within ~2 bus intervals (typically
/// 10 ms each), so 50 ms covers the round trip with margin; the
/// wait is wall-clocked via `monotonic_ns`, not an iteration
/// guess, and `sleep_pumps` ticks through it so the cursor / FB /
/// serial console keep moving.
pub const POLL_INPUT_DEADLINE_NS: u64 = 50_000_000;

/// Default slot-table size for a pump ([`PumpState::new`]):
/// ten slots cover the F$11/F$12 five-finger panels with room
/// for the ten-object F$12 parts. RMI bindings size the table
/// to the advertised count instead ([`PumpState::new_with_slots`],
/// issue #2787).
pub const MAX_PUMP_SLOTS: usize = 10;

// ── Vendor classification ────────────────────────────────────────────

/// Which vendor protocol a USB VID/PID matched.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VendorKind {
    /// Synaptics RMI4-over-HID (`hid_rmi::RMI_DEVICE_TABLE`).
    Rmi { quirks: DeviceQuirks },
    /// Elan HID (`hid_elan::ELAN_DEVICE_TABLE`, USB-bus rows only).
    Elan { quirks: ElanQuirks },
}

/// Classify a USB device by VID/PID. Returns `None` when neither
/// vendor table claims it — the attach cascade then continues to
/// the PTP / consumer / mouse binders. Elan rows whose table bus
/// is `I2cHid` (e.g. the Toshiba Click L9W) never match on USB:
/// `elan::match_device` takes the bus, so the match itself
/// enforces it (issue #2847) and no separate bus check is needed.
pub fn classify(vendor: u16, product: u16) -> Option<VendorKind> {
    if let Some(m) = rmi::match_device(vendor, product) {
        return Some(VendorKind::Rmi { quirks: m.quirks });
    }
    if let Some(m) = elan::match_device(ElanBus::Usb, vendor, product) {
        return Some(VendorKind::Elan { quirks: m.quirks });
    }
    None
}

/// Vendor usage-page floor (Linux `HID_UP_MSVENDOR`,
/// `include/linux/hid.h:305`: `0xff000000`, i.e. page `≥ 0xFF00`).
/// Linux's descriptor scan sets `HID_SCAN_FLAG_VENDOR_SPECIFIC`
/// when a Collection opens with the Usage Page in force at or
/// above this floor.
pub const HID_VENDOR_USAGE_PAGE_FLOOR: u16 = 0xFF00;

/// Group-route classification (issue #1718): the Linux
/// `HID_GROUP_RMI` catch-all, `drivers/hid/hid-rmi.c:1447`
/// (`{ HID_DEVICE(HID_BUS_ANY, HID_GROUP_RMI, HID_ANY_ID,
/// HID_ANY_ID) }` — any VID/PID in group RMI binds `hid-rmi`).
///
/// Linux assigns the group in `hid_scan_report()`
/// (`drivers/hid/hid-core.c:1691-1814`, torvalds/linux master):
/// the group starts at `HID_GROUP_GENERIC`; a Digitizer Contact ID
/// usage on a non-constant Input item (`HID_DG_CONTACTID`,
/// `include/linux/hid.h:581`) moves it to
/// `HID_GROUP_MULTITOUCH` (`hid_scan_input_usage`,
/// `hid-core.c:1525-1536`); then, for a Synaptics VID
/// (`USB_VENDOR_ID_SYNAPTICS`, 0x06CB) whose group is still
/// Generic, the group becomes `HID_GROUP_RMI` iff the scan saw
/// BOTH `HID_SCAN_FLAG_GD_POINTER` — a Collection opened with a
/// Generic Desktop Pointer usage (`HID_GD_POINTER`,
/// `include/linux/hid.h:327`) — and `HID_SCAN_FLAG_VENDOR_SPECIFIC`
/// — a Collection opened on a vendor usage page (≥ 0xFF00)
/// (`hid_scan_collection`, `hid-core.c:1559-1612`).
///
/// Returns `Some(VendorKind::Rmi)` with no quirks (the catch-all
/// row carries no `driver_data`) iff `vendor` is Synaptics and the
/// parsed descriptor carries both signals without a Contact ID
/// input. A Contact ID means Linux assigned MULTITOUCH, and the
/// PTP binder — which runs before this one — owns the device, so
/// this returns `None` for it. Returns `None` for anything else;
/// the caller then falls through to the next binder.
/// Table-matched devices never reach this path — [`classify`]
/// claims them first.
///
/// Fidelity notes (deliberate, documented):
/// - Linux keys `VENDOR_SPECIFIC` on the *global* Usage Page in
///   force at Collection-open, while NARF keys it on each
///   collection usage's own page (see
///   [`ReportDescriptor::collections`]). The two agree whenever
///   usages use the short form — the page in force — which covers
///   every shipping RMI descriptor; they can differ only for
///   4-byte extended-form usages.
/// - Linux also assigns `HID_GROUP_SENSOR_HUB` when a Sensor-page
///   (0x20) Physical/Application Collection opens, which would
///   equally block the RMI assignment; that case is mirrored here
///   via [`ReportDescriptor::has_sensor_collection`] (issue
///   #2794). A Sensor-page collection on a table-matched device
///   does not block it — Linux's VID/PID rows match with
///   `HID_GROUP_ANY`, so only the group route consults the flag.
pub fn classify_group(vendor: u16, desc: &ReportDescriptor) -> Option<VendorKind> {
    if vendor != rmi::USB_VENDOR_ID_SYNAPTICS {
        return None;
    }
    // Sensor-page Physical/Application Collection → Linux assigns
    // HID_GROUP_SENSOR_HUB, which never promotes to RMI (the
    // Synaptics rule only promotes a still-Generic group).
    if desc.has_sensor_collection {
        return None;
    }
    // Contact ID on a non-constant Input field → MULTITOUCH, not
    // RMI (Linux `hid_scan_input_usage`).
    let has_contact_id = desc.fields.iter().any(|f| {
        f.kind == FieldKind::Input
            && !f.flags.contains(FieldFlags::CONSTANT)
            && f.usages
                .iter()
                .any(|&(p, u)| p == digitizer::PAGE && u == digitizer::CONTACT_ID)
    });
    if has_contact_id {
        return None;
    }
    let has_gd_pointer = desc
        .collections
        .iter()
        .any(|&(p, u)| p == generic_desktop::PAGE && u == generic_desktop::POINTER);
    let has_vendor_collection = desc
        .collections
        .iter()
        .any(|&(p, _)| p >= HID_VENDOR_USAGE_PAGE_FLOOR);
    if has_gd_pointer && has_vendor_collection {
        Some(VendorKind::Rmi {
            quirks: DeviceQuirks::empty(),
        })
    } else {
        None
    }
}

// ── Config-blob endpoint finder ──────────────────────────────────────

/// The HID interface + endpoints a bind needs.
#[derive(Copy, Clone, Debug)]
pub struct HidEndpoints {
    pub interface_num: u8,
    pub hid_desc_off: usize,
    pub interrupt_in: EndpointConfig,
    pub interrupt_out: Option<EndpointConfig>,
}

/// Walk a configuration descriptor for HID interfaces with an
/// interrupt-IN endpoint (and an interrupt-OUT endpoint when the
/// interface offers one). When `prefer_interface` is `Some(n)`,
/// the interface numbered `n` is REQUIRED: it wins if it
/// qualifies, and `None` is returned when it does not exist or
/// does not qualify (the Elan interface-1 rule — Linux
/// `is_not_elan_touchpad`, `hid-elan.c:51-60`, refuses the
/// touchpad bind on any other interface, so there is no fallback
/// to the first qualifying interface; issue #2796). When
/// `prefer_interface` is `None` (the RMI path, which has no
/// interface-number gate in Linux `hid-rmi.c`), the first
/// qualifying interface wins. Returns `None` when no HID
/// interface has interrupt-IN.
pub fn find_rmi_elan_interface(cfg: &[u8], prefer_interface: Option<u8>) -> Option<HidEndpoints> {
    let mut candidates: Vec<HidEndpoints> = Vec::new();
    let mut iface_num: Option<u8> = None;
    let mut hid_off: Option<usize> = None;
    let mut in_ep: Option<EndpointConfig> = None;
    let mut out_ep: Option<EndpointConfig> = None;
    // Flush the interface currently being walked into the
    // candidate list (only when it has an interrupt-IN endpoint).
    let flush = |iface_num: &mut Option<u8>,
                 hid_off: &mut Option<usize>,
                 in_ep: &mut Option<EndpointConfig>,
                 out_ep: &mut Option<EndpointConfig>,
                 candidates: &mut Vec<HidEndpoints>| {
        if let (Some(num), Some(off), Some(in_)) = (*iface_num, *hid_off, *in_ep) {
            candidates.push(HidEndpoints {
                interface_num: num,
                hid_desc_off: off,
                interrupt_in: in_,
                interrupt_out: *out_ep,
            });
        }
        *iface_num = None;
        *hid_off = None;
        *in_ep = None;
        *out_ep = None;
    };
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let dtype = cfg[i + 1];
        match dtype {
            // Interface Descriptor (USB 2.0 §9.6.5).
            4 if len >= 9 => {
                flush(
                    &mut iface_num,
                    &mut hid_off,
                    &mut in_ep,
                    &mut out_ep,
                    &mut candidates,
                );
                if cfg[i + 5] == touchpad::HID_INTERFACE_CLASS {
                    iface_num = Some(cfg[i + 2]);
                }
            }
            touchpad::HID_DESC_TYPE_HID if iface_num.is_some() => {
                hid_off = Some(i);
            }
            // Endpoint Descriptor (USB 2.0 §9.6.6).
            5 if len >= 7 && iface_num.is_some() => {
                let ep_addr = cfg[i + 2];
                let attr = cfg[i + 3];
                let mps = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]);
                let xfer_t = attr & 0x03;
                if xfer_t == 3 {
                    if ep_addr & 0x80 != 0 && in_ep.is_none() {
                        in_ep = Some(EndpointConfig {
                            ep_addr,
                            max_packet: mps,
                            kind: EndpointKind::InterruptIn,
                            interval: cfg[i + 6],

                            companion: None,
                        });
                    } else if ep_addr & 0x80 == 0 && out_ep.is_none() {
                        out_ep = Some(EndpointConfig {
                            ep_addr,
                            max_packet: mps,
                            kind: EndpointKind::InterruptOut,
                            interval: cfg[i + 6],

                            companion: None,
                        });
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    flush(
        &mut iface_num,
        &mut hid_off,
        &mut in_ep,
        &mut out_ep,
        &mut candidates,
    );
    if let Some(want) = prefer_interface {
        // Hard gate (issue #2796): the preferred interface is
        // required, never fallen back from. Linux
        // `is_not_elan_touchpad` (`hid-elan.c:51-60`) refuses the
        // touchpad bind when the USB interface is not 1, so a
        // single-interface Elan device must not bind as a touchpad
        // on interface 0.
        return candidates.into_iter().find(|c| c.interface_num == want);
    }
    candidates.into_iter().next()
}

/// Derive the RMI output-report size (the `output_report_size`
/// `HidRmiTransport` pads its encoders to) from the parsed Report
/// Descriptor: the largest Output item declared for any RMI
/// output report ID (0x09 write, 0x0A read-addr, 0x0F set-mode),
/// plus the 1-byte report-id prefix. Falls back to the
/// interrupt-OUT endpoint's MPS when the descriptor declares no
/// Output item for those IDs, and to the interrupt-IN MPS when
/// there is no OUT endpoint at all. Every source is
/// device-derived; the only invented number is the safety cap.
pub fn output_report_size(
    parsed: &ReportDescriptor,
    out_ep: Option<&EndpointConfig>,
    in_ep: &EndpointConfig,
) -> usize {
    let mut bits = 0u32;
    for id in [
        rmi::RMI_WRITE_REPORT_ID,
        rmi::RMI_READ_ADDR_REPORT_ID,
        rmi::RMI_SET_RMI_MODE_REPORT_ID,
    ] {
        bits = bits.max(parsed.report_body_bits(id, FieldKind::Output));
    }
    if bits > 0 {
        return ((bits.div_ceil(8) as usize) + 1).min(MAX_OUTPUT_REPORT_SIZE);
    }
    if let Some(out) = out_ep {
        return (out.max_packet as usize).min(MAX_OUTPUT_REPORT_SIZE);
    }
    (in_ep.max_packet as usize).min(MAX_OUTPUT_REPORT_SIZE)
}

/// Minimum RMI report sizes (Linux `rmi_probe`,
/// `drivers/hid/hid-rmi.c:728-735`, torvalds/linux v7.4-rc5): the
/// write reports occupy 6 bytes and the read handshake looks at
/// the first 3 bytes of an input report, so Linux refuses to drive
/// a device whose reports cannot hold them.
pub const RMI_MIN_OUTPUT_REPORT_SIZE: usize = 6;
pub const RMI_MIN_INPUT_REPORT_SIZE: usize = 3;

/// Validate the RMI report IDs against the parsed Report
/// Descriptor — Linux `rmi_probe`'s `rmi_check_valid_report_id`
/// calls plus the size gate (`drivers/hid/hid-rmi.c:705-735`,
/// torvalds/linux v7.4-rc5) — BEFORE any mode-set traffic. The
/// descriptor must declare all three RMI reports: the set-mode
/// Feature report (0x0F, any size — Linux checks existence only),
/// the write Output report (0x09, at least 6 bytes), and the ATTN
/// Input report (0x0C, at least 3 bytes). Lengths are Linux-style
/// (`hid_report_len`): the declared body plus the 1-byte
/// report-id prefix.
///
/// Returns `Some((output_report_size, input_report_size))` on
/// success, `None` when a required report is missing or
/// undersized. A `None` here must fail the bind *without* touching
/// the device mode — that is the whole point: the old code set
/// ATTN mode first and only then discovered the device was not a
/// usable RMI part (issue #2794).
pub fn validate_rmi_reports(parsed: &ReportDescriptor) -> Option<(usize, usize)> {
    /// Length of the report with the given ID and kind, including
    /// the 1-byte report-id prefix; `None` when the descriptor
    /// declares no field of that ID + kind.
    fn report_len(parsed: &ReportDescriptor, id: u8, kind: FieldKind) -> Option<usize> {
        if !parsed
            .fields
            .iter()
            .any(|f| f.report_id == id && f.kind == kind)
        {
            return None;
        }
        let body = parsed.report_body_bits(id, kind);
        Some((body.div_ceil(8) as usize) + 1)
    }
    // Set-mode Feature report: existence only, like Linux.
    report_len(parsed, rmi::RMI_SET_RMI_MODE_REPORT_ID, FieldKind::Feature)?;
    let out_size = report_len(parsed, rmi::RMI_WRITE_REPORT_ID, FieldKind::Output)?;
    if out_size < RMI_MIN_OUTPUT_REPORT_SIZE {
        return None;
    }
    let in_size = report_len(parsed, rmi::RMI_ATTN_REPORT_ID, FieldKind::Input)?;
    if in_size < RMI_MIN_INPUT_REPORT_SIZE {
        return None;
    }
    Some((out_size, in_size))
}

/// Bring up an RMI transport in Linux's order
/// (`rmi_input_configured`, `drivers/hid/hid-rmi.c:515-552`,
/// torvalds/linux v7.4-rc5): validate the RMI reports against the
/// descriptor, set ATTN mode, set page 0, then walk the PDT.
/// Every failure *before* the mode-set leaves the device
/// untouched; every failure *after* it restores `RMI_MODE_OFF`
/// first, so the caller can fall back to generic HID with the
/// device back in mouse-emulation mode instead of stranded in
/// ATTN mode under a dispatcher that cannot decode its reports
/// (issue #2794).
///
/// The PDT walk itself still runs before the binding is
/// registered — deliberately, not as Linux does it
/// (`rmi_register_transport_device` runs first there and the core
/// fails later). NARF's pump needs the probe result at bind time,
/// and registering a probeless binding would race the pump: ATTN
/// reports arriving between registration and probe completion
/// would compete with the probe's `poll_input_report` for the
/// same interrupt-IN stream. Linux's outcome on a broken PDT is
/// a dead device bound to `hid-rmi`; NARF fails closed to generic
/// HID with the mode restored, which is strictly better, and the
/// failure signal is the same.
pub fn bring_up_rmi_transport<H: HidIo>(
    transport: &mut HidRmiTransport<H>,
    parsed: &ReportDescriptor,
) -> Result<RmiProbe, TransportError> {
    if validate_rmi_reports(parsed).is_none() {
        return Err(TransportError::Protocol);
    }
    if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
        return Err(TransportError::Protocol);
    }
    // From here the device is in ATTN mode: every failure restores
    // OFF before returning. The transport's quirks decide whether
    // F$30 is probed at all (`HAS_PHYS_BUTTONS`, issue #2781).
    let quirks = transport.quirks();
    match transport
        .set_page(0)
        .and_then(|()| RmiProbe::probe_with_quirks(transport, quirks))
    {
        Ok(probe) => Ok(probe),
        Err(e) => {
            let _ = transport.set_mode(rmi::RMI_MODE_OFF);
            Err(e)
        }
    }
}

// ── UsbHidIo: HidIo + ElanHidIo over xHCI ───────────────────────────

/// Synchronous HID transport over xHCI: interrupt-OUT for output
/// reports, control SET_REPORT for Feature reports, control
/// GET_REPORT for Feature reads, and a bounded wall-clocked wait
/// on the interrupt-IN endpoint for input reports.
///
/// See the module docs for the `block_on_spin` safety argument.
/// The backend holds ids only (no `&Xhci` borrow) so the
/// `HidRmiTransport` that owns it can live in the binding registry.
#[derive(Copy, Clone, Debug)]
pub struct UsbHidIo {
    controller: u8,
    slot_id: u8,
    interface: u8,
    in_dci: u8,
    out_dci: Option<u8>,
    quirks: DeviceQuirks,
}

impl UsbHidIo {
    pub fn new(
        controller: u8,
        slot_id: u8,
        interface: u8,
        in_dci: u8,
        out_dci: Option<u8>,
        quirks: DeviceQuirks,
    ) -> Self {
        Self {
            controller,
            slot_id,
            interface,
            in_dci,
            out_dci,
            quirks,
        }
    }

    fn xhci(&self) -> Option<Arc<Xhci>> {
        controller_by_id(self.controller)
    }

    /// Issue one SET_REPORT control transfer (HID 1.11 §7.2.2).
    /// `report_type`: 2 = Output, 3 = Feature. `report[0]` is the
    /// report ID: it rides in `wValue`, and in the data stage
    /// unless it is 0 (Linux `usbhid_set_raw_report`). Empty
    /// reports are a caller bug, not a STALL.
    fn set_report(&mut self, report_type: u16, report: &[u8]) -> Result<(), TransportError> {
        if report.is_empty() {
            return Err(TransportError::Short);
        }
        let xhci = self.xhci().ok_or(TransportError::NotReady)?;
        let report_id = report[0] as u16;
        let body = if report_id == 0 { &report[1..] } else { report };
        narf_scheduler::block_on_spin(xhci.control_out(
            self.slot_id,
            touchpad::RT_HOST_TO_DEV_CLASS_IFACE,
            touchpad::HID_REQ_SET_REPORT,
            (report_type << 8) | report_id,
            self.interface as u16,
            body,
        ))
        .map_err(|_| TransportError::Short)?;
        Ok(())
    }

    /// Issue one GET_REPORT(Feature) control transfer (HID 1.11
    /// §7.2.1). The device returns the report with its ID byte
    /// intact, which is what the Elan param decoder expects.
    fn get_report(&mut self, report_id: u8, dst: &mut [u8]) -> Result<usize, TransportError> {
        if dst.is_empty() {
            return Err(TransportError::Short);
        }
        let xhci = self.xhci().ok_or(TransportError::NotReady)?;
        narf_scheduler::block_on_spin(xhci.control_in(
            self.slot_id,
            RT_DEV_TO_HOST_CLASS_IFACE,
            HID_REQ_GET_REPORT,
            (3u16 << 8) | report_id as u16,
            self.interface as u16,
            dst,
        ))
        .map_err(|_| TransportError::Short)
    }
}

impl HidIo for UsbHidIo {
    /// Send a fully-built output report. Prefers the interrupt-OUT
    /// endpoint (the Linux `hid_hw_output_report` path); the
    /// `OUTPUT_SET_REPORT` quirk (Acer Switch 5) and the
    /// no-OUT-endpoint case both route through SET_REPORT(Output)
    /// instead, matching Linux `hid-rmi.c`'s quirk branch. Returns
    /// once the report went out.
    fn output_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
        if report.is_empty() {
            return Err(TransportError::Short);
        }
        if self.quirks.contains(DeviceQuirks::OUTPUT_SET_REPORT) || self.out_dci.is_none() {
            return self.set_report(2, report);
        }
        let xhci = self.xhci().ok_or(TransportError::NotReady)?;
        let dci = self.out_dci.unwrap_or(0);
        let len = report.len() as u32;
        // A completion that an earlier report left is not this one's.
        while let Ok(Some(_)) = xhci.poll_interrupt_out(self.slot_id, dci, len) {}
        xhci.arm_interrupt_out(self.slot_id, dci, report)
            .map_err(|_| TransportError::Short)?;
        // The endpoint has one buffer, so the next report waits for this one
        // (`usbhid_output_report`).
        let mut sent = Ok(None);
        let _ = narf_scheduler::responsive_spin_until(
            || {
                sent = xhci.poll_interrupt_out(self.slot_id, dci, len);
                !matches!(sent, Ok(None))
            },
            narf_time::Deadline::after_ms(1_000),
        );
        match sent {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(TransportError::Timeout),
            Err(_) => Err(TransportError::Short),
        }
    }

    /// Send a Feature report via `SET_REPORT(HID_FEATURE_REPORT)`.
    fn set_feature_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
        self.set_report(3, report)
    }

    /// Read one pending input report, waiting up to
    /// [`POLL_INPUT_DEADLINE_NS`] for the device to answer. Each
    /// iteration drains the xHCI event ring (via
    /// `poll_interrupt_in`), so the response is observed as soon
    /// as the controller posts it — no executor involvement is
    /// needed. `sleep_pumps` ticks keep the console alive across
    /// the wait. Timeout is the caller's retry signal
    /// (`HidRmiTransport::read_block` retries up to 16 times
    /// before giving up).
    fn poll_input_report(&mut self, dst: &mut [u8]) -> Result<usize, TransportError> {
        let xhci = self.xhci().ok_or(TransportError::NotReady)?;
        let deadline = narf_time::monotonic_ns().saturating_add(POLL_INPUT_DEADLINE_NS);
        let mut i = 0u32;
        loop {
            match xhci.poll_interrupt_in(self.slot_id, self.in_dci, dst) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => {}
                Err(_) => return Err(TransportError::Short),
            }
            if narf_time::monotonic_ns() >= deadline {
                return Err(TransportError::Timeout);
            }
            i += 1;
            if i % 1024 == 0 {
                narf_scheduler::sleep_pumps::run();
            }
        }
    }
}

impl ElanHidIo for UsbHidIo {
    /// Issue `SET_REPORT(HID_FEATURE_REPORT)` with the given body.
    fn set_feature(&mut self, report: &[u8]) -> Result<(), TransportError> {
        self.set_report(3, report)
    }

    /// Issue `GET_REPORT(HID_FEATURE_REPORT)` of `len` bytes into
    /// `dst`. Returns the number of bytes received.
    fn get_feature(&mut self, report_id: u8, dst: &mut [u8]) -> Result<usize, TransportError> {
        self.get_report(report_id, dst)
    }
}

// ── RMI probe ────────────────────────────────────────────────────────
//
// Mirrors the I2C-HID sibling lane's `probe_device` semantics
// (PR #1686, unmerged at authoring time) against the synchronous
// `Rmi4Transport` surface, so the two transports agree on what
// "probed" means without either depending on the other's branch:
// scan the whole PDT (issue #2777), require F$01 plus a 2D sensor
// (F$11 or F$12), read the F$01 product info (which also proves
// the register round-trip works end to end), and learn the F$30
// GPIO count.

/// Interrupt-source map: `(function_number, source_mask)` in PDT
/// order. Linux `rmi_scan_pdt` assigns interrupt sources
/// sequentially down the table; the mask is what an ATTN report's
/// source byte is tested against.
pub fn build_interrupt_map(table: &[PdtEntry]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    let mut bit: u32 = 0;
    for e in table {
        let mut mask = 0u8;
        for _ in 0..e.interrupt_source_count {
            if bit < 8 {
                mask |= 1 << bit;
            }
            bit += 1;
        }
        out.push((e.function_number, mask));
    }
    out
}

/// Probed RMI4 device: the PDT table plus the functions the pump
/// needs, the F$30 GPIO count, the F$11/F$12 sensor limits, and
/// the interrupt-source map.
#[derive(Debug)]
pub struct RmiProbe {
    pub table: Vec<PdtEntry>,
    pub product: F01ProductInfo,
    pub f01: PdtEntry,
    pub f11: Option<PdtEntry>,
    pub f12: Option<PdtEntry>,
    pub f30: Option<PdtEntry>,
    /// True when the PDT scan found the device in bootloader
    /// (flash-programming) mode (issue #2777, Linux
    /// `rmi_check_bootloader_mode`). Flagged, not failed.
    pub bootloader_mode: bool,
    /// PDT-properties byte read at 0x00EF after the scan
    /// (0x00 when the read failed — Linux assumes 0x00,
    /// `rmi_driver.c:1221`).
    pub pdt_properties: u8,
    pub f30_gpio_count: u8,
    /// Per-GPIO F$30 key map (Linux `rmi_f30_map_gpios`,
    /// tracker #3723): valid button lines in BTN_LEFT /
    /// BTN_RIGHT / BTN_MIDDLE / … order. Empty when F$30 is
    /// absent/disabled or the ctrl2/ctrl3 read failed — the
    /// pump then emits no F$30 buttons rather than guessing
    /// from the raw bitmap (the old bit-0 `clickpad_btn_left`
    /// collapse, wrong for multi-button parts and for parts
    /// whose bit 0 is not a button). Mirrors
    /// `rmi4_core::Rmi4DeviceProbe::f30_buttons`.
    pub f30_buttons: F30ButtonMap,
    /// Linux `gpio_data.disable` (issue #2781): set for a
    /// `HAS_PHYS_BUTTONS` device (`hid-rmi.c:760`). F$30 is then
    /// not probed (`f30_gpio_count` 0) and its data register is
    /// never read — the physical buttons come from the HID
    /// layer ([`PhysButtonMap`]) instead. Mirrors
    /// `rmi4_core::Rmi4DeviceProbe::f30_gpio_disabled`.
    pub f30_gpio_disabled: bool,
    /// Decoded F$12 sensor limits (`None` when the device has
    /// no F$12 function). A decode failure fails the probe
    /// (issue #2778) — the pump never runs on placeholder
    /// maxima — so a `Some` here is always a real decode.
    pub f12_sensor: Option<F12SensorInfo>,
    /// Decoded F$11 sensor limits (`None` when the device has
    /// no F$11 function or the query reads failed — the pump
    /// falls back to the 12-bit field placeholder then). Needed
    /// for the Y flip (issue #2789): the flip axis is the
    /// sensor maximum of whichever 2D function the frame came
    /// from.
    pub f11_sensor: Option<F11SensorInfo>,
    pub interrupt_map: Vec<(u8, u8)>,
}

impl RmiProbe {
    /// Walk the PDT and verify the silicon is a usable RMI4
    /// touchpad. Fails with `TransportError::Protocol` when F$01
    /// is missing, no 2D sensor exists, or an F$12 sensor
    /// decode fails (issue #2778 — Linux fails the F$12
    /// function probe instead of binding it on placeholder
    /// maxima, and this probe never decodes F$11, so a dropped
    /// F$12 leaves no usable sensor); bus errors from the
    /// transport propagate unchanged (the caller treats any
    /// error as "fall back to generic HID").
    pub fn probe(transport: &mut dyn Rmi4Transport) -> Result<Self, TransportError> {
        Self::probe_with_quirks(transport, DeviceQuirks::empty())
    }

    /// This probe in the shape the shared configuration, suspend and
    /// resume steps in `rmi4_core` take, with the platform data Linux's
    /// HID transport passes (`rmi_hid_pdata`).
    fn core_probe(&self) -> rmi4_core::Rmi4DeviceProbe {
        rmi4_core::Rmi4DeviceProbe {
            table: self.table.clone(),
            product: self.product,
            f11: self.f11,
            f12: self.f12,
            f30: self.f30,
            bootloader_mode: self.bootloader_mode,
            pdt_properties: self.pdt_properties,
            f30_gpio_count: self.f30_gpio_count,
            f30_buttons: self.f30_buttons,
            f30_gpio_disabled: self.f30_gpio_disabled,
            f11_sensor: self.f11_sensor,
            f12_sensor: self.f12_sensor,
            interrupt_map: rmi4_core::build_interrupt_map(&self.table),
            platform: RmiDevicePlatformData::laptop_default(),
            optional: rmi4_core::optional_functions(&self.table),
        }
    }

    /// [`Self::probe`] for a device with quirks `quirks`. A
    /// `HAS_PHYS_BUTTONS` device (issue #2781) leaves F$30
    /// disabled: no F$30 query read, no button source — Linux's
    /// `rmi_f30_probe` returns before touching a register when
    /// `gpio_data.disable` is set (`rmi_f30.c:374`).
    pub fn probe_with_quirks(
        transport: &mut dyn Rmi4Transport,
        quirks: DeviceQuirks,
    ) -> Result<Self, TransportError> {
        use core::fmt::Write as _;
        let scan = scan_pdt(transport)?;
        let table = scan.table;
        let f01 = find_function(&table, F01_DEVICE_CONTROL)
            .copied()
            .ok_or(TransportError::Protocol)?;
        // Full F$01 product info (issue #2779): the 21-byte
        // basic query plus the conditional Query 42 / DS4 /
        // package-ID / build-ID queries.
        let product = read_f01_product_info(transport, f01.query_addr())?;
        let f11 = find_function(&table, F11_2D_TOUCHPAD).copied();
        let f12 = find_function(&table, F12_2D_TOUCHPAD_NEXT).copied();
        let f30 = find_function(&table, F30_GPIO_LED).copied();
        if f11.is_none() && f12.is_none() {
            return Err(TransportError::Protocol);
        }
        // F$30 GPIO/LED line count from its query registers (2
        // bytes at the query base). Defaults to 8 (one button byte)
        // when the function exists but the query read fails, and 0
        // when there is no F$30 function at all — or when F$30
        // is disabled (`HAS_PHYS_BUTTONS`, issue #2781).
        let f30_gpio_disabled = quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS);
        let mut f30_gpio_count = if f30.is_some() && !f30_gpio_disabled {
            8
        } else {
            0
        };
        let mut f30_buttons = F30ButtonMap::default();
        if let Some(f30e) = f30.as_ref().filter(|_| !f30_gpio_disabled) {
            let mut qbuf = [0u8; 2];
            if transport.read_block(f30e.query_addr(), &mut qbuf).is_ok() {
                if let Ok(q) = F30Query::decode(&qbuf) {
                    f30_gpio_count = q.gpio_led_count;
                    if q.has_gpio() && q.register_count() > 0 {
                        let (off2, off3) = f30_control_offsets(&q);
                        let reg_count = q.register_count();
                        let mut ctrl2 = alloc::vec![0u8; reg_count];
                        let mut ctrl3 = alloc::vec![0u8; reg_count];
                        let ctrl_base = f30e.control_base as u16;
                        if transport.read_block(ctrl_base + off2, &mut ctrl2).is_ok()
                            && transport.read_block(ctrl_base + off3, &mut ctrl3).is_ok()
                        {
                            f30_buttons = f30_build_key_map(&q, &ctrl2, &ctrl3);
                        }
                    }
                }
            }
        }
        let interrupt_map = build_interrupt_map(&table);
        // F$12 sensor limits (issue #2778): a failed decode
        // fails the probe — Linux fails the F$12 function probe
        // instead of binding it on placeholder maxima, and
        // a dropped F$12 leaves no usable sensor (a device
        // exposes one touch sensor; the F$11 decode below is
        // for F$11-only parts).
        let f12_sensor = match f12.as_ref() {
            Some(f) => match decode_f12_sensor(transport, f) {
                Ok(info) => Some(info),
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  usb-rmi: dropping F$12 sensor: decode failed ({:?}); Linux refuses this function (rmi_f12_probe error)",
                        e
                    );
                    return Err(TransportError::Protocol);
                }
            },
            None => None,
        };
        // F$11 sensor limits, same best-effort shape: the Y
        // flip (issue #2789) needs the F$11 maxima on F$11-only
        // parts.
        let f11_sensor = f11
            .as_ref()
            .and_then(|f| decode_f11_sensor(transport, f).ok());
        Ok(Self {
            table,
            product,
            f01,
            f11,
            f12,
            f30,
            bootloader_mode: scan.bootloader_mode,
            pdt_properties: scan.pdt_properties,
            f30_gpio_count,
            f30_buttons,
            f30_gpio_disabled,
            f12_sensor,
            f11_sensor,
            interrupt_map,
        })
    }

    /// Sensor-maximum X/Y: F$12 preferred (a device never
    /// exposes both as its touch sensor); field-width fallbacks
    /// when nothing decoded. Mirrors
    /// `rmi4_core::Rmi4DeviceProbe::sensor_axis_maxima` — the
    /// same axis the shared pump flips Y against (issue #2789).
    pub fn sensor_axis_maxima(&self) -> (u16, u16) {
        if let Some(f12) = self.f12_sensor {
            return (f12.max_x, f12.max_y);
        }
        if let Some(f11) = self.f11_sensor {
            return (f11.max_x, f11.max_y);
        }
        if self.f12.is_some() {
            (RMI4_FALLBACK_F12_MAX, RMI4_FALLBACK_F12_MAX)
        } else {
            (RMI4_FALLBACK_F11_MAX, RMI4_FALLBACK_F11_MAX)
        }
    }

    /// Maximum F$12 objects the sensor reports. A probe that
    /// kept its F$12 function always decoded it (issue #2778
    /// fails the probe on decode failure); the 5 is a
    /// last-resort default for a `None` field, not a value any
    /// bound sensor runs on.
    pub fn f12_max_objects(&self) -> usize {
        self.f12_sensor
            .map(|s| s.max_objects)
            .unwrap_or(RMI4_FALLBACK_MAX_COUNT)
    }

    /// Simultaneous-contact slots for the caps and the pump:
    /// the decoded F$12 object count when an F$12 sensor is
    /// present, else the F$11 fallback (the F$11 path here
    /// decodes at most 5 fingers — see `pump_rmi_report`).
    pub fn sensor_slots(&self) -> usize {
        if self.f12.is_some() {
            self.f12_max_objects()
        } else {
            RMI4_FALLBACK_MAX_COUNT
        }
    }

    /// Interrupt-source mask for `function_number` (0 when the
    /// function is absent or owns no sources).
    pub fn source_mask_for(&self, function_number: u8) -> u8 {
        self.interrupt_map
            .iter()
            .find(|(f, _)| *f == function_number)
            .map(|(_, m)| *m)
            .unwrap_or(0)
    }
}

/// Data registers that hold the F$30 button bitmap.
fn f30_data_len(probe: &RmiProbe) -> usize {
    (probe.f30_gpio_count.min(32) as usize).div_ceil(8).max(1)
}

/// The register blocks (address, length) that [`pump_rmi_report`] reads
/// back for `report`: the 2D data unless the report holds it, and the F$30
/// buttons.
fn attention_reads(probe: &RmiProbe, report: &[u8]) -> Vec<(u16, usize)> {
    let mut reads = Vec::new();
    let Some(attn) = AttnReport::decode(report) else {
        return reads;
    };
    let sources = attn.interrupt_sources;
    let f12_mask = probe.source_mask_for(F12_2D_TOUCHPAD_NEXT);
    let f11_mask = probe.source_mask_for(F11_2D_TOUCHPAD);
    if f12_mask != 0 && sources & f12_mask != 0 {
        if let Some(f12) = &probe.f12 {
            if sources != f12_mask || attn.data.len() < F12_OBJECT_SIZE {
                reads.push((f12.data_addr(), probe.f12_max_objects() * F12_OBJECT_SIZE));
            }
        }
    } else if f11_mask != 0 && sources & f11_mask != 0 {
        if let Some(f11) = &probe.f11 {
            if sources != f11_mask {
                reads.push((f11.data_addr(), TouchpadReport::frame_size(5)));
            }
        }
    }
    if let Some(f30) = probe.f30.as_ref().filter(|_| !probe.f30_gpio_disabled) {
        if sources & probe.source_mask_for(F30_GPIO_LED) != 0 {
            reads.push((f30.data_addr(), f30_data_len(probe)));
        }
    }
    reads
}

/// Read the F$30 button bitmap when its interrupt source fired.
/// Returns `Some((left, right, middle))` on a clean read, `None`
/// when F$30 is absent, silent, or the register read fails (the
/// caller keeps the previous button state). One bit per GPIO,
/// active-low — `decode_f30_buttons` inverts to "true = pressed"
/// and the probe's key map routes each valid line to its button
/// (Linux `rmi_f30_attention`; tracker #3723). Always `None` when
/// F$30 is disabled (`HAS_PHYS_BUTTONS`, issue #2781): the
/// buttons then come from the HID layer, and reading F$30 here
/// would add a second BTN_LEFT source.
fn read_rmi_buttons(
    transport: &mut dyn Rmi4Transport,
    probe: &RmiProbe,
    sources: u8,
) -> Option<((bool, bool, bool), [bool; 3])> {
    if probe.f30_gpio_disabled {
        return None;
    }
    let f30 = probe.f30.as_ref()?;
    if sources & probe.source_mask_for(F30_GPIO_LED) == 0 {
        return None;
    }
    let mut buf = alloc::vec![0u8; f30_data_len(probe)];
    if transport.read_block(f30.data_addr(), &mut buf).is_err() {
        return None;
    }
    match decode_f30_buttons(&buf, probe.f30_gpio_count) {
        Ok(bitmap) => Some((
            probe.f30_buttons.buttons(bitmap),
            probe.f30_buttons.extra_buttons(bitmap),
        )),
        Err(_) => None,
    }
}

// ── Shared pump state ────────────────────────────────────────────────
//
// One slot table + evdev emitter drives both vendors' contact
// streams. Semantics mirror the I2C-HID sibling's `Rmi4PumpState`
// (PR #1686): per-slot Down/Move/Up `TouchEvent`s on the global
// ring and a slot-protocol-B frame on the evdev node. No
// relative-pointer feed: Linux emits none for RMI4 absolute
// sensors or for Elan touchpads (`hid-elan.c` reports ABS_X/ABS_Y
// + BTN_TOUCH only) — issue #2771.

/// One contact in a pump frame.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PumpContact {
    pub present: bool,
    pub x: i32,
    pub y: i32,
    pub pressure: i32,
}

impl PumpContact {
    pub const fn absent() -> Self {
        Self {
            present: false,
            x: 0,
            y: 0,
            pressure: 0,
        }
    }
}

/// Mutable per-binding pump state, carried between reports.
/// The slot table is sized at construction — `new_with_slots`
/// with the probe's advertised count for RMI bindings (issue
/// #2787); the `new` default covers the Elan bindings, whose
/// reports carry at most [`elan::ELAN_MAX_FINGERS`] contacts.
///
/// Tracking ids are monotonic per new contact (Linux
/// `input_mt_new_trkid`: `trkid++ & TRKID_MAX`, issue #2849):
/// a slot that goes live gets a fresh id, a slot that stays live
/// keeps its id, and a re-touch never reuses the previous
/// contact's id — libinput can then tell "same finger lifted
/// and put down again" from "finger held".
#[derive(Debug)]
pub struct PumpState {
    slots: Vec<bool>,
    last_pos: Vec<(i32, i32)>,
    /// Live tracking id per slot (`None` while the slot is empty).
    trkids: Vec<Option<i32>>,
    /// Next tracking id to issue (Linux `input_mt_new_trkid`).
    next_trkid: i32,
    evdev: MtEvdevState,
    /// (left, right, middle) button state of the last frame.
    last_buttons: (bool, bool, bool),
    /// F$30 extra buttons staged for the next frame.
    pending_extra: Option<[bool; 3]>,
    last_extra: [bool; 3],
    /// Stashed Elan 0x82 first-finger half, completed by each
    /// 0x83 second-finger half until the next 0x82 overwrites it
    /// (Linux `prev_report`, never cleared — issue #2797).
    elan_prev_first: Option<[u8; elan::ELAN_INPUT_REPORT_SIZE]>,
}

impl PumpState {
    /// Pump with the default [`MAX_PUMP_SLOTS`] slots.
    pub fn new() -> Self {
        Self::new_with_slots(MAX_PUMP_SLOTS)
    }

    /// Pump with `slots` slots — the probe's advertised
    /// object/finger count ([`RmiProbe::sensor_slots`]). `0` is
    /// clamped to 1 so a malformed probe cannot produce a
    /// permanently-dead pump.
    pub fn new_with_slots(slots: usize) -> Self {
        let slots = slots.max(1);
        Self {
            slots: alloc::vec![false; slots],
            last_pos: alloc::vec![(0, 0); slots],
            trkids: alloc::vec![None; slots],
            next_trkid: 0,
            evdev: MtEvdevState::new(slots),
            last_buttons: (false, false, false),
            pending_extra: None,
            last_extra: [false; 3],
            elan_prev_first: None,
        }
    }

    /// Issue the next tracking id (Linux `input_mt_new_trkid`,
    /// `drivers/input/input-mt.c`: `trkid++ & TRKID_MAX`).
    fn new_trkid(&mut self) -> i32 {
        let id = self.next_trkid & TRKID_MAX;
        self.next_trkid = (self.next_trkid + 1) & TRKID_MAX;
        id
    }

    /// Test-only: seed the next tracking id to issue, so the
    /// `TRKID_MAX` wrap is reachable without 64 Ki contacts.
    #[doc(hidden)]
    pub fn __set_next_trkid_for_test(&mut self, id: i32) {
        self.next_trkid = id & TRKID_MAX;
    }

    /// Stage F$30 extra buttons for the next emitted frame.
    pub fn set_extra_buttons(&mut self, extra: [bool; 3]) {
        self.pending_extra = Some(extra);
    }

    /// Number of slots this pump tracks.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Emit one frame of contacts: `TouchEvent`s on the global ring
    /// plus a slot-protocol-B evdev frame. No relative-pointer
    /// feed: Linux emits none for RMI4 absolute sensors or Elan
    /// touchpads (issue #2771). `btn_left` of `None` keeps the
    /// previous button state (a frame that carries no button
    /// information). Coordinates are normalised into the shared
    /// 0..=65535 touch space against `x_range` / `y_range`. Returns
    /// the number of events pushed.
    pub fn emit_contacts(
        &mut self,
        contacts: &[PumpContact],
        btn_left: Option<bool>,
        x_range: (i32, i32),
        y_range: (i32, i32),
        node: &DeviceNode,
    ) -> usize {
        // Left-only sources (Elan) leave right / middle as
        // they were.
        let buttons = btn_left.map(|left| (left, self.last_buttons.1, self.last_buttons.2));
        self.emit_frame(contacts, buttons, x_range, y_range, node)
    }

    /// Emit one contact frame with a full (left, right, middle)
    /// button state — the F$30 key-map path (tracker #3723).
    /// `None` holds the previous button state.
    pub fn emit_contacts_buttons(
        &mut self,
        contacts: &[PumpContact],
        buttons: Option<(bool, bool, bool)>,
        x_range: (i32, i32),
        y_range: (i32, i32),
        node: &DeviceNode,
    ) -> usize {
        self.emit_frame(contacts, buttons, x_range, y_range, node)
    }

    /// Emit a button-only frame: the (left, right, middle) state
    /// of a `HAS_PHYS_BUTTONS` RMI device's HID-layer buttons
    /// (issue #2781). Tracked contacts are left untouched; the
    /// next touch frame carries `None` and holds this state.
    /// Returns the number of `TouchEvent`s pushed (always 0).
    pub fn emit_buttons(&mut self, buttons: (bool, bool, bool), node: &DeviceNode) -> usize {
        self.emit_frame(&[], Some(buttons), (0, 0), (0, 0), node)
    }

    /// Release every tracked contact and button (Linux
    /// `mt_release_contacts` shape): the device stopped sending
    /// ATTN reports (mouse-mode fallback, issue #2795), so no
    /// finger may stay down in userspace. Returns the number of
    /// release events pushed.
    pub fn release_all(
        &mut self,
        x_range: (i32, i32),
        y_range: (i32, i32),
        node: &DeviceNode,
    ) -> usize {
        let absent: Vec<PumpContact> = alloc::vec![PumpContact::absent(); self.slots.len()];
        self.set_extra_buttons([false; 3]);
        self.emit_frame(&absent, Some((false, false, false)), x_range, y_range, node)
    }

    /// One frame: contacts plus the (left, right, middle) button
    /// state (`None` holds the previous state).
    fn emit_frame(
        &mut self,
        contacts: &[PumpContact],
        buttons: Option<(bool, bool, bool)>,
        x_range: (i32, i32),
        y_range: (i32, i32),
        node: &DeviceNode,
    ) -> usize {
        let mut pushed = 0usize;
        let mut updates: Vec<MtContactUpdate> = Vec::new();
        // Contacts past the table are dropped — the table is
        // sized from the probe, so that bound only bites when a
        // caller hands the pump more contacts than the device
        // advertised (issue #2787).
        for (i, c) in contacts.iter().enumerate().take(self.slots.len()) {
            let slot = i as u8;
            if c.present {
                // A slot that goes live gets a fresh monotonic id;
                // a slot that stays live keeps its id (Linux
                // `input_mt_report_slot_state`, issue #2849) — the
                // slot index is never the tracking id.
                let (state, trkid) = if self.slots[i] {
                    (TouchState::Move, self.trkids[i].unwrap_or(0))
                } else {
                    (TouchState::Down, self.new_trkid())
                };
                self.trkids[i] = Some(trkid);
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot,
                    tracking_id: Some(trkid),
                    id: i as u16,
                    x: TouchEvent::normalise_axis(c.x, x_range.0, x_range.1) as i32,
                    y: TouchEvent::normalise_axis(c.y, y_range.0, y_range.1) as i32,
                    pressure: c.pressure,
                    state,
                    distance: 0,
                    touch_major: 0,
                    touch_minor: 0,
                    orientation: 0,
                }));
                updates.push(MtContactUpdate {
                    slot: i,
                    active: true,
                    tracking_id: trkid,
                    x: c.x,
                    y: c.y,
                    pressure: Some(c.pressure),
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: Some(MT_TOOL_FINGER),
                });
                self.slots[i] = true;
                self.last_pos[i] = (c.x, c.y);
                pushed += 1;
            } else if self.slots[i] {
                let (lx, ly) = self.last_pos[i];
                // The release carries the contact's own id (not
                // the slot index); the slot's id is forgotten so
                // the next touch on this slot gets a fresh one.
                let trkid = self.trkids[i].unwrap_or(0);
                self.trkids[i] = None;
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot,
                    tracking_id: Some(trkid),
                    id: i as u16,
                    x: TouchEvent::normalise_axis(lx, x_range.0, x_range.1) as i32,
                    y: TouchEvent::normalise_axis(ly, y_range.0, y_range.1) as i32,
                    pressure: 0,
                    state: TouchState::Up,
                    distance: 0,
                    touch_major: 0,
                    touch_minor: 0,
                    orientation: 0,
                }));
                updates.push(MtContactUpdate {
                    slot: i,
                    active: false,
                    tracking_id: trkid,
                    x: lx,
                    y: ly,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
                self.slots[i] = false;
                pushed += 1;
            }
        }
        // `None` holds the previous button state.
        // The button state still reaches the evdev node via
        // `dispatch_frame` below; the global ring and the evdev
        // node carry no relative-pointer feed for these absolute
        // sensors (Linux parity, issue #2771).
        let btn = buttons.unwrap_or(self.last_buttons);
        let extra = self.pending_extra.take();
        self.evdev.dispatch_frame_with_tail(
            node,
            &updates,
            btn.0,
            btn.1,
            btn.2,
            extra.map(|extra_buttons| narf_input::evdev::MtFrameTail {
                extra_buttons: Some(extra_buttons),
                ..Default::default()
            }),
        );
        if let Some(extra) = extra {
            self.last_extra = extra;
        }
        self.last_buttons = btn;
        pushed
    }
}

impl Default for PumpState {
    fn default() -> Self {
        Self::new()
    }
}

// ── RMI ATTN pump ────────────────────────────────────────────────────
//
// F$12 (modern 2D sensor) takes precedence — a device never
// exposes both F$11 and F$12 as its touch sensor. Single-source
// ATTN reports carry the packed data inline; for multi-source ATTN
// reports the function's Data registers are read back (Linux takes
// each function's bytes out of the report, one after the other:
// `drvdata->attn_data`). The binding's worker has read them by then
// ([`attention_reads`], [`run_rmi_work`]).

/// Decode one RMI ATTN report into contacts + button state, then
/// emit. Register blocks (multi-source ATTN, F$30 buttons) come
/// from `registers`, which has them already
/// ([`crate::hid::rmi_work::Registers`]). Returns the number of
/// events pushed.
fn pump_rmi_report(
    binding: &RmiElanBinding,
    probe: &RmiProbe,
    registers: &mut dyn Rmi4Transport,
    report: &[u8],
) -> usize {
    let Some(attn) = AttnReport::decode(report) else {
        return 0;
    };
    let sources = attn.interrupt_sources;
    // Linux `flip_y` (issue #2789): the flip axis is the decoded
    // sensor maximum of whichever 2D function produced the frame
    // — the same axis the shared pump flips against. The flip
    // happens at contact construction, not in `emit_contacts`:
    // the Elan-native path shares that emitter and its contacts
    // are already flipped in `ElanFinger::decode`.
    let max_y = probe.sensor_axis_maxima().1 as i32;
    let f12_mask = probe.source_mask_for(F12_2D_TOUCHPAD_NEXT);
    let f11_mask = probe.source_mask_for(F11_2D_TOUCHPAD);
    let mut contacts: Vec<PumpContact> = Vec::new();
    if f12_mask != 0 && sources & f12_mask != 0 {
        if let Some(f12) = &probe.f12 {
            let single_source = sources == f12_mask;
            let nobj = attn.data.len() / F12_OBJECT_SIZE;
            let decoded = if single_source && nobj > 0 {
                decode_f12_data1(attn.data, nobj).ok()
            } else {
                // Multi-source ATTN: read Data 1 back from the
                // register — `probe.f12_max_objects()` objects,
                // decoded at probe time from the F$12 Data-1
                // descriptor (fallback 5).
                let nobj = probe.f12_max_objects();
                let mut buf = alloc::vec![0u8; nobj * F12_OBJECT_SIZE];
                match registers.read_block(f12.data_addr(), &mut buf) {
                    Ok(()) => decode_f12_data1(&buf, nobj).ok(),
                    Err(_) => None,
                }
            };
            if let Some(objs) = decoded {
                contacts = objs
                    .iter()
                    .map(|o| PumpContact {
                        present: o.present && o.is_touching_finger(),
                        x: o.x as i32,
                        y: flip_y_axis(o.y as i32, max_y),
                        pressure: o.z as i32,
                    })
                    .collect();
            }
        }
    } else if f11_mask != 0 && sources & f11_mask != 0 {
        if let Some(f11) = &probe.f11 {
            let single_source = sources == f11_mask;
            // F$11 frame: `TouchpadReport::frame_size` —
            // `ceil(n/4)` finger-state bytes + 5 bytes per
            // finger (5 fingers max, matching the sibling lane).
            // The old `1 + 5 * 5` read-back buffer was one
            // state byte short, so the multi-source
            // read-back never parsed (issue #2773); a short
            // single-source ATTN now reports its complete
            // fingers instead of dropping the frame
            // (`TouchpadReport::parse`).
            let decoded = if single_source {
                TouchpadReport::parse(attn.data, 5).ok()
            } else {
                let mut buf = alloc::vec![0u8; TouchpadReport::frame_size(5)];
                match registers.read_block(f11.data_addr(), &mut buf) {
                    Ok(()) => TouchpadReport::parse(&buf, 5).ok(),
                    Err(_) => None,
                }
            };
            if let Some(rep) = decoded {
                contacts = rep
                    .fingers
                    .iter()
                    .map(|f| PumpContact {
                        present: f.present,
                        x: f.x as i32,
                        y: flip_y_axis(f.y as i32, max_y),
                        pressure: 0,
                    })
                    .collect();
            }
        }
    }
    let btn = read_rmi_buttons(registers, probe, sources);
    // F$12 coordinates are full-range u16 (0..=0xFFFF); F$11
    // coordinates are 12-bit (0..=0x0FFF). Normalise against the
    // range of the sensor that actually produced this frame.
    let ranges = if probe.f12.is_some() {
        (0, 0xFFFF)
    } else {
        (0, 0x0FFF)
    };
    let mut pump = binding.pump.lock();
    if let Some((_, extra)) = btn {
        pump.set_extra_buttons(extra);
    }
    pump.emit_contacts_buttons(
        &contacts,
        btn.map(|(buttons, _)| buttons),
        ranges,
        ranges,
        &binding.evdev_node,
    )
}

// ── Elan USB pump ────────────────────────────────────────────────────
//
// 0x81 single-finger: the on-main `ElanReport` decoder (faithful
// to Linux — every present finger decodes the same record at
// `+3`; single-finger mode reports one finger). 0x82 stashes the
// first-finger half; 0x83 completes the pair (first present finger
// from the stashed record at `+3`, second present finger from the
// 0x83 record at `+1`), exactly as Linux `elan_usb_report_input`.

/// Decode one Elan USB input report into contacts + button state,
/// then emit. Returns the number of events pushed.
/// Build the led-class hardware-drive hook for a bound Elan
/// touchpad (Linux `elan_mute_led_set_brigtness`,
/// `hid-elan.c:411-445`; issue #2798). Installed on the
/// `elan:red:mute` class device at bind time; the class device
/// invokes it from `set_brightness` with the desired mute state,
/// so the LED is driven only from that callback — never from the
/// pump, and never from an `EV_LED` write to the input device.
///
/// The hook reuses the binding's `ElanMuteLed` state machine: it
/// sends the 0xBC Feature report only when the desired state
/// differs from the last successfully driven state, and records
/// the drive only on success, so a failed send retries on the
/// next brightness write. Non-LED bindings never reach a send —
/// their `ElanMuteLed` answers `None` to every decision (and the
/// bind path installs no hook for them at all).
///
/// Context: `set_brightness` runs in the LED core's synchronous
/// contexts (workqueue sync work, sysfs write path — never inside
/// executor poll), so the `UsbHidIo::set_feature` →
/// `block_on_spin` bridge is safe here, the same bridge the bind
/// path uses. No lock is held while the device answers
/// ([`ElanIo::with`]), and callers go one after the other.
fn mute_led_drive_hook(binding: &Arc<RmiElanBinding>) -> Arc<dyn Fn(bool) + Send + Sync> {
    let binding = Arc::clone(binding);
    Arc::new(move |on: bool| {
        let RmiElanKind::Elan { io, .. } = &binding.kind else {
            return;
        };
        // `elan::set_mute_led` is generic over `T: ElanHidIo`
        // and cannot take the boxed `dyn` transport; use the
        // pending-drive / mark-driven pair around the trait
        // method directly, with the same body.
        let _ = io.with(|io| {
            let Some(want) = binding.mute_led.lock().pending_drive(on) else {
                return;
            };
            if io.set_feature(&elan::encode_mute_led(want)).is_ok() {
                binding.mute_led.lock().mark_driven(want);
            }
        });
    })
}

fn pump_elan_report(binding: &RmiElanBinding, max_y: u16, report: &[u8]) -> usize {
    if report.is_empty() {
        return 0;
    }
    // The pump never touches the mute LED (issue #2798): Linux
    // drives it only from the `elan:red:mute` led-class
    // callback, and an `EV_LED` write to the input device never
    // reaches hardware. The led-class drive hook installed at
    // bind time owns the 0xBC Feature report.
    match report[0] {
        // Linux `elan_raw_event` (`hid-elan.c`) dispatches all
        // four Elan report IDs on either bus with no bus check
        // (issue #2851): 0x81/0x82/0x83 at 8 bytes and 0x5D at
        // 32 bytes. The i2c pump already routes the USB-format
        // IDs (#3059); this arm is the USB side of the same
        // dispatch — a 32-byte 0x5D report here decodes through
        // `elan_i2c_report_input`'s decoder instead of dropping.
        // Each decoder enforces its own exact size, so a
        // wrong-size report still emits nothing.
        elan::ELAN_SINGLE_FINGER | elan::ELAN_MT_I2C => {
            let decoded = if report[0] == elan::ELAN_MT_I2C {
                ElanReport::decode_i2c(report, max_y)
            } else {
                ElanReport::decode_usb_single_finger(report, max_y)
            };
            let Some(rep) = decoded else {
                return 0;
            };
            let contacts: Vec<PumpContact> = rep
                .fingers
                .iter()
                .map(|f| PumpContact {
                    present: f.present,
                    x: f.x as i32,
                    y: f.y as i32,
                    pressure: f.pressure as i32,
                })
                .collect();
            binding.pump.lock().emit_contacts(
                &contacts,
                Some(rep.btn_left),
                binding.x_range,
                binding.y_range,
                &binding.evdev_node,
            )
        }
        elan::ELAN_MT_FIRST_FINGER => {
            if report.len() == elan::ELAN_INPUT_REPORT_SIZE {
                let mut state = binding.pump.lock();
                let mut prev = [0u8; elan::ELAN_INPUT_REPORT_SIZE];
                prev.copy_from_slice(&report[..elan::ELAN_INPUT_REPORT_SIZE]);
                state.elan_prev_first = Some(prev);
            }
            0
        }
        elan::ELAN_MT_SECOND_FINGER => {
            if report.len() != elan::ELAN_INPUT_REPORT_SIZE {
                return 0;
            }
            // Linux never clears `prev_report`: a repeated 0x83
            // re-emits the same pair until the next 0x82
            // overwrites the stash (issue #2797).
            let prev = binding.pump.lock().elan_prev_first;
            let Some(prev) = prev else {
                return 0;
            };
            if prev[0] != elan::ELAN_MT_FIRST_FINGER {
                return 0;
            }
            let mut contacts: Vec<PumpContact> = Vec::new();
            let mut seen_first = false;
            for i in 0..elan::ELAN_MAX_FINGERS {
                if prev[2] & (1 << (i + 3)) != 0 {
                    if !seen_first {
                        seen_first = true;
                        let f = ElanFinger::decode(&prev[3..8], max_y).unwrap_or_default();
                        contacts.push(PumpContact {
                            present: true,
                            x: f.x as i32,
                            y: f.y as i32,
                            pressure: f.pressure as i32,
                        });
                    } else {
                        let f = ElanFinger::decode(&report[1..6], max_y).unwrap_or_default();
                        contacts.push(PumpContact {
                            present: true,
                            x: f.x as i32,
                            y: f.y as i32,
                            pressure: f.pressure as i32,
                        });
                    }
                } else {
                    contacts.push(PumpContact::absent());
                }
            }
            binding.pump.lock().emit_contacts(
                &contacts,
                Some(prev[2] & 0x01 != 0),
                binding.x_range,
                binding.y_range,
                &binding.evdev_node,
            )
        }
        _ => 0,
    }
}

// ── Binding ──────────────────────────────────────────────────────────

/// The register transport of an RMI4 pad for its reset and system sleep. A
/// transfer polls the bus for its answer, so interrupts stay on while the
/// lock is held. Who does more with it than take a report that was put aside
/// has the pad to themselves (`RmiWork::bus`) and keeps the pump away
/// ([`PumpGate`]).
pub struct RmiTransport(SpinLock<Box<dyn Rmi4Transport + Send + Sync>>);

impl RmiTransport {
    /// A transport for a bound pad.
    pub fn new(transport: Box<dyn Rmi4Transport + Send + Sync>) -> Self {
        Self(SpinLock::new(transport))
    }

    fn lock(&self) -> SpinLockGuard<'_, Box<dyn Rmi4Transport + Send + Sync>, IrqsEnabled> {
        self.0.lock(IrqsEnabled)
    }
}

impl fmt::Debug for RmiTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RmiTransport").finish_non_exhaustive()
    }
}

/// The vendor half of a bound touchpad.
pub enum RmiElanKind {
    /// Synaptics RMI4-over-HID: probed PDT, the transport for the
    /// reset and system sleep, and the work that reads registers
    /// for reports (multi-source ATTN, F$30 buttons). The transport
    /// is boxed behind the trait so the binding type stays
    /// concrete across backends. The probe is
    /// boxed too: inline it made this variant far larger than
    /// `Elan` (`clippy::large_enum_variant`).
    Rmi {
        probe: Box<RmiProbe>,
        transport: RmiTransport,
        work: Box<RmiWork>,
        /// HID-layer physical buttons (`HAS_PHYS_BUTTONS`, issue
        /// #2781): `Some` only for a quirked device whose
        /// descriptor declares Mouse / Pointer buttons. Its
        /// reports carry the device's only button source — F$30
        /// is disabled in `probe`.
        phys_buttons: Option<PhysButtonMap>,
        /// The F$01 NOSLEEP bit from before the last suspend (Linux
        /// `f01->old_nosleep`); `None` while running.
        old_nosleep: IrqSafeSpinLock<Option<bool>>,
    },
    /// Elan HID: probe-time parameters + the backend (kept for
    /// the mute-LED control path; the pump itself is pure decode
    /// and never touches it).
    Elan {
        params: ElanDeviceParams,
        io: ElanIo,
        quirks: ElanQuirks,
    },
}

/// The backend of an Elan binding. A transfer waits for the device, so its
/// caller takes the backend out and waits without the lock.
pub struct ElanIo(IrqSafeSpinLock<Option<Box<dyn ElanHidIo + Send + Sync>>>);

impl fmt::Debug for ElanIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElanIo").finish_non_exhaustive()
    }
}

impl ElanIo {
    fn new(io: Box<dyn ElanHidIo + Send + Sync>) -> Self {
        Self(IrqSafeSpinLock::new(Some(io)))
    }

    /// Run `f` with the backend, after other callers. `None` if one of them
    /// keeps it for longer than a control transfer may take.
    fn with<R>(&self, f: impl FnOnce(&mut (dyn ElanHidIo + Send + Sync)) -> R) -> Option<R> {
        // Held over a wait: nobody who wants the backend is polled on top.
        let _nested = narf_scheduler::sleep_pumps::block_nested();
        let mut taken = None;
        narf_scheduler::responsive_spin_until(
            || {
                taken = self.0.lock().take();
                taken.is_some()
            },
            narf_time::Deadline::after_ms(5_000),
        );
        let mut io = taken?;
        let result = f(&mut *io);
        *self.0.lock() = Some(io);
        Some(result)
    }
}

// Manual `Debug`: the boxed trait objects (`dyn Rmi4Transport` /
// `dyn ElanHidIo`) are not `Debug`, and `Debug` is not an auto
// trait so it cannot be added to the `dyn` bounds (E0225) — a
// derived impl would fail. The transport / io fields are omitted.
impl fmt::Debug for RmiElanKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rmi {
                probe,
                phys_buttons,
                ..
            } => f
                .debug_struct("Rmi")
                .field("probe", probe)
                .field("phys_buttons", phys_buttons)
                .finish_non_exhaustive(),
            Self::Elan { params, quirks, .. } => f
                .debug_struct("Elan")
                .field("params", params)
                .field("quirks", quirks)
                .finish_non_exhaustive(),
        }
    }
}

/// One bound USB-HID RMI4 / Elan touchpad. Held in the global
/// [`RMI_ELAN_DEVICES`] registry; the supervisor's pump cycle
/// drains reports off each.
pub struct RmiElanBinding {
    pub controller: u8,
    pub slot_id: u8,
    pub in_dci: u8,
    pub interface_num: u8,
    /// Hub context — (parent hub slot id, downstream port) — when
    /// the touchpad sits behind a hub; `None` on a root port. The
    /// pump feeds `attach::mark_port_activity` with it whenever a
    /// report completes, so an in-use touchpad's port never
    /// idle-suspends mid-gesture (#840).
    pub hub_port: Option<(u8, u8)>,
    pub kind: RmiElanKind,
    /// Keeps the pump away while the pad is configured or asleep.
    gate: PumpGate,
    /// The reset work has this pad to do ([`queue_reset`]).
    reset_wanted: AtomicBool,
    pub pump: IrqSafeSpinLock<PumpState>,
    /// Mouse-mode recovery gate (issue #2795,
    /// `usb_rmi_dispatch`): rate-limits ATTN-mode restores
    /// so a device streaming mouse reports cannot storm.
    pub mouse_gate: IrqSafeSpinLock<narf_input_driver::usb_rmi_dispatch::MouseRecoveryGate>,
    /// Pump-error recovery ladder (issue #2795,
    /// `usb_rmi_pump_recovery`): re-arm/reset/unregister
    /// budget across consecutive poll failures.
    pub pump_recovery: IrqSafeSpinLock<narf_input_driver::usb_rmi_pump_recovery::PumpRecovery>,
    /// Mute-LED drive state (Elan `HAS_LED` bindings only; the
    /// state machine answers `NotPresent` on any other binding).
    /// The led-class drive hook installed at bind time sends
    /// through this (issue #2798); the pump never touches it.
    pub mute_led: IrqSafeSpinLock<elan::ElanMuteLed>,
    /// Its LED class device, until [`unregister_rmi_elan_evdev`]. The device's
    /// drive hook has this binding, so the two would keep each other.
    mute_led_class: IrqSafeSpinLock<Option<elan::MuteLed>>,
    /// Normalisation ranges for the global-ring TouchEvents:
    /// RMI F$12 is full-range u16, F$11 is 12-bit; Elan uses the
    /// probed max-X / max-Y.
    pub x_range: (i32, i32),
    pub y_range: (i32, i32),
    /// evdev ROUTER device id — for unregister on detach.
    pub(crate) evdev_id: DeviceId,
    /// evdev DeviceNode — MT frames dispatched here.
    pub(crate) evdev_node: Arc<DeviceNode>,
}

impl fmt::Debug for RmiElanBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RmiElanBinding")
            .field("controller", &self.controller)
            .field("slot_id", &self.slot_id)
            .field("in_dci", &self.in_dci)
            .field("interface_num", &self.interface_num)
            .field("hub_port", &self.hub_port)
            .field("kind", &self.kind)
            .field("pump", &self.pump)
            .field("mute_led", &self.mute_led)
            .field("x_range", &self.x_range)
            .field("y_range", &self.y_range)
            .field("evdev_id", &self.evdev_id)
            .field("evdev_node", &self.evdev_node)
            .finish()
    }
}

/// Bound RMI/Elan touchpads, one registry per xHCI controller.
/// Populated by [`try_bind_rmi_elan_already_addressed`]; consumed
/// by [`pump_all`].
static RMI_ELAN_DEVICES: crate::xhci::PerController<Vec<Arc<RmiElanBinding>>> =
    crate::per_controller_vec!();

/// Lock-free atomic count of bound RMI/Elan touchpads.
/// Diagnostics (fb::status::paint, panel counters) read this
/// WITHOUT taking the registry lock.
pub static ATTACHED_RMI_ELAN_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Number of bound RMI/Elan touchpads. Test + diagnostics helper.
pub fn attached_rmi_elan_count() -> usize {
    ATTACHED_RMI_ELAN_COUNT.load(core::sync::atomic::Ordering::Acquire) as usize
}

// ── evdev caps ───────────────────────────────────────────────────────

fn axis(min: i32, max: i32) -> AxisInfo {
    AxisInfo {
        min,
        max,
        fuzz: 0,
        flat: 0,
        res: 0,
    }
}

fn add_mt_axes(caps: &mut DeviceCaps, max_slots: usize, x: AxisInfo, y: AxisInfo) {
    caps.add_abs_info(abs::ABS_X, x);
    caps.add_abs_info(abs::ABS_Y, y);
    caps.add_abs_info(
        abs::ABS_MT_SLOT,
        axis(0, max_slots.saturating_sub(1) as i32),
    );
    caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0, 0xFFFF));
    caps.add_abs_info(abs::ABS_MT_POSITION_X, x);
    caps.add_abs_info(abs::ABS_MT_POSITION_Y, y);
}

// Touchpads advertise the legacy finger-count keys alongside protocol-B
// slots. libinput requires BTN_TOOL_FINGER even for a fully MT device.
// (Linux `input_mt_init_slots` with `INPUT_MT_POINTER`, issue #2849:
// FINGER + DOUBLETAP always, TRIPLETAP at 3 slots, QUADTAP at 4,
// QUINTTAP at 5.)
fn add_touchpad_tools(caps: &mut DeviceCaps, max_slots: usize) {
    for (at, code) in [
        btn::BTN_TOOL_FINGER,
        btn::BTN_TOOL_DOUBLETAP,
        btn::BTN_TOOL_TRIPLETAP,
        btn::BTN_TOOL_QUADTAP,
        btn::BTN_TOOL_QUINTTAP,
    ]
    .into_iter()
    .enumerate()
    {
        if at < max_slots.max(2) {
            caps.add_key(code);
        }
    }
}

/// Caps for an RMI4 touchpad: slot-protocol-B axes over the full
/// sensor range, `ABS_MT_TOOL_TYPE` (`MT_TOOL_FINGER` per active
/// slot), finger-count `BTN_TOOL_*` keys, and the F$30 buttons
/// the probe's key map mapped (`f30_buttons`, tracker #3723):
/// BTN_LEFT / BTN_RIGHT / BTN_MIDDLE for the first three mapped
/// lines and `INPUT_PROP_BUTTONPAD` exactly when one button was
/// mapped (Linux `rmi_f30_map_gpios`, `rmi_f30.c:266-267` — the
/// same rule `i2c_hid_touch::build_rmi_caps` applies; buttons
/// past the third are mapped but not advertised until the pump
/// emits them). `slots` is the probe's advertised object
/// count ([`RmiProbe::sensor_slots`], issue #2787) — the caps must
/// offer one slot per object the pump can track. `phys` covers a
/// device that may carry HID-layer physical
/// buttons. With `phys` (`HAS_PHYS_BUTTONS`, issue #2781) the
/// node advertises exactly the buttons the descriptor's Mouse /
/// Pointer collection declares and no `INPUT_PROP_BUTTONPAD`:
/// F$30 is disabled, and BUTTONPAD comes only from F$30 in Linux
/// (`rmi_f30_map_gpios`), while the HID buttons are mapped by
/// hid-input (`hid-rmi.c` `rmi_input_mapping`).
fn rmi_caps_with(
    slots: usize,
    phys: Option<&PhysButtonMap>,
    f30_buttons: &F30ButtonMap,
) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    add_mt_axes(&mut caps, slots, axis(0, 0xFFFF), axis(0, 0xFFFF));
    add_touchpad_tools(&mut caps, slots);
    // The pump reports `MT_TOOL_FINGER` per active slot (Linux
    // `input_mt_report_slot_state`, issue #2849); the axis range
    // is the uapi `MT_TOOL_MAX`.
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    caps.add_abs_info(abs::ABS_PRESSURE, axis(0, 255));
    caps.add_abs_info(abs::ABS_MT_PRESSURE, axis(0, 255));
    caps.add_key(evkey::BTN_TOUCH);
    caps.add_prop(prop::POINTER);
    match phys {
        Some(phys) => {
            let (left, right, middle) = phys.declared_buttons();
            if left {
                caps.add_key(evkey::BTN_LEFT);
            }
            if right {
                caps.add_key(evkey::BTN_RIGHT);
            }
            if middle {
                caps.add_key(evkey::BTN_MIDDLE);
            }
        }
        None => {
            let n_buttons = f30_buttons.button_count();
            if n_buttons >= 1 {
                caps.add_key(evkey::BTN_LEFT);
            }
            if n_buttons >= 2 {
                caps.add_key(evkey::BTN_RIGHT);
            }
            if n_buttons >= 3 {
                caps.add_key(evkey::BTN_MIDDLE);
            }
            for code in [evkey::BTN_SIDE, evkey::BTN_EXTRA, evkey::BTN_FORWARD] {
                if f30_buttons.has_key(code) {
                    caps.add_key(code);
                }
            }
            if n_buttons == 1 {
                caps.add_prop(prop::BUTTONPAD);
            }
        }
    }
    caps
}

/// Caps for an Elan touchpad: slot-protocol-B axes over the probed
/// max-X / max-Y (with the probed resolution, as Linux sets
/// `input_abs_set_res`), `ABS_MT_TOOL_TYPE` (`MT_TOOL_FINGER` per
/// active slot), finger-count `BTN_TOOL_*` keys, clickpad button,
/// `INPUT_PROP_POINTER | INPUT_PROP_BUTTONPAD`. `has_led` adds
/// `LED_MUTE` to the ledbit (mirrors
/// `i2c_hid_touch::build_elan_caps`): the mute LED's userspace
/// surface — evdev `EV_LED` writes and the `elan:red:mute`
/// led-class device — both converge on that bit. The bit is state
/// only: the hardware drive runs from the led-class callback
/// through the bind-time hook (issue #2798), never from the pump,
/// so an `EV_LED` write never reaches hardware — matching Linux.
fn elan_caps(params: &ElanDeviceParams, has_led: bool) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    let x = AxisInfo {
        min: 0,
        max: params.max_x as i32,
        fuzz: 0,
        flat: 0,
        res: params.res_x_dots_per_mm as i32,
    };
    let y = AxisInfo {
        min: 0,
        max: params.max_y as i32,
        fuzz: 0,
        flat: 0,
        res: params.res_y_dots_per_mm as i32,
    };
    add_mt_axes(&mut caps, elan::ELAN_MAX_FINGERS, x, y);
    add_touchpad_tools(&mut caps, elan::ELAN_MAX_FINGERS);
    // The pump reports `MT_TOOL_FINGER` per active slot (Linux
    // `input_mt_report_slot_state`, issue #2849); the axis range
    // is the uapi `MT_TOOL_MAX`.
    caps.add_abs_info(abs::ABS_MT_TOOL_TYPE, axis(0, MT_TOOL_MAX));
    caps.add_abs_info(abs::ABS_PRESSURE, axis(0, elan::ELAN_MAX_PRESSURE as i32));
    caps.add_abs_info(
        abs::ABS_MT_PRESSURE,
        axis(0, elan::ELAN_MAX_PRESSURE as i32),
    );
    caps.add_key(evkey::BTN_TOUCH);
    caps.add_key(evkey::BTN_LEFT);
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
    if has_led {
        caps.add_led(evled::LED_MUTE);
    }
    caps
}

// ── Bind ─────────────────────────────────────────────────────────────

/// Caller-side post-address RMI/Elan bind: VID/PID classify →
/// HID interface + endpoints → Report Descriptor fetch → endpoint
/// config → SET_CONFIGURATION → SET_PROTOCOL(Report) → SET_IDLE →
/// arm interrupt-IN → vendor probe → evdev register.
///
/// Returns `Err(HidError::NotBootKeyboard)` when the VID/PID is
/// not in either vendor table and the descriptor carries no
/// `HID_GROUP_RMI` group signals, when no HID interface qualifies
/// (including an Elan device with no interface 1 — the hard gate
/// of issue #2796), or when the Elan vendor probe fails — the
/// attach dispatcher treats any error as "try the next binder".
/// An Elan probe failure is returned, not papered over: Linux
/// `elan_probe` (`hid-elan.c`) fails into `hid_hw_stop` when
/// `elan_start_multitouch` or the LED init fails, so the device is
/// stopped with no input device. NARF's equivalent is to decline
/// the bind — the remaining cascade binders cannot reconfigure the
/// already-configured endpoint (`configure_endpoints` refuses it),
/// `settle_outcome`'s raw-HID bind fails the same way, and the
/// device ends up addressed but unbound: no input device, no pump,
/// and the one armed TRB completes once and is never re-armed, so
/// the endpoint goes quiet. An RMI probe failure is NOT returned to
/// the dispatcher directly: this function falls back to generic HID
/// for the same interface first, so the device stays bound. The RMI
/// bring-up validates the reports before setting ATTN mode and
/// restores mouse-emulation mode on any later probe failure (issue
/// #2794), so the generic dispatcher sees the device in its
/// power-on mode, never stranded in ATTN mode with vendor reports
/// it cannot decode; a device that answers nothing is broken either
/// way.
pub async fn try_bind_rmi_elan_already_addressed(
    xhci_dev: &Xhci,
    slot_id: u8,
    vendor: u16,
    product: u16,
    cfg: &[u8],
    topo: BindTopology,
) -> Result<AttachOutcome, HidError> {
    // Table match first. A Synaptics device with no table row can
    // still be RMI via the HID_GROUP_RMI group route (issue
    // #1718), decided from the report descriptor fetched below —
    // so only Synaptics VIDs proceed past this point without a
    // table hit. Any other vendor cannot be group-routed (Linux
    // assigns HID_GROUP_RMI to Synaptics VIDs only), so fail fast
    // exactly as before, with no extra GET_DESCRIPTOR round trip.
    let table_kind = classify(vendor, product);
    if table_kind.is_none() && vendor != rmi::USB_VENDOR_ID_SYNAPTICS {
        return Err(HidError::NotBootKeyboard);
    }
    let prefer = match table_kind {
        Some(VendorKind::Elan { .. }) => Some(ELAN_TP_USB_INTF),
        _ => None,
    };
    let eps = find_rmi_elan_interface(cfg, prefer).ok_or(HidError::NoInterruptIn)?;
    let report_len =
        touchpad::report_descriptor_length(cfg, eps.hid_desc_off).ok_or(HidError::NoInterruptIn)?;
    if report_len == 0 || report_len > 4096 {
        return Err(HidError::NoInterruptIn);
    }
    let mut blob = alloc::vec![0u8; report_len as usize];
    let _ = xhci_dev
        .control_in(
            slot_id,
            touchpad::RT_DEV_TO_HOST_STD_IFACE,
            crate::xhci::USB_REQ_GET_DESCRIPTOR,
            (touchpad::HID_DESC_TYPE_REPORT as u16) << 8,
            eps.interface_num as u16,
            &mut blob,
        )
        .await
        .map_err(HidError::Xhci)?;
    let parsed = narf_hid::descriptor::parse(&blob).map_err(|_| HidError::NoInterruptIn)?;

    // Group route: a table miss on a Synaptics VID is decided by
    // the descriptor, here — before any endpoint configuration —
    // so a non-RMI Synaptics device falls through to the next
    // binder untouched.
    let kind = match table_kind {
        Some(kind) => kind,
        None => classify_group(vendor, &parsed).ok_or(HidError::NotBootKeyboard)?,
    };

    // Configure xHC-side endpoint contexts (IN + OUT when the
    // interface offers one).
    let mut ep_list = alloc::vec![eps.interrupt_in];
    if let Some(out) = eps.interrupt_out {
        ep_list.push(out);
    }
    xhci_dev
        .configure_endpoints(slot_id, &ep_list)
        .await
        .map_err(HidError::Xhci)?;

    // SET_CONFIGURATION before any class request (USB 2.0 §9.4.7)
    // — a HID touchpad held in Address state will STALL
    // SET_REPORT. bConfigurationValue at offset +5 of the 9-byte
    // cfg-descriptor header.
    if cfg.len() < 9 || cfg[1] != 2 {
        return Err(HidError::NoInterruptIn);
    }
    let cfg_value = cfg[5];
    xhci_dev
        .control_out(
            slot_id,
            0x00,
            STD_REQ_SET_CONFIGURATION,
            cfg_value as u16,
            0,
            &[],
        )
        .await
        .map_err(HidError::Xhci)?;

    // SET_PROTOCOL(Report) — HID §7.2.6. Synaptics / Elan
    // touchpads advertise the Boot interface for BIOS compat AND
    // ship powered-up in Boot Mouse protocol; without this the
    // device keeps emitting 3-byte boot-mouse reports instead of
    // vendor reports. Mirrors `hid::touchpad`.
    xhci_dev
        .control_out(
            slot_id,
            touchpad::RT_HOST_TO_DEV_CLASS_IFACE,
            HID_REQ_SET_PROTOCOL,
            HID_REPORT_PROTOCOL,
            eps.interface_num as u16,
            &[],
        )
        .await
        .map_err(HidError::Xhci)?;

    // SET_IDLE(0, 0) — "report on state change only". Non-fatal:
    // devices that don't implement it STALL; SET_PROTOCOL above
    // was the load-bearing call. Mirrors `BootKeyboard::attach`.
    let _ = xhci_dev
        .control_out(
            slot_id,
            touchpad::RT_HOST_TO_DEV_CLASS_IFACE,
            HID_REQ_SET_IDLE,
            0,
            eps.interface_num as u16,
            &[],
        )
        .await;

    // Arm one Normal TRB so the controller starts polling the
    // device — same pattern as `BootKeyboard::attach`. The probe's
    // `poll_input_report` and the pump both drain this endpoint.
    let in_dci = ((eps.interrupt_in.ep_addr & 0x0F) * 2) + 1;
    let in_len = (eps.interrupt_in.max_packet as usize).max(64) as u32;
    xhci_dev
        .arm_interrupt_in(slot_id, in_dci, in_len)
        .map_err(HidError::Xhci)?;
    let out_dci = eps.interrupt_out.map(|e| (e.ep_addr & 0x0F) * 2);
    let out_size = output_report_size(&parsed, eps.interrupt_out.as_ref(), &eps.interrupt_in);

    // Vendor probe. RMI failure falls back to generic HID for the
    // same (already configured + armed) interface; Elan failure
    // declines the bind (issue #2796) — see the `Err` arm below.
    match probe_and_register(
        xhci_dev,
        slot_id,
        kind,
        VendorProbeParams {
            interface_num: eps.interface_num,
            in_dci,
            out_dci,
            out_size,
        },
        &parsed,
        topo,
    )
    .await
    {
        Ok(outcome) => {
            super::raw::publish(xhci_dev, slot_id, eps.interface_num).await;
            Ok(outcome)
        }
        Err(e) => {
            use core::fmt::Write as _;
            // Elan probe failure (issue #2796): do NOT fall back
            // to generic HID. Linux `elan_probe` (`hid-elan.c:494-
            // 508`) fails into `hid_hw_stop` when
            // `elan_start_multitouch` or the LED init fails, so
            // the device is stopped with no input device — never
            // left live under a generic driver, possibly with
            // absolute mode half-set. Return the error to the
            // attach dispatcher: the remaining cascade binders
            // cannot reconfigure the already-configured endpoint
            // (`configure_endpoints` refuses it), and
            // `settle_outcome`'s raw-HID bind fails the same way,
            // so the device ends up addressed but unbound — no
            // input device, no pump, and the one armed TRB
            // completes once and is never re-armed, so the
            // endpoint goes quiet. That is the closest NARF
            // equivalent to `hid_hw_stop` without breaking the
            // dispatcher rule that binders must not call
            // `disable_slot` themselves.
            if matches!(kind, VendorKind::Elan { .. }) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  usb-hid: rmi-elan slot={} elan probe failed ({:?}); declining bind (no generic-HID fallback, issue #2796)",
                    slot_id, e
                );
                return Err(HidError::NotBootKeyboard);
            }
            let _ = writeln!(
                narf_console::Writer,
                "  usb-hid: rmi-elan slot={} vendor probe failed ({:?}); falling back to generic HID",
                slot_id, e
            );
            generic::try_bind_generic_already_armed(
                xhci_dev,
                slot_id,
                eps.interface_num,
                in_dci,
                &blob,
                topo.port,
                topo.hub_port,
            )
            .await
            .map(|()| AttachOutcome::GenericHid)
            .map_err(|_| HidError::NotBootKeyboard)
        }
    }
}

/// Endpoint parameters for the vendor probe: the interface and
/// interrupt endpoints the probe binds to, plus the output report
/// size the transport needs.
#[derive(Copy, Clone, Debug)]
struct VendorProbeParams {
    interface_num: u8,
    in_dci: u8,
    out_dci: Option<u8>,
    out_size: usize,
}

/// Run the vendor probe and register the binding. Every error is
/// mapped to `HidError::NotBootKeyboard` — the value is only a
/// "not bound" signal for the caller (which falls back to generic
/// HID for RMI, and declines the bind for Elan — issue #2796).
#[allow(clippy::too_many_arguments)]
async fn probe_and_register(
    xhci_dev: &Xhci,
    slot_id: u8,
    kind: VendorKind,
    params: VendorProbeParams,
    parsed: &ReportDescriptor,
    topo: BindTopology,
) -> Result<AttachOutcome, HidError> {
    const NOT_BOUND: HidError = HidError::NotBootKeyboard;
    let VendorProbeParams {
        interface_num,
        in_dci,
        out_dci,
        out_size,
    } = params;
    match kind {
        VendorKind::Rmi { quirks } => {
            let io = UsbHidIo::new(
                xhci_dev.id(),
                slot_id,
                interface_num,
                in_dci,
                out_dci,
                quirks,
            );
            let mut transport = HidRmiTransport::new(io, out_size, quirks);
            let port = UsbRmiPort {
                controller: xhci_dev.id(),
                slot_id,
                generation: xhci_dev.device_generation(slot_id).ok_or(NOT_BOUND)?,
                interface: interface_num,
                out_dci: out_dci.filter(|_| !quirks.contains(DeviceQuirks::OUTPUT_SET_REPORT)),
            };
            // Report-ID validation, ATTN mode-set, page 0, then the
            // PDT walk — in that order (Linux `rmi_probe` +
            // `rmi_input_configured`). A failed probe restores
            // mouse-emulation mode inside, so the generic-HID
            // fallback in the caller never inherits a device left
            // in ATTN mode (issue #2794).
            let probe = bring_up_rmi_transport(&mut transport, parsed).map_err(|_| NOT_BOUND)?;
            // HAS_PHYS_BUTTONS (issue #2781): the probe left F$30
            // disabled; the buttons are the descriptor's Mouse /
            // Pointer usages, reported on the same node.
            let phys_buttons = PhysButtonMap::for_quirks(quirks, parsed);
            let mut caps = rmi_caps_with(
                probe.sensor_slots(),
                phys_buttons.as_ref(),
                &probe.f30_buttons,
            );
            if let Some(id) = resolve_usb_identity(
                xhci_dev,
                slot_id,
                topo.port,
                topo.hub_port,
                "USB RMI4 Touchpad",
            )
            .await
            {
                apply_identity(&mut caps, &id);
            }
            let (evdev_id, evdev_node) = ROUTER.register_device(caps);
            // Pump sized to the advertised object count (issue
            // #2787); read before the probe moves into `kind`.
            let pump_slots = probe.sensor_slots();
            let binding = Arc::new(RmiElanBinding {
                controller: xhci_dev.id(),
                slot_id,
                in_dci,
                interface_num,
                hub_port: topo.hub_port,
                kind: RmiElanKind::Rmi {
                    probe: Box::new(probe),
                    transport: RmiTransport::new(Box::new(transport)),
                    work: Box::new(RmiWork::new(out_size, port)),
                    phys_buttons,
                    old_nosleep: IrqSafeSpinLock::new(None),
                },
                gate: PumpGate::new(),
                reset_wanted: AtomicBool::new(false),
                pump: IrqSafeSpinLock::new(PumpState::new_with_slots(pump_slots)),
                mouse_gate: IrqSafeSpinLock::new(
                    narf_input_driver::usb_rmi_dispatch::MouseRecoveryGate::new(),
                ),
                pump_recovery: IrqSafeSpinLock::new(
                    narf_input_driver::usb_rmi_pump_recovery::PumpRecovery::new(
                        narf_input_driver::usb_rmi_pump_recovery::RecoveryBudget::DEFAULT,
                    ),
                ),
                mute_led: IrqSafeSpinLock::new(elan::ElanMuteLed::new(false)),
                mute_led_class: IrqSafeSpinLock::new(None),
                x_range: (0, 0xFFFF),
                y_range: (0, 0xFFFF),
                evdev_id,
                evdev_node,
            });
            RMI_ELAN_DEVICES.of(xhci_dev.id()).lock().push(binding);
            ATTACHED_RMI_ELAN_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  usb-hid: rmi slot={} iface={} dci={} bound (RMI4-over-HID)",
                    slot_id,
                    interface_num,
                    in_dci
                );
            }
            Ok(AttachOutcome::RmiElanTouchpad)
        }
        VendorKind::Elan { quirks } => {
            // Elan never uses interrupt-OUT: every host→device
            // transfer is a Feature SET_REPORT.
            let mut io = UsbHidIo::new(
                xhci_dev.id(),
                slot_id,
                interface_num,
                in_dci,
                None,
                DeviceQuirks::empty(),
            );
            // Params first (Linux reads them in
            // `elan_input_configured`), then absolute mode (Linux
            // `elan_probe` → `elan_start_multitouch`).
            let params = elan::read_device_params(&mut io).map_err(|_| NOT_BOUND)?;
            elan::enable_absolute_mode(&mut io).map_err(|_| NOT_BOUND)?;
            let has_led = quirks.contains(ElanQuirks::HAS_LED);
            let mut caps = elan_caps(&params, has_led);
            if let Some(id) = resolve_usb_identity(
                xhci_dev,
                slot_id,
                topo.port,
                topo.hub_port,
                "USB Elan Touchpad",
            )
            .await
            {
                apply_identity(&mut caps, &id);
            }
            let (evdev_id, evdev_node) = ROUTER.register_device(caps);
            let binding = Arc::new(RmiElanBinding {
                controller: xhci_dev.id(),
                slot_id,
                in_dci,
                interface_num,
                hub_port: topo.hub_port,
                kind: RmiElanKind::Elan {
                    params,
                    io: ElanIo::new(Box::new(io)),
                    quirks,
                },
                gate: PumpGate::new(),
                reset_wanted: AtomicBool::new(false),
                pump: IrqSafeSpinLock::new(PumpState::new()),
                mouse_gate: IrqSafeSpinLock::new(
                    narf_input_driver::usb_rmi_dispatch::MouseRecoveryGate::new(),
                ),
                pump_recovery: IrqSafeSpinLock::new(
                    narf_input_driver::usb_rmi_pump_recovery::PumpRecovery::new(
                        narf_input_driver::usb_rmi_pump_recovery::RecoveryBudget::DEFAULT,
                    ),
                ),
                mute_led: IrqSafeSpinLock::new(elan::ElanMuteLed::new(has_led)),
                mute_led_class: IrqSafeSpinLock::new(None),
                x_range: (0, params.max_x as i32),
                y_range: (0, params.max_y as i32),
                evdev_id,
                evdev_node,
            });
            if has_led {
                // Publishes `/sys/class/leds/elan:red:mute/`; the
                // drive hook issues the 0xBC Feature report from
                // the class device's `set_brightness` callback —
                // the only hardware writer (issue #2798). Linux
                // registers only, never writes at bind time — no
                // LED write happens here (issue #1720).
                let led = elan::register_mute_led_with_drive(
                    binding.evdev_node.clone(),
                    mute_led_drive_hook(&binding),
                );
                *binding.mute_led_class.lock() = Some(led);
            }
            RMI_ELAN_DEVICES.of(xhci_dev.id()).lock().push(binding);
            ATTACHED_RMI_ELAN_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  usb-hid: elan slot={} iface={} dci={} bound (max {}x{})",
                    slot_id,
                    interface_num,
                    in_dci,
                    params.max_x,
                    params.max_y
                );
            }
            Ok(AttachOutcome::RmiElanTouchpad)
        }
    }
}

// ── Mode recovery + suspend / resume ─────────────────────────────────

/// Put the device back in ATTN mode and write every function's
/// configuration again: a device that fell out of RMI mode has lost its
/// control registers and interrupt mask too. Linux `rmi_reset_attn_mode`:
/// `rmi_set_mode`, then the RMI driver's `reset_handler`
/// (`rmi_driver_reset_handler`).
fn rmi_reset_attn_mode(
    probe: &RmiProbe,
    transport: &mut dyn Rmi4Transport,
) -> Result<(), TransportError> {
    transport.set_attn_mode()?;
    rmi4_core::configure_functions(transport, &probe.core_probe()).map(|_| ())
}

/// Put one touchpad to sleep (Linux `rmi_suspend` →
/// `rmi_driver_suspend` → `rmi_f01_suspend`): F$01 enters sensor sleep
/// with NOSLEEP cleared, and the old NOSLEEP bit is kept for the resume.
/// The pump and the worker leave the pad alone from here to the resume.
/// An Elan touchpad has no suspend step (Linux `hid-elan.c`).
async fn suspend_binding(binding: &Arc<RmiElanBinding>) -> Result<(), TransportError> {
    let RmiElanKind::Rmi {
        probe,
        transport,
        work,
        old_nosleep,
        ..
    } = &binding.kind
    else {
        binding.gate.hold(PumpGate::SLEEP);
        return Ok(());
    };
    // The worker's reads get their answers from the pump, so they end first.
    let mut page = work.bus().await;
    binding.gate.hold(PumpGate::SLEEP);
    *page = None;
    let saved = {
        let mut transport = transport.lock();
        // The worker may have moved the page.
        transport.reset_transport();
        // No touchpad here is a wake source (`device_may_wakeup`).
        rmi4_core::suspend_f01(&mut **transport, &probe.core_probe(), false)
    };
    deliver_aside(binding);
    // `rmi_disable_irq` empties the FIFO, whatever the functions answered. A
    // release may have been in it, so nothing stays pressed over the sleep.
    work.clear();
    let _ = binding
        .pump
        .lock()
        .release_all(binding.x_range, binding.y_range, &binding.evdev_node);
    *old_nosleep.lock() = Some(saved?);
    Ok(())
}

/// Wake one touchpad (Linux `rmi_post_resume`): ATTN mode and every
/// function's configuration first, then `rmi_driver_resume`, whose
/// `rmi_f01_resume` returns F$01 to normal operation with the saved
/// NOSLEEP bit. `rmi_f11_resume` does nothing here, as `rmi_hid_pdata`
/// sets no rezero wait.
async fn resume_binding(binding: &Arc<RmiElanBinding>) -> Result<(), TransportError> {
    let RmiElanKind::Rmi {
        probe,
        transport,
        work,
        old_nosleep,
        ..
    } = &binding.kind
    else {
        binding.gate.release(PumpGate::SLEEP);
        return Ok(());
    };
    let mut page = work.bus().await;
    *page = None;
    let saved = old_nosleep.lock().take();
    let result = {
        let mut transport = transport.lock();
        rmi_reset_attn_mode(probe, &mut **transport).and_then(|()| match saved {
            Some(nosleep) => rmi4_core::resume_f01(&mut **transport, &probe.core_probe(), nosleep),
            None => Ok(()),
        })
    };
    if result.is_ok() {
        deliver_aside(binding);
    }
    binding.gate.release(PumpGate::SLEEP);
    drop(page);
    result
}

/// Linux `schedule_work(&hdata->reset_work)`: put the pad back in ATTN mode
/// from a work item. That takes some ten register round trips, too much for
/// the pump, and the pump has to be away for them.
fn queue_reset(binding: &RmiElanBinding) {
    binding.reset_wanted.store(true, Ordering::Release);
    // SAFETY: the work is a static, which is never freed or moved.
    let _ = unsafe { workqueue::queue_work(workqueue::system_long_wq(), &RESET_WORK) };
}

// Built-in domain scoping (#4011 S4): the reset work declares
// DRIVER_3 ("input"), with the LED engine. Audit: it re-runs the
// pad's RMI function configuration over its own HID transport
// (FRAME-heap binding state, the transport's own endpoints) and
// delivers aside reports into the input core; no foreign tagged
// heap, private slot or confined BPF window, and the async work
// is entered per poll, so bus waits never span the scope.
static RESET_WORK: WorkStruct = WorkStruct::new_in_domain(
    WorkFn::Async(reset_work_fn),
    narf_lib::id::DomainId::DRIVER_3,
);

/// `rmi_reset_work`, for every pad that asked.
fn reset_work_fn(_: WorkRef) -> WorkFuture {
    narf_scheduler::workqueue::work_future(async {
        let bindings: Vec<Arc<RmiElanBinding>> = RMI_ELAN_DEVICES
            .each()
            .flat_map(|(_, bindings)| bindings.lock().clone())
            .collect();
        for binding in &bindings {
            run_reset(binding).await;
        }
    })
}

/// The reset one pad asked for with [`queue_reset`], if it did.
async fn run_reset(binding: &Arc<RmiElanBinding>) {
    if !binding.reset_wanted.swap(false, Ordering::AcqRel) {
        return;
    }
    let RmiElanKind::Rmi {
        probe,
        transport,
        work,
        ..
    } = &binding.kind
    else {
        return;
    };
    // The worker's reads get their answers from the pump, so they end first.
    let mut page = work.bus().await;
    binding.gate.hold(PumpGate::SETUP);
    // The resume of a pad that is asleep does the same. Suspend and resume
    // take the bus too, so the answer stays true for as long as it matters.
    if !binding.gate.held(PumpGate::SLEEP) {
        *page = None;
        let _ = rmi_reset_attn_mode(probe, &mut **transport.lock());
        deliver_aside(binding);
    }
    binding.mouse_gate.lock().restore_finished();
    binding.gate.release(PumpGate::SETUP);
}

/// A report shows that the pad left RMI mode: reset it, unless a reset is on
/// its way or was just tried.
fn mouse_mode_seen(binding: &RmiElanBinding) {
    use narf_input_driver::usb_rmi_dispatch::DispatchAction;
    let now_ms = narf_time::monotonic_ns() / 1_000_000;
    let action = binding.mouse_gate.lock().on_mouse_report(now_ms);
    if action == DispatchAction::ScheduleAttnRestore {
        queue_reset(binding);
    }
}

/// Take the reports that came in while the transport waited for register
/// data on the same endpoint: a button-up among them is sent only once. The
/// caller is the pump or holds [`PumpGate`].
fn deliver_aside(binding: &Arc<RmiElanBinding>) -> usize {
    let RmiElanKind::Rmi { transport, .. } = &binding.kind else {
        return 0;
    };
    let mut pushed = 0;
    for _ in 0..rmi::RMI_ASIDE_MAX {
        let Some(report) = transport.lock().take_aside() else {
            break;
        };
        pushed += deliver_report(binding, &report);
    }
    pushed
}

/// Whether a pad is bound on `slot_id`.
pub(crate) fn is_bound(controller: u8, slot_id: u8) -> bool {
    let bindings = RMI_ELAN_DEVICES.of(controller).lock();
    bindings.iter().any(|b| b.slot_id == slot_id)
}

/// `hid_reset_resume` for the pad `dev`: its interface is started again, and an
/// Elan pad gets its mode and its LED back. The modes of an RMI4 pad follow in
/// [`resume_binding`], as Linux has one function for both kinds of resume.
/// False if the pad cannot go on.
pub(crate) async fn reset_resume(xhci_dev: &Xhci, dev: &crate::usbdev::UsbDev, cfg: &[u8]) -> bool {
    let binding = {
        let bindings = RMI_ELAN_DEVICES.of(xhci_dev.id()).lock();
        bindings.iter().find(|b| b.slot_id == dev.slot).cloned()
    };
    let Some(binding) = binding else {
        return false;
    };
    let _ = binding
        .pump
        .lock()
        .release_all(binding.x_range, binding.y_range, &binding.evdev_node);
    let Some(hi) = super::raw::restart_published(dev, cfg, binding.interface_num).await else {
        return false;
    };
    let len = u32::from(hi.in_ep.max_packet).max(64);
    if xhci_dev
        .arm_interrupt_in(dev.slot, binding.in_dci, len)
        .is_err()
    {
        return false;
    }
    let RmiElanKind::Elan { io, .. } = &binding.kind else {
        return true;
    };
    // hid-elan of Linux leaves a pad that was reset in its mouse mode.
    let lit = binding.mute_led.lock().driven();
    io.with(|io| {
        let done = io.set_feature(&elan::encode_absolute_mode_feature());
        if lit {
            let _ = io.set_feature(&elan::encode_mute_led(true));
        }
        done.is_ok()
    })
    .unwrap_or(false)
}

/// Suspend every touchpad bound on `controller`; returns how many
/// refused.
pub(crate) async fn suspend_touchpads(controller: u8) -> usize {
    let bindings: Vec<Arc<RmiElanBinding>> = RMI_ELAN_DEVICES.of(controller).lock().clone();
    let mut failed = 0;
    for binding in &bindings {
        failed += usize::from(suspend_binding(binding).await.is_err());
    }
    failed
}

/// Resume every touchpad bound on `controller`; returns how many
/// refused.
pub(crate) async fn resume_touchpads(controller: u8) -> usize {
    let bindings: Vec<Arc<RmiElanBinding>> = RMI_ELAN_DEVICES.of(controller).lock().clone();
    let mut failed = 0;
    for binding in &bindings {
        failed += usize::from(resume_binding(binding).await.is_err());
    }
    failed
}

// ── Pump + registry ──────────────────────────────────────────────────

/// Handle the reports queued on `binding`: read the registers a report
/// needs, then decode it (`rmi_irq_fn`). Ends with the queue.
async fn run_rmi_work(binding: &RmiElanBinding, port: &impl RmiPort) {
    let RmiElanKind::Rmi { probe, work, .. } = &binding.kind else {
        return;
    };
    loop {
        // Kept until the report is decoded: a suspend waits for that too
        // (`disable_irq`).
        let mut page = work.bus().await;
        let Some(report) = work.next() else {
            return;
        };
        work.fetch(port, &mut page, &attention_reads(probe, &report))
            .await;
        if work.stopped() {
            // The device went away, and its node with it.
            return;
        }
        let _ = pump_report(binding, &report);
    }
}

/// Start the worker of `binding`, whose queue just got its first report.
///
/// In DRIVER_3, as the report pump that queued it and [`RESET_WORK`]: it
/// decodes into the state that the pump keeps for the pad.
fn start_rmi_work(binding: &Arc<RmiElanBinding>) {
    let RmiElanKind::Rmi { work, .. } = &binding.kind else {
        return;
    };
    let port = work.port();
    let binding = Arc::clone(binding);
    narf_scheduler::spawn_in_domain(
        async move { run_rmi_work(&binding, &port).await },
        narf_lib::id::DomainId::DRIVER_3,
    );
}

/// Take one report off the pump's hands. A report that has to wait for the
/// device, or for an earlier one that does, is queued for the worker; the
/// second value says that the worker has to be started. Every other report
/// is decoded here. Returns the number of events pushed.
fn take_report(binding: &RmiElanBinding, report: &[u8]) -> (usize, bool) {
    let RmiElanKind::Rmi {
        probe,
        work,
        phys_buttons,
        ..
    } = &binding.kind
    else {
        return (pump_report(binding, report), false);
    };
    let phys = phys_buttons
        .as_ref()
        .is_some_and(|p| p.decode(report).is_some());
    if !phys && report.first() == Some(&rmi::RMI_READ_DATA_REPORT_ID) {
        work.read_data(report);
        return (0, false);
    }
    let waits = !phys && !attention_reads(probe, report).is_empty();
    if waits || work.busy() {
        (0, work.submit(report))
    } else {
        (pump_report(binding, report), false)
    }
}

/// Hand a report to the raw users of the interface, then [`take_report`], and
/// start the worker if it has to be.
fn deliver_report(binding: &Arc<RmiElanBinding>, report: &[u8]) -> usize {
    super::raw::tee(binding.controller, binding.slot_id, report);
    let (pushed, start) = take_report(binding, report);
    if start {
        start_rmi_work(binding);
    }
    pushed
}

/// Dispatch one raw interrupt-IN report to the vendor pump. The registers
/// that it needs have been read ([`take_report`]).
fn pump_report(binding: &RmiElanBinding, report: &[u8]) -> usize {
    if report.is_empty() {
        return 0;
    }
    match &binding.kind {
        RmiElanKind::Rmi {
            probe,
            work,
            phys_buttons,
            ..
        } => {
            // Physical-button report of a `HAS_PHYS_BUTTONS`
            // device (issue #2781, Linux `rmi_event`,
            // `hid-rmi.c:419`): its Button usages reach the RMI
            // node. When the report also carries non-button
            // usages (`needs_reset`), Linux schedules the
            // ATTN-mode reset — the device fell back to mouse
            // emulation. The I2C pump already honours this; the
            // USB pump dropped it (issue #2795).
            if let Some(rep) = phys_buttons.as_ref().and_then(|p| p.decode(report)) {
                let pushed = binding
                    .pump
                    .lock()
                    .emit_buttons(rep.buttons, &binding.evdev_node);
                if rep.needs_reset {
                    mouse_mode_seen(binding);
                }
                return pushed;
            }
            // Report-ID dispatch (issue #2795, Linux
            // `rmi_raw_event`, `hid-rmi.c:395-417`): read-data
            // responses belong to a pending register read, which
            // consumes them inside the transport — a stray one
            // reaching the pump is dropped, never decoded as
            // ATTN. A mouse-mode report (0x01) means the device
            // fell out of RMI mode: re-enter ATTN mode and
            // release tracked contacts, mirroring the I2C pump's
            // mouse-report re-arm (#2792). Anything that is not
            // ATTN is consumed and dropped.
            // Dispatch through the merged report-ID decision
            // (issue #2795): stray read-data, unknown ids and
            // rate-limited mouse reports are consumed without
            // touching a decoder; only a scheduled restore
            // re-enters ATTN mode.
            use narf_input_driver::usb_rmi_dispatch::{dispatch_report, DispatchAction};
            let now_ms = narf_time::monotonic_ns() / 1_000_000;
            // The gate is taken again below, so its guard must not live on as
            // a temporary of the `match`.
            let action = dispatch_report(report, false, &mut binding.mouse_gate.lock(), now_ms);
            match action {
                DispatchAction::Attn => {
                    pump_rmi_report(binding, probe, &mut work.registers(), report)
                }
                DispatchAction::ScheduleAttnRestore => {
                    queue_reset(binding);
                    binding.pump.lock().release_all(
                        binding.x_range,
                        binding.y_range,
                        &binding.evdev_node,
                    )
                }
                DispatchAction::ConsumeMouseReport
                | DispatchAction::DropStrayReadData
                | DispatchAction::CompleteRead
                | DispatchAction::ConsumeUnknown { .. }
                | DispatchAction::DropEmpty => 0,
            }
        }
        RmiElanKind::Elan { params, .. } => pump_elan_report(binding, params.max_y, report),
    }
}

/// Drain reports from every bound RMI/Elan touchpad. Returns the
/// total events emitted across all bindings. Called from the
/// supervisor's pump cycle alongside the PTP / consumer pumps.
pub fn pump_all(xhci_dev: &Xhci) -> usize {
    let bindings: Vec<Arc<RmiElanBinding>> = {
        let g = RMI_ELAN_DEVICES.of(xhci_dev.id()).lock();
        g.clone()
    };
    let mut total = 0usize;
    for binding in &bindings {
        let Some(_pass) = binding.gate.enter() else {
            continue;
        };
        let mut buf = [0u8; RMI_ELAN_IN_BUF_BYTES];
        let mut reports = 0usize;
        loop {
            match xhci_dev.poll_interrupt_in(binding.slot_id, binding.in_dci, &mut buf) {
                Ok(Some(n)) => {
                    reports += 1;
                    binding.pump_recovery.lock().on_success();
                    // What came in during the probe goes first.
                    total += deliver_aside(binding);
                    total += deliver_report(binding, &buf[..n.min(RMI_ELAN_IN_BUF_BYTES)]);
                }
                Ok(None) => break,
                Err(e) => {
                    // Pump errors were swallowed silently: a
                    // persistent poll failure ended the pump with
                    // contacts possibly held down and no trace
                    // (issue #2795). `poll_interrupt_in` already
                    // re-arms on a transfer-error completion; for
                    // the other error shapes (DMA buffer gone,
                    // re-arm itself failing) re-arm explicitly so
                    // the endpoint is never left unarmed, release
                    // tracked contacts so no finger stays down in
                    // userspace, and log rate-limited (first, then
                    // every 64th) so a wedged endpoint is visible
                    // without flooding the console. The binding
                    // stays registered: a transient error must not
                    // unbind the touchpad (Linux usbhid resubmits
                    // the URB the same way); controller-recovery
                    // re-probe is the #2795 remainder.
                    use core::fmt::Write as _;
                    use core::sync::atomic::AtomicU32;
                    static PUMP_ERRORS: AtomicU32 = AtomicU32::new(0);
                    let count = PUMP_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
                    if count == 1 || count % 64 == 0 {
                        let _ = writeln!(
                            narf_console::Writer,
                            "  usb-hid: rmi-elan slot={} pump poll error ({:?}, #{count}); re-arming endpoint, contacts released",
                            binding.slot_id, e
                        );
                    }
                    total += binding.pump.lock().release_all(
                        binding.x_range,
                        binding.y_range,
                        &binding.evdev_node,
                    );
                    // Recovery ladder (issue #2795): re-arm
                    // transient errors, reset the device
                    // (ATTN mode re-established) at the
                    // budget, and unregister — releasing
                    // first, above — when the budget is
                    // spent, instead of re-arming forever.
                    use narf_input_driver::usb_rmi_pump_recovery::{PumpError, RecoveryAction};
                    let action = binding.pump_recovery.lock().on_error(PumpError::Timeout);
                    match action {
                        RecoveryAction::Rearm { .. } | RecoveryAction::ClearHaltAndRearm { .. } => {
                            let _ = xhci_dev.arm_interrupt_in(
                                binding.slot_id,
                                binding.in_dci,
                                RMI_ELAN_IN_BUF_BYTES as u32,
                            );
                        }
                        RecoveryAction::ResetDevice => {
                            let _ = xhci_dev.arm_interrupt_in(
                                binding.slot_id,
                                binding.in_dci,
                                RMI_ELAN_IN_BUF_BYTES as u32,
                            );
                            queue_reset(binding);
                        }
                        RecoveryAction::Unregister { .. } => {
                            unregister_rmi_elan_evdev(xhci_dev.id(), binding.slot_id);
                        }
                    }
                    break;
                }
            }
        }
        // Completed interrupt-IN transfers are activity on the
        // binding's hub port (#840) — feed even when a report
        // decoded to zero emitted events. No-op when
        // root-attached.
        if reports > 0 {
            if let Some((hub_slot, port)) = binding.hub_port {
                mark_port_activity(xhci_dev.id(), hub_slot, port);
            }
        }
    }
    total
}

/// Hub contexts of all live RMI/Elan bindings (root-attached
/// bindings omitted). Aggregated by `hid::hub_ports` for the
/// supervisor's HID wake step.
pub fn hub_ports(controller: u8) -> Vec<(u8, u8)> {
    let g = RMI_ELAN_DEVICES.of(controller).lock();
    g.iter().filter_map(|b| b.hub_port).collect()
}

/// Unregister an RMI/Elan touchpad's evdev DeviceNode from the
/// ROUTER. Call when the device is detached / unplugged.
pub fn unregister_rmi_elan_evdev(controller: u8, slot_id: u8) {
    let binding = {
        let mut g = RMI_ELAN_DEVICES.of(controller).lock();
        let Some(pos) = g.iter().position(|b| b.slot_id == slot_id) else {
            return;
        };
        g.remove(pos)
    };
    if let RmiElanKind::Rmi { work, .. } = &binding.kind {
        work.stop();
    }
    // No lock is held while the LED leaves sysfs and the trigger engine.
    let led = binding.mute_led_class.lock().take();
    drop(led);
    ROUTER.unregister_device(binding.evdev_id);
    crate::hid::saturating_sub(&ATTACHED_RMI_ELAN_COUNT, 1);
}

/// What controller recovery does to one RMI/Elan binding
/// (issue #2795): Linux `rmi_post_resume` re-establishes
/// ATTN mode and resumes the same transport, where NARF
/// dropped every binding on an epoch change with no
/// re-probe path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryRebindAction {
    /// No epoch change: the binding is untouched.
    Keep,
    /// Epoch changed under a live binding: release held
    /// contacts, re-establish ATTN mode, re-register.
    ReleaseAndReprobe,
    /// Epoch changed with nothing bound: nothing to do.
    Noop,
}

/// Decide the recovery action for one binding.
pub fn recovery_rebind_action(epoch_changed: bool, binding_present: bool) -> RecoveryRebindAction {
    match (epoch_changed, binding_present) {
        (false, _) => RecoveryRebindAction::Keep,
        (true, true) => RecoveryRebindAction::ReleaseAndReprobe,
        (true, false) => RecoveryRebindAction::Noop,
    }
}

/// Unregister every RMI/Elan touchpad bound on `controller`.
/// Called on a controller recovery epoch change.
///
/// Held contacts are released through the evdev node BEFORE the
/// binding is dropped (#2795, the ReleaseAndReprobe arm's first
/// half): recovery used to drop bindings with fingers possibly
/// down, and since the node is unregistered in the same breath
/// userspace never saw the releases — a stuck contact survived
/// the recovery that was supposed to clear it. Same release the
/// pump-error and mouse-mode paths already perform.
///
/// The pads in the slots `keep` stay: they go on ([`reset_resume`]).
pub fn unregister_all_rmi_elan(controller: u8, keep: &[u8]) {
    let bindings: Vec<Arc<RmiElanBinding>> = {
        let g = RMI_ELAN_DEVICES.of(controller).lock();
        let gone = g.iter().filter(|b| !keep.contains(&b.slot_id));
        gone.cloned().collect()
    };
    for binding in &bindings {
        if recovery_rebind_action(true, true) == RecoveryRebindAction::ReleaseAndReprobe {
            binding
                .pump
                .lock()
                .release_all(binding.x_range, binding.y_range, &binding.evdev_node);
        }
        unregister_rmi_elan_evdev(controller, binding.slot_id);
    }
}

/// Drive the mute-status LED on a bound Elan touchpad
/// (`HAS_LED` devices only; Linux `elan_mute_led_set_brigtness`).
/// Returns `false` when no Elan binding owns `slot_id`, the
/// device has no LED, or the Feature write fails. Best-effort:
/// the LED is a userspace led-class concern, never load-bearing
/// for the touch path.
///
/// Direct-drive entry point: it sends unconditionally, without
/// tracking driven state. The steady-state path is the led-class
/// drive hook installed at bind time (see
/// [`mute_led_drive_hook`]), which sends only on a mute-state
/// change; this helper is for diagnostics and direct callers.
pub fn set_mute_led_for_slot(controller: u8, slot_id: u8, on: bool) -> bool {
    let binding = {
        let g = RMI_ELAN_DEVICES.of(controller).lock();
        match g.iter().find(|b| b.slot_id == slot_id) {
            Some(b) => Arc::clone(b),
            None => return false,
        }
    };
    let RmiElanKind::Elan { io, quirks, .. } = &binding.kind else {
        return false;
    };
    if !quirks.contains(ElanQuirks::HAS_LED) {
        return false;
    }
    // `elan::set_mute_led` is generic over `T: ElanHidIo` (implicitly
    // `Sized`), so it cannot take `&mut dyn ElanHidIo` here; call the
    // trait method directly — identical body (encode + `set_feature`).
    io.with(|io| io.set_feature(&elan::encode_mute_led(on)).is_ok())
        .unwrap_or(false)
}

#[doc(hidden)]
pub fn __reset_rmi_elan_for_test() {
    for (_, bindings) in RMI_ELAN_DEVICES.each() {
        bindings.lock().clear();
    }
    ATTACHED_RMI_ELAN_COUNT.store(0, core::sync::atomic::Ordering::Release);
}

// ── Tests ────────────────────────────────────────────────────────────
//
// Fixtures are built from the spec itself (spec-fixture
// discipline): `FakeUsbHidIo` answers RMI register reads from a
// synthetic PDT + register image through the real HID framing
// (output-report write / read-addr request → read-data input
// report), and answers Elan Feature GETs from staged responses,
// so the probe + pump under test run the production encode /
// decode paths with no hardware.

#[cfg(target_arch = "x86_64")]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, mt, pop_pointer, pop_touch, TouchState,
    };
    use narf_input_driver::rmi4_core::{PDT_ENTRY_SIZE, PDT_LAST_SLOT_OFFSET};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Fake HID transport: a 256-byte page-0 RMI register image
    /// plus staged input reports and staged Feature GET responses.
    /// Output reports are interpreted (page-select writes,
    /// read-addr requests synthesise read-data input reports);
    /// Feature SETs are captured for assertion.
    struct FakeUsbHidIo {
        page: [u8; 256],
        cur_page: u8,
        staged_in: VecDeque<Vec<u8>>,
        out_reports: Vec<Vec<u8>>,
        feature_sets: Vec<Vec<u8>>,
        feature_gets: VecDeque<Vec<u8>>,
    }

    impl FakeUsbHidIo {
        fn new(page: [u8; 256]) -> Self {
            Self {
                page,
                cur_page: 0,
                staged_in: VecDeque::new(),
                out_reports: Vec::new(),
                feature_sets: Vec::new(),
                feature_gets: VecDeque::new(),
            }
        }

        fn stage_input(&mut self, report: Vec<u8>) {
            self.staged_in.push_back(report);
        }

        fn stage_feature_get(&mut self, response: Vec<u8>) {
            self.feature_gets.push_back(response);
        }
    }

    impl HidIo for FakeUsbHidIo {
        fn output_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
            if report.is_empty() {
                return Err(TransportError::Short);
            }
            self.out_reports.push(report.to_vec());
            match report[0] {
                rmi::RMI_WRITE_REPORT_ID => {
                    if report.len() < 5 {
                        return Err(TransportError::Short);
                    }
                    let addr = u16::from_le_bytes([report[2], report[3]]);
                    let count = report[1] as usize;
                    if addr == 0x00FF {
                        // Page-select write (rmi_set_page).
                        self.cur_page = report[4];
                    } else if self.cur_page == 0 {
                        let lo = (addr & 0xFF) as usize;
                        let take = count
                            .min(report.len().saturating_sub(4))
                            .min(self.page.len().saturating_sub(lo));
                        self.page[lo..lo + take].copy_from_slice(&report[4..4 + take]);
                    }
                    Ok(())
                }
                rmi::RMI_READ_ADDR_REPORT_ID => {
                    if report.len() < 6 {
                        return Err(TransportError::Short);
                    }
                    let addr = u16::from_le_bytes([report[2], report[3]]);
                    let len = u16::from_le_bytes([report[4], report[5]]) as usize;
                    // The transport stages read-data responses for
                    // page 0 only (the fixture image is page 0).
                    // Higher pages are unpopulated: zeros, i.e. an
                    // end-of-table slot, so the PDT scan stops
                    // after two consecutive empty pages (issue
                    // #2777) instead of re-reading page 0's
                    // entries on every page. Silicon chunks reads
                    // at the input-report size, so a read longer
                    // than one 62-byte chunk stages one read-data
                    // response per chunk, in order — the
                    // transport's drain loop polls until the
                    // request is filled.
                    let lo = (addr & 0xFF) as usize;
                    if len == 0 {
                        self.staged_in
                            .push_back(alloc::vec![rmi::RMI_READ_DATA_REPORT_ID, 0]);
                    }
                    let mut off = lo;
                    let mut remaining = len;
                    while remaining > 0 {
                        let take = remaining.min(self.page.len().saturating_sub(off)).min(62);
                        if take == 0 {
                            break;
                        }
                        let mut resp = alloc::vec![rmi::RMI_READ_DATA_REPORT_ID, take as u8];
                        if self.cur_page == 0 {
                            resp.extend_from_slice(&self.page[off..off + take]);
                        } else {
                            resp.extend_from_slice(&[0u8; 62][..take]);
                        }
                        self.staged_in.push_back(resp);
                        off += take;
                        remaining -= take;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }

        fn set_feature_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
            if report.is_empty() {
                return Err(TransportError::Short);
            }
            self.feature_sets.push(report.to_vec());
            Ok(())
        }

        fn poll_input_report(&mut self, dst: &mut [u8]) -> Result<usize, TransportError> {
            match self.staged_in.pop_front() {
                Some(rep) => {
                    let n = rep.len().min(dst.len());
                    dst[..n].copy_from_slice(&rep[..n]);
                    Ok(n)
                }
                None => Err(TransportError::Timeout),
            }
        }
    }

    impl ElanHidIo for FakeUsbHidIo {
        fn set_feature(&mut self, report: &[u8]) -> Result<(), TransportError> {
            if report.is_empty() {
                return Err(TransportError::Short);
            }
            self.feature_sets.push(report.to_vec());
            Ok(())
        }

        fn get_feature(&mut self, report_id: u8, dst: &mut [u8]) -> Result<usize, TransportError> {
            let _ = report_id;
            match self.feature_gets.pop_front() {
                Some(rep) => {
                    let n = rep.len().min(dst.len());
                    dst[..n].copy_from_slice(&rep[..n]);
                    Ok(n)
                }
                None => Err(TransportError::Short),
            }
        }
    }

    /// Page-0 register image with a three-function PDT (F$01, F$12,
    /// F$30) + terminator, an F$01 product-info block at 0x10, the
    /// F$12 query + register descriptors at 0x50, and ten F$12
    /// finger objects in Data 1 at 0x80. Same layout as the
    /// `smoke_rmi4_pdt_three_function_walk` fixture in
    /// `drivers/input/src/tests.rs`, with F$12 in place of F$11.
    /// F$30's query/data bases sit outside the 80-byte F$12 Data-1
    /// block (0x80..0xCF) so the object bytes never alias the
    /// button registers.
    fn rmi_page_image() -> [u8; 256] {
        let mut page = [0u8; 256];
        let last = PDT_LAST_SLOT_OFFSET as usize;
        // F$01 entry at PDT_LAST_SLOT_OFFSET.
        page[last] = 0x10; // query base
        page[last + 1] = 0x20; // command base
        page[last + 2] = 0x30; // control base
        page[last + 3] = 0x40; // data base
        page[last + 4] = 0x01; // 1 IRQ source, version 0
        page[last + 5] = F01_DEVICE_CONTROL;
        // F$12 entry at PDT_LAST_SLOT_OFFSET - 6.
        let s2 = last - PDT_ENTRY_SIZE;
        page[s2] = 0x50;
        page[s2 + 1] = 0x60;
        page[s2 + 2] = 0x70;
        page[s2 + 3] = 0x80;
        page[s2 + 4] = 0x02; // 2 IRQ sources
        page[s2 + 5] = F12_2D_TOUCHPAD_NEXT;
        // F$30 entry at PDT_LAST_SLOT_OFFSET - 12.
        let s3 = last - 2 * PDT_ENTRY_SIZE;
        page[s3] = 0x40; // query base (outside F$12 Data 1)
        page[s3 + 1] = 0xA0; // command base
        page[s3 + 2] = 0xB0; // control base
        page[s3 + 3] = 0xD0; // data base (outside F$12 Data 1)
        page[s3 + 4] = 0x01; // 1 IRQ source
        page[s3 + 5] = F30_GPIO_LED;
        // Terminator (function_number = 0) at the next slot.
        page[s3 - PDT_ENTRY_SIZE + 5] = 0x00;
        // F$01 product info at query base 0x10 (21-byte basic
        // block, issue #2779): manuf=1, Q1=0x10 (charger-input
        // bit; no Query 42, so no conditional queries follow),
        // productinfo 0x101, date 24/05/29, product ID
        // "SYNA8002".
        page[0x10..0x10 + 21].copy_from_slice(&[
            0x01, 0x10, 0x02, 0x01, 0x00, 0x18, 0x05, 0x1D, 0x00, 0x00, 0x00, b'S', b'Y', b'N',
            b'A', b'8', b'0', b'0', b'2', 0x00, 0x00,
        ]);
        // F$30 query at its query base 0x40: HAS_GPIO + 8 lines.
        page[0x40] = 0x08;
        page[0x40 + 1] = 0x08;
        // F$30 data at 0xD0: all lines high = no button pressed
        // (active-low).
        page[0xD0] = 0xFF;
        // F$12 query + register descriptors at query base 0x50.
        // Query 0 bit 0 set: register descriptors present.
        // Descriptor reads are packet registers (all bytes of one
        // packet share a single RMI address), but this fake is a
        // flat page image — the bytes below are packed so the
        // overlapping presence/structure reads agree, mirroring
        // the `mem_transport_with_sensor_maxima` fixture in
        // `drivers/input/src/tests.rs`:
        //   control descriptor at 0x54: presence [0x04, 0x01,
        //   0x03] (structure size 4, bitmap regs {0, 8, 9} —
        //   reg 9 is dropped by the short-structure tolerance),
        //   structure [0x01, 0x03, 0x0F, 0x1F] (reg 0: size 1,
        //   subpackets 0-1; reg 8: size 15, subpackets 0-4 —
        //   the sensor tuning).
        //   data descriptor at 0x57: presence [0x0F, 0x1F, 0x00]
        //   (structure size 15, bitmap regs {0..4}), structure
        //   [0x1F, 0x00, 0x50, 0xFF, 0x07, ...] (reg 0: size 31,
        //   no subpackets; regs 1-4: size 80, subpackets 0-9 —
        //   Data 1 reports 10 objects).
        // Flat-image overlap check: 0x56 holds presence[1] and
        // the reg-0 size (0x01); 0x57 holds presence[2], the
        // reg-0 map, and the data size (0x03); 0x58 holds the
        // reg-8 size and the data structure size (0x0F); 0x59
        // holds the reg-8 map, the data bitmap, and the reg-0
        // size (0x1F); 0x5A holds the data bitmap byte 1 and the
        // reg-0 map (0x00).
        page[0x50] = 0x01;
        // Flat merge of the six descriptor reads (each address
        // listed with the reads that observe it):
        //   0x54 ctrl size 0x03 | 0x55 ctrl presence[0] 0x04 |
        //   0x56 ctrl presence[1] = ctrl struct reg-0 size 0x01 |
        //   0x57 ctrl presence[2] = ctrl struct reg-0 map = data
        //   size 0x03 | 0x58 ctrl struct reg-8 size = data
        //   presence[0] 0x0F | 0x59 ctrl struct reg-8 map = data
        //   presence[1] = data struct reg-0 size 0x1F | 0x5A
        //   data presence[2] = data struct reg-0 map 0x00 |
        //   0x5B.. data struct regs 1-4 (size 0x50, map 0xFF,
        //   0x07 each) | 0x67 trailing structure byte 0x00.
        page[0x54..0x54 + 20].copy_from_slice(&[
            0x03, 0x04, 0x01, 0x03, 0x0F, 0x1F, 0x00, 0x50, 0xFF, 0x07, //
            0x50, 0xFF, 0x07, 0x50, 0xFF, 0x07, 0x50, 0xFF, 0x07, 0x00,
        ]);
        // F$12 Control-8 sensor tuning at control_base + 1
        // (0x71): maxima 0x1234 x 0x2345 in the first 4 bytes.
        page[0x71..0x71 + 4].copy_from_slice(&[0x34, 0x12, 0x45, 0x23]);
        // F$12 Data 1 at data base 0x80: ten finger objects with
        // distinct coordinates (object i at X = 0x0100 * (i + 1),
        // Y = 0x0200 + 0x0100 * i, pressure 0x40).
        for i in 0..10 {
            let base = 0x80 + i * F12_OBJECT_SIZE;
            page[base] = 0x01; // object type: FINGER
            let x = 0x0100u16 * (i as u16 + 1);
            let y = 0x0200u16 + 0x0100u16 * i as u16;
            page[base + 1..base + 3].copy_from_slice(&x.to_le_bytes());
            page[base + 3..base + 5].copy_from_slice(&y.to_le_bytes());
            page[base + 5] = 0x40; // Z
            page[base + 6] = 0x05; // Wx
            page[base + 7] = 0x06; // Wy
        }
        page
    }

    /// Build a standalone (unregistered) RMI binding from a probed
    /// transport, for pump tests that need no xHCI.
    fn rmi_binding_for_test(
        probe: RmiProbe,
        transport: HidRmiTransport<FakeUsbHidIo>,
    ) -> Arc<RmiElanBinding> {
        rmi_binding_for_test_with_phys(probe, transport, None)
    }

    /// [`rmi_binding_for_test`] with HID-layer physical buttons
    /// (`HAS_PHYS_BUTTONS`, issue #2781), mirroring the
    /// production bind path's caps + binding.
    fn rmi_binding_for_test_with_phys(
        probe: RmiProbe,
        transport: HidRmiTransport<FakeUsbHidIo>,
        phys_buttons: Option<PhysButtonMap>,
    ) -> Arc<RmiElanBinding> {
        // Caps and pump sized to the advertised object count
        // (issue #2787), mirroring the production bind path.
        let pump_slots = probe.sensor_slots();
        // No device has generation 0.
        let port = UsbRmiPort {
            controller: 0,
            slot_id: 7,
            generation: 0,
            interface: 0,
            out_dci: None,
        };
        let caps = rmi_caps_with(pump_slots, phys_buttons.as_ref(), &probe.f30_buttons);
        let (evdev_id, evdev_node) = ROUTER.register_device(caps);
        Arc::new(RmiElanBinding {
            controller: 0,
            slot_id: 7,
            in_dci: 3,
            interface_num: 0,
            hub_port: None,
            kind: RmiElanKind::Rmi {
                probe: Box::new(probe),
                transport: RmiTransport::new(Box::new(transport)),
                work: Box::new(RmiWork::new(19, port)),
                phys_buttons,
                old_nosleep: IrqSafeSpinLock::new(None),
            },
            gate: PumpGate::new(),
            reset_wanted: AtomicBool::new(false),
            pump: IrqSafeSpinLock::new(PumpState::new_with_slots(pump_slots)),
            mouse_gate: IrqSafeSpinLock::new(
                narf_input_driver::usb_rmi_dispatch::MouseRecoveryGate::new(),
            ),
            pump_recovery: IrqSafeSpinLock::new(
                narf_input_driver::usb_rmi_pump_recovery::PumpRecovery::new(
                    narf_input_driver::usb_rmi_pump_recovery::RecoveryBudget::DEFAULT,
                ),
            ),
            mute_led: IrqSafeSpinLock::new(elan::ElanMuteLed::new(false)),
            mute_led_class: IrqSafeSpinLock::new(None),
            x_range: (0, 0xFFFF),
            y_range: (0, 0xFFFF),
            evdev_id,
            evdev_node,
        })
    }

    /// Build a standalone Elan binding for pump tests.
    fn elan_binding_for_test(params: ElanDeviceParams) -> Arc<RmiElanBinding> {
        let io = UsbHidIo::new(0, 7, 0, 3, None, DeviceQuirks::empty());
        elan_binding_for_test_with_io(params, ElanQuirks::empty(), Box::new(io))
    }

    /// Build a standalone Elan binding over a caller-supplied
    /// transport, for pump tests that must observe Feature SETs
    /// (the binding boxes the transport, so a shared-capture fake
    /// is the only way to read them back).
    fn elan_binding_for_test_with_io(
        params: ElanDeviceParams,
        quirks: ElanQuirks,
        io: Box<dyn ElanHidIo + Send + Sync>,
    ) -> Arc<RmiElanBinding> {
        let has_led = quirks.contains(ElanQuirks::HAS_LED);
        let caps = elan_caps(&params, has_led);
        let (evdev_id, evdev_node) = ROUTER.register_device(caps);
        Arc::new(RmiElanBinding {
            controller: 0,
            slot_id: 7,
            in_dci: 3,
            interface_num: 0,
            hub_port: None,
            kind: RmiElanKind::Elan {
                params,
                io: ElanIo::new(io),
                quirks,
            },
            gate: PumpGate::new(),
            reset_wanted: AtomicBool::new(false),
            pump: IrqSafeSpinLock::new(PumpState::new()),
            mouse_gate: IrqSafeSpinLock::new(
                narf_input_driver::usb_rmi_dispatch::MouseRecoveryGate::new(),
            ),
            pump_recovery: IrqSafeSpinLock::new(
                narf_input_driver::usb_rmi_pump_recovery::PumpRecovery::new(
                    narf_input_driver::usb_rmi_pump_recovery::RecoveryBudget::DEFAULT,
                ),
            ),
            mute_led: IrqSafeSpinLock::new(elan::ElanMuteLed::new(has_led)),
            mute_led_class: IrqSafeSpinLock::new(None),
            x_range: (0, params.max_x as i32),
            y_range: (0, params.max_y as i32),
            evdev_id,
            evdev_node,
        })
    }

    /// Fake Elan transport that captures Feature SETs in a shared
    /// sink the test keeps a handle on (the binding boxes the
    /// transport, so the test cannot read it back afterwards).
    struct CaptureElanIo {
        sets: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
    }

    impl ElanHidIo for CaptureElanIo {
        fn set_feature(&mut self, report: &[u8]) -> Result<(), TransportError> {
            if report.is_empty() {
                return Err(TransportError::Short);
            }
            self.sets.lock().push(report.to_vec());
            Ok(())
        }

        fn get_feature(
            &mut self,
            _report_id: u8,
            _dst: &mut [u8],
        ) -> Result<usize, TransportError> {
            Err(TransportError::Short)
        }
    }

    /// Set a node's mute bit the way `ElanMuteLedClass::
    /// set_brightness` does (same two dispatches): a userspace
    /// `EV_LED` write and a sysfs brightness write converge on
    /// this bitmap. The bitmap is state only — on the USB path
    /// nothing syncs it to hardware (issue #2798).
    fn set_node_mute(node: &DeviceNode, on: bool) {
        let now = narf_time::monotonic_ns();
        let _ = node.dispatch(narf_input::evdev::EvdevEvent {
            time: now,
            type_: narf_input::evdev::EventType::Led,
            code: narf_input::evdev::led::LED_MUTE,
            value: i32::from(on),
        });
        let _ = node.dispatch(narf_input::evdev::EvdevEvent::syn_report(now));
    }

    fn smoke_classify_rmi_elan_tables() -> TestResult {
        use narf_input_driver::hid_elan::USB_VENDOR_ID_ELAN;
        use narf_input_driver::hid_rmi::{
            USB_DEVICE_ID_RAZER_BLADE_14, USB_VENDOR_ID_RAZER, USB_VENDOR_ID_SYNAPTICS,
        };
        // RMI: Razer Blade 14 binds with the phys-buttons quirk.
        match classify(USB_VENDOR_ID_RAZER, USB_DEVICE_ID_RAZER_BLADE_14) {
            Some(VendorKind::Rmi { quirks }) => {
                if !quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS) {
                    return TestResult::Fail("Razer Blade 14 missing HAS_PHYS_BUTTONS");
                }
            }
            _ => return TestResult::Fail("Razer Blade 14 must classify as RMI"),
        }
        // RMI: Synaptics Acer Switch 5 binds with OUTPUT_SET_REPORT.
        match classify(
            USB_VENDOR_ID_SYNAPTICS,
            narf_input_driver::hid_rmi::USB_DEVICE_ID_SYNAPTICS_ACER_SWITCH5,
        ) {
            Some(VendorKind::Rmi { quirks }) => {
                if !quirks.contains(DeviceQuirks::OUTPUT_SET_REPORT) {
                    return TestResult::Fail("Acer Switch 5 missing OUTPUT_SET_REPORT");
                }
            }
            _ => return TestResult::Fail("Acer Switch 5 must classify as RMI"),
        }
        // Elan: HP Pavilion X2 (USB row) binds with the LED quirk.
        match classify(USB_VENDOR_ID_ELAN, 0x074D) {
            Some(VendorKind::Elan { quirks }) => {
                if !quirks.contains(ElanQuirks::HAS_LED) {
                    return TestResult::Fail("HP X2 missing HAS_LED");
                }
            }
            _ => return TestResult::Fail("HP X2 must classify as Elan"),
        }
        // Elan I2C-HID rows must NOT match on USB: the Toshiba
        // Click L9W (0x0401) and SB974D (0x0400) are
        // i2c-HID devices and would be misbound here.
        if classify(USB_VENDOR_ID_ELAN, 0x0401).is_some() {
            return TestResult::Fail("Toshiba Click L9W (I2cHid) must not classify on USB");
        }
        if classify(USB_VENDOR_ID_ELAN, 0x0400).is_some() {
            return TestResult::Fail("SB974D (I2cHid) must not classify on USB");
        }
        // Unknown VID/PID falls through to the PTP / generic
        // binders below.
        if classify(0xFFFF, 0xFFFF).is_some() {
            return TestResult::Fail("unknown VID/PID must not classify");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_classify_rmi_elan_tables);

    /// The report pump queues in DRIVER_3; the supervisor that suspends or
    /// unbinds the pad drops the queue in FRAME, which cannot read that
    /// domain's memory.
    fn smoke_rmi_elan_queued_report_is_shared() -> TestResult {
        let work = RmiWork::new(
            19,
            UsbRmiPort {
                controller: 0,
                slot_id: 7,
                generation: 0,
                interface: 0,
                out_dci: None,
            },
        );
        let start = {
            let _pump = narf_scheduler::domain_scope::NestedDomainScope::enter(
                narf_lib::id::DomainId::DRIVER_3,
            );
            work.submit(&[0x0C, 1, 2])
        };
        if !start {
            return TestResult::Fail("the first report did not ask for the worker");
        }
        let Some(report) = work.next() else {
            return TestResult::Fail("the report was not queued");
        };
        if !matches!(
            narf_memory::allocation_domain(report.as_ptr()),
            None | Some(narf_lib::id::DomainId::FRAME)
        ) {
            return TestResult::Fail("a queued report is in the pump's own heap");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_elan_queued_report_is_shared
    );

    /// Synthetic report descriptor for a group-routed RMI device
    /// (issue #1718): a Generic Desktop Pointer Application
    /// Collection carrying a mouse-emulation report (ID 1), plus a
    /// vendor-page (0xFF00) Application Collection carrying the
    /// RMI reports — ATTN Input (ID 0x0C), write Output (ID 0x09),
    /// set-mode Feature (ID 0x0F). Modelled on the shape of a real
    /// Synaptics RMI descriptor; the VID/PID used with it
    /// (0x06CB/0x9999) is in neither vendor table.
    fn group_rmi_descriptor() -> &'static [u8] {
        &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x01, // Usage (Pointer)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x09, 0x02, //   Usage (Mouse)
            0x05, 0x09, //   Usage Page (Button)
            0x19, 0x01, //   Usage Minimum (1)
            0x29, 0x03, //   Usage Maximum (3)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x75, 0x01, //   Report Size (1)
            0x95, 0x03, //   Report Count (3)
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0x75, 0x05, //   Report Size (5)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x01, //   Input (Constant) — padding
            0x05, 0x01, //   Usage Page (Generic Desktop)
            0x09, 0x30, //   Usage (X)
            0x09, 0x31, //   Usage (Y)
            0x15, 0x81, //   Logical Minimum (-127)
            0x25, 0x7F, //   Logical Maximum (127)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x06, //   Input (Data, Variable, Relative)
            0xC0, // End Collection
            0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x0C, //   Report ID (12) — RMI ATTN
            0x75, 0x08, //   Report Size (8)
            0x95, 0x20, //   Report Count (32)
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0x85, 0x09, //   Report ID (9) — RMI write
            0x95, 0x13, //   Report Count (19)
            0x91, 0x02, //   Output (Data, Variable, Absolute)
            0x85, 0x0F, //   Report ID (15) — RMI set-mode
            0x95, 0x02, //   Report Count (2)
            0xB1, 0x02, //   Feature (Data, Variable, Absolute)
            0xC0, // End Collection
        ]
    }

    fn smoke_classify_group_rmi_catchall() -> TestResult {
        use narf_hid::descriptor::parse;
        use narf_input_driver::hid_rmi::USB_VENDOR_ID_SYNAPTICS;

        // A VID/PID in neither table: the fixture PID 0x9999 is
        // not the Acer Switch 5 (0x81A7) or any other table row.
        const GROUP_PID: u16 = 0x9999;
        if classify(USB_VENDOR_ID_SYNAPTICS, GROUP_PID).is_some() {
            return TestResult::Fail("fixture VID/PID must miss both vendor tables");
        }
        let parsed = match parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };
        // The group route claims it as RMI with no quirks — the
        // Linux catch-all row carries no driver_data.
        match classify_group(USB_VENDOR_ID_SYNAPTICS, &parsed) {
            Some(VendorKind::Rmi { quirks }) => {
                if quirks != DeviceQuirks::empty() {
                    return TestResult::Fail("group-routed RMI must carry no quirks");
                }
            }
            _ => return TestResult::Fail("group-routed device must classify as RMI"),
        }
        // The group is Synaptics-only: the same descriptor on
        // another vendor's VID must not route to RMI.
        if classify_group(0x046D, &parsed).is_some() {
            return TestResult::Fail("group route must not claim a non-Synaptics VID");
        }
        // Without the vendor collection, the Pointer collection
        // alone is just a mouse — no group route. (First 49 bytes
        // of the group fixture: the Pointer Application Collection
        // only.)
        let pointer_only: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x01, // Usage (Pointer)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x09, 0x02, //   Usage (Mouse)
            0x05, 0x09, //   Usage Page (Button)
            0x19, 0x01, //   Usage Minimum (1)
            0x29, 0x03, //   Usage Maximum (3)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x75, 0x01, //   Report Size (1)
            0x95, 0x03, //   Report Count (3)
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0x75, 0x05, //   Report Size (5)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x01, //   Input (Constant) — padding
            0x05, 0x01, //   Usage Page (Generic Desktop)
            0x09, 0x30, //   Usage (X)
            0x09, 0x31, //   Usage (Y)
            0x15, 0x81, //   Logical Minimum (-127)
            0x25, 0x7F, //   Logical Maximum (127)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x06, //   Input (Data, Variable, Relative)
            0xC0, // End Collection
        ];
        let pointer_only = match parse(pointer_only) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("pointer-only fixture must parse"),
        };
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &pointer_only).is_some() {
            return TestResult::Fail(
                "Pointer collection without a vendor collection must not route",
            );
        }
        // Without the Pointer collection, the vendor collection
        // alone is not an RMI device either. (Last 28 bytes of the
        // group fixture: the vendor-page Application Collection
        // only.)
        let vendor_only: &[u8] = &[
            0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x0C, //   Report ID (12) — RMI ATTN
            0x75, 0x08, //   Report Size (8)
            0x95, 0x20, //   Report Count (32)
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0x85, 0x09, //   Report ID (9) — RMI write
            0x95, 0x13, //   Report Count (19)
            0x91, 0x02, //   Output (Data, Variable, Absolute)
            0x85, 0x0F, //   Report ID (15) — RMI set-mode
            0x95, 0x02, //   Report Count (2)
            0xB1, 0x02, //   Feature (Data, Variable, Absolute)
            0xC0, // End Collection
        ];
        let vendor_only = match parse(vendor_only) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("vendor-only fixture must parse"),
        };
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &vendor_only).is_some() {
            return TestResult::Fail(
                "vendor collection without a Pointer collection must not route",
            );
        }
        // A Digitizer Contact ID input assigns MULTITOUCH in
        // Linux, so the group route must refuse — the PTP binder
        // owns such a device.
        let mut multitouch: Vec<u8> = Vec::from(group_rmi_descriptor());
        multitouch.extend_from_slice(&[
            0x05, 0x0D, // Usage Page (Digitizer)
            0x09, 0x05, // Usage (Touch Pad)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x02, //   Report ID (2)
            0x09, 0x51, //   Usage (Contact ID)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0xC0, // End Collection
        ]);
        let multitouch = match parse(&multitouch) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("multitouch fixture must parse"),
        };
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &multitouch).is_some() {
            return TestResult::Fail("Contact ID input must exclude the RMI group route");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_classify_group_rmi_catchall
    );

    fn smoke_classify_group_sensor_hub_excluded() -> TestResult {
        use narf_hid::descriptor::parse;
        use narf_input_driver::hid_rmi::USB_VENDOR_ID_SYNAPTICS;

        // The group fixture plus a top-level Sensor-page
        // Application Collection: Linux assigns HID_GROUP_SENSOR_HUB
        // in `hid_scan_collection()`, which never promotes to RMI,
        // so the group route must refuse (issue #2794).
        let mut sensor_app: Vec<u8> = Vec::from(group_rmi_descriptor());
        sensor_app.extend_from_slice(&[
            0x05, 0x20, // Usage Page (Sensor)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x01, // Collection (Application)
            0xC0, // End Collection
        ]);
        let sensor_app = match parse(&sensor_app) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("sensor-app fixture must parse"),
        };
        if !sensor_app.has_sensor_collection {
            return TestResult::Fail("sensor-app fixture must set has_sensor_collection");
        }
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &sensor_app).is_some() {
            return TestResult::Fail(
                "Sensor Application collection must exclude the RMI group route",
            );
        }
        // A Sensor Physical Collection excludes too.
        let mut sensor_phys: Vec<u8> = Vec::from(group_rmi_descriptor());
        sensor_phys.extend_from_slice(&[
            0x05, 0x20, // Usage Page (Sensor)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x00, // Collection (Physical)
            0xC0, // End Collection
        ]);
        let sensor_phys = match parse(&sensor_phys) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("sensor-phys fixture must parse"),
        };
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &sensor_phys).is_some() {
            return TestResult::Fail("Sensor Physical collection must exclude the RMI group route");
        }
        // A Sensor Logical Collection does NOT exclude (Linux only
        // counts Physical / Application kinds).
        let mut sensor_logical: Vec<u8> = Vec::from(group_rmi_descriptor());
        sensor_logical.extend_from_slice(&[
            0x05, 0x20, // Usage Page (Sensor)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x02, // Collection (Logical)
            0xC0, // End Collection
        ]);
        let sensor_logical = match parse(&sensor_logical) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("sensor-logical fixture must parse"),
        };
        if sensor_logical.has_sensor_collection {
            return TestResult::Fail(
                "Sensor Logical collection must not set has_sensor_collection",
            );
        }
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &sensor_logical).is_none() {
            return TestResult::Fail(
                "Sensor Logical collection must not exclude the RMI group route",
            );
        }
        // A Sensor usage carried inside a Generic Desktop
        // collection does NOT exclude — Linux keys on the global
        // page in force at the Collection open, not the usage.
        let mut sensor_usage_gd: Vec<u8> = Vec::from(group_rmi_descriptor());
        sensor_usage_gd.extend_from_slice(&[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x0B, 0x01, 0x00, 0x20, 0x00, // Usage (Sensor page, id 0x01)
            0xA1, 0x01, // Collection (Application)
            0xC0, // End Collection
        ]);
        let sensor_usage_gd = match parse(&sensor_usage_gd) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("sensor-usage-gd fixture must parse"),
        };
        if sensor_usage_gd.has_sensor_collection {
            return TestResult::Fail(
                "Sensor usage inside a Generic Desktop collection must not set has_sensor_collection",
            );
        }
        if classify_group(USB_VENDOR_ID_SYNAPTICS, &sensor_usage_gd).is_none() {
            return TestResult::Fail(
                "Sensor usage inside a Generic Desktop collection must not exclude the group route",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_classify_group_sensor_hub_excluded
    );

    fn smoke_find_rmi_elan_interface() -> TestResult {
        // Config blob: iface 0 (HID, 1 IN ep) + iface 1 (HID, IN +
        // OUT eps). Total length 0x30 = 48 bytes... recomputed
        // below from the actual blob length.
        let mut cfg: Vec<u8> = alloc::vec![
            0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80,
            0x32, // config (total patched below)
            0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, // iface 0, HID
            0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00, // HID desc
            0x07, 0x05, 0x81, 0x03, 0x40, 0x00, 0x0A, // ep IN 0x81, mps 64
            0x09, 0x04, 0x01, 0x00, 0x02, 0x03, 0x00, 0x00, 0x00, // iface 1, HID
            0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00, // HID desc
            0x07, 0x05, 0x82, 0x03, 0x40, 0x00, 0x0A, // ep IN 0x82, mps 64
            0x07, 0x05, 0x02, 0x03, 0x40, 0x00, 0x0A, // ep OUT 0x02, mps 64
        ];
        let total = cfg.len() as u16;
        cfg[2..4].copy_from_slice(&total.to_le_bytes());
        // No preference: first HID interface wins.
        let first = match find_rmi_elan_interface(&cfg, None) {
            Some(e) => e,
            None => return TestResult::Fail("no interface found without preference"),
        };
        if first.interface_num != 0 || first.interrupt_in.ep_addr != 0x81 {
            return TestResult::Fail("first interface must be iface 0 / ep 0x81");
        }
        if first.interrupt_out.is_some() {
            return TestResult::Fail("iface 0 has no OUT endpoint");
        }
        // Prefer interface 1 (the Elan rule): iface 1 with both
        // endpoints wins.
        let pref = match find_rmi_elan_interface(&cfg, Some(1)) {
            Some(e) => e,
            None => return TestResult::Fail("no interface found with preference 1"),
        };
        if pref.interface_num != 1 || pref.interrupt_in.ep_addr != 0x82 {
            return TestResult::Fail("preferred interface must be iface 1 / ep 0x82");
        }
        match pref.interrupt_out {
            Some(out) if out.ep_addr == 0x02 => {}
            _ => return TestResult::Fail("iface 1 must expose OUT ep 0x02"),
        }
        // No HID interface at all: a bare config blob.
        let bare: Vec<u8> = alloc::vec![0x09, 0x02, 0x09, 0x00, 0x00, 0x01, 0x00, 0x80, 0x32];
        if find_rmi_elan_interface(&bare, None).is_some() {
            return TestResult::Fail("bare config must yield no interface");
        }
        // Hard gate (issue #2796): preferring interface 1 must NOT
        // fall back to interface 0. A single-interface device
        // (iface 0 only) yields nothing for the Elan path, so it
        // cannot bind as a touchpad — Linux `is_not_elan_touchpad`
        // refuses the bind on any interface but 1.
        let mut single: Vec<u8> = alloc::vec![
            0x09, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0x80,
            0x32, // config (total patched below)
            0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, // iface 0, HID
            0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00, // HID desc
            0x07, 0x05, 0x81, 0x03, 0x40, 0x00, 0x0A, // ep IN 0x81, mps 64
        ];
        let single_total = single.len() as u16;
        single[2..4].copy_from_slice(&single_total.to_le_bytes());
        if find_rmi_elan_interface(&single, Some(1)).is_some() {
            return TestResult::Fail(
                "preferring iface 1 on a single-interface device must yield no interface",
            );
        }
        // ... while the no-preference (RMI) path still takes iface 0.
        if find_rmi_elan_interface(&single, None).is_none() {
            return TestResult::Fail(
                "single-interface device must yield iface 0 without preference",
            );
        }
        // Interface 1 present but without an interrupt-IN endpoint
        // does not qualify either: the hard gate requires the
        // interface to qualify, not merely to exist.
        let mut no_in: Vec<u8> = alloc::vec![
            0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80,
            0x32, // config (total patched below)
            0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, // iface 0, HID
            0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00, // HID desc
            0x07, 0x05, 0x81, 0x03, 0x40, 0x00, 0x0A, // ep IN 0x81, mps 64
            0x09, 0x04, 0x01, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, // iface 1, HID
            0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x40, 0x00, // HID desc
            0x07, 0x05, 0x02, 0x03, 0x40, 0x00, 0x0A, // ep OUT 0x02 only, mps 64
        ];
        let no_in_total = no_in.len() as u16;
        no_in[2..4].copy_from_slice(&no_in_total.to_le_bytes());
        if find_rmi_elan_interface(&no_in, Some(1)).is_some() {
            return TestResult::Fail(
                "iface 1 without interrupt-IN must not satisfy the preference",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_find_rmi_elan_interface);

    fn smoke_output_report_size_from_descriptor() -> TestResult {
        use narf_hid::descriptor::parse;
        // Descriptor declaring a 19-byte Output report for ID 0x09
        // (Report Size 8 x Count 19): size must be 19 + 1 ID byte.
        let desc: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x09, //   Report ID (9)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x13, //   Report Count (19)
            0x91, 0x02, //   Output (Data, Variable, Absolute)
            0xC0, // End Collection
        ];
        let parsed = match parse(desc) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("descriptor parse failed"),
        };
        let in_ep = EndpointConfig {
            ep_addr: 0x81,
            max_packet: 64,
            kind: EndpointKind::InterruptIn,
            interval: 10,

            companion: None,
        };
        let out_ep = EndpointConfig {
            ep_addr: 0x02,
            max_packet: 64,
            kind: EndpointKind::InterruptOut,
            interval: 10,

            companion: None,
        };
        if output_report_size(&parsed, Some(&out_ep), &in_ep) != 20 {
            return TestResult::Fail("Output-item size must be 19 body + 1 ID byte");
        }
        // Descriptor with no Output items: falls back to the OUT
        // endpoint MPS, then to the IN MPS.
        let input_only: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
            0xC0,
        ];
        let parsed2 = match parse(input_only) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("input-only descriptor parse failed"),
        };
        if output_report_size(&parsed2, Some(&out_ep), &in_ep) != 64 {
            return TestResult::Fail("no Output items must fall back to OUT MPS");
        }
        if output_report_size(&parsed2, None, &in_ep) != 64 {
            return TestResult::Fail("no OUT endpoint must fall back to IN MPS");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_output_report_size_from_descriptor
    );

    fn smoke_rmi_probe_end_to_end_over_fake_hid() -> TestResult {
        // 1. The mode-set encoding lands verbatim as a Feature
        // report through the fake transport.
        let mut direct = FakeUsbHidIo::new(rmi_page_image());
        if direct
            .set_feature_report(&rmi::encode_set_rmi_mode(rmi::RMI_MODE_ATTN_REPORTS))
            .is_err()
        {
            return TestResult::Fail("direct set_feature_report failed");
        }
        if direct.feature_sets.first().map(|b| b.as_slice()) != Some([0x0F, 0x01].as_slice()) {
            return TestResult::Fail("mode-set Feature report must be [0x0F, 0x01]");
        }
        // 2. Full probe over the fake HID framing: set mode, walk
        // the PDT, read F$01 product info + F$30 query.
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        if !probe.product.is_synaptics() {
            return TestResult::Fail("F01 product info must decode as Synaptics");
        }
        if probe.f12.is_none() {
            return TestResult::Fail("F12 must be present in the fixture PDT");
        }
        if probe.f11.is_some() {
            return TestResult::Fail("F11 must be absent from the fixture PDT");
        }
        if probe.f30.is_none() || probe.f30_gpio_count != 8 {
            return TestResult::Fail("F30 must be present with 8 GPIO lines");
        }
        // Multi-page scan (issue #2777): only page 0 carries
        // functions in this fixture — pages 1 and 2 are empty,
        // so the table holds exactly the three page-0 entries,
        // no bootloader mode, and PDT properties 0x00.
        if probe.table.len() != 3 {
            return TestResult::Fail("scan must find exactly the three page-0 functions");
        }
        if probe.bootloader_mode || probe.pdt_properties != 0 {
            return TestResult::Fail("probe must not report bootloader mode or properties");
        }
        // F$12 sensor limits from the query registers: the
        // fixture's Data-1 descriptor reports 10 objects and
        // Control-8 tuning gives 0x1234 x 0x2345 maxima.
        if probe.f12_sensor
            != Some(F12SensorInfo {
                max_x: 0x1234,
                max_y: 0x2345,
                max_objects: 10,
            })
        {
            return TestResult::Fail("F12 sensor maxima / object count wrong");
        }
        if probe.f12_max_objects() != 10 {
            return TestResult::Fail("probe must decode 10 F12 objects, not the fallback 5");
        }
        // Interrupt map: F01 owns bit 0, F12 owns bits 1-2, F30
        // owns bit 3 (sequential assignment down the PDT).
        if probe.source_mask_for(F01_DEVICE_CONTROL) != 0x01 {
            return TestResult::Fail("F01 must own source bit 0");
        }
        if probe.source_mask_for(F12_2D_TOUCHPAD_NEXT) != 0x06 {
            return TestResult::Fail("F12 must own source bits 1-2");
        }
        if probe.source_mask_for(F30_GPIO_LED) != 0x08 {
            return TestResult::Fail("F30 must own source bit 3");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_probe_end_to_end_over_fake_hid
    );

    fn smoke_rmi_transport_read_zero_length_reply_is_protocol_error() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        // A zero-length read stages a zero-length read-data reply
        // ([0x0B, 0]) on every attempt: Linux rejects it with
        // -EIO (`hid-rmi.c:188`); the transport must fail with
        // Protocol after re-sending the request on all 5 attempts.
        let mut dst = [0u8; 0];
        match transport.read_block(0x0040, &mut dst) {
            Err(TransportError::Protocol) => {}
            Ok(()) => return TestResult::Fail("zero-length reply must not succeed"),
            Err(_) => return TestResult::Fail("zero-length reply must fail with Protocol"),
        }
        if transport.read_request_pending() {
            return TestResult::Fail("read_request_pending must clear on failure");
        }
        let fake = transport.into_inner();
        let read_addr = fake
            .out_reports
            .iter()
            .filter(|r| r.first() == Some(&rmi::RMI_READ_ADDR_REPORT_ID))
            .count();
        if read_addr != 5 {
            return TestResult::Fail("read-address report must be re-sent on all 5 attempts");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_transport_read_zero_length_reply_is_protocol_error
    );

    fn smoke_rmi_transport_read_retries_resend_on_timeout() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        // Read 32 bytes at 0x00F0: the fake stages only the first
        // 16 bytes (the page image ends at 0xFF), then the staged
        // queue is empty and the poll times out — on every
        // attempt. Linux re-sends the request on each of the 5
        // retries (`hid-rmi.c:188`).
        let mut dst = [0u8; 32];
        match transport.read_block(0x00F0, &mut dst) {
            Err(TransportError::Timeout) => {}
            Ok(()) => return TestResult::Fail("short read must not succeed"),
            Err(_) => return TestResult::Fail("short read must fail with Timeout"),
        }
        if transport.read_request_pending() {
            return TestResult::Fail("read_request_pending must clear on failure");
        }
        let fake = transport.into_inner();
        let read_addr = fake
            .out_reports
            .iter()
            .filter(|r| r.first() == Some(&rmi::RMI_READ_ADDR_REPORT_ID))
            .count();
        if read_addr != 5 {
            return TestResult::Fail("read-address report must be re-sent on all 5 attempts");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_transport_read_retries_resend_on_timeout
    );

    fn smoke_rmi_transport_write_oversize_rejected() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        // 16 payload bytes + 4 header = 20 > 19: must fail
        // before any bus traffic (no set-page write either).
        match transport.write_block(0x0040, &[0u8; 16]) {
            Err(TransportError::Protocol) => {}
            Ok(()) => return TestResult::Fail("oversize write must not succeed"),
            Err(_) => return TestResult::Fail("oversize write must fail with Protocol"),
        }
        let fake = transport.into_inner();
        if !fake.out_reports.is_empty() {
            return TestResult::Fail("oversize write must not reach the bus");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_transport_write_oversize_rejected
    );

    fn smoke_rmi_attn_pump_emits_touch_events() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // ATTN report: F12 sources (bits 1-2 = 0x06) + one F12
        // finger object at (0x0100, 0x0200), pressure 0x40.
        let attn: Vec<u8> = alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06,
            0x01, // object type: FINGER
            0x00,
            0x01, // X = 0x0100
            0x00,
            0x02, // Y = 0x0200
            0x40, // Z
            0x05, // Wx
            0x06, // Wy
        ];
        let pushed = pump_report(&binding, &attn);
        if pushed < 1 {
            return TestResult::Fail("ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {
                if t.x == 0 || t.y == 0 {
                    return TestResult::Fail("ATTN contact coordinates must be non-zero");
                }
            }
            Some(_) => return TestResult::Fail("expected Down on first ATTN contact"),
            None => return TestResult::Fail("no TouchEvent in ring after ATTN pump"),
        }
        // A second identical ATTN report moves the same slot.
        let pushed2 = pump_report(&binding, &attn);
        if pushed2 < 1 {
            return TestResult::Fail("second ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Move => {}
            Some(_) => return TestResult::Fail("expected Move on repeated ATTN contact"),
            None => return TestResult::Fail("no TouchEvent for repeated ATTN"),
        }
        // An all-absent ATTN (F12 sources set, object type NONE)
        // releases the slot.
        let release: Vec<u8> = alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06,
            0x00, // object type: NONE
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        let pushed3 = pump_report(&binding, &release);
        if pushed3 < 1 {
            return TestResult::Fail("release ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            Some(_) => return TestResult::Fail("expected Up on release ATTN"),
            None => return TestResult::Fail("no TouchEvent for release ATTN"),
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_attn_pump_emits_touch_events
    );

    /// Razer-Blade-14-shaped Mouse collection (report id 1): two
    /// Button usages, 6 constant pad bits, relative X / Y bytes.
    const PHYS_MOUSE_DESCRIPTOR: &[u8] = &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x02, // Usage (Mouse)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x01, //   Usage (Pointer)
        0xA1, 0x00, //   Collection (Physical)
        0x05, 0x09, //     Usage Page (Button)
        0x19, 0x01, //     Usage Minimum (1)
        0x29, 0x02, //     Usage Maximum (2)
        0x15, 0x00, //     Logical Minimum (0)
        0x25, 0x01, //     Logical Maximum (1)
        0x95, 0x02, //     Report Count (2)
        0x75, 0x01, //     Report Size (1)
        0x81, 0x02, //     Input (Data, Var, Abs)
        0x95, 0x01, //     Report Count (1)
        0x75, 0x06, //     Report Size (6)
        0x81, 0x03, //     Input (Const) — padding
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x09, 0x31, //     Usage (Y)
        0x15, 0x81, //     Logical Minimum (-127)
        0x25, 0x7F, //     Logical Maximum (127)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x02, //     Report Count (2)
        0x81, 0x06, //     Input (Data, Var, Rel)
        0xC0, //   End Collection
        0xC0, // End Collection
    ];

    /// Issue #2781: a `HAS_PHYS_BUTTONS` device (Razer Blade 14)
    /// never reads F$30 — Linux sets `gpio_data.disable` — and
    /// takes BTN_LEFT / BTN_RIGHT from its HID Mouse report
    /// instead. The fixture's F$30 data register reads all lines
    /// low (every GPIO "pressed", active-low), so any F$30 read
    /// would surface as a BTN_LEFT press: the old pump did exactly
    /// that, a second BTN_LEFT source beside the HID buttons.
    fn smoke_rmi_phys_buttons_quirk_skips_f30() -> TestResult {
        use narf_input::evdev::EventType;
        let mut page = rmi_page_image();
        page[0xD0] = 0x00;
        let fake = FakeUsbHidIo::new(page);
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::HAS_PHYS_BUTTONS);
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let quirks = transport.quirks();
        let probe = match RmiProbe::probe_with_quirks(&mut transport, quirks) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        // F$30 stays in the PDT but is disabled: no GPIO lines.
        if probe.f30.is_none() || !probe.f30_gpio_disabled || probe.f30_gpio_count != 0 {
            return TestResult::Fail("HAS_PHYS_BUTTONS must leave F$30 disabled");
        }
        let desc = match narf_hid::parse(PHYS_MOUSE_DESCRIPTOR) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("mouse descriptor must parse"),
        };
        let phys = PhysButtonMap::for_quirks(quirks, &desc);
        if phys.is_none() {
            return TestResult::Fail("quirked device must get a phys-button map");
        }
        let binding = rmi_binding_for_test_with_phys(probe, transport, phys);
        let caps = &binding.evdev_node.caps;
        if !caps.has(EventType::Key, evkey::BTN_LEFT)
            || !caps.has(EventType::Key, evkey::BTN_RIGHT)
            || caps.has_prop(prop::BUTTONPAD)
        {
            ROUTER.unregister_device(binding.evdev_id);
            return TestResult::Fail("phys-button caps must be BTN_LEFT + BTN_RIGHT, no BUTTONPAD");
        }
        let Some(reader) = ROUTER.open_reader(binding.evdev_id) else {
            ROUTER.unregister_device(binding.evdev_id);
            return TestResult::Fail("evdev reader must open");
        };
        let fail = |msg: &'static str| {
            ROUTER.unregister_device(binding.evdev_id);
            TestResult::Fail(msg)
        };
        let key_events = || {
            let mut out = Vec::new();
            while let Some(ev) = reader.poll_event() {
                if ev.type_ == EventType::Key
                    && (ev.code == evkey::BTN_LEFT || ev.code == evkey::BTN_RIGHT)
                {
                    out.push((ev.code, ev.value));
                }
            }
            out
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        // ATTN with the F$12 sources (bits 1-2) AND the F$30
        // source (bit 3): the touch frame pumps, F$30 is not read.
        let _ = pump_report(&binding, &[rmi::RMI_ATTN_REPORT_ID, 0x0E]);
        if !key_events().is_empty() {
            return fail("F$30 source must not produce a button on a phys-button device");
        }
        // HID Mouse report: Button 2 down → BTN_RIGHT.
        let _ = pump_report(&binding, &[0x01, 0x02, 0x00, 0x00]);
        if key_events() != [(evkey::BTN_RIGHT, 1)] {
            return fail("HID Button 2 must press BTN_RIGHT");
        }
        // A touch frame between button reports holds the button.
        let _ = pump_report(&binding, &[rmi::RMI_ATTN_REPORT_ID, 0x0E]);
        if !key_events().is_empty() {
            return fail("ATTN frame must hold the HID button state");
        }
        // Button 1 down, Button 2 up.
        let _ = pump_report(&binding, &[0x01, 0x01, 0x00, 0x00]);
        let ev = key_events();
        if ev.len() != 2
            || !ev.contains(&(evkey::BTN_LEFT, 1))
            || !ev.contains(&(evkey::BTN_RIGHT, 0))
        {
            return fail("HID buttons must move to BTN_LEFT down, BTN_RIGHT up");
        }
        // Motion in such a report means mouse mode (Linux `rmi_event`). The
        // reset is asked for once, not for every report of a stream.
        for _ in 0..3 {
            let _ = pump_report(&binding, &[0x01, 0x01, 0x05, 0x00]);
        }
        if binding.mouse_gate.lock().scheduled != 1 || !binding.reset_wanted.load(Ordering::Acquire)
        {
            return fail("a stream of mouse reports must ask for one reset");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_phys_buttons_quirk_skips_f30
    );

    fn smoke_rmi_usb_pump_mouse_mode_rearm_releases() -> TestResult {
        // Issue #2795: a mouse-mode report (0x01) on an RMI-bound
        // USB device re-arms ATTN mode and releases tracked
        // contacts; a stray read-data report (0x0B) is dropped
        // without touching contact state.
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // One finger down via ATTN.
        let attn: Vec<u8> = alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06,
            0x01, // object type: FINGER
            0x00,
            0x01, // X = 0x0100
            0x00,
            0x02, // Y = 0x0200
            0x40, // Z
            0x05, // Wx
            0x06, // Wy
        ];
        if pump_report(&binding, &attn) < 1 {
            ROUTER.unregister_device(binding.evdev_id);
            return TestResult::Fail("ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {}
            _ => {
                ROUTER.unregister_device(binding.evdev_id);
                return TestResult::Fail("expected Down after ATTN");
            }
        }
        // Stray read-data: dropped, contact stays down (no event).
        if pump_report(&binding, &[rmi::RMI_READ_DATA_REPORT_ID, 0x00]) != 0
            || pop_touch().is_some()
        {
            ROUTER.unregister_device(binding.evdev_id);
            return TestResult::Fail("stray read-data must be dropped silently");
        }
        // Mouse-mode report: re-arm + release the held finger.
        if pump_report(&binding, &[rmi::RMI_MOUSE_REPORT_ID, 0x00, 0x05, 0x00]) < 1 {
            ROUTER.unregister_device(binding.evdev_id);
            return TestResult::Fail("mouse-mode report must release contacts");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            _ => {
                ROUTER.unregister_device(binding.evdev_id);
                return TestResult::Fail("expected Up after mouse-mode re-arm");
            }
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_usb_pump_mouse_mode_rearm_releases
    );

    /// [`super::pump_report`], after the registers that the report needs were
    /// read from the binding's own transport.
    fn pump_report(binding: &RmiElanBinding, report: &[u8]) -> usize {
        if let RmiElanKind::Rmi {
            probe,
            transport,
            work,
            ..
        } = &binding.kind
        {
            let mut blocks = Vec::new();
            for (addr, len) in attention_reads(probe, report) {
                let mut block = alloc::vec![0u8; len];
                if transport.lock().read_block(addr, &mut block).is_ok() {
                    blocks.push((addr, block));
                }
            }
            work.store(blocks);
        }
        super::pump_report(binding, report)
    }

    /// F$01 control 0 and the interrupt-enable mask, read back through the
    /// binding's own transport.
    fn f01_ctrl(binding: &RmiElanBinding) -> Option<[u8; 2]> {
        let RmiElanKind::Rmi {
            probe, transport, ..
        } = &binding.kind
        else {
            return None;
        };
        let mut regs = [0u8; 2];
        transport
            .lock()
            .read_block(probe.f01.control_addr(), &mut regs)
            .ok()?;
        Some(regs)
    }

    /// Overwrite the same two registers, as a device that lost its
    /// configuration (or the test's starting state) shows them.
    fn set_f01_ctrl(binding: &RmiElanBinding, regs: [u8; 2]) -> bool {
        let RmiElanKind::Rmi {
            probe, transport, ..
        } = &binding.kind
        else {
            return false;
        };
        transport
            .lock()
            .write_block(probe.f01.control_addr(), &regs)
            .is_ok()
    }

    fn rmi_binding_over_fake() -> Option<Arc<RmiElanBinding>> {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).ok()?;
        let probe = RmiProbe::probe(&mut transport).ok()?;
        Some(rmi_binding_for_test(probe, transport))
    }

    fn smoke_rmi_usb_mode_recovery_reconfigures() -> TestResult {
        // Linux `rmi_reset_attn_mode` runs the driver's reset handler after
        // the mode set: a device that fell back to mouse reports has lost
        // CONFIGURED and its interrupt mask, and would stay silent.
        let Some(binding) = rmi_binding_over_fake() else {
            return TestResult::Fail("no RMI binding over fake HID");
        };
        let lost = set_f01_ctrl(&binding, [0, 0]);
        let mouse = [rmi::RMI_MOUSE_REPORT_ID, 0x00, 0x05, 0x00];
        let _ = pump_report(&binding, &mouse);
        let _ = pump_report(&binding, &mouse);
        let asked = binding.reset_wanted.load(Ordering::Acquire);
        let scheduled = binding.mouse_gate.lock().scheduled;
        // The pump only asks; the work item does the register round trips.
        let untouched = f01_ctrl(&binding);
        // A pad that is asleep is left to its resume.
        binding.gate.hold(PumpGate::SLEEP);
        narf_scheduler::block_on_spin(run_reset(&binding));
        let asleep = f01_ctrl(&binding);
        binding.gate.release(PumpGate::SLEEP);
        queue_reset(&binding);
        narf_scheduler::block_on_spin(run_reset(&binding));
        let regs = f01_ctrl(&binding);
        let pump_back = binding.gate.enter().is_some();
        ROUTER.unregister_device(binding.evdev_id);
        if !lost || !asked || scheduled != 1 || untouched != Some([0, 0]) {
            return TestResult::Fail("a mouse report must ask for one reset, and not do it");
        }
        if asleep != Some([0, 0]) {
            return TestResult::Fail("the reset touched a sleeping pad");
        }
        // Interrupt sources: F$01 bit 0, F$12 bits 1-2, F$30 bit 3.
        if regs != Some([rmi4_core::F01_CONFIGURED, 0x0F]) {
            return TestResult::Fail("the reset must rewrite the F$01 control and IRQ mask");
        }
        if !pump_back {
            return TestResult::Fail("the pump stayed out after the reset");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_usb_mode_recovery_reconfigures
    );

    fn smoke_rmi_usb_reports_during_register_read() -> TestResult {
        // A register read polls the endpoint that touch and button reports
        // come in on. One that comes in meanwhile is delivered afterwards.
        let mut fake = FakeUsbHidIo::new(rmi_page_image());
        fake.stage_input(alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06, // F$12 sources
            0x01, // object type: FINGER
            0x00,
            0x01, // X = 0x0100
            0x00,
            0x02, // Y = 0x0200
            0x40, // Z
            0x05, // Wx
            0x06, // Wy
        ]);
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        let Ok(probe) = RmiProbe::probe(&mut transport) else {
            return TestResult::Fail("RMI probe failed over fake HID");
        };
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(16);
        __reset_global_ring_for_test();
        let pushed = deliver_aside(&binding);
        let down = pop_touch().is_some_and(|t| t.state == TouchState::Down);
        let again = deliver_aside(&binding);
        ROUTER.unregister_device(binding.evdev_id);
        if pushed < 1 || !down {
            return TestResult::Fail("a report that came in during a register read was lost");
        }
        if again != 0 {
            return TestResult::Fail("a report kept aside was delivered twice");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_usb_reports_during_register_read
    );

    fn smoke_rmi_usb_suspend_resume() -> TestResult {
        // Linux `rmi_f01_suspend` / `rmi_post_resume`: sensor sleep with
        // NOSLEEP cleared, then the configuration again plus the NOSLEEP bit
        // the suspend saved, even when the device lost its registers.
        use rmi4_core::{F01_CONFIGURED, F01_NOSLEEP, F01_SLEEP_SENSOR_SLEEP};
        let Some(binding) = rmi_binding_over_fake() else {
            return TestResult::Fail("no RMI binding over fake HID");
        };
        let ready = set_f01_ctrl(&binding, [F01_CONFIGURED | F01_NOSLEEP, 0x0F]);
        let suspended = narf_scheduler::block_on_spin(suspend_binding(&binding)).is_ok();
        let asleep = f01_ctrl(&binding).map(|r| r[0]);
        let lost = set_f01_ctrl(&binding, [0, 0]);
        let resumed = narf_scheduler::block_on_spin(resume_binding(&binding)).is_ok();
        let awake = f01_ctrl(&binding);
        ROUTER.unregister_device(binding.evdev_id);
        if !(ready && suspended && lost && resumed) {
            return TestResult::Fail("suspend or resume failed over fake HID");
        }
        if asleep != Some(F01_CONFIGURED | F01_SLEEP_SENSOR_SLEEP) {
            return TestResult::Fail("suspend must enter sensor sleep with NOSLEEP cleared");
        }
        if awake != Some([F01_CONFIGURED | F01_NOSLEEP, 0x0F]) {
            return TestResult::Fail("resume must restore NOSLEEP, CONFIGURED and the IRQ mask");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_rmi_usb_suspend_resume);

    fn smoke_rmi_attn_pump_flips_y() -> TestResult {
        // Linux `flip_y` (issue #2789): the fixture's F$12
        // maxima are 0x1234 x 0x2345, so a raw (0x0100, 0x0200)
        // finger lands at (0x0100, 0x2145) — y = 0x2345 - 0x0200
        // — on the ring (the pump normalises against the
        // 0..0xFFFF field range, so the flipped value passes
        // through unchanged) and the release replays the same
        // flipped position.
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        if probe.sensor_axis_maxima() != (0x1234, 0x2345) {
            return TestResult::Fail("probe must decode the F$12 sensor maxima");
        }
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // ATTN report: F12 sources (bits 1-2 = 0x06) + one F12
        // finger object at (0x0100, 0x0200), pressure 0x40.
        let attn: Vec<u8> = alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06,
            0x01, // object type: FINGER
            0x00,
            0x01, // X = 0x0100
            0x00,
            0x02, // Y = 0x0200
            0x40, // Z
            0x05, // Wx
            0x06, // Wy
        ];
        let pushed = pump_report(&binding, &attn);
        if pushed < 1 {
            return TestResult::Fail("ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down && t.x == 0x0100 && t.y == 0x2145 => {}
            Some(_) => return TestResult::Fail("expected Down at 0x0100/0x2145 (Y flipped)"),
            None => return TestResult::Fail("no TouchEvent in ring after ATTN pump"),
        }
        // An all-absent ATTN (F12 sources set, object type NONE)
        // releases the slot at the same flipped position.
        let release: Vec<u8> = alloc::vec![
            rmi::RMI_ATTN_REPORT_ID,
            0x06,
            0x00, // object type: NONE
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        let pushed2 = pump_report(&binding, &release);
        if pushed2 < 1 {
            return TestResult::Fail("release ATTN pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up && t.x == 0x0100 && t.y == 0x2145 => {}
            Some(_) => return TestResult::Fail("expected Up at 0x0100/0x2145 (Y flipped)"),
            None => return TestResult::Fail("no TouchEvent for release ATTN"),
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_rmi_attn_pump_flips_y);

    fn smoke_rmi_attn_pump_multi_source_ten_objects() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        // The fixture's F$12 Data-1 descriptor reports 10
        // objects: the multi-source re-read must fetch all of
        // them, not the old 5-object placeholder.
        if probe.f12_max_objects() != 10 {
            return TestResult::Fail("probe must decode 10 F12 objects");
        }
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(32);
        __reset_global_ring_for_test();
        // Multi-source ATTN: F12 sources (bits 1-2 = 0x06) plus
        // F30 (bit 3 = 0x08). The packed data is not
        // self-describing with several sources set, so the pump
        // re-reads F12 Data 1 from the registers; the report
        // carries no inline objects.
        let attn: Vec<u8> = alloc::vec![rmi::RMI_ATTN_REPORT_ID, 0x0E];
        let pushed = pump_report(&binding, &attn);
        if pushed != 10 {
            return TestResult::Fail("multi-source ATTN must push 10 touch events");
        }
        let mut seen = [false; 10];
        let mut xs = [0i32; 10];
        for _ in 0..10 {
            match pop_touch() {
                Some(t) if t.state == TouchState::Down => {
                    let slot = t.slot as usize;
                    if slot >= 10 || seen[slot] {
                        return TestResult::Fail(
                            "duplicate or out-of-range slot in 10-object ATTN",
                        );
                    }
                    seen[slot] = true;
                    if t.x == 0 || t.y == 0 {
                        return TestResult::Fail(
                            "10-object ATTN contact coordinates must be non-zero",
                        );
                    }
                    xs[slot] = t.x;
                }
                Some(_) => {
                    return TestResult::Fail("expected Down on every 10-object ATTN contact");
                }
                None => return TestResult::Fail("fewer than 10 TouchEvents after 10-object ATTN"),
            }
        }
        if pop_touch().is_some() {
            return TestResult::Fail("extra TouchEvent after 10-object ATTN");
        }
        // Every slot arrived, with a distinct X (the fixture
        // stages a different X per object).
        for slot in 0..10 {
            if !seen[slot] {
                return TestResult::Fail("a slot is missing from the 10-object ATTN");
            }
            for other in slot + 1..10 {
                if xs[slot] == xs[other] {
                    return TestResult::Fail("10-object ATTN contacts must have distinct X");
                }
            }
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_attn_pump_multi_source_ten_objects
    );

    /// The device side of the worker's transfers: a fake whose read-data
    /// reports reach the binding as the pump would hand them over.
    struct WorkPort<'a> {
        binding: &'a RmiElanBinding,
        io: IrqSafeSpinLock<FakeUsbHidIo>,
    }

    impl RmiPort for WorkPort<'_> {
        async fn output(&self, report: &[u8]) -> Result<(), TransportError> {
            let mut io = self.io.lock();
            io.output_report(report)?;
            let mut buf = [0u8; 64];
            while let Ok(n) = io.poll_input_report(&mut buf) {
                let _ = take_report(self.binding, &buf[..n]);
            }
            Ok(())
        }
    }

    /// A device that takes reports and answers none.
    struct SilentPort;

    impl RmiPort for SilentPort {
        async fn output(&self, _report: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }
    }

    /// The pump does not wait for the device: a report that needs registers
    /// is queued, later ones queue behind it, and the worker decodes them
    /// in order.
    fn report_that_needs_registers_is_left_to_the_worker() -> TestResult {
        let Some(binding) = rmi_binding_over_fake() else {
            return TestResult::Fail("no RMI binding over fake HID");
        };
        let fail = |msg: &'static str| {
            ROUTER.unregister_device(binding.evdev_id);
            TestResult::Fail(msg)
        };
        init_global_ring(32);
        __reset_global_ring_for_test();
        // F$12 and F$30 sources: both functions are read back.
        let multi = [rmi::RMI_ATTN_REPORT_ID, 0x0E];
        // The F$12 source alone, with one absent object.
        let single = [rmi::RMI_ATTN_REPORT_ID, 0x06, 0, 0, 0, 0, 0, 0, 0, 0];
        if take_report(&binding, &multi) != (0, true)
            || take_report(&binding, &single) != (0, false)
            || pop_touch().is_some()
        {
            return fail("the pump must queue both reports and start one worker");
        }
        let port = WorkPort {
            binding: &binding,
            io: IrqSafeSpinLock::new(FakeUsbHidIo::new(rmi_page_image())),
        };
        narf_scheduler::block_on_spin(run_rmi_work(&binding, &port));
        for _ in 0..10 {
            if !matches!(pop_touch(), Some(t) if t.state == TouchState::Down) {
                return fail("the worker must report the ten objects it read");
            }
        }
        if !matches!(pop_touch(), Some(t) if t.state == TouchState::Up) {
            return fail("the second report must follow the first");
        }
        // With the queue empty a report that needs nothing is decoded at
        // once.
        let down = [rmi::RMI_ATTN_REPORT_ID, 0x06, 1, 0, 1, 0, 2, 0x40, 5, 6];
        if take_report(&binding, &down) != (1, false) {
            return fail("a self-contained report must not wait for a worker");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        report_that_needs_registers_is_left_to_the_worker
    );

    /// What is queued when the pad goes to sleep is dropped. After an unbind
    /// nothing is queued, and a read ends without an answer.
    fn reports_end_with_the_sleep_or_the_unbind() -> TestResult {
        let Some(binding) = rmi_binding_over_fake() else {
            return TestResult::Fail("no RMI binding over fake HID");
        };
        let fail = |msg: &'static str| {
            ROUTER.unregister_device(binding.evdev_id);
            TestResult::Fail(msg)
        };
        let RmiElanKind::Rmi { work, .. } = &binding.kind else {
            return fail("not an RMI binding");
        };
        let port = WorkPort {
            binding: &binding,
            io: IrqSafeSpinLock::new(FakeUsbHidIo::new(rmi_page_image())),
        };
        init_global_ring(32);
        __reset_global_ring_for_test();
        let multi = [rmi::RMI_ATTN_REPORT_ID, 0x0E];
        if take_report(&binding, &multi) != (0, true) {
            return fail("the report must be queued for the worker");
        }
        if narf_scheduler::block_on_spin(suspend_binding(&binding)).is_err() {
            return fail("the suspend failed");
        }
        narf_scheduler::block_on_spin(run_rmi_work(&binding, &port));
        if work.busy() || pop_touch().is_some() {
            return fail("a report from before the sleep must be dropped");
        }
        if narf_scheduler::block_on_spin(resume_binding(&binding)).is_err() {
            return fail("the resume failed");
        }
        if take_report(&binding, &multi) != (0, true) {
            return fail("a report after the resume must be queued again");
        }
        narf_scheduler::block_on_spin(run_rmi_work(&binding, &port));
        if !matches!(pop_touch(), Some(t) if t.state == TouchState::Down) {
            return fail("a report after the resume must be decoded");
        }
        work.stop();
        if take_report(&binding, &[rmi::RMI_ATTN_REPORT_ID, 0x0E]) != (0, false)
            || work.next().is_some()
        {
            return fail("an unbound device must queue nothing");
        }
        narf_scheduler::block_on_spin(work.fetch(&SilentPort, &mut None, &[(0x80, 8)]));
        if work.registers().read_block(0x80, &mut [0; 8]).is_ok() {
            return fail("a read without an answer must give no data");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        reports_end_with_the_sleep_or_the_unbind
    );

    /// Twelve-object page image for issue #2787: the base
    /// fixture's Data-1 descriptor with reg 1's subpacket map
    /// widened from 10 bits (0xFF, 0x07) to 12 bits (0xFF,
    /// 0x1F), plus the two extra finger objects at Data-1
    /// offsets 10 and 11. (The objects land at 0xD0/0xD8, over
    /// the F$30 data byte — single-source ATTN never reads F$30,
    /// so the overlap is inert here.)
    fn rmi_page_image_12_objects() -> [u8; 256] {
        let mut page = rmi_page_image();
        // Data descriptor structure: reg 1 map high byte at
        // 0x5D — 0x07 (3 bits) → 0x1F (5 bits): 7 + 5 = 12.
        page[0x5D] = 0x1F;
        for i in 10..12 {
            let base = 0x80 + i * F12_OBJECT_SIZE;
            page[base] = 0x01; // object type: FINGER
            let x = 0x0100u16 * (i as u16 + 1);
            let y = 0x0200u16 + 0x0100u16 * i as u16;
            page[base + 1..base + 3].copy_from_slice(&x.to_le_bytes());
            page[base + 3..base + 5].copy_from_slice(&y.to_le_bytes());
            page[base + 5] = 0x40; // Z
            page[base + 6] = 0x05; // Wx
            page[base + 7] = 0x06; // Wy
        }
        page
    }

    /// Issue #2787, USB pump end to end: a part advertising 12
    /// objects must deliver all twelve contacts. The old fixed
    /// 10-slot pump dropped the 11th and 12th; the probe, caps,
    /// and pump are now sized to the advertised count.
    fn smoke_rmi_attn_pump_twelve_objects() -> TestResult {
        let fake = FakeUsbHidIo::new(rmi_page_image_12_objects());
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if transport.set_mode(rmi::RMI_MODE_ATTN_REPORTS).is_err() {
            return TestResult::Fail("set_mode failed over fake HID");
        }
        let probe = match RmiProbe::probe(&mut transport) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("RMI probe failed over fake HID"),
        };
        if probe.f12_max_objects() != 12 {
            return TestResult::Fail("probe must decode 12 F12 objects");
        }
        if probe.sensor_slots() != 12 {
            return TestResult::Fail("probe must offer 12 slots");
        }
        let binding = rmi_binding_for_test(probe, transport);
        init_global_ring(32);
        __reset_global_ring_for_test();
        // Single-source ATTN: F12 sources (bits 1-2 = 0x06)
        // with twelve finger objects inline, distinct
        // coordinates (object i at X = 0x0100 * (i + 1),
        // Y = 0x0200 + 0x0100 * i, pressure 0x40).
        let mut attn: Vec<u8> = alloc::vec![rmi::RMI_ATTN_REPORT_ID, 0x06];
        for i in 0..12 {
            let x = 0x0100u16 * (i as u16 + 1);
            let y = 0x0200u16 + 0x0100u16 * i as u16;
            attn.push(0x01); // object type: FINGER
            attn.extend_from_slice(&x.to_le_bytes());
            attn.extend_from_slice(&y.to_le_bytes());
            attn.push(0x40); // Z
            attn.push(0x05); // Wx
            attn.push(0x06); // Wy
        }
        let pushed = pump_report(&binding, &attn);
        if pushed != 12 {
            return TestResult::Fail("12-object ATTN must push 12 touch events");
        }
        let mut seen = [false; 12];
        let mut xs = [0i32; 12];
        for _ in 0..12 {
            match pop_touch() {
                Some(t) if t.state == TouchState::Down => {
                    let slot = t.slot as usize;
                    if slot >= 12 || seen[slot] {
                        return TestResult::Fail(
                            "duplicate or out-of-range slot in 12-object ATTN",
                        );
                    }
                    seen[slot] = true;
                    if t.x == 0 || t.y == 0 {
                        return TestResult::Fail(
                            "12-object ATTN contact coordinates must be non-zero",
                        );
                    }
                    xs[slot] = t.x;
                }
                Some(_) => {
                    return TestResult::Fail("expected Down on every 12-object ATTN contact");
                }
                None => return TestResult::Fail("fewer than 12 TouchEvents after 12-object ATTN"),
            }
        }
        if pop_touch().is_some() {
            return TestResult::Fail("extra TouchEvent after 12-object ATTN");
        }
        // Every slot arrived, with a distinct X (the fixture
        // stages a different X per object).
        for slot in 0..12 {
            if !seen[slot] {
                return TestResult::Fail("a slot is missing from the 12-object ATTN");
            }
            for other in slot + 1..12 {
                if xs[slot] == xs[other] {
                    return TestResult::Fail("12-object ATTN contacts must have distinct X");
                }
            }
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_attn_pump_twelve_objects
    );

    fn smoke_fake_hid_io_records_and_replays() -> TestResult {
        let mut fake = FakeUsbHidIo::new([0u8; 256]);
        // A staged input report replays verbatim through
        // poll_input_report, and the queue then reports Timeout.
        fake.stage_input(alloc::vec![0x0C, 0x01, 0xAA]);
        let mut buf = [0u8; 8];
        match fake.poll_input_report(&mut buf) {
            Ok(3) if buf[..3] == [0x0C, 0x01, 0xAA] => {}
            _ => return TestResult::Fail("staged input report must replay verbatim"),
        }
        if fake.poll_input_report(&mut buf).is_ok() {
            return TestResult::Fail("empty input queue must report Timeout");
        }
        // An output report is captured for assertion, and a
        // page-select write updates the fake's current page.
        let page1 = match rmi::encode_set_page(1, 19) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("page-select encode must succeed at size 19"),
        };
        if fake.output_report(&page1).is_err() {
            return TestResult::Fail("page-select output report failed");
        }
        if fake.out_reports.first().map(|b| b.as_slice()) != Some(page1.as_slice()) {
            return TestResult::Fail("output report must be captured verbatim");
        }
        if fake.cur_page != 1 {
            return TestResult::Fail("page-select write must update the fake page");
        }
        // An empty output report is a Short, not a capture.
        if fake.output_report(&[]).is_ok() {
            return TestResult::Fail("empty output report must fail");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_fake_hid_io_records_and_replays
    );

    fn smoke_rmi_probe_failure_is_protocol() -> TestResult {
        // An empty register image: no PDT entries, no F01 — the
        // probe must fail, which is the signal the bind's
        // generic-HID fallback keys on.
        let fake = FakeUsbHidIo::new([0u8; 256]);
        let mut transport = HidRmiTransport::new(fake, 19, DeviceQuirks::empty());
        if RmiProbe::probe(&mut transport).is_ok() {
            return TestResult::Fail("probe must fail on an empty PDT");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_probe_failure_is_protocol
    );

    /// Minimal RMI report descriptor: ATTN Input (0x0C, `in_body`
    /// bytes), write Output (0x09, `out_body` bytes), and — unless
    /// `with_feature` is false — the set-mode Feature (0x0F, 2
    /// bytes). Report Size is 8 throughout, so the body length in
    /// bytes is the Report Count.
    fn rmi_reports_descriptor(out_body: u8, in_body: u8, with_feature: bool) -> Vec<u8> {
        let mut desc: Vec<u8> = alloc::vec![
            0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
            0x09, 0x01, // Usage (0x01)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x0C, //   Report ID (12) — RMI ATTN
            0x75, 0x08, //   Report Size (8)
            0x95, in_body, //   Report Count
            0x81, 0x02, //   Input (Data, Variable, Absolute)
            0x85, 0x09, //   Report ID (9) — RMI write
            0x95, out_body, //   Report Count
            0x91, 0x02, //   Output (Data, Variable, Absolute)
        ];
        if with_feature {
            desc.extend_from_slice(&[
                0x85, 0x0F, //   Report ID (15) — RMI set-mode
                0x95, 0x02, //   Report Count (2)
                0xB1, 0x02, //   Feature (Data, Variable, Absolute)
            ]);
        }
        desc.extend_from_slice(&[0xC0]); // End Collection
        desc
    }

    fn smoke_validate_rmi_reports_gate() -> TestResult {
        use narf_hid::descriptor::parse;

        // The group fixture carries all three RMI reports with room
        // to spare: 0x09 Output 19 body bytes (20 with the ID
        // prefix), 0x0C Input 32 body bytes (33 with the prefix).
        let parsed = match parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };
        if validate_rmi_reports(&parsed) != Some((20, 33)) {
            return TestResult::Fail("group fixture reports must validate as (20, 33)");
        }
        // Missing set-mode Feature report: no validation, no
        // matter how roomy the other two are.
        let no_feature = match parse(&rmi_reports_descriptor(19, 32, false)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("no-feature fixture must parse"),
        };
        if validate_rmi_reports(&no_feature).is_some() {
            return TestResult::Fail("missing set-mode Feature report must fail validation");
        }
        // Missing ATTN Input report.
        let no_attn: &[u8] = &[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x09, 0x75, 0x08, 0x95, 0x13, 0x91,
            0x02, 0x85, 0x0F, 0x95, 0x02, 0xB1, 0x02, 0xC0,
        ];
        let no_attn = match parse(no_attn) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("no-attn fixture must parse"),
        };
        if validate_rmi_reports(&no_attn).is_some() {
            return TestResult::Fail("missing ATTN Input report must fail validation");
        }
        // Undersized write Output: 4 body bytes + ID = 5 < 6.
        let small_out = match parse(&rmi_reports_descriptor(4, 32, true)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("small-out fixture must parse"),
        };
        if validate_rmi_reports(&small_out).is_some() {
            return TestResult::Fail("4-byte write Output report must fail validation");
        }
        // Undersized ATTN Input: 1 body byte + ID = 2 < 3.
        let small_in = match parse(&rmi_reports_descriptor(19, 1, true)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("small-in fixture must parse"),
        };
        if validate_rmi_reports(&small_in).is_some() {
            return TestResult::Fail("1-byte ATTN Input report must fail validation");
        }
        // Boundary sizes pass: exactly 6 out / 3 in.
        let boundary = match parse(&rmi_reports_descriptor(5, 2, true)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("boundary fixture must parse"),
        };
        if validate_rmi_reports(&boundary) != Some((6, 3)) {
            return TestResult::Fail("boundary reports (6 out / 3 in) must validate");
        }
        // No Report ID items at all: nothing validates.
        let no_ids: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0xC0,
        ];
        let no_ids = match parse(no_ids) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("no-ids fixture must parse"),
        };
        if validate_rmi_reports(&no_ids).is_some() {
            return TestResult::Fail("descriptor without Report IDs must fail validation");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_validate_rmi_reports_gate);

    /// Test-only `HidIo` wrapper that records every Feature SET and
    /// Output report through shared logs, so the test can assert on
    /// the mode-set / mode-restore traffic after
    /// `bring_up_rmi_transport` consumes the transport.
    struct RecordingIo {
        inner: FakeUsbHidIo,
        feature_sets: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
        out_reports: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
    }

    impl RecordingIo {
        fn new(
            page: [u8; 256],
            feature_sets: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
            out_reports: Arc<IrqSafeSpinLock<Vec<Vec<u8>>>>,
        ) -> Self {
            Self {
                inner: FakeUsbHidIo::new(page),
                feature_sets,
                out_reports,
            }
        }
    }

    impl HidIo for RecordingIo {
        fn output_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
            self.out_reports.lock().push(report.to_vec());
            self.inner.output_report(report)
        }

        fn set_feature_report(&mut self, report: &[u8]) -> Result<(), TransportError> {
            self.feature_sets.lock().push(report.to_vec());
            self.inner.set_feature_report(report)
        }

        fn poll_input_report(&mut self, dst: &mut [u8]) -> Result<usize, TransportError> {
            self.inner.poll_input_report(dst)
        }
    }

    fn smoke_rmi_bring_up_validates_before_mode_set() -> TestResult {
        use narf_hid::descriptor::parse;

        // A descriptor missing the set-mode Feature report must fail
        // bring-up WITHOUT any mode-set traffic: the device is never
        // taken out of mouse-emulation mode (issue #2794).
        let parsed = match parse(&rmi_reports_descriptor(19, 32, false)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("no-feature fixture must parse"),
        };
        let feature_sets = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let out_reports = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let io = RecordingIo::new(rmi_page_image(), feature_sets.clone(), out_reports.clone());
        let mut transport = HidRmiTransport::new(io, 19, DeviceQuirks::empty());
        if bring_up_rmi_transport(&mut transport, &parsed).is_ok() {
            return TestResult::Fail("bring-up must fail without the set-mode Feature report");
        }
        if !feature_sets.lock().is_empty() {
            return TestResult::Fail("failed validation must send no Feature SET at all");
        }
        // Same for an undersized write Output report.
        let parsed = match parse(&rmi_reports_descriptor(4, 32, true)) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("small-out fixture must parse"),
        };
        let io = RecordingIo::new(rmi_page_image(), feature_sets.clone(), out_reports.clone());
        let mut transport = HidRmiTransport::new(io, 19, DeviceQuirks::empty());
        if bring_up_rmi_transport(&mut transport, &parsed).is_ok() {
            return TestResult::Fail("bring-up must fail with an undersized write report");
        }
        if !feature_sets.lock().is_empty() {
            return TestResult::Fail("undersized write report must send no Feature SET at all");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_bring_up_validates_before_mode_set
    );

    fn smoke_rmi_bring_up_restores_mode_on_probe_failure() -> TestResult {
        use narf_hid::descriptor::parse;

        // Valid reports, empty register image: the mode-set lands,
        // the PDT walk fails, and bring-up must restore
        // mouse-emulation mode before returning the error — the
        // exact sequence the old code got wrong (issue #2794).
        let parsed = match parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };
        let feature_sets = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let out_reports = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let io = RecordingIo::new([0u8; 256], feature_sets.clone(), out_reports.clone());
        let mut transport = HidRmiTransport::new(io, 19, DeviceQuirks::empty());
        if bring_up_rmi_transport(&mut transport, &parsed).is_ok() {
            return TestResult::Fail("bring-up must fail on an empty PDT");
        }
        let sets = feature_sets.lock();
        if sets.len() != 2
            || sets[0].as_slice() != [0x0F, rmi::RMI_MODE_ATTN_REPORTS].as_slice()
            || sets[1].as_slice() != [0x0F, rmi::RMI_MODE_OFF].as_slice()
        {
            return TestResult::Fail(
                "failed probe must set ATTN mode then restore OFF, in that order",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_bring_up_restores_mode_on_probe_failure
    );

    fn smoke_rmi_bring_up_success_sets_page_zero() -> TestResult {
        use narf_hid::descriptor::parse;

        // Valid reports + valid PDT: bring-up succeeds, exactly one
        // mode-set lands (ATTN, no restore), and a page-0 select
        // write goes out before the PDT reads (Linux
        // `rmi_input_configured` order).
        let parsed = match parse(group_rmi_descriptor()) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("group fixture descriptor must parse"),
        };
        let feature_sets = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let out_reports = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let io = RecordingIo::new(rmi_page_image(), feature_sets.clone(), out_reports.clone());
        let mut transport = HidRmiTransport::new(io, 19, DeviceQuirks::empty());
        let probe = match bring_up_rmi_transport(&mut transport, &parsed) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("bring-up must succeed on the valid fixture"),
        };
        if !probe.product.is_synaptics() || probe.f12.is_none() {
            return TestResult::Fail("bring-up probe must decode the fixture PDT");
        }
        let sets = feature_sets.lock();
        if sets.len() != 1 || sets[0].as_slice() != [0x0F, rmi::RMI_MODE_ATTN_REPORTS].as_slice() {
            return TestResult::Fail("successful bring-up must set ATTN mode exactly once");
        }
        // Page-select write: [0x09 write, count 1, addr 0x00FF,
        // page 0] (Linux `rmi_set_page(hdev, 0)`).
        let page_zero = out_reports.lock().iter().any(|r| {
            r.len() >= 5
                && r[0] == rmi::RMI_WRITE_REPORT_ID
                && r[1] == 1
                && r[2] == 0xFF
                && r[3] == 0x00
                && r[4] == 0x00
        });
        if !page_zero {
            return TestResult::Fail("successful bring-up must issue a page-0 select write");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_rmi_bring_up_success_sets_page_zero
    );

    fn smoke_elan_param_and_absolute_mode_over_fake_hid() -> TestResult {
        use narf_input_driver::hid_elan::{convert_resolution, decode_param_response_le16, param};
        let mut fake = FakeUsbHidIo::new([0u8; 256]);
        // Staged GET responses, in call order: max_x = 0x1234,
        // max_y = 0x5678, res bytes (0x20, 0x10).
        fake.stage_feature_get(alloc::vec![0x0D, 0x05, 0x03, 0x34, 0x12]);
        fake.stage_feature_get(alloc::vec![0x0D, 0x05, 0x03, 0x78, 0x56]);
        fake.stage_feature_get(alloc::vec![0x0D, 0x05, 0x03, 0x20, 0x10]);
        let params = match elan::read_device_params(&mut fake) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("read_device_params failed over fake HID"),
        };
        if params.max_x != 0x1234 || params.max_y != 0x5678 {
            return TestResult::Fail("Elan params mis-decoded");
        }
        if params.res_x_dots_per_mm != convert_resolution(0x20)
            || params.res_y_dots_per_mm != convert_resolution(0x10)
        {
            return TestResult::Fail("Elan resolution mis-decoded");
        }
        // The three SET phases must carry the param codes in order.
        if fake.feature_sets.len() < 3 {
            return TestResult::Fail("expected 3 param-query SETs");
        }
        if fake.feature_sets[0] != elan::encode_param_query(param::MAX_X) {
            return TestResult::Fail("first SET must query MAX_X");
        }
        if fake.feature_sets[1] != elan::encode_param_query(param::MAX_Y) {
            return TestResult::Fail("second SET must query MAX_Y");
        }
        if fake.feature_sets[2] != elan::encode_param_query(param::RES) {
            return TestResult::Fail("third SET must query RES");
        }
        // Absolute mode: the 5 magic bytes, verbatim.
        if elan::enable_absolute_mode(&mut fake).is_err() {
            return TestResult::Fail("enable_absolute_mode failed over fake HID");
        }
        if fake.feature_sets.last().map(|b| b.as_slice())
            != Some([0x0D, 0x00, 0x03, 0x21, 0x00].as_slice())
        {
            return TestResult::Fail("absolute-mode Feature report wrong");
        }
        // The GET-response decoder itself (unit check).
        if decode_param_response_le16(&[0x0D, 0x05, 0x03, 0x34, 0x12]) != Some(0x1234) {
            return TestResult::Fail("param response LE16 decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_param_and_absolute_mode_over_fake_hid
    );

    fn smoke_elan_usb_single_finger_pump() -> TestResult {
        let params = ElanDeviceParams {
            max_x: 0x1234,
            max_y: 0x5678,
            res_x_dots_per_mm: 43,
            res_y_dots_per_mm: 22,
        };
        let binding = elan_binding_for_test(params);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // 0x81 single-finger report: finger 0 present (bit 3) +
        // button (bit 0); record at [3..8] decodes x=0x0100,
        // raw_y=0x5478 → y = max_y - raw_y = 0x0200.
        let report: Vec<u8> = alloc::vec![0x81, 0x00, 0x09, 0x14, 0x00, 0x78, 0x00, 0x80];
        let pushed = pump_report(&binding, &report);
        if pushed < 1 {
            return TestResult::Fail("Elan 0x81 pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {
                if t.x == 0 || t.y == 0 {
                    return TestResult::Fail("Elan contact coordinates must be non-zero");
                }
                if t.pressure != 0x80 {
                    return TestResult::Fail("Elan contact pressure must be 0x80");
                }
            }
            Some(_) => return TestResult::Fail("expected Down on first Elan contact"),
            None => return TestResult::Fail("no TouchEvent in ring after Elan pump"),
        }
        // Finger lift: same report with no presence bits and no
        // button → Up.
        let lift: Vec<u8> = alloc::vec![0x81, 0x00, 0x00, 0x14, 0x00, 0x78, 0x00, 0x80];
        if pump_report(&binding, &lift) < 1 {
            return TestResult::Fail("Elan lift pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Up => {}
            Some(_) => return TestResult::Fail("expected Up on Elan lift"),
            None => return TestResult::Fail("no TouchEvent for Elan lift"),
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_usb_single_finger_pump
    );

    /// Issue #2771: the USB RMI/Elan pump must emit no synthetic
    /// relative-pointer feed for absolute sensors. Linux
    /// `hid-elan.c` reports ABS_X/ABS_Y + BTN_TOUCH only, and
    /// Linux F12 never reports its Data9 relative data; the old
    /// first-contact dx/dy feed was derived from absolute
    /// positions. Drive an Elan 0x81 down → move → button-release
    /// sequence end to end through `pump_report` and assert the
    /// TouchEvent stream is intact while the pointer ring stays
    /// empty throughout.
    fn smoke_elan_usb_pump_emits_no_relative_pointer_feed() -> TestResult {
        let params = ElanDeviceParams {
            max_x: 0x1234,
            max_y: 0x5678,
            res_x_dots_per_mm: 43,
            res_y_dots_per_mm: 22,
        };
        let binding = elan_binding_for_test(params);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // 0x81 single-finger report: finger 0 present (bit 3) +
        // button (bit 0); record at [3..8] decodes x=0x0100,
        // y = max_y - 0x0478.
        let down: Vec<u8> = alloc::vec![0x81, 0x00, 0x09, 0x14, 0x00, 0x78, 0x00, 0x80];
        if pump_report(&binding, &down) < 1 {
            return TestResult::Fail("Elan 0x81 pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Down => {
                if t.x == 0 || t.y == 0 {
                    return TestResult::Fail("Elan contact coordinates must be non-zero");
                }
            }
            Some(_) => return TestResult::Fail("expected Down on first Elan contact"),
            None => return TestResult::Fail("no TouchEvent in ring after Elan pump"),
        }
        if pop_pointer().is_some() {
            return TestResult::Fail("Elan down frame must not push a PointerEvent (#2771)");
        }
        // Moved contact, button still held: record decodes
        // x=0x0200, y = max_y - 0x0568. The old feed emitted a
        // PointerEvent with the first-contact delta here.
        let moved: Vec<u8> = alloc::vec![0x81, 0x00, 0x09, 0x25, 0x00, 0x68, 0x00, 0x80];
        if pump_report(&binding, &moved) < 1 {
            return TestResult::Fail("Elan moved pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Move => {}
            Some(_) => return TestResult::Fail("expected Move on moved Elan contact"),
            None => return TestResult::Fail("no TouchEvent for moved Elan contact"),
        }
        if pop_pointer().is_some() {
            return TestResult::Fail("Elan move frame must not push a PointerEvent (#2771)");
        }
        // Button release at rest: the old feed emitted a
        // PointerEvent on the button transition alone.
        let released: Vec<u8> = alloc::vec![0x81, 0x00, 0x08, 0x25, 0x00, 0x68, 0x00, 0x80];
        if pump_report(&binding, &released) < 1 {
            return TestResult::Fail("Elan release pump pushed 0 events");
        }
        match pop_touch() {
            Some(t) if t.state == TouchState::Move => {}
            Some(_) => return TestResult::Fail("expected Move on Elan button release"),
            None => return TestResult::Fail("no TouchEvent for Elan button release"),
        }
        if pop_pointer().is_some() {
            return TestResult::Fail("Elan button release must not push a PointerEvent (#2771)");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_usb_pump_emits_no_relative_pointer_feed
    );

    fn smoke_elan_mt_pair_pump() -> TestResult {
        let params = ElanDeviceParams {
            max_x: 0x1234,
            max_y: 0x5678,
            res_x_dots_per_mm: 43,
            res_y_dots_per_mm: 22,
        };
        let binding = elan_binding_for_test(params);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // 0x82 first-finger half: fingers 0+1 present (bits 3,4);
        // record at [3..8] is finger 0's (x=0x0100, y=0x0200).
        let first: Vec<u8> = alloc::vec![0x82, 0x00, 0x18, 0x14, 0x00, 0x78, 0x00, 0x80];
        if pump_report(&binding, &first) != 0 {
            return TestResult::Fail("0x82 half must stash without emitting");
        }
        // 0x83 second-finger half: record at [1..6] is finger 1's
        // (x=0x0200, y=0x0300).
        let second: Vec<u8> = alloc::vec![0x83, 0x24, 0x00, 0x68, 0x00, 0x70, 0x00, 0x00];
        let pushed = pump_report(&binding, &second);
        if pushed < 2 {
            return TestResult::Fail("0x82+0x83 pair must emit 2 contacts");
        }
        let mut downs = 0;
        while let Some(t) = pop_touch() {
            if t.state == TouchState::Down {
                downs += 1;
            }
        }
        if downs != 2 {
            return TestResult::Fail("expected 2 Down TouchEvents from the MT pair");
        }
        // A repeated 0x83 replays the stashed pair: Linux never
        // clears `prev_report`, so the same frame re-emits until
        // the next 0x82 overwrites it (issue #2797).
        if pump_report(&binding, &second) < 2 {
            return TestResult::Fail("repeated 0x83 must replay the stashed pair");
        }
        // The 32-byte 0x5D multi-finger report decodes on USB
        // too (Linux `elan_raw_event` is bus-agnostic, issue
        // #2797): fingers 0+1 present (bits 3,4 of byte 1) plus
        // the button bit, records packed from byte 2.
        let mut mt_i2c = alloc::vec![0u8; elan::ELAN_I2C_REPORT_SIZE];
        mt_i2c[0] = elan::ELAN_MT_I2C;
        mt_i2c[1] = 0x19;
        mt_i2c[2..7].copy_from_slice(&[0x14, 0x00, 0x78, 0x00, 0x80]);
        mt_i2c[7..12].copy_from_slice(&[0x24, 0x00, 0x68, 0x00, 0x70]);
        if pump_report(&binding, &mt_i2c) < 2 {
            return TestResult::Fail("0x5D report must emit 2 contacts on USB");
        }
        // A wrong-size 0x5D is not a frame and must not emit.
        let short: Vec<u8> = alloc::vec![elan::ELAN_MT_I2C, 0x19, 0, 0, 0, 0, 0, 0];
        if pump_report(&binding, &short) != 0 {
            return TestResult::Fail("short 0x5D must not emit");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_elan_mt_pair_pump);

    /// Issue #2851: Linux `elan_raw_event` dispatches 0x5D (32
    /// bytes) on either bus; the USB pump used to drop it. A
    /// 32-byte 0x5D frame here must decode both fingers, and a
    /// wrong-size 0x5D must still emit nothing.
    fn smoke_elan_usb_pump_dispatches_i2c_format_0x5d() -> TestResult {
        let params = ElanDeviceParams {
            max_x: 0x1234,
            max_y: 0x5678,
            res_x_dots_per_mm: 43,
            res_y_dots_per_mm: 22,
        };
        let binding = elan_binding_for_test(params);
        init_global_ring(16);
        __reset_global_ring_for_test();
        // Wrong size first: an 8-byte 0x5D is not the 32-byte
        // i2c-format report Linux dispatches — no emission.
        let short: Vec<u8> = alloc::vec![0x5D, 0x19, 0x14, 0x00, 0x78, 0x00, 0x80, 0x00];
        if pump_report(&binding, &short) != 0 {
            return TestResult::Fail("wrong-size 0x5D must not emit");
        }
        // 32-byte 0x5D: fingers 0+1 present (bits 3,4) + button
        // (bit 0) in data[1]; finger records at [2..7] and
        // [7..12] (x=0x0100/0x0200), rest zero padding.
        let mut report = alloc::vec![0u8; 32];
        report[0] = 0x5D;
        report[1] = 0x19;
        report[2..7].copy_from_slice(&[0x14, 0x00, 0x78, 0x00, 0x80]);
        report[7..12].copy_from_slice(&[0x24, 0x00, 0x68, 0x00, 0x70]);
        if pump_report(&binding, &report) < 2 {
            return TestResult::Fail("0x5D on USB must emit 2 contacts");
        }
        let mut downs = 0;
        while let Some(t) = pop_touch() {
            if t.state == TouchState::Down {
                downs += 1;
                if t.x == 0 || t.y == 0 {
                    return TestResult::Fail("0x5D contact coordinates must be non-zero");
                }
            }
        }
        if downs != 2 {
            return TestResult::Fail("expected 2 Down TouchEvents from 0x5D");
        }
        ROUTER.unregister_device(binding.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_usb_pump_dispatches_i2c_format_0x5d
    );

    fn smoke_elan_caps_ledbit() -> TestResult {
        let params = ElanDeviceParams {
            max_x: 1000,
            max_y: 500,
            res_x_dots_per_mm: 10,
            res_y_dots_per_mm: 10,
        };
        // HAS_LED caps declare LED_MUTE; non-LED caps declare
        // none (mirrors the i2c-HID `build_elan_caps` cases in
        // `drivers/input/src/tests.rs`).
        let caps = elan_caps(&params, true);
        if !caps.ledbit.get(narf_input::evdev::led::LED_MUTE) {
            return TestResult::Fail("HAS_LED caps must declare LED_MUTE");
        }
        let plain = elan_caps(&params, false);
        if plain.ledbit.get(narf_input::evdev::led::LED_MUTE) {
            return TestResult::Fail("non-LED caps must not declare LED_MUTE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/rmi-elan", smoke_elan_caps_ledbit);

    /// Issue #2849: the USB Elan/RMI caps declare the tool-type
    /// axis and the finger-count keys (Linux
    /// `input_mt_init_slots` with `INPUT_MT_POINTER` +
    /// `input_mt_report_slot_state`), so the pump's
    /// `ABS_MT_TOOL_TYPE` / `BTN_TOOL_*` events have a declared
    /// axis / keybit to land on.
    fn smoke_elan_rmi_caps_declare_tool_type_and_finger_count_keys() -> TestResult {
        use narf_input::evdev::EventType;
        let params = ElanDeviceParams {
            max_x: 1000,
            max_y: 500,
            res_x_dots_per_mm: 10,
            res_y_dots_per_mm: 10,
        };
        let caps = elan_caps(&params, false);
        if caps.abs_info(abs::ABS_MT_TOOL_TYPE).map(|a| a.max) != Some(mt::MT_TOOL_MAX) {
            return TestResult::Fail("elan caps must declare ABS_MT_TOOL_TYPE 0..=MT_TOOL_MAX");
        }
        for code in [
            btn::BTN_TOOL_FINGER,
            btn::BTN_TOOL_DOUBLETAP,
            btn::BTN_TOOL_TRIPLETAP,
            btn::BTN_TOOL_QUADTAP,
            btn::BTN_TOOL_QUINTTAP,
        ] {
            if !caps.has(EventType::Key, code) {
                return TestResult::Fail("elan caps must declare all BTN_TOOL_* count keys");
            }
        }
        // A 2-slot RMI device declares FINGER + DOUBLETAP only
        // (Linux gates TRIPLETAP/QUADTAP/QUINTTAP on the slot
        // count); a 5-slot device declares all five.
        let clickpad = F30ButtonMap {
            map: [evkey::BTN_LEFT, 0, 0, 0, 0, 0],
            count: 1,
        };
        let two = rmi_caps_with(2, None, &clickpad);
        if !two.has(EventType::Key, btn::BTN_TOOL_FINGER)
            || !two.has(EventType::Key, btn::BTN_TOOL_DOUBLETAP)
            || two.has(EventType::Key, btn::BTN_TOOL_TRIPLETAP)
        {
            return TestResult::Fail("2-slot rmi caps must declare exactly FINGER + DOUBLETAP");
        }
        if two.abs_info(abs::ABS_MT_TOOL_TYPE).map(|a| a.max) != Some(mt::MT_TOOL_MAX) {
            return TestResult::Fail("rmi caps must declare ABS_MT_TOOL_TYPE 0..=MT_TOOL_MAX");
        }
        let five = rmi_caps_with(5, None, &clickpad);
        for code in [
            btn::BTN_TOOL_TRIPLETAP,
            btn::BTN_TOOL_QUADTAP,
            btn::BTN_TOOL_QUINTTAP,
        ] {
            if !five.has(EventType::Key, code) {
                return TestResult::Fail("5-slot rmi caps must declare all BTN_TOOL_* count keys");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_rmi_caps_declare_tool_type_and_finger_count_keys
    );

    /// Tracker #3723: USB RMI caps follow the F$30 key map —
    /// no mapped button advertises nothing (no invented
    /// clickpad), one button is a BUTTONPAD clickpad, two /
    /// three buttons advertise BTN_RIGHT / BTN_MIDDLE with no
    /// BUTTONPAD (Linux `rmi_f30_map_gpios`).
    fn smoke_usb_rmi_caps_follow_f30_key_map() -> TestResult {
        use narf_input::evdev::EventType;
        let map = |codes: &[u16]| {
            let mut m = F30ButtonMap::default();
            for (i, c) in codes.iter().enumerate() {
                m.map[i] = *c;
            }
            m.count = codes.len() as u8;
            m
        };
        let none = rmi_caps_with(5, None, &map(&[]));
        if none.has(EventType::Key, evkey::BTN_LEFT) || none.has_prop(prop::BUTTONPAD) {
            return TestResult::Fail("no F$30 button must advertise no button/BUTTONPAD");
        }
        let one = rmi_caps_with(5, None, &map(&[evkey::BTN_LEFT]));
        if !one.has(EventType::Key, evkey::BTN_LEFT)
            || one.has(EventType::Key, evkey::BTN_RIGHT)
            || !one.has_prop(prop::BUTTONPAD)
        {
            return TestResult::Fail("one F$30 button must be BTN_LEFT + BUTTONPAD only");
        }
        let three = rmi_caps_with(
            5,
            None,
            &map(&[evkey::BTN_LEFT, evkey::BTN_RIGHT, evkey::BTN_MIDDLE]),
        );
        if !three.has(EventType::Key, evkey::BTN_RIGHT)
            || !three.has(EventType::Key, evkey::BTN_MIDDLE)
            || three.has_prop(prop::BUTTONPAD)
        {
            return TestResult::Fail("three F$30 buttons must advertise L/R/M, no BUTTONPAD");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_usb_rmi_caps_follow_f30_key_map
    );

    /// Issue #2849: the USB pump issues monotonic tracking ids
    /// per new contact (Linux `input_mt_new_trkid`), never the
    /// slot index, with `ABS_MT_TOOL_TYPE=MT_TOOL_FINGER` per
    /// active slot — driven straight through `PumpState::
    /// emit_contacts` on an Elan node.
    fn smoke_usb_pump_tracking_ids_fresh_after_release() -> TestResult {
        use narf_input::evdev::EventType;
        let params = ElanDeviceParams {
            max_x: 1000,
            max_y: 500,
            res_x_dots_per_mm: 10,
            res_y_dots_per_mm: 10,
        };
        let caps = elan_caps(&params, false);
        let (id, node) = ROUTER.register_device(caps);
        let reader = ROUTER.open_reader(id).expect("reader");
        let fail = |id, msg: &'static str| {
            ROUTER.unregister_device(id);
            TestResult::Fail(msg)
        };
        init_global_ring(16);
        __reset_global_ring_for_test();
        let mut pump = PumpState::new();
        let contact = |x: i32, y: i32| PumpContact {
            present: true,
            x,
            y,
            pressure: 10,
        };
        let absent = PumpContact::absent();
        let drain = || {
            let mut events = Vec::new();
            while let Some(ev) = reader.poll_event() {
                events.push(ev);
            }
            events
        };
        let has = |events: &Vec<narf_input::evdev::EvdevEvent>,
                   type_: EventType,
                   code: u16,
                   value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };

        // Frame 1: finger down on slot 0 — first id is 0, tool
        // type finger, one-finger key down.
        pump.emit_contacts(
            &[contact(100, 200)],
            Some(false),
            (0, 1000),
            (0, 500),
            &node,
        );
        match pop_touch() {
            Some(t) if t.slot == 0 && t.tracking_id == Some(0) && t.state == TouchState::Down => {}
            _ => return fail(id, "first touch must be Down with tracking id 0"),
        }
        let events = drain();
        if !has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
            || !has(
                &events,
                EventType::Abs,
                abs::ABS_MT_TOOL_TYPE,
                mt::MT_TOOL_FINGER,
            )
            || !has(&events, EventType::Key, btn::BTN_TOOL_FINGER, 1)
        {
            return fail(
                id,
                "down frame must report id 0, TOOL_TYPE finger, BTN_TOOL_FINGER",
            );
        }

        // Frame 2: lift, then a new finger on the same slot — a
        // FRESH id (1), never the released contact's id 0.
        pump.emit_contacts(&[absent], Some(false), (0, 1000), (0, 500), &node);
        let _ = pop_touch();
        pump.emit_contacts(
            &[contact(100, 200)],
            Some(false),
            (0, 1000),
            (0, 500),
            &node,
        );
        match pop_touch() {
            Some(t) if t.slot == 0 && t.tracking_id == Some(1) && t.state == TouchState::Down => {}
            _ => return fail(id, "re-touch on slot 0 must get fresh tracking id 1"),
        }
        let events = drain();
        if !has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, 1) {
            return fail(id, "re-touch must report tracking id 1");
        }

        // Wrap: seed the counter at TRKID_MAX - 1 and drive three
        // touches on slot 0 — 0xfffe, 0xffff, then 0x0000.
        pump.__set_next_trkid_for_test(0xfffe);
        // Release the frame-2 re-touch first: a slot that stays
        // live keeps its id (Linux `input_mt_report_slot_state`),
        // so without this lift the first wrap touch would be a
        // Move with id 1, not a Down with 0xfffe.
        pump.emit_contacts(&[absent], Some(false), (0, 1000), (0, 500), &node);
        let _ = pop_touch();
        for want in [0xfffe, 0xffff, 0x0000] {
            pump.emit_contacts(
                &[contact(100, 200)],
                Some(false),
                (0, 1000),
                (0, 500),
                &node,
            );
            match pop_touch() {
                Some(t) if t.tracking_id == Some(want) && t.state == TouchState::Down => {}
                _ => {
                    return fail(id, "wrap sequence must issue 0xfffe, 0xffff, then 0x0000");
                }
            }
            pump.emit_contacts(&[absent], Some(false), (0, 1000), (0, 500), &node);
            let _ = pop_touch();
        }
        ROUTER.unregister_device(id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_usb_pump_tracking_ids_fresh_after_release
    );

    fn smoke_elan_mute_led_userspace_path() -> TestResult {
        use narf_drivers_leds::LedDevice;
        let params = ElanDeviceParams {
            max_x: 0x1234,
            max_y: 0x5678,
            res_x_dots_per_mm: 43,
            res_y_dots_per_mm: 22,
        };
        let sets = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let binding = elan_binding_for_test_with_io(
            params,
            ElanQuirks::HAS_LED,
            Box::new(CaptureElanIo { sets: sets.clone() }),
        );
        let plain_sets = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let plain = elan_binding_for_test_with_io(
            params,
            ElanQuirks::empty(),
            Box::new(CaptureElanIo {
                sets: plain_sets.clone(),
            }),
        );
        init_global_ring(64);
        __reset_global_ring_for_test();
        let fail = |msg: &'static str| {
            RMI_ELAN_DEVICES.of(0).lock().retain(|b| b.slot_id != 7);
            ROUTER.unregister_device(binding.evdev_id);
            ROUTER.unregister_device(plain.evdev_id);
            TestResult::Fail(msg)
        };
        // Register the led-class device exactly as the bind path
        // does — with the hardware-drive hook — proves
        // registration composes with the USB node.
        let led = elan::register_mute_led_with_drive(
            binding.evdev_node.clone(),
            mute_led_drive_hook(&binding),
        );
        // 0x81 single-finger report (same bytes as
        // `smoke_elan_usb_single_finger_pump`).
        let report: Vec<u8> = alloc::vec![0x81, 0x00, 0x09, 0x14, 0x00, 0x78, 0x00, 0x80];
        // Mute clear at bind: the pump must not touch the LED —
        // Linux never writes it at bind time, and neither do we.
        if pump_report(&binding, &report) < 1 {
            return fail("Elan 0x81 pump pushed 0 events");
        }
        if !sets.lock().is_empty() {
            return fail("pump must not write the LED while mute is clear");
        }
        // Userspace mutes with a bare EV_LED write: the pump must
        // NOT drive the LED (issue #2798) — in Linux an EV_LED
        // write to the input device never reaches hardware; only
        // the led-class callback writes it.
        set_node_mute(&binding.evdev_node, true);
        if pump_report(&binding, &report) < 1 {
            return fail("Elan 0x81 pump pushed 0 events after EV_LED mute");
        }
        if !sets.lock().is_empty() {
            return fail("pump must not drive the LED from the EV_LED bit");
        }
        // The led-class callback drives the 0xBC mute SET_REPORT
        // to the fake transport immediately — no pump report
        // needed.
        led.set_brightness(1);
        if led.brightness() != 1 {
            return fail("led-class brightness must read back the set value");
        }
        let captured: Vec<Vec<u8>> = sets.lock().clone();
        if captured.len() != 1 {
            return fail("exactly one mute SET_REPORT must reach the transport");
        }
        if captured[0] != elan::encode_mute_led(true) {
            return fail("mute SET_REPORT must be the 0xBC encode_mute_led(true) body");
        }
        // No state change, no second write — neither a repeat
        // pump report nor a repeat brightness write re-sends.
        if pump_report(&binding, &report) < 1 {
            return fail("Elan 0x81 pump pushed 0 events on repeat");
        }
        if sets.lock().len() != 1 {
            return fail("repeat pump with unchanged mute must not re-send");
        }
        led.set_brightness(1);
        if sets.lock().len() != 1 {
            return fail("repeat brightness write with unchanged mute must not re-send");
        }
        // Userspace unmutes through the led-class device: the
        // callback drives the LED off at once.
        led.set_brightness(0);
        if led.brightness() != 0 {
            return fail("led-class brightness must read back 0 after unmute");
        }
        if sets.lock().len() != 2 {
            return fail("unmute must drive exactly one more SET_REPORT");
        }
        if sets.lock()[1] != elan::encode_mute_led(false) {
            return fail("unmute SET_REPORT must be the 0xBC encode_mute_led(false) body");
        }
        // A bare EV_LED unmute leaves the hardware state alone
        // too: the bit clears, the driven LED stays off, and no
        // report is sent.
        set_node_mute(&binding.evdev_node, false);
        if pump_report(&binding, &report) < 1 {
            return fail("Elan 0x81 pump pushed 0 events after EV_LED unmute");
        }
        if sets.lock().len() != 2 {
            return fail("EV_LED unmute must not send a SET_REPORT");
        }
        // A non-LED binding never writes, even with the mute bit
        // set on its node.
        set_node_mute(&plain.evdev_node, true);
        if pump_report(&plain, &report) < 1 {
            return fail("non-LED Elan 0x81 pump pushed 0 events");
        }
        if !plain_sets.lock().is_empty() {
            return fail("non-LED binding must never write the LED");
        }
        // The direct-drive helper reaches the same transport.
        RMI_ELAN_DEVICES.of(0).lock().push(binding.clone());
        if !set_mute_led_for_slot(0, 7, true) {
            return fail("set_mute_led_for_slot must drive the bound HAS_LED slot");
        }
        if sets.lock().len() != 3 || sets.lock()[2] != elan::encode_mute_led(true) {
            return fail("set_mute_led_for_slot must send encode_mute_led(true)");
        }
        if set_mute_led_for_slot(0, 99, true) {
            return fail("set_mute_led_for_slot must fail for an unbound slot");
        }
        if !set_mute_led_for_slot(0, 7, false) {
            return fail("set_mute_led_for_slot must drive the bound slot off");
        }
        if sets.lock().len() != 4 || sets.lock()[3] != elan::encode_mute_led(false) {
            return fail("set_mute_led_for_slot off must send encode_mute_led(false)");
        }
        RMI_ELAN_DEVICES.of(0).lock().retain(|b| b.slot_id != 7);
        ROUTER.unregister_device(binding.evdev_id);
        ROUTER.unregister_device(plain.evdev_id);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_elan_mute_led_userspace_path
    );

    fn smoke_usb_rmi_recovery_rebind_action() -> TestResult {
        // Issue #2795: recovery rebind decision arms.
        if recovery_rebind_action(false, true) != RecoveryRebindAction::Keep
            || recovery_rebind_action(false, false) != RecoveryRebindAction::Keep
        {
            return TestResult::Fail("no epoch change must keep bindings");
        }
        if recovery_rebind_action(true, true) != RecoveryRebindAction::ReleaseAndReprobe {
            return TestResult::Fail("epoch change + binding must re-probe");
        }
        if recovery_rebind_action(true, false) != RecoveryRebindAction::Noop {
            return TestResult::Fail("epoch change, nothing bound, must noop");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/rmi-elan",
        smoke_usb_rmi_recovery_rebind_action
    );
}
