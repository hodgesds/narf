// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Synaptics RMI4-over-HID transport driver.
//!
//! Wraps the [`crate::rmi4_core`] register protocol around the HID
//! Feature / Output report transport used by USB-attached Synaptics
//! touchpads (and a handful of cover-keyboard accessories). The
//! protocol is "RMI4 register R/W tunneled via HID reports" — five
//! reserved report IDs carry mode-select, address+length read
//! requests, read data responses, blind writes, and ATTN reports.
//!
//! Linux reference (cited per the post-2026-05-20 GPL relicense
//! window): `linux/drivers/hid/hid-rmi.c` at v7.4-rc5.
//! Specifically:
//!
//! - L42-52: report-id assignments (0x01 mouse, 0x09 write,
//!   0x0A read-addr, 0x0B read-data, 0x0C attn, 0x0F set-mode).
//! - L223-260: `rmi_set_page()` — switch RMI4 page via output
//!   report with addr 0xFF.
//! - L263-300: `rmi_set_mode()` — `HID_REQ_SET_REPORT` of the
//!   1-byte Set_RMI_Mode feature report.
//! - L345-505: `rmi_hid_read_block()` — output report carries the
//!   address+length read request; wait for `RMI_READ_DATA_REPORT`
//!   to come back via raw-event.
//! - L508-580: `rmi_hid_write_block()` — `-EINVAL` when
//!   `len + 4 > output_report_size`.
//! - L1052-1080: `rmi_check_valid_report_id()` — a report counts
//!   only with a field whose application usage page is
//!   `>= HID_UP_MSVENDOR` (0xFF00).
//! - L1199-1405: `rmi_probe()` — validates the 0x0F feature,
//!   0x0C input and 0x09 output reports + sizes (out >= 6,
//!   in >= 3) before any mode-set; failures fall through to
//!   generic HID (`goto start`).
//! - L934-1011: `rmi_input_configured()` — sets ATTN mode only
//!   after probe validation.
//! - L1433-1451: device id table (`rmi_id[]` — USB Razer Blade 14,
//!   Lenovo X1 Cover, Primax Rezel, Synaptics Acer Switch 5, and
//!   any HID device on the `HID_GROUP_RMI` bus group).
//!
//! The driver doesn't drive USB silicon directly — we expose a
//! [`HidIo`] callback the USB-HID transport implements. That lets
//! the same code work over future i2c-HID Synaptics ports without
//! a rewrite.
//!
//! ## Mode select
//!
//! On probe we write a 2-byte Set_RMI_Mode Feature report:
//!
//! ```text
//!   [0x0F]            ← report id (RMI_SET_RMI_MODE_REPORT_ID)
//!   [mode]            ← 0x01 = ATTN_REPORTS, 0x02 = no packed attn
//! ```
//!
//! With ATTN reports enabled, the device sends report ID 0x0C
//! whenever a touch frame is ready. The driver consumes those via
//! [`HidRmiDriver::on_input_report`] and chains them through the
//! F$11 / F$12 decoders.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use narf_hid::descriptor::{FieldKind, ReportDescriptor};

use crate::i2c_hid::{I2cHidDriver, I2cHidError};
use crate::rmi4_core::{
    build_interrupt_map, f01_probe_ctrl0_with_nosleep, f12_sensor_from_descriptors,
    f30_build_key_map, f30_control_offsets, f30_control_size, find_function,
    parse_register_descriptor, register_descriptor_header, F01DeviceStatus, F01ExtendedQuery,
    F01ProductInfo, F11SensorInfo, F12SensorInfo, F30ButtonMap, F30Query, PdtEntry,
    Rmi4DeviceProbe, Rmi4Transport, RmiRegDescriptor, SensorDecodeError, TransportError,
    F01_DEVICE_CONTROL, F11_2D_TOUCHPAD, F11_CTRL_REG_COUNT, F11_CTRL_SENSOR_MAX_X_POS_OFFSET,
    F12_2D_TOUCHPAD_NEXT, F12_CTRL_DRIBBLE, F12_CTRL_SENSOR_TUNING, F12_QUERY_HAS_DESCRIPTORS,
    F12_QUERY_HAS_DRIBBLE, F30_GPIO_LED, F34_FLASH_REFLASH, F34_STATUS_BOOTLOADER_MODE,
    PDT_ENTRY_SIZE, PDT_FIRST_SLOT_OFFSET, PDT_LAST_SLOT_OFFSET, PDT_PROPERTIES_LOCATION,
    RMI4_MAX_PAGE, RMI_F01_BASIC_QUERY_LEN, RMI_REG_DESC_PRESENCE_MAX, RMI_REG_DESC_STRUCT_MAX,
};

// ── Device ID table ────────────────────────────────────────────────
//
// Mirror of Linux `rmi_id[]` in `hid-rmi.c:1433-1451`:
// four `HID_USB_DEVICE` rows plus the "any device in
// HID_GROUP_RMI" catch-all row (`hid-rmi.c:1447`,
// `HID_DEVICE(HID_BUS_ANY, HID_GROUP_RMI, HID_ANY_ID,
// HID_ANY_ID)`). On the i2c-HID transport only the catch-all
// row can match — the USB rows are bus-gated to `BUS_USB` — so
// [`classify_device`] gates on the scanned HID group first
// (issue #2822) and uses this table only to select per-device
// quirks. A Synaptics device with no row here still binds as
// RMI when its descriptor scans to the RMI group and its
// reports pass `validate_rmi_reports` (issue #2791). The
// USB-HID glue has its own group check
// (`drivers/usb/src/hid/rmi_elan.rs::classify_group`, issue
// #1718).

/// USB vendor ID for Synaptics (Linux `USB_VENDOR_ID_SYNAPTICS`,
/// `hid-ids.h:1350`).
pub const USB_VENDOR_ID_SYNAPTICS: u16 = 0x06CB;
/// USB vendor ID for Razer (`hid-ids.h:1189`).
pub const USB_VENDOR_ID_RAZER: u16 = 0x1532;
/// USB vendor ID for Lenovo (`hid-ids.h:840`).
pub const USB_VENDOR_ID_LENOVO: u16 = 0x17EF;
/// USB vendor ID for Primax (`hid-ids.h:1546`).
pub const USB_VENDOR_ID_PRIMAX: u16 = 0x0461;

/// Razer Blade 14 (Synaptics force touchpad) — RMI device with
/// distinct physical left/right buttons.
pub const USB_DEVICE_ID_RAZER_BLADE_14: u16 = 0x011D;
/// Lenovo ThinkPad X1 cover keyboard.
pub const USB_DEVICE_ID_LENOVO_X1_COVER: u16 = 0x6085;
/// Primax Rezel reference keyboard (early Win8 keyboard cover).
pub const USB_DEVICE_ID_PRIMAX_REZEL: u16 = 0x4E72;
/// Synaptics Acer Switch 5 cover (RMI device that needs the
/// `RMI_DEVICE_OUTPUT_SET_REPORT` quirk).
pub const USB_DEVICE_ID_SYNAPTICS_ACER_SWITCH5: u16 = 0x81A7;

/// Quirk flags — packed identically to Linux `RMI_DEVICE_*` in
/// `hid-rmi.c:64-70`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceQuirks(pub u32);
impl DeviceQuirks {
    /// Device exposes physical (mechanical) left + right buttons
    /// separate from the touch surface — *not* a clickpad. The
    /// driver leaves BTN_LEFT/RIGHT to the OS HID input layer
    /// rather than synthesising them out of F$30.
    pub const HAS_PHYS_BUTTONS: Self = Self(1 << 0);
    /// Some quirky firmwares require all output-report writes go
    /// through `SET_REPORT` instead of the standard
    /// `HID_OUTPUT_REPORT` interrupt OUT endpoint.
    pub const OUTPUT_SET_REPORT: Self = Self(1 << 1);

    pub const fn empty() -> Self {
        Self(0)
    }
    pub fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// One row of the hid-rmi USB device id table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceMatch {
    pub vendor: u16,
    pub product: u16,
    pub quirks: DeviceQuirks,
}

/// The explicit device list (Linux `rmi_id[]:1435-1445`). The
/// "any device in HID_GROUP_RMI" catch-all row (`hid-rmi.c:1447`)
/// is the binding rule on the i2c-HID transport — see
/// [`classify_device`], which gates on the scanned HID group
/// (issue #2822). A Synaptics VID with no row here still binds
/// as RMI when its descriptor scans to the RMI group; the
/// reports are then validated by `validate_rmi_reports`
/// (issue #2791) before the session is built. This table itself
/// stays explicit-only.
pub const RMI_DEVICE_TABLE: &[DeviceMatch] = &[
    DeviceMatch {
        vendor: USB_VENDOR_ID_RAZER,
        product: USB_DEVICE_ID_RAZER_BLADE_14,
        quirks: DeviceQuirks(DeviceQuirks::HAS_PHYS_BUTTONS.0),
    },
    DeviceMatch {
        vendor: USB_VENDOR_ID_LENOVO,
        product: USB_DEVICE_ID_LENOVO_X1_COVER,
        quirks: DeviceQuirks::empty(),
    },
    DeviceMatch {
        vendor: USB_VENDOR_ID_PRIMAX,
        product: USB_DEVICE_ID_PRIMAX_REZEL,
        quirks: DeviceQuirks::empty(),
    },
    DeviceMatch {
        vendor: USB_VENDOR_ID_SYNAPTICS,
        product: USB_DEVICE_ID_SYNAPTICS_ACER_SWITCH5,
        quirks: DeviceQuirks(DeviceQuirks::OUTPUT_SET_REPORT.0),
    },
];

/// Lookup by `(vendor, product)`. Returns `Some(match)` when the
/// device is in the explicit table; the USB-HID layer should fall
/// back to checking the HID Usage group when this returns `None`.
pub fn match_device(vendor: u16, product: u16) -> Option<&'static DeviceMatch> {
    RMI_DEVICE_TABLE
        .iter()
        .find(|m| m.vendor == vendor && m.product == product)
}

/// Vendor usage-page floor (Linux `HID_UP_MSVENDOR`,
/// `include/linux/hid.h:305`: `0xff000000`, i.e. page
/// `>= 0xFF00`). The USB RMI glue carries the same constant
/// (`drivers/usb/src/hid/rmi_elan.rs::HID_VENDOR_USAGE_PAGE_FLOOR`).
pub const HID_VENDOR_USAGE_PAGE_FLOOR: u16 = 0xFF00;

/// Minimum report sizes Linux refuses to drive below
/// (`rmi_probe`, `hid-rmi.c:1327`): the write reports occupy
/// 6 bytes and the read handshake looks at the first 3 bytes
/// of an input report.
pub const RMI_MIN_OUTPUT_REPORT_SIZE: usize = 6;
pub const RMI_MIN_INPUT_REPORT_SIZE: usize = 3;

/// Validated RMI report sizes, derived from the HID report
/// descriptor the way Linux derives them in `rmi_probe`
/// (`hid-rmi.c:1298`, `hid-rmi.c:1314`): the input size from the ATTN
/// report (0x0C), the output size from the write report
/// (0x09), each including the 1-byte report-id prefix
/// (`hid_report_len`). The bind layer passes these to
/// `HidRmiSession::new` — the session never derives sizes
/// from `wMaxOutputLength` and never falls back to a
/// hardcoded size.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RmiReportSizes {
    pub input_report_size: usize,
    pub output_report_size: usize,
}

/// Does any field of this report carry a vendor-page
/// application? Linux `rmi_check_valid_report_id`
/// (`hid-rmi.c:1052-1080`) requires the report to exist AND
/// at least one of its fields to have an application usage
/// page `>= HID_UP_MSVENDOR`. NARF's parser records the
/// enclosing collections on each field
/// (`Field::collection_path`) plus the field's own usage page
/// and usages; any of those on a vendor page is the same
/// signal (the vendor application collection encloses the
/// RMI reports).
fn report_has_vendor_application(desc: &ReportDescriptor, id: u8, kind: FieldKind) -> bool {
    desc.fields.iter().any(|f| {
        f.report_id == id
            && f.kind == kind
            && (f.usage_page >= HID_VENDOR_USAGE_PAGE_FLOOR
                || f.usages
                    .iter()
                    .any(|&(p, _)| p >= HID_VENDOR_USAGE_PAGE_FLOOR)
                || f.collection_path
                    .iter()
                    .any(|&(p, _)| p >= HID_VENDOR_USAGE_PAGE_FLOOR))
    })
}

/// Full report length in bytes, including the 1-byte
/// report-id prefix — Linux `hid_report_len()`. The body
/// length comes from the descriptor (`report_body_bits`); a
/// report id with no fields measures 1 byte (id only).
fn report_len_bytes(desc: &ReportDescriptor, id: u8, kind: FieldKind) -> usize {
    let body_bytes = desc.report_body_bits(id, kind).div_ceil(8);
    1 + body_bytes as usize
}

/// Validate the three RMI reports against a parsed HID
/// report descriptor, mirroring Linux `rmi_probe`
/// (`hid-rmi.c:1276-1335`): the 0x0F set-mode Feature, 0x0C
/// ATTN Input and 0x09 write Output reports must each exist
/// with a vendor-page application, and the derived sizes
/// must satisfy output >= 6 / input >= 3. Returns the
/// derived sizes on success, `Err(TransportError::Protocol)`
/// otherwise. Callers fall back to generic HID routing on
/// error — exactly Linux's `goto start` — and MUST run this
/// BEFORE constructing the session or calling `probe()`:
/// `probe()` sends `set_mode` unconditionally, so no RMI
/// traffic reaches a device that fails this check. Note the
/// 0x0B read-data report is deliberately not validated here:
/// Linux v7.4-rc5 does not check it in `rmi_probe` either.
pub fn validate_rmi_reports(desc: &ReportDescriptor) -> Result<RmiReportSizes, TransportError> {
    if !report_has_vendor_application(desc, RMI_SET_RMI_MODE_REPORT_ID, FieldKind::Feature) {
        return Err(TransportError::Protocol);
    }
    if !report_has_vendor_application(desc, RMI_ATTN_REPORT_ID, FieldKind::Input) {
        return Err(TransportError::Protocol);
    }
    if !report_has_vendor_application(desc, RMI_WRITE_REPORT_ID, FieldKind::Output) {
        return Err(TransportError::Protocol);
    }
    let sizes = RmiReportSizes {
        input_report_size: report_len_bytes(desc, RMI_ATTN_REPORT_ID, FieldKind::Input),
        output_report_size: report_len_bytes(desc, RMI_WRITE_REPORT_ID, FieldKind::Output),
    };
    if sizes.output_report_size < RMI_MIN_OUTPUT_REPORT_SIZE
        || sizes.input_report_size < RMI_MIN_INPUT_REPORT_SIZE
    {
        return Err(TransportError::Protocol);
    }
    Ok(sizes)
}

/// Classify a HID device as an RMI4 touchpad for the bind layers.
///
/// The group decides binding, exactly as Linux's `rmi_id[]`
/// does on this transport: only the group-RMI catch-all row can
/// match an i2c-HID device (the four explicit rows are
/// `HID_USB_DEVICE`, bus-gated to USB), so a device whose
/// descriptor does not scan to [`narf_hid::HidGroup::Rmi`]
/// returns `None` here — a Synaptics Win8 PTP touchpad scans
/// to `MultitouchWin8` and rides the generic PTP path instead,
/// even though its ACPI `_HID` carries the `SYNA` prefix.
///
/// Table-only (issue #2813): once the group says RMI, a table
/// hit returns that row's quirks. The old Synaptics-VID /
/// `SYNA` ACPI-prefix fallback is gone — Linux keys the catch-all
/// on the HID group (`HID_GROUP_RMI`, `hid-rmi.c:1447`), not on
/// the vendor or the ACPI `_HID`, so an unlisted Synaptics VID
/// is claimed only when its report descriptor carries the group
/// signals (see [`classify_group`]). Returns `None` for anything
/// else, so a non-matching device is rejected by the bind layer
/// instead of being claimed as RMI4.
///
/// `acpi_hid` is accepted for shape parity with
/// [`crate::hid_elan::classify_device`] /
/// [`crate::hid_goodix::classify_device`] and deliberately
/// ignored: an ACPI prefix does not identify an RMI device.
///
/// The caller must still run `validate_rmi_reports` before
/// constructing the session (issue #2791): classification is
/// the group signal, validation is the report gate, and only
/// both together admit the device (mirroring Linux's
/// scan-then-probe split).
pub fn classify_device(
    _acpi_hid: &str,
    vendor: u16,
    product: u16,
    group: narf_hid::HidGroup,
) -> Option<DeviceQuirks> {
    if group != narf_hid::HidGroup::Rmi {
        return None;
    }
    match_device(vendor, product).map(|m| m.quirks)
}

/// Classify a HID device as RMI4 from its report descriptor —
/// the `HID_GROUP_RMI` catch-all (Linux `hid-rmi.c:1447`,
/// `hid-core.c:hid_scan_report`). A Synaptics VID whose
/// descriptor carries a Generic Desktop Pointer collection and
/// a vendor-page (`>= 0xFF00`) collection binds as RMI with no
/// quirks (the Linux catch-all row carries no `driver_data`),
/// unless a non-constant Digitizer Contact ID input assigns it
/// to `HID_GROUP_MULTITOUCH` — the PTP binder owns such a
/// device, so this returns `None` for it. Returns `None` for
/// anything else; the caller then falls through to the generic
/// binders. Table-matched devices never reach this path —
/// [`classify_device`] claims them first.
///
/// Mirrors `drivers/usb/src/hid/rmi_elan.rs::classify_group`
/// (issue #1718), including its documented fidelity notes:
/// Linux keys the vendor signal on the *global* Usage Page in
/// force at Collection-open, while NARF keys it on each
/// collection usage's own page — the two agree whenever usages
/// use the short form, which covers every shipping RMI
/// descriptor. Linux also assigns `HID_GROUP_SENSOR_HUB` when
/// a Sensor-page (0x20) collection opens, which would equally
/// block the RMI assignment; that case is not mirrored here
/// (no Synaptics touchpad descriptor carries a sensor
/// collection) — such a device fails the vendor PDT probe and
/// falls back to generic HID, never dropped.
pub fn classify_group(
    vendor: u16,
    desc: &narf_hid::descriptor::ReportDescriptor,
) -> Option<DeviceQuirks> {
    use narf_hid::descriptor::{FieldFlags, FieldKind};
    use narf_hid::usage::{digitizer, generic_desktop};
    if vendor != USB_VENDOR_ID_SYNAPTICS {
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
        Some(DeviceQuirks::empty())
    } else {
        None
    }
}

// ── HID Report IDs ─────────────────────────────────────────────────
//
// Direct from `hid-rmi.c:42-52`.

pub const RMI_MOUSE_REPORT_ID: u8 = 0x01;
pub const RMI_WRITE_REPORT_ID: u8 = 0x09;
pub const RMI_READ_ADDR_REPORT_ID: u8 = 0x0A;
pub const RMI_READ_DATA_REPORT_ID: u8 = 0x0B;
pub const RMI_ATTN_REPORT_ID: u8 = 0x0C;
pub const RMI_SET_RMI_MODE_REPORT_ID: u8 = 0x0F;

// ── Set_RMI_Mode values ────────────────────────────────────────────

/// `RMI_MODE_OFF` — disable RMI mode, revert to mouse-emulation.
pub const RMI_MODE_OFF: u8 = 0x00;
/// `RMI_MODE_ATTN_REPORTS` — wake up RMI mode + emit ATTN reports
/// for touch frames (Linux `RMI_MODE_ATTN_REPORTS` value 1).
pub const RMI_MODE_ATTN_REPORTS: u8 = 0x01;
/// `RMI_MODE_NO_PACKED_ATTN_REPORTS` — same as ATTN reports but
/// don't pack PDT data into the ATTN report (Linux value 2).
pub const RMI_MODE_NO_PACKED_ATTN_REPORTS: u8 = 0x02;

/// Encode the 2-byte Set_RMI_Mode Feature report (Linux
/// `rmi_set_mode()` in `hid-rmi.c:263-300`).
///
/// Returns the body the transport will hand to
/// `HID_REQ_SET_REPORT(HID_FEATURE_REPORT)`. The leading byte is
/// the report ID; transports that put the ID in `wValue` strip it.
pub fn encode_set_rmi_mode(mode: u8) -> [u8; 2] {
    [RMI_SET_RMI_MODE_REPORT_ID, mode]
}

// ── RMI4 read / write transport encoding ───────────────────────────
//
// Output reports carry the address + length for register R/W. The
// device echoes data back via the input-report path
// (RMI_READ_DATA_REPORT_ID).

/// Encode the output report for `RMI_WRITE_REPORT_ID` — direct
/// register write. Mirrors `rmi_hid_write_block()` (`hid-rmi.c:508`).
///
/// `addr` is the full 16-bit RMI4 register address. `data` is the
/// write payload; the device's output-report size includes the
/// 4-byte header + payload + padding to report length.
///
/// Buffer layout:
///
/// ```text
///   [0] RMI_WRITE_REPORT_ID
///   [1] data.len() as u8 (the device's write count field)
///   [2] addr_lo
///   [3] addr_hi
///   [4..4+data.len()] payload
///   [..output_report_size] zero-padded by the transport
/// ```
/// Returns `Err(TransportError::Protocol)` when the payload
/// cannot fit the output report (`data.len() + 4 >
/// output_report_size`) — Linux returns `-EINVAL` there
/// (`hid-rmi.c:535`); the pre-#2792 encoder silently truncated
/// the payload and reported success.
pub fn encode_write_block(
    addr: u16,
    data: &[u8],
    output_report_size: usize,
) -> Result<Vec<u8>, TransportError> {
    if output_report_size < 4 || data.len() + 4 > output_report_size {
        return Err(TransportError::Protocol);
    }
    let mut buf = alloc::vec![0u8; output_report_size];
    buf[0] = RMI_WRITE_REPORT_ID;
    buf[1] = data.len() as u8;
    buf[2] = (addr & 0xFF) as u8;
    buf[3] = (addr >> 8) as u8;
    buf[4..4 + data.len()].copy_from_slice(data);
    Ok(buf)
}

/// Encode the output report for `RMI_READ_ADDR_REPORT_ID` —
/// read request. Mirrors `rmi_hid_read_block()` (`hid-rmi.c:345`).
///
/// Buffer layout:
///
/// ```text
///   [0] RMI_READ_ADDR_REPORT_ID
///   [1] 0  (legacy 1-byte length count; modern silicon ignores)
///   [2] addr_lo
///   [3] addr_hi
///   [4] len_lo
///   [5] len_hi
///   [..output_report_size] zero-padded by the transport
/// ```
///
/// Returns `Err(TransportError::Protocol)` when the report is
/// smaller than the 6-byte request (issue #2791); the old code
/// sent an all-zero buffer of the undersized length instead.
pub fn encode_read_addr(
    addr: u16,
    len: u16,
    output_report_size: usize,
) -> Result<Vec<u8>, TransportError> {
    if output_report_size < 6 {
        return Err(TransportError::Protocol);
    }
    let mut buf = alloc::vec![0u8; output_report_size];
    buf[0] = RMI_READ_ADDR_REPORT_ID;
    buf[1] = 0;
    buf[2] = (addr & 0xFF) as u8;
    buf[3] = (addr >> 8) as u8;
    buf[4] = (len & 0xFF) as u8;
    buf[5] = (len >> 8) as u8;
    Ok(buf)
}

/// Encode the output report for `rmi_set_page()` (`hid-rmi.c:223`)
/// — page switch is a 4-byte write to register `0xFF`.
///
/// ```text
///   [0] RMI_WRITE_REPORT_ID
///   [1] 1                ← write count
///   [2] 0xFF             ← RMI4 page-select register (low byte)
///   [3] 0                ← upper byte of that register
///   [4] page             ← page number
///   [..output_report_size] zero-padded
/// ```
///
/// Returns `Err(TransportError::Protocol)` when the report is
/// smaller than the 5-byte request (issue #2791); the old code
/// sent an all-zero buffer of the undersized length instead.
pub fn encode_set_page(page: u8, output_report_size: usize) -> Result<Vec<u8>, TransportError> {
    if output_report_size < 5 {
        return Err(TransportError::Protocol);
    }
    let mut buf = alloc::vec![0u8; output_report_size];
    buf[0] = RMI_WRITE_REPORT_ID;
    buf[1] = 1;
    buf[2] = 0xFF;
    buf[3] = 0;
    buf[4] = page;
    Ok(buf)
}

/// Extract the page byte from an RMI4 16-bit register address.
pub const fn rmi_page(addr: u16) -> u8 {
    (addr >> 8) as u8
}

// ── Shared read state machine (issue #2792) ────────────────────────
//
// Linux `rmi_hid_read_block()` (`hid-rmi.c:188`) is one state
// machine: hold `page_mutex` + `RMI_READ_REQUEST_PENDING` across
// set-page + request + wait, re-send the read-address report on
// each of 5 retries, treat a zero-length reply as `-EIO`, and
// sanity-drop reports shorter than 2 bytes. The pre-#2792 NARF
// code had two divergent copies of the drain loop (sync
// `HidRmiTransport` returned `Short` on `n < 2`, the async
// `HidRmiSession` yielded and continued) and neither re-sent the
// request. Both transports now run the loop below through the
// shared `consume_read_chunk` step function.

/// Linux `rmi_hid_read_block` retry bound (`hid-rmi.c:188`,
/// `retries = 5`): an attempt that times out or gets a
/// zero-length reply re-sends the read-address report, up to this
/// many attempts, before the transport gives up.
pub const RMI_READ_RETRIES: usize = 5;

/// Per-attempt poll bound for the read drain: an attempt that
/// sees this many input reports without completing the read
/// (empty polls, ATTN reports interleaved mid-read, sentinel
/// reports) ends the attempt so the next retry re-sends the
/// request instead of spinning. Preserves the pre-#2792 16-poll
/// bound, now per attempt rather than per read.
pub const RMI_READ_POLLS_PER_ATTEMPT: usize = 16;

/// Linux `rmi_check_sanity` (`hid-rmi.c:379`): strip trailing
/// `0xFF` bytes (Dell XPS 13 9333 bus quirk — the bus sometimes
/// fills a report with the sentinel value) and report the valid
/// length. A report that sanitizes below 2 bytes is dropped by
/// the caller, exactly as Linux `rmi_raw_event` drops
/// `size < 2`.
pub fn sanitize_report_len(data: &[u8]) -> usize {
    let mut valid = data.len();
    while valid > 0 && data[valid - 1] == 0xFF {
        valid -= 1;
    }
    valid
}

/// Outcome of feeding one polled input report to an in-flight
/// RMI register read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReadChunk {
    /// Sentinel-filled or too short to carry a header: dropped
    /// (`rmi_raw_event`, `hid-rmi.c:379`) — keep waiting within this
    /// attempt.
    Ignored,
    /// Not read data but a report of its own (ATTN, mouse, buttons):
    /// keep it for the pump and keep waiting. Linux never sees these
    /// in the read path: `rmi_raw_event` and the HID core route them
    /// as they come (`hid-rmi.c:395`).
    Other,
    /// Read-data chunk consumed; the value is the total bytes
    /// now in `dst`.
    Advanced(usize),
}

/// Feed one polled input report to an in-flight read — the
/// single read step the transports share.
///
/// `report` is the raw polled bytes. Returns `Advanced(total)`
/// with the new fill level, `Ignored` for reports that are not
/// this read's data, or `Err(TransportError::Protocol)` for a
/// zero-length read-data reply — Linux `-EIO` (`hid-rmi.c:188`:
/// "A zero length reply advances neither bytes_read nor
/// bytes_needed ... would spin here indefinitely").
pub fn consume_read_chunk(
    report: &[u8],
    dst: &mut [u8],
    written: usize,
) -> Result<ReadChunk, TransportError> {
    let n = sanitize_report_len(report);
    if n < 2 {
        return Ok(ReadChunk::Ignored);
    }
    let report = &report[..n];
    if report[0] != RMI_READ_DATA_REPORT_ID {
        return Ok(ReadChunk::Other);
    }
    let chunk_len = report[1] as usize;
    if chunk_len == 0 {
        return Err(TransportError::Protocol);
    }
    let body_end = (2 + chunk_len).min(n);
    let body = &report[2..body_end];
    let want = dst.len() - written;
    let take = body.len().min(want);
    dst[written..written + take].copy_from_slice(&body[..take]);
    Ok(ReadChunk::Advanced(written + take))
}

/// How many reports that came in during register reads a transport keeps
/// for the pump.
pub const RMI_ASIDE_MAX: usize = 16;

/// Keep `report` for the pump. Past [`RMI_ASIDE_MAX`] the oldest goes: the
/// newest say which buttons and fingers are down now.
fn keep_aside(aside: &mut VecDeque<Vec<u8>>, report: &[u8]) {
    if aside.len() >= RMI_ASIDE_MAX {
        aside.pop_front();
    }
    aside.push_back(report.to_vec());
}

// ── HidIo callback the USB-HID layer wires up ──────────────────────
//
// The driver doesn't know how to talk to USB. The USB-HID transport
// implements this trait when it binds to a Synaptics device, and
// the driver consumes / drives it.

/// Synchronous HID transport surface every concrete RMI4 driver
/// instance needs. Backed by either USB HID interrupt-OUT or the
/// I2C-HID interrupt-out channel.
pub trait HidIo {
    /// Send a fully-built output report.
    fn output_report(&mut self, report: &[u8]) -> Result<(), TransportError>;
    /// Send a Feature report via `HID_REQ_SET_REPORT(HID_FEATURE_REPORT)`.
    fn set_feature_report(&mut self, report: &[u8]) -> Result<(), TransportError>;
    /// Read pending input report into `dst`, blocking until one
    /// arrives or the bus times out. Used by the driver to wait
    /// for a `RMI_READ_DATA_REPORT_ID` response. Returns the
    /// number of bytes written into `dst`.
    fn poll_input_report(&mut self, dst: &mut [u8]) -> Result<usize, TransportError>;
}

/// Wraps a [`HidIo`] backend with the RMI4-over-HID
/// page-and-transport state. Implements [`Rmi4Transport`] so the
/// PDT walker + F$01 / F$12 decoders in [`crate::rmi4_core`] all
/// work against it unchanged.
#[derive(Debug)]
pub struct HidRmiTransport<H: HidIo> {
    io: H,
    output_report_size: usize,
    /// Last page we wrote — `Some(page)` only after `rmi_set_page`
    /// succeeded. Lazy page-switch elides redundant writes when
    /// the caller reads two adjacent registers in the same page.
    current_page: Option<u8>,
    /// Linux `RMI_READ_REQUEST_PENDING` (`hid-rmi.c:31`): set
    /// while a `read_block` is in flight (set-page + request +
    /// wait) and cleared on every exit, so a stray 0x0B report
    /// can never be mistaken for this read's data. The page lock
    /// itself is Rust's `&mut self`: the single-owner pump
    /// wiring means no second caller can interleave a page
    /// switch or steal a 0x0B while a read is in flight — the
    /// flag is the observable half of that invariant, the
    /// borrow is the enforcing half.
    read_request_pending: bool,
    /// Reports that came in during register reads, for the pump.
    aside: VecDeque<Vec<u8>>,
    quirks: DeviceQuirks,
}

impl<H: HidIo> HidRmiTransport<H> {
    /// Construct a transport. `output_report_size` comes from the
    /// HID descriptor — typically 19 or 24 bytes on Synaptics
    /// touchpads (one byte report-id + 3-byte header + payload).
    pub fn new(io: H, output_report_size: usize, quirks: DeviceQuirks) -> Self {
        Self {
            io,
            output_report_size,
            current_page: None,
            read_request_pending: false,
            aside: VecDeque::new(),
            quirks,
        }
    }

    pub fn quirks(&self) -> DeviceQuirks {
        self.quirks
    }

    /// Whether a `read_block` is currently in flight (Linux
    /// `RMI_READ_REQUEST_PENDING`). Always false outside a read;
    /// a 0x0B report seen while this is false is unsolicited.
    pub fn read_request_pending(&self) -> bool {
        self.read_request_pending
    }

    /// Reclaim the wrapped backend (e.g. for test inspection).
    pub fn into_inner(self) -> H {
        self.io
    }

    /// Drop the cached page-select (mirror of the async
    /// session's `invalidate_page_cache`): a device reset
    /// invalidates the page the host thinks is selected.
    pub fn invalidate_page_cache(&mut self) {
        self.current_page = None;
        self.read_request_pending = false;
    }

    /// Switch into RMI mode by writing the Set_RMI_Mode Feature
    /// report. Idempotent — the device echoes its current mode in
    /// the next ATTN report.
    pub fn set_mode(&mut self, mode: u8) -> Result<(), TransportError> {
        let buf = encode_set_rmi_mode(mode);
        self.io.set_feature_report(&buf)
    }

    /// Switch RMI page; cached so repeated reads in the same page
    /// don't re-issue. Returns `Ok(())` even when the cache hit
    /// short-circuits.
    pub fn set_page(&mut self, page: u8) -> Result<(), TransportError> {
        if self.current_page == Some(page) {
            return Ok(());
        }
        let buf = encode_set_page(page, self.output_report_size)?;
        self.io.output_report(&buf)?;
        self.current_page = Some(page);
        Ok(())
    }
}

impl<H: HidIo> Rmi4Transport for HidRmiTransport<H> {
    fn set_attn_mode(&mut self) -> Result<(), TransportError> {
        // Linux `rmi_reset_attn_mode`: set_mode(RMI_MODE_ATTN_REPORTS)
        // and drop the cached page-select — the mode switch can
        // reset the device's page state (issue #2795).
        self.invalidate_page_cache();
        self.set_mode(RMI_MODE_ATTN_REPORTS)
    }

    fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        let page = rmi_page(addr);
        self.set_page(page)?;
        let req = encode_read_addr(addr, dst.len() as u16, self.output_report_size)?;
        // One shared read state machine (issue #2792, Linux
        // `rmi_hid_read_block`, `hid-rmi.c:188`): up to
        // `RMI_READ_RETRIES` attempts; each attempt re-sends the
        // read-address report, then drains input reports until
        // the read completes or the attempt's poll budget (or the
        // poll deadline) ends it. `read_request_pending` is held
        // across set-page + request + wait and cleared on every
        // exit. A poll `Timeout` ends the attempt (Linux: the
        // `wait_event_timeout` expiry ends the attempt with
        // `-EAGAIN` and the outer loop re-issues); any other poll
        // error is a bus failure and propagates at once.
        self.read_request_pending = true;
        let result = self.read_block_attempts(&req, dst);
        self.read_request_pending = false;
        result
    }

    fn write_block(&mut self, addr: u16, src: &[u8]) -> Result<(), TransportError> {
        // Oversize is rejected before any bus traffic (the
        // encoder returns `Protocol` past `len + 4 >
        // output_report_size`); Linux checks after set-page,
        // but the contract is the rejection, and a doomed write
        // must not spend a page switch.
        let buf = encode_write_block(addr, src, self.output_report_size)?;
        let page = rmi_page(addr);
        self.set_page(page)?;
        self.io.output_report(&buf)
    }

    fn reset_transport(&mut self) {
        // The device flushed its state on reset; the cached
        // page-select is stale (issue #2774 — same invalidation
        // as the SMBus transport's mapping-table clear). A reset
        // also invalidates any read in flight.
        self.current_page = None;
        self.read_request_pending = false;
    }

    fn take_aside(&mut self) -> Option<Vec<u8>> {
        self.aside.pop_front()
    }
}

impl<H: HidIo> HidRmiTransport<H> {
    /// The attempt loop behind `read_block`: re-send the
    /// read-address report per attempt (Linux `retries = 5`)
    /// and drain input reports through the shared
    /// `consume_read_chunk` step until the read completes.
    /// Partial progress is discarded per attempt, exactly as
    /// Linux resets `bytes_read` on each retry.
    fn read_block_attempts(&mut self, req: &[u8], dst: &mut [u8]) -> Result<(), TransportError> {
        let mut last_err = TransportError::Timeout;
        for _attempt in 0..RMI_READ_RETRIES {
            self.io.output_report(req)?;
            let mut buf = [0u8; 64];
            let mut written = 0usize;
            let mut attempt_done = false;
            for _poll in 0..RMI_READ_POLLS_PER_ATTEMPT {
                match self.io.poll_input_report(&mut buf) {
                    Ok(n) => match consume_read_chunk(&buf[..n], dst, written) {
                        Ok(ReadChunk::Advanced(total)) => {
                            written = total;
                            if written >= dst.len() {
                                return Ok(());
                            }
                        }
                        Ok(ReadChunk::Ignored) => {}
                        Ok(ReadChunk::Other) => keep_aside(&mut self.aside, &buf[..n]),
                        Err(e) => {
                            last_err = e;
                            attempt_done = true;
                            break;
                        }
                    },
                    Err(TransportError::Timeout) => {
                        last_err = TransportError::Timeout;
                        attempt_done = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !attempt_done {
                // Poll budget spent without completing: the
                // device never answered this attempt; the next
                // retry re-sends the request.
                last_err = TransportError::Timeout;
            }
        }
        Err(last_err)
    }
}

// ── ATTN report intake ─────────────────────────────────────────────
//
// When the device is in `RMI_MODE_ATTN_REPORTS`, touch frames come
// in as a `RMI_ATTN_REPORT_ID` input report. The first byte after
// the report id is an interrupt-source bitmap (which F$ generated
// the ATTN), the rest is per-function packed data.

/// One decoded ATTN report header. Linux equivalent: the bytes
/// `data[1]` (intr) and `&data[2..]` (packed data) pulled out of
/// `rmi_input_event()` (`hid-rmi.c:627-660`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AttnReport<'a> {
    pub interrupt_sources: u8,
    pub data: &'a [u8],
}

impl<'a> AttnReport<'a> {
    /// Decode a raw HID input report. `buf` is the full report
    /// (including the leading byte). Returns `None` if the report
    /// isn't an ATTN report or is too short to carry a header.
    pub fn decode(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 2 || buf[0] != RMI_ATTN_REPORT_ID {
            return None;
        }
        Some(Self {
            interrupt_sources: buf[1],
            data: &buf[2..],
        })
    }
}

// ── Clickpad detection ─────────────────────────────────────────────
//
// On clickpads, the mechanical click is a single GPIO into F$30
// (bit 0 = press), but the device fires only one button event. The
// kernel needs to surface BTN_LEFT exclusively, suppressing the
// left/right area split that the F$11 / F$12 X-position normally
// uses to fake button zones. Linux turns this on via
// `INPUT_PROP_BUTTONPAD` in `rmi_2d_sensor.c` (and indirectly when
// `rmi_hid_pdata.gpio_data.disable = true` is set on the
// `HAS_PHYS_BUTTONS` quirk in `hid-rmi.c:1374-1376`).

/// Classify a device as a clickpad based on F$30 query + quirks.
/// Returns `true` when the silicon reports a single mechanical
/// mouse button and the driver hasn't flagged phys-buttons.
pub fn is_clickpad(has_phys_buttons_quirk: bool, mech_mouse_btns: u8) -> bool {
    !has_phys_buttons_quirk && mech_mouse_btns <= 1
}

// The F$30 bitmap is routed through the probe's key map
// (`rmi4_core::F30ButtonMap::buttons`) on every transport —
// there is no bit-0 clickpad collapse (tracker #3723).

// ── Physical buttons through the HID layer (issue #2781) ─────────────
//
// Linux, `drivers/hid/hid-rmi.c` (master `d06ce6f1`):
//   * `rmi_probe` (`:760-761`) sets `rmi_hid_pdata.gpio_data.disable
//     = true` for a `RMI_DEVICE_HAS_PHYS_BUTTONS` device, so
//     `rmi_f30_probe` (`rmi_f30.c:374`) returns before mapping any
//     GPIO and `rmi_f30_config` (`:171`) never enables the F$30
//     interrupt source — F$30 reports nothing.
//   * `rmi_input_mapping` (`:560`) lets the Button-page usages of
//     the HID collections through to hid-input (every other usage
//     of an RMI device is ignored), and `rmi_event` (`:419`)
//     returns 0 for a Button usage in a Generic Desktop Mouse /
//     Pointer application, so hid-input reports it on the same
//     input device the RMI sensor reports into: Button 1 →
//     BTN_LEFT, 2 → BTN_RIGHT, 3 → BTN_MIDDLE
//     (`hidinput_configure_usage`, `BTN_MOUSE + n`).
//   * The same `rmi_event` drops an X / Y usage whose value is 0
//     and schedules `reset_work` (re-enter ATTN mode) for any other
//     usage of that application — a non-zero X / Y means the device
//     fell back to mouse emulation.
//
// [`PhysButtonMap`] is the descriptor-derived half of that: it
// finds the Mouse / Pointer application input fields, decodes the
// buttons out of a report, and says whether Linux would have
// scheduled the ATTN-mode reset for it. Buttons past the third
// (BTN_SIDE, BTN_EXTRA, …) are not decoded: the shared touchpad
// pumps carry left / right / middle only.

/// One pressed / declared state per pointer button, in
/// (left, right, middle) order — the tuple the shared pumps emit.
pub type PointerButtonState = (bool, bool, bool);

/// The HID-layer physical buttons of a `HAS_PHYS_BUTTONS` RMI
/// device: the Generic Desktop Mouse / Pointer application input
/// fields of the one report that carries Button-page usages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysButtonMap {
    report_id: u8,
    /// Body length (bytes, report-id prefix excluded) the
    /// descriptor declares for the report. A shorter wire report
    /// is zero-padded the way Linux `hid_report_raw_event` does.
    body_len: usize,
    /// Non-constant input fields of the report whose
    /// application is Generic Desktop Mouse or Pointer.
    fields: Vec<narf_hid::descriptor::Field>,
    /// Which of (left, right, middle) the descriptor declares.
    declared: PointerButtonState,
}

/// One decoded physical-button report.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PhysButtonReport {
    /// (left, right, middle) pressed state.
    pub buttons: PointerButtonState,
    /// True when Linux `rmi_event` would have scheduled its ATTN
    /// mode reset for this report: some usage of the application
    /// other than a Button or a zero X / Y was reported.
    pub needs_reset: bool,
}

/// Usage of element `index` of a variable field: the
/// `Usage Minimum` range when the field declares one (clamped at
/// `Usage Maximum`), else the explicit usage list, whose last
/// entry repeats for the remaining elements (Linux
/// `hid_add_field`, `hid-core.c`).
fn phys_field_usage(field: &narf_hid::descriptor::Field, index: usize) -> Option<(u16, u16)> {
    if let Some((page, min)) = field.usage_min {
        let max = field.usage_max.map(|(_, m)| m).unwrap_or(u16::MAX);
        // Clamped at `max` (a `u16`), so the cast cannot truncate.
        let id = (min as usize).saturating_add(index).min(max as usize) as u16;
        return Some((page, id));
    }
    let last = field.usages.len().checked_sub(1)?;
    field.usages.get(index.min(last)).copied()
}

/// Button-page usage → (left, right, middle) index, `None` for
/// any other usage (Linux `BTN_MOUSE + (usage - 1)`).
fn phys_button_index(usage: (u16, u16)) -> Option<usize> {
    use narf_hid::usage::button;
    if usage.0 != button::PAGE {
        return None;
    }
    match usage.1 {
        button::PRIMARY => Some(0),
        button::SECONDARY => Some(1),
        button::TERTIARY => Some(2),
        _ => None,
    }
}

fn set_button(state: &mut PointerButtonState, index: usize) {
    match index {
        0 => state.0 = true,
        1 => state.1 = true,
        2 => state.2 = true,
        _ => {}
    }
}

impl PhysButtonMap {
    /// Build the map from the device's parsed report descriptor.
    /// Returns `None` when no Generic Desktop Mouse / Pointer
    /// application declares a Button-page input — the device
    /// then has no HID-layer buttons to report — or when the
    /// descriptor uses no report ids: every RMI report (0x0C
    /// ATTN, 0x0B read data, …) is id-prefixed, so an id-less
    /// descriptor is not an RMI device, and without an id the
    /// button report could not be told apart from ATTN.
    pub fn from_descriptor(desc: &ReportDescriptor) -> Option<Self> {
        use narf_hid::descriptor::FieldFlags;
        use narf_hid::usage::{button, generic_desktop};
        if !desc.has_report_ids {
            return None;
        }
        let is_pointer_app = |f: &narf_hid::descriptor::Field| {
            matches!(
                f.collection_path.first(),
                Some(&(generic_desktop::PAGE, generic_desktop::MOUSE))
                    | Some(&(generic_desktop::PAGE, generic_desktop::POINTER))
            )
        };
        let is_data_input = |f: &narf_hid::descriptor::Field| {
            f.kind == FieldKind::Input && !f.flags.contains(FieldFlags::CONSTANT)
        };
        let has_button_usage = |f: &narf_hid::descriptor::Field| {
            f.usages.iter().any(|u| u.0 == button::PAGE)
                || f.usage_min.is_some_and(|u| u.0 == button::PAGE)
        };
        let report_id = desc
            .fields
            .iter()
            .find(|&f| is_data_input(f) && is_pointer_app(f) && has_button_usage(f))?
            .report_id;
        let fields: Vec<narf_hid::descriptor::Field> = desc
            .fields
            .iter()
            .filter(|&f| f.report_id == report_id && is_data_input(f) && is_pointer_app(f))
            .cloned()
            .collect();
        let mut declared = (false, false, false);
        for f in &fields {
            if f.flags.contains(FieldFlags::VARIABLE) {
                for i in 0..f.report_count as usize {
                    if let Some(idx) = phys_field_usage(f, i).and_then(phys_button_index) {
                        set_button(&mut declared, idx);
                    }
                }
            } else {
                // Array field: every usage it can report.
                for u in &f.usages {
                    if let Some(idx) = phys_button_index(*u) {
                        set_button(&mut declared, idx);
                    }
                }
                if let (Some((page, lo)), Some((_, hi))) = (f.usage_min, f.usage_max) {
                    for id in lo..=hi.min(button::TERTIARY) {
                        if let Some(idx) = phys_button_index((page, id)) {
                            set_button(&mut declared, idx);
                        }
                    }
                }
            }
        }
        let body_len = desc
            .report_body_bits(report_id, FieldKind::Input)
            .div_ceil(8) as usize;
        Some(Self {
            report_id,
            body_len,
            fields,
            declared,
        })
    }

    /// The map for a device with quirks `quirks`: `Some` only for
    /// a `HAS_PHYS_BUTTONS` device whose descriptor declares
    /// pointer buttons. Every other RMI device takes its buttons
    /// from F$30.
    pub fn for_quirks(quirks: DeviceQuirks, desc: &ReportDescriptor) -> Option<Self> {
        if !quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS) {
            return None;
        }
        Self::from_descriptor(desc)
    }

    /// Report id of the button report.
    pub fn report_id(&self) -> u8 {
        self.report_id
    }

    /// Which of (left, right, middle) the descriptor declares —
    /// the keys the evdev node advertises for this device.
    pub fn declared_buttons(&self) -> PointerButtonState {
        self.declared
    }

    /// Decode one raw input report. `None` when the report is not
    /// this map's button report (other report id) or a field
    /// cannot be extracted.
    pub fn decode(&self, report: &[u8]) -> Option<PhysButtonReport> {
        use narf_hid::descriptor::FieldFlags;
        use narf_hid::usage::generic_desktop;
        if report.first() != Some(&self.report_id) {
            return None;
        }
        let body = &report[1..];
        // Linux `hid_report_raw_event` zero-pads a short report.
        let mut padded: Vec<u8> = Vec::new();
        let body = if body.len() < self.body_len {
            padded.resize(self.body_len, 0);
            padded[..body.len()].copy_from_slice(body);
            &padded[..]
        } else {
            body
        };
        let mut out = PhysButtonReport::default();
        for f in &self.fields {
            if f.flags.contains(FieldFlags::VARIABLE) {
                let values = narf_hid::report::extract(f, body).ok()?;
                for (i, v) in values.iter().enumerate() {
                    let Some(usage) = phys_field_usage(f, i) else {
                        continue;
                    };
                    if usage.0 == narf_hid::usage::button::PAGE {
                        if *v != 0 {
                            if let Some(idx) = phys_button_index(usage) {
                                set_button(&mut out.buttons, idx);
                            }
                        }
                        continue;
                    }
                    let is_xy = usage == (generic_desktop::PAGE, generic_desktop::X)
                        || usage == (generic_desktop::PAGE, generic_desktop::Y);
                    if !is_xy || *v != 0 {
                        out.needs_reset = true;
                    }
                }
            } else {
                for usage in narf_hid::report::array_active_usages(f, body).ok()? {
                    if usage.0 == narf_hid::usage::button::PAGE {
                        if let Some(idx) = phys_button_index(usage) {
                            set_button(&mut out.buttons, idx);
                        }
                    } else {
                        out.needs_reset = true;
                    }
                }
            }
        }
        Some(out)
    }
}

// ── Async RMI4-over-HID session (I2C-HID bind path) ────────────────
//
// The synchronous [`HidRmiTransport`] covers transports whose
// `HidIo` is sync (a future USB-HID backend). I2C-HID is async,
// so this session re-drives the same pure encoders
// (`encode_set_rmi_mode`, `encode_set_page`, `encode_read_addr`,
// `encode_write_block`) against the async [`I2cHidDriver`]
// instead of duplicating the wire format. The bind pump owns the
// session: it validates the report descriptor
// (`validate_rmi_reports`), probes once (mode-set + PDT walk +
// F$01 query), then routes ATTN reports through the F$11 /
// F$12 decoders.
//
// Read-drain note: while waiting for a `RMI_READ_DATA_REPORT`
// the session polls the input register. A report of another kind
// that arrives meanwhile (ATTN, mouse, buttons) is kept, up to
// `RMI_ASIDE_MAX` of them, and the pump takes it with
// `take_aside` before it reads the next one: a button-up is sent
// only once.

/// Map an [`I2cHidError`] onto the transport error the RMI4 core
/// reports. Bus timeouts stay timeouts; short / undersized
/// reports stay `Short`; everything else is a protocol error,
/// and an uninitialised driver is `NotReady`.
fn map_hid_error(e: I2cHidError) -> TransportError {
    use narf_drivers_i2c::I2cError;
    match e {
        I2cHidError::Bus(I2cError::Timeout) => TransportError::Timeout,
        I2cHidError::Bus(_) => TransportError::Protocol,
        I2cHidError::ShortReport | I2cHidError::BufferTooSmall => TransportError::Short,
        I2cHidError::NotInitialised => TransportError::NotReady,
        // An unstarted or dead transport is not ready for RMI
        // traffic either (issue #2814).
        I2cHidError::NotStarted | I2cHidError::DeviceDead => TransportError::NotReady,
        I2cHidError::BadDescriptor
        | I2cHidError::BadPowerState
        | I2cHidError::InvalidRequest
        | I2cHidError::NoOutputRegister => TransportError::Protocol,
    }
}

/// Async RMI4-over-HID session bound to one [`I2cHidDriver`].
/// Holds only a shared reference — the bind pump keeps calling
/// `driver.read_input_report` directly for its report loop, which
/// is fine because every driver method takes `&self`.
#[derive(Debug)]
pub struct HidRmiSession<'d> {
    driver: &'d I2cHidDriver,
    /// Validated output-report size (from `RmiReportSizes`,
    /// i.e. the 0x09 write report's descriptor length).
    output_report_size: usize,
    /// Validated input-report size (from `RmiReportSizes`,
    /// i.e. the 0x0C ATTN report's descriptor length). Floors
    /// the read-data buffer; Linux sizes its read buffer from
    /// the same report (`rmi_probe`, `hid-rmi.c:1298`).
    input_report_size: usize,
    /// Last page we wrote — `Some(page)` only after `set_page`
    /// succeeded. Mirrors the [`HidRmiTransport`] cache.
    current_page: Option<u8>,
    /// Linux `RMI_READ_REQUEST_PENDING` (`hid-rmi.c:31`) — see
    /// [`HidRmiTransport::read_request_pending`].
    read_request_pending: bool,
    /// Reports that came in during register reads, for the pump.
    aside: VecDeque<Vec<u8>>,
    quirks: DeviceQuirks,
}

impl<'d> HidRmiSession<'d> {
    /// Construct a session. `sizes` MUST come from
    /// `validate_rmi_reports` on the device's parsed HID
    /// report descriptor (issue #2791): the caller validates
    /// the 0x0F/0x0C/0x09 reports and their sizes BEFORE
    /// constructing the session, so `probe()`'s `set_mode`
    /// never reaches an unvalidated device. There is no
    /// fallback size here anymore — the old silent `0 → 19`
    /// for a zero `wMaxOutputLength` let an undersized
    /// descriptor drive with a guessed report length.
    pub fn new(driver: &'d I2cHidDriver, sizes: RmiReportSizes, quirks: DeviceQuirks) -> Self {
        Self {
            driver,
            output_report_size: sizes.output_report_size,
            input_report_size: sizes.input_report_size,
            current_page: None,
            read_request_pending: false,
            aside: VecDeque::new(),
            quirks,
        }
    }

    pub fn quirks(&self) -> DeviceQuirks {
        self.quirks
    }

    /// Whether a `read_block` is currently in flight (Linux
    /// `RMI_READ_REQUEST_PENDING`). Always false outside a read;
    /// a 0x0B report seen while this is false is unsolicited.
    pub fn read_request_pending(&self) -> bool {
        self.read_request_pending
    }

    /// Send one fully-built output report, branching on the
    /// `OUTPUT_SET_REPORT` quirk exactly like Linux
    /// `rmi_write_report` (`hid-rmi.c:165`): SET_REPORT iff the
    /// quirk is set, else a plain output report to the output
    /// register. The pre-#2792 session always used SET_REPORT
    /// (`I2cHidDriver::set_output_report` hardcodes
    /// `do_set=true`), so non-quirk devices got SET_REPORT
    /// where Linux uses the output register.
    async fn send_output_report(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        use narf_input::hid_device::ReportType;
        let do_set = self.quirks.contains(DeviceQuirks::OUTPUT_SET_REPORT);
        self.driver
            .output_raw_report(ReportType::Output, buf, do_set)
            .await
            .map(|_| ())
            .map_err(map_hid_error)
    }

    /// The validated report sizes this session was built
    /// with (descriptor-derived, not `wMax*Length`).
    pub fn report_sizes(&self) -> RmiReportSizes {
        RmiReportSizes {
            input_report_size: self.input_report_size,
            output_report_size: self.output_report_size,
        }
    }

    /// Switch into RMI mode by writing the Set_RMI_Mode Feature
    /// report (Linux `rmi_set_mode()`, `hid-rmi.c:263-300`).
    pub async fn set_mode(&mut self, mode: u8) -> Result<(), TransportError> {
        self.driver
            .set_feature_report(RMI_SET_RMI_MODE_REPORT_ID, &[mode])
            .await
            .map_err(map_hid_error)
    }

    /// Switch RMI page; cached so repeated reads in the same page
    /// don't re-issue (Linux `rmi_set_page()`, `hid-rmi.c:223-260`).
    pub async fn set_page(&mut self, page: u8) -> Result<(), TransportError> {
        if self.current_page == Some(page) {
            return Ok(());
        }
        let buf = encode_set_page(page, self.output_report_size)?;
        self.send_output_report(&buf).await?;
        self.current_page = Some(page);
        Ok(())
    }

    /// Drop the cached page-select (issue #2774): a device reset
    /// invalidates the page the host thinks is selected, so the
    /// next register access must re-issue the page write instead
    /// of trusting the cache. The async-session mirror of
    /// `Rmi4Transport::reset_transport`. A reset also
    /// invalidates any read in flight.
    pub fn invalidate_page_cache(&mut self) {
        self.current_page = None;
        self.read_request_pending = false;
    }

    /// Read `dst.len()` bytes from RMI4 register `addr`.
    /// Mirrors `rmi_hid_read_block()` (`hid-rmi.c:345-505`): the
    /// output report carries the address+length request; the
    /// device echoes data back via `RMI_READ_DATA_REPORT` input
    /// reports, chunked at the input-report size (body starts at
    /// byte 2 of each report: byte 0 = report id, byte 1 = chunk
    /// length).
    ///
    /// Same state machine as the sync transport (issue #2792):
    /// up to `RMI_READ_RETRIES` attempts, each re-sending the
    /// read-address report; `read_request_pending` is held
    /// across set-page + request + wait and cleared on every
    /// exit. A bus timeout ends the attempt; any other bus
    /// error propagates at once.
    pub async fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        let page = rmi_page(addr);
        self.set_page(page).await?;
        let req = encode_read_addr(addr, dst.len() as u16, self.output_report_size)?;
        self.read_request_pending = true;
        let result = self.read_block_attempts(&req, dst).await;
        self.read_request_pending = false;
        result
    }

    /// The oldest report that came in during a register read. The pump
    /// takes these before it reads the next one.
    pub fn take_aside(&mut self) -> Option<Vec<u8>> {
        self.aside.pop_front()
    }

    /// The attempt loop behind `read_block` — the async mirror
    /// of `HidRmiTransport::read_block_attempts`, polling the
    /// input register instead of the sync `HidIo` backend. An
    /// empty poll (`Ok(0)`) is an ignored poll, exactly as a
    /// short report is: the session yields and keeps waiting
    /// within the attempt.
    async fn read_block_attempts(
        &mut self,
        req: &[u8],
        dst: &mut [u8],
    ) -> Result<(), TransportError> {
        // Floor the buffer at the validated ATTN-report size
        // (Linux sizes its read buffer from that report) while
        // never shrinking below the transport's declared
        // `wMaxInputLength`, which bounds every input report
        // including the 0x0B read-data replies consumed here.
        let max_input = self
            .driver
            .max_input_length()
            .max(self.input_report_size)
            .max(2);
        let mut buf = alloc::vec![0u8; max_input];
        let mut last_err = TransportError::Timeout;
        for _attempt in 0..RMI_READ_RETRIES {
            self.send_output_report(req).await?;
            let mut written = 0usize;
            let mut attempt_done = false;
            for _poll in 0..RMI_READ_POLLS_PER_ATTEMPT {
                let n = match self.driver.read_input_report(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        let mapped = map_hid_error(e);
                        if mapped == TransportError::Timeout {
                            last_err = TransportError::Timeout;
                            attempt_done = true;
                            break;
                        }
                        return Err(mapped);
                    }
                };
                match consume_read_chunk(&buf[..n], dst, written) {
                    Ok(ReadChunk::Advanced(total)) => {
                        written = total;
                        if written >= dst.len() {
                            return Ok(());
                        }
                    }
                    Ok(ReadChunk::Ignored) => {
                        narf_scheduler::yield_now().await;
                    }
                    Ok(ReadChunk::Other) => {
                        keep_aside(&mut self.aside, &buf[..n]);
                        narf_scheduler::yield_now().await;
                    }
                    Err(e) => {
                        last_err = e;
                        attempt_done = true;
                        break;
                    }
                }
            }
            if !attempt_done {
                // Poll budget spent without completing: the
                // device never answered this attempt; the next
                // retry re-sends the request.
                last_err = TransportError::Timeout;
            }
        }
        Err(last_err)
    }

    /// Write `src` bytes to RMI4 register `addr`. Mirrors
    /// `rmi_hid_write_block()` (`hid-rmi.c:508-580`).
    pub async fn write_block(&mut self, addr: u16, src: &[u8]) -> Result<(), TransportError> {
        // Oversize is rejected before any bus traffic — see the
        // sync `write_block`.
        let buf = encode_write_block(addr, src, self.output_report_size)?;
        let page = rmi_page(addr);
        self.set_page(page).await?;
        self.send_output_report(&buf).await
    }

    /// Decode the F$11 sensor limits over this session (see
    /// `crate::rmi4_core::decode_f11_sensor` for the layout and
    /// the Linux failure rules — any failed read fails the
    /// decode instead of falling back to placeholder maxima).
    async fn decode_f11_sensor(
        &mut self,
        f11: &PdtEntry,
    ) -> Result<F11SensorInfo, SensorDecodeError> {
        let mut query1 = [0u8; 1];
        self.read_block(f11.query_addr(), &mut query1)
            .await
            .map_err(|_| SensorDecodeError::ReadFailed)?;
        let mut info = F11SensorInfo::from_query1(query1[0]);
        let mut ctrl = [0u8; 4];
        self.read_block(
            f11.control_addr() + F11_CTRL_SENSOR_MAX_X_POS_OFFSET,
            &mut ctrl,
        )
        .await
        .map_err(|_| SensorDecodeError::ReadFailed)?;
        let max_x = u16::from_le_bytes([ctrl[0], ctrl[1]]);
        let max_y = u16::from_le_bytes([ctrl[2], ctrl[3]]);
        if max_x > 0 {
            info.max_x = max_x;
        }
        if max_y > 0 {
            info.max_y = max_y;
        }
        Ok(info)
    }

    /// Read one register descriptor over this session (see
    /// `crate::rmi4_core::read_register_descriptor`).
    async fn read_register_descriptor(
        &mut self,
        addr: u16,
    ) -> Result<RmiRegDescriptor, TransportError> {
        let mut size = [0u8; 1];
        self.read_block(addr, &mut size).await?;
        let presence_len = size[0] as usize;
        if presence_len > RMI_REG_DESC_PRESENCE_MAX {
            return Err(TransportError::Protocol);
        }
        if presence_len == 0 {
            return Ok(RmiRegDescriptor::default());
        }
        let mut presence = alloc::vec![0u8; presence_len];
        self.read_block(addr + 1, &mut presence).await?;
        let (struct_size, _) =
            register_descriptor_header(&presence).map_err(|_| TransportError::Protocol)?;
        if struct_size > RMI_REG_DESC_STRUCT_MAX {
            return Err(TransportError::Protocol);
        }
        let mut structure = alloc::vec![0u8; struct_size];
        self.read_block(addr + 2, &mut structure).await?;
        parse_register_descriptor(&presence, &structure).map_err(|_| TransportError::Protocol)
    }

    /// Decode the F$12 sensor limits over this session (see
    /// `crate::rmi4_core::decode_f12_sensor` for the layout and
    /// the Linux failure rules — any failed step fails the
    /// decode instead of falling back to placeholder maxima).
    /// The descriptor validation itself is the shared
    /// `f12_sensor_from_descriptors`, so both transports
    /// enforce the same rules.
    async fn decode_f12_sensor(
        &mut self,
        f12: &PdtEntry,
    ) -> Result<F12SensorInfo, SensorDecodeError> {
        let mut query0 = [0u8; 1];
        self.read_block(f12.query_addr(), &mut query0)
            .await
            .map_err(|_| SensorDecodeError::ReadFailed)?;
        if (query0[0] & F12_QUERY_HAS_DESCRIPTORS) == 0 {
            return Err(SensorDecodeError::NoDescriptors);
        }
        // Descriptors live at query_base + 1 (query), + 4
        // (control), + 7 (data), three RMI addresses apart
        // (Linux `rmi_f12_probe`). The query descriptor itself
        // is never consumed after parsing — Linux reads it, we
        // skip it.
        let ctrl_desc = self
            .read_register_descriptor(f12.query_addr() + 4)
            .await
            .map_err(|_| SensorDecodeError::DescriptorInvalid)?;
        let data_desc = self
            .read_register_descriptor(f12.query_addr() + 7)
            .await
            .map_err(|_| SensorDecodeError::DescriptorInvalid)?;
        let item = ctrl_desc
            .item(F12_CTRL_SENSOR_TUNING)
            .ok_or(SensorDecodeError::TuningInvalid)?;
        // Linux caps the tuning read at its 15-byte buffer.
        if item.reg_size > 15 {
            return Err(SensorDecodeError::TuningInvalid);
        }
        let offset = ctrl_desc
            .reg_offset(F12_CTRL_SENSOR_TUNING)
            .ok_or(SensorDecodeError::TuningInvalid)?;
        let mut buf = [0u8; 15];
        self.read_block(
            f12.control_addr() + offset as u16,
            &mut buf[..item.reg_size],
        )
        .await
        .map_err(|_| SensorDecodeError::ReadFailed)?;
        f12_sensor_from_descriptors(&ctrl_desc, &data_desc, &buf[..item.reg_size])
    }

    /// Async mirror of `crate::rmi4_core::apply_f01_config`:
    /// read-modify-write the F$01 control byte, dummy IRQ read,
    /// then fail when the device still reports UNCONFIGURED.
    /// Returns whether a stale sleep mode was cleared.
    async fn apply_f01_config(&mut self, probe: &Rmi4DeviceProbe) -> Result<bool, TransportError> {
        let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
            .copied()
            .ok_or(TransportError::Protocol)?;
        let mut current = [0u8; 1];
        self.read_block(f01.control_addr(), &mut current).await?;
        let (ctrl, stale_sleep) =
            f01_probe_ctrl0_with_nosleep(current[0], probe.platform.f01.nosleep_mode);
        self.write_block(f01.control_addr(), &[ctrl]).await?;
        let mut irq = [0u8; 1];
        self.read_block(f01.data_addr() + 1, &mut irq).await?;
        let mut status = [0u8; 1];
        self.read_block(f01.data_addr(), &mut status).await?;
        if F01DeviceStatus::decode(status[0]).unconfigured {
            return Err(TransportError::Protocol);
        }
        Ok(stale_sleep)
    }

    /// Async mirror of `crate::rmi4_core::apply_irq_mask`:
    /// read-modify-write the F$01 IRQ-enable mask with the
    /// sources the pumps dispatch on.
    async fn apply_irq_mask(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
            .copied()
            .ok_or(TransportError::Protocol)?;
        let mut serviced = probe.source_mask_for(F01_DEVICE_CONTROL);
        serviced |= probe.source_mask_for(F11_2D_TOUCHPAD);
        serviced |= probe.source_mask_for(F12_2D_TOUCHPAD_NEXT);
        if !probe.f30_gpio_disabled {
            serviced |= probe.source_mask_for(F30_GPIO_LED);
        }
        if serviced == 0 {
            return Ok(());
        }
        let mut current = [0u8; 1];
        self.read_block(f01.control_addr() + 1, &mut current)
            .await?;
        // Single-byte mask register: only the low 8 sources
        // fit (the wide u32 map covers the status read side).
        let mask = current[0] | (serviced as u8);
        self.write_block(f01.control_addr() + 1, &[mask]).await
    }

    /// Async mirror of `crate::rmi4_core::configure_f11`.
    async fn configure_f11(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let Some(f11) = probe.f11.as_ref() else {
            return Ok(());
        };
        let mut ctrl = [0u8; F11_CTRL_REG_COUNT];
        self.read_block(f11.control_addr(), &mut ctrl).await?;
        self.write_block(f11.control_addr(), &ctrl).await
    }

    /// Async mirror of `crate::rmi4_core::configure_f12`.
    async fn configure_f12(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let Some(f12) = probe.f12.as_ref() else {
            return Ok(());
        };
        let mut query0 = [0u8; 1];
        self.read_block(f12.query_addr(), &mut query0).await?;
        if (query0[0] & F12_QUERY_HAS_DRIBBLE) == 0 {
            return Ok(());
        }
        let Ok(desc) = self.read_register_descriptor(f12.query_addr() + 4).await else {
            return Ok(());
        };
        let Some(item) = desc.item(F12_CTRL_DRIBBLE) else {
            return Ok(());
        };
        let Some(offset) = desc.reg_offset(F12_CTRL_DRIBBLE) else {
            return Ok(());
        };
        let size = item.reg_size.min(3);
        let mut buf = [0u8; 3];
        self.read_block(f12.control_addr() + offset as u16, &mut buf[..size])
            .await?;
        self.write_block(f12.control_addr() + offset as u16, &buf[..size])
            .await
    }

    /// Async mirror of `crate::rmi4_core::configure_f30`.
    async fn configure_f30(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        if probe.f30_gpio_disabled {
            return Ok(());
        }
        let Some(f30) = probe.f30.as_ref() else {
            return Ok(());
        };
        let mut qbuf = [0u8; 2];
        self.read_block(f30.query_addr(), &mut qbuf).await?;
        let query = F30Query::decode(&qbuf).map_err(|_| TransportError::Protocol)?;
        let size = f30_control_size(&query);
        let mut ctrl = alloc::vec![0u8; size];
        self.read_block(f30.control_addr(), &mut ctrl).await?;
        self.write_block(f30.control_addr(), &ctrl).await
    }

    /// Async mirror of `crate::rmi4_core::configure_functions`:
    /// run the whole per-function config (issue #2776) — F$01
    /// control, IRQ mask, F$11, F$12, F$30 — stopping at the
    /// first error. Returns the F$01 step's stale-sleep flag.
    /// Used by [`HidRmiSession::probe`] and by the HID pump's
    /// reset recovery (`i2c_hid_bind::pump_rmi_attn`), the
    /// async counterpart of `recover_from_reset`.
    pub(crate) async fn configure_functions(
        &mut self,
        probe: &Rmi4DeviceProbe,
    ) -> Result<bool, TransportError> {
        let stale_sleep = self.apply_f01_config(probe).await?;
        self.apply_irq_mask(probe).await?;
        self.configure_f11(probe).await?;
        self.configure_f12(probe).await?;
        self.configure_f30(probe).await?;
        Ok(stale_sleep)
    }

    /// Check one PDT entry for bootloader mode — the async
    /// mirror of `rmi4_core::check_bootloader_mode` (Linux
    /// `rmi_check_bootloader_mode`, `rmi_driver.c:790`).
    async fn check_bootloader_mode(&mut self, entry: &PdtEntry) -> Result<bool, TransportError> {
        if entry.function_number == F34_FLASH_REFLASH && entry.function_version > 1 {
            let mut status = [0u8; 1];
            self.read_block(entry.data_addr(), &mut status).await?;
            return Ok(status[0] & F34_STATUS_BOOTLOADER_MODE != 0);
        }
        if entry.function_number == F01_DEVICE_CONTROL {
            let mut status = [0u8; 1];
            self.read_block(entry.data_addr(), &mut status).await?;
            return Ok(F01DeviceStatus::decode(status[0]).flash_programming_mode);
        }
        Ok(false)
    }

    /// Scan the whole PDT, pages `0..=RMI4_MAX_PAGE` — the async
    /// mirror of `rmi4_core::scan_pdt` (Linux `rmi_scan_pdt`,
    /// `rmi_driver.c:555`): stop after two consecutive empty
    /// pages or as soon as a function reports bootloader mode,
    /// then read the PDT properties byte at 0x00EF (best-effort,
    /// 0x00 on failure). Returns `(table, bootloader_mode,
    /// pdt_properties)`.
    async fn scan_pdt(&mut self) -> Result<(Vec<PdtEntry>, bool, u8), TransportError> {
        let mut table = Vec::new();
        let mut bootloader_mode = false;
        let mut empty_pages = 0u8;
        let mut page: u16 = 0;
        while page <= RMI4_MAX_PAGE as u16 {
            // One page, high-to-low — same scan and termination
            // rules as `walk_pdt_page` in rmi4_core.
            let mut entries = Vec::new();
            let mut offset = PDT_LAST_SLOT_OFFSET;
            let mut buf = [0u8; PDT_ENTRY_SIZE];
            let base = page << 8;
            while offset >= PDT_FIRST_SLOT_OFFSET {
                self.read_block(base + offset, &mut buf).await?;
                if buf[5] == 0x00 || buf[5] == 0xFF {
                    break;
                }
                match PdtEntry::decode(&buf, page as u8) {
                    Ok(Some(entry)) => entries.push(entry),
                    Ok(None) => {} // Unreachable: 0x00/0xFF break above.
                    Err(_) => break,
                }
                if offset < PDT_FIRST_SLOT_OFFSET + PDT_ENTRY_SIZE as u16 {
                    break;
                }
                offset -= PDT_ENTRY_SIZE as u16;
            }
            if entries.is_empty() {
                empty_pages += 1;
            } else {
                empty_pages = 0;
            }
            for entry in &entries {
                if self.check_bootloader_mode(entry).await? {
                    bootloader_mode = true;
                }
            }
            table.extend(entries);
            if bootloader_mode || empty_pages >= 2 {
                break;
            }
            page += 1;
        }
        let mut props = [0u8; 1];
        let pdt_properties = match self.read_block(PDT_PROPERTIES_LOCATION, &mut props).await {
            Ok(()) => props[0],
            Err(_) => 0x00,
        };
        Ok((table, bootloader_mode, pdt_properties))
    }

    /// Probe the device: set RMI mode with ATTN reports, scan
    /// the whole PDT (issue #2777 — functions on pages above 0
    /// are visible now), read the F$01 product-info query block,
    /// and decode the F$11/F$12 sensor-maximum queries. A sensor
    /// whose limits fail to decode is dropped from the probe
    /// (issue #2778; Linux fails that function probe instead of
    /// binding it on placeholder maxima), and the probe fails
    /// when no usable 2D sensor is left — then runs the whole
    /// per-function config (issue #2776).
    /// Returns the shared [`Rmi4DeviceProbe`] the bind pump and
    /// the SMBus transport both consume. Fails when the device
    /// does not answer in RMI mode, has no F$01 function, or the
    /// config fails — the caller then falls back to generic HID
    /// routing.
    /// The caller MUST have run `validate_rmi_reports` before
    /// constructing the session: this sets ATTN mode before any
    /// descriptor check of its own, exactly as Linux only sets
    /// the mode after `rmi_probe` validated the reports
    /// (`rmi_input_configured`, `hid-rmi.c:967`).
    pub async fn probe(&mut self) -> Result<Rmi4DeviceProbe, TransportError> {
        use core::fmt::Write as _;
        self.set_mode(RMI_MODE_ATTN_REPORTS).await?;
        let (table, bootloader_mode, pdt_properties) = self.scan_pdt().await?;
        let f01 = find_function(&table, F01_DEVICE_CONTROL)
            .copied()
            .ok_or(TransportError::Protocol)?;
        // Full F$01 product info (issue #2779): the 21-byte
        // basic query plus the conditional Query 42 / DS4 /
        // package-ID / build-ID queries, driven through the
        // shared `F01ExtendedQuery` state machine with this
        // session's async reads.
        let mut query = [0u8; RMI_F01_BASIC_QUERY_LEN];
        self.read_block(f01.query_addr(), &mut query).await?;
        let mut product = F01ProductInfo::decode(&query).map_err(|_| TransportError::Short)?;
        let mut seq = F01ExtendedQuery::new(f01.query_addr(), &product);
        while let Some((addr, len)) = seq.next_read() {
            let mut buf = [0u8; 8];
            self.read_block(addr, &mut buf[..len]).await?;
            seq.feed(&buf[..len]);
        }
        seq.finish(&mut product);
        let f11 = find_function(&table, F11_2D_TOUCHPAD).copied();
        let f12 = find_function(&table, F12_2D_TOUCHPAD_NEXT).copied();
        let f30 = find_function(&table, F30_GPIO_LED).copied();
        if f11.is_none() && f12.is_none() {
            return Err(TransportError::Protocol);
        }
        // F$30 GPIO/LED line count from its query registers;
        // defaults to 8 (one button byte) when the function
        // exists but the query read fails, 0 with no F$30.
        // The per-GPIO key map (issue #2782) is built from the
        // same query plus the ctrl2 (direction) / ctrl3 (data)
        // control registers — the async mirror of the sync
        // probe in `rmi4_core::probe_device`. A failed control
        // read falls back to an empty map (no buttons) rather
        // than guessing from the raw bitmap.
        //
        // A `HAS_PHYS_BUTTONS` device (issue #2781) skips all of
        // it: Linux sets `gpio_data.disable` (`hid-rmi.c:760`)
        // and `rmi_f30_probe` returns before touching a register,
        // so F$30 maps no button and the HID layer reports the
        // physical buttons instead (`PhysButtonMap`).
        let f30_gpio_disabled = self.quirks.contains(DeviceQuirks::HAS_PHYS_BUTTONS);
        let mut f30_gpio_count = if f30.is_some() && !f30_gpio_disabled {
            8
        } else {
            0
        };
        let mut f30_buttons = F30ButtonMap::default();
        if let Some(f30e) = f30.as_ref().filter(|_| !f30_gpio_disabled) {
            let mut qbuf = [0u8; 2];
            if self.read_block(f30e.query_addr(), &mut qbuf).await.is_ok() {
                if let Ok(q) = F30Query::decode(&qbuf) {
                    f30_gpio_count = q.gpio_led_count;
                    if q.has_gpio() && q.register_count() > 0 {
                        let (off2, off3) = f30_control_offsets(&q);
                        let reg_count = q.register_count();
                        let mut ctrl2 = alloc::vec![0u8; reg_count];
                        let mut ctrl3 = alloc::vec![0u8; reg_count];
                        let ctrl_base = f30e.control_base as u16;
                        if self.read_block(ctrl_base + off2, &mut ctrl2).await.is_ok()
                            && self.read_block(ctrl_base + off3, &mut ctrl3).await.is_ok()
                        {
                            f30_buttons = f30_build_key_map(&q, &ctrl2, &ctrl3);
                        }
                    }
                }
            }
        }
        let interrupt_map = build_interrupt_map(&table);
        // F$11 / F$12 sensor maxima (issue #2778 — same
        // drop-on-failure rule as `rmi4_core::probe_device`:
        // a failed decode drops that function, logged, and the
        // probe fails only when no 2D sensor is left).
        let mut f11 = f11;
        let mut f12 = f12;
        let mut f11_sensor = None;
        if let Some(f) = &f11 {
            match self.decode_f11_sensor(f).await {
                Ok(info) => f11_sensor = Some(info),
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  hid-rmi: dropping F$11 sensor: decode failed ({:?}); Linux refuses this function (rmi_f11_initialize error)",
                        e
                    );
                    f11 = None;
                }
            }
        }
        let mut f12_sensor = None;
        if let Some(f) = &f12 {
            match self.decode_f12_sensor(f).await {
                Ok(info) => f12_sensor = Some(info),
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  hid-rmi: dropping F$12 sensor: decode failed ({:?}); Linux refuses this function (rmi_f12_probe error)",
                        e
                    );
                    f12 = None;
                }
            }
        }
        if f11.is_none() && f12.is_none() {
            return Err(TransportError::Protocol);
        }
        let optional = crate::rmi4_core::optional_functions(&table);
        let probe = Rmi4DeviceProbe {
            table,
            product,
            f11,
            f12,
            f30,
            bootloader_mode,
            pdt_properties,
            f30_gpio_count,
            f30_buttons,
            f30_gpio_disabled,
            f11_sensor,
            f12_sensor,
            interrupt_map,
            platform: crate::rmi4_platform::RmiDevicePlatformData::laptop_default(),
            optional,
        };
        // F$01 status at bring-up (issue #2774): a device that
        // reset before probe finished reports UNCONFIGURED here.
        // Recover the way the ATTN path does (Linux
        // `rmi_hid_reset`, `hid-rmi.c:507`): drop the stale page
        // cache and re-set ATTN mode, then run the whole
        // per-function config (issue #2776). A failed config
        // fails probe, the way Linux's `rmi_f01_probe` fails on
        // unconfigured status (`rmi_f01.c:1012`). A failed
        // status read proceeds as before — the first
        // F$01-source ATTN runs the full recovery if the device
        // is still unconfigured.
        let mut status = [0u8; 1];
        let reset_at_probe = self.read_block(f01.data_addr(), &mut status).await.is_ok()
            && F01DeviceStatus::decode(status[0]).reset_detected();
        if reset_at_probe {
            self.invalidate_page_cache();
            let _ = self.set_mode(RMI_MODE_ATTN_REPORTS).await;
        }
        let stale_sleep = self.configure_functions(&probe).await?;
        if stale_sleep {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  hid-rmi: WARNING: Non-zero sleep mode found. Clearing...",
            );
        }
        Ok(probe)
    }
}

// ── Initcall registration ──────────────────────────────────────────

/// Stage::Device banner — at present the hid-rmi driver is a
/// library: it doesn't probe USB or i2c-HID on its own (the
/// transport layer owns probing). This initcall prints the "loaded"
/// banner so the FB panel + boot smoke can confirm the driver is
/// linked, mirroring how Linux logs `module_hid_driver(rmi_driver)`.
/// The HID_GROUP_RMI group route is implemented in
/// `classify_device` (issue #2791), so the banner counts
/// explicit table rows only.
pub fn register_initcalls() {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "  hid-rmi: loaded ({} explicit USB IDs)",
        RMI_DEVICE_TABLE.len(),
    );
}
