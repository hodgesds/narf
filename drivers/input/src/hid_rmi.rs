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
//! window): `linux/drivers/hid/hid-rmi.c`. Specifically:
//!
//! - L23-28: report-id assignments (0x01 mouse, 0x09 write,
//!   0x0A read-addr, 0x0B read-data, 0x0C attn, 0x0F set-mode).
//! - L121-141: `rmi_set_page()` — switch RMI4 page via output
//!   report with addr 0xFF.
//! - L143-163: `rmi_set_mode()` — `HID_REQ_SET_REPORT` of the
//!   1-byte Set_RMI_Mode feature report.
//! - L188-257: `rmi_hid_read_block()` — output report carries the
//!   address+length read request; wait for `RMI_READ_DATA_REPORT`
//!   to come back via raw-event.
//! - L753-762: device id table (`rmi_id[]` — USB Razer Blade 14,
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

use alloc::vec::Vec;

use crate::i2c_hid::{I2cHidDriver, I2cHidError};
use crate::rmi4_core::{
    build_interrupt_map, f01_probe_ctrl0, f12_sensor_from_descriptors, f30_control_size,
    find_function, parse_register_descriptor, register_descriptor_header, F01DeviceStatus,
    F01ProductInfo, F11SensorInfo, F12SensorInfo, F30Query, PdtEntry, Rmi4DeviceProbe,
    Rmi4Transport, RmiRegDescriptor, SensorDecodeError, TransportError, F01_DEVICE_CONTROL,
    F11_2D_TOUCHPAD, F11_CTRL_REG_COUNT, F11_CTRL_SENSOR_MAX_X_POS_OFFSET, F12_2D_TOUCHPAD_NEXT,
    F12_CTRL_DRIBBLE, F12_CTRL_SENSOR_TUNING, F12_QUERY_HAS_DESCRIPTORS, F12_QUERY_HAS_DRIBBLE,
    F30_GPIO_LED, PDT_ENTRY_SIZE, PDT_FIRST_SLOT_OFFSET, PDT_LAST_SLOT_OFFSET,
    RMI_REG_DESC_PRESENCE_MAX, RMI_REG_DESC_STRUCT_MAX,
};

// ── Device ID table ────────────────────────────────────────────────
//
// Mirror of Linux `rmi_id[]` in `hid-rmi.c:753`. Only the
// numeric IDs are kept — the "any device on HID_GROUP_RMI bus
// group" catch-all is NOT implemented (issue #1718), so modern
// Synaptics OEM touchpads (ThinkPad, Yoga, Surface, MSI
// laptops) that bind through the HID-group route on Linux fall
// through to the PTP / generic binders here instead.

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
/// `hid-rmi.c:35-38`.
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

/// The explicit device list (Linux `rmi_id[]:754-759`). The
/// "any device in HID_GROUP_RMI" catch-all row (`hid-rmi.c:1447`)
/// is implemented in the USB-HID glue
/// (`drivers/usb/src/hid/rmi_elan.rs::classify_group`, issue
/// #1718): a Synaptics VID with no row here still binds as RMI
/// when its report descriptor carries the group signals. This
/// table itself stays explicit-only.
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

/// Classify a HID device as an RMI4 touchpad for the bind layers.
///
/// A table hit returns that row's quirks. Failing that, a
/// Synaptics VID (`0x06CB`) or an ACPI `_HID` with the `SYNA`
/// vendor prefix also classifies as RMI4 with no quirks — modern
/// Synaptics OEM touchpads (ThinkPad, Yoga, Surface, MSI laptops)
/// bind through the HID-group route on the wire, not specific USB
/// VIDs, and their ACPI nodes carry `SYNAxxxx` `_HID`s. Returns
/// `None` for anything else, so a non-matching device is rejected
/// by the bind layer instead of being claimed as RMI4.
pub fn classify_device(acpi_hid: &str, vendor: u16, product: u16) -> Option<DeviceQuirks> {
    if let Some(m) = match_device(vendor, product) {
        return Some(m.quirks);
    }
    if vendor == USB_VENDOR_ID_SYNAPTICS || acpi_hid.starts_with("SYNA") {
        return Some(DeviceQuirks::empty());
    }
    None
}

// ── HID Report IDs ─────────────────────────────────────────────────
//
// Direct from `hid-rmi.c:23-28`.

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
/// `rmi_set_mode()` in `hid-rmi.c:143-163`).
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
/// register write. Mirrors `rmi_hid_write_block()` (`hid-rmi.c:259`).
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
/// (`hid-rmi.c:275`); the pre-#2792 encoder silently truncated
/// the payload and reported success.
pub fn encode_write_block(
    addr: u16,
    data: &[u8],
    output_report_size: usize,
) -> Result<Vec<u8>, TransportError> {
    if data.len() + 4 > output_report_size {
        return Err(TransportError::Protocol);
    }
    let mut buf = alloc::vec![0u8; output_report_size];
    if buf.len() >= 4 {
        buf[0] = RMI_WRITE_REPORT_ID;
        buf[1] = data.len() as u8;
        buf[2] = (addr & 0xFF) as u8;
        buf[3] = (addr >> 8) as u8;
        buf[4..4 + data.len()].copy_from_slice(data);
    }
    Ok(buf)
}

/// Encode the output report for `RMI_READ_ADDR_REPORT_ID` —
/// read request. Mirrors `rmi_hid_read_block()` (`hid-rmi.c:188`).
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
pub fn encode_read_addr(addr: u16, len: u16, output_report_size: usize) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; output_report_size];
    if buf.len() >= 6 {
        buf[0] = RMI_READ_ADDR_REPORT_ID;
        buf[1] = 0;
        buf[2] = (addr & 0xFF) as u8;
        buf[3] = (addr >> 8) as u8;
        buf[4] = (len & 0xFF) as u8;
        buf[5] = (len >> 8) as u8;
    }
    buf
}

/// Encode the output report for `rmi_set_page()` (`hid-rmi.c:121`)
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
pub fn encode_set_page(page: u8, output_report_size: usize) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; output_report_size];
    if buf.len() >= 5 {
        buf[0] = RMI_WRITE_REPORT_ID;
        buf[1] = 1;
        buf[2] = 0xFF;
        buf[3] = 0;
        buf[4] = page;
    }
    buf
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
enum ReadChunk {
    /// Not read data (ATTN, mouse, sentinel-filled, or too
    /// short to carry a header) — keep waiting within this
    /// attempt. Linux never sees these in the read path:
    /// `rmi_raw_event` routes them elsewhere or drops them
    /// (`hid-rmi.c:395`, `:379`).
    Ignored,
    /// Read-data chunk consumed; the value is the total bytes
    /// now in `dst`.
    Advanced(usize),
}

/// Feed one polled input report to an in-flight read — the
/// single read step both transports share.
///
/// `report` is the raw polled bytes. Returns `Advanced(total)`
/// with the new fill level, `Ignored` for reports that are not
/// this read's data, or `Err(TransportError::Protocol)` for a
/// zero-length read-data reply — Linux `-EIO` (`hid-rmi.c:188`:
/// "A zero length reply advances neither bytes_read nor
/// bytes_needed ... would spin here indefinitely").
fn consume_read_chunk(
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
        return Ok(ReadChunk::Ignored);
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
        let buf = encode_set_page(page, self.output_report_size);
        self.io.output_report(&buf)?;
        self.current_page = Some(page);
        Ok(())
    }
}

impl<H: HidIo> Rmi4Transport for HidRmiTransport<H> {
    fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        let page = rmi_page(addr);
        self.set_page(page)?;
        let req = encode_read_addr(addr, dst.len() as u16, self.output_report_size);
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
/// `rmi_input_event()` (`hid-rmi.c:320`).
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
// `HAS_PHYS_BUTTONS` quirk in `hid-rmi.c:720-721`).

/// Classify a device as a clickpad based on F$30 query + quirks.
/// Returns `true` when the silicon reports a single mechanical
/// mouse button and the driver hasn't flagged phys-buttons.
pub fn is_clickpad(has_phys_buttons_quirk: bool, mech_mouse_btns: u8) -> bool {
    !has_phys_buttons_quirk && mech_mouse_btns <= 1
}

/// On a clickpad, the F$30 button bitmap collapses into a single
/// BTN_LEFT (bit 0 of bitmap → pressed). Returns the BTN_LEFT
/// state directly.
pub fn clickpad_btn_left(f30_bitmap: u32) -> bool {
    (f30_bitmap & 1) != 0
}

// ── Async RMI4-over-HID session (I2C-HID bind path) ────────────────
//
// The synchronous [`HidRmiTransport`] covers transports whose
// `HidIo` is sync (a future USB-HID backend). I2C-HID is async,
// so this session re-drives the same pure encoders
// (`encode_set_rmi_mode`, `encode_set_page`, `encode_read_addr`,
// `encode_write_block`) against the async [`I2cHidDriver`]
// instead of duplicating the wire format. The bind pump owns the
// session: it probes once (mode-set + PDT walk + F$01 query),
// then routes ATTN reports through the F$11 / F$12 decoders.
//
// Read-drain note: while waiting for a `RMI_READ_DATA_REPORT`
// the session polls the input register; ATTN reports that arrive
// interleaved are skipped — and therefore dropped — rather than
// buffered. That loses at most one touch frame on a concurrent
// button transition (the next ATTN carries current state); the
// probe path never races the pump loop, so no frame is lost
// there.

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
    output_report_size: usize,
    /// Last page we wrote — `Some(page)` only after `set_page`
    /// succeeded. Mirrors the [`HidRmiTransport`] cache.
    current_page: Option<u8>,
    /// Linux `RMI_READ_REQUEST_PENDING` (`hid-rmi.c:31`) — see
    /// [`HidRmiTransport::read_request_pending`].
    read_request_pending: bool,
    quirks: DeviceQuirks,
}

impl<'d> HidRmiSession<'d> {
    /// Construct a session. `output_report_size` comes from the
    /// HID descriptor's `wMaxOutputLength`; a zero value falls
    /// back to 19 (one report-id byte + 3-byte header + payload,
    /// the typical Synaptics size).
    pub fn new(driver: &'d I2cHidDriver, output_report_size: usize, quirks: DeviceQuirks) -> Self {
        Self {
            driver,
            output_report_size: if output_report_size == 0 {
                19
            } else {
                output_report_size
            },
            current_page: None,
            read_request_pending: false,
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

    /// Switch into RMI mode by writing the Set_RMI_Mode Feature
    /// report (Linux `rmi_set_mode()`, `hid-rmi.c:143-163`).
    pub async fn set_mode(&mut self, mode: u8) -> Result<(), TransportError> {
        self.driver
            .set_feature_report(RMI_SET_RMI_MODE_REPORT_ID, &[mode])
            .await
            .map_err(map_hid_error)
    }

    /// Switch RMI page; cached so repeated reads in the same page
    /// don't re-issue (Linux `rmi_set_page()`, `hid-rmi.c:121`).
    pub async fn set_page(&mut self, page: u8) -> Result<(), TransportError> {
        if self.current_page == Some(page) {
            return Ok(());
        }
        let buf = encode_set_page(page, self.output_report_size);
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
    /// Mirrors `rmi_hid_read_block()` (`hid-rmi.c:188-257`): the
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
        let req = encode_read_addr(addr, dst.len() as u16, self.output_report_size);
        self.read_request_pending = true;
        let result = self.read_block_attempts(&req, dst).await;
        self.read_request_pending = false;
        result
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
        let max_input = self.driver.max_input_length().max(2);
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
    /// `rmi_hid_write_block()` (`hid-rmi.c:259`).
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
        self.read_block(f11.query_base as u16 + 1, &mut query1)
            .await
            .map_err(|_| SensorDecodeError::ReadFailed)?;
        let mut ctrl = [0u8; 4];
        self.read_block(
            f11.control_base as u16 + F11_CTRL_SENSOR_MAX_X_POS_OFFSET,
            &mut ctrl,
        )
        .await
        .map_err(|_| SensorDecodeError::ReadFailed)?;
        Ok(F11SensorInfo {
            max_x: u16::from_le_bytes([ctrl[0], ctrl[1]]),
            max_y: u16::from_le_bytes([ctrl[2], ctrl[3]]),
            max_fingers: F11SensorInfo::fingers_from_query1(query1[0]),
        })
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
        self.read_block(f12.query_base as u16, &mut query0)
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
            .read_register_descriptor(f12.query_base as u16 + 4)
            .await
            .map_err(|_| SensorDecodeError::DescriptorInvalid)?;
        let data_desc = self
            .read_register_descriptor(f12.query_base as u16 + 7)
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
            f12.control_base as u16 + offset as u16,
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
        self.read_block(f01.control_base as u16, &mut current)
            .await?;
        let (ctrl, stale_sleep) = f01_probe_ctrl0(current[0]);
        self.write_block(f01.control_base as u16, &[ctrl]).await?;
        let mut irq = [0u8; 1];
        self.read_block(f01.data_base as u16 + 1, &mut irq).await?;
        let mut status = [0u8; 1];
        self.read_block(f01.data_base as u16, &mut status).await?;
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
        serviced |= probe.source_mask_for(F30_GPIO_LED);
        if serviced == 0 {
            return Ok(());
        }
        let mut current = [0u8; 1];
        self.read_block(f01.control_base as u16 + 1, &mut current)
            .await?;
        let mask = current[0] | serviced;
        self.write_block(f01.control_base as u16 + 1, &[mask]).await
    }

    /// Async mirror of `crate::rmi4_core::configure_f11`.
    async fn configure_f11(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let Some(f11) = probe.f11.as_ref() else {
            return Ok(());
        };
        let mut ctrl = [0u8; F11_CTRL_REG_COUNT];
        self.read_block(f11.control_base as u16, &mut ctrl).await?;
        self.write_block(f11.control_base as u16, &ctrl).await
    }

    /// Async mirror of `crate::rmi4_core::configure_f12`.
    async fn configure_f12(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let Some(f12) = probe.f12.as_ref() else {
            return Ok(());
        };
        let mut query0 = [0u8; 1];
        self.read_block(f12.query_base as u16, &mut query0).await?;
        if (query0[0] & F12_QUERY_HAS_DRIBBLE) == 0 {
            return Ok(());
        }
        let Ok(desc) = self
            .read_register_descriptor(f12.query_base as u16 + 4)
            .await
        else {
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
        self.read_block(f12.control_base as u16 + offset as u16, &mut buf[..size])
            .await?;
        self.write_block(f12.control_base as u16 + offset as u16, &mut buf[..size])
            .await
    }

    /// Async mirror of `crate::rmi4_core::configure_f30`.
    async fn configure_f30(&mut self, probe: &Rmi4DeviceProbe) -> Result<(), TransportError> {
        let Some(f30) = probe.f30.as_ref() else {
            return Ok(());
        };
        let mut qbuf = [0u8; 2];
        self.read_block(f30.query_base as u16, &mut qbuf).await?;
        let query = F30Query::decode(&qbuf).map_err(|_| TransportError::Protocol)?;
        let size = f30_control_size(&query);
        let mut ctrl = alloc::vec![0u8; size];
        self.read_block(f30.control_base as u16, &mut ctrl).await?;
        self.write_block(f30.control_base as u16, &ctrl).await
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

    /// Probe the device: set RMI mode with ATTN reports, walk the
    /// page-0 PDT, read the F$01 product-info query block, and
    /// decode the F$11/F$12 sensor-maximum queries. A sensor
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
    pub async fn probe(&mut self) -> Result<Rmi4DeviceProbe, TransportError> {
        use core::fmt::Write as _;
        self.set_mode(RMI_MODE_ATTN_REPORTS).await?;
        // PDT walk, page 0 — same high-to-low scan and
        // termination rules as `walk_pdt_page` in rmi4_core.
        let mut table = Vec::new();
        let mut offset = PDT_LAST_SLOT_OFFSET;
        let mut buf = [0u8; PDT_ENTRY_SIZE];
        while offset >= PDT_FIRST_SLOT_OFFSET {
            self.read_block(offset, &mut buf).await?;
            if buf[5] == 0x00 {
                break;
            }
            match PdtEntry::decode(&buf) {
                Ok(Some(entry)) => table.push(entry),
                Ok(None) => {} // 0xFF empty slot — skip and continue.
                Err(_) => break,
            }
            if offset < PDT_FIRST_SLOT_OFFSET + PDT_ENTRY_SIZE as u16 {
                break;
            }
            offset -= PDT_ENTRY_SIZE as u16;
        }
        let f01 = find_function(&table, F01_DEVICE_CONTROL)
            .copied()
            .ok_or(TransportError::Protocol)?;
        let mut query = [0u8; 11];
        self.read_block(f01.query_base as u16, &mut query).await?;
        let product = F01ProductInfo::decode(&query).map_err(|_| TransportError::Short)?;
        let f11 = find_function(&table, F11_2D_TOUCHPAD).copied();
        let f12 = find_function(&table, F12_2D_TOUCHPAD_NEXT).copied();
        let f30 = find_function(&table, F30_GPIO_LED).copied();
        if f11.is_none() && f12.is_none() {
            return Err(TransportError::Protocol);
        }
        // F$30 GPIO/LED line count from its query registers;
        // defaults to 8 (one button byte) when the function
        // exists but the query read fails, 0 with no F$30.
        let mut f30_gpio_count = if f30.is_some() { 8 } else { 0 };
        if let Some(f30e) = &f30 {
            let mut qbuf = [0u8; 2];
            if self
                .read_block(f30e.query_base as u16, &mut qbuf)
                .await
                .is_ok()
            {
                if let Ok(q) = F30Query::decode(&qbuf) {
                    f30_gpio_count = q.gpio_led_count;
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
        let probe = Rmi4DeviceProbe {
            table,
            product,
            f11,
            f12,
            f30,
            f30_gpio_count,
            f11_sensor,
            f12_sensor,
            interrupt_map,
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
        let reset_at_probe = self
            .read_block(f01.data_base as u16, &mut status)
            .await
            .is_ok()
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
/// The HID_GROUP_RMI catch-all is not implemented (issue #1718),
/// so the banner counts explicit table rows only.
pub fn register_initcalls() {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "  hid-rmi: loaded ({} explicit USB IDs)",
        RMI_DEVICE_TABLE.len(),
    );
}
