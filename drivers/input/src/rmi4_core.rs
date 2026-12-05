// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! RMI4 core protocol — driver-side helpers built atop the
//! transport-neutral `narf_input::rmi4` module.
//!
//! The protocol primitives in `narf_input::rmi4` (PDT entry layout,
//! F$01 device control, F$11 finger record) live in the public
//! event-types crate so they're reusable from the verification
//! harness. This module adds:
//!
//!   * F$01 product-info decode: the 21-byte basic query plus
//!     the conditional Query 42 / DS4 / package-ID / build-ID
//!     queries (issue #2779, Linux `rmi_f01_read_properties`).
//!   * F$12 modern 2D-sensor object decode (Win8+ "Synaptics modern"
//!     touchpads — used by every ThinkPad / Yoga / Surface touchpad
//!     since ~2014).
//!   * F$30 GPIO/LED button bitmap decode (clickpad mechanical
//!     buttons land here on Synaptics force / soft touchpads).
//!   * A `TransportError` shape every concrete transport (USB-HID,
//!     I2C-HID, SMBus) returns.
//!   * Walking the Page Description Table by chaining the existing
//!     `rmi4::PdtEntry::decode` against a transport callback —
//!     factored so both `hid_rmi` and a future `smbus_rmi` driver
//!     reuse it.
//!
//! Linux references (informational — code remains clean-room of
//! Linux):
//!   * `drivers/input/rmi4/rmi_driver.c` — bus driver, PDT walk.
//!   * `drivers/input/rmi4/rmi_f01.c` — F01 Device Control.
//!   * `drivers/input/rmi4/rmi_f11.c` — F11 legacy 2D sensor.
//!   * `drivers/input/rmi4/rmi_f12.c` — F12 modern 2D sensor.
//!   * `drivers/input/rmi4/rmi_f30.c` — F30 GPIO/LED buttons.
//!
//! Synaptics public application notes "511-000405-01" describe the
//! same register layout; our decoders here cite those notes.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_input::evdev::key::{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT};
use narf_input::{
    evdev::{DeviceNode, MtContactUpdate, MtEvdevState},
    push_global, InputEvent, TouchEvent, TouchState,
};

pub use narf_input::rmi4::{
    f01_device_control_byte, F01DeviceStatus, Finger, PdtEntry, Rmi4Error, TouchpadReport,
    F01_CONFIGURED, F01_DEVICE_CONTROL, F01_NOSLEEP, F01_REPORT_RATE_HIGH, F01_SLEEP_NORMAL,
    F01_SLEEP_RESERVED, F01_SLEEP_SENSOR_SLEEP, F01_SLEEP_SLEEP_NO_RECAL,
    F01_STATUS_CONFIG_CRC_FAILURE, F01_STATUS_DEVICE_FAILURE, F01_STATUS_FIRMWARE_CRC_FAILURE,
    F01_STATUS_FIRMWARE_INTEGRITY_FAILURE, F01_STATUS_INVALID_CONFIG, F01_STATUS_OK,
    F01_STATUS_RESET_OCCURRED, F11_2D_TOUCHPAD, F12_2D_TOUCHPAD_NEXT, F30_GPIO_LED,
    F34_FLASH_REFLASH, F54_TEST_AND_REPORTING, PDT_ENTRY_SIZE, PDT_LAST_SLOT_OFFSET,
};

// ── F$01 Product info ──────────────────────────────────────────────
//
// Linux: `drivers/input/rmi4/rmi_f01.c` `rmi_f01_read_properties()`
// reads the 21-byte basic query block starting at
// F01.query_base plus the conditional Query 42 / DS4 /
// package-ID / build-ID queries (issue #2779). We surface the
// fields touchpad userland cares about (manufacturer/product/fw
// id) so the panel + a future "lsinput" syscall can report which
// silicon shipped on this machine.

/// Manufacturer-ID values declared in §4.5.6 of the public
/// Synaptics app notes. Userland looks up vendor-name strings
/// off this code; we keep the enum sparse and only name the IDs
/// we expect to actually see in laptop hardware.
pub const RMI_MANUFACTURER_SYNAPTICS: u8 = 1;

/// Length of the F$01 basic query block (Q0..Q20), Linux
/// `RMI_F01_BASIC_QUERY_LEN` in `rmi_f01.c:44` (v7.4-rc5
/// `fe6ff8d5`).
pub const RMI_F01_BASIC_QUERY_LEN: usize = 21;

/// Length of the F$01 product-ID string (Q11..Q20), Linux
/// `RMI_PRODUCT_ID_LENGTH` in `rmi_f01.c:15`.
pub const RMI_PRODUCT_ID_LENGTH: usize = 10;

/// F$01 Query 1 capability bits, Linux `RMI_F01_QRY1_*` in
/// `rmi_f01.c:29-36`.
pub mod f01_query1 {
    /// Custom (non-RMI4) register map.
    pub const CUSTOM_MAP: u8 = 1 << 0;
    /// Non-compliant with the RMI4 spec.
    pub const NON_COMPLIANT: u8 = 1 << 1;
    /// Long-term-support firmware (LTS) present.
    pub const HAS_LTS: u8 = 1 << 2;
    /// A sensor-ID query byte follows the basic query block.
    pub const HAS_SENSOR_ID: u8 = 1 << 3;
    /// Charger-input bit supported.
    pub const HAS_CHARGER_INP: u8 = 1 << 4;
    /// Adjustable doze interval supported.
    pub const HAS_ADJ_DOZE: u8 = 1 << 5;
    /// Adjustable doze holdoff supported.
    pub const HAS_ADJ_DOZE_HOFF: u8 = 1 << 6;
    /// A Query 42 byte follows the basic query block (and the
    /// sensor-ID byte, when present).
    pub const HAS_QUERY42: u8 = 1 << 7;
}

/// Mask for the F$01 product-info bytes (Q2/Q3), Linux
/// `RMI_F01_QRY2_PRODINFO_MASK` in `rmi_f01.c:42`.
pub const F01_QRY2_PRODINFO_MASK: u8 = 0x7f;

/// Masks for the F$01 date-code bytes (Q5/Q6/Q7), Linux
/// `RMI_F01_QRY5_YEAR_MASK` / `RMI_F01_QRY6_MONTH_MASK` /
/// `RMI_F01_QRY7_DAY_MASK` in `rmi_f01.c:38-40`.
pub const F01_QRY5_YEAR_MASK: u8 = 0x1f;
pub const F01_QRY6_MONTH_MASK: u8 = 0x0f;
pub const F01_QRY7_DAY_MASK: u8 = 0x1f;

/// F$01 product-info block — decoded from the 21-byte basic
/// query block (`Query 0` … `Query 20`) plus the conditional
/// queries that follow it (see [`F01ExtendedQuery`]).
///
/// Linux: `rmi_f01_read_properties` (`rmi_f01.c:137`).
///
/// ```text
///   Q0   Manufacturer ID
///   Q1   Properties (see `f01_query1`: bit 2 = HAS_LTS,
///                   bit 3 = HAS_SENSOR_ID, bit 5 = HAS_ADJ_DOZE,
///                   bit 6 = HAS_ADJ_DOZE_HOFF, bit 7 = HAS_QUERY42)
///   Q2   Product info byte 0 (masked 0x7f, high 7 bits)
///   Q3   Product info byte 1 (masked 0x7f, low 7 bits)
///   Q4   (unused by Linux)
///   Q5   Date code year (masked 0x1f; "20YY")
///   Q6   Date code month (masked 0x0f)
///   Q7   Date code day (masked 0x1f)
///   Q8-Q10 (unused by Linux)
///   Q11-Q20 Product-ID string (10 bytes, NUL-terminated)
/// ```
///
/// The old NARF decode read only 11 bytes and mis-mapped the
/// block: `firmware_id` was the LE16 of Q2/Q3 (Linux's
/// `productinfo`), the date came from Q4–Q6 instead of Q5–Q7,
/// and the Q1 bit comments mislabelled bit 5 as HAS_SENSOR_ID.
/// The firmware revision lives in the build-ID query, not in
/// the basic block — see [`F01ExtendedQuery`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F01ProductInfo {
    pub manufacturer_id: u8,
    /// Raw Q1 properties byte (see `f01_query1`).
    pub properties: u8,
    /// Product info: `((Q2 & 0x7f) << 7) | (Q3 & 0x7f)`.
    /// This is NOT the firmware revision.
    pub productinfo: u16,
    /// Date of manufacture, masked per Linux (`20YY/MM/DD`).
    pub year: u8,
    pub month: u8,
    pub day: u8,
    /// Product-ID string, Q11..Q20 plus a NUL terminator
    /// (Linux `product_id[RMI_PRODUCT_ID_LENGTH + 1]`).
    pub product_id: [u8; RMI_PRODUCT_ID_LENGTH + 1],
    /// Firmware ID from the build-ID query:
    /// `b0 | (b1 << 8) | (b2 * 65536)`. Zero when the device
    /// exposes no build-ID query (no DS4 queries, or DS4
    /// Query 0 bit 1 clear).
    pub firmware_id: u32,
    /// Package ID from the package-ID query (LE64). Zero when
    /// the device exposes no package-ID query.
    pub package_id: u64,
    /// LTS firmware present (Q1 bit 2).
    pub has_lts: bool,
    /// Adjustable doze interval supported (Q1 bit 5). Gates
    /// the F$01 doze-interval control register.
    pub has_adjustable_doze: bool,
    /// Adjustable doze holdoff supported (Q1 bit 6). Gates
    /// the F$01 doze-holdoff control register.
    pub has_adjustable_doze_holdoff: bool,
    /// A sensor-ID query byte follows the basic block (Q1
    /// bit 3).
    pub has_sensor_id: bool,
    /// A Query 42 byte follows the basic block (Q1 bit 7).
    pub has_query42: bool,
    /// DS4 queries exist (Query 42 bit 0).
    pub has_ds4_queries: bool,
    /// A package-ID query exists (DS4 Query 0 bit 0).
    pub has_package_id_query: bool,
    /// A build-ID query exists (DS4 Query 0 bit 1).
    pub has_build_id_query: bool,
}

impl F01ProductInfo {
    /// Decode the 21-byte basic query block returned from
    /// `F01.query_base` (registers Q0..Q20). Shorter buffers
    /// produce `Err(Rmi4Error::Short)`.
    ///
    /// This decodes only the basic block: the conditional
    /// queries (sensor ID, Query 42, DS4, package/build ID)
    /// are read and folded in by [`F01ExtendedQuery`]. Until
    /// that runs, `firmware_id` / `package_id` stay zero and
    /// the `has_*_query` flags stay false.
    pub fn decode(buf: &[u8]) -> Result<Self, Rmi4Error> {
        if buf.len() < RMI_F01_BASIC_QUERY_LEN {
            return Err(Rmi4Error::Short);
        }
        let q1 = buf[1];
        let mut product_id = [0u8; RMI_PRODUCT_ID_LENGTH + 1];
        product_id[..RMI_PRODUCT_ID_LENGTH].copy_from_slice(&buf[11..11 + RMI_PRODUCT_ID_LENGTH]);
        Ok(Self {
            manufacturer_id: buf[0],
            properties: q1,
            productinfo: (((buf[2] & F01_QRY2_PRODINFO_MASK) as u16) << 7)
                | (buf[3] & F01_QRY2_PRODINFO_MASK) as u16,
            year: buf[5] & F01_QRY5_YEAR_MASK,
            month: buf[6] & F01_QRY6_MONTH_MASK,
            day: buf[7] & F01_QRY7_DAY_MASK,
            product_id,
            firmware_id: 0,
            package_id: 0,
            has_lts: q1 & f01_query1::HAS_LTS != 0,
            has_adjustable_doze: q1 & f01_query1::HAS_ADJ_DOZE != 0,
            has_adjustable_doze_holdoff: q1 & f01_query1::HAS_ADJ_DOZE_HOFF != 0,
            has_sensor_id: q1 & f01_query1::HAS_SENSOR_ID != 0,
            has_query42: q1 & f01_query1::HAS_QUERY42 != 0,
            has_ds4_queries: false,
            has_package_id_query: false,
            has_build_id_query: false,
        })
    }

    /// True if the silicon advertises itself as a Synaptics part.
    pub fn is_synaptics(&self) -> bool {
        self.manufacturer_id == RMI_MANUFACTURER_SYNAPTICS
    }
}

/// Conditional F$01 queries that follow the 21-byte basic block,
/// Linux `rmi_f01_read_properties` (`rmi_f01.c:137`).
///
/// The basic query's Q1 advertises which conditional queries
/// exist; this state machine walks them in Linux's order and
/// folds the results back into the [`F01ProductInfo`]:
///
/// ```text
///   query_base + 21            basic block ends here
///   [+1 when HAS_SENSOR_ID]    sensor-ID byte (skipped)
///   [+1 when HAS_QUERY42]      Query 42: bit 0 = DS4 queries exist
///   [+1 when DS4]              DS4 query length
///   [+1 when length > 0]       DS4 Query 0: bit 0 = package-ID query,
///                              bit 1 = build-ID query
///   query_base + 17            product-info area:
///     8 bytes when package-ID  package ID (LE64)
///     3 bytes when build-ID    build ID → firmware_id
///                              (read at prod_info_addr + 1 after a
///                              package-ID read, exactly as Linux
///                              does: `prod_info_addr++`)
/// ```
///
/// One state machine serves all three probe sites — the sync
/// `probe_device`, the async HID `probe`, and the USB
/// `RmiProbe::probe` — each driving it with its own transport
/// reads:
///
/// ```text
///   let mut seq = F01ExtendedQuery::new(f01.query_base as u16, &product);
///   while let Some((addr, len)) = seq.next_read() {
///       let mut buf = [0u8; 8];
///       transport.read_block(addr, &mut buf[..len])?;
///       seq.feed(&buf[..len]);
///   }
///   seq.finish(&mut product);
/// ```
///
/// A read failure propagates to the caller (Linux fails the
/// probe the same way when any of these reads fails); a device
/// that advertises none of the conditional queries needs no
/// reads at all and `finish` is a no-op.
#[derive(Debug)]
pub struct F01ExtendedQuery {
    /// Next query-register address to read.
    offset: u16,
    /// Product-info area address (`query_base + 17`),
    /// advanced past a package-ID read.
    prod_info_addr: u16,
    step: F01ExtendedStep,
    has_ds4_queries: bool,
    has_package_id_query: bool,
    has_build_id_query: bool,
    package_id: u64,
    firmware_id: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum F01ExtendedStep {
    Query42,
    Ds4Len,
    Ds4Flags,
    PackageId,
    BuildId,
    Done,
}

impl F01ExtendedQuery {
    /// Start the conditional-query walk for the device whose
    /// basic block decoded to `product`. `query_base` is the
    /// F$01 query-base register from the PDT.
    pub fn new(query_base: u16, product: &F01ProductInfo) -> Self {
        let mut offset = query_base.wrapping_add(RMI_F01_BASIC_QUERY_LEN as u16);
        if product.has_sensor_id {
            offset = offset.wrapping_add(1);
        }
        let step = if product.has_query42 {
            F01ExtendedStep::Query42
        } else {
            F01ExtendedStep::Done
        };
        Self {
            offset,
            prod_info_addr: query_base.wrapping_add(17),
            step,
            has_ds4_queries: false,
            has_package_id_query: false,
            has_build_id_query: false,
            package_id: 0,
            firmware_id: 0,
        }
    }

    /// The next register read the walk needs — `(address,
    /// byte count)` — or `None` when the walk is complete.
    /// The largest read is the 8-byte package ID, so callers
    /// can stage an 8-byte buffer.
    pub fn next_read(&self) -> Option<(u16, usize)> {
        match self.step {
            F01ExtendedStep::Query42 => Some((self.offset, 1)),
            F01ExtendedStep::Ds4Len => Some((self.offset, 1)),
            F01ExtendedStep::Ds4Flags => Some((self.offset, 1)),
            F01ExtendedStep::PackageId => Some((self.prod_info_addr, 8)),
            F01ExtendedStep::BuildId => Some((self.prod_info_addr, 3)),
            F01ExtendedStep::Done => None,
        }
    }

    /// Feed the bytes returned by the last [`Self::next_read`]
    /// read and advance the walk. `bytes` must hold at least
    /// the requested count; extra bytes are ignored.
    pub fn feed(&mut self, bytes: &[u8]) {
        match self.step {
            F01ExtendedStep::Query42 => {
                self.has_ds4_queries = bytes.first().copied().unwrap_or(0) & 1 != 0;
                self.offset = self.offset.wrapping_add(1);
                self.step = if self.has_ds4_queries {
                    F01ExtendedStep::Ds4Len
                } else {
                    F01ExtendedStep::Done
                };
            }
            F01ExtendedStep::Ds4Len => {
                self.offset = self.offset.wrapping_add(1);
                self.step = if bytes.first().copied().unwrap_or(0) > 0 {
                    F01ExtendedStep::Ds4Flags
                } else {
                    F01ExtendedStep::Done
                };
            }
            F01ExtendedStep::Ds4Flags => {
                let flags = bytes.first().copied().unwrap_or(0);
                self.has_package_id_query = flags & 1 != 0;
                self.has_build_id_query = flags & (1 << 1) != 0;
                self.step = if self.has_package_id_query {
                    F01ExtendedStep::PackageId
                } else if self.has_build_id_query {
                    F01ExtendedStep::BuildId
                } else {
                    F01ExtendedStep::Done
                };
            }
            F01ExtendedStep::PackageId => {
                let mut raw = [0u8; 8];
                let n = bytes.len().min(8);
                raw[..n].copy_from_slice(&bytes[..n]);
                self.package_id = u64::from_le_bytes(raw);
                // Linux: `prod_info_addr++` after the
                // package-ID read — the build-ID read lands
                // one register past the package-ID start.
                self.prod_info_addr = self.prod_info_addr.wrapping_add(1);
                self.step = if self.has_build_id_query {
                    F01ExtendedStep::BuildId
                } else {
                    F01ExtendedStep::Done
                };
            }
            F01ExtendedStep::BuildId => {
                let b0 = bytes.first().copied().unwrap_or(0) as u32;
                let b1 = bytes.get(1).copied().unwrap_or(0) as u32;
                let b2 = bytes.get(2).copied().unwrap_or(0) as u32;
                self.firmware_id = b0 | (b1 << 8) | (b2 * 65536);
                self.step = F01ExtendedStep::Done;
            }
            F01ExtendedStep::Done => {}
        }
    }

    /// Fold the walked results into `product`. A no-op when
    /// the device advertised no conditional queries.
    pub fn finish(self, product: &mut F01ProductInfo) {
        product.has_ds4_queries = self.has_ds4_queries;
        product.has_package_id_query = self.has_package_id_query;
        product.has_build_id_query = self.has_build_id_query;
        product.package_id = self.package_id;
        product.firmware_id = self.firmware_id;
    }
}

/// Read the full F$01 product info over a synchronous transport:
/// the 21-byte basic query block plus the conditional queries
/// (see [`F01ExtendedQuery`]). Fails when any read fails —
/// Linux fails the probe the same way. Used by the sync probe
/// sites (`probe_device` and the USB `RmiProbe::probe`); the
/// async HID probe drives the same state machine with its own
/// reads.
pub fn read_f01_product_info(
    transport: &mut dyn Rmi4Transport,
    query_base: u16,
) -> Result<F01ProductInfo, TransportError> {
    let mut query = [0u8; RMI_F01_BASIC_QUERY_LEN];
    transport.read_block(query_base, &mut query)?;
    let mut product = F01ProductInfo::decode(&query).map_err(|_| TransportError::Short)?;
    let mut seq = F01ExtendedQuery::new(query_base, &product);
    while let Some((addr, len)) = seq.next_read() {
        let mut buf = [0u8; 8];
        transport.read_block(addr, &mut buf[..len])?;
        seq.feed(&buf[..len]);
    }
    seq.finish(&mut product);
    Ok(product)
}

// ── F$12 Modern 2D sensor objects ──────────────────────────────────
//
// Linux: `drivers/input/rmi4/rmi_f12.c` lines 11-26.
//
// F$12 replaces F$11 on every Synaptics touchpad shipped after the
// Win8 transition. Object records are 8 bytes each (vs. F$11's 5)
// and carry an explicit "object type" field — finger vs. palm vs.
// stylus vs. eraser — so the driver doesn't have to infer "is this
// a finger" from width thresholds the way F$11 did.

/// F$12 object-type field values (Linux `enum
/// rmi_f12_object_type` in `rmi_f12.c:11`). Subset of the codes
/// the public Synaptics docs assign; we name the ones a touchpad
/// driver actually has to dispatch on.
pub mod f12_object {
    pub const NONE: u8 = 0x00;
    pub const FINGER: u8 = 0x01;
    pub const STYLUS: u8 = 0x02;
    pub const PALM: u8 = 0x03;
    pub const UNCLASSIFIED: u8 = 0x04;
    pub const GLOVED_FINGER: u8 = 0x06;
    pub const NARROW_OBJECT: u8 = 0x07;
    pub const HAND_EDGE: u8 = 0x08;
    pub const COVER: u8 = 0x0A;
    pub const STYLUS_2: u8 = 0x0B;
    pub const ERASER: u8 = 0x0C;
    pub const SMALL_OBJECT: u8 = 0x0D;
}

/// Bytes per F$12 "Data 1" object record (Linux
/// `F12_DATA1_BYTES_PER_OBJ` in `rmi_f12.c:26`).
pub const F12_OBJECT_SIZE: usize = 8;

/// One decoded F$12 object. Layout per Synaptics public app
/// notes "DS4/2017 Touch Modular Architecture":
///
/// ```text
///   byte 0  Object type (see `f12_object`)
///   byte 1  X position low
///   byte 2  X position high
///   byte 3  Y position low
///   byte 4  Y position high
///   byte 5  Z (contact pressure / amplitude, 0..=255)
///   byte 6  Wx (contact width X)
///   byte 7  Wy (contact width Y)
/// ```
///
/// `present` is false when `object_type == 0` (no object in this
/// slot) so consumers can iterate the data block uniformly.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F12Object {
    pub object_type: u8,
    pub present: bool,
    pub x: u16,
    pub y: u16,
    pub z: u8,
    pub w_x: u8,
    pub w_y: u8,
}

impl F12Object {
    /// Decode one 8-byte object record. Returns a default-
    /// initialised (present = false) record when the leading
    /// object-type byte is `NONE`.
    pub fn decode(buf: &[u8]) -> Result<Self, Rmi4Error> {
        if buf.len() < F12_OBJECT_SIZE {
            return Err(Rmi4Error::Short);
        }
        let object_type = buf[0];
        if object_type == f12_object::NONE {
            return Ok(Self::default());
        }
        Ok(Self {
            object_type,
            present: true,
            x: u16::from_le_bytes([buf[1], buf[2]]),
            y: u16::from_le_bytes([buf[3], buf[4]]),
            z: buf[5],
            w_x: buf[6],
            w_y: buf[7],
        })
    }

    /// True if the decoded object represents a real touching
    /// finger the host should track as a contact slot — palms,
    /// covers, and small-object debris are *present* but a
    /// touchpad driver must not surface them as touches.
    pub fn is_touching_finger(&self) -> bool {
        matches!(
            self.object_type,
            f12_object::FINGER | f12_object::GLOVED_FINGER | f12_object::UNCLASSIFIED
        )
    }
}

/// Decode the F$12 "Data 1" multi-object block. `max_objects`
/// caps the number of object records the caller is willing to
/// decode (typically 5 or 10 — the value comes from F$12's Query
/// 1 register at probe time).
pub fn decode_f12_data1(buf: &[u8], max_objects: usize) -> Result<Vec<F12Object>, Rmi4Error> {
    if max_objects == 0 {
        return Err(Rmi4Error::BadEntry);
    }
    let need = max_objects * F12_OBJECT_SIZE;
    if buf.len() < need {
        return Err(Rmi4Error::Short);
    }
    let mut out = Vec::with_capacity(max_objects);
    for i in 0..max_objects {
        let off = i * F12_OBJECT_SIZE;
        out.push(F12Object::decode(&buf[off..off + F12_OBJECT_SIZE])?);
    }
    Ok(out)
}

/// Objects to decode from a packed HID ATTN payload (Linux
/// `rmi_f12_process_objects`, `rmi_f12.c:205`:
/// `objects = min(f12->data1->num_subpackets, size / F12_DATA1_BYTES_PER_OBJ)`).
/// A HID ATTN report carries Data 1 *and* trailing Data 5 bytes
/// (`rmi_f12.c:468-477`), so the payload length alone over-counts:
/// the Data 5 tail would decode as phantom finger objects. The
/// descriptor count (`max_objects`, the Data-1 `num_subpackets`
/// decoded at probe time) is the bound; the payload length only
/// caps it, so a short ATTN still decodes the whole objects it
/// carries instead of dropping the frame.
pub fn f12_packed_object_count(packed_len: usize, max_objects: usize) -> usize {
    (packed_len / F12_OBJECT_SIZE).min(max_objects)
}

// ── F$30 GPIO/LED — button bitmap ──────────────────────────────────
//
// Linux: `drivers/input/rmi4/rmi_f30.c` lines 24-47, 101-120.
//
// F$30 owns the physical buttons + LEDs the silicon exposes as
// GPIO. On clickpad touchpads the mechanical click is wired
// through F$30 GPIO 0/1/2 (left/right/middle). Data registers
// are *one bit per GPIO* with the polarity inverted (line low =
// button pressed).

/// F$30 Query 0 capability bits (Linux `RMI_F30_HAS_*` in
/// `rmi_f30.c:14`).
pub mod f30_query {
    pub const EXTENDED_PATTERNS: u8 = 1 << 0;
    pub const HAS_MAPPABLE_BUTTONS: u8 = 1 << 1;
    pub const HAS_LED: u8 = 1 << 2;
    pub const HAS_GPIO: u8 = 1 << 3;
    pub const HAS_HAPTIC: u8 = 1 << 4;
    pub const HAS_GPIO_DRV_CTL: u8 = 1 << 5;
    pub const HAS_MECH_MOUSE_BTNS: u8 = 1 << 6;
}

/// Decoded F$30 query header. Q0 + Q1 give us the capability
/// bits + the GPIO/LED line count (low 5 bits of Q1).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F30Query {
    pub query_byte_0: u8,
    pub gpio_led_count: u8,
}

impl F30Query {
    pub fn decode(buf: &[u8]) -> Result<Self, Rmi4Error> {
        if buf.len() < 2 {
            return Err(Rmi4Error::Short);
        }
        Ok(Self {
            query_byte_0: buf[0],
            gpio_led_count: buf[1] & 0x1F,
        })
    }

    pub fn has_gpio(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_GPIO) != 0
    }
    pub fn has_led(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_LED) != 0
    }
    pub fn has_extended_pattern(&self) -> bool {
        (self.query_byte_0 & f30_query::EXTENDED_PATTERNS) != 0
    }
    pub fn has_mappable_buttons(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_MAPPABLE_BUTTONS) != 0
    }
    pub fn has_haptic(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_HAPTIC) != 0
    }
    pub fn has_gpio_driver_control(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_GPIO_DRV_CTL) != 0
    }
    pub fn has_mech_mouse_btns(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_MECH_MOUSE_BTNS) != 0
    }

    /// GPIO/LED data-register byte count: one bit per line.
    pub fn register_count(&self) -> usize {
        (self.gpio_led_count as usize).div_ceil(8)
    }
}

/// Decode the F$30 data register into a per-button bitset, with
/// the active-low polarity inverted to "true = pressed".
///
/// `gpio_count` is the GPIO/LED line count from `F30Query`
/// (capped at 32). Returns a `u32` bitmap with bit i = GPIO line
/// i pressed — *not* a button state: whether line i is a button
/// at all is decided by the validity filter in
/// [`f30_build_key_map`], which keys each line off its
/// `gpioled_key_map[i]` entry the way Linux's `rmi_f30_report_button`
/// (`rmi_f30.c:101`) does.
pub fn decode_f30_buttons(data_regs: &[u8], gpio_count: u8) -> Result<u32, Rmi4Error> {
    let count = gpio_count.min(32) as usize;
    let bytes_needed = count.div_ceil(8);
    if data_regs.len() < bytes_needed {
        return Err(Rmi4Error::Short);
    }
    let mut out = 0u32;
    for i in 0..count {
        let byte = data_regs[i / 8];
        // Polarity: line *low* = button pressed (Linux
        // `rmi_f30.c:107` — `bool key_down = !(data_regs[reg_num]
        // & BIT(bit_num));`). We invert here so callers see
        // "true means pressed" semantics.
        let pressed = (byte & (1 << (i % 8))) == 0;
        if pressed {
            out |= 1 << i;
        }
    }
    Ok(out)
}

// ── F$30 per-GPIO key map (issue #2782) ─────────────────────────
//
// Linux (`drivers/input/rmi4/rmi_f30.c`, v7.4-rc5 `fe6ff8d5`):
//   * `rmi_f30_initialize` lays the control registers out from
//     the query bits — ctrl0 (`register_count` bytes) only when
//     the device has both GPIO and LED, then ctrl1 (1 byte),
//     ctrl2 (`register_count`, GPIO direction) and ctrl3
//     (`register_count`, GPIO data) only when it has GPIO, then
//     the LED / driver-control / mappable-button / haptic /
//     mech-mouse blocks in that order — and reads the whole block
//     back in one read (`rmi_f30_read_control_parameters`).
//   * `rmi_f30_is_valid_button` (`:210`): a line is a button
//     only when its ctrl2 direction bit is 0 (input mode) AND
//     its ctrl3 data bit is 1 (actual button). LED lines and
//     non-button GPIOs fail one of the two and are skipped.
//   * `rmi_f30_map_gpios` (`:223`): valid lines are mapped in
//     order to BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, … — but only
//     the first `TRACKSTICK_RANGE_END` (6) lines are ever
//     considered, and lines 3..5 go to the F$03 trackstick
//     device when platform data asks for trackstick buttons.
//     `INPUT_PROP_BUTTONPAD` is set exactly when platform data
//     says buttonpad OR exactly one button was mapped.
//
// NARF has no F$03 and no platform-data surface yet (#2780), so
// the map covers the first three valid lines as BTN_LEFT /
// BTN_RIGHT / BTN_MIDDLE — the buttons the shared pump can emit
// — and leaves any further valid line unmapped (`KEY_RESERVED`).
// A 4th+ valid line is what Linux maps to BTN_SIDE / BTN_EXTRA /
// BTN_FORWARD (or to the F$03 trackstick device when trackstick
// platform data exists); emitting those needs a generic key path
// in `MtEvdevState::dispatch_frame` plus the F$03 / platform-data
// work, and is a follow-up, not a silent mapping. The old
// bit-0-only collapse (`clickpad_btn_left`) is wrong for every
// multi-button part and for any part whose bit 0 is not a button
// at all; it survives only for the USB RMI pump, which has its
// own probe struct and is out of scope for #2782.

/// `KEY_RESERVED` (`include/uapi/linux/input-event-codes.h`):
/// the "no key" entry in a GPIO key map. Linux's
/// `rmi_f30_attention` skips it, so an unmapped line can never
/// flip a button.
pub const F30_KEY_RESERVED: u16 = 0;

/// Lines `rmi_f30_map_gpios` ever considers (Linux
/// `TRACKSTICK_RANGE_END`, `rmi_f30.c:60`).
pub const F30_MAX_MAPPED_LINES: usize = 6;

/// Per-GPIO key map from the F$30 validity filter. `map[i]` is
/// the evdev key code for GPIO line `i` (`F30_KEY_RESERVED` when
/// the line is not a mapped button); `count` is the number of
/// mapped buttons.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F30ButtonMap {
    pub map: [u16; F30_MAX_MAPPED_LINES],
    pub count: u8,
}

impl F30ButtonMap {
    /// Number of mapped buttons (0 when the device has no F$30
    /// function, no GPIO, or no valid button line).
    pub fn button_count(&self) -> usize {
        self.count as usize
    }

    /// Key code for GPIO line `i` (`F30_KEY_RESERVED` outside
    /// the mapped lines).
    pub fn key_for(&self, line: usize) -> u16 {
        self.map.get(line).copied().unwrap_or(F30_KEY_RESERVED)
    }

    /// Map a decoded F$30 pressed-bitmap (see
    /// [`decode_f30_buttons`]) through the key map to the
    /// (left, right, middle) button states the shared pump
    /// emits. Lines the map leaves reserved contribute nothing
    /// — an LED line held low cannot flip BTN_LEFT.
    pub fn buttons(&self, bitmap: u32) -> (bool, bool, bool) {
        let mut out = (false, false, false);
        for (i, key) in self.map.iter().enumerate() {
            if bitmap & (1 << i) == 0 {
                continue;
            }
            match *key {
                BTN_LEFT => out.0 = true,
                BTN_RIGHT => out.1 = true,
                BTN_MIDDLE => out.2 = true,
                _ => {}
            }
        }
        out
    }
}

/// Byte offsets of the F$30 ctrl2 (direction) and ctrl3 (data)
/// blocks relative to the function's control base, from the
/// query bits — the same layout Linux's `rmi_f30_initialize`
/// (`rmi_f30.c:288`) walks when it carves `f30->ctrl[]` out of
/// the control block. Returns `(ctrl2_offset, ctrl3_offset)`.
/// Callers read `register_count` bytes at each offset; the
/// offsets are only meaningful when the query says the device
/// has GPIO (ctrl2/ctrl3 exist only then).
pub fn f30_control_offsets(query: &F30Query) -> (u16, u16) {
    let reg_count = query.register_count() as u16;
    let mut off: u16 = 0;
    if query.has_gpio() && query.has_led() {
        off += reg_count; // ctrl0
    }
    off += 1; // ctrl1
    let ctrl2 = off;
    off += reg_count; // ctrl2
    let ctrl3 = off;
    (ctrl2, ctrl3)
}

/// Build the per-GPIO key map from the F$30 query and the
/// ctrl2 (direction) / ctrl3 (data) register bytes — the pure
/// half of Linux's `rmi_f30_map_gpios` (`rmi_f30.c:223`).
///
/// A line is a button only when its ctrl2 direction bit is 0
/// (input mode) AND its ctrl3 data bit is 1 (actual button);
/// anything else — LED lines, output GPIOs, unconnected lines —
/// stays `F30_KEY_RESERVED`. Valid lines map in order to
/// BTN_LEFT, BTN_RIGHT, BTN_MIDDLE; a 4th+ valid line stays
/// reserved (see the module note above). With no GPIO the map
/// is empty. Short ctrl slices fail closed: a line whose
/// direction/data byte is missing is not a button.
pub fn f30_build_key_map(query: &F30Query, ctrl2: &[u8], ctrl3: &[u8]) -> F30ButtonMap {
    let mut out = F30ButtonMap::default();
    if !query.has_gpio() {
        return out;
    }
    const CODES: [u16; 3] = [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE];
    let lines = (query.gpio_led_count as usize).min(F30_MAX_MAPPED_LINES);
    for i in 0..lines {
        let byte = i / 8;
        let bit = i % 8;
        let is_input = ctrl2
            .get(byte)
            .map(|b| b & (1 << bit) == 0)
            .unwrap_or(false);
        let is_button = ctrl3
            .get(byte)
            .map(|b| b & (1 << bit) != 0)
            .unwrap_or(false);
        if !is_input || !is_button {
            continue;
        }
        let mapped = out.count as usize;
        if mapped >= CODES.len() {
            // 4th+ valid line: Linux maps it to BTN_SIDE /
            // BTN_EXTRA / BTN_FORWARD (or to F$03 with
            // trackstick platform data) — no NARF emission path
            // yet, so it stays reserved rather than aliasing a
            // button the pump cannot report.
            continue;
        }
        out.map[i] = CODES[mapped];
        out.count += 1;
    }
    out
}

// ── F$11 / F$12 sensor-maximum queries ─────────────────────────────
//
// Linux references:
//   * `drivers/input/rmi4/rmi_f11.c` — Query 1 finger count
//     (`rmi_f11_get_query_parameters`, `f11_2d_construct_data`)
//     and the control-register sensor maxima
//     (`F11_CTRL_SENSOR_MAX_X_POS_OFFSET` 6 /
//     `F11_CTRL_SENSOR_MAX_Y_POS_OFFSET` 8, read in
//     `rmi_f11_initialize`).
//   * `drivers/input/rmi4/rmi_f12.c` — Query 0 descriptor flag,
//     the three register descriptors (`rmi_f12_probe`), the
//     Control-8 sensor tuning (`rmi_f12_read_sensor_tuning`)
//     and the Data-1 object count (`sensor->nbr_fingers =
//     item->num_subpackets`).
//   * `drivers/input/rmi4/rmi_driver.c` — the register-descriptor
//     wire format (`rmi_read_register_desc`): one size byte, a
//     presence packet register (all bytes at one RMI address),
//     then the structure packet at the next address. The
//     presence register is a *packet* register — its bytes share
//     a single RMI address and the structure follows at
//     presence_address + 1 (upstream revert of the incorrect
//     `presence_address + presence_size` calculation, June 2026).
//
// One deliberate divergence from Linux: a descriptor/query
// failure here never fails the probe. Linux returns -ENODEV
// when F$12 has no register descriptors; we fall back to the
// previous placeholder values (5 objects/fingers, field-width
// axis ranges) so a descriptor quirk on one touchpad cannot
// brick the device. The probe fields stay `None` and every
// consumer uses the same defaults the pumps used before.
//
// Object-type enable bits: Linux exposes no F$12
// object-type-enable register — object types arrive per object
// in F$12 Data 1 byte 0 and are dispatched on by
// `F12Object::is_touching_finger` (see `f12_object`). The
// issue's "object-type enable bits" sub-item is therefore not
// decoded: there is no grounded layout for it in `rmi_f12.c`
// or the S3402 product spec, and inventing one would be a
// fabrication. If the RMI4 specification names such a register,
// it can be added against that passage.

/// F$11 Query 1 finger-count field mask (Linux
/// `RMI_F11_NR_FINGERS_MASK` in `rmi_f11.c`).
pub const F11_QUERY_NR_FINGERS_MASK: u8 = 0x07;

/// F$11 control-register offsets of the sensor-maximum
/// positions (Linux `F11_CTRL_SENSOR_MAX_X_POS_OFFSET` /
/// `F11_CTRL_SENSOR_MAX_Y_POS_OFFSET` in `rmi_f11.c`). Each
/// maximum is a little-endian u16 at `control_base + offset`.
pub const F11_CTRL_SENSOR_MAX_X_POS_OFFSET: u16 = 6;
pub const F11_CTRL_SENSOR_MAX_Y_POS_OFFSET: u16 = 8;

/// F$12 Query 0 bit: the device carries register descriptors
/// (Linux `rmi_f12_probe`: `!(buf & BIT(0))` → -ENODEV).
pub const F12_QUERY_HAS_DESCRIPTORS: u8 = 1 << 0;

/// F$12 Control register 8: sensor tuning — subpacket 0 is the
/// sensor maximum X/Y (Linux `rmi_f12_read_sensor_tuning`).
pub const F12_CTRL_SENSOR_TUNING: u8 = 8;

/// F$12 Data register 1: sensed objects — `num_subpackets` is
/// the maximum reported object count (Linux `rmi_f12_probe`:
/// `sensor->nbr_fingers = item->num_subpackets`).
pub const F12_DATA_OBJECT_DATA: u8 = 1;

/// Largest presence register a descriptor may carry (Linux
/// `rmi_read_register_desc`: `size_presence_reg > 35` → -EIO).
pub const RMI_REG_DESC_PRESENCE_MAX: usize = 35;

/// Largest register-descriptor structure this parser reads.
/// Linux imposes no cap (it `kzalloc`s `struct_size`); real
/// F$12 descriptors are tens of bytes, so 512 is generous
/// headroom and bounds a lying `struct_size` from allocating
/// an unbounded buffer.
pub const RMI_REG_DESC_STRUCT_MAX: usize = 512;

/// Subpacket-map width in bits (Linux
/// `RMI_REG_DESC_SUBPACKET_BITS` = 37 bytes × 8).
pub const RMI_REG_DESC_SUBPACKET_BITS: usize = 296;

/// Largest F$12 data packet Linux accepts (1 MiB, `SZ_1M` in
/// `rmi_f12_probe`: `pkt_size > SZ_1M` → `-EINVAL`).
pub const RMI_F12_DATA_PACKET_MAX: usize = 1 << 20;

/// Fallback sensor values. Before issue #2778 these were what
/// the pumps ran on when a sensor decode failed; the probes no
/// longer bind a sensor on decode failure (the function is
/// dropped, and the probe fails when no 2D sensor is left), so
/// these survive only as the accessors' last-resort defaults
/// for a probe field that is `None` — unreachable for a
/// function the probe kept, kept so a partially-built probe
/// still yields a usable value instead of panicking.
pub const RMI4_FALLBACK_MAX_COUNT: usize = 5;
pub const RMI4_FALLBACK_F11_MAX: u16 = 0x0FFF;
pub const RMI4_FALLBACK_F12_MAX: u16 = 0xFFFF;

/// Decoded F$11 sensor limits: the sensor-maximum X/Y from
/// Control registers 6/8 and the finger count from Query 1.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F11SensorInfo {
    pub max_x: u16,
    pub max_y: u16,
    pub max_fingers: usize,
}

impl F11SensorInfo {
    /// Finger count from F$11 Query 1 (Linux
    /// `rmi_f11_get_query_parameters`: `nr_fingers = query_buf[0]
    /// & RMI_F11_NR_FINGERS_MASK`; `f11_2d_construct_data`:
    /// `nbr_fingers = nr_fingers == 5 ? 10 : nr_fingers + 1`).
    pub fn fingers_from_query1(query1: u8) -> usize {
        let nr = query1 & F11_QUERY_NR_FINGERS_MASK;
        if nr == 5 {
            10
        } else {
            nr as usize + 1
        }
    }
}

/// Decoded F$12 sensor limits: the sensor-maximum X/Y from
/// Control 8 and the maximum reported object count from the
/// Data-1 descriptor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F12SensorInfo {
    pub max_x: u16,
    pub max_y: u16,
    pub max_objects: usize,
}

/// One packet register from an RMI4 register descriptor
/// (Linux `struct rmi_register_desc_item` in `rmi_driver.h`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RmiRegDescItem {
    /// Register number within its block (query / control /
    /// data).
    pub reg: u8,
    /// Register size in bytes.
    pub reg_size: usize,
    /// Number of subpackets the register carries
    /// (`num_subpackets` — for F$12 Data 1, the maximum
    /// reported object count).
    pub num_subpackets: u16,
    /// Subpacket presence map, bit `n` = subpacket `n` present
    /// (Linux `subpacket_map`, 296 bits).
    subpacket_map: [u64; 5],
}

impl RmiRegDescItem {
    /// Whether subpacket `n` is present in this register
    /// (Linux `rmi_register_desc_has_subpacket`).
    pub fn has_subpacket(&self, subpacket: u8) -> bool {
        let bit = subpacket as usize;
        if bit >= RMI_REG_DESC_SUBPACKET_BITS {
            return false;
        }
        (self.subpacket_map[bit / 64] >> (bit % 64)) & 1 != 0
    }
}

/// A parsed RMI4 register descriptor: the packet registers of
/// one kind (query / control / data) present on the device, in
/// ascending register order (Linux `struct
/// rmi_register_descriptor`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RmiRegDescriptor {
    pub items: Vec<RmiRegDescItem>,
}

impl RmiRegDescriptor {
    /// The descriptor item for register `reg`, if present.
    pub fn item(&self, reg: u8) -> Option<&RmiRegDescItem> {
        self.items.iter().find(|i| i.reg == reg)
    }

    /// Byte offset of register `reg` within its register block:
    /// the sum of the sizes of the registers before it (Linux
    /// `rmi_register_desc_calc_reg_offset`). `None` when the
    /// register is absent.
    pub fn reg_offset(&self, reg: u8) -> Option<usize> {
        let mut offset = 0usize;
        for item in &self.items {
            if item.reg == reg {
                return Some(offset);
            }
            offset += item.reg_size;
        }
        None
    }

    /// Total size in bytes of every register in this descriptor
    /// (Linux `rmi_register_desc_calc_size`): the F$12 data
    /// packet size. Linux fails F$12 probe when it exceeds 1 MiB
    /// (`rmi_f12.c:800`, `pkt_size > SZ_1M` → `-EINVAL`).
    pub fn total_size(&self) -> u64 {
        self.items.iter().map(|i| i.reg_size as u64).sum()
    }
}

/// Split a descriptor presence block into the structure size
/// and the presence-bitmap start (Linux
/// `rmi_read_register_desc`: `buf[0] == 0` means the structure
/// size is the little-endian u16 in `buf[1..3]` and the bitmap
/// starts at `buf[3]`; otherwise the size is `buf[0]` and the
/// bitmap starts at `buf[1]`).
pub fn register_descriptor_header(presence: &[u8]) -> Result<(usize, usize), Rmi4Error> {
    if presence.is_empty() {
        return Err(Rmi4Error::Short);
    }
    if presence[0] == 0 {
        if presence.len() < 3 {
            return Err(Rmi4Error::Short);
        }
        Ok((u16::from_le_bytes([presence[1], presence[2]]) as usize, 3))
    } else {
        Ok((presence[0] as usize, 1))
    }
}

/// Parse a register descriptor from its presence block and its
/// structure bytes (Linux `rmi_read_register_desc`, structure
/// half). The presence bitmap lists the registers present, in
/// ascending order; each structure entry is a register size
/// (one byte, or `0` + little-endian u16, or `0` + `0x0000` +
/// little-endian u32) followed by subpacket-map bytes of 7 bits
/// each, bit 7 set = another map byte follows.
///
/// Short-structure tolerance (upstream, June 2026 — some
/// touchpads report a structure size too small for the number
/// of registers claimed): an entry that runs past the end of
/// the structure is dropped, along with the entries after it,
/// instead of failing the whole parse.
pub fn parse_register_descriptor(
    presence: &[u8],
    structure: &[u8],
) -> Result<RmiRegDescriptor, Rmi4Error> {
    let (_struct_size, bitmap_start) = register_descriptor_header(presence)?;
    // Registers present, ascending: bit `b` of bitmap byte `i`
    // is register `(i - bitmap_start) * 8 + b`.
    let mut regs: Vec<u8> = Vec::new();
    for (i, byte) in presence.iter().enumerate().skip(bitmap_start) {
        for b in 0..8 {
            if byte & (1 << b) != 0 {
                let reg = (i - bitmap_start) * 8 + b;
                if reg < 256 {
                    regs.push(reg as u8);
                }
            }
        }
    }
    let mut items = Vec::with_capacity(regs.len());
    let mut offset = 0usize;
    for reg in regs {
        // Register size: 1 byte, or 0 + LE16, or 0 + 0x0000 +
        // LE32 (Linux `rmi_read_register_desc`).
        if offset >= structure.len() {
            break;
        }
        let mut reg_size = structure[offset] as usize;
        offset += 1;
        if reg_size == 0 {
            if offset + 2 > structure.len() {
                break;
            }
            reg_size = u16::from_le_bytes([structure[offset], structure[offset + 1]]) as usize;
            offset += 2;
        }
        if reg_size == 0 {
            if offset + 4 > structure.len() {
                break;
            }
            reg_size = u32::from_le_bytes([
                structure[offset],
                structure[offset + 1],
                structure[offset + 2],
                structure[offset + 3],
            ]) as usize;
            offset += 4;
        }
        if reg_size == 0 {
            // A zero-size register is unparseable — stop here,
            // as with a short structure.
            break;
        }
        // Subpacket map: 7 bits per byte, bit 7 = continue.
        let mut map = [0u64; 5];
        let mut map_offset = 0usize;
        let mut complete = false;
        while offset < structure.len() {
            let byte = structure[offset];
            offset += 1;
            for b in 0..7 {
                if byte & (1 << b) != 0 && map_offset < RMI_REG_DESC_SUBPACKET_BITS {
                    map[map_offset / 64] |= 1 << (map_offset % 64);
                }
                map_offset += 1;
            }
            if byte & 0x80 == 0 {
                complete = true;
                break;
            }
        }
        if !complete {
            break;
        }
        let num_subpackets = map.iter().map(|w| w.count_ones() as u16).sum::<u16>();
        items.push(RmiRegDescItem {
            reg,
            reg_size,
            num_subpackets,
            subpacket_map: map,
        });
    }
    Ok(RmiRegDescriptor { items })
}

/// Read one register descriptor from the device at RMI address
/// `addr` (Linux `rmi_read_register_desc`): 1 size byte at
/// `addr`, the presence packet (`size` bytes, all at the single
/// packet address `addr + 1`), then the structure packet at
/// `addr + 2`. Each F$12 descriptor occupies three RMI
/// addresses this way, which is why Linux advances
/// `query_addr` by 3 between the query/control/data
/// descriptors in `rmi_f12_probe`.
pub fn read_register_descriptor(
    transport: &mut dyn Rmi4Transport,
    addr: u16,
) -> Result<RmiRegDescriptor, TransportError> {
    let mut size = [0u8; 1];
    transport.read_block(addr, &mut size)?;
    let presence_len = size[0] as usize;
    if presence_len > RMI_REG_DESC_PRESENCE_MAX {
        return Err(TransportError::Protocol);
    }
    if presence_len == 0 {
        return Ok(RmiRegDescriptor::default());
    }
    let mut presence = alloc::vec![0u8; presence_len];
    transport.read_block(addr + 1, &mut presence)?;
    let (struct_size, _) =
        register_descriptor_header(&presence).map_err(|_| TransportError::Protocol)?;
    if struct_size > RMI_REG_DESC_STRUCT_MAX {
        return Err(TransportError::Protocol);
    }
    let mut structure = alloc::vec![0u8; struct_size];
    transport.read_block(addr + 2, &mut structure)?;
    parse_register_descriptor(&presence, &structure).map_err(|_| TransportError::Protocol)
}

/// Decode the F$12 Control-8 sensor-tuning subpacket 0: the
/// sensor maximum X/Y as two little-endian u16s (Linux
/// `rmi_f12_read_sensor_tuning`: `sensor->max_x =
/// (buf[offset + 1] << 8) | buf[offset]`, same for Y).
/// Returns `None` when subpacket 0 is absent or the block is
/// shorter than the 4 maximum bytes.
pub fn decode_f12_sensor_tuning(item: &RmiRegDescItem, ctrl8: &[u8]) -> Option<(u16, u16)> {
    if !item.has_subpacket(0) || ctrl8.len() < 4 {
        return None;
    }
    Some((
        u16::from_le_bytes([ctrl8[0], ctrl8[1]]),
        u16::from_le_bytes([ctrl8[2], ctrl8[3]]),
    ))
}

/// Why an F$11/F$12 sensor decode failed (issue #2778).
/// Linux `rmi_f12_probe` (`rmi_f12.c`) and `rmi_f11_initialize`
/// (`rmi_f11.c`) fail the function probe for each of these;
/// NARF drops the function from the probe instead and fails
/// the whole probe only when no 2D sensor is left.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SensorDecodeError {
    /// A query/control/descriptor read itself failed (bus error).
    /// Linux: the read error propagates out of the probe.
    ReadFailed,
    /// F$12 Query 0 says the device has no register descriptors.
    /// Linux: `-ENODEV` (`rmi_f12.c:746`).
    NoDescriptors,
    /// A register-descriptor read or parse failed. Linux reads
    /// all three descriptors and fails the probe on any error
    /// (`rmi_f12_read_register_descs`).
    DescriptorInvalid,
    /// F$12 Control 8 (sensor tuning) is missing or oversize
    /// (> 15 bytes). Linux: `-ENODEV` (`rmi_f12.c:202`,`:218`).
    TuningInvalid,
    /// The Control-8 tuning bytes carry no sensor maxima
    /// (subpacket 0 absent or fewer than 4 bytes). Linux leaves
    /// the maxima at 0 and still binds; NARF drops the sensor
    /// instead — a 0-range sensor cannot produce meaningful
    /// absolute coordinates, and the placeholder must not
    /// survive (see `f12_sensor_from_descriptors`).
    TuningUndecodable,
    /// The F$12 data packet exceeds 1 MiB. Linux: `-EINVAL`
    /// (`rmi_f12.c:800`).
    DataPacketTooLarge,
    /// F$12 Data 1 is missing, empty, or declares more than 255
    /// objects. Linux fails the probe only on > 255 (`-EINVAL`,
    /// `rmi_f12.c:897`); a missing or empty Data 1 binds with
    /// zero fingers there, while NARF drops the sensor — a
    /// sensor that reports no objects cannot report touch, and
    /// the 5-object placeholder must not survive.
    Data1Invalid,
}

/// Validate parsed F$12 descriptors + Control-8 bytes against
/// Linux `rmi_f12_probe` (`rmi_f12.c`, v7.4-rc5) and build the
/// sensor info. Shared by the sync decode below and the HID
/// async decode so both transports enforce the same rules. The
/// caller reads the Control-8 bytes first (it needs the
/// register size to size the read); this function re-checks
/// the item so a direct caller cannot slip an unchecked
/// descriptor past it.
pub fn f12_sensor_from_descriptors(
    ctrl_desc: &RmiRegDescriptor,
    data_desc: &RmiRegDescriptor,
    ctrl8: &[u8],
) -> Result<F12SensorInfo, SensorDecodeError> {
    // Data packet size is the data descriptor's total size
    // (Linux `rmi_register_desc_calc_size`); over 1 MiB the
    // device is lying about its registers.
    if data_desc.total_size() > RMI_F12_DATA_PACKET_MAX as u64 {
        return Err(SensorDecodeError::DataPacketTooLarge);
    }
    let item = ctrl_desc
        .item(F12_CTRL_SENSOR_TUNING)
        .ok_or(SensorDecodeError::TuningInvalid)?;
    if item.reg_size > 15 {
        return Err(SensorDecodeError::TuningInvalid);
    }
    let (max_x, max_y) =
        decode_f12_sensor_tuning(item, ctrl8).ok_or(SensorDecodeError::TuningUndecodable)?;
    let data1 = data_desc
        .item(F12_DATA_OBJECT_DATA)
        .ok_or(SensorDecodeError::Data1Invalid)?;
    if data1.num_subpackets == 0 || data1.num_subpackets > 255 {
        return Err(SensorDecodeError::Data1Invalid);
    }
    Ok(F12SensorInfo {
        max_x,
        max_y,
        // Clamped to the pump's fixed slot table (Linux
        // allocates `nbr_fingers` slots dynamically; our
        // `Rmi4PumpState` holds `RMI4_PUMP_MAX_SLOTS`). The
        // >10-object clamp is issue #2787's, not this one.
        max_objects: (data1.num_subpackets as usize).min(RMI4_PUMP_MAX_SLOTS),
    })
}

/// Decode the F$11 sensor limits over a synchronous transport:
/// Query 1 (finger count) plus the control-register sensor
/// maxima. Any failed read fails the decode (issue #2778):
/// Linux `rmi_f11_initialize` (`rmi_f11.c`) fails the
/// function probe when the query, the control-register, or
/// either sensor-maximum read fails, and the caller drops the
/// F$11 function instead of running on placeholder maxima.
/// The maxima are taken verbatim, as Linux takes
/// `max_x_pos`/`max_y_pos` verbatim (`DEFAULT_XY_MAX` is
/// defined but unused in `rmi_f11.c`).
pub fn decode_f11_sensor(
    transport: &mut dyn Rmi4Transport,
    f11: &PdtEntry,
) -> Result<F11SensorInfo, SensorDecodeError> {
    let mut query1 = [0u8; 1];
    transport
        .read_block(f11.query_base as u16 + 1, &mut query1)
        .map_err(|_| SensorDecodeError::ReadFailed)?;
    // Control registers 6..9 hold the maxima (two LE u16s in
    // one 4-byte read at control_base + 6; Linux reads X and Y
    // as two 2-byte reads and fails the probe when either
    // fails — one 4-byte read failing is the same outcome).
    let mut ctrl = [0u8; 4];
    transport
        .read_block(
            f11.control_base as u16 + F11_CTRL_SENSOR_MAX_X_POS_OFFSET,
            &mut ctrl,
        )
        .map_err(|_| SensorDecodeError::ReadFailed)?;
    Ok(F11SensorInfo {
        max_x: u16::from_le_bytes([ctrl[0], ctrl[1]]),
        max_y: u16::from_le_bytes([ctrl[2], ctrl[3]]),
        max_fingers: F11SensorInfo::fingers_from_query1(query1[0]),
    })
}

/// Decode the F$12 sensor limits over a synchronous transport:
/// the Query-0 descriptor flag, the control + data register
/// descriptors, the Control-8 sensor tuning (maxima) and the
/// Data-1 object count. Any failed step fails the decode
/// (issue #2778) — Linux would fail the function probe here
/// (`rmi_f12_probe`: no-descriptor bit → `-ENODEV`,
/// descriptor read failure → error, missing/oversize ctrl8 →
/// `-ENODEV`, data packet > 1 MiB or Data 1 > 255 objects →
/// `-EINVAL`), and the caller drops the F$12 function instead
/// of running on placeholder maxima. The query descriptor
/// itself is never consumed after parsing — Linux reads it, we
/// skip it: its read outcome cannot change the sensor, and
/// the control + data descriptor reads cover the same block.
pub fn decode_f12_sensor(
    transport: &mut dyn Rmi4Transport,
    f12: &PdtEntry,
) -> Result<F12SensorInfo, SensorDecodeError> {
    let mut query0 = [0u8; 1];
    transport
        .read_block(f12.query_base as u16, &mut query0)
        .map_err(|_| SensorDecodeError::ReadFailed)?;
    if (query0[0] & F12_QUERY_HAS_DESCRIPTORS) == 0 {
        return Err(SensorDecodeError::NoDescriptors);
    }
    // Descriptors live at query_base + 1 (query), + 4
    // (control), + 7 (data), three RMI addresses apart (Linux
    // `rmi_f12_probe`). The query descriptor itself is never
    // consumed after parsing — Linux reads it, we skip it.
    let ctrl_desc = read_register_descriptor(transport, f12.query_base as u16 + 4)
        .map_err(|_| SensorDecodeError::DescriptorInvalid)?;
    let data_desc = read_register_descriptor(transport, f12.query_base as u16 + 7)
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
    transport
        .read_block(
            f12.control_base as u16 + offset as u16,
            &mut buf[..item.reg_size],
        )
        .map_err(|_| SensorDecodeError::ReadFailed)?;
    f12_sensor_from_descriptors(&ctrl_desc, &data_desc, &buf[..item.reg_size])
}

// ── Transport abstraction ──────────────────────────────────────────
//
// Every concrete RMI4 driver (hid-rmi, smbus-rmi, future i2c-rmi)
// boils down to "I can read N bytes from RMI4 register address
// A" and "I can write N bytes to register address A" plus a
// notification path for ATTN reports. We model the synchronous
// register-side as a trait.

/// Errors that bubble out of any RMI4 transport.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// Underlying bus reported a short transfer (USB STALL, I2C
    /// NAK before all bytes arrived, etc.).
    Short,
    /// Bus timeout — for HID, the read-data report never came
    /// back. Retried by the transport before bubbling up.
    Timeout,
    /// Bus-level protocol error — checksum bad, framing bad,
    /// state machine wedged.
    Protocol,
    /// The transport hasn't been brought up yet (probe didn't
    /// run, or the device was unplugged).
    NotReady,
}

/// One-shot register-window API. Implementors page-switch as
/// needed under the hood — the RMI4 address space is 16-bit but
/// some buses (SMBus, classic HID) tunnel through 8-bit pages.
pub trait Rmi4Transport {
    /// Read `dst.len()` bytes from RMI4 register `addr`.
    fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError>;
    /// Write `src` bytes to RMI4 register `addr`.
    fn write_block(&mut self, addr: u16, src: &[u8]) -> Result<(), TransportError>;
    /// Drop the host-side transport state a device reset
    /// invalidates (issue #2774). The device flushes its own
    /// state on reset — the SMBus v2 mapping table, the cached
    /// page-select — and a host that keeps driving the stale
    /// copy issues transfers against the wrong registers.
    /// Linux: `rmi_smb_clear_state` (`rmi_smbus.c:223`) memsets
    /// the mapping table on reset; the HID transport drops its
    /// page cache the same way. The default is a no-op for
    /// transports that keep no such state.
    fn reset_transport(&mut self) {}
}

// ── F$01 reset detection + recovery (issue #2774) ─────────────────
//
// Linux (`drivers/input/rmi4/`, v7.4-rc5 `fe6ff8d5`):
//   * `rmi_f01_attention` (`rmi_f01.c:682`) reads the F$01 device
//     status on every F$01-source ATTN, warns on bootloader mode,
//     and invokes the reset handler on UNCONFIGURED (`:700`);
//     `rmi_f01_probe` (`:383`) fails probe on unconfigured status
//     (`:562`).
//   * `rmi_driver_reset_handler` (`rmi_driver.c:429`) re-reads the
//     IRQ mask and re-applies per-function config (reset +
//     config requests); `rmi_initial_reset` (`:837`) issues the
//     reset command (`RMI_DEVICE_RESET_CMD` 0x01, `:34`) at probe
//     and waits `DEFAULT_RESET_DELAY_MS` 100 ms (`:35`).
//   * `rmi_smb_reset` (`rmi_smbus.c:260`) clears the mapping
//     table + re-enables SMBus mode; `rmi_hid_reset`
//     (`hid-rmi.c:507`) re-sets ATTN mode + the core reset
//     handler.
//
// NARF's shape mirrors that, minus the pieces NARF does not own:
// NARF holds no host-side IRQ mask (the interrupt map is derived
// from the PDT, which survives a reset, and NARF never programs
// the F$01 IRQ-enable mask at `control_base + 1`), so the
// "re-read the IRQ mask" step has no NARF counterpart — the
// re-applied config is the F$01 control byte, the only config
// NARF writes. Likewise NARF issues the reset command only when
// F$01 status actually reports a reset at bring-up, not
// unconditionally at probe: the probe is synchronous (no delay
// available) and a 100 ms stall on every healthy bind buys
// nothing the status check does not already cover.

/// F$01 command-register value that resets the device (Linux
/// `RMI_DEVICE_RESET_CMD`, `rmi_driver.c:34`).
pub const RMI_DEVICE_RESET_CMD: u8 = 0x01;

/// Delay a resetting device needs before it answers again
/// (Linux `DEFAULT_RESET_DELAY_MS`, `rmi_driver.c:35`). The
/// async pumps sleep this long after a bring-up reset; the
/// synchronous ATTN recovery path needs no delay — the device
/// reset itself before asserting ATTN, so it is already alive
/// enough to take the re-applied config (as in Linux's reset
/// handler, which reconfigures immediately).
pub const RMI_DEFAULT_RESET_DELAY_MS: u64 = 100;

/// Read the F$01 device-status byte (`data_base + 0`, app notes
/// §4.5.5) over the transport.
pub fn read_f01_status(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<F01DeviceStatus, TransportError> {
    let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    let mut buf = [0u8; 1];
    transport.read_block(f01.data_base as u16, &mut buf)?;
    Ok(F01DeviceStatus::decode(buf[0]))
}

/// Issue the F$01 reset command (Linux `rmi_initial_reset`):
/// write `RMI_DEVICE_RESET_CMD` to the F$01 command base.
/// F$01 always lives on page 0, so the command base is used
/// as-is (Linux: `pdt->page_start + pdt->command_base_addr`).
pub fn issue_f01_reset(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
    let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    transport.write_block(f01.command_base as u16, &[RMI_DEVICE_RESET_CMD])
}

/// Re-apply the F$01 device-control byte (sleep normal,
/// `CONFIGURED`) — the "host has configured the device"
/// handshake Linux's `rmi_f01_config` (`rmi_f01.c:584`) performs,
/// and the whole of the per-function config NARF owns.
pub fn apply_f01_config(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
    let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    let ctrl = f01_device_control_byte(F01_SLEEP_NORMAL, true, false);
    transport.write_block(f01.control_base as u16, &[ctrl])
}

/// Recover from a spontaneous device reset (Linux
/// `rmi_driver_reset_handler`): drop the host-side transport
/// state the reset flushed, release the pump's stale contacts
/// (the device forgot every finger; the host must surface the
/// lifts instead of tracking ghosts), and re-apply the F$01
/// config. Returns the number of release (`Up`) events pushed.
/// The reset command itself is NOT re-issued here — the device
/// already reset itself; Linux's handler likewise reconfigures
/// without resetting again.
pub fn recover_from_reset(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
    state: &mut Rmi4PumpState,
    node: Option<&DeviceNode>,
) -> Result<usize, TransportError> {
    transport.reset_transport();
    let released = state.release_all(node, probe.sensor_bounds());
    apply_f01_config(transport, probe)?;
    Ok(released)
}

// ── Page Description Table walk ────────────────────────────────────
//
// Linux: `drivers/input/rmi4/rmi_driver.c` `rmi_scan_pdt_page()`
// (around line 990 in the version we shipped — exact line moves
// across LTS branches). Walks `0x00E9` down to `0x0010` in
// `PDT_ENTRY_SIZE`-byte chunks.

/// Lowest PDT slot offset (Synaptics public app notes §4.4).
pub const PDT_FIRST_SLOT_OFFSET: u16 = 0x0010;

/// Walk the Page Description Table on the given page, returning
/// every non-empty function entry it finds. Walks high-to-low
/// the way the silicon orders entries.
///
/// `transport.read_block` handles paging — the caller is
/// responsible for ensuring `page` is what the transport's
/// page-tracking state expects.
pub fn walk_pdt_page(
    transport: &mut dyn Rmi4Transport,
    page: u8,
) -> Result<Vec<PdtEntry>, TransportError> {
    let mut out = Vec::new();
    let mut offset = PDT_LAST_SLOT_OFFSET;
    let mut buf = [0u8; PDT_ENTRY_SIZE];
    let base = (page as u16) << 8;
    while offset >= PDT_FIRST_SLOT_OFFSET {
        transport.read_block(base + offset, &mut buf)?;
        // `PdtEntry::decode` returns Ok(None) for an empty slot
        // (function_number == 0x00 or 0xFF). We stop on 0x00
        // (end-of-table marker) per §4.4; 0xFF means "no
        // function this slot" and we keep walking.
        if buf[5] == 0x00 {
            break;
        }
        match PdtEntry::decode(&buf) {
            Ok(Some(entry)) => out.push(entry),
            Ok(None) => {} // 0xFF empty slot — skip and continue.
            Err(_) => break,
        }
        // Step to the next slot. Underflow protection — the
        // walk terminates at 0x0010.
        if offset < PDT_FIRST_SLOT_OFFSET + PDT_ENTRY_SIZE as u16 {
            break;
        }
        offset -= PDT_ENTRY_SIZE as u16;
    }
    Ok(out)
}

/// Look up the first PDT entry matching `function_number` in a
/// previously walked table. Returns `None` when the silicon
/// doesn't expose that function.
pub fn find_function(table: &[PdtEntry], function_number: u8) -> Option<&PdtEntry> {
    table.iter().find(|e| e.function_number == function_number)
}

// ── Shared device probe (HID + SMBus) ─────────────────────────────
//
// Both transports run the same probe — PDT walk on page 0, F$01
// product-info query, locate the 2D sensor (F$11 or F$12) and the
// F$30 buttons — and both need the same interrupt-source map, so
// it lives here once instead of once per transport.

/// One probed RMI4 device: the page-0 PDT plus the functions the
/// pump needs, resolved once at bind time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rmi4DeviceProbe {
    pub table: Vec<PdtEntry>,
    pub product: F01ProductInfo,
    pub f11: Option<PdtEntry>,
    pub f12: Option<PdtEntry>,
    pub f30: Option<PdtEntry>,
    /// GPIO/LED line count from the F$30 query (0 when the device
    /// has no F$30 function or the query read failed — the button
    /// reader then defaults to a 1-byte bitmap).
    pub f30_gpio_count: u8,
    /// Per-GPIO key map from the F$30 validity filter (issue
    /// #2782): ctrl2 direction + ctrl3 data decide which lines
    /// are buttons, mapped in order to BTN_LEFT / BTN_RIGHT /
    /// BTN_MIDDLE. Empty (all reserved) when the device has no
    /// F$30 function, no GPIO, or the control-register read
    /// failed — the pump then emits no buttons rather than
    /// guessing from the raw bitmap.
    pub f30_buttons: F30ButtonMap,
    /// Decoded F$11 sensor limits (`None` when the device has
    /// no F$11 function or the query/control reads failed —
    /// consumers use the fallback values then).
    pub f11_sensor: Option<F11SensorInfo>,
    /// Decoded F$12 sensor limits (`None` when the device has
    /// no F$12 function or no register descriptor parsed).
    pub f12_sensor: Option<F12SensorInfo>,
    /// `(function_number, interrupt-source bitmask)` in PDT scan
    /// order — see [`build_interrupt_map`].
    pub interrupt_map: Vec<(u8, u8)>,
}

impl Rmi4DeviceProbe {
    /// Interrupt-source bitmask owned by `function_number`
    /// (0 when the function is absent or owns no sources).
    pub fn source_mask_for(&self, function_number: u8) -> u8 {
        self.interrupt_map
            .iter()
            .find(|(f, _)| *f == function_number)
            .map(|(_, m)| *m)
            .unwrap_or(0)
    }

    /// Function owning interrupt-source bit `bit`, if any.
    pub fn function_for_source(&self, bit: u8) -> Option<u8> {
        self.interrupt_map
            .iter()
            .find(|(_, m)| m & (1 << bit) != 0)
            .map(|(f, _)| *f)
    }

    /// Maximum F$11 fingers the sensor reports. A function the
    /// probe kept always decoded (issue #2778 drops a function
    /// whose decode fails); the 5 is a last-resort default for
    /// a `None` field, not a value any bound sensor runs on.
    pub fn f11_max_fingers(&self) -> usize {
        self.f11_sensor
            .map(|s| s.max_fingers)
            .unwrap_or(RMI4_FALLBACK_MAX_COUNT)
    }

    /// Maximum F$12 objects the sensor reports (same
    /// last-resort default as `f11_max_fingers`).
    pub fn f12_max_objects(&self) -> usize {
        self.f12_sensor
            .map(|s| s.max_objects)
            .unwrap_or(RMI4_FALLBACK_MAX_COUNT)
    }

    /// Sensor-maximum X/Y: F$12 preferred (a device never
    /// exposes both as its touch sensor). A function the probe
    /// kept always decoded, so the field-width fallbacks below
    /// only cover a probe field that is `None` — unreachable
    /// for a kept function, kept so a partially-built probe
    /// still yields a usable value.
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

    /// Number of mapped F$30 buttons (0 when the device has no
    /// F$30 function, no GPIO, or no valid button line — see
    /// [`F30ButtonMap`]).
    pub fn f30_button_count(&self) -> usize {
        self.f30_buttons.button_count()
    }

    /// Simultaneous-contact slots for the caps: the decoded
    /// object/finger count of whichever sensor is present.
    pub fn sensor_slots(&self) -> usize {
        if self.f12.is_some() {
            self.f12_max_objects()
        } else {
            self.f11_max_fingers()
        }
    }

    /// Axis ranges the shared pump normalises contacts against.
    pub fn sensor_bounds(&self) -> Rmi4PumpBounds {
        let (max_x, max_y) = self.sensor_axis_maxima();
        Rmi4PumpBounds {
            x_min: 0,
            x_max: max_x as i32,
            y_min: 0,
            y_max: max_y as i32,
        }
    }
}

/// Assign interrupt-source bits to PDT entries in scan order:
/// the first entry's sources take the lowest bits, the next
/// entry follows, and so on (Linux `rmi_driver.c` assigns
/// sources in the same scan order). Only the first 8 sources are
/// mapped — the F$01 interrupt-status registers beyond the first
/// byte belong to functions no laptop touchpad exposes, and the
/// ATTN bitmap the HID transport decodes is one byte.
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

/// Probe a device over a synchronous transport: walk the page-0
/// PDT, read the F$01 product-info query block, and resolve the
/// 2D sensor + F$30 entries. Fails when the device has no F$01
/// or no 2D sensor — the caller then falls back to generic HID
/// routing (or, for SMBus, declines the device). A 2D sensor
/// whose limits fail to decode is dropped from the probe
/// (issue #2778; Linux fails that function probe instead of
/// binding it on placeholder maxima), and the probe fails
/// when no usable 2D sensor is left.
pub fn probe_device(transport: &mut dyn Rmi4Transport) -> Result<Rmi4DeviceProbe, TransportError> {
    let table = walk_pdt_page(transport, 0)?;
    let f01 = find_function(&table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    let product = read_f01_product_info(transport, f01.query_base as u16)?;
    let f11 = find_function(&table, F11_2D_TOUCHPAD).copied();
    let f12 = find_function(&table, F12_2D_TOUCHPAD_NEXT).copied();
    let f30 = find_function(&table, F30_GPIO_LED).copied();
    if f11.is_none() && f12.is_none() {
        return Err(TransportError::Protocol);
    }
    // F$30 GPIO/LED line count from its query registers (2 bytes
    // at the query base). Defaults to 8 (one button byte) when
    // the function exists but the query read fails, and 0 when
    // there is no F$30 function at all. The per-GPIO key map
    // (issue #2782) is built from the same query plus the ctrl2
    // (direction) / ctrl3 (data) control registers: only lines
    // that are inputs AND actual buttons map to BTN_LEFT /
    // BTN_RIGHT / BTN_MIDDLE. A failed control read falls back
    // to an empty map — the pump emits no buttons rather than
    // guessing from the raw bitmap — the same best-effort shape
    // as the F$11/F$12 sensor fallbacks below.
    let mut f30_gpio_count = if f30.is_some() { 8 } else { 0 };
    let mut f30_buttons = F30ButtonMap::default();
    if let Some(f30e) = &f30 {
        let mut qbuf = [0u8; 2];
        if transport
            .read_block(f30e.query_base as u16, &mut qbuf)
            .is_ok()
        {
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
    // F$11 / F$12 sensor maxima (issue #2778): a failed decode
    // drops that function from the probe — Linux fails the
    // function probe (`rmi_f12_probe` -ENODEV/-EINVAL,
    // `rmi_f11_initialize` error) instead of binding it on
    // placeholder maxima — and the drop is logged so the
    // failure is visible instead of silent. Dropping the entry
    // (not just the sensor info) keeps every consumer honest:
    // the caps, the slot counts, and the ATTN dispatch all key
    // off the entry, so a dropped sensor reports nothing and
    // pumps nothing. The probe fails only when no 2D sensor is
    // left; a device never exposes both sensors, so in practice
    // this is the single-sensor probe failing.
    let mut f11 = f11;
    let mut f12 = f12;
    let f11_sensor = match f11.as_ref() {
        Some(f) => match decode_f11_sensor(transport, f) {
            Ok(info) => Some(info),
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rmi4: dropping F$11 sensor: decode failed ({:?}); Linux refuses this function (rmi_f11_initialize error)",
                    e
                );
                f11 = None;
                None
            }
        },
        None => None,
    };
    let f12_sensor = match f12.as_ref() {
        Some(f) => match decode_f12_sensor(transport, f) {
            Ok(info) => Some(info),
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rmi4: dropping F$12 sensor: decode failed ({:?}); Linux refuses this function (rmi_f12_probe error)",
                    e
                );
                f12 = None;
                None
            }
        },
        None => None,
    };
    if f11.is_none() && f12.is_none() {
        return Err(TransportError::Protocol);
    }
    Ok(Rmi4DeviceProbe {
        table,
        product,
        f11,
        f12,
        f30,
        f30_gpio_count,
        f30_buttons,
        f11_sensor,
        f12_sensor,
        interrupt_map,
    })
}

// ── Shared contact pump (HID + SMBus + Elan) ───────────────────────
//
// Every vendor transport ends the same way: a positional array of
// contacts (slot = index) plus the mapped F$30 button state, published
// as `TouchEvent`s on the global ring and a slot-protocol-B frame
// on the device's evdev node. One implementation keeps the three
// transports' event streams identical.
//
// Linux emits no relative-pointer feed for RMI4 absolute sensors
// (issue #2771): F11 reports relative motion only when the sensor
// is rel-only (`rmi_f11.c::rmi_f11_finger_handler`, abs and rel
// are exclusive branches, rel from the device's own `rel_pos`
// bytes), and F12 never reports its Data9 relative data at all
// (`rmi_f12.c::rmi_f12_attention` processes Data1 only;
// `rmi_f12_config` clears the rel IRQ). The pump therefore emits
// no `PointerEvent`: absolute contacts plus the evdev button
// state are the whole stream, as on Linux; pointer motion for
// these devices is a consumer-side derivation from the absolute
// contacts (the way libinput does it), not a synthesised feed.

/// Maximum simultaneously tracked contacts in the shared RMI4
/// pump. Matches the F$11/F$12 five-finger panels with room for
/// the ten-object F$12 parts.
pub const RMI4_PUMP_MAX_SLOTS: usize = 10;

/// One normalised 2D contact for the shared pump. Coordinates
/// are raw device units; the pump normalises them against the
/// caller's axis ranges for the global ring and passes them raw
/// to the evdev frame (libinput maps them through the caps'
/// `EVIOCGABS` ranges, as the PTP path does).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Rmi4Contact {
    pub present: bool,
    pub x: i32,
    pub y: i32,
    pub pressure: i32,
}

/// Axis ranges the shared pump normalises contacts against.
/// One bound per axis; the pump maps raw device units into the
/// global ring through [`TouchEvent::normalise_axis`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Rmi4PumpBounds {
    pub x_min: i32,
    pub x_max: i32,
    pub y_min: i32,
    pub y_max: i32,
}

/// Per-device pump state shared by the HID, SMBus, and Elan
/// transports.
#[derive(Debug)]
pub struct Rmi4PumpState {
    slots: [bool; RMI4_PUMP_MAX_SLOTS],
    last_pos: [(i32, i32); RMI4_PUMP_MAX_SLOTS],
    evdev: MtEvdevState,
    last_buttons: (bool, bool, bool),
}

impl Rmi4PumpState {
    pub fn new() -> Self {
        Self {
            slots: [false; RMI4_PUMP_MAX_SLOTS],
            last_pos: [(0, 0); RMI4_PUMP_MAX_SLOTS],
            evdev: MtEvdevState::new(RMI4_PUMP_MAX_SLOTS),
            last_buttons: (false, false, false),
        }
    }

    /// Pump one frame. `contacts` is positional (index = slot);
    /// entries past [`RMI4_PUMP_MAX_SLOTS`] are dropped.
    /// `buttons` is the (left, right, middle) state from the
    /// probe-time F$30 key map (`None` when the button state is
    /// unknown this frame — no F$30 source fired — the pump then
    /// holds the previous button state instead of synthesising
    /// a release). Returns the number of `TouchEvent`s pushed to
    /// the global ring.
    pub fn pump_contacts(
        &mut self,
        node: Option<&DeviceNode>,
        contacts: &[Rmi4Contact],
        buttons: Option<(bool, bool, bool)>,
        bounds: Rmi4PumpBounds,
    ) -> usize {
        let mut pushed = 0usize;
        let mut updates: Vec<MtContactUpdate> = Vec::new();
        for (i, c) in contacts.iter().enumerate().take(RMI4_PUMP_MAX_SLOTS) {
            let slot = i as u8;
            if c.present {
                let state = if self.slots[i] {
                    TouchState::Move
                } else {
                    TouchState::Down
                };
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot,
                    tracking_id: Some(i as i32),
                    id: i as u16,
                    x: TouchEvent::normalise_axis(c.x, bounds.x_min, bounds.x_max) as i32,
                    y: TouchEvent::normalise_axis(c.y, bounds.y_min, bounds.y_max) as i32,
                    pressure: c.pressure,
                    state,
                }));
                updates.push(MtContactUpdate {
                    slot: i,
                    active: true,
                    tracking_id: i as i32,
                    x: c.x,
                    y: c.y,
                    pressure: Some(c.pressure),
                    touch_major: None,
                });
                self.slots[i] = true;
                self.last_pos[i] = (c.x, c.y);
                pushed += 1;
            } else if self.slots[i] {
                let (lx, ly) = self.last_pos[i];
                let _ = push_global(InputEvent::Touch(TouchEvent {
                    slot,
                    tracking_id: Some(i as i32),
                    id: i as u16,
                    x: TouchEvent::normalise_axis(lx, bounds.x_min, bounds.x_max) as i32,
                    y: TouchEvent::normalise_axis(ly, bounds.y_min, bounds.y_max) as i32,
                    pressure: 0,
                    state: TouchState::Up,
                }));
                updates.push(MtContactUpdate {
                    slot: i,
                    active: false,
                    tracking_id: i as i32,
                    x: lx,
                    y: ly,
                    pressure: None,
                    touch_major: None,
                });
                self.slots[i] = false;
                pushed += 1;
            }
        }
        // `None` holds the previous button state (see above).
        // The button state still reaches the evdev node via
        // `dispatch_frame` below; the global ring carries no
        // relative-pointer feed for RMI4 absolute sensors (Linux
        // parity, issue #2771 — see the module docs).
        let btn = buttons.unwrap_or(self.last_buttons);
        if let Some(node) = node {
            self.evdev
                .dispatch_frame(node, &updates, btn.0, btn.1, btn.2);
        }
        self.last_buttons = btn;
        pushed
    }

    /// Release every tracked contact and the button (issue
    /// #2774): pump one empty frame with all buttons released,
    /// so each active slot surfaces an `Up` on the global ring
    /// and the evdev node, then forget the slots. Used by the
    /// reset-recovery path — a reset device forgot every finger,
    /// and the host must not keep tracking ghosts — and by pump
    /// teardown when the transport goes away (there is no
    /// hot-unbind event in NARF; pump exit is the teardown
    /// point). Returns the number of `Up` events pushed.
    pub fn release_all(&mut self, node: Option<&DeviceNode>, bounds: Rmi4PumpBounds) -> usize {
        // A positional all-absent frame, not an empty slice:
        // `pump_contacts` only visits the slots the slice
        // covers, so `&[]` would leave every active slot
        // tracked (and silent) instead of releasing it.
        let absent = [Rmi4Contact::default(); RMI4_PUMP_MAX_SLOTS];
        self.pump_contacts(node, &absent, Some((false, false, false)), bounds)
    }
}

impl Default for Rmi4PumpState {
    fn default() -> Self {
        Self::new()
    }
}
