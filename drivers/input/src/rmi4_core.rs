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

use narf_input::{
    evdev::{DeviceNode, MtContactUpdate, MtEvdevState},
    push_global, InputEvent, TouchEvent, TouchState,
};

pub use narf_input::rmi4::{
    f01_device_control_byte, f01_probe_ctrl0, F01DeviceStatus, Finger, PdtEntry, Rmi4Error,
    TouchpadReport, F01_CONFIGURED, F01_DEVICE_CONTROL, F01_NOSLEEP, F01_REPORT_RATE_HIGH,
    F01_SLEEP_MODE_MASK, F01_SLEEP_NORMAL, F01_SLEEP_RESERVED, F01_SLEEP_SENSOR_SLEEP,
    F01_SLEEP_SLEEP_NO_RECAL, F01_STATUS_CONFIG_CRC_FAILURE, F01_STATUS_DEVICE_FAILURE,
    F01_STATUS_FIRMWARE_CRC_FAILURE, F01_STATUS_FIRMWARE_INTEGRITY_FAILURE,
    F01_STATUS_INVALID_CONFIG, F01_STATUS_OK, F01_STATUS_RESET_OCCURRED, F11_2D_TOUCHPAD,
    F12_2D_TOUCHPAD_NEXT, F30_GPIO_LED, F34_FLASH_REFLASH, F54_TEST_AND_REPORTING, PDT_ENTRY_SIZE,
    PDT_LAST_SLOT_OFFSET,
};

// ── F$01 Product info ──────────────────────────────────────────────
//
// Linux: `drivers/input/rmi4/rmi_f01.c` `rmi_f01_initialize()`
// reads 11 query bytes starting at F01.query_base. We surface the
// fields touchpad userland cares about (manufacturer/product/fw
// id) so the panel + a future "lsinput" syscall can report which
// silicon shipped on this machine.

/// Manufacturer-ID values declared in §4.5.6 of the public
/// Synaptics app notes. Userland looks up vendor-name strings
/// off this code; we keep the enum sparse and only name the IDs
/// we expect to actually see in laptop hardware.
pub const RMI_MANUFACTURER_SYNAPTICS: u8 = 1;

/// F$01 product-info block — decoded from the first 11 query
/// registers (`Query 0` … `Query 10`).
///
/// ```text
///   Q0  Manufacturer ID
///   Q1  Properties (bit 5 = HAS_SENSOR_ID, bit 4 = HAS_PRODUCT_PROPERTIES2,
///                   bit 3 = HAS_LTS, etc.)
///   Q2  Product Info byte 0 (firmware revision low)
///   Q3  Product Info byte 1 (firmware revision high)
///   Q4-Q6  Date code (year, month, day)
///   Q7-Q8  Tester ID
///   Q9-Q10 Serial number low / high
/// ```
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F01ProductInfo {
    pub manufacturer_id: u8,
    pub properties: u8,
    pub firmware_id: u16,
    pub year: u8,
    pub month: u8,
    pub day: u8,
    pub tester_id: u16,
    pub serial: u16,
}

impl F01ProductInfo {
    /// Decode the 11-byte query block returned from
    /// `F01.query_base` (registers Q0..Q10). Shorter buffers
    /// produce `Err(Rmi4Error::Short)`.
    pub fn decode(buf: &[u8]) -> Result<Self, Rmi4Error> {
        if buf.len() < 11 {
            return Err(Rmi4Error::Short);
        }
        Ok(Self {
            manufacturer_id: buf[0],
            properties: buf[1],
            firmware_id: u16::from_le_bytes([buf[2], buf[3]]),
            year: buf[4],
            month: buf[5],
            day: buf[6],
            tester_id: u16::from_be_bytes([buf[7], buf[8]]),
            serial: u16::from_be_bytes([buf[9], buf[10]]),
        })
    }

    /// True if the silicon advertises itself as a Synaptics part.
    pub fn is_synaptics(&self) -> bool {
        self.manufacturer_id == RMI_MANUFACTURER_SYNAPTICS
    }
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
    pub fn has_mech_mouse_btns(&self) -> bool {
        (self.query_byte_0 & f30_query::HAS_MECH_MOUSE_BTNS) != 0
    }
}

/// Decode the F$30 data register into a per-button bitset, with
/// the active-low polarity inverted to "true = pressed".
///
/// `gpio_count` is the GPIO/LED line count from `F30Query`
/// (capped at 32). Returns a `u32` bitmap with bit i = button i
/// pressed. Linux's `rmi_f30_report_button` (`rmi_f30.c:101`)
/// keys each bit off its `gpioled_key_map[i]` entry; we leave
/// that map to the consumer driver since it's per-device.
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

/// Convenience: clickpad-style two-button layout. F$30 bit 0 →
/// BTN_LEFT, bit 1 → BTN_RIGHT, bit 2 → BTN_MIDDLE. Returns
/// `(left, right, middle)` booleans.
pub fn classic_clickpad_buttons(bitmap: u32) -> (bool, bool, bool) {
    ((bitmap & 1) != 0, (bitmap & 2) != 0, (bitmap & 4) != 0)
}

/// Size in bytes of the F$30 control block for the decoded
/// query (Linux `rmi_f30_initialize`, `rmi_f30.c:500-663`,
/// torvalds/linux v7.4-rc5 `fe6ff8d5`): the block is the
/// concatenation of the present control registers, in order —
/// ctrl0 `register_count` bytes iff GPIO + LED, ctrl1 1 byte
/// always, ctrl2/ctrl3 `register_count` iff GPIO, ctrl4
/// `register_count` iff LED, ctrl5 6 bytes iff LED with
/// extended patterns else 2, ctrl6 `gpioled_count` iff LED or
/// GPIO-driver-control, ctrl7 `gpioled_count` iff mappable
/// buttons, ctrl8 `register_count` iff haptic, ctrl9 1 byte
/// iff haptic, ctrl10 1 byte iff mechanical mouse buttons —
/// with `register_count = ceil(gpioled_count / 8)`. At most
/// 91 bytes (31 lines, all features). The caller reads that
/// many bytes at the F$30 control base and writes them back
/// (see [`configure_f30`]).
pub fn f30_control_size(query: &F30Query) -> usize {
    let register_count = (query.gpio_led_count as usize).div_ceil(8);
    let gpioled_count = query.gpio_led_count as usize;
    let has_gpio = query.has_gpio();
    let has_led = query.has_led();
    let has_extended = (query.query_byte_0 & f30_query::EXTENDED_PATTERNS) != 0;
    let has_mappable = (query.query_byte_0 & f30_query::HAS_MAPPABLE_BUTTONS) != 0;
    let has_haptic = (query.query_byte_0 & f30_query::HAS_HAPTIC) != 0;
    let has_gpio_drv_ctl = (query.query_byte_0 & f30_query::HAS_GPIO_DRV_CTL) != 0;
    let mut size = 0usize;
    if has_gpio && has_led {
        size += register_count;
    }
    size += 1; // ctrl1
    if has_gpio {
        size += 2 * register_count; // ctrl2 + ctrl3
    }
    if has_led {
        size += register_count; // ctrl4
        size += if has_extended { 6 } else { 2 }; // ctrl5
    }
    if has_led || has_gpio_drv_ctl {
        size += gpioled_count; // ctrl6
    }
    if has_mappable {
        size += gpioled_count; // ctrl7
    }
    if has_haptic {
        size += register_count; // ctrl8
        size += 1; // ctrl9
    }
    if query.has_mech_mouse_btns() {
        size += 1; // ctrl10
    }
    size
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

/// Number of F$11 control registers (Linux
/// `RMI_F11_CTRL_REG_COUNT` in `rmi_f11.c`): the whole
/// control block is read back and written back unchanged
/// when the device carries no platform-data deltas (see
/// [`configure_f11`]).
pub const F11_CTRL_REG_COUNT: usize = 12;

/// F$11 control-register offsets of the sensor-maximum
/// positions (Linux `F11_CTRL_SENSOR_MAX_X_POS_OFFSET` /
/// `F11_CTRL_SENSOR_MAX_Y_POS_OFFSET` in `rmi_f11.c`). Each
/// maximum is a little-endian u16 at `control_base + offset`.
pub const F11_CTRL_SENSOR_MAX_X_POS_OFFSET: u16 = 6;
pub const F11_CTRL_SENSOR_MAX_Y_POS_OFFSET: u16 = 8;

/// F$12 Query 0 bit: the device carries register descriptors
/// (Linux `rmi_f12_probe`: `!(buf & BIT(0))` → -ENODEV).
pub const F12_QUERY_HAS_DESCRIPTORS: u8 = 1 << 0;

/// F$12 Query 0 bit: the device carries a dribble control
/// (Linux `rmi_f12_probe`: `f12->has_dribble = !!(buf &
/// BIT(3))`).
pub const F12_QUERY_HAS_DRIBBLE: u8 = 1 << 3;

/// F$12 control register holding the dribble bit (Linux
/// `rmi_f12_update_dribble`: `rmi_get_register_desc_item(
/// &f12->control_reg_desc, 20)`).
pub const F12_CTRL_DRIBBLE: u8 = 20;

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
//   * `rmi_f01_attention` (`rmi_f01.c:1244`) reads the F$01 device
//     status on every F$01-source ATTN, warns on bootloader mode,
//     and invokes the reset handler on UNCONFIGURED (`:1277`);
//     `rmi_f01_probe` (`:689`) fails probe on unconfigured status
//     (`:1012`).
//   * `rmi_driver_reset_handler` (`rmi_driver.c:776`) re-reads the
//     IRQ mask and re-applies per-function config (reset +
//     config requests); `rmi_initial_reset` issues the reset
//     command (`RMI_DEVICE_RESET_CMD` 0x01) at probe and waits
//     `DEFAULT_RESET_DELAY_MS` 100 ms.
//   * `rmi_smb_reset` (`rmi_smbus.c:260`) clears the mapping
//     table + re-enables SMBus mode; `rmi_hid_reset`
//     (`hid-rmi.c:507`) re-sets ATTN mode + the core reset
//     handler.
//
// NARF's shape mirrors that, minus the pieces NARF does not own:
// NARF issues the reset command only when F$01 status actually
// reports a reset at bring-up, not unconditionally at probe:
// the probe is synchronous (no delay available) and a 100 ms
// stall on every healthy bind buys nothing the status check
// does not already cover.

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

// ── Per-function control programming (issue #2776) ────────────────
//
// Before this, NARF wrote exactly one control byte — the F$01
// device-control byte, blind (no read first) — and never
// programmed any other function control register or the F$01
// IRQ-enable mask, relying on power-on defaults. Linux
// programs all of them at probe and re-runs the config on
// reset (`rmi_driver_process_config_requests`,
// `rmi_driver.c`); the functions below are NARF's equivalent,
// built from the same Linux sources at v7.4-rc5 `fe6ff8d5`:
//
//   * F$01: `rmi_f01_probe` (`rmi_f01.c:740-810`) read-modify-
//     writes ctrl0 — NOSLEEP per platform data (NARF holds
//     none, so the bit is preserved as read), stale sleep mode
//     cleared with a warning, CONFIGURED set — then a dummy
//     IRQ read at `data_base + 1` (`:813`) and a status read
//     that fails probe while UNCONFIGURED (`:1012`).
//   * IRQ mask: `rmi_init_functions` (`rmi_driver.c:2081`)
//     reads the current mask at `control_base + 1` and each
//     function's config ORs its bits into it
//     (`rmi_driver_set_irq_bits`, `:672`); NARF ORs in the
//     sources its pumps dispatch on (F$01, the sensor, F$30)
//     the same read-modify-write way, preserving the bits of
//     functions it does not manage. One byte: the probe maps
//     at most 8 sources.
//   * F$11: `rmi_f11_initialize` (`rmi_f11.c:1977`) reads the
//     12 control registers and writes them back with the
//     platform-data deltas applied; NARF holds no deltas, so
//     the write-back is the identity. (Deliberate difference:
//     `rmi_f11_config` (`:2395`) writes that block to
//     `query_base_addr`; NARF writes it to `control_base_addr`,
//     where `rmi_f11_initialize` reads it from.)
//   * F$12: `rmi_f12_write_control_regs` (`rmi_f12.c:627`)
//     touches only the dribble bit — control 20, read
//     `min(reg_size, 3)` bytes (`rmi_f12_update_dribble`,
//     `:532`) — and only when Query 0 says the device has
//     dribble (`:769`) and the platform data sets dribble
//     off/on; NARF's dribble state is DEFAULT, so the bytes
//     are written back unchanged. A missing control
//     descriptor or control 20 means nothing to program
//     (Linux returns 0 there).
//   * F$30: `rmi_f30_config` (`rmi_f30.c:298`) writes the
//     whole control block back at the control base; its size
//     comes from the query (`rmi_f30_initialize`, `:500`,
//     see [`f30_control_size`]).
//
// Out of scope here, all platform-data-driven: the F$01 doze
// interval / wakeup threshold / doze holdoff registers, the
// F$11 delta-threshold / reduced-report / palm-detect deltas,
// and F$12 dribble on/off. Those await the platform-data /
// quirk surface (same audit, G43). `probe_device` stays
// read-only discovery; config lives in bring-up + recovery,
// matching the #2774 architecture.

/// Re-apply the F$01 device-control byte — the "host has
/// configured the device" handshake Linux's `rmi_f01_probe`
/// (`rmi_f01.c:740-810`) performs: read ctrl0, compute the
/// probe byte with [`f01_probe_ctrl0`] (stale sleep cleared,
/// NOSLEEP and the other bits preserved, CONFIGURED set),
/// write it back, clear any pending interrupt with a dummy
/// read at `data_base + 1`, then read the device status and
/// fail when it still reports UNCONFIGURED — the device was
/// reset mid-configuration or ignored the write (Linux:
/// "Device was reset during configuration process",
/// `:1012`).
///
/// Returns `Ok(true)` when a stale sleep mode was cleared
/// (the caller logs Linux's warning); the F$01 step is the
/// only one that reports that.
pub fn apply_f01_config(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<bool, TransportError> {
    let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    let mut current = [0u8; 1];
    transport.read_block(f01.control_base as u16, &mut current)?;
    let (ctrl, stale_sleep) = f01_probe_ctrl0(current[0]);
    transport.write_block(f01.control_base as u16, &[ctrl])?;
    // Dummy read in order to clear irqs (Linux `rmi_f01.c:813`).
    let mut irq = [0u8; 1];
    transport.read_block(f01.data_base as u16 + 1, &mut irq)?;
    let status = read_f01_status(transport, probe)?;
    if status.unconfigured {
        return Err(TransportError::Protocol);
    }
    Ok(stale_sleep)
}

/// Program the F$01 IRQ-enable mask at `control_base + 1`
/// (Linux `rmi_driver_set_irq_bits`, `rmi_driver.c:672`):
/// read the current mask, OR in the interrupt sources the
/// pumps dispatch on (F$01 itself, the 2D sensor, F$30),
/// write it back. Read-modify-write preserves the bits of
/// functions NARF does not manage (F$34, F$54, ...) instead
/// of disabling them with a blind write — and re-enables the
/// serviced sources after a reset, when silicon may default
/// the mask to all-disabled (the old remainder in
/// `smbus_rmi_attn`'s module docs). One byte: the probe maps
/// at most 8 sources, so the first mask register covers the
/// whole interrupt map.
///
/// The serviced set is the pump's dispatch set, not
/// Linux's per-function abs/rel split: NARF does not decode
/// has_abs/has_rel (same audit, G45), so a sensor function's
/// whole source mask is enabled. Enabling a relative source
/// changes nothing the pump does — it already dispatches on
/// the whole mask.
pub fn apply_irq_mask(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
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
    transport.read_block(f01.control_base as u16 + 1, &mut current)?;
    let mask = current[0] | serviced;
    transport.write_block(f01.control_base as u16 + 1, &[mask])
}

/// Program the F$11 control registers: read the whole
/// 12-byte block (`RMI_F11_CTRL_REG_COUNT`) at the control
/// base and write it back unchanged. NARF holds no
/// platform-data deltas, so the identity write-back is
/// Linux's default-platform-data behaviour
/// (`rmi_f11_initialize`, `rmi_f11.c:1977`); the write is
/// what matters — it proves the host, not the power-on
/// default, owns the sensor tuning. No F$11 function means
/// nothing to program. Read/write errors propagate.
pub fn configure_f11(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
    let Some(f11) = probe.f11.as_ref() else {
        return Ok(());
    };
    let mut ctrl = [0u8; F11_CTRL_REG_COUNT];
    transport.read_block(f11.control_base as u16, &mut ctrl)?;
    transport.write_block(f11.control_base as u16, &ctrl)
}

/// Program the F$12 control registers: only the dribble bit
/// is host-programmable without platform data (Linux
/// `rmi_f12_write_control_regs`, `rmi_f12.c:627`). When Query
/// 0 reports no dribble support there is nothing to do;
/// otherwise read `min(reg_size, 3)` bytes of control 20 at
/// its descriptor offset (`rmi_f12_update_dribble`, `:532` —
/// the EnableDribble bit lives in byte 0 or 2 depending on
/// subpacket 0, so the first three bytes cover it) and write
/// them back unchanged: NARF's dribble state is DEFAULT
/// (preserve), the `RMI_REG_STATE_DEFAULT` arm that changes
/// no bit. A missing descriptor or a missing control 20
/// means nothing to program (Linux returns 0); only a
/// failed control-20 register read/write propagates. No F$12
/// function means nothing to program.
pub fn configure_f12(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
    let Some(f12) = probe.f12.as_ref() else {
        return Ok(());
    };
    let mut query0 = [0u8; 1];
    transport.read_block(f12.query_base as u16, &mut query0)?;
    if (query0[0] & F12_QUERY_HAS_DRIBBLE) == 0 {
        return Ok(());
    }
    let Ok(desc) = read_register_descriptor(transport, f12.query_base as u16 + 4) else {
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
    transport.read_block(f12.control_base as u16 + offset as u16, &mut buf[..size])?;
    transport.write_block(f12.control_base as u16 + offset as u16, &mut buf[..size])
}

/// Program the F$30 control registers: re-read the 2-byte
/// query, compute the control-block size with
/// [`f30_control_size`], read that many bytes at the control
/// base and write them back (Linux `rmi_f30_config`,
/// `rmi_f30.c:298`). No F$30 function means nothing to
/// program. Query/read/write errors propagate — the size is
/// unknowable without the query, and a device that answered
/// at probe and fails now is a real bus problem.
pub fn configure_f30(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<(), TransportError> {
    let Some(f30) = probe.f30.as_ref() else {
        return Ok(());
    };
    let mut qbuf = [0u8; 2];
    transport.read_block(f30.query_base as u16, &mut qbuf)?;
    let query = F30Query::decode(&qbuf).map_err(|_| TransportError::Protocol)?;
    let size = f30_control_size(&query);
    let mut ctrl = alloc::vec![0u8; size];
    transport.read_block(f30.control_base as u16, &mut ctrl)?;
    transport.write_block(f30.control_base as u16, &ctrl)
}

/// Run the whole per-function config, in Linux's order
/// (`rmi_driver_process_config_requests`): F$01 control,
/// IRQ mask, F$11, F$12, F$30 — stopping at the first
/// error. Returns the F$01 step's stale-sleep flag (see
/// [`apply_f01_config`]).
pub fn configure_functions(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<bool, TransportError> {
    let stale_sleep = apply_f01_config(transport, probe)?;
    apply_irq_mask(transport, probe)?;
    configure_f11(transport, probe)?;
    configure_f12(transport, probe)?;
    configure_f30(transport, probe)?;
    Ok(stale_sleep)
}

/// Recover from a spontaneous device reset (Linux
/// `rmi_driver_reset_handler`): drop the host-side transport
/// state the reset flushed, release the pump's stale contacts
/// (the device forgot every finger; the host must surface the
/// lifts instead of tracking ghosts), and re-run the whole
/// per-function config — a reset device lost its control
/// registers and IRQ mask along with its fingers. Returns the
/// number of release (`Up`) events pushed. The reset command
/// itself is NOT re-issued here — the device already reset
/// itself; Linux's handler likewise reconfigures without
/// resetting again.
pub fn recover_from_reset(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
    state: &mut Rmi4PumpState,
    node: Option<&DeviceNode>,
) -> Result<usize, TransportError> {
    transport.reset_transport();
    let released = state.release_all(node, probe.sensor_bounds());
    configure_functions(transport, probe)?;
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
    let mut query = [0u8; 11];
    transport.read_block(f01.query_base as u16, &mut query)?;
    let product = F01ProductInfo::decode(&query).map_err(|_| TransportError::Short)?;
    let f11 = find_function(&table, F11_2D_TOUCHPAD).copied();
    let f12 = find_function(&table, F12_2D_TOUCHPAD_NEXT).copied();
    let f30 = find_function(&table, F30_GPIO_LED).copied();
    if f11.is_none() && f12.is_none() {
        return Err(TransportError::Protocol);
    }
    // F$30 GPIO/LED line count from its query registers (2 bytes
    // at the query base). Defaults to 8 (one button byte) when
    // the function exists but the query read fails, and 0 when
    // there is no F$30 function at all.
    let mut f30_gpio_count = if f30.is_some() { 8 } else { 0 };
    if let Some(f30e) = &f30 {
        let mut qbuf = [0u8; 2];
        if transport
            .read_block(f30e.query_base as u16, &mut qbuf)
            .is_ok()
        {
            if let Ok(q) = F30Query::decode(&qbuf) {
                f30_gpio_count = q.gpio_led_count;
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
        f11_sensor,
        f12_sensor,
        interrupt_map,
    })
}

// ── Shared contact pump (HID + SMBus + Elan) ───────────────────────
//
// Every vendor transport ends the same way: a positional array of
// contacts (slot = index) plus a clickpad button state, published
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
// no `PointerEvent`: absolute contacts plus the evdev BTN_LEFT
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
    last_button: bool,
}

impl Rmi4PumpState {
    pub fn new() -> Self {
        Self {
            slots: [false; RMI4_PUMP_MAX_SLOTS],
            last_pos: [(0, 0); RMI4_PUMP_MAX_SLOTS],
            evdev: MtEvdevState::new(RMI4_PUMP_MAX_SLOTS),
            last_button: false,
        }
    }

    /// Pump one frame. `contacts` is positional (index = slot);
    /// entries past [`RMI4_PUMP_MAX_SLOTS`] are dropped.
    /// `btn_left` is `None` when the button state is unknown this
    /// frame (no F$30 source fired) — the pump then holds the
    /// previous button state instead of synthesising a release.
    /// Returns the number of `TouchEvent`s pushed to the global ring.
    pub fn pump_contacts(
        &mut self,
        node: Option<&DeviceNode>,
        contacts: &[Rmi4Contact],
        btn_left: Option<bool>,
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
        let btn = btn_left.unwrap_or(self.last_button);
        if let Some(node) = node {
            self.evdev.dispatch_frame(node, &updates, btn, false);
        }
        self.last_button = btn;
        pushed
    }

    /// Release every tracked contact and the button (issue
    /// #2774): pump one empty frame with the button released,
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
        self.pump_contacts(node, &absent, Some(false), bounds)
    }
}

impl Default for Rmi4PumpState {
    fn default() -> Self {
        Self::new()
    }
}
