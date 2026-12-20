// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix "Berlin" GT9916 touchscreen controller — core + I2C transport.
//!
//! Linux references (`torvalds/linux`, v7.4-rc5 @ fe6ff8d5):
//!
//! - `drivers/input/touchscreen/goodix_berlin_core.c` — the core:
//!   `goodix_berlin_probe` (`:728`: regulators → `power_on` → version
//!   → IC info → input config → IRQ), `goodix_berlin_power_on` (`:249`:
//!   VDDIO → 3 ms → AVDD → 15 ms → reset GPIO → 4 ms → `dev_confirm`
//!   write/read-back ×3 → 100 ms boot wait), `goodix_berlin_irq`
//!   (`:517`: header checksum → touch handler → firmware-`REQUEST_EVENT`
//!   dispatch → `goodix_berlin_request_handle_reset` on reset code
//!   (`:506`) → clear status register), `goodix_berlin_touch_handler`
//!   (`:474`: >2-contact second read, whole-buffer checksum),
//!   `goodix_berlin_suspend` / `goodix_berlin_resume` (`:651-676`).
//! - `drivers/input/touchscreen/goodix_berlin_i2c.c` — the I2C
//!   transport: regmap `reg_bits = 32, val_bits = 8`,
//!   `max_raw_read / max_raw_write = 256`, `gt9916` i2c id +
//!   `goodix,gt9916` OF compatible, `gt9916_data` with the `D`-variant
//!   addresses (`fw_version_info_addr` 0x10014, `ic_info_addr` 0x10070).
//! - `drivers/input/touchscreen/goodix_berlin.h` — the per-IC data
//!   struct + the `A`-variant addresses (0x1000C / 0x10068, used by
//!   GT9897 — see the remainder note below).
//! - `Documentation/devicetree/bindings/input/touchscreen/goodix,gt9916.yaml`
//!   — compatibles `goodix,gt9897` / `goodix,gt9916`; IRQ level-low;
//!   `reset-gpios` active-low; `avdd-supply` required; `vddio-supply`;
//!   `touchscreen-size-x` / `touchscreen-size-y` required; the I2C
//!   example uses address 0x5d (the address is board data, not a
//!   driver constant).
//!
//! What this module is: the full Berlin protocol as a transport-neutral
//! core ([`BerlinCore`] over [`BerlinBus`] + [`BerlinPower`]), the I2C
//! transport ([`I2cBerlinBus`], Linux's regmap over
//! [`narf_drivers_i2c::I2cBus`]), the SPI transport ([`SpiBerlinBus`]:
//! 0xF0/0xF1 flag + BE32 register + 0xFF dummy bytes on reads, mode 0,
//! regmap-style chunking), the evdev publication
//! ([`berlin_evdev_caps`], [`BerlinEvdevSink`]), and the production
//! binds that drive it (issue #3001):
//!
//! - DT probe ([`register_dt_driver`]): a `DtMatch` for
//!   `goodix,gt9916` / `goodix,gt9897` (GT9897 SPI-only, as in Linux;
//!   GT9916 on either bus). The probe parses the binding properties
//!   (`reg`, `interrupts`, `reset-gpios`, `touchscreen-size-x/y`,
//!   `spi-max-frequency`), resolves the parent I2C/SPI bus and the
//!   reset/IRQ GPIO controllers from the registries by node path
//!   (the name DT controller drivers register under), resolves
//!   `avdd-supply` (required) and `vddio-supply` (optional) through
//!   the regulator framework, probes the core, requests the IRQ on
//!   its GPIO controller, and spawns the pump. A parent bus, GPIO
//!   controller or regulator provider that has not registered yet
//!   defers the probe (the node stays unbound; the Stage::Late
//!   re-walk retries it) — on a board whose TLMM/GENI-class parent
//!   drivers do not exist in-tree yet the node simply never binds,
//!   exactly as a Linux deferred probe with no provider driver.
//! - IRQ pump: the GPIO handler records the interrupt in a per-device
//!   slot; the pump task drains [`BerlinCore::handle_irq`] while the
//!   level line stays asserted, then rearms the pin. IRQs are gated
//!   on ([`BerlinCore::enable_irq`]) only once the line is requested.
//! - Regulator consumer ([`RegulatorPower`]): real avdd/vddio
//!   `Regulator` handles enabled in Linux's power-on order (vddio ->
//!   3 ms -> avdd -> 15 ms -> reset release -> 4 ms -> dev-confirm ->
//!   100 ms boot wait, sequenced by [`BerlinCore::power_on`]), plus
//!   the reset GPIO with its DT-declared polarity.
//! - I2C client bind ([`bind_clients`], kind `"gt9916"`): when the
//!   client's ACPI companion names a GPIO interrupt, the same pump
//!   is wired; otherwise the probed device is held in the module
//!   registry ([`take_probed_devices`]).
//!
//! What it is not: everything Linux itself does not implement for
//! Berlin either — ESD management, firmware update/flashing, config
//! update/flashing, stylus events (reported types are skipped, as in
//! Linux), gesture events, revision B. Board parent-controller
//! drivers (Qualcomm TLMM GPIO, GENI I2C/SPI) are their own drivers;
//! this module consumes whichever parents register.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use narf_drivers_gpio::{
    GpioController, GpioDirection, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull,
};
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
use narf_drivers_spi::{SpiBus, SpiError, SpiMode};
use narf_input::evdev::{
    abs, bus, key, prop, DeviceCaps, DeviceId, DeviceNode, InputId, MtContactUpdate, MtEvdevState,
    ROUTER,
};
use narf_input::AxisInfo;
use narf_lib::sync::IrqSafeSpinLock;

// ── Device identity (Linux `goodix_berlin_i2c.c` / binding) ────────

/// I2C client kind this driver binds (Linux `i2c_device_id` name
/// `"gt9916"`).
pub const BERLIN_I2C_KIND: &str = "gt9916";
/// Devicetree compatible (Linux `goodix_berlin_i2c_of_match`).
pub const BERLIN_OF_COMPATIBLE: &str = "goodix,gt9916";
/// GT9897 devicetree compatible (`goodix,gt9916.yaml` enum). Linux's
/// I2C driver does not claim it — GT9897 boards are SPI — so this is
/// for the DT/SPI follow-up, not an I2C client kind.
pub const GT9897_OF_COMPATIBLE: &str = "goodix,gt9897";

// ── Protocol constants (Linux `goodix_berlin_core.c` / `.h`) ───────

/// Maximum simultaneous contacts (Linux `GOODIX_BERLIN_MAX_TOUCH`).
pub const BERLIN_MAX_TOUCH: usize = 10;

/// Boot-option register used by device-confirm
/// (Linux `GOODIX_BERLIN_BOOTOPTION_ADDR`).
pub const BERLIN_BOOTOPTION_ADDR: u32 = 0x10000;
/// Device-confirm byte (Linux `GOODIX_BERLIN_DEV_CONFIRM_VAL`).
pub const BERLIN_DEV_CONFIRM_VAL: u8 = 0xAA;
/// Device-confirm transfer length (8 bytes).
pub const BERLIN_DEV_CONFIRM_LEN: usize = 8;
/// Device-confirm attempts (Linux `retry = 3`).
pub const BERLIN_DEV_CONFIRM_RETRIES: u32 = 3;
/// Delay between device-confirm attempts, ms (Linux 5 ms).
pub const BERLIN_DEV_CONFIRM_RETRY_DELAY_MS: u64 = 5;

/// VDDIO settle delay, ms (Linux 3 ms).
pub const BERLIN_VDDIO_SETTLE_MS: u64 = 3;
/// AVDD settle delay, ms (Linux 15 ms).
pub const BERLIN_AVDD_SETTLE_MS: u64 = 15;
/// Reset-release settle delay, ms (Linux 4 ms).
pub const BERLIN_RESET_SETTLE_MS: u64 = 4;
/// Firmware boot wait, ms (Linux `GOODIX_BERLIN_NORMAL_RESET_DELAY_MS`).
pub const BERLIN_BOOT_WAIT_MS: u64 = 100;
/// Reset-hold delay in the firmware-request reset path, ms (Linux 2 ms).
pub const BERLIN_REQUEST_RESET_HOLD_MS: u64 = 2;

/// Maximum IC-info buffer length, bytes
/// (Linux `GOODIX_BERLIN_IC_INFO_MAX_LEN` = `SZ_1K`).
pub const BERLIN_IC_INFO_MAX_LEN: usize = 1024;

/// I2C regmap chunk size (Linux `I2C_MAX_TRANSFER_SIZE` = 256).
pub const BERLIN_I2C_MAX_TRANSFER_SIZE: usize = 256;

/// SPI write flag byte (Linux `GOODIX_BERLIN_SPI_WRITE_FLAG`).
pub const BERLIN_SPI_WRITE_FLAG: u8 = 0xF0;
/// SPI read flag byte (Linux `GOODIX_BERLIN_SPI_READ_FLAG`).
pub const BERLIN_SPI_READ_FLAG: u8 = 0xF1;
/// SPI write prefix: flag + BE32 register (Linux
/// `GOODIX_BERLIN_SPI_WRITE_PREFIX_LEN` = 1 + 4).
pub const BERLIN_SPI_WRITE_PREFIX_LEN: usize = 5;
/// SPI read dummy bytes, A variant / GT9897 (Linux
/// `GOODIX_BERLIN_SPI_READ_DUMMY_LEN_A`).
pub const BERLIN_SPI_READ_DUMMY_LEN_A: usize = 4;
/// SPI read dummy bytes, D variant / GT9916 (Linux
/// `GOODIX_BERLIN_SPI_READ_DUMMY_LEN_D`).
pub const BERLIN_SPI_READ_DUMMY_LEN_D: usize = 3;

// Event-header bits (Linux `goodix_berlin_core.c`).
/// Status bit 7: touch event present.
pub const BERLIN_TOUCH_EVENT_BIT: u8 = 1 << 7;
/// Status bit 6: firmware request event present.
pub const BERLIN_REQUEST_EVENT_BIT: u8 = 1 << 6;
/// Low nibble of the request-type byte: touch count.
pub const BERLIN_TOUCH_COUNT_MASK: u8 = 0x0F;
/// Firmware request code: reset (Linux `GOODIX_BERLIN_REQUEST_CODE_RESET`).
pub const BERLIN_REQUEST_CODE_RESET: u8 = 3;
/// Low nibble of a contact status byte: point type.
pub const BERLIN_POINT_TYPE_MASK: u8 = 0x0F;
/// Point type: stylus hover (skipped, as in Linux).
pub const BERLIN_POINT_TYPE_STYLUS_HOVER: u8 = 1;
/// Point type: stylus (skipped, as in Linux).
pub const BERLIN_POINT_TYPE_STYLUS: u8 = 3;
/// High nibble of a contact status byte: contact id.
pub const BERLIN_TOUCH_ID_SHIFT: u8 = 4;

// Frame layout (Linux `goodix_berlin_header` / `goodix_berlin_touch`).
/// Event header size, bytes.
pub const BERLIN_HEADER_SIZE: usize = 8;
/// One contact record size, bytes.
pub const BERLIN_TOUCH_SIZE: usize = 8;
/// Trailing checksum size, bytes.
pub const BERLIN_CHECKSUM_SIZE: usize = 2;
/// First IRQ read: header + 2 contacts + checksum (Linux `:517`).
pub const BERLIN_EVENT_HEAD_LEN: usize =
    BERLIN_HEADER_SIZE + 2 * BERLIN_TOUCH_SIZE + BERLIN_CHECKSUM_SIZE;
/// Whole event buffer: header + 10 contacts + checksum.
pub const BERLIN_EVENT_BUFFER_LEN: usize =
    BERLIN_HEADER_SIZE + BERLIN_MAX_TOUCH * BERLIN_TOUCH_SIZE + BERLIN_CHECKSUM_SIZE;

// Input-device identity (Linux `goodix_berlin_input_dev_config`).
/// evdev device name (Linux `input_dev->name`).
pub const BERLIN_INPUT_NAME: &str = "Goodix Berlin Capacitive TouchScreen";
/// evdev physical path (Linux `input_dev->phys`).
pub const BERLIN_INPUT_PHYS: &str = "input/ts";
/// Default axis range (Linux `input_set_abs_params(..., 0, SZ_64K - 1, ...)`).
pub const BERLIN_AXIS_MAX: u32 = 65535;
/// Axis resolution, units/mm (Linux `input_abs_set_res(..., 10)`).
pub const BERLIN_AXIS_RES: i32 = 10;

// ── Per-IC data (Linux `goodix_berlin.h` / `goodix_berlin_i2c.c`) ───

/// Per-IC register addresses (Linux `struct goodix_berlin_ic_data`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BerlinIcData {
    /// Firmware-version info register address.
    pub fw_version_info_addr: u32,
    /// IC-info register address.
    pub ic_info_addr: u32,
    /// SPI read dummy-byte count (Linux `read_dummy_len`); the read
    /// prefix is flag + BE32 register + this many 0xFF bytes
    /// (Linux `read_prefix_len` = 1 + 4 + dummy).
    pub read_dummy_len: usize,
}

impl BerlinIcData {
    /// SPI read prefix length (Linux `read_prefix_len`).
    pub const fn read_prefix_len(&self) -> usize {
        1 + 4 + self.read_dummy_len
    }
}

/// GT9916 data (Linux `gt9916_data`): the `D`-variant addresses and
/// 3 SPI read dummy bytes.
pub const GT9916_DATA: BerlinIcData = BerlinIcData {
    fw_version_info_addr: 0x10014,
    ic_info_addr: 0x10070,
    read_dummy_len: BERLIN_SPI_READ_DUMMY_LEN_D,
};

/// GT9897 data (Linux `gt9897_data` in `goodix_berlin_spi.c`): the
/// `A`-variant addresses (`GOODIX_BERLIN_FW_VERSION_INFO_ADDR_A` /
/// `GOODIX_BERLIN_IC_INFO_ADDR_A` in `goodix_berlin.h`) and 4 SPI
/// read dummy bytes.
pub const GT9897_DATA: BerlinIcData = BerlinIcData {
    fw_version_info_addr: 0x1000C,
    ic_info_addr: 0x10068,
    read_dummy_len: BERLIN_SPI_READ_DUMMY_LEN_A,
};

// ── Errors ──────────────────────────────────────────────────────────

/// Berlin driver errors. Bus/GPIO errors are carried through so the
/// caller can tell a dead device from a bad checksum.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BerlinError {
    /// Underlying I2C transfer failed.
    Bus(I2cError),
    /// Underlying SPI transfer failed.
    Spi(SpiError),
    /// GPIO operation failed (reset line).
    Gpio(GpioError),
    /// Power operation failed (regulator enable / reset drive).
    Power,
    /// A buffer was shorter than the field being parsed.
    ShortBuffer,
    /// Checksum mismatch (version, IC info, event header or touch data).
    BadChecksum,
    /// IC-info bytes are all 0x00 / 0xFF (bus default line state).
    DummyData,
    /// Device-confirm write/read-back failed 3 times.
    DevConfirmFailed,
    /// IC-info length invalid, or its layout overruns the buffer.
    InvalidIcInfo,
    /// No touch-data address in the IC info.
    NoTouchDataAddr,
    /// IRQ event reports more than [`BERLIN_MAX_TOUCH`] contacts.
    BadTouchCount,
}

// ── Pure protocol decoders ──────────────────────────────────────────

/// Linux `goodix_berlin_checksum_valid`: the trailing LE16 must equal
/// the sum of every preceding byte, truncated to 16 bits. Buffers
/// shorter than the checksum itself are invalid.
pub fn checksum_valid(data: &[u8]) -> bool {
    if data.len() < BERLIN_CHECKSUM_SIZE {
        return false;
    }
    let (body, tail) = data.split_at(data.len() - BERLIN_CHECKSUM_SIZE);
    let sum = body.iter().fold(0u32, |acc, b| acc.wrapping_add(*b as u32));
    (sum as u16) == u16::from_le_bytes([tail[0], tail[1]])
}

/// Linux `goodix_berlin_is_dummy_data`: true when no byte is strictly
/// between 0x00 and 0xFF — the buffer the bus returns when the device
/// is missing or does not respond.
pub fn is_dummy_data(data: &[u8]) -> bool {
    data.iter().all(|b| *b == 0x00 || *b == 0xff)
}

/// Firmware version block (Linux `struct goodix_berlin_fw_version`,
/// 28 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FwVersion {
    /// ROM product ID (6 bytes).
    pub rom_pid: [u8; 6],
    /// ROM vendor ID (3 bytes).
    pub rom_vid: [u8; 3],
    /// Patch product ID (8 bytes — Linux logs this as the device name).
    pub patch_pid: [u8; 8],
    /// Patch vendor ID (4 bytes).
    pub patch_vid: [u8; 4],
    /// Sensor ID.
    pub sensor_id: u8,
}

impl FwVersion {
    /// Wire size of the version block, bytes.
    pub const SIZE: usize = 28;

    /// Parse + checksum-validate a version block. The checksum covers
    /// the whole block (Linux `goodix_berlin_read_version`).
    pub fn parse(bytes: &[u8]) -> Result<Self, BerlinError> {
        if bytes.len() < Self::SIZE {
            return Err(BerlinError::ShortBuffer);
        }
        if !checksum_valid(&bytes[..Self::SIZE]) {
            return Err(BerlinError::BadChecksum);
        }
        let mut rom_pid = [0u8; 6];
        rom_pid.copy_from_slice(&bytes[0..6]);
        let mut rom_vid = [0u8; 3];
        rom_vid.copy_from_slice(&bytes[6..9]);
        let mut patch_pid = [0u8; 8];
        patch_pid.copy_from_slice(&bytes[10..18]);
        let mut patch_vid = [0u8; 4];
        patch_vid.copy_from_slice(&bytes[18..22]);
        Ok(Self {
            rom_pid,
            rom_vid,
            patch_pid,
            patch_vid,
            sensor_id: bytes[23],
        })
    }
}

/// Parse the IC-info buffer and extract the touch-data register
/// address (Linux `goodix_berlin_parse_ic_info`).
///
/// Layout (offsets are absolute in the buffer, which starts with its
/// own 2-byte LE length prefix):
///
/// ```text
///   0   u16 length
///   2   version struct (16 bytes)
///  18   feature struct (5 × LE16 = 10 bytes)
///  28   drv_num / sen_num / button_num / force_num (4 bytes)
///  32   5 × LE16 parameter groups: u8 count, then count × LE16
///  ..   misc struct — touch_data_addr is a LE32 at misc + 44
///  ..   trailing LE16 checksum (validated by the caller)
/// ```
///
/// Bounds follow Linux's `offset >= length` checks, with one
/// stricter addition: Linux casts the misc struct unchecked, while
/// this parser requires the full 48-byte misc prefix (through
/// `touch_data_addr`) to fit in the buffer.
pub fn parse_ic_info(data: &[u8]) -> Result<u32, BerlinError> {
    let len = data.len();
    let mut offset = 0usize;
    if len < 2 {
        return Err(BerlinError::InvalidIcInfo);
    }
    offset += 2; // length prefix
    offset += 16; // version struct
    offset += 10; // feature struct
    offset += 4; // drv_num, sen_num, button_num, force_num
    if offset >= len {
        return Err(BerlinError::InvalidIcInfo);
    }
    // Five LE16 parameter groups (Linux `ADVANCE_LE16_PARAMS` × 5).
    for _ in 0..5 {
        if offset >= len {
            return Err(BerlinError::InvalidIcInfo);
        }
        let n = data[offset] as usize;
        offset += 1 + n * 2;
        if offset >= len {
            return Err(BerlinError::InvalidIcInfo);
        }
    }
    // Misc struct: touch_data_addr is a LE32 at misc + 44.
    if offset + 48 > len {
        return Err(BerlinError::InvalidIcInfo);
    }
    Ok(u32::from_le_bytes(
        data[offset + 44..offset + 48]
            .try_into()
            .map_err(|_| BerlinError::InvalidIcInfo)?,
    ))
}

/// One decoded contact (Linux `struct goodix_berlin_touch`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BerlinContact {
    /// Wire contact id (0..[`BERLIN_MAX_TOUCH`]).
    pub id: u8,
    /// X position (LE16).
    pub x: u16,
    /// Y position (LE16).
    pub y: u16,
    /// Touch major / contact width (LE16, Linux `ABS_MT_TOUCH_MAJOR`).
    pub w: u16,
}

/// Decode the touch-data region of an event buffer
/// (Linux `goodix_berlin_touch_handler` + `goodix_berlin_report_state`).
///
/// `data` starts at the first contact record; `count` is the touch
/// count from the event header. The whole-buffer checksum
/// (`count` records + trailing LE16) is validated first when
/// `count > 0`. Stylus contacts (point types 1 and 3) and ids >=
/// [`BERLIN_MAX_TOUCH`] are skipped, exactly as Linux skips them —
/// Linux does not implement stylus events for Berlin.
pub fn decode_touch_data(data: &[u8], count: usize) -> Result<Vec<BerlinContact>, BerlinError> {
    let need = count * BERLIN_TOUCH_SIZE + BERLIN_CHECKSUM_SIZE;
    if data.len() < need {
        return Err(BerlinError::ShortBuffer);
    }
    if count > 0 && !checksum_valid(&data[..need]) {
        return Err(BerlinError::BadChecksum);
    }
    let mut contacts = Vec::with_capacity(count);
    for i in 0..count {
        let t = &data[i * BERLIN_TOUCH_SIZE..(i + 1) * BERLIN_TOUCH_SIZE];
        let status = t[0];
        let point_type = status & BERLIN_POINT_TYPE_MASK;
        if point_type == BERLIN_POINT_TYPE_STYLUS_HOVER || point_type == BERLIN_POINT_TYPE_STYLUS {
            continue;
        }
        let id = (status >> BERLIN_TOUCH_ID_SHIFT) & 0x0F;
        if id as usize >= BERLIN_MAX_TOUCH {
            continue;
        }
        contacts.push(BerlinContact {
            id,
            x: u16::from_le_bytes([t[2], t[3]]),
            y: u16::from_le_bytes([t[4], t[5]]),
            w: u16::from_le_bytes([t[6], t[7]]),
        });
    }
    Ok(contacts)
}

/// Decoded event header (Linux `struct goodix_berlin_header`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EventHeader {
    /// Status byte: bit 7 touch event, bit 6 request event.
    pub status: u8,
    /// Request-type byte: low nibble is the touch count when the
    /// touch-event bit is set; the whole byte is the request code
    /// when the request-event bit is set.
    pub request_type: u8,
}

/// Decode + checksum-validate an 8-byte event header.
pub fn decode_event_header(buf: &[u8]) -> Result<EventHeader, BerlinError> {
    if buf.len() < BERLIN_HEADER_SIZE {
        return Err(BerlinError::ShortBuffer);
    }
    if !checksum_valid(&buf[..BERLIN_HEADER_SIZE]) {
        return Err(BerlinError::BadChecksum);
    }
    Ok(EventHeader {
        status: buf[0],
        request_type: buf[2],
    })
}

// ── Transport + power traits ────────────────────────────────────────

/// Raw register access (Linux `regmap_raw_read` / `regmap_raw_write`
/// with `reg_bits = 32, val_bits = 8`). Registers are 32-bit, values
/// are byte streams.
#[async_trait]
pub trait BerlinBus: Send + Sync + core::fmt::Debug {
    /// Read `buf.len()` bytes starting at 32-bit register `reg`.
    async fn raw_read(&mut self, reg: u32, buf: &mut [u8]) -> Result<(), BerlinError>;
    /// Write `data` starting at 32-bit register `reg`.
    async fn raw_write(&mut self, reg: u32, data: &[u8]) -> Result<(), BerlinError>;
    /// evdev bustype for the input device (Linux passes the bus
    /// driver's `input_id` into the core probe).
    fn bustype(&self) -> u16 {
        bus::I2C
    }
}

/// Power + reset control (Linux `regulator_enable` / `regulator_disable`
/// for `vddio` / `avdd`, `gpiod_set_value_cansleep` for reset).
/// The enables are fallible; the disables are best-effort (Linux's
/// `goodix_berlin_power_off` ignores their results).
#[async_trait]
pub trait BerlinPower: Send + Sync + core::fmt::Debug {
    /// Enable the VDDIO supply.
    async fn enable_vddio(&mut self) -> Result<(), BerlinError>;
    /// Enable the AVDD supply.
    async fn enable_avdd(&mut self) -> Result<(), BerlinError>;
    /// Disable the AVDD supply (best-effort).
    async fn disable_avdd(&mut self);
    /// Disable the VDDIO supply (best-effort).
    async fn disable_vddio(&mut self);
    /// Drive the reset line: `asserted = true` asserts reset,
    /// `false` releases it.
    async fn set_reset(&mut self, asserted: bool) -> Result<(), BerlinError>;
}

/// Contact-report sink (Linux `input_mt_slot` +
/// `input_mt_report_slot_state` + `input_mt_sync_frame` + `input_sync`,
/// via NARF's slot-protocol-B emitter).
pub trait BerlinSink: Send {
    /// Report one decoded frame. An empty slice is a valid frame:
    /// it releases every contact the previous frame held (Linux
    /// `INPUT_MT_DROP_UNUSED` semantics).
    fn report_contacts(&mut self, contacts: &[BerlinContact]);
}

// ── I2C transport (Linux `goodix_berlin_i2c.c`) ─────────────────────

/// Berlin over I2C: Linux's regmap over an [`I2cBus`]. Each raw
/// access writes the 32-bit register address big-endian, then reads
/// or writes the payload — a repeated START between the address
/// write and the read, exactly as the regmap I2C bus does. Transfers
/// are chunked at [`BERLIN_I2C_MAX_TRANSFER_SIZE`] bytes (Linux
/// `max_raw_read` / `max_raw_write` = 256), advancing the register
/// address by the chunk size, as regmap does for over-long raw
/// accesses.
#[derive(Debug)]
pub struct I2cBerlinBus {
    bus: Arc<dyn I2cBus>,
    addr: u8,
}

impl I2cBerlinBus {
    /// Wrap a registered I2C bus + the client's 7-bit address.
    pub fn new(bus: Arc<dyn I2cBus>, addr: u8) -> Self {
        Self { bus, addr }
    }

    /// The underlying bus.
    pub fn bus(&self) -> &Arc<dyn I2cBus> {
        &self.bus
    }

    /// The client's 7-bit address.
    pub fn addr(&self) -> u8 {
        self.addr
    }
}

#[async_trait]
impl BerlinBus for I2cBerlinBus {
    async fn raw_read(&mut self, reg: u32, buf: &mut [u8]) -> Result<(), BerlinError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = (buf.len() - offset).min(BERLIN_I2C_MAX_TRANSFER_SIZE);
            let reg_bytes = (reg + offset as u32).to_be_bytes();
            let mut ops = [
                I2cOp::Write(&reg_bytes),
                I2cOp::Read(&mut buf[offset..offset + n]),
            ];
            self.bus
                .transfer(self.addr, &mut ops)
                .await
                .map_err(BerlinError::Bus)?;
            offset += n;
        }
        Ok(())
    }

    async fn raw_write(&mut self, reg: u32, data: &[u8]) -> Result<(), BerlinError> {
        let mut offset = 0usize;
        while offset < data.len() {
            let n = (data.len() - offset).min(BERLIN_I2C_MAX_TRANSFER_SIZE);
            let mut frame = [0u8; 4 + BERLIN_I2C_MAX_TRANSFER_SIZE];
            frame[..4].copy_from_slice(&(reg + offset as u32).to_be_bytes());
            frame[4..4 + n].copy_from_slice(&data[offset..offset + n]);
            let mut ops = [I2cOp::Write(&frame[..4 + n])];
            self.bus
                .transfer(self.addr, &mut ops)
                .await
                .map_err(BerlinError::Bus)?;
            offset += n;
        }
        Ok(())
    }
}

// ── SPI transport (Linux `goodix_berlin_spi.c`) ─────────────────────

/// Berlin over SPI: Linux's custom regmap bus. A read clocks out
/// `0xF1 + BE32 register + 0xFF dummy bytes + padding` and the data
/// arrives after the read prefix (flag + register + dummy, 8 bytes
/// for GT9916/D, 9 for GT9897/A); a write clocks out
/// `0xF0 + BE32 register + payload`. One full-duplex transfer per
/// chunk, chip-select asserted per chunk, mode 0 / 8 bits per word
/// (Linux `goodix_berlin_spi_probe` sets `SPI_MODE_0`).
///
/// Chunking mirrors Linux's regmap limits: payload per chunk is at
/// most `max_transfer_size - prefix_len`, where Linux derives
/// `max_transfer_size` from `spi_max_transfer_size(spi)`. NARF's
/// [`SpiBus`] has no such query, so the board glue supplies it at
/// construction; a value that leaves no payload room fails every
/// access with [`SpiError::BufferTooLarge`] rather than truncating.
///
/// The clock frequency is board data in Linux (`spi-max-frequency`
/// in DT) and is likewise supplied by the caller via
/// [`SpiBerlinBus::setup`]; this transport does not invent one.
#[derive(Debug)]
pub struct SpiBerlinBus {
    bus: Arc<dyn SpiBus>,
    cs: u8,
    ic_data: &'static BerlinIcData,
    max_transfer_size: usize,
}

impl SpiBerlinBus {
    /// Wrap a registered SPI bus + chip-select index + per-IC data +
    /// the controller's max transfer size in bytes.
    pub fn new(
        bus: Arc<dyn SpiBus>,
        cs: u8,
        ic_data: &'static BerlinIcData,
        max_transfer_size: usize,
    ) -> Self {
        Self {
            bus,
            cs,
            ic_data,
            max_transfer_size,
        }
    }

    /// Program mode 0 and the board-supplied clock frequency
    /// (Linux `spi_setup` after setting `SPI_MODE_0` /
    /// `bits_per_word = 8`; NARF's trait is byte-oriented).
    pub fn setup(&self, freq_hz: u32) -> Result<(), BerlinError> {
        self.bus
            .set_mode(SpiMode::Mode0)
            .map_err(BerlinError::Spi)?;
        self.bus.set_freq(freq_hz).map_err(BerlinError::Spi)?;
        Ok(())
    }

    /// The underlying bus.
    pub fn bus(&self) -> &Arc<dyn SpiBus> {
        &self.bus
    }

    /// The chip-select index.
    pub fn cs(&self) -> u8 {
        self.cs
    }

    fn chunk_payload(&self, prefix_len: usize) -> Result<usize, BerlinError> {
        self.max_transfer_size
            .checked_sub(prefix_len)
            .filter(|n| *n > 0)
            .ok_or(BerlinError::Spi(SpiError::BufferTooLarge))
    }
}

#[async_trait]
impl BerlinBus for SpiBerlinBus {
    fn bustype(&self) -> u16 {
        bus::SPI
    }

    async fn raw_read(&mut self, reg: u32, buf: &mut [u8]) -> Result<(), BerlinError> {
        let prefix_len = self.ic_data.read_prefix_len();
        let chunk = self.chunk_payload(prefix_len)?;
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = (buf.len() - offset).min(chunk);
            // Buffer format: 0xF1 + addr(4) + dummy(3/4) + data.
            let mut frame = alloc::vec![0xFFu8; prefix_len + n];
            frame[0] = BERLIN_SPI_READ_FLAG;
            frame[1..5].copy_from_slice(&(reg + offset as u32).to_be_bytes());
            let mut rx = alloc::vec![0u8; prefix_len + n];
            self.bus.set_cs(self.cs).map_err(BerlinError::Spi)?;
            self.bus
                .transfer(&frame, &mut rx)
                .map_err(BerlinError::Spi)?;
            buf[offset..offset + n].copy_from_slice(&rx[prefix_len..]);
            offset += n;
        }
        Ok(())
    }

    async fn raw_write(&mut self, reg: u32, data: &[u8]) -> Result<(), BerlinError> {
        let chunk = self.chunk_payload(BERLIN_SPI_WRITE_PREFIX_LEN)?;
        let mut offset = 0usize;
        while offset < data.len() {
            let n = (data.len() - offset).min(chunk);
            let mut frame = Vec::with_capacity(BERLIN_SPI_WRITE_PREFIX_LEN + n);
            frame.push(BERLIN_SPI_WRITE_FLAG);
            frame.extend_from_slice(&(reg + offset as u32).to_be_bytes());
            frame.extend_from_slice(&data[offset..offset + n]);
            self.bus.set_cs(self.cs).map_err(BerlinError::Spi)?;
            self.bus
                .transfer(&frame, &mut [])
                .map_err(BerlinError::Spi)?;
            offset += n;
        }
        Ok(())
    }
}

/// Production Berlin SPI device type: SPI transport + regulator
/// supplies, constructed by the DT probe.
pub type BerlinSpiDevice = BerlinCore<SpiBerlinBus, RegulatorPower>;

// ── Power: fixed/always-on supplies ─────────────────────────────────

/// [`BerlinPower`] for boards whose AVDD/VDDIO rails are always on
/// (fixed regulators): enable/disable are no-ops, and the reset line
/// is driven through a real GPIO controller when one is supplied.
///
/// With no reset GPIO, `set_reset` is a no-op returning `Ok` — the
/// same semantics as Linux's `devm_gpiod_get_optional` + NULL-tolerant
/// `gpiod_set_value_cansleep`.
///
/// The reset line is active-low on every grounded board (DT
/// `reset-gpios` `GPIO_ACTIVE_LOW`, all three QRD DTS nodes), and
/// NARF's [`GpioController`] drives physical levels, so asserting
/// reset drives the pin low and releasing it drives the pin high.
#[derive(Debug, Default)]
pub struct FixedSupplyPower {
    reset: Option<(Arc<dyn GpioController>, u16)>,
}

impl FixedSupplyPower {
    /// Always-on supplies, no reset line.
    pub fn new() -> Self {
        Self { reset: None }
    }

    /// Always-on supplies with a reset line on `controller` pin `pin`.
    pub fn with_reset(controller: Arc<dyn GpioController>, pin: u16) -> Self {
        Self {
            reset: Some((controller, pin)),
        }
    }
}

#[async_trait]
impl BerlinPower for FixedSupplyPower {
    async fn enable_vddio(&mut self) -> Result<(), BerlinError> {
        Ok(())
    }

    async fn enable_avdd(&mut self) -> Result<(), BerlinError> {
        Ok(())
    }

    async fn disable_avdd(&mut self) {}

    async fn disable_vddio(&mut self) {}

    async fn set_reset(&mut self, asserted: bool) -> Result<(), BerlinError> {
        match &self.reset {
            Some((controller, pin)) => controller
                // Active-low: assert = drive low, release = drive high.
                .set_pin(*pin, !asserted)
                .map_err(BerlinError::Gpio),
            None => Ok(()),
        }
    }
}

/// [`BerlinPower`] over the regulator framework (issue #3001):
/// the DT probe resolves `avdd-supply` / `vddio-supply` into real
/// [`narf_regulator::Regulator`] handles and hands them here;
/// [`BerlinCore::power_on`] sequences the enables with Linux's
/// delays. A missing handle is the fixed/always-on rail case
/// (vddio is optional in the binding; avdd is required, so the DT
/// probe never constructs this with `avdd: None` from a DT node —
/// the I2C-client bind, which has no supply description, does).
/// The reset line carries its DT-declared polarity
/// (`reset-gpios` flags bit 0, `GPIO_ACTIVE_LOW`); NARF's
/// [`GpioController`] drives physical levels.
#[derive(Debug, Default)]
pub struct RegulatorPower {
    avdd: Option<narf_regulator::Regulator>,
    vddio: Option<narf_regulator::Regulator>,
    reset: Option<(Arc<dyn GpioController>, u16, bool)>,
}

impl RegulatorPower {
    /// Supplies + reset as resolved by the DT probe. `reset` is
    /// `(controller, pin, active_low)`.
    pub fn new(
        avdd: Option<narf_regulator::Regulator>,
        vddio: Option<narf_regulator::Regulator>,
        reset: Option<(Arc<dyn GpioController>, u16, bool)>,
    ) -> Self {
        Self { avdd, vddio, reset }
    }

    /// Always-on supplies, no reset line (the I2C-client bind,
    /// which carries no supply/reset description).
    pub fn fixed() -> Self {
        Self::default()
    }
}

#[async_trait]
impl BerlinPower for RegulatorPower {
    async fn enable_vddio(&mut self) -> Result<(), BerlinError> {
        match &self.vddio {
            Some(rail) => rail.enable().map_err(|_| BerlinError::Power),
            None => Ok(()),
        }
    }

    async fn enable_avdd(&mut self) -> Result<(), BerlinError> {
        match &self.avdd {
            Some(rail) => rail.enable().map_err(|_| BerlinError::Power),
            None => Ok(()),
        }
    }

    async fn disable_avdd(&mut self) {
        if let Some(rail) = &self.avdd {
            let _ = rail.disable();
        }
    }

    async fn disable_vddio(&mut self) {
        if let Some(rail) = &self.vddio {
            let _ = rail.disable();
        }
    }

    async fn set_reset(&mut self, asserted: bool) -> Result<(), BerlinError> {
        match &self.reset {
            Some((controller, pin, active_low)) => controller
                .set_pin(*pin, asserted != *active_low)
                .map_err(BerlinError::Gpio),
            None => Ok(()),
        }
    }
}

// ── Input configuration + evdev sink ────────────────────────────────

/// Panel geometry for the evdev caps (Linux `touchscreen-size-x` /
/// `touchscreen-size-y`, via `touchscreen_parse_properties`).
/// The default is Linux's `input_set_abs_params` range (0..64K-1),
/// which is what a node without size properties gets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BerlinConfig {
    /// Panel X extent (touchscreen-size-x).
    pub size_x: u32,
    /// Panel Y extent (touchscreen-size-y).
    pub size_y: u32,
}

impl Default for BerlinConfig {
    fn default() -> Self {
        Self {
            size_x: BERLIN_AXIS_MAX,
            size_y: BERLIN_AXIS_MAX,
        }
    }
}

fn axis(min: i32, max: i32) -> AxisInfo {
    AxisInfo {
        min,
        max,
        fuzz: 0,
        flat: 0,
        res: 0,
    }
}

fn axis_max(size: u32) -> i32 {
    size.min(i32::MAX as u32).max(1) as i32
}

/// evdev capabilities for a Berlin device (Linux
/// `goodix_berlin_input_dev_config`): slot-protocol-B MT axes over
/// the panel range, `ABS_MT_TOUCH_MAJOR` 0..255, `BTN_TOUCH`,
/// `INPUT_PROP_DIRECT`. The wire contact id is the MT slot (Linux
/// `input_mt_slot(dev, id)`), and the emitter synthesises releases
/// for ids missing from a frame (Linux `INPUT_MT_DROP_UNUSED`).
pub fn berlin_evdev_caps(config: &BerlinConfig) -> DeviceCaps {
    berlin_evdev_caps_with_bus(config, bus::I2C)
}

/// [`berlin_evdev_caps`] with an explicit bustype: Linux's I2C
/// driver passes `BUS_I2C`, the SPI driver `BUS_SPI`
/// (`goodix_berlin_spi_input_id`); vendor/product stay unassigned
/// either way.
pub fn berlin_evdev_caps_with_bus(config: &BerlinConfig, bustype: u16) -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        BERLIN_INPUT_NAME,
        BERLIN_INPUT_PHYS,
        "",
        InputId::new(bustype, 0, 0, 0),
    );
    // Linux leaves vendor/product unassigned ("should probably be
    // updated from fw info"); 0/0/0 mirrors that.
    let x = AxisInfo {
        min: 0,
        max: axis_max(config.size_x),
        fuzz: 0,
        flat: 0,
        res: BERLIN_AXIS_RES,
    };
    let y = AxisInfo {
        min: 0,
        max: axis_max(config.size_y),
        fuzz: 0,
        flat: 0,
        res: BERLIN_AXIS_RES,
    };
    caps.add_abs_info(abs::ABS_X, x);
    caps.add_abs_info(abs::ABS_Y, y);
    caps.add_abs_info(abs::ABS_MT_SLOT, axis(0, BERLIN_MAX_TOUCH as i32 - 1));
    caps.add_abs_info(abs::ABS_MT_TRACKING_ID, axis(0, 0xFFFF));
    caps.add_abs_info(abs::ABS_MT_POSITION_X, x);
    caps.add_abs_info(abs::ABS_MT_POSITION_Y, y);
    caps.add_abs_info(abs::ABS_MT_TOUCH_MAJOR, axis(0, 255));
    caps.add_key(key::BTN_TOUCH);
    caps.add_prop(prop::DIRECT);
    caps
}

/// [`BerlinSink`] over the evdev router: converts decoded Berlin
/// contacts into [`MtContactUpdate`]s on the device's node. The wire
/// contact id is the slot; ids that vanish from a frame are released
/// (Linux `INPUT_MT_DROP_UNUSED`); `w` rides as
/// `ABS_MT_TOUCH_MAJOR`.
pub struct BerlinEvdevSink {
    node: Arc<DeviceNode>,
    mt: MtEvdevState,
    prev: [bool; BERLIN_MAX_TOUCH],
}

impl core::fmt::Debug for BerlinEvdevSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BerlinEvdevSink")
            .field("node", &"<evdev node>")
            .field("live", &self.mt.active_contacts())
            .finish_non_exhaustive()
    }
}

impl BerlinEvdevSink {
    /// Build a sink on an already-registered evdev node.
    pub fn new(node: Arc<DeviceNode>) -> Self {
        Self {
            node,
            mt: MtEvdevState::new(BERLIN_MAX_TOUCH),
            prev: [false; BERLIN_MAX_TOUCH],
        }
    }

    /// The evdev node this sink reports to.
    pub fn node(&self) -> &Arc<DeviceNode> {
        &self.node
    }
}

impl BerlinSink for BerlinEvdevSink {
    fn report_contacts(&mut self, contacts: &[BerlinContact]) {
        let mut updates = Vec::with_capacity(BERLIN_MAX_TOUCH);
        let mut present = [false; BERLIN_MAX_TOUCH];
        for c in contacts {
            let slot = c.id as usize;
            if slot >= BERLIN_MAX_TOUCH {
                continue;
            }
            present[slot] = true;
            updates.push(MtContactUpdate {
                slot,
                active: true,
                tracking_id: c.id as i32,
                x: c.x as i32,
                y: c.y as i32,
                pressure: None,
                touch_major: Some(c.w as i32),
                touch_minor: None,
                distance: None,
                tool_type: None,
            });
        }
        for (slot, prev) in self.prev.iter().enumerate() {
            if *prev && !present[slot] {
                updates.push(MtContactUpdate {
                    slot,
                    active: false,
                    tracking_id: 0,
                    x: 0,
                    y: 0,
                    pressure: None,
                    touch_major: None,
                    touch_minor: None,
                    distance: None,
                    tool_type: None,
                });
            }
        }
        self.prev = present;
        self.mt
            .dispatch_frame(&self.node, &updates, false, false, false);
    }
}

// ── IRQ outcome ─────────────────────────────────────────────────────

/// What [`BerlinCore::handle_irq`] did. Touch-handler failures
/// (second-read error, touch-data checksum) and header-checksum
/// failures still clear the status register, exactly as Linux's
/// `out_clear` path does — the outcome records them instead of
/// hiding them in an `IRQ_HANDLED`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrqOutcome {
    /// Event header status byte was 0: no event, status not cleared.
    NoEvent,
    /// Event handled (and status cleared).
    Handled {
        /// Contacts reported to the sink in this IRQ.
        contacts_reported: usize,
        /// A firmware reset request (code 3) was handled.
        reset_handled: bool,
    },
    /// Event-header checksum failed: no contacts, status cleared.
    BadHeaderChecksum,
    /// Touch handler failed (too many contacts, second-read error,
    /// or touch-data checksum): no contacts, status cleared.
    TouchDataError,
}

// ── Core driver ─────────────────────────────────────────────────────

/// Berlin core driver state (Linux `struct goodix_berlin_core`).
/// Generic over the register transport ([`BerlinBus`]) and the power
/// implementation ([`BerlinPower`]) so the protocol is fixture-testable
/// without hardware; production uses [`I2cBerlinBus`] +
/// [`FixedSupplyPower`] (see [`BerlinI2cDevice`]).
#[derive(Debug)]
pub struct BerlinCore<B: BerlinBus, P: BerlinPower> {
    bus: B,
    power: P,
    ic_data: &'static BerlinIcData,
    config: BerlinConfig,
    fw_version: Option<FwVersion>,
    touch_data_addr: u32,
    sink: Option<BerlinEvdevSink>,
    device_id: Option<DeviceId>,
    irq_enabled: bool,
    powered: bool,
}

impl<B: BerlinBus, P: BerlinPower> BerlinCore<B, P> {
    /// Probe a Berlin device: power-on → firmware version → IC info
    /// → input-device registration (Linux `goodix_berlin_probe`).
    /// On any failure after a successful power-on the device is
    /// powered off again (Linux `devm_add_action_or_reset`); a
    /// power-on failure itself unwinds internally and returns here
    /// directly. IRQs start gated off — the pump follow-up enables
    /// them once it binds the interrupt line.
    pub async fn probe(bus: B, power: P, config: BerlinConfig) -> Result<Self, BerlinError> {
        Self::probe_with_ic_data(bus, power, config, &GT9916_DATA).await
    }

    /// [`Self::probe`] with explicit per-IC data — Linux's
    /// `device_get_match_data` selection (`gt9916_data` over I2C,
    /// `gt9897_data` over SPI/DT). The transport and power model are
    /// unchanged; only the version / IC-info register addresses move.
    pub async fn probe_with_ic_data(
        bus: B,
        power: P,
        config: BerlinConfig,
        ic_data: &'static BerlinIcData,
    ) -> Result<Self, BerlinError> {
        let mut core = Self {
            bus,
            power,
            ic_data,
            config,
            fw_version: None,
            touch_data_addr: 0,
            sink: None,
            device_id: None,
            irq_enabled: false,
            powered: false,
        };
        core.power_on().await?;
        match core.probe_inner().await {
            Ok(()) => Ok(core),
            Err(e) => {
                core.power_off().await;
                Err(e)
            }
        }
    }

    async fn probe_inner(&mut self) -> Result<(), BerlinError> {
        self.read_version().await?;
        self.get_ic_info().await?;
        let caps = berlin_evdev_caps_with_bus(&self.config, self.bus.bustype());
        let (id, node) = ROUTER.register_device(caps);
        self.device_id = Some(id);
        self.sink = Some(BerlinEvdevSink::new(node));
        let _ = writeln!(
            narf_console::Writer,
            "  goodix-berlin: probed (fw patch {:?}, touch_data_addr {:#x})",
            self.fw_version.map(|v| v.patch_pid),
            self.touch_data_addr,
        );
        Ok(())
    }

    /// Power-on sequence (Linux `goodix_berlin_power_on`): VDDIO →
    /// 3 ms → AVDD → 15 ms → release reset → 4 ms → device-confirm
    /// (write/read-back ×3) → 100 ms boot wait. An AVDD-enable failure
    /// disables VDDIO again; a device-confirm failure asserts reset
    /// and disables both supplies. A reset-drive failure fails the
    /// power-on — stricter than Linux, whose gpiod calls are void,
    /// because a reset line that will not move is a real fault.
    pub async fn power_on(&mut self) -> Result<(), BerlinError> {
        self.powered = false;
        self.power.enable_vddio().await?;
        narf_time::sleep_ms(BERLIN_VDDIO_SETTLE_MS).await;
        if let Err(e) = self.power.enable_avdd().await {
            self.power.disable_vddio().await;
            return Err(e);
        }
        narf_time::sleep_ms(BERLIN_AVDD_SETTLE_MS).await;
        self.power.set_reset(false).await?;
        narf_time::sleep_ms(BERLIN_RESET_SETTLE_MS).await;
        if let Err(e) = self.dev_confirm().await {
            let _ = self.power.set_reset(true).await;
            self.power.disable_avdd().await;
            self.power.disable_vddio().await;
            return Err(e);
        }
        narf_time::sleep_ms(BERLIN_BOOT_WAIT_MS).await;
        self.powered = true;
        Ok(())
    }

    /// Power-off (Linux `goodix_berlin_power_off`): assert reset,
    /// disable AVDD, disable VDDIO. Errors are ignored, as in Linux.
    pub async fn power_off(&mut self) {
        let _ = self.power.set_reset(true).await;
        self.power.disable_avdd().await;
        self.power.disable_vddio().await;
        self.powered = false;
    }

    /// Device-confirm (Linux `goodix_berlin_dev_confirm`): write
    /// 8 × 0xAA to the boot-option register and read it back, up to
    /// 3 attempts with 5 ms between them.
    async fn dev_confirm(&mut self) -> Result<(), BerlinError> {
        let tx = [BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN];
        let mut rx = [0u8; BERLIN_DEV_CONFIRM_LEN];
        for _ in 0..BERLIN_DEV_CONFIRM_RETRIES {
            self.bus.raw_write(BERLIN_BOOTOPTION_ADDR, &tx).await?;
            self.bus.raw_read(BERLIN_BOOTOPTION_ADDR, &mut rx).await?;
            if tx == rx {
                return Ok(());
            }
            narf_time::sleep_ms(BERLIN_DEV_CONFIRM_RETRY_DELAY_MS).await;
        }
        Err(BerlinError::DevConfirmFailed)
    }

    /// Read + checksum-validate the firmware version block
    /// (Linux `goodix_berlin_read_version`).
    pub async fn read_version(&mut self) -> Result<FwVersion, BerlinError> {
        let mut buf = [0u8; FwVersion::SIZE];
        self.bus
            .raw_read(self.ic_data.fw_version_info_addr, &mut buf)
            .await?;
        let version = FwVersion::parse(&buf)?;
        self.fw_version = Some(version);
        Ok(version)
    }

    /// Read the IC-info block and extract the touch-data register
    /// address (Linux `goodix_berlin_get_ic_info`): length read,
    /// length bound, full read, length-prefix agreement, dummy-data
    /// rejection, checksum, layout parse, non-null address.
    pub async fn get_ic_info(&mut self) -> Result<u32, BerlinError> {
        let mut len_buf = [0u8; 2];
        self.bus
            .raw_read(self.ic_data.ic_info_addr, &mut len_buf)
            .await?;
        let length = u16::from_le_bytes(len_buf) as usize;
        if !(2..BERLIN_IC_INFO_MAX_LEN).contains(&length) {
            return Err(BerlinError::InvalidIcInfo);
        }
        let mut buf = alloc::vec![0u8; length];
        self.bus
            .raw_read(self.ic_data.ic_info_addr, &mut buf)
            .await?;
        // Dummy data first: a missing device reads back all 0x00 or
        // all 0xff, whose length prefix cannot agree with the length
        // just read, so checking the prefix first would misclassify
        // it as a malformed block instead of an absent device (Linux
        // `goodix_berlin_get_ic_info` checks dummy data before the
        // checksum, and has no prefix-agreement check to pre-empt it).
        if is_dummy_data(&buf) {
            return Err(BerlinError::DummyData);
        }
        if u16::from_le_bytes([buf[0], buf[1]]) as usize != length {
            return Err(BerlinError::InvalidIcInfo);
        }
        if !checksum_valid(&buf) {
            return Err(BerlinError::BadChecksum);
        }
        let addr = parse_ic_info(&buf)?;
        if addr == 0 {
            return Err(BerlinError::NoTouchDataAddr);
        }
        self.touch_data_addr = addr;
        Ok(addr)
    }

    /// IRQ handler (Linux `goodix_berlin_irq`). Reads the 26-byte
    /// event head; a zero status byte is no event (and the status
    /// register is left alone); a header-checksum failure clears the
    /// status and reports [`IrqOutcome::BadHeaderChecksum`]; otherwise
    /// the touch handler and the firmware-request dispatch run, then
    /// the status register is cleared.
    pub async fn handle_irq(&mut self) -> Result<IrqOutcome, BerlinError> {
        let mut event = [0u8; BERLIN_EVENT_BUFFER_LEN];
        self.bus
            .raw_read(self.touch_data_addr, &mut event[..BERLIN_EVENT_HEAD_LEN])
            .await?;
        if event[0] == 0 {
            return Ok(IrqOutcome::NoEvent);
        }
        let header = match decode_event_header(&event[..BERLIN_HEADER_SIZE]) {
            Ok(h) => h,
            Err(BerlinError::BadChecksum) => {
                self.clear_status().await?;
                return Ok(IrqOutcome::BadHeaderChecksum);
            }
            Err(e) => return Err(e),
        };
        let mut contacts_reported = 0usize;
        let mut reset_handled = false;
        if header.status & BERLIN_TOUCH_EVENT_BIT != 0 {
            match self.touch_handler(&mut event).await {
                Ok(n) => contacts_reported = n,
                Err(_) => {
                    self.clear_status().await?;
                    return Ok(IrqOutcome::TouchDataError);
                }
            }
        }
        if header.status & BERLIN_REQUEST_EVENT_BIT != 0 {
            match header.request_type {
                BERLIN_REQUEST_CODE_RESET => {
                    self.request_handle_reset().await;
                    reset_handled = true;
                }
                code => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  goodix-berlin: unsupported request code {:#x}",
                        code,
                    );
                }
            }
        }
        self.clear_status().await?;
        Ok(IrqOutcome::Handled {
            contacts_reported,
            reset_handled,
        })
    }

    /// Touch-event half of the IRQ (Linux
    /// `goodix_berlin_touch_handler`): over-2-contact second read,
    /// whole-buffer checksum, contact decode + report. A count over
    /// [`BERLIN_MAX_TOUCH`] reports nothing.
    async fn touch_handler(
        &mut self,
        event: &mut [u8; BERLIN_EVENT_BUFFER_LEN],
    ) -> Result<usize, BerlinError> {
        let count = (event[2] & BERLIN_TOUCH_COUNT_MASK) as usize;
        if count > BERLIN_MAX_TOUCH {
            return Err(BerlinError::BadTouchCount);
        }
        if count > 2 {
            // The first read already holds contacts 0-1 plus the
            // first 2 bytes of contact 2; the second read completes
            // the buffer (Linux `goodix_berlin_get_remaining_contacts`).
            let offset = 2 * BERLIN_TOUCH_SIZE + BERLIN_CHECKSUM_SIZE;
            let addr = self.touch_data_addr + BERLIN_HEADER_SIZE as u32 + offset as u32;
            let start = BERLIN_HEADER_SIZE + offset;
            let end = start + (count - 2) * BERLIN_TOUCH_SIZE;
            self.bus.raw_read(addr, &mut event[start..end]).await?;
        }
        let contacts = decode_touch_data(&event[BERLIN_HEADER_SIZE..], count)?;
        let n = contacts.len();
        if let Some(sink) = self.sink.as_mut() {
            sink.report_contacts(&contacts);
        }
        Ok(n)
    }

    /// Firmware-request reset (Linux
    /// `goodix_berlin_request_handle_reset`): assert reset, 2 ms,
    /// release reset, 100 ms boot wait. GPIO errors are ignored,
    /// as in Linux (the function is void there).
    async fn request_handle_reset(&mut self) {
        let _ = self.power.set_reset(true).await;
        narf_time::sleep_ms(BERLIN_REQUEST_RESET_HOLD_MS).await;
        let _ = self.power.set_reset(false).await;
        narf_time::sleep_ms(BERLIN_BOOT_WAIT_MS).await;
    }

    /// Clear the status register (Linux `out_clear`: write 0 to the
    /// touch-data address). A bus error here propagates — one
    /// deliberate divergence from Linux, which ignores the return,
    /// so a dying bus is visible to the pump instead of silent.
    async fn clear_status(&mut self) -> Result<(), BerlinError> {
        self.bus.raw_write(self.touch_data_addr, &[0]).await
    }

    /// Suspend (Linux `goodix_berlin_suspend`): gate the IRQ and
    /// power off. The pump consults [`BerlinCore::irq_enabled`]
    /// before calling [`BerlinCore::handle_irq`].
    pub async fn suspend(&mut self) {
        self.irq_enabled = false;
        self.power_off().await;
    }

    /// Resume (Linux `goodix_berlin_resume`): power on, then ungate
    /// the IRQ. A power-on failure leaves the IRQ gated off.
    pub async fn resume(&mut self) -> Result<(), BerlinError> {
        self.power_on().await?;
        self.irq_enabled = true;
        Ok(())
    }

    /// Gate the IRQ on (called by the pump bind once it requests
    /// the interrupt line).
    pub fn enable_irq(&mut self) {
        self.irq_enabled = true;
    }

    /// Gate the IRQ off.
    pub fn disable_irq(&mut self) {
        self.irq_enabled = false;
    }

    /// Whether the IRQ is currently gated on.
    pub fn irq_enabled(&self) -> bool {
        self.irq_enabled
    }

    /// Whether the device is powered on.
    pub fn powered(&self) -> bool {
        self.powered
    }

    /// Per-IC data this device probed with.
    pub fn ic_data(&self) -> &'static BerlinIcData {
        self.ic_data
    }

    /// Firmware version read at probe, if any.
    pub fn fw_version(&self) -> Option<FwVersion> {
        self.fw_version
    }

    /// Touch-data register address from the IC info, if probed.
    pub fn touch_data_addr(&self) -> u32 {
        self.touch_data_addr
    }

    /// evdev device id registered at probe, if any.
    pub fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }
}

/// Production Berlin device: I2C transport + regulator supplies.
pub type BerlinI2cDevice = BerlinCore<I2cBerlinBus, RegulatorPower>;

// ── Client probe + registry ─────────────────────────────────────────

/// Probed Berlin devices with no IRQ line wired (I2C-client bind
/// without a resolvable GPIO interrupt), held for
/// [`take_probed_devices`]. DT-bound and ACPI-GPIO-bound devices
/// are owned by their pump tasks instead. The registry itself
/// never holds a lock across an await.
static PROBED_DEVICES: IrqSafeSpinLock<Vec<Arc<IrqSafeSpinLock<BerlinI2cDevice>>>> =
    IrqSafeSpinLock::new(Vec::new());

/// Number of probed Berlin devices currently held.
pub fn probed_device_count() -> usize {
    PROBED_DEVICES.lock().len()
}

/// Take all held probed devices out of the registry. The
/// registry is empty afterwards.
pub fn take_probed_devices() -> Vec<Arc<IrqSafeSpinLock<BerlinI2cDevice>>> {
    core::mem::take(&mut *PROBED_DEVICES.lock())
}

/// Test hook: drop the registry without touching the devices.
pub fn __reset_registry_for_test() {
    PROBED_DEVICES.lock().clear();
}

/// Probe every registered I2C client of kind `"gt9916"` (Linux
/// `i2c_device_id` name) with the I2C transport. When the client's
/// ACPI companion names a GPIO interrupt and that controller is
/// registered, the IRQ pump is wired exactly as on the DT path;
/// otherwise the probed device is held in the module registry. A
/// client that fails probe stays registered and unbound, as in
/// Linux. Returns how many bound.
pub fn bind_clients() -> usize {
    let mut bound = 0usize;
    for client in narf_drivers_i2c::client::clients_of_kind(BERLIN_I2C_KIND) {
        if client.is_bound() {
            continue;
        }
        let bus = I2cBerlinBus::new(client.bus().clone(), client.addr());
        // Initcall context: no executor poll, spin the probe
        // (same as the spd5118 `bind_clients` precedent).
        match narf_scheduler::block_on_spin(BerlinCore::probe(
            bus,
            RegulatorPower::fixed(),
            BerlinConfig::default(),
        )) {
            Ok(core) => {
                // Bound: i2c-dev's I2C_SLAVE now reports the address busy.
                client.mark_bound();
                let _ = writeln!(
                    narf_console::Writer,
                    "  goodix-berlin: bound i2c client addr {:#04x}",
                    client.addr(),
                );
                let pump_target = match client.acpi_irq() {
                    Some(narf_drivers_i2c::client::AcpiIrq::Gpio {
                        controller, pin, ..
                    }) => narf_drivers_gpio::registry::find(controller).map(|ctrl| (ctrl, *pin)),
                    _ => None,
                };
                match pump_target {
                    Some((ctrl, pin)) => {
                        // ACPI GpioInt for Berlin is level-low
                        // (the binding's trigger); the pump drains
                        // while the line is asserted.
                        if let Err(e) = finish_pump(core, ctrl, pin, IRQ_TYPE_LEVEL_LOW) {
                            let _ = writeln!(
                                narf_console::Writer,
                                "  goodix-berlin: irq pump bind failed ({e:?})"
                            );
                        }
                    }
                    None => {
                        // No IRQ line described/resolved: hold the
                        // probed device in the registry rather than
                        // dropping a working touchscreen.
                        PROBED_DEVICES
                            .lock()
                            .push(Arc::new(IrqSafeSpinLock::new(core)));
                    }
                }
                bound += 1;
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  goodix-berlin: probe failed for i2c client addr {:#04x} ({:?})",
                    client.addr(),
                    e,
                );
            }
        }
    }
    bound
}

// ── IRQ pump ────────────────────────────────────────────────────────

/// `IRQ_TYPE_*` values (`dt-bindings/interrupt-controller/irq.h`).
/// The Berlin binding requires level-low; the others are accepted
/// so a board that wires the line differently still pumps.
pub const IRQ_TYPE_EDGE_RISING: u32 = 1;
/// Falling-edge trigger.
pub const IRQ_TYPE_EDGE_FALLING: u32 = 2;
/// Level-high trigger.
pub const IRQ_TYPE_LEVEL_HIGH: u32 = 4;
/// Level-low trigger (the binding's required trigger).
pub const IRQ_TYPE_LEVEL_LOW: u32 = 8;

/// Pump slots: the GPIO handler signature is `fn(pin)`, so each
/// device claims a slot whose handler records into that slot's
/// pending flag. Eight Berlin panels per boot is far past any
/// real board; a ninth bind fails loudly instead of sharing.
const MAX_PUMP_SLOTS: usize = 8;
static PUMP_CLAIMED: [AtomicBool; MAX_PUMP_SLOTS] =
    [const { AtomicBool::new(false) }; MAX_PUMP_SLOTS];
static PUMP_PENDING: [AtomicBool; MAX_PUMP_SLOTS] =
    [const { AtomicBool::new(false) }; MAX_PUMP_SLOTS];

fn pump_handler<const N: usize>(_pin: u16) {
    PUMP_PENDING[N].store(true, Ordering::Release);
}

const PUMP_HANDLERS: [GpioIrqHandler; MAX_PUMP_SLOTS] = [
    pump_handler::<0>,
    pump_handler::<1>,
    pump_handler::<2>,
    pump_handler::<3>,
    pump_handler::<4>,
    pump_handler::<5>,
    pump_handler::<6>,
    pump_handler::<7>,
];

fn claim_pump_slot() -> Option<usize> {
    (0..MAX_PUMP_SLOTS).find(|&i| {
        PUMP_CLAIMED[i]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    })
}

fn release_pump_slot(slot: usize) {
    PUMP_PENDING[slot].store(false, Ordering::Release);
    PUMP_CLAIMED[slot].store(false, Ordering::Release);
}

/// Request the IRQ line and spawn the pump task owning `core`.
/// The handler only records the interrupt; the pump drains
/// `handle_irq` while a level line stays asserted (bounded, so a
/// stuck line cannot livelock the task), rearms the pin, and
/// otherwise sleeps. A bus error backs off 100 ms, as the GT9xx
/// pump does — the device may reappear after a reset.
fn finish_pump<B: BerlinBus + 'static, P: BerlinPower + 'static>(
    mut core: BerlinCore<B, P>,
    ctrl: Arc<dyn GpioController>,
    pin: u16,
    irq_type: u32,
) -> Result<(), narf_bus::ProbeError> {
    let (level_triggered, polarity, pull) = match irq_type {
        IRQ_TYPE_LEVEL_LOW => (true, 1, GpioPull::Up),
        IRQ_TYPE_LEVEL_HIGH => (true, 0, GpioPull::Down),
        IRQ_TYPE_EDGE_FALLING => (false, 1, GpioPull::Up),
        IRQ_TYPE_EDGE_RISING => (false, 0, GpioPull::Down),
        _ => return Err(narf_bus::ProbeError::BadDevice),
    };
    let Some(slot) = claim_pump_slot() else {
        return Err(narf_bus::ProbeError::Other("goodix-berlin: no pump slot"));
    };
    let config = GpioIrqConfig {
        level_triggered,
        polarity,
    };
    if let Err(e) = ctrl.register_irq(pin, pull, config, PUMP_HANDLERS[slot]) {
        release_pump_slot(slot);
        let _ = writeln!(
            narf_console::Writer,
            "  goodix-berlin: register_irq pin {pin} failed ({e:?})"
        );
        return Err(narf_bus::ProbeError::BadDevice);
    }
    core.enable_irq();
    let asserted_low = polarity == 1;
    narf_scheduler::spawn_stackful(async move {
        loop {
            let pending = PUMP_PENDING[slot].swap(false, Ordering::AcqRel);
            let asserted = level_triggered
                && ctrl
                    .read_pin(pin)
                    .map(|high| high != asserted_low)
                    .unwrap_or(false);
            if pending || asserted {
                for _ in 0..16 {
                    match core.handle_irq().await {
                        Ok(IrqOutcome::NoEvent) => break,
                        Ok(_) => {
                            if !level_triggered
                                || !ctrl
                                    .read_pin(pin)
                                    .map(|high| high != asserted_low)
                                    .unwrap_or(false)
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = writeln!(
                                narf_console::Writer,
                                "  goodix-berlin: irq drain failed ({e:?}), backing off"
                            );
                            narf_time::sleep_ms(100).await;
                            break;
                        }
                    }
                }
                let _ = ctrl.rearm_irq(pin);
            }
            narf_time::sleep_ms(1).await;
        }
    });
    Ok(())
}

// ── DT probe ────────────────────────────────────────────────────────

/// SPI chunk bound handed to [`SpiBerlinBus`]: Linux derives it
/// from `spi_max_transfer_size(controller)`; NARF's `SpiBus` has
/// no such query, and 4096 leaves every Berlin frame (the largest
/// is the 1 KiB IC-info block plus prefix) in one chunk on any
/// controller that can clock it. A controller with a smaller
/// hardware limit fails the transfer loudly, never truncates.
pub const BERLIN_SPI_MAX_TRANSFER: usize = 4096;

/// Parsed Berlin DT node (the `goodix,gt9916.yaml` properties).
#[derive(Debug)]
pub struct BerlinDtNode {
    /// Per-IC data selected by the compatible.
    pub ic_data: &'static BerlinIcData,
    /// `reg`: I2C address or SPI chip-select.
    pub reg: u32,
    /// `touchscreen-size-x` (required by the binding).
    pub size_x: u32,
    /// `touchscreen-size-y` (required by the binding).
    pub size_y: u32,
    /// `reset-gpios`: `(controller phandle, pin, active_low)`.
    pub reset: Option<(u32, u16, bool)>,
    /// Interrupt: `(controller phandle, pin, IRQ_TYPE_*)`.
    pub irq: (u32, u16, u32),
    /// `spi-max-frequency` (SPI nodes).
    pub spi_max_frequency: Option<u32>,
}

fn dt_cell(value: &[u8], index: usize) -> Option<u32> {
    let bytes = value.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Parse one Berlin node's properties. Pure: phandle resolution
/// and registry lookups are the probe's job. `inherited_irq_parent`
/// is the closest ancestor `interrupt-parent`, for nodes using
/// legacy `interrupts` without their own. `None` is a binding
/// violation (missing required property, malformed specifier,
/// more than the binding's single interrupt).
pub fn parse_dt_node(
    props: &[(&str, &[u8])],
    inherited_irq_parent: Option<u32>,
) -> Option<BerlinDtNode> {
    let mut ic_data = None;
    let mut reg = None;
    let mut size_x = None;
    let mut size_y = None;
    let mut reset = None;
    let mut irq = None;
    let mut irq_parent = inherited_irq_parent;
    let mut legacy_interrupts: Option<&[u8]> = None;
    let mut spi_max_frequency = None;
    for (name, value) in props {
        match *name {
            "compatible" => {
                if narf_firmware_fdt::compatible_matches(value, GT9897_OF_COMPATIBLE) {
                    ic_data = Some(&GT9897_DATA);
                } else if narf_firmware_fdt::compatible_matches(value, BERLIN_OF_COMPATIBLE) {
                    ic_data = Some(&GT9916_DATA);
                }
            }
            "reg" => reg = dt_cell(value, 0),
            "touchscreen-size-x" => size_x = dt_cell(value, 0),
            "touchscreen-size-y" => size_y = dt_cell(value, 0),
            "reset-gpios" => {
                let phandle = dt_cell(value, 0)?;
                let pin = u16::try_from(dt_cell(value, 1)?).ok()?;
                // GPIO_ACTIVE_LOW is flags bit 0; a missing flags
                // cell defaults active-high per the GPIO binding.
                let active_low = dt_cell(value, 2).unwrap_or(0) & 1 != 0;
                reset = Some((phandle, pin, active_low));
            }
            "interrupt-parent" => irq_parent = dt_cell(value, 0),
            "interrupts" => legacy_interrupts = Some(value),
            "interrupts-extended" => {
                // One specifier: <phandle pin type> for a GPIO
                // interrupt parent (#interrupt-cells = 2). The
                // binding allows at most one interrupt.
                if value.len() != 12 {
                    return None;
                }
                irq = Some((
                    dt_cell(value, 0)?,
                    u16::try_from(dt_cell(value, 1)?).ok()?,
                    dt_cell(value, 2)?,
                ));
            }
            "spi-max-frequency" => spi_max_frequency = dt_cell(value, 0),
            _ => {}
        }
    }
    if irq.is_none() {
        let value = legacy_interrupts?;
        // <pin type>, exactly one interrupt (binding maxItems 1).
        if value.len() != 8 {
            return None;
        }
        irq = Some((
            irq_parent?,
            u16::try_from(dt_cell(value, 0)?).ok()?,
            dt_cell(value, 1)?,
        ));
    }
    let size_x = size_x.filter(|&v| v != 0)?;
    let size_y = size_y.filter(|&v| v != 0)?;
    Some(BerlinDtNode {
        ic_data: ic_data?,
        reg: reg?,
        size_x,
        size_y,
        reset,
        irq: irq?,
        spi_max_frequency,
    })
}

/// Full path of the node carrying `phandle`, if present.
fn phandle_path(blob: &[u8], phandle: u32) -> Option<String> {
    let mut found = None;
    narf_firmware_fdt::for_phandle(blob, phandle, |path, _props, _cells| {
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        found = Some(full);
    });
    found
}

/// Resolve a GPIO controller by DT phandle: controller drivers
/// register under their node path, so phandle -> path -> registry.
fn gpio_by_phandle(blob: &[u8], phandle: u32) -> Option<Arc<dyn GpioController>> {
    narf_drivers_gpio::registry::find(&phandle_path(blob, phandle)?)
}

/// Collect `path`'s properties plus the closest ancestor
/// `interrupt-parent` from the blob.
fn collect_dt_props(blob: &[u8], path: &str) -> (Vec<(String, Vec<u8>)>, Option<u32>) {
    let mut node_props = Vec::new();
    let mut inherited: Option<(usize, u32)> = None;
    narf_firmware_fdt::walk_nodes(blob, |node_path, props| {
        let mut full = String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full == path {
            for (name, value) in props {
                node_props.push((String::from(name), value.to_vec()));
            }
            return;
        }
        // Ancestor of the target node?
        if path.len() > full.len()
            && path.starts_with(&full)
            && path.as_bytes().get(full.len()) == Some(&b'/')
        {
            if let Some(parent) = narf_firmware_fdt::prop_interrupt_parent(props) {
                if inherited.map(|(len, _)| full.len() > len).unwrap_or(true) {
                    inherited = Some((full.len(), parent));
                }
            }
        }
    });
    (node_props, inherited.map(|(_, parent)| parent))
}

/// DT probe for one Berlin node. Deferred (node left unbound for
/// the next walk) when the parent bus, a GPIO controller, or a
/// regulator provider has not registered yet; `BadDevice` on a
/// binding violation or a failed core probe.
fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError;
    let (owned_props, inherited_parent) = collect_dt_props(blob, path);
    let props: Vec<(&str, &[u8])> = owned_props
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    let node = parse_dt_node(&props, inherited_parent).ok_or(ProbeError::BadDevice)?;
    let parent_path = match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((parent, _)) => parent,
        None => return Err(ProbeError::BadDevice),
    };

    // Reset GPIO (optional in the binding, driven when described).
    let reset = match node.reset {
        Some((phandle, pin, active_low)) => {
            let ctrl = gpio_by_phandle(blob, phandle)
                .ok_or(ProbeError::Other("goodix-berlin: deferred, reset gpio"))?;
            if pin >= ctrl.pin_count() {
                return Err(ProbeError::BadDevice);
            }
            // Output, asserted, before power-on (Linux
            // devm_gpiod_get GPIOD_OUT_LOW logical). A controller
            // whose direction is firmware-fixed refuses with
            // Unsupported; the drive below still applies.
            let _ = ctrl.set_direction(pin, GpioDirection::Output);
            ctrl.set_pin(pin, !active_low)
                .map_err(|_| ProbeError::BadDevice)?;
            Some((ctrl, pin, active_low))
        }
        None => None,
    };

    // IRQ GPIO controller.
    let (irq_phandle, irq_pin, irq_type) = node.irq;
    let irq_ctrl = gpio_by_phandle(blob, irq_phandle)
        .ok_or(ProbeError::Other("goodix-berlin: deferred, irq gpio"))?;
    if irq_pin >= irq_ctrl.pin_count() {
        return Err(ProbeError::BadDevice);
    }

    // Supplies: avdd required, vddio optional (binding).
    let avdd = match narf_regulator::resolve_dt_supply(blob, path, "avdd") {
        Ok(rail) => Some(rail),
        Err(narf_regulator::RegulatorError::Deferred) => {
            return Err(ProbeError::Other("goodix-berlin: deferred, avdd supply"));
        }
        Err(_) => return Err(ProbeError::BadDevice),
    };
    let vddio = match narf_regulator::resolve_dt_supply(blob, path, "vddio") {
        Ok(rail) => Some(rail),
        Err(narf_regulator::RegulatorError::NotFound) => None,
        Err(narf_regulator::RegulatorError::Deferred) => {
            return Err(ProbeError::Other("goodix-berlin: deferred, vddio supply"));
        }
        Err(_) => return Err(ProbeError::BadDevice),
    };
    let power = RegulatorPower::new(avdd, vddio, reset);
    let config = BerlinConfig {
        size_x: node.size_x,
        size_y: node.size_y,
    };

    if let Some(bus) = narf_drivers_i2c::registry::find(parent_path) {
        // Linux binds GT9897 over SPI only; an I2C-parent GT9897
        // node is not this driver's (the i2c id table has gt9916).
        if node.ic_data == &GT9897_DATA {
            return Err(ProbeError::NotForThisDriver);
        }
        let addr = u8::try_from(node.reg)
            .ok()
            .filter(|&a| a != 0 && a <= 0x7f)
            .ok_or(ProbeError::BadDevice)?;
        let core = narf_scheduler::block_on_spin(BerlinCore::probe_with_ic_data(
            I2cBerlinBus::new(bus, addr),
            power,
            config,
            node.ic_data,
        ))
        .map_err(|e| {
            let _ = writeln!(
                narf_console::Writer,
                "  goodix-berlin: dt probe {path} failed ({e:?})"
            );
            ProbeError::BadDevice
        })?;
        let _ = writeln!(
            narf_console::Writer,
            "  goodix-berlin: dt bound {path} (i2c addr {addr:#04x}, irq pin {irq_pin})"
        );
        return finish_pump(core, irq_ctrl, irq_pin, irq_type);
    }
    if let Some(bus) = narf_drivers_spi::registry::find(parent_path) {
        let cs = u8::try_from(node.reg).map_err(|_| ProbeError::BadDevice)?;
        let freq = node
            .spi_max_frequency
            .filter(|&f| f != 0)
            .ok_or(ProbeError::BadDevice)?;
        let spi = SpiBerlinBus::new(bus, cs, node.ic_data, BERLIN_SPI_MAX_TRANSFER);
        spi.setup(freq).map_err(|_| ProbeError::BadDevice)?;
        let core = narf_scheduler::block_on_spin(BerlinCore::probe_with_ic_data(
            spi,
            power,
            config,
            node.ic_data,
        ))
        .map_err(|e| {
            let _ = writeln!(
                narf_console::Writer,
                "  goodix-berlin: dt probe {path} failed ({e:?})"
            );
            ProbeError::BadDevice
        })?;
        let _ = writeln!(
            narf_console::Writer,
            "  goodix-berlin: dt bound {path} (spi cs {cs}, irq pin {irq_pin})"
        );
        return finish_pump(core, irq_ctrl, irq_pin, irq_type);
    }
    Err(ProbeError::Other(
        "goodix-berlin: deferred, parent bus not registered",
    ))
}

/// Register the DT match (`goodix,gt9916` / `goodix,gt9897`).
/// The Stage::Device/Late `probe_all_dt` walks bind enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "goodix-berlin",
        compatible: &[BERLIN_OF_COMPATIBLE, GT9897_OF_COMPATIBLE],
        probe: dt_probe,
    });
}

/// Initcalls: DT match at Subsys; I2C-client bind + DT walk at
/// Device; a Late DT re-walk so nodes deferred on a parent bus /
/// GPIO / regulator provider that registered at Device still bind.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    let _ = writeln!(
        narf_console::Writer,
        "  goodix-berlin: loaded (i2c kind \"{}\", OF \"{}\" / \"{}\")",
        BERLIN_I2C_KIND,
        BERLIN_OF_COMPATIBLE,
        GT9897_OF_COMPATIBLE,
    );
    narf_init::register(Stage::Subsys, "goodix-berlin-dt", || {
        register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Device, "goodix-berlin-i2c", || {
        let bound = bind_clients();
        let dt_bound = narf_bus::probe_all_dt();
        if bound == 0 && dt_bound == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
    narf_init::register(Stage::Late, "goodix-berlin-dt-late", || {
        if narf_bus::probe_all_dt() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

// ── Kernel-test smokes ──────────────────────────────────────────────
//
// Fixtures are built from the Linux numbers in the module docs, not
// from the code under test: the frame layout, checksums, register
// addresses and delays all come from `goodix_berlin_core.c` /
// `goodix_berlin_i2c.c` / `goodix_berlin.h` @ fe6ff8d5. The mock bus
// is a local copy of the `tests.rs` MockBus shape (record writes,
// serve canned reads) because that module is x86_64-only and this
// module is cross-arch.

pub mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;
    use async_trait::async_trait;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
    use narf_input::evdev::{abs, bus, key, prop, EventType, ROUTER};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Drive an async future to completion without the executor (the
    /// mock bus completes on first poll; `block_on_spin` re-polls on
    /// Pending, which is also how the FCH bus's yield-based waits make
    /// progress under a sync caller).
    fn run<F: core::future::Future>(fut: F) -> F::Output {
        narf_scheduler::block_on_spin(fut)
    }

    // ── Mocks ───────────────────────────────────────────────────────

    #[derive(Debug)]
    struct MockBus {
        canned_reads: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        captured_writes: IrqSafeSpinLock<Vec<Vec<u8>>>,
        fail_next: AtomicUsize,
    }

    impl MockBus {
        fn new() -> Self {
            Self {
                canned_reads: IrqSafeSpinLock::new(VecDeque::new()),
                captured_writes: IrqSafeSpinLock::new(Vec::new()),
                fail_next: AtomicUsize::new(0),
            }
        }

        fn stage_read(&self, data: Vec<u8>) {
            self.canned_reads.lock().push_back(data);
        }

        fn writes(&self) -> Vec<Vec<u8>> {
            self.captured_writes.lock().clone()
        }

        /// Fail the next `n` transfers with a bus timeout.
        fn fail_next(&self, n: usize) {
            self.fail_next.store(n, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl I2cBus for MockBus {
        async fn transfer(&self, _addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
            if self.fail_next.load(Ordering::SeqCst) > 0 {
                self.fail_next.fetch_sub(1, Ordering::SeqCst);
                return Err(I2cError::Timeout);
            }
            for op in ops.iter_mut() {
                match op {
                    I2cOp::Write(data) => {
                        self.captured_writes.lock().push((*data).to_vec());
                    }
                    I2cOp::Read(buf) => {
                        let canned = self
                            .canned_reads
                            .lock()
                            .pop_front()
                            .unwrap_or_else(|| alloc::vec![0u8; buf.len()]);
                        let n = canned.len().min(buf.len());
                        buf[..n].copy_from_slice(&canned[..n]);
                        for byte in buf.iter_mut().skip(n) {
                            *byte = 0;
                        }
                    }
                }
            }
            Ok(())
        }

        fn name(&self) -> &str {
            "mock-i2c"
        }
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum PowerOp {
        EnableVddio,
        EnableAvdd,
        DisableAvdd,
        DisableVddio,
        SetReset(bool),
    }

    /// Recording power implementation. Clones share one op log, so
    /// the test keeps a handle while the core owns its clone.
    #[derive(Debug, Clone)]
    struct MockPower {
        ops: Arc<IrqSafeSpinLock<Vec<PowerOp>>>,
        fail_next: Arc<IrqSafeSpinLock<Option<PowerOp>>>,
    }

    impl MockPower {
        fn new() -> Self {
            Self {
                ops: Arc::new(IrqSafeSpinLock::new(Vec::new())),
                fail_next: Arc::new(IrqSafeSpinLock::new(None)),
            }
        }

        fn ops(&self) -> Vec<PowerOp> {
            self.ops.lock().clone()
        }

        /// Fail the next attempt of `op` with [`BerlinError::Power`].
        fn fail_next(&self, op: PowerOp) {
            *self.fail_next.lock() = Some(op);
        }

        fn maybe_fail(&self, op: PowerOp) -> Result<(), BerlinError> {
            let mut fail = self.fail_next.lock();
            if *fail == Some(op) {
                *fail = None;
                return Err(BerlinError::Power);
            }
            Ok(())
        }
    }

    #[async_trait]
    impl BerlinPower for MockPower {
        async fn enable_vddio(&mut self) -> Result<(), BerlinError> {
            self.ops.lock().push(PowerOp::EnableVddio);
            self.maybe_fail(PowerOp::EnableVddio)
        }

        async fn enable_avdd(&mut self) -> Result<(), BerlinError> {
            self.ops.lock().push(PowerOp::EnableAvdd);
            self.maybe_fail(PowerOp::EnableAvdd)
        }

        async fn disable_avdd(&mut self) {
            self.ops.lock().push(PowerOp::DisableAvdd);
        }

        async fn disable_vddio(&mut self) {
            self.ops.lock().push(PowerOp::DisableVddio);
        }

        async fn set_reset(&mut self, asserted: bool) -> Result<(), BerlinError> {
            self.ops.lock().push(PowerOp::SetReset(asserted));
            self.maybe_fail(PowerOp::SetReset(asserted))
        }
    }

    // ── Fixture builders (Linux layout, checksums computed) ─────────

    /// 16-bit sum checksum (Linux `goodix_berlin_checksum_valid`).
    fn checksum_of(data: &[u8]) -> u16 {
        data.iter().fold(0u32, |acc, b| acc.wrapping_add(*b as u32)) as u16
    }

    /// Firmware-version block: recognisable field bytes + valid checksum.
    fn fw_version_fixture(sensor_id: u8) -> [u8; FwVersion::SIZE] {
        let mut buf = [0u8; FwVersion::SIZE];
        buf[0..6].copy_from_slice(b"GT9916");
        buf[6..9].copy_from_slice(b"Gx1");
        buf[10..18].copy_from_slice(b"9916P001");
        buf[18..22].copy_from_slice(b"1.01");
        buf[23] = sensor_id;
        let sum = checksum_of(&buf[..FwVersion::SIZE - 2]);
        buf[FwVersion::SIZE - 2..].copy_from_slice(&sum.to_le_bytes());
        buf
    }

    /// Minimal valid IC-info buffer for `touch_data_addr`, with the
    /// five LE16 parameter groups all empty (count 0). Layout:
    /// length(2) + version(16) + feature(10) + counts(4) + groups(5)
    /// + misc(48) + checksum(2) = 87 bytes.
    fn ic_info_fixture(touch_data_addr: u32) -> Vec<u8> {
        ic_info_fixture_groups(touch_data_addr, &[0, 0, 0, 0, 0])
    }

    /// IC-info buffer with the given per-group LE16 counts. Each
    /// group contributes 1 + 2×count bytes; the group payload bytes
    /// are filled with 0x11 so a walker that skips the wrong width
    /// lands on the wrong misc offset and the address check fails.
    fn ic_info_fixture_groups(touch_data_addr: u32, groups: &[u8; 5]) -> Vec<u8> {
        let groups_len: usize = groups.iter().map(|n| 1 + (*n as usize) * 2).sum();
        let total = 2 + 16 + 10 + 4 + groups_len + 48 + 2;
        let mut buf = alloc::vec![0u8; total];
        buf[0..2].copy_from_slice(&(total as u16).to_le_bytes());
        // counts: drv_num=1, sen_num=1, button_num=0, force_num=0.
        buf[28] = 1;
        buf[29] = 1;
        let mut off = 32;
        for n in groups {
            buf[off] = *n;
            for i in 0..(*n as usize) * 2 {
                buf[off + 1 + i] = 0x11;
            }
            off += 1 + (*n as usize) * 2;
        }
        // misc struct: touch_data_addr is a LE32 at misc + 44.
        buf[off + 44..off + 48].copy_from_slice(&touch_data_addr.to_le_bytes());
        let sum = checksum_of(&buf[..total - 2]);
        buf[total - 2..].copy_from_slice(&sum.to_le_bytes());
        buf
    }

    /// One contact record: status = (id << 4) | type, reserved 0,
    /// x/y/w LE16.
    fn contact_bytes(id: u8, point_type: u8, x: u16, y: u16, w: u16) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = (id << BERLIN_TOUCH_ID_SHIFT) | (point_type & BERLIN_POINT_TYPE_MASK);
        b[2..4].copy_from_slice(&x.to_le_bytes());
        b[4..6].copy_from_slice(&y.to_le_bytes());
        b[6..8].copy_from_slice(&w.to_le_bytes());
        b
    }

    /// Full touch-data region for `contacts`: N×8-byte records +
    /// trailing LE16 checksum.
    fn touch_data_bytes(contacts: &[(u8, u8, u16, u16, u16)]) -> Vec<u8> {
        let mut data = Vec::with_capacity(contacts.len() * 8 + 2);
        for (id, ty, x, y, w) in contacts {
            data.extend_from_slice(&contact_bytes(*id, *ty, *x, *y, *w));
        }
        let sum = checksum_of(&data);
        data.extend_from_slice(&sum.to_le_bytes());
        data
    }

    /// 26-byte IRQ head read: 8-byte header (status, reserved,
    /// request_type, reserved, header checksum) + the first 18 bytes
    /// of the touch-data region (contacts 0-1, plus the first 2 bytes
    /// of contact 2 when there are more than 2).
    fn event_head_fixture(
        status: u8,
        request_type: u8,
        contacts: &[(u8, u8, u16, u16, u16)],
    ) -> [u8; BERLIN_EVENT_HEAD_LEN] {
        let mut head = [0u8; BERLIN_EVENT_HEAD_LEN];
        head[0] = status;
        head[2] = request_type;
        let sum = checksum_of(&head[..6]);
        head[6..8].copy_from_slice(&sum.to_le_bytes());
        let data = touch_data_bytes(contacts);
        let n = data.len().min(BERLIN_EVENT_HEAD_LEN - BERLIN_HEADER_SIZE);
        head[BERLIN_HEADER_SIZE..BERLIN_HEADER_SIZE + n].copy_from_slice(&data[..n]);
        head
    }

    /// Second-read payload for a >2-contact event: the tail of the
    /// touch-data region past the 18 bytes the head read holds.
    fn second_read_bytes(contacts: &[(u8, u8, u16, u16, u16)]) -> Vec<u8> {
        let data = touch_data_bytes(contacts);
        data[BERLIN_EVENT_HEAD_LEN - BERLIN_HEADER_SIZE..].to_vec()
    }

    /// Fixture touch-data address used by every probe smoke.
    const FIXTURE_TOUCH_ADDR: u32 = 0x20000;

    /// The dev-confirm write frame: register 0x10000 BE + 8 × 0xAA.
    fn dev_confirm_write() -> Vec<u8> {
        let mut expect = alloc::vec![0x00, 0x01, 0x00, 0x00];
        expect.extend_from_slice(&[BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        expect
    }

    /// Stage the probe's four canned reads in consumption order:
    /// dev-confirm read-back, version block, IC-info length, IC-info.
    fn stage_probe_reads(bus: &MockBus) {
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        bus.stage_read(fw_version_fixture(7).to_vec());
        let ic = ic_info_fixture(FIXTURE_TOUCH_ADDR);
        bus.stage_read((ic.len() as u16).to_le_bytes().to_vec());
        bus.stage_read(ic);
    }

    /// Probe with the mock bus + mock power directly, so the test
    /// keeps both mocks for assertions. Returns the core and the
    /// shared power handle (the core owns a clone).
    fn probe_with_mocks(
        bus: &Arc<MockBus>,
        power: MockPower,
    ) -> Result<BerlinCore<I2cBerlinBus, MockPower>, BerlinError> {
        let dynbus: Arc<dyn I2cBus> = bus.clone();
        run(BerlinCore::probe(
            I2cBerlinBus::new(dynbus, 0x5d),
            power,
            BerlinConfig::default(),
        ))
    }

    /// A probed core with an open evdev reader on its node, plus the
    /// mock bus and the shared power handle.
    fn probed_with_reader() -> (
        BerlinCore<I2cBerlinBus, MockPower>,
        Arc<MockBus>,
        MockPower,
        narf_input::evdev::Reader,
    ) {
        let bus = Arc::new(MockBus::new());
        let power = MockPower::new();
        stage_probe_reads(&bus);
        let core = match probe_with_mocks(&bus, power.clone()) {
            Ok(c) => c,
            Err(e) => panic!("probed_with_reader: probe failed: {:?}", e),
        };
        let id = core.device_id().expect("probe registered a node");
        let reader = ROUTER.open_reader(id).expect("reader opens");
        (core, bus, power, reader)
    }

    /// Read every pending event from `reader` into a Vec.
    fn drain(reader: &narf_input::evdev::Reader) -> Vec<narf_input::evdev::EvdevEvent> {
        let mut out = Vec::new();
        while let Some(ev) = reader.poll_event() {
            out.push(ev);
        }
        out
    }

    fn has(events: &[narf_input::evdev::EvdevEvent], ty: EventType, code: u16, value: i32) -> bool {
        events
            .iter()
            .any(|e| e.type_ == ty && e.code == code && e.value == value)
    }

    /// Expected power-op order for a successful power-on.
    const POWER_ON_OPS: &[PowerOp] = &[
        PowerOp::EnableVddio,
        PowerOp::EnableAvdd,
        PowerOp::SetReset(false),
    ];

    // ── Pure decoders ───────────────────────────────────────────────

    fn smoke_berlin_checksum_valid() -> TestResult {
        // sum(1,2,3) = 6.
        if !checksum_valid(&[1, 2, 3, 6, 0]) {
            return TestResult::Fail("valid checksum rejected");
        }
        if checksum_valid(&[1, 2, 3, 7, 0]) {
            return TestResult::Fail("corrupt checksum accepted");
        }
        // 16-bit truncation: 257 * 0xff + 7 = 0x10006 truncates to 6.
        let mut buf = alloc::vec![0xffu8; 260];
        buf[257] = 7;
        buf[258] = 6;
        buf[259] = 0;
        if !checksum_valid(&buf) {
            return TestResult::Fail("truncated-u16 checksum rejected");
        }
        if checksum_valid(&[1]) || checksum_valid(&[]) {
            return TestResult::Fail("short buffer accepted as checksum");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_checksum_valid);

    fn smoke_berlin_dummy_data() -> TestResult {
        if !is_dummy_data(&[0, 0, 0]) || !is_dummy_data(&[0xff, 0xff]) {
            return TestResult::Fail("all-00 / all-ff not dummy");
        }
        if is_dummy_data(&[0, 0, 1]) || is_dummy_data(&[0xff, 0xfe]) {
            return TestResult::Fail("live byte classified dummy");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_dummy_data);

    fn smoke_berlin_fw_version_parse() -> TestResult {
        let bytes = fw_version_fixture(7);
        let v = match FwVersion::parse(&bytes) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("valid version block rejected"),
        };
        if v.sensor_id != 7 || v.rom_pid != *b"GT9916" || v.patch_pid != *b"9916P001" {
            return TestResult::Fail("version fields mis-parsed");
        }
        let mut bad = bytes;
        bad[27] ^= 0x01;
        if FwVersion::parse(&bad).is_ok() {
            return TestResult::Fail("corrupt version checksum accepted");
        }
        if FwVersion::parse(&bytes[..10]).is_ok() {
            return TestResult::Fail("short version block accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_fw_version_parse);

    fn smoke_berlin_ic_info_parse() -> TestResult {
        let addr = match parse_ic_info(&ic_info_fixture(0x20000)) {
            Ok(a) => a,
            Err(_) => return TestResult::Fail("minimal ic-info rejected"),
        };
        if addr != 0x20000 {
            return TestResult::Fail("ic-info touch address mis-parsed");
        }
        // Non-empty parameter groups: the walker must skip 1+2n bytes
        // per group and still land on the misc struct.
        let grouped = ic_info_fixture_groups(0x30000, &[2, 0, 1, 3, 0]);
        if parse_ic_info(&grouped) != Ok(0x30000) {
            return TestResult::Fail("grouped ic-info mis-parsed");
        }
        // Truncated before the misc struct.
        let mut short = ic_info_fixture(0x20000);
        short.truncate(40);
        if parse_ic_info(&short).is_ok() {
            return TestResult::Fail("truncated ic-info accepted");
        }
        // Misc struct overruns the buffer.
        let mut overrun = ic_info_fixture(0x20000);
        overrun.truncate(80);
        if parse_ic_info(&overrun).is_ok() {
            return TestResult::Fail("overrun ic-info accepted");
        }
        if parse_ic_info(&[]).is_ok() {
            return TestResult::Fail("empty ic-info accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_ic_info_parse);

    // ── Probe ───────────────────────────────────────────────────────

    fn smoke_berlin_probe_happy_path() -> TestResult {
        let bus = Arc::new(MockBus::new());
        let power = MockPower::new();
        stage_probe_reads(&bus);
        let core = match probe_with_mocks(&bus, power.clone()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("probe failed on valid fixture"),
        };
        if core.touch_data_addr() != FIXTURE_TOUCH_ADDR {
            return TestResult::Fail("probe did not store touch_data_addr");
        }
        if core.fw_version().map(|v| v.sensor_id) != Some(7) {
            return TestResult::Fail("probe did not store fw version");
        }
        if !core.powered() || core.irq_enabled() {
            return TestResult::Fail("probe left wrong power/irq state");
        }
        if core.device_id().is_none() {
            return TestResult::Fail("probe did not register an evdev node");
        }
        if power.ops() != POWER_ON_OPS {
            return TestResult::Fail("power-on op order wrong");
        }
        // The mock captures every I2C write op, including the
        // register-address write that precedes each read: dev-confirm
        // write, dev-confirm read-back address, version address, then
        // the IC-info address twice (length read + full read).
        let writes = bus.writes();
        let expect = [
            dev_confirm_write(),
            BERLIN_BOOTOPTION_ADDR.to_be_bytes().to_vec(),
            GT9916_DATA.fw_version_info_addr.to_be_bytes().to_vec(),
            GT9916_DATA.ic_info_addr.to_be_bytes().to_vec(),
            GT9916_DATA.ic_info_addr.to_be_bytes().to_vec(),
        ];
        if writes != expect {
            return TestResult::Fail("probe write sequence wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_probe_happy_path);

    fn smoke_berlin_probe_gt9897_a_variant_addresses() -> TestResult {
        // GT9897 (Berlin-A): probe must read the version block at
        // 0x1000C and the IC info at 0x10068 (Linux
        // `GOODIX_BERLIN_*_ADDR_A`), never the GT9916 D addresses.
        // Address writes ride the mock bus as 4-byte BE frames.
        if GT9897_DATA.fw_version_info_addr != 0x1000C || GT9897_DATA.ic_info_addr != 0x10068 {
            return TestResult::Fail("GT9897 A-variant addresses wrong");
        }
        if GT9897_OF_COMPATIBLE != "goodix,gt9897" {
            return TestResult::Fail("GT9897 OF compatible wrong");
        }
        let bus = Arc::new(MockBus::new());
        stage_probe_reads(&bus);
        let dynbus: Arc<dyn I2cBus> = bus.clone();
        let core = match run(BerlinCore::probe_with_ic_data(
            I2cBerlinBus::new(dynbus, 0x5d),
            MockPower::new(),
            BerlinConfig::default(),
            &GT9897_DATA,
        )) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("GT9897 probe failed on valid fixture"),
        };
        if core.ic_data() != &GT9897_DATA || core.touch_data_addr() != FIXTURE_TOUCH_ADDR {
            return TestResult::Fail("GT9897 probe stored wrong ic data / touch addr");
        }
        let writes = bus.writes();
        for addr in [0x1000Cu32, 0x10068] {
            if !writes.contains(&addr.to_be_bytes().to_vec()) {
                return TestResult::Fail("GT9897 probe never addressed an A-variant register");
            }
        }
        for addr in [0x10014u32, 0x10070] {
            if writes.contains(&addr.to_be_bytes().to_vec()) {
                return TestResult::Fail("GT9897 probe addressed a GT9916 D-variant register");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_gt9897_a_variant_addresses
    );

    fn smoke_berlin_probe_bus_failure() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.fail_next(1);
        stage_probe_reads(&bus);
        match probe_with_mocks(&bus, MockPower::new()) {
            Ok(_) => TestResult::Fail("probe succeeded with the bus failing"),
            Err(BerlinError::Bus(I2cError::Timeout)) => TestResult::Pass,
            Err(_) => TestResult::Fail("bus failure mapped to wrong error"),
        }
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_bus_failure
    );

    fn smoke_berlin_probe_avdd_failure_unwinds() -> TestResult {
        let bus = Arc::new(MockBus::new());
        let power = MockPower::new();
        power.fail_next(PowerOp::EnableAvdd);
        stage_probe_reads(&bus);
        match probe_with_mocks(&bus, power.clone()) {
            Ok(_) => return TestResult::Fail("probe succeeded with AVDD failing"),
            Err(BerlinError::Power) => {}
            Err(_) => return TestResult::Fail("AVDD failure mapped to wrong error"),
        }
        // Linux power_on unwinds VDDIO when AVDD enable fails.
        if power.ops()
            != [
                PowerOp::EnableVddio,
                PowerOp::EnableAvdd,
                PowerOp::DisableVddio,
            ]
        {
            return TestResult::Fail("AVDD failure did not unwind VDDIO");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_avdd_failure_unwinds
    );

    fn smoke_berlin_probe_dev_confirm_retry_then_ok() -> TestResult {
        let bus = Arc::new(MockBus::new());
        // First confirm read mismatches (all zeros), second matches.
        bus.stage_read(alloc::vec![0u8; BERLIN_DEV_CONFIRM_LEN]);
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        bus.stage_read(fw_version_fixture(7).to_vec());
        let ic = ic_info_fixture(FIXTURE_TOUCH_ADDR);
        bus.stage_read((ic.len() as u16).to_le_bytes().to_vec());
        bus.stage_read(ic);
        if probe_with_mocks(&bus, MockPower::new()).is_err() {
            return TestResult::Fail("probe failed after confirm retry");
        }
        // Two dev-confirm writes: one per attempt.
        if bus
            .writes()
            .iter()
            .filter(|w| **w == dev_confirm_write())
            .count()
            != 2
        {
            return TestResult::Fail("dev-confirm retry did not rewrite");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_dev_confirm_retry_then_ok
    );

    fn smoke_berlin_probe_dev_confirm_fails() -> TestResult {
        let bus = Arc::new(MockBus::new());
        let power = MockPower::new();
        for _ in 0..3 {
            bus.stage_read(alloc::vec![0u8; BERLIN_DEV_CONFIRM_LEN]);
        }
        match probe_with_mocks(&bus, power.clone()) {
            Ok(_) => return TestResult::Fail("probe succeeded with confirm failing"),
            Err(BerlinError::DevConfirmFailed) => {}
            Err(_) => return TestResult::Fail("confirm failure mapped to wrong error"),
        }
        // Linux unwinds: reset assert + AVDD off + VDDIO off.
        let ops = power.ops();
        if ops.len() < 6
            || ops[..3] != *POWER_ON_OPS
            || ops[3..]
                != [
                    PowerOp::SetReset(true),
                    PowerOp::DisableAvdd,
                    PowerOp::DisableVddio,
                ]
        {
            return TestResult::Fail("confirm failure unwind wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_dev_confirm_fails
    );

    fn smoke_berlin_probe_bad_version_checksum() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        let mut version = fw_version_fixture(7);
        version[26] ^= 0x01;
        bus.stage_read(version.to_vec());
        match probe_with_mocks(&bus, MockPower::new()) {
            Ok(_) => TestResult::Fail("probe succeeded with bad version checksum"),
            Err(BerlinError::BadChecksum) => TestResult::Pass,
            Err(_) => TestResult::Fail("version checksum failure mapped wrong"),
        }
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_bad_version_checksum
    );

    fn smoke_berlin_probe_dummy_ic_info() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        bus.stage_read(fw_version_fixture(7).to_vec());
        let ic = ic_info_fixture(FIXTURE_TOUCH_ADDR);
        bus.stage_read((ic.len() as u16).to_le_bytes().to_vec());
        bus.stage_read(alloc::vec![0u8; ic.len()]);
        match probe_with_mocks(&bus, MockPower::new()) {
            Ok(_) => TestResult::Fail("probe succeeded with dummy ic-info"),
            Err(BerlinError::DummyData) => TestResult::Pass,
            Err(_) => TestResult::Fail("dummy ic-info mapped to wrong error"),
        }
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_dummy_ic_info
    );

    fn smoke_berlin_probe_null_touch_addr() -> TestResult {
        let bus = Arc::new(MockBus::new());
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        bus.stage_read(fw_version_fixture(7).to_vec());
        let ic = ic_info_fixture(0);
        bus.stage_read((ic.len() as u16).to_le_bytes().to_vec());
        bus.stage_read(ic);
        match probe_with_mocks(&bus, MockPower::new()) {
            Ok(_) => TestResult::Fail("probe succeeded with null touch addr"),
            Err(BerlinError::NoTouchDataAddr) => TestResult::Pass,
            Err(_) => TestResult::Fail("null touch addr mapped to wrong error"),
        }
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_probe_null_touch_addr
    );

    fn smoke_berlin_power_on_timing_floor() -> TestResult {
        // power_on sleeps 3 + 15 + 4 + 100 ms; the 100 ms boot wait
        // alone must elapse (same TSC-floor idiom as the i2c-hid-pm
        // smokes: the sleeps use the TSC clock).
        let bus = Arc::new(MockBus::new());
        stage_probe_reads(&bus);
        let mut core = match probe_with_mocks(&bus, MockPower::new()) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("probe failed"),
        };
        run(core.power_off());
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        let start = narf_time::Instant::now();
        if run(core.power_on()).is_err() {
            return TestResult::Fail("second power_on failed");
        }
        let elapsed_ns = narf_time::cycles_to_ns(narf_time::Instant::now().cycles_since(start));
        if elapsed_ns < 100_000_000 {
            return TestResult::Fail("power_on returned before the boot wait");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_power_on_timing_floor
    );

    // ── IRQ + contact reporting ─────────────────────────────────────

    /// The status-clear write frame: touch-data address BE + 0x00.
    fn clear_status_write() -> Vec<u8> {
        let mut expect = FIXTURE_TOUCH_ADDR.to_be_bytes().to_vec();
        expect.push(0);
        expect
    }

    fn smoke_berlin_irq_single_contact() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        bus.stage_read(
            event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 1, &[(2, 0, 100, 200, 30)]).to_vec(),
        );
        match run(core.handle_irq()) {
            Ok(IrqOutcome::Handled {
                contacts_reported: 1,
                reset_handled: false,
            }) => {}
            _ => return TestResult::Fail("single-contact IRQ wrong outcome"),
        }
        let events = drain(&reader);
        let ok = has(&events, EventType::Abs, abs::ABS_MT_SLOT, 2)
            && has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, 2)
            && has(&events, EventType::Abs, abs::ABS_MT_POSITION_X, 100)
            && has(&events, EventType::Abs, abs::ABS_MT_POSITION_Y, 200)
            && has(&events, EventType::Abs, abs::ABS_MT_TOUCH_MAJOR, 30)
            && has(&events, EventType::Abs, abs::ABS_X, 100)
            && has(&events, EventType::Abs, abs::ABS_Y, 200)
            && has(&events, EventType::Key, key::BTN_TOUCH, 1)
            && events.iter().any(|e| e.type_ == EventType::Syn);
        if !ok {
            return TestResult::Fail("single-contact evdev frame wrong");
        }
        if bus.writes().last() != Some(&clear_status_write()) {
            return TestResult::Fail("status register not cleared");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_single_contact
    );

    fn smoke_berlin_irq_three_contacts_second_read() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        let contacts = [(0, 0, 10, 20, 5), (1, 0, 30, 40, 6), (2, 0, 50, 60, 7)];
        bus.stage_read(event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 3, &contacts).to_vec());
        bus.stage_read(second_read_bytes(&contacts));
        match run(core.handle_irq()) {
            Ok(IrqOutcome::Handled {
                contacts_reported: 3,
                reset_handled: false,
            }) => {}
            _ => return TestResult::Fail("three-contact IRQ wrong outcome"),
        }
        let events = drain(&reader);
        let ok = [0, 1, 2].into_iter().all(|slot| {
            has(&events, EventType::Abs, abs::ABS_MT_SLOT, slot)
                && has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, slot)
        }) && has(&events, EventType::Abs, abs::ABS_MT_POSITION_X, 10)
            && has(&events, EventType::Abs, abs::ABS_MT_POSITION_X, 30)
            && has(&events, EventType::Abs, abs::ABS_MT_POSITION_X, 50)
            && has(&events, EventType::Abs, abs::ABS_MT_TOUCH_MAJOR, 5)
            && has(&events, EventType::Abs, abs::ABS_MT_TOUCH_MAJOR, 7);
        if !ok {
            return TestResult::Fail("three-contact evdev frame wrong");
        }
        // The second read addressed touch_data_addr + 26.
        let second = (FIXTURE_TOUCH_ADDR + 26).to_be_bytes().to_vec();
        if !bus.writes().contains(&second) {
            return TestResult::Fail("second contact read never issued");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_three_contacts_second_read
    );

    fn smoke_berlin_irq_header_checksum_bad() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        let mut head = event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 1, &[(0, 0, 1, 2, 3)]);
        head[6] ^= 0x01;
        bus.stage_read(head.to_vec());
        match run(core.handle_irq()) {
            Ok(IrqOutcome::BadHeaderChecksum) => {}
            _ => return TestResult::Fail("bad header checksum wrong outcome"),
        }
        if !drain(&reader).is_empty() {
            return TestResult::Fail("bad header checksum still reported");
        }
        if bus.writes().last() != Some(&clear_status_write()) {
            return TestResult::Fail("status not cleared on bad header");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_header_checksum_bad
    );

    fn smoke_berlin_irq_status_zero() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        let writes_before = bus.writes().len();
        bus.stage_read(event_head_fixture(0, 0, &[]).to_vec());
        match run(core.handle_irq()) {
            Ok(IrqOutcome::NoEvent) => {}
            _ => return TestResult::Fail("zero-status IRQ wrong outcome"),
        }
        if !drain(&reader).is_empty() {
            return TestResult::Fail("zero-status IRQ reported events");
        }
        // The event-head read itself captures one write op (the
        // touch-data register address); a status clear would be a
        // second write of address + 0x00. Exactly the read address
        // and nothing else proves the status was left alone.
        let writes = bus.writes();
        if writes.len() != writes_before + 1
            || writes.last() != Some(&FIXTURE_TOUCH_ADDR.to_be_bytes().to_vec())
        {
            return TestResult::Fail("zero-status IRQ cleared status");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_irq_status_zero);

    fn smoke_berlin_irq_request_reset() -> TestResult {
        let (mut core, bus, power, reader) = probed_with_reader();
        bus.stage_read(
            event_head_fixture(BERLIN_REQUEST_EVENT_BIT, BERLIN_REQUEST_CODE_RESET, &[]).to_vec(),
        );
        match run(core.handle_irq()) {
            Ok(IrqOutcome::Handled {
                contacts_reported: 0,
                reset_handled: true,
            }) => {}
            _ => return TestResult::Fail("reset-request IRQ wrong outcome"),
        }
        if !drain(&reader).is_empty() {
            return TestResult::Fail("reset request reported contacts");
        }
        // The reset path pulses the reset line: assert, release.
        let ops = power.ops();
        if ops.len() < 5 || ops[3..] != [PowerOp::SetReset(true), PowerOp::SetReset(false)] {
            return TestResult::Fail("reset request did not pulse reset");
        }
        if bus.writes().last() != Some(&clear_status_write()) {
            return TestResult::Fail("status not cleared after reset request");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_request_reset
    );

    fn smoke_berlin_irq_touch_checksum_bad() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        let mut head = event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 1, &[(0, 0, 1, 2, 3)]);
        // Corrupt the touch-data checksum (data[8..10] for 1 contact).
        head[BERLIN_HEADER_SIZE + 8] ^= 0x01;
        bus.stage_read(head.to_vec());
        match run(core.handle_irq()) {
            Ok(IrqOutcome::TouchDataError) => {}
            _ => return TestResult::Fail("bad touch checksum wrong outcome"),
        }
        if !drain(&reader).is_empty() {
            return TestResult::Fail("bad touch checksum still reported");
        }
        if bus.writes().last() != Some(&clear_status_write()) {
            return TestResult::Fail("status not cleared on bad touch data");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_touch_checksum_bad
    );

    fn smoke_berlin_irq_stylus_and_bad_id_skipped() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        // Stylus hover (type 1), stylus (type 3), finger with id 10.
        let contacts = [
            (0, BERLIN_POINT_TYPE_STYLUS_HOVER, 1, 2, 3),
            (1, BERLIN_POINT_TYPE_STYLUS, 4, 5, 6),
            (10, 0, 7, 8, 9),
        ];
        bus.stage_read(event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 3, &contacts).to_vec());
        bus.stage_read(second_read_bytes(&contacts));
        match run(core.handle_irq()) {
            Ok(IrqOutcome::Handled {
                contacts_reported: 0,
                reset_handled: false,
            }) => {}
            _ => return TestResult::Fail("skipped-contact IRQ wrong outcome"),
        }
        if !drain(&reader).is_empty() {
            return TestResult::Fail("skipped contacts reported events");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_stylus_and_bad_id_skipped
    );

    fn smoke_berlin_irq_release_synthesis() -> TestResult {
        let (mut core, bus, _power, reader) = probed_with_reader();
        bus.stage_read(
            event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 1, &[(2, 0, 100, 200, 30)]).to_vec(),
        );
        if run(core.handle_irq()).is_err() {
            return TestResult::Fail("down IRQ errored");
        }
        let _ = drain(&reader);
        // Empty frame: the contact lifts (DROP_UNUSED).
        bus.stage_read(event_head_fixture(BERLIN_TOUCH_EVENT_BIT, 0, &[]).to_vec());
        match run(core.handle_irq()) {
            Ok(IrqOutcome::Handled {
                contacts_reported: 0,
                reset_handled: false,
            }) => {}
            _ => return TestResult::Fail("release IRQ wrong outcome"),
        }
        let events = drain(&reader);
        let ok = has(&events, EventType::Abs, abs::ABS_MT_SLOT, 2)
            && has(&events, EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(&events, EventType::Key, key::BTN_TOUCH, 0);
        if !ok {
            return TestResult::Fail("release frame missing slot release");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_irq_release_synthesis
    );

    // ── Suspend / resume ────────────────────────────────────────────

    fn smoke_berlin_suspend_resume() -> TestResult {
        let (mut core, bus, power, _reader) = probed_with_reader();
        core.enable_irq();
        run(core.suspend());
        if core.irq_enabled() || core.powered() {
            return TestResult::Fail("suspend left irq on or powered");
        }
        let ops = power.ops();
        if ops.len() < 6
            || ops[3..]
                != [
                    PowerOp::SetReset(true),
                    PowerOp::DisableAvdd,
                    PowerOp::DisableVddio,
                ]
        {
            return TestResult::Fail("suspend power-off order wrong");
        }
        // Resume re-runs power-on: stage its dev-confirm read.
        bus.stage_read(alloc::vec![BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        match run(core.resume()) {
            Ok(()) => {}
            Err(_) => return TestResult::Fail("resume failed"),
        }
        if !core.irq_enabled() || !core.powered() {
            return TestResult::Fail("resume did not restore irq/power");
        }
        if power.ops()[6..] != *POWER_ON_OPS {
            return TestResult::Fail("resume power-on order wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_suspend_resume);

    // ── I2C transport ───────────────────────────────────────────────

    fn smoke_berlin_i2c_chunking() -> TestResult {
        // A 600-byte raw read must split into 256 + 256 + 88 with the
        // register address advancing per chunk (Linux regmap).
        let bus = Arc::new(MockBus::new());
        let dynbus: Arc<dyn I2cBus> = bus.clone();
        let mut adapter = I2cBerlinBus::new(dynbus, 0x5d);
        let mut buf = [0u8; 600];
        let _ = run(adapter.raw_read(0x10070, &mut buf));
        let writes = bus.writes();
        if writes.len() != 3 {
            return TestResult::Fail("600-byte read did not chunk into 3");
        }
        let expect = [
            0x10070u32.to_be_bytes().to_vec(),
            0x10170u32.to_be_bytes().to_vec(),
            0x10270u32.to_be_bytes().to_vec(),
        ];
        for (i, e) in expect.iter().enumerate() {
            if writes[i] != *e {
                return TestResult::Fail("chunked read address wrong");
            }
        }
        // A 600-byte raw write chunks the same way, payload inline.
        let data = alloc::vec![0xABu8; 600];
        if run(adapter.raw_write(0x10070, &data)).is_err() {
            return TestResult::Fail("chunked write failed");
        }
        let writes = bus.writes();
        if writes.len() != 6 {
            return TestResult::Fail("600-byte write did not chunk into 3");
        }
        if writes[3].len() != 4 + 256 || writes[5].len() != 4 + 88 {
            return TestResult::Fail("chunked write lengths wrong");
        }
        if writes[3][..4] != 0x10070u32.to_be_bytes() || writes[5][..4] != 0x10270u32.to_be_bytes()
        {
            return TestResult::Fail("chunked write addresses wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_i2c_chunking);

    // ── evdev caps ──────────────────────────────────────────────────

    fn smoke_berlin_evdev_caps() -> TestResult {
        let caps = berlin_evdev_caps(&BerlinConfig {
            size_x: 1024,
            size_y: 768,
        });
        if caps.name != BERLIN_INPUT_NAME || caps.phys != BERLIN_INPUT_PHYS {
            return TestResult::Fail("caps identity wrong");
        }
        if caps.id.bustype != bus::I2C || caps.id.vendor != 0 || caps.id.product != 0 {
            return TestResult::Fail("caps input id wrong");
        }
        if !caps.has_prop(prop::DIRECT) {
            return TestResult::Fail("caps missing INPUT_PROP_DIRECT");
        }
        let axes_ok = [
            (abs::ABS_X, 0, 1024),
            (abs::ABS_Y, 0, 768),
            (abs::ABS_MT_SLOT, 0, BERLIN_MAX_TOUCH as i32 - 1),
            (abs::ABS_MT_TRACKING_ID, 0, 0xFFFF),
            (abs::ABS_MT_POSITION_X, 0, 1024),
            (abs::ABS_MT_POSITION_Y, 0, 768),
            (abs::ABS_MT_TOUCH_MAJOR, 0, 255),
        ]
        .into_iter()
        .all(|(code, min, max)| match caps.abs_info(code) {
            Some(info) => info.min == min && info.max == max,
            None => false,
        });
        if !axes_ok {
            return TestResult::Fail("caps axis ranges wrong");
        }
        if caps.abs_info(abs::ABS_MT_POSITION_X).map(|i| i.res) != Some(BERLIN_AXIS_RES) {
            return TestResult::Fail("caps axis resolution wrong");
        }
        if !caps.has(EventType::Key, key::BTN_TOUCH) {
            return TestResult::Fail("caps missing BTN_TOUCH");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_evdev_caps);

    // ── SPI transport ───────────────────────────────────────────────

    #[derive(Debug)]
    struct MockSpiBus {
        staged_rx: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
        captured_tx: IrqSafeSpinLock<Vec<Vec<u8>>>,
        cs_log: IrqSafeSpinLock<Vec<u8>>,
        mode: IrqSafeSpinLock<Option<SpiMode>>,
        freq: IrqSafeSpinLock<Option<u32>>,
    }

    impl MockSpiBus {
        fn new() -> Self {
            Self {
                staged_rx: IrqSafeSpinLock::new(VecDeque::new()),
                captured_tx: IrqSafeSpinLock::new(Vec::new()),
                cs_log: IrqSafeSpinLock::new(Vec::new()),
                mode: IrqSafeSpinLock::new(None),
                freq: IrqSafeSpinLock::new(None),
            }
        }

        fn stage_rx(&self, frame: Vec<u8>) {
            self.staged_rx.lock().push_back(frame);
        }

        fn tx_frames(&self) -> Vec<Vec<u8>> {
            self.captured_tx.lock().clone()
        }
    }

    impl SpiBus for MockSpiBus {
        fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
            self.captured_tx.lock().push(tx.to_vec());
            if !rx.is_empty() {
                let staged = self
                    .staged_rx
                    .lock()
                    .pop_front()
                    .unwrap_or_else(|| alloc::vec![0u8; rx.len()]);
                let n = staged.len().min(rx.len());
                rx[..n].copy_from_slice(&staged[..n]);
            }
            Ok(())
        }

        fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError> {
            self.transfer(tx, rx)
        }

        fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError> {
            *self.mode.lock() = Some(mode);
            Ok(())
        }

        fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
            *self.freq.lock() = Some(hz);
            Ok(())
        }

        fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
            self.cs_log.lock().push(cs);
            Ok(())
        }

        fn name(&self) -> &str {
            "mock-spi"
        }
    }

    /// Full SPI read rx frame: prefix garbage + payload.
    fn spi_rx_frame(ic_data: &BerlinIcData, payload: &[u8]) -> Vec<u8> {
        let mut frame = alloc::vec![0u8; ic_data.read_prefix_len()];
        frame.extend_from_slice(payload);
        frame
    }

    fn smoke_berlin_spi_framing_gt9897() -> TestResult {
        // GT9897/A: read prefix is 1 + 4 + 4 dummy = 9 bytes.
        if GT9897_DATA.read_prefix_len() != 9 || GT9916_DATA.read_prefix_len() != 8 {
            return TestResult::Fail("SPI read prefix lengths wrong");
        }
        let bus = Arc::new(MockSpiBus::new());
        bus.stage_rx(spi_rx_frame(&GT9897_DATA, &[1, 2, 3, 4]));
        let dynbus: Arc<dyn SpiBus> = bus.clone();
        let mut adapter = SpiBerlinBus::new(dynbus, 1, &GT9897_DATA, 4096);
        if adapter.bustype() != bus::SPI {
            return TestResult::Fail("SPI adapter bustype wrong");
        }
        let mut buf = [0u8; 4];
        if run(adapter.raw_read(0x1000C, &mut buf)).is_err() || buf != [1, 2, 3, 4] {
            return TestResult::Fail("SPI read payload wrong");
        }
        // TX: 0xF1 + BE32 addr + 0xFF dummy/padding to full length.
        let mut expect_tx = alloc::vec![BERLIN_SPI_READ_FLAG, 0x00, 0x01, 0x00, 0x0C];
        expect_tx.extend_from_slice(&[0xFFu8; 8]);
        if bus.tx_frames() != [expect_tx] {
            return TestResult::Fail("SPI read frame wrong");
        }
        if run(adapter.raw_write(0x10000, &[0xAA, 0xBB])).is_err() {
            return TestResult::Fail("SPI write failed");
        }
        let expect_write = alloc::vec![BERLIN_SPI_WRITE_FLAG, 0x00, 0x01, 0x00, 0x00, 0xAA, 0xBB];
        if bus.tx_frames().last() != Some(&expect_write) {
            return TestResult::Fail("SPI write frame wrong");
        }
        if bus.cs_log.lock().as_slice() != [1, 1] {
            return TestResult::Fail("SPI chip-select not asserted per transfer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_spi_framing_gt9897
    );

    fn smoke_berlin_spi_chunking() -> TestResult {
        // Max transfer 16: GT9916 read prefix 8 => 8 payload/chunk;
        // write prefix 5 => 11 payload/chunk (Linux regmap limits).
        let bus = Arc::new(MockSpiBus::new());
        let data: Vec<u8> = (0..20u8).collect();
        for chunk in data.chunks(8) {
            bus.stage_rx(spi_rx_frame(&GT9916_DATA, chunk));
        }
        let dynbus: Arc<dyn SpiBus> = bus.clone();
        let mut adapter = SpiBerlinBus::new(dynbus, 0, &GT9916_DATA, 16);
        let mut buf = [0u8; 20];
        if run(adapter.raw_read(0x10070, &mut buf)).is_err() || buf[..] != data[..] {
            return TestResult::Fail("chunked SPI read payload wrong");
        }
        let frames = bus.tx_frames();
        if frames.len() != 3
            || frames[0].len() != 16
            || frames[2].len() != 12
            || frames[1][1..5] != 0x10078u32.to_be_bytes()
            || frames[2][1..5] != 0x10080u32.to_be_bytes()
        {
            return TestResult::Fail("chunked SPI read framing wrong");
        }
        if run(adapter.raw_write(0x10070, &alloc::vec![0xABu8; 25])).is_err() {
            return TestResult::Fail("chunked SPI write failed");
        }
        let frames = bus.tx_frames();
        if frames.len() != 6
            || frames[3].len() != 16
            || frames[5].len() != 5 + 3
            || frames[4][1..5] != 0x1007Bu32.to_be_bytes()
        {
            return TestResult::Fail("chunked SPI write framing wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_spi_chunking);

    fn smoke_berlin_spi_probe_gt9897() -> TestResult {
        // Full core probe over SPI with GT9897/A data: dev-confirm,
        // version at 0x1000C, IC info at 0x10068.
        let bus = Arc::new(MockSpiBus::new());
        bus.stage_rx(spi_rx_frame(
            &GT9897_DATA,
            &[BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN],
        ));
        bus.stage_rx(spi_rx_frame(&GT9897_DATA, &fw_version_fixture(7)));
        let ic = ic_info_fixture(FIXTURE_TOUCH_ADDR);
        bus.stage_rx(spi_rx_frame(&GT9897_DATA, &(ic.len() as u16).to_le_bytes()));
        bus.stage_rx(spi_rx_frame(&GT9897_DATA, &ic));
        let dynbus: Arc<dyn SpiBus> = bus.clone();
        let adapter = SpiBerlinBus::new(dynbus, 0, &GT9897_DATA, 4096);
        if adapter.setup(10_000_000).is_err() {
            return TestResult::Fail("SPI setup failed");
        }
        if *bus.mode.lock() != Some(SpiMode::Mode0) || *bus.freq.lock() != Some(10_000_000) {
            return TestResult::Fail("SPI setup did not program mode 0 / freq");
        }
        let core = match run(BerlinCore::probe_with_ic_data(
            adapter,
            MockPower::new(),
            BerlinConfig::default(),
            &GT9897_DATA,
        )) {
            Ok(c) => c,
            Err(_) => return TestResult::Fail("GT9897 SPI probe failed"),
        };
        if core.touch_data_addr() != FIXTURE_TOUCH_ADDR || core.ic_data() != &GT9897_DATA {
            return TestResult::Fail("GT9897 SPI probe stored wrong state");
        }
        // First TX frame is the dev-confirm write; version/IC-info
        // reads address the A-variant registers.
        let frames = bus.tx_frames();
        let mut confirm = alloc::vec![BERLIN_SPI_WRITE_FLAG, 0x00, 0x01, 0x00, 0x00];
        confirm.extend_from_slice(&[BERLIN_DEV_CONFIRM_VAL; BERLIN_DEV_CONFIRM_LEN]);
        if frames.first() != Some(&confirm) {
            return TestResult::Fail("SPI dev-confirm frame wrong");
        }
        let read_addrs: Vec<u32> = frames
            .iter()
            .filter(|f| f[0] == BERLIN_SPI_READ_FLAG)
            .map(|f| u32::from_be_bytes([f[1], f[2], f[3], f[4]]))
            .collect();
        if read_addrs != [0x10000, 0x1000C, 0x10068, 0x10068] {
            return TestResult::Fail("SPI probe read addresses wrong");
        }
        // Caps carry BUS_SPI for the SPI driver.
        let caps = berlin_evdev_caps_with_bus(&BerlinConfig::default(), bus::SPI);
        if caps.id.bustype != bus::SPI {
            return TestResult::Fail("SPI caps bustype wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_spi_probe_gt9897);

    fn smoke_berlin_spi_max_transfer_too_small() -> TestResult {
        // A max transfer size that leaves no payload room must fail,
        // not truncate (Linux regmap would refuse the config).
        let bus = Arc::new(MockSpiBus::new());
        let dynbus: Arc<dyn SpiBus> = bus.clone();
        let mut adapter = SpiBerlinBus::new(dynbus, 0, &GT9897_DATA, 9);
        let mut buf = [0u8; 4];
        match run(adapter.raw_read(0x1000C, &mut buf)) {
            Err(BerlinError::Spi(SpiError::BufferTooLarge)) => TestResult::Pass,
            _ => TestResult::Fail("too-small max transfer not rejected"),
        }
    }
    kernel_test_in!(
        "drivers/input/goodix-berlin",
        smoke_berlin_spi_max_transfer_too_small
    );

    // ── DT probe parse + regulator power (issue #3001) ─────────────

    fn cell_bytes(cells: &[u32]) -> Vec<u8> {
        cells.iter().flat_map(|c| c.to_be_bytes()).collect()
    }

    fn smoke_berlin_dt_parse() -> TestResult {
        // GT9897 SPI node as the binding describes it: reg = CS 1,
        // level-low interrupt on GPIO phandle 0x11 pin 42,
        // active-low reset on the same controller pin 43.
        let compat = b"goodix,gt9897\0".to_vec();
        let reg = cell_bytes(&[1]);
        let size_x = cell_bytes(&[1080]);
        let size_y = cell_bytes(&[2400]);
        let reset = cell_bytes(&[0x11, 43, 1]);
        let irq = cell_bytes(&[0x11, 42, IRQ_TYPE_LEVEL_LOW]);
        let freq = cell_bytes(&[10_000_000]);
        let props: Vec<(&str, &[u8])> = alloc::vec![
            ("compatible", &compat),
            ("reg", &reg),
            ("touchscreen-size-x", &size_x),
            ("touchscreen-size-y", &size_y),
            ("reset-gpios", &reset),
            ("interrupts-extended", &irq),
            ("spi-max-frequency", &freq),
        ];
        let Some(node) = parse_dt_node(&props, None) else {
            return TestResult::Fail("gt9897 dt node refused");
        };
        if node.ic_data != &GT9897_DATA
            || node.reg != 1
            || node.size_x != 1080
            || node.size_y != 2400
            || node.reset != Some((0x11, 43, true))
            || node.irq != (0x11, 42, IRQ_TYPE_LEVEL_LOW)
            || node.spi_max_frequency != Some(10_000_000)
        {
            return TestResult::Fail("gt9897 dt node mis-parsed");
        }
        // Legacy interrupts + inherited interrupt-parent, GT9916.
        let compat = b"goodix,gt9916\0".to_vec();
        let reg = cell_bytes(&[0x5d]);
        let legacy = cell_bytes(&[7, IRQ_TYPE_LEVEL_LOW]);
        let props: Vec<(&str, &[u8])> = alloc::vec![
            ("compatible", &compat),
            ("reg", &reg),
            ("touchscreen-size-x", &size_x),
            ("touchscreen-size-y", &size_y),
            ("interrupts", &legacy),
        ];
        let Some(node) = parse_dt_node(&props, Some(0x22)) else {
            return TestResult::Fail("gt9916 legacy dt node refused");
        };
        if node.ic_data != &GT9916_DATA || node.reg != 0x5d || node.irq != (0x22, 7, 8) {
            return TestResult::Fail("gt9916 legacy dt node mis-parsed");
        }
        // Binding violations refuse: no size, two interrupts.
        let props: Vec<(&str, &[u8])> = alloc::vec![
            ("compatible", &compat),
            ("reg", &reg),
            ("interrupts", &legacy),
        ];
        if parse_dt_node(&props, Some(0x22)).is_some() {
            return TestResult::Fail("missing touchscreen-size accepted");
        }
        let two = cell_bytes(&[7, IRQ_TYPE_LEVEL_LOW, 8, IRQ_TYPE_LEVEL_LOW]);
        let props: Vec<(&str, &[u8])> = alloc::vec![
            ("compatible", &compat),
            ("reg", &reg),
            ("touchscreen-size-x", &size_x),
            ("touchscreen-size-y", &size_y),
            ("interrupts", &two),
        ];
        if parse_dt_node(&props, Some(0x22)).is_some() {
            return TestResult::Fail("two interrupts accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_dt_parse);

    fn smoke_berlin_regulator_power() -> TestResult {
        // Real regulator handles: enable/disable must reach the
        // provider refcount, in vddio-then-avdd order.
        let vddio = match narf_regulator::Regulator::from_provider(
            "berlin-vddio",
            Arc::new(narf_regulator::FixedRegulator::new(1_800_000, false)),
            narf_regulator::Constraints::fixed(1_800_000),
        ) {
            Ok(rail) => rail,
            Err(_) => return TestResult::Fail("vddio rail construction failed"),
        };
        let avdd = match narf_regulator::Regulator::from_provider(
            "berlin-avdd",
            Arc::new(narf_regulator::FixedRegulator::new(3_000_000, false)),
            narf_regulator::Constraints::fixed(3_000_000),
        ) {
            Ok(rail) => rail,
            Err(_) => return TestResult::Fail("avdd rail construction failed"),
        };
        let mut power = RegulatorPower::new(Some(avdd.clone()), Some(vddio.clone()), None);
        if run(power.enable_vddio()).is_err() || !vddio.is_enabled() || avdd.is_enabled() {
            return TestResult::Fail("vddio enable did not reach provider alone");
        }
        if run(power.enable_avdd()).is_err() || !avdd.is_enabled() {
            return TestResult::Fail("avdd enable did not reach provider");
        }
        run(power.disable_avdd());
        run(power.disable_vddio());
        if avdd.is_enabled() || vddio.is_enabled() {
            return TestResult::Fail("disable did not drop provider enables");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_regulator_power);

    // ── Client bind path ────────────────────────────────────────────

    fn smoke_berlin_bind_clients() -> TestResult {
        use narf_drivers_i2c::client;
        __reset_registry_for_test();
        client::__reset_for_test();
        let bus = Arc::new(MockBus::new());
        stage_probe_reads(&bus);
        let dynbus: Arc<dyn I2cBus> = bus.clone();
        if client::new_client_device(&dynbus, 0x5d, BERLIN_I2C_KIND).is_err() {
            return TestResult::Fail("client registration failed");
        }
        if bind_clients() != 1 {
            return TestResult::Fail("bind_clients did not bind the gt9916 client");
        }
        if probed_device_count() != 1 {
            return TestResult::Fail("registry did not hold the probed device");
        }
        let taken = take_probed_devices();
        if taken.len() != 1 {
            return TestResult::Fail("take_probed_devices lost the device");
        }
        if probed_device_count() != 0 {
            return TestResult::Fail("registry not empty after take");
        }
        client::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_bind_clients);
}

/// Berlin power-on sequence (issue #3001, Linux
/// `goodix_berlin_power_on`): VDDIO, then AVDD, then reset
/// deassert, then `dev_confirm`. The regulator framework
/// is still absent, so this pins the step order the wiring
/// must follow; a later flag set early never skips an
/// earlier incomplete step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BerlinPowerStep {
    EnableVddio,
    EnableAvdd,
    DeassertReset,
    Confirm,
    Done,
}

/// Next power-on step from the completion flags.
pub fn berlin_power_next(
    vddio_on: bool,
    avdd_on: bool,
    reset_deasserted: bool,
    confirmed: bool,
) -> BerlinPowerStep {
    if !vddio_on {
        BerlinPowerStep::EnableVddio
    } else if !avdd_on {
        BerlinPowerStep::EnableAvdd
    } else if !reset_deasserted {
        BerlinPowerStep::DeassertReset
    } else if !confirmed {
        BerlinPowerStep::Confirm
    } else {
        BerlinPowerStep::Done
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_3001_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_berlin_power_sequence() -> TestResult {
        if berlin_power_next(false, true, true, true) != BerlinPowerStep::EnableVddio
            || berlin_power_next(true, false, true, true) != BerlinPowerStep::EnableAvdd
            || berlin_power_next(true, true, false, true) != BerlinPowerStep::DeassertReset
            || berlin_power_next(true, true, true, false) != BerlinPowerStep::Confirm
            || berlin_power_next(true, true, true, true) != BerlinPowerStep::Done
        {
            return TestResult::Fail("VDDIO -> AVDD -> reset -> confirm, no skipping");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/goodix-berlin", smoke_berlin_power_sequence);
}
