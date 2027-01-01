// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FocalTech FT3658 SPI touch driver model (Refs #5685, Pixel 7
//! programme tracker #5676, Wave B).
//!
//! Evidence, and its limits:
//!
//! - Stock panther DTBO (MP overlay, M0 audit): node
//!   `touchscreen@0`, compatible `focaltech,ts`, SPI chip-select 0,
//!   `spi-max-frequency` 10 MHz, `focaltech,irq-gpio` pin 0,
//!   `focaltech,reset-gpio` pin 2 (bank phandles are overlay
//!   fixups, resolved against the merged tree at runtime — this
//!   module binds DT-generically and never hard-codes a bank),
//!   `focaltech,max-touch-number` 10, `focaltech,display-coords`
//!   `<0 0 1079 2399>`, `vdd-supply` + `avdd-supply`, pinctrl
//!   states `ts_active`/`ts_suspend`.
//! - Wire protocol: the FocalTech SPI protocol-v2 family format
//!   (read command `0xa0`, length header, dummy bytes, status
//!   byte, CRC-16/MCRF4XX trailer; touch report at register
//!   `0x01` with a protocol-version/count header and 8-byte
//!   points), as implemented for the sibling FT3683G in the
//!   public Linux driver submission and consistent with the
//!   community panther port reporting working FT3658 touch.
//!   Whether every FT3658 firmware revision speaks exactly this
//!   framing is silicon-owed: probe is fail-closed (see below).
//! - Unknown, deliberately not invented: the FT3658 chip-ID
//!   value, touch firmware and calibration. No firmware blob is
//!   loaded, requested or committed; a DT description asking for
//!   one is refused, and chip-ID admission requires the caller
//!   to supply the expected ID from silicon evidence. Without
//!   it, probe refuses rather than guessing.
//!
//! This module is the host/fixture slice: DT admission, SPI
//! framing/CRC, report decoding, the MT slot state machine and
//! its evdev rendering, plus IRQ/reset/power sequencing seams.
//! The wiring slice supplies a real SPI device, GPIO lines and
//! an IRQ; nothing here touches hardware.
//!
//! Lifecycle (round after #5718): the model starts
//! `Unpowered`; IRQs are refused (`IrqOutcome::NotActive`)
//! until [`Ft3658::power_on`] verifies the chip ID against a
//! silicon-supplied expectation, and again after suspend or a
//! recovery fault until power-on/resume re-verifies. Three
//! consecutive malformed reports escalate to recovery with
//! slots released, instead of counting forever while a wedged
//! controller keeps interrupting.

use alloc::string::String;
use alloc::vec::Vec;

use narf_input::abs;
use narf_input::evdev::{key, syn, EvdevEvent, EventType};

/// DT compatible of the stock panther touch node.
pub const COMPATIBLE: &str = "focaltech,ts";
/// SPI read command byte (protocol-v2 framing).
pub const SPI_CMD_READ: u8 = 0xa0;
/// Dummy bytes between the length header and the payload.
pub const SPI_DUMMY_BYTES: usize = 3;
/// Header bytes before the dummy gap: address, command, length.
pub const SPI_HEADER_BYTES: usize = 4;
/// CRC trailer bytes.
pub const SPI_CRC_BYTES: usize = 2;
/// Bounded retries on a busy status byte or CRC mismatch.
pub const SPI_RETRIES: usize = 3;
/// Status-byte mask signalling the controller is not ready.
pub const STATUS_BUSY_MASK: u8 = 0xa0;
/// Chip-ID high register.
pub const REG_CHIP_ID: u8 = 0xa3;
/// Chip-ID low register.
pub const REG_CHIP_ID2: u8 = 0x9f;
/// Touch-report register.
pub const REG_TOUCH_DATA: u8 = 0x01;
/// Protocol version this model speaks.
pub const PROTOCOL_V2: u8 = 0x02;
/// Firmware-init marker filling the report header after reset.
pub const FW_INIT_MARKER: u8 = 0xff;
/// Bytes per touch point in a report.
pub const POINT_BYTES: usize = 8;
/// Report header bytes before the first point.
pub const REPORT_HEADER_BYTES: usize = 4;
/// Hard ceiling on simultaneous contacts (DT may ask for less).
pub const MAX_POINTS: usize = 10;
/// Largest report payload this model will clock in.
pub const MAX_REPORT_BYTES: usize = REPORT_HEADER_BYTES + MAX_POINTS * POINT_BYTES;
/// Consecutive malformed reports that escalate to reset
/// recovery. One bad frame is noise; a stream of them is a
/// wedged controller or wrong framing, and slots must not
/// stick while it keeps interrupting.
pub const MAX_CONSECUTIVE_BAD_REPORTS: u32 = 3;
/// Coordinate ceiling of the 12-bit point fields.
pub const COORD_MAX: u32 = 0x0fff;

/// One DT GPIO specifier (`<phandle pin flags>`), unresolved:
/// the phandle is matched against the merged tree's banks by
/// the pinctrl layer, never assumed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioSpec {
    /// Bank phandle from the merged DT.
    pub phandle: u32,
    /// Pin within the bank.
    pub pin: u32,
    /// Flags cell (active-level / pull encoding is bank-defined).
    pub flags: u32,
}

/// Touch-node facts parsed generically from a DT blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ft3658Dt {
    /// SPI chip-select (`reg`).
    pub chip_select: Option<u32>,
    /// `spi-max-frequency`, when described.
    pub spi_max_frequency: Option<u32>,
    /// `focaltech,irq-gpio` (or `interrupts` GPIO form).
    pub irq_gpio: Option<GpioSpec>,
    /// `focaltech,reset-gpio` (or `reset-gpios`).
    pub reset_gpio: Option<GpioSpec>,
    /// `focaltech,max-touch-number`, when described.
    pub max_touch_number: Option<u32>,
    /// `focaltech,display-coords` `<min-x min-y max-x max-y>`.
    pub display_coords: Option<[u32; 4]>,
    /// `vdd-supply` described.
    pub vdd_supply: bool,
    /// `avdd-supply` described.
    pub avdd_supply: bool,
    /// `pinctrl-names` in order (`ts_active`, `ts_suspend`, ...).
    pub pinctrl_names: Vec<String>,
    /// A firmware/calibration blob was requested by name.
    pub firmware_name_present: bool,
    /// Node `status` is not `disabled`.
    pub enabled: bool,
}

/// Why DT admission or probe was refused. Every variant is a
/// fail-closed stop: no partial power-on, no guessed defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// No `focaltech,ts` node in the blob.
    NoNode,
    /// Node present but `status = "disabled"`.
    Disabled,
    /// A required supply is not described.
    MissingSupply {
        /// Which supply: `"vdd"` or `"avdd"`.
        supply: &'static str,
    },
    /// IRQ GPIO not described; polling is not a fallback.
    MissingIrqGpio,
    /// Reset GPIO not described; the part cannot be recovered
    /// from a wedged firmware state without it.
    MissingResetGpio,
    /// IRQ and reset describe the same pin.
    IrqResetSamePin,
    /// `spi-max-frequency` absent or zero: clocking an unknown
    /// rate into the part is not acceptable.
    MissingSpiFrequency,
    /// `focaltech,max-touch-number` absent, zero, or above the
    /// protocol ceiling.
    BadMaxTouchNumber {
        /// Value described, if any.
        value: Option<u32>,
    },
    /// `focaltech,display-coords` absent or inverted/empty.
    BadDisplayCoords,
    /// DT asks for a firmware/calibration blob. Touch firmware
    /// is unknown for this part and no blob may be committed or
    /// loaded by this driver; refuse instead of half-applying.
    FirmwareBlobRefused,
    /// `reg` (SPI chip-select) not described; CS0 is not
    /// assumed.
    MissingChipSelect,
    /// Pinctrl states described but the active/suspend pair
    /// this driver sequences is not among them (or a name is
    /// duplicated/empty).
    BadPinctrlNames,
    /// Expected chip ID not supplied from silicon evidence.
    /// The FT3658 ID value is not guessed.
    ChipIdUnknown,
    /// Chip-ID read failed on the bus. Distinct from a
    /// mismatch: no ID was read, so none is reported.
    ChipIdReadFailed(IrqFault),
    /// Silicon answered with a different chip ID.
    ChipIdMismatch {
        /// ID the caller expected.
        expected: [u8; 2],
        /// ID the part reported.
        actual: [u8; 2],
    },
}

/// A validated touch configuration, ready for the wiring slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ft3658Config {
    /// SPI chip-select.
    pub chip_select: u32,
    /// SPI clock ceiling from DT; the bus must not exceed it.
    pub spi_max_frequency: u32,
    /// IRQ GPIO specifier.
    pub irq_gpio: GpioSpec,
    /// Reset GPIO specifier.
    pub reset_gpio: GpioSpec,
    /// Maximum simultaneous contacts admitted.
    pub max_points: usize,
    /// Inclusive coordinate bounds `<min-x min-y max-x max-y>`.
    pub display_coords: [u32; 4],
    /// Pinctrl state names the wiring slice must resolve.
    pub pinctrl_names: Vec<String>,
}

/// Validate parsed DT facts into a configuration, fail-closed.
pub fn admit(dt: &Ft3658Dt) -> Result<Ft3658Config, ProbeError> {
    if !dt.enabled {
        return Err(ProbeError::Disabled);
    }
    if dt.firmware_name_present {
        return Err(ProbeError::FirmwareBlobRefused);
    }
    if !dt.vdd_supply {
        return Err(ProbeError::MissingSupply { supply: "vdd" });
    }
    if !dt.avdd_supply {
        return Err(ProbeError::MissingSupply { supply: "avdd" });
    }
    let irq_gpio = dt.irq_gpio.ok_or(ProbeError::MissingIrqGpio)?;
    let reset_gpio = dt.reset_gpio.ok_or(ProbeError::MissingResetGpio)?;
    if irq_gpio.phandle == reset_gpio.phandle && irq_gpio.pin == reset_gpio.pin {
        return Err(ProbeError::IrqResetSamePin);
    }
    let spi_max_frequency = match dt.spi_max_frequency {
        Some(hz) if hz > 0 => hz,
        _ => return Err(ProbeError::MissingSpiFrequency),
    };
    let max_points = match dt.max_touch_number {
        Some(n) if n >= 1 && (n as usize) <= MAX_POINTS => n as usize,
        other => return Err(ProbeError::BadMaxTouchNumber { value: other }),
    };
    let display_coords = match dt.display_coords {
        // 12-bit point fields cannot report past COORD_MAX;
        // a wider description would admit unreachable bounds.
        Some(c) if c[0] < c[2] && c[1] < c[3] && c[2] <= COORD_MAX && c[3] <= COORD_MAX => c,
        _ => return Err(ProbeError::BadDisplayCoords),
    };
    if irq_gpio.phandle == 0 {
        return Err(ProbeError::MissingIrqGpio);
    }
    if reset_gpio.phandle == 0 {
        return Err(ProbeError::MissingResetGpio);
    }
    if !dt.pinctrl_names.is_empty() {
        let mut seen: Vec<&str> = Vec::new();
        for name in &dt.pinctrl_names {
            if name.is_empty() || seen.contains(&name.as_str()) {
                return Err(ProbeError::BadPinctrlNames);
            }
            seen.push(name.as_str());
        }
        if !seen.contains(&"ts_active") || !seen.contains(&"ts_suspend") {
            return Err(ProbeError::BadPinctrlNames);
        }
    }
    Ok(Ft3658Config {
        chip_select: dt.chip_select.ok_or(ProbeError::MissingChipSelect)?,
        spi_max_frequency,
        irq_gpio,
        reset_gpio,
        max_points,
        display_coords,
        pinctrl_names: dt.pinctrl_names.clone(),
    })
}

/// Parse the first enabled-or-not `focaltech,ts` node from a DT
/// blob, generically: every value comes from the tree. Returns
/// `None` when no such node exists. Overlay fixup phandles are
/// returned as-is; resolution is the merged tree's business.
pub fn parse_dt(blob: &[u8]) -> Option<Ft3658Dt> {
    let mut found: Option<Ft3658Dt> = None;
    let mut disabled: Option<Ft3658Dt> = None;
    narf_firmware_fdt::walk_nodes(blob, |_path, props| {
        if found.is_some() {
            return;
        }
        let mut dt = Ft3658Dt {
            chip_select: None,
            spi_max_frequency: None,
            irq_gpio: None,
            reset_gpio: None,
            max_touch_number: None,
            display_coords: None,
            vdd_supply: false,
            avdd_supply: false,
            pinctrl_names: Vec::new(),
            firmware_name_present: false,
            enabled: true,
        };
        let mut is_touch = false;
        for (name, value) in props {
            let cells: Vec<u32> = value
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            match name {
                "compatible" => {
                    is_touch = value.split(|&b| b == 0).any(|s| s == COMPATIBLE.as_bytes());
                }
                "reg" => dt.chip_select = cells.first().copied(),
                "spi-max-frequency" => dt.spi_max_frequency = cells.first().copied(),
                "focaltech,irq-gpio" | "interrupts-gpio" => {
                    dt.irq_gpio = gpio_spec(&cells).or(dt.irq_gpio);
                }
                "focaltech,reset-gpio" | "reset-gpios" => {
                    dt.reset_gpio = gpio_spec(&cells).or(dt.reset_gpio);
                }
                "focaltech,max-touch-number" => {
                    dt.max_touch_number = cells.first().copied();
                }
                "focaltech,display-coords" => {
                    if cells.len() == 4 {
                        dt.display_coords = Some([cells[0], cells[1], cells[2], cells[3]]);
                    }
                }
                // A supply phandle of 0 describes nothing.
                "vdd-supply" => dt.vdd_supply = cells.first().is_some_and(|&c| c != 0),
                "avdd-supply" => dt.avdd_supply = cells.first().is_some_and(|&c| c != 0),
                "pinctrl-names" => {
                    dt.pinctrl_names = value
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .filter_map(|s| core::str::from_utf8(s).ok())
                        .map(String::from)
                        .collect();
                }
                "firmware-name" | "focaltech,firmware-name" => {
                    dt.firmware_name_present = true;
                }
                "status" => {
                    // Only okay/ok enable; disabled, reserved,
                    // fail* and anything unrecognised do not.
                    dt.enabled = value.split(|&b| b == 0).any(|s| s == b"okay" || s == b"ok");
                }
                _ => {}
            }
        }
        if is_touch {
            // First enabled node wins; a disabled node is
            // kept only as the fallback so admission can
            // report Disabled instead of NoNode.
            if dt.enabled {
                found = Some(dt);
            } else if disabled.is_none() {
                disabled = Some(dt);
            }
        }
    });
    found.or(disabled)
}

fn gpio_spec(cells: &[u32]) -> Option<GpioSpec> {
    if cells.len() < 2 || cells[0] == 0 {
        return None;
    }
    Some(GpioSpec {
        phandle: cells[0],
        pin: cells[1],
        flags: cells.get(2).copied().unwrap_or(0),
    })
}

/// CRC-16/MCRF4XX (reflected poly 0x8408, init 0xffff, no final
/// xor) — the trailer the protocol-v2 framing carries, matching
/// Linux `crc_ccitt(0xffff, ..)`.
pub fn crc16_mcrf4xx(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Total wire bytes for one framed read of `len` payload bytes.
pub const fn frame_len(len: usize) -> usize {
    SPI_HEADER_BYTES + SPI_DUMMY_BYTES + len + SPI_CRC_BYTES
}

/// Render the TX side of a framed register read: address,
/// command, big-endian length, then zero dummy/payload/CRC
/// slots the controller clocks through.
pub fn encode_read_frame(addr: u8, len: usize) -> Vec<u8> {
    let mut tx = alloc::vec![0u8; frame_len(len)];
    tx[0] = addr;
    tx[1] = SPI_CMD_READ;
    tx[2] = (len >> 8) as u8;
    tx[3] = len as u8;
    tx
}

/// Why a framed read did not yield a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// RX buffer shorter than the framing requires.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes supplied.
        got: usize,
    },
    /// Status byte says the controller is not ready; retry
    /// after a CS-high settle, bounded by [`SPI_RETRIES`].
    Busy {
        /// Raw status byte.
        status: u8,
    },
    /// CRC trailer does not match the payload.
    CrcMismatch {
        /// CRC computed over the payload.
        computed: u16,
        /// CRC read from the trailer (little-endian).
        read: u16,
    },
}

/// Decode the RX side of a framed read of `len` payload bytes,
/// returning the payload slice. Fail-closed: a busy status or
/// bad CRC yields no payload, never a partial one.
pub fn decode_read_frame(rx: &[u8], len: usize) -> Result<&[u8], FrameError> {
    let needed = frame_len(len);
    if rx.len() < needed {
        return Err(FrameError::Truncated {
            needed,
            got: rx.len(),
        });
    }
    let status = rx[3];
    if status & STATUS_BUSY_MASK != 0 {
        return Err(FrameError::Busy { status });
    }
    let start = SPI_HEADER_BYTES + SPI_DUMMY_BYTES;
    let payload = &rx[start..start + len];
    let computed = crc16_mcrf4xx(payload);
    let read = u16::from(rx[start + len]) | (u16::from(rx[start + len + 1]) << 8);
    if computed != read {
        return Err(FrameError::CrcMismatch { computed, read });
    }
    Ok(payload)
}

/// One decoded touch point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchPoint {
    /// Controller contact ID; becomes the MT slot.
    pub id: u8,
    /// Event class: down, up, or contact (move).
    pub event: TouchEvent,
    /// X coordinate, within the admitted display bounds.
    pub x: u32,
    /// Y coordinate, within the admitted display bounds.
    pub y: u32,
}

/// Point event class (top two bits of the X-high byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchEvent {
    /// New contact.
    Down,
    /// Contact lifted.
    Up,
    /// Contact continuing (move).
    Contact,
}

/// A decoded touch report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// Firmware-init header: the controller just reset; every
    /// slot must be released.
    FirmwareInit,
    /// Zero or more points; an empty list releases nothing by
    /// itself (slots lift on explicit up events or init).
    Points(Vec<TouchPoint>),
}

/// Why a touch report was rejected whole. Rejection is atomic:
/// no point from a malformed report reaches evdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    /// Payload shorter than the report header.
    Truncated,
    /// Protocol version nibble is not v2.
    BadProtocol {
        /// Version reported.
        version: u8,
    },
    /// Claimed point count exceeds the admitted maximum, or
    /// the payload cannot hold the claimed points.
    BadCount {
        /// Count claimed.
        count: usize,
    },
    /// Reserved event class (3) in a point.
    ReservedEvent {
        /// Contact ID carrying it.
        id: u8,
    },
    /// Contact ID at or above the admitted maximum.
    BadId {
        /// ID reported.
        id: u8,
    },
    /// Same contact ID twice in one report.
    DuplicateId {
        /// ID repeated.
        id: u8,
    },
    /// Coordinate outside the admitted display bounds.
    OutOfBounds {
        /// Contact ID.
        id: u8,
        /// X reported.
        x: u32,
        /// Y reported.
        y: u32,
    },
}

/// Decode one touch-report payload against an admitted config.
pub fn decode_report(config: &Ft3658Config, buf: &[u8]) -> Result<Report, ReportError> {
    if buf.len() < REPORT_HEADER_BYTES {
        return Err(ReportError::Truncated);
    }
    if buf[1..REPORT_HEADER_BYTES]
        .iter()
        .all(|&b| b == FW_INIT_MARKER)
    {
        return Ok(Report::FirmwareInit);
    }
    let version = buf[1] >> 4;
    if version != PROTOCOL_V2 {
        return Err(ReportError::BadProtocol { version });
    }
    let count = usize::from(buf[1] & 0x0f);
    if count > config.max_points || buf.len() < REPORT_HEADER_BYTES + count * POINT_BYTES {
        return Err(ReportError::BadCount { count });
    }
    let [min_x, min_y, max_x, max_y] = config.display_coords;
    let mut points = Vec::with_capacity(count);
    let mut seen = [false; MAX_POINTS];
    for i in 0..count {
        let base = REPORT_HEADER_BYTES + i * POINT_BYTES;
        let xh = buf[base];
        let xl = buf[base + 1];
        let yh = buf[base + 2];
        let yl = buf[base + 3];
        let id = yh >> 4;
        if usize::from(id) >= config.max_points {
            return Err(ReportError::BadId { id });
        }
        if seen[usize::from(id)] {
            return Err(ReportError::DuplicateId { id });
        }
        seen[usize::from(id)] = true;
        let event = match xh >> 6 {
            0 => TouchEvent::Down,
            1 => TouchEvent::Up,
            2 => TouchEvent::Contact,
            _ => return Err(ReportError::ReservedEvent { id }),
        };
        let x = (u32::from(xh & 0x0f) << 8) | u32::from(xl);
        let y = (u32::from(yh & 0x0f) << 8) | u32::from(yl);
        if event != TouchEvent::Up
            && (!(min_x..=max_x).contains(&x) || !(min_y..=max_y).contains(&y))
        {
            return Err(ReportError::OutOfBounds { id, x, y });
        }
        points.push(TouchPoint { id, event, x, y });
    }
    Ok(Report::Points(points))
}

/// MT slot state machine: contact IDs are slots, tracking IDs
/// are assigned per down-transition and released on up, exactly
/// the Linux MT protocol-B shape libinput consumes.
#[derive(Debug, Clone)]
pub struct SlotState {
    max_points: usize,
    tracking: [Option<i32>; MAX_POINTS],
    next_tracking: i32,
    btn_touch: bool,
}

impl SlotState {
    /// Fresh state for an admitted config; all slots lifted.
    pub fn new(config: &Ft3658Config) -> Self {
        Self {
            max_points: config.max_points,
            tracking: [None; MAX_POINTS],
            next_tracking: 0,
            btn_touch: false,
        }
    }

    /// Whether any slot is currently down.
    pub fn any_down(&self) -> bool {
        self.tracking[..self.max_points].iter().any(|t| t.is_some())
    }

    /// Render one report as evdev events ending in SYN_REPORT.
    /// An up for a slot that is not down is dropped (firmware
    /// repeats lifts across frames); a down/contact for a down
    /// slot is a move, keeping its tracking ID.
    pub fn apply(&mut self, report: &Report, now_ns: u64) -> Vec<EvdevEvent> {
        let mut out = Vec::new();
        match report {
            Report::FirmwareInit => self.release_all(&mut out, now_ns),
            Report::Points(points) => {
                for point in points {
                    self.apply_point(point, &mut out, now_ns);
                }
            }
        }
        self.sync_btn_touch(&mut out, now_ns);
        out.push(EvdevEvent {
            time: now_ns,
            type_: EventType::Syn,
            code: syn::SYN_REPORT,
            value: 0,
        });
        out
    }

    /// Release every down slot (suspend, reset, recovery).
    pub fn release_all_events(&mut self, now_ns: u64) -> Vec<EvdevEvent> {
        let mut out = Vec::new();
        self.release_all(&mut out, now_ns);
        self.sync_btn_touch(&mut out, now_ns);
        out.push(EvdevEvent::syn_report(now_ns));
        out
    }

    fn release_all(&mut self, out: &mut Vec<EvdevEvent>, now_ns: u64) {
        for slot in 0..self.max_points {
            if self.tracking[slot].take().is_some() {
                push_abs(out, now_ns, abs::ABS_MT_SLOT, slot as i32);
                push_abs(out, now_ns, abs::ABS_MT_TRACKING_ID, -1);
            }
        }
    }

    fn apply_point(&mut self, point: &TouchPoint, out: &mut Vec<EvdevEvent>, now_ns: u64) {
        let slot = usize::from(point.id);
        // A hand-built report (pub types) must not panic the
        // input path or emit coordinates evdev cannot hold.
        if slot >= self.max_points || slot >= MAX_POINTS {
            return;
        }
        if point.event != TouchEvent::Up && (point.x > COORD_MAX || point.y > COORD_MAX) {
            return;
        }
        match point.event {
            TouchEvent::Up => {
                if self.tracking[slot].take().is_some() {
                    push_abs(out, now_ns, abs::ABS_MT_SLOT, slot as i32);
                    push_abs(out, now_ns, abs::ABS_MT_TRACKING_ID, -1);
                }
            }
            TouchEvent::Down | TouchEvent::Contact => {
                push_abs(out, now_ns, abs::ABS_MT_SLOT, slot as i32);
                if self.tracking[slot].is_none() {
                    // Never hand out a tracking ID a down slot
                    // still holds, including across the wrap.
                    while self.tracking.contains(&Some(self.next_tracking)) {
                        self.next_tracking = self.next_tracking.wrapping_add(1).max(0);
                    }
                    let tracking = self.next_tracking;
                    self.next_tracking = self.next_tracking.wrapping_add(1).max(0);
                    self.tracking[slot] = Some(tracking);
                    push_abs(out, now_ns, abs::ABS_MT_TRACKING_ID, tracking);
                }
                push_abs(out, now_ns, abs::ABS_MT_POSITION_X, point.x as i32);
                push_abs(out, now_ns, abs::ABS_MT_POSITION_Y, point.y as i32);
                push_abs(out, now_ns, abs::ABS_X, point.x as i32);
                push_abs(out, now_ns, abs::ABS_Y, point.y as i32);
            }
        }
    }

    fn sync_btn_touch(&mut self, out: &mut Vec<EvdevEvent>, now_ns: u64) {
        let down = self.any_down();
        if down != self.btn_touch {
            self.btn_touch = down;
            out.push(EvdevEvent {
                time: now_ns,
                type_: EventType::Key,
                code: key::BTN_TOUCH,
                value: i32::from(down),
            });
        }
    }
}

/// Evdev absolute-axis ranges this device advertises
/// (`EVIOCGABS` shape: code, min, max), so libinput sees the
/// admitted display bounds and slot count, not guesses.
/// Fuzz/flat/resolution are not evidenced and are not claimed.
pub fn abs_ranges(config: &Ft3658Config) -> [(u16, i32, i32); 6] {
    let [min_x, min_y, max_x, max_y] = config.display_coords;
    [
        (abs::ABS_X, min_x as i32, max_x as i32),
        (abs::ABS_Y, min_y as i32, max_y as i32),
        (abs::ABS_MT_POSITION_X, min_x as i32, max_x as i32),
        (abs::ABS_MT_POSITION_Y, min_y as i32, max_y as i32),
        (
            abs::ABS_MT_SLOT,
            0,
            config.max_points.saturating_sub(1) as i32,
        ),
        (abs::ABS_MT_TRACKING_ID, 0, i32::MAX),
    ]
}

fn push_abs(out: &mut Vec<EvdevEvent>, now_ns: u64, code: u16, value: i32) {
    out.push(EvdevEvent {
        time: now_ns,
        type_: EventType::Abs,
        code,
        value,
    });
}

/// SPI seam: one full-duplex framed transfer. The wiring slice
/// backs this with a claimed SPI device at or below the DT
/// clock ceiling; fixtures back it with synthetic reports.
pub trait Ft3658Spi: core::fmt::Debug {
    /// Clock `tx` out and `rx` in, same length, one CS assertion.
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiFault>;
}

/// Transport failure reported by the SPI seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiFault {
    /// Transfer timed out.
    Timeout,
    /// Controller reported a hardware error.
    Hardware,
}

/// GPIO seam for the reset line (and IRQ line state reads).
pub trait GpioLine: core::fmt::Debug {
    /// Drive the line to a logical level (polarity resolved by
    /// the wiring slice from the DT flags cell).
    fn set(&mut self, high: bool);
    /// Read the current logical level.
    fn get(&self) -> bool;
}

/// One power/reset sequencing step. Order is load-bearing:
/// reset asserted before supplies, released only after they
/// settle, IRQ unmasked last; suspend is the exact reverse
/// with slots released first so no contact sticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerStep {
    /// Mask the IRQ.
    MaskIrq,
    /// Release all MT slots to evdev.
    ReleaseSlots,
    /// Assert reset.
    AssertReset,
    /// Enable vdd + avdd supplies.
    EnableSupplies,
    /// Wait for supplies to settle (wiring slice owns timing).
    SettleSupplies,
    /// Release reset.
    ReleaseReset,
    /// Wait for firmware boot (wiring slice owns timing).
    SettleFirmware,
    /// Verify chip ID against the silicon-supplied expectation.
    VerifyChipId,
    /// Disable supplies.
    DisableSupplies,
    /// Unmask the IRQ; device live.
    UnmaskIrq,
}

/// Power-on / resume sequence.
pub const POWER_ON_STEPS: &[PowerStep] = &[
    PowerStep::MaskIrq,
    PowerStep::AssertReset,
    PowerStep::EnableSupplies,
    PowerStep::SettleSupplies,
    PowerStep::ReleaseReset,
    PowerStep::SettleFirmware,
    PowerStep::VerifyChipId,
    PowerStep::UnmaskIrq,
];

/// Suspend / power-off sequence.
pub const POWER_OFF_STEPS: &[PowerStep] = &[
    PowerStep::MaskIrq,
    PowerStep::ReleaseSlots,
    PowerStep::AssertReset,
    PowerStep::DisableSupplies,
];

/// What one IRQ produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrqOutcome {
    /// IRQ while not Active (unpowered, suspended, or
    /// awaiting recovery): nothing was read or dispatched.
    NotActive(Ft3658State),
    /// Events to dispatch to evdev (ends in SYN_REPORT).
    Events(Vec<EvdevEvent>),
    /// Report rejected whole as malformed; slots unchanged,
    /// nothing dispatched. Repeated malformation is a recovery
    /// trigger for the wiring slice, counted in `bad_reports`.
    Malformed(ReportError),
    /// Framing/transport failed after bounded retries; the
    /// wiring slice must run reset recovery. Slots have been
    /// released in the returned events so nothing sticks.
    RecoveryRequired {
        /// Slot-release events to dispatch first.
        release: Vec<EvdevEvent>,
        /// Why recovery is required.
        fault: IrqFault,
    },
}

/// Failure class behind [`IrqOutcome::RecoveryRequired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqFault {
    /// Consecutive malformed reports hit the recovery
    /// threshold ([`MAX_CONSECUTIVE_BAD_REPORTS`]).
    MalformedReports,
    /// SPI seam reported a transport fault.
    Transport(SpiFault),
    /// Busy status persisted across all retries.
    Busy,
    /// CRC mismatch persisted across all retries.
    Crc,
}

/// The driver model: admitted config + slot state + counters.
/// Hardware access goes through the seams, so fixtures drive
/// the exact IRQ path silicon will.
/// Driver lifecycle. IRQs are served only in `Active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ft3658State {
    /// Never powered on (or power-on verification failed).
    Unpowered,
    /// Chip ID verified; serving IRQs.
    Active,
    /// Suspended; slots released.
    Suspended,
    /// Framing/malformed failure; reset + re-verify required.
    RecoveryRequired,
}

#[derive(Debug)]
pub struct Ft3658 {
    config: Ft3658Config,
    slots: SlotState,
    state: Ft3658State,
    bad_reports: u32,
    consecutive_bad: u32,
    recoveries: u32,
}

impl Ft3658 {
    /// Bind an admitted config.
    pub fn new(config: Ft3658Config) -> Self {
        let slots = SlotState::new(&config);
        Self {
            config,
            slots,
            state: Ft3658State::Unpowered,
            bad_reports: 0,
            consecutive_bad: 0,
            recoveries: 0,
        }
    }

    /// The admitted configuration.
    pub fn config(&self) -> &Ft3658Config {
        &self.config
    }

    pub fn state(&self) -> Ft3658State {
        self.state
    }

    /// Power on / resume / recover: the wiring slice runs
    /// [`POWER_ON_STEPS`] (supplies, reset, settle) and this
    /// verifies the chip ID before IRQs are served. A failed
    /// verification leaves the device not-Active.
    pub fn power_on<S: Ft3658Spi>(
        &mut self,
        spi: &mut S,
        expected_chip_id: Option<[u8; 2]>,
    ) -> Result<[u8; 2], ProbeError> {
        match self.verify_chip_id(spi, expected_chip_id) {
            Ok(id) => {
                self.state = Ft3658State::Active;
                self.consecutive_bad = 0;
                Ok(id)
            }
            Err(e) => {
                if self.state == Ft3658State::Active {
                    self.state = Ft3658State::RecoveryRequired;
                }
                Err(e)
            }
        }
    }

    /// Malformed reports rejected so far.
    pub fn bad_reports(&self) -> u32 {
        self.bad_reports
    }

    /// Recovery-required IRQs so far.
    pub fn recoveries(&self) -> u32 {
        self.recoveries
    }

    /// Framed register read with bounded busy/CRC retries.
    fn read_registers<S: Ft3658Spi>(
        &self,
        spi: &mut S,
        addr: u8,
        len: usize,
    ) -> Result<Vec<u8>, IrqFault> {
        let tx = encode_read_frame(addr, len);
        let mut last = IrqFault::Busy;
        for _ in 0..SPI_RETRIES {
            let mut rx = alloc::vec![0u8; tx.len()];
            spi.transfer(&tx, &mut rx).map_err(IrqFault::Transport)?;
            match decode_read_frame(&rx, len) {
                Ok(payload) => return Ok(Vec::from(payload)),
                Err(FrameError::Busy { .. }) => last = IrqFault::Busy,
                Err(FrameError::CrcMismatch { .. }) => last = IrqFault::Crc,
                Err(FrameError::Truncated { .. }) => last = IrqFault::Crc,
            }
        }
        Err(last)
    }

    /// Verify chip ID. `expected` must come from silicon
    /// evidence; `None` refuses (fail-closed, no guessed ID).
    pub fn verify_chip_id<S: Ft3658Spi>(
        &self,
        spi: &mut S,
        expected: Option<[u8; 2]>,
    ) -> Result<[u8; 2], ProbeError> {
        let expected = expected.ok_or(ProbeError::ChipIdUnknown)?;
        let hi = self
            .read_registers(spi, REG_CHIP_ID, 1)
            .map_err(ProbeError::ChipIdReadFailed)?;
        let lo = self
            .read_registers(spi, REG_CHIP_ID2, 1)
            .map_err(ProbeError::ChipIdReadFailed)?;
        let actual = [hi[0], lo[0]];
        if actual != expected {
            return Err(ProbeError::ChipIdMismatch { expected, actual });
        }
        Ok(actual)
    }

    /// Handle one IRQ: read the touch report, decode it
    /// atomically, render evdev. Malformed reports dispatch
    /// nothing; framing failure releases slots and demands
    /// reset recovery from the wiring slice.
    pub fn handle_irq<S: Ft3658Spi>(&mut self, spi: &mut S, now_ns: u64) -> IrqOutcome {
        if self.state != Ft3658State::Active {
            return IrqOutcome::NotActive(self.state);
        }
        let len = REPORT_HEADER_BYTES + self.config.max_points * POINT_BYTES;
        let payload = match self.read_registers(spi, REG_TOUCH_DATA, len) {
            Ok(payload) => payload,
            Err(fault) => {
                self.recoveries = self.recoveries.saturating_add(1);
                self.state = Ft3658State::RecoveryRequired;
                return IrqOutcome::RecoveryRequired {
                    release: self.slots.release_all_events(now_ns),
                    fault,
                };
            }
        };
        match decode_report(&self.config, &payload) {
            Ok(report) => {
                self.consecutive_bad = 0;
                IrqOutcome::Events(self.slots.apply(&report, now_ns))
            }
            Err(error) => {
                self.bad_reports = self.bad_reports.saturating_add(1);
                self.consecutive_bad = self.consecutive_bad.saturating_add(1);
                if self.consecutive_bad >= MAX_CONSECUTIVE_BAD_REPORTS {
                    self.consecutive_bad = 0;
                    self.recoveries = self.recoveries.saturating_add(1);
                    self.state = Ft3658State::RecoveryRequired;
                    IrqOutcome::RecoveryRequired {
                        release: self.slots.release_all_events(now_ns),
                        fault: IrqFault::MalformedReports,
                    }
                } else {
                    IrqOutcome::Malformed(error)
                }
            }
        }
    }

    /// Suspend: release every slot so no contact sticks across
    /// the power transition. Pair with [`POWER_OFF_STEPS`].
    pub fn suspend(&mut self, now_ns: u64) -> Vec<EvdevEvent> {
        if self.state == Ft3658State::Active {
            self.state = Ft3658State::Suspended;
        }
        self.consecutive_bad = 0;
        self.slots.release_all_events(now_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn panther_dt() -> Ft3658Dt {
        // Stock panther MP overlay facts (M0 audit); bank
        // phandles are synthetic stand-ins for merged-tree
        // fixups, pin numbers are the overlay's.
        Ft3658Dt {
            chip_select: Some(0),
            spi_max_frequency: Some(10_000_000),
            irq_gpio: Some(GpioSpec {
                phandle: 0xaa,
                pin: 0,
                flags: 0,
            }),
            reset_gpio: Some(GpioSpec {
                phandle: 0xaa,
                pin: 2,
                flags: 0,
            }),
            max_touch_number: Some(10),
            display_coords: Some([0, 0, 1079, 2399]),
            vdd_supply: true,
            avdd_supply: true,
            pinctrl_names: vec![String::from("ts_active"), String::from("ts_suspend")],
            firmware_name_present: false,
            enabled: true,
        }
    }

    fn config() -> Ft3658Config {
        admit(&panther_dt()).unwrap()
    }

    /// Synthetic chip-ID expectation for fixtures only; the
    /// real FT3658 ID is silicon-owed and not claimed here.
    const FIXTURE_CHIP_ID: [u8; 2] = [0x56, 0x58];

    fn active_dev(payloads: Vec<Vec<u8>>) -> (Ft3658, FakeSpi) {
        let mut all = vec![vec![FIXTURE_CHIP_ID[0]], vec![FIXTURE_CHIP_ID[1]]];
        all.extend(payloads);
        let mut dev = Ft3658::new(config());
        let mut spi = FakeSpi::new(all);
        dev.power_on(&mut spi, Some(FIXTURE_CHIP_ID)).unwrap();
        (dev, spi)
    }

    /// Synthetic SPI device answering framed reads from a
    /// scripted payload queue, with optional fault injection.
    #[derive(Debug)]
    struct FakeSpi {
        payloads: Vec<Vec<u8>>,
        busy_first: usize,
        corrupt_crc: bool,
        fault: Option<SpiFault>,
        transfers: usize,
        last_tx: Vec<u8>,
    }

    impl FakeSpi {
        fn new(payloads: Vec<Vec<u8>>) -> Self {
            Self {
                payloads,
                busy_first: 0,
                corrupt_crc: false,
                fault: None,
                transfers: 0,
                last_tx: Vec::new(),
            }
        }
    }

    impl Ft3658Spi for FakeSpi {
        fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiFault> {
            self.transfers += 1;
            self.last_tx = Vec::from(tx);
            if let Some(fault) = self.fault {
                return Err(fault);
            }
            assert_eq!(tx.len(), rx.len());
            assert_eq!(tx[1], SPI_CMD_READ);
            let len = (usize::from(tx[2]) << 8) | usize::from(tx[3]);
            for b in rx.iter_mut() {
                *b = 0;
            }
            if self.busy_first > 0 {
                self.busy_first -= 1;
                rx[3] = 0xa0;
                return Ok(());
            }
            let payload = if self.payloads.is_empty() {
                vec![0u8; len]
            } else {
                self.payloads.remove(0)
            };
            assert_eq!(payload.len(), len);
            let start = SPI_HEADER_BYTES + SPI_DUMMY_BYTES;
            rx[start..start + len].copy_from_slice(&payload);
            let mut crc = crc16_mcrf4xx(&payload);
            if self.corrupt_crc {
                crc ^= 0xffff;
            }
            rx[start + len] = crc as u8;
            rx[start + len + 1] = (crc >> 8) as u8;
            Ok(())
        }
    }

    fn report_payload(points: &[(u8, u8, u32, u32)]) -> Vec<u8> {
        // (event, id, x, y)
        let mut buf = vec![0u8; MAX_REPORT_BYTES];
        buf[1] = (PROTOCOL_V2 << 4) | points.len() as u8;
        for (i, &(event, id, x, y)) in points.iter().enumerate() {
            let base = REPORT_HEADER_BYTES + i * POINT_BYTES;
            buf[base] = (event << 6) | ((x >> 8) as u8 & 0x0f);
            buf[base + 1] = x as u8;
            buf[base + 2] = (id << 4) | ((y >> 8) as u8 & 0x0f);
            buf[base + 3] = y as u8;
        }
        buf
    }

    #[test]
    fn panther_dt_admits() {
        let cfg = config();
        assert_eq!(cfg.spi_max_frequency, 10_000_000);
        assert_eq!(cfg.max_points, 10);
        assert_eq!(cfg.display_coords, [0, 0, 1079, 2399]);
        assert_eq!(cfg.irq_gpio.pin, 0);
        assert_eq!(cfg.reset_gpio.pin, 2);
    }

    #[test]
    fn admission_fails_closed() {
        let mut dt = panther_dt();
        dt.enabled = false;
        assert_eq!(admit(&dt), Err(ProbeError::Disabled));

        let mut dt = panther_dt();
        dt.firmware_name_present = true;
        assert_eq!(admit(&dt), Err(ProbeError::FirmwareBlobRefused));

        let mut dt = panther_dt();
        dt.avdd_supply = false;
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingSupply { supply: "avdd" })
        );

        let mut dt = panther_dt();
        dt.irq_gpio = None;
        assert_eq!(admit(&dt), Err(ProbeError::MissingIrqGpio));

        let mut dt = panther_dt();
        dt.reset_gpio = dt.irq_gpio;
        assert_eq!(admit(&dt), Err(ProbeError::IrqResetSamePin));

        let mut dt = panther_dt();
        dt.spi_max_frequency = Some(0);
        assert_eq!(admit(&dt), Err(ProbeError::MissingSpiFrequency));

        let mut dt = panther_dt();
        dt.max_touch_number = Some(11);
        assert_eq!(
            admit(&dt),
            Err(ProbeError::BadMaxTouchNumber { value: Some(11) })
        );

        let mut dt = panther_dt();
        dt.display_coords = Some([0, 0, 0, 2399]);
        assert_eq!(admit(&dt), Err(ProbeError::BadDisplayCoords));

        let mut dt = panther_dt();
        dt.chip_select = None;
        assert_eq!(admit(&dt), Err(ProbeError::MissingChipSelect));

        let mut dt = panther_dt();
        dt.display_coords = Some([0, 0, 4096, 2399]);
        assert_eq!(admit(&dt), Err(ProbeError::BadDisplayCoords));

        let mut dt = panther_dt();
        dt.pinctrl_names = vec![String::from("ts_active")];
        assert_eq!(admit(&dt), Err(ProbeError::BadPinctrlNames));

        let mut dt = panther_dt();
        dt.irq_gpio = Some(GpioSpec {
            phandle: 0,
            pin: 0,
            flags: 0,
        });
        assert_eq!(admit(&dt), Err(ProbeError::MissingIrqGpio));
    }

    #[test]
    fn lifecycle_gates_irq_and_malformed_escalates() {
        // Unpowered: IRQ refused, no bus traffic.
        let mut dev = Ft3658::new(config());
        let mut spi = FakeSpi::new(vec![report_payload(&[(0, 0, 1, 1)])]);
        assert_eq!(
            dev.handle_irq(&mut spi, 1),
            IrqOutcome::NotActive(Ft3658State::Unpowered)
        );
        assert_eq!(spi.transfers, 0);
        // Power-on without expectation refuses, stays unpowered.
        assert_eq!(dev.power_on(&mut spi, None), Err(ProbeError::ChipIdUnknown));
        assert_eq!(dev.state(), Ft3658State::Unpowered);

        // Three consecutive malformed reports escalate.
        let bad = || report_payload(&[(3, 0, 1, 1)]);
        let (mut dev, mut spi) =
            active_dev(vec![report_payload(&[(0, 0, 10, 10)]), bad(), bad(), bad()]);
        assert!(matches!(dev.handle_irq(&mut spi, 1), IrqOutcome::Events(_)));
        assert!(matches!(
            dev.handle_irq(&mut spi, 2),
            IrqOutcome::Malformed(_)
        ));
        assert!(matches!(
            dev.handle_irq(&mut spi, 3),
            IrqOutcome::Malformed(_)
        ));
        let IrqOutcome::RecoveryRequired { release, fault } = dev.handle_irq(&mut spi, 4) else {
            panic!("expected recovery escalation");
        };
        assert_eq!(fault, IrqFault::MalformedReports);
        assert!(release
            .iter()
            .any(|e| e.code == key::BTN_TOUCH && e.value == 0));
        assert_eq!(dev.state(), Ft3658State::RecoveryRequired);
        assert_eq!(dev.bad_reports(), 3);

        // Abs ranges advertise admitted bounds.
        let ranges = abs_ranges(&config());
        assert!(ranges.contains(&(abs::ABS_MT_POSITION_X, 0, 1079)));
        assert!(ranges.contains(&(abs::ABS_MT_POSITION_Y, 0, 2399)));
        assert!(ranges.contains(&(abs::ABS_MT_SLOT, 0, 9)));
    }

    #[test]
    fn crc_matches_mcrf4xx_check_value() {
        // CRC-16/MCRF4XX check value for "123456789" is 0x6f91.
        assert_eq!(crc16_mcrf4xx(b"123456789"), 0x6f91);
    }

    #[test]
    fn frame_round_trip_and_faults() {
        let tx = encode_read_frame(REG_TOUCH_DATA, MAX_REPORT_BYTES);
        assert_eq!(tx.len(), frame_len(MAX_REPORT_BYTES));
        assert_eq!(&tx[..4], &[REG_TOUCH_DATA, SPI_CMD_READ, 0, 84]);

        let payload = report_payload(&[(0, 0, 100, 200)]);
        let mut spi = FakeSpi::new(vec![payload.clone()]);
        let mut rx = vec![0u8; tx.len()];
        spi.transfer(&tx, &mut rx).unwrap();
        assert_eq!(decode_read_frame(&rx, MAX_REPORT_BYTES), Ok(&payload[..]));

        // Truncated, busy, and corrupt-CRC frames yield nothing.
        assert!(matches!(
            decode_read_frame(&rx[..10], MAX_REPORT_BYTES),
            Err(FrameError::Truncated { .. })
        ));
        let mut busy = rx.clone();
        busy[3] = 0x80;
        assert_eq!(
            decode_read_frame(&busy, MAX_REPORT_BYTES),
            Err(FrameError::Busy { status: 0x80 })
        );
        let mut corrupt = rx;
        corrupt[10] ^= 0xff;
        assert!(matches!(
            decode_read_frame(&corrupt, MAX_REPORT_BYTES),
            Err(FrameError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn down_move_up_renders_mt_protocol_b() {
        let (mut dev, mut spi) = active_dev(vec![
            report_payload(&[(0, 3, 100, 200)]),
            report_payload(&[(2, 3, 110, 210), (0, 4, 500, 600)]),
            report_payload(&[(1, 3, 110, 210)]),
            report_payload(&[(1, 4, 500, 600)]),
        ]);

        let IrqOutcome::Events(events) = dev.handle_irq(&mut spi, 1) else {
            panic!("expected events");
        };
        assert!(events
            .iter()
            .any(|e| e.type_ == EventType::Abs && e.code == abs::ABS_MT_SLOT && e.value == 3));
        assert!(events
            .iter()
            .any(|e| e.code == abs::ABS_MT_TRACKING_ID && e.value == 0));
        assert!(events
            .iter()
            .any(|e| e.code == abs::ABS_MT_POSITION_X && e.value == 100));
        assert!(events
            .iter()
            .any(|e| e.code == abs::ABS_MT_POSITION_Y && e.value == 200));
        assert!(events
            .iter()
            .any(|e| e.code == key::BTN_TOUCH && e.value == 1));
        assert_eq!(events.last().unwrap().code, syn::SYN_REPORT);

        // Move keeps tracking ID 0; second finger gets ID 1.
        let IrqOutcome::Events(events) = dev.handle_irq(&mut spi, 2) else {
            panic!("expected events");
        };
        assert!(!events
            .iter()
            .any(|e| e.code == abs::ABS_MT_TRACKING_ID && e.value == 0));
        assert!(events
            .iter()
            .any(|e| e.code == abs::ABS_MT_TRACKING_ID && e.value == 1));
        assert!(!events.iter().any(|e| e.code == key::BTN_TOUCH));

        // First lift: slot released, BTN_TOUCH stays down.
        let IrqOutcome::Events(events) = dev.handle_irq(&mut spi, 3) else {
            panic!("expected events");
        };
        assert!(events
            .iter()
            .any(|e| e.code == abs::ABS_MT_TRACKING_ID && e.value == -1));
        assert!(!events.iter().any(|e| e.code == key::BTN_TOUCH));

        // Last lift: BTN_TOUCH releases.
        let IrqOutcome::Events(events) = dev.handle_irq(&mut spi, 4) else {
            panic!("expected events");
        };
        assert!(events
            .iter()
            .any(|e| e.code == key::BTN_TOUCH && e.value == 0));
    }

    #[test]
    fn malformed_reports_rejected_atomically() {
        let cfg = config();
        // Bad protocol version.
        let mut buf = report_payload(&[(0, 0, 1, 1)]);
        buf[1] = 0x11;
        assert_eq!(
            decode_report(&cfg, &buf),
            Err(ReportError::BadProtocol { version: 1 })
        );
        // Count above admitted maximum.
        let mut buf = report_payload(&[]);
        buf[1] = (PROTOCOL_V2 << 4) | 0x0f;
        assert_eq!(
            decode_report(&cfg, &buf),
            Err(ReportError::BadCount { count: 15 })
        );
        // Reserved event class.
        let buf = report_payload(&[(3, 0, 1, 1)]);
        assert_eq!(
            decode_report(&cfg, &buf),
            Err(ReportError::ReservedEvent { id: 0 })
        );
        // Duplicate ID.
        let buf = report_payload(&[(0, 2, 1, 1), (0, 2, 3, 3)]);
        assert_eq!(
            decode_report(&cfg, &buf),
            Err(ReportError::DuplicateId { id: 2 })
        );
        // Out-of-bounds coordinate (x max is 1079).
        let buf = report_payload(&[(0, 0, 1080, 10)]);
        assert!(matches!(
            decode_report(&cfg, &buf),
            Err(ReportError::OutOfBounds { .. })
        ));
        // Truncated payload.
        assert_eq!(decode_report(&cfg, &[0x02]), Err(ReportError::Truncated));

        // Through the IRQ path: nothing dispatched, counted.
        let (mut dev, mut spi) = active_dev(vec![report_payload(&[(3, 0, 1, 1)])]);
        assert!(matches!(
            dev.handle_irq(&mut spi, 1),
            IrqOutcome::Malformed(ReportError::ReservedEvent { id: 0 })
        ));
        assert_eq!(dev.bad_reports(), 1);
    }

    #[test]
    fn firmware_init_and_suspend_release_all_slots() {
        let mut init = vec![0u8; MAX_REPORT_BYTES];
        init[1] = FW_INIT_MARKER;
        init[2] = FW_INIT_MARKER;
        init[3] = FW_INIT_MARKER;
        let (mut dev, mut spi) = active_dev(vec![
            report_payload(&[(0, 0, 10, 10), (0, 1, 20, 20)]),
            init,
            report_payload(&[(0, 0, 10, 10)]),
        ]);
        assert!(matches!(dev.handle_irq(&mut spi, 1), IrqOutcome::Events(_)));
        let IrqOutcome::Events(events) = dev.handle_irq(&mut spi, 2) else {
            panic!("expected events");
        };
        assert_eq!(
            events
                .iter()
                .filter(|e| e.code == abs::ABS_MT_TRACKING_ID && e.value == -1)
                .count(),
            2
        );
        assert!(events
            .iter()
            .any(|e| e.code == key::BTN_TOUCH && e.value == 0));

        assert!(matches!(dev.handle_irq(&mut spi, 3), IrqOutcome::Events(_)));
        let events = dev.suspend(4);
        assert!(events
            .iter()
            .any(|e| e.code == key::BTN_TOUCH && e.value == 0));
        assert_eq!(events.last().unwrap().code, syn::SYN_REPORT);
        // IRQ while suspended is refused, nothing read.
        assert_eq!(
            dev.handle_irq(&mut spi, 5),
            IrqOutcome::NotActive(Ft3658State::Suspended)
        );
    }

    #[test]
    fn busy_retries_then_succeeds_crc_failure_recovers() {
        let (mut dev, mut spi) = active_dev(vec![report_payload(&[(0, 0, 5, 5)])]);
        spi.busy_first = 2;
        assert!(matches!(dev.handle_irq(&mut spi, 1), IrqOutcome::Events(_)));
        // 2 chip-ID reads at power-on + 3 report attempts.
        assert_eq!(spi.transfers, 5);

        let mut spi = FakeSpi::new(vec![]);
        spi.corrupt_crc = true;
        let outcome = dev.handle_irq(&mut spi, 2);
        assert!(matches!(
            outcome,
            IrqOutcome::RecoveryRequired {
                fault: IrqFault::Crc,
                ..
            }
        ));
        assert_eq!(spi.transfers, SPI_RETRIES);
        assert_eq!(dev.recoveries(), 1);

        // Recovery state refuses IRQs until re-verified.
        assert_eq!(
            dev.handle_irq(&mut spi, 3),
            IrqOutcome::NotActive(Ft3658State::RecoveryRequired)
        );
        let mut spi = FakeSpi::new(vec![vec![FIXTURE_CHIP_ID[0]], vec![FIXTURE_CHIP_ID[1]]]);
        dev.power_on(&mut spi, Some(FIXTURE_CHIP_ID)).unwrap();
        let mut spi = FakeSpi::new(vec![]);
        spi.fault = Some(SpiFault::Timeout);
        assert!(matches!(
            dev.handle_irq(&mut spi, 4),
            IrqOutcome::RecoveryRequired {
                fault: IrqFault::Transport(SpiFault::Timeout),
                ..
            }
        ));
    }

    #[test]
    fn chip_id_fail_closed_without_silicon_expectation() {
        let dev = Ft3658::new(config());
        let mut spi = FakeSpi::new(vec![vec![0x56], vec![0x58]]);
        assert_eq!(
            dev.verify_chip_id(&mut spi, None),
            Err(ProbeError::ChipIdUnknown)
        );
        assert_eq!(spi.transfers, 0, "no bus traffic without an expectation");

        let mut spi = FakeSpi::new(vec![vec![0x56], vec![0x58]]);
        assert_eq!(
            dev.verify_chip_id(&mut spi, Some([0x56, 0x58])),
            Ok([0x56, 0x58])
        );

        let mut spi = FakeSpi::new(vec![vec![0x00], vec![0x00]]);
        assert_eq!(
            dev.verify_chip_id(&mut spi, Some([0x56, 0x58])),
            Err(ProbeError::ChipIdMismatch {
                expected: [0x56, 0x58],
                actual: [0x00, 0x00],
            })
        );
    }

    /// Minimal FDT builder for the parse fixture: root with one
    /// `touchscreen@0` child carrying the panther properties.
    fn fixture_blob() -> Vec<u8> {
        fn cells(v: &[u32]) -> Vec<u8> {
            v.iter().flat_map(|c| c.to_be_bytes()).collect()
        }
        fn strings(v: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for s in v {
                out.extend_from_slice(s.as_bytes());
                out.push(0);
            }
            out
        }
        let props: Vec<(&str, Vec<u8>)> = vec![
            ("compatible", strings(&["focaltech,ts"])),
            ("reg", cells(&[0])),
            ("spi-max-frequency", cells(&[10_000_000])),
            ("focaltech,irq-gpio", cells(&[0xaa, 0, 0])),
            ("focaltech,reset-gpio", cells(&[0xaa, 2, 0])),
            ("focaltech,max-touch-number", cells(&[10])),
            ("focaltech,display-coords", cells(&[0, 0, 1079, 2399])),
            ("vdd-supply", cells(&[0xbb])),
            ("avdd-supply", cells(&[0xbc])),
            ("pinctrl-names", strings(&["ts_active", "ts_suspend"])),
            ("status", strings(&["okay"])),
        ];
        let mut strtab: Vec<u8> = Vec::new();
        let mut intern = |strtab: &mut Vec<u8>, name: &str| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            off
        };
        let mut s: Vec<u8> = Vec::new();
        let mut begin = |s: &mut Vec<u8>, name: &str| {
            s.extend_from_slice(&1u32.to_be_bytes());
            s.extend_from_slice(name.as_bytes());
            s.push(0);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        };
        begin(&mut s, "");
        begin(&mut s, "touchscreen@0");
        for (name, val) in &props {
            let off = intern(&mut strtab, name);
            s.extend_from_slice(&3u32.to_be_bytes());
            s.extend_from_slice(&(val.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(val);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&9u32.to_be_bytes());
        let off_struct = 56u32;
        let off_strings = off_struct + s.len() as u32;
        let total = off_strings + strtab.len() as u32;
        let mut out = Vec::new();
        for v in [
            0xd00d_feed,
            total,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strtab.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strtab);
        out
    }

    #[test]
    fn dt_blob_parses_and_admits_generically() {
        let blob = fixture_blob();
        let dt = parse_dt(&blob).expect("touch node present");
        assert_eq!(dt, panther_dt());
        assert!(admit(&dt).is_ok());
        assert_eq!(parse_dt(&[0u8; 64]), None);
    }

    #[test]
    fn power_sequences_are_ordered() {
        assert_eq!(POWER_ON_STEPS.first(), Some(&PowerStep::MaskIrq));
        assert_eq!(POWER_ON_STEPS.last(), Some(&PowerStep::UnmaskIrq));
        let verify = POWER_ON_STEPS
            .iter()
            .position(|s| *s == PowerStep::VerifyChipId)
            .unwrap();
        let unmask = POWER_ON_STEPS
            .iter()
            .position(|s| *s == PowerStep::UnmaskIrq)
            .unwrap();
        assert!(verify < unmask);
        assert_eq!(POWER_OFF_STEPS[1], PowerStep::ReleaseSlots);
    }
}
