// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Synaptics RMI4 — Register Mapping Interface, version 4 (clean-room).
//!
//! References (public-only):
//! - "Synaptics PS/2 ↔ SMBus + RMI4 Specification" (Synaptics
//!   public application notes, "511-000405-01" — the document
//!   describing the RMI4 transport layer that ClickPad / Force
//!   touchpads expose). Public PDF.
//! - MIPI Touch and Display Interface — clean-room references to
//!   Page Description Table layout and per-function register
//!   conventions are derived from Synaptics public datasheets and
//!   training collateral (no GPL Linux source consulted).
//! - "Synaptics SMBus Touchpad Communication Application Note"
//!   (rev D, 2008) — public; describes the SMBus mode the modern
//!   Linux laptop touchpads (Lenovo / Dell / HP) expose.
//!
//! No GPL Linux source consulted.
//!
//! ## Page Description Table walk
//!
//! RMI4 partitions the device's register space into 8-bit *pages*.
//! On each page the last 6 bytes (offsets 0xFA..0xFF on classic
//! 256-byte pages) contain a **Page Description Table** entry
//! describing one *Function* implemented on that page. Walking
//! consists of:
//!
//!   1. Scan pages `0..=RMI4_MAX_PAGE`, high-to-low within a page
//!      from `0xE9` down to `0x0005` in 6-byte chunks, until a
//!      0x00 or 0xFF function number ends the page's table.
//!   2. Stop after two consecutive empty pages, or as soon as a
//!      function reports bootloader mode (Linux
//!      `rmi_scan_pdt` / `rmi_scan_pdt_page`, `rmi_driver.c:504`).
//!   3. For each entry, the Function Number identifies the
//!      register block (e.g. F$01 = Device Control, F$11 = 2D
//!      Touchpad Sensor, F$30 = GPIO/LED, F$34 = Flash Reflash).
//!      Base registers are page-relative: combine them with the
//!      entry's page (see [`PdtEntry::addr`]) to form an address.
//!
//! ## PDT entry layout (6 bytes)
//!
//! ```text
//!   byte 0  Query Base
//!   byte 1  Command Base
//!   byte 2  Control Base
//!   byte 3  Data Base
//!   byte 4  Interrupt Source Count + Function Version
//!           bits[2..0]  source count (number of IRQ sources owned by this fn)
//!           bits[6..5]  function version (0..3)
//!   byte 5  Function Number (0xFF = "no function on this page slot",
//!                            0x00 = end of table)
//! ```

use alloc::vec::Vec;

/// PDT entry size (§4.4 of the public Synaptics RMI4 application notes).
pub const PDT_ENTRY_SIZE: usize = 6;

/// Highest PDT slot offset on classic 256-byte pages.
pub const PDT_LAST_SLOT_OFFSET: u16 = 0x00E9;

/// Highest RMI4 page number (Linux `RMI4_MAX_PAGE`,
/// `drivers/input/rmi4/rmi_driver.c:30`).
pub const RMI4_MAX_PAGE: u8 = 0xFF;

/// PDT properties register (Linux `PDT_PROPERTIES_LOCATION`,
/// `drivers/input/rmi4/rmi_driver.h:23`). Read once after the
/// PDT scan; a failed read assumes 0x00 (Linux warns and
/// continues, `rmi_driver.c:1221`).
pub const PDT_PROPERTIES_LOCATION: u16 = 0x00EF;

/// PDT-properties bit (Linux `RMI_PDT_PROPS_HAS_BSR`,
/// `drivers/input/rmi4/rmi_driver.h:26`). Linux reads and
/// stores the properties byte but consumes no bit of it in the
/// RMI core; NARF does the same — the value is exposed, not
/// acted on.
pub const RMI_PDT_PROPS_HAS_BSR: u8 = 0x02;

// ── Function Numbers (a representative subset) ─────────────────────

pub const F01_DEVICE_CONTROL: u8 = 0x01;
pub const F11_2D_TOUCHPAD: u8 = 0x11;
pub const F12_2D_TOUCHPAD_NEXT: u8 = 0x12;
pub const F03_PASSTHROUGH: u8 = 0x03;
pub const F1A_CAPACITIVE_BUTTONS: u8 = 0x1A;
pub const F21_FORCE_CLICK: u8 = 0x21;
pub const F30_GPIO_LED: u8 = 0x30;
pub const F34_FLASH_REFLASH: u8 = 0x34;
pub const F54_TEST_AND_REPORTING: u8 = 0x54;

// ── Errors ─────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Rmi4Error {
    Short,
    BadEntry,
}

/// One Page Description Table entry.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PdtEntry {
    /// Page the entry was found on (Linux `pdt_entry.page_start`).
    /// Base registers are page-relative: combine them with this
    /// page via [`PdtEntry::addr`] to form a 16-bit address.
    /// Page 0 for entries decoded before multi-page scanning
    /// (the `Default`).
    pub page: u8,
    pub function_number: u8,
    pub function_version: u8,
    pub interrupt_source_count: u8,
    pub query_base: u8,
    pub command_base: u8,
    pub control_base: u8,
    pub data_base: u8,
}

impl PdtEntry {
    /// 16-bit address of a page-relative base register (Linux
    /// `pdt->page_start + base`, `rmi_driver.c:464`).
    pub const fn addr(&self, base: u8) -> u16 {
        ((self.page as u16) << 8) | base as u16
    }

    /// 16-bit address of the query base register.
    pub const fn query_addr(&self) -> u16 {
        self.addr(self.query_base)
    }

    /// 16-bit address of the command base register.
    pub const fn command_addr(&self) -> u16 {
        self.addr(self.command_base)
    }

    /// 16-bit address of the control base register.
    pub const fn control_addr(&self) -> u16 {
        self.addr(self.control_base)
    }

    /// 16-bit address of the data base register.
    pub const fn data_addr(&self) -> u16 {
        self.addr(self.data_base)
    }

    /// Decode one 6-byte PDT entry found on `page`. Returns `None`
    /// for an empty slot (function number == 0x00 or 0xFF marks
    /// end-of-table per Linux `RMI4_END_OF_PDT`,
    /// `rmi_driver.h:36`).
    pub fn decode(buf: &[u8], page: u8) -> Result<Option<Self>, Rmi4Error> {
        if buf.len() < PDT_ENTRY_SIZE {
            return Err(Rmi4Error::Short);
        }
        let function_number = buf[5];
        if function_number == 0 || function_number == 0xFF {
            return Ok(None);
        }
        let interrupt_source_count = buf[4] & 0x07;
        let function_version = (buf[4] >> 5) & 0x03;
        Ok(Some(Self {
            page,
            function_number,
            function_version,
            interrupt_source_count,
            query_base: buf[0],
            command_base: buf[1],
            control_base: buf[2],
            data_base: buf[3],
        }))
    }
}

// ── F$01 Device Control ────────────────────────────────────────────

/// Device-state encoded in F$01 control register byte 0 (§4.5.4 of
/// the Synaptics RMI4 public app notes — table "Sleep Mode bits").
pub const F01_SLEEP_NORMAL: u8 = 0x00;
pub const F01_SLEEP_SENSOR_SLEEP: u8 = 0x01;
pub const F01_SLEEP_RESERVED: u8 = 0x02;
pub const F01_SLEEP_SLEEP_NO_RECAL: u8 = 0x03;
pub const F01_NOSLEEP: u8 = 1 << 2;
pub const F01_REPORT_RATE_HIGH: u8 = 1 << 6;
pub const F01_CONFIGURED: u8 = 1 << 7;

/// Sleep-mode bits of the F$01 control register byte 0
/// (Linux `RMI_F01_CTRL0_SLEEP_MODE_MASK`, `rmi_f01.c`,
/// torvalds/linux v7.4-rc5 `fe6ff8d5`).
pub const F01_SLEEP_MODE_MASK: u8 = 0x03;

/// Build the F$01 control register byte 0 (Device Control).
pub fn f01_device_control_byte(sleep_mode: u8, configured: bool, report_rate_high: bool) -> u8 {
    let mut v = sleep_mode & 0x03;
    if report_rate_high {
        v |= F01_REPORT_RATE_HIGH;
    }
    if configured {
        v |= F01_CONFIGURED;
    }
    v
}

/// Compute the F$01 control byte the host writes at probe /
/// bring-up / recovery from the byte the device currently
/// holds (Linux `rmi_f01_probe`, `rmi_f01.c:740-810`):
/// clear a stale sleep mode left over from a crash or a
/// reboot without a power cycle, preserve every other bit
/// (NOSLEEP, charger, report-rate, reserved — NOSLEEP stays
/// whatever the device holds here, Linux's
/// `RMI_REG_STATE_DEFAULT` arm; the platform override is
/// [`f01_probe_ctrl0_with_nosleep`]), and set
/// CONFIGURED. Returns the new byte and whether a stale
/// sleep mode was cleared (the caller logs Linux's
/// "Non-zero sleep mode found. Clearing..." warning).
pub fn f01_probe_ctrl0(current: u8) -> (u8, bool) {
    f01_probe_ctrl0_with_nosleep(current, None)
}

/// [`f01_probe_ctrl0`] with the platform `syna,nosleep-mode`
/// override applied (issue #2780, Linux `rmi_f01_probe` NOSLEEP
/// per platform data): mode 1 (allow sleep) clears
/// [`F01_NOSLEEP`], mode 2 (disable sleep) sets it, and mode
/// 0 / absent preserves the bit as read — the
/// `RMI_REG_STATE_DEFAULT` arm. Values outside the binding
/// enum never reach here (`RmiF01PlatformData::from_properties`
/// rejects them); any other value preserves, defensively.
pub fn f01_probe_ctrl0_with_nosleep(current: u8, nosleep_mode: Option<u8>) -> (u8, bool) {
    let stale = (current & F01_SLEEP_MODE_MASK) != F01_SLEEP_NORMAL;
    let mut next = current & !F01_SLEEP_MODE_MASK;
    match nosleep_mode {
        Some(1) => next &= !F01_NOSLEEP,
        Some(2) => next |= F01_NOSLEEP,
        _ => {}
    }
    next |= F01_CONFIGURED;
    (next, stale)
}

/// Compute the F$01 control byte for suspend (Linux
/// `rmi_f01_suspend`, `rmi_f01.c:631`, issue #2775): save the
/// current NOSLEEP bit, clear it, and write the sleep mode —
/// `F01_SLEEP_SENSOR_SLEEP`, or `F01_SLEEP_RESERVED` when the
/// device is wake-capable (Linux's RESERVED1 wake arm). Every
/// other bit (CONFIGURED, charger, report-rate, reserved) is
/// preserved. Returns the byte to write and the saved NOSLEEP
/// state [`f01_resume_ctrl0`] restores.
pub fn f01_suspend_ctrl0(current: u8, wake_capable: bool) -> (u8, bool) {
    let old_nosleep = current & F01_NOSLEEP != 0;
    let sleep = if wake_capable {
        F01_SLEEP_RESERVED
    } else {
        F01_SLEEP_SENSOR_SLEEP
    };
    let next = (current & !F01_SLEEP_MODE_MASK & !F01_NOSLEEP) | sleep;
    (next, old_nosleep)
}

/// Compute the F$01 control byte for resume (Linux
/// `rmi_f01_resume`, `rmi_f01.c:660`, issue #2775): sleep mode
/// back to NORMAL, NOSLEEP restored to the value
/// [`f01_suspend_ctrl0`] saved, CONFIGURED set. Every other
/// bit is preserved as read.
pub fn f01_resume_ctrl0(current: u8, old_nosleep: bool) -> u8 {
    let mut next = current & !F01_SLEEP_MODE_MASK & !F01_NOSLEEP;
    if old_nosleep {
        next |= F01_NOSLEEP;
    }
    next | F01_CONFIGURED
}

/// Decoded F$01 status byte 0 (Device Status, §4.5.5):
///
/// ```text
///   bits[3..0] = Status Code (0=OK, 1=Reset Occurred, 2=Invalid Config,
///                4=Device Failure, 5=Configuration CRC Failure,
///                6=Firmware CRC Failure, 7=Firmware Integrity Failure)
///   bit 6      = Flash Programming Mode
///   bit 7      = Unconfigured (1 = needs configuration)
/// ```
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct F01DeviceStatus {
    pub status_code: u8,
    pub flash_programming_mode: bool,
    pub unconfigured: bool,
}

/// F$01 Device Status codes (§4.5.5 of the public Synaptics RMI4
/// app notes; Linux `RMI_F01_STATUS_CODE` in `rmi_f01.c:61`).
pub const F01_STATUS_OK: u8 = 0;
pub const F01_STATUS_RESET_OCCURRED: u8 = 1;
pub const F01_STATUS_INVALID_CONFIG: u8 = 2;
pub const F01_STATUS_DEVICE_FAILURE: u8 = 4;
pub const F01_STATUS_CONFIG_CRC_FAILURE: u8 = 5;
pub const F01_STATUS_FIRMWARE_CRC_FAILURE: u8 = 6;
pub const F01_STATUS_FIRMWARE_INTEGRITY_FAILURE: u8 = 7;

impl F01DeviceStatus {
    pub fn decode(b: u8) -> Self {
        Self {
            status_code: b & 0x0F,
            flash_programming_mode: (b & (1 << 6)) != 0,
            unconfigured: (b & (1 << 7)) != 0,
        }
    }

    /// True when the device reports a reset the host must recover
    /// from: the UNCONFIGURED bit (Linux `rmi_f01_attention`,
    /// `rmi_f01.c:700`, invokes the reset handler on exactly this
    /// bit) or status code 1, "Reset Occurred". The code-1 arm is
    /// a deliberate superset of Linux's trigger: code 1 names a
    /// reset that already happened, and the recovery (clear
    /// host-side transport state, release stale contacts,
    /// re-apply the F$01 control byte) is idempotent, so
    /// recovering on it cannot wedge a healthy device.
    pub fn reset_detected(&self) -> bool {
        self.unconfigured || self.status_code == F01_STATUS_RESET_OCCURRED
    }

    /// True for the hard-fault status codes (2, 4–7): invalid
    /// config, device failure, config/firmware CRC failure,
    /// firmware integrity failure. Linux observes these but does
    /// not recover from them in `rmi_f01_attention` — the host
    /// only warns; recovery is defined for resets, not faults.
    pub fn status_is_fault(&self) -> bool {
        matches!(
            self.status_code,
            F01_STATUS_INVALID_CONFIG
                | F01_STATUS_DEVICE_FAILURE
                | F01_STATUS_CONFIG_CRC_FAILURE
                | F01_STATUS_FIRMWARE_CRC_FAILURE
                | F01_STATUS_FIRMWARE_INTEGRITY_FAILURE
        )
    }
}

// ── F$11 2D Touchpad Finger Reports ────────────────────────────────

/// One finger as reported by F$11 data register (§4.6.3 of the public
/// app notes). Each finger occupies 5 bytes:
///
/// ```text
///   byte 0  X position high byte
///   byte 1  Y position high byte
///   byte 2  bits[3..0] = X position low 4 bits, bits[7..4] = Y position low 4 bits
///   byte 3  bits[3..0] = Wx (touch width X), bits[7..4] = Wy (touch width Y)
///   byte 4  Z (contact pressure)
/// ```
///
/// Linux `rmi_f11_abs_pos_process` (`drivers/input/rmi4/rmi_f11.c`):
/// `x = (pos[0]<<4)|(pos[2]&0x0F)`, `y = (pos[1]<<4)|(pos[2]>>4)`,
/// `wx = pos[3]&0x0F`, `wy = pos[3]>>4`, `z = pos[4]` (issue #2768).
/// Position values are packed low/high to give 12-bit X/Y.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Finger {
    pub present: bool,
    pub x: u16,
    pub y: u16,
    pub w_x: u8,
    pub w_y: u8,
    /// Z: contact pressure (byte 4), reported as
    /// `ABS_MT_PRESSURE` by both pumps (issue #2768).
    pub z: u8,
}

impl Finger {
    pub const REPORT_SIZE: usize = 5;

    pub fn parse(buf: &[u8]) -> Self {
        let any = buf.iter().any(|b| *b != 0);
        let x = ((buf[0] as u16) << 4) | ((buf[2] & 0x0F) as u16);
        let y = ((buf[1] as u16) << 4) | ((buf[2] >> 4) as u16);
        Self {
            present: any,
            x,
            y,
            w_x: buf[3] & 0x0F,
            w_y: buf[3] >> 4,
            z: buf[4],
        }
    }
}

/// Decode an F$11 multitouch report. The first byte is a *finger
/// state* nibble pair: every two bits encode one finger's state
/// (00=no finger, 01=finger present accurate, 10=finger present
/// inaccurate, 11=reserved). The finger-state byte is followed by
/// up to 5 × N report blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TouchpadReport {
    pub fingers: Vec<Finger>,
}

impl TouchpadReport {
    /// Full F$11 frame size for `max_fingers` finger slots: the
    /// finger-state bytes (`ceil(n/4)`, two state bits per
    /// finger) plus 5 bytes per finger. Linux
    /// `f11_2d_construct_data` (`drivers/input/rmi4/rmi_f11.c`,
    /// torvalds/linux fe6ff8d5): `pkt_size =
    /// DIV_ROUND_UP(nbr_fingers, 4) + nbr_fingers * 5` (plus
    /// rel/gesture bytes when those sources exist; the NARF
    /// pumps report absolute fingers only, so the frame ends
    /// here). Callers must allocate this, not `1 + n * 5` —
    /// the old `1 + n * 5` buffer is one state byte short for
    /// every part with 5 or more fingers (issue #2773).
    pub const fn frame_size(max_fingers: usize) -> usize {
        max_fingers.div_ceil(4) + max_fingers * Finger::REPORT_SIZE
    }

    /// Parse an F$11 data block. `max_fingers` clamps how many finger
    /// states the caller is willing to allocate (e.g. 2 for early
    /// ClickPads, 5 for modern devices).
    ///
    /// A short/truncated block reports the complete fingers it
    /// carries instead of failing the whole frame: Linux
    /// `rmi_f11_attention` (`rmi_f11.c:2407`) clamps a short
    /// ATTN report to `valid_bytes = min(attn_size,
    /// attn_data.size)` — "Only process the complete fingers"
    /// — and `rmi_f11_finger_handler` (`rmi_f11.c:1119`)
    /// reports `abs_fingers = size / 5` complete fingers.
    /// `Err(Short)` survives only when the block does not
    /// even hold the finger-state header, so no finger state
    /// can be determined at all.
    ///
    /// Deliberate difference from Linux: Linux divides the
    /// *total* valid byte count by 5, which can over-count by
    /// up to `state_bytes / 5` fingers and reads the
    /// zero-padded tail of its `kzalloc`'d packet buffer for
    /// them. NARF counts only fully-present 5-byte finger
    /// blocks after the state header and never reads past the
    /// end of the supplied buffer. A finger whose state bits
    /// say present but whose data block is truncated is
    /// simply not in the returned prefix; the pumps leave
    /// that slot's prior state untouched, as Linux does for
    /// fingers beyond `abs_fingers`.
    pub fn parse(buf: &[u8], max_fingers: usize) -> Result<Self, Rmi4Error> {
        if max_fingers == 0 {
            return Err(Rmi4Error::BadEntry);
        }
        let state_bytes = max_fingers.div_ceil(4); // 2 bits per finger
        if buf.len() < state_bytes {
            return Err(Rmi4Error::Short);
        }
        // Complete fingers only: every finger needs its full
        // 5-byte block present after the state header.
        let complete = ((buf.len() - state_bytes) / Finger::REPORT_SIZE).min(max_fingers);
        let mut fingers = Vec::with_capacity(complete);
        let mut report_off = state_bytes;
        for f in 0..complete {
            let state_byte = buf[f / 4];
            let state = (state_byte >> ((f % 4) * 2)) & 0x03;
            // Only state 1 (present, accurate) is a touch:
            // Linux `rmi_f11_abs_pos_process` maps INACCURATE
            // (2) to `RMI_2D_OBJECT_NONE`, like absent (0) and
            // reserved (3) (issue #2769).
            if state != 1 {
                fingers.push(Finger::default());
            } else {
                let report = &buf[report_off..report_off + Finger::REPORT_SIZE];
                let mut finger = Finger::parse(report);
                finger.present = true;
                fingers.push(finger);
            }
            report_off += Finger::REPORT_SIZE;
        }
        Ok(Self { fingers })
    }
}

/// F$11 Query 1 capability bits (Linux `RMI_F11_HAS_REL` /
/// `RMI_F11_HAS_ABS` in `drivers/input/rmi4/rmi_f11.c`,
/// torvalds/linux fe6ff8d5). Query 1 is the first query
/// register, at `query_base`; the finger count is its low 3
/// bits (`RMI_F11_NR_FINGERS_MASK`).
pub const F11_QUERY_HAS_REL: u8 = 1 << 3;
pub const F11_QUERY_HAS_ABS: u8 = 1 << 4;

/// One finger's relative motion as reported by an F$11
/// rel-only sensor: two signed bytes (X, Y) per finger
/// (Linux `rmi_f11_rel_pos_report`, `rmi_f11.c:548` — each
/// byte is an `s8` delta, already in the `[-128, 127]`
/// range `rmi_2d_sensor_rel_report` clamps to).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RelFinger {
    pub x: i8,
    pub y: i8,
}

/// Decode an F$11 relative-motion report. The data packet
/// layout is the finger-state header (`ceil(n/4)` bytes),
/// then the absolute finger blocks (`5` bytes each, only
/// when the sensor has absolute reporting), then `2` bytes
/// per finger of relative motion (Linux
/// `f11_2d_construct_data`, `rmi_f11.c:660` — `rel_pos`
/// follows `abs_pos` in the packet, and `pkt_size` counts
/// both). A rel-only sensor (`has_abs` false) carries no
/// absolute blocks, so the rel bytes start right after the
/// state header.
///
/// Linux's rel branch (`rmi_f11_finger_handler`,
/// `rmi_f11.c:644`) reports relative motion for every
/// finger whose delta is non-zero and never consults the
/// finger-state bits, so this parse does not either: it
/// returns every complete 2-byte pair. A short/truncated
/// block reports the complete pairs it carries instead of
/// failing the whole frame (the same clamp Linux applies
/// via `rel_fingers = (size - abs_size) / 2`). `Err(Short)`
/// survives only when the block does not even hold the
/// finger-state header, so the rel offset cannot be
/// located at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct F11RelReport {
    pub fingers: Vec<RelFinger>,
}

impl F11RelReport {
    /// Full F$11 rel frame size for `max_fingers` finger
    /// slots: the finger-state bytes plus the absolute
    /// blocks (when `has_abs`) plus 2 bytes per finger.
    /// Linux `f11_2d_construct_data`: `pkt_size =
    /// DIV_ROUND_UP(nbr_fingers, 4) + nbr_fingers * 5`
    /// (abs only when `has_abs`) `+ nbr_fingers * 2` (rel
    /// only when `has_rel`).
    pub const fn rel_frame_size(max_fingers: usize, has_abs: bool) -> usize {
        let abs = if has_abs {
            max_fingers * Finger::REPORT_SIZE
        } else {
            0
        };
        max_fingers.div_ceil(4) + abs + max_fingers * 2
    }

    /// Parse an F$11 data block as relative motion.
    /// `has_abs` selects whether absolute finger blocks
    /// precede the rel bytes (a sensor that reports both
    /// but has absolute reporting disabled still sends the
    /// abs bytes — Linux's rel branch skips `abs_size`
    /// bytes to reach `rel_pos`).
    pub fn parse(buf: &[u8], max_fingers: usize, has_abs: bool) -> Result<Self, Rmi4Error> {
        if max_fingers == 0 {
            return Err(Rmi4Error::BadEntry);
        }
        let state_bytes = max_fingers.div_ceil(4); // 2 bits per finger
        if buf.len() < state_bytes {
            return Err(Rmi4Error::Short);
        }
        let abs_bytes = if has_abs {
            max_fingers * Finger::REPORT_SIZE
        } else {
            0
        };
        let rel_off = state_bytes + abs_bytes;
        if buf.len() <= rel_off {
            return Ok(Self {
                fingers: Vec::new(),
            });
        }
        // Complete 2-byte pairs only; a trailing odd byte
        // is a truncated finger, not a delta.
        let complete = ((buf.len() - rel_off) / 2).min(max_fingers);
        let mut fingers = Vec::with_capacity(complete);
        for i in 0..complete {
            let off = rel_off + i * 2;
            fingers.push(RelFinger {
                x: buf[off] as i8,
                y: buf[off + 1] as i8,
            });
        }
        Ok(Self { fingers })
    }

    /// Net relative motion of the frame: the sum of every
    /// finger's delta. Linux reports each finger's
    /// `REL_X`/`REL_Y` separately and the input core
    /// accumulates them, so the consumer-visible motion of
    /// one frame is this sum.
    pub fn summed_delta(&self) -> (i32, i32) {
        self.fingers.iter().fold((0i32, 0i32), |(ax, ay), f| {
            (ax + f.x as i32, ay + f.y as i32)
        })
    }
}

// ── F$34 Flash Reflash ─────────────────────────────────────────────

/// F$34 command codes (§4.10.4 of the public Synaptics RMI4 docs).
pub const F34_CMD_WRITE_BLOCK: u8 = 0x02;
pub const F34_CMD_ERASE_ALL: u8 = 0x03;
pub const F34_CMD_READ_CONFIG_BLOCK: u8 = 0x05;
pub const F34_CMD_WRITE_CONFIG_BLOCK: u8 = 0x06;
pub const F34_CMD_ERASE_CONFIG: u8 = 0x07;
pub const F34_CMD_DISABLE_FLASH_PROG: u8 = 0x08;
pub const F34_CMD_ENABLE_FLASH_PROG: u8 = 0x0F;

/// F$34 status bit 7: the device is in bootloader
/// (flash-programming) mode (Linux `rmi_check_bootloader_mode`,
/// `drivers/input/rmi4/rmi_driver.c:790` — set only for F$34
/// entries with function version > 1).
pub const F34_STATUS_BOOTLOADER_MODE: u8 = 1 << 7;
