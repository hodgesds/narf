// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2020-2022 Sony Interactive Entertainment
// Linux sources for this file:
// - drivers/hid/hid-playstation.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/hid/hid-playstation.c
// Modified 2026-12-24: rewritten in Rust for NARF; reports are decoded into
// one structure for both controllers and encoded from a list of changes.
// Linux kernel credits: see LICENSES.md.

//! What is in the reports of a DualShock 4 and a DualSense: where each value
//! sits, the checksum Bluetooth adds, the calibration of the motion sensors
//! and the battery's code. Nothing here touches a device.

use alloc::vec;
use alloc::vec::Vec;

use narf_lib::crc32::crc32_le;

/// What a Bluetooth report's checksum starts with
/// (`PS_{INPUT,OUTPUT,FEATURE}_CRC32_SEED`): the byte HIDP puts before it.
pub(super) const INPUT_SEED: u8 = 0xa1;
pub(super) const OUTPUT_SEED: u8 = 0xa2;
pub(super) const FEATURE_SEED: u8 = 0xa3;

/// The checksum of `data`, for its last four bytes.
pub(super) fn checksum(seed: u8, data: &[u8]) -> u32 {
    !crc32_le(crc32_le(!0, &[seed]), data)
}

/// `ps_check_crc32` over a whole report.
pub(super) fn is_intact(seed: u8, report: &[u8]) -> bool {
    report
        .split_last_chunk::<4>()
        .is_some_and(|(data, crc)| checksum(seed, data) == u32::from_le_bytes(*crc))
}

fn seal(report: &mut [u8]) {
    if let Some((data, crc)) = report.split_last_chunk_mut::<4>() {
        *crc = checksum(OUTPUT_SEED, data).to_le_bytes();
    }
}

fn le16(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn signed(data: &[u8], at: usize) -> i32 {
    i32::from(le16(data, at) as i16)
}

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

// ── Motion sensors ────────────────────────────────────────────────────

/// Units per g: `DS_ACC_RES_PER_G`, `DS4_ACC_RES_PER_G`.
pub(super) const ACCEL_PER_G: i32 = 8192;
pub(super) const ACCEL_RANGE: i32 = 4 * ACCEL_PER_G;
/// Units per degree a second: `DS_GYRO_RES_PER_DEG_S`.
pub(super) const GYRO_PER_DEG_S: i32 = 1024;
pub(super) const GYRO_RANGE: i32 = 2048 * GYRO_PER_DEG_S;

/// `struct ps_calibration_data`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Scale {
    pub bias: i32,
    pub numer: i32,
    pub denom: i32,
}

impl Scale {
    /// `mult_frac(numer, raw - bias, denom)`, without its overflow.
    pub(super) fn apply(self, raw: i32) -> i32 {
        let raw = i64::from(raw) - i64::from(self.bias);
        let (numer, denom) = (i64::from(self.numer), i64::from(self.denom));
        let value = numer / denom * raw + numer % denom * raw / denom;
        value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    }

    /// "Needed to prevent crashes during report handling of virtual, clone or
    /// broken devices not implementing calibration data properly."
    fn or_uncalibrated(self, range: i32) -> Self {
        if self.denom != 0 {
            return self;
        }
        Self {
            bias: 0,
            numer: range,
            denom: i32::from(i16::MAX),
        }
    }
}

/// Of the three axes each.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Calibration {
    pub gyro: [Scale; 3],
    pub accel: [Scale; 3],
}

/// Which order a calibration report has the ends of the gyroscope's axes in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum GyroOrder {
    /// Each axis's two ends together.
    ByAxis,
    /// The three upper ends, then the three lower ones: a DualShock 4 over
    /// Bluetooth.
    BySign,
}

impl Calibration {
    /// Of a device that has not said.
    pub(super) const NONE: Self = {
        const fn raw(numer: i32) -> Scale {
            Scale {
                bias: 0,
                numer,
                denom: i16::MAX as i32,
            }
        }
        Self {
            gyro: [raw(GYRO_RANGE); 3],
            accel: [raw(ACCEL_RANGE); 3],
        }
    };

    /// `dualsense_get_calibration_data` and `dualshock4_get_calibration_data`
    /// from the report on; it is at least 35 bytes long.
    pub(super) fn parse(report: &[u8], order: GyroOrder) -> Self {
        let speed_2x = signed(report, 19) + signed(report, 21);
        let gyro = [0usize, 1, 2].map(|axis| {
            let bias = signed(report, 1 + 2 * axis);
            let (plus, minus) = match order {
                GyroOrder::ByAxis => (7 + 4 * axis, 9 + 4 * axis),
                GyroOrder::BySign => (7 + 2 * axis, 13 + 2 * axis),
            };
            let reach = |at| (signed(report, at) - bias).abs();
            Scale {
                bias: 0,
                numer: speed_2x * GYRO_PER_DEG_S,
                denom: reach(plus) + reach(minus),
            }
            .or_uncalibrated(GYRO_RANGE)
        });
        let accel = [0usize, 1, 2].map(|axis| {
            let plus = signed(report, 23 + 4 * axis);
            let range_2g = plus - signed(report, 25 + 4 * axis);
            Scale {
                bias: plus - range_2g / 2,
                numer: 2 * ACCEL_PER_G,
                denom: range_2g,
            }
            .or_uncalibrated(ACCEL_RANGE)
        });
        Self { gyro, accel }
    }
}

/// The sensors' clock, which counts thirds of a microsecond on a DualSense
/// and 16/3 of one on a DualShock 4, as microseconds.
#[derive(Copy, Clone, Debug, Default)]
pub(super) struct SensorClock {
    last: Option<u32>,
    micros: u32,
}

impl SensorClock {
    /// `ticks` of `thirds` thirds of a microsecond, of which `bits` count.
    pub(super) fn advance(&mut self, ticks: u32, thirds: u32, bits: u32) -> u32 {
        // The first report counts from zero.
        let since = ticks.wrapping_sub(self.last.unwrap_or(0)) & (u32::MAX >> (32 - bits));
        self.last = Some(ticks);
        // DIV_ROUND_CLOSEST
        let micros = (since.wrapping_mul(thirds)).wrapping_add(1) / 3;
        self.micros = self.micros.wrapping_add(micros);
        self.micros
    }
}

// ── Battery ───────────────────────────────────────────────────────────

/// `POWER_SUPPLY_STATUS_*`, of those that these controllers report.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Charge {
    Unknown,
    Charging,
    Discharging,
    NotCharging,
    Full,
}

impl Charge {
    /// `POWER_SUPPLY_STATUS_TEXT`.
    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Charging => "Charging",
            Self::Discharging => "Discharging",
            Self::NotCharging => "Not charging",
            Self::Full => "Full",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Battery {
    pub percent: u8,
    pub charge: Charge,
}

impl Battery {
    /// "Initial value until parse_report."
    pub(super) const UNREAD: Self = Self::new(100, Charge::Unknown);

    const fn new(percent: u8, charge: Charge) -> Self {
        Self { percent, charge }
    }

    fn of_dualsense(status: u8) -> Self {
        // "Each unit of battery data corresponds to 10%: 0 = 0-9%,
        // 1 = 10-19%, .. and 10 = 100%"
        let percent = ((status & 0x0f) * 10 + 5).min(100);
        match status >> 4 {
            0x0 => Self::new(percent, Charge::Discharging),
            0x1 => Self::new(percent, Charge::Charging),
            0x2 => Self::new(100, Charge::Full),
            // The voltage or temperature is out of range, or the
            // temperature is wrong.
            0xa | 0xb => Self::new(0, Charge::NotCharging),
            _ => Self::new(0, Charge::Unknown),
        }
    }

    fn of_dualshock4(status: u8) -> Self {
        let level = status & 0x0f;
        let cable = status & 0x10 != 0;
        let charge = if cable {
            Charge::Charging
        } else {
            Charge::Discharging
        };
        match level {
            // "Take the mid-point for each battery capacity value."
            0..=9 => Self::new(level * 10 + 5, charge),
            10 => Self::new(100, charge),
            11 if cable => Self::new(100, Charge::Full),
            _ if cable => Self::new(0, Charge::Unknown),
            _ => Self::new(100, charge),
        }
    }
}

// ── Input ─────────────────────────────────────────────────────────────

/// One place for a finger on the touch pad, and where the finger there is.
pub(super) type Touch = Option<(i32, i32)>;

/// Everything an input report says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Input {
    /// X, Y, RX, RY, Z and RZ.
    pub axes: [u8; 6],
    pub buttons: [u8; 3],
    pub gyro: [i32; 3],
    pub accel: [i32; 3],
    /// The sensors' clock, in the device's unit.
    pub clock: u32,
    /// The touch pad, once or, in a DualShock 4's report, as often as it was
    /// read since the last report.
    pub touches: Vec<[Touch; 2]>,
    pub battery: Battery,
}

/// Bits of the first button byte, above the hat switch.
pub(super) mod buttons0 {
    pub const HAT: u8 = 0x0f;
    pub const SQUARE: u8 = 1 << 4;
    pub const CROSS: u8 = 1 << 5;
    pub const CIRCLE: u8 = 1 << 6;
    pub const TRIANGLE: u8 = 1 << 7;
}

/// Bits of the third button byte.
pub(super) mod buttons2 {
    pub const PS_HOME: u8 = 1 << 0;
    pub const TOUCHPAD: u8 = 1 << 1;
    pub const MIC_MUTE: u8 = 1 << 2;
}

/// `struct dualsense_touch_point` and `struct dualshock4_touch_point`.
fn touch(point: &[u8]) -> Touch {
    // "Contact IDs, with highest bit set are 'inactive' and any associated
    // data is then invalid."
    if point[0] & 0x80 != 0 {
        return None;
    }
    let x = i32::from(point[2] & 0x0f) << 8 | i32::from(point[1]);
    let y = i32::from(point[3]) << 4 | i32::from(point[2] >> 4);
    Some((x, y))
}

fn three(data: &[u8], at: usize) -> [i32; 3] {
    [0, 2, 4].map(|axis| signed(data, at + axis))
}

/// The full input report over USB, and its length.
pub(super) const INPUT_USB: u8 = 0x01;
pub(super) const INPUT_USB_SIZE: usize = 64;
const INPUT_BT_SIZE: usize = 78;
const DUALSENSE_INPUT_BT: u8 = 0x31;
const DUALSHOCK4_INPUT_BT: u8 = 0x11;

/// The part of a full input report that both transports have, which starts
/// after `header` bytes over Bluetooth. Over Bluetooth report 1 is a short
/// one that says less, and the full one ends with a checksum.
fn common(data: &[u8], bluetooth: Option<(u8, usize)>) -> Option<&[u8]> {
    match bluetooth {
        None => (data.len() == INPUT_USB_SIZE && data[0] == INPUT_USB).then(|| &data[1..]),
        Some((id, header)) => {
            (data.len() == INPUT_BT_SIZE && data[0] == id && is_intact(INPUT_SEED, data))
                .then(|| &data[header..])
        }
    }
}

impl Input {
    /// `dualsense_parse_report`: `struct dualsense_input_report`.
    pub(super) fn of_dualsense(data: &[u8], bluetooth: bool) -> Option<Self> {
        let r = common(data, bluetooth.then_some((DUALSENSE_INPUT_BT, 2)))?;
        Some(Self {
            axes: [r[0], r[1], r[2], r[3], r[4], r[5]],
            buttons: [r[7], r[8], r[9]],
            gyro: three(r, 15),
            accel: three(r, 21),
            clock: le32(r, 27),
            touches: vec![[touch(&r[32..36]), touch(&r[36..40])]],
            battery: Battery::of_dualsense(r[52]),
        })
    }

    /// `dualshock4_parse_report`: `struct dualshock4_input_report_common` and
    /// the touch reports after it.
    pub(super) fn of_dualshock4(data: &[u8], bluetooth: bool) -> Option<Self> {
        let r = common(data, bluetooth.then_some((DUALSHOCK4_INPUT_BT, 3)))?;
        let count = usize::from(r[32]);
        if count > if bluetooth { 4 } else { 3 } {
            return None;
        }
        // Each starts with the time it is from.
        let touches = r[33..].chunks_exact(9).take(count);
        Some(Self {
            axes: [r[0], r[1], r[2], r[3], r[7], r[8]],
            buttons: [r[4], r[5], r[6]],
            gyro: three(r, 12),
            accel: three(r, 18),
            clock: u32::from(le16(r, 9)),
            touches: touches
                .map(|t| [touch(&t[1..5]), touch(&t[5..9])])
                .collect(),
            battery: Battery::of_dualshock4(r[29]),
        })
    }
}

/// Whether a controller is behind the USB dongle for a DualShock 4 that sent
/// `data` (`DS4_STATUS1_DONGLE_STATE`); `None` if the report does not say.
pub(super) fn dongle_connected(data: &[u8]) -> Option<bool> {
    (data.len() == INPUT_USB_SIZE && data[0] == INPUT_USB).then(|| data[1 + 30] & 0x04 == 0)
}

// ── Output ────────────────────────────────────────────────────────────

/// What an output report changes. A device leaves alone what the report does
/// not flag.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Changes {
    /// The left, heavy motor and the right, light one.
    pub rumble: Option<(u8, u8)>,
    /// The lightbar, as red, green and blue.
    pub colour: Option<[u8; 3]>,
    /// DualSense: the five white LEDs, one bit each.
    pub players: Option<u8>,
    /// DualSense: the microphone, and the LED in its button.
    pub mute: Option<bool>,
    /// DualSense: take the lightbar over from the firmware.
    pub light_out: bool,
    /// DualShock 4: how long the lightbar is on and off, in centiseconds.
    pub blink: Option<(u8, u8)>,
    /// DualShock 4 over Bluetooth: milliseconds between input reports.
    pub interval: Option<u8>,
}

const OUTPUT_BT_SIZE: usize = 78;
const DUALSENSE_OUTPUT_USB: u8 = 0x02;
const DUALSENSE_OUTPUT_USB_SIZE: usize = 63;
const DUALSENSE_OUTPUT_BT: u8 = 0x31;
/// `DS_OUTPUT_TAG`: "Tag must be set. Exact meaning is unclear."
const DUALSENSE_OUTPUT_TAG: u8 = 0x10;
const DUALSHOCK4_OUTPUT_USB: u8 = 0x05;
const DUALSHOCK4_OUTPUT_USB_SIZE: usize = 32;
const DUALSHOCK4_OUTPUT_BT: u8 = 0x11;

/// `DS4_OUTPUT_HWCTL_*`: there is a checksum, there is HID data, and the
/// bits for the interval between input reports.
const HWCTL_CRC32: u8 = 0x40;
const HWCTL_HID: u8 = 0x80;
const HWCTL_POLL: u8 = 0x3f;

impl Changes {
    /// `dualsense_output_worker` and `dualsense_init_output_report`.
    /// `sequence` counts Bluetooth reports, modulo 16; `new_vibration` is
    /// `use_vibration_v2`.
    pub(super) fn for_dualsense(
        &self,
        bluetooth: bool,
        sequence: u8,
        new_vibration: bool,
    ) -> Vec<u8> {
        let (mut report, start) = if bluetooth {
            let mut report = vec![0; OUTPUT_BT_SIZE];
            report[0] = DUALSENSE_OUTPUT_BT;
            report[1] = sequence << 4;
            report[2] = DUALSENSE_OUTPUT_TAG;
            (report, 3)
        } else {
            let mut report = vec![0; DUALSENSE_OUTPUT_USB_SIZE];
            report[0] = DUALSENSE_OUTPUT_USB;
            (report, 1)
        };
        // struct dualsense_output_report_common
        let common = &mut report[start..];
        if let Some((left, right)) = self.rumble {
            // HAPTICS_SELECT, and which way of vibrating.
            common[0] |= 1 << 1;
            if new_vibration {
                common[38] |= 1 << 2;
            } else {
                common[0] |= 1 << 0;
            }
            common[2] = right;
            common[3] = left;
        }
        if let Some(colour) = self.colour {
            // LIGHTBAR_CONTROL_ENABLE
            common[1] |= 1 << 2;
            common[44..47].copy_from_slice(&colour);
        }
        if let Some(players) = self.players {
            // PLAYER_INDICATOR_CONTROL_ENABLE
            common[1] |= 1 << 4;
            common[43] = players;
        }
        if let Some(mute) = self.mute {
            // MIC_MUTE_LED_CONTROL_ENABLE and POWER_SAVE_CONTROL_ENABLE
            common[1] |= 1 << 0 | 1 << 1;
            common[8] = u8::from(mute);
            common[9] = u8::from(mute) << 4;
        }
        if self.light_out {
            // LIGHTBAR_SETUP_CONTROL_ENABLE, and to fade the light out.
            common[38] |= 1 << 1;
            common[41] = 1 << 1;
        }
        if bluetooth {
            seal(&mut report);
        }
        report
    }

    /// `dualshock4_output_worker`.
    pub(super) fn for_dualshock4(&self, bluetooth: bool) -> Vec<u8> {
        let (mut report, start) = if bluetooth {
            let mut report = vec![0; OUTPUT_BT_SIZE];
            report[0] = DUALSHOCK4_OUTPUT_BT;
            report[1] = HWCTL_HID | HWCTL_CRC32 | self.interval.unwrap_or(0) & HWCTL_POLL;
            (report, 3)
        } else {
            let mut report = vec![0; DUALSHOCK4_OUTPUT_USB_SIZE];
            report[0] = DUALSHOCK4_OUTPUT_USB;
            (report, 1)
        };
        // struct dualshock4_output_report_common
        let common = &mut report[start..];
        if let Some((left, right)) = self.rumble {
            common[0] |= 0x01;
            common[3] = right;
            common[4] = left;
        }
        if let Some(colour) = self.colour {
            common[0] |= 0x02;
            common[5..8].copy_from_slice(&colour);
        }
        if let Some((on, off)) = self.blink {
            common[0] |= 0x04;
            common[8] = on;
            common[9] = off;
        }
        if bluetooth {
            seal(&mut report);
        }
        report
    }
}
