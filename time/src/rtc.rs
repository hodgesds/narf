// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Real-Time Clock backstops — clean-room.
//!
//! Four register-layout codecs covering the RTC variants every
//! consumer device exposes:
//!
//! - [`cmos`] — MC146818-compatible CMOS RTC on x86 (I/O ports
//!   0x70/0x71).
//! - [`pl031`] — ARM PrimeCell PL031 RTC (memory-mapped, 24 KiB
//!   register window).
//! - [`pmic`] — Qualcomm PMIC peripheral type 0x6000 RTC (SPMI-
//!   addressed, 32-bit second counter).
//! - [`ds1307`] — Maxim DS1307/DS1337/DS3231 I2C RTC family
//!   (the Pi-HAT parts; codec only, bind is #4115 remainder).
//!
//! The formats look completely different on the wire but
//! produce the same logical "year / month / day / hour / minute /
//! second" tuple, exposed as [`RtcDateTime`]. Higher-level code
//! converts to [`crate::Instant`] / Unix epoch.

extern crate alloc;

/// Decoded date/time. Year is the full 4-digit form (2026, not 26).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl RtcDateTime {
    /// Convert to seconds since the Unix epoch (1970-01-01 00:00:00 UTC).
    /// The conversion uses a Howard Hinnant-style algorithm which is
    /// accurate for any year ≥ 1.
    pub fn to_unix_seconds(self) -> i64 {
        let y = self.year as i64;
        let m = self.month as i64;
        let d = self.day as i64;
        let yp = if m <= 2 { y - 1 } else { y };
        let era = yp.div_euclid(400);
        let yoe = yp - era * 400;
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        days * 86400 + self.hour as i64 * 3600 + self.minute as i64 * 60 + self.second as i64
    }
}

// ── MC146818 CMOS RTC (x86) ──────────────────────────────────────

/// MC146818-compatible CMOS RTC.
///
/// ## Reference (public only)
///
/// - **Motorola MC146818 Real-Time Clock Plus RAM** datasheet
///   (1980s — Motorola; the IC the IBM PC AT and every clone since
///   uses for its CMOS RTC). The full datasheet is widely
///   mirrored, e.g.:
///   <https://www.nxp.com/docs/en/data-sheet/MC146818.pdf>
/// - **OSDev wiki "RTC"** entry — re-derives the same register
///   table from the Motorola datasheet:
///   <https://wiki.osdev.org/RTC>
pub mod cmos {
    use super::RtcDateTime;

    /// I/O port addresses (x86 only).
    pub const ADDR_PORT: u16 = 0x70;
    pub const DATA_PORT: u16 = 0x71;

    /// Register indices accessed via address-port writes.
    pub const REG_SECONDS: u8 = 0x00;
    pub const REG_MINUTES: u8 = 0x02;
    pub const REG_HOURS: u8 = 0x04;
    pub const REG_DAY_OF_WEEK: u8 = 0x06;
    pub const REG_DAY_OF_MONTH: u8 = 0x07;
    pub const REG_MONTH: u8 = 0x08;
    pub const REG_YEAR: u8 = 0x09;
    pub const REG_STATUS_A: u8 = 0x0A;
    pub const REG_STATUS_B: u8 = 0x0B;
    /// Century byte — added by ACPI's Fixed ACPI Description Table
    /// `Century` field (offset varies; common is 0x32). When zero
    /// in the FADT, the byte isn't valid and the kernel should
    /// assume the year is post-2000.
    pub const REG_CENTURY: u8 = 0x32;

    /// Status A bit 7 — Update In Progress (UIP). Reads must be
    /// retried until this clears for a coherent snapshot.
    pub const STATUS_A_UIP: u8 = 1 << 7;
    /// Status B bit 1 — 24-hour mode. When clear, hours encode
    /// AM/PM in bit 7.
    pub const STATUS_B_24H: u8 = 1 << 1;
    /// Status B bit 2 — Binary mode. When clear, all numeric
    /// registers are BCD.
    pub const STATUS_B_BIN: u8 = 1 << 2;

    /// Decode one BCD byte. `bcd_to_bin(0x42) == 42`.
    pub fn bcd_to_bin(b: u8) -> u8 {
        ((b >> 4) * 10) + (b & 0x0F)
    }

    pub fn bin_to_bcd(b: u8) -> u8 {
        ((b / 10) << 4) | (b % 10)
    }

    /// A coherent snapshot of the CMOS date/time registers, read
    /// while UIP was clear. Bundles the raw register bytes so they
    /// travel together through [`decode_snapshot`].
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct CmosSnapshot {
        /// REG_SECONDS (0x00).
        pub sec: u8,
        /// REG_MINUTES (0x02).
        pub min: u8,
        /// REG_HOURS (0x04).
        pub hour: u8,
        /// REG_DAY_OF_MONTH (0x07).
        pub day: u8,
        /// REG_MONTH (0x08).
        pub month: u8,
        /// REG_YEAR (0x09) — two-digit year within the century.
        pub year: u8,
        /// Optional Century byte (REG 0x32); 0 if the FADT reports
        /// no Century byte.
        pub century: u8,
        /// REG_STATUS_B (0x0B) — selects BCD/binary and 12h/24h.
        pub status_b: u8,
    }

    /// Decode a coherent snapshot of the seven date/time registers
    /// taken with UIP clear. The `status_b` field of `snap` is the
    /// value of REG_STATUS_B when the snapshot was taken — it
    /// determines BCD vs binary and 12h vs 24h interpretation.
    ///
    /// `snap.century` is the value of the optional Century byte
    /// (REG 0x32); 0 if the FADT says no Century byte. Without a
    /// century, we assume 2000 + `year` (kernels currently can't run
    /// before 2000 without other failures).
    pub fn decode_snapshot(snap: CmosSnapshot) -> RtcDateTime {
        let CmosSnapshot {
            sec,
            min,
            hour,
            day,
            month,
            year,
            century,
            status_b,
        } = snap;
        let bcd = status_b & STATUS_B_BIN == 0;
        let h24 = status_b & STATUS_B_24H != 0;

        let conv = |v: u8| if bcd { bcd_to_bin(v) } else { v };
        let mut hour = if h24 {
            conv(hour & 0x7F)
        } else {
            // 12h with PM bit (bit 7) set on the *raw* register, before
            // BCD conversion.
            let pm = hour & 0x80 != 0;
            let h = conv(hour & 0x7F) % 12;
            if pm {
                h + 12
            } else {
                h
            }
        };
        if hour >= 24 {
            hour = 0; // defensive — broken RTCs occasionally stamp 24
        }

        let year_full = if century != 0 {
            (conv(century) as u16) * 100 + (conv(year) as u16)
        } else {
            2000 + (conv(year) as u16)
        };

        RtcDateTime {
            year: year_full,
            month: conv(month),
            day: conv(day),
            hour,
            minute: conv(min),
            second: conv(sec),
        }
    }
}

// ── ARM PL031 RTC (memory-mapped) ────────────────────────────────

/// ARM PrimeCell PL031 Real Time Clock.
///
/// ## Reference (public only)
///
/// - **ARM PrimeCell Real Time Clock (PL031), Technical Reference
///   Manual, Revision r1p3**, ARM. Public.
///   <https://developer.arm.com/documentation/ddi0224/c/>
///
/// PL031 is dead simple: a free-running 32-bit second counter
/// (`RTCDR`), a load register (`RTCLR`), a match/alarm register
/// (`RTCMR`), interrupt status / mask / clear, and a control
/// register that gates the counter.
pub mod pl031 {
    use super::RtcDateTime;

    pub mod regs {
        /// Data Register (read-only) — current 32-bit second count.
        pub const RTCDR: usize = 0x000;
        /// Match Register — alarm fires when RTCDR == RTCMR.
        pub const RTCMR: usize = 0x004;
        /// Load Register — write to set RTCDR.
        pub const RTCLR: usize = 0x008;
        /// Control Register — bit 0 = Start (gate the counter).
        pub const RTCCR: usize = 0x00C;
        /// Interrupt Mask Set/Clear — bit 0 = match-interrupt mask.
        pub const RTCIMSC: usize = 0x010;
        /// Raw Interrupt Status — bit 0 = match.
        pub const RTCRIS: usize = 0x014;
        /// Masked Interrupt Status.
        pub const RTCMIS: usize = 0x018;
        /// Interrupt Clear (write 1 to clear).
        pub const RTCICR: usize = 0x01C;
    }

    pub const RTCCR_START: u32 = 1 << 0;
    pub const RTCIMSC_ALARM: u32 = 1 << 0;
    pub const RTCRIS_ALARM: u32 = 1 << 0;

    /// Convert PL031's 32-bit Unix-epoch-seconds counter to a
    /// [`RtcDateTime`]. Inverse of [`RtcDateTime::to_unix_seconds`]
    /// for non-negative inputs.
    pub fn unix_seconds_to_datetime(s: u32) -> RtcDateTime {
        let total = s as i64;
        let secs_per_day = 86_400i64;
        let mut days = total / secs_per_day;
        let mut tod = total - days * secs_per_day;
        if tod < 0 {
            tod += secs_per_day;
            days -= 1;
        }
        let hour = (tod / 3600) as u8;
        let minute = ((tod % 3600) / 60) as u8;
        let second = (tod % 60) as u8;
        // Howard Hinnant inverse: days since 1970-01-01 → (y, m, d).
        let z = days + 719_468;
        let era = if z >= 0 {
            z / 146_097
        } else {
            (z - 146_096) / 146_097
        };
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let year = (y + if m <= 2 { 1 } else { 0 }) as u16;
        RtcDateTime {
            year,
            month: m,
            day: d,
            hour,
            minute,
            second,
        }
    }
}

// ── Qualcomm PMIC RTC (peripheral type 0x6000) ──────────────────

/// Qualcomm PMIC RTC peripheral.
///
/// ## Reference (public only)
///
/// - Public Qualcomm devicetree binding documentation describing
///   the hardware-visible register layout:
///   <https://docs.kernel.org/devicetree/bindings/rtc/qcom,pm8xxx-rtc.yaml>
///
/// Register layout (within the PMIC peripheral block, all SPMI-
/// addressed):
///
/// ```text
///   0x46  CTRL  bit 7 = enable, bit 0 = alarm enable
///   0x48  RDATA0..RDATA3  current second-count (LE u32)
///   0x4C  WDATA0..WDATA3  load-second count (LE u32)
///   0x50  ALARM_RDATA0..3 alarm second-count (LE u32)
///   0x58  ALARM_CTRL      bit 7 = alarm match enable
/// ```
///
/// The counter is 32-bit Unix-style seconds since 1970-01-01.
pub mod pmic {
    use super::pl031::unix_seconds_to_datetime;
    use super::RtcDateTime;

    pub const CTRL: usize = 0x46;
    pub const RDATA: usize = 0x48; // 4 bytes
    pub const WDATA: usize = 0x4C;
    pub const ALARM_RDATA: usize = 0x50;
    pub const ALARM_CTRL: usize = 0x58;

    pub const CTRL_ENABLE: u8 = 1 << 7;
    pub const CTRL_ALARM_ENABLE: u8 = 1 << 0;
    pub const ALARM_CTRL_MATCH: u8 = 1 << 7;

    /// Decode a 4-byte snapshot of `RDATA` (LE) into a date/time.
    pub fn decode_snapshot(rdata: [u8; 4]) -> RtcDateTime {
        let s = u32::from_le_bytes(rdata);
        unix_seconds_to_datetime(s)
    }
}

// ── Maxim DS1307-family I2C RTC ──────────────────────────────────

/// DS1307 / DS1337 / DS3231 I2C RTCs (Linux `rtc-ds1307.c`).
///
/// All three share the time register block `0x00..=0x06`
/// (seconds, minutes, hours, day-of-week, day, month, year; BCD,
/// year offset from 2000) at I2C address `0x68`. They differ in
/// the oscillator-stop indication and what follows the block:
/// DS1307 has a CH (clock-halt) bit in the seconds register and
/// battery RAM; DS1337/DS3231 have alarms + control/status at
/// `0x07..=0x0f`, and DS3231 adds an OSF (oscillator-stop flag)
/// in status, a month-register century bit, aging offset and a
/// temperature sensor. This is the codec half of #4115; the
/// I2C-client bind and multi-RTC class registration are the
/// remainder, so nothing here touches a bus.
pub mod ds1307 {
    use super::cmos::{bcd_to_bin, bin_to_bcd};
    use super::RtcDateTime;

    /// Fixed I2C address of the family.
    pub const I2C_ADDR: u8 = 0x68;

    /// Time register block base; seven registers `0x00..=0x06`.
    pub const REG_SECONDS: u8 = 0x00;
    /// DS1307 control register (OUT/SQWE/RS); DS1337/DS3231 alarm 1
    /// starts here instead.
    pub const REG_CONTROL_DS1307: u8 = 0x07;
    /// DS1337/DS3231 alarm 1 registers `0x07..=0x0a`.
    pub const REG_ALARM1: u8 = 0x07;
    /// DS1337/DS3231 alarm 2 registers `0x0b..=0x0d`.
    pub const REG_ALARM2: u8 = 0x0b;
    /// DS1337/DS3231 control register.
    pub const REG_CONTROL: u8 = 0x0e;
    /// DS1337/DS3231 status register.
    pub const REG_STATUS: u8 = 0x0f;
    /// DS3231 temperature registers `0x11..=0x12`.
    pub const REG_TEMP: u8 = 0x11;

    /// Seconds-register CH bit (DS1307 only): oscillator halted.
    pub const SEC_CH: u8 = 1 << 7;
    /// Hours-register 12-hour-mode bit (family-wide).
    pub const HOUR_12H: u8 = 1 << 6;
    /// Hours-register PM bit in 12-hour mode.
    pub const HOUR_PM: u8 = 1 << 5;
    /// Month-register century bit (DS3231 only).
    pub const MONTH_CENTURY: u8 = 1 << 7;
    /// Status-register OSF bit (DS3231): oscillator stopped, time
    /// may be invalid. Linux clears it on set-time.
    pub const STATUS_OSF: u8 = 1 << 7;
    /// Status-register alarm flags (DS1337/DS3231).
    pub const STATUS_A2F: u8 = 1 << 1;
    pub const STATUS_A1F: u8 = 1 << 0;
    /// Control-register alarm interrupt enables (DS1337/DS3231).
    pub const CONTROL_A2IE: u8 = 1 << 1;
    pub const CONTROL_A1IE: u8 = 1 << 0;
    /// Alarm-register mask bit (A1M1..A1M4 / A2M2..A2M4): a set
    /// mask bit means that field does not participate in matching.
    pub const ALARM_MASK: u8 = 1 << 7;

    /// Which family member a register block came from.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Chip {
        Ds1307,
        Ds1337,
        Ds3231,
    }

    impl Chip {
        /// Linux `i2c_device_id` name.
        pub const fn name(self) -> &'static str {
            match self {
                Self::Ds1307 => "ds1307",
                Self::Ds1337 => "ds1337",
                Self::Ds3231 => "ds3231",
            }
        }

        /// Whether the chip has alarm registers (DS1337/DS3231).
        pub const fn has_alarm(self) -> bool {
            matches!(self, Self::Ds1337 | Self::Ds3231)
        }
    }

    /// A decoded time block plus the oscillator-stop indication
    /// for the chip (CH on DS1307; OSF is in status, so DS3231
    /// callers pass it via [`oscillator_stopped`]).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Decoded {
        pub datetime: RtcDateTime,
        /// DS1307 CH bit was set: the clock is halted and the
        /// reading is whatever was last written, not now.
        pub halted: bool,
    }

    fn bcd_valid(b: u8) -> bool {
        b & 0x0f <= 9 && b >> 4 <= 9
    }

    /// Decode the seven time registers. `None` on invalid BCD or
    /// an out-of-range field (Linux `rtc_valid_tm` in
    /// `ds1307_read_time`): a floating bus reading `0xff` must
    /// not become a date.
    pub fn decode(chip: Chip, regs: [u8; 7]) -> Option<Decoded> {
        let halted = chip == Chip::Ds1307 && regs[0] & SEC_CH != 0;
        let sec = regs[0] & 0x7f;
        let min = regs[1] & 0x7f;
        let (hour_raw, hour_mask) = if regs[2] & HOUR_12H != 0 {
            (regs[2], 0x1f)
        } else {
            (regs[2], 0x3f)
        };
        let day = regs[4] & 0x3f;
        let century = chip == Chip::Ds3231 && regs[5] & MONTH_CENTURY != 0;
        let month = regs[5] & 0x1f;
        let year = regs[6];
        if ![sec, min, hour_raw & hour_mask, day, month, year]
            .iter()
            .all(|&b| bcd_valid(b))
        {
            return None;
        }
        let hour = if regs[2] & HOUR_12H != 0 {
            let h = bcd_to_bin(hour_raw & hour_mask) % 12;
            if regs[2] & HOUR_PM != 0 {
                h + 12
            } else {
                h
            }
        } else {
            bcd_to_bin(hour_raw & hour_mask)
        };
        let dt = RtcDateTime {
            year: 2000 + u16::from(bcd_to_bin(year)) + if century { 100 } else { 0 },
            month: bcd_to_bin(month),
            day: bcd_to_bin(day),
            hour,
            minute: bcd_to_bin(min),
            second: bcd_to_bin(sec),
        };
        if dt.second > 59
            || dt.minute > 59
            || dt.hour > 23
            || dt.day == 0
            || dt.day > 31
            || dt.month == 0
            || dt.month > 12
        {
            return None;
        }
        Some(Decoded {
            datetime: dt,
            halted,
        })
    }

    /// Encode a date/time as the seven time registers in 24-hour
    /// BCD, CH clear, DS3231 century bit set for years >= 2100
    /// (Linux `ds1307_set_time`). Day-of-week is written as 1:
    /// Linux computes it from the date; the register is not
    /// validated on read, and the bind slice owns a real weekday
    /// computation if a consumer needs it. `None` for a year the
    /// chip cannot represent (before 2000, or >= 2100 off DS3231,
    /// >= 2200 on it) or an out-of-range field.
    pub fn encode(chip: Chip, dt: RtcDateTime) -> Option<[u8; 7]> {
        if dt.second > 59
            || dt.minute > 59
            || dt.hour > 23
            || dt.day == 0
            || dt.day > 31
            || dt.month == 0
            || dt.month > 12
            || dt.year < 2000
        {
            return None;
        }
        let (year, century) = if dt.year >= 2100 {
            if chip != Chip::Ds3231 || dt.year >= 2200 {
                return None;
            }
            (dt.year - 2100, MONTH_CENTURY)
        } else {
            (dt.year - 2000, 0)
        };
        Some([
            bin_to_bcd(dt.second),
            bin_to_bcd(dt.minute),
            bin_to_bcd(dt.hour),
            1,
            bin_to_bcd(dt.day),
            bin_to_bcd(dt.month) | century,
            bin_to_bcd(year as u8),
        ])
    }

    /// DS3231 status OSF: the oscillator stopped at some point
    /// (battery loss), so the time may be invalid.
    pub fn oscillator_stopped(status: u8) -> bool {
        status & STATUS_OSF != 0
    }

    /// DS3231 temperature in millidegrees Celsius: signed 10-bit
    /// count of 0.25 °C in `0x11` (integer part) and the top two
    /// bits of `0x12`.
    pub fn temp_mc(regs: [u8; 2]) -> i32 {
        let raw = (i32::from(regs[0] as i8) << 2) | i32::from(regs[1] >> 6);
        raw * 250
    }

    /// One decoded alarm field set (alarm 1: sec/min/hour/day;
    /// alarm 2 has no seconds register, Linux writes minute
    /// first). A field is `None` when its mask bit is set — it
    /// does not participate in matching.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Alarm {
        pub second: Option<u8>,
        pub minute: Option<u8>,
        pub hour: Option<u8>,
        /// Day-of-month (the DY/DT bit selecting day-of-week
        /// matching is reported in `day_is_weekday`).
        pub day: Option<u8>,
        pub day_is_weekday: bool,
    }

    fn alarm_field(reg: u8, mask: u8) -> Option<Option<u8>> {
        if reg & ALARM_MASK != 0 {
            return Some(None);
        }
        let b = reg & mask;
        bcd_valid(b).then(|| Some(bcd_to_bin(b)))
    }

    /// Decode alarm 1 registers `0x07..=0x0a` (DS1337/DS3231).
    /// `None` on invalid BCD in an unmasked field.
    pub fn decode_alarm1(regs: [u8; 4]) -> Option<Alarm> {
        Some(Alarm {
            second: alarm_field(regs[0], 0x7f)?,
            minute: alarm_field(regs[1], 0x7f)?,
            hour: alarm_field(regs[2], 0x3f)?,
            day: alarm_field(regs[3], 0x3f)?,
            day_is_weekday: regs[3] & (1 << 6) != 0,
        })
    }

    /// Decode alarm 2 registers `0x0b..=0x0d` (DS1337/DS3231):
    /// minute/hour/day, no seconds register, so `second` is
    /// always `None` (Linux `ds1307_read_alarm` writes minute
    /// first for alarm 2). `None` on invalid BCD in an
    /// unmasked field.
    pub fn decode_alarm2(regs: [u8; 3]) -> Option<Alarm> {
        Some(Alarm {
            second: None,
            minute: alarm_field(regs[0], 0x7f)?,
            hour: alarm_field(regs[1], 0x3f)?,
            day: alarm_field(regs[2], 0x3f)?,
            day_is_weekday: regs[2] & (1 << 6) != 0,
        })
    }
}

#[cfg(test)]
mod lanef_rtc_alarm2_tests {
    use super::ds1307::*;

    #[test]
    fn alarm2_decode_masks_and_bcd() {
        let a = decode_alarm2([0x30, 0x12, 0x15]).unwrap();
        assert_eq!(
            (a.second, a.minute, a.hour, a.day),
            (None, Some(30), Some(12), Some(15))
        );
        assert!(!a.day_is_weekday);
        let masked = decode_alarm2([0x80, 0x12, 0x40 | 0x02]).unwrap();
        assert_eq!(masked.minute, None);
        assert_eq!(masked.day, Some(2));
        assert!(masked.day_is_weekday);
        assert_eq!(decode_alarm2([0x3a, 0x12, 0x15]), None);
    }
}

/// PCF8523 I2C RTC time codec (Linux `rtc-pcf8523.c`,
/// #4115): registers 0x03..0x09 are seconds (bit 7 = OS,
/// oscillator stopped / clock integrity not guaranteed),
/// minutes, hours, day, weekday, month, year, all BCD.
/// An OS-set reading refuses
/// rather than returning a time the chip itself distrusts.
pub mod pcf8523 {
    use super::cmos::{bcd_to_bin, bin_to_bcd};
    use super::RtcDateTime;

    /// Seconds register index; the 7-byte block starts here.
    pub const REG_SECONDS: u8 = 0x03;
    /// Oscillator-stop flag in the seconds register.
    pub const SEC_OS: u8 = 1 << 7;

    fn bcd_valid(b: u8) -> bool {
        b & 0x0f <= 9 && b >> 4 <= 9
    }

    /// Decode the 7-byte register block starting at
    /// `REG_SECONDS`. `None` on OS set, invalid BCD, or an
    /// out-of-range field (a floating bus reads 0xff).
    pub fn decode_time(regs: [u8; 7]) -> Option<RtcDateTime> {
        if regs[0] & SEC_OS != 0 {
            return None;
        }
        let fields = [
            regs[0] & 0x7f,
            regs[1] & 0x7f,
            regs[2] & 0x3f,
            regs[3] & 0x3f,
            regs[5] & 0x1f,
            regs[6],
        ];
        if !fields.iter().all(|&b| bcd_valid(b)) {
            return None;
        }
        let dt = RtcDateTime {
            year: 2000 + u16::from(bcd_to_bin(fields[5])),
            month: bcd_to_bin(fields[4]),
            day: bcd_to_bin(fields[3]),
            hour: bcd_to_bin(fields[2]),
            minute: bcd_to_bin(fields[1]),
            second: bcd_to_bin(fields[0]),
        };
        if !(1..=12).contains(&dt.month)
            || !(1..=31).contains(&dt.day)
            || dt.hour > 23
            || dt.minute > 59
            || dt.second > 59
        {
            return None;
        }
        Some(dt)
    }

    /// Encode the 7-byte block (weekday written as 0; Linux
    /// does not trust it either). `None` outside 2000..=2099
    /// or an invalid field.
    pub fn encode_time(dt: RtcDateTime) -> Option<[u8; 7]> {
        if !(2000..=2099).contains(&dt.year)
            || !(1..=12).contains(&dt.month)
            || !(1..=31).contains(&dt.day)
            || dt.hour > 23
            || dt.minute > 59
            || dt.second > 59
        {
            return None;
        }
        Some([
            bin_to_bcd(dt.second),
            bin_to_bcd(dt.minute),
            bin_to_bcd(dt.hour),
            bin_to_bcd(dt.day),
            0,
            bin_to_bcd(dt.month),
            bin_to_bcd((dt.year - 2000) as u8),
        ])
    }
}

#[cfg(test)]
mod w2l5_pcf8523_tests {
    use super::pcf8523::{decode_time, encode_time, SEC_OS};
    use super::RtcDateTime;

    #[test]
    fn pcf8523_round_trip_and_refusals() {
        let dt = RtcDateTime {
            year: 2026,
            month: 12,
            day: 17,
            hour: 22,
            minute: 30,
            second: 5,
        };
        let regs = encode_time(dt).expect("valid");
        assert_eq!(regs, [0x05, 0x30, 0x22, 0x17, 0, 0x12, 0x26]);
        assert_eq!(decode_time(regs), Some(dt));
        let mut os = regs;
        os[0] |= SEC_OS;
        assert_eq!(decode_time(os), None);
        assert_eq!(decode_time([0xff; 7]), None);
        assert!(encode_time(RtcDateTime { year: 1999, ..dt }).is_none());
    }
}

/// RV8803 I2C RTC time codec (Linux `rtc-rv8803.c`, #4115):
/// registers 0x00..0x07 are 1/100 s, seconds, minutes, hours,
/// weekday, date, month, year, all BCD (24-hour). The VLF bit
/// (FLAG register 0x0e bit 1) marks voltage-low / unreliable
/// time and refuses, like PCF8523's OS bit.
pub mod rv8803 {
    use super::cmos::{bcd_to_bin, bin_to_bcd};
    use super::RtcDateTime;

    /// I2C address (Linux `rv8803` id table).
    pub const I2C_ADDR: u8 = 0x32;
    /// FLAG register; bit 1 is VLF.
    pub const REG_FLAG: u8 = 0x0e;
    pub const FLAG_VLF: u8 = 1 << 1;

    fn bcd_valid(b: u8) -> bool {
        b & 0x0f <= 9 && b >> 4 <= 9
    }

    /// Decode the 8-byte block from register 0x00 plus FLAG.
    pub fn decode_time(regs: [u8; 8], flag: u8) -> Option<RtcDateTime> {
        if flag & FLAG_VLF != 0 {
            return None;
        }
        let fields = [
            regs[1] & 0x7f,
            regs[2] & 0x7f,
            regs[3] & 0x3f,
            regs[5] & 0x3f,
            regs[6] & 0x1f,
            regs[7],
        ];
        if !fields.iter().all(|&b| bcd_valid(b)) {
            return None;
        }
        let dt = RtcDateTime {
            year: 2000 + u16::from(bcd_to_bin(fields[5])),
            month: bcd_to_bin(fields[4]),
            day: bcd_to_bin(fields[3]),
            hour: bcd_to_bin(fields[2]),
            minute: bcd_to_bin(fields[1]),
            second: bcd_to_bin(fields[0]),
        };
        if !(1..=12).contains(&dt.month)
            || !(1..=31).contains(&dt.day)
            || dt.hour > 23
            || dt.minute > 59
            || dt.second > 59
        {
            return None;
        }
        Some(dt)
    }

    /// Encode the 8-byte block (1/100 s and weekday zeroed).
    pub fn encode_time(dt: RtcDateTime) -> Option<[u8; 8]> {
        if !(2000..=2099).contains(&dt.year)
            || !(1..=12).contains(&dt.month)
            || !(1..=31).contains(&dt.day)
            || dt.hour > 23
            || dt.minute > 59
            || dt.second > 59
        {
            return None;
        }
        Some([
            0,
            bin_to_bcd(dt.second),
            bin_to_bcd(dt.minute),
            bin_to_bcd(dt.hour),
            0,
            bin_to_bcd(dt.day),
            bin_to_bcd(dt.month),
            bin_to_bcd((dt.year - 2000) as u8),
        ])
    }
}

#[cfg(test)]
mod rv8803_tests {
    use super::rv8803::{decode_time, encode_time, FLAG_VLF};
    use super::RtcDateTime;

    #[test]
    fn rv8803_round_trip_and_refusals() {
        let dt = RtcDateTime {
            year: 2026,
            month: 12,
            day: 18,
            hour: 9,
            minute: 5,
            second: 7,
        };
        let regs = encode_time(dt).expect("valid");
        assert_eq!(decode_time(regs, 0), Some(dt));
        assert_eq!(decode_time(regs, FLAG_VLF), None);
        assert_eq!(decode_time([0xff; 8], 0), None);
    }
}
