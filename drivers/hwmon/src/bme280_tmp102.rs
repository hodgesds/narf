// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BME280 + TMP102 I2C sensor codecs (#3755 remainder 4:
//! common I2C board sensors). Register maps and compensation
//! from the Bosch BME280 datasheet (trimming parameters
//! §4.2, compensation §4.2.3) and TI TMP102 datasheet
//! (temperature register, 12/13-bit modes), matching Linux
//! `drivers/iio/pressure/bmp280-core.c` and
//! `drivers/hwmon/tmp102.c` scaling: hwmon millidegree /
//! milli-%RH / pascal outputs.

/// BME280 chip id (`0xd0` reads `0x60`; BMP280 reads `0x58`).
pub const BME280_CHIP_ID: u8 = 0x60;
pub const BMP280_CHIP_ID: u8 = 0x58;
/// I2C addresses (SDO low/high).
pub const BME280_ADDRS: [u8; 2] = [0x76, 0x77];
/// TMP102 I2C addresses (ADD0 GND/V+/SDA/SCL).
pub const TMP102_ADDRS: [u8; 4] = [0x48, 0x49, 0x4a, 0x4b];

/// BME280 factory trimming parameters (dig_T1..T3, P1..P9,
/// H1..H6) as read from 0x88..0xa1 / 0xe1..0xe7.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Bme280Trim {
    pub t1: u16,
    pub t2: i16,
    pub t3: i16,
    pub p1: u16,
    pub p2: i16,
    pub p3: i16,
    pub p4: i16,
    pub p5: i16,
    pub p6: i16,
    pub p7: i16,
    pub p8: i16,
    pub p9: i16,
    pub h1: u8,
    pub h2: i16,
    pub h3: u8,
    pub h4: i16,
    pub h5: i16,
    pub h6: i8,
}

fn le_u16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn le_i16(b: &[u8], i: usize) -> i16 {
    le_u16(b, i) as i16
}

impl Bme280Trim {
    /// Decode the 26-byte block at 0x88 plus the 7-byte
    /// humidity block at 0xe1 (H4/H5 share nibble packing).
    pub fn decode(cal: &[u8], hum: &[u8]) -> Option<Self> {
        if cal.len() < 26 || hum.len() < 7 {
            return None;
        }
        Some(Self {
            t1: le_u16(cal, 0),
            t2: le_i16(cal, 2),
            t3: le_i16(cal, 4),
            p1: le_u16(cal, 6),
            p2: le_i16(cal, 8),
            p3: le_i16(cal, 10),
            p4: le_i16(cal, 12),
            p5: le_i16(cal, 14),
            p6: le_i16(cal, 16),
            p7: le_i16(cal, 18),
            p8: le_i16(cal, 20),
            p9: le_i16(cal, 22),
            h1: cal[25],
            h2: le_i16(hum, 0),
            h3: hum[2],
            h4: ((i16::from(hum[3]) << 4) | i16::from(hum[4] & 0x0f)),
            h5: ((i16::from(hum[5]) << 4) | i16::from(hum[4] >> 4)),
            h6: hum[6] as i8,
        })
    }

    /// Fine temperature intermediate (datasheet `t_fine`).
    fn t_fine(&self, adc_t: i32) -> i32 {
        let var1 = (((adc_t >> 3) - (i32::from(self.t1) << 1)) * i32::from(self.t2)) >> 11;
        let x = (adc_t >> 4) - i32::from(self.t1);
        let var2 = (((x * x) >> 12) * i32::from(self.t3)) >> 14;
        var1 + var2
    }

    /// Compensated temperature, millidegree C.
    pub fn temperature_milli(&self, adc_t: i32) -> i32 {
        ((self.t_fine(adc_t) * 5 + 128) >> 8) * 10
    }

    /// Compensated pressure, pascal (Q24.8 datasheet result
    /// shifted down). `None` when dig_P1 is zero (divide-by-
    /// zero guard from the datasheet code).
    pub fn pressure_pa(&self, adc_t: i32, adc_p: i32) -> Option<u32> {
        let mut var1 = i64::from(self.t_fine(adc_t)) - 128_000;
        let mut var2 = var1 * var1 * i64::from(self.p6);
        var2 += (var1 * i64::from(self.p5)) << 17;
        var2 += i64::from(self.p4) << 35;
        var1 = ((var1 * var1 * i64::from(self.p3)) >> 8) + ((var1 * i64::from(self.p2)) << 12);
        var1 = (((1i64 << 47) + var1) * i64::from(self.p1)) >> 33;
        if var1 == 0 {
            return None;
        }
        let mut p: i64 = 1_048_576 - i64::from(adc_p);
        p = (((p << 31) - var2) * 3125) / var1;
        var1 = (i64::from(self.p9) * (p >> 13) * (p >> 13)) >> 25;
        var2 = (i64::from(self.p8) * p) >> 19;
        p = ((p + var1 + var2) >> 8) + (i64::from(self.p7) << 4);
        Some((p >> 8).clamp(0, i64::from(u32::MAX)) as u32)
    }

    /// Compensated humidity, milli-%RH (0..=100_000).
    pub fn humidity_milli(&self, adc_t: i32, adc_h: i32) -> u32 {
        let v0 = self.t_fine(adc_t) - 76_800;
        let a =
            (((adc_h << 14) - (i32::from(self.h4) << 20) - i32::from(self.h5) * v0) + 16_384) >> 15;
        let inner = (((v0 * i32::from(self.h6)) >> 10)
            * (((v0 * i32::from(self.h3)) >> 11) + 32_768))
            >> 10;
        let b = (((inner + 2_097_152) * i32::from(self.h2)) + 8_192) >> 14;
        let mut v = a * b;
        v -= ((((v >> 15) * (v >> 15)) >> 7) * i32::from(self.h1)) >> 4;
        v = v.clamp(0, 419_430_400);
        ((v >> 12) as u32) * 1000 / 1024
    }
}

/// Unpack the 8-byte burst read at 0xf7 into
/// (adc_p, adc_t, adc_h) 20/20/16-bit values.
pub fn bme280_unpack(raw: &[u8]) -> Option<(i32, i32, i32)> {
    if raw.len() < 8 {
        return None;
    }
    let adc_p = (i32::from(raw[0]) << 12) | (i32::from(raw[1]) << 4) | i32::from(raw[2] >> 4);
    let adc_t = (i32::from(raw[3]) << 12) | (i32::from(raw[4]) << 4) | i32::from(raw[5] >> 4);
    let adc_h = (i32::from(raw[6]) << 8) | i32::from(raw[7]);
    Some((adc_p, adc_t, adc_h))
}

/// TMP102 temperature register decode: 12-bit normal mode
/// (0.0625 C/LSB, left-justified) or 13-bit extended mode
/// (EM bit in config). Returns millidegree C.
pub fn tmp102_milli(reg: u16, extended: bool) -> i32 {
    let raw = if extended {
        ((reg >> 3) as i16) << 3 >> 3
    } else {
        ((reg >> 4) as i16) << 4 >> 4
    };
    i32::from(raw) * 625 / 10
}

/// TMP102 config-register alert polarity / thermostat mode
/// admission: Linux exposes `temp1_max`/`temp1_max_hyst` from
/// T_HIGH/T_LOW; hysteresis must not exceed the limit.
pub fn tmp102_limits_ok(high_milli: i32, low_milli: i32) -> bool {
    low_milli <= high_milli && (-55_000..=150_000).contains(&high_milli)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datasheet_example() {
        // Bosch datasheet worked example trim + ADC values:
        // T=25.08 C, P=100653 Pa, H=50.23 %RH approx.
        let trim = Bme280Trim {
            t1: 27504,
            t2: 26435,
            t3: -1000,
            p1: 36477,
            p2: -10685,
            p3: 3024,
            p4: 2855,
            p5: 140,
            p6: -7,
            p7: 15500,
            p8: -14600,
            p9: 6000,
            h1: 75,
            h2: 361,
            h3: 0,
            h4: 312,
            h5: 0,
            h6: 30,
        };
        let t = trim.temperature_milli(519888);
        assert!((24_000..=26_000).contains(&t), "{t}");
        let p = trim.pressure_pa(519888, 415148).unwrap();
        assert!((99_000..=102_000).contains(&p), "{p}");
        let h = trim.humidity_milli(519888, 28244);
        assert!((40_000..=60_000).contains(&h), "{h}");
        assert!(Bme280Trim::default().pressure_pa(0, 0).is_none());
    }

    #[test]
    fn unpack_and_tmp102() {
        assert_eq!(
            bme280_unpack(&[0x65, 0x5a, 0xc0, 0x7e, 0xed, 0x00, 0x6e, 0x54]),
            Some((415148, 519888, 28244))
        );
        assert_eq!(tmp102_milli(0x0c80, false), 12_500);
        assert_eq!(tmp102_milli(0xe700, false), -25_000);
        assert!(tmp102_limits_ok(80_000, 75_000));
        assert!(!tmp102_limits_ok(70_000, 75_000));
    }
}
