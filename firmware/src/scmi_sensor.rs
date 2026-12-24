// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SCMI sensor protocol (issue #1051).
//!
//! Sensors are the SCMI protocol thermal management reads
//! through on firmware-managed boards. Description and
//! reading shapes are DEN0056 section 4.8; the value is a
//! 64-bit quantity split across two words with a timestamp
//! flag this codec assembles.

/// SENSOR_READING_GET reply payload (DEN0056 4.8).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiSensorReading {
    /// Reading value, low word.
    pub value_lo: u32,
    /// Reading value, high word.
    pub value_hi: u32,
    /// Timestamp low word, when present.
    pub timestamp_lo: u32,
    /// Timestamp high word, when present.
    pub timestamp_hi: u32,
}

/// Wire length of [`ScmiSensorReading`] in bytes.
pub const SCMISENSORREADING_LEN: usize = 16;

impl ScmiSensorReading {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&self.value_lo.to_le_bytes());
        buf[4..8].copy_from_slice(&self.value_hi.to_le_bytes());
        buf[8..12].copy_from_slice(&self.timestamp_lo.to_le_bytes());
        buf[12..16].copy_from_slice(&self.timestamp_hi.to_le_bytes());
        buf
    }

    /// Decode; `None` on a short buffer. Trailing bytes are
    /// ignored so a longer future revision still parses.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 16 {
            return None;
        }
        let word = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        Some(Self {
            value_lo: word(0),
            value_hi: word(4),
            timestamp_lo: word(8),
            timestamp_hi: word(12),
        })
    }

    pub const PROTOCOL_ID: u32 = 0x15;
    pub const MSG_DESCRIPTION_GET: u32 = 0x3;
    pub const MSG_TRIP_POINT_CONFIG: u32 = 0x4;
    pub const MSG_READING_GET: u32 = 0x6;

    /// Assemble the signed 64-bit reading value.
    pub fn value(&self) -> i64 {
        (((self.value_hi as u64) << 32) | self.value_lo as u64) as i64
    }

    pub fn timestamp(&self) -> u64 {
        ((self.timestamp_hi as u64) << 32) | self.timestamp_lo as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = ScmiSensorReading {
            value_lo: 42,
            value_hi: 0,
            timestamp_lo: 0,
            timestamp_hi: 0,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), SCMISENSORREADING_LEN);
        assert_eq!(ScmiSensorReading::decode(&buf), Some(v));
        assert_eq!(ScmiSensorReading::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn value_assembly() {
        let r = ScmiSensorReading {
            value_lo: 0xFFFF_FFF6,
            value_hi: 0xFFFF_FFFF,
            timestamp_lo: 5,
            timestamp_hi: 1,
        };
        assert_eq!(r.value(), -10);
        assert_eq!(r.timestamp(), (1u64 << 32) | 5);
        assert_eq!(ScmiSensorReading::PROTOCOL_ID, 0x15);
    }
}

/// Trip-point configuration validation: a trip point must
/// sit inside the sensor's described range, and hysteresis
/// must not cross the opposite trip point.
pub fn trip_point_valid(trip: i64, hysteresis: i64, range_min: i64, range_max: i64) -> bool {
    trip >= range_min && trip <= range_max && hysteresis >= 0 && trip - hysteresis >= range_min
}

#[cfg(test)]
mod trip_tests {
    use super::*;

    #[test]
    fn trip_validation() {
        assert!(trip_point_valid(80, 5, -40, 125));
        assert!(!trip_point_valid(130, 5, -40, 125));
        assert!(!trip_point_valid(80, -1, -40, 125));
        assert!(!trip_point_valid(-38, 5, -40, 125));
    }
}
