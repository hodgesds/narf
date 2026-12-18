// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SCMI voltage domain protocol (issue #1051).
//!
//! Voltage domains are the SCMI backend the regulator
//! framework needs on firmware-managed boards. Payload shapes
//! are DEN0056 section 4.9; levels are microvolts, matching
//! the regulator core's units so the provider is a translation,
//! not a conversion.

/// VOLTAGE_LEVEL_SET payload (DEN0056 4.9).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiVoltageLevelSet {
    /// Flags; bit 0 = asynchronous.
    pub flags: u32,
    /// Voltage domain ID.
    pub domain_id: u32,
    /// Voltage level, microvolts.
    pub level_uv: u32,
}

/// Wire length of [`ScmiVoltageLevelSet`] in bytes.
pub const SCMIVOLTAGELEVELSET_LEN: usize = 12;

impl ScmiVoltageLevelSet {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&self.flags.to_le_bytes());
        buf[4..8].copy_from_slice(&self.domain_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.level_uv.to_le_bytes());
        buf
    }

    /// Decode; `None` on a short buffer. Trailing bytes are
    /// ignored so a longer future revision still parses.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 {
            return None;
        }
        let word = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        Some(Self {
            flags: word(0),
            domain_id: word(4),
            level_uv: word(8),
        })
    }

    pub const PROTOCOL_ID: u32 = 0x17;
    pub const MSG_DOMAIN_ATTRIBUTES: u32 = 0x3;
    pub const MSG_DESCRIBE_LEVELS: u32 = 0x4;
    pub const MSG_CONFIG_SET: u32 = 0x5;
    pub const MSG_LEVEL_SET: u32 = 0x6;
    pub const MSG_LEVEL_GET: u32 = 0x7;
    pub const FLAG_ASYNC: u32 = 1 << 0;

    /// Validate a requested level against the domain range
    /// before sending, in the regulator core's microvolt
    /// units.
    pub fn level_in_range(level_uv: u32, min_uv: u32, max_uv: u32) -> bool {
        level_uv >= min_uv && level_uv <= max_uv && level_uv > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = ScmiVoltageLevelSet {
            flags: 0,
            domain_id: 1,
            level_uv: 900000,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), SCMIVOLTAGELEVELSET_LEN);
        assert_eq!(ScmiVoltageLevelSet::decode(&buf), Some(v));
        assert_eq!(ScmiVoltageLevelSet::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn level_validation() {
        assert!(ScmiVoltageLevelSet::level_in_range(
            900_000, 700_000, 1_100_000
        ));
        assert!(!ScmiVoltageLevelSet::level_in_range(0, 0, 1_100_000));
        assert!(!ScmiVoltageLevelSet::level_in_range(
            1_200_000, 700_000, 1_100_000
        ));
        assert_eq!(ScmiVoltageLevelSet::PROTOCOL_ID, 0x17);
    }
}

/// VOLTAGE_DOMAIN_ATTRIBUTES reply fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiVoltageDomainAttributes {
    pub attributes: u32,
    pub name_len: u32,
}

impl ScmiVoltageDomainAttributes {
    /// Domain can be set asynchronously.
    pub fn async_supported(&self) -> bool {
        self.attributes & (1 << 28) != 0
    }
}

#[cfg(test)]
mod attr_tests {
    use super::*;

    #[test]
    fn attribute_flags() {
        let a = ScmiVoltageDomainAttributes {
            attributes: 1 << 28,
            name_len: 6,
        };
        assert!(a.async_supported());
    }
}
