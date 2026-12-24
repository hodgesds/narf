// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SCMI performance protocol (issue #1051).
//!
//! Framing, base discovery, clock and power-domain codecs
//! landed; performance is the next protocol firmware-managed
//! boards expose for DVFS. Message IDs and payload shapes are
//! DEN0056 section 4.6.

/// PERFORMANCE_LEVEL_SET payload (DEN0056 4.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiPerfLevelSet {
    /// Flags; bit 0 = asynchronous.
    pub flags: u32,
    /// Performance domain ID.
    pub domain_id: u32,
    /// Performance level to set.
    pub level: u32,
}

/// Wire length of [`ScmiPerfLevelSet`] in bytes.
pub const SCMIPERFLEVELSET_LEN: usize = 12;

impl ScmiPerfLevelSet {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&self.flags.to_le_bytes());
        buf[4..8].copy_from_slice(&self.domain_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.level.to_le_bytes());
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
            level: word(8),
        })
    }

    pub const PROTOCOL_ID: u32 = 0x13;
    pub const MSG_DOMAIN_ATTRIBUTES: u32 = 0x3;
    pub const MSG_DESCRIBE_LEVELS: u32 = 0x4;
    pub const MSG_LIMITS_SET: u32 = 0x5;
    pub const MSG_LIMITS_GET: u32 = 0x6;
    pub const MSG_LEVEL_SET: u32 = 0x7;
    pub const MSG_LEVEL_GET: u32 = 0x8;
    pub const FLAG_ASYNC: u32 = 1 << 0;

    /// Validate a level against the domain's described range
    /// before sending: firmware would refuse anyway, but a
    /// local refusal names the bug at the caller.
    pub fn level_in_range(level: u32, min_level: u32, max_level: u32) -> bool {
        level >= min_level && level <= max_level
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = ScmiPerfLevelSet {
            flags: 0,
            domain_id: 0,
            level: 800,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), SCMIPERFLEVELSET_LEN);
        assert_eq!(ScmiPerfLevelSet::decode(&buf), Some(v));
        assert_eq!(ScmiPerfLevelSet::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn level_validation() {
        assert!(ScmiPerfLevelSet::level_in_range(800, 200, 1600));
        assert!(!ScmiPerfLevelSet::level_in_range(100, 200, 1600));
        assert!(!ScmiPerfLevelSet::level_in_range(2000, 200, 1600));
        assert_eq!(ScmiPerfLevelSet::PROTOCOL_ID, 0x13);
    }
}

/// PERFORMANCE_DOMAIN_ATTRIBUTES reply fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiPerfDomainAttributes {
    /// Rate limiting / fast-channel support flags.
    pub attributes: u32,
    /// Sustained performance level.
    pub sustained_level: u32,
    /// Sustained frequency, kHz.
    pub sustained_freq_khz: u32,
    /// Name length in bytes as reported.
    pub name_len: u32,
}

impl ScmiPerfDomainAttributes {
    pub fn fast_channel_supported(&self) -> bool {
        self.attributes & (1 << 28) != 0
    }
    pub fn rate_limit_supported(&self) -> bool {
        self.attributes & (1 << 27) != 0
    }
}

#[cfg(test)]
mod attr_tests {
    use super::*;

    #[test]
    fn attribute_flags() {
        let a = ScmiPerfDomainAttributes {
            attributes: 1 << 28,
            sustained_level: 800,
            sustained_freq_khz: 1_800_000,
            name_len: 8,
        };
        assert!(a.fast_channel_supported());
        assert!(!a.rate_limit_supported());
    }
}
