// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the wire layouts modelled here:
// - drivers/firmware/arm_scmi/perf.c (GPL-2.0) Protocol and
//   domain attributes, describe-levels payloads of version 3
//   and of version 4.
// Modified for NARF. Attribution updated 2026-12-28.

//! SCMI performance protocol (issue #1051).
//!
//! Framing, base discovery, clock and power-domain codecs
//! landed; performance is the next protocol firmware-managed
//! boards expose for DVFS. Message IDs and payload shapes are
//! DEN0056 section 4.6. The client methods discover what a
//! domain is and its levels; `drivers/platform/src/scmi_perf.rs`
//! makes the performance domains of the CPUs from them.

use super::scmi::{protocol, reply_word, ScmiClient, ScmiError, ScmiTransport};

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

/// The messages that discovery uses.
pub mod perf_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const DOMAIN_ATTRIBUTES: u8 = 0x3;
    pub const DESCRIBE_LEVELS: u8 = 0x4;
}

/// The unit of [`ScmiPerfLevel::power`] (`enum scmi_power_scale`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScmiPerfPowerScale {
    /// An abstract scale.
    BogoWatts,
    MilliWatts,
    MicroWatts,
}

/// The reply to PROTOCOL_ATTRIBUTES, as far as discovery needs it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiPerfAttributes {
    pub num_domains: u32,
    pub power_scale: ScmiPerfPowerScale,
}

/// PERFORMANCE_DOMAIN_ATTRIBUTES reply fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiPerfDomainAttributes {
    /// What the domain supports.
    pub attributes: u32,
    /// The least time between two level requests, in microseconds.
    pub rate_limit_us: u32,
    /// Sustained frequency, kHz.
    pub sustained_freq_khz: u32,
    /// Sustained performance level.
    pub sustained_level: u32,
}

impl ScmiPerfDomainAttributes {
    /// Decode the words after the status. A name follows them.
    pub fn decode(words: [u32; 4]) -> Self {
        Self {
            attributes: words[0],
            rate_limit_us: words[1] & 0xf_ffff,
            sustained_freq_khz: words[2],
            sustained_level: words[3],
        }
    }

    pub fn fast_channel_supported(&self) -> bool {
        self.attributes & (1 << 27) != 0
    }

    /// Levels are requested by their index (from version 4 on): their value is
    /// abstract, and the frequency stands beside it.
    pub fn level_indexing_supported(&self) -> bool {
        self.attributes & (1 << 25) != 0
    }
}

/// One level of PERFORMANCE_DESCRIBE_LEVELS (`struct scmi_opp`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ScmiPerfLevel {
    /// The performance value.
    pub level: u32,
    /// What the domain uses at this level.
    pub power: u32,
    /// Worst transition latency, in microseconds.
    pub latency_us: u32,
    /// kHz, 0 before version 4.
    pub indicative_freq_khz: u32,
    /// 0 before version 4.
    pub level_index: u32,
}

/// The most levels of a domain.
pub const MAX_OPPS: usize = 64;

/// The first major version whose levels have an indicative frequency and an
/// index.
const INDEXED_LEVELS_VERSION: u16 = 4;

impl<T: ScmiTransport> ScmiClient<T> {
    /// The major version of the performance protocol, which decides on the
    /// layout of the replies.
    pub fn perf_version(&mut self) -> Result<u16, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::PERFORMANCE,
            perf_msg::PROTOCOL_VERSION,
            &[],
            &mut reply,
        )?;
        let version = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        Ok((version >> 16) as u16)
    }

    /// `scmi_perf_attributes_get`.
    pub fn perf_attributes(&mut self, version: u16) -> Result<ScmiPerfAttributes, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::PERFORMANCE,
            perf_msg::PROTOCOL_ATTRIBUTES,
            &[],
            &mut reply,
        )?;
        let word = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        let power_scale = if version >= 3 && word & (1 << 17) != 0 {
            ScmiPerfPowerScale::MicroWatts
        } else if word & (1 << 16) != 0 {
            ScmiPerfPowerScale::MilliWatts
        } else {
            ScmiPerfPowerScale::BogoWatts
        };
        Ok(ScmiPerfAttributes {
            num_domains: word & 0xffff,
            power_scale,
        })
    }

    /// `scmi_perf_domain_attributes_get`.
    pub fn perf_domain_attributes(
        &mut self,
        domain_id: u32,
    ) -> Result<ScmiPerfDomainAttributes, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::PERFORMANCE,
            perf_msg::DOMAIN_ATTRIBUTES,
            &[domain_id],
            &mut reply,
        )?;
        let mut words = [0u32; 4];
        for (at, word) in words.iter_mut().enumerate() {
            *word = reply_word(&reply, len, 2 + at).ok_or(ScmiError::MalformedReply)?;
        }
        Ok(ScmiPerfDomainAttributes::decode(words))
    }

    /// One PERFORMANCE_DESCRIBE_LEVELS exchange: `add` gets the levels from
    /// `level_index` on. Returns how many came and how many remain.
    pub fn perf_describe_levels(
        &mut self,
        version: u16,
        domain_id: u32,
        level_index: u32,
        add: &mut dyn FnMut(ScmiPerfLevel),
    ) -> Result<(u32, u32), ScmiError> {
        let mut reply = [0u8; 512];
        let len = self.transact(
            protocol::PERFORMANCE,
            perf_msg::DESCRIBE_LEVELS,
            &[domain_id, level_index],
            &mut reply,
        )?;
        let word = |at: usize| reply_word(&reply, len, at).ok_or(ScmiError::MalformedReply);
        let counts = word(2)?;
        let (returned, remaining) = (counts & 0xffff, counts >> 16);
        // Version 4 always has five words, before that there are three.
        let indexed = version >= INDEXED_LEVELS_VERSION;
        let size = if indexed { 5 } else { 3 };
        for at in 0..returned as usize {
            let first = 3 + at * size;
            add(ScmiPerfLevel {
                level: word(first)?,
                power: word(first + 1)?,
                latency_us: word(first + 2)? & 0xffff,
                indicative_freq_khz: if indexed { word(first + 3)? } else { 0 },
                level_index: if indexed { word(first + 4)? } else { 0 },
            });
        }
        Ok((returned, remaining))
    }
}

#[cfg(test)]
mod attr_tests {
    use super::*;

    #[test]
    fn attribute_flags() {
        let a = ScmiPerfDomainAttributes::decode([1 << 27, 0xfff0_0064, 1_800_000, 800]);
        assert!(a.fast_channel_supported());
        assert!(!a.level_indexing_supported());
        assert_eq!(a.rate_limit_us, 100);
        assert_eq!((a.sustained_freq_khz, a.sustained_level), (1_800_000, 800));
    }
}
