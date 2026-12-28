// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the wire layouts modelled here:
// - drivers/firmware/arm_scmi/perf.c (GPL-2.0) Protocol and
//   domain attributes, describe-levels payloads of version 3
//   and of version 4, levels, limits and their notifications.
// - drivers/firmware/arm_scmi/driver.c (GPL-2.0) The reply to
//   DESCRIBE_FASTCHANNEL.
// Modified for NARF. Attribution updated 2026-12-28.

//! SCMI performance protocol (issue #1051).
//!
//! Framing, base discovery, clock and power-domain codecs
//! landed; performance is the next protocol firmware-managed
//! boards expose for DVFS. Message IDs and payload shapes are
//! DEN0056 section 4.6. The client methods discover what a
//! domain is and its levels, and get and set its level and its
//! limits; `drivers/platform/src/scmi_perf.rs` makes the
//! performance domains of the CPUs from them.

use super::scmi::{protocol, reply_word, ScmiClient, ScmiError, ScmiTransport};

/// The messages (`enum scmi_performance_protocol_cmd`).
pub mod perf_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const PROTOCOL_MESSAGE_ATTRIBUTES: u8 = 0x2;
    pub const DOMAIN_ATTRIBUTES: u8 = 0x3;
    pub const DESCRIBE_LEVELS: u8 = 0x4;
    pub const LIMITS_SET: u8 = 0x5;
    pub const LIMITS_GET: u8 = 0x6;
    pub const LEVEL_SET: u8 = 0x7;
    pub const LEVEL_GET: u8 = 0x8;
    pub const NOTIFY_LIMITS: u8 = 0x9;
    pub const NOTIFY_LEVEL: u8 = 0xa;
    pub const DESCRIBE_FASTCHANNEL: u8 = 0xb;
}

/// The notifications (`enum scmi_performance_events`).
pub mod perf_event {
    pub const LIMITS_CHANGED: u8 = 0x0;
    pub const LEVEL_CHANGED: u8 = 0x1;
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

    /// The kernel may set limits (`SUPPORTS_SET_LIMITS`).
    pub fn set_limits_supported(&self) -> bool {
        self.attributes & (1 << 31) != 0
    }

    /// The kernel may set the level (`SUPPORTS_SET_PERF_LVL`).
    pub fn set_level_supported(&self) -> bool {
        self.attributes & (1 << 30) != 0
    }

    /// The firmware can tell of new limits (`SUPPORTS_PERF_LIMIT_NOTIFY`).
    pub fn limits_notification_supported(&self) -> bool {
        self.attributes & (1 << 29) != 0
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

/// Memory that stands for a message: the firmware reads or writes the value
/// there (`struct scmi_msg_resp_desc_fc`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiFastChannel {
    /// The least time between two requests, in microseconds. 0 if the firmware
    /// does not say.
    pub rate_limit_us: u32,
    /// The physical address of the value, and its size in bytes.
    pub address: u64,
    pub size: u32,
    pub doorbell: Option<ScmiFastDoorbell>,
}

/// The register that tells the firmware to look at the channel
/// (`struct scmi_fc_db_info`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiFastDoorbell {
    /// The physical address, and the size in bytes: 1, 2, 4 or 8.
    pub address: u64,
    pub width: usize,
    /// The bits to set, and those that keep their value.
    pub set: u64,
    pub keep: u64,
}

impl ScmiFastChannel {
    /// Decode the words after the status.
    pub fn decode(words: [u32; 11]) -> Self {
        let pair = |low: usize| u64::from(words[low]) | (u64::from(words[low + 1]) << 32);
        let attributes = words[0];
        Self {
            rate_limit_us: words[1] & 0xf_ffff,
            address: pair(2),
            size: words[4],
            // `SUPPORTS_DOORBELL` and `DOORBELL_REG_WIDTH`.
            doorbell: (attributes & 1 != 0).then(|| ScmiFastDoorbell {
                address: pair(5),
                width: 1 << ((attributes >> 1) & 3),
                set: pair(7),
                keep: pair(9),
            }),
        }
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

    /// A message with the words `payload` whose reply has nothing but a status.
    fn perf_command(&mut self, message: u8, payload: &[u32]) -> Result<(), ScmiError> {
        let mut reply = [0u8; 64];
        self.transact(protocol::PERFORMANCE, message, payload, &mut reply)?;
        Ok(())
    }

    /// The first `N` words that the reply to `message` has after the status.
    fn perf_words<const N: usize>(
        &mut self,
        message: u8,
        payload: &[u32],
    ) -> Result<[u32; N], ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(protocol::PERFORMANCE, message, payload, &mut reply)?;
        let mut words = [0; N];
        for (at, word) in words.iter_mut().enumerate() {
            *word = reply_word(&reply, len, 2 + at).ok_or(ScmiError::MalformedReply)?;
        }
        Ok(words)
    }

    /// `scmi_protocol_msg_check`: the attributes of `message`. An error if the
    /// firmware does not know it.
    pub fn perf_message_attributes(&mut self, message: u8) -> Result<u32, ScmiError> {
        let asked = [u32::from(message)];
        let [attributes] = self.perf_words(perf_msg::PROTOCOL_MESSAGE_ATTRIBUTES, &asked)?;
        Ok(attributes)
    }

    /// `scmi_perf_msg_level_set`. `level` is an index if the domain has those.
    pub fn perf_level_set(&mut self, domain_id: u32, level: u32) -> Result<(), ScmiError> {
        self.perf_command(perf_msg::LEVEL_SET, &[domain_id, level])
    }

    /// `scmi_perf_msg_level_get`.
    pub fn perf_level_get(&mut self, domain_id: u32) -> Result<u32, ScmiError> {
        let [level] = self.perf_words(perf_msg::LEVEL_GET, &[domain_id])?;
        Ok(level)
    }

    /// `scmi_perf_msg_limits_set`: the levels from `min` to `max`.
    pub fn perf_limits_set(
        &mut self,
        domain_id: u32,
        (min, max): (u32, u32),
    ) -> Result<(), ScmiError> {
        self.perf_command(perf_msg::LIMITS_SET, &[domain_id, max, min])
    }

    /// `scmi_perf_msg_limits_get`: the lowest and the highest level.
    pub fn perf_limits_get(&mut self, domain_id: u32) -> Result<(u32, u32), ScmiError> {
        let [max, min] = self.perf_words(perf_msg::LIMITS_GET, &[domain_id])?;
        Ok((min, max))
    }

    /// `scmi_perf_level_limits_notify` for the limits: whether the firmware tells of
    /// new ones.
    pub fn perf_notify_limits(&mut self, domain_id: u32, on: bool) -> Result<(), ScmiError> {
        self.perf_command(perf_msg::NOTIFY_LIMITS, &[domain_id, u32::from(on)])
    }

    /// The fast channel that stands for `message` of a domain.
    pub fn perf_fast_channel(
        &mut self,
        domain_id: u32,
        message: u8,
    ) -> Result<ScmiFastChannel, ScmiError> {
        let asked = [domain_id, u32::from(message)];
        let words = self.perf_words(perf_msg::DESCRIBE_FASTCHANNEL, &asked)?;
        Ok(ScmiFastChannel::decode(words))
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
        assert!(!a.set_level_supported() && !a.set_limits_supported());
        let a = ScmiPerfDomainAttributes::decode([7 << 29, 0, 0, 0]);
        assert!(a.set_level_supported() && a.set_limits_supported());
        assert!(a.limits_notification_supported());
    }

    #[test]
    fn fast_channel_words() {
        let words = [0b101, 0xfff0_0010, 0x1000, 2, 4, 0x2000, 3, 1, 0, 0xf0, 0];
        let channel = ScmiFastChannel::decode(words);
        assert_eq!((channel.address, channel.size), (0x2_0000_1000, 4));
        assert_eq!(channel.rate_limit_us, 16);
        let doorbell = ScmiFastDoorbell {
            address: 0x3_0000_2000,
            width: 4,
            set: 1,
            keep: 0xf0,
        };
        assert_eq!(channel.doorbell, Some(doorbell));
        let silent = ScmiFastChannel::decode([0, 0, 0x1000, 0, 4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(silent.doorbell, None);
    }
}
