// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the wire layouts modelled here:
// - drivers/firmware/arm_scmi/voltage.c (GPL-2.0) Message IDs,
//   domain-attributes/describe-levels/config/level payloads.
// Modified for NARF. Attribution updated 2026-12-19.

//! SCMI voltage domain protocol (issue #1051).
//!
//! Voltage domains are the SCMI backend the regulator
//! framework needs on firmware-managed boards. Payload shapes
//! are DEN0056 voltage-domain protocol; levels are signed
//! microvolts, matching the regulator core's units so the
//! provider is a translation, not a conversion. The provider
//! registered into the regulator framework lives in
//! `drivers/platform/src/scmi.rs`; this module is the codec
//! plus the client methods over the shared transport.

use super::scmi::{protocol, reply_word, ScmiClient, ScmiError, ScmiTransport};

/// Voltage-domain message IDs (DEN0056).
pub mod voltage_msg {
    pub const PROTOCOL_VERSION: u8 = 0x0;
    pub const PROTOCOL_ATTRIBUTES: u8 = 0x1;
    pub const PROTOCOL_MESSAGE_ATTRIBUTES: u8 = 0x2;
    pub const DOMAIN_ATTRIBUTES: u8 = 0x3;
    pub const DESCRIBE_LEVELS: u8 = 0x4;
    pub const CONFIG_SET: u8 = 0x5;
    pub const CONFIG_GET: u8 = 0x6;
    pub const LEVEL_SET: u8 = 0x7;
    pub const LEVEL_GET: u8 = 0x8;
    pub const DOMAIN_NAME_GET: u8 = 0x9;
}

/// VOLTAGE_CONFIG_SET/GET architectural state values: the
/// domain is on only for the exact ON value.
pub const VOLTAGE_STATE_OFF: u32 = 0x0;
pub const VOLTAGE_STATE_ON: u32 = 0x7;

/// VOLTAGE_LEVEL_SET payload: domain ID, flags (bit 0 =
/// asynchronous completion), level in signed microvolts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiVoltageLevelSet {
    /// Voltage domain ID.
    pub domain_id: u32,
    /// Flags; bit 0 = asynchronous.
    pub flags: u32,
    /// Voltage level, signed microvolts.
    pub level_uv: i32,
}

/// Wire length of [`ScmiVoltageLevelSet`] in bytes.
pub const SCMIVOLTAGELEVELSET_LEN: usize = 12;

impl ScmiVoltageLevelSet {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&self.domain_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flags.to_le_bytes());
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
            domain_id: word(0),
            flags: word(4),
            level_uv: word(8) as i32,
        })
    }

    pub const PROTOCOL_ID: u32 = 0x17;
    pub const MSG_DOMAIN_ATTRIBUTES: u32 = 0x3;
    pub const MSG_DESCRIBE_LEVELS: u32 = 0x4;
    pub const MSG_CONFIG_SET: u32 = 0x5;
    pub const MSG_CONFIG_GET: u32 = 0x6;
    pub const MSG_LEVEL_SET: u32 = 0x7;
    pub const MSG_LEVEL_GET: u32 = 0x8;
    pub const FLAG_ASYNC: u32 = 1 << 0;

    /// Validate a requested level against the domain range
    /// before sending, in the regulator core's microvolt
    /// units.
    pub fn level_in_range(level_uv: u32, min_uv: u32, max_uv: u32) -> bool {
        level_uv >= min_uv && level_uv <= max_uv && level_uv > 0
    }
}

/// VOLTAGE_DOMAIN_ATTRIBUTES reply (after the status word):
/// attributes plus the 16-byte NUL-padded domain name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScmiVoltageDomainAttributes {
    pub attributes: u32,
    pub name: [u8; 16],
}

impl ScmiVoltageDomainAttributes {
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < 20 {
            return None;
        }
        let mut name = [0u8; 16];
        name.copy_from_slice(&payload[4..20]);
        Some(Self {
            attributes: u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
            name,
        })
    }

    pub fn name_str(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        &self.name[..end]
    }

    /// Attributes bit 31: VOLTAGE_LEVEL_SET may complete
    /// asynchronously.
    pub fn async_supported(&self) -> bool {
        self.attributes & (1 << 31) != 0
    }

    /// Attributes bit 30: an extended name is available via
    /// VOLTAGE_DOMAIN_NAME_GET.
    pub fn extended_name_supported(&self) -> bool {
        self.attributes & (1 << 30) != 0
    }
}

/// One VOLTAGE_DESCRIBE_LEVELS page: flags bits 11:0 returned,
/// bit 12 segmented (the three returned levels are a
/// `{low, high, step}` triplet), bits 31:16 remaining.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DescribeLevels {
    pub returned: usize,
    pub remaining: usize,
    pub segmented: bool,
}

impl<T: ScmiTransport> ScmiClient<T> {
    /// Voltage PROTOCOL_ATTRIBUTES: number of domains
    /// (bits 15:0).
    pub fn voltage_domain_count(&mut self) -> Result<u32, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::PROTOCOL_ATTRIBUTES,
            &[],
            &mut reply,
        )?;
        let attrs = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        Ok(attrs & 0xffff)
    }

    /// VOLTAGE_DOMAIN_ATTRIBUTES for one domain.
    pub fn voltage_domain_attributes(
        &mut self,
        domain_id: u32,
    ) -> Result<ScmiVoltageDomainAttributes, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::DOMAIN_ATTRIBUTES,
            &[domain_id],
            &mut reply,
        )?;
        if len < 8 + 20 {
            return Err(ScmiError::MalformedReply);
        }
        ScmiVoltageDomainAttributes::decode(&reply[8..len]).ok_or(ScmiError::MalformedReply)
    }

    /// One VOLTAGE_DESCRIBE_LEVELS page starting at
    /// `level_index`: signed microvolt levels after the flags
    /// word. A page returning more than `out` holds is
    /// malformed for this caller, never truncated silently.
    pub fn voltage_describe_levels(
        &mut self,
        domain_id: u32,
        level_index: u32,
        out: &mut [i32],
    ) -> Result<DescribeLevels, ScmiError> {
        let mut reply = [0u8; 512];
        let len = self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::DESCRIBE_LEVELS,
            &[domain_id, level_index],
            &mut reply,
        )?;
        let flags = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        let returned = (flags & 0xfff) as usize;
        let remaining = (flags >> 16) as usize;
        let segmented = flags & (1 << 12) != 0;
        if returned > out.len() || len < 12 + returned * 4 {
            return Err(ScmiError::MalformedReply);
        }
        for (i, slot) in out.iter_mut().take(returned).enumerate() {
            *slot = reply_word(&reply, len, 3 + i).ok_or(ScmiError::MalformedReply)? as i32;
        }
        Ok(DescribeLevels {
            returned,
            remaining,
            segmented,
        })
    }

    /// VOLTAGE_CONFIG_SET: architectural on/off state.
    pub fn voltage_config_set(&mut self, domain_id: u32, on: bool) -> Result<(), ScmiError> {
        let mut reply = [0u8; 64];
        let config = if on {
            VOLTAGE_STATE_ON
        } else {
            VOLTAGE_STATE_OFF
        };
        self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::CONFIG_SET,
            &[domain_id, config],
            &mut reply,
        )?;
        Ok(())
    }

    /// VOLTAGE_CONFIG_GET: whether the domain is on.
    pub fn voltage_config_get(&mut self, domain_id: u32) -> Result<bool, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::CONFIG_GET,
            &[domain_id],
            &mut reply,
        )?;
        let config = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        Ok(config == VOLTAGE_STATE_ON)
    }

    /// VOLTAGE_LEVEL_SET (synchronous).
    pub fn voltage_level_set(&mut self, domain_id: u32, level_uv: i32) -> Result<(), ScmiError> {
        let mut reply = [0u8; 64];
        self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::LEVEL_SET,
            &[domain_id, 0, level_uv as u32],
            &mut reply,
        )?;
        Ok(())
    }

    /// VOLTAGE_LEVEL_GET: current level, signed microvolts.
    pub fn voltage_level_get(&mut self, domain_id: u32) -> Result<i32, ScmiError> {
        let mut reply = [0u8; 64];
        let len = self.transact(
            protocol::VOLTAGE_DOMAIN,
            voltage_msg::LEVEL_GET,
            &[domain_id],
            &mut reply,
        )?;
        let level = reply_word(&reply, len, 2).ok_or(ScmiError::MalformedReply)?;
        Ok(level as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = ScmiVoltageLevelSet {
            domain_id: 1,
            flags: 0,
            level_uv: 900_000,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), SCMIVOLTAGELEVELSET_LEN);
        // Wire order is domain, flags, level (DEN0056).
        assert_eq!(&buf[0..4], &1u32.to_le_bytes());
        assert_eq!(&buf[8..12], &900_000i32.to_le_bytes());
        assert_eq!(ScmiVoltageLevelSet::decode(&buf), Some(v));
        assert_eq!(ScmiVoltageLevelSet::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn level_validation_and_message_ids() {
        assert!(ScmiVoltageLevelSet::level_in_range(
            900_000, 700_000, 1_100_000
        ));
        assert!(!ScmiVoltageLevelSet::level_in_range(0, 0, 1_100_000));
        assert!(!ScmiVoltageLevelSet::level_in_range(
            1_200_000, 700_000, 1_100_000
        ));
        assert_eq!(ScmiVoltageLevelSet::PROTOCOL_ID, 0x17);
        assert_eq!(voltage_msg::CONFIG_SET, 0x5);
        assert_eq!(voltage_msg::CONFIG_GET, 0x6);
        assert_eq!(voltage_msg::LEVEL_SET, 0x7);
        assert_eq!(voltage_msg::LEVEL_GET, 0x8);
    }

    #[test]
    fn attribute_flags() {
        let mut payload = [0u8; 20];
        payload[0..4].copy_from_slice(&(1u32 << 31).to_le_bytes());
        payload[4..8].copy_from_slice(b"vdd\0");
        let a = ScmiVoltageDomainAttributes::decode(&payload).expect("attrs");
        assert!(a.async_supported());
        assert!(!a.extended_name_supported());
        assert_eq!(a.name_str(), b"vdd");
        assert_eq!(ScmiVoltageDomainAttributes::decode(&payload[..10]), None);
    }
}
