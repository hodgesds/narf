// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtlwifi monitor channel / regulatory validation (Refs #2980).
//!
//! Monitor mode is only useful if the channel can be set
//! freely within the regulatory domain — and only safe if it
//! cannot be set outside it. Capture on a channel the
//! regulatory domain forbids, or at a width the chip cannot
//! do, or while a station association owns the channel, are
//! the three ways monitor channel-setting goes wrong. Linux
//! cfg80211 validates against the regulatory rules and the
//! wiphy's channel list before the driver sees the request;
//! NARF's monitor path needs the same gate in-driver until
//! the stack provides it.
//!
//! This module is that validation, pure: given the regulatory
//! channel table, chip band capability, and interface state,
//! it decides whether a monitor channel request is admitted
//! and what width/flags actually apply.

/// Band of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Band {
    /// 2.4 GHz.
    Band24,
    /// 5 GHz.
    Band5,
}

/// Channel width requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChanWidth {
    /// 20 MHz.
    Mhz20,
    /// 40 MHz (HT40).
    Mhz40,
    /// 80 MHz (VHT80).
    Mhz80,
}

impl ChanWidth {
    /// Width in MHz.
    pub const fn mhz(self) -> u32 {
        match self {
            Self::Mhz20 => 20,
            Self::Mhz40 => 40,
            Self::Mhz80 => 80,
        }
    }
}

/// One regulatory channel entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegChannel {
    /// Channel number.
    pub channel: u8,
    /// Band.
    pub band: Band,
    /// Regulatory domain permits use (not disabled).
    pub enabled: bool,
    /// Passive-only: no transmission; monitor capture is
    /// receive-only and therefore allowed.
    pub passive_only: bool,
    /// Maximum width the regulatory rules allow here.
    pub max_width: ChanWidth,
}

/// Chip capability facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipChannelCaps {
    /// 5 GHz band present (dual-band part).
    pub has_5ghz: bool,
    /// HT40 supported.
    pub ht40: bool,
    /// VHT80 supported.
    pub vht80: bool,
}

/// Interface state relevant to channel setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorChanState {
    /// Interface is in monitor mode.
    pub monitor: bool,
    /// A station association owns the channel.
    pub associated: bool,
    /// Current channel, when set.
    pub current_channel: Option<u8>,
}

/// A monitor channel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelRequest {
    /// Requested channel number.
    pub channel: u8,
    /// Requested width.
    pub width: ChanWidth,
}

/// Why a channel request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// Not in monitor mode; channel is association-owned.
    NotMonitor,
    /// Association active: channel cannot move under it.
    Associated,
    /// Channel not in the regulatory table.
    UnknownChannel,
    /// Regulatory domain disables this channel.
    DisabledByRegulatory,
    /// Chip has no radio for this band.
    BandUnsupported,
    /// Width beyond chip or regulatory capability.
    WidthUnsupported,
}

/// Admitted channel programming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelAdmission {
    /// Channel to program.
    pub channel: u8,
    /// Band.
    pub band: Band,
    /// Width to program (the requested width, validated).
    pub width: ChanWidth,
    /// Whether this is a channel change vs reaffirming the
    /// current channel (no retune needed).
    pub retune_needed: bool,
}

/// Validate a monitor channel request against the regulatory
/// table and chip capabilities.
pub fn validate_monitor_channel(
    request: ChannelRequest,
    regulatory: &[RegChannel],
    caps: ChipChannelCaps,
    state: MonitorChanState,
) -> Result<ChannelAdmission, ChannelError> {
    if !state.monitor {
        return Err(ChannelError::NotMonitor);
    }
    if state.associated {
        return Err(ChannelError::Associated);
    }
    let entry = regulatory
        .iter()
        .find(|c| c.channel == request.channel)
        .ok_or(ChannelError::UnknownChannel)?;
    if !entry.enabled {
        return Err(ChannelError::DisabledByRegulatory);
    }
    if entry.band == Band::Band5 && !caps.has_5ghz {
        return Err(ChannelError::BandUnsupported);
    }
    let chip_width_ok = match request.width {
        ChanWidth::Mhz20 => true,
        ChanWidth::Mhz40 => caps.ht40,
        ChanWidth::Mhz80 => caps.vht80,
    };
    if !chip_width_ok || request.width.mhz() > entry.max_width.mhz() {
        return Err(ChannelError::WidthUnsupported);
    }
    Ok(ChannelAdmission {
        channel: entry.channel,
        band: entry.band,
        width: request.width,
        retune_needed: state.current_channel != Some(entry.channel),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regulatory() -> [RegChannel; 4] {
        [
            RegChannel {
                channel: 1,
                band: Band::Band24,
                enabled: true,
                passive_only: false,
                max_width: ChanWidth::Mhz40,
            },
            RegChannel {
                channel: 6,
                band: Band::Band24,
                enabled: true,
                passive_only: false,
                max_width: ChanWidth::Mhz40,
            },
            RegChannel {
                channel: 36,
                band: Band::Band5,
                enabled: true,
                passive_only: false,
                max_width: ChanWidth::Mhz80,
            },
            RegChannel {
                channel: 14,
                band: Band::Band24,
                enabled: false,
                passive_only: true,
                max_width: ChanWidth::Mhz20,
            },
        ]
    }

    fn caps() -> ChipChannelCaps {
        ChipChannelCaps {
            has_5ghz: true,
            ht40: true,
            vht80: true,
        }
    }

    fn state() -> MonitorChanState {
        MonitorChanState {
            monitor: true,
            associated: false,
            current_channel: Some(1),
        }
    }

    fn request(channel: u8, width: ChanWidth) -> ChannelRequest {
        ChannelRequest { channel, width }
    }

    #[test]
    fn valid_request_admitted_with_retune_flag() {
        let admission =
            validate_monitor_channel(request(6, ChanWidth::Mhz20), &regulatory(), caps(), state())
                .unwrap();
        assert_eq!(admission.channel, 6);
        assert!(admission.retune_needed);
        let admission =
            validate_monitor_channel(request(1, ChanWidth::Mhz20), &regulatory(), caps(), state())
                .unwrap();
        assert!(!admission.retune_needed);
    }

    #[test]
    fn state_gates() {
        let mut s = state();
        s.monitor = false;
        assert_eq!(
            validate_monitor_channel(request(6, ChanWidth::Mhz20), &regulatory(), caps(), s),
            Err(ChannelError::NotMonitor)
        );
        let mut s = state();
        s.associated = true;
        assert_eq!(
            validate_monitor_channel(request(6, ChanWidth::Mhz20), &regulatory(), caps(), s),
            Err(ChannelError::Associated)
        );
    }

    #[test]
    fn regulatory_gates() {
        assert_eq!(
            validate_monitor_channel(
                request(99, ChanWidth::Mhz20),
                &regulatory(),
                caps(),
                state()
            ),
            Err(ChannelError::UnknownChannel)
        );
        assert_eq!(
            validate_monitor_channel(
                request(14, ChanWidth::Mhz20),
                &regulatory(),
                caps(),
                state()
            ),
            Err(ChannelError::DisabledByRegulatory)
        );
    }

    #[test]
    fn band_and_width_gates() {
        let mut c = caps();
        c.has_5ghz = false;
        assert_eq!(
            validate_monitor_channel(request(36, ChanWidth::Mhz20), &regulatory(), c, state()),
            Err(ChannelError::BandUnsupported)
        );
        // 80 MHz on a 2.4 GHz channel: regulatory width cap.
        assert_eq!(
            validate_monitor_channel(request(6, ChanWidth::Mhz80), &regulatory(), caps(), state()),
            Err(ChannelError::WidthUnsupported)
        );
        // Chip without VHT80 on a capable channel.
        let mut c = caps();
        c.vht80 = false;
        assert_eq!(
            validate_monitor_channel(request(36, ChanWidth::Mhz80), &regulatory(), c, state()),
            Err(ChannelError::WidthUnsupported)
        );
    }

    #[test]
    fn passive_only_channel_still_capturable() {
        // Monitor is receive-only: passive-only is not a bar.
        let mut reg = regulatory();
        reg[3].enabled = true;
        let admission =
            validate_monitor_channel(request(14, ChanWidth::Mhz20), &reg, caps(), state()).unwrap();
        assert_eq!(admission.channel, 14);
    }
}
