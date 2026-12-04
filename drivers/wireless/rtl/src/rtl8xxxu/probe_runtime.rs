// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! Prepared software-scan Probe Requests, separate from peer management TX.
//! Linux mac80211/scan.c::ieee80211_send_scan_probe_req and util.c builder;
//! rtl8xxxu/core.c advertises max_scan_ssids=1.
use super::receive_runtime::Error;
use alloc::vec::Vec;

pub(super) const MAX_IE: usize = 2048;
// Conservative millisecond ceiling of mac80211 scan.c HZ/33 windows.
pub(super) const PROBE_DELAY_MS: u64 = 31;
pub(super) const CHANNEL_TIME_MS: u64 = 31;
/// Only this checked constructor can prepare broadcast management for the
/// private native emitter. It grants no radio or power authority.
pub(super) struct Prepared {
    own: [u8; 6],
    channel: u8,
    ht: bool,
    wide: bool,
    bytes: Vec<u8>,
}
impl Prepared {
    /// Shared broadcast active-scan probe build: the local-address +
    /// broadcast RA + the SSID IE, plus the given HT Capabilities body
    /// when present. Extra IEs ride last and never repeat an element
    /// the frame already carries (0, 1, 3, 45, 50, 61, 191, 192, 255).
    fn build(
        own: [u8; 6],
        channel: u8,
        ssid: &[u8],
        sequence: u16,
        ht_body: Option<&[u8; 26]>,
        extra: &[u8],
    ) -> Result<Self, Error> {
        if own == [0; 6]
            || own[0] & 1 != 0
            || !(1..=13).contains(&channel)
            || ssid.len() > 32
            || sequence > 4095
            || extra.len() > MAX_IE
        {
            return Err(Error::State);
        }
        let mut at = extra;
        while !at.is_empty() {
            let head = at.get(..2).ok_or(Error::State)?;
            let length = 2 + usize::from(head[1]);
            if at.len() < length || matches!(head[0], 0 | 1 | 3 | 45 | 50 | 61 | 191 | 192 | 255) {
                return Err(Error::State);
            }
            at = &at[length..];
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(100 + ssid.len() + extra.len())
            .map_err(|_| Error::State)?;
        bytes.extend_from_slice(&[0x40, 0, 0, 0]);
        bytes.extend_from_slice(&[255; 6]);
        bytes.extend_from_slice(&own);
        bytes.extend_from_slice(&[255; 6]);
        bytes.extend_from_slice(&(sequence << 4).to_le_bytes());
        bytes.extend_from_slice(&[0, ssid.len() as u8]);
        bytes.extend_from_slice(ssid);
        bytes.extend_from_slice(&[1, 8, 2, 4, 11, 22, 12, 18, 24, 36]);
        bytes.extend_from_slice(&[50, 4, 48, 72, 96, 108]);
        bytes.extend_from_slice(&[3, 1, channel]);
        if let Some(body) = ht_body {
            bytes.extend_from_slice(&[45, 26]);
            bytes.extend_from_slice(body);
        }
        bytes.extend_from_slice(extra);
        Ok(Self {
            own,
            channel,
            ht: ht_body.is_some(),
            wide: false,
            bytes,
        })
    }
    pub(super) fn new(
        own: [u8; 6],
        channel: u8,
        ssid: &[u8],
        sequence: u16,
        ht: bool,
        extra: &[u8],
    ) -> Result<Self, Error> {
        if ht && channel != 1 {
            return Err(Error::State);
        }
        let body = if ht {
            Some(narf_wireless::association::phy::LocalHt::siso20(false, false).capability_body())
        } else {
            None
        };
        Self::build(own, channel, ssid, sequence, body.as_ref(), extra)
    }
    /// Broadcast active-scan probe carrying the board's own HT
    /// Capabilities body (gen2 F10): the EU chain's SISO body is a
    /// timing-path stand-in; a gen2 board advertises the caps its
    /// signed record supports, on any channel. Same validation as
    /// `new` except the channel-1 restriction does not apply.
    pub(super) fn new_with_ht(
        own: [u8; 6],
        channel: u8,
        ssid: &[u8],
        sequence: u16,
        caps: &[u8; 26],
        extra: &[u8],
    ) -> Result<Self, Error> {
        Self::build(own, channel, ssid, sequence, Some(caps), extra)
    }
    pub(super) fn native(
        own: [u8; 6],
        channel: u8,
        ssid: &[u8],
        sequence: u16,
        ht: bool,
        wide: Option<&super::ht_runtime::WideProgram>,
        extra: &[u8],
    ) -> Result<Self, Error> {
        if let Some(program) = wide {
            program.invoke(|| ())?;
            if program.geometry().primary() != channel {
                return Err(Error::State);
            }
            let mut prepared = Self::new(own, channel, ssid, sequence, false, extra)?;
            let at = prepared.bytes.len() - extra.len();
            let mut element = [0u8; 28];
            element[..2].copy_from_slice(&[45, 26]);
            element[2..].copy_from_slice(&super::ht_runtime::wide_ht().capability_body());
            drop(prepared.bytes.splice(at..at, element));
            prepared.ht = true;
            prepared.wide = true;
            Ok(prepared)
        } else {
            Self::new(own, channel, ssid, sequence, ht, extra)
        }
    }
    pub(super) fn matches(&self, own: [u8; 6], channel: u8, ht: bool, wide: bool) -> bool {
        self.own == own && self.channel == channel && self.ht == ht && self.wide == wide
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(super) fn timing(&self, requested_ms: u64, mandatory: bool) -> Result<(u64, u64), Error> {
        // mac80211/util.c::ieee80211_frame_duration: long-preamble CCK1,
        // 10us SIFS +144us preamble +48us PLCP +8*(MPDU+FCS) at1Mbps.
        // This is a minimum emission envelope, not ACK/CCA/drain evidence.
        let airtime_us = 202 + 8 * (self.bytes.len() as u64 + 4);
        let minimum_post = CHANNEL_TIME_MS.max(airtime_us.div_ceil(1000));
        let minimum = PROBE_DELAY_MS + minimum_post;
        if mandatory && requested_ms < minimum {
            return Err(Error::State);
        }
        Ok((PROBE_DELAY_MS, requested_ms.max(minimum) - PROBE_DELAY_MS))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "probe_runtime_tests.rs"]
mod tests;
