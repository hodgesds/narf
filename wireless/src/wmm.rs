// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Checked WMM v1 elements and station transmit priority. Drivers own native
//! queue selection, association, and the decision to admit traffic.
//!
//! Modified 2026-12-12: shared classification and ACM downgrade from
//! NARF (https://github.com/hodgesds/narf, 155a11313),
//! `drivers/wireless/mt76/src/mt7921/tx_priority.rs` and
//! `drivers/wireless/ath9k/src/ath9k/qos.rs`. Those implementations follow
//! Linux v7.2 and v7.3-rc7 `net/wireless/util.c::cfg80211_classify8021d`,
//! `net/mac80211/wme.c::ieee80211_downgrade_queue`, and
//! `net/mac80211/mlme.c::_ieee80211_sta_wmm_params`.

/// Station Information IE: no U-APSD queues and no maximum service period.
pub const INFORMATION: [u8; 9] = [221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0];

/// Map an Ethernet frame's IP DSCP, MPLS traffic class, or 802.21 EtherType
/// to an 802.1D user priority. Missing markings and short headers yield 0.
/// This uses the default mapping without a QoS Map or out-of-band VLAN tag.
pub fn classify8021d(ethernet: &[u8]) -> u8 {
    let Some(ethertype) = ethernet.get(12..14) else {
        return 0;
    };
    let payload = &ethernet[14..];
    let dscp = match u16::from_be_bytes([ethertype[0], ethertype[1]]) {
        0x0800 => match payload.get(1) {
            Some(tos) => tos & 0xfc,
            None => return 0,
        },
        0x86dd => match payload.get(..2) {
            Some(head) => ((head[0] << 4) | (head[1] >> 4)) & 0xfc,
            None => return 0,
        },
        0x8847 | 0x8848 => match payload.get(..4) {
            Some(label) => {
                let entry = u32::from_be_bytes([label[0], label[1], label[2], label[3]]);
                return ((entry >> 9) & 7) as u8;
            }
            None => return 0,
        },
        0x8917 => return 7,
        _ => return 0,
    };
    // RFC 8325 exceptions to the default three-bit DSCP prefix.
    match dscp >> 2 {
        10 | 12 | 14 | 16 => 0,
        18 | 20 | 22 => 3,
        24 | 26 | 28 | 30 => 4,
        44 | 46 => 6,
        48 => 7,
        _ => dscp >> 5,
    }
}

/// Expand admission-required flags in canonical ACI order (BE, BK, VI, VO)
/// into a bit mask indexed by user priority.
pub fn admission_mask(acm_by_aci: [bool; 4]) -> u8 {
    const PRIORITY_MASKS: [u8; 4] = [0x09, 0x06, 0x30, 0xc0];
    let mut mask = 0;
    for (required, priorities) in acm_by_aci.into_iter().zip(PRIORITY_MASKS) {
        if required {
            mask |= priorities;
        }
    }
    mask
}

/// Classify station data when no traffic stream has been admitted. If its
/// access category requires admission, downgrade from VO to VI to BE to BK.
/// BK is the terminal fallback, even when its ACM bit is set.
pub fn station_tx_priority(ethernet: &[u8], acm: u8) -> u8 {
    let mut priority = classify8021d(ethernet);
    while acm & (1 << priority) != 0 {
        priority = match priority {
            6 | 7 => 5,
            4 | 5 => 3,
            0 | 3 => 2,
            _ => break,
        };
    }
    priority
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Duplicate,
    Format,
    AccessCategory,
}
/// Raw AP contention facts, without hardware-specific units or permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ac {
    pub aifsn: u8,
    pub ecw_min: u8,
    pub ecw_max: u8,
    /// In32-microsecond units, as transmitted by the AP.
    pub txop: u16,
    pub admission_control: bool,
}
impl Ac {
    // Saturate manually authored out-of-protocol rows rather than shifting
    // out of range. Parsed exponents are always0..15.
    pub fn cw_min(self) -> u16 {
        window(self.ecw_min)
    }
    pub fn cw_max(self) -> u16 {
        window(self.ecw_max)
    }
}
fn window(exponent: u8) -> u16 {
    1u32.checked_shl(u32::from(exponent))
        .unwrap_or(u32::MAX)
        .saturating_sub(1)
        .min(u32::from(u16::MAX)) as u16
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    /// Canonical ACI order: BE, BK, VI, VO, independent of IE row order.
    pub ac: [Ac; 4],
    pub parameter_set_count: u8,
    pub uapsd: bool,
}
impl Parameters {
    /// Parse an entire bounded IE stream. An Information IE alone returns
    /// None. Duplicate WMM elements, including Info+Parameter, are rejected.
    /// ECW0 and ACM are protocol facts; drivers decide whether to admit them.
    pub fn parse(mut ies: &[u8]) -> Result<Option<Self>, Error> {
        if ies.len() > 4096 {
            return Err(Error::Bounds);
        }
        let mut found = false;
        let mut result = None;
        while !ies.is_empty() {
            let header = ies.get(..2).ok_or(Error::Bounds)?;
            let end = 2 + usize::from(header[1]);
            let body = ies.get(2..end).ok_or(Error::Bounds)?;
            if header[0] == 221 && body.starts_with(&[0, 0x50, 0xf2, 2]) {
                if found {
                    return Err(Error::Duplicate);
                }
                found = true;
                if body.get(5) != Some(&1) || body.get(6).is_none_or(|q| q & 0x70 != 0) {
                    return Err(Error::Format);
                }
                match body.get(4) {
                    Some(0) if body.len() == 7 => {}
                    Some(1) if body.len() == 24 && body[7] == 0 => {
                        let empty = Ac {
                            aifsn: 0,
                            ecw_min: 0,
                            ecw_max: 0,
                            txop: 0,
                            admission_control: false,
                        };
                        let mut ac = [empty; 4];
                        let mut seen = 0u8;
                        for row in body[8..].chunks_exact(4) {
                            let index = usize::from((row[0] >> 5) & 3);
                            let min = row[1] & 15;
                            let max = row[1] >> 4;
                            if row[0] & 0x80 != 0
                                || row[0] & 15 < 2
                                || min > max
                                || seen & (1 << index) != 0
                            {
                                return Err(Error::AccessCategory);
                            }
                            seen |= 1 << index;
                            ac[index] = Ac {
                                aifsn: row[0] & 15,
                                ecw_min: min,
                                ecw_max: max,
                                txop: u16::from_le_bytes([row[2], row[3]]),
                                admission_control: row[0] & 16 != 0,
                            };
                        }
                        if seen != 15 {
                            return Err(Error::AccessCategory);
                        }
                        result = Some(Self {
                            ac,
                            parameter_set_count: body[6] & 15,
                            uapsd: body[6] & 0x80 != 0,
                        });
                    }
                    _ => return Err(Error::Format),
                }
            }
            ies = &ies[end..];
        }
        Ok(result)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "wmm_tests.rs"]
mod tests;
