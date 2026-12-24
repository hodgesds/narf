// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EHT capabilities element framing + MCS/NSS map (#4067).
//!
//! The rtw89 EhtCap → core LocalEht conversion landed; the
//! shared element layer every EHT family negotiates through is
//! the EHT Capabilities element (802.11be, extension ID 108):
//! MAC capabilities, PHY capabilities, and the supported
//! EHT-MCS/NSS set. This module frames that element and decodes
//! the MCS/NSS map (per-bandwidth maximum NSS per MCS range),
//! so association code reads one validated structure instead of
//! open-coding offsets per family. Wiring the RTL8922A station
//! profile to advertise it remains gated on #1867.

use alloc::vec::Vec;

/// Element ID extension marker.
pub const EID_EXTENSION: u8 = 255;
/// EHT Capabilities extension ID.
pub const EXT_EHT_CAPS: u8 = 108;
/// MAC capabilities length.
pub const MAC_CAPS_LEN: usize = 2;
/// PHY capabilities length.
pub const PHY_CAPS_LEN: usize = 9;

/// Maximum NSS for one MCS range; 0 = not supported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct McsNssRange {
    /// MCS 0-7 max NSS.
    pub mcs_0_7: u8,
    /// MCS 8-9 max NSS.
    pub mcs_8_9: u8,
    /// MCS 10-11 max NSS.
    pub mcs_10_11: u8,
    /// MCS 12-13 max NSS.
    pub mcs_12_13: u8,
}

impl McsNssRange {
    fn decode(bytes: [u8; 2]) -> McsNssRange {
        McsNssRange {
            mcs_0_7: bytes[0] & 0x0f,
            mcs_8_9: bytes[0] >> 4,
            mcs_10_11: bytes[1] & 0x0f,
            mcs_12_13: bytes[1] >> 4,
        }
    }

    fn encode(self) -> [u8; 2] {
        [
            (self.mcs_0_7 & 0x0f) | (self.mcs_8_9 << 4),
            (self.mcs_10_11 & 0x0f) | (self.mcs_12_13 << 4),
        ]
    }

    /// Highest MCS index supported at any NSS, if any.
    pub fn max_mcs(&self) -> Option<u8> {
        if self.mcs_12_13 > 0 {
            Some(13)
        } else if self.mcs_10_11 > 0 {
            Some(11)
        } else if self.mcs_8_9 > 0 {
            Some(9)
        } else if self.mcs_0_7 > 0 {
            Some(7)
        } else {
            None
        }
    }
}

/// Supported EHT-MCS/NSS set: one range per bandwidth class
/// (20 MHz only, <=80 MHz, 160 MHz, 320 MHz).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct McsNssSet {
    /// 20 MHz only.
    pub bw20: McsNssRange,
    /// Up to 80 MHz.
    pub bw80: McsNssRange,
    /// 160 MHz.
    pub bw160: McsNssRange,
    /// 320 MHz.
    pub bw320: McsNssRange,
}

impl McsNssSet {
    /// The range for a channel width, or `None` for widths EHT
    /// does not define.
    pub fn for_width(&self, width_mhz: u32) -> Option<McsNssRange> {
        match width_mhz {
            20 => Some(self.bw20),
            40 | 80 => Some(self.bw80),
            160 => Some(self.bw160),
            320 => Some(self.bw320),
            _ => None,
        }
    }
}

/// A decoded EHT Capabilities element body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EhtCaps {
    /// MAC capabilities bytes.
    pub mac_caps: [u8; MAC_CAPS_LEN],
    /// PHY capabilities bytes.
    pub phy_caps: [u8; PHY_CAPS_LEN],
    /// Supported MCS/NSS set.
    pub mcs_nss: McsNssSet,
}

/// Decode an EHT Capabilities element body (starting at the
/// extension ID). Short bodies refuse; trailing bytes beyond
/// the MCS/NSS set are tolerated (future amendments append).
pub fn decode(body: &[u8]) -> Option<EhtCaps> {
    let need = 1 + MAC_CAPS_LEN + PHY_CAPS_LEN + 8;
    if body.len() < need || body[0] != EXT_EHT_CAPS {
        return None;
    }
    let mut mac_caps = [0u8; MAC_CAPS_LEN];
    mac_caps.copy_from_slice(&body[1..3]);
    let mut phy_caps = [0u8; PHY_CAPS_LEN];
    phy_caps.copy_from_slice(&body[3..12]);
    let m = &body[12..20];
    Some(EhtCaps {
        mac_caps,
        phy_caps,
        mcs_nss: McsNssSet {
            bw20: McsNssRange::decode([m[0], m[1]]),
            bw80: McsNssRange::decode([m[2], m[3]]),
            bw160: McsNssRange::decode([m[4], m[5]]),
            bw320: McsNssRange::decode([m[6], m[7]]),
        },
    })
}

/// Encode the element (ID, length, extension ID, body).
pub fn encode(caps: &EhtCaps) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.push(EID_EXTENSION);
    out.push(20);
    out.push(EXT_EHT_CAPS);
    out.extend_from_slice(&caps.mac_caps);
    out.extend_from_slice(&caps.phy_caps);
    for range in [
        caps.mcs_nss.bw20,
        caps.mcs_nss.bw80,
        caps.mcs_nss.bw160,
        caps.mcs_nss.bw320,
    ] {
        out.extend_from_slice(&range.encode());
    }
    out
}

/// Negotiated EHT MCS/NSS at one width: the intersection of
/// local and peer ranges (lesser NSS per MCS range).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedEht {
    /// Width this negotiation is for, MHz.
    pub width_mhz: u32,
    /// Intersected MCS/NSS range.
    pub range: McsNssRange,
}

impl NegotiatedEht {
    /// Highest MCS both sides support at this width.
    pub fn max_mcs(&self) -> Option<u8> {
        self.range.max_mcs()
    }
}

/// Intersect local and peer EHT caps at `width_mhz` (#4067):
/// association negotiates the lesser NSS in every MCS range,
/// and a width either side lacks (all-zero range) refuses
/// rather than falling back silently.
pub fn negotiate(local: &EhtCaps, peer: &EhtCaps, width_mhz: u32) -> Option<NegotiatedEht> {
    let l = local.mcs_nss.for_width(width_mhz)?;
    let p = peer.mcs_nss.for_width(width_mhz)?;
    let range = McsNssRange {
        mcs_0_7: l.mcs_0_7.min(p.mcs_0_7),
        mcs_8_9: l.mcs_8_9.min(p.mcs_8_9),
        mcs_10_11: l.mcs_10_11.min(p.mcs_10_11),
        mcs_12_13: l.mcs_12_13.min(p.mcs_12_13),
    };
    range.max_mcs()?;
    Some(NegotiatedEht { width_mhz, range })
}

/// Whether a family may advertise EHT at all: only with a live
/// BE station profile behind the caps (RTL8922A advertisement
/// stays gated on #1867). Caps without a profile are
/// refuse-honest, never an overclaim.
pub fn may_advertise(caps: &EhtCaps, live_be_profile: bool) -> bool {
    live_be_profile && caps.mcs_nss.bw80.max_mcs().is_some()
}

#[cfg(test)]
mod negotiate_tests {
    use super::*;

    fn caps(nss: u8) -> EhtCaps {
        let range = McsNssRange {
            mcs_0_7: nss,
            mcs_8_9: nss,
            mcs_10_11: nss,
            mcs_12_13: 0,
        };
        EhtCaps {
            mac_caps: [0; MAC_CAPS_LEN],
            phy_caps: [0; PHY_CAPS_LEN],
            mcs_nss: McsNssSet {
                bw20: range,
                bw80: range,
                bw160: McsNssRange::default(),
                bw320: McsNssRange::default(),
            },
        }
    }

    #[test]
    fn intersection_and_advertise_gate() {
        let n = negotiate(&caps(2), &caps(1), 80).unwrap();
        assert_eq!(n.range.mcs_0_7, 1);
        assert_eq!(n.max_mcs(), Some(11));
        assert!(negotiate(&caps(2), &caps(2), 160).is_none());
        assert!(negotiate(&caps(2), &caps(2), 30).is_none());
        assert!(!may_advertise(&caps(2), false));
        assert!(may_advertise(&caps(2), true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> EhtCaps {
        EhtCaps {
            mac_caps: [0x01, 0x00],
            phy_caps: [0; PHY_CAPS_LEN],
            mcs_nss: McsNssSet {
                bw20: McsNssRange {
                    mcs_0_7: 2,
                    mcs_8_9: 2,
                    mcs_10_11: 2,
                    mcs_12_13: 0,
                },
                bw80: McsNssRange {
                    mcs_0_7: 2,
                    mcs_8_9: 2,
                    mcs_10_11: 2,
                    mcs_12_13: 2,
                },
                bw160: McsNssRange::default(),
                bw320: McsNssRange::default(),
            },
        }
    }

    #[test]
    fn round_trip() {
        let enc = encode(&caps());
        assert_eq!(enc[0], EID_EXTENSION);
        assert_eq!(usize::from(enc[1]), enc.len() - 2);
        assert_eq!(decode(&enc[2..]), Some(caps()));
    }

    #[test]
    fn mcs_queries() {
        let c = caps();
        assert_eq!(c.mcs_nss.for_width(80).and_then(|r| r.max_mcs()), Some(13));
        assert_eq!(c.mcs_nss.for_width(20).and_then(|r| r.max_mcs()), Some(11));
        assert_eq!(c.mcs_nss.for_width(160).and_then(|r| r.max_mcs()), None);
        assert_eq!(c.mcs_nss.for_width(30), None);
    }

    #[test]
    fn malformed_refused() {
        assert_eq!(decode(&[107, 0, 0]), None);
        assert_eq!(decode(&[EXT_EHT_CAPS, 0, 0]), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_eht_caps() -> TestResult {
        let caps = EhtCaps {
            mac_caps: [0; MAC_CAPS_LEN],
            phy_caps: [0; PHY_CAPS_LEN],
            mcs_nss: McsNssSet::default(),
        };
        if decode(&encode(&caps)[2..]) != Some(caps) {
            return TestResult::Fail("EHT caps codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/eht", smoke_eht_caps);
}
