// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! Exact AR9285 primary/extension/RF centers (Linux hw.c). Geometry is only
//! a source fact; full-program qualification and actual calibration grant RF.
use super::identity::BringUpError;
use narf_wireless::reg::{RegFlags, RegulatoryDomain};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Width {
    Twenty,
    FortyAbove,
    FortyBelow,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Geometry {
    primary: u8,
    width: Width,
}
impl Geometry {
    pub(super) fn new(primary: u8, width: Width) -> Result<Self, BringUpError> {
        if !(1..=13).contains(&primary)
            || width == Width::FortyAbove && primary > 9
            || width == Width::FortyBelow && primary < 5
        {
            return Err(BringUpError::Policy);
        }
        Ok(Self { primary, width })
    }
    pub(super) fn from_frequency(frequency: u16) -> Result<Self, BringUpError> {
        if !(2412..=2472).contains(&frequency) || (frequency - 2412) % 5 != 0 {
            return Err(BringUpError::Policy);
        }
        Self::new(((frequency - 2407) / 5) as u8, Width::Twenty)
    }
    /// A 20 MHz primary in either band: 2.4 GHz as `from_frequency`, or a
    /// 5 GHz channel of `phy::ar9280::channel_5ghz` (AR9280 only; HT40 and
    /// every AR9285 constructor stay 2.4 GHz).
    pub(super) fn from_frequency_dual(frequency: u16) -> Result<Self, BringUpError> {
        match super::phy::ar9280::channel_5ghz(frequency) {
            Some(primary) => Ok(Self {
                primary,
                width: Width::Twenty,
            }),
            None => Self::from_frequency(frequency),
        }
    }
    /// 5 GHz primaries are IEEE channels 36..=165; 2.4 GHz ones 1..=13.
    pub(super) fn is_5ghz(self) -> bool {
        self.primary >= 36
    }
    pub(super) fn primary(self) -> u8 {
        self.primary
    }
    pub(super) fn is_wide(self) -> bool {
        self.width != Width::Twenty
    }
    pub(super) fn control(self) -> u16 {
        if self.is_5ghz() {
            5000 + u16::from(self.primary) * 5
        } else {
            2407 + u16::from(self.primary) * 5
        }
    }
    pub(super) fn center(self) -> u16 {
        match self.width {
            Width::Twenty => self.control(),
            Width::FortyAbove => self.control() + 10,
            Width::FortyBelow => self.control() - 10,
        }
    }
    pub(super) fn extension(self) -> u16 {
        match self.width {
            Width::Twenty => self.control(),
            Width::FortyAbove => self.control() + 20,
            Width::FortyBelow => self.control() - 20,
        }
    }
    pub(super) fn secondary(self) -> Option<u8> {
        match self.width {
            Width::Twenty => None,
            Width::FortyAbove => Some(self.primary + 4),
            Width::FortyBelow => Some(self.primary - 4),
        }
    }
    pub(super) fn twenty(self) -> Self {
        Self {
            width: Width::Twenty,
            ..self
        }
    }
    pub(super) fn span(self) -> (u32, u32) {
        let half = if self.is_wide() { 20 } else { 10 };
        (
            u32::from(self.center()) - half,
            u32::from(self.center()) + half,
        )
    }
    pub(super) fn turbo(self) -> u32 {
        // AR_PHY_FC_HT_EN|SHORT_GI_40|SINGLE_HT_LTF1|WALSH, preserving
        // DAC_FIFO separately. HT40+ sets PRI_CH; never infer from RF center.
        0x3c0
            | match self.width {
                Width::Twenty => 0,
                Width::FortyAbove => 0x14,
                Width::FortyBelow => 4,
            }
    }
    pub(super) fn ht_duration(self, short_gi: bool, air: usize, mcs: u8) -> Option<u32> {
        if mcs > 7 || air > 65535 || short_gi && !self.is_wide() {
            return None;
        }
        let bits = if self.is_wide() {
            [54, 108, 162, 216, 324, 432, 486, 540]
        } else {
            [26, 52, 78, 104, 156, 208, 234, 260]
        };
        let symbols = (u32::try_from(air).ok()? * 8 + 22).div_ceil(bits[usize::from(mcs)]);
        Some(
            36 + if short_gi {
                (symbols * 18).div_ceil(5)
            } else {
                symbols * 4
            },
        )
    }
    pub(super) fn body(self) -> [u8; 4] {
        [
            self.primary,
            if self.is_wide() { 40 } else { 20 },
            self.secondary().unwrap_or(0),
            match self.width {
                Width::Twenty => 0,
                Width::FortyAbove => 1,
                Width::FortyBelow => 3,
            },
        ]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Permission {
    pub(super) country: [u8; 2],
    pub(super) ceiling: u8,
    pub(super) geometry: Geometry,
}
impl Permission {
    pub(super) fn from_domain(
        domain: &RegulatoryDomain,
        geometry: Geometry,
    ) -> Result<Self, BringUpError> {
        if !domain.country_code.iter().all(u8::is_ascii_uppercase) {
            return Err(BringUpError::Policy);
        }
        let (lower, upper) = geometry.span();
        // Bandwidth admission is the shared cfg80211 span test
        // (#4073): a wide channel may cross a rule boundary only
        // through AUTO_BW on both sides (KR/GT/VN regdb shape),
        // instead of the old per-rule `max_bandwidth_mhz < width`
        // single-fit check that refused every such domain.
        let width = if geometry.is_wide() { 40 } else { 20 };
        if !domain.allows_bandwidth(lower, upper, width) {
            return Err(BringUpError::Policy);
        }
        let mut ceiling = 20;
        for rule in &domain.rules {
            if rule.freq_start_mhz >= upper || rule.freq_end_mhz <= lower {
                continue;
            }
            if rule.max_power_dbm < 0
                || rule
                    .flags
                    .intersects(RegFlags::DFS | RegFlags::INDOOR_ONLY | RegFlags::NO_IR)
            {
                return Err(BringUpError::Policy);
            }
            ceiling = ceiling.min(rule.max_power_dbm);
        }
        Ok(Self {
            country: domain.country_code,
            ceiling: ceiling as u8 * 2,
            geometry,
        })
    }
    pub(super) fn current_in(self, domain: &RegulatoryDomain) -> bool {
        Self::from_domain(domain, self.geometry)
            .is_ok_and(|p| p.country == self.country && p.ceiling >= self.ceiling)
    }
}

#[cfg(feature = "kernel-test")]
mod autobw_tests {
    use super::*;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_wireless::reg::RegRule;

    fn rule(start: u32, end: u32, flags: RegFlags) -> RegRule {
        RegRule {
            freq_start_mhz: start,
            freq_end_mhz: end,
            max_bandwidth_mhz: 20,
            max_power_dbm: 20,
            flags,
            dfs_cac_ms: 0,
        }
    }

    /// #4073: HT40 crossing a rule boundary is admitted only when
    /// both rules carry AUTO_BW (the KR/GT/VN regdb shape); without
    /// it the 20 MHz per-rule cap still refuses, and a single
    /// covering rule keeps working.
    fn smoke_ath9k_autobw_span() -> TestResult {
        // Channel 6 HT40+: center 2437, span 2417..2457.
        let geometry = match Geometry::new(6, Width::FortyAbove) {
            Ok(g) => g,
            Err(_) => return TestResult::Fail("geometry"),
        };
        let split = |flags: RegFlags| RegulatoryDomain {
            country_code: *b"KR",
            rules: vec![rule(2400, 2437, flags), rule(2437, 2480, flags)],
        };
        if Permission::from_domain(&split(RegFlags::AUTO_BW), geometry).is_err() {
            return TestResult::Fail("AUTO_BW span refused");
        }
        if Permission::from_domain(&split(RegFlags::empty()), geometry).is_ok() {
            return TestResult::Fail("non-AUTO_BW boundary crossing admitted");
        }
        let single = RegulatoryDomain {
            country_code: *b"US",
            rules: vec![RegRule {
                max_bandwidth_mhz: 40,
                ..rule(2400, 2480, RegFlags::empty())
            }],
        };
        if Permission::from_domain(&single, geometry).is_err() {
            return TestResult::Fail("single covering rule refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/ath9k", smoke_ath9k_autobw_span);
}
