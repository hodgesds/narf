// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth mgmt advertising-instance registry (#4064).
//!
//! READ_EXT_INFO and SET_PHY landed; ADD_ADVERTISING /
//! REMOVE_ADVERTISING / READ_ADV_FEATURES / GET_ADV_SIZE_INFO
//! still need the instance registry behind them. This module is
//! that registry in Linux `net/bluetooth/mgmt.c` terms: instance
//! ID allocation, advertising/scan-response data length caps,
//! timeout/duration accounting, and the READ_ADV_FEATURES
//! response fields. Wiring the mgmt opcodes to the GAP ext-adv
//! sets remains the remainder.

use alloc::vec::Vec;

/// Legacy advertising data cap.
pub const MAX_LEGACY_ADV_LEN: usize = 31;
/// Extended advertising data cap the controller reports here.
pub const MAX_EXT_ADV_LEN: usize = 1650;
/// Most instances the registry tracks.
pub const MAX_INSTANCES: usize = 16;

/// One advertising instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvInstance {
    /// Instance ID (1-based; 0 is the global instance).
    pub id: u8,
    /// Advertising data length.
    pub adv_len: usize,
    /// Scan response data length.
    pub scan_rsp_len: usize,
    /// Timeout seconds (0 = no timeout).
    pub timeout_s: u16,
    /// Duration seconds (0 = advertise until removed).
    pub duration_s: u16,
    /// Seconds elapsed since the instance started.
    pub elapsed_s: u32,
}

impl AdvInstance {
    /// Has the instance expired (timeout or duration reached)?
    pub fn expired(&self) -> bool {
        (self.timeout_s > 0 && self.elapsed_s >= u32::from(self.timeout_s))
            || (self.duration_s > 0 && self.elapsed_s >= u32::from(self.duration_s))
    }
}

/// The instance registry.
#[derive(Clone, Debug, Default)]
pub struct AdvRegistry {
    instances: Vec<AdvInstance>,
    max_instances: usize,
}

impl AdvRegistry {
    /// Registry with the controller's instance capacity.
    pub fn new(max_instances: usize) -> Self {
        Self {
            instances: Vec::new(),
            max_instances: max_instances.min(MAX_INSTANCES),
        }
    }

    /// Add an instance; returns its ID. Refuses when full, when
    /// data exceeds the extended cap, or when legacy-sized data
    /// is required but exceeded (`legacy_only`).
    pub fn add(
        &mut self,
        adv_len: usize,
        scan_rsp_len: usize,
        timeout_s: u16,
        duration_s: u16,
        legacy_only: bool,
    ) -> Option<u8> {
        let cap = if legacy_only {
            MAX_LEGACY_ADV_LEN
        } else {
            MAX_EXT_ADV_LEN
        };
        if adv_len > cap || scan_rsp_len > cap {
            return None;
        }
        if self.instances.len() >= self.max_instances {
            return None;
        }
        let id = (1..=u8::MAX).find(|id| !self.instances.iter().any(|i| i.id == *id))?;
        self.instances.push(AdvInstance {
            id,
            adv_len,
            scan_rsp_len,
            timeout_s,
            duration_s,
            elapsed_s: 0,
        });
        Some(id)
    }

    /// Remove an instance by ID (0 removes all, per mgmt).
    /// Returns how many were removed.
    pub fn remove(&mut self, id: u8) -> usize {
        if id == 0 {
            let n = self.instances.len();
            self.instances.clear();
            return n;
        }
        let before = self.instances.len();
        self.instances.retain(|i| i.id != id);
        before - self.instances.len()
    }

    /// Advance time; expired instances are removed and their IDs
    /// returned for the mgmt advertising-removed event.
    pub fn tick(&mut self, seconds: u32) -> Vec<u8> {
        for i in &mut self.instances {
            i.elapsed_s = i.elapsed_s.saturating_add(seconds);
        }
        let expired: Vec<u8> = self
            .instances
            .iter()
            .filter(|i| i.expired())
            .map(|i| i.id)
            .collect();
        self.instances.retain(|i| !i.expired());
        expired
    }

    /// Active instances.
    pub fn instances(&self) -> &[AdvInstance] {
        &self.instances
    }
}

/// `READ_ADV_FEATURES` response fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvFeatures {
    /// Supported instance count.
    pub max_instances: u8,
    /// Remaining instance slots.
    pub remaining_instances: u8,
    /// Max advertising data length.
    pub max_adv_len: u16,
    /// Max scan response length.
    pub max_scan_rsp_len: u16,
    /// Max name length.
    pub max_name_len: u16,
    /// Minimum TX power dBm.
    pub min_tx_power: i8,
    /// Maximum TX power dBm.
    pub max_tx_power: i8,
}

impl AdvRegistry {
    /// The READ_ADV_FEATURES answer for this registry.
    pub fn features(&self) -> AdvFeatures {
        AdvFeatures {
            max_instances: u8::try_from(self.max_instances).unwrap_or(0),
            remaining_instances: u8::try_from(self.max_instances - self.instances.len())
                .unwrap_or(0),
            max_adv_len: u16::try_from(MAX_EXT_ADV_LEN).unwrap_or(0),
            max_scan_rsp_len: u16::try_from(MAX_EXT_ADV_LEN).unwrap_or(0),
            max_name_len: 248,
            min_tx_power: -127,
            max_tx_power: 20,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_remove_and_capacity() {
        let mut r = AdvRegistry::new(2);
        assert_eq!(r.add(20, 10, 0, 0, true), Some(1));
        assert_eq!(r.add(20, 10, 0, 0, true), Some(2));
        assert_eq!(r.add(20, 10, 0, 0, true), None, "full");
        assert_eq!(r.remove(1), 1);
        assert_eq!(r.add(20, 10, 0, 0, true), Some(1), "id reused");
        assert_eq!(r.remove(0), 2, "remove all");
        assert!(r.instances().is_empty());
    }

    #[test]
    fn length_caps() {
        let mut r = AdvRegistry::new(4);
        assert_eq!(r.add(32, 0, 0, 0, true), None, "legacy cap");
        assert!(r.add(32, 0, 0, 0, false).is_some(), "extended ok");
        assert_eq!(r.add(MAX_EXT_ADV_LEN + 1, 0, 0, 0, false), None);
    }

    #[test]
    fn expiry_and_features() {
        let mut r = AdvRegistry::new(4);
        let id = r.add(10, 0, 30, 0, true).expect("id");
        r.add(10, 0, 0, 0, true).expect("id2");
        assert_eq!(r.tick(31), [id]);
        assert_eq!(r.instances().len(), 1);
        let f = r.features();
        assert_eq!(f.max_instances, 4);
        assert_eq!(f.remaining_instances, 3);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_adv_instances() -> TestResult {
        let mut r = AdvRegistry::new(2);
        if r.add(10, 0, 0, 0, true) != Some(1) || r.features().remaining_instances != 1 {
            return TestResult::Fail("adv instance registry wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/mgmt", smoke_adv_instances);
}
