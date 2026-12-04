// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Scheduled scan in the module build: the `WIFI` host's `ext::SCHED_SCAN`
//! records (`narf_wireless::module_wire`) for the built-in owners'
//! firmware sequence.
//!
//! Linux: `iwl_mvm_mac_sched_scan_start` / `iwl_mld_mac80211_sched_scan_start`
//! (`iwl_*_sched_scan_start`: SCAN_OFFLOAD_UPDATE_PROFILES and SCAN_REQ_UMAC
//! on the scheduled UID), `iwl_*_rx_scan_match_found` /
//! `iwl_*_rx_scan_complete` (`ieee80211_sched_scan_results` /
//! `ieee80211_sched_scan_stopped`), and `iwl_*_scan_stop(SCHED)`. The
//! firmware steps are the built-in ones (`scheduled_start.rs`); this file
//! holds the module's request state and the record encoding.
//!
//! Module scope: an idle station only. The built-in MLD consumer also scans
//! beside a serving link; its RF authority (`mld_policy::ScanAuthority`)
//! is bound to the built-in device, so the module refuses a start while
//! associated, as mvm does for every idle-only firmware.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_wireless::module_wire as wire;
use narf_wireless::{BssInfo, SchedScanRequest, SchedScanSupport};

use super::super::native_band::Channel;

/// A running scheduled scan (`state.scheduled` built in).
pub(super) struct Owner {
    /// The host request this owner serves ([`Host::current`]).
    pub epoch: u64,
    pub request: SchedScanRequest,
    pub channels: Vec<Channel>,
    /// What the scan found since the start (`owner.results`).
    pub results: Vec<(BssInfo, Vec<u8>)>,
}

/// The netdev's scheduled-scan request state. `wanted` is the epoch of the
/// request the host currently holds (0: none): a START takes a new one, a
/// STOP clears it, so a start that has not run yet, or a scan that outlived
/// its request, is retired instead of reported.
pub(super) struct Host {
    pub support: Option<SchedScanSupport>,
    wanted: AtomicU64,
    next: AtomicU64,
}

impl Host {
    pub fn boxed(support: Option<SchedScanSupport>) -> Box<Self> {
        Box::new(Self {
            support,
            wanted: AtomicU64::new(0),
            next: AtomicU64::new(0),
        })
    }

    /// The limits, reported once after `REGISTER_WIPHY`.
    pub fn support_report(&self) -> Option<(u32, Vec<u8>)> {
        let support = self.support?;
        // `sched_scan_pass_all` built in: a request without match sets
        // reports every BSS.
        Some((
            wire::OP_SCHED_SCAN_SUPPORT,
            wire::encode_sched_scan_support(&support, true).to_vec(),
        ))
    }

    /// A new host request: its epoch. `None` while one is held.
    pub fn begin(&self) -> Option<u64> {
        if self.wanted.load(Ordering::Acquire) != 0 {
            return None;
        }
        let epoch = self.next.fetch_add(1, Ordering::AcqRel).checked_add(1)?;
        self.wanted
            .compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(epoch)
    }

    /// The host stopped its request (or the module ended it).
    pub fn end(&self) {
        self.wanted.store(0, Ordering::Release);
    }

    /// Retire only the given request (a module-side end).
    pub fn end_epoch(&self, epoch: u64) {
        let _ = self
            .wanted
            .compare_exchange(epoch, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn current(&self, epoch: u64) -> bool {
        epoch != 0 && self.wanted.load(Ordering::Acquire) == epoch
    }
}

/// The Gen3 limits (`iwl_mvm_mac_setup_register` / `iwl_mld_hw_set_*`:
/// 8 match sets (`IWL_SCAN_MAX_PROFILES_V2`), 20 SSIDs, 256 IE octets
/// (the SCAN_REQ_UMAC probe template), two plans of at most 65535 s / 254
/// iterations, random address), as built in (`Device::scheduled_support`).
pub(super) fn gen3_support(channels: usize) -> SchedScanSupport {
    SchedScanSupport {
        max_match_sets: 8,
        max_ssids: 20,
        max_ie_len: 256,
        max_scan_plans: 2,
        max_plan_interval_secs: 65535,
        max_plan_iterations: 254,
        max_frequencies: channels.min(u16::MAX as usize) as u16,
        random_mac: true,
    }
}

/// The publication of what the scan found: each BSS as
/// `SCHED_SCAN_RESULT`, then `SCHED_SCAN_RESULTS`.
pub(super) fn results_reports(results: &[(BssInfo, Vec<u8>)]) -> Vec<(u32, Vec<u8>)> {
    let mut reports: Vec<(u32, Vec<u8>)> = results
        .iter()
        .map(|(bss, ies)| {
            (
                wire::OP_SCHED_SCAN_RESULT,
                super::netdev::encode_scan_result(bss, ies),
            )
        })
        .collect();
    reports.push((wire::OP_SCHED_SCAN_RESULTS, Vec::new()));
    reports
}

/// `SCHED_SCAN_STOPPED`.
pub(super) fn stopped_report() -> (u32, Vec<u8>) {
    (wire::OP_SCHED_SCAN_STOPPED, Vec::new())
}
