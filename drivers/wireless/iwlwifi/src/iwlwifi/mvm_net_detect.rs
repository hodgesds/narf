// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2/API77 WoWLAN net-detect: Linux `mvm/d3.c::iwl_mvm_netdetect_config`
//! (an unassociated vif's scheduled scan run by firmware in D3) and the
//! resume half of `__iwl_mvm_resume` (`iwl_mvm_scan_stop(NETDETECT)`,
//! `iwl_mvm_nd_match_info_handler`, `iwl_mvm_query_netdetect_reasons`). The
//! scan is the retained API77 scheduled-scan owner (§3.55); only its D3
//! framing is here.
use super::super::mvm_d3 as d3;
use super::power::TxPowerSource;
use super::{Owner, Phase};
use narf_wireless::{reg::RegulatoryDomain, SchedScanRequest};

/// `WIDE_ID(SCAN_GROUP, OFFLOAD_MATCH_INFO_NOTIF)`.
const SCAN_GROUP: u8 = 0x6;
const OFFLOAD_MATCH_INFO_NOTIF: u8 = 0xfc;

impl Owner {
    /// `__iwl_mvm_suspend` without an AP station and with `nd_config`. The
    /// returned scan (`mvm->nd_channels`, `nd_match_sets`) is retained by
    /// the caller for the resume report; on an error the Scanning owner is
    /// failed and stopped by the caller.
    pub(in crate::iwlwifi) async fn net_detect_suspend(
        &mut self,
        channels: &[u8],
        request: SchedScanRequest,
        source: Option<TxPowerSource>,
        policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<super::scheduled::Scheduled, &'static str> {
        if self.phase != Phase::Configured {
            return Err("MVM net-detect requires an idle configured owner");
        }
        self.wowlan_api()?;
        let scheduled = self
            .scheduled_start_using(channels, request, source, policy)
            .await?;
        // "must be last -- this switches firmware state"
        self.hardware
            .command(0, d3::D3_CONFIG_CMD, &d3::d3_config())
            .await?;
        crate::future_heap::build(|| self.hardware.d3_suspend()).await?;
        Ok(scheduled)
    }

    /// The net-detect half of `__iwl_mvm_resume`. `Ok(keep: true)` means
    /// the idle owner is Configured again with the scan stopped; anything
    /// else restarts.
    pub(in crate::iwlwifi) async fn net_detect_resume(
        &mut self,
        scan: super::scheduled::Scheduled,
    ) -> Result<super::wowlan::Resumed, &'static str> {
        if self.phase != Phase::Scanning {
            return Err("MVM net-detect resume without its scan");
        }
        let (status, _, reset) = self.wowlan_notifications().await?;
        // Notification-based results (WOWLAN_INFO v1): the match info counts
        // only when it arrived before the D3 wait completed.
        let info = self
            .hardware
            .notifications
            .iter()
            .position(|p| {
                p.header.group_id == SCAN_GROUP && p.header.cmd == OFFLOAD_MATCH_INFO_NOTIF
            })
            .and_then(|at| self.hardware.notifications.remove(at))
            .and_then(|packet| {
                let profiles = usize::from(self.wowlan_api().ok()?.nd_profiles);
                d3::parse_match_info(&packet.payload, profiles).ok()
            });
        let (channels, matches) = scan.net_detect_target();
        let frequencies: alloc::vec::Vec<u32> = channels
            .iter()
            .map(|&channel| match channel {
                14 => 2484,
                1..=13 => 2407 + u32::from(channel) * 5,
                _ => 5000 + u32::from(channel) * 5,
            })
            .collect();
        let report = d3::report_net_detect(&status, info.as_ref(), matches, &frequencies);
        // `iwl_mvm_scan_stop(mvm, IWL_MVM_SCAN_NETDETECT, false)` unless a
        // reset is required; a failure keeps `ret` and restarts.
        let keep = !reset && self.scheduled_stop().await.is_ok();
        Ok(super::wowlan::Resumed {
            report,
            keep,
            rekey_replay: None,
            idle: true,
        })
    }
}
