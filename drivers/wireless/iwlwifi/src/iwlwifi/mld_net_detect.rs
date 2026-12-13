// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 WoWLAN net-detect of the MLD-API station interface: an unassociated
//! station's scheduled scan, run by firmware in D3, wakes the host when a
//! match set is seen. AX210 API89 follows `mvm/d3.c`
//! (`iwl_mvm_netdetect_config`, `iwl_mvm_d3_notif_wait`,
//! `iwl_mvm_nd_match_info_handler`, `iwl_mvm_query_netdetect_reasons`,
//! `iwl_mvm_scan_stop(IWL_MVM_SCAN_NETDETECT)`); Bz/Sc follow `mld/d3.c`
//! (`iwl_mld_netdetect_config`, `iwl_mld_wait_d3_notif` with
//! `IWL_D3_ND_MATCH_INFO` expected, `iwl_mld_netdetect_match_info_handler`,
//! `iwl_mld_process_netdetect_res`). The scan is the Gen3 scheduled-scan
//! firmware start (sc_scheduled.rs); D3 entry and exit are those of the
//! associated WoWLAN (§3.124, §3.125). The D3 framing over the transport
//! is shared with iwlwifi.ko (mld_net_detect_d3.rs).
use super::super::super::mld_d3;
use super::super::super::mld_net_detect_d3 as nd;
pub(super) use super::super::super::mld_net_detect_d3::NetDetect;
use super::super::super::mvm_d3 as d3;
use super::super::super::scheduled_wire as wire;
use super::*;

impl Device {
    /// cfg80211 parses `nd_config` with the wiphy's scheduled-scan limits
    /// (`nl80211_parse_sched_scan`) and `wowlan->max_nd_match_sets`.
    pub(in crate::iwlwifi::device) fn net_detect_limits_gen3(
        &self,
    ) -> Option<narf_wireless::SchedScanSupport> {
        let matches = self.wowlan_support_gen3()?.net_detect_max_match_sets;
        (matches != 0).then(|| narf_wireless::SchedScanSupport {
            max_match_sets: matches,
            ..self.scheduled_support()
        })
    }

    /// `__iwl_mvm_suspend` / `iwl_mld_wowlan_suspend` for an unassociated
    /// station with `nd_config`: stop a running scheduled scan ("in
    /// practice this doesn't seem to work properly"), start the net-detect
    /// scan with the same commands, then D3_CONFIG_CMD ("must be last") and
    /// the D3 transport. Linux sends no WOWLAN_CONFIGURATION, patterns or
    /// offloads for it. `Ok(false)`: the ordinary suspend runs.
    pub(super) async fn net_detect_suspend(
        &self,
        api: &mld_d3::Api,
        request: narf_wireless::NetDetectConfig,
    ) -> Result<bool, WirelessError> {
        let mut state = self.state.lock().await;
        if state.connection.is_some()
            || state.mlme.is_some()
            || state.hardware.p2p_started()
            || state.needs_reset
            || state.hardware.is_failed()
        {
            return Ok(false);
        }
        if state.scheduled.is_some() && self.retire_scheduled(&mut state).await.is_err() {
            return Err(WirelessError::HardwareError);
        }
        // The structural preflight of the scheduled start, before any
        // native mutation.
        let channels = self
            .scheduled_channels(&request)
            .map_err(|_| WirelessError::InvalidArgs)?;
        let local = self
            .scheduled_address(&request)
            .map_err(|_| WirelessError::InvalidArgs)?;
        let profile = wire::profiles(&request.matches).map_err(|_| WirelessError::InvalidArgs)?;
        let version = state
            .hardware
            .version(1, 0xd)
            .ok_or(WirelessError::NotSupported)?
            .0;
        wire::request_channels(
            version,
            &channels,
            &alloc::vec![false; channels.len()],
            local,
            self.phy,
            &request,
        )
        .map_err(|_| WirelessError::InvalidArgs)?;
        // A cancelled entry leaves this set: the pump repairs it.
        state.needs_reset = true;
        state.stop_completed = false;
        let d3_config = nd::d3_config(api.op);
        let result = {
            let hw = &mut state.hardware;
            crate::future_heap::build(|| async {
                self.scheduled_firmware_start(
                    hw, &channels, &request, local, &profile, version, None,
                )
                .await?;
                hw.command(0, d3::D3_CONFIG_CMD, &d3_config).await?;
                hw.d3_suspend().await
            })
            .await
        };
        if result.is_err() {
            self.stop_locked(&mut state).await;
            return Err(WirelessError::HardwareError);
        }
        state.needs_reset = false;
        *self.wowlan.net_detect.lock() = Some(Box::new(NetDetect {
            channels,
            matches: request.matches,
        }));
        self.wowlan.in_d3.store(true, Ordering::Release);
        self.suspended.store(true, Ordering::Release);
        Ok(true)
    }

    /// The net-detect half of `iwl_mvm_resume` / `iwl_mld_wowlan_resume`.
    /// True: the idle station continues without a restart (the scan is
    /// stopped); false: the caller restarts.
    pub(super) async fn net_detect_resume(&self, detect: Box<NetDetect>) -> bool {
        let api = self.wowlan.capable();
        let mut state = self.state.lock().await;
        let result = match api {
            Some(api) => {
                let hw = &mut state.hardware;
                crate::future_heap::build(|| nd::exit(hw, &api, &detect)).await
            }
            None => Err("Gen3 net-detect resume without its D3 surface"),
        };
        self.wowlan.in_d3.store(false, Ordering::Release);
        match result {
            Ok((report, keep)) => {
                // cfg80211_report_wowlan_wakeup (net-detect results).
                narf_wireless::nl80211::report_wowlan_wakeup(
                    self.name(),
                    report.cfg80211().as_ref(),
                );
                *self.wowlan.wakeup.lock() = Some(report);
                if !keep {
                    state.hardware.fail();
                }
                keep
            }
            Err(_) => {
                *self.wowlan.wakeup.lock() = None;
                state.hardware.fail();
                false
            }
        }
    }
}
