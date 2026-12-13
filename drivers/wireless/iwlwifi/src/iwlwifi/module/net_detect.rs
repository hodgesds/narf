// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! WoWLAN net-detect of the module's Gen3 radio (`mld_net_detect.rs` built
//! in): an unassociated station's scheduled scan, run by firmware in D3,
//! wakes the host when a match set is seen.
//!
//! Linux: `__iwl_mvm_suspend` ("if we're not associated, this must be
//! netdetect") -> `iwl_mvm_netdetect_config` for AX210 API89, and
//! `iwl_mld_wowlan_suspend` -> `iwl_mld_netdetect_config` for Bz/Sc: stop
//! a running scheduled scan, start the net-detect scan with the scheduled
//! scan's commands (SCAN_OFFLOAD_UPDATE_PROFILES, SCAN_REQ_UMAC), then
//! D3_CONFIG_CMD ("must be last") and the D3 transport. No
//! WOWLAN_CONFIGURATION, patterns or offloads are sent. The resume is
//! `mld_net_detect_d3::exit` (shared with the built-in device).
use alloc::boxed::Box;

use narf_wireless::{NetDetectConfig, WirelessError};

use super::super::super::mld_d3;
use super::super::super::mld_net_detect_d3::{self as nd, NetDetect};
use super::super::super::mvm_d3 as d3;
use super::super::super::{scheduled_start, scheduled_wire};
use super::super::scheduled;
use super::{wowlan, Radio, State};

impl Radio {
    /// `Device::net_detect_suspend`: `Ok(false)` when the ordinary suspend
    /// runs instead (an association, a monitor listener, or a station that
    /// needs a restart); `Err`: D3 entry failed, the transport is stopped
    /// and the suspend aborts.
    pub(super) async fn net_detect_suspend(
        &self,
        api: &mld_d3::Api,
        request: NetDetectConfig,
    ) -> Result<bool, WirelessError> {
        let mut state = self.state.lock().await;
        if state.connection.is_some()
            || state.monitor.is_some()
            || self.monitor.active()
            || state.needs_reset
            || state.hardware.is_failed()
        {
            return Ok(false);
        }
        // "in practice this doesn't seem to work properly": a running
        // scheduled scan stops first, and its request ends.
        if let Some(epoch) = state.scheduled.as_ref().map(|owner| owner.epoch) {
            self.retire_scheduled(&mut state).await;
            self.sched.end_epoch(epoch);
            let (opcode, record) = scheduled::stopped_report();
            let _ = self.report(opcode, &record);
            if state.needs_reset || state.hardware.is_failed() {
                return Err(WirelessError::HardwareError);
            }
        }
        // The structural preflight of the scheduled start, before any
        // native mutation.
        let channels = scheduled_start::channels(&self.channels, &self.six_channels, &request)
            .map_err(|_| WirelessError::InvalidArgs)?;
        let local =
            scheduled_start::address(self.mac, &request).map_err(|_| WirelessError::InvalidArgs)?;
        let profile =
            scheduled_wire::profiles(&request.matches).map_err(|_| WirelessError::InvalidArgs)?;
        let version = state
            .hardware
            .version(1, 0xd)
            .ok_or(WirelessError::NotSupported)?
            .0;
        scheduled_wire::request_channels(
            version,
            &channels,
            &alloc::vec![false; channels.len()],
            local,
            self.phy,
            &request,
        )
        .map_err(|_| WirelessError::InvalidArgs)?;
        state.needs_reset = true;
        state.stop_completed = false;
        let d3_config = nd::d3_config(api.op);
        let result = {
            let hw = &mut state.hardware;
            crate::future_heap::build(|| async {
                scheduled_start::firmware_start(
                    hw,
                    &self.policy,
                    self.phy,
                    &channels,
                    &request,
                    local,
                    &profile,
                    version,
                    None,
                )
                .await?;
                hw.command(0, d3::D3_CONFIG_CMD, &d3_config).await?;
                hw.d3_suspend().await
            })
            .await
        };
        if result.is_err() {
            super::log(format_args!("net-detect D3 entry failed"));
            state.hardware.clear_rf_policy();
            let _ = self.stop_locked(&mut state).await;
            return Err(WirelessError::HardwareError);
        }
        state.needs_reset = false;
        state.net_detect = Some(Box::new(NetDetect {
            channels,
            matches: request.matches,
        }));
        self.wowlan.set_in_d3(true);
        Ok(true)
    }

    /// `Device::net_detect_resume`: `true` when the idle station continues
    /// without a restart (the scan is stopped); `false`: the caller
    /// restarts.
    pub(super) async fn net_detect_resume(
        &self,
        state: &mut State,
        detect: Box<NetDetect>,
    ) -> bool {
        let result = match self.wowlan_api {
            Some(api) => {
                let hw = &mut state.hardware;
                crate::future_heap::build(|| nd::exit(hw, &api, &detect)).await
            }
            None => Err("Gen3 net-detect resume without its D3 surface"),
        };
        self.wowlan.set_in_d3(false);
        state.hardware.clear_rf_policy();
        match result {
            Ok((report, keep)) => {
                // cfg80211_report_wowlan_wakeup (net-detect results).
                if let Some((opcode, record)) = wowlan::wowlan_wakeup(&report) {
                    let _ = self.report(opcode, &record);
                }
                self.wowlan.set_wakeup_report(Some(report));
                if !keep {
                    state.hardware.fail();
                }
                keep
            }
            Err(_) => {
                self.wowlan.set_wakeup_report(None);
                state.hardware.fail();
                false
            }
        }
    }
}
