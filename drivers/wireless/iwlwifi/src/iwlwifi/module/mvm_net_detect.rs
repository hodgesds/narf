// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! WoWLAN net-detect of the module's Gen2 (AX200/AX201) radio:
//! `mvm_device`'s `Operation::NetDetectSuspend` (mvm_d3_device.rs) over the
//! retained owner's `net_detect_suspend` (mvm_net_detect.rs).
//!
//! Linux: `__iwl_mvm_suspend` without an AP station and with `nd_config`
//! -> `iwl_mvm_netdetect_config` (stop a running scheduled scan, start the
//! net-detect scan with SCAN_OFFLOAD_UPDATE_PROFILES / SCAN_REQ_UMAC, then
//! D3_CONFIG_CMD, "must be last"); the resume half is the owner's
//! `net_detect_resume` (`iwl_mvm_query_netdetect_reasons`,
//! `iwl_mvm_scan_stop(NETDETECT)`), run by `wowlan_resume`.
use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use narf_wireless::NetDetectConfig;

use super::{policy, scan_power, Fence, Radio, State};

impl Radio {
    /// System suspend of an unassociated station with `nd_config`: leave
    /// the BSS with the ordinary close (which also ends a scheduled scan),
    /// then the net-detect D3 entry under the passive channel-policy fence.
    /// An error aborts the suspend.
    pub(super) async fn net_detect_suspend(
        &self,
        request: NetDetectConfig,
    ) -> Result<(), &'static str> {
        if self.disassociate().await.is_err() {
            self.suspended.store(false, Ordering::Release);
            return Err("MVM net-detect could not leave the BSS");
        }
        // `net_detect_channels`.
        let Ok(channels) = self.scheduled_channels(&request) else {
            self.suspended.store(false, Ordering::Release);
            return Err("MVM net-detect frequency outside NVM");
        };
        let mut state = self.state.lock().await;
        state.pending = None;
        state.scan_time = None;
        let result = {
            let State { owner, .. } = &mut *state;
            let fence = Fence::Policy {
                channels: &channels,
                transmit: false,
            };
            self.fenced(fence, None, async {
                let source = if request.probe_ssids.is_empty() {
                    None
                } else {
                    Some(scan_power(owner, &channels)?)
                };
                crate::future_heap::build(|| {
                    owner.net_detect_suspend(&channels, request, source, policy)
                })
                .await
            })
            .await
        };
        match result {
            Ok(scan) => {
                // `mvm->nd_channels` / `nd_match_sets` for the resume
                // report; the port is closed with the D3 hand-off.
                state.d3_scan = Some(Box::new(scan));
                self.retire_port();
                *self.fence.lock() = None;
                self.wowlan.set_in_d3(true);
                Ok(())
            }
            Err(error) => {
                super::netdev::log(format_args!("net-detect suspend failed: {error}"));
                let lost = self.settle(&mut state, true).await;
                drop(state);
                if lost {
                    self.report_loss();
                }
                self.suspended.store(false, Ordering::Release);
                Err("MVM net-detect suspend did not enter D3")
            }
        }
    }
}
