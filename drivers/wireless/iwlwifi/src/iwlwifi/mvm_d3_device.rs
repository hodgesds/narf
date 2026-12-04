// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201) WoWLAN net-detect glue of the native interface:
//! `mvm/d3.c::__iwl_mvm_suspend` for an unassociated vif with
//! `wowlan->nd_config` (`iwl_mvm_netdetect_config`), reusing the scheduled
//! scan owner (§3.55) inside D3.
use super::*;

/// One net-detect D3 entry: the validated wake configuration and the scan
/// channels the request resolves to (`mvm->nd_channels`).
pub(super) struct NetDetect {
    pub wake: super::super::mvm_d3::Wake,
    pub channels: Vec<u8>,
}

impl Device {
    /// cfg80211 parses `nd_config` with the wiphy's scheduled-scan limits
    /// (`nl80211_parse_sched_scan`) and `wowlan->max_nd_match_sets`.
    pub(super) fn net_detect_limits(&self) -> Option<narf_wireless::SchedScanSupport> {
        let matches = self.wowlan_support()?.net_detect_max_match_sets;
        let support = self.scheduled_support()?;
        (matches != 0).then_some(narf_wireless::SchedScanSupport {
            max_match_sets: matches,
            ..support
        })
    }

    /// `nd_config->channels`: the requested frequencies, else every NVM
    /// channel the current host policy lets this station receive on.
    pub(super) fn net_detect_channels(
        &self,
        request: &narf_wireless::NetDetectConfig,
    ) -> Result<Vec<u8>, &'static str> {
        if request.frequencies_mhz.is_empty() {
            let domain = (self.environment.policy)()?;
            return Ok(self
                .channels
                .iter()
                .copied()
                .filter(|&channel| super::super::mvm_boot::passive_channel(&domain, channel))
                .collect());
        }
        let mut channels = Vec::new();
        for &frequency in &request.frequencies_mhz {
            let channel = self
                .channels
                .iter()
                .copied()
                .find(|&ch| super::channel_frequency(ch) == frequency)
                .ok_or("MVM net-detect frequency outside NVM")?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        Ok(channels)
    }

    /// `iwl_mvm_netdetect_config` + D3 entry: stop a running scheduled scan
    /// ("in practice this doesn't seem to work properly"), start the
    /// net-detect scan, then D3_CONFIG_CMD and the D3 transport.
    pub(super) async fn execute_net_detect(
        &self,
        owner: &mut Owner,
        slot: &mut Option<scheduled::Control>,
        d3_scan: &mut Option<Box<super::super::mvm_boot::scheduled::Scheduled>>,
        detect: Box<NetDetect>,
    ) -> Result<Outcome, &'static str> {
        crate::future_heap::build(|| self.execute_scheduled_stop(owner, slot)).await?;
        let request = detect
            .wake
            .net_detect
            .as_deref()
            .cloned()
            .ok_or("MVM net-detect configuration absent")?;
        let source = if request.probe_ssids.is_empty() {
            None
        } else {
            Some((self.environment.scan_power)(owner, &detect.channels)?)
        };
        let scan = owner
            .net_detect_suspend(&detect.channels, request, source, || {
                (self.environment.policy)()
            })
            .await?;
        *d3_scan = Some(Box::new(scan));
        Ok(Outcome::Done)
    }
}
