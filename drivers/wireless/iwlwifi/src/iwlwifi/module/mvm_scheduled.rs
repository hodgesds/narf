// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The Gen2 (AX200/AX201) scheduled scan in the module build: the retained
//! API77 owner's idle periodic scan (`mvm_scheduled.rs`) over the `WIFI`
//! host's `ext::SCHED_SCAN` records (`module/scheduled.rs`).
//!
//! Linux: `iwl_mvm_mac_sched_scan_start` -> `iwl_mvm_sched_scan_start`
//! (SCAN_OFFLOAD_UPDATE_PROFILES_CMD, SCAN_REQ_UMAC on the scheduled UID),
//! `iwl_mvm_rx_umac_scan_iter_complete_notif` /
//! `iwl_mvm_rx_scan_match_found` (`ieee80211_sched_scan_results`),
//! `iwl_mvm_rx_umac_scan_complete_notif` (`ieee80211_sched_scan_stopped`)
//! and `iwl_mvm_scan_stop(mvm, IWL_MVM_SCAN_SCHED, true)`. The firmware
//! sequence is the built-in owner's; this file is `mvm_scheduled_device.rs`
//! without its RF authority: the host's request epoch
//! ([`super::super::scheduled::Host`]) replaces the built-in scan generation
//! and cancel flag.
//!
//! As built in (`Device::scan` / `associate`'s `ensure_scheduled_stopped`),
//! a host scan, a join or a close stops a running scheduled scan first;
//! the stop is reported (`iwl_mvm_check_running_scans` stops the other
//! scan type with `notify = true`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_wireless::SchedScanRequest;

use super::super::super::mvm_boot::{self, scheduled::Scheduled, Phase};
use super::super::super::scheduled_wire;
use super::super::kernel::narf_time;
use super::super::scheduled;
use super::{channel_frequency, policy, scan_power, Fence, Radio, State, EBUSY, EINVAL, EIO};

/// A running scheduled scan (`mvm_scheduled_device.rs`'s `Control`).
pub(super) struct Running {
    /// The host request it serves.
    epoch: u64,
    native: Scheduled,
}

/// `Device::scheduled_support` (Gen2): the profile count of the firmware's
/// SCAN_OFFLOAD_UPDATE_PROFILES version (8 for v3, else 11,
/// `iwl_umac_scan_get_max_profiles`), 20 SSIDs, 256 IE octets, two plans of
/// at most 65535 s / 254 iterations, every NVM channel, random address.
pub(super) fn support(max_match_sets: u8, channels: usize) -> narf_wireless::SchedScanSupport {
    narf_wireless::SchedScanSupport {
        max_match_sets,
        max_ssids: 20,
        max_ie_len: 256,
        max_scan_plans: 2,
        max_plan_interval_secs: 65535,
        max_plan_iterations: 254,
        max_frequencies: channels.min(u16::MAX as usize) as u16,
        random_mac: true,
    }
}

impl Radio {
    /// `scheduled_control`'s channel list: the request's frequencies, or
    /// every NVM channel the current domain lets the station receive on.
    pub(super) fn scheduled_channels(&self, request: &SchedScanRequest) -> Result<Vec<u8>, i32> {
        if request.frequencies_mhz.is_empty() {
            let domain = policy().map_err(|_| EIO)?;
            return Ok(self
                .channels
                .iter()
                .copied()
                .filter(|&channel| mvm_boot::passive_channel(&domain, channel))
                .collect());
        }
        let mut channels = Vec::new();
        for &frequency in &request.frequencies_mhz {
            let channel = self
                .channels
                .iter()
                .copied()
                .find(|&ch| channel_frequency(ch) == frequency)
                .ok_or(EINVAL)?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        Ok(channels)
    }

    /// The checks of a START that need no firmware: an idle station (no
    /// association, monitor, close or suspend), no running or pending
    /// request, the channels and the match profiles at the firmware's
    /// profile layout. `Ok` is the request's epoch and channels.
    pub(super) fn scheduled_admit(
        &self,
        request: &SchedScanRequest,
    ) -> Result<(u64, Vec<u8>), i32> {
        if self.monitor.active()
            || self.suspended.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
            || self.link_up()
            || self.connected_bssid().is_some()
        {
            return Err(EBUSY);
        }
        let state = self.state.try_lock().ok_or(EBUSY)?;
        if state.scheduled.is_some() || state.monitor.is_some() {
            return Err(EBUSY);
        }
        // `Operation::StartScheduled` needs a Configured owner; a failed
        // one is restarted by the start (`recover_failed`).
        if state.owner.phase() != Phase::Configured && !state.owner.station_failed() {
            return Err(EBUSY);
        }
        let (maximum, short) = state.owner.scheduled_profile().map_err(|_| EIO)?;
        scheduled_wire::profiles_with_limits(&request.matches, maximum, short)
            .map_err(|_| EINVAL)?;
        drop(state);
        let channels = self.scheduled_channels(request)?;
        if channels.is_empty() || channels.len() > 51 {
            return Err(EINVAL);
        }
        let epoch = self.sched.begin().ok_or(EBUSY)?;
        Ok((epoch, channels))
    }

    /// `Operation::StartScheduled` for the admitted request. A failure ends
    /// the request (`SCHED_SCAN_STOPPED`); a request the host already
    /// stopped is not started.
    pub(super) async fn scheduled_start(
        &self,
        epoch: u64,
        request: SchedScanRequest,
        channels: Vec<u8>,
    ) {
        let mut state = self.state.lock().await;
        if !self.sched.current(epoch) {
            return;
        }
        let (started, lost) = self
            .scheduled_start_locked(&mut state, epoch, request, &channels)
            .await;
        drop(state);
        if lost {
            self.report_loss();
        }
        if !started && self.sched.current(epoch) {
            self.sched.end_epoch(epoch);
            let (opcode, record) = scheduled::stopped_report();
            let _ = self.report(opcode, &record);
        }
    }

    /// `(started, carrier lost)`.
    async fn scheduled_start_locked(
        &self,
        state: &mut State,
        epoch: u64,
        request: SchedScanRequest,
        channels: &[u8],
    ) -> (bool, bool) {
        if state.scheduled.is_some()
            || state.monitor.is_some()
            || self.monitor.active()
            || self.suspended.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
            || self.link_up()
        {
            return (false, false);
        }
        if self.recover(state).await.is_err() || state.owner.phase() != Phase::Configured {
            return (false, false);
        }
        let result = {
            let State { owner, .. } = &mut *state;
            let fence = Fence::Policy {
                channels,
                transmit: false,
            };
            self.fenced(fence, None, async {
                // `scan_power` only for directed probes, as built in.
                let source = if request.probe_ssids.is_empty() {
                    None
                } else {
                    Some(scan_power(owner, channels)?)
                };
                crate::future_heap::build(|| {
                    owner.scheduled_start_using(channels, request, source, policy)
                })
                .await
            })
            .await
        };
        match result {
            Ok(native) => {
                state.scheduled = Some(Box::new(Running { epoch, native }));
                // A STOP during the firmware start: retire at once.
                if !self.sched.current(epoch) {
                    let lost = self.scheduled_retire(state).await;
                    return (true, lost);
                }
                (true, false)
            }
            Err(error) => {
                super::netdev::log(format_args!("scheduled scan start failed: {error}"));
                let lost = self.settle(state, true).await;
                (false, lost)
            }
        }
    }

    /// `execute_scheduled_stop`: SCAN_ABORT_UMAC of the scheduled UID and
    /// its terminal notification. A failed stop leaves the station terminal
    /// (restarted before the next operation). `true`: carrier was lost.
    pub(super) async fn scheduled_retire(&self, state: &mut State) -> bool {
        if state.scheduled.take().is_none() {
            return false;
        }
        let result = {
            let State { owner, .. } = &mut *state;
            self.fenced(Fence::Source, None, owner.scheduled_stop())
                .await
        };
        self.settle(state, result.is_err()).await
    }

    /// `ensure_scheduled_stopped` before a host scan, join, close or system
    /// sleep: the running scan stops, and a host request it served is
    /// reported stopped.
    pub(super) async fn scheduled_end(&self, state: &mut State) -> bool {
        let Some(epoch) = state.scheduled.as_ref().map(|running| running.epoch) else {
            return false;
        };
        let lost = self.scheduled_retire(state).await;
        if self.sched.current(epoch) {
            self.sched.end_epoch(epoch);
            reports_now(self, &[scheduled::stopped_report()]);
        }
        lost
    }

    /// `scheduled_tick`: while the scan runs the service polls only it. Its
    /// matches are published under the scan's receive fence; a firmware
    /// completion ends the request; a request the host dropped is retired;
    /// a failed poll fails the station and ends the request.
    pub(super) async fn scheduled_step(
        &self,
        state: &mut State,
        reports: &mut Vec<super::station_ext::Report>,
    ) -> bool {
        let Some(epoch) = state.scheduled.as_ref().map(|running| running.epoch) else {
            return false;
        };
        if !self.sched.current(epoch) {
            return self.scheduled_retire(state).await;
        }
        let copied_after = narf_time::now_cycles();
        let result = {
            let State {
                owner, scheduled, ..
            } = &mut *state;
            let Some(running) = scheduled.as_deref_mut() else {
                return false;
            };
            self.source
                .invoke(|| owner.scheduled_poll(&mut running.native, &policy()?, copied_after))
        };
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                super::netdev::log(format_args!("scheduled scan failed: {error}"));
                state.scheduled = None;
                state.owner.station_fail();
                let _ = state.owner.suspend_transport().await;
                self.sched.end_epoch(epoch);
                reports.push(scheduled::stopped_report());
                return self.settle(state, true).await;
            }
        };
        state.scan_time = report.oldest;
        if report.stopped {
            // `iwl_mvm_rx_umac_scan_complete_notif`: the owner is
            // Configured again.
            state.scheduled = None;
            self.sched.end_epoch(epoch);
            reports.push(scheduled::stopped_report());
            return false;
        }
        if let Some(results) = report.results {
            // The built-in `Delivery`: published only while the scan's
            // channels and probe qualification still hold.
            let published = state.scheduled.as_ref().is_some_and(|running| {
                policy()
                    .and_then(|domain| running.native.fence().invoke(&domain, || Ok(())))
                    .is_ok()
            });
            if published {
                *self.last_scan.lock() = results.iter().map(|(bss, _)| bss.clone()).collect();
                reports.extend(scheduled::results_reports(&results));
            }
        }
        false
    }
}

/// Reports sent outside the service's batch.
fn reports_now(radio: &Radio, reports: &[(u32, Vec<u8>)]) {
    for (opcode, record) in reports {
        let _ = radio.report(*opcode, record);
    }
}
