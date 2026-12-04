// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 FTM initiator frontend (ftm_initiator.rs) for the AX210 family
//! Linux drives with mvm (`iwl_mvm_start_pmsr` / `iwl_mvm_abort_pmsr`,
//! the LOCATION_GROUP RX handlers, `iwl_mvm_ftm_restart` on a firmware
//! restart). A managed (station) netdev measures associated or not: while
//! associated the AP station and MAC 0 name the BSS, unassociated the
//! firmware is brought up as the scan path does and ranges off-channel on
//! its own schedule, as in Linux. Bz/Sc (mld) are not advertised.
use super::super::ftm_initiator::{
    command_status, range_request, Firmware, Initiator, EBUSY, EINVAL, EIO, EOPNOTSUPP,
    LOCATION_GROUP, TOF_RANGE_ABORT_CMD, TOF_RANGE_REQ_CMD,
};
use super::*;
use narf_wireless::pmsr::{Capabilities, Request};

/// The FTM facts and state a Gen3 device owns (boxed in `Device`).
pub(in crate::iwlwifi) struct Ftm {
    /// `Some` on the mvm-driven family (API89) only.
    firmware: Option<Firmware>,
    /// The mvm FTM responder of the AP role (ftm_responder.rs).
    responder: Option<super::super::ftm_responder::Firmware>,
    initiator: Initiator,
}

impl Ftm {
    pub(in crate::iwlwifi) fn boxed(hardware: &Hardware) -> Box<Self> {
        Box::new(Self {
            firmware: hardware.is_mvm89().then(|| Firmware::of(hardware)),
            responder: hardware
                .is_mvm89()
                .then(|| super::super::ftm_responder::Firmware::of(hardware))
                .flatten(),
            initiator: Initiator::new(),
        })
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn absent() -> Box<Self> {
        Box::new(Self {
            firmware: None,
            responder: None,
            initiator: Initiator::new(),
        })
    }
}

impl Device {
    /// `wiphy->pmsr_capa` (`iwl_mvm_pmsr_capa` with FTM_CALIBRATED).
    pub(super) fn ftm_capabilities(&self) -> Option<Capabilities> {
        self.ftm
            .firmware
            .and_then(|firmware| firmware.capabilities())
    }

    /// Every target's control channel is one this NVM lists
    /// (`cfg80211_chandef_usable` against the wiphy channels).
    fn ftm_channels_listed(&self, request: &Request) -> bool {
        request.peers.iter().all(|peer| {
            let frequency = peer.chandef.center_freq;
            let channel = peer.chandef.channel();
            match peer.chandef.band() {
                narf_wireless::pmsr::BAND_6GHZ => self
                    .six_channels
                    .iter()
                    .any(|listed| listed.frequency() == frequency),
                _ => self.channels.contains(&channel),
            }
        })
    }

    /// `iwl_mvm_start_pmsr` -> `iwl_mvm_ftm_start`.
    pub(super) async fn ftm_start(&self, request: Request) -> Result<(), i32> {
        let firmware = self.ftm.firmware.ok_or(EOPNOTSUPP)?;
        if self.ftm_capabilities().is_none() {
            return Err(EOPNOTSUPP);
        }
        // A managed netdev; the AP / monitor / IBSS roles keep their own
        // owners of this single netdev.
        if self.current_iftype() != 2 {
            return Err(EOPNOTSUPP);
        }
        if !self.ftm_channels_listed(&request) {
            return Err(EINVAL);
        }
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) || self.wowlan.in_d3() {
            return Err(EBUSY);
        }
        let mut state = self.state.lock().await;
        if state.mlme.is_some()
            || state.scheduled.is_some()
            || state.ap.is_some()
            || state.hardware.p2p_started()
            || self.ftm.initiator.busy()
        {
            return Err(EBUSY);
        }
        let association = match state.connection.as_ref() {
            Some(connection) => Some(connection.ftm_association().ok_or(EBUSY)?),
            None => None,
        };
        if association.is_none() && (state.needs_reset || state.hardware.is_failed()) {
            crate::future_heap::build(|| self.recover(&mut state))
                .await
                .map_err(|_| EIO)?;
            if self.closing.load(Ordering::Acquire) {
                return Err(EBUSY);
            }
        }
        let command = range_request(&firmware, &request, association.as_ref())?;
        let response = state
            .hardware
            .command(LOCATION_GROUP, TOF_RANGE_REQ_CMD, &command)
            .await
            .map_err(|_| EIO)?;
        command_status(&response.payload)?;
        self.ftm.initiator.begin(&request);
        Ok(())
    }

    /// `iwl_mvm_abort_pmsr` -> `iwl_mvm_ftm_abort`: forget the request,
    /// then TOF_RANGE_ABORT_CMD while the firmware still runs.
    pub(super) fn ftm_abort(&self, cookie: u64) {
        let Some(command) = self.ftm.initiator.abort(cookie) else {
            return;
        };
        let Some(device) = self.me.upgrade() else {
            return;
        };
        narf_scheduler::spawn(async move {
            let mut state = device.state.lock().await;
            if state.needs_reset || state.hardware.is_failed() || device.wowlan.in_d3() {
                return;
            }
            // "failed to abort FTM process" is only logged by Linux.
            let _ = state
                .hardware
                .command(LOCATION_GROUP, TOF_RANGE_ABORT_CMD, &command)
                .await;
        });
    }

    /// The LOCATION_GROUP RX handlers (`iwl_mvm_ftm_range_resp`,
    /// `iwl_mvm_ftm_lc_notif`), ahead of the station / AP consumers.
    pub(super) fn ftm_receive(&self, hardware: &mut Hardware) {
        let Some(firmware) = self.ftm.firmware else {
            return;
        };
        if !hardware
            .notifications
            .iter()
            .any(|packet| packet.header.group_id == LOCATION_GROUP)
        {
            return;
        }
        // iwl_mvm_get_sync_time(CLOCK_BOOTTIME).
        let clock = hardware
            .read_gp2()
            .ok()
            .map(|gp2| (gp2, narf_time::boottime_ns()));
        let initiator = &self.ftm.initiator;
        hardware
            .notifications
            .retain(|packet| !initiator.receive(packet, &firmware, clock));
    }

    /// A measurement is running: the scan owner, which resets the
    /// transport when it finishes, waits for it.
    pub(super) fn ftm_busy(&self) -> bool {
        self.ftm.initiator.busy()
    }

    /// `iwl_mvm_ftm_restart`: the firmware stops under the request.
    pub(super) fn ftm_restart(&self) {
        self.ftm.initiator.restart();
    }

    /// `NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER` (mvm, FTM_CALIBRATED).
    pub(super) fn ftm_responder_firmware(&self) -> Option<super::super::ftm_responder::Firmware> {
        self.ftm.responder.filter(|_| self.ap_capable)
    }

    /// The reports for cfg80211, outside every native owner lock.
    pub(super) fn ftm_flush(&self) {
        self.ftm.initiator.flush(self.name());
    }
}
