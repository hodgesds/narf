// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm) FTM initiator frontend (ftm_initiator.rs,
//! mvm_ftm.rs): `iwl_mvm_start_pmsr` / `iwl_mvm_abort_pmsr` as ordered
//! owner operations, the LOCATION_GROUP RX ahead of the station receive,
//! and `iwl_mvm_ftm_restart` when the owner stops. A managed netdev
//! measures idle (Configured) or associated (DataPrepared). Not advertised
//! with the signed TX qualification (§3.11 has no FTM emission program).
use super::super::ftm_initiator::{range_request, Firmware, Initiator, EBUSY, EOPNOTSUPP};
use super::*;
use narf_wireless::pmsr::{Capabilities, Request};

/// The FTM facts and state a Gen2 device owns (boxed in `Device`).
pub(super) struct Ftm {
    firmware: Option<Firmware>,
    /// The FTM responder of the AP role (ftm_responder.rs).
    responder: Option<super::super::ftm_responder::Firmware>,
    initiator: Initiator,
}

impl Ftm {
    pub(super) fn boxed(owner: &Owner, signed_power: bool) -> Box<Self> {
        Box::new(Self {
            firmware: (!signed_power).then(|| owner.ftm_firmware()),
            responder: owner.ftm_responder_firmware(),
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

    /// `iwl_mvm_start_pmsr`: validated and encoded here, sent by the owner.
    pub(super) async fn ftm_start(&self, request: Request) -> Result<(), i32> {
        if self.ftm_capabilities().is_none() || self.current_iftype() != 2 {
            return Err(EOPNOTSUPP);
        }
        // Every target's control channel is one this NVM lists.
        if !request.peers.iter().all(|peer| {
            peer.chandef.band() != narf_wireless::pmsr::BAND_6GHZ
                && self.channels.contains(&peer.chandef.channel())
        }) {
            return Err(super::super::ftm_initiator::EINVAL);
        }
        if self.ftm.initiator.busy() {
            return Err(EBUSY);
        }
        let reply = self
            .begin(Operation::Ftm(Box::new(request)))
            .map_err(|_| EBUSY)?;
        match self.wait(reply).await {
            Ok(Outcome::Ftm(result)) => result,
            _ => Err(super::super::ftm_initiator::EIO),
        }
    }

    /// The owner half of `iwl_mvm_ftm_start`.
    pub(super) async fn ftm_execute(
        &self,
        owner: &mut Owner,
        request: Request,
    ) -> Result<Outcome, &'static str> {
        let Some(firmware) = self.ftm.firmware else {
            return Ok(Outcome::Ftm(Err(EOPNOTSUPP)));
        };
        if self.ftm.initiator.busy() {
            return Ok(Outcome::Ftm(Err(EBUSY)));
        }
        let association = owner.ftm_association();
        let command = match range_request(&firmware, &request, association.as_ref()) {
            Ok(command) => command,
            Err(errno) => return Ok(Outcome::Ftm(Err(errno))),
        };
        let result = owner.ftm_range_request(&command).await;
        if result.is_ok() {
            self.ftm.initiator.begin(&request);
        }
        Ok(Outcome::Ftm(result))
    }

    /// `iwl_mvm_abort_pmsr` -> `iwl_mvm_ftm_abort`.
    pub(super) fn ftm_abort(&self, cookie: u64) {
        if let Some(command) = self.ftm.initiator.abort(cookie) {
            // A busy control slot or a stopped owner: the restart that
            // follows retires the firmware's request with it.
            let _ = self.begin(Operation::FtmAbort(command));
        }
    }

    /// LOCATION_GROUP RX for the idle or associated owner.
    pub(super) fn ftm_poll(&self, owner: &mut Owner) -> Result<(), &'static str> {
        match self.ftm.firmware {
            Some(firmware) => owner.ftm_poll(&self.ftm.initiator, &firmware),
            None => Ok(()),
        }
    }

    /// A measurement is running.
    pub(super) fn ftm_busy(&self) -> bool {
        self.ftm.initiator.busy()
    }

    /// `iwl_mvm_ftm_restart`.
    pub(super) fn ftm_restart(&self) {
        self.ftm.initiator.restart();
    }

    /// `NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER` (FTM_CALIBRATED).
    pub(super) fn ftm_responder_firmware(&self) -> Option<super::super::ftm_responder::Firmware> {
        self.ftm.responder.filter(|_| self.ap_capable)
    }

    /// The reports for cfg80211, outside every native owner lock.
    pub(super) fn ftm_flush(&self) {
        self.ftm.initiator.flush(self.name());
    }
}
