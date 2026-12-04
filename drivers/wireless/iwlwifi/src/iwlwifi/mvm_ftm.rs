// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The API77 (AX200/AX201) owner's FTM initiator commands and RX
//! (ftm_initiator.rs): TOF_RANGE_REQ_CMD / TOF_RANGE_ABORT_CMD on the
//! retained transport and the LOCATION_GROUP notifications, ahead of the
//! idle clear and the station receive path.
use super::super::ftm_initiator::{
    command_status, Association, Firmware, Initiator, EIO, LOCATION_GROUP, TOF_RANGE_ABORT_CMD,
    TOF_RANGE_REQ_CMD,
};
use super::{Owner, Phase};

impl Owner {
    pub(in crate::iwlwifi) fn ftm_firmware(&self) -> Firmware {
        Firmware::of(&self.hardware)
    }

    pub(in crate::iwlwifi) fn ftm_responder_firmware(
        &self,
    ) -> Option<super::super::ftm_responder::Firmware> {
        super::super::ftm_responder::Firmware::of(&self.hardware)
    }

    /// The associated BSS (`vif->cfg.assoc`): MAC 0 and the AP station 0
    /// of the API77 station owner, `sta->mfp` from the negotiated PMF.
    pub(in crate::iwlwifi) fn ftm_association(&self) -> Option<Association> {
        if self.phase != Phase::DataPrepared {
            return None;
        }
        let (bssid, _) = self.prepared_ap_peer()?;
        let mfp = self
            .power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .is_some_and(|d| d.status.pmf);
        Some(Association {
            bssid,
            mac_id: 0,
            ap_sta_id: 0,
            mfp,
        })
    }

    /// `iwl_mvm_ftm_send_cmd`.
    pub(in crate::iwlwifi) async fn ftm_range_request(
        &mut self,
        command: &[u8],
    ) -> Result<(), i32> {
        let response = self
            .hardware
            .command(LOCATION_GROUP, TOF_RANGE_REQ_CMD, command)
            .await
            .map_err(|_| EIO)?;
        command_status(&response.payload)
    }

    /// `iwl_mvm_ftm_abort`'s TOF_RANGE_ABORT_CMD (failure only logged).
    pub(in crate::iwlwifi) async fn ftm_range_abort(&mut self, command: [u8; 4]) {
        if !self.station_failed() {
            let _ = self
                .hardware
                .command(LOCATION_GROUP, TOF_RANGE_ABORT_CMD, &command)
                .await;
        }
    }

    /// Poll the idle transport and hand LOCATION_GROUP notifications to the
    /// initiator (`iwl_mvm_ftm_range_resp`, `iwl_mvm_ftm_lc_notif`).
    pub(in crate::iwlwifi) fn ftm_poll(
        &mut self,
        initiator: &Initiator,
        firmware: &Firmware,
    ) -> Result<(), &'static str> {
        // The associated receive path polls under its own policy checks.
        if self.phase != Phase::DataPrepared {
            self.hardware.poll()?;
        }
        if !self
            .hardware
            .notifications
            .iter()
            .any(|packet| packet.header.group_id == LOCATION_GROUP)
        {
            return Ok(());
        }
        // iwl_mvm_get_sync_time(CLOCK_BOOTTIME).
        let clock = self
            .hardware
            .read_gp2()
            .ok()
            .map(|gp2| (gp2, narf_time::boottime_ns()));
        self.hardware
            .notifications
            .retain(|packet| !initiator.receive(packet, firmware, clock));
        Ok(())
    }
}
