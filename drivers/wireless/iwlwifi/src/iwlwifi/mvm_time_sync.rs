// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! API77 (AX200/AX201 mvm) time sync in the station data owner
//! (mvm/time-sync.c; time_sync.rs): the configuration command, the
//! WNM_80211V_TIMING_MEASUREMENT_NOTIFICATION that releases a held TM/FTM
//! frame with its t2/t3, and the confirmation a sent one waits for (t1/t4).
use super::super::time_sync as sync;
use super::Owner;

impl Owner {
    /// `IWL_UCODE_TLV_CAPA_TIME_SYNC_BOTH_FTM_TM` and the VER_1 command.
    pub(in crate::iwlwifi) fn time_sync_capable(&self) -> bool {
        super::super::parse_ucode(&self.firmware).is_ok_and(|parsed| {
            parsed
                .api
                .has_capability(sync::CAPA_TIME_SYNC_BOTH_FTM_TM as usize)
        }) && matches!(
            self.hardware
                .command_version(sync::CONFIG_GROUP, sync::CONFIG_COMMAND),
            None | Some(1)
        )
    }

    /// The configured peer for this receive pass (`time_sync.active`).
    pub(in crate::iwlwifi) fn station_set_time_sync(&mut self, peer: Option<[u8; 6]>) {
        if let Some(inbox) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .and_then(|data| data.management_rx.as_mut())
        {
            inbox.set_time_sync(peer);
        }
    }

    /// `iwl_mvm_time_sync_msmt_event` for every queued notification once
    /// the frames before it were received; a stale confirmation (its frame's
    /// status already reported) is dropped.
    pub(super) fn time_sync_notifications(&mut self) {
        for _ in 0..16 {
            let Some(index) = self.hardware.notifications.iter().position(|p| {
                p.header.group_id == 0 && matches!(p.header.cmd, sync::MEASUREMENT | sync::CONFIRM)
            }) else {
                break;
            };
            let packet = self.hardware.notifications.remove(index).unwrap();
            if packet.header.cmd != sync::MEASUREMENT {
                continue;
            }
            let Some(times) = sync::parse_measurement(&packet.payload) else {
                continue;
            };
            if let Some(inbox) = self
                .power
                .prepared
                .as_mut()
                .and_then(|p| p.mlme.data.as_mut())
                .and_then(|data| data.management_rx.as_mut())
            {
                inbox.measured(&times);
            }
        }
    }

    /// `iwl_mvm_time_sync_config`'s WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD.
    pub(in crate::iwlwifi) async fn time_sync_command(
        &mut self,
        config: sync::Config,
    ) -> Result<(), i32> {
        self.hardware
            .command(
                sync::CONFIG_GROUP,
                sync::CONFIG_COMMAND,
                &sync::config_command(config.peer, config.protocols),
            )
            .await
            .map(|_| ())
            .map_err(|_| 5)
    }

    /// `iwl_mvm_time_sync_msmt_confirm_event`: a TM/FTM frame sent to the
    /// peer reports its status with the confirmation's t1/t4 (10 ns GP2),
    /// or without timestamps when none arrives in time.
    pub(super) async fn time_sync_confirm(
        &mut self,
        frame: &[u8],
        peer: Option<[u8; 6]>,
    ) -> Option<(u64, u64)> {
        if peer.is_none_or(|peer| frame.get(4..10) != Some(&peer[..]))
            || sync::measurement_token(frame).is_none()
        {
            return None;
        }
        let deadline = narf_time::Deadline::after_ms(sync::CONFIRM_WAIT_MS);
        while !deadline.expired() {
            let packet = self
                .hardware
                .wait_notification(0, sync::CONFIRM, sync::CONFIRM_WAIT_MS)
                .await
                .ok()?;
            if let Some(times) =
                sync::parse_confirm(&packet.payload).filter(|t| sync::matches(frame, t))
            {
                return Some((times.first, times.second));
            }
        }
        None
    }
}
