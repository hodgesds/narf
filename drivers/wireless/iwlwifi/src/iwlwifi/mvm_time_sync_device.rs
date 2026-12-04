// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm) `set_hw_timestamp`
//! (`iwl_mvm_set_hw_timestamp`; time_sync.rs, mvm_time_sync.rs): the
//! configuration as an owner operation, its resend by maintenance after a
//! firmware restart, and the PHC conversion of the collected timestamps.
use super::super::time_sync::{self as sync, Host};
use super::*;

impl Device {
    /// `hw_timestamp_max_peers = 1` with
    /// `IWL_UCODE_TLV_CAPA_TIME_SYNC_BOTH_FTM_TM` (mvm/mac80211.c) and the
    /// VER_1 configuration command.
    pub(super) fn time_sync_host(owner: &Owner) -> Option<Box<Host>> {
        owner.time_sync_capable().then(Box::default)
    }

    /// `wiphy->hw_timestamp_max_peers` for the station netdev.
    pub(super) fn hw_timestamp_peers(&self) -> u16 {
        u16::from(self.time_sync.is_some() && self.current_iftype() == 2)
    }

    pub(super) fn time_sync_peer(&self) -> Option<[u8; 6]> {
        self.time_sync.as_ref()?.peer()
    }

    /// A firmware restart drops the configuration; maintenance resends it.
    pub(super) fn time_sync_lost(&self) {
        if let Some(host) = &self.time_sync {
            host.lost();
        }
    }

    pub(super) fn time_sync_pending(&self) -> bool {
        self.time_sync
            .as_ref()
            .is_some_and(|host| host.pending().is_some())
    }

    /// `iwl_mvm_time_sync_config` after a restart (Maintain).
    pub(super) async fn time_sync_resend(&self, owner: &mut Owner) -> Result<(), &'static str> {
        let Some(host) = &self.time_sync else {
            return Ok(());
        };
        let Some(config) = host.pending() else {
            return Ok(());
        };
        owner
            .time_sync_command(config)
            .await
            .map_err(|_| "MVM time sync configuration failed")?;
        host.resent(config);
        Ok(())
    }

    /// `iwl_mvm_set_hw_timestamp`.
    pub(super) async fn time_sync_set(
        &self,
        peer: Option<[u8; 6]>,
        enable: bool,
    ) -> Result<(), i32> {
        let host = self.time_sync.as_ref().ok_or(sync::EOPNOTSUPP)?;
        if self.current_iftype() != 2 {
            return Err(sync::EOPNOTSUPP);
        }
        let config = host.check(peer, enable)?;
        let mut attempts = 0u32;
        let reply = loop {
            match self.begin(Operation::TimeSync(config)) {
                Ok(reply) => break reply,
                Err("MVM control busy") if attempts < 1024 => {
                    attempts += 1;
                    poll_fn(|cx| progress::poll_work(&self.control, cx)).await;
                    narf_scheduler::yield_now().await;
                }
                Err(_) => return Err(16),
            }
        };
        match self.wait(reply).await {
            Ok(Outcome::TimeSync(Ok(()))) => {
                host.store(config);
                Ok(())
            }
            Ok(Outcome::TimeSync(Err(errno))) => Err(errno),
            _ => Err(5),
        }
    }

    /// A GP2 time in 10 ns units as the PHC reports it; 0 without a clock.
    pub(super) fn time_sync_ns(&self, gp2_10ns: u64) -> u64 {
        super::super::ptp::adj_time(core::ptr::from_ref(self).cast(), gp2_10ns * 10).unwrap_or(0)
    }

    pub(super) fn time_sync_stamp(&self, cookie: u64, times: Option<(u64, u64)>) {
        if let (Some(host), Some((tx, ack))) = (&self.time_sync, times) {
            host.stamp(cookie, self.time_sync_ns(tx), self.time_sync_ns(ack));
        }
    }

    pub(super) fn take_time_sync_stamp(&self, cookie: u64) -> Option<(u64, u64)> {
        self.time_sync.as_ref()?.take_stamp(cookie)
    }
}
