// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 `set_hw_timestamp` (mvm/mac80211.c `iwl_mvm_set_hw_timestamp` on
//! AX210, mld/mac80211.c `iwl_mld_set_hw_timestamp` on Bz/Sc; time_sync.rs):
//! WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD as ordered control work, its
//! resend after a firmware restart, and the PHC conversion of the TM/FTM
//! frame timestamps the station collects.
use super::super::time_sync::{self as sync, Config, Host};
use super::*;

impl Device {
    /// mvm advertises `hw_timestamp_max_peers = 1` with
    /// `IWL_UCODE_TLV_CAPA_TIME_SYNC_BOTH_FTM_TM`; mld always does, and
    /// accepts the two notifications only at version 1. The command is
    /// `iwl_time_sync_cfg_cmd` VER_1.
    pub(super) fn time_sync_host(
        hardware: &Hardware,
        parsed: &super::super::ParsedUcode<'_>,
    ) -> Option<Box<Host>> {
        let notifications = [sync::MEASUREMENT, sync::CONFIRM]
            .iter()
            .all(|id| matches!(hardware.version(0, *id).map(|v| v.1), Some(1)));
        let supported = if hardware.is_mvm89() {
            parsed
                .api
                .has_capability(sync::CAPA_TIME_SYNC_BOTH_FTM_TM as usize)
        } else {
            notifications
        };
        (supported
            && matches!(
                hardware.command_version(sync::CONFIG_GROUP, sync::CONFIG_COMMAND),
                None | Some(1)
            ))
        .then(Box::default)
    }

    /// `wiphy->hw_timestamp_max_peers` for the station netdev.
    pub(super) fn hw_timestamp_peers(&self) -> u16 {
        u16::from(self.time_sync.is_some() && self.current_iftype() == 2)
    }

    /// The peer whose TM/FTM frames the station holds for timestamps.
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

    /// `iwl_mvm_time_sync_config` after a restart (maintenance work).
    pub(super) async fn time_sync_resend(
        &self,
        hardware: &mut Hardware,
    ) -> Result<(), &'static str> {
        let Some(host) = &self.time_sync else {
            return Ok(());
        };
        let Some(config) = host.pending() else {
            return Ok(());
        };
        hardware
            .command(
                sync::CONFIG_GROUP,
                sync::CONFIG_COMMAND,
                &sync::config_command(config.peer, config.protocols),
            )
            .await?;
        host.resent(config);
        Ok(())
    }

    /// `iwl_mvm_set_hw_timestamp` / `iwl_mld_set_hw_timestamp`.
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
        self.time_sync_command(config).await?;
        host.store(config);
        Ok(())
    }

    /// The command as ordered control work; its result is the request's.
    async fn time_sync_command(&self, config: Config) -> Result<(), i32> {
        let device = self.me.upgrade().ok_or(19)?;
        let reply = Arc::new(IrqSafeSpinLock::new(super::super::ap_host::Reply {
            result: None,
            waker: None,
        }));
        let completed = reply.clone();
        let mut pending = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let result = if state.needs_reset || state.hardware.is_failed() {
                Err(5)
            } else {
                state
                    .hardware
                    .command(
                        sync::CONFIG_GROUP,
                        sync::CONFIG_COMMAND,
                        &sync::config_command(config.peer, config.protocols),
                    )
                    .await
                    .map(|_| true)
                    .map_err(|_| 5)
            };
            drop(state);
            let wake = {
                let mut reply = completed.lock();
                reply.result = Some(result);
                reply.waker.take()
            };
            if let Some(wake) = wake {
                wake.wake();
            }
        }));
        poll_fn(|cx| {
            if let Some(work) = pending.take() {
                match self.control.try_lock() {
                    Some(mut slot) if slot.is_none() => *slot = Some(work),
                    _ => pending = Some(work),
                }
            }
            let idle = self.poll_control(cx).is_ready();
            {
                let mut reply = reply.lock();
                if let Some(result) = reply.result.take() {
                    return Poll::Ready(result.map(|_| ()));
                }
                reply.waker = Some(cx.waker().clone());
            }
            if pending.is_some() && idle {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    }

    /// A GP2 time in 10 ns units as the PHC reports it
    /// (`iwl_mvm_ptp_get_adj_time(ts_10ns * 10)`); 0 without a clock.
    pub(super) fn time_sync_ns(&self, gp2_10ns: u64) -> u64 {
        super::super::ptp::adj_time(core::ptr::from_ref(self).cast(), gp2_10ns * 10).unwrap_or(0)
    }

    /// The TX/ACK timestamps of the FRAME sent under `cookie`.
    pub(super) fn time_sync_stamp(&self, cookie: u64, times: Option<(u64, u64)>) {
        if let (Some(host), Some((tx, ack))) = (&self.time_sync, times) {
            host.stamp(cookie, self.time_sync_ns(tx), self.time_sync_ns(ack));
        }
    }

    pub(super) fn take_time_sync_stamp(&self, cookie: u64) -> Option<(u64, u64)> {
        self.time_sync.as_ref()?.take_stamp(cookie)
    }
}
