// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 WoWLAN glue of the MLD-API station interface (AX210 API89 through
//! Linux `mvm/d3.c`, Bz/Sc through `mld/d3.c`): the `wiphy->wowlan`
//! registration, `.set_wakeup`, `.set_rekey_data`, and the system-PM
//! branches of `iwl_mvm_suspend`/`iwl_mld_suspend` and the resume
//! counterparts. The conversation itself is connection_wowlan.rs.
use super::super::connection::wowlan::Handoff;
use super::super::mld_d3::{self, OpMode};
use super::super::mvm_d3;
use super::*;

/// WoWLAN state of one interface; boxed in `Device`.
pub(super) struct Host {
    /// The admitted D3 surface on a Gen3 D3 transport (`wiphy->wowlan`).
    capable: IrqSafeSpinLock<Option<mld_d3::Api>>,
    /// `wiphy->wowlan_config` (NL80211_CMD_SET_WOWLAN).
    config: IrqSafeSpinLock<Option<narf_wireless::WowlanConfig>>,
    /// An external supplicant's `set_rekey_data`, for the BSS it was set on.
    rekey: IrqSafeSpinLock<Option<([u8; 6], Box<mvm_d3::RekeyMaterial>)>>,
    /// Firmware owns the device in D3 (`IWL_MVM_STATUS_IN_D3`,
    /// `fw_status.in_d3`): nothing touches the transport.
    in_d3: AtomicBool,
    handoff: IrqSafeSpinLock<Option<Handoff>>,
    /// The net-detect scan firmware runs in D3 (mld_net_detect.rs).
    net_detect: IrqSafeSpinLock<Option<Box<net_detect::NetDetect>>>,
    /// The last resume's `ieee80211_report_wowlan_wakeup`.
    wakeup: IrqSafeSpinLock<Option<mvm_d3::WakeReport>>,
}

impl Host {
    /// Built in a frame of its own: the device constructors (including the
    /// fixture builders on build/frame-budget.txt) keep only the pointer.
    #[inline(never)]
    pub(super) fn boxed(capable: Option<mld_d3::Api>) -> Box<Self> {
        Box::new(Self {
            capable: IrqSafeSpinLock::new(capable),
            config: IrqSafeSpinLock::new(None),
            rekey: IrqSafeSpinLock::new(None),
            in_d3: AtomicBool::new(false),
            handoff: IrqSafeSpinLock::new(None),
            net_detect: IrqSafeSpinLock::new(None),
            wakeup: IrqSafeSpinLock::new(None),
        })
    }
    pub(super) fn in_d3(&self) -> bool {
        self.in_d3.load(Ordering::Acquire)
    }
    fn capable(&self) -> Option<mld_d3::Api> {
        *self.capable.lock()
    }
    /// Fixture registration of an admitted surface (the RAM device has no
    /// retained executable).
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn model_set_capable(&self, api: Option<mld_d3::Api>) {
        *self.capable.lock() = api;
    }
    /// What the last suspend handed firmware.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn model_handoff(&self) -> Option<Handoff> {
        *self.handoff.lock()
    }
}

impl Device {
    /// `wiphy->wowlan` registration: the exact D3 surface of the image on
    /// an AX210+ D3 transport, with the op-mode Linux drives it with.
    pub(super) fn wowlan_admit(
        hardware: &Hardware,
        parsed: &super::super::ParsedUcode<'_>,
    ) -> Option<mld_d3::Api> {
        if !hardware.gen3_d3_transport() {
            return None;
        }
        let op = if hardware.is_mvm89() {
            OpMode::Mvm
        } else {
            OpMode::Mld
        };
        mld_d3::Api::admit(&parsed.api, op).ok()
    }

    pub(super) fn wowlan_support_gen3(&self) -> Option<narf_wireless::WowlanSupport> {
        self.wowlan.capable().map(|api| api.support())
    }

    /// `.set_rekey_data` with WOWLAN_KEK_KCK_MATERIAL v4; mvm and mld both
    /// set `WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK` with it.
    pub(super) fn rekey_offload_gen3(&self) -> bool {
        self.wowlan.capable().is_some_and(|api| api.base.rekey)
    }

    pub(super) fn set_rekey_data_gen3(
        &self,
        data: narf_wireless::GtkRekeyMaterial,
    ) -> Result<(), i32> {
        let bssid = self.cached_bssid().filter(|_| self.rekey_offload_gen3());
        let material = mvm_d3::RekeyMaterial::from_nl80211(&data);
        let (Some(bssid), Some(material)) = (bssid, material) else {
            return Err(narf_wireless::EOPNOTSUPP);
        };
        *self.wowlan.rekey.lock() = Some((bssid, Box::new(material)));
        Ok(())
    }

    /// NL80211_CMD_SET_WOWLAN, re-validated against the advertised limits;
    /// a change of enablement calls `iwl_mvm_set_wakeup`/`iwl_mld_set_wakeup`
    /// (`device_set_wakeup_enable`, result ignored).
    pub(super) fn set_wowlan_gen3(
        &self,
        config: Option<narf_wireless::WowlanConfig>,
    ) -> Result<(), i32> {
        let Some(api) = self.wowlan.capable() else {
            return Err(narf_wireless::EOPNOTSUPP);
        };
        if let Some(config) = &config {
            mvm_d3::Wake::from_config(config, &api.base).map_err(|_| 22)?; // EINVAL
        }
        let enabled = config.is_some();
        let previous = core::mem::replace(&mut *self.wowlan.config.lock(), config).is_some();
        if previous != enabled {
            self.source.set_wakeup(enabled);
        }
        Ok(())
    }

    pub(super) fn wowlan_config_gen3(&self) -> Option<narf_wireless::WowlanConfig> {
        self.wowlan.config.lock().clone()
    }

    /// The last WoWLAN resume's wake report (`struct cfg80211_wowlan_wakeup`).
    pub(super) fn wowlan_wakeup(&self) -> Option<mvm_d3::WakeReport> {
        self.wowlan.wakeup.lock().clone()
    }

    /// `iwl_mvm_suspend` / `iwl_mld_suspend` with a WoWLAN configuration.
    /// `Ok(false)`: `__iwl_mvm_suspend`/`iwl_mld_wowlan_suspend` return 1
    /// (no associated station and no net-detect configuration; an
    /// unassociated station with `nd_config` runs mld_net_detect.rs
    /// implement), so the ordinary suspend runs. `Err`: D3 entry failed;
    /// Linux's negative return aborts the system suspend and the station is
    /// lost (the transport repair runs).
    pub(super) async fn wowlan_system_suspend(&self) -> Result<bool, WirelessError> {
        // An rfkill-blocked radio must not arm WoWLAN (including the
        // unassociated net-detect wake): ordinary suspend.
        if !narf_wireless::rfkill::wowlan_arm_allowed(WirelessNetIface::wiphy_id(self)) {
            return Ok(false);
        }
        let Some(api) = self.wowlan.capable() else {
            return Ok(false);
        };
        let Some(mut wake) = self
            .wowlan
            .config
            .lock()
            .as_ref()
            .and_then(|config| mvm_d3::Wake::from_config(config, &api.base).ok())
        else {
            return Ok(false);
        };
        if self.current_iftype() != 2 {
            return Ok(false);
        }
        if !self.link_up() {
            // "if we're not associated, this must be netdetect".
            return match wake.net_detect.take() {
                Some(request) => {
                    crate::future_heap::build(|| self.net_detect_suspend(&api, *request)).await
                }
                None => Ok(false),
            };
        }
        wake.addresses = mvm_d3::HostAddresses::of_interface(self.name());
        let external = self
            .wowlan
            .rekey
            .lock()
            .as_ref()
            .filter(|(bssid, _)| Some(*bssid) == self.cached_bssid())
            .map(|(_, material)| material.clone());
        let mut state = self.state.lock().await;
        if state.scheduled.is_some()
            || state.needs_reset
            || state.hardware.is_failed()
            || !state
                .connection
                .as_ref()
                .is_some_and(Connection::wowlan_eligible)
        {
            return Ok(false);
        }
        let entered = {
            let State {
                hardware,
                connection,
                ..
            } = state.as_mut();
            let connection = connection.as_mut().unwrap();
            crate::future_heap::build(|| {
                connection.wowlan_suspend(hardware, &wake, &api, external.as_deref(), self.mac)
            })
            .await
        };
        match entered {
            Ok(handoff) => {
                *self.wowlan.handoff.lock() = Some(handoff);
                self.wowlan.in_d3.store(true, Ordering::Release);
                self.suspended.store(true, Ordering::Release);
                Ok(true)
            }
            Err(_) => {
                state.hardware.fail();
                state.needs_reset = true;
                if let Some(connection) = state.connection.as_mut() {
                    connection.authorized = false;
                }
                state.clear_transmit();
                drop(state);
                self.set_link(false);
                Err(WirelessError::HardwareError)
            }
        }
    }

    /// `iwl_mvm_resume` / `iwl_mld_resume`. True: the connection was kept
    /// and the station continues; false: the caller performs the restart
    /// (`IWL_MVM_STATUS_HW_RESTART_REQUESTED` / `in_hw_restart`), which
    /// also reports the disconnection (`ieee80211_resume_disconnect`).
    pub(super) async fn wowlan_system_resume(&self) -> bool {
        if !self.wowlan.in_d3.load(Ordering::Acquire) {
            return false;
        }
        let detect = self.wowlan.net_detect.lock().take();
        if let Some(detect) = detect {
            return crate::future_heap::build(|| self.net_detect_resume(detect)).await;
        }
        let handoff = self.wowlan.handoff.lock().take();
        let api = self.wowlan.capable();
        let mut state = self.state.lock().await;
        let resumed = {
            let State {
                hardware,
                connection,
                ..
            } = state.as_mut();
            match (api, handoff, connection.as_mut()) {
                (Some(api), Some(handoff), Some(connection)) => {
                    crate::future_heap::build(|| connection.wowlan_resume(hardware, &api, handoff))
                        .await
                }
                _ => Err("Gen3 WoWLAN resume without its suspend"),
            }
        };
        self.wowlan.in_d3.store(false, Ordering::Release);
        let resumed = match resumed {
            Ok(resumed) => resumed,
            Err(_) => {
                *self.wowlan.wakeup.lock() = None;
                state.hardware.fail();
                return false;
            }
        };
        // cfg80211_report_wowlan_wakeup, even when the link is lost.
        narf_wireless::nl80211::report_wowlan_wakeup(
            self.name(),
            resumed.report.cfg80211().as_ref(),
        );
        *self.wowlan.wakeup.lock() = Some(resumed.report);
        if !resumed.keep {
            state.hardware.fail();
            return false;
        }
        drop(state);
        // ieee80211_gtk_rekey_notify -> cfg80211_gtk_rekey_notify.
        if let Some((replay, bssid)) = resumed.rekey_replay.zip(self.cached_bssid()) {
            narf_wireless::nl80211::notify_gtk_rekey(self.name(), bssid, replay.to_be_bytes());
        }
        true
    }
}

#[path = "mld_net_detect.rs"]
mod net_detect;
