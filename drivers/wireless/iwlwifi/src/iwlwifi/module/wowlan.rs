// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! WoWLAN host state, module build (`mld_wowlan_device.rs` and the
//! `mvm_device` WoWLAN fields built in).
//!
//! Built in, each radio registers `wiphy->wowlan` from its admitted D3
//! surface, keeps `wiphy->wowlan_config` and an external supplicant's
//! `.set_rekey_data`, and calls `.set_wakeup` (`device_set_wakeup_enable`)
//! when WoWLAN is switched on or off. In the module both radios keep the
//! same state here, fed by the `WIFI` host's `ext::WOWLAN` records:
//!
//! - `WOWLAN_SUPPORT` once after `REGISTER_WIPHY` (`mvm_d3::support` /
//!   `mld_d3::Api::support`, with net-detect when the D3 surface admits
//!   its profiles: `module/mvm_net_detect.rs`, `module/net_detect.rs`);
//! - `SET_WOWLAN`, re-validated with `mvm_d3::Wake::from_config` exactly as
//!   built in (`-EINVAL` like nl80211's `parse_wowlan`), and a change of
//!   enablement runs `.set_wakeup` through `narf_pci_pm_op` (result ignored,
//!   as Linux ignores it);
//! - `SET_REKEY_DATA` (`RekeyMaterial::from_nl80211`) for the current BSS;
//! - `GTK_REKEY` after a resume whose firmware rekeyed
//!   (`ieee80211_gtk_rekey_notify`).
//!
//! The D3 entry and exit stay each radio's (`netdev.rs`, `mvm_netdev.rs`).
//! A module cannot read the interface's IPv4/IPv6 addresses, so the ARP/NS
//! protocol offload is sent empty (`HostAddresses::default()`).
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_wireless::module_wire as wire;
use narf_wireless::{WowlanConfig, WowlanSupport};

use super::super::mvm_d3::{self, D3Api, RekeyMaterial, Wake, WakeReport};
use super::kernel::narf_lib::sync::IrqSafeSpinLock;
use super::station_ext::Report;

mod ffi {
    unsafe extern "C" {
        pub fn narf_pci_pm_op(dev: u64, op: u32, arg: u32) -> i32;
    }
}

/// `narf_pci_pm_op`'s `device_set_wakeup_enable`.
const PM_OP_SET_WAKEUP_ENABLE: u32 = 4;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;

/// One radio's WoWLAN state; boxed in the radio.
pub(super) struct Host {
    /// The admitted D3 surface (`wiphy->wowlan`); `None`: not offered.
    api: Option<D3Api>,
    /// `wiphy->wowlan_config`.
    config: IrqSafeSpinLock<Option<WowlanConfig>>,
    /// An external supplicant's rekey material, for the BSS it was set on.
    rekey: IrqSafeSpinLock<Option<([u8; 6], Box<RekeyMaterial>)>>,
    /// Firmware owns the device in D3 (`IWL_MVM_STATUS_IN_D3`).
    in_d3: AtomicBool,
    /// The last resume's `ieee80211_report_wowlan_wakeup`.
    wakeup: IrqSafeSpinLock<Option<WakeReport>>,
}

impl Host {
    pub(super) fn boxed(api: Option<D3Api>) -> Box<Self> {
        Box::new(Self {
            api,
            config: IrqSafeSpinLock::new(None),
            rekey: IrqSafeSpinLock::new(None),
            in_d3: AtomicBool::new(false),
            wakeup: IrqSafeSpinLock::new(None),
        })
    }

    pub(super) fn api(&self) -> Option<D3Api> {
        self.api
    }

    /// `WOWLAN_SUPPORT` from the radio's `wiphy->wowlan` (`support`),
    /// net-detect included (`WIPHY_WOWLAN_NET_DETECT`,
    /// `NL80211_FEATURE_ND_RANDOM_MAC_ADDR`).
    pub(super) fn support_report(&self, support: Option<WowlanSupport>) -> Option<Report> {
        let api = self.api?;
        // `mvm_d3::support` names the ND random address unconditionally;
        // cfg80211 only reads it beside `WIPHY_WOWLAN_NET_DETECT`.
        let support = support?;
        let support = WowlanSupport {
            net_detect_random_mac: support.net_detect_random_mac
                && support.net_detect_max_match_sets != 0,
            ..support
        };
        let capability = wire::WowlanCapability {
            support,
            // KEK/KCK material v3+ (`WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK`).
            ext_kek_kck: api.rekey && support.gtk_rekey,
        };
        Some((
            wire::OP_WOWLAN_SUPPORT,
            wire::encode_wowlan_support(&capability).to_vec(),
        ))
    }

    /// `SET_WOWLAN` / `SET_REKEY_DATA`: `Some(errno)` when `event` is one of
    /// them. `bssid` is the current association.
    pub(super) fn event(&self, event: u32, bytes: &[u8], bssid: Option<[u8; 6]>) -> Option<i32> {
        match event {
            wire::EVENT_SET_WOWLAN => Some(self.set_wowlan(bytes)),
            wire::EVENT_SET_REKEY_DATA => Some(self.set_rekey(bytes, bssid)),
            _ => None,
        }
    }

    fn set_wowlan(&self, bytes: &[u8]) -> i32 {
        let Some(api) = self.api else {
            return EOPNOTSUPP;
        };
        let Ok(config) = wire::decode_set_wowlan(bytes) else {
            return EINVAL;
        };
        if let Some(config) = &config {
            if Wake::from_config(config, &api).is_err() {
                return EINVAL;
            }
        }
        let enabled = config.is_some();
        let previous = core::mem::replace(&mut *self.config.lock(), config).is_some();
        // nl80211_set_wowlan -> rdev_set_wakeup on a change ->
        // iwl_mvm_set_wakeup / iwl_mld_set_wakeup.
        if previous != enabled {
            // SAFETY: argument-only call on the bound device's token.
            let _ = unsafe {
                ffi::narf_pci_pm_op(super::device(), PM_OP_SET_WAKEUP_ENABLE, u32::from(enabled))
            };
        }
        0
    }

    fn set_rekey(&self, bytes: &[u8], bssid: Option<[u8; 6]>) -> i32 {
        let Ok(data) = wire::decode_rekey_data(bytes) else {
            return EINVAL;
        };
        let bssid = bssid.filter(|_| self.api.is_some_and(|api| api.rekey));
        let material = RekeyMaterial::from_nl80211(&data);
        let (Some(bssid), Some(material)) = (bssid, material) else {
            return EOPNOTSUPP;
        };
        *self.rekey.lock() = Some((bssid, Box::new(material)));
        0
    }

    /// The wake configuration for a suspend associated to `bssid`: the
    /// configuration re-validated, an external supplicant's rekey material
    /// for this BSS, and no host addresses.
    pub(super) fn wake(&self, bssid: Option<[u8; 6]>) -> Option<Wake> {
        let api = self.api?;
        let mut wake = Wake::from_config(self.config.lock().as_ref()?, &api).ok()?;
        wake.rekey = self
            .rekey
            .lock()
            .as_ref()
            .filter(|(rekeyed, _)| Some(*rekeyed) == bssid)
            .map(|(_, material)| material.clone());
        wake.addresses = mvm_d3::HostAddresses::default();
        Some(wake)
    }

    pub(super) fn in_d3(&self) -> bool {
        self.in_d3.load(Ordering::Acquire)
    }
    pub(super) fn set_in_d3(&self, in_d3: bool) {
        self.in_d3.store(in_d3, Ordering::Release);
    }
    pub(super) fn set_wakeup_report(&self, report: Option<WakeReport>) {
        *self.wakeup.lock() = report;
    }
}

/// `WOWLAN_WAKEUP` (`cfg80211_report_wowlan_wakeup`); `None` is the
/// NULL report. `None` overall when the record cannot encode.
pub(super) fn wowlan_wakeup(report: &WakeReport) -> Option<Report> {
    Some((
        wire::OP_WOWLAN_WAKEUP,
        wire::encode_wowlan_wakeup(report.cfg80211().as_ref())?,
    ))
}

/// `GTK_REKEY` (`ieee80211_gtk_rekey_notify`).
pub(super) fn gtk_rekey(bssid: [u8; 6], replay: u64) -> Report {
    (
        wire::OP_GTK_REKEY,
        wire::encode_gtk_rekey(bssid, replay.to_be_bytes()).to_vec(),
    )
}
