// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station roaming (`WirelessNetIface::roam` / `roam_mlo`): disassociate
//! from the current BSS, then reassociate to the target over a fresh native
//! owner, requesting the target AP MLD's further links when CONNECT carried
//! MLO support (mac80211 mlme.c `ieee80211_mgd_assoc` with links and
//! `prev_bssid`).
use super::*;

impl Device {
    /// `WirelessNetIface::roam` / `roam_mlo`: reassociate to another BSS of
    /// the ESS. `mlo` is `CONNECT_REQ_MLO_SUPPORT`: as a fresh association
    /// (`associate_links`), every other affiliated link of the target's AP
    /// MLD seen in the latest scan is requested.
    pub(super) async fn roam_links(
        &self,
        request: AssociateRequest,
        mlo: bool,
    ) -> Result<(), WirelessError> {
        if self.current_iftype() != 2 {
            return Err(WirelessError::Busy);
        }
        use super::super::connection::AuthMethod;
        if request.ssid.len() > 32 || request.bssid[0] & 1 != 0 {
            return Err(WirelessError::InvalidArgs);
        }
        let auth = match request.security {
            narf_wireless::SecurityConfig::Open => AuthMethod::Open,
            narf_wireless::SecurityConfig::Wpa2 { psk } => AuthMethod::Wpa2Psk(psk),
            narf_wireless::SecurityConfig::Wpa3 { password } => AuthMethod::Wpa3Sae { password },
            // No external-supplicant mode (the MLD firmware path runs the
            // handshake itself; nl80211 never builds this for it).
            narf_wireless::SecurityConfig::External(_) => return Err(WirelessError::NotSupported),
        };
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // No MLO view survives a roam attempt; an MLO roam reports its own.
        *self.mlo_report.lock() = None;
        // Roaming requires an existing association to reassociate away from.
        // Boxed in a frame of its own: a by-value Connection would occupy
        // this poll frame (build/frame-budget.txt).
        let Some(old) = take_connection(&mut state.connection) else {
            return Err(WirelessError::InvalidArgs);
        };
        let current_ap = old.beacon.bssid;
        // IEEE 802.11be 9.4.1.13: a non-AP MLD's Reassociation Request names
        // the AP MLD's MLD MAC address as the current AP.
        let previous_ap = old.mlo_report().map_or(current_ap, |mlo| mlo.ap_mld);
        if current_ap == request.bssid {
            // Already on the requested BSS — restore and report success.
            install_connection(&mut state.connection, old);
            return Ok(());
        }
        let beacon = match state.beacons.iter().find(|b| {
            b.bssid == request.bssid
                && b.ssid == request.ssid
                && b.channel as u32 == request.channel
                && super::super::native_band::Channel::from_frequency(
                    b.channel,
                    request.frequency_mhz,
                ) == Some(super::super::native_band::Channel {
                    band: b.band,
                    number: b.channel,
                })
        }) {
            Some(beacon) => beacon.clone(),
            None => {
                // Target not in the scan cache: keep the current link.
                install_connection(&mut state.connection, old);
                return Err(WirelessError::InvalidArgs);
            }
        };
        // mlme.c ieee80211_mgd_assoc roams an MLD like any association.
        let further = if mlo {
            super::super::sc_mlo_assoc::scan_candidates(
                &beacon,
                &state.beacons,
                |b| state.scan_seen.contains(&(b.bssid, b.band, b.channel)),
                self.mac,
                || {
                    let bytes = super::super::security::fresh_nonce()?;
                    let mut address = [0; 6];
                    address.copy_from_slice(&bytes[..6]);
                    Ok(address)
                },
            )
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        // Close the carrier before replacing peer/queue/key authority.
        // Reassociation still carries the previous AP address.
        self.set_link(false);
        state.clear_transmit();
        state.eapol.clear();
        state.needs_reset = true;
        // Heap-held child futures keep roam's poll frame inside
        // build/frame-budget.txt; both are infrequent control paths.
        let hardware = &mut state.hardware;
        let leave = crate::future_heap::build(|| (*old).disconnect(hardware));
        if leave.await.is_err() {
            crate::future_heap::build(|| self.stop_locked(&mut state)).await;
            return Err(WirelessError::HardwareError);
        }
        state.hardware.clear_rf_policy();
        *self.policy_fence.lock() = None;
        if self.closing.load(Ordering::Acquire) {
            state.needs_reset = false;
            return Err(WirelessError::Busy);
        }
        let bssid = request.bssid;
        let epoch = self.generation.load(Ordering::Acquire);
        let domain = self
            .policy
            .snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        state
            .hardware
            .install_rf_policy(super::super::mld_policy::Authority::Transaction(
                self.policy
                    .transaction(&domain)
                    .map_err(|_| WirelessError::HardwareError)?,
            ))
            .map_err(|_| WirelessError::HardwareError)?;
        let hardware = &mut state.hardware;
        let (mac, tx_chains, phy) = (self.mac, self.tx_chains, self.phy);
        let join = crate::future_heap::build(|| {
            Connection::associate_links_in_domain(
                hardware,
                mac,
                beacon,
                auth,
                tx_chains,
                phy,
                Some(previous_ap),
                &domain,
                None,
                further,
            )
        });
        match join.await {
            Ok(connection) => {
                if mlo {
                    *self.mlo_report.lock() = connection.mlo_report();
                }
                install_connection(&mut state.connection, connection);
                if self.install_station_policy(&mut state).is_err() {
                    crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                    return Err(WirelessError::HardwareError);
                }
                state.needs_reset = false;
                let result = self
                    .publish_link(bssid, epoch)
                    .and_then(|()| self.refresh_receive_ipc(&mut state));
                if result.is_ok() {
                    self.mei_associated(&state);
                }
                if result.is_err() {
                    if self.healthy_close_pending(&state) {
                        // The terminal M4/key owner is still valid. Close
                        // owns its ordered native retirement; never publish
                        // data while that close waits for this state guard.
                        state.connection.as_mut().unwrap().authorized = false;
                    } else {
                        crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                    }
                }
                result.map_err(|_| WirelessError::HardwareError)
            }
            Err(error) => {
                use core::fmt::Write;
                let _ = writeln!(narf_console::Writer, "iwlwifi: roam failed: {}", error);
                crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                if error == "iwlwifi DMA allocation failed" {
                    Err(WirelessError::DmaAllocationFailed)
                } else {
                    Err(WirelessError::HardwareError)
                }
            }
        }
    }
}
