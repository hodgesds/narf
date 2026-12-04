// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! External-supplicant association of the Gen3 station owner (AX210 mvm
//! API89, Bz/Sc mld): keys from `NL80211_CMD_NEW_KEY`/`DEL_KEY`, the
//! controlled port and control-port TX, applied on the ordered maintenance
//! worker (external_sme.rs). The firmware commands are the same SEC_KEY_CMD
//! v1 ADD/REMOVE the in-driver handshake issues (mld/key.c
//! `iwl_mld_add_key`/`iwl_mld_remove_key`, `iwl_mld_get_key_flags`); the
//! host keeps the replay floors as it does for its own keys.
use super::super::external_sme::{self, ControlRx, Request};
use super::*;

impl Connection {
    /// The external-supplicant request of an association, if any.
    pub(super) fn external_join(auth: &AuthMethod) -> Option<&external_sme::Join> {
        match auth {
            AuthMethod::External(join) => Some(join),
            _ => None,
        }
    }

    /// The BSS is protected: received plaintext data other than EAPOL is
    /// dropped and protected frames are replay-checked.
    pub(super) fn rx_secure(&self) -> bool {
        self.security.is_some() || self.external.is_some()
    }

    /// An external-supplicant association (`SecurityConfig::External`).
    pub(in crate::iwlwifi) fn external(&self) -> bool {
        self.external.is_some()
    }

    /// The controlled port is open: the in-driver handshake completed, or
    /// the supplicant authorized the AP (`WLAN_STA_AUTHORIZED`).
    pub(super) fn port_authorized(&self) -> bool {
        self.authorized && self.external.as_ref().is_none_or(|port| port.open)
    }

    /// TX admission of one 802.3 frame: `None` drops it at a closed
    /// external port, otherwise whether it is protected.
    pub(super) fn tx_protection(&self, ethernet: &[u8], no_encrypt: bool) -> Option<bool> {
        match &self.external {
            Some(port) => port.transmit(
                self.management_addresses().0,
                ethernet,
                self.tx_key().is_some(),
                no_encrypt,
            ),
            None => Some(self.security.is_some()),
        }
    }

    /// The unicast TX key (`ieee80211_tx_h_select_key`): the PTK, else the
    /// default WEP key (`default_unicast_key`).
    pub(super) fn tx_key(&self) -> Option<&security::Key> {
        if let Some(key) = &self.pairwise_key {
            return Some(key);
        }
        let idx = self.external.as_ref()?.default_key?;
        self.group_keys
            .get(usize::from(idx))?
            .as_ref()
            .filter(|key| security::wep_cipher(key.cipher()))
    }

    /// Finish a Protected data frame (`header` octets of MAC header) for
    /// its TX key: TKIP gets the Michael MIC space (firmware inserts IV and
    /// MIC, `IEEE80211_KEY_FLAG_PUT_MIC_SPACE`); host WEP (mld) is
    /// encrypted here (`ieee80211_wep_encrypt`) and returns the
    /// [`HOST_PROTECTED`](super::super::data_queue::HOST_PROTECTED) assist
    /// marker (ENCRYPT_DIS). CCMP/GCMP and firmware WEP need nothing.
    pub(super) fn protect_tx(&mut self, frame: &mut Vec<u8>, header: usize) -> u32 {
        if frame.get(1).is_none_or(|fc| fc & 0x40 == 0) {
            return 0;
        }
        let Some(key) = self.tx_key().copied() else {
            return 0;
        };
        if key.cipher() == narf_wireless::rsn::CIPHER_TKIP {
            frame_api::legacy::put_mic_space(frame);
            return 0;
        }
        let pairwise = self.pairwise_key.is_some();
        let Some(port) = self.external.as_mut().filter(|port| port.host_wep) else {
            return 0;
        };
        if !security::wep_cipher(key.cipher()) {
            return 0;
        }
        let idx = if pairwise {
            0
        } else {
            port.default_key.unwrap_or(0)
        };
        let iv = port.next_wep_iv(key.material().len());
        frame_api::legacy::wep_encrypt(frame, header, iv, idx, key.material());
        super::super::data_queue::HOST_PROTECTED
    }

    /// TKIP/WEP receive state on every RX queue's replay table.
    fn each_legacy_rx(&mut self, mut f: impl FnMut(&mut frame_api::legacy::LegacyRx)) {
        f(self.replay.legacy_mut());
        for rx in &mut self.extra_rx {
            f(rx.replay.legacy_mut());
        }
    }

    /// A Michael MIC failure seen on receive, with the transmitter (the
    /// AP), for `cfg80211_michael_mic_failure`.
    pub(in crate::iwlwifi) fn take_michael_failure(
        &mut self,
    ) -> Option<([u8; 6], frame_api::legacy::MichaelFailure)> {
        let peer = self.management_addresses().1;
        let mut failure = self.replay.take_michael_failure();
        for rx in &mut self.extra_rx {
            failure = failure.or(rx.replay.take_michael_failure());
        }
        failure.map(|failure| (peer, failure))
    }

    /// Controlled-port admission of one received 802.3 frame. `encrypted`
    /// is the MPDU's verified protection.
    pub(super) fn external_receive(
        &mut self,
        ethernet: Vec<u8>,
        encrypted: bool,
    ) -> Option<Vec<u8>> {
        let local = self.management_addresses().0;
        match self.external.as_mut() {
            Some(port) => port.receive(local, ethernet, encrypted),
            None => Some(ethernet),
        }
    }

    /// Control-port frames received since the last call, in order.
    pub(in crate::iwlwifi) fn take_control_port_rx(&mut self) -> Vec<ControlRx> {
        self.external
            .as_mut()
            .map(|port| port.take_rx())
            .unwrap_or_default()
    }

    /// Apply one admitted request. A control-port transmission with a cookie
    /// returns `(cookie, 802.3 frame, acked)` for
    /// `cfg80211_control_port_tx_status`.
    pub(in crate::iwlwifi) async fn apply_external(
        &mut self,
        hw: &mut Hardware,
        request: Request,
    ) -> Result<Option<(u64, Vec<u8>, bool)>, &'static str> {
        if self.external.is_none() {
            return Ok(None);
        }
        match request {
            Request::AddKey(key) => self.external_add_key(hw, key.params()).await?,
            Request::DelKey { idx, pairwise } => self.external_del_key(hw, idx, pairwise).await?,
            Request::DefaultKey { idx, unicast, .. } => {
                // __ieee80211_set_default_key: only the unicast default
                // selects a station's TX key.
                if let Some(port) = self.external.as_mut().filter(|_| unicast) {
                    port.default_key = Some(idx);
                }
            }
            Request::Authorize(open) => {
                if let Some(port) = self.external.as_mut() {
                    port.open = open;
                }
                // mld/mac80211.c AUTHORIZED: the vif power command follows
                // the port (`iwl_mld_update_mac_power`).
                self.set_power_authorized(self.port_authorized());
            }
            Request::Transmit {
                ethernet,
                no_encrypt,
                cookie,
            } => {
                let Some(protected) = self.tx_protection(&ethernet, no_encrypt) else {
                    // tx.c drops it (unauthorized port); no ACK.
                    return Ok(cookie.map(|cookie| (cookie, ethernet.to_vec(), false)));
                };
                let acked = match self.send_ethernet(hw, &ethernet, protected).await {
                    Ok(()) => true,
                    Err(super::super::runtime::TX_FAILED) => false,
                    Err(error) => return Err(error),
                };
                return Ok(cookie.map(|cookie| (cookie, ethernet.to_vec(), acked)));
            }
        }
        Ok(None)
    }

    /// `drv_set_key(SET_KEY)`. An identical key is not reinstalled
    /// (key.c `ieee80211_key_identical`): that would reset its packet
    /// numbers.
    async fn external_add_key(
        &mut self,
        hw: &mut Hardware,
        key: &narf_wireless::KeyParams,
    ) -> Result<(), &'static str> {
        let cipher = external_sme::suite_type(key.cipher).ok_or("external key cipher")?;
        let material = security::Key::new(cipher, &key.key).ok_or("external key material")?;
        let pn = external_sme::rx_pn(&key.seq)?;
        let id = key.idx;
        if security::wep_cipher(cipher) {
            return self.external_add_wep(hw, key.pairwise, id, material).await;
        }
        let tkip = cipher == narf_wireless::rsn::CIPHER_TKIP;
        if key.pairwise {
            if self.pairwise_key == Some(material) {
                return Ok(());
            }
            self.receive_epoch = hw.close_receive_epoch()?;
            self.discard_reorder();
            self.actions.clear();
            hw.drain_transmits().await?;
            if let Some(old) = self.pairwise_key {
                remove_key(
                    hw,
                    self.pairwise_mask(),
                    0,
                    false,
                    self.pmf_negotiated,
                    &old,
                )
                .await?;
            }
            install_key(
                hw,
                self.pairwise_mask(),
                0,
                false,
                self.pmf_negotiated,
                &material,
                0,
            )
            .await?;
            if let Some(old) = &mut self.pairwise_key {
                old.zeroize();
            }
            self.pairwise_key = Some(material);
            self.each_legacy_rx(|rx| {
                rx.remove(true, 0);
                if tkip {
                    rx.install_tkip(true, 0, &key.key);
                }
            });
            self.replay.reset_pairwise();
            for rx in &mut self.extra_rx {
                rx.replay.reset_pairwise();
            }
            self.management_pn = 0;
        } else if (1..=3).contains(&id) {
            let slot = usize::from(id);
            if self.group_keys[slot] == Some(material) {
                return Ok(());
            }
            self.receive_epoch = hw.close_receive_epoch()?;
            let mask = self
                .association_key_mask()
                .ok_or("external GTK without a link")?;
            if let Some(old) = self.group_keys[slot] {
                remove_key(hw, mask, id, true, self.pmf_negotiated, &old).await?;
            }
            install_key(hw, mask, id, true, self.pmf_negotiated, &material, pn).await?;
            if let Some(old) = &mut self.group_keys[slot] {
                old.zeroize();
            }
            self.group_keys[slot] = Some(material);
            self.each_legacy_rx(|rx| {
                rx.remove(false, id);
                if tkip {
                    rx.install_tkip(false, id, &key.key);
                }
            });
            self.replay.group[slot].fill(pn);
            self.replay.group_valid[slot] = true;
            self.replay.reset_subframes();
            for rx in &mut self.extra_rx {
                rx.replay.reset_subframes();
            }
            self.discard_reorder();
        } else if (4..=5).contains(&id) {
            let key_id = u16::from(id);
            if self
                .mfp
                .find(key_id)
                .is_some_and(|old| old.cipher() == cipher && old.material() == material.material())
            {
                return Ok(());
            }
            self.receive_epoch = hw.close_receive_epoch()?;
            let mask = self
                .association_key_mask()
                .ok_or("external IGTK without a link")?;
            if let Some(old) = self
                .mfp
                .find(key_id)
                .and_then(|old| security::Key::new(old.cipher(), old.material()))
            {
                remove_key(hw, mask, id, true, true, &old).await?;
            }
            install_key(hw, mask, id, true, true, &material, pn).await?;
            let bip = narf_wireless::mfp::BipKey::new(cipher, material.material(), key_id, pn)
                .map_err(|_| "invalid external IGTK")?;
            self.mfp.install_active(bip);
            self.mfp_active = true;
        } else {
            return Err("external key index");
        }
        self.open_receive_epoch(hw).await
    }

    /// A WEP key (index 0..=3, or a pairwise key-mapping key at 0). mvm
    /// (AX210 API89) installs it in firmware twice, as multicast and as
    /// unicast (mvm/mld-key.c `iwl_mvm_mld_send_key`); mld (Bz/Sc) runs WEP
    /// on the host (`iwl_mld_set_key_add` -EOPNOTSUPP, mac80211 software
    /// crypto). WEP has no replay counter.
    async fn external_add_wep(
        &mut self,
        hw: &mut Hardware,
        pairwise: bool,
        id: u8,
        material: security::Key,
    ) -> Result<(), &'static str> {
        let slot = usize::from(id & 3);
        let current = if pairwise {
            self.pairwise_key
        } else {
            self.group_keys[slot]
        };
        if current == Some(material) {
            return Ok(());
        }
        self.receive_epoch = hw.close_receive_epoch()?;
        hw.drain_transmits().await?;
        if let Some(old) = current {
            self.remove_station_key(hw, pairwise, id, &old).await?;
        }
        if hw.uses_mld_station_protocol() {
            if let Some(port) = self.external.as_mut() {
                port.host_wep = true;
            }
            self.each_legacy_rx(|rx| {
                rx.remove(pairwise, id);
                rx.install_wep(id, material.material());
            });
        } else {
            let mask = if pairwise {
                self.pairwise_mask()
            } else {
                self.association_key_mask()
                    .ok_or("external WEP key without a link")?
            };
            self.each_legacy_rx(|rx| rx.firmware_wep = true);
            install_key(hw, mask, id, true, false, &material, 0).await?;
            let body = super::super::sc_security::wep_unicast_command(mask, id, &material, true)?;
            if !hw.command(5, 0x18, &body[..]).await?.payload.is_empty() {
                return Err("unexpected native WEP key-install receipt");
            }
        }
        if pairwise {
            if let Some(old) = &mut self.pairwise_key {
                old.zeroize();
            }
            self.pairwise_key = Some(material);
        } else {
            if let Some(old) = &mut self.group_keys[slot] {
                old.zeroize();
            }
            self.group_keys[slot] = Some(material);
        }
        self.discard_reorder();
        self.open_receive_epoch(hw).await
    }

    /// Remove an installed key of this identity (a WEP key's two firmware
    /// copies, `_iwl_mvm_sec_key_del`; a host WEP key from the RX tables).
    async fn remove_station_key(
        &mut self,
        hw: &mut Hardware,
        pairwise: bool,
        id: u8,
        old: &security::Key,
    ) -> Result<(), &'static str> {
        self.each_legacy_rx(|rx| rx.remove(pairwise, id));
        if security::wep_cipher(old.cipher()) {
            if hw.uses_mld_station_protocol() {
                return Ok(());
            }
            let mask = if pairwise {
                self.pairwise_mask()
            } else {
                match self.association_key_mask() {
                    Some(mask) => mask,
                    None => return Ok(()),
                }
            };
            remove_key(hw, mask, id, true, false, old).await?;
            let body = super::super::sc_security::wep_unicast_command(mask, id, old, false)?;
            if !hw.command(5, 0x18, &body[..]).await?.payload.is_empty() {
                return Err("unexpected native WEP key-removal receipt");
            }
            return Ok(());
        }
        if pairwise {
            remove_key(hw, self.pairwise_mask(), 0, false, self.pmf_negotiated, old).await
        } else {
            let Some(mask) = self.association_key_mask() else {
                return Ok(());
            };
            remove_key(hw, mask, id, true, self.pmf_negotiated, old).await
        }
    }

    /// `drv_set_key(DISABLE_KEY)`.
    async fn external_del_key(
        &mut self,
        hw: &mut Hardware,
        id: u8,
        pairwise: bool,
    ) -> Result<(), &'static str> {
        let wep = if pairwise {
            self.pairwise_key
        } else {
            self.group_keys.get(usize::from(id)).copied().flatten()
        }
        .filter(|key| security::wep_cipher(key.cipher()));
        if let Some(mut old) = wep {
            hw.drain_transmits().await?;
            let result = self.remove_station_key(hw, pairwise, id, &old).await;
            if pairwise {
                self.pairwise_key = None;
            } else {
                self.group_keys[usize::from(id)] = None;
            }
            old.zeroize();
            return result;
        }
        if pairwise {
            let Some(mut old) = self.pairwise_key.take() else {
                return Ok(());
            };
            self.each_legacy_rx(|rx| rx.remove(true, 0));
            hw.drain_transmits().await?;
            let result = remove_key(
                hw,
                self.pairwise_mask(),
                0,
                false,
                self.pmf_negotiated,
                &old,
            )
            .await;
            old.zeroize();
            return result;
        }
        let Some(mask) = self.association_key_mask() else {
            return Ok(());
        };
        if (1..=3).contains(&id) {
            let slot = usize::from(id);
            if let Some(mut old) = self.group_keys[slot].take() {
                self.each_legacy_rx(|rx| rx.remove(false, id));
                self.replay.group_valid[slot] = false;
                let result = remove_key(hw, mask, id, true, self.pmf_negotiated, &old).await;
                old.zeroize();
                result?;
            }
        } else if (4..=5).contains(&id) {
            let key_id = u16::from(id);
            if let Some(old) = self
                .mfp
                .find(key_id)
                .and_then(|old| security::Key::new(old.cipher(), old.material()))
            {
                if self.mfp.active.as_ref().is_some_and(|k| k.key_id == key_id) {
                    self.mfp.active = None;
                } else {
                    self.mfp.next = None;
                }
                self.mfp_active = self.mfp.active.is_some();
                remove_key(hw, mask, id, true, true, &old).await?;
            }
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "connection_external_tests.rs"]
mod tests;
