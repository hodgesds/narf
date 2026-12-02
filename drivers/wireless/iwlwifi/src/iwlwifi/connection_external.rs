// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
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
                self.pairwise_key.is_some(),
                no_encrypt,
            ),
            None => Some(self.security.is_some()),
        }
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

    /// `drv_set_key(DISABLE_KEY)`.
    async fn external_del_key(
        &mut self,
        hw: &mut Hardware,
        id: u8,
        pairwise: bool,
    ) -> Result<(), &'static str> {
        if pairwise {
            let Some(mut old) = self.pairwise_key.take() else {
                return Ok(());
            };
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
