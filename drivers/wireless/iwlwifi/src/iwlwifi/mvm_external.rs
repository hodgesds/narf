// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! External-supplicant RSNA of the API77 station owner (AX200/AX201):
//! mvm/mac80211.c `__iwl_mvm_mac_set_key` → mvm/sta.c
//! `iwl_mvm_send_sta_key` (ADD_STA_KEY, the same 76-octet v2/v3 command the
//! in-driver handshake sends) and `iwl_mvm_send_sta_igtk` (MGMT_MCAST_KEY)
//! for keys from `NL80211_CMD_NEW_KEY`; the controlled port follows
//! external_sme.rs. TX is held (`disable_tx`) around every key change and the
//! RX epoch is resynchronized after it, as for the native owner's keys; key
//! fingerprints enter the same retired-key ledger.
use super::super::super::external_sme::{self, ControlRx, Request};
use super::*;
use narf_wireless::ExternalSecurity;

impl Owner {
    /// The association's RSNA belongs to an external supplicant.
    pub(in crate::iwlwifi) fn station_external(&self) -> bool {
        self.security.external()
    }

    /// Control-port frames received since the last call, in order.
    pub(in crate::iwlwifi) fn station_take_control_rx(&mut self) -> Vec<ControlRx> {
        self.security
            .active
            .as_mut()
            .and_then(|active| active.port.as_mut())
            .map(|port| port.take_rx())
            .unwrap_or_default()
    }

    /// A frame may enter the BA/A-MSDU batch producers: not while an
    /// external port is closed, and never the control port protocol (its
    /// protection is decided per frame).
    pub(in crate::iwlwifi) fn station_batch_allowed(&self, ethernet: &[u8]) -> bool {
        let Some(port) = self.security.active.as_ref().and_then(|a| a.port.as_ref()) else {
            return true;
        };
        port.open
            && ethernet
                .get(12..14)
                .map(|p| u16::from_be_bytes([p[0], p[1]]))
                != Some(port.control.ethertype)
    }

    /// TX admission of one ordinary 802.3 frame at the external port:
    /// `None` drops it, otherwise whether it is protected.
    pub(in crate::iwlwifi) fn external_tx(
        &self,
        ethernet: &[u8],
        no_encrypt: bool,
    ) -> Option<bool> {
        let active = self.security.active.as_ref()?;
        active
            .port
            .as_ref()?
            .transmit(self.mac?, ethernet, active.keys[0].is_some(), no_encrypt)
    }

    /// Start the external-supplicant RSNA on a completed protected data
    /// owner: no in-driver handshake, the port per `NL80211_ATTR_CONTROL_PORT`.
    pub(in crate::iwlwifi) async fn secure_external_using(
        &mut self,
        security: &ExternalSecurity,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        if self.phase != Phase::DataPrepared || self.security.started() {
            return Err("MVM external RSNA already started or data owner not ready");
        }
        self.security_status()?;
        let key_api = self.security_api()?;
        if let Err(error) = policy().and_then(|domain| self.check_link_power(&domain)) {
            return self.data_failed(error);
        }
        let pmf = self.associated_pmf();
        if pmf != security.use_mfp {
            return Err("MVM external association MFP differs from the request");
        }
        self.security.active = Some(Exchange {
            session: None,
            port: Some(alloc::boxed::Box::new(external_sme::Port::new(security))),
            pmf,
            igtks: [None, None],
            keys: core::array::from_fn(|_| None),
            incoming: VecDeque::new(),
            pending: None,
            waiting: false,
            complete: true,
            key_api,
            first_keys: true,
        });
        self.close_gen2_receive_epoch()?;
        self.phase = Phase::SecuringData;
        let result = async {
            self.fresh_data_policy(&mut policy).await?;
            let reply = self
                .qualified_link_command(
                    1,
                    0x18,
                    &super::super::auth::disable_tx(false),
                    &mut policy,
                )
                .await?;
            success(&reply)
        }
        .await;
        self.finish_security(result)
    }

    /// Apply one admitted request on the native owner. A control-port
    /// transmission with a cookie returns `(cookie, 802.3 frame, acked)`.
    pub(in crate::iwlwifi) async fn apply_external_using(
        &mut self,
        request: Request,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<Option<(u64, Vec<u8>, bool)>, &'static str> {
        if self.phase != Phase::DataPrepared || !self.security.external() {
            return Ok(None);
        }
        if let Err(error) = policy().and_then(|domain| self.check_link_power(&domain)) {
            return self.data_failed(error);
        }
        match request {
            Request::AddKey(key) => {
                let params = key.params();
                let result = if (4..=5).contains(&params.idx) {
                    self.external_igtk(params, &mut policy).await
                } else {
                    self.external_key(params, &mut policy).await
                };
                result.map(|()| None)
            }
            Request::DelKey { idx, pairwise } => self
                .external_remove(idx, pairwise, &mut policy)
                .await
                .map(|()| None),
            Request::Authorize(open) => {
                if let Some(port) = self
                    .security
                    .active
                    .as_mut()
                    .and_then(|active| active.port.as_mut())
                {
                    port.open = open;
                }
                Ok(None)
            }
            Request::Transmit {
                ethernet,
                no_encrypt,
                cookie,
            } => {
                let Some(protected) = self.external_tx(&ethernet, no_encrypt) else {
                    return Ok(cookie.map(|cookie| (cookie, ethernet.to_vec(), false)));
                };
                let acked = self
                    .external_transmit(&ethernet, protected, &mut policy)
                    .await?;
                Ok(cookie.map(|cookie| (cookie, ethernet.to_vec(), acked)))
            }
        }
    }

    /// The control-port frame on the management queue, as the native
    /// owner sends its EAPOL replies (`deliver_security_reply`).
    async fn external_transmit(
        &mut self,
        ethernet: &[u8],
        protected: bool,
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<bool, &'static str> {
        self.fresh_data_policy(policy).await?;
        let queue = self
            .management_queue
            .ok_or("MVM control-port management owner absent")?
            .id
            .ok_or("MVM control-port management queue absent")?;
        if !self.hardware.idle_tx_binding(queue, 0, 15) {
            return Err("MVM control-port management queue not terminal");
        }
        let status = self.security_status()?;
        let own = self.mac.ok_or("MVM control-port MAC missing")?;
        let data = self
            .power
            .prepared
            .as_mut()
            .unwrap()
            .mlme
            .data
            .as_mut()
            .unwrap();
        let basic = data.status.basic_rates;
        let mut frame = frame_api::transmit(own, status.bssid, data.sequence, ethernet, protected)
            .ok_or("MVM control-port frame geometry")?;
        data.sequence = data.sequence.wrapping_add(1) & 4095;
        // A3 is the BSSID; the 802.3 destination is the AP (control port).
        frame[16..22].copy_from_slice(&status.bssid);
        let rate = super::super::super::rates::Rates {
            supported: status.supported_rates,
            basic,
        }
        .management_rate(
            self.nvm.as_ref().unwrap().tx_chains
                & self.nvm.as_ref().unwrap().tx_chains.wrapping_neg(),
        );
        match self
            .qualified_management_transmit(queue, &frame, rate, policy)
            .await
        {
            Ok(()) => Ok(true),
            Err(super::super::super::runtime::TX_FAILED) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// One PTK (index 0) or GTK (1..=3): ADD_STA_KEY behind `disable_tx`,
    /// the RX epoch resynchronized, the RSC as the GTK replay floor. An
    /// identical key is not reinstalled (`ieee80211_key_identical`).
    async fn external_key(
        &mut self,
        params: &narf_wireless::KeyParams,
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        let cipher = external_sme::suite_type(params.cipher).ok_or("MVM external key cipher")?;
        if sta_key_cipher_flags(cipher).is_none() {
            return Err("MVM external key cipher not installed by ADD_STA_KEY");
        }
        let material = security::Key::new(cipher, &params.key).ok_or("MVM external key")?;
        let rsc = external_sme::rx_pn(&params.seq)?;
        let (group, id) = (!params.pairwise, params.idx);
        let slot = if group { id + 1 } else { 0 };
        let index = usize::from(slot);
        let active = self
            .security
            .active
            .as_ref()
            .ok_or("MVM external RSNA absent")?;
        if active.keys[index]
            .as_ref()
            .is_some_and(|old| *old.material == material)
        {
            return Ok(());
        }
        let key = NativeKey {
            material: Zeroizing::new(material),
            id,
            group,
            slot,
            rsc: if group { rsc } else { 0 },
            api: active.key_api,
            peer: self.security_status()?.bssid,
            tx_pn: 0,
            tx_base: 0,
            restored: None,
        };
        let digest = key_digest(key.material.material());
        if self.security.history.iter().any(|h| h.digest == digest) {
            // mac80211 would accept it; this owner never reuses a PN
            // history (KRACK floors), so fail closed instead.
            return Err("MVM external key material already used");
        }
        if self.security.history.len() >= HISTORY {
            return Err("MVM key history exhausted");
        }
        let pmf = active.pmf;
        self.clear_data_aggregate();
        self.retire_ba(Some(&mut *policy)).await?;
        let reply = self
            .qualified_link_command(1, 0x18, &super::super::auth::disable_tx(true), policy)
            .await?;
        success(&reply)?;
        let mut retired = None;
        if self.security.active.as_ref().unwrap().keys[index].is_some() {
            let history = self.snapshot_key_history(index)?;
            let old = self.security.active.as_ref().unwrap().keys[index]
                .as_ref()
                .unwrap();
            let remove = key_command(old, true, pmf);
            let reply = self
                .qualified_link_command(1, KEY, &remove[..], policy)
                .await?;
            success(&reply)?;
            self.security.active.as_mut().unwrap().keys[index] = None;
            retired = Some(history);
        }
        self.security.history.push(KeyHistory {
            digest,
            peer: key.peer,
            group,
            id,
            floors: [key.rsc; 17],
            tx_floor: 0,
            retired: false,
        });
        let body = key_command(&key, false, pmf);
        let tx_base = self.hardware.protected_transmits();
        let reply = self
            .qualified_link_command(1, KEY, &body[..], policy)
            .await?;
        success(&reply)?;
        let rsc = key.rsc;
        self.security.active.as_mut().unwrap().keys[index] = Some(NativeKey { tx_base, ..key });
        self.sync_security_rx(Some(&mut *policy)).await?;
        if let Some(history) = retired {
            self.security.history[history].retired = true;
        }
        let data = self
            .power
            .prepared
            .as_mut()
            .unwrap()
            .mlme
            .data
            .as_mut()
            .unwrap();
        if group {
            data.replay.group[usize::from(id)].fill(rsc);
            data.replay.group_valid[usize::from(id)] = true;
        } else {
            data.each_receiver(|replay, _| replay.reset_pairwise());
            data.pmf.mgmt_pn = 0;
        }
        let reply = self
            .qualified_link_command(1, 0x18, &super::super::auth::disable_tx(false), policy)
            .await?;
        success(&reply)?;
        self.security.active.as_mut().unwrap().first_keys = false;
        self.check_link_power(&policy()?)
    }

    /// An IGTK (4/5): MGMT_MCAST_KEY, then host BIP verification with the
    /// RSC as the IPN floor (`iwl_mvm_send_sta_igtk`).
    async fn external_igtk(
        &mut self,
        params: &narf_wireless::KeyParams,
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        let cipher = external_sme::suite_type(params.cipher).ok_or("MVM external IGTK cipher")?;
        let material =
            Zeroizing::new(security::Key::new(cipher, &params.key).ok_or("MVM external IGTK")?);
        let ipn = external_sme::rx_pn(&params.seq)?;
        let id = u16::from(params.idx);
        let active = self
            .security
            .active
            .as_ref()
            .ok_or("MVM external RSNA absent")?;
        if !active.pmf {
            return Err("MVM external IGTK without MFP");
        }
        let slot = usize::from(id - 4);
        if active.igtks[slot]
            .as_ref()
            .is_some_and(|k| *k.material == *material)
        {
            return Ok(());
        }
        let body = super::super::pmf::igtk_command(Some(&material), id, ipn)?;
        self.qualified_link_command(0, super::super::pmf::MGMT_MCAST_KEY, &body[..], policy)
            .await?;
        self.security.active.as_mut().unwrap().igtks[slot] = Some(InstalledIgtk {
            material: material.clone(),
            id,
        });
        let key = narf_wireless::mfp::BipKey::new(material.cipher(), material.material(), id, ipn)
            .map_err(|_| "MVM IGTK key index invalid")?;
        self.power
            .prepared
            .as_mut()
            .unwrap()
            .mlme
            .data
            .as_mut()
            .unwrap()
            .pmf
            .mfp
            .install_active(key);
        Ok(())
    }

    /// `drv_set_key(DISABLE_KEY)`: ADD_STA_KEY REMOVE (NOT_VALID|NO_ENC)
    /// or the MGMT_MCAST_KEY removal form for an IGTK.
    async fn external_remove(
        &mut self,
        idx: u8,
        pairwise: bool,
        policy: &mut impl FnMut() -> Result<RegulatoryDomain, &'static str>,
    ) -> Result<(), &'static str> {
        if (4..=5).contains(&idx) && !pairwise {
            let slot = usize::from(idx - 4);
            if self.security.active.as_ref().unwrap().igtks[slot].is_none() {
                return Ok(());
            }
            let body = super::super::pmf::igtk_command(None, u16::from(idx), 0)?;
            self.qualified_link_command(0, super::super::pmf::MGMT_MCAST_KEY, &body[..], policy)
                .await?;
            self.security.active.as_mut().unwrap().igtks[slot] = None;
            let mfp = &mut self
                .power
                .prepared
                .as_mut()
                .unwrap()
                .mlme
                .data
                .as_mut()
                .unwrap()
                .pmf
                .mfp;
            if mfp
                .active
                .as_ref()
                .is_some_and(|k| k.key_id == u16::from(idx))
            {
                mfp.active = None;
            } else {
                mfp.next = None;
            }
            return Ok(());
        }
        let index = if pairwise { 0 } else { usize::from(idx) + 1 };
        if self.security.active.as_ref().unwrap().keys[index].is_none() {
            return Ok(());
        }
        let pmf = self.security.active.as_ref().unwrap().pmf;
        let history = self.snapshot_key_history(index)?;
        let remove = key_command(
            self.security.active.as_ref().unwrap().keys[index]
                .as_ref()
                .unwrap(),
            true,
            pmf,
        );
        let reply = self
            .qualified_link_command(1, KEY, &remove[..], policy)
            .await?;
        success(&reply)?;
        self.security.active.as_mut().unwrap().keys[index] = None;
        self.sync_security_rx(Some(&mut *policy)).await?;
        self.security.history[history].retired = true;
        if !pairwise {
            self.power
                .prepared
                .as_mut()
                .unwrap()
                .mlme
                .data
                .as_mut()
                .unwrap()
                .replay
                .group_valid[usize::from(idx)] = false;
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_external_tests.rs"]
mod tests;
