// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! WoWLAN key handoff of the API77 RSNA owner (AX200/AX201).
//!
//! Suspend: `mvm/d3.c::iwl_mvm_wowlan_config_key_params` hands firmware the
//! KEK/KCK, replay counter, AKM and installed key ciphers
//! (`WOWLAN_KEK_KCK_MATERIAL`) so it can answer Group Key Handshakes in D3.
//! The in-driver supplicant supplies its own PTK; an external supplicant's
//! material comes from `set_rekey_data` (`iwl_mvm_set_rekey_data`).
//!
//! Resume: `iwl_mvm_setup_connection_keep` -> `iwl_mvm_gtk_rekey` and
//! `iwl_mvm_d3_igtk_bigtk_rekey_add`. On a unified image firmware already
//! holds the keys it negotiated (`iwl_mvm_mac_set_key` is a no-op with
//! `IWL_MVM_STATUS_IN_D3`), so no key command is sent: the host owner adopts
//! each new GTK/IGTK with the cipher and length of the key it replaces
//! (`ieee80211_gtk_rekey_add`), identical material is skipped (-EALREADY),
//! the GTK takes firmware's per-TID RX counters, the IGTK its IPN, and the
//! in-driver supplicant's replay counter moves to firmware's. Unlike
//! mac80211, material already in the retired-key ledger fails closed (the
//! caller then restarts), as for every other key this owner installs.
use super::super::super::mvm_d3 as d3;
use super::*;

impl Context {
    /// Firmware received KEK/KCK material in the current D3 suspend.
    pub(in crate::iwlwifi) fn take_d3_rekey(&mut self) -> bool {
        core::mem::take(&mut self.d3_rekey)
    }
}

impl Owner {
    /// WOWLAN_KEK_KCK_MATERIAL v4 for the associated RSNA, or `None` when
    /// there is no material (`rekey_data.valid` false: open BSS, or an
    /// external supplicant that never called `set_rekey_data` for this BSS).
    pub(in crate::iwlwifi) fn wowlan_rekey_command(
        &self,
        external: Option<&d3::RekeyMaterial>,
        sta_id: u8,
    ) -> Option<Zeroizing<[u8; 96]>> {
        let active = self.security.active.as_ref()?;
        let mut material = match (&active.session, external) {
            (Some(session), _) => {
                let (kck, kek, replay, akm) = session.rekey_offload()?;
                d3::RekeyMaterial::new(kck, kek, replay, akm)?
            }
            (None, Some(external)) if active.port.is_some() => external.clone(),
            _ => return None,
        };
        // iwl_mvm_wowlan_gtk_type_iter: group (sta == NULL) and IGTK ciphers.
        material.gtk_cipher = active.keys[1..]
            .iter()
            .flatten()
            .next()
            .map_or(0, |key| d3::key_type_cipher(key.material.cipher()));
        material.igtk_cipher = active
            .igtks
            .iter()
            .flatten()
            .next()
            .map_or(0, |key| d3::key_type_cipher(key.material.cipher()));
        Some(d3::kek_kck_material_v4(sta_id, &material))
    }

    /// Record that firmware owns rekeying for this D3 period.
    pub(in crate::iwlwifi) fn set_wowlan_rekey_offloaded(&mut self) {
        self.security.d3_rekey = true;
    }

    /// Adopt the keys firmware negotiated in D3 and raise the in-driver
    /// supplicant's replay counter.
    pub(in crate::iwlwifi) fn wowlan_adopt_rekeys(
        &mut self,
        status: &d3::WakeStatus,
    ) -> Result<(), &'static str> {
        let peer = self
            .power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .map(|data| data.status.bssid)
            .ok_or("MVM WoWLAN rekey data owner absent")?;
        for gtk in &status.gtks {
            self.wowlan_adopt_gtk(gtk, status, peer)?;
        }
        if let Some(igtk) = &status.igtk {
            self.wowlan_adopt_igtk(igtk)?;
        }
        let active = self
            .security
            .active
            .as_mut()
            .ok_or("MVM WoWLAN rekey RSNA absent")?;
        if let Some(session) = active.session.as_mut() {
            session.advance_replay(status.replay_counter);
        }
        active.first_keys = false;
        Ok(())
    }

    fn wowlan_adopt_gtk(
        &mut self,
        gtk: &d3::ReportedGtk,
        status: &d3::WakeStatus,
        peer: [u8; 6],
    ) -> Result<(), &'static str> {
        let slot = usize::from(gtk.id) + 1;
        let active = self
            .security
            .active
            .as_ref()
            .ok_or("MVM WoWLAN rekey RSNA absent")?;
        // ieee80211_gtk_rekey_add: the key at this index, else any GTK,
        // supplies the cipher and key length.
        let previous = active.keys[slot]
            .as_ref()
            .or_else(|| active.keys[1..].iter().flatten().next())
            .ok_or("MVM WoWLAN rekey without a previous GTK")?;
        let cipher = previous.material.cipher();
        let len = previous.material.material().len();
        let material = security::Key::new(cipher, &gtk.key[..len])
            .ok_or("MVM WoWLAN rekeyed GTK length differs")?;
        if active.keys[slot]
            .as_ref()
            .is_some_and(|old| *old.material == material)
        {
            return Ok(()); // -EALREADY: firmware also reports old keys.
        }
        // iwl_mvm_set_key_rx_seq_idx: the counters firmware kept for it.
        let pns = status
            .gtk_rx
            .iter()
            .find(|(id, _)| *id == gtk.id)
            .map(|(_, pns)| *pns)
            .ok_or("MVM WoWLAN rekeyed GTK without RX counters")?;
        let highest = pns.iter().copied().max().unwrap_or(0);
        if highest >> 48 != 0 {
            return Err("MVM WoWLAN rekeyed GTK PN invalid");
        }
        let mut floors = [highest; 17];
        floors[..8].copy_from_slice(&pns);
        floors[16] = pns[0];
        let digest = key_digest(material.material());
        if self.security.history.iter().any(|h| h.digest == digest) {
            return Err("MVM WoWLAN rekeyed GTK material already used");
        }
        if self.security.history.len() >= HISTORY {
            return Err("MVM key history exhausted");
        }
        let (api, replaced) = (active.key_api, active.keys[slot].is_some());
        // Firmware replaced the old key itself; without a native REMOVE and
        // RX marker its ledger entry stays unretired (never reusable).
        if replaced {
            self.snapshot_key_history(slot)?;
        }
        self.security.history.push(KeyHistory {
            digest,
            peer,
            group: true,
            id: gtk.id,
            floors,
            tx_floor: 0,
            retired: false,
        });
        let tx_base = self.hardware.protected_transmits();
        self.security.active.as_mut().unwrap().keys[slot] = Some(NativeKey {
            material: Zeroizing::new(material),
            id: gtk.id,
            group: true,
            slot: slot as u8,
            rsc: highest,
            api,
            peer,
            tx_pn: 0,
            tx_base,
            restored: None,
        });
        let data = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .ok_or("MVM WoWLAN rekey data owner absent")?;
        let id = usize::from(gtk.id);
        data.each_receiver(|replay, _| {
            replay.group[id] = floors;
            replay.group_valid[id] = true;
        });
        Ok(())
    }

    fn wowlan_adopt_igtk(&mut self, igtk: &d3::ReportedIgtk) -> Result<(), &'static str> {
        let slot = usize::from(igtk.id - 4);
        let active = self
            .security
            .active
            .as_ref()
            .ok_or("MVM WoWLAN rekey RSNA absent")?;
        // For IGTK the other index (4 <-> 5) supplies the cipher.
        let previous = active.igtks[slot]
            .as_ref()
            .or(active.igtks[slot ^ 1].as_ref())
            .ok_or("MVM WoWLAN rekeyed IGTK without a previous IGTK")?;
        let cipher = previous.material.cipher();
        let len = previous.material.material().len();
        if igtk.ipn >> 48 != 0 {
            return Err("MVM WoWLAN rekeyed IGTK IPN invalid");
        }
        let material = Zeroizing::new(
            security::Key::new(cipher, &igtk.key[..len])
                .ok_or("MVM WoWLAN rekeyed IGTK length differs")?,
        );
        let same = active.igtks[slot]
            .as_ref()
            .is_some_and(|k| *k.material == *material);
        let data = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .ok_or("MVM WoWLAN rekey data owner absent")?;
        if same {
            // iwl_mvm_d3_update_igtk_bigtk: the installed IGTK continues at
            // firmware's IPN (raised only, never lowered).
            let store = &mut data.pmf.mfp;
            for key in [store.active.as_mut(), store.next.as_mut()]
                .into_iter()
                .flatten()
                .filter(|key| key.key_id == igtk.id)
            {
                key.rx_ipn = key.rx_ipn.max(igtk.ipn);
            }
            return Ok(());
        }
        let key = narf_wireless::mfp::BipKey::new(cipher, material.material(), igtk.id, igtk.ipn)
            .map_err(|_| "MVM WoWLAN rekeyed IGTK invalid")?;
        data.pmf.mfp.install_active(key);
        self.security.active.as_mut().unwrap().igtks[slot] = Some(InstalledIgtk {
            material,
            id: igtk.id,
        });
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
impl Owner {
    /// Installed GTK material at key index `id`, its install RSC and the
    /// host RX floor of TID `tid` (fixture view; never in production).
    pub(in crate::iwlwifi) fn model_group_key(&self, id: u8, tid: usize) -> Option<(Vec<u8>, u64)> {
        let key = self.security.active.as_ref()?.keys[usize::from(id) + 1].as_ref()?;
        let data = self.power.prepared.as_ref()?.mlme.data.as_ref()?;
        data.replay.group_valid[usize::from(id)].then(|| {
            (
                key.material.material().to_vec(),
                data.replay.group[usize::from(id)][tid],
            )
        })
    }
    /// The in-driver supplicant's last accepted EAPOL-Key replay counter.
    pub(in crate::iwlwifi) fn model_session_replay(&self) -> Option<u64> {
        let session = self.security.active.as_ref()?.session.as_ref()?;
        session.rekey_offload().map(|(_, _, replay, _)| replay)
    }
}
