// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! WoWLAN for the native Sc/Bz station MLD (mld/d3.c). Suspend first
//! blocks EMLSR (`iwl_mld_block_emlsr_sync(IWL_MLD_EMLSR_BLOCKED_WOWLAN)`,
//! keeping the primary link), so firmware sleeps on one link STA
//! (`iwl_mld_fw_sta_id_mask` must name one station). Resume installs the
//! GTK/IGTK rekeys firmware reports for the other valid links
//! (`iwl_mld_mlo_rekey`: a valid, inactive link only; an active link's
//! keys arrive through the ordinary GTK/IGTK report) and unblocks EMLSR
//! when the connection is kept (`iwl_mld_wowlan_resume`).
use super::super::{mvm_d3::MloGtk, sc_emlsr};
use super::*;

/// `enum iwl_wowlan_mlo_gtk_type`.
const MLO_GTK_TYPE_GTK: u8 = 0;
const MLO_GTK_TYPE_IGTK: u8 = 1;
const MLO_GTK_TYPE_BIGTK: u8 = 2;

impl Connection {
    /// The native WoWLAN owner holds the association link's counters and
    /// keys (FW link 0 / STA 0): an MLD association qualifies while the
    /// association link is active and is (or, once EMLSR is blocked, will
    /// be) the only active link.
    pub(super) fn wowlan_mld_ready(&self) -> bool {
        let Some(mld) = &self.mld else {
            return true;
        };
        mld.association_active()
            && (mld.association_only()
                || self.emlsr.emlsr_active()
                    && self.emlsr.primary_link() == mld.association().spec_link)
    }

    /// `iwl_mld_block_emlsr_sync(IWL_MLD_EMLSR_BLOCKED_WOWLAN, primary)`:
    /// leave EMLSR on the primary link before the WoWLAN configuration.
    pub(super) async fn wowlan_block_emlsr(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        if self.mld.is_none() {
            return Ok(());
        }
        let capable = self.emlsr_capable();
        let keep = self.emlsr.primary_link();
        if let Some(set) = self
            .emlsr
            .block(sc_emlsr::blocked::WOWLAN, keep, capable, now_ms())
        {
            self.active_request = Some(set);
        }
        if self.active_request.is_some() {
            self.service_active_links(hw).await?;
        }
        if !self.mld.as_ref().is_some_and(|mld| mld.association_only()) {
            return Err("Gen3 WoWLAN MLD station did not leave EMLSR on its association link");
        }
        Ok(())
    }

    /// `iwl_mld_unblock_emlsr(IWL_MLD_EMLSR_BLOCKED_WOWLAN)` after a kept
    /// connection: a fully unblocked EMLSR rescans and reselects.
    pub(super) fn wowlan_unblock_emlsr(&mut self) {
        if self.mld.is_none() {
            return;
        }
        let capable = self.emlsr_capable();
        if self.emlsr.unblock(sc_emlsr::blocked::WOWLAN, capable) {
            self.mlo_select.scan_requested = true;
        }
    }

    /// `iwl_mld_mlo_rekey`: each reported MLO key of a valid, inactive
    /// further link replaces that link's GTK (id 1..3) or IGTK (4/5) with
    /// the cipher and length of the key it rekeys and firmware's PN as its
    /// RX floor (group keys are non-QoS, TID 0). Out-of-range entries are
    /// skipped (`IWL_FW_CHECK` continue), as are active and unknown links.
    /// A BIGTK has no further-link owner here and is skipped too.
    pub(super) async fn wowlan_mlo_rekey(
        &mut self,
        hw: &mut Hardware,
        keys: &[MloGtk],
    ) -> Result<(), &'static str> {
        for reported in keys {
            if reported.link_id >= 15 || reported.id >= 8 || reported.kind > MLO_GTK_TYPE_BIGTK {
                continue;
            }
            let Some(valid) = self
                .mld_links
                .iter()
                .find(|valid| valid.link_id() == reported.link_id)
            else {
                continue;
            };
            if valid.active.is_some() || reported.kind == MLO_GTK_TYPE_BIGTK {
                continue;
            }
            let Some(previous) = valid.keys.as_ref() else {
                return Err("Gen3 WoWLAN MLO rekey of a link without keys");
            };
            let mut next = security::LinkGroupKeys {
                link_id: previous.link_id,
                group: previous.group,
                group_id: previous.group_id,
                group_rx_pn: previous.group_rx_pn,
                igtk: previous.igtk,
            };
            if reported.pn >> 48 != 0 {
                return Err("Gen3 WoWLAN MLO rekey PN invalid");
            }
            match reported.kind {
                MLO_GTK_TYPE_GTK => {
                    if !(1..=3).contains(&reported.id) {
                        return Err("Gen3 WoWLAN MLO GTK index invalid");
                    }
                    let len = previous.group.material().len();
                    next.group = security::Key::new(previous.group.cipher(), &reported.key[..len])
                        .ok_or("Gen3 WoWLAN MLO GTK length differs")?;
                    next.group_id = reported.id;
                    next.group_rx_pn = reported.pn;
                }
                MLO_GTK_TYPE_IGTK => {
                    let Some((igtk, _, _)) = previous.igtk else {
                        return Err("Gen3 WoWLAN MLO IGTK rekey without an IGTK");
                    };
                    if !(4..=5).contains(&reported.id) {
                        return Err("Gen3 WoWLAN MLO IGTK index invalid");
                    }
                    let len = igtk.material().len();
                    let key = security::Key::new(igtk.cipher(), &reported.key[..len])
                        .ok_or("Gen3 WoWLAN MLO IGTK length differs")?;
                    next.igtk = Some((key, u16::from(reported.id), reported.pn));
                }
                _ => continue,
            }
            self.adopt_link_keys(hw, next).await?;
        }
        Ok(())
    }
}
