// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! AP-initiated Multi-Link reconfiguration for the native MLD station
//! owned by [`Connection`] (sc_ml_reconf.rs): mlme.c
//! `ieee80211_ml_reconfiguration` reads each beacon's Reconfiguration
//! Multi-Link element, and `ieee80211_ml_reconf_work` removes the links
//! when the earliest AP Removal Timer expires, then
//! `cfg80211_links_removed` reports them.
//!
//! A removed active link is first left through the active-link request
//! (`ieee80211_set_active_links`, applied by `service_active_links`), with
//! the link kept unusable (dormant) meanwhile; the next maintenance pass
//! drops it from the valid links. The association link holds the fixed
//! FWlink0/STA0 identity in this owner, so its removal disconnects instead
//! (mac80211 would keep the association on another link).
use super::super::sc_ml_reconf;
use super::*;

impl Connection {
    /// The beacon interval (TU) of a valid link.
    fn link_beacon_interval(&self, link: u8) -> Option<u16> {
        let mld = self.mld.as_ref()?;
        if link == mld.association().spec_link {
            return Some(self.beacon.interval);
        }
        self.mld_links
            .iter()
            .find(|valid| valid.link_id() == link)
            .map(|valid| valid.beacon.interval)
    }

    /// mlme.c `ieee80211_ml_reconfiguration` for one beacon of the
    /// association (`ies` after the fixed fields).
    pub(super) fn ml_reconf_beacon(&mut self, ies: &[u8], valid: u16) {
        let parsed = sc_ml_reconf::ap_removal(ies);
        if parsed.is_none() {
            return;
        }
        let mut removal = self.neg_ttlm.removal;
        removal.beacon(
            parsed,
            valid,
            |link| self.link_beacon_interval(link),
            now_ms(),
        );
        self.neg_ttlm.removal = removal;
    }

    /// mlme.c `ieee80211_ml_reconf_work` when the removal is due.
    pub(super) fn service_ml_reconf(&mut self) -> Result<(), &'static str> {
        let Some(removed) = self.neg_ttlm.removal.due(now_ms()) else {
            return Ok(());
        };
        let Some(mld) = self.mld.clone() else {
            return Ok(());
        };
        let association = mld.association().spec_link;
        let valid = self.mld_valid_links() | 1 << association;
        let removed = removed & valid;
        let new_valid = valid & !removed;
        if removed == 0 {
            self.neg_ttlm.removal.removed = 0;
            self.neg_ttlm.removal.due_ms = None;
            return Ok(());
        }
        if new_valid & !self.ttlm.dormant == 0 {
            self.authorized = false;
            return Err("no valid links after ML reconfiguration");
        }
        if removed & (1 << association) != 0 {
            self.authorized = false;
            return Err("AP MLD removed the native association link");
        }
        let active = self.mld_active_links();
        if active & removed != 0 {
            let mut keep = active & !removed;
            if keep == 0 {
                keep = 1 << (new_valid & !self.ttlm.dormant).trailing_zeros();
            }
            // Unusable until dropped below; mac80211 sets the active links
            // inside the same work.
            self.ttlm.dormant |= removed;
            self.active_request = Some(keep);
            return Ok(());
        }
        self.mld_links
            .retain(|link| removed & (1 << link.link_id()) == 0);
        if let Some(security) = self.security.as_mut() {
            security.remove_further_links(removed);
        }
        self.ttlm.dormant &= !removed;
        let removal = &mut self.neg_ttlm.removal;
        removal.removed = 0;
        removal.due_ms = None;
        removal.reported |= removed;
        Ok(())
    }

    /// The links removed since the last report (`cfg80211_links_removed`).
    pub(in crate::iwlwifi) fn take_links_removed(&mut self) -> u16 {
        core::mem::take(&mut self.neg_ttlm.removal.reported)
    }
}
