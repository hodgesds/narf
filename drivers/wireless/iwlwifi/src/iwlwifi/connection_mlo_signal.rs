// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Signal-driven EMLSR decisions for the native Sc/Bz station MLD
//! (mld/stats.c `iwl_mld_process_per_link_stats` ->
//! `iwl_mld_update_link_sig`, EMLSR part; the CQM RSSI part is
//! connection_ps.rs): an active link's beacon-filter average energy
//! below IWL_MLD_LOW_RSSI_MLO_SCAN_THRESH outside EMLSR requests an
//! internal MLO scan, and in EMLSR a link below the low EMLSR threshold of
//! its width exits EMLSR (`IWL_MLD_EMLSR_EXIT_LOW_RSSI`) keeping the other
//! link. The per-PHY channel load not by us then drives
//! `iwl_mld_emlsr_check_chan_load` (mlo.c): channel-load levels with
//! hysteresis request an internal MLO scan, a nearly idle primary channel
//! exits EMLSR (`IWL_MLD_EMLSR_EXIT_CHAN_LOAD`) and a threshold crossing
//! outside EMLSR retries it.
use super::super::sc_emlsr::{self, Emlsr, LinkSignal, LoadCheck, PhyLoad};
use super::*;

impl Connection {
    /// The operating width of valid link `spec`, MHz.
    pub(super) fn link_width_mhz(&self, spec: u8) -> u32 {
        let width = match &self.mld {
            Some(mld) if mld.association().spec_link != spec => self
                .mld_links
                .iter()
                .find(|valid| valid.link_id() == spec)
                .map_or(self.phy.width, |valid| valid.negotiated_phy().width),
            _ => self.phy.width,
        };
        20u32 << width.min(4)
    }

    /// One STATISTICS_OPER_NOTIF's per-link signals over the owned FW
    /// links (`iwl_mld_fw_id_to_link_conf`), applied to `emlsr` (the
    /// notification handler's working copy). Returns an EMLSR exit's
    /// active-link request.
    pub(super) fn link_signals(
        &mut self,
        emlsr: &mut Emlsr,
        payload: &[u8],
        now_ms: u64,
    ) -> Option<u16> {
        if !self.multi_link() {
            return None;
        }
        let signals = sc_emlsr::per_link_signals(payload).ok()?;
        let owners: Vec<(u8, u8)> = self
            .mld
            .as_ref()?
            .owners()
            .map(|owner| (owner.spec_link, owner.fw_link))
            .collect();
        let mut request = None;
        for (spec, fw_link) in owners {
            let Some(&signal) = signals.get(usize::from(fw_link)) else {
                continue;
            };
            let width = self.link_width_mhz(spec);
            match emlsr.link_signal(spec, signal, width, now_ms) {
                LinkSignal::Rescan => self.mlo_select.scan_requested = true,
                LinkSignal::Exit(set) => request = Some(set),
                LinkSignal::None => {}
            }
        }
        request
    }

    /// link.c `iwl_mld_get_chan_load_from_element` on valid link `spec`'s
    /// `bss->beacon_ies`: the newest scanned Beacon's BSS Load, else the
    /// beacon this link was admitted from.
    fn link_bss_load(&self, spec: u8) -> Option<u8> {
        if let Some(seen) = self
            .mlo_select
            .bss_load
            .get(usize::from(spec))
            .copied()
            .flatten()
        {
            return seen;
        }
        let ies = match &self.mld {
            Some(mld) if mld.association().spec_link != spec => {
                &self
                    .mld_links
                    .iter()
                    .find(|valid| valid.link_id() == spec)?
                    .beacon
                    .information_elements
            }
            _ => &self.beacon.information_elements,
        };
        sc_emlsr::bss_load_channel_util(ies)
    }

    /// mlo.c `_iwl_mld_exit_emlsr` -> `iwl_mld_clear_avg_chan_load_iter`:
    /// an EMLSR exit zeroes every PHY's average load not by us.
    pub(super) fn clear_stale_chan_load(&mut self) {
        if self.emlsr.take_chan_load_stale() {
            self.mlo_select.measure.avg_not_by_us = [0; sc_emlsr::STATS_PHYS];
        }
    }

    /// stats.c `iwl_mld_process_per_phy_stats` over the PHYs with a
    /// channel context, then `iwl_mld_emlsr_check_chan_load` for each PHY
    /// it accepted, on `emlsr` (the notification handler's working copy).
    /// A requested scan is recorded; an EMLSR exit's active-link request is
    /// returned.
    pub(super) fn phy_loads(
        &mut self,
        emlsr: &mut Emlsr,
        payload: &[u8],
        now_ms: u64,
    ) -> Option<u16> {
        let loads = sc_emlsr::per_phy_loads(payload).ok()?;
        if emlsr.take_chan_load_stale() {
            self.mlo_select.measure.avg_not_by_us = [0; sc_emlsr::STATS_PHYS];
        }
        let phys = self.active_phy_ids();
        let checked = self.mlo_select.measure.update_phys(&loads, &phys);
        if !self.multi_link() {
            return None;
        }
        let association = self.mld.as_ref()?.association().spec_link;
        let association_phy = self
            .mld
            .as_ref()
            .is_some_and(|mld| mld.association_active())
            .then_some(0u8);
        // Active links and their PHYs (`link_conf->chanctx_conf`).
        let active: Vec<(u8, u8)> = association_phy
            .map(|phy| (association, phy))
            .into_iter()
            .chain(
                self.mld_links
                    .iter()
                    .filter_map(|valid| valid.active.map(|(_, phy)| (valid.link_id(), phy))),
            )
            .collect();
        let capable = self.emlsr_capable();
        let mut request = None;
        for (phy, old) in checked.iter().enumerate() {
            let Some(old) = *old else {
                continue;
            };
            let links: Vec<(u8, Option<u8>)> = active
                .iter()
                .filter(|&&(_, link_phy)| usize::from(link_phy) == phy)
                .map(|&(link, _)| (link, self.link_bss_load(link)))
                .collect();
            let Some(&(first, _)) = links.first() else {
                continue;
            };
            let measure = &self.mlo_select.measure;
            let load = PhyLoad {
                links: &links,
                by_us: measure.load_by_us[phy],
                width_mhz: self.link_width_mhz(first),
                old,
                new: measure.avg_not_by_us[phy],
            };
            match emlsr.chan_load_check(&load, capable, now_ms) {
                LoadCheck::Scan => self.mlo_select.scan_requested = true,
                LoadCheck::Exit(set) => request = Some(set),
                LoadCheck::None => {}
            }
        }
        request
    }
}
