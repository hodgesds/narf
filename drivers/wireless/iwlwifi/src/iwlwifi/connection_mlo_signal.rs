// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Signal-driven EMLSR decisions for the native Sc/Bz station MLD
//! (mld/stats.c `iwl_mld_process_per_link_stats` ->
//! `iwl_mld_update_link_sig`, EMLSR part; the CQM RSSI part is
//! connection_ps.rs): an active link's beacon-filter average energy
//! below IWL_MLD_LOW_RSSI_MLO_SCAN_THRESH outside EMLSR requests an
//! internal MLO scan, and in EMLSR a link below the low EMLSR threshold of
//! its width exits EMLSR (`IWL_MLD_EMLSR_EXIT_LOW_RSSI`) keeping the other
//! link.
use super::super::sc_emlsr::{self, Emlsr, LinkSignal};
use super::*;

impl Connection {
    /// The operating width of valid link `spec`, MHz.
    fn link_width_mhz(&self, spec: u8) -> u32 {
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
}
