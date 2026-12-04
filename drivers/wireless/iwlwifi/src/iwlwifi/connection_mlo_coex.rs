// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! BT coexistence for the native MLD station's EMLSR (sc_emlsr::bt_check,
//! mld/mlo.c `iwl_mld_emlsr_check_bt`).
use super::super::sc_emlsr;
use super::*;

impl Connection {
    /// `iwl_mld_emlsr_check_bt` for this association after `bt_active`
    /// changed (mld/coex.c `iwl_mld_handle_bt_coex_notif`): any active
    /// link on 2.4 GHz makes BT-on exit EMLSR.
    pub(super) fn emlsr_check_bt(&mut self) {
        let Some(mld) = self.mld.as_ref() else {
            return;
        };
        let two_ghz = mld
            .owners()
            .any(|owner| owner.channel.band == super::super::native_band::Band::Two);
        let capable = self.emlsr_capable();
        match sc_emlsr::bt_check(&mut self.emlsr, capable, self.bt_active, two_ghz, now_ms()) {
            Some(sc_emlsr::BtCheck::Exit(set)) => self.active_request = Some(set),
            Some(sc_emlsr::BtCheck::Retry) => self.mlo_select.scan_requested = true,
            None => {}
        }
    }
}
