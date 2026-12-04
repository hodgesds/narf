// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The native MLD `Device`'s nl80211 link-control requests, checked
//! synchronously as mac80211 does and applied by the maintenance worker:
//! SET_TID_TO_LINK_MAPPING (`ieee80211_req_neg_ttlm`, connection_ttlm.rs).
use super::sc_ttlm_neg::NegotiatedTtlm;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

/// Boxed in `Device`.
pub(super) struct Requests {
    /// `Connection::ttlm_view` of the current association (0: none).
    view: AtomicU32,
    ttlm: IrqSafeSpinLock<Option<narf_wireless::TtlmParams>>,
}

impl Requests {
    pub(super) fn new() -> Self {
        Self {
            view: AtomicU32::new(0),
            ttlm: IrqSafeSpinLock::new(None),
        }
    }

    /// The worker publishes the association's view every step; without an
    /// association a queued request is dropped.
    pub(super) fn publish(&self, view: u32) {
        self.view.store(view, Ordering::Release);
        if view == 0 {
            *self.ttlm.lock() = None;
        }
    }

    /// `ieee80211_set_ttlm` -> `ieee80211_req_neg_ttlm`: -EINVAL unless an
    /// MLD association whose AP MLD negotiates TTLM, maps inside its
    /// valid links, and `iwl_mld_can_neg_ttlm` accepts. The worker sends
    /// the request.
    pub(super) fn set_ttlm(&self, params: narf_wireless::TtlmParams) -> Result<(), i32> {
        use super::connection::negotiated_ttlm::{TTLM_VIEW_AP_NEGOTIATES, TTLM_VIEW_MLD};
        const EINVAL: i32 = 22;
        let view = self.view.load(Ordering::Acquire);
        if view & TTLM_VIEW_MLD == 0 {
            return Err(EINVAL);
        }
        NegotiatedTtlm::check_request(
            view & TTLM_VIEW_AP_NEGOTIATES != 0,
            &params.dlink,
            &params.ulink,
            view as u16,
        )
        .map_err(|()| EINVAL)?;
        *self.ttlm.lock() = Some(params);
        Ok(())
    }

    pub(super) fn take_ttlm(&self) -> Option<narf_wireless::TtlmParams> {
        self.ttlm.lock().take()
    }

    pub(super) fn pending(&self) -> bool {
        self.ttlm.lock().is_some()
    }
}
