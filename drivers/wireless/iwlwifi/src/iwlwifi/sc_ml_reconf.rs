// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Multi-Link reconfiguration for the native Sc/Bz station MLD
//! (Linux `net/mac80211/mlme.c`): the station's ML Reconfiguration
//! Request (`ieee80211_build_ml_reconf_req`) and the AP MLD's response
//! (`ieee80211_process_ml_reconf_resp`), Protected EHT Action codes 11
//! and 12.
//!
//! WIRE VALUES, VERIFIED (#1553). The request carries a Multi-Link
//! element of type RECONF with per-station profiles: control type 2,
//! MLD MAC address always present, EML capabilities when EMLSR/EMLMR is
//! supported, MLD capabilities and operations when links are added;
//! each changing link gets a per-STA profile subelement (id 0) whose
//! control carries the link id, the operation (ADD_LINK 2 / DEL_LINK 3),
//! COMPLETE_PROFILE for adds, and STA-MAC-ADDR-PRESENT. An add profile
//! carries the STA MAC address, the capability field, the link's
//! operational elements (caller-supplied, copied verbatim), and the WMM
//! info IE (`ieee80211_add_wmm_info_ie`). The response carries a `count`
//! of `struct ieee80211_ml_reconf_status` duples (link id in the info
//! low nibble + LE16 status) followed, when links were added, by a group
//! key data length byte and the group key bytes. An ML element over 255
//! bytes is refused by the request builder (Linux fragments it,
//! `ieee80211_fragment_element`).

use super::sc_ttlm_neg::PROT_EHT_CATEGORY;
use alloc::vec::Vec;

/// `WLAN_PROTECTED_EHT_ACTION_LINK_RECONFIG_REQ/RESP` (ieee80211-eht.h).
pub(super) const PROT_EHT_ML_RECONF_REQUEST: u8 = 11;
pub(super) const PROT_EHT_ML_RECONF_RESPONSE: u8 = 12;

/// `IEEE80211_MLD_CAP_OP_LINK_RECONF_SUPPORT` (ieee80211-eht.h).
pub(super) const MLD_CAP_OP_LINK_RECONF_SUPPORT: u16 = 0x2000;

/// Linux `WLAN_EID_EXT_EHT_MULTI_LINK` (`include/linux/ieee80211.h:1825`).
pub(super) const ML_EXT_ID: u8 = 107;

/// Multi-Link element control: type RECONF (2) in bits 0..2, and the
/// RECONF common-info presence bits (Linux
/// `include/linux/ieee80211-eht.h:464-467, 562-566`).
pub(super) const ML_CONTROL_TYPE_RECONF: u16 = 2;
pub(super) const MLC_RECONF_PRES_MLD_MAC_ADDR: u16 = 0x0010;
pub(super) const MLC_RECONF_PRES_EML_CAPA: u16 = 0x0020;
pub(super) const MLC_RECONF_PRES_MLD_CAPA_OP: u16 = 0x0040;

/// Per-STA profile subelement id (Linux
/// `include/linux/ieee80211-eht.h:1003`).
pub(super) const MLE_SUBELEM_PER_STA_PROFILE: u8 = 0;

/// RECONF per-STA profile control bits (Linux
/// `include/linux/ieee80211-eht.h:1151-1159`): link id in bits 0..3,
/// COMPLETE_PROFILE for adds, STA-MAC-ADDR-PRESENT, operation type in
/// bits 7..10 (ADD_LINK 2, DEL_LINK 3).
pub(super) const MLE_STA_RECONF_CONTROL_LINK_ID: u16 = 0x000f;
pub(super) const MLE_STA_RECONF_CONTROL_COMPLETE_PROFILE: u16 = 0x0010;
pub(super) const MLE_STA_RECONF_CONTROL_STA_MAC_ADDR_PRESENT: u16 = 0x0020;
pub(super) const MLE_STA_RECONF_CONTROL_OPERATION_TYPE: u16 = 0x0780;
pub(super) const MLE_STA_RECONF_CONTROL_OPERATION_TYPE_ADD_LINK: u16 = 2;
pub(super) const MLE_STA_RECONF_CONTROL_OPERATION_TYPE_DEL_LINK: u16 = 3;

/// EML capability bits gating the EML Capabilities field in RECONF
/// common info (Linux `ieee80211-eht.h:499,521`).
pub(super) const EML_CAP_EMLSR_SUPP: u16 = 0x0001;
pub(super) const EML_CAP_EMLMR_SUPPORT: u16 = 0x0080;

/// A reconfiguration status duple's link id lives in the info byte's
/// low nibble (Linux `struct ieee80211_ml_reconf_status`,
/// `include/linux/ieee80211.h:1225-1230`).
pub(super) const ML_RECONF_LINK_ID_MASK: u8 = 0x0f;

/// Linux `IEEE80211_MLD_MAX_NUM_LINKS` (`ieee80211-eht.h:462`); link
/// id 15 is reserved.
pub(super) const MLD_MAX_NUM_LINKS: u8 = 15;

/// One link to add in an ML reconfiguration request: the STA MAC
/// address the AP assigned the link, the capability field, the link's
/// operational elements copied from its BSS (opaque to this engine,
/// carried verbatim, as Linux copies `add_links_data->link[].elems`),
/// and the QoS info byte for the WMM info IE (Linux: U-APSD queues /
/// max SP length, else 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AddLink<'a> {
    pub link_id: u8,
    pub sta_addr: [u8; 6],
    pub capab: u16,
    pub elems: &'a [u8],
    pub qos_info: u8,
}

/// One link to remove in an ML reconfiguration request: the STA MAC
/// address of the link being removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RemoveLink {
    pub link_id: u8,
    pub sta_addr: [u8; 6],
}

/// Linux `ieee80211_add_wmm_info_ie` (`net/mac80211/util.c:4493`):
/// vendor-specific element, WFA OUI 00:50:F2, WME type 2, info subtype
/// 0, version 1, QoS info byte.
fn build_wmm_info_ie(qos_info: u8) -> [u8; 9] {
    [221, 7, 0x00, 0x50, 0xf2, 2, 0, 1, qos_info]
}

/// Build an ML Reconfiguration Request action frame body (no 802.11
/// header), Linux `ieee80211_build_ml_reconf_req`
/// (`net/mac80211/mlme.c:11218`): category, action 11, dialog token,
/// then the Multi-Link element of type RECONF with per-station profiles
/// in ascending link-id order. `mld_capa_ops` is the advertised MLD
/// capabilities and operations (it is only carried when links are
/// added); `eml_capa` is carried, with its presence bit, only when
/// links are added and EMLSR/EMLMR is supported, exactly as Linux
/// gates it. Returns `None` if a link id is out of range, a link is
/// listed twice or on both sides, or the ML element would exceed 255
/// bytes (Linux fragments it with `ieee80211_fragment_element`; that
/// is a remainder, not a silent truncation).
pub(super) fn build_ml_reconf_request(
    token: u8,
    mld_mac_addr: [u8; 6],
    mld_capa_ops: u16,
    eml_capa: u16,
    add: &[AddLink],
    remove: &[RemoveLink],
) -> Option<Vec<u8>> {
    let adding = !add.is_empty();
    let eml = adding && eml_capa & (EML_CAP_EMLSR_SUPP | EML_CAP_EMLMR_SUPPORT) != 0;
    let mut control = ML_CONTROL_TYPE_RECONF | MLC_RECONF_PRES_MLD_MAC_ADDR;
    if eml {
        control |= MLC_RECONF_PRES_EML_CAPA;
    }
    if adding {
        control |= MLC_RECONF_PRES_MLD_CAPA_OP;
    }
    let common_len: usize = 1 + 6 + if eml { 2 } else { 0 } + if adding { 2 } else { 0 };
    // One profile per changing link; profiles are emitted in ascending
    // link-id order, as Linux's single link-id loop does.
    let mut profiles = Vec::new();
    let mut seen: u16 = 0;
    for link_id in 0..MLD_MAX_NUM_LINKS {
        let bit = 1u16 << link_id;
        if let Some(link) = add.iter().find(|l| l.link_id == link_id) {
            seen |= bit;
            let sta_info_len = 1 + 6 + 2 + link.elems.len() + 9;
            if sta_info_len > u8::MAX as usize - 2 {
                return None;
            }
            let ctrl = u16::from(link_id) & MLE_STA_RECONF_CONTROL_LINK_ID
                | MLE_STA_RECONF_CONTROL_COMPLETE_PROFILE
                | MLE_STA_RECONF_CONTROL_STA_MAC_ADDR_PRESENT
                | (MLE_STA_RECONF_CONTROL_OPERATION_TYPE_ADD_LINK << 7)
                    & MLE_STA_RECONF_CONTROL_OPERATION_TYPE;
            profiles.push(MLE_SUBELEM_PER_STA_PROFILE);
            profiles.push((2 + sta_info_len) as u8);
            profiles.extend_from_slice(&ctrl.to_le_bytes());
            profiles.push(sta_info_len as u8);
            profiles.extend_from_slice(&link.sta_addr);
            profiles.extend_from_slice(&link.capab.to_le_bytes());
            profiles.extend_from_slice(link.elems);
            profiles.extend_from_slice(&build_wmm_info_ie(link.qos_info));
        } else if let Some(link) = remove.iter().find(|l| l.link_id == link_id) {
            seen |= bit;
            let ctrl = u16::from(link_id) & MLE_STA_RECONF_CONTROL_LINK_ID
                | MLE_STA_RECONF_CONTROL_STA_MAC_ADDR_PRESENT
                | (MLE_STA_RECONF_CONTROL_OPERATION_TYPE_DEL_LINK << 7)
                    & MLE_STA_RECONF_CONTROL_OPERATION_TYPE;
            profiles.push(MLE_SUBELEM_PER_STA_PROFILE);
            profiles.push(9);
            profiles.extend_from_slice(&ctrl.to_le_bytes());
            profiles.push(7);
            profiles.extend_from_slice(&link.sta_addr);
        }
    }
    // Any add/remove entry whose link id is out of range, or a link
    // listed twice, is not covered by the loop above.
    if add.iter().any(|l| l.link_id >= MLD_MAX_NUM_LINKS)
        || remove.iter().any(|l| l.link_id >= MLD_MAX_NUM_LINKS)
        || add.len() + remove.len() != seen.count_ones() as usize
    {
        return None;
    }
    let elem_len = 1 + 2 + common_len + profiles.len();
    if elem_len > u8::MAX as usize {
        return None;
    }
    let mut frame = alloc::vec![PROT_EHT_CATEGORY, PROT_EHT_ML_RECONF_REQUEST, token];
    frame.push(255);
    frame.push(elem_len as u8);
    frame.push(ML_EXT_ID);
    frame.extend_from_slice(&control.to_le_bytes());
    frame.push(common_len as u8);
    frame.extend_from_slice(&mld_mac_addr);
    if eml {
        frame.extend_from_slice(&eml_capa.to_le_bytes());
    }
    if adding {
        frame.extend_from_slice(&mld_capa_ops.to_le_bytes());
    }
    frame.extend_from_slice(&profiles);
    Some(frame)
}

/// Why a response was not accepted: `Ignored` is a frame mac80211 drops
/// without effect (no exchange, another dialog token, too short);
/// `Disconnect` is `__ieee80211_disconnect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReconfError {
    Ignored,
    Disconnect,
}

/// A reconfiguration acceptance: the links the AP MLD added and removed,
/// and the opaque Group Key Data (empty when no link was added).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReconfOutcome {
    pub added: u16,
    pub removed: u16,
    pub group_key_data: Vec<u8>,
    /// Offset of the elements after the Group Key Data field in the
    /// action body (the added links' Basic Multi-Link element).
    pub elements_at: usize,
}

/// `ifmgd->reconf`: the dialog token and the links the request asked to
/// add and remove.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PendingReconf {
    pub dialog_token: u8,
    pub added_links: u16,
    pub removed_links: u16,
}

impl PendingReconf {
    /// The status-duple and group-key part of mlme.c
    /// `ieee80211_process_ml_reconf_resp` over an action body (category
    /// onwards): every changed link has exactly one duple; a failed
    /// removal disconnects, a failed add drops that link; Group Key Data
    /// must be present when a link was added.
    pub(super) fn response(&self, body: &[u8]) -> Result<ReconfOutcome, ReconfError> {
        if body.len() < 4
            || body[0] != PROT_EHT_CATEGORY
            || body[1] != PROT_EHT_ML_RECONF_RESPONSE
            || body[2] != self.dialog_token
            || self.added_links | self.removed_links == 0
        {
            return Err(ReconfError::Ignored);
        }
        let count = usize::from(body[3]);
        let mut pos = 4;
        if body.len() - pos < count * 3 {
            return Err(ReconfError::Disconnect);
        }
        let mut link_mask = self.added_links | self.removed_links;
        let mut added = self.added_links;
        for _ in 0..count {
            let link_id = body[pos] & ML_RECONF_LINK_ID_MASK;
            let status = u16::from_le_bytes([body[pos + 1], body[pos + 2]]);
            if link_mask & (1 << link_id) == 0 {
                return Err(ReconfError::Disconnect);
            }
            link_mask &= !(1 << link_id);
            if status != 0 {
                if self.removed_links & (1 << link_id) != 0 {
                    return Err(ReconfError::Disconnect);
                }
                added &= !(1 << link_id);
            }
            pos += 3;
        }
        if link_mask != 0 {
            return Err(ReconfError::Disconnect);
        }
        let mut group_key_data = Vec::new();
        if added != 0 {
            let Some(&len) = body.get(pos) else {
                return Err(ReconfError::Disconnect);
            };
            let len = usize::from(len);
            let Some(data) = body.get(pos + 1..pos + 1 + len) else {
                return Err(ReconfError::Disconnect);
            };
            group_key_data.extend_from_slice(data);
            pos += 1 + len;
        }
        Ok(ReconfOutcome {
            added,
            removed: self.removed_links,
            group_key_data,
            elements_at: pos,
        })
    }
}

/// RECONF per-STA profile control bits for the AP removal path
/// (ieee80211-eht.h).
const MLE_STA_RECONF_CONTROL_AP_REM_TIMER_PRESENT: u16 = 0x0040;
const MLE_STA_RECONF_CONTROL_OPERATION_PARAMS_PRESENT: u16 = 0x0800;

/// RECONF common-info presence bit beyond those the request builder uses.
const MLC_RECONF_PRES_EXT_MLD_CAPA_OP: u16 = 0x0080;

/// Element Fragment (`WLAN_EID_FRAGMENT`).
const ELEMENT_FRAGMENT: u8 = 242;

/// parse.c: the Reconfiguration Multi-Link element body (after the
/// extension id) of an element stream, reassembled from the Fragment
/// elements that follow a 255-octet element; the last one wins.
fn reconf_body(mut ies: &[u8]) -> Option<Vec<u8>> {
    let mut found: Option<Vec<u8>> = None;
    let mut continuing = false;
    while ies.len() >= 2 {
        let len = usize::from(ies[1]);
        let Some(body) = ies.get(2..2 + len) else {
            break;
        };
        let id = ies[0];
        ies = &ies[2 + len..];
        if id == ELEMENT_FRAGMENT && continuing {
            if let Some(reconf) = found.as_mut() {
                reconf.extend_from_slice(body);
            }
            continuing = len == 255;
            continue;
        }
        continuing = false;
        if id == 255
            && body.first() == Some(&ML_EXT_ID)
            && body
                .get(1)
                .is_some_and(|c| u16::from(c & 7) == ML_CONTROL_TYPE_RECONF)
        {
            found = Some(body[1..].to_vec());
            continuing = len == 255;
        }
    }
    found
}

/// ieee80211-eht.h `ieee80211_mle_size_ok` for a RECONF element body
/// (control onwards): the common-info length covers its present fields.
fn reconf_size_ok(body: &[u8]) -> bool {
    let Some(control) = body.get(..2).map(|c| u16::from_le_bytes([c[0], c[1]])) else {
        return false;
    };
    let mut common = 1;
    for (bit, len) in [
        (MLC_RECONF_PRES_MLD_MAC_ADDR, 6),
        (MLC_RECONF_PRES_EML_CAPA, 2),
        (MLC_RECONF_PRES_MLD_CAPA_OP, 2),
        (MLC_RECONF_PRES_EXT_MLD_CAPA_OP, 2),
    ] {
        if control & bit != 0 {
            common += len;
        }
    }
    let Some(&common_len) = body.get(2) else {
        return false;
    };
    body.len() >= 2 + common
        && usize::from(common_len) >= common
        && usize::from(common_len) <= body.len() - 2
}

/// ieee80211-eht.h `ieee80211_mle_reconf_sta_prof_size_ok` over a
/// per-STA profile subelement's data.
fn reconf_sta_prof_size_ok(data: &[u8]) -> bool {
    if data.len() < 3 {
        return false;
    }
    let control = u16::from_le_bytes([data[0], data[1]]);
    let mut info_len = 1;
    if control & MLE_STA_RECONF_CONTROL_STA_MAC_ADDR_PRESENT != 0 {
        info_len += 6;
    }
    if control & MLE_STA_RECONF_CONTROL_AP_REM_TIMER_PRESENT != 0 {
        info_len += 2;
    }
    if control & MLE_STA_RECONF_CONTROL_OPERATION_PARAMS_PRESENT != 0 {
        info_len += 2;
    }
    let sta_info_len = usize::from(data[2]);
    sta_info_len >= info_len && 2 + sta_info_len <= data.len()
}

/// The AP MLD's announced link removal in one beacon (mlme.c
/// `ieee80211_ml_reconfiguration`): every per-STA profile names a link
/// being removed (mac80211 does not look at the operation type) with its
/// AP Removal Timer (0 when absent: immediate). `None` without a
/// Reconfiguration element or with an undersized profile, which mac80211
/// ignores without cancelling a planned removal.
pub(super) fn ap_removal(ies: &[u8]) -> Option<(u16, [u16; 15])> {
    let body = reconf_body(ies)?;
    if !reconf_size_ok(&body) {
        return None;
    }
    let mut removed = 0u16;
    let mut timers = [0u16; 15];
    let mut rest = &body[2 + usize::from(body[2])..];
    while rest.len() >= 2 {
        let len = usize::from(rest[1]);
        let Some(data) = rest.get(2..2 + len) else {
            break;
        };
        let id = rest[0];
        rest = &rest[2 + len..];
        if id != MLE_SUBELEM_PER_STA_PROFILE {
            continue;
        }
        if !reconf_sta_prof_size_ok(data) {
            return None;
        }
        let control = u16::from_le_bytes([data[0], data[1]]);
        let link_id = (control & MLE_STA_RECONF_CONTROL_LINK_ID) as u8;
        if link_id >= MLD_MAX_NUM_LINKS {
            continue;
        }
        removed |= 1 << link_id;
        let mut pos = 3;
        if control & MLE_STA_RECONF_CONTROL_STA_MAC_ADDR_PRESENT != 0 {
            pos += 6;
        }
        if control & MLE_STA_RECONF_CONTROL_AP_REM_TIMER_PRESENT != 0 {
            timers[usize::from(link_id)] = u16::from_le_bytes([data[pos], data[pos + 1]]);
        }
    }
    Some((removed, timers))
}

/// `ifmgd->removed_links` and `ml_reconf_work`: a link removal the AP
/// MLD announced, due when the earliest removal timer expires, and the
/// links removed since the device last reported them
/// (`cfg80211_links_removed`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ApRemoval {
    pub removed: u16,
    pub due_ms: Option<u64>,
    pub reported: u16,
}

impl ApRemoval {
    /// mlme.c `ieee80211_ml_reconfiguration` after parsing: only valid
    /// links count; none cancels a planned removal. The delay is the
    /// first non-zero `beacon_int * (timer - 1)` TU, else the smallest,
    /// as mac80211 computes it; `beacon_int(link)` is the link's beacon
    /// interval in TU.
    pub(super) fn beacon(
        &mut self,
        parsed: Option<(u16, [u16; 15])>,
        valid: u16,
        beacon_int: impl Fn(u8) -> Option<u16>,
        now_ms: u64,
    ) {
        let Some((removed, timers)) = parsed else {
            return;
        };
        let mut removed = removed & valid;
        if removed == 0 {
            self.removed = 0;
            self.due_ms = None;
            return;
        }
        let mut delay = 0u32;
        for link in 0..15u8 {
            if removed & (1 << link) == 0 {
                continue;
            }
            let Some(interval) = beacon_int(link) else {
                removed &= !(1 << link);
                continue;
            };
            let timer = timers[usize::from(link)];
            let link_delay = if timer < 1 {
                0
            } else {
                u32::from(interval) * u32::from(timer - 1)
            };
            delay = if delay == 0 {
                link_delay
            } else {
                delay.min(link_delay)
            };
        }
        self.removed = removed;
        self.due_ms = Some(now_ms + u64::from(delay) * 1024 / 1000);
    }

    /// The removal whose work is due.
    pub(super) fn due(&self, now_ms: u64) -> Option<u16> {
        self.due_ms.filter(|at| now_ms >= *at).map(|_| self.removed)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "sc_ml_reconf_tests.rs"]
mod tests;
