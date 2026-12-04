// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! VHT MU-MIMO air sniffer (NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER) for
//! the monitor listener. mac80211 cfg.c `ieee80211_set_mu_mimo_follow`,
//! rx.c `ieee80211_handle_mu_mimo_mon`, vht.c `ieee80211_process_mu_groups`
//! and the driver's BSS_CHANGED_MU_GROUPS handler for a monitor vif
//! (mvm/mac80211.c `iwl_mvm_update_mu_groups`, mld/mac80211.c
//! `iwl_mld_update_mu_groups`): UPDATE_MU_GROUPS_CMD (DATA_PATH_GROUP 0x1,
//! `iwl_mu_group_mgmt_cmd`, MU_GROUP_ID_MNG_TABLE_API_S_VER_1).
use super::boot_context::put32;

/// `VHT_MUMIMO_GROUPS_DATA_LEN`: 8 membership + 16 user-position octets.
pub(super) const GROUPS_LEN: usize = 24;
const MEMBERSHIP_LEN: usize = 8;
/// WIDE_ID(DATA_PATH_GROUP, UPDATE_MU_GROUPS_CMD).
pub(super) const GROUP: u8 = 5;
pub(super) const COMMAND: u8 = 1;

/// `bss_conf.mu_group`, `mu_mimo_owner` and `u.mntr.mu_follow_addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Follow {
    groups: [u8; GROUPS_LEN],
    follow: [u8; 6],
    owner: bool,
    /// BSS_CHANGED_MU_GROUPS not yet sent to the firmware.
    pending: bool,
}

impl Default for Follow {
    fn default() -> Self {
        Self {
            groups: [0; GROUPS_LEN],
            follow: [0xff; 6],
            owner: false,
            pending: false,
        }
    }
}

fn valid_unicast(address: &[u8; 6]) -> bool {
    *address != [0; 6] && address[0] & 1 == 0
}

impl Follow {
    /// `ieee80211_set_mu_mimo_follow` (after `nl80211_parse_mon_options`).
    pub(super) fn configure(&mut self, groups: Option<[u8; GROUPS_LEN]>, follow: Option<[u8; 6]>) {
        let mut by_groups = false;
        let mut by_follow = false;
        if let Some(groups) = groups {
            self.groups = groups;
            by_groups = groups[..MEMBERSHIP_LEN].iter().any(|&b| b != 0);
            // Unset following if configured explicitly.
            self.follow = [0xff; 6];
        }
        if let Some(follow) = follow {
            by_follow = valid_unicast(&follow);
            self.follow = follow;
            // Unset current membership until a management frame is RXed.
            self.groups[..MEMBERSHIP_LEN].fill(0);
        }
        self.owner = by_groups || by_follow;
        if self.owner {
            self.pending = true;
        }
    }

    /// A captured MPDU: a VHT Group ID Management action frame to the
    /// followed address updates the groups (`ieee80211_process_mu_groups`).
    pub(super) fn on_frame(&mut self, frame: &[u8]) {
        if !self.owner
            || !valid_unicast(&self.follow)
            || frame.len() < 26 + GROUPS_LEN
            || frame[0] != 0xd0
            || frame[24] != 21
            || frame[25] != 1
            || frame[4..10] != self.follow
        {
            return;
        }
        let update = &frame[26..26 + GROUPS_LEN];
        if update == self.groups {
            return;
        }
        self.groups.copy_from_slice(update);
        self.pending = true;
    }

    /// Mark the current groups for the firmware again (listener restart).
    pub(super) fn resend(&mut self) {
        self.pending = self.owner;
    }

    /// The pending UPDATE_MU_GROUPS_CMD body, if any.
    pub(super) fn take(&mut self) -> Option<[u8; 28]> {
        if !core::mem::take(&mut self.pending) || !self.owner {
            return None;
        }
        Some(command(&self.groups))
    }

    pub(super) fn pending(&self) -> bool {
        self.pending && self.owner
    }
}

/// `iwl_mu_group_mgmt_cmd`: reserved, membership_status[2], user_position[4].
pub(super) fn command(groups: &[u8; GROUPS_LEN]) -> [u8; 28] {
    let mut body = [0; 28];
    put32(&mut body, 0, 0);
    body[4..28].copy_from_slice(groups);
    body
}

#[cfg(feature = "kernel-test")]
#[path = "monitor_mu_tests.rs"]
mod tests;
