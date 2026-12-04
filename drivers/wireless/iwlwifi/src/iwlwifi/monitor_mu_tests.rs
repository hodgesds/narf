// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! MU-MIMO air sniffer: mac80211 follow/group rules and the firmware table.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const FOLLOW: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];

fn group_frame(addr1: [u8; 6], groups: &[u8; GROUPS_LEN]) -> alloc::vec::Vec<u8> {
    let mut frame = alloc::vec![0xd0, 0, 0, 0];
    frame.extend_from_slice(&addr1);
    frame.extend_from_slice(&[0x02, 9, 9, 9, 9, 9]);
    frame.extend_from_slice(&[0x02, 9, 9, 9, 9, 9]);
    frame.extend_from_slice(&[0, 0, 21, 1]);
    frame.extend_from_slice(groups);
    frame
}

/// `ieee80211_set_mu_mimo_follow`: explicit groups own the vif and clear
/// following; a follow address clears membership until a frame arrives.
fn smoke_iwl_monitor_mu_groups_configure() -> TestResult {
    let mut follow = Follow::default();
    let mut groups = [0u8; GROUPS_LEN];
    groups[0] = 0x02; // group 1
    groups[8] = 0x0c; // group 1 position 3
    follow.configure(Some(groups), None);
    let Some(body) = follow.take() else {
        return TestResult::Fail("explicit groups sent no UPDATE_MU_GROUPS_CMD");
    };
    if body[..4] != [0; 4] || body[4..] != groups {
        return TestResult::Fail("iwl_mu_group_mgmt_cmd layout");
    }
    if follow.take().is_some() {
        return TestResult::Fail("unchanged groups sent twice");
    }
    // A frame cannot retarget explicitly configured groups.
    let mut other = groups;
    other[0] = 0x04;
    follow.on_frame(&group_frame(FOLLOW, &other));
    if follow.pending() {
        return TestResult::Fail("explicit groups followed a frame");
    }
    follow.configure(None, Some(FOLLOW));
    if follow.take()
        != Some(command(&{
            let mut cleared = groups;
            cleared[..8].fill(0);
            cleared
        }))
    {
        return TestResult::Fail("follow did not clear membership");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_mu_groups_configure
);

/// `ieee80211_handle_mu_mimo_mon` + `ieee80211_process_mu_groups`.
fn smoke_iwl_monitor_mu_groups_follow_frame() -> TestResult {
    let mut follow = Follow::default();
    follow.configure(None, Some(FOLLOW));
    let _ = follow.take();
    let mut groups = [0u8; GROUPS_LEN];
    groups[1] = 0x80; // group 15
    follow.on_frame(&group_frame([0x02, 1, 1, 1, 1, 1], &groups));
    if follow.pending() {
        return TestResult::Fail("frame to another address followed");
    }
    let mut short = group_frame(FOLLOW, &groups);
    short.truncate(40);
    follow.on_frame(&short);
    if follow.pending() {
        return TestResult::Fail("truncated group frame followed");
    }
    follow.on_frame(&group_frame(FOLLOW, &groups));
    if follow.take() != Some(command(&groups)) {
        return TestResult::Fail("followed group frame not programmed");
    }
    follow.on_frame(&group_frame(FOLLOW, &groups));
    if follow.pending() {
        return TestResult::Fail("identical group frame re-sent");
    }
    follow.resend();
    if !follow.pending() {
        return TestResult::Fail("listener restart did not resend owned groups");
    }
    let mut none = Follow::default();
    none.configure(None, Some([0xff; 6]));
    if none.pending() {
        return TestResult::Fail("broadcast follow address made the vif an owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_mu_groups_follow_frame
);
