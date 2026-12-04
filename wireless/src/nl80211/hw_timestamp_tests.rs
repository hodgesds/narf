// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! nl80211_set_hw_timestamp's checks.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

fn smoke_nl80211_set_hw_timestamp_parse() -> TestResult {
    let with_peer: [(u16, &[u8]); 2] = [(6, &PEER), (ATTR_HW_TIMESTAMP_ENABLED, &[])];
    let no_peer: [(u16, &[u8]); 1] = [(ATTR_HW_TIMESTAMP_ENABLED, &[])];
    // No hw_timestamp_max_peers: -EOPNOTSUPP.
    if parse(&with_peer, 0) != Err(EOPNOTSUPP) {
        return TestResult::Fail("unadvertised timestamping accepted");
    }
    // One peer (iwlwifi): the MAC is required.
    if parse(&with_peer, 1)
        != Ok(Request {
            peer: Some(PEER),
            enable: true,
        })
        || parse(&no_peer, 1) != Err(EOPNOTSUPP)
    {
        return TestResult::Fail("per-peer request");
    }
    // ALL_PEERS admits a request without a MAC; no flag disables.
    if parse(&no_peer, ALL_PEERS)
        != Ok(Request {
            peer: None,
            enable: true,
        })
        || parse(&[(6, &PEER[..])], 1)
            != Ok(Request {
                peer: Some(PEER),
                enable: false,
            })
    {
        return TestResult::Fail("all-peers / disable request");
    }
    if parse(&[(6, &PEER[..5])], 1) != Err(EINVAL) {
        return TestResult::Fail("short MAC accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/hw_timestamp",
    smoke_nl80211_set_hw_timestamp_parse
);
