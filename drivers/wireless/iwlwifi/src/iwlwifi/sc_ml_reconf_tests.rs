//! ML reconfiguration vectors: the request builder against golden bytes
//! hand-computed from Linux `ieee80211_build_ml_reconf_req`, and the
//! response's status duples and Group Key Data as
//! `ieee80211_process_ml_reconf_resp` reads them. Engine only; no
//! firmware or over-air behaviour is claimed.
use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A hand-built ML Reconfiguration Response in the Linux wire layout
/// (`ieee80211_process_ml_reconf_resp`, `net/mac80211/mlme.c:10985`):
/// category, action 12, dialog token, count, one status duple (link id
/// in the info low nibble + LE16 status) per changed link, then the
/// group key data length byte and bytes when `group_key_data` is
/// `Some` (omitted entirely when `None`). Malformed variants are
/// hand-built at the call site so a builder/parser agreement bug
/// cannot mask a parser hole.
fn reconf_response(token: u8, duples: &[(u8, u16)], group_key_data: Option<&[u8]>) -> Vec<u8> {
    let mut frame = alloc::vec![
        PROT_EHT_CATEGORY,
        PROT_EHT_ML_RECONF_RESPONSE,
        token,
        duples.len() as u8,
    ];
    for (link, status) in duples {
        frame.push(*link);
        frame.extend_from_slice(&status.to_le_bytes());
    }
    if let Some(data) = group_key_data {
        frame.push(data.len() as u8);
        frame.extend_from_slice(data);
    }
    frame
}

fn smoke_iwl_mld_ml_reconfiguration_request_layout() -> TestResult {
    let mld = [0x02, 0, 0, 0, 0, 0x01];
    let capa_ops =
        super::super::sc_ttlm_neg::MLD_CAP_OP_TTLM_NEG_SAME | MLD_CAP_OP_LINK_RECONF_SUPPORT;
    let eml = narf_wireless::association::mlo::EmlCapabilities::INTEL_MLD_LOCAL.0;

    // Golden remove-only request, hand-computed from Linux
    // `ieee80211_build_ml_reconf_req` (mlme.c:11218): category 37,
    // action 11, token 0x5a, element [255, len 21, ext 107], control
    // 0x0012 (type RECONF + MLD MAC present), common length 7, MLD MAC,
    // then one DEL per-STA profile for link 1: subelement [0, len 9],
    // control 0x01a1 (link 1 + STA MAC present + DEL_LINK), STA info
    // length 7, STA MAC. No EML or MLD capa ops: nothing is added.
    let golden_del: Vec<u8> = alloc::vec![
        37, 11, 0x5a, 255, 21, 107, 0x12, 0x00, 7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0, 9, 0xa1,
        0x01, 7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x11,
    ];
    let Some(req) = build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        eml,
        &[],
        &[RemoveLink {
            link_id: 1,
            sta_addr: [0x02, 0, 0, 0, 0, 0x11],
        }],
    ) else {
        return TestResult::Fail("remove-only ML reconfiguration request was refused");
    };
    if req != golden_del {
        return TestResult::Fail("remove-only ML reconfiguration request bytes differ from golden");
    }

    // Golden add request, hand-computed the same way: control 0x0072
    // (type RECONF + MLD MAC + EML capa + MLD capa ops), common length
    // 11 (MLD MAC + EML capa 0x0033 + MLD capa ops 0x2020), then one
    // ADD per-STA profile for link 2: subelement [0, len 26], control
    // 0x0132 (link 2 + COMPLETE_PROFILE + STA MAC present + ADD_LINK),
    // STA info length 24, STA MAC, capability 0x0011, the opaque link
    // elements copied verbatim, and the WMM info IE
    // ([221, 7, 00:50:f2, 2, 0, 1, qos_info], util.c:4493).
    let golden_add: Vec<u8> = alloc::vec![
        37, 11, 0x5a, 255, 42, 107, 0x72, 0x00, 11, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x33, 0x00,
        0x20, 0x20, 0, 26, 0x32, 0x01, 24, 0x02, 0x00, 0x00, 0x00, 0x00, 0x22, 0x11, 0x00, 45, 4,
        0x01, 0x02, 0x03, 0x04, 221, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0x00,
    ];
    let Some(req) = build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        eml,
        &[AddLink {
            link_id: 2,
            sta_addr: [0x02, 0, 0, 0, 0, 0x22],
            capab: 0x0011,
            elems: &[45, 4, 0x01, 0x02, 0x03, 0x04],
            qos_info: 0,
        }],
        &[],
    ) else {
        return TestResult::Fail("add ML reconfiguration request was refused");
    };
    if req != golden_add {
        return TestResult::Fail("add ML reconfiguration request bytes differ from golden");
    }

    // No EML capabilities: adding a link carries MLD capa ops but no
    // EML field (control 0x0052, common length 9).
    let Some(req) = build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[AddLink {
            link_id: 2,
            sta_addr: [0x02, 0, 0, 0, 0, 0x22],
            capab: 0x0011,
            elems: &[],
            qos_info: 0,
        }],
        &[],
    ) else {
        return TestResult::Fail("no-EML ML reconfiguration request was refused");
    };
    if req.len() < 9 || req[6..8] != [0x52, 0x00] || req[8] != 9 {
        return TestResult::Fail("no-EML ML reconfiguration request carries the wrong common info");
    }

    // Profiles are emitted in ascending link-id order regardless of
    // the caller's list order: add link 2 sorts before remove link 3.
    let Some(req) = build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[AddLink {
            link_id: 2,
            sta_addr: [0x02, 0, 0, 0, 0, 0x22],
            capab: 0x0011,
            elems: &[],
            qos_info: 0,
        }],
        &[RemoveLink {
            link_id: 3,
            sta_addr: [0x02, 0, 0, 0, 0, 0x33],
        }],
    ) else {
        return TestResult::Fail("mixed ML reconfiguration request was refused");
    };
    // The ADD profile for link 2 (control 0x0132) precedes the DEL
    // profile for link 3 (control 0x01a3).
    let add_at = req.windows(2).position(|w| w == [0x32, 0x01]);
    let del_at = req.windows(2).position(|w| w == [0xa3, 0x01]);
    if add_at.is_none() || del_at.is_none() || add_at.unwrap() > del_at.unwrap() {
        return TestResult::Fail("ML reconfiguration profiles are not in ascending link-id order");
    }

    // Builder refusals: reserved link id 15, a link listed twice, a
    // link on both sides, and an ML element over 255 bytes (Linux
    // fragments it; this builder refuses rather than truncating).
    if build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[],
        &[RemoveLink {
            link_id: 15,
            sta_addr: [0x02, 0, 0, 0, 0, 0x11],
        }],
    )
    .is_some()
    {
        return TestResult::Fail("ML reconfiguration request accepted reserved link id 15");
    }
    if build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[],
        &[
            RemoveLink {
                link_id: 1,
                sta_addr: [0x02, 0, 0, 0, 0, 0x11],
            },
            RemoveLink {
                link_id: 1,
                sta_addr: [0x02, 0, 0, 0, 0, 0x11],
            },
        ],
    )
    .is_some()
    {
        return TestResult::Fail("ML reconfiguration request accepted a duplicated link");
    }
    if build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[AddLink {
            link_id: 1,
            sta_addr: [0x02, 0, 0, 0, 0, 0x11],
            capab: 0x0011,
            elems: &[],
            qos_info: 0,
        }],
        &[RemoveLink {
            link_id: 1,
            sta_addr: [0x02, 0, 0, 0, 0, 0x11],
        }],
    )
    .is_some()
    {
        return TestResult::Fail("ML reconfiguration request accepted a link on both sides");
    }
    let big_elems = [0xabu8; 300];
    if build_ml_reconf_request(
        0x5a,
        mld,
        capa_ops,
        0,
        &[AddLink {
            link_id: 2,
            sta_addr: [0x02, 0, 0, 0, 0, 0x22],
            capab: 0x0011,
            elems: &big_elems,
            qos_info: 0,
        }],
        &[],
    )
    .is_some()
    {
        return TestResult::Fail("ML reconfiguration request accepted an over-255-byte element");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_ml_reconfiguration_request_layout
);

fn smoke_iwl_mld_ml_reconfiguration_response() -> TestResult {
    let pending = |token, added_links, removed_links| PendingReconf {
        dialog_token: token,
        added_links,
        removed_links,
    };
    // Add link 3 / remove link 0, both accepted, with group key data.
    let frame = reconf_response(0x22, &[(3, 0), (0, 0)], Some(&[0xaa, 0xbb]));
    if pending(0x22, 0b1000, 0b0001).response(&frame)
        != Ok(ReconfOutcome {
            added: 0b1000,
            removed: 0b0001,
            group_key_data: alloc::vec![0xaa, 0xbb],
            elements_at: frame.len(),
        })
    {
        return TestResult::Fail("accepted ML reconfiguration produced the wrong outcome");
    }
    // A failed add drops that link; no Group Key Data is then read.
    let frame = reconf_response(0x33, &[(3, 7)], Some(&[0xaa, 0xbb]));
    if pending(0x33, 0b1000, 0).response(&frame)
        != Ok(ReconfOutcome {
            added: 0,
            removed: 0,
            group_key_data: Vec::new(),
            elements_at: 7,
        })
    {
        return TestResult::Fail("failed ML reconfiguration add was not dropped");
    }
    let disconnect = Err(ReconfError::Disconnect);
    // A failed removal, an unrequested link, a duplicate or a missing
    // duple, truncated duples or Group Key Data, and absent Group Key Data
    // for an added link all disconnect.
    let short = alloc::vec![37, 12, 0x66, 2, 3, 0, 0];
    let short_key = alloc::vec![37, 12, 0x66, 1, 3, 0, 0, 5, 0xaa];
    let cases: [(PendingReconf, Vec<u8>); 7] = [
        (pending(0x44, 0, 1), reconf_response(0x44, &[(0, 7)], None)),
        (
            pending(0x55, 0b1000, 0),
            reconf_response(0x55, &[(2, 0)], None),
        ),
        (
            pending(0x55, 0b1000, 1),
            reconf_response(0x55, &[(3, 0), (3, 0)], None),
        ),
        (
            pending(0x55, 0b1000, 1),
            reconf_response(0x55, &[(3, 0)], Some(&[])),
        ),
        (pending(0x66, 0b1000, 1), short),
        (pending(0x66, 0b1000, 0), short_key),
        (
            pending(0x77, 0b1000, 0),
            reconf_response(0x77, &[(3, 0)], None),
        ),
    ];
    for (state, frame) in cases {
        if state.response(&frame) != disconnect {
            return TestResult::Fail("malformed ML reconfiguration response did not disconnect");
        }
    }
    // Another dialog token, no exchange, the wrong action or a frame
    // shorter than ml_reconf_resp are ignored.
    let good = reconf_response(0x88, &[(3, 0)], Some(&[]));
    let mut bad_action = good.clone();
    bad_action[1] = 11;
    if pending(0x89, 0b1000, 0).response(&good) != Err(ReconfError::Ignored)
        || PendingReconf::default().response(&good) != Err(ReconfError::Ignored)
        || pending(0x88, 0b1000, 0).response(&bad_action) != Err(ReconfError::Ignored)
        || pending(0x88, 0b1000, 0).response(&[37, 12, 0x88]) != Err(ReconfError::Ignored)
    {
        return TestResult::Fail("stray ML reconfiguration response was not ignored");
    }
    // A zero-length Group Key Data field is valid for an added link.
    if pending(0x88, 0b1000, 0).response(&good).map(|o| o.added) != Ok(0b1000) {
        return TestResult::Fail("zero-length group key data was not accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_ml_reconfiguration_response
);
