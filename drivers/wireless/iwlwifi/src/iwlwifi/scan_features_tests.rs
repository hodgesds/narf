// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Scan features: the random probe source, the common-segment probe
//! elements, the advertised `max_scan_ie_len` arithmetic and the OCE flag.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}

fn smoke_iwl_scan_random_source_and_ie_room() -> TestResult {
    check(|| {
        // get_random_mask_addr: masked bits from the request, the rest
        // random, always locally administered unicast.
        let oui = ScanRandomMac {
            addr: [0x02, 0x11, 0x22, 0, 0, 0],
            mask: [0xff, 0xff, 0xff, 0, 0, 0],
        };
        require(
            mask_address([0xff; 6], &oui) == [0x02, 0x11, 0x22, 0xff, 0xff, 0xff],
            "OUI mask",
        )?;
        let any = ScanRandomMac {
            addr: [0x02, 0, 0, 0, 0, 0],
            mask: [0x03, 0, 0, 0, 0, 0],
        };
        require(
            mask_address([0x01, 5, 6, 7, 8, 9], &any) == [0x02, 5, 6, 7, 8, 9],
            "LAA",
        )?;
        require(probe_source(None, [4; 6]) == Ok([4; 6]), "own address")?;
        // mac80211 scan_ies_len: 19 + HT 28 + VHT 14 + HE 57 (+6 GHz 5,
        // +EHT 55); mvm template 512 - 35 (- DS 3), mld 474.
        let mut phy = super::super::ht_vht::Local::from_nvm(4 | 8 | 16, 3, 3);
        require(mac80211_scan_ies_len(&phy, false) == 118, "HT/VHT/HE")?;
        require(mac80211_scan_ies_len(&phy, true) == 123, "6 GHz capability")?;
        phy.eht = true;
        require(mac80211_scan_ies_len(&phy, true) == 178, "EHT")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/scan",
    smoke_iwl_scan_random_source_and_ie_room
);

fn smoke_iwl_scan_common_probe_elements() -> TestResult {
    check(|| {
        let local = [2, 0, 0, 0, 0, 1];
        let mut body = super::super::scan_api::active(14, 0, &[1, 36], &[true, true], local, &[])?;
        let probe = probe_offset(14)?;
        let extra = [127, 2, 0, 8, 221, 3, 1, 2, 3];
        with_extra_ies(14, &mut body, &extra)?;
        let read = |at: usize| u16::from_le_bytes([body[at], body[at + 1]]);
        // MAC header 26, 2.4 GHz rates 16, 5 GHz rates 10 -> common at 52.
        require(
            read(probe + 16) == 52 && read(probe + 18) == extra.len() as u16,
            "common segment descriptor",
        )?;
        require(
            body[probe + 20 + 52..probe + 20 + 52 + extra.len()] == extra,
            "common segment bytes",
        )?;
        let mut native = super::super::scan_api::active(14, 0, &[1], &[true], local, &[])?;
        require(
            with_extra_ies(14, &mut native, &[45, 0]).is_err(),
            "HT capability from the caller refused",
        )?;
        let mut big = vec![221, 255];
        big.resize(257, 0);
        big.extend_from_slice(&big.clone());
        require(
            with_extra_ies(14, &mut native, &big).is_err(),
            "template overflow refused",
        )?;
        // A passive scan keeps its template.
        let mut passive = super::super::scan_api::active(14, 0, &[1], &[false], local, &[])?;
        let before = passive.clone();
        with_extra_ies(14, &mut passive, &extra)?;
        require(passive == before, "passive template unchanged")?;
        // OCE: mld always, mvm with API_OCE; the request needs one of the
        // three OCE/FILS flags.
        let caps = Caps {
            oce: true,
            deferral: false,
            max_ie_len: 296,
        };
        let features = caps.features();
        require(
            features.low_priority
                && features.min_preq_content
                && features.accept_bcast_probe_resp
                && !features.oce_probe_req_deferral_suppression,
            "mld features",
        )?;
        let mut flagged = body.clone();
        caps.apply_flags(&mut flagged, &ScanFlags::default());
        require(flagged == body, "no OCE flag without a request")?;
        caps.apply_flags(
            &mut flagged,
            &ScanFlags {
                fils_max_channel_time: true,
                ..ScanFlags::default()
            },
        );
        require(
            u16::from_le_bytes([flagged[8], flagged[9]]) & (1 << 15) != 0,
            "IWL_UMAC_SCAN_GEN_FLAGS_V2_OCE",
        )?;
        let gen2 = Caps { oce: false, ..caps };
        let mut unchanged = body.clone();
        gen2.apply_flags(
            &mut unchanged,
            &ScanFlags {
                accept_bcast_probe_resp: true,
                ..ScanFlags::default()
            },
        );
        require(
            unchanged == body && !gen2.features().fils_max_channel_time,
            "no OCE",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/scan",
    smoke_iwl_scan_common_probe_elements
);

fn smoke_iwl_scan_wps_probe_element() -> TestResult {
    check(|| {
        // The supplicant's WPS element for a PBC Probe Request, byte-exact
        // from hostap `src/wps/wps_defs.h`: element 221, OUI `00:50:f2`,
        // type 4, Version `0x104a` = `0x20`, Request Type `0x103a` = 0
        // (`WPS_REQ_ENROLLEE_INFO`), Device Password ID `0x1012` = 4
        // (`DEV_PW_PUSHBUTTON`). It reaches the probe template through the
        // scan request's caller elements (`NL80211_ATTR_IE`, mac80211
        // `ies->common_ies`) unchanged; the driver builds none of it.
        let wps: [u8; 22] = [
            221, 20, 0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0x00, 0x01, 0x20, 0x10, 0x3a, 0x00, 0x01,
            0x00, 0x10, 0x12, 0x00, 0x02, 0x00, 0x04,
        ];
        let local = [2, 0, 0, 0, 0, 1];
        let mut body = super::super::scan_api::active(14, 0, &[1, 36], &[true, true], local, &[])?;
        let probe = probe_offset(14)?;
        with_extra_ies(14, &mut body, &wps)?;
        let read = |at: usize| u16::from_le_bytes([body[at], body[at + 1]]);
        require(
            read(probe + 18) == wps.len() as u16,
            "WPS common segment descriptor",
        )?;
        let at = probe + 20 + usize::from(read(probe + 16));
        require(body[at..at + wps.len()] == wps, "WPS probe element bytes")?;
        // A truncated WPS element is refused, not spliced into the probe.
        require(
            with_extra_ies(14, &mut body, &wps[..8]).is_err(),
            "truncated WPS probe element refused",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/scan",
    smoke_iwl_scan_wps_probe_element
);
