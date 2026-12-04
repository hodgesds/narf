// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Authored Gen3 D3 command/notification layouts (`fw/api/d3.h`,
//! `fw/api/datapath.h`) against the versions the installed AX210 API89,
//! Bz c103 and Sc c107 images advertise. No vendor image or device.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Installed WoWLAN inventories: opcode, group, command version,
/// notification version (tools/tlv.py on ty-a0-gf-a0-89, bz-b0-fm-c0-c103,
/// sc-a0-fm-c0-c107).
fn inventory(op: OpMode, info: u8) -> Vec<u8> {
    let config = if op == OpMode::Mvm { 6 } else { 7 };
    let mut rows = vec![
        [0xe1, 1, config, 0],
        [0xe0, 1, 3, 0],
        [0xe2, 1, 5, 0],
        [0xe4, 1, 4, 0],
        [0xd4, 1, 4, 0],
        [0xd3, 1, 4, 0],
        [0xfd, 0xb, 99, info],
        [0xfc, 0xb, 99, 1],
        [0xfe, 0xb, 99, 1],
    ];
    if op == OpMode::Mld {
        rows.push([0xf1, 5, 99, 1]);
    }
    rows.into_iter().flatten().collect()
}

fn api(commands: &[u8]) -> FirmwareApi<'_> {
    let mut api = FirmwareApi {
        commands,
        flags: 1 << 16,
        ..FirmwareApi::default()
    };
    api.capabilities[0] = 1 << 17;
    api.capabilities[1] = 1 << (41 - 32);
    api.capabilities[3] = 1 << (113 - 96);
    api.api_changes[1] = 1 << (53 - 32);
    api
}

fn check(test: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match test() {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}

fn smoke_mld_d3_admits_exact_api89_bz_and_sc_versions() -> TestResult {
    check(|| {
        let commands = inventory(OpMode::Mvm, 3);
        let mvm = Api::admit(&api(&commands), OpMode::Mvm)?;
        if mvm.info != 3 || mvm.rsc_notif || !mvm.base.rekey || !mvm.base.btm {
            return Err("API89 D3 surface differs");
        }
        let support = mvm.support();
        if support.net_detect_max_match_sets != 0
            || support.net_detect_random_mac
            || !support.gtk_rekey
            || support.max_patterns != 20
        {
            return Err("Gen3 WoWLAN advertisement differs from the implemented path");
        }
        // The mvm owner refuses the mld layouts and vice versa.
        if Api::admit(&api(&commands), OpMode::Mld).is_ok()
            || Api::admit(&api(&inventory(OpMode::Mld, 5)), OpMode::Mvm).is_ok()
        {
            return Err("op-mode admitted the other family's D3 layouts");
        }
        for info in [5, 6] {
            let commands = inventory(OpMode::Mld, info);
            let mld = Api::admit(&api(&commands), OpMode::Mld)?;
            if mld.info != info || !mld.rsc_notif || !mld.base.btm {
                return Err("Bz/Sc D3 surface differs");
            }
        }
        // mld sets BTM without capability 113; mvm needs it.
        let commands = inventory(OpMode::Mld, 5);
        let mut no_btm = api(&commands);
        no_btm.capabilities[3] = 0;
        if !Api::admit(&no_btm, OpMode::Mld)?.base.btm {
            return Err("mld BTM offload is unconditional");
        }
        let commands = inventory(OpMode::Mvm, 3);
        let mut no_btm = api(&commands);
        no_btm.capabilities[3] = 0;
        if Api::admit(&no_btm, OpMode::Mvm)?.base.btm {
            return Err("mvm BTM offload requires capability 113");
        }
        // Unknown versions and a non-unified image fail closed.
        for (op, info) in [
            (OpMode::Mvm, 1),
            (OpMode::Mvm, 5),
            (OpMode::Mld, 3),
            (OpMode::Mld, 7),
        ] {
            if Api::admit(&api(&inventory(op, info)), op).is_ok() {
                return Err("unadmitted WOWLAN_INFO version accepted");
            }
        }
        let commands = inventory(OpMode::Mld, 6);
        let mut split = api(&commands);
        split.capabilities[0] = 0;
        if Api::admit(&split, OpMode::Mld).is_ok() {
            return Err("non-unified image admitted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_mld_d3_admits_exact_api89_bz_and_sc_versions
);

fn smoke_mld_d3_configuration_v7_layout() -> TestResult {
    check(|| {
        let wake = d3::Wake {
            disconnect: true,
            magic_packet: true,
            ..d3::Wake::default()
        };
        let station = d3::Station {
            sta_id: 3,
            ht: true,
            mfp: true,
            next_qos_seq: [0x100; 8],
        };
        let bytes = configuration_v7(&wake, &station);
        // wakeup_filter: MAGIC | BEACON_MISS | LINK_CHANGE; teardown 0,
        // 11n 1, offloading_tid 0, flags IS_11W|L3|NBNS|DHCP, sta 3.
        if bytes != [0x0d, 0, 0, 0, 0, 1, 0, 0x0f, 3, 0, 0, 0] {
            return Err("WOWLAN_CONFIGURATION v7 layout differs");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_mld_d3_configuration_v7_layout
);

/// A WOWLAN_INFO body of `version` with a new GTK id 1, an IGTK id 5 and
/// the given tail values.
fn info(version: u8, reasons: u32, rekeys: u32, qos: u16) -> Vec<u8> {
    let l = layout(version);
    let mut b = vec![0; l.len];
    // gtk[0].sc: PTK TID2 PN 7, GTK index 1 in mcast slot 0 with PN 9.
    b[44 + 16..44 + 24].copy_from_slice(&7u64.to_le_bytes());
    b[44 + 196..44 + 200].copy_from_slice(&[0xff, 0, 0xff, 0xff]);
    b[44 + 64..44 + 72].copy_from_slice(&9u64.to_le_bytes());
    b[..16].fill(0x11);
    b[32] = 16;
    b[33] = 1 | (1 << 7);
    if l.key_status {
        b[34] = 2;
        // gtk[1]: OLD_KEY metadata only.
        b[GTK_STATUS + 32] = 16;
        b[GTK_STATUS + 34] = 1;
    }
    let igtk = GTKS;
    b[igtk..igtk + 16].fill(0x22);
    b[igtk + 32..igtk + 38].copy_from_slice(&[5, 0, 0, 0, 0, 1]);
    b[igtk + 38] = 16;
    b[igtk + 39] = 1;
    if l.key_status {
        b[igtk + 40] = 2;
    }
    let t = l.tail;
    b[t..t + 8].copy_from_slice(&0x42u64.to_le_bytes());
    if version == 3 {
        for tid in 0..8 {
            b[t + 12 + 2 * tid..t + 14 + 2 * tid]
                .copy_from_slice(&(qos + tid as u16).to_le_bytes());
        }
        b[t + 28..t + 32].copy_from_slice(&reasons.to_le_bytes());
        b[t + 32..t + 36].copy_from_slice(&rekeys.to_le_bytes());
    } else {
        b[t + 10..t + 12].copy_from_slice(&qos.to_le_bytes());
        b[t + 12..t + 16].copy_from_slice(&reasons.to_le_bytes());
        b[t + 16..t + 20].copy_from_slice(&rekeys.to_le_bytes());
    }
    b
}

fn smoke_mld_d3_info_v3_v5_v6_layouts() -> TestResult {
    check(|| {
        for version in [3u8, 5, 6] {
            let body = info(version, d3::reason::MAGIC_PACKET, 1, 0x230);
            let status = parse_info(version, &body)?;
            if status.reasons != d3::reason::MAGIC_PACKET
                || status.gtk_rekeys != 1
                || status.replay_counter != 0x42
                || status.ptk_rx[2] != 7
                || status.gtk_rx != vec![(1, [9, 0, 0, 0, 0, 0, 0, 0])]
                || status.qos_seq[0] != 0x230
                || status.new_bigtk
            {
                return Err("WOWLAN_INFO tail or counters differ");
            }
            if version == 3 && status.qos_seq[3] != 0x233 {
                return Err("WOWLAN_INFO v3 per-TID sequence differs");
            }
            if version != 3 && status.qos_seq[3] != 0 {
                return Err("WOWLAN_INFO v5+ carries only the offload TID sequence");
            }
            // v6 OLD_KEY metadata carries no material.
            if status.gtks.len() != 1
                || status.gtks[0].id != 1
                || status.gtks[0].len != 16
                || status.gtks[0].key[..16] != [0x11; 16]
            {
                return Err("reported GTK differs");
            }
            let igtk = status.igtk.as_ref().ok_or("reported IGTK missing")?;
            if igtk.id != 5 || igtk.len != 16 || igtk.ipn != (1 << 40) | 5 {
                return Err("reported IGTK differs");
            }
            if parse_info(version, &body[..body.len() - 1]).is_ok() {
                return Err("short WOWLAN_INFO accepted");
            }
        }
        // v5+: offload TID other than 0 and overrunning MLO keys fail.
        let l = layout(5);
        let mut body = info(5, 0, 0, 0);
        body[l.tail + 31] = 2;
        if parse_info(5, &body).is_ok() {
            return Err("tid_offloaded_tx other than IWL_WOWLAN_OFFLOAD_TID accepted");
        }
        let mut body = info(5, 0, 0, 0);
        body[l.tail + 30] = 1;
        if parse_info(5, &body).is_ok() {
            return Err("MLO GTK overrun accepted");
        }
        body.extend_from_slice(&[0; MLO_GTK]);
        if parse_info(5, &body)?.mlo_keys != 1 {
            return Err("MLO GTK count lost");
        }
        // iwl_mld_convert_mlo_keys: link 3, IGTK, id 5, PN 0x0102030405.
        let at = body.len() - MLO_GTK;
        body[at] = 0xaa;
        let flags: u16 = (5 << 1) | (3 << 4) | (1 << 8);
        body[at + 32..at + 34].copy_from_slice(&flags.to_le_bytes());
        body[at + 34..at + 40].copy_from_slice(&[5, 4, 3, 2, 1, 0]);
        let status = parse_info(5, &body)?;
        let key = status.mlo_gtks.first().ok_or("MLO GTK entry lost")?;
        if status.mlo_gtks.len() != 1
            || key.link_id != 3
            || key.kind != 1
            || key.id != 5
            || key.key[0] != 0xaa
            || key.pn != 0x01_0203_0405
        {
            return Err("MLO GTK flags/PN decode differs");
        }
        // A BIGTK with material is reported.
        let mut body = info(6, 0, 0, 0);
        let bigtk = layout(6).bigtk;
        body[bigtk + 38] = 16;
        body[bigtk + 40] = 2;
        if !parse_info(6, &body)?.new_bigtk {
            return Err("reported BIGTK lost");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_mld_d3_info_v3_v5_v6_layouts
);

fn smoke_mld_d3_rsc_notification_layout() -> TestResult {
    check(|| {
        let mut b = vec![0; RSC_LEN];
        b[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
        b[64 + 64 + 8..64 + 64 + 16].copy_from_slice(&0x55u64.to_le_bytes());
        b[196..200].copy_from_slice(&[0xff, 0xff, 1, 0xff]);
        let (ptk, gtks) = parse_rsc_notif(&b)?;
        if ptk[1] != 0x1234 || gtks != vec![(2, [0, 0x55, 0, 0, 0, 0, 0, 0])] {
            return Err("RSC_NOTIF counters differ");
        }
        if parse_rsc_notif(&b[..199]).is_ok() || parse_rsc_notif(&[0; 201]).is_ok() {
            return Err("RSC_NOTIF of the wrong size accepted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/d3",
    smoke_mld_d3_rsc_notification_layout
);
