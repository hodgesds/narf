// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 WoWLAN net-detect over the transport, for both builds: the D3
//! framing of the scheduled scan that mld_net_detect.rs (built in) and the
//! module's Gen3 radio (module/net_detect.rs) run. Linux: AX210 API89
//! `mvm/d3.c` (`iwl_mvm_netdetect_config`'s D3_CONFIG_CMD,
//! `iwl_mvm_d3_notif_wait`, `iwl_mvm_nd_match_info_handler`,
//! `iwl_mvm_query_netdetect_reasons`, `iwl_mvm_scan_stop(NETDETECT)`);
//! Bz/Sc `mld/d3.c` (`iwl_mld_netdetect_config`, `iwl_mld_wait_d3_notif`
//! with `IWL_D3_ND_MATCH_INFO` expected,
//! `iwl_mld_netdetect_match_info_handler`, `iwl_mld_process_netdetect_res`).
use super::mld_d3::{self, OpMode};
use super::mvm_d3 as d3;
use super::native_band::Channel;
use super::runtime::Hardware;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::vec::Vec;

/// `WIDE_ID(SCAN_GROUP, OFFLOAD_MATCH_INFO_NOTIF)`.
const SCAN_GROUP: u8 = 0x6;
const OFFLOAD_MATCH_INFO_NOTIF: u8 = 0xfc;
/// `IWL_MVM_D3_NOTIF_TIMEOUT`: the resume notifications' wait.
const NOTIF_TIMEOUT_MS: u64 = 333;

/// What the D3 scan was programmed with: `mvm->nd_channels` (the match
/// info's channel bits index the request's channel list) and the match
/// sets (`nd_config->match_sets`).
pub(super) struct NetDetect {
    pub channels: Vec<Channel>,
    pub matches: Vec<narf_wireless::NetDetectMatch>,
}

/// D3_CONFIG_CMD: mvm's 10 s minimum sleep (`iwl_mvm_netdetect_config`
/// via `d3_config`), mld's zeroed command.
pub(super) fn d3_config(op: OpMode) -> [u8; 12] {
    match op {
        OpMode::Mvm => d3::d3_config(),
        OpMode::Mld => [0; 12],
    }
}

/// `iwl_trans_d3_resume`, the D3 notifications (WOWLAN_INFO, the wake
/// packet when its reason is set, D3_END and the match info: mld expects
/// it, mvm takes it when it came), the report of
/// `iwl_mvm_query_netdetect_reasons` / `iwl_mld_process_netdetect_res`,
/// and the scan stop. Returns the report and whether the station is kept.
pub(super) async fn exit(
    hw: &mut Hardware,
    api: &mld_d3::Api,
    detect: &NetDetect,
) -> Result<(d3::WakeReport, bool), &'static str> {
    if !hw.is_in_d3() {
        return Err("Gen3 net-detect resume without D3");
    }
    hw.d3_resume().await?;
    let deadline = narf_time::Deadline::after_ms(NOTIF_TIMEOUT_MS);
    let remaining =
        || (narf_time::wall::cycles_to_ns(deadline.remaining_cycles()) / 1_000_000).max(1);
    let info = hw
        .wait_notification(
            d3::PROT_OFFLOAD_GROUP,
            d3::WOWLAN_INFO_NOTIFICATION,
            remaining(),
        )
        .await?;
    let status = mld_d3::parse_info(api.info, &info.payload)?;
    if status.reasons & d3::reason::HAS_WAKE_PACKET != 0 {
        hw.wait_notification(
            d3::PROT_OFFLOAD_GROUP,
            d3::WOWLAN_WAKE_PKT_NOTIFICATION,
            remaining(),
        )
        .await?;
    }
    let end = hw
        .wait_notification(d3::PROT_OFFLOAD_GROUP, d3::D3_END_NOTIFICATION, remaining())
        .await?;
    let reset = d3::parse_d3_end(&end.payload)?;
    let arrived = hw
        .notifications
        .iter()
        .position(|p| p.header.group_id == SCAN_GROUP && p.header.cmd == OFFLOAD_MATCH_INFO_NOTIF)
        .and_then(|at| hw.notifications.remove(at));
    let packet = match arrived {
        Some(packet) => Some(packet),
        None if api.op == OpMode::Mld => Some(
            hw.wait_notification(SCAN_GROUP, OFFLOAD_MATCH_INFO_NOTIF, remaining())
                .await?,
        ),
        None => None,
    };
    let info = packet.and_then(|packet| {
        d3::parse_match_info(&packet.payload, usize::from(api.base.nd_profiles)).ok()
    });
    let frequencies: Vec<u32> = detect.channels.iter().map(|ch| ch.frequency()).collect();
    let report = d3::report_net_detect(&status, info.as_ref(), &detect.matches, &frequencies);
    // mvm stops the scan unless a reset is required (a failure keeps the
    // error and restarts); in mld the match info ended it
    // (`mld->scan.status = 0`), so its stop sends nothing.
    let keep = !reset
        && match api.op {
            OpMode::Mvm => super::scheduled_start::abort(hw, false).await.is_ok(),
            OpMode::Mld => true,
        };
    Ok((report, keep))
}
