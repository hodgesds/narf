// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua firmware ops — Linux `hw_atl2/hw_atl2_utils_fw.c`
//! (`aq_a2_fw_ops`) and the MIF shared-buffer mailbox
//! (`fw_interface_in` host → firmware, `fw_interface_out` firmware →
//! host, `hw_atl2_utils.h`).
//!
//! Every op of Linux's table: init / deinit, link speed and state,
//! link status (+ partner abilities), permanent MAC, statistics (the A0
//! and B0 `statistics_s` layouts, `aq_a2_fill_{a0,b0}_stats`),
//! renegotiate, sleep-proxy WoL (`aq_a2_fw_set_wol_params`), PHY / MAC
//! temperature, EEE get/set, flow control, PHY loopback and downshift.

#![allow(dead_code)]

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{
    AqHw, AqHwPriv, AqResult, FwOp, FwOps, FwState, NicError, RegIo, AQ_NIC_FC_RX, AQ_NIC_FC_TX,
    AQ_NIC_RATE_100M, AQ_NIC_RATE_100M_HALF, AQ_NIC_RATE_10G, AQ_NIC_RATE_10M,
    AQ_NIC_RATE_10M_HALF, AQ_NIC_RATE_1G, AQ_NIC_RATE_1G_HALF, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G,
    AQ_NIC_RATE_EEE_100M, AQ_NIC_RATE_EEE_10G, AQ_NIC_RATE_EEE_1G, AQ_NIC_RATE_EEE_2G5,
    AQ_NIC_RATE_EEE_5G,
};

use crate::hw::{AQ_FW_WAKE_ON_LINK_RTPM, WAKE_MAGIC, WAKE_PHY};
use crate::hw_atl::llh;
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::utils_defs::{
    device_link_caps_s, fw_interface_in, fw_interface_out, link_control_s, link_options_s,
    mac_address_aligned_s, phy_health_monitor_s, statistics_s, version_s, wake_on_lan_s,
    AQ_A2_FW_INTERFACE_A0, AQ_HOST_MODE_SLEEP_PROXY,
};

// ── Shared-buffer registers (`hw_atl2_llh_internal.h`) ──────────────

/// MIF shared-buffer IN base (`HW_ATL2_MIF_SHARED_BUFFER_IN_ADR(0)`).
pub(crate) const REG_MIF_SHARED_IN: u64 = 0x12000;
/// MIF shared-buffer OUT base (`HW_ATL2_MIF_SHARED_BUFFER_OUT_ADR(0)`).
pub(crate) const REG_MIF_SHARED_OUT: u64 = 0x13000;
/// Host-finished-write (`HW_ATL2_MIF_HOST_FINISHED_WRITE_ADR`).
pub(crate) const REG_MIF_HOST_FINISHED_WRITE: u64 = 0x0E00;
/// MCP-finished-read (`HW_ATL2_MIF_MCP_FINISHED_READ_ADR`).
pub(crate) const REG_MIF_MCP_FINISHED_READ: u64 = 0x0E04;

// `fw_interface_in` dword offsets.
/// `mtu`.
pub(crate) const SH_IN_MTU_DWORD: u64 = 0;
/// `mac_address` (6 bytes + 2 reserved).
pub(crate) const SH_IN_MAC_DWORD: u64 = 2;
/// `link_control` (mode in bits [3:0]).
pub(crate) const SH_IN_LINK_CONTROL_DWORD: u64 = 4;
/// `link_options`.
pub(crate) const SH_IN_LINK_OPTIONS_DWORD: u64 = 6;

// `fw_interface_out` dword offsets (field order of the packed struct:
// transaction(1) version(4) link_status(1) wol_status(380) rsvd rsvd2
// mac_health(2) rsvd3 rsvd4 phy_health(2) rsvd5 rsvd6 cable_diag(5)
// rsvd7 device_link_caps(1) rsvd8 sleep_proxy_caps(3) rsvd9
// lkp_link_caps(1) rsvd10 core_dump(37) rsvd11 stats(29) filter_caps).
/// `transaction_id`.
pub(crate) const SH_OUT_TRANSACTION_DWORD: u64 = 0;
/// `version` (4 dwords).
pub(crate) const SH_OUT_VERSION_DWORD: u64 = 1;
/// `link_status`.
pub(crate) const SH_OUT_LINK_STATUS_DWORD: u64 = 5;
/// `device_link_caps`.
pub(crate) const SH_OUT_DEVICE_LINK_CAPS_DWORD: u64 = 402;
/// `lkp_link_caps`.
pub(crate) const SH_OUT_LKP_LINK_CAPS_DWORD: u64 = 408;
/// `stats` (29 dwords).
pub(crate) const SH_OUT_STATS_DWORD: u64 = 448;
/// `filter_caps` (3 dwords).
pub(crate) const SH_OUT_FILTER_CAPS_DWORD: u64 = 477;

/// `AQ_HOST_MODE_ACTIVE` / `AQ_HOST_MODE_SHUTDOWN`.
pub(crate) const AQ_HOST_MODE_ACTIVE: u32 = 1;
pub(crate) const AQ_HOST_MODE_SHUTDOWN: u32 = 4;
/// `HW_ATL2_MTU_JUMBO`.
pub(crate) const HW_ATL2_MTU_JUMBO: u32 = 16352;
/// `AQ_A2_FW_READ_TRY_MAX`.
pub(crate) const AQ_A2_FW_READ_TRY_MAX: u32 = 1000;

/// `AQ_A2_FW_LINK_RATE_*`.
pub(crate) const LINK_RATE_INVALID: u8 = 0;
pub(crate) const LINK_RATE_10M: u8 = 1;
pub(crate) const LINK_RATE_100M: u8 = 2;
pub(crate) const LINK_RATE_1G: u8 = 3;
pub(crate) const LINK_RATE_2G5: u8 = 4;
pub(crate) const LINK_RATE_5G: u8 = 5;
pub(crate) const LINK_RATE_10G: u8 = 6;

// `struct link_options_s` bits (little-endian u32).
pub(crate) const LO_LINK_UP: u32 = 1 << 0;
pub(crate) const LO_INTERNAL_LOOPBACK: u32 = 1 << 3;
pub(crate) const LO_EXTERNAL_LOOPBACK: u32 = 1 << 4;
pub(crate) const LO_RATE_10M_HD: u32 = 1 << 5;
pub(crate) const LO_RATE_100M_HD: u32 = 1 << 6;
pub(crate) const LO_RATE_1G_HD: u32 = 1 << 7;
pub(crate) const LO_RATE_10M: u32 = 1 << 8;
pub(crate) const LO_RATE_100M: u32 = 1 << 9;
pub(crate) const LO_RATE_1G: u32 = 1 << 10;
pub(crate) const LO_RATE_2P5G: u32 = 1 << 11;
pub(crate) const LO_RATE_N2P5G: u32 = 1 << 12;
pub(crate) const LO_RATE_5G: u32 = 1 << 13;
pub(crate) const LO_RATE_N5G: u32 = 1 << 14;
pub(crate) const LO_RATE_10G: u32 = 1 << 15;
pub(crate) const LO_EEE_100M: u32 = 1 << 16;
pub(crate) const LO_EEE_1G: u32 = 1 << 17;
pub(crate) const LO_EEE_2P5G: u32 = 1 << 18;
pub(crate) const LO_EEE_5G: u32 = 1 << 19;
pub(crate) const LO_EEE_10G: u32 = 1 << 20;
pub(crate) const LO_PAUSE_RX: u32 = 1 << 24;
pub(crate) const LO_PAUSE_TX: u32 = 1 << 25;
pub(crate) const LO_DOWNSHIFT: u32 = 1 << 27;
pub(crate) const LO_DOWNSHIFT_RETRY_SHIFT: u32 = 28;
pub(crate) const LO_DOWNSHIFT_RETRY_MSK: u32 = 0xF << 28;

// ── Pure decodes ────────────────────────────────────────────────────

/// Permanent MAC from the IN buffer's `mac_address` dwords
/// (`aq_a2_fw_get_mac_permanent`: memory order).
pub fn decode_mac_from_shared(dwords: &[u32; 2]) -> Option<[u8; 6]> {
    let b0 = dwords[0].to_le_bytes();
    let b1 = dwords[1].to_le_bytes();
    Some([b0[0], b0[1], b0[2], b0[3], b1[0], b1[1]])
}

/// `version_s.bundle` (`major`, `minor`, `build`) from the version dwords.
pub const fn decode_fw_version(dwords: &[u32; 4]) -> (u8, u8, u16) {
    let b = dwords[0].to_le_bytes();
    (b[0], b[1], ((b[3] as u16) << 8) | b[2] as u16)
}

/// `hw_atl2_utils_get_fw_version`'s word: "A2 FW version is stored in
/// reverse order" — `major << 24 | minor << 16 | build`.
pub const fn fw_version_word(dwords: &[u32; 4]) -> u32 {
    let (major, minor, build) = decode_fw_version(dwords);
    ((major as u32) << 24) | ((minor as u32) << 16) | build as u32
}

/// `struct filter_caps_s` (the fields the driver reads).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterCaps {
    pub l2_base_index: u8,
    pub l2_count: u8,
    pub ethertype_base_index: u8,
    pub ethertype_count: u8,
    pub vlan_base_index: u8,
    pub vlan_count: u8,
    pub l3_ip4_base_index: u8,
    pub l3_ip4_count: u8,
    pub l3_ip6_base_index: u8,
    pub l3_ip6_count: u8,
    pub l4_base_index: u8,
    pub l4_count: u8,
    pub rslv_base_index: u8,
    pub rslv_count: u8,
}

impl FilterCaps {
    /// Decode the three `filter_caps_s` dwords.
    pub const fn decode(dwords: &[u32; 3]) -> Self {
        let d0 = dwords[0].to_le_bytes();
        let d1 = dwords[1].to_le_bytes();
        let d2 = dwords[2].to_le_bytes();
        Self {
            l2_base_index: d0[0] & 0x3F,
            l2_count: d0[1],
            ethertype_base_index: d0[2],
            ethertype_count: d0[3],
            vlan_base_index: d1[0],
            vlan_count: d1[1],
            l3_ip4_base_index: d1[2] & 0xF,
            l3_ip4_count: d1[2] >> 4,
            l3_ip6_base_index: d1[3] & 0xF,
            l3_ip6_count: d1[3] >> 4,
            l4_base_index: d2[0] & 0xF,
            l4_count: d2[0] >> 4,
            rslv_base_index: d2[2],
            rslv_count: d2[3],
        }
    }

    /// `art_base_index = rslv_tbl_base_index * 8`.
    pub const fn art_base_index(self) -> u32 {
        self.rslv_base_index as u32 * 8
    }

    /// `art_count = rslv_tbl_count * 8`.
    pub const fn art_count(self) -> u32 {
        self.rslv_count as u32 * 8
    }
}

/// Link rate code → Mbit/s (`aq_a2_fw_update_link_status`).
pub const fn link_rate_to_mbps(rate: u8) -> u32 {
    match rate {
        LINK_RATE_10M => 10,
        LINK_RATE_100M => 100,
        LINK_RATE_1G => 1000,
        LINK_RATE_2G5 => 2500,
        LINK_RATE_5G => 5000,
        LINK_RATE_10G => 10000,
        _ => 0,
    }
}

/// Decoded `link_status_s` (byte 0: state [3:0] | rate [7:4]; byte 1:
/// pause_tx b0, pause_rx b1, eee b2, duplex b3). Carrier follows
/// `aq_nic_update_link_status`: up iff the rate is non-zero.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStatus {
    pub carrier: bool,
    pub mbps: u32,
    pub full_duplex: bool,
}

impl LinkStatus {
    /// Decode the `link_status` dword.
    pub const fn decode(word: u32) -> Self {
        let b0 = word as u8;
        let b1 = (word >> 8) as u8;
        let mbps = link_rate_to_mbps(b0 >> 4);
        Self {
            carrier: mbps != 0,
            mbps,
            full_duplex: b1 & 0x08 != 0,
        }
    }
}

/// `a2_link_speed_mask2fw`: the rate bits of `link_options_s`.
pub const fn a2_link_speed_mask2fw(speed: u32, mut lo: u32) -> u32 {
    lo &= !(LO_RATE_10G
        | LO_RATE_5G
        | LO_RATE_N5G
        | LO_RATE_2P5G
        | LO_RATE_N2P5G
        | LO_RATE_1G
        | LO_RATE_100M
        | LO_RATE_10M
        | LO_RATE_1G_HD
        | LO_RATE_100M_HD
        | LO_RATE_10M_HD);
    if speed & AQ_NIC_RATE_10G != 0 {
        lo |= LO_RATE_10G;
    }
    if speed & AQ_NIC_RATE_5G != 0 {
        lo |= LO_RATE_5G | LO_RATE_N5G;
    }
    if speed & AQ_NIC_RATE_2G5 != 0 {
        lo |= LO_RATE_2P5G | LO_RATE_N2P5G;
    }
    if speed & AQ_NIC_RATE_1G != 0 {
        lo |= LO_RATE_1G;
    }
    if speed & AQ_NIC_RATE_100M != 0 {
        lo |= LO_RATE_100M;
    }
    if speed & AQ_NIC_RATE_10M != 0 {
        lo |= LO_RATE_10M;
    }
    if speed & AQ_NIC_RATE_1G_HALF != 0 {
        lo |= LO_RATE_1G_HD;
    }
    if speed & AQ_NIC_RATE_100M_HALF != 0 {
        lo |= LO_RATE_100M_HD;
    }
    if speed & AQ_NIC_RATE_10M_HALF != 0 {
        lo |= LO_RATE_10M_HD;
    }
    lo
}

/// `aq_a2_fw_upd_eee_rate_bits`.
pub const fn a2_upd_eee_rate_bits(mut lo: u32, eee: u32) -> u32 {
    lo &= !(LO_EEE_10G | LO_EEE_5G | LO_EEE_2P5G | LO_EEE_1G | LO_EEE_100M);
    if eee & AQ_NIC_RATE_EEE_10G != 0 {
        lo |= LO_EEE_10G;
    }
    if eee & AQ_NIC_RATE_EEE_5G != 0 {
        lo |= LO_EEE_5G;
    }
    if eee & AQ_NIC_RATE_EEE_2G5 != 0 {
        lo |= LO_EEE_2P5G;
    }
    if eee & AQ_NIC_RATE_EEE_1G != 0 {
        lo |= LO_EEE_1G;
    }
    if eee & AQ_NIC_RATE_EEE_100M != 0 {
        lo |= LO_EEE_100M;
    }
    lo
}

/// `aq_a2_fw_set_mpi_flow_control`.
pub const fn a2_set_mpi_flow_control(mut lo: u32, fc_req: u32) -> u32 {
    lo &= !(LO_PAUSE_RX | LO_PAUSE_TX);
    if fc_req & AQ_NIC_FC_RX != 0 {
        lo |= LO_PAUSE_RX;
    }
    if fc_req & AQ_NIC_FC_TX != 0 {
        lo |= LO_PAUSE_TX;
    }
    lo
}

/// The `link_options` word `set_link_speed(speed)` +
/// `set_state(MPI_INIT)` leave behind from an all-zero word with EEE
/// off and flow control FULL (`AQ_CFG_FC_MODE`).
pub const fn build_link_options(speed: u32) -> u32 {
    let lo = a2_link_speed_mask2fw(speed, LO_LINK_UP);
    let lo = a2_upd_eee_rate_bits(lo, 0);
    a2_set_mpi_flow_control(lo | LO_LINK_UP, crate::hw::AQ_NIC_FC_FULL)
}

/// `a2_fw_lkp_to_mask`: the link partner's `AQ_NIC_RATE_*` bits from
/// `lkp_link_caps_s`.
pub fn a2_fw_lkp_to_mask(lkp: u32) -> u32 {
    let mut rate = 0;
    let bit = |b: u32| lkp & (1 << b) != 0;
    if bit(15) {
        rate |= AQ_NIC_RATE_10G;
    }
    if bit(13) {
        rate |= AQ_NIC_RATE_5G;
    }
    if bit(11) {
        rate |= AQ_NIC_RATE_2G5;
    }
    if bit(10) {
        rate |= AQ_NIC_RATE_1G;
    }
    if bit(7) {
        rate |= AQ_NIC_RATE_1G_HALF;
    }
    if bit(9) {
        rate |= AQ_NIC_RATE_100M;
    }
    if bit(6) {
        rate |= AQ_NIC_RATE_100M_HALF;
    }
    if bit(8) {
        rate |= AQ_NIC_RATE_10M;
    }
    if bit(5) {
        rate |= AQ_NIC_RATE_10M_HALF;
    }
    if bit(23) {
        rate |= AQ_NIC_RATE_EEE_10G;
    }
    if bit(21) {
        rate |= AQ_NIC_RATE_EEE_5G;
    }
    if bit(19) {
        rate |= AQ_NIC_RATE_EEE_2G5;
    }
    if bit(18) {
        rate |= AQ_NIC_RATE_EEE_1G;
    }
    if bit(17) {
        rate |= AQ_NIC_RATE_EEE_100M;
    }
    rate
}

// ── Shared-buffer access ────────────────────────────────────────────

/// `hw_atl2_mif_shared_buf_get` of one IN dword.
pub(crate) fn sh_in_get(regs: &dyn RegIo, dword: u64) -> u32 {
    let mut v = [0u32; 1];
    llh2::mif_shared_buf_get(regs, dword as i32, &mut v, 1);
    v[0]
}

/// `hw_atl2_mif_shared_buf_write` of one IN dword.
pub(crate) fn sh_in_write(regs: &dyn RegIo, dword: u64, value: u32) {
    llh2::mif_shared_buf_write(regs, dword as i32, &[value], 1);
}

/// `hw_atl2_mif_shared_buf_read` of one OUT dword (`hw_atl2_shared_buffer_read`).
pub(crate) fn sh_out_read(regs: &dyn RegIo, dword: u64) -> u32 {
    let mut v = [0u32; 1];
    llh2::mif_shared_buf_read(regs, dword as i32, &mut v, 1);
    v[0]
}

/// `hw_atl2_shared_buffer_finish_ack`: set HOST_FINISHED_WRITE, wait
/// (100 ms) for MCP_FINISHED_READ to clear.
pub(crate) fn finish_ack(regs: &dyn RegIo) -> AqResult {
    finish_ack_timeout(regs, 100)
}

fn finish_ack_timeout(regs: &dyn RegIo, ms: u64) -> AqResult {
    llh2::mif_host_finished_write_set(regs, 1);
    let acked = narf_scheduler::responsive_spin_until(
        || llh2::mif_mcp_finished_read_get(regs) == 0,
        narf_time::Deadline::after_ms(ms),
    );
    if acked {
        Ok(())
    } else {
        Err(NicError::FwTimeout)
    }
}

/// `hw_atl2_shared_buffer_read_block` (`hw_atl2_shared_buffer_read_safe`):
/// read OUT dwords under the transaction-counter guard (halves equal
/// and unchanged across the read; 1 ms between torn counter reads), up
/// to `AQ_A2_FW_READ_TRY_MAX` counter reads (`-ETIME`).
pub(crate) fn read_shared_out_block(
    regs: &dyn RegIo,
    offset_dwords: u64,
    out: &mut [u32],
) -> AqResult {
    let stable = |t: u32| (t & 0xFFFF) == (t >> 16);
    let mut cnt = 0;
    loop {
        let tid1 = loop {
            let t = sh_out_read(regs, SH_OUT_TRANSACTION_DWORD);
            cnt += 1;
            if cnt > AQ_A2_FW_READ_TRY_MAX {
                return Err(NicError::Time);
            }
            if stable(t) {
                break t;
            }
            crate::hw_atl::utils::sleep_ms(1);
        };
        for (i, w) in out.iter_mut().enumerate() {
            *w = sh_out_read(regs, offset_dwords + i as u64);
        }
        let tid2 = sh_out_read(regs, SH_OUT_TRANSACTION_DWORD);
        cnt += 1;
        if cnt > AQ_A2_FW_READ_TRY_MAX {
            return Err(NicError::Time);
        }
        if stable(tid2) && (tid1 & 0xFFFF) == (tid2 & 0xFFFF) {
            return Ok(());
        }
    }
}

/// `hw_atl2_utils_get_fw_version` (a failed guarded read yields 0).
pub fn hw_atl2_utils_get_fw_version(regs: &dyn RegIo) -> u32 {
    let mut dwords = [0u32; 4];
    if read_shared_out_block(regs, SH_OUT_VERSION_DWORD, &mut dwords).is_err() {
        return 0;
    }
    fw_version_word(&dwords)
}

/// The guarded `filter_caps` read.
pub(crate) fn read_filter_caps(regs: &dyn RegIo) -> AqResult<FilterCaps> {
    let mut dwords = [0u32; 3];
    read_shared_out_block(regs, SH_OUT_FILTER_CAPS_DWORD, &mut dwords)?;
    Ok(FilterCaps::decode(&dwords))
}

/// `hw_atl2_utils_get_filter_caps`: derive the `hw_atl2_priv` filter
/// bases and counts (with Linux's range clamps).
pub fn hw_atl2_utils_get_filter_caps(hw: &mut AqHw) -> AqResult {
    use crate::hw_atl2::hw::{
        HW_ATL2_ART_TOTAL_ENTRIES, HW_ATL2_MAC_MAX, HW_ATL2_MAC_UC, HW_ATL2_RPF_ETYPE_TAGS,
        HW_ATL2_RPF_L3V4_FILTERS, HW_ATL2_RPF_L3V6_FILTERS, HW_ATL2_RPF_L4_FILTERS,
        HW_ATL2_RPF_VLAN_FILTERS,
    };
    let caps = read_filter_caps(hw)?;
    let AqHwPriv::Atl2(priv_) = &mut hw.priv_data else {
        return Err(NicError::Invalid);
    };
    priv_.art_base_index = caps.art_base_index();
    priv_.art_count = caps.art_count();
    if priv_.art_count == 0 {
        priv_.art_count = HW_ATL2_ART_TOTAL_ENTRIES;
    }
    priv_.l2_filters_base_index = u32::from(caps.l2_base_index);
    if priv_.l2_filters_base_index >= HW_ATL2_MAC_MAX {
        priv_.l2_filters_base_index = HW_ATL2_MAC_UC;
    }
    priv_.l2_filter_count = u32::from(caps.l2_count);
    priv_.etype_filter_base_index = u32::from(caps.ethertype_base_index);
    priv_.etype_filter_count = u32::from(caps.ethertype_count);
    priv_.etype_filter_tag_top = if priv_.etype_filter_count >= HW_ATL2_RPF_ETYPE_TAGS {
        HW_ATL2_RPF_ETYPE_TAGS
    } else {
        HW_ATL2_RPF_ETYPE_TAGS >> 1
    };
    priv_.vlan_filter_base_index = u32::from(caps.vlan_base_index);
    let tag_top = if u32::from(caps.vlan_count) == HW_ATL2_RPF_VLAN_FILTERS {
        HW_ATL2_RPF_VLAN_FILTERS - 2
    } else {
        HW_ATL2_RPF_VLAN_FILTERS / 2 - 2
    };
    priv_.vlan_filter_count = if caps.vlan_count > 2 {
        core::cmp::min(u32::from(caps.vlan_count) - 2, tag_top)
    } else {
        0
    };
    priv_.l3_v4_filter_base_index = u32::from(caps.l3_ip4_base_index);
    if priv_.l3_v4_filter_base_index >= HW_ATL2_RPF_L3V4_FILTERS {
        priv_.l3_v4_filter_base_index = 0;
        priv_.l3_v4_filter_count = 0;
    } else {
        priv_.l3_v4_filter_count =
            core::cmp::min(u32::from(caps.l3_ip4_count), HW_ATL2_RPF_L3V4_FILTERS - 1);
    }
    priv_.l3_v6_filter_base_index = u32::from(caps.l3_ip6_base_index);
    if priv_.l3_v6_filter_base_index >= HW_ATL2_RPF_L3V6_FILTERS {
        priv_.l3_v6_filter_base_index = 0;
        priv_.l3_v6_filter_count = 0;
    } else {
        priv_.l3_v6_filter_count =
            core::cmp::min(u32::from(caps.l3_ip6_count), HW_ATL2_RPF_L3V6_FILTERS - 1);
    }
    priv_.l4_filter_base_index = u32::from(caps.l4_base_index);
    if priv_.l4_filter_base_index >= HW_ATL2_RPF_L4_FILTERS {
        priv_.l4_filter_base_index = 0;
        priv_.l4_filter_count = 0;
    } else {
        priv_.l4_filter_count =
            core::cmp::min(u32::from(caps.l4_count), HW_ATL2_RPF_L4_FILTERS - 1);
    }
    Ok(())
}

/// The `aq_a2_fw_init` register sequence after the filter caps:
/// link_control mode ACTIVE, MTU = `HW_ATL2_MTU_JUMBO`, then the
/// 5-second finish-ack wait.
pub(crate) fn a2_fw_init_regs(regs: &dyn RegIo) -> AqResult {
    let link_control = sh_in_get(regs, SH_IN_LINK_CONTROL_DWORD);
    sh_in_write(
        regs,
        SH_IN_LINK_CONTROL_DWORD,
        (link_control & !0xF) | AQ_HOST_MODE_ACTIVE,
    );
    let _ = sh_in_get(regs, SH_IN_MTU_DWORD);
    sh_in_write(regs, SH_IN_MTU_DWORD, HW_ATL2_MTU_JUMBO);
    finish_ack_timeout(regs, 5000)
}

/// `hw_atl2_shared_buffer_write` of a multi-dword IN member.
pub(crate) fn sh_in_write_block(regs: &dyn RegIo, dword: u64, value: &[u32]) {
    llh2::mif_shared_buf_write(regs, dword as i32, value, value.len() as i32);
}

/// `a2_fw_dev_to_eee_mask`: the EEE rates of `device_link_caps_s`.
pub const fn a2_fw_dev_to_eee_mask(caps: u32) -> u32 {
    let c = device_link_caps_s([caps]);
    let mut rate = 0;
    if c.get(device_link_caps_s::EEE_10G) != 0 {
        rate |= AQ_NIC_RATE_EEE_10G;
    }
    if c.get(device_link_caps_s::EEE_5G) != 0 {
        rate |= AQ_NIC_RATE_EEE_5G;
    }
    if c.get(device_link_caps_s::EEE_2P5G) != 0 {
        rate |= AQ_NIC_RATE_EEE_2G5;
    }
    if c.get(device_link_caps_s::EEE_1G) != 0 {
        rate |= AQ_NIC_RATE_EEE_1G;
    }
    if c.get(device_link_caps_s::EEE_100M) != 0 {
        rate |= AQ_NIC_RATE_EEE_100M;
    }
    rate
}

/// One `AQ_SDELTA` step of `aq_a2_fill_{a0,b0}_stats` for a 64-bit
/// counter: once a delta is negative as `s64` the rest are skipped and
/// nothing is committed.
fn sdelta64(corrupted: &mut bool, acc: &mut u64, new: u64, old: u64) {
    let d = new.wrapping_sub(old);
    if !*corrupted && d as i64 >= 0 {
        *acc = acc.wrapping_add(d);
    } else {
        *corrupted = true;
    }
}

/// `AQ_SDELTA` for a 32-bit counter: the `u32` difference widened to
/// `s64` is never negative, so it always accumulates (unless an
/// earlier field was already corrupt).
fn sdelta32(corrupted: &mut bool, acc: &mut u64, new: u32, old: u32) {
    if !*corrupted {
        *acc = acc.wrapping_add(u64::from(new.wrapping_sub(old)));
    }
}

/// `aq_a2_fill_a0_stats`: the A0 `statistics_s` layout (`a0.msm`).
pub(crate) fn aq_a2_fill_a0_stats(hw: &mut AqHw, stats: &statistics_s) {
    use statistics_s as st;
    let AqHwPriv::Atl2(priv_) = &hw.priv_data else {
        return;
    };
    let last = priv_.last_stats;
    let mut cs = hw.curr_stats;
    let mut c = false;
    if hw.aq_link_status.mbps != 0 {
        let g32 = |f| (stats.get(f), last.get(f));
        let g64 = |f| (stats.get64(f), last.get64(f));
        let (n, o) = g32(st::A0_MSM_RX_UNICAST_FRAMES);
        sdelta32(&mut c, &mut cs.uprc, n, o);
        let (n, o) = g32(st::A0_MSM_RX_MULTICAST_FRAMES);
        sdelta32(&mut c, &mut cs.mprc, n, o);
        let (n, o) = g32(st::A0_MSM_RX_BROADCAST_FRAMES);
        sdelta32(&mut c, &mut cs.bprc, n, o);
        let (n, o) = g32(st::A0_MSM_RX_ERROR_FRAMES);
        sdelta32(&mut c, &mut cs.erpr, n, o);

        let (n, o) = g32(st::A0_MSM_TX_UNICAST_FRAMES);
        sdelta32(&mut c, &mut cs.uptc, n, o);
        let (n, o) = g32(st::A0_MSM_TX_MULTICAST_FRAMES);
        sdelta32(&mut c, &mut cs.mptc, n, o);
        let (n, o) = g32(st::A0_MSM_TX_BROADCAST_FRAMES);
        sdelta32(&mut c, &mut cs.bptc, n, o);
        let (n, o) = g32(st::A0_MSM_TX_ERRORS);
        sdelta32(&mut c, &mut cs.erpt, n, o);

        let (n, o) = g64(st::A0_MSM_RX_UNICAST_OCTETS);
        sdelta64(&mut c, &mut cs.ubrc, n, o);
        let (n, o) = g64(st::A0_MSM_TX_UNICAST_OCTETS);
        sdelta64(&mut c, &mut cs.ubtc, n, o);
        let (n, o) = g64(st::A0_MSM_RX_MULTICAST_OCTETS);
        sdelta64(&mut c, &mut cs.mbrc, n, o);
        let (n, o) = g64(st::A0_MSM_TX_MULTICAST_OCTETS);
        sdelta64(&mut c, &mut cs.mbtc, n, o);
        let (n, o) = g64(st::A0_MSM_RX_BROADCAST_OCTETS);
        sdelta64(&mut c, &mut cs.bbrc, n, o);
        let (n, o) = g64(st::A0_MSM_TX_BROADCAST_OCTETS);
        sdelta64(&mut c, &mut cs.bbtc, n, o);

        if !c {
            hw.curr_stats = cs;
        }
    }
}

/// `aq_a2_fill_b0_stats`: the B0 `statistics_s` layout (all 64-bit).
pub(crate) fn aq_a2_fill_b0_stats(hw: &mut AqHw, stats: &statistics_s) {
    use statistics_s as st;
    let AqHwPriv::Atl2(priv_) = &hw.priv_data else {
        return;
    };
    let last = priv_.last_stats;
    let mut cs = hw.curr_stats;
    let mut c = false;
    if hw.aq_link_status.mbps != 0 {
        let f = |f| (stats.get64(f), last.get64(f));
        let (n, o) = f(st::B0_RX_UNICAST_FRAMES);
        sdelta64(&mut c, &mut cs.uprc, n, o);
        let (n, o) = f(st::B0_RX_MULTICAST_FRAMES);
        sdelta64(&mut c, &mut cs.mprc, n, o);
        let (n, o) = f(st::B0_RX_BROADCAST_FRAMES);
        sdelta64(&mut c, &mut cs.bprc, n, o);
        let (n, o) = f(st::B0_RX_ERRORS);
        sdelta64(&mut c, &mut cs.erpr, n, o);
        let (n, o) = f(st::B0_RX_GOOD_OCTETS);
        sdelta64(&mut c, &mut cs.brc, n, o);

        let (n, o) = f(st::B0_TX_UNICAST_FRAMES);
        sdelta64(&mut c, &mut cs.uptc, n, o);
        let (n, o) = f(st::B0_TX_MULTICAST_FRAMES);
        sdelta64(&mut c, &mut cs.mptc, n, o);
        let (n, o) = f(st::B0_TX_BROADCAST_FRAMES);
        sdelta64(&mut c, &mut cs.bptc, n, o);
        let (n, o) = f(st::B0_TX_ERRORS);
        sdelta64(&mut c, &mut cs.erpt, n, o);
        let (n, o) = f(st::B0_TX_GOOD_OCTETS);
        sdelta64(&mut c, &mut cs.btc, n, o);

        if !c {
            hw.curr_stats = cs;
        }
    }
}

/// `aq_a2_fw_update_stats`: the guarded `version` and `stats` reads,
/// the A0 or B0 accumulation by `version.drv_iface_ver`, the DMA
/// counters and RX DMA drops, then `last_stats` = this image.
pub(crate) fn aq_a2_fw_update_stats(hw: &mut AqHw) -> AqResult {
    let mut version = version_s::ZERO;
    read_shared_out_block(hw, u64::from(fw_interface_out::VERSION), &mut version.0)?;
    let mut stats = statistics_s::ZERO;
    read_shared_out_block(hw, u64::from(fw_interface_out::STATS), &mut stats.0)?;

    if version.get(version_s::DRV_IFACE_VER) == AQ_A2_FW_INTERFACE_A0 {
        aq_a2_fill_a0_stats(hw, &stats);
    } else {
        aq_a2_fill_b0_stats(hw, &stats);
    }

    hw.curr_stats.dma_pkt_rc = llh::stats_rx_dma_good_pkt_counter_get(hw);
    hw.curr_stats.dma_pkt_tc = llh::stats_tx_dma_good_pkt_counter_get(hw);
    hw.curr_stats.dma_oct_rc = llh::stats_rx_dma_good_octet_counter_get(hw);
    hw.curr_stats.dma_oct_tc = llh::stats_tx_dma_good_octet_counter_get(hw);
    hw.curr_stats.dpc = u64::from(llh::rpb_rx_dma_drop_pkt_cnt_get(hw));

    if let AqHwPriv::Atl2(priv_) = &mut hw.priv_data {
        priv_.last_stats = stats;
    }
    Ok(())
}

/// `aq_a2_fw_get_phy_temp`: the guarded `phy_health_monitor` read (its
/// result is ignored, as in Linux) and the signed whole-degree
/// temperature in millidegrees.
pub(crate) fn aq_a2_fw_get_phy_temp(hw: &mut AqHw) -> AqResult<i32> {
    let mut phm = phy_health_monitor_s::ZERO;
    let _ = read_shared_out_block(
        hw,
        u64::from(fw_interface_out::PHY_HEALTH_MONITOR),
        &mut phm.0,
    );
    Ok(phm.get(phy_health_monitor_s::PHY_TEMPERATURE) as u8 as i8 as i32 * 1000)
}

/// `aq_a2_fw_set_wol_params`: the MAC to `mac_address`, a zeroed
/// `wake_on_lan_s` (magic packet for `WAKE_MAGIC`, link-up for
/// `WAKE_PHY` / `AQ_FW_WAKE_ON_LINK_RTPM`) to `sleep_proxy`, link
/// control mode `SLEEP_PROXY`, then the finish-ack.
pub(crate) fn aq_a2_fw_set_wol_params(hw: &mut AqHw, mac: &[u8; 6], wol: u32) -> AqResult {
    let mut mac_address = mac_address_aligned_s::ZERO;
    mac_address.aligned.mac_address = *mac;
    sh_in_write_block(
        hw,
        u64::from(fw_interface_in::MAC_ADDRESS),
        &mac_address.words(),
    );

    let mut wake_on_lan = wake_on_lan_s::ZERO;
    if wol & WAKE_MAGIC != 0 {
        wake_on_lan.set(wake_on_lan_s::WAKE_ON_MAGIC_PACKET, 1);
    }
    if wol & (WAKE_PHY | AQ_FW_WAKE_ON_LINK_RTPM) != 0 {
        wake_on_lan.set(wake_on_lan_s::WAKE_ON_LINK_UP, 1);
    }
    sh_in_write_block(hw, u64::from(fw_interface_in::SLEEP_PROXY), &wake_on_lan.0);

    let mut link_control = link_control_s([sh_in_get(hw, SH_IN_LINK_CONTROL_DWORD)]);
    link_control.set(link_control_s::MODE, AQ_HOST_MODE_SLEEP_PROXY);
    sh_in_write(hw, SH_IN_LINK_CONTROL_DWORD, link_control.0[0]);

    finish_ack(hw)
}

/// `aq_a2_fw_renegotiate`: raise `link_renegotiate`, finish-ack, then
/// write it back to 0 (no second ack), returning the ack's result.
pub(crate) fn aq_a2_fw_renegotiate(hw: &mut AqHw) -> AqResult {
    let mut lo = link_options_s([sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD)]);
    lo.set(link_options_s::LINK_RENEGOTIATE, 1);
    sh_in_write(hw, SH_IN_LINK_OPTIONS_DWORD, lo.0[0]);
    let err = finish_ack(hw);
    lo.set(link_options_s::LINK_RENEGOTIATE, 0);
    sh_in_write(hw, SH_IN_LINK_OPTIONS_DWORD, lo.0[0]);
    err
}

/// `aq_a2_fw_get_eee_rate`: supported rates from `device_link_caps`,
/// the partner's full ability mask from `lkp_link_caps`. Returns
/// `(rate, supported_rates)`.
pub(crate) fn aq_a2_fw_get_eee_rate(hw: &mut AqHw) -> (u32, u32) {
    let device_link_caps = sh_out_read(hw, SH_OUT_DEVICE_LINK_CAPS_DWORD);
    let lkp_link_caps = sh_out_read(hw, SH_OUT_LKP_LINK_CAPS_DWORD);
    (
        a2_fw_lkp_to_mask(lkp_link_caps),
        a2_fw_dev_to_eee_mask(device_link_caps),
    )
}

/// `aq_a2_fw_ops`.
#[derive(Debug)]
pub struct AqA2FwOps;

/// `aq_a2_fw_ops`.
pub static AQ_A2_FW_OPS: AqA2FwOps = AqA2FwOps;

impl FwOps for AqA2FwOps {
    fn name(&self) -> &'static str {
        "aq_a2_fw_ops"
    }

    fn supports(&self, op: FwOp) -> bool {
        use FwOp::*;
        matches!(
            op,
            Init | Deinit
                | Renegotiate
                | GetMacPermanent
                | SetLinkSpeed
                | SetState
                | UpdateLinkStatus
                | UpdateStats
                | SetPower
                | GetMacTemp
                | GetPhyTemp
                | SetEeeRate
                | GetEeeRate
                | SetFlowControl
                | GetFlowControl
                | SetPhyloopback
                | SetDownshift
        )
    }

    /// `aq_a2_fw_init`.
    fn init(&self, hw: &mut AqHw) -> AqResult {
        hw_atl2_utils_get_filter_caps(hw)?;
        a2_fw_init_regs(hw)
    }

    /// `aq_a2_fw_deinit`: link_control mode SHUTDOWN.
    fn deinit(&self, hw: &mut AqHw) -> AqResult {
        let lc = sh_in_get(hw, SH_IN_LINK_CONTROL_DWORD);
        sh_in_write(
            hw,
            SH_IN_LINK_CONTROL_DWORD,
            (lc & !0xF) | AQ_HOST_MODE_SHUTDOWN,
        );
        finish_ack(hw)
    }

    /// `aq_a2_fw_get_mac_permanent`.
    fn get_mac_permanent(&self, hw: &mut AqHw) -> AqResult<[u8; 6]> {
        let dwords = [
            sh_in_get(hw, SH_IN_MAC_DWORD),
            sh_in_get(hw, SH_IN_MAC_DWORD + 1),
        ];
        decode_mac_from_shared(&dwords).ok_or(NicError::BadMac)
    }

    /// `aq_a2_fw_set_link_speed`.
    fn set_link_speed(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        let lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD) | LO_LINK_UP;
        sh_in_write(
            hw,
            SH_IN_LINK_OPTIONS_DWORD,
            a2_link_speed_mask2fw(speed, lo),
        );
        finish_ack(hw)
    }

    /// `aq_a2_fw_set_state`.
    fn set_state(&self, hw: &mut AqHw, state: FwState) -> AqResult {
        let mut lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD);
        match state {
            FwState::Init => {
                lo |= LO_LINK_UP;
                lo = a2_upd_eee_rate_bits(lo, hw.cfg.eee_speeds);
                lo = a2_set_mpi_flow_control(lo, hw.cfg.fc.req);
            }
            FwState::Deinit => lo &= !LO_LINK_UP,
            FwState::Reset | FwState::Power => {}
        }
        sh_in_write(hw, SH_IN_LINK_OPTIONS_DWORD, lo);
        finish_ack(hw)
    }

    /// `aq_a2_fw_update_link_status`: rate + duplex from `link_status`,
    /// partner rates + pause from `lkp_link_caps`.
    fn update_link_status(&self, hw: &mut AqHw) -> AqResult {
        let ls = sh_out_read(hw, SH_OUT_LINK_STATUS_DWORD);
        let st = LinkStatus::decode(ls);
        hw.aq_link_status.mbps = st.mbps;
        hw.aq_link_status.full_duplex = st.full_duplex;
        let lkp = sh_out_read(hw, SH_OUT_LKP_LINK_CAPS_DWORD);
        hw.aq_link_status.lp_link_speed_msk = a2_fw_lkp_to_mask(lkp);
        hw.aq_link_status.lp_flow_control = if lkp & (1 << 24) != 0 {
            AQ_NIC_FC_RX
        } else {
            0
        } | if lkp & (1 << 25) != 0 {
            AQ_NIC_FC_TX
        } else {
            0
        };
        Ok(())
    }

    /// `aq_a2_fw_get_flow_control`: `link_status` pause bits.
    fn get_flow_control(&self, hw: &mut AqHw) -> AqResult<u32> {
        let ls = sh_out_read(hw, SH_OUT_LINK_STATUS_DWORD);
        let b1 = (ls >> 8) as u8;
        Ok(if b1 & 0x02 != 0 { AQ_NIC_FC_RX } else { 0 }
            | if b1 & 0x01 != 0 { AQ_NIC_FC_TX } else { 0 })
    }

    /// `aq_a2_fw_set_flow_control`.
    fn set_flow_control(&self, hw: &mut AqHw) -> AqResult {
        let lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD);
        sh_in_write(
            hw,
            SH_IN_LINK_OPTIONS_DWORD,
            a2_set_mpi_flow_control(lo, hw.cfg.fc.req),
        );
        finish_ack(hw)
    }

    /// `aq_a2_fw_set_phyloopback`.
    fn set_phyloopback(&self, hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
        let bit = match mode {
            crate::hw::AQ_HW_LOOPBACK_PHYINT_SYS => LO_INTERNAL_LOOPBACK,
            crate::hw::AQ_HW_LOOPBACK_PHYEXT_SYS => LO_EXTERNAL_LOOPBACK,
            _ => return Err(NicError::Invalid),
        };
        let mut lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD);
        if enable {
            lo |= bit;
        } else {
            lo &= !bit;
        }
        sh_in_write(hw, SH_IN_LINK_OPTIONS_DWORD, lo);
        finish_ack(hw)
    }

    /// `aq_a2_fw_set_downshift`.
    fn set_downshift(&self, hw: &mut AqHw, counter: u32) -> AqResult {
        let mut lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD);
        lo &= !(LO_DOWNSHIFT | LO_DOWNSHIFT_RETRY_MSK);
        if counter != 0 {
            lo |= LO_DOWNSHIFT;
        }
        lo |= (counter << LO_DOWNSHIFT_RETRY_SHIFT) & LO_DOWNSHIFT_RETRY_MSK;
        sh_in_write(hw, SH_IN_LINK_OPTIONS_DWORD, lo);
        finish_ack(hw)
    }

    /// `aq_a2_fw_update_stats`.
    fn update_stats(&self, hw: &mut AqHw) -> AqResult {
        aq_a2_fw_update_stats(hw)
    }

    /// `aq_a2_fw_renegotiate`.
    fn renegotiate(&self, hw: &mut AqHw) -> AqResult {
        aq_a2_fw_renegotiate(hw)
    }

    /// `aq_a2_fw_set_power`: `aq_a2_fw_set_wol_params` when WoL is
    /// configured.
    fn set_power(&self, hw: &mut AqHw, _power_state: u32, mac: &[u8; 6]) -> AqResult {
        let wol = hw.cfg.wol;
        if wol != 0 {
            return aq_a2_fw_set_wol_params(hw, mac, wol);
        }
        Ok(())
    }

    /// `aq_a2_fw_get_phy_temp`.
    fn get_phy_temp(&self, hw: &mut AqHw) -> AqResult<i32> {
        aq_a2_fw_get_phy_temp(hw)
    }

    /// `aq_a2_fw_get_mac_temp`: A2 has one sensor, shared with the PHY.
    fn get_mac_temp(&self, hw: &mut AqHw) -> AqResult<i32> {
        aq_a2_fw_get_phy_temp(hw)
    }

    /// `aq_a2_fw_set_eee_rate`.
    fn set_eee_rate(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        let lo = sh_in_get(hw, SH_IN_LINK_OPTIONS_DWORD);
        sh_in_write(
            hw,
            SH_IN_LINK_OPTIONS_DWORD,
            a2_upd_eee_rate_bits(lo, speed),
        );
        finish_ack(hw)
    }

    /// `aq_a2_fw_get_eee_rate`.
    fn get_eee_rate(&self, hw: &mut AqHw) -> AqResult<(u32, u32)> {
        Ok(aq_a2_fw_get_eee_rate(hw))
    }
}
