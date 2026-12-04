// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua RX filters — Linux `hw_atl2/hw_atl2.c`: the Action Resolver
//! Table (`hw_atl2_act_rslvr_table_set`, `hw_atl2_hw_init_new_rx_filters`),
//! tag policies (`hw_atl2_filter_tag_{get,put}`), promiscuous records
//! (`hw_atl2_hw_new_rx_filter_{promisc,vlan_promisc}`),
//! `hw_atl2_hw_packet_filter_set`, `hw_atl2_hw_multicast_list_set`,
//! the L3/L4 filter engine (`hw_atl2_hw_fl3l4_set` and its
//! `_new_fl3l4_*` / `_rxf_l3_*` / `_rxf_l4_*` helpers),
//! `hw_atl2_hw_fl2_{set,clear}`, `hw_atl2_hw_vlan_{set,ctrl}`.
//!
//! The filter state Linux keeps in `struct hw_atl2_priv` (L3 / L4
//! filter usage, the per-location L3/L4 indices, the ethertype tag
//! policy, and the base indices / counts `hw_atl2_utils_get_filter_caps`
//! reads from the firmware) is `AqHw::priv_data`.
//!
//! Owner in wave 1: lane filt.

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::RegIo;
use crate::hw::{
    AqHw, AqHwPriv, AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterVlan, NicError, AQ_HW_MC_MAX,
    AQ_VLAN_FILTERS, IFF_PROMISC,
};
use crate::hw_atl::b0::{filter as b0filter, mac_filter_words};
use crate::hw_atl::llh;
use crate::hw_atl::utils_defs::{
    HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3, HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4,
    HW_ATL_RX_ENABLE_CMP_PROT_L4, HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3,
    HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4, HW_ATL_RX_ENABLE_FLTR_L3L4, HW_ATL_RX_HOST, HW_ATL_RX_ICMP,
    HW_ATL_RX_SCTP, HW_ATL_RX_TCP, HW_ATL_RX_UDP, HW_ATL_VLAN_MAX_FILTERS,
};
use crate::hw_atl2::internal::*;
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::llh_internal::{
    RPF_L3_L4_ACTF_SHIFT, RPF_L3_L4_RXQF_MSK, RPF_L3_L4_RXQF_SHIFT,
};

/// `IPPROTO_*` (`uapi/linux/in.h`) for the legacy L4 protocol field.
const IPPROTO_ICMP: u32 = 1;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const IPPROTO_SCTP: u32 = 132;

/// `readx_poll_timeout_atomic(..., 1, 10000U)` in
/// `hw_atl2_act_rslvr_table_set`: 10 ms.
const ACT_RSLVR_SEM_TIMEOUT_US: u64 = 10_000;

/// Run `f` over the registers and `aq_hw->priv` (`struct hw_atl2_priv`).
/// The box is moved out for the call so both can be borrowed; Linux
/// dereferences a NULL `priv` where this refuses with `-EINVAL`.
fn with_priv<T>(hw: &mut AqHw, f: impl FnOnce(&AqHw, &mut hw_atl2_priv) -> T) -> AqResult<T> {
    let mut pd = core::mem::take(&mut hw.priv_data);
    let r = match &mut pd {
        AqHwPriv::Atl2(p) => Ok(f(hw, p)),
        AqHwPriv::None => Err(NicError::Invalid),
    };
    hw.priv_data = pd;
    r
}

/// `aq_hw->priv` read-only.
fn priv_ref(hw: &AqHw) -> AqResult<&hw_atl2_priv> {
    match &hw.priv_data {
        AqHwPriv::Atl2(p) => Ok(p),
        AqHwPriv::None => Err(NicError::Invalid),
    }
}

// ── Tag policy ──────────────────────────────────────────────────────

/// `hw_atl2_filter_tag_get`: a used tag in `1..=top` with the same
/// action (usage + 1), else the first free one; `-ENOSPC` when none.
pub(crate) fn hw_atl2_filter_tag_get(
    tags: &mut [hw_atl2_tag_policy],
    top: i32,
    action: u16,
) -> AqResult<u32> {
    let top = top.min(tags.len() as i32 - 1);
    for i in 1..=top {
        let t = &mut tags[i as usize];
        if t.usage > 0 && t.action == action {
            t.usage += 1;
            return Ok(i as u32);
        }
    }
    for i in 1..=top {
        let t = &mut tags[i as usize];
        if t.usage == 0 {
            t.usage = 1;
            t.action = action;
            return Ok(i as u32);
        }
    }
    Err(NicError::NoSpace)
}

/// `hw_atl2_filter_tag_put`.
pub(crate) fn hw_atl2_filter_tag_put(tags: &mut [hw_atl2_tag_policy], tag: u32) {
    if let Some(t) = tags.get_mut(tag as usize) {
        if t.usage > 0 {
            t.usage -= 1;
        }
    }
}

// ── Action Resolver Table ───────────────────────────────────────────

/// `hw_atl2_sem_act_rslvr_get`: the firmware's ART semaphore
/// (`HW_ATL2_FW_SM_ACT_RSLVR`); reading 1 takes it.
pub(crate) fn hw_atl2_sem_act_rslvr_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    llh::reg_glb_cpu_sem_get(r, HW_ATL2_FW_SM_ACT_RSLVR)
}

/// `hw_atl2_act_rslvr_table_set`: take the ART semaphore (10 ms poll,
/// `-ETIMEDOUT` without writing), write the record, release.
pub(crate) fn hw_atl2_act_rslvr_table_set<R: RegIo + ?Sized>(
    r: &R,
    location: u8,
    tag: u32,
    mask: u32,
    action: u32,
) -> AqResult {
    let taken = narf_scheduler::responsive_spin_until(
        || hw_atl2_sem_act_rslvr_get(r) == 1,
        narf_time::Deadline::after_us(ACT_RSLVR_SEM_TIMEOUT_US),
    );
    if !taken {
        return Err(NicError::FwTimeout);
    }

    llh2::rpf_act_rslvr_record_set(r, location, tag, mask, action);

    llh::reg_glb_cpu_sem_set(r, 1, HW_ATL2_FW_SM_ACT_RSLVR);

    Ok(())
}

/// `art_base_index + offset` as the `u8` ART location Linux passes.
const fn art_index(p: &hw_atl2_priv, offset: u32) -> u8 {
    p.art_base_index.wrapping_add(offset) as u8
}

/// `hw_atl2_hw_init_new_rx_filters` (called from
/// `hw_atl2_hw_init_rx_path`): enable the ART sections the firmware
/// gave the driver (all 16 when its base is out of range), select the
/// L3 v6/v4 filter split, tag the base unicast and broadcast filters,
/// program the L2-promiscuous-off and VLAN-promiscuous-off records
/// (DROP), and map each VLAN PCP to its TC (`prio_tc_map`).
///
/// Linux's comment: the Action Resolver Table is used by RPF to decide
/// which action to take with a packet based upon input tag and tag
/// mask — the input tag is the 3-bit VLAN PCP plus the 29-bit
/// concatenation of every filter block's tag; the lowest matching
/// record wins.
pub(crate) fn hw_atl2_hw_init_new_rx_filters(hw: &AqHw) {
    let Ok(p) = priv_ref(hw) else {
        return;
    };
    let prio_tc_map = hw.cfg.prio_tc_map;

    let art_last_sec = core::cmp::min(p.art_base_index / 8 + p.art_count / 8, 16);
    let art_first_sec = core::cmp::min(p.art_base_index / 8, 16);
    let mut art_mask = ((1u32 << art_last_sec) - 1) - ((1u32 << art_first_sec) - 1);
    if art_mask == 0 {
        // ART base index is out of range, enabling all sections.
        art_mask = 0xFFFF;
    }
    let art_sections = llh2::rpf_act_rslvr_section_en_get(hw) | art_mask;
    llh2::rpf_act_rslvr_section_en_set(hw, art_sections);
    llh2::rpf_l3_v6_v4_select_set(hw, 1);
    llh2::rpfl2_uc_flr_tag_set(hw, HW_ATL2_RPF_TAG_BASE_UC, p.l2_filters_base_index);
    llh2::rpfl2_bc_flr_tag_set(hw, HW_ATL2_RPF_TAG_BASE_UC);

    // FW reserves the beginning of ART, thus all driver entries must
    // start from the offset specified in FW caps.
    let index = art_index(p, HW_ATL2_RPF_L2_PROMISC_OFF_INDEX);
    let _ = hw_atl2_act_rslvr_table_set(
        hw,
        index,
        0,
        HW_ATL2_RPF_TAG_UC_MASK | HW_ATL2_RPF_TAG_ALLMC_MASK,
        HW_ATL2_ACTION_DROP,
    );

    let index = art_index(p, HW_ATL2_RPF_VLAN_PROMISC_OFF_INDEX);
    let _ = hw_atl2_act_rslvr_table_set(
        hw,
        index,
        0,
        HW_ATL2_RPF_TAG_VLAN_MASK | HW_ATL2_RPF_TAG_UNTAG_MASK,
        HW_ATL2_ACTION_DROP,
    );

    // Configure ART to map given VLan Prio (PCP) to the TC index for
    // RSS redirection table.
    for (i, &tc) in prio_tc_map.iter().enumerate() {
        let action = HW_ATL2_ACTION_ASSIGN_TC(u32::from(tc)) as u16;

        let index = art_index(p, HW_ATL2_RPF_PCP_TO_TC_INDEX + i as u32);
        let _ = hw_atl2_act_rslvr_table_set(
            hw,
            index,
            (i as u32) << HW_ATL2_RPF_TAG_PCP_OFFSET,
            HW_ATL2_RPF_TAG_PCP_MASK,
            u32::from(action),
        );
    }
}

/// `hw_atl2_hw_new_rx_filter_vlan_promisc`: the VLAN-promiscuous-off
/// record drops non-matching VLAN / untagged traffic unless VLAN or L2
/// promiscuous mode is on.
pub(crate) fn hw_atl2_hw_new_rx_filter_vlan_promisc(hw: &AqHw, promisc: bool) {
    let off_action = (if !promisc && llh::rpfl2promiscuous_mode_en_get(hw) == 0 {
        HW_ATL2_ACTION_DROP
    } else {
        HW_ATL2_ACTION_DISABLE
    }) as u16;
    let Ok(p) = priv_ref(hw) else {
        return;
    };

    let index = art_index(p, HW_ATL2_RPF_VLAN_PROMISC_OFF_INDEX);
    let _ = hw_atl2_act_rslvr_table_set(
        hw,
        index,
        0,
        HW_ATL2_RPF_TAG_VLAN_MASK | HW_ATL2_RPF_TAG_UNTAG_MASK,
        u32::from(off_action),
    );
}

/// `hw_atl2_hw_new_rx_filter_promisc`: the L2-promiscuous-off record
/// (DISABLE in promiscuous mode, else DROP), then the VLAN record with
/// `promisc | vlan_prom_mode_en`.
pub(crate) fn hw_atl2_hw_new_rx_filter_promisc(hw: &AqHw, promisc: bool) {
    let off_action = (if promisc {
        HW_ATL2_ACTION_DISABLE
    } else {
        HW_ATL2_ACTION_DROP
    }) as u16;
    let Ok(p) = priv_ref(hw) else {
        return;
    };

    let index = art_index(p, HW_ATL2_RPF_L2_PROMISC_OFF_INDEX);
    let _ = hw_atl2_act_rslvr_table_set(
        hw,
        index,
        0,
        HW_ATL2_RPF_TAG_UC_MASK | HW_ATL2_RPF_TAG_ALLMC_MASK,
        u32::from(off_action),
    );

    // Turn VLAN promisc mode too.
    let vlan_promisc_enable = llh::rpf_vlan_prom_mode_en_get(hw) != 0;
    hw_atl2_hw_new_rx_filter_vlan_promisc(hw, promisc | vlan_promisc_enable);
}

// ── rx mode ─────────────────────────────────────────────────────────

/// `hw_atl2_hw_packet_filter_set`: the promiscuous ART records, then
/// `hw_atl_b0_hw_packet_filter_set` (which, as in Linux, walks the B0
/// unicast range `HW_ATL_B0_MAC_MIN..MAX`, not the firmware's L2 base).
pub fn hw_atl2_hw_packet_filter_set(hw: &mut AqHw, packet_filter: u32) -> AqResult {
    hw_atl2_hw_new_rx_filter_promisc(
        hw,
        b0filter::is_filter_enabled(packet_filter, IFF_PROMISC) != 0,
    );

    b0filter::hw_atl_b0_hw_packet_filter_set(hw, packet_filter)
}

/// `hw_atl2_hw_multicast_list_set`: `-EBADRQC` above
/// `HW_ATL2_MAC_MAX - HW_ATL2_MAC_MIN` addresses; otherwise each address
/// goes to unicast filter `l2_filters_base_index + 1 + i` (disable,
/// address words, tag 1, enable = `is_mc_list_enabled`).
pub fn hw_atl2_hw_multicast_list_set(
    hw: &mut AqHw,
    ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
    count: u32,
) -> AqResult {
    let base_location = priv_ref(hw)?.l2_filters_base_index + 1;

    if count > HW_ATL2_MAC_MAX - HW_ATL2_MAC_MIN {
        return Err(NicError::BadRqc);
    }
    hw.cfg.mc_list_count = 0;
    while u32::from(hw.cfg.mc_list_count) < count {
        let i = u32::from(hw.cfg.mc_list_count);
        let (l, h) = mac_filter_words(ar_mac[i as usize]);

        llh::rpfl2_uc_flr_en_set(hw, 0, base_location + i);

        llh::rpfl2unicast_dest_addresslsw_set(hw, l, base_location + i);

        llh::rpfl2unicast_dest_addressmsw_set(hw, h, base_location + i);

        llh2::rpfl2_uc_flr_tag_set(hw, 1, base_location + i);

        let en = u32::from(hw.cfg.is_mc_list_enabled);
        llh::rpfl2_uc_flr_en_set(hw, en, base_location + i);

        hw.cfg.mc_list_count += 1;
    }

    hw.err_from_flags()
}

// ── L3 / L4 filter engine ───────────────────────────────────────────

/// `hw_atl2_rxf_l3_is_equal`: same command, and the fields the command
/// compares.
fn hw_atl2_rxf_l3_is_equal(f1: &hw_atl2_l3_filter, f2: &hw_atl2_l3_filter) -> bool {
    if f1.cmd != f2.cmd {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L3_CMD_SA_EN != 0 && f1.srcip[0] != f2.srcip[0] {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L3_CMD_DA_EN != 0 && f1.dstip[0] != f2.dstip[0] {
        return false;
    }
    if f1.cmd & (HW_ATL2_RPF_L3_CMD_PROTO_EN | HW_ATL2_RPF_L3_V6_CMD_PROTO_EN) != 0
        && f1.proto != f2.proto
    {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L3_V6_CMD_SA_EN != 0 && f1.srcip != f2.srcip {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L3_V6_CMD_DA_EN != 0 && f1.dstip != f2.dstip {
        return false;
    }
    true
}

/// The `[first, last)` range `hw_atl2_new_fl3l4_find_l3` /
/// `_find_l4` scan, cut at the `HW_ATL2_RPF_L3L4_FILTERS` array Linux
/// indexes (firmware caps inside the documented ranges never reach it).
fn scan_range(base: u32, count: u32) -> core::ops::Range<usize> {
    let first = base as usize;
    let last = (base + count) as usize;
    let cap = HW_ATL2_RPF_L3L4_FILTERS as usize;
    first.min(cap)..last.min(cap)
}

/// `hw_atl2_new_fl3l4_find_l3`: an equal filter in the family's range,
/// else the first one with neither enable set; `-ENOSPC`.
fn hw_atl2_new_fl3l4_find_l3(p: &hw_atl2_priv, l3: &hw_atl2_l3_filter) -> AqResult<usize> {
    let (filters, range) = if l3.cmd & HW_ATL2_RPF_L3_V6_CMD_EN != 0 {
        (
            &p.l3_v6_filters,
            scan_range(p.l3_v6_filter_base_index, p.l3_v6_filter_count),
        )
    } else {
        (
            &p.l3_v4_filters,
            scan_range(p.l3_v4_filter_base_index, p.l3_v4_filter_count),
        )
    };
    for i in range.clone() {
        if hw_atl2_rxf_l3_is_equal(&filters[i], l3) {
            return Ok(i);
        }
    }
    for i in range {
        let l3_enable_mask = HW_ATL2_RPF_L3_CMD_EN | HW_ATL2_RPF_L3_V6_CMD_EN;
        if filters[i].cmd & l3_enable_mask == 0 {
            return Ok(i);
        }
    }
    Err(NicError::NoSpace)
}

/// `hw_atl2_rxf_l3_get`: take a reference; the first one programs the
/// filter (command, tag `idx + 1`, addresses) in its family.
fn hw_atl2_rxf_l3_get(hw: &AqHw, l3: &mut hw_atl2_l3_filter, idx: usize, src: &hw_atl2_l3_filter) {
    l3.usage = l3.usage.wrapping_add(1);
    if l3.usage == 1 {
        l3.cmd = src.cmd;
        l3.srcip = src.srcip;
        l3.dstip = src.dstip;
        l3.proto = src.proto;

        let idx32 = idx as u32;
        if l3.cmd & HW_ATL2_RPF_L3_CMD_EN != 0 {
            llh2::rpf_l3_v4_cmd_set(hw, l3.cmd, idx32);
            llh2::rpf_l3_v4_tag_set(hw, idx32 + 1, idx32);
            llh2::rpf_l3_v4_dest_addr_set(hw, idx32, l3.dstip[0]);
            llh2::rpf_l3_v4_src_addr_set(hw, idx32, l3.srcip[0]);
        } else {
            llh2::rpf_l3_v6_cmd_set(hw, l3.cmd, idx32);
            llh2::rpf_l3_v6_tag_set(hw, idx32 + 1, idx32);
            llh2::rpf_l3_v6_dest_addr_set(hw, idx as u8, &l3.dstip);
            llh2::rpf_l3_v6_src_addr_set(hw, idx as u8, &l3.srcip);
        }
    }
}

/// `hw_atl2_rxf_l3_put`: drop a reference; the last one clears the
/// filter's command in its family.
fn hw_atl2_rxf_l3_put(hw: &AqHw, l3: &mut hw_atl2_l3_filter, idx: usize) {
    if l3.usage != 0 {
        l3.usage -= 1;
    }
    if l3.usage == 0 {
        if l3.cmd & HW_ATL2_RPF_L3_V6_CMD_EN != 0 {
            llh2::rpf_l3_v6_cmd_set(hw, 0, idx as u32);
        } else {
            llh2::rpf_l3_v4_cmd_set(hw, 0, idx as u32);
        }
        l3.cmd = 0;
    }
}

/// `hw_atl2_rxf_l4_is_equal`.
fn hw_atl2_rxf_l4_is_equal(f1: &hw_atl2_l4_filter, f2: &hw_atl2_l4_filter) -> bool {
    if f1.cmd != f2.cmd {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L4_CMD_SP_EN != 0 && f1.sport != f2.sport {
        return false;
    }
    if f1.cmd & HW_ATL2_RPF_L4_CMD_DP_EN != 0 && f1.dport != f2.dport {
        return false;
    }
    true
}

/// `hw_atl2_new_fl3l4_find_l4`.
fn hw_atl2_new_fl3l4_find_l4(p: &hw_atl2_priv, l4: &hw_atl2_l4_filter) -> AqResult<usize> {
    let range = scan_range(p.l4_filter_base_index, p.l4_filter_count);
    for i in range.clone() {
        if hw_atl2_rxf_l4_is_equal(&p.l4_filters[i], l4) {
            return Ok(i);
        }
    }
    for i in range {
        if p.l4_filters[i].cmd & HW_ATL2_RPF_L4_CMD_EN == 0 {
            return Ok(i);
        }
    }
    Err(NicError::NoSpace)
}

/// `hw_atl2_rxf_l4_put`.
fn hw_atl2_rxf_l4_put(hw: &AqHw, l4: &mut hw_atl2_l4_filter, idx: usize) {
    if l4.usage != 0 {
        l4.usage -= 1;
    }
    if l4.usage == 0 {
        l4.cmd = 0;
        llh2::rpf_l4_cmd_set(hw, l4.cmd, idx as u32);
    }
}

/// `hw_atl2_rxf_l4_get`: take a reference; the first one programs the
/// command, tag `idx + 1` and both ports.
fn hw_atl2_rxf_l4_get(hw: &AqHw, l4: &mut hw_atl2_l4_filter, idx: usize, src: &hw_atl2_l4_filter) {
    l4.usage = l4.usage.wrapping_add(1);
    if l4.usage == 1 {
        l4.cmd = src.cmd;
        l4.sport = src.sport;
        l4.dport = src.dport;

        let idx32 = idx as u32;
        llh2::rpf_l4_cmd_set(hw, l4.cmd, idx32);
        llh2::rpf_l4_tag_set(hw, idx32 + 1, idx32);
        llh::rpf_l4_spd_set(hw, u32::from(l4.sport), idx32);
        llh::rpf_l4_dpd_set(hw, u32::from(l4.dport), idx32);
    }
}

/// The L3 family array (`l3_v6_filters` / `l3_v4_filters`).
fn l3_family(p: &mut hw_atl2_priv, ipv6: bool) -> &mut [hw_atl2_l3_filter; 8] {
    if ipv6 {
        &mut p.l3_v6_filters
    } else {
        &mut p.l3_v4_filters
    }
}

/// `hw_atl2_new_fl3l4_configure`: convert the legacy (B0-format) L3/L4
/// command into an L3 and an L4 filter, find (or share) a slot for
/// each, take references on the new slots and drop the old ones the
/// location held when they differ.
fn hw_atl2_new_fl3l4_configure(hw: &AqHw, p: &mut hw_atl2_priv, data: &AqRxFilterL3l4) -> AqResult {
    let loc = usize::from(data.location);
    let old_l3_index = p.l3l4_filters[loc].l3_index;
    let old_l4_index = p.l3l4_filters[loc].l4_index;
    let old_ipv6 = p.l3l4_filters[loc].ipv6;
    let mut l3_idx: i8 = -1;
    let mut l4_idx: i8 = -1;

    if data.cmd & HW_ATL_RX_ENABLE_FLTR_L3L4 == 0 {
        return Ok(());
    }

    let mut l3 = hw_atl2_l3_filter::ZERO;
    let mut l4 = hw_atl2_l4_filter::ZERO;
    let is_ipv6 = data.is_ipv6 != 0;

    // Convert legacy filter to new.
    if data.cmd & HW_ATL_RX_ENABLE_CMP_PROT_L4 != 0 {
        l3.cmd |= if is_ipv6 {
            HW_ATL2_RPF_L3_V6_CMD_PROTO_EN
        } else {
            HW_ATL2_RPF_L3_CMD_PROTO_EN
        };
        l3.cmd |= if is_ipv6 {
            HW_ATL2_RPF_L3_V6_CMD_EN
        } else {
            HW_ATL2_RPF_L3_CMD_EN
        };
        let shift = if is_ipv6 { 0x18 } else { 8 };
        match data.cmd & 0x7 {
            HW_ATL_RX_TCP => l3.cmd |= IPPROTO_TCP << shift,
            HW_ATL_RX_UDP => l3.cmd |= IPPROTO_UDP << shift,
            HW_ATL_RX_SCTP => l3.cmd |= IPPROTO_SCTP << shift,
            HW_ATL_RX_ICMP => l3.cmd |= IPPROTO_ICMP << shift,
            _ => {}
        }
    }

    if data.cmd & HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3 != 0 {
        if is_ipv6 {
            l3.cmd |= HW_ATL2_RPF_L3_V6_CMD_SA_EN | HW_ATL2_RPF_L3_V6_CMD_EN;
            l3.srcip = data.ip_src;
        } else {
            l3.cmd |= HW_ATL2_RPF_L3_CMD_SA_EN | HW_ATL2_RPF_L3_CMD_EN;
            l3.srcip[0] = data.ip_src[0];
        }
    }
    if data.cmd & HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3 != 0 {
        if is_ipv6 {
            l3.cmd |= HW_ATL2_RPF_L3_V6_CMD_DA_EN | HW_ATL2_RPF_L3_V6_CMD_EN;
            l3.dstip = data.ip_dst;
        } else {
            l3.cmd |= HW_ATL2_RPF_L3_CMD_DA_EN | HW_ATL2_RPF_L3_CMD_EN;
            l3.dstip[0] = data.ip_dst[0];
        }
    }

    if data.cmd & HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4 != 0 {
        l4.cmd |= HW_ATL2_RPF_L4_CMD_DP_EN | HW_ATL2_RPF_L4_CMD_EN;
        l4.dport = data.p_dst;
    }
    if data.cmd & HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4 != 0 {
        l4.cmd |= HW_ATL2_RPF_L4_CMD_SP_EN | HW_ATL2_RPF_L4_CMD_EN;
        l4.sport = data.p_src;
    }

    // Find L3 and L4 filters.
    let l3_v6 = l3.cmd & HW_ATL2_RPF_L3_V6_CMD_EN != 0;
    if l3.cmd & (HW_ATL2_RPF_L3_CMD_EN | HW_ATL2_RPF_L3_V6_CMD_EN) != 0 {
        let idx = hw_atl2_new_fl3l4_find_l3(p, &l3)?;
        l3_idx = idx as i8;

        if p.l3l4_filters[loc].l3_index != l3_idx || (old_ipv6 != 0) != l3_v6 {
            hw_atl2_rxf_l3_get(hw, &mut l3_family(p, l3_v6)[idx], idx, &l3);
        }
    }

    if old_l3_index != -1 {
        let old = old_l3_index as u8 as usize;
        let filters = l3_family(p, old_ipv6 != 0);
        if !hw_atl2_rxf_l3_is_equal(&l3, &filters[old]) {
            hw_atl2_rxf_l3_put(hw, &mut filters[old], old);
        }
    }
    p.l3l4_filters[loc].ipv6 = u8::from(l3_v6);
    p.l3l4_filters[loc].l3_index = l3_idx;

    if l4.cmd & HW_ATL2_RPF_L4_CMD_EN != 0 {
        let idx = hw_atl2_new_fl3l4_find_l4(p, &l4)?;
        l4_idx = idx as i8;

        if p.l3l4_filters[loc].l4_index != l4_idx {
            hw_atl2_rxf_l4_get(hw, &mut p.l4_filters[idx], idx, &l4);
        }
    }

    if old_l4_index != -1 {
        let old = old_l4_index as u8 as usize;
        if !hw_atl2_rxf_l4_is_equal(&p.l4_filters[old], &l4) {
            hw_atl2_rxf_l4_put(hw, &mut p.l4_filters[old], old);
        }
    }
    p.l3l4_filters[loc].l4_index = l4_idx;

    Ok(())
}

/// `hw_atl2_hw_fl3l4_set` body over the split borrows.
fn fl3l4_set(hw: &AqHw, p: &mut hw_atl2_priv, data: &AqRxFilterL3l4) -> AqResult {
    let location = u32::from(data.location);
    let loc = usize::from(data.location);

    hw_atl2_new_fl3l4_configure(hw, p, data)?;

    let l3_index = p.l3l4_filters[loc].l3_index;
    let l4_index = p.l3l4_filters[loc].l4_index;
    let ipv6 = p.l3l4_filters[loc].ipv6 != 0;

    if data.cmd & HW_ATL_RX_ENABLE_FLTR_L3L4 == 0 {
        if l3_index > -1 {
            let i = l3_index as usize;
            hw_atl2_rxf_l3_put(hw, &mut l3_family(p, ipv6)[i], i);
        }
        if l4_index > -1 {
            let i = l4_index as usize;
            hw_atl2_rxf_l4_put(hw, &mut p.l4_filters[i], i);
        }
        p.l3l4_filters[loc].l3_index = -1;
        p.l3l4_filters[loc].l4_index = -1;
        let index = art_index(p, HW_ATL2_RPF_L3L4_USER_INDEX + location);
        let _ = hw_atl2_act_rslvr_table_set(hw, index, 0, 0, HW_ATL2_ACTION_DISABLE);

        return Ok(());
    }

    let mut req_tag = 0u32;
    let mut mask = 0u32;

    if l4_index != -1 {
        let l4 = &p.l4_filters[l4_index as u8 as usize];
        if l4.cmd & HW_ATL2_RPF_L4_CMD_EN != 0 {
            req_tag |= ((l4_index as i32 + 1) as u32) << HW_ATL2_RPF_TAG_L4_OFFSET;
            mask |= HW_ATL2_RPF_TAG_L4_MASK;
        }
    }

    if l3_index != -1 {
        let l3 = &l3_family(p, ipv6)[l3_index as u8 as usize];
        let tag = (l3_index as i32 + 1) as u32;
        if l3.cmd & HW_ATL2_RPF_L3_V6_CMD_EN != 0 {
            req_tag |= tag << HW_ATL2_RPF_TAG_L3_V6_OFFSET;
            mask |= HW_ATL2_RPF_TAG_L3_V6_MASK;
        } else {
            req_tag |= tag << HW_ATL2_RPF_TAG_L3_V4_OFFSET;
            mask |= HW_ATL2_RPF_TAG_L3_V4_MASK;
        }
    }

    let action = (if data.cmd & (HW_ATL_RX_HOST << RPF_L3_L4_ACTF_SHIFT) != 0 {
        HW_ATL2_ACTION_ASSIGN_QUEUE((data.cmd & RPF_L3_L4_RXQF_MSK) >> RPF_L3_L4_RXQF_SHIFT)
    } else {
        HW_ATL2_ACTION_DROP
    }) as u16;

    let index = art_index(p, HW_ATL2_RPF_L3L4_USER_INDEX + location);
    let _ = hw_atl2_act_rslvr_table_set(hw, index, req_tag, mask, u32::from(action));
    Ok(())
}

/// `hw_atl2_hw_fl3l4_set`: configure the L3 / L4 filters behind
/// `data.location`, then its user ART record — the L3 / L4 tags it must
/// match and either ASSIGN_QUEUE (HOST action) or DROP. A command
/// without `HW_ATL_RX_ENABLE_FLTR_L3L4` releases the location's filters
/// and disables the record.
pub fn hw_atl2_hw_fl3l4_set(hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
    with_priv(hw, |hw, p| fl3l4_set(hw, p, data))?
}

// ── L2 ethertype filters ────────────────────────────────────────────

/// `hw_atl2_hw_fl2_set` body over the split borrows.
fn fl2_set(hw: &AqHw, p: &mut hw_atl2_priv, data: &AqRxFilterL2) -> AqResult {
    let mut mask = HW_ATL2_RPF_TAG_ET_MASK;
    let mut req_tag = 0u32;

    let location = p.etype_filter_base_index + u32::from(data.location);

    llh::rpf_etht_flr_set(hw, u32::from(data.ethertype), location);
    llh::rpf_etht_user_priority_en_set(hw, u32::from(data.user_priority_en != 0), location);
    if data.user_priority_en != 0 {
        llh::rpf_etht_user_priority_set(hw, u32::from(data.user_priority), location);
        req_tag |= u32::from(data.user_priority) << HW_ATL2_RPF_TAG_PCP_OFFSET;
        mask |= HW_ATL2_RPF_TAG_PCP_MASK;
    }

    let action = if data.queue < 0 {
        llh::rpf_etht_flr_act_set(hw, 0, location);
        llh::rpf_etht_rx_queue_en_set(hw, 0, location);
        HW_ATL2_ACTION_DROP as u16
    } else {
        llh::rpf_etht_flr_act_set(hw, 1, location);
        llh::rpf_etht_rx_queue_en_set(hw, 1, location);
        llh::rpf_etht_rx_queue_set(hw, data.queue as u32, location);
        HW_ATL2_ACTION_ASSIGN_QUEUE(data.queue as u32) as u16
    };

    let tag = hw_atl2_filter_tag_get(&mut p.etype_policy, p.etype_filter_tag_top as i32, action)?;

    req_tag |= tag << HW_ATL2_RPF_TAG_ET_OFFSET;
    llh2::rpf_etht_flr_tag_set(hw, tag, location);
    let index = art_index(p, HW_ATL2_RPF_ET_PCP_USER_INDEX + u32::from(data.location));
    let _ = hw_atl2_act_rslvr_table_set(hw, index, req_tag, mask, u32::from(action));

    llh::rpf_etht_flr_en_set(hw, 1, location);

    hw.err_from_flags()
}

/// `hw_atl2_hw_fl2_set`: the ethertype filter at
/// `etype_filter_base_index + location` (ethertype, user priority,
/// queue or discard), an ethertype tag shared by filters with the same
/// action (`-ENOSPC` when the policy is full), and its user ART record.
pub fn hw_atl2_hw_fl2_set(hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
    with_priv(hw, |hw, p| fl2_set(hw, p, data))?
}

/// `hw_atl2_hw_fl2_clear`: disable the ethertype filter, disable its
/// ART record, return its tag to the policy.
pub fn hw_atl2_hw_fl2_clear(hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
    with_priv(hw, |hw, p| {
        let location = p.etype_filter_base_index + u32::from(data.location);
        llh::rpf_etht_flr_en_set(hw, 0, location);
        llh::rpf_etht_flr_set(hw, 0, location);
        llh::rpf_etht_user_priority_en_set(hw, 0, location);

        let index = art_index(p, HW_ATL2_RPF_ET_PCP_USER_INDEX + u32::from(data.location));
        let _ = hw_atl2_act_rslvr_table_set(hw, index, 0, 0, HW_ATL2_ACTION_DISABLE);
        let tag = llh2::rpf_etht_flr_tag_get(hw, location);
        hw_atl2_filter_tag_put(&mut p.etype_policy, tag);

        hw.err_from_flags()
    })?
}

// ── VLAN filters ────────────────────────────────────────────────────

/// `hw_atl2_hw_vlan_set`: VLAN promiscuous on, then for each of the 16
/// VLAN filters: disable it, its queue and its user ART record; an
/// enabled entry gets its id, HOST and the enable, and either a queue
/// (tag `i + 2` + an ASSIGN_QUEUE record matching that tag) or the
/// shared tag 1. Linux's note: use under VLAN promiscuous mode so no
/// traffic is lost.
pub fn hw_atl2_hw_vlan_set(
    hw: &mut AqHw,
    aq_vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
) -> AqResult {
    let art_base = priv_ref(hw)?.art_base_index;

    llh::rpf_vlan_prom_mode_en_set(hw, 1);

    for i in 0..HW_ATL_VLAN_MAX_FILTERS {
        let v = &aq_vlans[i as usize];
        let queue = HW_ATL2_ACTION_ASSIGN_QUEUE(u32::from(v.queue));

        llh::rpf_vlan_flr_en_set(hw, 0, i);
        llh::rpf_vlan_rxq_en_flr_set(hw, 0, i);
        let index = art_base.wrapping_add(HW_ATL2_RPF_VLAN_USER_INDEX + i) as u8;
        let _ = hw_atl2_act_rslvr_table_set(&*hw, index, 0, 0, HW_ATL2_ACTION_DISABLE);
        if v.enable != 0 {
            llh::rpf_vlan_id_flr_set(hw, u32::from(v.vlan_id), i);
            llh::rpf_vlan_flr_act_set(hw, 1, i);
            llh::rpf_vlan_flr_en_set(hw, 1, i);

            if v.queue != 0xFF {
                llh::rpf_vlan_rxq_flr_set(hw, u32::from(v.queue), i);
                llh::rpf_vlan_rxq_en_flr_set(hw, 1, i);

                llh2::rpf_vlan_flr_tag_set(hw, i + 2, i);

                let _ = hw_atl2_act_rslvr_table_set(
                    &*hw,
                    index,
                    (i + 2) << HW_ATL2_RPF_TAG_VLAN_OFFSET,
                    HW_ATL2_RPF_TAG_VLAN_MASK,
                    queue,
                );
            } else {
                llh2::rpf_vlan_flr_tag_set(hw, 1, i);
            }
        }
    }

    hw.err_from_flags()
}

/// `hw_atl2_hw_vlan_ctrl`: VLAN promiscuous (register and ART record)
/// while the VLAN filter is disabled.
pub fn hw_atl2_hw_vlan_ctrl(hw: &mut AqHw, enable: bool) -> AqResult {
    // Set promisc in case of disabling the VLAN filter.
    llh::rpf_vlan_prom_mode_en_set(hw, u32::from(!enable));
    hw_atl2_hw_new_rx_filter_vlan_promisc(hw, !enable);

    hw.err_from_flags()
}
