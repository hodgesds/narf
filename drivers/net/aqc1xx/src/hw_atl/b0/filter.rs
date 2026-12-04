// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 RX filters — Linux `hw_atl/hw_atl_b0.c`:
//! `hw_atl_b0_hw_packet_filter_set`, `hw_atl_b0_hw_multicast_list_set`,
//! `hw_atl_b0_hw_fl3l4_{clear,set}`, `hw_atl_b0_hw_fl2_{set,clear}`,
//! `hw_atl_b0_hw_vlan_{set,ctrl}`.
//!
//! `hw_atl2` reuses [`hw_atl_b0_hw_packet_filter_set`] (from
//! `hw_atl2_hw_packet_filter_set`), exactly as Linux does. The init-time
//! filter setup these ops build on is `hw_atl_b0_hw_init_rx_path`
//! (`b0.rs` `init_rx_path`).
//!
//! Owner in wave 1: lane filt.

use crate::hw::{
    AqHw, AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterVlan, NicError, AQ_HW_LOOPBACK_DMA_NET,
    AQ_HW_MC_MAX, AQ_VLAN_FILTERS, IFF_ALLMULTI, IFF_BROADCAST, IFF_MULTICAST, IFF_PROMISC,
};
use crate::hw_atl::b0::{mac_filter_words, HW_ATL_B0_MAC_MAX, HW_ATL_B0_MAC_MIN};
use crate::hw_atl::llh;
use crate::hw_atl::utils_defs::{
    HW_ATL_RX_CNT_REG_ADDR_IPV6, HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3,
    HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4, HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3,
    HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4,
};

/// `IS_FILTER_ENABLED(_F_)`: `(packet_filter & (_F_)) ? 1U : 0U`.
pub(crate) const fn is_filter_enabled(packet_filter: u32, f: u32) -> u32 {
    (packet_filter & f != 0) as u32
}

/// `hw_atl_b0_hw_packet_filter_set`: L2 promiscuous = `IFF_PROMISC` or
/// the DMA-network loopback priv flag; VLAN promiscuous = L2 promiscuous
/// or `is_vlan_force_promisc`; multicast filter 0 and accept-all-mc =
/// `IFF_ALLMULTI && IFF_MULTICAST`; broadcast = `IFF_BROADCAST`; the
/// unicast filters `HW_ATL_B0_MAC_MIN..MAX` are enabled up to
/// `mc_list_count` while the multicast list is enabled.
pub fn hw_atl_b0_hw_packet_filter_set(hw: &mut AqHw, packet_filter: u32) -> AqResult {
    let l2_promisc = is_filter_enabled(packet_filter, IFF_PROMISC) != 0
        || hw.cfg.priv_flags & (1 << AQ_HW_LOOPBACK_DMA_NET) != 0;
    let vlan_promisc = l2_promisc || hw.cfg.is_vlan_force_promisc;

    llh::rpfl2promiscuous_mode_en_set(hw, u32::from(l2_promisc));

    llh::rpf_vlan_prom_mode_en_set(hw, u32::from(vlan_promisc));

    let allmulti = is_filter_enabled(packet_filter, IFF_ALLMULTI)
        & is_filter_enabled(packet_filter, IFF_MULTICAST);
    llh::rpfl2multicast_flr_en_set(hw, allmulti, 0);

    llh::rpfl2_accept_all_mc_packets_set(hw, allmulti);

    llh::rpfl2broadcast_en_set(hw, is_filter_enabled(packet_filter, IFF_BROADCAST));

    let (mc_enabled, mc_count) = (hw.cfg.is_mc_list_enabled, u32::from(hw.cfg.mc_list_count));
    for i in HW_ATL_B0_MAC_MIN..HW_ATL_B0_MAC_MAX {
        llh::rpfl2_uc_flr_en_set(hw, u32::from(mc_enabled && i <= mc_count), i);
    }

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_multicast_list_set`: `-EBADRQC` above
/// `HW_ATL_B0_MAC_MAX - HW_ATL_B0_MAC_MIN` addresses; otherwise each
/// address goes to unicast filter `HW_ATL_B0_MAC_MIN + i` (disable,
/// address words, enable = `is_mc_list_enabled`), counting
/// `mc_list_count` up as it goes.
pub fn hw_atl_b0_hw_multicast_list_set(
    hw: &mut AqHw,
    ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
    count: u32,
) -> AqResult {
    if count > HW_ATL_B0_MAC_MAX - HW_ATL_B0_MAC_MIN {
        return Err(NicError::BadRqc);
    }
    hw.cfg.mc_list_count = 0;
    while u32::from(hw.cfg.mc_list_count) < count {
        let i = u32::from(hw.cfg.mc_list_count);
        let (l, h) = mac_filter_words(ar_mac[i as usize]);

        llh::rpfl2_uc_flr_en_set(hw, 0, HW_ATL_B0_MAC_MIN + i);

        llh::rpfl2unicast_dest_addresslsw_set(hw, l, HW_ATL_B0_MAC_MIN + i);

        llh::rpfl2unicast_dest_addressmsw_set(hw, h, HW_ATL_B0_MAC_MIN + i);

        let en = u32::from(hw.cfg.is_mc_list_enabled);
        llh::rpfl2_uc_flr_en_set(hw, en, HW_ATL_B0_MAC_MIN + i);

        hw.cfg.mc_list_count += 1;
    }

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_fl3l4_clear` (static in Linux; not an op): IPv4 clears
/// the command, both ports and both addresses at `location`; IPv6
/// clears command + ports at the four locations it spans, then the two
/// four-word addresses.
pub fn hw_atl_b0_hw_fl3l4_clear(hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
    let location = data.location;

    if data.is_ipv6 == 0 {
        llh::rpfl3l4_cmd_clear(hw, location);
        llh::rpf_l4_spd_set(hw, 0, u32::from(location));
        llh::rpf_l4_dpd_set(hw, 0, u32::from(location));
        llh::rpfl3l4_ipv4_src_addr_clear(hw, location);
        llh::rpfl3l4_ipv4_dest_addr_clear(hw, location);
    } else {
        for i in 0..HW_ATL_RX_CNT_REG_ADDR_IPV6 as u8 {
            llh::rpfl3l4_cmd_clear(hw, location.wrapping_add(i));
            llh::rpf_l4_spd_set(hw, 0, u32::from(location.wrapping_add(i)));
            llh::rpf_l4_dpd_set(hw, 0, u32::from(location.wrapping_add(i)));
        }
        llh::rpfl3l4_ipv6_src_addr_clear(hw, location);
        llh::rpfl3l4_ipv6_dest_addr_clear(hw, location);
    }

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_fl3l4_set`: clear the slot, then the addresses (when an
/// address compare is on), the ports (when a port compare is on), and
/// finally the command word.
pub fn hw_atl_b0_hw_fl3l4_set(hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
    let location = data.location;

    let _ = hw_atl_b0_hw_fl3l4_clear(hw, data);

    if data.cmd & (HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3 | HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3) != 0 {
        if data.is_ipv6 == 0 {
            llh::rpfl3l4_ipv4_dest_addr_set(hw, location, data.ip_dst[0]);
            llh::rpfl3l4_ipv4_src_addr_set(hw, location, data.ip_src[0]);
        } else {
            llh::rpfl3l4_ipv6_dest_addr_set(hw, location, &data.ip_dst);
            llh::rpfl3l4_ipv6_src_addr_set(hw, location, &data.ip_src);
        }
    }

    if data.cmd & (HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4 | HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4) != 0 {
        llh::rpf_l4_dpd_set(hw, u32::from(data.p_dst), u32::from(location));
        llh::rpf_l4_spd_set(hw, u32::from(data.p_src), u32::from(location));
    }

    llh::rpfl3l4_cmd_set(hw, location, data.cmd);

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_fl2_set`: ethertype filter `location` — enable,
/// ethertype, user-priority enable (+ priority), then either the
/// discard action (`queue < 0`) or HOST with the RX queue.
pub fn hw_atl_b0_hw_fl2_set(hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
    let location = u32::from(data.location);
    llh::rpf_etht_flr_en_set(hw, 1, location);
    llh::rpf_etht_flr_set(hw, u32::from(data.ethertype), location);
    llh::rpf_etht_user_priority_en_set(hw, u32::from(data.user_priority_en != 0), location);
    if data.user_priority_en != 0 {
        llh::rpf_etht_user_priority_set(hw, u32::from(data.user_priority), location);
    }

    if data.queue < 0 {
        llh::rpf_etht_flr_act_set(hw, 0, location);
        llh::rpf_etht_rx_queue_en_set(hw, 0, location);
    } else {
        llh::rpf_etht_flr_act_set(hw, 1, location);
        llh::rpf_etht_rx_queue_en_set(hw, 1, location);
        llh::rpf_etht_rx_queue_set(hw, data.queue as u32, location);
    }

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_fl2_clear`: disable the ethertype filter, zero its
/// ethertype and user-priority enable.
pub fn hw_atl_b0_hw_fl2_clear(hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
    let location = u32::from(data.location);
    llh::rpf_etht_flr_en_set(hw, 0, location);
    llh::rpf_etht_flr_set(hw, 0, location);
    llh::rpf_etht_user_priority_en_set(hw, 0, location);

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_vlan_set`: for each of the 16 VLAN filters, disable
/// it and its queue; an enabled entry gets its id, the HOST action and
/// the enable, plus the RX queue when one is assigned (`!= 0xFF`).
/// Linux's note: use under VLAN promiscuous mode so no traffic is lost.
pub fn hw_atl_b0_hw_vlan_set(
    hw: &mut AqHw,
    aq_vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
) -> AqResult {
    for (i, v) in aq_vlans.iter().enumerate() {
        let i = i as u32;
        llh::rpf_vlan_flr_en_set(hw, 0, i);
        llh::rpf_vlan_rxq_en_flr_set(hw, 0, i);
        if v.enable != 0 {
            llh::rpf_vlan_id_flr_set(hw, u32::from(v.vlan_id), i);
            llh::rpf_vlan_flr_act_set(hw, 1, i);
            llh::rpf_vlan_flr_en_set(hw, 1, i);
            if v.queue != 0xFF {
                llh::rpf_vlan_rxq_flr_set(hw, u32::from(v.queue), i);
                llh::rpf_vlan_rxq_en_flr_set(hw, 1, i);
            }
        }
    }

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_vlan_ctrl`: VLAN promiscuous while the VLAN filter is
/// disabled.
pub fn hw_atl_b0_hw_vlan_ctrl(hw: &mut AqHw, enable: bool) -> AqResult {
    llh::rpf_vlan_prom_mode_en_set(hw, u32::from(!enable));

    hw.err_from_flags()
}
