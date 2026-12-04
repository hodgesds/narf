// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 offloads — Linux `hw_atl_b0_hw_offload_set` (TX/RX checksum,
//! LSO, outer VLAN tag mode, LRO). `hw_atl2` uses it unchanged
//! (`hw_atl2_ops.hw_set_offload`, the tail of `hw_atl2_hw_init`).
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{netif_f, AqHw, AqResult};
use crate::hw_atl::b0_internal::{HW_ATL_B0_LRO_RXD_MAX, HW_ATL_B0_RINGS_MAX};
use crate::hw_atl::llh;

/// The per-ring LRO descriptor limit field: 3 (16 descriptors) when the
/// chip allows more than 8, 2 (8) above 4, 1 (4) above 2, else 0.
pub(crate) const fn hw_atl_b0_lro_max_desc_val() -> u32 {
    if 8 < HW_ATL_B0_LRO_RXD_MAX {
        0x3
    } else if 4 < HW_ATL_B0_LRO_RXD_MAX {
        0x2
    } else if 2 < HW_ATL_B0_LRO_RXD_MAX {
        0x1
    } else {
        0x0
    }
}

/// `hw_atl_b0_hw_offload_set(self, aq_nic_cfg)`: TX IPv4 header and
/// TCP/UDP checksum offload on; RX checksum offload per
/// `NETIF_F_RXCSUM`; LSO on every queue; outer VLAN tag mode; the LRO
/// block (16 descriptors per ring, 5 us time base x 50 = 250 us
/// coalescing, one session per queue, total descriptor limit 2, patch
/// optimisation, first-packet payload 10, packet limit 1), LRO and the
/// RSC interrupt per `is_lro`, RSC delay 1.
pub fn hw_atl_b0_hw_offload_set(hw: &mut AqHw) -> AqResult {
    let rxcsum = u32::from(hw.cfg.features & netif_f::RXCSUM != 0);
    let is_lro = hw.cfg.is_lro;

    // TX checksums offloads.
    llh::tpo_ipv4header_crc_offload_en_set(hw, 1);
    llh::tpo_tcp_udp_crc_offload_en_set(hw, 1);

    // RX checksums offloads.
    llh::rpo_ipv4header_crc_offload_en_set(hw, rxcsum);
    llh::rpo_tcp_udp_crc_offload_en_set(hw, rxcsum);

    // LSO offloads.
    llh::tdm_large_send_offload_en_set(hw, 0xFFFF_FFFF);

    // Outer VLAN tag offload.
    llh::rpo_outer_vlan_tag_mode_set(hw, 1);

    // LRO offloads.
    let val = hw_atl_b0_lro_max_desc_val();
    for i in 0..HW_ATL_B0_RINGS_MAX {
        llh::rpo_lro_max_num_of_descriptors_set(hw, val, i);
    }
    llh::rpo_lro_time_base_divider_set(hw, 0x61A);
    llh::rpo_lro_inactive_interval_set(hw, 0);
    // The 5 us time base (0x61A) x 50 (0x32): a 250 us maximum
    // coalescing interval, the default.
    llh::rpo_lro_max_coalescing_interval_set(hw, 50);
    llh::rpo_lro_qsessions_lim_set(hw, 1);
    llh::rpo_lro_total_desc_lim_set(hw, 2);
    llh::rpo_lro_patch_optimization_en_set(hw, 1);
    llh::rpo_lro_min_pay_of_first_pkt_set(hw, 10);
    llh::rpo_lro_pkt_lim_set(hw, 1);
    llh::rpo_lro_en_set(hw, if is_lro { 0xFFFF_FFFF } else { 0 });
    llh::itr_rsc_en_set(hw, if is_lro { 0xFFFF_FFFF } else { 0 });
    llh::itr_rsc_delay_set(hw, 1);

    hw.err_from_flags()
}
