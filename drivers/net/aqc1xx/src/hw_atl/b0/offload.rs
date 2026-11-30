//! B0 offloads — Linux `hw_atl_b0_hw_offload_set` (TX/RX checksum,
//! LSO, outer VLAN tag mode, LRO).
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};

/// `hw_atl_b0_hw_offload_set` (also `hw_set_offload` and the tail of
/// `hw_atl2_hw_init`).
// PORT(data): hw_atl_tpo_ipv4header_crc_offload_en_set(1),
// hw_atl_tpo_tcp_udp_crc_offload_en_set(1), the rpo checksum enables from
// NETIF_F_RXCSUM, hw_atl_tdm_large_send_offload_en_set(~0),
// hw_atl_rpo_outer_vlan_tag_mode_set(1), the LRO block (max descriptors,
// time base 0x61A, coalescing 50, ... , lro_en / itr_rsc_en from is_lro).
// Until ported the hardware keeps its reset defaults (no LRO).
pub fn hw_atl_b0_hw_offload_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}
