// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_internal.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_internal.h
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2.h
//   Original authors: Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic 2 (`hw_atl2`) chip constants: a complete, mechanical port of
//! Linux 7.4-rc5 `atlantic/hw_atl2/hw_atl2_internal.h` (constants, enums,
//! the `HW_ATL2_ACTION*` builders and the filter / private-state structs)
//! and of the constants in `atlantic/hw_atl2/hw_atl2.h`. Names are the
//! Linux names.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(
    dead_code,
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types
)]

use super::utils_defs::statistics_s;
use crate::defs::{le_get, le_put};

// ---- atlantic/hw_atl2/hw_atl2_internal.h: constants and enums --------------

pub(crate) const HW_ATL2_MTU_JUMBO: u32 = 16352;
pub(crate) const HW_ATL2_MTU: u32 = 1514;

pub(crate) const HW_ATL2_TX_RINGS: u32 = 4;
pub(crate) const HW_ATL2_RX_RINGS: u32 = 4;

pub(crate) const HW_ATL2_RINGS_MAX: u32 = 32;
pub(crate) const HW_ATL2_TXD_SIZE: u32 = 16;
pub(crate) const HW_ATL2_RXD_SIZE: u32 = 16;

pub(crate) const HW_ATL2_MAC_UC: u32 = 0;
pub(crate) const HW_ATL2_MAC_MIN: u32 = 1;
pub(crate) const HW_ATL2_MAC_MAX: u32 = 38;

// interrupts
pub(crate) const HW_ATL2_ERR_INT: u32 = 8;
pub(crate) const HW_ATL2_INT_MASK: u32 = 0xFFFFFFFF;

pub(crate) const HW_ATL2_TXBUF_MAX: u32 = 128;
pub(crate) const HW_ATL2_PTP_TXBUF_SIZE: u32 = 8;

// hw_atl2 on-chip RX packet buffer available for data TCs
pub(crate) const HW_ATL2_RXBUF_MAX: u32 = 172;
pub(crate) const HW_ATL2_PTP_RXBUF_SIZE: u32 = 16;
pub(crate) const HW_ATL2_RSS_REDIRECTION_MAX: u32 = 64;

pub(crate) const HW_ATL2_TC_MAX: u32 = 8;
pub(crate) const HW_ATL2_RSS_MAX: u32 = 8;

pub(crate) const HW_ATL2_INTR_MODER_MAX: u32 = 0x1FF;
pub(crate) const HW_ATL2_INTR_MODER_MIN: u32 = 0xFF;

pub(crate) const HW_ATL2_MIN_RXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_RXD_MULTIPLE,
);
pub(crate) const HW_ATL2_MIN_TXD: u32 = crate::defs::ALIGN(
    crate::defs::AQ_CFG_SKB_FRAGS_MAX + 1,
    crate::defs::AQ_HW_TXD_MULTIPLE,
);

pub(crate) const HW_ATL2_MAX_RXD: u32 = 8184;
pub(crate) const HW_ATL2_MAX_TXD: u32 = 8184;

pub(crate) const HW_ATL2_FW_SM_ACT_RSLVR: u32 = 0x3;

pub(crate) const HW_ATL2_RPF_TAG_UC_OFFSET: u32 = 0x0;
pub(crate) const HW_ATL2_RPF_TAG_ALLMC_OFFSET: u32 = 0x6;
pub(crate) const HW_ATL2_RPF_TAG_ET_OFFSET: u32 = 0x7;
pub(crate) const HW_ATL2_RPF_TAG_VLAN_OFFSET: u32 = 0xA;
pub(crate) const HW_ATL2_RPF_TAG_UNTAG_OFFSET: u32 = 0xE;
pub(crate) const HW_ATL2_RPF_TAG_L3_V4_OFFSET: u32 = 0xF;
pub(crate) const HW_ATL2_RPF_TAG_L3_V6_OFFSET: u32 = 0x12;
pub(crate) const HW_ATL2_RPF_TAG_L4_OFFSET: u32 = 0x15;
pub(crate) const HW_ATL2_RPF_TAG_L4_FLEX_OFFSET: u32 = 0x18;
pub(crate) const HW_ATL2_RPF_TAG_FLEX_OFFSET: u32 = 0x1B;
pub(crate) const HW_ATL2_RPF_TAG_PCP_OFFSET: u32 = 0x1D;

pub(crate) const HW_ATL2_RPF_TAG_UC_MASK: u32 = 0x0000003F << HW_ATL2_RPF_TAG_UC_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_ALLMC_MASK: u32 = 0x00000001 << HW_ATL2_RPF_TAG_ALLMC_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_UNTAG_MASK: u32 = 0x00000001 << HW_ATL2_RPF_TAG_UNTAG_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_VLAN_MASK: u32 = 0x0000000F << HW_ATL2_RPF_TAG_VLAN_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_ET_MASK: u32 = 0x00000007 << HW_ATL2_RPF_TAG_ET_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_L3_V4_MASK: u32 = 0x00000007 << HW_ATL2_RPF_TAG_L3_V4_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_L3_V6_MASK: u32 = 0x00000007 << HW_ATL2_RPF_TAG_L3_V6_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_L4_MASK: u32 = 0x00000007 << HW_ATL2_RPF_TAG_L4_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_PCP_MASK: u32 = 0x00000007 << HW_ATL2_RPF_TAG_PCP_OFFSET;

pub(crate) const HW_ATL2_RPF_TAG_BASE_UC: u32 = 1 << HW_ATL2_RPF_TAG_UC_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_BASE_ALLMC: u32 = 1 << HW_ATL2_RPF_TAG_ALLMC_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_BASE_UNTAG: u32 = 1 << HW_ATL2_RPF_TAG_UNTAG_OFFSET;
pub(crate) const HW_ATL2_RPF_TAG_BASE_VLAN: u32 = 1 << HW_ATL2_RPF_TAG_VLAN_OFFSET;

// enum HW_ATL2_RPF_ART_INDEX
pub(crate) const HW_ATL2_RPF_L2_PROMISC_OFF_INDEX: u32 = 0;
pub(crate) const HW_ATL2_RPF_VLAN_PROMISC_OFF_INDEX: u32 = 1;
pub(crate) const HW_ATL2_RPF_L3L4_USER_INDEX: u32 = 8;
pub(crate) const HW_ATL2_RPF_ET_PCP_USER_INDEX: u32 = HW_ATL2_RPF_L3L4_USER_INDEX + 16;
pub(crate) const HW_ATL2_RPF_VLAN_USER_INDEX: u32 = HW_ATL2_RPF_ET_PCP_USER_INDEX + 16;
pub(crate) const HW_ATL2_RPF_PCP_TO_TC_INDEX: u32 =
    HW_ATL2_RPF_VLAN_USER_INDEX + crate::hw_atl::utils_defs::HW_ATL_VLAN_MAX_FILTERS;

pub(crate) const HW_ATL2_RPF_L3_CMD_EN: u32 = 1;
pub(crate) const HW_ATL2_RPF_L3_CMD_SA_EN: u32 = 1 << 1;
pub(crate) const HW_ATL2_RPF_L3_CMD_DA_EN: u32 = 1 << 2;
pub(crate) const HW_ATL2_RPF_L3_CMD_PROTO_EN: u32 = 1 << 3;
pub(crate) const HW_ATL2_RPF_L3_V6_CMD_EN: u32 = 1 << 0x10;
pub(crate) const HW_ATL2_RPF_L3_V6_CMD_SA_EN: u32 = 1 << 0x11;
pub(crate) const HW_ATL2_RPF_L3_V6_CMD_DA_EN: u32 = 1 << 0x12;
pub(crate) const HW_ATL2_RPF_L3_V6_CMD_PROTO_EN: u32 = 1 << 0x13;
pub(crate) const HW_ATL2_RPF_L4_CMD_EN: u32 = 1;
pub(crate) const HW_ATL2_RPF_L4_CMD_DP_EN: u32 = 1 << 1;
pub(crate) const HW_ATL2_RPF_L4_CMD_SP_EN: u32 = 1 << 2;
pub(crate) const HW_ATL2_ART_TOTAL_ENTRIES: u32 = 128;

pub(crate) const fn HW_ATL2_ACTION(action: u32, rss: u32, index: u32, valid: u32) -> u32 {
    ((action & 0x3) << 8) | ((rss & 0x1) << 7) | ((index & 0x3F) << 2) | (valid & 0x1)
}

pub(crate) const HW_ATL2_ACTION_DROP: u32 = HW_ATL2_ACTION(0, 0, 0, 1);
pub(crate) const HW_ATL2_ACTION_DISABLE: u32 = HW_ATL2_ACTION(0, 0, 0, 0);
pub(crate) const fn HW_ATL2_ACTION_ASSIGN_QUEUE(queue: u32) -> u32 {
    HW_ATL2_ACTION(1, 0, queue, 1)
}
pub(crate) const fn HW_ATL2_ACTION_ASSIGN_TC(tc: u32) -> u32 {
    HW_ATL2_ACTION(1, 1, tc, 1)
}
pub(crate) const HW_ATL2_RPF_L3L4_FILTERS: u32 = 8;
pub(crate) const HW_ATL2_RPF_L3V4_FILTERS: u32 = 8;
pub(crate) const HW_ATL2_RPF_L3V6_FILTERS: u32 = 6;
pub(crate) const HW_ATL2_RPF_L4_FILTERS: u32 = 8;
pub(crate) const HW_ATL2_RPF_VLAN_FILTERS: u32 = 16;
pub(crate) const HW_ATL2_RPF_ETYPE_FILTERS: u32 = 16;
pub(crate) const HW_ATL2_RPF_ETYPE_TAGS: u32 = 7;

// enum HW_ATL2_RPF_RSS_HASH_TYPE
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_NONE: u32 = 0;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV4: u32 = 1;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV4_TCP: u32 = 1 << 1;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV4_UDP: u32 = 1 << 2;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6: u32 = 1 << 3;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_TCP: u32 = 1 << 4;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_UDP: u32 = 1 << 5;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX: u32 = 1 << 6;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX_TCP: u32 = 1 << 7;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX_UDP: u32 = 1 << 8;
pub(crate) const HW_ATL2_RPF_RSS_HASH_TYPE_ALL: u32 = HW_ATL2_RPF_RSS_HASH_TYPE_IPV4
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV4_TCP
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV4_UDP
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_TCP
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_UDP
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX_TCP
    | HW_ATL2_RPF_RSS_HASH_TYPE_IPV6_EX_UDP;

pub(crate) const HW_ATL_MCAST_FLT_ANY_TO_HOST: u32 = 0x00010FFF;

// ---- atlantic/hw_atl2/hw_atl2.h: constants ---------------------------------

pub(crate) const HW_ATL2_RX_TS_SIZE: u32 = 8;

pub(crate) const HW_ATL2_PTP_OFFSET_INGRESS_100: u32 = 768;
pub(crate) const HW_ATL2_PTP_OFFSET_EGRESS_100: u32 = 336;
pub(crate) const HW_ATL2_PTP_OFFSET_INGRESS_1000: u32 = 510;
pub(crate) const HW_ATL2_PTP_OFFSET_EGRESS_1000: u32 = 105;
pub(crate) const HW_ATL2_PTP_OFFSET_INGRESS_2500: u32 = 2447;
pub(crate) const HW_ATL2_PTP_OFFSET_EGRESS_2500: u32 = 634;
pub(crate) const HW_ATL2_PTP_OFFSET_INGRESS_5000: u32 = 1426;
pub(crate) const HW_ATL2_PTP_OFFSET_EGRESS_5000: u32 = 361;
pub(crate) const HW_ATL2_PTP_OFFSET_INGRESS_10000: u32 = 997;
pub(crate) const HW_ATL2_PTP_OFFSET_EGRESS_10000: u32 = 203;

// ---- structures ------------------------------------------------------------

/// `struct hw_atl2_l3_filter` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_l3_filter {
    /// `u8 proto`
    pub(crate) proto: u8,
    /// `u8 usage`
    pub(crate) usage: u8,
    /// `u32 cmd`
    pub(crate) cmd: u32,
    /// `u32 srcip[4]`
    pub(crate) srcip: [u32; 4],
    /// `u32 dstip[4]`
    pub(crate) dstip: [u32; 4],
}

const _: () = assert!(core::mem::size_of::<hw_atl2_l3_filter>() == 40);

impl Default for hw_atl2_l3_filter {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_l3_filter {
    pub(crate) const SIZE: usize = 40;
    pub(crate) const DWORDS: usize = 10;
    pub(crate) const ZERO: Self = Self {
        proto: 0,
        usage: 0,
        cmd: 0,
        srcip: [0; 4],
        dstip: [0; 4],
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            proto: le_get(w, at, 1) as u8,
            usage: le_get(w, at + 1, 1) as u8,
            cmd: le_get(w, at + 4, 4) as u32,
            srcip: core::array::from_fn(|i0| le_get(w, at + 8 + i0 * 4, 4) as u32),
            dstip: core::array::from_fn(|i0| le_get(w, at + 24 + i0 * 4, 4) as u32),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.proto));
        le_put(w, at + 1, 1, u64::from(self.usage));
        le_put(w, at + 4, 4, u64::from(self.cmd));
        {
            let a = self.srcip;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 8 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.dstip;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 24 + i0 * 4, 4, u64::from(*v0));
            }
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 10] {
        let mut w = [0u32; 10];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl2_l4_filter` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_l4_filter {
    /// `u8 usage`
    pub(crate) usage: u8,
    /// `u32 cmd`
    pub(crate) cmd: u32,
    /// `u16 sport`
    pub(crate) sport: u16,
    /// `u16 dport`
    pub(crate) dport: u16,
}

const _: () = assert!(core::mem::size_of::<hw_atl2_l4_filter>() == 12);

impl Default for hw_atl2_l4_filter {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_l4_filter {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self {
        usage: 0,
        cmd: 0,
        sport: 0,
        dport: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            usage: le_get(w, at, 1) as u8,
            cmd: le_get(w, at + 4, 4) as u32,
            sport: le_get(w, at + 8, 2) as u16,
            dport: le_get(w, at + 10, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.usage));
        le_put(w, at + 4, 4, u64::from(self.cmd));
        le_put(w, at + 8, 2, u64::from(self.sport));
        le_put(w, at + 10, 2, u64::from(self.dport));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 3] {
        let mut w = [0u32; 3];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl2_l3l4_filter` (3 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_l3l4_filter {
    /// `s8 l3_index`
    pub(crate) l3_index: i8,
    /// `s8 l4_index`
    pub(crate) l4_index: i8,
    /// `u8 ipv6`
    pub(crate) ipv6: u8,
}

const _: () = assert!(core::mem::size_of::<hw_atl2_l3l4_filter>() == 3);

impl Default for hw_atl2_l3l4_filter {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_l3l4_filter {
    pub(crate) const SIZE: usize = 3;
    pub(crate) const ZERO: Self = Self {
        l3_index: 0,
        l4_index: 0,
        ipv6: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            l3_index: le_get(w, at, 1) as i8,
            l4_index: le_get(w, at + 1, 1) as i8,
            ipv6: le_get(w, at + 2, 1) as u8,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, self.l3_index as u64);
        le_put(w, at + 1, 1, self.l4_index as u64);
        le_put(w, at + 2, 1, u64::from(self.ipv6));
    }
}

/// `struct hw_atl2_tag_policy` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_tag_policy {
    /// `u16 action`
    pub(crate) action: u16,
    /// `u16 usage`
    pub(crate) usage: u16,
}

const _: () = assert!(core::mem::size_of::<hw_atl2_tag_policy>() == 4);

impl Default for hw_atl2_tag_policy {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_tag_policy {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        action: 0,
        usage: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            action: le_get(w, at, 2) as u16,
            usage: le_get(w, at + 2, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.action));
        le_put(w, at + 2, 2, u64::from(self.usage));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl2_priv` (1000 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_priv {
    /// `struct hw_atl2_l3_filter l3_v4_filters[8]`
    pub(crate) l3_v4_filters: [hw_atl2_l3_filter; 8],
    /// `struct hw_atl2_l3_filter l3_v6_filters[8]`
    pub(crate) l3_v6_filters: [hw_atl2_l3_filter; 8],
    /// `struct hw_atl2_l4_filter l4_filters[8]`
    pub(crate) l4_filters: [hw_atl2_l4_filter; 8],
    /// `struct hw_atl2_l3l4_filter l3l4_filters[8]`
    pub(crate) l3l4_filters: [hw_atl2_l3l4_filter; 8],
    /// `struct hw_atl2_tag_policy etype_policy[16]`
    pub(crate) etype_policy: [hw_atl2_tag_policy; 16],
    /// `struct statistics_s last_stats`
    pub(crate) last_stats: statistics_s,
    /// `unsigned int art_base_index`
    pub(crate) art_base_index: u32,
    /// `unsigned int art_count`
    pub(crate) art_count: u32,
    /// `unsigned int l2_filters_base_index`
    pub(crate) l2_filters_base_index: u32,
    /// `unsigned int l2_filter_count`
    pub(crate) l2_filter_count: u32,
    /// `unsigned int etype_filter_base_index`
    pub(crate) etype_filter_base_index: u32,
    /// `unsigned int etype_filter_count`
    pub(crate) etype_filter_count: u32,
    /// `unsigned int etype_filter_tag_top`
    pub(crate) etype_filter_tag_top: u32,
    /// `unsigned int vlan_filter_base_index`
    pub(crate) vlan_filter_base_index: u32,
    /// `unsigned int vlan_filter_count`
    pub(crate) vlan_filter_count: u32,
    /// `unsigned int l3_v4_filter_base_index`
    pub(crate) l3_v4_filter_base_index: u32,
    /// `unsigned int l3_v4_filter_count`
    pub(crate) l3_v4_filter_count: u32,
    /// `unsigned int l3_v6_filter_base_index`
    pub(crate) l3_v6_filter_base_index: u32,
    /// `unsigned int l3_v6_filter_count`
    pub(crate) l3_v6_filter_count: u32,
    /// `unsigned int l4_filter_base_index`
    pub(crate) l4_filter_base_index: u32,
    /// `unsigned int l4_filter_count`
    pub(crate) l4_filter_count: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl2_priv>() == 1000);

impl Default for hw_atl2_priv {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_priv {
    pub(crate) const SIZE: usize = 1000;
    pub(crate) const DWORDS: usize = 250;
    pub(crate) const ZERO: Self = Self {
        l3_v4_filters: [hw_atl2_l3_filter::ZERO; 8],
        l3_v6_filters: [hw_atl2_l3_filter::ZERO; 8],
        l4_filters: [hw_atl2_l4_filter::ZERO; 8],
        l3l4_filters: [hw_atl2_l3l4_filter::ZERO; 8],
        etype_policy: [hw_atl2_tag_policy::ZERO; 16],
        last_stats: statistics_s::ZERO,
        art_base_index: 0,
        art_count: 0,
        l2_filters_base_index: 0,
        l2_filter_count: 0,
        etype_filter_base_index: 0,
        etype_filter_count: 0,
        etype_filter_tag_top: 0,
        vlan_filter_base_index: 0,
        vlan_filter_count: 0,
        l3_v4_filter_base_index: 0,
        l3_v4_filter_count: 0,
        l3_v6_filter_base_index: 0,
        l3_v6_filter_count: 0,
        l4_filter_base_index: 0,
        l4_filter_count: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            l3_v4_filters: core::array::from_fn(|i0| hw_atl2_l3_filter::from_le(w, at + i0 * 40)),
            l3_v6_filters: core::array::from_fn(|i0| {
                hw_atl2_l3_filter::from_le(w, at + 320 + i0 * 40)
            }),
            l4_filters: core::array::from_fn(|i0| {
                hw_atl2_l4_filter::from_le(w, at + 640 + i0 * 12)
            }),
            l3l4_filters: core::array::from_fn(|i0| {
                hw_atl2_l3l4_filter::from_le(w, at + 736 + i0 * 3)
            }),
            etype_policy: core::array::from_fn(|i0| {
                hw_atl2_tag_policy::from_le(w, at + 760 + i0 * 4)
            }),
            last_stats: statistics_s::from_le(w, at + 824),
            art_base_index: le_get(w, at + 940, 4) as u32,
            art_count: le_get(w, at + 944, 4) as u32,
            l2_filters_base_index: le_get(w, at + 948, 4) as u32,
            l2_filter_count: le_get(w, at + 952, 4) as u32,
            etype_filter_base_index: le_get(w, at + 956, 4) as u32,
            etype_filter_count: le_get(w, at + 960, 4) as u32,
            etype_filter_tag_top: le_get(w, at + 964, 4) as u32,
            vlan_filter_base_index: le_get(w, at + 968, 4) as u32,
            vlan_filter_count: le_get(w, at + 972, 4) as u32,
            l3_v4_filter_base_index: le_get(w, at + 976, 4) as u32,
            l3_v4_filter_count: le_get(w, at + 980, 4) as u32,
            l3_v6_filter_base_index: le_get(w, at + 984, 4) as u32,
            l3_v6_filter_count: le_get(w, at + 988, 4) as u32,
            l4_filter_base_index: le_get(w, at + 992, 4) as u32,
            l4_filter_count: le_get(w, at + 996, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let a = self.l3_v4_filters;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + i0 * 40);
            }
        }
        {
            let a = self.l3_v6_filters;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 320 + i0 * 40);
            }
        }
        {
            let a = self.l4_filters;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 640 + i0 * 12);
            }
        }
        {
            let a = self.l3l4_filters;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 736 + i0 * 3);
            }
        }
        {
            let a = self.etype_policy;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 760 + i0 * 4);
            }
        }
        {
            let v = self.last_stats;
            v.put_le(w, at + 824);
        }
        le_put(w, at + 940, 4, u64::from(self.art_base_index));
        le_put(w, at + 944, 4, u64::from(self.art_count));
        le_put(w, at + 948, 4, u64::from(self.l2_filters_base_index));
        le_put(w, at + 952, 4, u64::from(self.l2_filter_count));
        le_put(w, at + 956, 4, u64::from(self.etype_filter_base_index));
        le_put(w, at + 960, 4, u64::from(self.etype_filter_count));
        le_put(w, at + 964, 4, u64::from(self.etype_filter_tag_top));
        le_put(w, at + 968, 4, u64::from(self.vlan_filter_base_index));
        le_put(w, at + 972, 4, u64::from(self.vlan_filter_count));
        le_put(w, at + 976, 4, u64::from(self.l3_v4_filter_base_index));
        le_put(w, at + 980, 4, u64::from(self.l3_v4_filter_count));
        le_put(w, at + 984, 4, u64::from(self.l3_v6_filter_base_index));
        le_put(w, at + 988, 4, u64::from(self.l3_v6_filter_count));
        le_put(w, at + 992, 4, u64::from(self.l4_filter_base_index));
        le_put(w, at + 996, 4, u64::from(self.l4_filter_count));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }
}
