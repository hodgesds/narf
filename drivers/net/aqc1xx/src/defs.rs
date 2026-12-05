// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2014-2019 aQuantia Corporation
// Copyright (C) 2019-2020 Marvell International Ltd.
// Copyright (C) 2014-2017 aQuantia Corporation.
// Copyright (C) 2014-2017 aQuantia Corporation. All rights reserved
// Copyright (C) 2020 Marvell International Ltd.
// Linux sources are the Atlantic headers named below in drivers/net/ethernet/aquantia/atlantic/
// - drivers/net/ethernet/aquantia/atlantic/aq_common.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_common.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_cfg.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_cfg.h
//   Original authors: aQuantia Corporation
// - drivers/net/ethernet/aquantia/atlantic/aq_hw.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_hw.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_nic.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_nic.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_ring.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_ring.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_filters.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_filters.h
//   Original authors: aQuantia Corporation
// - drivers/net/ethernet/aquantia/atlantic/aq_ptp.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_ptp.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_vec.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_vec.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_rss.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_rss.h
//   Original authors: aQuantia Corporation
// - drivers/net/ethernet/aquantia/atlantic/aq_macsec.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_macsec.h
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_hw_utils.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_hw_utils.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic driver-wide constants: a complete, mechanical port of every
//! `#define` and constant `enum` in Linux 7.4-rc5 `atlantic/` `aq_common.h`,
//! `aq_cfg.h`, `aq_hw.h`, `aq_nic.h`, `aq_ring.h`, `aq_filters.h`,
//! `aq_ptp.h`, `aq_vec.h`, `aq_rss.h`, `aq_macsec.h` and `aq_hw_utils.h`
//! (structs that carry kernel types are not here).
//!
//! Names are the Linux names. Object-like macros are `pub(crate) const`
//! (`u32` unless the Linux literal says otherwise: `ll` literals are
//! `i64`, PCI IDs `u16`, strings `&str`); function-like macros are
//! `const fn`; C enums are groups of `pub(crate) const` (C enums are
//! plain integers and several are used as bit numbers). Where a macro
//! reads a kernel struct or pastes tokens, the `const fn` takes the
//! scalar it reads instead (noted at the item).

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(dead_code, non_snake_case, non_upper_case_globals)]

// ---- atlantic/aq_common.h -------------------------------------------------------

pub(crate) const PCI_VENDOR_ID_AQUANTIA: u16 = 0x1D6A;

pub(crate) const AQ_DEVICE_ID_0001: u16 = 0x0001;
pub(crate) const AQ_DEVICE_ID_D100: u16 = 0xD100;
pub(crate) const AQ_DEVICE_ID_D107: u16 = 0xD107;
pub(crate) const AQ_DEVICE_ID_D108: u16 = 0xD108;
pub(crate) const AQ_DEVICE_ID_D109: u16 = 0xD109;

pub(crate) const AQ_DEVICE_ID_AQC100: u16 = 0x00B1;
pub(crate) const AQ_DEVICE_ID_AQC107: u16 = 0x07B1;
pub(crate) const AQ_DEVICE_ID_AQC108: u16 = 0x08B1;
pub(crate) const AQ_DEVICE_ID_AQC109: u16 = 0x09B1;
pub(crate) const AQ_DEVICE_ID_AQC111: u16 = 0x11B1;
pub(crate) const AQ_DEVICE_ID_AQC112: u16 = 0x12B1;

pub(crate) const AQ_DEVICE_ID_AQC100S: u16 = 0x80B1;
pub(crate) const AQ_DEVICE_ID_AQC107S: u16 = 0x87B1;
pub(crate) const AQ_DEVICE_ID_AQC108S: u16 = 0x88B1;
pub(crate) const AQ_DEVICE_ID_AQC109S: u16 = 0x89B1;
pub(crate) const AQ_DEVICE_ID_AQC111S: u16 = 0x91B1;
pub(crate) const AQ_DEVICE_ID_AQC112S: u16 = 0x92B1;

pub(crate) const AQ_DEVICE_ID_AQC113DEV: u16 = 0x00C0;
pub(crate) const AQ_DEVICE_ID_AQC113CS: u16 = 0x94C0;
pub(crate) const AQ_DEVICE_ID_AQC113CA: u16 = 0x34C0;
pub(crate) const AQ_DEVICE_ID_AQC114CS: u16 = 0x93C0;
pub(crate) const AQ_DEVICE_ID_AQC113: u16 = 0x04C0;
pub(crate) const AQ_DEVICE_ID_AQC113C: u16 = 0x14C0;
pub(crate) const AQ_DEVICE_ID_AQC115C: u16 = 0x12C0;
pub(crate) const AQ_DEVICE_ID_AQC116C: u16 = 0x11C0;

pub(crate) const HW_ATL_NIC_NAME: &str = "Marvell (aQuantia) AQtion 10Gbit Network Adapter";

pub(crate) const AQ_HWREV_ANY: u32 = 0;
pub(crate) const AQ_HWREV_1: u32 = 1;
pub(crate) const AQ_HWREV_2: u32 = 2;

pub(crate) const AQ_NIC_RATE_10G: u32 = 1;
pub(crate) const AQ_NIC_RATE_5G: u32 = 1 << 1;
pub(crate) const AQ_NIC_RATE_2G5: u32 = 1 << 2;
pub(crate) const AQ_NIC_RATE_1G: u32 = 1 << 3;
pub(crate) const AQ_NIC_RATE_100M: u32 = 1 << 4;
pub(crate) const AQ_NIC_RATE_10M: u32 = 1 << 5;
pub(crate) const AQ_NIC_RATE_1G_HALF: u32 = 1 << 6;
pub(crate) const AQ_NIC_RATE_100M_HALF: u32 = 1 << 7;
pub(crate) const AQ_NIC_RATE_10M_HALF: u32 = 1 << 8;

pub(crate) const AQ_NIC_RATE_EEE_10G: u32 = 1 << 9;
pub(crate) const AQ_NIC_RATE_EEE_5G: u32 = 1 << 10;
pub(crate) const AQ_NIC_RATE_EEE_2G5: u32 = 1 << 11;
pub(crate) const AQ_NIC_RATE_EEE_1G: u32 = 1 << 12;
pub(crate) const AQ_NIC_RATE_EEE_100M: u32 = 1 << 13;
pub(crate) const AQ_NIC_RATE_EEE_MSK: u32 = AQ_NIC_RATE_EEE_10G
    | AQ_NIC_RATE_EEE_5G
    | AQ_NIC_RATE_EEE_2G5
    | AQ_NIC_RATE_EEE_1G
    | AQ_NIC_RATE_EEE_100M;

// ---- atlantic/aq_cfg.h ----------------------------------------------------------

pub(crate) const AQ_CFG_VECS_DEF: u32 = 8;
pub(crate) const AQ_CFG_TCS_DEF: u32 = 1;

pub(crate) const AQ_CFG_TXDS_DEF: u32 = 4096;
pub(crate) const AQ_CFG_RXDS_DEF: u32 = 2048;

pub(crate) const AQ_CFG_IS_POLLING_DEF: u32 = 0;

pub(crate) const AQ_CFG_FORCE_INTX: u32 = 0;

pub(crate) const AQ_CFG_INTERRUPT_MODERATION_OFF: u32 = 0;
pub(crate) const AQ_CFG_INTERRUPT_MODERATION_ON: u32 = 1;
pub(crate) const AQ_CFG_INTERRUPT_MODERATION_AUTO: u32 = 0xFFFF;

pub(crate) const AQ_CFG_INTERRUPT_MODERATION_USEC_MAX: u32 = 0x1FF * 2;

pub(crate) const AQ_CFG_IRQ_MASK: u32 = 0x3FF;

pub(crate) const AQ_CFG_VECS_MAX: u32 = 8;
pub(crate) const AQ_CFG_TCS_MAX: u32 = 8;

pub(crate) const AQ_CFG_TX_FRAME_MAX: u32 = 16 * 1024;
pub(crate) const AQ_CFG_RX_FRAME_MAX: u32 = 2 * 1024;

pub(crate) const AQ_CFG_TX_CLEAN_BUDGET: u32 = 256;

pub(crate) const AQ_CFG_RX_REFILL_THRES: u32 = 32;

pub(crate) const AQ_CFG_RX_HDR_SIZE: u32 = 256;

pub(crate) const AQ_CFG_RX_PAGEORDER: u32 = 0;
pub(crate) const AQ_CFG_XDP_PAGEORDER: u32 = 2;

// LRO
pub(crate) const AQ_CFG_IS_LRO_DEF: u32 = 1;

// RSS
pub(crate) const AQ_CFG_RSS_INDIRECTION_TABLE_MAX: u32 = 64;
pub(crate) const AQ_CFG_RSS_HASHKEY_SIZE: u32 = 40;

pub(crate) const AQ_CFG_IS_RSS_DEF: u32 = 1;
pub(crate) const AQ_CFG_NUM_RSS_QUEUES_DEF: u32 = AQ_CFG_VECS_DEF;
pub(crate) const AQ_CFG_RSS_BASE_CPU_NUM_DEF: u32 = 0;

pub(crate) const AQ_CFG_PCI_FUNC_MSIX_IRQS: u32 = 9;
pub(crate) const AQ_CFG_PCI_FUNC_PORTS: u32 = 2;

// Linux: `(1 * HZ)` jiffies. NARF has no jiffies: the value is in
// milliseconds (1 * HZ == 1 s).
pub(crate) const AQ_CFG_SERVICE_TIMER_INTERVAL: u32 = 1000;
// Linux: `((unsigned int)(2 * HZ))` jiffies; here milliseconds (2 s).
pub(crate) const AQ_CFG_POLLING_TIMER_INTERVAL: u32 = 2000;

pub(crate) const AQ_CFG_SKB_FRAGS_MAX: u32 = 32;

// Number of descriptors available in one ring to resume this ring queue
pub(crate) const AQ_CFG_RESTART_DESC_THRES: u32 = AQ_CFG_SKB_FRAGS_MAX * 2;

// #define AQ_CFG_MAC_ADDR_PERMANENT {0x30, 0x0E, 0xE3, 0x12, 0x34, 0x56}

pub(crate) const AQ_CFG_FC_MODE: u32 = AQ_NIC_FC_FULL;

// Default WOL modes used on initialization
pub(crate) const AQ_CFG_WOL_MODES: u32 = WAKE_MAGIC;

pub(crate) const AQ_CFG_SPEED_MSK: u32 = 0xFFFF; // 0xFFFFU==auto_neg

pub(crate) const AQ_CFG_IS_AUTONEG_DEF: u32 = 1;
pub(crate) const AQ_CFG_MTU_DEF: u32 = 1514;

pub(crate) const AQ_CFG_LOCK_TRYS: u32 = 100;

pub(crate) const AQ_CFG_DRV_AUTHOR: &str = "Marvell";
pub(crate) const AQ_CFG_DRV_DESC: &str = "Marvell (Aquantia) Corporation(R) Network Driver";
pub(crate) const AQ_CFG_DRV_NAME: &str = "atlantic";

// ---- atlantic/aq_hw.h -----------------------------------------------------------

pub(crate) const AQ_HW_MAC_COUNTER_HZ: i64 = 312500000;
pub(crate) const AQ_HW_PHY_COUNTER_HZ: i64 = 160000000;

pub(crate) const AQ_HW_TXD_CTL_TS_EN: u32 = 0x40000000;
pub(crate) const AQ_HW_TXD_CTL_TS_TSG0: u32 = 0x80000000;

// enum aq_tc_mode
pub(crate) const AQ_TC_MODE_INVALID: i32 = -1;
pub(crate) const AQ_TC_MODE_8TCS: i32 = 0;
pub(crate) const AQ_TC_MODE_4TCS: i32 = 1;

pub(crate) const AQ_RX_FIRST_LOC_FVLANID: u32 = 0;
pub(crate) const AQ_RX_LAST_LOC_FVLANID: u32 = 15;
pub(crate) const AQ_RX_FIRST_LOC_FETHERT: u32 = 16;
pub(crate) const AQ_RX_LAST_LOC_FETHERT: u32 = 31;
pub(crate) const AQ_RX_FIRST_LOC_FL3L4: u32 = 32;
pub(crate) const AQ_RX_LAST_LOC_FL3L4: u32 = 39;
pub(crate) const AQ_RX_MAX_RXNFC_LOC: u32 = AQ_RX_LAST_LOC_FL3L4;
pub(crate) const AQ_VLAN_MAX_FILTERS: u32 = AQ_RX_LAST_LOC_FVLANID - AQ_RX_FIRST_LOC_FVLANID + 1;
pub(crate) const AQ_RX_QUEUE_NOT_ASSIGNED: u32 = 0xFF;

pub(crate) const AQ_FRAC_PER_NS: i64 = 0x100000000;

pub(crate) const AQ2_HW_PTP_COUNTER_HZ: i64 = 156250000;

// Used for rate to Mbps conversion
pub(crate) const AQ_MBPS_DIVISOR: u32 = 125000; // 1000000 / 8

pub(crate) const AQ_HW_IRQ_INVALID: u32 = 0;
pub(crate) const AQ_HW_IRQ_INTX: u32 = 1;
pub(crate) const AQ_HW_IRQ_MSI: u32 = 2;
pub(crate) const AQ_HW_IRQ_MSIX: u32 = 3;

pub(crate) const AQ_HW_SERVICE_IRQS: u32 = 1;
pub(crate) const AQ_HW_PTP_IRQS: u32 = 1;

pub(crate) const AQ_HW_POWER_STATE_D0: u32 = 0;
pub(crate) const AQ_HW_POWER_STATE_D3: u32 = 3;

pub(crate) const AQ_FW_WAKE_ON_LINK_RTPM: u32 = 1 << 10;

pub(crate) const AQ_HW_FLAG_STARTED: u32 = 0x00000004;
pub(crate) const AQ_HW_FLAG_STOPPING: u32 = 0x00000008;
pub(crate) const AQ_HW_FLAG_RESETTING: u32 = 0x00000010;
pub(crate) const AQ_HW_FLAG_CLOSING: u32 = 0x00000020;
pub(crate) const AQ_HW_PTP_AVAILABLE: u32 = 0x01000000;
pub(crate) const AQ_HW_LINK_DOWN: u32 = 0x04000000;
pub(crate) const AQ_HW_FLAG_ERR_UNPLUG: u32 = 0x40000000;
pub(crate) const AQ_HW_FLAG_ERR_HW: u32 = 0x80000000;

pub(crate) const AQ_HW_FLAG_ERRORS: u32 = AQ_HW_FLAG_ERR_HW | AQ_HW_FLAG_ERR_UNPLUG;

pub(crate) const AQ_NIC_FLAGS_IS_NOT_READY: u32 = AQ_NIC_FLAG_STOPPING
    | AQ_NIC_FLAG_RESETTING
    | AQ_NIC_FLAG_CLOSING
    | AQ_NIC_FLAG_ERR_UNPLUG
    | AQ_NIC_FLAG_ERR_HW;

pub(crate) const AQ_NIC_FLAGS_IS_NOT_TX_READY: u32 = AQ_NIC_FLAGS_IS_NOT_READY | AQ_NIC_LINK_DOWN;

pub(crate) const AQ_HW_MEDIA_TYPE_TP: u32 = 1;
pub(crate) const AQ_HW_MEDIA_TYPE_FIBRE: u32 = 2;

pub(crate) const AQ_HW_TXD_MULTIPLE: u32 = 8;
pub(crate) const AQ_HW_RXD_MULTIPLE: u32 = 8;

pub(crate) const AQ_HW_QUEUES_MAX: u32 = 32;
pub(crate) const AQ_HW_MULTICAST_ADDRESS_MAX: u32 = 32;

pub(crate) const AQ_HW_PTP_TC: u32 = 2;

pub(crate) const AQ_HW_LED_BLINK: u32 = 0x2;
pub(crate) const AQ_HW_LED_DEFAULT: u32 = 0x0;

pub(crate) const AQ_HW_MEDIA_DETECT_CNT: u32 = 6000;

// enum aq_priv_flags
pub(crate) const AQ_HW_LOOPBACK_DMA_SYS: u32 = 0;
pub(crate) const AQ_HW_LOOPBACK_PKT_SYS: u32 = 1;
pub(crate) const AQ_HW_LOOPBACK_DMA_NET: u32 = 2;
pub(crate) const AQ_HW_LOOPBACK_PHYINT_SYS: u32 = 3;
pub(crate) const AQ_HW_LOOPBACK_PHYEXT_SYS: u32 = 4;

// enum (anonymous)
pub(crate) const AQ_HW_PTP_DISABLE: u32 = 0;
pub(crate) const AQ_HW_PTP_L2_ENABLE: u32 = 1 << 1;
pub(crate) const AQ_HW_PTP_L4_ENABLE: u32 = 1 << 2;

pub(crate) const ATL_TSG_CLOCK_SEL_0: u32 = 0;
pub(crate) const ATL_TSG_CLOCK_SEL_1: u32 = 1;

pub(crate) const AQ_HW_LOOPBACK_MASK: u32 = (1 << AQ_HW_LOOPBACK_DMA_SYS)
    | (1 << AQ_HW_LOOPBACK_PKT_SYS)
    | (1 << AQ_HW_LOOPBACK_DMA_NET)
    | (1 << AQ_HW_LOOPBACK_PHYINT_SYS)
    | (1 << AQ_HW_LOOPBACK_PHYEXT_SYS);

pub(crate) const ATL_HW_CHIP_MIPS: u32 = 0x00000001;
pub(crate) const ATL_HW_CHIP_TPO2: u32 = 0x00000002;
pub(crate) const ATL_HW_CHIP_RPF2: u32 = 0x00000004;
pub(crate) const ATL_HW_CHIP_MPI_AQ: u32 = 0x00000010;
pub(crate) const ATL_HW_CHIP_ATLANTIC: u32 = 0x00800000;
pub(crate) const ATL_HW_CHIP_REVISION_A0: u32 = 0x01000000;
pub(crate) const ATL_HW_CHIP_REVISION_B0: u32 = 0x02000000;
pub(crate) const ATL_HW_CHIP_REVISION_B1: u32 = 0x04000000;
pub(crate) const ATL_HW_CHIP_ANTIGUA: u32 = 0x08000000;

// Linux pastes `ATL_HW_CHIP_##_F_` and reads `(_HW_)->chip_features`;
// Rust has no token pasting, so the caller passes the `chip_features`
// word and the `ATL_HW_CHIP_*` bit.
pub(crate) const fn ATL_HW_IS_CHIP_FEATURE(chip_features: u32, feature: u32) -> bool {
    (feature & chip_features) != 0
}

// ---- atlantic/aq_nic.h ----------------------------------------------------------

// enum aq_fc_mode
pub(crate) const AQ_NIC_FC_OFF: u32 = 0;
pub(crate) const AQ_NIC_FC_TX: u32 = 1;
pub(crate) const AQ_NIC_FC_RX: u32 = 2;
pub(crate) const AQ_NIC_FC_FULL: u32 = 3;

pub(crate) const AQ_NIC_FLAG_STARTED: u32 = 0x00000004;
pub(crate) const AQ_NIC_FLAG_STOPPING: u32 = 0x00000008;
pub(crate) const AQ_NIC_FLAG_RESETTING: u32 = 0x00000010;
pub(crate) const AQ_NIC_FLAG_CLOSING: u32 = 0x00000020;
pub(crate) const AQ_NIC_PTP_DPATH_UP: u32 = 0x02000000;
pub(crate) const AQ_NIC_LINK_DOWN: u32 = 0x04000000;
pub(crate) const AQ_NIC_FLAG_ERR_UNPLUG: u32 = 0x40000000;
pub(crate) const AQ_NIC_FLAG_ERR_HW: u32 = 0x80000000;

pub(crate) const AQ_NIC_QUIRK_BAD_PTP: u32 = 1;

pub(crate) const AQ_NIC_WOL_MODES: u32 = WAKE_MAGIC | WAKE_PHY;

// Linux takes the `aq_nic_cfg_s *` and reads `->tc_mode`; the caller
// passes `tc_mode` here.
pub(crate) const fn AQ_NIC_CFG_RING_PER_TC(tc_mode: i32) -> u32 {
    if tc_mode == AQ_TC_MODE_4TCS {
        8
    } else {
        4
    }
}

// `_NIC_CFG_` is passed as its `tc_mode`.
pub(crate) const fn AQ_NIC_CFG_TCVEC2RING(tc_mode: i32, tc: u32, vec: u32) -> u32 {
    tc * AQ_NIC_CFG_RING_PER_TC(tc_mode) + vec
}

// `_NIC_` is passed as its `aq_nic_cfg.tc_mode` and `aq_vecs`.
pub(crate) const fn AQ_NIC_RING2QMAP(tc_mode: i32, aq_vecs: u32, id: u32) -> u32 {
    id / AQ_NIC_CFG_RING_PER_TC(tc_mode) * aq_vecs + id % AQ_NIC_CFG_RING_PER_TC(tc_mode)
}

// ---- atlantic/aq_ring.h ---------------------------------------------------------

// Linux: `ALIGN(max(NET_SKB_PAD, XDP_PACKET_HEADROOM), 8)`. NET_SKB_PAD is
// max(32, L1_CACHE_BYTES) = 64 and XDP_PACKET_HEADROOM is 256, so 256.
pub(crate) const AQ_XDP_HEADROOM: u32 = ALIGN(
    if NET_SKB_PAD > XDP_PACKET_HEADROOM {
        NET_SKB_PAD
    } else {
        XDP_PACKET_HEADROOM
    },
    8,
);
// Linux: `SKB_DATA_ALIGN(sizeof(struct skb_shared_info))`, a property of
// the Linux skb (320 on x86_64 / arm64 with MAX_SKB_FRAGS = 17). NARF has
// no skb; the Linux value is kept so the RX page layout matches.
pub(crate) const AQ_XDP_TAILROOM: u32 = 320;

// enum atl_ring_type
pub(crate) const ATL_RING_TX: u32 = 0;
pub(crate) const ATL_RING_RX: u32 = 1;

// ---- atlantic/aq_filters.h ------------------------------------------------------

// enum aq_rx_filter_type
pub(crate) const aq_rx_filter_ethertype: u32 = 0;
pub(crate) const aq_rx_filter_vlan: u32 = 1;
pub(crate) const aq_rx_filter_l3l4: u32 = 2;

// ---- atlantic/aq_ptp.h ----------------------------------------------------------

// enum aq_ptp_state
pub(crate) const AQ_PTP_NO_LINK: u32 = 0;
pub(crate) const AQ_PTP_FIRST_INIT: u32 = 1;
pub(crate) const AQ_PTP_LINK_UP: u32 = 2;

pub(crate) const PTP_8TC_RING_IDX: u32 = 8;
pub(crate) const PTP_4TC_RING_IDX: u32 = 16;
pub(crate) const PTP_HWST_RING_IDX: u32 = 31;

// ---- atlantic/aq_vec.h ----------------------------------------------------------

// ---- atlantic/aq_rss.h ----------------------------------------------------------

// ---- atlantic/aq_macsec.h -------------------------------------------------------

pub(crate) const AQ_MACSEC_MAX_SC: u32 = 32;
pub(crate) const AQ_MACSEC_MAX_SA: u32 = 32;

// enum aq_macsec_sc_sa
pub(crate) const aq_macsec_sa_sc_4sa_8sc: u32 = 0;
pub(crate) const aq_macsec_sa_sc_not_used: u32 = 1;
pub(crate) const aq_macsec_sa_sc_2sa_16sc: u32 = 2;
pub(crate) const aq_macsec_sa_sc_1sa_32sc: u32 = 3;

// ---- atlantic/aq_hw_utils.h -----------------------------------------------------

pub(crate) const fn LODWORD(qw: u64) -> u32 {
    qw as u32
}
pub(crate) const fn HIDWORD(qw: u64) -> u32 {
    ((qw >> 32) & 0xffffffff) as u32
}

// `AQ_HW_SLEEP(_US_)` (`mdelay`) and the `aq_pr_err` / `aq_pr_trace` print
// wrappers are code, not constants: callers use the NARF delay and
// console primitives directly.

// ---- kernel definitions the headers above use --------------------------

// `include/uapi/linux/ethtool.h` wake-on-LAN bits used by `AQ_CFG_WOL_MODES`
// and `AQ_NIC_WOL_MODES`.
pub(crate) const WAKE_PHY: u32 = 1; // 1 << 0
pub(crate) const WAKE_MAGIC: u32 = 1 << 5;

// `include/linux/skbuff.h` `NET_SKB_PAD` (max(32, L1_CACHE_BYTES), 64 on
// x86_64 / arm64) and `include/uapi/linux/bpf.h` `XDP_PACKET_HEADROOM`, used
// by `AQ_XDP_HEADROOM`.
pub(crate) const NET_SKB_PAD: u32 = 64;
pub(crate) const XDP_PACKET_HEADROOM: u32 = 256;

// `include/linux/align.h` `ALIGN(x, a)` for a power-of-two `a` (used by the
// `HW_ATL*_MIN_RXD` / `_MIN_TXD` and `AQ_XDP_HEADROOM` definitions).
pub(crate) const fn ALIGN(x: u32, a: u32) -> u32 {
    (x + (a - 1)) & !(a - 1)
}

// ---- dword views of firmware structures ---------------------------------

/// One member of a firmware structure kept as little-endian dwords (the
/// `utils_defs` structs with C bitfields or unions): bits
/// `shift .. shift + width` of dword `word`. A 64-bit member has
/// `shift == 0`, `width == 64` and spans `word` (low half) and `word + 1`.
/// Array members name element 0; element `i` is
/// `f.offset_bits(i * <MEMBER>_STRIDE)` (the stride is in bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    pub(crate) word: u32,
    pub(crate) shift: u32,
    pub(crate) width: u32,
}

impl Field {
    pub(crate) const fn new(word: u32, shift: u32, width: u32) -> Self {
        Self { word, shift, width }
    }

    /// The in-dword mask of a member of at most 32 bits.
    pub(crate) const fn mask(self) -> u32 {
        if self.width >= 32 {
            u32::MAX
        } else {
            ((1u32 << self.width) - 1) << self.shift
        }
    }

    pub(crate) const fn get(self, w: &[u32]) -> u32 {
        debug_assert!(self.width <= 32);
        (w[self.word as usize] & self.mask()) >> self.shift
    }

    /// Store `v` (truncated to the member width, like a C bitfield store).
    pub(crate) fn set(self, w: &mut [u32], v: u32) {
        debug_assert!(self.width <= 32);
        let i = self.word as usize;
        let m = self.mask();
        w[i] = (w[i] & !m) | ((v << self.shift) & m);
    }

    pub(crate) const fn get64(self, w: &[u32]) -> u64 {
        debug_assert!(self.width == 64 && self.shift == 0);
        let i = self.word as usize;
        (w[i] as u64) | ((w[i + 1] as u64) << 32)
    }

    pub(crate) fn set64(self, w: &mut [u32], v: u64) {
        debug_assert!(self.width == 64 && self.shift == 0);
        let i = self.word as usize;
        w[i] = v as u32;
        w[i + 1] = (v >> 32) as u32;
    }

    /// The same member `bits` further on (array element `i` of a member
    /// with stride `S` bits is `offset_bits(i * S)`).
    pub(crate) const fn offset_bits(self, bits: u32) -> Self {
        let pos = self.word * 32 + self.shift + bits;
        Self::new(pos / 32, pos % 32, self.width)
    }
}

/// Little-endian `len`-byte value at byte `at` of a dword buffer (`w[0]`
/// holds bytes 0..4), as the firmware and the Linux structs lay it out.
pub(crate) fn le_get(w: &[u32], at: usize, len: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..len {
        let b = at + i;
        v |= u64::from((w[b / 4] >> ((b % 4) * 8)) as u8) << (8 * i);
    }
    v
}

/// Store the low `len` bytes of `v` little-endian at byte `at`.
pub(crate) fn le_put(w: &mut [u32], at: usize, len: usize, v: u64) {
    for i in 0..len {
        let b = at + i;
        let sh = (b % 4) * 8;
        w[b / 4] = (w[b / 4] & !(0xFF << sh)) | (u32::from((v >> (8 * i)) as u8) << sh);
    }
}

// `aq_ptp.h` `aq_ptp_ring_idx()`: the PTP ring index must be 8 (8 TCs) or 16
// (4 TCs); it depends on the traffic-class mode.
pub(crate) const fn aq_ptp_ring_idx(tc_mode: i32) -> u32 {
    if tc_mode == AQ_TC_MODE_8TCS {
        return PTP_8TC_RING_IDX;
    }

    PTP_4TC_RING_IDX
}
