// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2014-2019 aQuantia Corporation
// Copyright (C) 2019-2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils_fw2x.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_utils_fw2x.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic (`hw_atl`) firmware-interface definitions: a complete,
//! mechanical port of Linux 7.4-rc5 `atlantic/hw_atl/hw_atl_utils.h`
//! (every constant, enum and structure), plus the file-scope constants,
//! enums, structs and register tables of `hw_atl_utils.c` and
//! `hw_atl_utils_fw2x.c` so the FW1x/FW2x ports need not redefine them.
//!
//! Names are the Linux names. Structures without bitfields or unions are
//! `#[repr(C)]` (`packed` where Linux says `__packed`) with typed fields;
//! structures with bitfields or unions are kept as their little-endian
//! dwords with one [`Field`] per member (dword, shift, width), because
//! Rust has no bitfields and the firmware moves them as dwords anyway.
//! Every layout (size, offset, bit position) was generated from, and is
//! checked against, the gcc layout of the Linux definition; the sizes are
//! also asserted at compile time. `from_le` / `put_le` convert to and from
//! the dwords `hw_atl_utils_fw_downld_dwords` / `_upload_dwords` move.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(
    dead_code,
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types
)]

use crate::defs::{le_get, le_put, Field};
use crate::hw::{read_reg, RegIo};

// ---- atlantic/hw_atl/hw_atl_utils.h: constants and enums -------------------

// Linux: `{ (void)aq_hw_read_reg(self, 0x10); }`, a read that flushes
// posted writes.
pub(crate) fn HW_ATL_FLUSH<R: RegIo + ?Sized>(r: &R) {
    let _ = read_reg(r, 0x10);
}

// enum gpio_pin_function
pub(crate) const GPIO_PIN_FUNCTION_NC: u32 = 0;
pub(crate) const GPIO_PIN_FUNCTION_VAUX_ENABLE: u32 = 1;
pub(crate) const GPIO_PIN_FUNCTION_EFUSE_BURN_ENABLE: u32 = 2;
pub(crate) const GPIO_PIN_FUNCTION_SFP_PLUS_DETECT: u32 = 3;
pub(crate) const GPIO_PIN_FUNCTION_TX_DISABLE: u32 = 4;
pub(crate) const GPIO_PIN_FUNCTION_RATE_SEL_0: u32 = 5;
pub(crate) const GPIO_PIN_FUNCTION_RATE_SEL_1: u32 = 6;
pub(crate) const GPIO_PIN_FUNCTION_TX_FAULT: u32 = 7;
pub(crate) const GPIO_PIN_FUNCTION_PTP0: u32 = 8;
pub(crate) const GPIO_PIN_FUNCTION_PTP1: u32 = 9;
pub(crate) const GPIO_PIN_FUNCTION_PTP2: u32 = 10;
pub(crate) const GPIO_PIN_FUNCTION_SIZE: u32 = 11;

pub(crate) const HW_AQ_FW_REQUEST_PTP_GPIO_CTRL: u32 = 0x11;
pub(crate) const HW_AQ_FW_REQUEST_PTP_ADJ_FREQ: u32 = 0x12;
pub(crate) const HW_AQ_FW_REQUEST_PTP_ADJ_CLOCK: u32 = 0x13;

// enum macsec_msg_type
pub(crate) const macsec_cfg_msg: u32 = 0;
pub(crate) const macsec_add_rx_sc_msg: u32 = 1;
pub(crate) const macsec_add_tx_sc_msg: u32 = 2;
pub(crate) const macsec_add_rx_sa_msg: u32 = 3;
pub(crate) const macsec_add_tx_sa_msg: u32 = 4;
pub(crate) const macsec_get_stats_msg: u32 = 5;

// enum hw_atl_rx_action_with_traffic
pub(crate) const HW_ATL_RX_DISCARD: u32 = 0;
pub(crate) const HW_ATL_RX_HOST: u32 = 1;
pub(crate) const HW_ATL_RX_MNGMNT: u32 = 2;
pub(crate) const HW_ATL_RX_HOST_AND_MNGMNT: u32 = 3;
pub(crate) const HW_ATL_RX_WOL: u32 = 4;

pub(crate) const HW_ATL_VLAN_MAX_FILTERS: u32 = 16;

// enum hw_atl_rx_protocol_value_l3l4
pub(crate) const HW_ATL_RX_TCP: u32 = 0;
pub(crate) const HW_ATL_RX_UDP: u32 = 1;
pub(crate) const HW_ATL_RX_SCTP: u32 = 2;
pub(crate) const HW_ATL_RX_ICMP: u32 = 3;

// enum hw_atl_rx_ctrl_registers_l3l4
pub(crate) const HW_ATL_RX_ENABLE_MNGMNT_QUEUE_L3L4: u32 = 1 << 22;
pub(crate) const HW_ATL_RX_ENABLE_QUEUE_L3L4: u32 = 1 << 23;
pub(crate) const HW_ATL_RX_ENABLE_ARP_FLTR_L3: u32 = 1 << 24;
pub(crate) const HW_ATL_RX_ENABLE_CMP_PROT_L4: u32 = 1 << 25;
pub(crate) const HW_ATL_RX_ENABLE_CMP_DEST_PORT_L4: u32 = 1 << 26;
pub(crate) const HW_ATL_RX_ENABLE_CMP_SRC_PORT_L4: u32 = 1 << 27;
pub(crate) const HW_ATL_RX_ENABLE_CMP_DEST_ADDR_L3: u32 = 1 << 28;
pub(crate) const HW_ATL_RX_ENABLE_CMP_SRC_ADDR_L3: u32 = 1 << 29;
pub(crate) const HW_ATL_RX_ENABLE_L3_IPV6: u32 = 1 << 30;
pub(crate) const HW_ATL_RX_ENABLE_FLTR_L3L4: u32 = 1 << 31;

pub(crate) const HW_ATL_RX_QUEUE_FL3L4_SHIFT: u32 = 8;
pub(crate) const HW_ATL_RX_ACTION_FL3F4_SHIFT: u32 = 16;

pub(crate) const HW_ATL_RX_CNT_REG_ADDR_IPV6: u32 = 4;

pub(crate) const fn HW_ATL_GET_REG_LOCATION_FL3L4(location: u32) -> u32 {
    location - crate::defs::AQ_RX_FIRST_LOC_FL3L4
}

// enum hal_atl_utils_fw_state_e
pub(crate) const MPI_DEINIT: u32 = 0;
pub(crate) const MPI_RESET: u32 = 1;
pub(crate) const MPI_INIT: u32 = 2;
pub(crate) const MPI_POWER: u32 = 4;

pub(crate) const HAL_ATLANTIC_RATE_10G: u32 = 1;
pub(crate) const HAL_ATLANTIC_RATE_5G: u32 = 1 << 1;
pub(crate) const HAL_ATLANTIC_RATE_5GSR: u32 = 1 << 2;
pub(crate) const HAL_ATLANTIC_RATE_2G5: u32 = 1 << 3;
pub(crate) const HAL_ATLANTIC_RATE_1G: u32 = 1 << 4;
pub(crate) const HAL_ATLANTIC_RATE_100M: u32 = 1 << 5;
pub(crate) const HAL_ATLANTIC_RATE_INVALID: u32 = 1 << 6;

pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_WOL_ADD: u32 = 0x4;
pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_WOL_PRIOR: u32 = 0x10000000;
pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_WOL_PATTERN: u32 = 0x1;
pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_WOL_MAG_PKT: u32 = 0x2;
pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_WOL_DEL: u32 = 0x5;
pub(crate) const HAL_ATLANTIC_UTILS_FW_MSG_ENABLE_WAKEUP: u32 = 0x6;

// enum hw_atl_fw2x_rate
pub(crate) const FW2X_RATE_100M: u32 = 0x20;
pub(crate) const FW2X_RATE_1G: u32 = 0x100;
pub(crate) const FW2X_RATE_2G5: u32 = 0x200;
pub(crate) const FW2X_RATE_5G: u32 = 0x400;
pub(crate) const FW2X_RATE_10G: u32 = 0x800;

// 0x370
// Link capabilities resolution register
// enum hw_atl_fw2x_caps_lo
pub(crate) const CAPS_LO_10BASET_HD: u32 = 0;
pub(crate) const CAPS_LO_10BASET_FD: u32 = 1;
pub(crate) const CAPS_LO_100BASETX_HD: u32 = 2;
pub(crate) const CAPS_LO_100BASET4_HD: u32 = 3;
pub(crate) const CAPS_LO_100BASET2_HD: u32 = 4;
pub(crate) const CAPS_LO_100BASETX_FD: u32 = 5;
pub(crate) const CAPS_LO_100BASET2_FD: u32 = 6;
pub(crate) const CAPS_LO_1000BASET_HD: u32 = 7;
pub(crate) const CAPS_LO_1000BASET_FD: u32 = 8;
pub(crate) const CAPS_LO_2P5GBASET_FD: u32 = 9;
pub(crate) const CAPS_LO_5GBASET_FD: u32 = 10;
pub(crate) const CAPS_LO_10GBASET_FD: u32 = 11;
pub(crate) const CAPS_LO_AUTONEG: u32 = 12;
pub(crate) const CAPS_LO_SMBUS_READ: u32 = 13;
pub(crate) const CAPS_LO_SMBUS_WRITE: u32 = 14;
pub(crate) const CAPS_LO_MACSEC: u32 = 15;
pub(crate) const CAPS_LO_RESERVED1: u32 = 16;
pub(crate) const CAPS_LO_WAKE_ON_LINK_FORCED: u32 = 17;
pub(crate) const CAPS_LO_HIGH_TEMP_WARNING: u32 = 29;
pub(crate) const CAPS_LO_DRIVER_SCRATCHPAD: u32 = 30;
pub(crate) const CAPS_LO_GLOBAL_FAULT: u32 = 31;

// 0x374
// Status register
// enum hw_atl_fw2x_caps_hi
pub(crate) const CAPS_HI_TPO2EN: u32 = 0;
pub(crate) const CAPS_HI_10BASET_EEE: u32 = 1;
pub(crate) const CAPS_HI_RESERVED2: u32 = 2;
pub(crate) const CAPS_HI_PAUSE: u32 = 3;
pub(crate) const CAPS_HI_ASYMMETRIC_PAUSE: u32 = 4;
pub(crate) const CAPS_HI_100BASETX_EEE: u32 = 5;
pub(crate) const CAPS_HI_PHY_BUF_SEND: u32 = 6;
pub(crate) const CAPS_HI_PHY_BUF_RECV: u32 = 7;
pub(crate) const CAPS_HI_1000BASET_FD_EEE: u32 = 8;
pub(crate) const CAPS_HI_2P5GBASET_FD_EEE: u32 = 9;
pub(crate) const CAPS_HI_5GBASET_FD_EEE: u32 = 10;
pub(crate) const CAPS_HI_10GBASET_FD_EEE: u32 = 11;
pub(crate) const CAPS_HI_FW_REQUEST: u32 = 12;
pub(crate) const CAPS_HI_PHY_LOG: u32 = 13;
pub(crate) const CAPS_HI_EEE_AUTO_DISABLE_SETTINGS: u32 = 14;
pub(crate) const CAPS_HI_PFC: u32 = 15;
pub(crate) const CAPS_HI_WAKE_ON_LINK: u32 = 16;
pub(crate) const CAPS_HI_CABLE_DIAG: u32 = 17;
pub(crate) const CAPS_HI_TEMPERATURE: u32 = 18;
pub(crate) const CAPS_HI_DOWNSHIFT: u32 = 19;
pub(crate) const CAPS_HI_PTP_AVB_EN_FW2X: u32 = 20;
pub(crate) const CAPS_HI_THERMAL_SHUTDOWN: u32 = 21;
pub(crate) const CAPS_HI_LINK_DROP: u32 = 22;
pub(crate) const CAPS_HI_SLEEP_PROXY: u32 = 23;
pub(crate) const CAPS_HI_WOL: u32 = 24;
pub(crate) const CAPS_HI_MAC_STOP: u32 = 25;
pub(crate) const CAPS_HI_EXT_LOOPBACK: u32 = 26;
pub(crate) const CAPS_HI_INT_LOOPBACK: u32 = 27;
pub(crate) const CAPS_HI_EFUSE_AGENT: u32 = 28;
pub(crate) const CAPS_HI_WOL_TIMER: u32 = 29;
pub(crate) const CAPS_HI_STATISTICS: u32 = 30;
pub(crate) const CAPS_HI_TRANSACTION_ID: u32 = 31;

// 0x36C
// Control register
// enum hw_atl_fw2x_ctrl
pub(crate) const CTRL_RESERVED1: u32 = 0;
pub(crate) const CTRL_RESERVED2: u32 = 1;
pub(crate) const CTRL_RESERVED3: u32 = 2;
pub(crate) const CTRL_PAUSE: u32 = 3;
pub(crate) const CTRL_ASYMMETRIC_PAUSE: u32 = 4;
pub(crate) const CTRL_RESERVED4: u32 = 5;
pub(crate) const CTRL_RESERVED5: u32 = 6;
pub(crate) const CTRL_RESERVED6: u32 = 7;
pub(crate) const CTRL_1GBASET_FD_EEE: u32 = 8;
pub(crate) const CTRL_2P5GBASET_FD_EEE: u32 = 9;
pub(crate) const CTRL_5GBASET_FD_EEE: u32 = 10;
pub(crate) const CTRL_10GBASET_FD_EEE: u32 = 11;
pub(crate) const CTRL_THERMAL_SHUTDOWN: u32 = 12;
pub(crate) const CTRL_PHY_LOGS: u32 = 13;
pub(crate) const CTRL_EEE_AUTO_DISABLE: u32 = 14;
pub(crate) const CTRL_PFC: u32 = 15;
pub(crate) const CTRL_WAKE_ON_LINK: u32 = 16;
pub(crate) const CTRL_CABLE_DIAG: u32 = 17;
pub(crate) const CTRL_TEMPERATURE: u32 = 18;
pub(crate) const CTRL_DOWNSHIFT: u32 = 19;
pub(crate) const CTRL_PTP_AVB: u32 = 20;
pub(crate) const CTRL_RESERVED7: u32 = 21;
pub(crate) const CTRL_LINK_DROP: u32 = 22;
pub(crate) const CTRL_SLEEP_PROXY: u32 = 23;
pub(crate) const CTRL_WOL: u32 = 24;
pub(crate) const CTRL_MAC_STOP: u32 = 25;
pub(crate) const CTRL_EXT_LOOPBACK: u32 = 26;
pub(crate) const CTRL_INT_LOOPBACK: u32 = 27;
pub(crate) const CTRL_RESERVED8: u32 = 28;
pub(crate) const CTRL_WOL_TIMER: u32 = 29;
pub(crate) const CTRL_STATISTICS: u32 = 30;
pub(crate) const CTRL_FORCE_RECONNECT: u32 = 31;

// enum hw_atl_caps_ex
pub(crate) const CAPS_EX_LED_CONTROL: u32 = 0;
pub(crate) const CAPS_EX_LED0_MODE_LO: u32 = 1;
pub(crate) const CAPS_EX_LED0_MODE_HI: u32 = 2;
pub(crate) const CAPS_EX_LED1_MODE_LO: u32 = 3;
pub(crate) const CAPS_EX_LED1_MODE_HI: u32 = 4;
pub(crate) const CAPS_EX_LED2_MODE_LO: u32 = 5;
pub(crate) const CAPS_EX_LED2_MODE_HI: u32 = 6;
pub(crate) const CAPS_EX_RESERVED07: u32 = 7;
pub(crate) const CAPS_EX_RESERVED08: u32 = 8;
pub(crate) const CAPS_EX_RESERVED09: u32 = 9;
pub(crate) const CAPS_EX_RESERVED10: u32 = 10;
pub(crate) const CAPS_EX_RESERVED11: u32 = 11;
pub(crate) const CAPS_EX_RESERVED12: u32 = 12;
pub(crate) const CAPS_EX_RESERVED13: u32 = 13;
pub(crate) const CAPS_EX_RESERVED14: u32 = 14;
pub(crate) const CAPS_EX_RESERVED15: u32 = 15;
pub(crate) const CAPS_EX_PHY_PTP_EN: u32 = 16;
pub(crate) const CAPS_EX_MAC_PTP_EN: u32 = 17;
pub(crate) const CAPS_EX_EXT_CLK_EN: u32 = 18;
pub(crate) const CAPS_EX_SCHED_DMA_EN: u32 = 19;
pub(crate) const CAPS_EX_PTP_GPIO_EN: u32 = 20;
pub(crate) const CAPS_EX_UPDATE_SETTINGS: u32 = 21;
pub(crate) const CAPS_EX_PHY_CTRL_TS_PIN: u32 = 22;
pub(crate) const CAPS_EX_SNR_OPERATING_MARGIN: u32 = 23;
pub(crate) const CAPS_EX_RESERVED24: u32 = 24;
pub(crate) const CAPS_EX_RESERVED25: u32 = 25;
pub(crate) const CAPS_EX_RESERVED26: u32 = 26;
pub(crate) const CAPS_EX_RESERVED27: u32 = 27;
pub(crate) const CAPS_EX_RESERVED28: u32 = 28;
pub(crate) const CAPS_EX_RESERVED29: u32 = 29;
pub(crate) const CAPS_EX_RESERVED30: u32 = 30;
pub(crate) const CAPS_EX_RESERVED31: u32 = 31;

// ---- atlantic/hw_atl/hw_atl_utils.c: file-scope definitions ----------------

pub(crate) const HW_ATL_UCP_0X370_REG: u32 = 0x0370;
pub(crate) const HW_ATL_MIF_CMD: u32 = 0x0200;
pub(crate) const HW_ATL_MIF_ADDR: u32 = 0x0208;
pub(crate) const HW_ATL_MIF_VAL: u32 = 0x020C;
pub(crate) const HW_ATL_MPI_RPC_ADDR: u32 = 0x0334;
pub(crate) const HW_ATL_RPC_CONTROL_ADR: u32 = 0x0338;
pub(crate) const HW_ATL_RPC_STATE_ADR: u32 = 0x033C;
pub(crate) const HW_ATL_MPI_FW_VERSION: u32 = 0x18;
pub(crate) const HW_ATL_MPI_CONTROL_ADR: u32 = 0x0368;
pub(crate) const HW_ATL_MPI_STATE_ADR: u32 = 0x036C;
pub(crate) const HW_ATL_MPI_STATE_MSK: u32 = 0x00FF;
pub(crate) const HW_ATL_MPI_STATE_SHIFT: u32 = 0;
pub(crate) const HW_ATL_MPI_SPEED_MSK: u32 = 0x00FF0000;
pub(crate) const HW_ATL_MPI_SPEED_SHIFT: u32 = 16;
pub(crate) const HW_ATL_MPI_DIRTY_WAKE_MSK: u32 = 0x02000000;
pub(crate) const HW_ATL_MPI_DAISY_CHAIN_STATUS: u32 = 0x704;
pub(crate) const HW_ATL_MPI_BOOT_EXIT_CODE: u32 = 0x388;
pub(crate) const HW_ATL_MAC_PHY_CONTROL: u32 = 0x4000;
pub(crate) const HW_ATL_MAC_PHY_MPI_RESET_BIT: u32 = 0x1D;
pub(crate) const HW_ATL_FW_VER_1X: u32 = 0x01050006;
pub(crate) const HW_ATL_FW_VER_2X: u32 = 0x02000000;
pub(crate) const HW_ATL_FW_VER_3X: u32 = 0x03000000;
pub(crate) const HW_ATL_FW_VER_4X: u32 = 0x04000000;
pub(crate) const FORCE_FLASHLESS: u32 = 0;
// enum mcp_area
pub(crate) const MCP_AREA_CONFIG: u32 = 0x80000000;
pub(crate) const MCP_AREA_SETTINGS: u32 = 0x20000000;

// `hw_atl_utils.c` `static const u32 hw_atl_utils_hw_mac_regs[]`.
pub(crate) const hw_atl_utils_hw_mac_regs: [u32; 88] = [
    0x00005580, 0x00005590, 0x000055B0, 0x000055B4, 0x000055C0, 0x00005B00, 0x00005B04, 0x00005B08,
    0x00005B0C, 0x00005B10, 0x00005B14, 0x00005B18, 0x00005B1C, 0x00005B20, 0x00005B24, 0x00005B28,
    0x00005B2C, 0x00005B30, 0x00005B34, 0x00005B38, 0x00005B3C, 0x00005B40, 0x00005B44, 0x00005B48,
    0x00005B4C, 0x00005B50, 0x00005B54, 0x00005B58, 0x00005B5C, 0x00005B60, 0x00005B64, 0x00005B68,
    0x00005B6C, 0x00005B70, 0x00005B74, 0x00005B78, 0x00005B7C, 0x00007C00, 0x00007C04, 0x00007C08,
    0x00007C0C, 0x00007C10, 0x00007C14, 0x00007C18, 0x00007C1C, 0x00007C20, 0x00007C40, 0x00007C44,
    0x00007C48, 0x00007C4C, 0x00007C50, 0x00007C54, 0x00007C58, 0x00007C5C, 0x00007C60, 0x00007C80,
    0x00007C84, 0x00007C88, 0x00007C8C, 0x00007C90, 0x00007C94, 0x00007C98, 0x00007C9C, 0x00007CA0,
    0x00007CC0, 0x00007CC4, 0x00007CC8, 0x00007CCC, 0x00007CD0, 0x00007CD4, 0x00007CD8, 0x00007CDC,
    0x00007CE0, 0x00000300, 0x00000304, 0x00000308, 0x0000030c, 0x00000310, 0x00000314, 0x00000318,
    0x0000031c, 0x00000360, 0x00000364, 0x00000368, 0x0000036c, 0x00000370, 0x00000374, 0x00006900,
];

// ---- atlantic/hw_atl/hw_atl_utils_fw2x.c: file-scope definitions -----------

pub(crate) const HW_ATL_FW2X_MPI_LED_ADDR: u32 = 0x31c;
pub(crate) const HW_ATL_FW2X_MPI_RPC_ADDR: u32 = 0x334;
pub(crate) const HW_ATL_FW2X_MPI_MBOX_ADDR: u32 = 0x360;
pub(crate) const HW_ATL_FW2X_MPI_EFUSE_ADDR: u32 = 0x364;
pub(crate) const HW_ATL_FW2X_MPI_CONTROL_ADDR: u32 = 0x368;
pub(crate) const HW_ATL_FW2X_MPI_CONTROL2_ADDR: u32 = 0x36C;
pub(crate) const HW_ATL_FW2X_MPI_STATE_ADDR: u32 = 0x370;
pub(crate) const HW_ATL_FW2X_MPI_STATE2_ADDR: u32 = 0x374;
pub(crate) const HW_ATL_FW3X_EXT_CONTROL_ADDR: u32 = 0x378;
pub(crate) const HW_ATL_FW3X_EXT_STATE_ADDR: u32 = 0x37c;
pub(crate) const HW_ATL_FW3X_PTP_ADJ_LSW_ADDR: u32 = 0x50a0;
pub(crate) const HW_ATL_FW3X_PTP_ADJ_MSW_ADDR: u32 = 0x50a4;
pub(crate) const HW_ATL_FW2X_CAP_PAUSE: u32 = 1 << CAPS_HI_PAUSE;
pub(crate) const HW_ATL_FW2X_CAP_ASYM_PAUSE: u32 = 1 << CAPS_HI_ASYMMETRIC_PAUSE;
pub(crate) const HW_ATL_FW2X_CAP_SLEEP_PROXY: u32 = 1 << CAPS_HI_SLEEP_PROXY;
pub(crate) const HW_ATL_FW2X_CAP_WOL: u32 = 1 << CAPS_HI_WOL;
pub(crate) const HW_ATL_FW2X_CTRL_WAKE_ON_LINK: u32 = 1 << CTRL_WAKE_ON_LINK;
pub(crate) const HW_ATL_FW2X_CTRL_SLEEP_PROXY: u32 = 1 << CTRL_SLEEP_PROXY;
pub(crate) const HW_ATL_FW2X_CTRL_WOL: u32 = 1 << CTRL_WOL;
pub(crate) const HW_ATL_FW2X_CTRL_LINK_DROP: u32 = 1 << CTRL_LINK_DROP;
pub(crate) const HW_ATL_FW2X_CTRL_PAUSE: u32 = 1 << CTRL_PAUSE;
pub(crate) const HW_ATL_FW2X_CTRL_TEMPERATURE: u32 = 1 << CTRL_TEMPERATURE;
pub(crate) const HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE: u32 = 1 << CTRL_ASYMMETRIC_PAUSE;
pub(crate) const HW_ATL_FW2X_CTRL_INT_LOOPBACK: u32 = 1 << CTRL_INT_LOOPBACK;
pub(crate) const HW_ATL_FW2X_CTRL_EXT_LOOPBACK: u32 = 1 << CTRL_EXT_LOOPBACK;
pub(crate) const HW_ATL_FW2X_CTRL_DOWNSHIFT: u32 = 1 << CTRL_DOWNSHIFT;
pub(crate) const HW_ATL_FW2X_CTRL_FORCE_RECONNECT: u32 = 1 << CTRL_FORCE_RECONNECT;
pub(crate) const HW_ATL_FW2X_CAP_EEE_1G_MASK: u32 = 1 << CAPS_HI_1000BASET_FD_EEE;
pub(crate) const HW_ATL_FW2X_CAP_EEE_2G5_MASK: u32 = 1 << CAPS_HI_2P5GBASET_FD_EEE;
pub(crate) const HW_ATL_FW2X_CAP_EEE_5G_MASK: u32 = 1 << CAPS_HI_5GBASET_FD_EEE;
pub(crate) const HW_ATL_FW2X_CAP_EEE_10G_MASK: u32 = 1 << CAPS_HI_10GBASET_FD_EEE;
pub(crate) const HW_ATL_FW2X_CAP_MACSEC: u32 = 1 << CAPS_LO_MACSEC;
pub(crate) const HAL_ATLANTIC_WOL_FILTERS_COUNT: u32 = 8;
pub(crate) const HAL_ATLANTIC_UTILS_FW2X_MSG_WOL: u32 = 0x0E;
pub(crate) const HW_ATL_FW_VER_LED: u32 = 0x03010026;
pub(crate) const HW_ATL_FW_VER_MEDIA_CONTROL: u32 = 0x0301005a;

// ---- structures ------------------------------------------------------------

/// `struct hw_atl_txd_s` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_txd_s {
    /// `u64 buf_addr`
    pub(crate) buf_addr: u64,
    /// `u32 ctl`
    pub(crate) ctl: u32,
    /// `u32 ctl2`
    pub(crate) ctl2: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_txd_s>() == 16);

impl Default for hw_atl_txd_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_txd_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        buf_addr: 0,
        ctl: 0,
        ctl2: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            buf_addr: le_get(w, at, 8),
            ctl: le_get(w, at + 8, 4) as u32,
            ctl2: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 8, self.buf_addr);
        le_put(w, at + 8, 4, u64::from(self.ctl));
        le_put(w, at + 12, 4, u64::from(self.ctl2));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_txc_s` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_txc_s {
    /// `u32 rsvd`
    pub(crate) rsvd: u32,
    /// `u32 len`
    pub(crate) len: u32,
    /// `u32 ctl`
    pub(crate) ctl: u32,
    /// `u32 len2`
    pub(crate) len2: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_txc_s>() == 16);

impl Default for hw_atl_txc_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_txc_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        rsvd: 0,
        len: 0,
        ctl: 0,
        len2: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            rsvd: le_get(w, at, 4) as u32,
            len: le_get(w, at + 4, 4) as u32,
            ctl: le_get(w, at + 8, 4) as u32,
            len2: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.rsvd));
        le_put(w, at + 4, 4, u64::from(self.len));
        le_put(w, at + 8, 4, u64::from(self.ctl));
        le_put(w, at + 12, 4, u64::from(self.len2));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_rxd_s` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_rxd_s {
    /// `u64 buf_addr`
    pub(crate) buf_addr: u64,
    /// `u64 hdr_addr`
    pub(crate) hdr_addr: u64,
}

const _: () = assert!(core::mem::size_of::<hw_atl_rxd_s>() == 16);

impl Default for hw_atl_rxd_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_rxd_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        buf_addr: 0,
        hdr_addr: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            buf_addr: le_get(w, at, 8),
            hdr_addr: le_get(w, at + 8, 8),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 8, self.buf_addr);
        le_put(w, at + 8, 8, self.hdr_addr);
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_rxd_wb_s` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_rxd_wb_s {
    /// `u32 type`
    pub(crate) r#type: u32,
    /// `u32 rss_hash`
    pub(crate) rss_hash: u32,
    /// `u16 status`
    pub(crate) status: u16,
    /// `u16 pkt_len`
    pub(crate) pkt_len: u16,
    /// `u16 next_desc_ptr`
    pub(crate) next_desc_ptr: u16,
    /// `__le16 vlan`
    pub(crate) vlan: u16,
}

const _: () = assert!(core::mem::size_of::<hw_atl_rxd_wb_s>() == 16);

impl Default for hw_atl_rxd_wb_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_rxd_wb_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        r#type: 0,
        rss_hash: 0,
        status: 0,
        pkt_len: 0,
        next_desc_ptr: 0,
        vlan: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            r#type: le_get(w, at, 4) as u32,
            rss_hash: le_get(w, at + 4, 4) as u32,
            status: le_get(w, at + 8, 2) as u16,
            pkt_len: le_get(w, at + 10, 2) as u16,
            next_desc_ptr: le_get(w, at + 12, 2) as u16,
            vlan: le_get(w, at + 14, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.r#type));
        le_put(w, at + 4, 4, u64::from(self.rss_hash));
        le_put(w, at + 8, 2, u64::from(self.status));
        le_put(w, at + 10, 2, u64::from(self.pkt_len));
        le_put(w, at + 12, 2, u64::from(self.next_desc_ptr));
        le_put(w, at + 14, 2, u64::from(self.vlan));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_rxd_hwts_wb_s` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_rxd_hwts_wb_s {
    /// `u32 sec_hw`
    pub(crate) sec_hw: u32,
    /// `u32 ns`
    pub(crate) ns: u32,
    /// `u32 sec_lw0`
    pub(crate) sec_lw0: u32,
    /// `u32 sec_lw1`
    pub(crate) sec_lw1: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_rxd_hwts_wb_s>() == 16);

impl Default for hw_atl_rxd_hwts_wb_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_rxd_hwts_wb_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        sec_hw: 0,
        ns: 0,
        sec_lw0: 0,
        sec_lw1: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            sec_hw: le_get(w, at, 4) as u32,
            ns: le_get(w, at + 4, 4) as u32,
            sec_lw0: le_get(w, at + 8, 4) as u32,
            sec_lw1: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.sec_hw));
        le_put(w, at + 4, 4, u64::from(self.ns));
        le_put(w, at + 8, 4, u64::from(self.sec_lw0));
        le_put(w, at + 12, 4, u64::from(self.sec_lw1));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_stats_s` (60 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_stats_s {
    /// `u32 uprc`
    pub(crate) uprc: u32,
    /// `u32 mprc`
    pub(crate) mprc: u32,
    /// `u32 bprc`
    pub(crate) bprc: u32,
    /// `u32 erpt`
    pub(crate) erpt: u32,
    /// `u32 uptc`
    pub(crate) uptc: u32,
    /// `u32 mptc`
    pub(crate) mptc: u32,
    /// `u32 bptc`
    pub(crate) bptc: u32,
    /// `u32 erpr`
    pub(crate) erpr: u32,
    /// `u32 mbtc`
    pub(crate) mbtc: u32,
    /// `u32 bbtc`
    pub(crate) bbtc: u32,
    /// `u32 mbrc`
    pub(crate) mbrc: u32,
    /// `u32 bbrc`
    pub(crate) bbrc: u32,
    /// `u32 ubrc`
    pub(crate) ubrc: u32,
    /// `u32 ubtc`
    pub(crate) ubtc: u32,
    /// `u32 dpc`
    pub(crate) dpc: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_stats_s>() == 60);

impl Default for hw_atl_stats_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_stats_s {
    pub(crate) const SIZE: usize = 60;
    pub(crate) const DWORDS: usize = 15;
    pub(crate) const ZERO: Self = Self {
        uprc: 0,
        mprc: 0,
        bprc: 0,
        erpt: 0,
        uptc: 0,
        mptc: 0,
        bptc: 0,
        erpr: 0,
        mbtc: 0,
        bbtc: 0,
        mbrc: 0,
        bbrc: 0,
        ubrc: 0,
        ubtc: 0,
        dpc: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            uprc: le_get(w, at, 4) as u32,
            mprc: le_get(w, at + 4, 4) as u32,
            bprc: le_get(w, at + 8, 4) as u32,
            erpt: le_get(w, at + 12, 4) as u32,
            uptc: le_get(w, at + 16, 4) as u32,
            mptc: le_get(w, at + 20, 4) as u32,
            bptc: le_get(w, at + 24, 4) as u32,
            erpr: le_get(w, at + 28, 4) as u32,
            mbtc: le_get(w, at + 32, 4) as u32,
            bbtc: le_get(w, at + 36, 4) as u32,
            mbrc: le_get(w, at + 40, 4) as u32,
            bbrc: le_get(w, at + 44, 4) as u32,
            ubrc: le_get(w, at + 48, 4) as u32,
            ubtc: le_get(w, at + 52, 4) as u32,
            dpc: le_get(w, at + 56, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.uprc));
        le_put(w, at + 4, 4, u64::from(self.mprc));
        le_put(w, at + 8, 4, u64::from(self.bprc));
        le_put(w, at + 12, 4, u64::from(self.erpt));
        le_put(w, at + 16, 4, u64::from(self.uptc));
        le_put(w, at + 20, 4, u64::from(self.mptc));
        le_put(w, at + 24, 4, u64::from(self.bptc));
        le_put(w, at + 28, 4, u64::from(self.erpr));
        le_put(w, at + 32, 4, u64::from(self.mbtc));
        le_put(w, at + 36, 4, u64::from(self.bbtc));
        le_put(w, at + 40, 4, u64::from(self.mbrc));
        le_put(w, at + 44, 4, u64::from(self.bbrc));
        le_put(w, at + 48, 4, u64::from(self.ubrc));
        le_put(w, at + 52, 4, u64::from(self.ubtc));
        le_put(w, at + 56, 4, u64::from(self.dpc));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 15] {
        let mut w = [0u32; 15];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct drv_msg_enable_wakeup` (8 bytes), `__packed`: kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct drv_msg_enable_wakeup(pub(crate) [u32; 2]);

const _: () = assert!(core::mem::size_of::<drv_msg_enable_wakeup>() == 8);

impl Default for drv_msg_enable_wakeup {
    fn default() -> Self {
        Self::ZERO
    }
}

impl drv_msg_enable_wakeup {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self([0; 2]);
    /// `pattern_mask` (`u32`)
    pub(crate) const PATTERN_MASK: Field = Field::new(0, 0, 32);
    /// `reason_arp_v4_pkt:1` (`u32`)
    pub(crate) const REASON_ARP_V4_PKT: Field = Field::new(0, 0, 1);
    /// `reason_ipv4_ping_pkt:1` (`u32`)
    pub(crate) const REASON_IPV4_PING_PKT: Field = Field::new(0, 1, 1);
    /// `reason_ipv6_ns_pkt:1` (`u32`)
    pub(crate) const REASON_IPV6_NS_PKT: Field = Field::new(0, 2, 1);
    /// `reason_ipv6_ping_pkt:1` (`u32`)
    pub(crate) const REASON_IPV6_PING_PKT: Field = Field::new(0, 3, 1);
    /// `reason_link_up:1` (`u32`)
    pub(crate) const REASON_LINK_UP: Field = Field::new(0, 4, 1);
    /// `reason_link_down:1` (`u32`)
    pub(crate) const REASON_LINK_DOWN: Field = Field::new(0, 5, 1);
    /// `reason_maximum:1` (`u32`)
    pub(crate) const REASON_MAXIMUM: Field = Field::new(0, 6, 1);
    /// `offload_mask` (`u32`)
    pub(crate) const OFFLOAD_MASK: Field = Field::new(1, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct magic_packet_pattern_s` (6 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct magic_packet_pattern_s {
    /// `u8 mac_addr[6]`
    pub(crate) mac_addr: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<magic_packet_pattern_s>() == 6);

impl Default for magic_packet_pattern_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl magic_packet_pattern_s {
    pub(crate) const SIZE: usize = 6;
    pub(crate) const ZERO: Self = Self { mac_addr: [0; 6] };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            mac_addr: core::array::from_fn(|i0| le_get(w, at + i0, 1) as u8),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let a = self.mac_addr;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + i0, 1, u64::from(*v0));
            }
        }
    }
}

/// `struct drv_msg_wol_add` (22 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct drv_msg_wol_add {
    /// `u32 priority`
    pub(crate) priority: u32,
    /// `u32 packet_type`
    pub(crate) packet_type: u32,
    /// `u32 pattern_id`
    pub(crate) pattern_id: u32,
    /// `u32 next_pattern_offset`
    pub(crate) next_pattern_offset: u32,
    /// `struct magic_packet_pattern_s magic_packet_pattern`
    pub(crate) magic_packet_pattern: magic_packet_pattern_s,
}

const _: () = assert!(core::mem::size_of::<drv_msg_wol_add>() == 22);

impl Default for drv_msg_wol_add {
    fn default() -> Self {
        Self::ZERO
    }
}

impl drv_msg_wol_add {
    pub(crate) const SIZE: usize = 22;
    pub(crate) const ZERO: Self = Self {
        priority: 0,
        packet_type: 0,
        pattern_id: 0,
        next_pattern_offset: 0,
        magic_packet_pattern: magic_packet_pattern_s::ZERO,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            priority: le_get(w, at, 4) as u32,
            packet_type: le_get(w, at + 4, 4) as u32,
            pattern_id: le_get(w, at + 8, 4) as u32,
            next_pattern_offset: le_get(w, at + 12, 4) as u32,
            magic_packet_pattern: magic_packet_pattern_s::from_le(w, at + 16),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.priority));
        le_put(w, at + 4, 4, u64::from(self.packet_type));
        le_put(w, at + 8, 4, u64::from(self.pattern_id));
        le_put(w, at + 12, 4, u64::from(self.next_pattern_offset));
        {
            let v = self.magic_packet_pattern;
            v.put_le(w, at + 16);
        }
    }
}

/// `struct drv_msg_wol_remove` (4 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct drv_msg_wol_remove {
    /// `u32 id`
    pub(crate) id: u32,
}

const _: () = assert!(core::mem::size_of::<drv_msg_wol_remove>() == 4);

impl Default for drv_msg_wol_remove {
    fn default() -> Self {
        Self::ZERO
    }
}

impl drv_msg_wol_remove {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self { id: 0 };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            id: le_get(w, at, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.id));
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

/// `struct hw_atl_utils_mbox_header` (12 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_utils_mbox_header {
    /// `u32 version`
    pub(crate) version: u32,
    /// `u32 transaction_id`
    pub(crate) transaction_id: u32,
    /// `u32 error`
    pub(crate) error: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_utils_mbox_header>() == 12);

impl Default for hw_atl_utils_mbox_header {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_utils_mbox_header {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self {
        version: 0,
        transaction_id: 0,
        error: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            version: le_get(w, at, 4) as u32,
            transaction_id: le_get(w, at + 4, 4) as u32,
            error: le_get(w, at + 8, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.version));
        le_put(w, at + 4, 4, u64::from(self.transaction_id));
        le_put(w, at + 8, 4, u64::from(self.error));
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

/// `struct hw_atl_ptp_offset` (20 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_ptp_offset {
    /// `u16 ingress_100`
    pub(crate) ingress_100: u16,
    /// `u16 egress_100`
    pub(crate) egress_100: u16,
    /// `u16 ingress_1000`
    pub(crate) ingress_1000: u16,
    /// `u16 egress_1000`
    pub(crate) egress_1000: u16,
    /// `u16 ingress_2500`
    pub(crate) ingress_2500: u16,
    /// `u16 egress_2500`
    pub(crate) egress_2500: u16,
    /// `u16 ingress_5000`
    pub(crate) ingress_5000: u16,
    /// `u16 egress_5000`
    pub(crate) egress_5000: u16,
    /// `u16 ingress_10000`
    pub(crate) ingress_10000: u16,
    /// `u16 egress_10000`
    pub(crate) egress_10000: u16,
}

const _: () = assert!(core::mem::size_of::<hw_atl_ptp_offset>() == 20);

impl Default for hw_atl_ptp_offset {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_ptp_offset {
    pub(crate) const SIZE: usize = 20;
    pub(crate) const DWORDS: usize = 5;
    pub(crate) const ZERO: Self = Self {
        ingress_100: 0,
        egress_100: 0,
        ingress_1000: 0,
        egress_1000: 0,
        ingress_2500: 0,
        egress_2500: 0,
        ingress_5000: 0,
        egress_5000: 0,
        ingress_10000: 0,
        egress_10000: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            ingress_100: le_get(w, at, 2) as u16,
            egress_100: le_get(w, at + 2, 2) as u16,
            ingress_1000: le_get(w, at + 4, 2) as u16,
            egress_1000: le_get(w, at + 6, 2) as u16,
            ingress_2500: le_get(w, at + 8, 2) as u16,
            egress_2500: le_get(w, at + 10, 2) as u16,
            ingress_5000: le_get(w, at + 12, 2) as u16,
            egress_5000: le_get(w, at + 14, 2) as u16,
            ingress_10000: le_get(w, at + 16, 2) as u16,
            egress_10000: le_get(w, at + 18, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.ingress_100));
        le_put(w, at + 2, 2, u64::from(self.egress_100));
        le_put(w, at + 4, 2, u64::from(self.ingress_1000));
        le_put(w, at + 6, 2, u64::from(self.egress_1000));
        le_put(w, at + 8, 2, u64::from(self.ingress_2500));
        le_put(w, at + 10, 2, u64::from(self.egress_2500));
        le_put(w, at + 12, 2, u64::from(self.ingress_5000));
        le_put(w, at + 14, 2, u64::from(self.egress_5000));
        le_put(w, at + 16, 2, u64::from(self.ingress_10000));
        le_put(w, at + 18, 2, u64::from(self.egress_10000));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 5] {
        let mut w = [0u32; 5];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_cable_diag` (4 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_cable_diag {
    /// `u8 fault`
    pub(crate) fault: u8,
    /// `u8 distance`
    pub(crate) distance: u8,
    /// `u8 far_distance`
    pub(crate) far_distance: u8,
    /// `u8 reserved`
    pub(crate) reserved: u8,
}

const _: () = assert!(core::mem::size_of::<hw_atl_cable_diag>() == 4);

impl Default for hw_atl_cable_diag {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_cable_diag {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        fault: 0,
        distance: 0,
        far_distance: 0,
        reserved: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            fault: le_get(w, at, 1) as u8,
            distance: le_get(w, at + 1, 1) as u8,
            far_distance: le_get(w, at + 2, 1) as u8,
            reserved: le_get(w, at + 3, 1) as u8,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.fault));
        le_put(w, at + 1, 1, u64::from(self.distance));
        le_put(w, at + 2, 1, u64::from(self.far_distance));
        le_put(w, at + 3, 1, u64::from(self.reserved));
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

/// `struct hw_atl_info` (300 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_info {
    /// `u8 reserved[6]`
    pub(crate) reserved: [u8; 6],
    /// `u16 phy_fault_code`
    pub(crate) phy_fault_code: u16,
    /// `u16 phy_temperature`
    pub(crate) phy_temperature: u16,
    /// `u8 cable_len`
    pub(crate) cable_len: u8,
    /// `u8 reserved1`
    pub(crate) reserved1: u8,
    /// `struct hw_atl_cable_diag cable_diag_data[4]`
    pub(crate) cable_diag_data: [hw_atl_cable_diag; 4],
    /// `struct hw_atl_ptp_offset ptp_offset`
    pub(crate) ptp_offset: hw_atl_ptp_offset,
    /// `u8 reserved2[12]`
    pub(crate) reserved2: [u8; 12],
    /// `u32 caps_lo`
    pub(crate) caps_lo: u32,
    /// `u32 caps_hi`
    pub(crate) caps_hi: u32,
    /// `u32 reserved_datapath`
    pub(crate) reserved_datapath: u32,
    /// `u32 reserved3[7]`
    pub(crate) reserved3: [u32; 7],
    /// `u32 reserved_simpleresp[3]`
    pub(crate) reserved_simpleresp: [u32; 3],
    /// `u32 reserved_linkstat[7]`
    pub(crate) reserved_linkstat: [u32; 7],
    /// `u32 reserved_wakes_count`
    pub(crate) reserved_wakes_count: u32,
    /// `u32 reserved_eee_stat[12]`
    pub(crate) reserved_eee_stat: [u32; 12],
    /// `u32 tx_stuck_cnt`
    pub(crate) tx_stuck_cnt: u32,
    /// `u32 setting_address`
    pub(crate) setting_address: u32,
    /// `u32 setting_length`
    pub(crate) setting_length: u32,
    /// `u32 caps_ex`
    pub(crate) caps_ex: u32,
    /// `enum gpio_pin_function gpio_pin[3]`
    pub(crate) gpio_pin: [u32; 3],
    /// `u32 pcie_aer_dump[18]`
    pub(crate) pcie_aer_dump: [u32; 18],
    /// `u16 snr_margin[4]`
    pub(crate) snr_margin: [u16; 4],
}

const _: () = assert!(core::mem::size_of::<hw_atl_info>() == 300);

impl Default for hw_atl_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_info {
    pub(crate) const SIZE: usize = 300;
    pub(crate) const DWORDS: usize = 75;
    pub(crate) const ZERO: Self = Self {
        reserved: [0; 6],
        phy_fault_code: 0,
        phy_temperature: 0,
        cable_len: 0,
        reserved1: 0,
        cable_diag_data: [hw_atl_cable_diag::ZERO; 4],
        ptp_offset: hw_atl_ptp_offset::ZERO,
        reserved2: [0; 12],
        caps_lo: 0,
        caps_hi: 0,
        reserved_datapath: 0,
        reserved3: [0; 7],
        reserved_simpleresp: [0; 3],
        reserved_linkstat: [0; 7],
        reserved_wakes_count: 0,
        reserved_eee_stat: [0; 12],
        tx_stuck_cnt: 0,
        setting_address: 0,
        setting_length: 0,
        caps_ex: 0,
        gpio_pin: [0; 3],
        pcie_aer_dump: [0; 18],
        snr_margin: [0; 4],
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            reserved: core::array::from_fn(|i0| le_get(w, at + i0, 1) as u8),
            phy_fault_code: le_get(w, at + 6, 2) as u16,
            phy_temperature: le_get(w, at + 8, 2) as u16,
            cable_len: le_get(w, at + 10, 1) as u8,
            reserved1: le_get(w, at + 11, 1) as u8,
            cable_diag_data: core::array::from_fn(|i0| {
                hw_atl_cable_diag::from_le(w, at + 12 + i0 * 4)
            }),
            ptp_offset: hw_atl_ptp_offset::from_le(w, at + 28),
            reserved2: core::array::from_fn(|i0| le_get(w, at + 48 + i0, 1) as u8),
            caps_lo: le_get(w, at + 60, 4) as u32,
            caps_hi: le_get(w, at + 64, 4) as u32,
            reserved_datapath: le_get(w, at + 68, 4) as u32,
            reserved3: core::array::from_fn(|i0| le_get(w, at + 72 + i0 * 4, 4) as u32),
            reserved_simpleresp: core::array::from_fn(|i0| le_get(w, at + 100 + i0 * 4, 4) as u32),
            reserved_linkstat: core::array::from_fn(|i0| le_get(w, at + 112 + i0 * 4, 4) as u32),
            reserved_wakes_count: le_get(w, at + 140, 4) as u32,
            reserved_eee_stat: core::array::from_fn(|i0| le_get(w, at + 144 + i0 * 4, 4) as u32),
            tx_stuck_cnt: le_get(w, at + 192, 4) as u32,
            setting_address: le_get(w, at + 196, 4) as u32,
            setting_length: le_get(w, at + 200, 4) as u32,
            caps_ex: le_get(w, at + 204, 4) as u32,
            gpio_pin: core::array::from_fn(|i0| le_get(w, at + 208 + i0 * 4, 4) as u32),
            pcie_aer_dump: core::array::from_fn(|i0| le_get(w, at + 220 + i0 * 4, 4) as u32),
            snr_margin: core::array::from_fn(|i0| le_get(w, at + 292 + i0 * 2, 2) as u16),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let a = self.reserved;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + i0, 1, u64::from(*v0));
            }
        }
        le_put(w, at + 6, 2, u64::from(self.phy_fault_code));
        le_put(w, at + 8, 2, u64::from(self.phy_temperature));
        le_put(w, at + 10, 1, u64::from(self.cable_len));
        le_put(w, at + 11, 1, u64::from(self.reserved1));
        {
            let a = self.cable_diag_data;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 12 + i0 * 4);
            }
        }
        {
            let v = self.ptp_offset;
            v.put_le(w, at + 28);
        }
        {
            let a = self.reserved2;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 48 + i0, 1, u64::from(*v0));
            }
        }
        le_put(w, at + 60, 4, u64::from(self.caps_lo));
        le_put(w, at + 64, 4, u64::from(self.caps_hi));
        le_put(w, at + 68, 4, u64::from(self.reserved_datapath));
        {
            let a = self.reserved3;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 72 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.reserved_simpleresp;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 100 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.reserved_linkstat;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 112 + i0 * 4, 4, u64::from(*v0));
            }
        }
        le_put(w, at + 140, 4, u64::from(self.reserved_wakes_count));
        {
            let a = self.reserved_eee_stat;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 144 + i0 * 4, 4, u64::from(*v0));
            }
        }
        le_put(w, at + 192, 4, u64::from(self.tx_stuck_cnt));
        le_put(w, at + 196, 4, u64::from(self.setting_address));
        le_put(w, at + 200, 4, u64::from(self.setting_length));
        le_put(w, at + 204, 4, u64::from(self.caps_ex));
        {
            let a = self.gpio_pin;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 208 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.pcie_aer_dump;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 220 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.snr_margin;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 292 + i0 * 2, 2, u64::from(*v0));
            }
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }
}

/// `struct hw_atl_utils_mbox` (372 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_utils_mbox {
    /// `struct hw_atl_utils_mbox_header header`
    pub(crate) header: hw_atl_utils_mbox_header,
    /// `struct hw_atl_stats_s stats`
    pub(crate) stats: hw_atl_stats_s,
    /// `struct hw_atl_info info`
    pub(crate) info: hw_atl_info,
}

const _: () = assert!(core::mem::size_of::<hw_atl_utils_mbox>() == 372);

impl Default for hw_atl_utils_mbox {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_utils_mbox {
    pub(crate) const SIZE: usize = 372;
    pub(crate) const DWORDS: usize = 93;
    pub(crate) const ZERO: Self = Self {
        header: hw_atl_utils_mbox_header::ZERO,
        stats: hw_atl_stats_s::ZERO,
        info: hw_atl_info::ZERO,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            header: hw_atl_utils_mbox_header::from_le(w, at),
            stats: hw_atl_stats_s::from_le(w, at + 12),
            info: hw_atl_info::from_le(w, at + 72),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let v = self.header;
            v.put_le(w, at);
        }
        {
            let v = self.stats;
            v.put_le(w, at + 12);
        }
        {
            let v = self.info;
            v.put_le(w, at + 72);
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }
}

/// `struct offload_ip_info` (20 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct offload_ip_info {
    /// `u8 v4_local_addr_count`
    pub(crate) v4_local_addr_count: u8,
    /// `u8 v4_addr_count`
    pub(crate) v4_addr_count: u8,
    /// `u8 v6_local_addr_count`
    pub(crate) v6_local_addr_count: u8,
    /// `u8 v6_addr_count`
    pub(crate) v6_addr_count: u8,
    /// `u32 v4_addr`
    pub(crate) v4_addr: u32,
    /// `u32 v4_prefix`
    pub(crate) v4_prefix: u32,
    /// `u32 v6_addr`
    pub(crate) v6_addr: u32,
    /// `u32 v6_prefix`
    pub(crate) v6_prefix: u32,
}

const _: () = assert!(core::mem::size_of::<offload_ip_info>() == 20);

impl Default for offload_ip_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl offload_ip_info {
    pub(crate) const SIZE: usize = 20;
    pub(crate) const DWORDS: usize = 5;
    pub(crate) const ZERO: Self = Self {
        v4_local_addr_count: 0,
        v4_addr_count: 0,
        v6_local_addr_count: 0,
        v6_addr_count: 0,
        v4_addr: 0,
        v4_prefix: 0,
        v6_addr: 0,
        v6_prefix: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            v4_local_addr_count: le_get(w, at, 1) as u8,
            v4_addr_count: le_get(w, at + 1, 1) as u8,
            v6_local_addr_count: le_get(w, at + 2, 1) as u8,
            v6_addr_count: le_get(w, at + 3, 1) as u8,
            v4_addr: le_get(w, at + 4, 4) as u32,
            v4_prefix: le_get(w, at + 8, 4) as u32,
            v6_addr: le_get(w, at + 12, 4) as u32,
            v6_prefix: le_get(w, at + 16, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.v4_local_addr_count));
        le_put(w, at + 1, 1, u64::from(self.v4_addr_count));
        le_put(w, at + 2, 1, u64::from(self.v6_local_addr_count));
        le_put(w, at + 3, 1, u64::from(self.v6_addr_count));
        le_put(w, at + 4, 4, u64::from(self.v4_addr));
        le_put(w, at + 8, 4, u64::from(self.v4_prefix));
        le_put(w, at + 12, 4, u64::from(self.v6_addr));
        le_put(w, at + 16, 4, u64::from(self.v6_prefix));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 5] {
        let mut w = [0u32; 5];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct offload_port_info` (12 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct offload_port_info {
    /// `u16 udp_port_count`
    pub(crate) udp_port_count: u16,
    /// `u16 tcp_port_count`
    pub(crate) tcp_port_count: u16,
    /// `u32 udp_port`
    pub(crate) udp_port: u32,
    /// `u32 tcp_port`
    pub(crate) tcp_port: u32,
}

const _: () = assert!(core::mem::size_of::<offload_port_info>() == 12);

impl Default for offload_port_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl offload_port_info {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self {
        udp_port_count: 0,
        tcp_port_count: 0,
        udp_port: 0,
        tcp_port: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            udp_port_count: le_get(w, at, 2) as u16,
            tcp_port_count: le_get(w, at + 2, 2) as u16,
            udp_port: le_get(w, at + 4, 4) as u32,
            tcp_port: le_get(w, at + 8, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.udp_port_count));
        le_put(w, at + 2, 2, u64::from(self.tcp_port_count));
        le_put(w, at + 4, 4, u64::from(self.udp_port));
        le_put(w, at + 8, 4, u64::from(self.tcp_port));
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

/// `struct offload_ka_info` (20 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct offload_ka_info {
    /// `u16 v4_ka_count`
    pub(crate) v4_ka_count: u16,
    /// `u16 v6_ka_count`
    pub(crate) v6_ka_count: u16,
    /// `u32 retry_count`
    pub(crate) retry_count: u32,
    /// `u32 retry_interval`
    pub(crate) retry_interval: u32,
    /// `u32 v4_ka`
    pub(crate) v4_ka: u32,
    /// `u32 v6_ka`
    pub(crate) v6_ka: u32,
}

const _: () = assert!(core::mem::size_of::<offload_ka_info>() == 20);

impl Default for offload_ka_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl offload_ka_info {
    pub(crate) const SIZE: usize = 20;
    pub(crate) const DWORDS: usize = 5;
    pub(crate) const ZERO: Self = Self {
        v4_ka_count: 0,
        v6_ka_count: 0,
        retry_count: 0,
        retry_interval: 0,
        v4_ka: 0,
        v6_ka: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            v4_ka_count: le_get(w, at, 2) as u16,
            v6_ka_count: le_get(w, at + 2, 2) as u16,
            retry_count: le_get(w, at + 4, 4) as u32,
            retry_interval: le_get(w, at + 8, 4) as u32,
            v4_ka: le_get(w, at + 12, 4) as u32,
            v6_ka: le_get(w, at + 16, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.v4_ka_count));
        le_put(w, at + 2, 2, u64::from(self.v6_ka_count));
        le_put(w, at + 4, 4, u64::from(self.retry_count));
        le_put(w, at + 8, 4, u64::from(self.retry_interval));
        le_put(w, at + 12, 4, u64::from(self.v4_ka));
        le_put(w, at + 16, 4, u64::from(self.v6_ka));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 5] {
        let mut w = [0u32; 5];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct offload_rr_info` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct offload_rr_info {
    /// `u32 rr_count`
    pub(crate) rr_count: u32,
    /// `u32 rr_buf_len`
    pub(crate) rr_buf_len: u32,
    /// `u32 rr_id_x`
    pub(crate) rr_id_x: u32,
    /// `u32 rr_buf`
    pub(crate) rr_buf: u32,
}

const _: () = assert!(core::mem::size_of::<offload_rr_info>() == 16);

impl Default for offload_rr_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl offload_rr_info {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        rr_count: 0,
        rr_buf_len: 0,
        rr_id_x: 0,
        rr_buf: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            rr_count: le_get(w, at, 4) as u32,
            rr_buf_len: le_get(w, at + 4, 4) as u32,
            rr_id_x: le_get(w, at + 8, 4) as u32,
            rr_buf: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.rr_count));
        le_put(w, at + 4, 4, u64::from(self.rr_buf_len));
        le_put(w, at + 8, 4, u64::from(self.rr_id_x));
        le_put(w, at + 12, 4, u64::from(self.rr_buf));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct offload_info` (84 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct offload_info {
    /// `u32 version`
    pub(crate) version: u32,
    /// `u32 len`
    pub(crate) len: u32,
    /// `u8 mac_addr[6]`
    pub(crate) mac_addr: [u8; 6],
    /// `u8 reserved[2]`
    pub(crate) reserved: [u8; 2],
    /// `struct offload_ip_info ips`
    pub(crate) ips: offload_ip_info,
    /// `struct offload_port_info ports`
    pub(crate) ports: offload_port_info,
    /// `struct offload_ka_info kas`
    pub(crate) kas: offload_ka_info,
    /// `struct offload_rr_info rrs`
    pub(crate) rrs: offload_rr_info,
}

const _: () = assert!(core::mem::size_of::<offload_info>() == 84);

impl Default for offload_info {
    fn default() -> Self {
        Self::ZERO
    }
}

impl offload_info {
    pub(crate) const SIZE: usize = 84;
    pub(crate) const DWORDS: usize = 21;
    pub(crate) const ZERO: Self = Self {
        version: 0,
        len: 0,
        mac_addr: [0; 6],
        reserved: [0; 2],
        ips: offload_ip_info::ZERO,
        ports: offload_port_info::ZERO,
        kas: offload_ka_info::ZERO,
        rrs: offload_rr_info::ZERO,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            version: le_get(w, at, 4) as u32,
            len: le_get(w, at + 4, 4) as u32,
            mac_addr: core::array::from_fn(|i0| le_get(w, at + 8 + i0, 1) as u8),
            reserved: core::array::from_fn(|i0| le_get(w, at + 14 + i0, 1) as u8),
            ips: offload_ip_info::from_le(w, at + 16),
            ports: offload_port_info::from_le(w, at + 36),
            kas: offload_ka_info::from_le(w, at + 48),
            rrs: offload_rr_info::from_le(w, at + 68),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.version));
        le_put(w, at + 4, 4, u64::from(self.len));
        {
            let a = self.mac_addr;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 8 + i0, 1, u64::from(*v0));
            }
        }
        {
            let a = self.reserved;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 14 + i0, 1, u64::from(*v0));
            }
        }
        {
            let v = self.ips;
            v.put_le(w, at + 16);
        }
        {
            let v = self.ports;
            v.put_le(w, at + 36);
        }
        {
            let v = self.kas;
            v.put_le(w, at + 48);
        }
        {
            let v = self.rrs;
            v.put_le(w, at + 68);
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 21] {
        let mut w = [0u32; 21];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_atl_utils_fw_rpc` (88 bytes), `__packed`: kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct hw_atl_utils_fw_rpc(pub(crate) [u32; 22]);

const _: () = assert!(core::mem::size_of::<hw_atl_utils_fw_rpc>() == 88);

impl Default for hw_atl_utils_fw_rpc {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_utils_fw_rpc {
    pub(crate) const SIZE: usize = 88;
    pub(crate) const DWORDS: usize = 22;
    pub(crate) const ZERO: Self = Self([0; 22]);
    /// `msg_id` (`u32`)
    pub(crate) const MSG_ID: Field = Field::new(0, 0, 32);
    /// `msg_wol_add.priority` (`u32`)
    pub(crate) const MSG_WOL_ADD_PRIORITY: Field = Field::new(1, 0, 32);
    /// `msg_wol_add.packet_type` (`u32`)
    pub(crate) const MSG_WOL_ADD_PACKET_TYPE: Field = Field::new(2, 0, 32);
    /// `msg_wol_add.pattern_id` (`u32`)
    pub(crate) const MSG_WOL_ADD_PATTERN_ID: Field = Field::new(3, 0, 32);
    /// `msg_wol_add.next_pattern_offset` (`u32`)
    pub(crate) const MSG_WOL_ADD_NEXT_PATTERN_OFFSET: Field = Field::new(4, 0, 32);
    pub(crate) const MSG_WOL_ADD_MAGIC_PACKET_PATTERN_MAC_ADDR_LEN: u32 = 6;
    pub(crate) const MSG_WOL_ADD_MAGIC_PACKET_PATTERN_MAC_ADDR_STRIDE: u32 = 8; // bits
    /// `msg_wol_add.magic_packet_pattern.mac_addr[i]` (`u8`)
    pub(crate) const MSG_WOL_ADD_MAGIC_PACKET_PATTERN_MAC_ADDR: Field = Field::new(5, 0, 8);
    /// `msg_wol_remove.id` (`u32`)
    pub(crate) const MSG_WOL_REMOVE_ID: Field = Field::new(1, 0, 32);
    /// `msg_enable_wakeup.pattern_mask` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_PATTERN_MASK: Field = Field::new(1, 0, 32);
    /// `msg_enable_wakeup.reason_arp_v4_pkt:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_ARP_V4_PKT: Field = Field::new(1, 0, 1);
    /// `msg_enable_wakeup.reason_ipv4_ping_pkt:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_IPV4_PING_PKT: Field = Field::new(1, 1, 1);
    /// `msg_enable_wakeup.reason_ipv6_ns_pkt:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_IPV6_NS_PKT: Field = Field::new(1, 2, 1);
    /// `msg_enable_wakeup.reason_ipv6_ping_pkt:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_IPV6_PING_PKT: Field = Field::new(1, 3, 1);
    /// `msg_enable_wakeup.reason_link_up:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_LINK_UP: Field = Field::new(1, 4, 1);
    /// `msg_enable_wakeup.reason_link_down:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_LINK_DOWN: Field = Field::new(1, 5, 1);
    /// `msg_enable_wakeup.reason_maximum:1` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_REASON_MAXIMUM: Field = Field::new(1, 6, 1);
    /// `msg_enable_wakeup.offload_mask` (`u32`)
    pub(crate) const MSG_ENABLE_WAKEUP_OFFLOAD_MASK: Field = Field::new(2, 0, 32);
    /// `fw2x_offloads.version` (`u32`)
    pub(crate) const FW2X_OFFLOADS_VERSION: Field = Field::new(1, 0, 32);
    /// `fw2x_offloads.len` (`u32`)
    pub(crate) const FW2X_OFFLOADS_LEN: Field = Field::new(2, 0, 32);
    pub(crate) const FW2X_OFFLOADS_MAC_ADDR_LEN: u32 = 6;
    pub(crate) const FW2X_OFFLOADS_MAC_ADDR_STRIDE: u32 = 8; // bits
    /// `fw2x_offloads.mac_addr[i]` (`u8`)
    pub(crate) const FW2X_OFFLOADS_MAC_ADDR: Field = Field::new(3, 0, 8);
    pub(crate) const FW2X_OFFLOADS_RESERVED_LEN: u32 = 2;
    pub(crate) const FW2X_OFFLOADS_RESERVED_STRIDE: u32 = 8; // bits
    /// `fw2x_offloads.reserved[i]` (`u8`)
    pub(crate) const FW2X_OFFLOADS_RESERVED: Field = Field::new(4, 16, 8);
    /// `fw2x_offloads.ips.v4_local_addr_count` (`u8`)
    pub(crate) const FW2X_OFFLOADS_IPS_V4_LOCAL_ADDR_COUNT: Field = Field::new(5, 0, 8);
    /// `fw2x_offloads.ips.v4_addr_count` (`u8`)
    pub(crate) const FW2X_OFFLOADS_IPS_V4_ADDR_COUNT: Field = Field::new(5, 8, 8);
    /// `fw2x_offloads.ips.v6_local_addr_count` (`u8`)
    pub(crate) const FW2X_OFFLOADS_IPS_V6_LOCAL_ADDR_COUNT: Field = Field::new(5, 16, 8);
    /// `fw2x_offloads.ips.v6_addr_count` (`u8`)
    pub(crate) const FW2X_OFFLOADS_IPS_V6_ADDR_COUNT: Field = Field::new(5, 24, 8);
    /// `fw2x_offloads.ips.v4_addr` (`u32`)
    pub(crate) const FW2X_OFFLOADS_IPS_V4_ADDR: Field = Field::new(6, 0, 32);
    /// `fw2x_offloads.ips.v4_prefix` (`u32`)
    pub(crate) const FW2X_OFFLOADS_IPS_V4_PREFIX: Field = Field::new(7, 0, 32);
    /// `fw2x_offloads.ips.v6_addr` (`u32`)
    pub(crate) const FW2X_OFFLOADS_IPS_V6_ADDR: Field = Field::new(8, 0, 32);
    /// `fw2x_offloads.ips.v6_prefix` (`u32`)
    pub(crate) const FW2X_OFFLOADS_IPS_V6_PREFIX: Field = Field::new(9, 0, 32);
    /// `fw2x_offloads.ports.udp_port_count` (`u16`)
    pub(crate) const FW2X_OFFLOADS_PORTS_UDP_PORT_COUNT: Field = Field::new(10, 0, 16);
    /// `fw2x_offloads.ports.tcp_port_count` (`u16`)
    pub(crate) const FW2X_OFFLOADS_PORTS_TCP_PORT_COUNT: Field = Field::new(10, 16, 16);
    /// `fw2x_offloads.ports.udp_port` (`u32`)
    pub(crate) const FW2X_OFFLOADS_PORTS_UDP_PORT: Field = Field::new(11, 0, 32);
    /// `fw2x_offloads.ports.tcp_port` (`u32`)
    pub(crate) const FW2X_OFFLOADS_PORTS_TCP_PORT: Field = Field::new(12, 0, 32);
    /// `fw2x_offloads.kas.v4_ka_count` (`u16`)
    pub(crate) const FW2X_OFFLOADS_KAS_V4_KA_COUNT: Field = Field::new(13, 0, 16);
    /// `fw2x_offloads.kas.v6_ka_count` (`u16`)
    pub(crate) const FW2X_OFFLOADS_KAS_V6_KA_COUNT: Field = Field::new(13, 16, 16);
    /// `fw2x_offloads.kas.retry_count` (`u32`)
    pub(crate) const FW2X_OFFLOADS_KAS_RETRY_COUNT: Field = Field::new(14, 0, 32);
    /// `fw2x_offloads.kas.retry_interval` (`u32`)
    pub(crate) const FW2X_OFFLOADS_KAS_RETRY_INTERVAL: Field = Field::new(15, 0, 32);
    /// `fw2x_offloads.kas.v4_ka` (`u32`)
    pub(crate) const FW2X_OFFLOADS_KAS_V4_KA: Field = Field::new(16, 0, 32);
    /// `fw2x_offloads.kas.v6_ka` (`u32`)
    pub(crate) const FW2X_OFFLOADS_KAS_V6_KA: Field = Field::new(17, 0, 32);
    /// `fw2x_offloads.rrs.rr_count` (`u32`)
    pub(crate) const FW2X_OFFLOADS_RRS_RR_COUNT: Field = Field::new(18, 0, 32);
    /// `fw2x_offloads.rrs.rr_buf_len` (`u32`)
    pub(crate) const FW2X_OFFLOADS_RRS_RR_BUF_LEN: Field = Field::new(19, 0, 32);
    /// `fw2x_offloads.rrs.rr_id_x` (`u32`)
    pub(crate) const FW2X_OFFLOADS_RRS_RR_ID_X: Field = Field::new(20, 0, 32);
    /// `fw2x_offloads.rrs.rr_buf` (`u32`)
    pub(crate) const FW2X_OFFLOADS_RRS_RR_BUF: Field = Field::new(21, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Member `msg_wol_add` (byte 4).
    pub(crate) fn msg_wol_add(&self) -> drv_msg_wol_add {
        drv_msg_wol_add::from_le(&self.0, 4)
    }

    pub(crate) fn set_msg_wol_add(&mut self, v: &drv_msg_wol_add) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `msg_wol_remove` (byte 4).
    pub(crate) fn msg_wol_remove(&self) -> drv_msg_wol_remove {
        drv_msg_wol_remove::from_le(&self.0, 4)
    }

    pub(crate) fn set_msg_wol_remove(&mut self, v: &drv_msg_wol_remove) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `msg_enable_wakeup` (byte 4).
    pub(crate) fn msg_enable_wakeup(&self) -> drv_msg_enable_wakeup {
        drv_msg_enable_wakeup::from_le(&self.0, 4)
    }

    pub(crate) fn set_msg_enable_wakeup(&mut self, v: &drv_msg_enable_wakeup) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `fw2x_offloads` (byte 4).
    pub(crate) fn fw2x_offloads(&self) -> offload_info {
        offload_info::from_le(&self.0, 4)
    }

    pub(crate) fn set_fw2x_offloads(&mut self, v: &offload_info) {
        v.put_le(&mut self.0, 4)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct hw_fw_request_ptp_gpio_ctrl` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_fw_request_ptp_gpio_ctrl {
    /// `u32 index`
    pub(crate) index: u32,
    /// `u32 period`
    pub(crate) period: u32,
    /// `u64 start`
    pub(crate) start: u64,
}

const _: () = assert!(core::mem::size_of::<hw_fw_request_ptp_gpio_ctrl>() == 16);

impl Default for hw_fw_request_ptp_gpio_ctrl {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_fw_request_ptp_gpio_ctrl {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        index: 0,
        period: 0,
        start: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            index: le_get(w, at, 4) as u32,
            period: le_get(w, at + 4, 4) as u32,
            start: le_get(w, at + 8, 8),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.index));
        le_put(w, at + 4, 4, u64::from(self.period));
        le_put(w, at + 8, 8, self.start);
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_fw_request_ptp_adj_freq` (24 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_fw_request_ptp_adj_freq {
    /// `u32 ns_mac`
    pub(crate) ns_mac: u32,
    /// `u32 fns_mac`
    pub(crate) fns_mac: u32,
    /// `u32 ns_phy`
    pub(crate) ns_phy: u32,
    /// `u32 fns_phy`
    pub(crate) fns_phy: u32,
    /// `u32 mac_ns_adj`
    pub(crate) mac_ns_adj: u32,
    /// `u32 mac_fns_adj`
    pub(crate) mac_fns_adj: u32,
}

const _: () = assert!(core::mem::size_of::<hw_fw_request_ptp_adj_freq>() == 24);

impl Default for hw_fw_request_ptp_adj_freq {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_fw_request_ptp_adj_freq {
    pub(crate) const SIZE: usize = 24;
    pub(crate) const DWORDS: usize = 6;
    pub(crate) const ZERO: Self = Self {
        ns_mac: 0,
        fns_mac: 0,
        ns_phy: 0,
        fns_phy: 0,
        mac_ns_adj: 0,
        mac_fns_adj: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            ns_mac: le_get(w, at, 4) as u32,
            fns_mac: le_get(w, at + 4, 4) as u32,
            ns_phy: le_get(w, at + 8, 4) as u32,
            fns_phy: le_get(w, at + 12, 4) as u32,
            mac_ns_adj: le_get(w, at + 16, 4) as u32,
            mac_fns_adj: le_get(w, at + 20, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.ns_mac));
        le_put(w, at + 4, 4, u64::from(self.fns_mac));
        le_put(w, at + 8, 4, u64::from(self.ns_phy));
        le_put(w, at + 12, 4, u64::from(self.fns_phy));
        le_put(w, at + 16, 4, u64::from(self.mac_ns_adj));
        le_put(w, at + 20, 4, u64::from(self.mac_fns_adj));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 6] {
        let mut w = [0u32; 6];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct hw_fw_request_ptp_adj_clock` (12 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_fw_request_ptp_adj_clock {
    /// `u32 ns`
    pub(crate) ns: u32,
    /// `u32 sec`
    pub(crate) sec: u32,
    /// `int sign`
    pub(crate) sign: i32,
}

const _: () = assert!(core::mem::size_of::<hw_fw_request_ptp_adj_clock>() == 12);

impl Default for hw_fw_request_ptp_adj_clock {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_fw_request_ptp_adj_clock {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self {
        ns: 0,
        sec: 0,
        sign: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            ns: le_get(w, at, 4) as u32,
            sec: le_get(w, at + 4, 4) as u32,
            sign: le_get(w, at + 8, 4) as i32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.ns));
        le_put(w, at + 4, 4, u64::from(self.sec));
        le_put(w, at + 8, 4, self.sign as u64);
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

/// `struct hw_fw_request_iface` (28 bytes), `__packed`: kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct hw_fw_request_iface(pub(crate) [u32; 7]);

const _: () = assert!(core::mem::size_of::<hw_fw_request_iface>() == 28);

impl Default for hw_fw_request_iface {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_fw_request_iface {
    pub(crate) const SIZE: usize = 28;
    pub(crate) const DWORDS: usize = 7;
    pub(crate) const ZERO: Self = Self([0; 7]);
    /// `msg_id` (`u32`)
    pub(crate) const MSG_ID: Field = Field::new(0, 0, 32);
    /// `ptp_gpio_ctrl.index` (`u32`)
    pub(crate) const PTP_GPIO_CTRL_INDEX: Field = Field::new(1, 0, 32);
    /// `ptp_gpio_ctrl.period` (`u32`)
    pub(crate) const PTP_GPIO_CTRL_PERIOD: Field = Field::new(2, 0, 32);
    /// `ptp_gpio_ctrl.start` (`u64`)
    pub(crate) const PTP_GPIO_CTRL_START: Field = Field::new(3, 0, 64);
    /// `ptp_adj_freq.ns_mac` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_NS_MAC: Field = Field::new(1, 0, 32);
    /// `ptp_adj_freq.fns_mac` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_FNS_MAC: Field = Field::new(2, 0, 32);
    /// `ptp_adj_freq.ns_phy` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_NS_PHY: Field = Field::new(3, 0, 32);
    /// `ptp_adj_freq.fns_phy` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_FNS_PHY: Field = Field::new(4, 0, 32);
    /// `ptp_adj_freq.mac_ns_adj` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_MAC_NS_ADJ: Field = Field::new(5, 0, 32);
    /// `ptp_adj_freq.mac_fns_adj` (`u32`)
    pub(crate) const PTP_ADJ_FREQ_MAC_FNS_ADJ: Field = Field::new(6, 0, 32);
    /// `ptp_adj_clock.ns` (`u32`)
    pub(crate) const PTP_ADJ_CLOCK_NS: Field = Field::new(1, 0, 32);
    /// `ptp_adj_clock.sec` (`u32`)
    pub(crate) const PTP_ADJ_CLOCK_SEC: Field = Field::new(2, 0, 32);
    /// `ptp_adj_clock.sign` (`int`)
    pub(crate) const PTP_ADJ_CLOCK_SIGN: Field = Field::new(3, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    pub(crate) const fn get64(&self, f: Field) -> u64 {
        f.get64(&self.0)
    }

    pub(crate) fn set64(&mut self, f: Field, v: u64) {
        f.set64(&mut self.0, v)
    }

    /// Member `ptp_gpio_ctrl` (byte 4).
    pub(crate) fn ptp_gpio_ctrl(&self) -> hw_fw_request_ptp_gpio_ctrl {
        hw_fw_request_ptp_gpio_ctrl::from_le(&self.0, 4)
    }

    pub(crate) fn set_ptp_gpio_ctrl(&mut self, v: &hw_fw_request_ptp_gpio_ctrl) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `ptp_adj_freq` (byte 4).
    pub(crate) fn ptp_adj_freq(&self) -> hw_fw_request_ptp_adj_freq {
        hw_fw_request_ptp_adj_freq::from_le(&self.0, 4)
    }

    pub(crate) fn set_ptp_adj_freq(&mut self, v: &hw_fw_request_ptp_adj_freq) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `ptp_adj_clock` (byte 4).
    pub(crate) fn ptp_adj_clock(&self) -> hw_fw_request_ptp_adj_clock {
        hw_fw_request_ptp_adj_clock::from_le(&self.0, 4)
    }

    pub(crate) fn set_ptp_adj_clock(&mut self, v: &hw_fw_request_ptp_adj_clock) {
        v.put_le(&mut self.0, 4)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct hw_atl_utils_settings` (156 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl_utils_settings {
    /// `u32 mtu`
    pub(crate) mtu: u32,
    /// `u32 downshift_retry_count`
    pub(crate) downshift_retry_count: u32,
    /// `u32 link_pause_frame_quanta_100m`
    pub(crate) link_pause_frame_quanta_100m: u32,
    /// `u32 link_pause_frame_threshold_100m`
    pub(crate) link_pause_frame_threshold_100m: u32,
    /// `u32 link_pause_frame_quanta_1g`
    pub(crate) link_pause_frame_quanta_1g: u32,
    /// `u32 link_pause_frame_threshold_1g`
    pub(crate) link_pause_frame_threshold_1g: u32,
    /// `u32 link_pause_frame_quanta_2p5g`
    pub(crate) link_pause_frame_quanta_2p5g: u32,
    /// `u32 link_pause_frame_threshold_2p5g`
    pub(crate) link_pause_frame_threshold_2p5g: u32,
    /// `u32 link_pause_frame_quanta_5g`
    pub(crate) link_pause_frame_quanta_5g: u32,
    /// `u32 link_pause_frame_threshold_5g`
    pub(crate) link_pause_frame_threshold_5g: u32,
    /// `u32 link_pause_frame_quanta_10g`
    pub(crate) link_pause_frame_quanta_10g: u32,
    /// `u32 link_pause_frame_threshold_10g`
    pub(crate) link_pause_frame_threshold_10g: u32,
    /// `u32 pfc_quanta_class_0`
    pub(crate) pfc_quanta_class_0: u32,
    /// `u32 pfc_threshold_class_0`
    pub(crate) pfc_threshold_class_0: u32,
    /// `u32 pfc_quanta_class_1`
    pub(crate) pfc_quanta_class_1: u32,
    /// `u32 pfc_threshold_class_1`
    pub(crate) pfc_threshold_class_1: u32,
    /// `u32 pfc_quanta_class_2`
    pub(crate) pfc_quanta_class_2: u32,
    /// `u32 pfc_threshold_class_2`
    pub(crate) pfc_threshold_class_2: u32,
    /// `u32 pfc_quanta_class_3`
    pub(crate) pfc_quanta_class_3: u32,
    /// `u32 pfc_threshold_class_3`
    pub(crate) pfc_threshold_class_3: u32,
    /// `u32 pfc_quanta_class_4`
    pub(crate) pfc_quanta_class_4: u32,
    /// `u32 pfc_threshold_class_4`
    pub(crate) pfc_threshold_class_4: u32,
    /// `u32 pfc_quanta_class_5`
    pub(crate) pfc_quanta_class_5: u32,
    /// `u32 pfc_threshold_class_5`
    pub(crate) pfc_threshold_class_5: u32,
    /// `u32 pfc_quanta_class_6`
    pub(crate) pfc_quanta_class_6: u32,
    /// `u32 pfc_threshold_class_6`
    pub(crate) pfc_threshold_class_6: u32,
    /// `u32 pfc_quanta_class_7`
    pub(crate) pfc_quanta_class_7: u32,
    /// `u32 pfc_threshold_class_7`
    pub(crate) pfc_threshold_class_7: u32,
    /// `u32 eee_link_down_timeout`
    pub(crate) eee_link_down_timeout: u32,
    /// `u32 eee_link_up_timeout`
    pub(crate) eee_link_up_timeout: u32,
    /// `u32 eee_max_link_drops`
    pub(crate) eee_max_link_drops: u32,
    /// `u32 eee_rates_mask`
    pub(crate) eee_rates_mask: u32,
    /// `u32 wake_timer`
    pub(crate) wake_timer: u32,
    /// `u32 thermal_shutdown_off_temp`
    pub(crate) thermal_shutdown_off_temp: u32,
    /// `u32 thermal_shutdown_warning_temp`
    pub(crate) thermal_shutdown_warning_temp: u32,
    /// `u32 thermal_shutdown_cold_temp`
    pub(crate) thermal_shutdown_cold_temp: u32,
    /// `u32 msm_options`
    pub(crate) msm_options: u32,
    /// `u32 dac_cable_serdes_modes`
    pub(crate) dac_cable_serdes_modes: u32,
    /// `u32 media_detect`
    pub(crate) media_detect: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl_utils_settings>() == 156);

impl Default for hw_atl_utils_settings {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl_utils_settings {
    pub(crate) const SIZE: usize = 156;
    pub(crate) const DWORDS: usize = 39;
    pub(crate) const ZERO: Self = Self {
        mtu: 0,
        downshift_retry_count: 0,
        link_pause_frame_quanta_100m: 0,
        link_pause_frame_threshold_100m: 0,
        link_pause_frame_quanta_1g: 0,
        link_pause_frame_threshold_1g: 0,
        link_pause_frame_quanta_2p5g: 0,
        link_pause_frame_threshold_2p5g: 0,
        link_pause_frame_quanta_5g: 0,
        link_pause_frame_threshold_5g: 0,
        link_pause_frame_quanta_10g: 0,
        link_pause_frame_threshold_10g: 0,
        pfc_quanta_class_0: 0,
        pfc_threshold_class_0: 0,
        pfc_quanta_class_1: 0,
        pfc_threshold_class_1: 0,
        pfc_quanta_class_2: 0,
        pfc_threshold_class_2: 0,
        pfc_quanta_class_3: 0,
        pfc_threshold_class_3: 0,
        pfc_quanta_class_4: 0,
        pfc_threshold_class_4: 0,
        pfc_quanta_class_5: 0,
        pfc_threshold_class_5: 0,
        pfc_quanta_class_6: 0,
        pfc_threshold_class_6: 0,
        pfc_quanta_class_7: 0,
        pfc_threshold_class_7: 0,
        eee_link_down_timeout: 0,
        eee_link_up_timeout: 0,
        eee_max_link_drops: 0,
        eee_rates_mask: 0,
        wake_timer: 0,
        thermal_shutdown_off_temp: 0,
        thermal_shutdown_warning_temp: 0,
        thermal_shutdown_cold_temp: 0,
        msm_options: 0,
        dac_cable_serdes_modes: 0,
        media_detect: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            mtu: le_get(w, at, 4) as u32,
            downshift_retry_count: le_get(w, at + 4, 4) as u32,
            link_pause_frame_quanta_100m: le_get(w, at + 8, 4) as u32,
            link_pause_frame_threshold_100m: le_get(w, at + 12, 4) as u32,
            link_pause_frame_quanta_1g: le_get(w, at + 16, 4) as u32,
            link_pause_frame_threshold_1g: le_get(w, at + 20, 4) as u32,
            link_pause_frame_quanta_2p5g: le_get(w, at + 24, 4) as u32,
            link_pause_frame_threshold_2p5g: le_get(w, at + 28, 4) as u32,
            link_pause_frame_quanta_5g: le_get(w, at + 32, 4) as u32,
            link_pause_frame_threshold_5g: le_get(w, at + 36, 4) as u32,
            link_pause_frame_quanta_10g: le_get(w, at + 40, 4) as u32,
            link_pause_frame_threshold_10g: le_get(w, at + 44, 4) as u32,
            pfc_quanta_class_0: le_get(w, at + 48, 4) as u32,
            pfc_threshold_class_0: le_get(w, at + 52, 4) as u32,
            pfc_quanta_class_1: le_get(w, at + 56, 4) as u32,
            pfc_threshold_class_1: le_get(w, at + 60, 4) as u32,
            pfc_quanta_class_2: le_get(w, at + 64, 4) as u32,
            pfc_threshold_class_2: le_get(w, at + 68, 4) as u32,
            pfc_quanta_class_3: le_get(w, at + 72, 4) as u32,
            pfc_threshold_class_3: le_get(w, at + 76, 4) as u32,
            pfc_quanta_class_4: le_get(w, at + 80, 4) as u32,
            pfc_threshold_class_4: le_get(w, at + 84, 4) as u32,
            pfc_quanta_class_5: le_get(w, at + 88, 4) as u32,
            pfc_threshold_class_5: le_get(w, at + 92, 4) as u32,
            pfc_quanta_class_6: le_get(w, at + 96, 4) as u32,
            pfc_threshold_class_6: le_get(w, at + 100, 4) as u32,
            pfc_quanta_class_7: le_get(w, at + 104, 4) as u32,
            pfc_threshold_class_7: le_get(w, at + 108, 4) as u32,
            eee_link_down_timeout: le_get(w, at + 112, 4) as u32,
            eee_link_up_timeout: le_get(w, at + 116, 4) as u32,
            eee_max_link_drops: le_get(w, at + 120, 4) as u32,
            eee_rates_mask: le_get(w, at + 124, 4) as u32,
            wake_timer: le_get(w, at + 128, 4) as u32,
            thermal_shutdown_off_temp: le_get(w, at + 132, 4) as u32,
            thermal_shutdown_warning_temp: le_get(w, at + 136, 4) as u32,
            thermal_shutdown_cold_temp: le_get(w, at + 140, 4) as u32,
            msm_options: le_get(w, at + 144, 4) as u32,
            dac_cable_serdes_modes: le_get(w, at + 148, 4) as u32,
            media_detect: le_get(w, at + 152, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.mtu));
        le_put(w, at + 4, 4, u64::from(self.downshift_retry_count));
        le_put(w, at + 8, 4, u64::from(self.link_pause_frame_quanta_100m));
        le_put(
            w,
            at + 12,
            4,
            u64::from(self.link_pause_frame_threshold_100m),
        );
        le_put(w, at + 16, 4, u64::from(self.link_pause_frame_quanta_1g));
        le_put(w, at + 20, 4, u64::from(self.link_pause_frame_threshold_1g));
        le_put(w, at + 24, 4, u64::from(self.link_pause_frame_quanta_2p5g));
        le_put(
            w,
            at + 28,
            4,
            u64::from(self.link_pause_frame_threshold_2p5g),
        );
        le_put(w, at + 32, 4, u64::from(self.link_pause_frame_quanta_5g));
        le_put(w, at + 36, 4, u64::from(self.link_pause_frame_threshold_5g));
        le_put(w, at + 40, 4, u64::from(self.link_pause_frame_quanta_10g));
        le_put(
            w,
            at + 44,
            4,
            u64::from(self.link_pause_frame_threshold_10g),
        );
        le_put(w, at + 48, 4, u64::from(self.pfc_quanta_class_0));
        le_put(w, at + 52, 4, u64::from(self.pfc_threshold_class_0));
        le_put(w, at + 56, 4, u64::from(self.pfc_quanta_class_1));
        le_put(w, at + 60, 4, u64::from(self.pfc_threshold_class_1));
        le_put(w, at + 64, 4, u64::from(self.pfc_quanta_class_2));
        le_put(w, at + 68, 4, u64::from(self.pfc_threshold_class_2));
        le_put(w, at + 72, 4, u64::from(self.pfc_quanta_class_3));
        le_put(w, at + 76, 4, u64::from(self.pfc_threshold_class_3));
        le_put(w, at + 80, 4, u64::from(self.pfc_quanta_class_4));
        le_put(w, at + 84, 4, u64::from(self.pfc_threshold_class_4));
        le_put(w, at + 88, 4, u64::from(self.pfc_quanta_class_5));
        le_put(w, at + 92, 4, u64::from(self.pfc_threshold_class_5));
        le_put(w, at + 96, 4, u64::from(self.pfc_quanta_class_6));
        le_put(w, at + 100, 4, u64::from(self.pfc_threshold_class_6));
        le_put(w, at + 104, 4, u64::from(self.pfc_quanta_class_7));
        le_put(w, at + 108, 4, u64::from(self.pfc_threshold_class_7));
        le_put(w, at + 112, 4, u64::from(self.eee_link_down_timeout));
        le_put(w, at + 116, 4, u64::from(self.eee_link_up_timeout));
        le_put(w, at + 120, 4, u64::from(self.eee_max_link_drops));
        le_put(w, at + 124, 4, u64::from(self.eee_rates_mask));
        le_put(w, at + 128, 4, u64::from(self.wake_timer));
        le_put(w, at + 132, 4, u64::from(self.thermal_shutdown_off_temp));
        le_put(
            w,
            at + 136,
            4,
            u64::from(self.thermal_shutdown_warning_temp),
        );
        le_put(w, at + 140, 4, u64::from(self.thermal_shutdown_cold_temp));
        le_put(w, at + 144, 4, u64::from(self.msm_options));
        le_put(w, at + 148, 4, u64::from(self.dac_cable_serdes_modes));
        le_put(w, at + 152, 4, u64::from(self.media_detect));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 39] {
        let mut w = [0u32; 39];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct smbus_request` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct smbus_request {
    /// `u32 msg_id`
    pub(crate) msg_id: u32,
    /// `u32 device_id`
    pub(crate) device_id: u32,
    /// `u32 address`
    pub(crate) address: u32,
    /// `u32 length`
    pub(crate) length: u32,
}

const _: () = assert!(core::mem::size_of::<smbus_request>() == 16);

impl Default for smbus_request {
    fn default() -> Self {
        Self::ZERO
    }
}

impl smbus_request {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        msg_id: 0,
        device_id: 0,
        address: 0,
        length: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            msg_id: le_get(w, at, 4) as u32,
            device_id: le_get(w, at + 4, 4) as u32,
            address: le_get(w, at + 8, 4) as u32,
            length: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.msg_id));
        le_put(w, at + 4, 4, u64::from(self.device_id));
        le_put(w, at + 8, 4, u64::from(self.address));
        le_put(w, at + 12, 4, u64::from(self.length));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct macsec_cfg_request` (16 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct macsec_cfg_request {
    /// `u32 enabled`
    pub(crate) enabled: u32,
    /// `u32 egress_threshold`
    pub(crate) egress_threshold: u32,
    /// `u32 ingress_threshold`
    pub(crate) ingress_threshold: u32,
    /// `u32 interrupts_enabled`
    pub(crate) interrupts_enabled: u32,
}

const _: () = assert!(core::mem::size_of::<macsec_cfg_request>() == 16);

impl Default for macsec_cfg_request {
    fn default() -> Self {
        Self::ZERO
    }
}

impl macsec_cfg_request {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        enabled: 0,
        egress_threshold: 0,
        ingress_threshold: 0,
        interrupts_enabled: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            enabled: le_get(w, at, 4) as u32,
            egress_threshold: le_get(w, at + 4, 4) as u32,
            ingress_threshold: le_get(w, at + 8, 4) as u32,
            interrupts_enabled: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.enabled));
        le_put(w, at + 4, 4, u64::from(self.egress_threshold));
        le_put(w, at + 8, 4, u64::from(self.ingress_threshold));
        le_put(w, at + 12, 4, u64::from(self.interrupts_enabled));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct macsec_msg_fw_request` (24 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct macsec_msg_fw_request {
    /// `u32 msg_id`
    pub(crate) msg_id: u32,
    /// `u32 msg_type`
    pub(crate) msg_type: u32,
    /// `struct macsec_cfg_request cfg`
    pub(crate) cfg: macsec_cfg_request,
}

const _: () = assert!(core::mem::size_of::<macsec_msg_fw_request>() == 24);

impl Default for macsec_msg_fw_request {
    fn default() -> Self {
        Self::ZERO
    }
}

impl macsec_msg_fw_request {
    pub(crate) const SIZE: usize = 24;
    pub(crate) const DWORDS: usize = 6;
    pub(crate) const ZERO: Self = Self {
        msg_id: 0,
        msg_type: 0,
        cfg: macsec_cfg_request::ZERO,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            msg_id: le_get(w, at, 4) as u32,
            msg_type: le_get(w, at + 4, 4) as u32,
            cfg: macsec_cfg_request::from_le(w, at + 8),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.msg_id));
        le_put(w, at + 4, 4, u64::from(self.msg_type));
        {
            let v = self.cfg;
            v.put_le(w, at + 8);
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 6] {
        let mut w = [0u32; 6];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct macsec_msg_fw_response` (4 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct macsec_msg_fw_response {
    /// `u32 result`
    pub(crate) result: u32,
}

const _: () = assert!(core::mem::size_of::<macsec_msg_fw_response>() == 4);

impl Default for macsec_msg_fw_response {
    fn default() -> Self {
        Self::ZERO
    }
}

impl macsec_msg_fw_response {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self { result: 0 };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            result: le_get(w, at, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.result));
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

/// `struct aq_rx_filter_vlan` (6 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct aq_rx_filter_vlan {
    /// `u8 enable`
    pub(crate) enable: u8,
    /// `u8 location`
    pub(crate) location: u8,
    /// `u16 vlan_id`
    pub(crate) vlan_id: u16,
    /// `u8 queue`
    pub(crate) queue: u8,
}

const _: () = assert!(core::mem::size_of::<aq_rx_filter_vlan>() == 6);

impl Default for aq_rx_filter_vlan {
    fn default() -> Self {
        Self::ZERO
    }
}

impl aq_rx_filter_vlan {
    pub(crate) const SIZE: usize = 6;
    pub(crate) const ZERO: Self = Self {
        enable: 0,
        location: 0,
        vlan_id: 0,
        queue: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            enable: le_get(w, at, 1) as u8,
            location: le_get(w, at + 1, 1) as u8,
            vlan_id: le_get(w, at + 2, 2) as u16,
            queue: le_get(w, at + 4, 1) as u8,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.enable));
        le_put(w, at + 1, 1, u64::from(self.location));
        le_put(w, at + 2, 2, u64::from(self.vlan_id));
        le_put(w, at + 4, 1, u64::from(self.queue));
    }
}

/// `struct aq_rx_filter_l2` (6 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct aq_rx_filter_l2 {
    /// `s8 queue`
    pub(crate) queue: i8,
    /// `u8 location`
    pub(crate) location: u8,
    /// `u8 user_priority_en`
    pub(crate) user_priority_en: u8,
    /// `u8 user_priority`
    pub(crate) user_priority: u8,
    /// `u16 ethertype`
    pub(crate) ethertype: u16,
}

const _: () = assert!(core::mem::size_of::<aq_rx_filter_l2>() == 6);

impl Default for aq_rx_filter_l2 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl aq_rx_filter_l2 {
    pub(crate) const SIZE: usize = 6;
    pub(crate) const ZERO: Self = Self {
        queue: 0,
        location: 0,
        user_priority_en: 0,
        user_priority: 0,
        ethertype: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            queue: le_get(w, at, 1) as i8,
            location: le_get(w, at + 1, 1) as u8,
            user_priority_en: le_get(w, at + 2, 1) as u8,
            user_priority: le_get(w, at + 3, 1) as u8,
            ethertype: le_get(w, at + 4, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, self.queue as u64);
        le_put(w, at + 1, 1, u64::from(self.location));
        le_put(w, at + 2, 1, u64::from(self.user_priority_en));
        le_put(w, at + 3, 1, u64::from(self.user_priority));
        le_put(w, at + 4, 2, u64::from(self.ethertype));
    }
}

/// `struct aq_rx_filter_l3l4` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct aq_rx_filter_l3l4 {
    /// `u32 cmd`
    pub(crate) cmd: u32,
    /// `u8 location`
    pub(crate) location: u8,
    /// `u32 ip_dst[4]`
    pub(crate) ip_dst: [u32; 4],
    /// `u32 ip_src[4]`
    pub(crate) ip_src: [u32; 4],
    /// `u16 p_dst`
    pub(crate) p_dst: u16,
    /// `u16 p_src`
    pub(crate) p_src: u16,
    /// `u8 is_ipv6`
    pub(crate) is_ipv6: u8,
}

const _: () = assert!(core::mem::size_of::<aq_rx_filter_l3l4>() == 48);

impl Default for aq_rx_filter_l3l4 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl aq_rx_filter_l3l4 {
    pub(crate) const SIZE: usize = 48;
    pub(crate) const DWORDS: usize = 12;
    pub(crate) const ZERO: Self = Self {
        cmd: 0,
        location: 0,
        ip_dst: [0; 4],
        ip_src: [0; 4],
        p_dst: 0,
        p_src: 0,
        is_ipv6: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            cmd: le_get(w, at, 4) as u32,
            location: le_get(w, at + 4, 1) as u8,
            ip_dst: core::array::from_fn(|i0| le_get(w, at + 8 + i0 * 4, 4) as u32),
            ip_src: core::array::from_fn(|i0| le_get(w, at + 24 + i0 * 4, 4) as u32),
            p_dst: le_get(w, at + 40, 2) as u16,
            p_src: le_get(w, at + 42, 2) as u16,
            is_ipv6: le_get(w, at + 44, 1) as u8,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.cmd));
        le_put(w, at + 4, 1, u64::from(self.location));
        {
            let a = self.ip_dst;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 8 + i0 * 4, 4, u64::from(*v0));
            }
        }
        {
            let a = self.ip_src;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 24 + i0 * 4, 4, u64::from(*v0));
            }
        }
        le_put(w, at + 40, 2, u64::from(self.p_dst));
        le_put(w, at + 42, 2, u64::from(self.p_src));
        le_put(w, at + 44, 1, u64::from(self.is_ipv6));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 12] {
        let mut w = [0u32; 12];
        self.put_le(&mut w, 0);
        w
    }
}

// ---- structures ------------------------------------------------------------

/// `struct aq_hw_atl_utils_fw_rpc_tid_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct aq_hw_atl_utils_fw_rpc_tid_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<aq_hw_atl_utils_fw_rpc_tid_s>() == 4);

impl Default for aq_hw_atl_utils_fw_rpc_tid_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl aq_hw_atl_utils_fw_rpc_tid_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `val` (`u32`)
    pub(crate) const VAL: Field = Field::new(0, 0, 32);
    /// `tid` (`u16`)
    pub(crate) const TID: Field = Field::new(0, 0, 16);
    /// `len` (`u16`)
    pub(crate) const LEN: Field = Field::new(0, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct fw2x_msg_wol_pattern` (20 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct fw2x_msg_wol_pattern {
    /// `u8 mask[16]`
    pub(crate) mask: [u8; 16],
    /// `u32 crc`
    pub(crate) crc: u32,
}

const _: () = assert!(core::mem::size_of::<fw2x_msg_wol_pattern>() == 20);

impl Default for fw2x_msg_wol_pattern {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fw2x_msg_wol_pattern {
    pub(crate) const SIZE: usize = 20;
    pub(crate) const DWORDS: usize = 5;
    pub(crate) const ZERO: Self = Self {
        mask: [0; 16],
        crc: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            mask: core::array::from_fn(|i0| le_get(w, at + i0, 1) as u8),
            crc: le_get(w, at + 16, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let a = self.mask;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + i0, 1, u64::from(*v0));
            }
        }
        le_put(w, at + 16, 4, u64::from(self.crc));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 5] {
        let mut w = [0u32; 5];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct fw2x_msg_wol` (184 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct fw2x_msg_wol {
    /// `u32 msg_id`
    pub(crate) msg_id: u32,
    /// `u8 hw_addr[6]`
    pub(crate) hw_addr: [u8; 6],
    /// `u8 magic_packet_enabled`
    pub(crate) magic_packet_enabled: u8,
    /// `u8 filter_count`
    pub(crate) filter_count: u8,
    /// `struct fw2x_msg_wol_pattern filter[8]`
    pub(crate) filter: [fw2x_msg_wol_pattern; 8],
    /// `u8 link_up_enabled`
    pub(crate) link_up_enabled: u8,
    /// `u8 link_down_enabled`
    pub(crate) link_down_enabled: u8,
    /// `u16 reserved`
    pub(crate) reserved: u16,
    /// `u32 link_up_timeout`
    pub(crate) link_up_timeout: u32,
    /// `u32 link_down_timeout`
    pub(crate) link_down_timeout: u32,
}

const _: () = assert!(core::mem::size_of::<fw2x_msg_wol>() == 184);

impl Default for fw2x_msg_wol {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fw2x_msg_wol {
    pub(crate) const SIZE: usize = 184;
    pub(crate) const DWORDS: usize = 46;
    pub(crate) const ZERO: Self = Self {
        msg_id: 0,
        hw_addr: [0; 6],
        magic_packet_enabled: 0,
        filter_count: 0,
        filter: [fw2x_msg_wol_pattern::ZERO; 8],
        link_up_enabled: 0,
        link_down_enabled: 0,
        reserved: 0,
        link_up_timeout: 0,
        link_down_timeout: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            msg_id: le_get(w, at, 4) as u32,
            hw_addr: core::array::from_fn(|i0| le_get(w, at + 4 + i0, 1) as u8),
            magic_packet_enabled: le_get(w, at + 10, 1) as u8,
            filter_count: le_get(w, at + 11, 1) as u8,
            filter: core::array::from_fn(|i0| fw2x_msg_wol_pattern::from_le(w, at + 12 + i0 * 20)),
            link_up_enabled: le_get(w, at + 172, 1) as u8,
            link_down_enabled: le_get(w, at + 173, 1) as u8,
            reserved: le_get(w, at + 174, 2) as u16,
            link_up_timeout: le_get(w, at + 176, 4) as u32,
            link_down_timeout: le_get(w, at + 180, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.msg_id));
        {
            let a = self.hw_addr;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 4 + i0, 1, u64::from(*v0));
            }
        }
        le_put(w, at + 10, 1, u64::from(self.magic_packet_enabled));
        le_put(w, at + 11, 1, u64::from(self.filter_count));
        {
            let a = self.filter;
            for (i0, v0) in a.iter().enumerate() {
                v0.put_le(w, at + 12 + i0 * 20);
            }
        }
        le_put(w, at + 172, 1, u64::from(self.link_up_enabled));
        le_put(w, at + 173, 1, u64::from(self.link_down_enabled));
        le_put(w, at + 174, 2, u64::from(self.reserved));
        le_put(w, at + 176, 4, u64::from(self.link_up_timeout));
        le_put(w, at + 180, 4, u64::from(self.link_down_timeout));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 46] {
        let mut w = [0u32; 46];
        self.put_le(&mut w, 0);
        w
    }
}
