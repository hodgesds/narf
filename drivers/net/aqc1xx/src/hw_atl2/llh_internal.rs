// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh_internal.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh_internal.h
//   Original authors: Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic 2 (`hw_atl2`, AQC113/113C/113CA/113CS/114CS/115C/116C) register
//! bitfield definitions: a complete, mechanical port of Linux 7.4-rc5
//! `atlantic/hw_atl2/hw_atl2_llh_internal.h`.
//!
//! Every `HW_ATL2_<NAME>` macro is a `pub(crate) const <NAME>: u32` (the
//! `HW_ATL2_` prefix dropped); every parameterised macro is a
//! `pub(crate) const fn`. `HW_ATL2_TSG_REG_ADR(clk, reg_name)` (token
//! pasting) is the `TSG_REG_ADR!(clk, REG_NAME)` macro. The Linux comments
//! are carried over as `//` comments, in header order.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(dead_code, non_snake_case)]

// RX timestamp_req_desc{D} [1:0] Bitfield Definitions
pub(crate) const fn RPF_TIMESTAMP_REQ_DESCD_ADR(descr: u32) -> u32 {
    0x00005B08 + descr * 0x20
}
pub(crate) const RPF_TIMESTAMP_REQ_DESCD_MSK: u32 = 0x00030000;
pub(crate) const RPF_TIMESTAMP_REQ_DESCD_SHIFT: u32 = 16;

// RX pif_rpf_redir_2_en_i Bitfield Definitions
// PORT="pif_rpf_redir_2_en_i"
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_ADR: u32 = 0x000054C8;
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_MSK: u32 = 0x00001000;
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_MSKN: u32 = 0xFFFFEFFF;
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_SHIFT: u32 = 12;
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_WIDTH: u32 = 1;
pub(crate) const RPF_PIF_RPF_REDIR2_ENI_DEFAULT: u32 = 0x0;

// RX pif_rpf_rss_hash_type_i Bitfield Definitions
pub(crate) const RPF_PIF_RPF_RSS_HASH_TYPEI_ADR: u32 = 0x000054C8;
pub(crate) const RPF_PIF_RPF_RSS_HASH_TYPEI_MSK: u32 = 0x000001FF;
pub(crate) const RPF_PIF_RPF_RSS_HASH_TYPEI_MSKN: u32 = 0xFFFFFE00;
pub(crate) const RPF_PIF_RPF_RSS_HASH_TYPEI_SHIFT: u32 = 0;
pub(crate) const RPF_PIF_RPF_RSS_HASH_TYPEI_WIDTH: u32 = 9;

// rx rpf_new_rpf_en bitfield definitions
// preprocessor definitions for the bitfield "rpf_new_rpf_en_i".
// port="pif_rpf_new_rpf_en_i

// register address for bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_ADR: u32 = 0x00005104;
// bitmask for bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_MSK: u32 = 0x00000800;
// inverted bitmask for bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_MSKN: u32 = 0xfffff7ff;
// lower bit position of bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_SHIFT: u32 = 11;
// width of bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_WIDTH: u32 = 1;
// default value of bitfield rpf_new_rpf_en
pub(crate) const RPF_NEW_EN_DEFAULT: u32 = 0x0;

// rx l2_uc_req_tag0{f}[5:0] bitfield definitions
// preprocessor definitions for the bitfield "l2_uc_req_tag0{f}[7:0]".
// parameter: filter {f} | stride size 0x8 | range [0, 37]
// port="pif_rpf_l2_uc_req_tag0[5:0]"

// register address for bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const fn RPFL2UC_TAG_ADR(filter: u32) -> u32 {
    0x00005114 + filter * 0x8
}
// bitmask for bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const RPFL2UC_TAG_MSK: u32 = 0x0FC00000;
// inverted bitmask for bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const RPFL2UC_TAG_MSKN: u32 = 0xF03FFFFF;
// lower bit position of bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const RPFL2UC_TAG_SHIFT: u32 = 22;
// width of bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const RPFL2UC_TAG_WIDTH: u32 = 6;
// default value of bitfield l2_uc_req_tag0{f}[2:0]
pub(crate) const RPFL2UC_TAG_DEFAULT: u32 = 0x0;

// rpf_l2_bc_req_tag[5:0] bitfield definitions
// preprocessor definitions for the bitfield "rpf_l2_bc_req_tag[5:0]".
// port="pifrpf_l2_bc_req_tag_i[5:0]"

// register address for bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_ADR: u32 = 0x000050F0;
// bitmask for bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_MSK: u32 = 0x0000003F;
// inverted bitmask for bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_MSKN: u32 = 0xffffffc0;
// lower bit position of bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_SHIFT: u32 = 0;
// width of bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_WIDTH: u32 = 6;
// default value of bitfield rpf_l2_bc_req_tag
pub(crate) const RPF_L2_BC_TAG_DEFAULT: u32 = 0x0;

// rx rpf_rss_red1_data_[4:0] bitfield definitions
// preprocessor definitions for the bitfield "rpf_rss_red1_data[4:0]".
// port="pif_rpf_rss_red1_data_i[4:0]"

// register address for bitfield rpf_rss_red1_data[4:0]
pub(crate) const fn RPF_RSS_REDIR_ADR(tc: u32, index: u32) -> u32 {
    0x00006200 + 0x100 * (tc > 3) as u32 + index * 4
}
// bitmask for bitfield rpf_rss_red1_data[4:0]
pub(crate) const fn RPF_RSS_REDIR_MSK(tc: u32) -> u32 {
    0x00000001F << (5 * (tc % 4))
}
// lower bit position of bitfield rpf_rss_red1_data[4:0]
pub(crate) const fn RPF_RSS_REDIR_SHIFT(tc: u32) -> u32 {
    5 * (tc % 4)
}
// width of bitfield rpf_rss_red1_data[4:0]
pub(crate) const RPF_RSS_REDIR_WIDTH: u32 = 5;
// default value of bitfield rpf_rss_red1_data[4:0]
pub(crate) const RPF_RSS_REDIR_DEFAULT: u32 = 0x0;

// rx vlan_req_tag0{f}[3:0] bitfield definitions
// preprocessor definitions for the bitfield "vlan_req_tag0{f}[3:0]".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_vlan_req_tag0[3:0]"

// register address for bitfield vlan_req_tag0{f}[3:0]
pub(crate) const fn RPF_VL_TAG_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// bitmask for bitfield vlan_req_tag0{f}[3:0]
pub(crate) const RPF_VL_TAG_MSK: u32 = 0x0000F000;
// inverted bitmask for bitfield vlan_req_tag0{f}[3:0]
pub(crate) const RPF_VL_TAG_MSKN: u32 = 0xFFFF0FFF;
// lower bit position of bitfield vlan_req_tag0{f}[3:0]
pub(crate) const RPF_VL_TAG_SHIFT: u32 = 12;
// width of bitfield vlan_req_tag0{f}[3:0]
pub(crate) const RPF_VL_TAG_WIDTH: u32 = 4;
// default value of bitfield vlan_req_tag0{f}[3:0]
pub(crate) const RPF_VL_TAG_DEFAULT: u32 = 0x0;
// register address for bitfield etype_req_tag0{f}[2:0]
pub(crate) const fn RPF_ET_TAG_ADR(filter: u32) -> u32 {
    0x00005340 + filter * 0x4
}
// bitmask for bitfield etype_req_tag0{f}[2:0]
pub(crate) const RPF_ET_TAG_MSK: u32 = 0x00000007;
// lower bit position of bitfield etype_req_tag0{f}[2:0]
pub(crate) const RPF_ET_TAG_SHIFT: u32 = 0;
// Lower bit position of bitfield l3_l4_act{F}[2:0]
pub(crate) const RPF_L3_L4_ACTF_SHIFT: u32 = 16;
// Bitmask for bitfield l3_l4_rxq{F}[4:0]
pub(crate) const RPF_L3_L4_RXQF_MSK: u32 = 0x00001F00;
// Lower bit position of bitfield l3_l4_rxq{F}[4:0]
pub(crate) const RPF_L3_L4_RXQF_SHIFT: u32 = 8;
// Register address for bitfield rpf_l3_v6_sa{F}_dw{D}[1F:0]
pub(crate) const fn RPF_L3_SA_DW_ADR(filter: u32, dword: u32) -> u32 {
    0x00006400 + filter * 0x10 + dword * 0x4
}

// Register address for bitfield rpf_l3_v6_da{F}_dw{D}[1F:0]
pub(crate) const fn RPF_L3_DA_DW_ADR(filter: u32, dword: u32) -> u32 {
    0x00006480 + filter * 0x10 + dword * 0x4
}

// Register address for bitfield rpf_l3_cmd{F}[1F:0]
pub(crate) const fn RPF_L3_V4_CMD_ADR(filter: u32) -> u32 {
    0x00006500 + filter * 0x4
}
// Bitmask for bitfield rpf_l3_cmd{F}[F:0]
pub(crate) const RPF_L3_V4_CMD_MSK: u32 = 0x0000FFFF;
// Lower bit position of bitfield rpf_l3_cmd{F}[1F:0]
pub(crate) const RPF_L3_V4_CMD_SHIFT: u32 = 0;
// Register address for bitfield rpf_l3_v6_cmd{F}[1F:0]
pub(crate) const fn RPF_L3_V6_CMD_ADR(filter: u32) -> u32 {
    0x00006500 + filter * 0x4
}
// Bitmask for bitfield rpf_l3_v6_cmd{F}[F:0]
pub(crate) const RPF_L3_V6_CMD_MSK: u32 = 0xFF7F0000;
// Lower bit position of bitfield rpf_l3_v6_cmd{F}[1F:0]
pub(crate) const RPF_L3_V6_CMD_SHIFT: u32 = 0;
// Register address for bitfield rpf_l3_v6_cmd{F}[F:0]
pub(crate) const RPF_L3_V6_V4_SELECT_ADR: u32 = 0x00006500;
// Bitmask for bitfield pif_rpf_l3_v6_v4_select
pub(crate) const RPF_L3_V6_V4_SELECT_MSK: u32 = 0x00800000;
// Lower bit position of bitfield pif_rpf_l3_v6_v4_select
pub(crate) const RPF_L3_V6_V4_SELECT_SHIFT: u32 = 23;
// Register address for bitfield rpf_l3_v4_req_tag{F}[2:0]
pub(crate) const fn RPF_L3_V4_TAG_ADR(filter: u32) -> u32 {
    0x00006500 + filter * 0x4
}
// Bitmask for bitfield rpf_l3_v4_req_tag{F}[2:0]
pub(crate) const RPF_L3_V4_TAG_MSK: u32 = 0x00000070;
// Lower bit position of bitfield rpf_l3_v4_req_tag{F}[2:0]
pub(crate) const RPF_L3_V4_TAG_SHIFT: u32 = 4;
// Register address for bitfield rpf_l3_v6_req_tag{F}[2:0]
pub(crate) const fn RPF_L3_V6_TAG_ADR(filter: u32) -> u32 {
    0x00006500 + filter * 0x4
}
// Bitmask for bitfield rpf_l3_v6_req_tag{F}[2:0]
pub(crate) const RPF_L3_V6_TAG_MSK: u32 = 0x00700000;
// Lower bit position of bitfield rpf_l3_v6_req_tag{F}[2:0]
pub(crate) const RPF_L3_V6_TAG_SHIFT: u32 = 20;
// Register address for bitfield rpf_l4_cmd{F}[2:0]
pub(crate) const fn RPF_L4_CMD_ADR(filter: u32) -> u32 {
    0x00006520 + filter * 0x4
}
// Bitmask for bitfield rpf_l4_cmd{F}[2:0]
pub(crate) const RPF_L4_CMD_MSK: u32 = 0x00000007;
// Lower bit position of bitfield rpf_l4_cmd{F}[2:0]
pub(crate) const RPF_L4_CMD_SHIFT: u32 = 0;
// Register address for bitfield rpf_l4_tag{F}[2:0]
pub(crate) const fn RPF_L4_TAG_ADR(filter: u32) -> u32 {
    0x00006520 + filter * 0x4
}
// Bitmask for bitfield rpf_l4_tag{F}[2:0]
pub(crate) const RPF_L4_TAG_MSK: u32 = 0x00000070;
// Lower bit position of bitfield rpf_l4_tag{F}[2:0]
pub(crate) const RPF_L4_TAG_SHIFT: u32 = 4;
// RX rx_q{Q}_tc_map[2:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "rx_q{Q}_tc_map[2:0]".
// Parameter: Queue {Q} | bit-level stride | range [0, 31]
// PORT="pif_rx_q0_tc_map_i[2:0]"

// Register address for bitfield rx_q{Q}_tc_map[2:0]
pub(crate) const fn RX_Q_TC_MAP_ADR(queue: u32) -> u32 {
    if queue < 32 {
        0x00005900 + (queue / 8) * 4
    } else {
        0
    }
}
// Lower bit position of bitfield rx_q{Q}_tc_map[2:0]
pub(crate) const fn RX_Q_TC_MAP_SHIFT(queue: u32) -> u32 {
    if queue < 32 {
        (queue * 4) % 32
    } else {
        0
    }
}
// Width of bitfield rx_q{Q}_tc_map[2:0]
pub(crate) const RX_Q_TC_MAP_WIDTH: u32 = 3;
// Default value of bitfield rx_q{Q}_tc_map[2:0]
pub(crate) const RX_Q_TC_MAP_DEFAULT: u32 = 0x0;
// TX desc{D}_ts_wrb_en Bitfield Definitions
pub(crate) const fn TDM_DESCD_TS_WRB_EN_ADR(descriptor: u32) -> u32 {
    0x00007C08 + descriptor * 0x40
}
pub(crate) const TDM_DESCD_TS_WRB_EN_MSK: u32 = 0x00040000;
pub(crate) const TDM_DESCD_TS_WRB_EN_SHIFT: u32 = 18;
// TX desc{D}_ts_en Bitfield Definitions
pub(crate) const fn TDM_DESCD_TS_EN_ADR(descriptor: u32) -> u32 {
    0x00007C08 + descriptor * 0x40
}
pub(crate) const TDM_DESCD_TS_EN_MSK: u32 = 0x00020000;
pub(crate) const TDM_DESCD_TS_EN_SHIFT: u32 = 17;
// TX desc{D}_avb_en Bitfield Definitions
pub(crate) const fn TDM_DESCD_AVB_EN_ADR(descriptor: u32) -> u32 {
    0x00007C08 + descriptor * 0x40
}
pub(crate) const TDM_DESCD_AVB_EN_MSK: u32 = 0x00010000;
pub(crate) const TDM_DESCD_AVB_EN_SHIFT: u32 = 16;
// tx tx_tc_q_rand_map_en bitfield definitions
// preprocessor definitions for the bitfield "tx_tc_q_rand_map_en".
// port="pif_tpb_tx_tc_q_rand_map_en_i"

// register address for bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_MSK: u32 = 0x00000200;
// inverted bitmask for bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_MSKN: u32 = 0xFFFFFDFF;
// lower bit position of bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_SHIFT: u32 = 9;
// width of bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_WIDTH: u32 = 1;
// default value of bitfield tx_tc_q_rand_map_en
pub(crate) const TPB_TX_TC_Q_RAND_MAP_EN_DEFAULT: u32 = 0x0;

// tx tx_buffer_clk_gate_en bitfield definitions
// preprocessor definitions for the bitfield "tx_buffer_clk_gate_en".
// port="pif_tpb_tx_buffer_clk_gate_en_i"

// register address for bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_MSK: u32 = 0x00000020;
// inverted bitmask for bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_MSKN: u32 = 0xffffffdf;
// lower bit position of bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_SHIFT: u32 = 5;
// width of bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_WIDTH: u32 = 1;
// default value of bitfield tx_buffer_clk_gate_en
pub(crate) const TPB_TX_BUF_CLK_GATE_EN_DEFAULT: u32 = 0x0;

// tx tx_q_tc_map{q} bitfield definitions
// preprocessor definitions for the bitfield "tx_q_tc_map{q}".
// parameter: queue {q} | bit-level stride | range [0, 31]
// port="pif_tpb_tx_q_tc_map0_i[2:0]"

// register address for bitfield tx_q_tc_map{q}
pub(crate) const fn TX_Q_TC_MAP_ADR(queue: u32) -> u32 {
    if queue < 32 {
        0x0000799C + (queue / 4) * 4
    } else {
        0
    }
}
// lower bit position of bitfield tx_q_tc_map{q}
pub(crate) const fn TX_Q_TC_MAP_SHIFT(queue: u32) -> u32 {
    if queue < 32 {
        (queue * 8) % 32
    } else {
        0
    }
}
// width of bitfield tx_q_tc_map{q}
pub(crate) const TX_Q_TC_MAP_WIDTH: u32 = 3;
// default value of bitfield tx_q_tc_map{q}
pub(crate) const TX_Q_TC_MAP_DEFAULT: u32 = 0x0;

// tx data_tc_arb_mode bitfield definitions
// preprocessor definitions for the bitfield "data_tc_arb_mode".
// port="pif_tps_data_tc_arb_mode_i"

// register address for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_ADR: u32 = 0x00007100;
// bitmask for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_MSK: u32 = 0x00000003;
// inverted bitmask for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_MSKN: u32 = 0xfffffffc;
// lower bit position of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_SHIFT: u32 = 0;
// width of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_WIDTH: u32 = 2;
// default value of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_DEFAULT: u32 = 0x0;

// tx data_tc{t}_credit_max[f:0] bitfield definitions
// preprocessor definitions for the bitfield "data_tc{t}_credit_max[f:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_data_tc0_credit_max_i[15:0]"

// register address for bitfield data_tc{t}_credit_max[f:0]
pub(crate) const fn TPS_DATA_TCTCREDIT_MAX_ADR(tc: u32) -> u32 {
    0x00007110 + tc * 0x4
}
// bitmask for bitfield data_tc{t}_credit_max[f:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_MSK: u32 = 0xffff0000;
// inverted bitmask for bitfield data_tc{t}_credit_max[f:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_MSKN: u32 = 0x0000ffff;
// lower bit position of bitfield data_tc{t}_credit_max[f:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_SHIFT: u32 = 16;
// width of bitfield data_tc{t}_credit_max[f:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_WIDTH: u32 = 16;
// default value of bitfield data_tc{t}_credit_max[f:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_DEFAULT: u32 = 0x0;
// register address for bitfield pif_tpb_highest_prio_tc_en
pub(crate) const TPB_HIGHEST_PRIO_TC_EN_ADR: u32 = 0x00007180;
// bitmask for bitfield pif_tpb_highest_prio_tc_en
pub(crate) const TPB_HIGHEST_PRIO_TC_EN_MSK: u32 = 0x00000100;
// lower bit position of bitfield pif_tpb_highest_prio_tc_en
pub(crate) const TPB_HIGHEST_PRIO_TC_EN_SHIFT: u32 = 8;
// register address for bitfield pif_tpb_highest_prio_tc
pub(crate) const TPB_HIGHEST_PRIO_TC_ADR: u32 = 0x00007180;
// bitmask for bitfield pif_tpb_highest_prio_tc
pub(crate) const TPB_HIGHEST_PRIO_TC_MSK: u32 = 0x00000007;
// lower bit position of bitfield pif_tpb_highest_prio_tc
pub(crate) const TPB_HIGHEST_PRIO_TC_SHIFT: u32 = 0;
// tx data_tc{t}_weight[e:0] bitfield definitions
// preprocessor definitions for the bitfield "data_tc{t}_weight[e:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_data_tc0_weight_i[14:0]"

// register address for bitfield data_tc{t}_weight[e:0]
pub(crate) const fn TPS_DATA_TCTWEIGHT_ADR(tc: u32) -> u32 {
    0x00007110 + tc * 0x4
}
// bitmask for bitfield data_tc{t}_weight[e:0]
pub(crate) const TPS_DATA_TCTWEIGHT_MSK: u32 = 0x00007fff;
// inverted bitmask for bitfield data_tc{t}_weight[e:0]
pub(crate) const TPS_DATA_TCTWEIGHT_MSKN: u32 = 0xffff8000;
// lower bit position of bitfield data_tc{t}_weight[e:0]
pub(crate) const TPS_DATA_TCTWEIGHT_SHIFT: u32 = 0;
// width of bitfield data_tc{t}_weight[e:0]
pub(crate) const TPS_DATA_TCTWEIGHT_WIDTH: u32 = 15;
// default value of bitfield data_tc{t}_weight[e:0]
pub(crate) const TPS_DATA_TCTWEIGHT_DEFAULT: u32 = 0x0;

// tx interrupt moderation control register definitions
// Preprocessor definitions for TX Interrupt Moderation Control Register
// Base Address: 0x00007c28
// Parameter: queue {Q} | stride size 0x4 | range [0, 31]

pub(crate) const fn TX_INTR_MODERATION_CTL_ADR(queue: u32) -> u32 {
    0x00007c28 + queue * 0x40
}
// TX tx_data_rd_req_limit[7:0] Bitfield Definitions
pub(crate) const TDM_TX_DATA_RD_REQ_LIMIT_ADR: u32 = 0x00007B04;
pub(crate) const TDM_TX_DATA_RD_REQ_LIMIT_MSK: u32 = 0x0000FF00;
pub(crate) const TDM_TX_DATA_RD_REQ_LIMIT_SHIFT: u32 = 8;
// TX tx_desc_rd_req_limit[4:0] Bitfield Definitions
pub(crate) const TDM_TX_DESC_RD_REQ_LIMIT_ADR: u32 = 0x00007B04;
pub(crate) const TDM_TX_DESC_RD_REQ_LIMIT_MSK: u32 = 0x0000001F;
pub(crate) const TDM_TX_DESC_RD_REQ_LIMIT_SHIFT: u32 = 0;
// register address for bitfield uP Force Interrupt
pub(crate) const GLB_CONTROL_2_ADR: u32 = 0x00000404;
pub(crate) const MIF_INTERRUPT_2_TO_ITR_MSK: u32 = 0x00000100;
// lower bit position of bitfield MIF Interrupt to ITR
pub(crate) const MIF_INTERRUPT_TO_ITR_SHIFT: u32 = 6;
pub(crate) const EN_INTERRUPT_MIF2_TO_ITR_MSK: u32 = 0x00001000;
// lower bit position of bitfield Enable MIF Interrupt to ITR
pub(crate) const EN_INTERRUPT_TO_ITR_SHIFT: u32 = 0xA;
pub(crate) const GLOBAL_INTERNAL_ALARMS_1_ADR: u32 = 0x00000924;
pub(crate) const GLOBAL_HIGH_PRIO_INTERRUPT_1_MASK_ADR: u32 = 0x00000964;
// bitmask for bitfield TSG PTM GPIO interrupt
pub(crate) const TSG_TSG1_GPIO_INTERRUPT_MSK: u32 = 0x00000200;
// lower bit position of bitfield TSG PTM GPIO interrupt
pub(crate) const TSG_TSG1_GPIO_INTERRUPT_SHIFT: u32 = 9;
// bitmask for bitfield TSG0 GPIO interrupt
pub(crate) const TSG_TSG0_GPIO_INTERRUPT_MSK: u32 = 0x00000020;
// lower bit position of bitfield TSG0 GPIO interrupt
pub(crate) const TSG_TSG0_GPIO_INTERRUPT_SHIFT: u32 = 5;
// TSG registers
// `HW_ATL2_TSG_REG_ADR(clk, reg_name)` pastes `HW_ATL2_CLK0_##reg_name##_ADR` /
// `HW_ATL2_CLK1_##reg_name##_ADR`; Rust has no token pasting, so the macro
// lists one arm per `CLK0_*_ADR` / `CLK1_*_ADR` pair defined below.
#[allow(unused_macros)] // part of the complete table
macro_rules! TSG_REG_ADR {
    ($clk:expr, CLOCK_CFG) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_CLOCK_CFG_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_CLOCK_CFG_ADR
        }
    };
    ($clk:expr, CLOCK_MODIF_CTRL) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_CLOCK_MODIF_CTRL_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_CLOCK_MODIF_CTRL_ADR
        }
    };
    ($clk:expr, CLOCK_MODIF_VAL_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_CLOCK_MODIF_VAL_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_CLOCK_MODIF_VAL_LSW_ADR
        }
    };
    ($clk:expr, CLOCK_INC_CFG) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_CLOCK_INC_CFG_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_CLOCK_INC_CFG_ADR
        }
    };
    ($clk:expr, READ_CUR_NS_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_READ_CUR_NS_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_READ_CUR_NS_LSW_ADR
        }
    };
    ($clk:expr, GPIO_CFG) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_CFG_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_CFG_ADR
        }
    };
    ($clk:expr, EXT_CLK_COUNT) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_EXT_CLK_COUNT_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_EXT_CLK_COUNT_ADR
        }
    };
    ($clk:expr, GPIO_EVENT_TS_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_EVENT_TS_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_EVENT_TS_LSW_ADR
        }
    };
    ($clk:expr, GPIO_EVENT_GEN_TS_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_EVENT_GEN_TS_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_EVENT_GEN_TS_LSW_ADR
        }
    };
    ($clk:expr, GPIO_EVENT_GEN_CFG) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_EVENT_GEN_CFG_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_EVENT_GEN_CFG_ADR
        }
    };
    ($clk:expr, GPIO_EVENT_HIGH_TIME_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_EVENT_HIGH_TIME_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_EVENT_HIGH_TIME_LSW_ADR
        }
    };
    ($clk:expr, GPIO_EVENT_LOW_TIME_LSW) => {
        if $clk == 0 {
            $crate::hw_atl2::llh_internal::CLK0_GPIO_EVENT_LOW_TIME_LSW_ADR
        } else {
            $crate::hw_atl2::llh_internal::CLK1_GPIO_EVENT_LOW_TIME_LSW_ADR
        }
    };
}
#[allow(unused_imports)] // part of the complete table
pub(crate) use TSG_REG_ADR;

pub(crate) const CLK0_CLOCK_CFG_ADR: u32 = 0x00000CA0;
pub(crate) const CLK1_CLOCK_CFG_ADR: u32 = 0x00000D50;
pub(crate) const TSG_SYNC_RESET_MSK: u32 = 0x00000001;
pub(crate) const TSG_SYNC_RESET_SHIFT: u32 = 0x00000000;
pub(crate) const TSG_CLOCK_EN_MSK: u32 = 0x00000002;
pub(crate) const TSG_CLOCK_EN_SHIFT: u32 = 0x00000001;
pub(crate) const CLK0_CLOCK_MODIF_CTRL_ADR: u32 = 0x00000CA4;
pub(crate) const CLK1_CLOCK_MODIF_CTRL_ADR: u32 = 0x00000D54;
pub(crate) const TSG_SUBTRACT_COUNTER_MSK: u32 = 0x00000002;
pub(crate) const TSG_ADD_COUNTER_MSK: u32 = 0x00000004;
pub(crate) const TSG_LOAD_INC_CFG_MSK: u32 = 0x00000008;
pub(crate) const CLK0_CLOCK_MODIF_VAL_LSW_ADR: u32 = 0x00000CA8;
pub(crate) const CLK1_CLOCK_MODIF_VAL_LSW_ADR: u32 = 0x00000D58;
pub(crate) const CLK0_CLOCK_INC_CFG_ADR: u32 = 0x00000CB0;
pub(crate) const CLK1_CLOCK_INC_CFG_ADR: u32 = 0x00000D60;
pub(crate) const CLK0_READ_CUR_NS_LSW_ADR: u32 = 0x00000CB8;
pub(crate) const CLK1_READ_CUR_NS_LSW_ADR: u32 = 0x00000D68;

pub(crate) const CLK0_GPIO_CFG_ADR: u32 = 0x00000CC4;
pub(crate) const CLK1_GPIO_CFG_ADR: u32 = 0x00000D74;
pub(crate) const TSG_GPIO_IN_MONITOR_EN_SHIFT: u32 = 0x00000000;
pub(crate) const TSG_GPIO_IN_MONITOR_EN_MSK: u32 = 0x00000001;
pub(crate) const TSG_GPIO_IN_MODE_SHIFT: u32 = 0x00000001;
pub(crate) const TSG_GPIO_IN_MODE_MSK: u32 = 0x00000006;
pub(crate) const TSG_GPIO_IN_MODE_POSEDGE: u32 = 0x00000000;
pub(crate) const CLK0_EXT_CLK_COUNT_ADR: u32 = 0x00000CCC;
pub(crate) const CLK1_EXT_CLK_COUNT_ADR: u32 = 0x00000D7C;
pub(crate) const CLK0_GPIO_EVENT_TS_LSW_ADR: u32 = 0x00000CD0;
pub(crate) const CLK1_GPIO_EVENT_TS_LSW_ADR: u32 = 0x00000D80;
pub(crate) const CLK0_GPIO_EVENT_GEN_TS_LSW_ADR: u32 = 0x00000CE0;
pub(crate) const CLK1_GPIO_EVENT_GEN_TS_LSW_ADR: u32 = 0x00000D90;
pub(crate) const CLK0_GPIO_EVENT_GEN_CFG_ADR: u32 = 0x00000CE8;
pub(crate) const CLK1_GPIO_EVENT_GEN_CFG_ADR: u32 = 0x00000D98;
pub(crate) const TSG_GPIO_OUTPUT_EN_SHIFT: u32 = 0x00000000;
pub(crate) const TSG_GPIO_OUTPUT_EN_MSK: u32 = 0x00000001;
pub(crate) const TSG_GPIO_EVENT_MODE_SHIFT: u32 = 0x00000001;
pub(crate) const TSG_GPIO_EVENT_MODE_MSK: u32 = 0x00000006;
pub(crate) const TSG_GPIO_EVENT_MODE_SET_ON_TIME: u32 = 0x00000003;
pub(crate) const TSG_GPIO_GEN_OUTPUT_EN_MSK: u32 = 0x00000008;
pub(crate) const CLK0_GPIO_EVENT_HIGH_TIME_LSW_ADR: u32 = 0x00000CF0;
pub(crate) const CLK1_GPIO_EVENT_HIGH_TIME_LSW_ADR: u32 = 0x00000DA0;
pub(crate) const CLK0_GPIO_EVENT_LOW_TIME_LSW_ADR: u32 = 0x00000CF8;
pub(crate) const CLK1_GPIO_EVENT_LOW_TIME_LSW_ADR: u32 = 0x00000DA8;
// PCIE Extended tag enable Bitfield Definitions
pub(crate) const PHI_EXT_TAG_EN_ADR: u32 = 0x00001000;
pub(crate) const PHI_EXT_TAG_EN_MSK: u32 = 0x00000020;
pub(crate) const PHI_EXT_TAG_EN_SHIFT: u32 = 5;
// Launch time control register
pub(crate) const LT_CTRL_ADR: u32 = 0x00007a1c;

pub(crate) const LT_CTRL_AVB_LEN_CMP_TRSHLD_MSK: u32 = 0xFFFF0000;
pub(crate) const LT_CTRL_AVB_LEN_CMP_TRSHLD_SHIFT: u32 = 16;

pub(crate) const LT_CTRL_CLK_RATIO_MSK: u32 = 0x0000FF00;
pub(crate) const LT_CTRL_CLK_RATIO_SHIFT: u32 = 8;
pub(crate) const LT_CTRL_CLK_RATIO_QUATER_SPEED: u32 = 4;
pub(crate) const LT_CTRL_CLK_RATIO_HALF_SPEED: u32 = 2;
pub(crate) const LT_CTRL_CLK_RATIO_FULL_SPEED: u32 = 1;

pub(crate) const LT_CTRL_25G_MODE_SUPPORT_MSK: u32 = 0x00000008;
pub(crate) const LT_CTRL_25G_MODE_SUPPORT_SHIFT: u32 = 3;

pub(crate) const LT_CTRL_LINK_SPEED_MSK: u32 = 0x00000007;
pub(crate) const LT_CTRL_LINK_SPEED_SHIFT: u32 = 0;

// FPGA VER register
pub(crate) const FPGA_VER_ADR: u32 = 0x000000f4;
pub(crate) const fn FPGA_VER_U32(mj: u32, mi: u32, bl: u32, rv: u32) -> u32 {
    ((mj & 0xff) << 24) | ((mi & 0xff) << 16) | ((bl & 0xff) << 8) | (rv & 0xff)
}

// ahb_mem_addr{f}[31:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "ahb_mem_addr{f}[31:0]".
// Parameter: filter {f} | stride size 0x10 | range [0, 127]
// PORT="ahb_mem_addr{f}[31:0]"

// Register address for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const fn RPF_ACT_RSLVR_REQ_TAG_ADR(filter: u32) -> u32 {
    0x00014000 + filter * 0x10
}
// Bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_REQ_TAG_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_REQ_TAG_MSKN: u32 = 0x00000000;
// Lower bit position of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_REQ_TAG_SHIFT: u32 = 0;
// Width of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_REQ_TAG_WIDTH: u32 = 31;
// Default value of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_REQ_TAG_DEFAULT: u32 = 0x0;

// Register address for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const fn RPF_ACT_RSLVR_TAG_MASK_ADR(filter: u32) -> u32 {
    0x00014004 + filter * 0x10
}
// Bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_TAG_MASK_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_TAG_MASK_MSKN: u32 = 0x00000000;
// Lower bit position of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_TAG_MASK_SHIFT: u32 = 0;
// Width of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_TAG_MASK_WIDTH: u32 = 31;
// Default value of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_TAG_MASK_DEFAULT: u32 = 0x0;

// Register address for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const fn RPF_ACT_RSLVR_ACTN_ADR(filter: u32) -> u32 {
    0x00014008 + filter * 0x10
}
// Bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_ACTN_MSK: u32 = 0x000007FF;
// Inverted bitmask for bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_ACTN_MSKN: u32 = 0xFFFFF800;
// Lower bit position of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_ACTN_SHIFT: u32 = 0;
// Width of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_ACTN_WIDTH: u32 = 10;
// Default value of bitfield ahb_mem_addr{f}[31:0]
pub(crate) const RPF_ACT_RSLVR_ACTN_DEFAULT: u32 = 0x0;

// rpf_rec_tab_en[15:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "rpf_rec_tab_en[15:0]".
// PORT="pif_rpf_rec_tab_en[15:0]"
// Register address for bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_ADR: u32 = 0x00006ff0;
// Bitmask for bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_MSK: u32 = 0x0000FFFF;
// Inverted bitmask for bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_MSKN: u32 = 0xFFFF0000;
// Lower bit position of bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_SHIFT: u32 = 0;
// Width of bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_WIDTH: u32 = 16;
// Default value of bitfield rpf_rec_tab_en[15:0]
pub(crate) const RPF_REC_TAB_EN_DEFAULT: u32 = 0x0;

// Register address for firmware shared input buffer
pub(crate) const fn MIF_SHARED_BUFFER_IN_ADR(dword: u32) -> u32 {
    0x00012000 + dword * 0x4
}
// Register address for firmware shared output buffer
pub(crate) const fn MIF_SHARED_BUFFER_OUT_ADR(dword: u32) -> u32 {
    0x00013000 + dword * 0x4
}

// pif_host_finished_buf_wr_i Bitfield Definitions
// Preprocessor definitions for the bitfield "pif_host_finished_buf_wr_i".
// PORT="pif_host_finished_buf_wr_i"
// Register address for bitfield rpif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_ADR: u32 = 0x00000e00;
// Bitmask for bitfield pif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_MSK: u32 = 0x00000001;
// Inverted bitmask for bitfield pif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_MSKN: u32 = 0xFFFFFFFE;
// Lower bit position of bitfield pif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_SHIFT: u32 = 0;
// Width of bitfield pif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_WIDTH: u32 = 1;
// Default value of bitfield pif_host_finished_buf_wr_i
pub(crate) const MIF_HOST_FINISHED_WRITE_DEFAULT: u32 = 0x0;

// pif_mcp_finished_buf_rd_i Bitfield Definitions
// Preprocessor definitions for the bitfield "pif_mcp_finished_buf_rd_i".
// PORT="pif_mcp_finished_buf_rd_i"
// Register address for bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_ADR: u32 = 0x00000e04;
// Bitmask for bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_MSK: u32 = 0x00000001;
// Inverted bitmask for bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_MSKN: u32 = 0xFFFFFFFE;
// Lower bit position of bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_SHIFT: u32 = 0;
// Width of bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_WIDTH: u32 = 1;
// Default value of bitfield pif_mcp_finished_buf_rd_i
pub(crate) const MIF_MCP_FINISHED_READ_DEFAULT: u32 = 0x0;

// Register address for bitfield pif_mcp_boot_reg
pub(crate) const MIF_BOOT_REG_ADR: u32 = 0x00003040;

pub(crate) const MCP_HOST_REQ_INT_READY: u32 = 1;

pub(crate) const MCP_HOST_REQ_INT_ADR: u32 = 0x00000F00;
pub(crate) const MCP_HOST_REQ_INT_SET_ADR: u32 = 0x00000F04;
pub(crate) const MCP_HOST_REQ_INT_CLR_ADR: u32 = 0x00000F08;
// Register address for bitfield PTP EXT GPIO TS SEL
pub(crate) const TSG0_EXT_GPIO_TS_INPUT_SEL_ADR: u32 = 0x00003664;
// Bitmask for bitfield PTP EXT GPIO TS SEL
pub(crate) const TSG0_EXT_GPIO_TS_INPUT_SEL_MSK: u32 = 0x00001F00;
// Lower bit position of bitfield PTP EXT GPIO TS SEL
pub(crate) const TSG0_EXT_GPIO_TS_INPUT_SEL_SHIFT: u32 = 8;
// Register address for bitfield TSG EXT GPIO TS SEL
pub(crate) const TSG1_EXT_GPIO_TS_INPUT_SEL_ADR: u32 = 0x00003660;
// Bitmask for bitfield TSG EXT GPIO TS SEL
pub(crate) const TSG1_EXT_GPIO_TS_INPUT_SEL_MSK: u32 = 0x00001F00;
// Lower bit position of bitfield TSG EXT GPIO TS SEL
pub(crate) const TSG1_EXT_GPIO_TS_INPUT_SEL_SHIFT: u32 = 8;
// Register address for bitfield GPIO{P} Special Mode
pub(crate) const fn GPIO_PIN_SPEC_MODE_ADR(pin: u32) -> u32 {
    0x00003698 + pin * 0x4
}
// Bitmask for bitfield GPIO{P} Special Mode
pub(crate) const GPIO_PIN_SPEC_MODE_MSK: u32 = 0x0000000C;
// Lower bit position of bitfield GPIO{P} Special Mode
pub(crate) const GPIO_PIN_SPEC_MODE_SHIFT: u32 = 2;
pub(crate) const GPIO_PIN_SPEC_MODE_TSG1_EVENT_OUTPUT: u32 = 0;
pub(crate) const GPIO_PIN_SPEC_MODE_TSG0_EVENT_OUTPUT: u32 = 2;
pub(crate) const GPIO_PIN_SPEC_MODE_GPIO: u32 = 3;
