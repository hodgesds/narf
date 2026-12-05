// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.c
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.h
//   Original authors: Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic 2 (`hw_atl2`) register accessors: a complete, mechanical
//! port of every function in Linux 7.4-rc5
//! `atlantic/hw_atl2/hw_atl2_llh.c` (declared in `hw_atl2_llh.h`).
//!
//! Each `hw_atl2_<name>` is `<name>` here, takes the register file as
//! `r: &R` (Linux: `struct aq_hw_s *aq_hw`) and keeps the Linux argument
//! order and integer widths (`int` stays `i32`); C pointers become
//! slices / fixed arrays, and the nullable `event_count` / `event_ts`
//! out-pointers of `tsg_gpio_input_event_info_get` become `Option<&mut _>`.
//! The bodies call [`crate::hw`] where Linux calls the `aq_hw_*` helpers.
//! Every function's register traffic was checked against the Linux C on
//! a fake register file.

// Intentionally complete (every Linux accessor is kept); most have no
// caller yet and must not be trimmed.
#![allow(dead_code)]

use super::llh_internal::*;
use crate::hw::{read_reg, read_reg64, read_reg_bit, write_reg, write_reg64, write_reg_bit, RegIo};

/// `hw_atl2_phi_ext_tag_get`: Get Enable usage of extended tags from 32-255.
pub(crate) fn phi_ext_tag_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        PHI_EXT_TAG_EN_ADR,
        PHI_EXT_TAG_EN_MSK,
        PHI_EXT_TAG_EN_SHIFT,
    )
}

/// `hw_atl2_rpf_redirection_table2_select_set`: Set Redirection Table 2 Select
pub(crate) fn rpf_redirection_table2_select_set<R: RegIo + ?Sized>(r: &R, select: u32) {
    write_reg_bit(
        r,
        RPF_PIF_RPF_REDIR2_ENI_ADR,
        RPF_PIF_RPF_REDIR2_ENI_MSK,
        RPF_PIF_RPF_REDIR2_ENI_SHIFT,
        select,
    );
}

/// `hw_atl2_rpf_rss_hash_type_set`: Set RSS HASH type
pub(crate) fn rpf_rss_hash_type_set<R: RegIo + ?Sized>(r: &R, rss_hash_type: u32) {
    write_reg_bit(
        r,
        RPF_PIF_RPF_RSS_HASH_TYPEI_ADR,
        RPF_PIF_RPF_RSS_HASH_TYPEI_MSK,
        RPF_PIF_RPF_RSS_HASH_TYPEI_SHIFT,
        rss_hash_type,
    );
}

/// `hw_atl2_rpf_new_enable_set`: set new RPF enable
pub(crate) fn rpf_new_enable_set<R: RegIo + ?Sized>(r: &R, enable: u32) {
    write_reg_bit(r, RPF_NEW_EN_ADR, RPF_NEW_EN_MSK, RPF_NEW_EN_SHIFT, enable);
}

/// `hw_atl2_rpfl2_uc_flr_tag_set`: set l2 unicast filter tag
pub(crate) fn rpfl2_uc_flr_tag_set<R: RegIo + ?Sized>(r: &R, tag: u32, filter: u32) {
    write_reg_bit(
        r,
        RPFL2UC_TAG_ADR(filter),
        RPFL2UC_TAG_MSK,
        RPFL2UC_TAG_SHIFT,
        tag,
    );
}

/// `hw_atl2_rpfl2_bc_flr_tag_set`: set l2 broadcast filter tag
pub(crate) fn rpfl2_bc_flr_tag_set<R: RegIo + ?Sized>(r: &R, tag: u32) {
    write_reg_bit(
        r,
        RPF_L2_BC_TAG_ADR,
        RPF_L2_BC_TAG_MSK,
        RPF_L2_BC_TAG_SHIFT,
        tag,
    );
}

/// `hw_atl2_new_rpf_rss_redir_set`: set new rss redirection table
pub(crate) fn new_rpf_rss_redir_set<R: RegIo + ?Sized>(r: &R, tc: u32, index: u32, queue: u32) {
    write_reg_bit(
        r,
        RPF_RSS_REDIR_ADR(tc, index),
        RPF_RSS_REDIR_MSK(tc),
        RPF_RSS_REDIR_SHIFT(tc),
        queue,
    );
}

/// `hw_atl2_rpf_vlan_flr_tag_set`: Set VLAN filter tag
pub(crate) fn rpf_vlan_flr_tag_set<R: RegIo + ?Sized>(r: &R, tag: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_TAG_ADR(filter),
        RPF_VL_TAG_MSK,
        RPF_VL_TAG_SHIFT,
        tag,
    );
}

/// `hw_atl2_rpf_etht_flr_tag_set`: set ethertype filter tag
pub(crate) fn rpf_etht_flr_tag_set<R: RegIo + ?Sized>(r: &R, tag: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_TAG_ADR(filter),
        RPF_ET_TAG_MSK,
        RPF_ET_TAG_SHIFT,
        tag,
    );
}

/// `hw_atl2_rpf_etht_flr_tag_get`: get ethertype filter tag
pub(crate) fn rpf_etht_flr_tag_get<R: RegIo + ?Sized>(r: &R, filter: u32) -> u32 {
    read_reg_bit(r, RPF_ET_TAG_ADR(filter), RPF_ET_TAG_MSK, RPF_ET_TAG_SHIFT)
}

/// `hw_atl2_rpf_l3_v4_dest_addr_set`: set L3 v4 dest address
pub(crate) fn rpf_l3_v4_dest_addr_set<R: RegIo + ?Sized>(r: &R, filter: u32, val: u32) {
    let addr_set = 6 + if filter < 4 { 0 } else { 1 };
    let dword = filter % 4;

    write_reg(r, RPF_L3_DA_DW_ADR(addr_set, dword), val);
}

/// `hw_atl2_rpf_l3_v4_src_addr_set`: set L3 v4 src address
pub(crate) fn rpf_l3_v4_src_addr_set<R: RegIo + ?Sized>(r: &R, filter: u32, val: u32) {
    let addr_set = 6 + if filter < 4 { 0 } else { 1 };
    let dword = filter % 4;

    write_reg(r, RPF_L3_SA_DW_ADR(addr_set, dword), val);
}

/// `hw_atl2_rpf_l3_v6_dest_addr_set`: set L3 v6 dest address
pub(crate) fn rpf_l3_v6_dest_addr_set<R: RegIo + ?Sized>(r: &R, location: u8, ipv6_dst: &[u32; 4]) {
    for i in 0..4 {
        write_reg(
            r,
            RPF_L3_DA_DW_ADR(u32::from(location), 3 - i),
            ipv6_dst[i as usize],
        );
    }
}

/// `hw_atl2_rpf_l3_v6_src_addr_set`: set L3 v6 src address
pub(crate) fn rpf_l3_v6_src_addr_set<R: RegIo + ?Sized>(r: &R, location: u8, ipv6_src: &[u32; 4]) {
    for i in 0..4 {
        write_reg(
            r,
            RPF_L3_SA_DW_ADR(u32::from(location), 3 - i),
            ipv6_src[i as usize],
        );
    }
}

/// `hw_atl2_rpf_l3_v4_cmd_set`: set L3 v4 cmd
pub(crate) fn rpf_l3_v4_cmd_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L3_V4_CMD_ADR(filter),
        RPF_L3_V4_CMD_MSK,
        RPF_L3_V4_CMD_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l3_v6_cmd_set`: set L3 v6 cmd
pub(crate) fn rpf_l3_v6_cmd_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L3_V6_CMD_ADR(filter),
        RPF_L3_V6_CMD_MSK,
        RPF_L3_V6_CMD_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l3_v6_v4_select_set`: set L3 v6 v4 select
pub(crate) fn rpf_l3_v6_v4_select_set<R: RegIo + ?Sized>(r: &R, val: u32) {
    write_reg_bit(
        r,
        RPF_L3_V6_V4_SELECT_ADR,
        RPF_L3_V6_V4_SELECT_MSK,
        RPF_L3_V6_V4_SELECT_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l3_v4_tag_set`: set L3 v4 tag
pub(crate) fn rpf_l3_v4_tag_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L3_V4_TAG_ADR(filter),
        RPF_L3_V4_TAG_MSK,
        RPF_L3_V4_TAG_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l3_v6_tag_set`: set L3 v6 tag
pub(crate) fn rpf_l3_v6_tag_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L3_V6_TAG_ADR(filter),
        RPF_L3_V6_TAG_MSK,
        RPF_L3_V6_TAG_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l4_tag_set`: set L4 tag
pub(crate) fn rpf_l4_tag_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L4_TAG_ADR(filter),
        RPF_L4_TAG_MSK,
        RPF_L4_TAG_SHIFT,
        val,
    );
}

/// `hw_atl2_rpf_l4_cmd_set`: set L4 cmd
pub(crate) fn rpf_l4_cmd_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L4_CMD_ADR(filter),
        RPF_L4_CMD_MSK,
        RPF_L4_CMD_SHIFT,
        val,
    );
}

/// `hw_atl2_clock_modif_value_set`. (`static` in Linux)
fn clock_modif_value_set<R: RegIo + ?Sized>(r: &R, clock_sel: u32, ns: u64) {
    write_reg64(r, TSG_REG_ADR!(clock_sel, CLOCK_MODIF_VAL_LSW), ns);
}

/// `hw_atl2_tsg_clock_en`.
pub(crate) fn tsg_clock_en<R: RegIo + ?Sized>(r: &R, clock_sel: u32, clock_enable: u32) {
    write_reg_bit(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_CFG),
        TSG_CLOCK_EN_MSK,
        TSG_CLOCK_EN_SHIFT,
        clock_enable,
    );
}

/// `hw_atl2_tsg_clock_reset`.
pub(crate) fn tsg_clock_reset<R: RegIo + ?Sized>(r: &R, clock_sel: u32) {
    write_reg_bit(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_CFG),
        TSG_SYNC_RESET_MSK,
        TSG_SYNC_RESET_SHIFT,
        1,
    );
    write_reg_bit(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_CFG),
        TSG_SYNC_RESET_MSK,
        TSG_SYNC_RESET_SHIFT,
        0,
    );
}

/// `hw_atl2_tsg_clock_read`.
pub(crate) fn tsg_clock_read<R: RegIo + ?Sized>(r: &R, clock_sel: u32) -> u64 {
    read_reg64(r, TSG_REG_ADR!(clock_sel, READ_CUR_NS_LSW))
}

/// `hw_atl2_tsg_clock_add`.
pub(crate) fn tsg_clock_add<R: RegIo + ?Sized>(r: &R, clock_sel: u32, ns: u64) {
    clock_modif_value_set(r, clock_sel, ns);
    write_reg(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_MODIF_CTRL),
        TSG_ADD_COUNTER_MSK,
    );
}

/// `hw_atl2_tsg_clock_sub`.
pub(crate) fn tsg_clock_sub<R: RegIo + ?Sized>(r: &R, clock_sel: u32, ns: u64) {
    clock_modif_value_set(r, clock_sel, ns);
    write_reg(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_MODIF_CTRL),
        TSG_SUBTRACT_COUNTER_MSK,
    );
}

/// `hw_atl2_tsg_clock_increment_set`.
pub(crate) fn tsg_clock_increment_set<R: RegIo + ?Sized>(r: &R, clock_sel: u32, ns: u32, fns: u32) {
    let nsfns = (ns & 0xff) | (fns & 0xffffff00);

    write_reg(r, TSG_REG_ADR!(clock_sel, CLOCK_INC_CFG), nsfns);
    write_reg(
        r,
        TSG_REG_ADR!(clock_sel, CLOCK_MODIF_CTRL),
        TSG_LOAD_INC_CFG_MSK,
    );
}

/// `hw_atl2_tpb_tps_highest_priority_tc_enable_set`.
pub(crate) fn tpb_tps_highest_priority_tc_enable_set<R: RegIo + ?Sized>(
    r: &R,
    tps_highest_prio_tc_en: u32,
) {
    write_reg_bit(
        r,
        TPB_HIGHEST_PRIO_TC_EN_ADR,
        TPB_HIGHEST_PRIO_TC_EN_MSK,
        TPB_HIGHEST_PRIO_TC_EN_SHIFT,
        tps_highest_prio_tc_en,
    );
}

/// `hw_atl2_tpb_tps_highest_priority_tc_set`.
pub(crate) fn tpb_tps_highest_priority_tc_set<R: RegIo + ?Sized>(r: &R, tps_highest_prio_tc: u32) {
    write_reg_bit(
        r,
        TPB_HIGHEST_PRIO_TC_ADR,
        TPB_HIGHEST_PRIO_TC_MSK,
        TPB_HIGHEST_PRIO_TC_SHIFT,
        tps_highest_prio_tc,
    );
}

/// `hw_atl2_tsg_gpio_isr_to_host_set`.
pub(crate) fn tsg_gpio_isr_to_host_set<R: RegIo + ?Sized>(r: &R, on: i32, clock_sel: u32) {
    write_reg_bit(
        r,
        GLOBAL_HIGH_PRIO_INTERRUPT_1_MASK_ADR,
        if clock_sel == 1 {
            TSG_TSG1_GPIO_INTERRUPT_MSK
        } else {
            TSG_TSG0_GPIO_INTERRUPT_MSK
        },
        if clock_sel == 1 {
            TSG_TSG1_GPIO_INTERRUPT_SHIFT
        } else {
            TSG_TSG0_GPIO_INTERRUPT_SHIFT
        },
        u32::from(on != 0),
    );
}

/// `hw_atl2_tsg_gpio_clear_status`.
pub(crate) fn tsg_gpio_clear_status<R: RegIo + ?Sized>(r: &R) {
    read_reg(r, GLOBAL_INTERNAL_ALARMS_1_ADR);
}

/// `hw_atl2_tsg_gpio_input_event_info_get`.
pub(crate) fn tsg_gpio_input_event_info_get<R: RegIo + ?Sized>(
    r: &R,
    clock_sel: u32,
    event_count: Option<&mut u32>,
    event_ts: Option<&mut u64>,
) {
    if let Some(event_count) = event_count {
        *event_count = read_reg(r, TSG_REG_ADR!(clock_sel, EXT_CLK_COUNT));
    }

    if let Some(event_ts) = event_ts {
        *event_ts = read_reg64(r, TSG_REG_ADR!(clock_sel, GPIO_EVENT_TS_LSW));
    }
}

/// `hw_atl2_tsg_ptp_gpio_gen_pulse`.
pub(crate) fn tsg_ptp_gpio_gen_pulse<R: RegIo + ?Sized>(
    r: &R,
    clk_sel: u32,
    ts: u64,
    period: u32,
    hightime: u32,
) {
    let val = (TSG_GPIO_EVENT_MODE_SET_ON_TIME
        << (TSG_GPIO_EVENT_MODE_SHIFT - TSG_GPIO_OUTPUT_EN_SHIFT))
        | TSG_GPIO_GEN_OUTPUT_EN_MSK
        | TSG_GPIO_OUTPUT_EN_MSK;

    if ts != 0 {
        write_reg64(r, TSG_REG_ADR!(clk_sel, GPIO_EVENT_GEN_TS_LSW), ts);

        write_reg64(
            r,
            TSG_REG_ADR!(clk_sel, GPIO_EVENT_HIGH_TIME_LSW),
            u64::from(hightime),
        );

        // C `u32` arithmetic: `period - hightime` wraps.
        write_reg64(
            r,
            TSG_REG_ADR!(clk_sel, GPIO_EVENT_LOW_TIME_LSW),
            u64::from(period.wrapping_sub(hightime)),
        );
    }

    write_reg_bit(
        r,
        TSG_REG_ADR!(clk_sel, GPIO_EVENT_GEN_CFG),
        TSG_GPIO_EVENT_MODE_MSK | TSG_GPIO_OUTPUT_EN_MSK | TSG_GPIO_GEN_OUTPUT_EN_MSK,
        TSG_GPIO_OUTPUT_EN_SHIFT,
        if ts == 0 { 0 } else { val },
    );
}

/// `hw_atl2_rpf_rx_desc_timestamp_req_set`: Set Rx Descriptor0 Timestamp request
pub(crate) fn rpf_rx_desc_timestamp_req_set<R: RegIo + ?Sized>(
    r: &R,
    request: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        RPF_TIMESTAMP_REQ_DESCD_ADR(descriptor),
        RPF_TIMESTAMP_REQ_DESCD_MSK,
        RPF_TIMESTAMP_REQ_DESCD_SHIFT,
        request,
    );
}

/// `hw_atl2_tpb_tx_tc_q_rand_map_en_set`: set tx random TC-queue mapping enable bit
pub(crate) fn tpb_tx_tc_q_rand_map_en_set<R: RegIo + ?Sized>(r: &R, tc_q_rand_map_en: u32) {
    write_reg_bit(
        r,
        TPB_TX_TC_Q_RAND_MAP_EN_ADR,
        TPB_TX_TC_Q_RAND_MAP_EN_MSK,
        TPB_TX_TC_Q_RAND_MAP_EN_SHIFT,
        tc_q_rand_map_en,
    );
}

/// `hw_atl2_tpb_tx_buf_clk_gate_en_set`: set tx buffer clock gate enable
pub(crate) fn tpb_tx_buf_clk_gate_en_set<R: RegIo + ?Sized>(r: &R, clk_gate_en: u32) {
    write_reg_bit(
        r,
        TPB_TX_BUF_CLK_GATE_EN_ADR,
        TPB_TX_BUF_CLK_GATE_EN_MSK,
        TPB_TX_BUF_CLK_GATE_EN_SHIFT,
        clk_gate_en,
    );
}

/// `hw_atl2_reg_tx_intr_moder_ctrl_set`: Set TX Interrupt Moderation Control Register
pub(crate) fn reg_tx_intr_moder_ctrl_set<R: RegIo + ?Sized>(
    r: &R,
    tx_intr_moderation_ctl: u32,
    queue: u32,
) {
    write_reg(r, TX_INTR_MODERATION_CTL_ADR(queue), tx_intr_moderation_ctl);
}

/// `hw_atl2_tdm_tx_desc_timestamp_writeback_en_set`: Set Tx Descriptor Timestamp writeback Enable
pub(crate) fn tdm_tx_desc_timestamp_writeback_en_set<R: RegIo + ?Sized>(
    r: &R,
    enable: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        TDM_DESCD_TS_WRB_EN_ADR(descriptor),
        TDM_DESCD_TS_WRB_EN_MSK,
        TDM_DESCD_TS_WRB_EN_SHIFT,
        enable,
    );
}

/// `hw_atl2_tdm_tx_desc_timestamp_en_set`: Set Tx Descriptor Timestamp enable
pub(crate) fn tdm_tx_desc_timestamp_en_set<R: RegIo + ?Sized>(r: &R, enable: u32, descriptor: u32) {
    write_reg_bit(
        r,
        TDM_DESCD_TS_EN_ADR(descriptor),
        TDM_DESCD_TS_EN_MSK,
        TDM_DESCD_TS_EN_SHIFT,
        enable,
    );
}

/// `hw_atl2_tdm_tx_desc_avb_en_set`: Set Tx Descriptor AVB enable
pub(crate) fn tdm_tx_desc_avb_en_set<R: RegIo + ?Sized>(r: &R, enable: u32, descriptor: u32) {
    write_reg_bit(
        r,
        TDM_DESCD_AVB_EN_ADR(descriptor),
        TDM_DESCD_AVB_EN_MSK,
        TDM_DESCD_AVB_EN_SHIFT,
        enable,
    );
}

/// `hw_atl2_tps_tx_pkt_shed_data_arb_mode_set`.
pub(crate) fn tps_tx_pkt_shed_data_arb_mode_set<R: RegIo + ?Sized>(r: &R, data_arb_mode: u32) {
    write_reg_bit(
        r,
        TPS_DATA_TC_ARB_MODE_ADR,
        TPS_DATA_TC_ARB_MODE_MSK,
        TPS_DATA_TC_ARB_MODE_SHIFT,
        data_arb_mode,
    );
}

/// `hw_atl2_tps_tx_pkt_shed_tc_data_max_credit_set`: set tx packet scheduler tc data max credit
pub(crate) fn tps_tx_pkt_shed_tc_data_max_credit_set<R: RegIo + ?Sized>(
    r: &R,
    tc: u32,
    max_credit: u32,
) {
    write_reg_bit(
        r,
        TPS_DATA_TCTCREDIT_MAX_ADR(tc),
        TPS_DATA_TCTCREDIT_MAX_MSK,
        TPS_DATA_TCTCREDIT_MAX_SHIFT,
        max_credit,
    );
}

/// `hw_atl2_tps_tx_pkt_shed_tc_data_weight_set`: set tx packet scheduler tc data weight
pub(crate) fn tps_tx_pkt_shed_tc_data_weight_set<R: RegIo + ?Sized>(r: &R, tc: u32, weight: u32) {
    write_reg_bit(
        r,
        TPS_DATA_TCTWEIGHT_ADR(tc),
        TPS_DATA_TCTWEIGHT_MSK,
        TPS_DATA_TCTWEIGHT_SHIFT,
        weight,
    );
}

/// `hw_atl2_tdm_tx_data_read_req_limit_set`.
pub(crate) fn tdm_tx_data_read_req_limit_set<R: RegIo + ?Sized>(r: &R, limit: u32) {
    write_reg_bit(
        r,
        TDM_TX_DATA_RD_REQ_LIMIT_ADR,
        TDM_TX_DATA_RD_REQ_LIMIT_MSK,
        TDM_TX_DATA_RD_REQ_LIMIT_SHIFT,
        limit,
    );
}

/// `hw_atl2_tdm_tx_desc_read_req_limit_set`.
pub(crate) fn tdm_tx_desc_read_req_limit_set<R: RegIo + ?Sized>(r: &R, limit: u32) {
    write_reg_bit(
        r,
        TDM_TX_DESC_RD_REQ_LIMIT_ADR,
        TDM_TX_DESC_RD_REQ_LIMIT_MSK,
        TDM_TX_DESC_RD_REQ_LIMIT_SHIFT,
        limit,
    );
}

/// `hw_atl2_get_hw_version`.
pub(crate) fn get_hw_version<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, FPGA_VER_ADR)
}

/// `hw_atl2_init_launchtime`.
pub(crate) fn init_launchtime<R: RegIo + ?Sized>(r: &R) {
    let hw_ver = get_hw_version(r);

    write_reg_bit(
        r,
        LT_CTRL_ADR,
        LT_CTRL_CLK_RATIO_MSK,
        LT_CTRL_CLK_RATIO_SHIFT,
        if hw_ver < FPGA_VER_U32(1, 0, 0, 0) {
            LT_CTRL_CLK_RATIO_FULL_SPEED
        } else if hw_ver >= FPGA_VER_U32(1, 0, 85, 2) {
            LT_CTRL_CLK_RATIO_HALF_SPEED
        } else {
            LT_CTRL_CLK_RATIO_QUATER_SPEED
        },
    );
}

/// `hw_atl2_rpf_act_rslvr_record_set`: set action resolver record
pub(crate) fn rpf_act_rslvr_record_set<R: RegIo + ?Sized>(
    r: &R,
    location: u8,
    tag: u32,
    mask: u32,
    action: u32,
) {
    write_reg(r, RPF_ACT_RSLVR_REQ_TAG_ADR(u32::from(location)), tag);
    write_reg(r, RPF_ACT_RSLVR_TAG_MASK_ADR(u32::from(location)), mask);
    write_reg(r, RPF_ACT_RSLVR_ACTN_ADR(u32::from(location)), action);
}

/// `hw_atl2_rpf_act_rslvr_section_en_set`: set enable action resolver section
pub(crate) fn rpf_act_rslvr_section_en_set<R: RegIo + ?Sized>(r: &R, sections: u32) {
    write_reg_bit(
        r,
        RPF_REC_TAB_EN_ADR,
        RPF_REC_TAB_EN_MSK,
        RPF_REC_TAB_EN_SHIFT,
        sections,
    );
}

/// `hw_atl2_rpf_act_rslvr_section_en_get`: get enable action resolver section
pub(crate) fn rpf_act_rslvr_section_en_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPF_REC_TAB_EN_ADR,
        RPF_REC_TAB_EN_MSK,
        RPF_REC_TAB_EN_SHIFT,
    )
}

/// `hw_atl2_mif_shared_buf_get`: get data from firmware shared input buffer
pub(crate) fn mif_shared_buf_get<R: RegIo + ?Sized>(
    r: &R,
    offset: i32,
    data: &mut [u32],
    len: i32,
) {
    for (j, i) in (offset..offset + len).enumerate() {
        data[j] = read_reg(r, MIF_SHARED_BUFFER_IN_ADR(i as u32));
    }
}

/// `hw_atl2_mif_shared_buf_write`: set data into firmware shared input buffer
pub(crate) fn mif_shared_buf_write<R: RegIo + ?Sized>(r: &R, offset: i32, data: &[u32], len: i32) {
    for (j, i) in (offset..offset + len).enumerate() {
        write_reg(r, MIF_SHARED_BUFFER_IN_ADR(i as u32), data[j]);
    }
}

/// `hw_atl2_mif_shared_buf_read`: get data from firmware shared output buffer
pub(crate) fn mif_shared_buf_read<R: RegIo + ?Sized>(
    r: &R,
    offset: i32,
    data: &mut [u32],
    len: i32,
) {
    for (j, i) in (offset..offset + len).enumerate() {
        data[j] = read_reg(r, MIF_SHARED_BUFFER_OUT_ADR(i as u32));
    }
}

/// `hw_atl2_mif_host_finished_write_set`: set host finished write shared buffer indication
pub(crate) fn mif_host_finished_write_set<R: RegIo + ?Sized>(r: &R, finish: u32) {
    write_reg_bit(
        r,
        MIF_HOST_FINISHED_WRITE_ADR,
        MIF_HOST_FINISHED_WRITE_MSK,
        MIF_HOST_FINISHED_WRITE_SHIFT,
        finish,
    );
}

/// `hw_atl2_mif_mcp_finished_read_get`: get mcp finished read shared buffer indication
pub(crate) fn mif_mcp_finished_read_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        MIF_MCP_FINISHED_READ_ADR,
        MIF_MCP_FINISHED_READ_MSK,
        MIF_MCP_FINISHED_READ_SHIFT,
    )
}

/// `hw_atl2_mif_mcp_boot_reg_get`: get mcp boot register
pub(crate) fn mif_mcp_boot_reg_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, MIF_BOOT_REG_ADR)
}

/// `hw_atl2_mif_mcp_boot_reg_set`: set mcp boot register
pub(crate) fn mif_mcp_boot_reg_set<R: RegIo + ?Sized>(r: &R, val: u32) {
    write_reg(r, MIF_BOOT_REG_ADR, val);
}

/// `hw_atl2_mif_host_req_int_get`: get host interrupt request
pub(crate) fn mif_host_req_int_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, MCP_HOST_REQ_INT_ADR)
}

/// `hw_atl2_mif_host_req_int_clr`: clear host interrupt request
pub(crate) fn mif_host_req_int_clr<R: RegIo + ?Sized>(r: &R, val: u32) {
    write_reg(r, MCP_HOST_REQ_INT_CLR_ADR, val);
}

/// `hw_atl2_gpio_special_mode_set`: Set GPIO Special Mode
pub(crate) fn gpio_special_mode_set<R: RegIo + ?Sized>(r: &R, gpio_special_mode: u32, pin: u32) {
    write_reg_bit(
        r,
        GPIO_PIN_SPEC_MODE_ADR(pin),
        GPIO_PIN_SPEC_MODE_MSK,
        GPIO_PIN_SPEC_MODE_SHIFT,
        gpio_special_mode,
    );
}
