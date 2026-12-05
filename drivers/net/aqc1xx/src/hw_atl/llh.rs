// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2014-2019 aQuantia Corporation
// Copyright (C) 2019-2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic (`hw_atl`) register accessors: a complete, mechanical port
//! of every function in Linux 7.4-rc5 `atlantic/hw_atl/hw_atl_llh.c`
//! (declared in `hw_atl_llh.h`).
//!
//! Each `hw_atl_<name>` is `<name>` here, takes the register file as
//! `r: &R` (Linux: `struct aq_hw_s *aq_hw`) and keeps the Linux argument
//! order and integer widths; the bodies call [`crate::hw`]`::{write_reg_bit,
//! read_reg_bit, read_reg, write_reg, read_reg64}` exactly where Linux calls
//! `aq_hw_write_reg_bit` / `aq_hw_read_reg_bit` / `aq_hw_read_reg` /
//! `aq_hw_write_reg` / `aq_hw_read_reg64`. The per-function lookup tables
//! are Linux's `static u32` tables verbatim. Every function's register
//! traffic was checked against the Linux C on a fake register file.
//!
//! `hw_atl_llh.h` also declares 13 `hw_atl_reg_mac_msm_*` getters that
//! `hw_atl_llh.c` never defines (no Linux caller can link them); they are
//! not invented here.

// Intentionally complete (every Linux accessor is kept); most have no
// caller yet and must not be trimmed.
#![allow(dead_code, non_upper_case_globals)]

use super::llh_internal::*;
use crate::hw::{read_reg, read_reg64, read_reg_bit, write_reg, write_reg_bit, RegIo};

/// `hw_atl_ts_reset_set`: set temperature sense reset
pub(crate) fn ts_reset_set<R: RegIo + ?Sized>(r: &R, val: u32) {
    write_reg_bit(r, TS_RESET_ADR, TS_RESET_MSK, TS_RESET_SHIFT, val);
}

/// `hw_atl_ts_power_down_set`: set temperature sense power down
pub(crate) fn ts_power_down_set<R: RegIo + ?Sized>(r: &R, val: u32) {
    write_reg_bit(
        r,
        TS_POWER_DOWN_ADR,
        TS_POWER_DOWN_MSK,
        TS_POWER_DOWN_SHIFT,
        val,
    );
}

/// `hw_atl_ts_power_down_get`: get temperature sense power down
pub(crate) fn ts_power_down_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, TS_POWER_DOWN_ADR, TS_POWER_DOWN_MSK, TS_POWER_DOWN_SHIFT)
}

/// `hw_atl_ts_ready_get`: get temperature sense ready
pub(crate) fn ts_ready_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, TS_READY_ADR, TS_READY_MSK, TS_READY_SHIFT)
}

/// `hw_atl_ts_ready_latch_high_get`: get temperature sense ready latch high
pub(crate) fn ts_ready_latch_high_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        TS_READY_LATCH_HIGH_ADR,
        TS_READY_LATCH_HIGH_MSK,
        TS_READY_LATCH_HIGH_SHIFT,
    )
}

/// `hw_atl_ts_data_get`: get temperature sense data
pub(crate) fn ts_data_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, TS_DATA_OUT_ADR, TS_DATA_OUT_MSK, TS_DATA_OUT_SHIFT)
}

/// `hw_atl_smb0_bus_busy_get`: SMBUS0 bus busy
pub(crate) fn smb0_bus_busy_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, SMB0_BUS_BUSY_ADR, SMB0_BUS_BUSY_MSK, SMB0_BUS_BUSY_SHIFT)
}

/// `hw_atl_smb0_byte_transfer_complete_get`: SMBUS0 byte transfer complete
pub(crate) fn smb0_byte_transfer_complete_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        SMB0_BYTE_TRANSFER_COMPLETE_ADR,
        SMB0_BYTE_TRANSFER_COMPLETE_MSK,
        SMB0_BYTE_TRANSFER_COMPLETE_SHIFT,
    )
}

/// `hw_atl_smb0_receive_acknowledged_get`: SMBUS0 receive acknowledged
pub(crate) fn smb0_receive_acknowledged_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        SMB0_RX_ACKNOWLEDGED_ADR,
        SMB0_RX_ACKNOWLEDGED_MSK,
        SMB0_RX_ACKNOWLEDGED_SHIFT,
    )
}

/// `hw_atl_smb0_repeated_start_detect_get`: SMBUS0 repeated start detect
pub(crate) fn smb0_repeated_start_detect_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        SMB0_REPEATED_START_DETECT_ADR,
        SMB0_REPEATED_START_DETECT_MSK,
        SMB0_REPEATED_START_DETECT_SHIFT,
    )
}

/// `hw_atl_smb0_rx_data_get`: SMBUS0 received data register
pub(crate) fn smb0_rx_data_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, SMB0_RECEIVED_DATA_ADR)
}

/// `hw_atl_smb0_tx_data_set`: SMBUS0 set transmitted data (only leftmost byte of data valid)
pub(crate) fn smb0_tx_data_set<R: RegIo + ?Sized>(r: &R, data: u32) {
    write_reg(r, SMB0_TRANSMITTED_DATA_ADR, data);
}

/// `hw_atl_smb0_provisioning2_set`: SMBUS0 provisioning2 command register
pub(crate) fn smb0_provisioning2_set<R: RegIo + ?Sized>(r: &R, data: u32) {
    write_reg(r, SMB0_PROVISIONING2_ADR, data);
}

/// `hw_atl_reg_glb_cpu_sem_set`: set global microprocessor semaphore
pub(crate) fn reg_glb_cpu_sem_set<R: RegIo + ?Sized>(r: &R, glb_cpu_sem: u32, semaphore: u32) {
    write_reg(r, GLB_CPU_SEM_ADR(semaphore), glb_cpu_sem);
}

/// `hw_atl_reg_glb_cpu_sem_get`: get global microprocessor semaphore
pub(crate) fn reg_glb_cpu_sem_get<R: RegIo + ?Sized>(r: &R, semaphore: u32) -> u32 {
    read_reg(r, GLB_CPU_SEM_ADR(semaphore))
}

/// `hw_atl_glb_glb_reg_res_dis_set`: set global register reset disable
pub(crate) fn glb_glb_reg_res_dis_set<R: RegIo + ?Sized>(r: &R, glb_reg_res_dis: u32) {
    write_reg_bit(
        r,
        GLB_REG_RES_DIS_ADR,
        GLB_REG_RES_DIS_MSK,
        GLB_REG_RES_DIS_SHIFT,
        glb_reg_res_dis,
    );
}

/// `hw_atl_glb_soft_res_set`: set soft reset
pub(crate) fn glb_soft_res_set<R: RegIo + ?Sized>(r: &R, soft_res: u32) {
    write_reg_bit(
        r,
        GLB_SOFT_RES_ADR,
        GLB_SOFT_RES_MSK,
        GLB_SOFT_RES_SHIFT,
        soft_res,
    );
}

/// `hw_atl_glb_soft_res_get`: get soft reset
pub(crate) fn glb_soft_res_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, GLB_SOFT_RES_ADR, GLB_SOFT_RES_MSK, GLB_SOFT_RES_SHIFT)
}

/// `hw_atl_reg_glb_mif_id_get`: get global mif identification
pub(crate) fn reg_glb_mif_id_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MIF_ID_ADR)
}

/// `hw_atl_rpb_rx_dma_drop_pkt_cnt_get`.
pub(crate) fn rpb_rx_dma_drop_pkt_cnt_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, RPB_RX_DMA_DROP_PKT_CNT_ADR)
}

/// `hw_atl_stats_rx_dma_good_octet_counter_get`: get rx dma good octet counter
pub(crate) fn stats_rx_dma_good_octet_counter_get<R: RegIo + ?Sized>(r: &R) -> u64 {
    read_reg64(r, STATS_RX_DMA_GOOD_OCTET_COUNTERLSW)
}

/// `hw_atl_stats_rx_dma_good_pkt_counter_get`: get rx dma good packet counter
pub(crate) fn stats_rx_dma_good_pkt_counter_get<R: RegIo + ?Sized>(r: &R) -> u64 {
    read_reg64(r, STATS_RX_DMA_GOOD_PKT_COUNTERLSW)
}

/// `hw_atl_stats_tx_dma_good_octet_counter_get`: get tx dma good octet counter
pub(crate) fn stats_tx_dma_good_octet_counter_get<R: RegIo + ?Sized>(r: &R) -> u64 {
    read_reg64(r, STATS_TX_DMA_GOOD_OCTET_COUNTERLSW)
}

/// `hw_atl_stats_tx_dma_good_pkt_counter_get`: get tx dma good packet counter
pub(crate) fn stats_tx_dma_good_pkt_counter_get<R: RegIo + ?Sized>(r: &R) -> u64 {
    read_reg64(r, STATS_TX_DMA_GOOD_PKT_COUNTERLSW)
}

/// `hw_atl_itr_irq_auto_masklsw_set`: set interrupt auto mask lsw
pub(crate) fn itr_irq_auto_masklsw_set<R: RegIo + ?Sized>(r: &R, irq_auto_masklsw: u32) {
    write_reg(r, ITR_IAMRLSW_ADR, irq_auto_masklsw);
}

/// `hw_atl_itr_irq_map_en_rx_set`: set interrupt mapping enable rx
pub(crate) fn itr_irq_map_en_rx_set<R: RegIo + ?Sized>(r: &R, irq_map_en_rx: u32, rx: u32) {
    // register address for bitfield imr_rx{r}_en
    static itr_imr_rxren_adr: [u32; 32] = [
        0x00002100, 0x00002100, 0x00002104, 0x00002104, 0x00002108, 0x00002108, 0x0000210C,
        0x0000210C, 0x00002110, 0x00002110, 0x00002114, 0x00002114, 0x00002118, 0x00002118,
        0x0000211C, 0x0000211C, 0x00002120, 0x00002120, 0x00002124, 0x00002124, 0x00002128,
        0x00002128, 0x0000212C, 0x0000212C, 0x00002130, 0x00002130, 0x00002134, 0x00002134,
        0x00002138, 0x00002138, 0x0000213C, 0x0000213C,
    ];

    // bitmask for bitfield imr_rx{r}_en
    static itr_imr_rxren_msk: [u32; 32] = [
        0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000,
        0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080,
        0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000,
        0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080, 0x00008000, 0x00000080,
        0x00008000, 0x00000080, 0x00008000, 0x00000080,
    ];

    // lower bit position of bitfield imr_rx{r}_en
    static itr_imr_rxren_shift: [u32; 32] = [
        15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7, 15, 7,
        15, 7, 15, 7, 15, 7,
    ];

    write_reg_bit(
        r,
        itr_imr_rxren_adr[rx as usize],
        itr_imr_rxren_msk[rx as usize],
        itr_imr_rxren_shift[rx as usize],
        irq_map_en_rx,
    );
}

/// `hw_atl_itr_irq_map_en_tx_set`: set interrupt mapping enable tx
pub(crate) fn itr_irq_map_en_tx_set<R: RegIo + ?Sized>(r: &R, irq_map_en_tx: u32, tx: u32) {
    // register address for bitfield imr_tx{t}_en
    static itr_imr_txten_adr: [u32; 32] = [
        0x00002100, 0x00002100, 0x00002104, 0x00002104, 0x00002108, 0x00002108, 0x0000210C,
        0x0000210C, 0x00002110, 0x00002110, 0x00002114, 0x00002114, 0x00002118, 0x00002118,
        0x0000211C, 0x0000211C, 0x00002120, 0x00002120, 0x00002124, 0x00002124, 0x00002128,
        0x00002128, 0x0000212C, 0x0000212C, 0x00002130, 0x00002130, 0x00002134, 0x00002134,
        0x00002138, 0x00002138, 0x0000213C, 0x0000213C,
    ];

    // bitmask for bitfield imr_tx{t}_en
    static itr_imr_txten_msk: [u32; 32] = [
        0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000,
        0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000,
        0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000,
        0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000, 0x80000000, 0x00800000,
        0x80000000, 0x00800000, 0x80000000, 0x00800000,
    ];

    // lower bit position of bitfield imr_tx{t}_en
    static itr_imr_txten_shift: [u32; 32] = [
        31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31, 23, 31,
        23, 31, 23, 31, 23, 31, 23, 31, 23,
    ];

    write_reg_bit(
        r,
        itr_imr_txten_adr[tx as usize],
        itr_imr_txten_msk[tx as usize],
        itr_imr_txten_shift[tx as usize],
        irq_map_en_tx,
    );
}

/// `hw_atl_itr_irq_map_rx_set`: set interrupt mapping rx
pub(crate) fn itr_irq_map_rx_set<R: RegIo + ?Sized>(r: &R, irq_map_rx: u32, rx: u32) {
    // register address for bitfield imr_rx{r}[4:0]
    static itr_imr_rxr_adr: [u32; 32] = [
        0x00002100, 0x00002100, 0x00002104, 0x00002104, 0x00002108, 0x00002108, 0x0000210C,
        0x0000210C, 0x00002110, 0x00002110, 0x00002114, 0x00002114, 0x00002118, 0x00002118,
        0x0000211C, 0x0000211C, 0x00002120, 0x00002120, 0x00002124, 0x00002124, 0x00002128,
        0x00002128, 0x0000212C, 0x0000212C, 0x00002130, 0x00002130, 0x00002134, 0x00002134,
        0x00002138, 0x00002138, 0x0000213C, 0x0000213C,
    ];

    // bitmask for bitfield imr_rx{r}[4:0]
    static itr_imr_rxr_msk: [u32; 32] = [
        0x00001f00, 0x0000001F, 0x00001F00, 0x0000001F, 0x00001f00, 0x0000001F, 0x00001F00,
        0x0000001F, 0x00001f00, 0x0000001F, 0x00001F00, 0x0000001F, 0x00001f00, 0x0000001F,
        0x00001F00, 0x0000001F, 0x00001f00, 0x0000001F, 0x00001F00, 0x0000001F, 0x00001f00,
        0x0000001F, 0x00001F00, 0x0000001F, 0x00001f00, 0x0000001F, 0x00001F00, 0x0000001F,
        0x00001f00, 0x0000001F, 0x00001F00, 0x0000001F,
    ];

    // lower bit position of bitfield imr_rx{r}[4:0]
    static itr_imr_rxr_shift: [u32; 32] = [
        8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0, 8, 0,
        8, 0,
    ];

    write_reg_bit(
        r,
        itr_imr_rxr_adr[rx as usize],
        itr_imr_rxr_msk[rx as usize],
        itr_imr_rxr_shift[rx as usize],
        irq_map_rx,
    );
}

/// `hw_atl_itr_irq_map_tx_set`: set interrupt mapping tx
pub(crate) fn itr_irq_map_tx_set<R: RegIo + ?Sized>(r: &R, irq_map_tx: u32, tx: u32) {
    // register address for bitfield imr_tx{t}[4:0]
    static itr_imr_txt_adr: [u32; 32] = [
        0x00002100, 0x00002100, 0x00002104, 0x00002104, 0x00002108, 0x00002108, 0x0000210C,
        0x0000210C, 0x00002110, 0x00002110, 0x00002114, 0x00002114, 0x00002118, 0x00002118,
        0x0000211C, 0x0000211C, 0x00002120, 0x00002120, 0x00002124, 0x00002124, 0x00002128,
        0x00002128, 0x0000212C, 0x0000212C, 0x00002130, 0x00002130, 0x00002134, 0x00002134,
        0x00002138, 0x00002138, 0x0000213C, 0x0000213C,
    ];

    // bitmask for bitfield imr_tx{t}[4:0]
    static itr_imr_txt_msk: [u32; 32] = [
        0x1f000000, 0x001F0000, 0x1F000000, 0x001F0000, 0x1f000000, 0x001F0000, 0x1F000000,
        0x001F0000, 0x1f000000, 0x001F0000, 0x1F000000, 0x001F0000, 0x1f000000, 0x001F0000,
        0x1F000000, 0x001F0000, 0x1f000000, 0x001F0000, 0x1F000000, 0x001F0000, 0x1f000000,
        0x001F0000, 0x1F000000, 0x001F0000, 0x1f000000, 0x001F0000, 0x1F000000, 0x001F0000,
        0x1f000000, 0x001F0000, 0x1F000000, 0x001F0000,
    ];

    // lower bit position of bitfield imr_tx{t}[4:0]
    static itr_imr_txt_shift: [u32; 32] = [
        24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24, 16, 24,
        16, 24, 16, 24, 16, 24, 16, 24, 16,
    ];

    write_reg_bit(
        r,
        itr_imr_txt_adr[tx as usize],
        itr_imr_txt_msk[tx as usize],
        itr_imr_txt_shift[tx as usize],
        irq_map_tx,
    );
}

/// `hw_atl_itr_irq_msk_clearlsw_set`: set interrupt mask clear lsw
pub(crate) fn itr_irq_msk_clearlsw_set<R: RegIo + ?Sized>(r: &R, irq_msk_clearlsw: u32) {
    write_reg(r, ITR_IMCRLSW_ADR, irq_msk_clearlsw);
}

/// `hw_atl_itr_irq_msk_setlsw_set`: set interrupt mask set lsw
pub(crate) fn itr_irq_msk_setlsw_set<R: RegIo + ?Sized>(r: &R, irq_msk_setlsw: u32) {
    write_reg(r, ITR_IMSRLSW_ADR, irq_msk_setlsw);
}

/// `hw_atl_itr_irq_reg_res_dis_set`: set interrupt register reset disable
pub(crate) fn itr_irq_reg_res_dis_set<R: RegIo + ?Sized>(r: &R, irq_reg_res_dis: u32) {
    write_reg_bit(
        r,
        ITR_REG_RES_DSBL_ADR,
        ITR_REG_RES_DSBL_MSK,
        ITR_REG_RES_DSBL_SHIFT,
        irq_reg_res_dis,
    );
}

/// `hw_atl_itr_irq_status_clearlsw_set`: set interrupt status clear lsw
pub(crate) fn itr_irq_status_clearlsw_set<R: RegIo + ?Sized>(r: &R, irq_status_clearlsw: u32) {
    write_reg(r, ITR_ISCRLSW_ADR, irq_status_clearlsw);
}

/// `hw_atl_itr_irq_statuslsw_get`: get interrupt status lsw
pub(crate) fn itr_irq_statuslsw_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, ITR_ISRLSW_ADR)
}

/// `hw_atl_itr_res_irq_get`: get reset interrupt
pub(crate) fn itr_res_irq_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, ITR_RES_ADR, ITR_RES_MSK, ITR_RES_SHIFT)
}

/// `hw_atl_itr_res_irq_set`: set reset interrupt
pub(crate) fn itr_res_irq_set<R: RegIo + ?Sized>(r: &R, res_irq: u32) {
    write_reg_bit(r, ITR_RES_ADR, ITR_RES_MSK, ITR_RES_SHIFT, res_irq);
}

/// `hw_atl_itr_rsc_en_set`: set RSC interrupt
pub(crate) fn itr_rsc_en_set<R: RegIo + ?Sized>(r: &R, enable: u32) {
    write_reg(r, ITR_RSC_EN_ADR, enable);
}

/// `hw_atl_itr_rsc_delay_set`: set RSC delay
pub(crate) fn itr_rsc_delay_set<R: RegIo + ?Sized>(r: &R, delay: u32) {
    write_reg_bit(
        r,
        ITR_RSC_DELAY_ADR,
        ITR_RSC_DELAY_MSK,
        ITR_RSC_DELAY_SHIFT,
        delay,
    );
}

/// `hw_atl_rdm_cpu_id_set`: set cpu id
pub(crate) fn rdm_cpu_id_set<R: RegIo + ?Sized>(r: &R, cpuid: u32, dca: u32) {
    write_reg_bit(
        r,
        RDM_DCADCPUID_ADR(dca),
        RDM_DCADCPUID_MSK,
        RDM_DCADCPUID_SHIFT,
        cpuid,
    );
}

/// `hw_atl_rdm_rx_dca_en_set`: set rx dca enable
pub(crate) fn rdm_rx_dca_en_set<R: RegIo + ?Sized>(r: &R, rx_dca_en: u32) {
    write_reg_bit(
        r,
        RDM_DCA_EN_ADR,
        RDM_DCA_EN_MSK,
        RDM_DCA_EN_SHIFT,
        rx_dca_en,
    );
}

/// `hw_atl_rdm_rx_dca_mode_set`: set rx dca mode
pub(crate) fn rdm_rx_dca_mode_set<R: RegIo + ?Sized>(r: &R, rx_dca_mode: u32) {
    write_reg_bit(
        r,
        RDM_DCA_MODE_ADR,
        RDM_DCA_MODE_MSK,
        RDM_DCA_MODE_SHIFT,
        rx_dca_mode,
    );
}

/// `hw_atl_rdm_rx_desc_data_buff_size_set`: set rx descriptor data buffer size
pub(crate) fn rdm_rx_desc_data_buff_size_set<R: RegIo + ?Sized>(
    r: &R,
    rx_desc_data_buff_size: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        RDM_DESCDDATA_SIZE_ADR(descriptor),
        RDM_DESCDDATA_SIZE_MSK,
        RDM_DESCDDATA_SIZE_SHIFT,
        rx_desc_data_buff_size,
    );
}

/// `hw_atl_rdm_rx_desc_dca_en_set`: set rx descriptor dca enable
pub(crate) fn rdm_rx_desc_dca_en_set<R: RegIo + ?Sized>(r: &R, rx_desc_dca_en: u32, dca: u32) {
    write_reg_bit(
        r,
        RDM_DCADDESC_EN_ADR(dca),
        RDM_DCADDESC_EN_MSK,
        RDM_DCADDESC_EN_SHIFT,
        rx_desc_dca_en,
    );
}

/// `hw_atl_rdm_rx_desc_en_set`: set rx descriptor enable
pub(crate) fn rdm_rx_desc_en_set<R: RegIo + ?Sized>(r: &R, rx_desc_en: u32, descriptor: u32) {
    write_reg_bit(
        r,
        RDM_DESCDEN_ADR(descriptor),
        RDM_DESCDEN_MSK,
        RDM_DESCDEN_SHIFT,
        rx_desc_en,
    );
}

/// `hw_atl_rdm_rx_desc_head_buff_size_set`: set rx descriptor header buffer size
pub(crate) fn rdm_rx_desc_head_buff_size_set<R: RegIo + ?Sized>(
    r: &R,
    rx_desc_head_buff_size: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        RDM_DESCDHDR_SIZE_ADR(descriptor),
        RDM_DESCDHDR_SIZE_MSK,
        RDM_DESCDHDR_SIZE_SHIFT,
        rx_desc_head_buff_size,
    );
}

/// `hw_atl_rdm_rx_desc_head_splitting_set`: set rx descriptor header splitting
pub(crate) fn rdm_rx_desc_head_splitting_set<R: RegIo + ?Sized>(
    r: &R,
    rx_desc_head_splitting: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        RDM_DESCDHDR_SPLIT_ADR(descriptor),
        RDM_DESCDHDR_SPLIT_MSK,
        RDM_DESCDHDR_SPLIT_SHIFT,
        rx_desc_head_splitting,
    );
}

/// `hw_atl_rdm_rx_desc_head_ptr_get`: get rx descriptor head pointer
pub(crate) fn rdm_rx_desc_head_ptr_get<R: RegIo + ?Sized>(r: &R, descriptor: u32) -> u32 {
    read_reg_bit(
        r,
        RDM_DESCDHD_ADR(descriptor),
        RDM_DESCDHD_MSK,
        RDM_DESCDHD_SHIFT,
    )
}

/// `hw_atl_rdm_rx_desc_len_set`: set rx descriptor length
pub(crate) fn rdm_rx_desc_len_set<R: RegIo + ?Sized>(r: &R, rx_desc_len: u32, descriptor: u32) {
    write_reg_bit(
        r,
        RDM_DESCDLEN_ADR(descriptor),
        RDM_DESCDLEN_MSK,
        RDM_DESCDLEN_SHIFT,
        rx_desc_len,
    );
}

/// `hw_atl_rdm_rx_desc_res_set`: set rx descriptor reset
pub(crate) fn rdm_rx_desc_res_set<R: RegIo + ?Sized>(r: &R, rx_desc_res: u32, descriptor: u32) {
    write_reg_bit(
        r,
        RDM_DESCDRESET_ADR(descriptor),
        RDM_DESCDRESET_MSK,
        RDM_DESCDRESET_SHIFT,
        rx_desc_res,
    );
}

/// `hw_atl_rdm_rx_desc_wr_wb_irq_en_set`: set rx descriptor write-back interrupt enable
pub(crate) fn rdm_rx_desc_wr_wb_irq_en_set<R: RegIo + ?Sized>(r: &R, rx_desc_wr_wb_irq_en: u32) {
    write_reg_bit(
        r,
        RDM_INT_DESC_WRB_EN_ADR,
        RDM_INT_DESC_WRB_EN_MSK,
        RDM_INT_DESC_WRB_EN_SHIFT,
        rx_desc_wr_wb_irq_en,
    );
}

/// `hw_atl_rdm_rx_head_dca_en_set`: set rx header dca enable
pub(crate) fn rdm_rx_head_dca_en_set<R: RegIo + ?Sized>(r: &R, rx_head_dca_en: u32, dca: u32) {
    write_reg_bit(
        r,
        RDM_DCADHDR_EN_ADR(dca),
        RDM_DCADHDR_EN_MSK,
        RDM_DCADHDR_EN_SHIFT,
        rx_head_dca_en,
    );
}

/// `hw_atl_rdm_rx_pld_dca_en_set`: set rx payload dca enable
pub(crate) fn rdm_rx_pld_dca_en_set<R: RegIo + ?Sized>(r: &R, rx_pld_dca_en: u32, dca: u32) {
    write_reg_bit(
        r,
        RDM_DCADPAY_EN_ADR(dca),
        RDM_DCADPAY_EN_MSK,
        RDM_DCADPAY_EN_SHIFT,
        rx_pld_dca_en,
    );
}

/// `hw_atl_rdm_rdm_intr_moder_en_set`: Set RDM Interrupt Moderation Enable
pub(crate) fn rdm_rdm_intr_moder_en_set<R: RegIo + ?Sized>(r: &R, rdm_intr_moder_en: u32) {
    write_reg_bit(
        r,
        RDM_INT_RIM_EN_ADR,
        RDM_INT_RIM_EN_MSK,
        RDM_INT_RIM_EN_SHIFT,
        rdm_intr_moder_en,
    );
}

/// `hw_atl_reg_gen_irq_map_set`: set general interrupt mapping register
pub(crate) fn reg_gen_irq_map_set<R: RegIo + ?Sized>(r: &R, gen_intr_map: u32, regidx: u32) {
    write_reg(r, GEN_INTR_MAP_ADR(regidx), gen_intr_map);
}

/// `hw_atl_reg_gen_irq_status_get`: get general interrupt status register
pub(crate) fn reg_gen_irq_status_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GEN_INTR_STAT_ADR)
}

/// `hw_atl_reg_irq_glb_ctl_set`: set interrupt global control register
pub(crate) fn reg_irq_glb_ctl_set<R: RegIo + ?Sized>(r: &R, intr_glb_ctl: u32) {
    write_reg(r, INTR_GLB_CTL_ADR, intr_glb_ctl);
}

/// `hw_atl_reg_irq_thr_set`: set interrupt throttle register
pub(crate) fn reg_irq_thr_set<R: RegIo + ?Sized>(r: &R, intr_thr: u32, throttle: u32) {
    write_reg(r, INTR_THR_ADR(throttle), intr_thr);
}

/// `hw_atl_reg_rx_dma_desc_base_addresslswset`: set rx dma descriptor base address lsw
pub(crate) fn reg_rx_dma_desc_base_addresslswset<R: RegIo + ?Sized>(
    r: &R,
    rx_dma_desc_base_addrlsw: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        RX_DMA_DESC_BASE_ADDRLSW_ADR(descriptor),
        rx_dma_desc_base_addrlsw,
    );
}

/// `hw_atl_reg_rx_dma_desc_base_addressmswset`: set rx dma descriptor base address msw
pub(crate) fn reg_rx_dma_desc_base_addressmswset<R: RegIo + ?Sized>(
    r: &R,
    rx_dma_desc_base_addrmsw: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        RX_DMA_DESC_BASE_ADDRMSW_ADR(descriptor),
        rx_dma_desc_base_addrmsw,
    );
}

/// `hw_atl_reg_rx_dma_desc_status_get`: get rx dma descriptor status register
pub(crate) fn reg_rx_dma_desc_status_get<R: RegIo + ?Sized>(r: &R, descriptor: u32) -> u32 {
    read_reg(r, RX_DMA_DESC_STAT_ADR(descriptor))
}

/// `hw_atl_reg_rx_dma_desc_tail_ptr_set`: set rx dma descriptor tail pointer register
pub(crate) fn reg_rx_dma_desc_tail_ptr_set<R: RegIo + ?Sized>(
    r: &R,
    rx_dma_desc_tail_ptr: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        RX_DMA_DESC_TAIL_PTR_ADR(descriptor),
        rx_dma_desc_tail_ptr,
    );
}

/// `hw_atl_reg_rx_flr_mcst_flr_msk_set`: set rx filter multicast filter mask register
pub(crate) fn reg_rx_flr_mcst_flr_msk_set<R: RegIo + ?Sized>(r: &R, rx_flr_mcst_flr_msk: u32) {
    write_reg(r, RX_FLR_MCST_FLR_MSK_ADR, rx_flr_mcst_flr_msk);
}

/// `hw_atl_reg_rx_flr_mcst_flr_set`: set rx filter multicast filter register
pub(crate) fn reg_rx_flr_mcst_flr_set<R: RegIo + ?Sized>(r: &R, rx_flr_mcst_flr: u32, filter: u32) {
    write_reg(r, RX_FLR_MCST_FLR_ADR(filter), rx_flr_mcst_flr);
}

/// `hw_atl_reg_rx_flr_rss_control1set`: set rx filter rss control register 1
pub(crate) fn reg_rx_flr_rss_control1set<R: RegIo + ?Sized>(r: &R, rx_flr_rss_control1: u32) {
    write_reg(r, RX_FLR_RSS_CONTROL1_ADR, rx_flr_rss_control1);
}

/// `hw_atl_reg_rx_flr_control2_set`: Set RX Filter Control Register 2
pub(crate) fn reg_rx_flr_control2_set<R: RegIo + ?Sized>(r: &R, rx_filter_control2: u32) {
    write_reg(r, RX_FLR_CONTROL2_ADR, rx_filter_control2);
}

/// `hw_atl_reg_rx_intr_moder_ctrl_set`: Set RX Interrupt Moderation Control Register
pub(crate) fn reg_rx_intr_moder_ctrl_set<R: RegIo + ?Sized>(
    r: &R,
    rx_intr_moderation_ctl: u32,
    queue: u32,
) {
    write_reg(r, RX_INTR_MODERATION_CTL_ADR(queue), rx_intr_moderation_ctl);
}

/// `hw_atl_reg_tx_dma_debug_ctl_set`: set tx dma debug control
pub(crate) fn reg_tx_dma_debug_ctl_set<R: RegIo + ?Sized>(r: &R, tx_dma_debug_ctl: u32) {
    write_reg(r, TX_DMA_DEBUG_CTL_ADR, tx_dma_debug_ctl);
}

/// `hw_atl_reg_tx_dma_desc_base_addresslswset`: set tx dma descriptor base address lsw
pub(crate) fn reg_tx_dma_desc_base_addresslswset<R: RegIo + ?Sized>(
    r: &R,
    tx_dma_desc_base_addrlsw: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        TX_DMA_DESC_BASE_ADDRLSW_ADR(descriptor),
        tx_dma_desc_base_addrlsw,
    );
}

/// `hw_atl_reg_tx_dma_desc_base_addressmswset`: set tx dma descriptor base address msw
pub(crate) fn reg_tx_dma_desc_base_addressmswset<R: RegIo + ?Sized>(
    r: &R,
    tx_dma_desc_base_addrmsw: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        TX_DMA_DESC_BASE_ADDRMSW_ADR(descriptor),
        tx_dma_desc_base_addrmsw,
    );
}

/// `hw_atl_reg_tx_dma_desc_tail_ptr_set`: set tx dma descriptor tail pointer register
pub(crate) fn reg_tx_dma_desc_tail_ptr_set<R: RegIo + ?Sized>(
    r: &R,
    tx_dma_desc_tail_ptr: u32,
    descriptor: u32,
) {
    write_reg(
        r,
        TX_DMA_DESC_TAIL_PTR_ADR(descriptor),
        tx_dma_desc_tail_ptr,
    );
}

/// `hw_atl_reg_tx_intr_moder_ctrl_set`: Set TX Interrupt Moderation Control Register
pub(crate) fn reg_tx_intr_moder_ctrl_set<R: RegIo + ?Sized>(
    r: &R,
    tx_intr_moderation_ctl: u32,
    queue: u32,
) {
    write_reg(r, TX_INTR_MODERATION_CTL_ADR(queue), tx_intr_moderation_ctl);
}

/// `hw_atl_rpb_dma_sys_lbk_set`: set dma system loopback
pub(crate) fn rpb_dma_sys_lbk_set<R: RegIo + ?Sized>(r: &R, dma_sys_lbk: u32) {
    write_reg_bit(
        r,
        RPB_DMA_SYS_LBK_ADR,
        RPB_DMA_SYS_LBK_MSK,
        RPB_DMA_SYS_LBK_SHIFT,
        dma_sys_lbk,
    );
}

/// `hw_atl_rpb_dma_net_lbk_set`: set dma network loopback
pub(crate) fn rpb_dma_net_lbk_set<R: RegIo + ?Sized>(r: &R, dma_net_lbk: u32) {
    write_reg_bit(
        r,
        RPB_DMA_NET_LBK_ADR,
        RPB_DMA_NET_LBK_MSK,
        RPB_DMA_NET_LBK_SHIFT,
        dma_net_lbk,
    );
}

/// `hw_atl_rpb_rpf_rx_traf_class_mode_set`: set rx traffic class mode
pub(crate) fn rpb_rpf_rx_traf_class_mode_set<R: RegIo + ?Sized>(r: &R, rx_traf_class_mode: u32) {
    write_reg_bit(
        r,
        RPB_RPF_RX_TC_MODE_ADR,
        RPB_RPF_RX_TC_MODE_MSK,
        RPB_RPF_RX_TC_MODE_SHIFT,
        rx_traf_class_mode,
    );
}

/// `hw_atl_rpb_rpf_rx_traf_class_mode_get`: get rx traffic class mode
pub(crate) fn rpb_rpf_rx_traf_class_mode_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPB_RPF_RX_TC_MODE_ADR,
        RPB_RPF_RX_TC_MODE_MSK,
        RPB_RPF_RX_TC_MODE_SHIFT,
    )
}

/// `hw_atl_rpb_rx_buff_en_set`: set rx buffer enable
pub(crate) fn rpb_rx_buff_en_set<R: RegIo + ?Sized>(r: &R, rx_buff_en: u32) {
    write_reg_bit(
        r,
        RPB_RX_BUF_EN_ADR,
        RPB_RX_BUF_EN_MSK,
        RPB_RX_BUF_EN_SHIFT,
        rx_buff_en,
    );
}

/// `hw_atl_rpb_rx_buff_hi_threshold_per_tc_set`: set rx buffer high threshold (per tc)
pub(crate) fn rpb_rx_buff_hi_threshold_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    rx_buff_hi_threshold_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        RPB_RXBHI_THRESH_ADR(buffer),
        RPB_RXBHI_THRESH_MSK,
        RPB_RXBHI_THRESH_SHIFT,
        rx_buff_hi_threshold_per_tc,
    );
}

/// `hw_atl_rpb_rx_buff_lo_threshold_per_tc_set`: set rx buffer low threshold (per tc)
pub(crate) fn rpb_rx_buff_lo_threshold_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    rx_buff_lo_threshold_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        RPB_RXBLO_THRESH_ADR(buffer),
        RPB_RXBLO_THRESH_MSK,
        RPB_RXBLO_THRESH_SHIFT,
        rx_buff_lo_threshold_per_tc,
    );
}

/// `hw_atl_rpb_rx_flow_ctl_mode_set`: set rx flow control mode
pub(crate) fn rpb_rx_flow_ctl_mode_set<R: RegIo + ?Sized>(r: &R, rx_flow_ctl_mode: u32) {
    write_reg_bit(
        r,
        RPB_RX_FC_MODE_ADR,
        RPB_RX_FC_MODE_MSK,
        RPB_RX_FC_MODE_SHIFT,
        rx_flow_ctl_mode,
    );
}

/// `hw_atl_rdm_rx_dma_desc_cache_init_tgl`: toggle rdm rx dma descriptor cache init
pub(crate) fn rdm_rx_dma_desc_cache_init_tgl<R: RegIo + ?Sized>(r: &R) {
    let val = read_reg_bit(
        r,
        RDM_RX_DMA_DESC_CACHE_INIT_ADR,
        RDM_RX_DMA_DESC_CACHE_INIT_MSK,
        RDM_RX_DMA_DESC_CACHE_INIT_SHIFT,
    );

    write_reg_bit(
        r,
        RDM_RX_DMA_DESC_CACHE_INIT_ADR,
        RDM_RX_DMA_DESC_CACHE_INIT_MSK,
        RDM_RX_DMA_DESC_CACHE_INIT_SHIFT,
        val ^ 1,
    );
}

/// `hw_atl_rdm_rx_dma_desc_cache_init_done_get`: get rdm rx dma descriptor cache init done
pub(crate) fn rdm_rx_dma_desc_cache_init_done_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RDM_RX_DMA_DESC_CACHE_INIT_DONE_ADR,
        RDM_RX_DMA_DESC_CACHE_INIT_DONE_MSK,
        RDM_RX_DMA_DESC_CACHE_INIT_DONE_SHIFT,
    )
}

/// `hw_atl_rpb_rx_pkt_buff_size_per_tc_set`: set rx packet buffer size (per tc)
pub(crate) fn rpb_rx_pkt_buff_size_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    rx_pkt_buff_size_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        RPB_RXBBUF_SIZE_ADR(buffer),
        RPB_RXBBUF_SIZE_MSK,
        RPB_RXBBUF_SIZE_SHIFT,
        rx_pkt_buff_size_per_tc,
    );
}

/// `hw_atl_rpb_rx_xoff_en_per_tc_set`: set rx xoff enable (per tc)
pub(crate) fn rpb_rx_xoff_en_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    rx_xoff_en_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        RPB_RXBXOFF_EN_ADR(buffer),
        RPB_RXBXOFF_EN_MSK,
        RPB_RXBXOFF_EN_SHIFT,
        rx_xoff_en_per_tc,
    );
}

/// `hw_atl_rpfl2broadcast_count_threshold_set`: set l2 broadcast count threshold
pub(crate) fn rpfl2broadcast_count_threshold_set<R: RegIo + ?Sized>(
    r: &R,
    l2broadcast_count_threshold: u32,
) {
    write_reg_bit(
        r,
        RPFL2BC_THRESH_ADR,
        RPFL2BC_THRESH_MSK,
        RPFL2BC_THRESH_SHIFT,
        l2broadcast_count_threshold,
    );
}

/// `hw_atl_rpfl2broadcast_en_set`: set l2 broadcast enable
pub(crate) fn rpfl2broadcast_en_set<R: RegIo + ?Sized>(r: &R, l2broadcast_en: u32) {
    write_reg_bit(
        r,
        RPFL2BC_EN_ADR,
        RPFL2BC_EN_MSK,
        RPFL2BC_EN_SHIFT,
        l2broadcast_en,
    );
}

/// `hw_atl_rpfl2broadcast_flr_act_set`: set l2 broadcast filter action
pub(crate) fn rpfl2broadcast_flr_act_set<R: RegIo + ?Sized>(r: &R, l2broadcast_flr_act: u32) {
    write_reg_bit(
        r,
        RPFL2BC_ACT_ADR,
        RPFL2BC_ACT_MSK,
        RPFL2BC_ACT_SHIFT,
        l2broadcast_flr_act,
    );
}

/// `hw_atl_rpfl2multicast_flr_en_set`: set l2 multicast filter enable
pub(crate) fn rpfl2multicast_flr_en_set<R: RegIo + ?Sized>(
    r: &R,
    l2multicast_flr_en: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPFL2MC_ENF_ADR(filter),
        RPFL2MC_ENF_MSK,
        RPFL2MC_ENF_SHIFT,
        l2multicast_flr_en,
    );
}

/// `hw_atl_rpfl2promiscuous_mode_en_get`: get l2 promiscuous mode enable
pub(crate) fn rpfl2promiscuous_mode_en_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPFL2PROMIS_MODE_ADR,
        RPFL2PROMIS_MODE_MSK,
        RPFL2PROMIS_MODE_SHIFT,
    )
}

/// `hw_atl_rpfl2promiscuous_mode_en_set`: set l2 promiscuous mode enable
pub(crate) fn rpfl2promiscuous_mode_en_set<R: RegIo + ?Sized>(r: &R, l2promiscuous_mode_en: u32) {
    write_reg_bit(
        r,
        RPFL2PROMIS_MODE_ADR,
        RPFL2PROMIS_MODE_MSK,
        RPFL2PROMIS_MODE_SHIFT,
        l2promiscuous_mode_en,
    );
}

/// `hw_atl_rpfl2unicast_flr_act_set`: set l2 unicast filter action
pub(crate) fn rpfl2unicast_flr_act_set<R: RegIo + ?Sized>(
    r: &R,
    l2unicast_flr_act: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPFL2UC_ACTF_ADR(filter),
        RPFL2UC_ACTF_MSK,
        RPFL2UC_ACTF_SHIFT,
        l2unicast_flr_act,
    );
}

/// `hw_atl_rpfl2_uc_flr_en_set`: set l2 unicast filter enable
pub(crate) fn rpfl2_uc_flr_en_set<R: RegIo + ?Sized>(r: &R, l2unicast_flr_en: u32, filter: u32) {
    write_reg_bit(
        r,
        RPFL2UC_ENF_ADR(filter),
        RPFL2UC_ENF_MSK,
        RPFL2UC_ENF_SHIFT,
        l2unicast_flr_en,
    );
}

/// `hw_atl_rpfl2unicast_dest_addresslsw_set`: set l2 unicast destination address lsw
pub(crate) fn rpfl2unicast_dest_addresslsw_set<R: RegIo + ?Sized>(
    r: &R,
    l2unicast_dest_addresslsw: u32,
    filter: u32,
) {
    write_reg(r, RPFL2UC_DAFLSW_ADR(filter), l2unicast_dest_addresslsw);
}

/// `hw_atl_rpfl2unicast_dest_addressmsw_set`: set l2 unicast destination address msw
pub(crate) fn rpfl2unicast_dest_addressmsw_set<R: RegIo + ?Sized>(
    r: &R,
    l2unicast_dest_addressmsw: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPFL2UC_DAFMSW_ADR(filter),
        RPFL2UC_DAFMSW_MSK,
        RPFL2UC_DAFMSW_SHIFT,
        l2unicast_dest_addressmsw,
    );
}

/// `hw_atl_rpfl2_accept_all_mc_packets_set`: Set L2 Accept all Multicast packets
pub(crate) fn rpfl2_accept_all_mc_packets_set<R: RegIo + ?Sized>(
    r: &R,
    l2_accept_all_mc_packets: u32,
) {
    write_reg_bit(
        r,
        RPFL2MC_ACCEPT_ALL_ADR,
        RPFL2MC_ACCEPT_ALL_MSK,
        RPFL2MC_ACCEPT_ALL_SHIFT,
        l2_accept_all_mc_packets,
    );
}

/// `hw_atl_rpf_rpb_user_priority_tc_map_set`: set user-priority tc mapping
pub(crate) fn rpf_rpb_user_priority_tc_map_set<R: RegIo + ?Sized>(
    r: &R,
    user_priority: u32,
    tc: u32,
) {
    // register address for bitfield rx_tc_up{t}[2:0]
    static rpf_rpb_rx_tc_upt_adr: [u32; 8] = [
        0x000054c4, 0x000054C4, 0x000054C4, 0x000054C4, 0x000054c4, 0x000054C4, 0x000054C4,
        0x000054C4,
    ];

    // bitmask for bitfield rx_tc_up{t}[2:0]
    static rpf_rpb_rx_tc_upt_msk: [u32; 8] = [
        0x00000007, 0x00000070, 0x00000700, 0x00007000, 0x00070000, 0x00700000, 0x07000000,
        0x70000000,
    ];

    // lower bit position of bitfield rx_tc_up{t}[2:0]
    static rpf_rpb_rx_tc_upt_shft: [u32; 8] = [0, 4, 8, 12, 16, 20, 24, 28];

    write_reg_bit(
        r,
        rpf_rpb_rx_tc_upt_adr[user_priority as usize],
        rpf_rpb_rx_tc_upt_msk[user_priority as usize],
        rpf_rpb_rx_tc_upt_shft[user_priority as usize],
        tc,
    );
}

/// `hw_atl_rpf_rss_key_addr_set`: set rss key address
pub(crate) fn rpf_rss_key_addr_set<R: RegIo + ?Sized>(r: &R, rss_key_addr: u32) {
    write_reg_bit(
        r,
        RPF_RSS_KEY_ADDR_ADR,
        RPF_RSS_KEY_ADDR_MSK,
        RPF_RSS_KEY_ADDR_SHIFT,
        rss_key_addr,
    );
}

/// `hw_atl_rpf_rss_key_wr_data_set`: set rss key write data
pub(crate) fn rpf_rss_key_wr_data_set<R: RegIo + ?Sized>(r: &R, rss_key_wr_data: u32) {
    write_reg(r, RPF_RSS_KEY_WR_DATA_ADR, rss_key_wr_data);
}

/// `hw_atl_rpf_rss_key_wr_en_get`: get rss key write enable
pub(crate) fn rpf_rss_key_wr_en_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPF_RSS_KEY_WR_ENI_ADR,
        RPF_RSS_KEY_WR_ENI_MSK,
        RPF_RSS_KEY_WR_ENI_SHIFT,
    )
}

/// `hw_atl_rpf_rss_key_wr_en_set`: set rss key write enable
pub(crate) fn rpf_rss_key_wr_en_set<R: RegIo + ?Sized>(r: &R, rss_key_wr_en: u32) {
    write_reg_bit(
        r,
        RPF_RSS_KEY_WR_ENI_ADR,
        RPF_RSS_KEY_WR_ENI_MSK,
        RPF_RSS_KEY_WR_ENI_SHIFT,
        rss_key_wr_en,
    );
}

/// `hw_atl_rpf_rss_redir_tbl_addr_set`: set rss redirection table address
pub(crate) fn rpf_rss_redir_tbl_addr_set<R: RegIo + ?Sized>(r: &R, rss_redir_tbl_addr: u32) {
    write_reg_bit(
        r,
        RPF_RSS_REDIR_ADDR_ADR,
        RPF_RSS_REDIR_ADDR_MSK,
        RPF_RSS_REDIR_ADDR_SHIFT,
        rss_redir_tbl_addr,
    );
}

/// `hw_atl_rpf_rss_redir_tbl_wr_data_set`: set rss redirection table write data
pub(crate) fn rpf_rss_redir_tbl_wr_data_set<R: RegIo + ?Sized>(r: &R, rss_redir_tbl_wr_data: u32) {
    write_reg_bit(
        r,
        RPF_RSS_REDIR_WR_DATA_ADR,
        RPF_RSS_REDIR_WR_DATA_MSK,
        RPF_RSS_REDIR_WR_DATA_SHIFT,
        rss_redir_tbl_wr_data,
    );
}

/// `hw_atl_rpf_rss_redir_wr_en_get`: get rss redirection write enable
pub(crate) fn rpf_rss_redir_wr_en_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPF_RSS_REDIR_WR_ENI_ADR,
        RPF_RSS_REDIR_WR_ENI_MSK,
        RPF_RSS_REDIR_WR_ENI_SHIFT,
    )
}

/// `hw_atl_rpf_rss_redir_wr_en_set`: set rss redirection write enable
pub(crate) fn rpf_rss_redir_wr_en_set<R: RegIo + ?Sized>(r: &R, rss_redir_wr_en: u32) {
    write_reg_bit(
        r,
        RPF_RSS_REDIR_WR_ENI_ADR,
        RPF_RSS_REDIR_WR_ENI_MSK,
        RPF_RSS_REDIR_WR_ENI_SHIFT,
        rss_redir_wr_en,
    );
}

/// `hw_atl_rpf_tpo_to_rpf_sys_lbk_set`: set tpo to rpf system loopback
pub(crate) fn rpf_tpo_to_rpf_sys_lbk_set<R: RegIo + ?Sized>(r: &R, tpo_to_rpf_sys_lbk: u32) {
    write_reg_bit(
        r,
        RPF_TPO_RPF_SYS_LBK_ADR,
        RPF_TPO_RPF_SYS_LBK_MSK,
        RPF_TPO_RPF_SYS_LBK_SHIFT,
        tpo_to_rpf_sys_lbk,
    );
}

/// `hw_atl_rpf_vlan_inner_etht_set`: set vlan inner ethertype
pub(crate) fn rpf_vlan_inner_etht_set<R: RegIo + ?Sized>(r: &R, vlan_inner_etht: u32) {
    write_reg_bit(
        r,
        RPF_VL_INNER_TPID_ADR,
        RPF_VL_INNER_TPID_MSK,
        RPF_VL_INNER_TPID_SHIFT,
        vlan_inner_etht,
    );
}

/// `hw_atl_rpf_vlan_outer_etht_set`: set vlan outer ethertype
pub(crate) fn rpf_vlan_outer_etht_set<R: RegIo + ?Sized>(r: &R, vlan_outer_etht: u32) {
    write_reg_bit(
        r,
        RPF_VL_OUTER_TPID_ADR,
        RPF_VL_OUTER_TPID_MSK,
        RPF_VL_OUTER_TPID_SHIFT,
        vlan_outer_etht,
    );
}

/// `hw_atl_rpf_vlan_prom_mode_en_set`: set vlan promiscuous mode enable
pub(crate) fn rpf_vlan_prom_mode_en_set<R: RegIo + ?Sized>(r: &R, vlan_prom_mode_en: u32) {
    write_reg_bit(
        r,
        RPF_VL_PROMIS_MODE_ADR,
        RPF_VL_PROMIS_MODE_MSK,
        RPF_VL_PROMIS_MODE_SHIFT,
        vlan_prom_mode_en,
    );
}

/// `hw_atl_rpf_vlan_prom_mode_en_get`: Get VLAN promiscuous mode enable
pub(crate) fn rpf_vlan_prom_mode_en_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPF_VL_PROMIS_MODE_ADR,
        RPF_VL_PROMIS_MODE_MSK,
        RPF_VL_PROMIS_MODE_SHIFT,
    )
}

/// `hw_atl_rpf_vlan_accept_untagged_packets_set`: Set VLAN accept untagged packets
pub(crate) fn rpf_vlan_accept_untagged_packets_set<R: RegIo + ?Sized>(
    r: &R,
    vlan_acc_untagged_packets: u32,
) {
    write_reg_bit(
        r,
        RPF_VL_ACCEPT_UNTAGGED_MODE_ADR,
        RPF_VL_ACCEPT_UNTAGGED_MODE_MSK,
        RPF_VL_ACCEPT_UNTAGGED_MODE_SHIFT,
        vlan_acc_untagged_packets,
    );
}

/// `hw_atl_rpf_vlan_untagged_act_set`: Set VLAN untagged action
pub(crate) fn rpf_vlan_untagged_act_set<R: RegIo + ?Sized>(r: &R, vlan_untagged_act: u32) {
    write_reg_bit(
        r,
        RPF_VL_UNTAGGED_ACT_ADR,
        RPF_VL_UNTAGGED_ACT_MSK,
        RPF_VL_UNTAGGED_ACT_SHIFT,
        vlan_untagged_act,
    );
}

/// `hw_atl_rpf_vlan_flr_en_set`: Set VLAN filter enable
pub(crate) fn rpf_vlan_flr_en_set<R: RegIo + ?Sized>(r: &R, vlan_flr_en: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_EN_F_ADR(filter),
        RPF_VL_EN_F_MSK,
        RPF_VL_EN_F_SHIFT,
        vlan_flr_en,
    );
}

/// `hw_atl_rpf_vlan_flr_act_set`: Set VLAN Filter Action
pub(crate) fn rpf_vlan_flr_act_set<R: RegIo + ?Sized>(r: &R, vlan_flr_act: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_ACT_F_ADR(filter),
        RPF_VL_ACT_F_MSK,
        RPF_VL_ACT_F_SHIFT,
        vlan_flr_act,
    );
}

/// `hw_atl_rpf_vlan_id_flr_set`: Set VLAN ID Filter
pub(crate) fn rpf_vlan_id_flr_set<R: RegIo + ?Sized>(r: &R, vlan_id_flr: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_ID_F_ADR(filter),
        RPF_VL_ID_F_MSK,
        RPF_VL_ID_F_SHIFT,
        vlan_id_flr,
    );
}

/// `hw_atl_rpf_vlan_rxq_en_flr_set`: Set VLAN RX queue assignment enable
pub(crate) fn rpf_vlan_rxq_en_flr_set<R: RegIo + ?Sized>(r: &R, vlan_rxq_en: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_RXQ_EN_F_ADR(filter),
        RPF_VL_RXQ_EN_F_MSK,
        RPF_VL_RXQ_EN_F_SHIFT,
        vlan_rxq_en,
    );
}

/// `hw_atl_rpf_vlan_rxq_flr_set`: Set VLAN RX queue
pub(crate) fn rpf_vlan_rxq_flr_set<R: RegIo + ?Sized>(r: &R, vlan_rxq: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_VL_RXQ_F_ADR(filter),
        RPF_VL_RXQ_F_MSK,
        RPF_VL_RXQ_F_SHIFT,
        vlan_rxq,
    );
}

/// `hw_atl_rpf_etht_flr_en_set`: set ethertype filter enable
pub(crate) fn rpf_etht_flr_en_set<R: RegIo + ?Sized>(r: &R, etht_flr_en: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_ENF_ADR(filter),
        RPF_ET_ENF_MSK,
        RPF_ET_ENF_SHIFT,
        etht_flr_en,
    );
}

/// `hw_atl_rpf_etht_user_priority_en_set`: set  ethertype user-priority enable
pub(crate) fn rpf_etht_user_priority_en_set<R: RegIo + ?Sized>(
    r: &R,
    etht_user_priority_en: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPF_ET_UPFEN_ADR(filter),
        RPF_ET_UPFEN_MSK,
        RPF_ET_UPFEN_SHIFT,
        etht_user_priority_en,
    );
}

/// `hw_atl_rpf_etht_rx_queue_en_set`: set  ethertype rx queue enable
pub(crate) fn rpf_etht_rx_queue_en_set<R: RegIo + ?Sized>(
    r: &R,
    etht_rx_queue_en: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPF_ET_RXQFEN_ADR(filter),
        RPF_ET_RXQFEN_MSK,
        RPF_ET_RXQFEN_SHIFT,
        etht_rx_queue_en,
    );
}

/// `hw_atl_rpf_etht_user_priority_set`: set ethertype user-priority
pub(crate) fn rpf_etht_user_priority_set<R: RegIo + ?Sized>(
    r: &R,
    etht_user_priority: u32,
    filter: u32,
) {
    write_reg_bit(
        r,
        RPF_ET_UPF_ADR(filter),
        RPF_ET_UPF_MSK,
        RPF_ET_UPF_SHIFT,
        etht_user_priority,
    );
}

/// `hw_atl_rpf_etht_rx_queue_set`: set ethertype rx queue
pub(crate) fn rpf_etht_rx_queue_set<R: RegIo + ?Sized>(r: &R, etht_rx_queue: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_RXQF_ADR(filter),
        RPF_ET_RXQF_MSK,
        RPF_ET_RXQF_SHIFT,
        etht_rx_queue,
    );
}

/// `hw_atl_rpf_etht_mgt_queue_set`: set ethertype management queue
pub(crate) fn rpf_etht_mgt_queue_set<R: RegIo + ?Sized>(r: &R, etht_mgt_queue: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_MNG_RXQF_ADR(filter),
        RPF_ET_MNG_RXQF_MSK,
        RPF_ET_MNG_RXQF_SHIFT,
        etht_mgt_queue,
    );
}

/// `hw_atl_rpf_etht_flr_act_set`: set ethertype filter action
pub(crate) fn rpf_etht_flr_act_set<R: RegIo + ?Sized>(r: &R, etht_flr_act: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_ACTF_ADR(filter),
        RPF_ET_ACTF_MSK,
        RPF_ET_ACTF_SHIFT,
        etht_flr_act,
    );
}

/// `hw_atl_rpf_etht_flr_set`: set ethertype filter
pub(crate) fn rpf_etht_flr_set<R: RegIo + ?Sized>(r: &R, etht_flr: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_ET_VALF_ADR(filter),
        RPF_ET_VALF_MSK,
        RPF_ET_VALF_SHIFT,
        etht_flr,
    );
}

/// `hw_atl_rpf_l4_spd_set`: set L4 source port
pub(crate) fn rpf_l4_spd_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L4_SPD_ADR(filter),
        RPF_L4_SPD_MSK,
        RPF_L4_SPD_SHIFT,
        val,
    );
}

/// `hw_atl_rpf_l4_dpd_set`: set L4 destination port
pub(crate) fn rpf_l4_dpd_set<R: RegIo + ?Sized>(r: &R, val: u32, filter: u32) {
    write_reg_bit(
        r,
        RPF_L4_DPD_ADR(filter),
        RPF_L4_DPD_MSK,
        RPF_L4_DPD_SHIFT,
        val,
    );
}

/// `hw_atl_rpo_ipv4header_crc_offload_en_set`: set ipv4 header checksum offload enable
pub(crate) fn rpo_ipv4header_crc_offload_en_set<R: RegIo + ?Sized>(
    r: &R,
    ipv4header_crc_offload_en: u32,
) {
    write_reg_bit(
        r,
        RPO_IPV4CHK_EN_ADR,
        RPO_IPV4CHK_EN_MSK,
        RPO_IPV4CHK_EN_SHIFT,
        ipv4header_crc_offload_en,
    );
}

/// `hw_atl_rpo_rx_desc_vlan_stripping_set`: set rx descriptor vlan stripping
pub(crate) fn rpo_rx_desc_vlan_stripping_set<R: RegIo + ?Sized>(
    r: &R,
    rx_desc_vlan_stripping: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        RPO_DESCDVL_STRIP_ADR(descriptor),
        RPO_DESCDVL_STRIP_MSK,
        RPO_DESCDVL_STRIP_SHIFT,
        rx_desc_vlan_stripping,
    );
}

/// `hw_atl_rpo_outer_vlan_tag_mode_set`.
pub(crate) fn rpo_outer_vlan_tag_mode_set<R: RegIo + ?Sized>(r: &R, outervlantagmode: u32) {
    write_reg_bit(
        r,
        RPO_OUTER_VL_INS_MODE_ADR,
        RPO_OUTER_VL_INS_MODE_MSK,
        RPO_OUTER_VL_INS_MODE_SHIFT,
        outervlantagmode,
    );
}

/// `hw_atl_rpo_outer_vlan_tag_mode_get`.
pub(crate) fn rpo_outer_vlan_tag_mode_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        RPO_OUTER_VL_INS_MODE_ADR,
        RPO_OUTER_VL_INS_MODE_MSK,
        RPO_OUTER_VL_INS_MODE_SHIFT,
    )
}

/// `hw_atl_rpo_tcp_udp_crc_offload_en_set`: set tcp/udp checksum offload enable
pub(crate) fn rpo_tcp_udp_crc_offload_en_set<R: RegIo + ?Sized>(
    r: &R,
    tcp_udp_crc_offload_en: u32,
) {
    write_reg_bit(
        r,
        RPOL4CHK_EN_ADR,
        RPOL4CHK_EN_MSK,
        RPOL4CHK_EN_SHIFT,
        tcp_udp_crc_offload_en,
    );
}

/// `hw_atl_rpo_lro_en_set`: Set Large Receive Offload Enable
pub(crate) fn rpo_lro_en_set<R: RegIo + ?Sized>(r: &R, lro_en: u32) {
    write_reg(r, RPO_LRO_EN_ADR, lro_en);
}

/// `hw_atl_rpo_lro_patch_optimization_en_set`: Set LRO Patch Optimization Enable.
pub(crate) fn rpo_lro_patch_optimization_en_set<R: RegIo + ?Sized>(
    r: &R,
    lro_patch_optimization_en: u32,
) {
    write_reg_bit(
        r,
        RPO_LRO_PTOPT_EN_ADR,
        RPO_LRO_PTOPT_EN_MSK,
        RPO_LRO_PTOPT_EN_SHIFT,
        lro_patch_optimization_en,
    );
}

/// `hw_atl_rpo_lro_qsessions_lim_set`: Set LRO Q Sessions Limit
pub(crate) fn rpo_lro_qsessions_lim_set<R: RegIo + ?Sized>(r: &R, lro_qsessions_lim: u32) {
    write_reg_bit(
        r,
        RPO_LRO_QSES_LMT_ADR,
        RPO_LRO_QSES_LMT_MSK,
        RPO_LRO_QSES_LMT_SHIFT,
        lro_qsessions_lim,
    );
}

/// `hw_atl_rpo_lro_total_desc_lim_set`: Set LRO Total Descriptor Limit
pub(crate) fn rpo_lro_total_desc_lim_set<R: RegIo + ?Sized>(r: &R, lro_total_desc_lim: u32) {
    write_reg_bit(
        r,
        RPO_LRO_TOT_DSC_LMT_ADR,
        RPO_LRO_TOT_DSC_LMT_MSK,
        RPO_LRO_TOT_DSC_LMT_SHIFT,
        lro_total_desc_lim,
    );
}

/// `hw_atl_rpo_lro_min_pay_of_first_pkt_set`: Set LRO Min Payload of First Packet
pub(crate) fn rpo_lro_min_pay_of_first_pkt_set<R: RegIo + ?Sized>(
    r: &R,
    lro_min_pld_of_first_pkt: u32,
) {
    write_reg_bit(
        r,
        RPO_LRO_PKT_MIN_ADR,
        RPO_LRO_PKT_MIN_MSK,
        RPO_LRO_PKT_MIN_SHIFT,
        lro_min_pld_of_first_pkt,
    );
}

/// `hw_atl_rpo_lro_pkt_lim_set`: Set LRO Packet Limit
pub(crate) fn rpo_lro_pkt_lim_set<R: RegIo + ?Sized>(r: &R, lro_pkt_lim: u32) {
    write_reg(r, RPO_LRO_RSC_MAX_ADR, lro_pkt_lim);
}

/// `hw_atl_rpo_lro_max_num_of_descriptors_set`: Set LRO Max Number of Descriptors
pub(crate) fn rpo_lro_max_num_of_descriptors_set<R: RegIo + ?Sized>(
    r: &R,
    lro_max_number_of_descriptors: u32,
    lro: u32,
) {
    // Register address for bitfield lro{L}_des_max[1:0]
    static rpo_lro_ldes_max_adr: [u32; 32] = [
        0x000055A0, 0x000055A0, 0x000055A0, 0x000055A0, 0x000055A0, 0x000055A0, 0x000055A0,
        0x000055A0, 0x000055A4, 0x000055A4, 0x000055A4, 0x000055A4, 0x000055A4, 0x000055A4,
        0x000055A4, 0x000055A4, 0x000055A8, 0x000055A8, 0x000055A8, 0x000055A8, 0x000055A8,
        0x000055A8, 0x000055A8, 0x000055A8, 0x000055AC, 0x000055AC, 0x000055AC, 0x000055AC,
        0x000055AC, 0x000055AC, 0x000055AC, 0x000055AC,
    ];

    // Bitmask for bitfield lro{L}_des_max[1:0]
    static rpo_lro_ldes_max_msk: [u32; 32] = [
        0x00000003, 0x00000030, 0x00000300, 0x00003000, 0x00030000, 0x00300000, 0x03000000,
        0x30000000, 0x00000003, 0x00000030, 0x00000300, 0x00003000, 0x00030000, 0x00300000,
        0x03000000, 0x30000000, 0x00000003, 0x00000030, 0x00000300, 0x00003000, 0x00030000,
        0x00300000, 0x03000000, 0x30000000, 0x00000003, 0x00000030, 0x00000300, 0x00003000,
        0x00030000, 0x00300000, 0x03000000, 0x30000000,
    ];

    // Lower bit position of bitfield lro{L}_des_max[1:0]
    static rpo_lro_ldes_max_shift: [u32; 32] = [
        0, 4, 8, 12, 16, 20, 24, 28, 0, 4, 8, 12, 16, 20, 24, 28, 0, 4, 8, 12, 16, 20, 24, 28, 0,
        4, 8, 12, 16, 20, 24, 28,
    ];

    write_reg_bit(
        r,
        rpo_lro_ldes_max_adr[lro as usize],
        rpo_lro_ldes_max_msk[lro as usize],
        rpo_lro_ldes_max_shift[lro as usize],
        lro_max_number_of_descriptors,
    );
}

/// `hw_atl_rpo_lro_time_base_divider_set`: Set LRO Time Base Divider
pub(crate) fn rpo_lro_time_base_divider_set<R: RegIo + ?Sized>(r: &R, lro_time_base_divider: u32) {
    write_reg_bit(
        r,
        RPO_LRO_TB_DIV_ADR,
        RPO_LRO_TB_DIV_MSK,
        RPO_LRO_TB_DIV_SHIFT,
        lro_time_base_divider,
    );
}

/// `hw_atl_rpo_lro_inactive_interval_set`: Set LRO Inactive Interval
pub(crate) fn rpo_lro_inactive_interval_set<R: RegIo + ?Sized>(r: &R, lro_inactive_interval: u32) {
    write_reg_bit(
        r,
        RPO_LRO_INA_IVAL_ADR,
        RPO_LRO_INA_IVAL_MSK,
        RPO_LRO_INA_IVAL_SHIFT,
        lro_inactive_interval,
    );
}

/// `hw_atl_rpo_lro_max_coalescing_interval_set`: Set LRO Max Coalescing Interval
pub(crate) fn rpo_lro_max_coalescing_interval_set<R: RegIo + ?Sized>(
    r: &R,
    lro_max_coal_interval: u32,
) {
    write_reg_bit(
        r,
        RPO_LRO_MAX_IVAL_ADR,
        RPO_LRO_MAX_IVAL_MSK,
        RPO_LRO_MAX_IVAL_SHIFT,
        lro_max_coal_interval,
    );
}

/// `hw_atl_rx_rx_reg_res_dis_set`: set rx register reset disable
pub(crate) fn rx_rx_reg_res_dis_set<R: RegIo + ?Sized>(r: &R, rx_reg_res_dis: u32) {
    write_reg_bit(
        r,
        RX_REG_RES_DSBL_ADR,
        RX_REG_RES_DSBL_MSK,
        RX_REG_RES_DSBL_SHIFT,
        rx_reg_res_dis,
    );
}

/// `hw_atl_tdm_cpu_id_set`: set cpu id
pub(crate) fn tdm_cpu_id_set<R: RegIo + ?Sized>(r: &R, cpuid: u32, dca: u32) {
    write_reg_bit(
        r,
        TDM_DCADCPUID_ADR(dca),
        TDM_DCADCPUID_MSK,
        TDM_DCADCPUID_SHIFT,
        cpuid,
    );
}

/// `hw_atl_tdm_large_send_offload_en_set`: set large send offload enable
pub(crate) fn tdm_large_send_offload_en_set<R: RegIo + ?Sized>(r: &R, large_send_offload_en: u32) {
    write_reg(r, TDM_LSO_EN_ADR, large_send_offload_en);
}

/// `hw_atl_tdm_tx_dca_en_set`: set tx dca enable
pub(crate) fn tdm_tx_dca_en_set<R: RegIo + ?Sized>(r: &R, tx_dca_en: u32) {
    write_reg_bit(
        r,
        TDM_DCA_EN_ADR,
        TDM_DCA_EN_MSK,
        TDM_DCA_EN_SHIFT,
        tx_dca_en,
    );
}

/// `hw_atl_tdm_tx_dca_mode_set`: set tx dca mode
pub(crate) fn tdm_tx_dca_mode_set<R: RegIo + ?Sized>(r: &R, tx_dca_mode: u32) {
    write_reg_bit(
        r,
        TDM_DCA_MODE_ADR,
        TDM_DCA_MODE_MSK,
        TDM_DCA_MODE_SHIFT,
        tx_dca_mode,
    );
}

/// `hw_atl_tdm_tx_desc_dca_en_set`: set tx descriptor dca enable
pub(crate) fn tdm_tx_desc_dca_en_set<R: RegIo + ?Sized>(r: &R, tx_desc_dca_en: u32, dca: u32) {
    write_reg_bit(
        r,
        TDM_DCADDESC_EN_ADR(dca),
        TDM_DCADDESC_EN_MSK,
        TDM_DCADDESC_EN_SHIFT,
        tx_desc_dca_en,
    );
}

/// `hw_atl_tdm_tx_desc_en_set`: set tx descriptor enable
pub(crate) fn tdm_tx_desc_en_set<R: RegIo + ?Sized>(r: &R, tx_desc_en: u32, descriptor: u32) {
    write_reg_bit(
        r,
        TDM_DESCDEN_ADR(descriptor),
        TDM_DESCDEN_MSK,
        TDM_DESCDEN_SHIFT,
        tx_desc_en,
    );
}

/// `hw_atl_tdm_tx_desc_head_ptr_get`: get tx descriptor head pointer
pub(crate) fn tdm_tx_desc_head_ptr_get<R: RegIo + ?Sized>(r: &R, descriptor: u32) -> u32 {
    read_reg_bit(
        r,
        TDM_DESCDHD_ADR(descriptor),
        TDM_DESCDHD_MSK,
        TDM_DESCDHD_SHIFT,
    )
}

/// `hw_atl_tdm_tx_desc_len_set`: set tx descriptor length
pub(crate) fn tdm_tx_desc_len_set<R: RegIo + ?Sized>(r: &R, tx_desc_len: u32, descriptor: u32) {
    write_reg_bit(
        r,
        TDM_DESCDLEN_ADR(descriptor),
        TDM_DESCDLEN_MSK,
        TDM_DESCDLEN_SHIFT,
        tx_desc_len,
    );
}

/// `hw_atl_tdm_tx_desc_wr_wb_irq_en_set`: set tx descriptor write-back interrupt enable
pub(crate) fn tdm_tx_desc_wr_wb_irq_en_set<R: RegIo + ?Sized>(r: &R, tx_desc_wr_wb_irq_en: u32) {
    write_reg_bit(
        r,
        TDM_INT_DESC_WRB_EN_ADR,
        TDM_INT_DESC_WRB_EN_MSK,
        TDM_INT_DESC_WRB_EN_SHIFT,
        tx_desc_wr_wb_irq_en,
    );
}

/// `hw_atl_tdm_tx_desc_wr_wb_threshold_set`: set tx descriptor write-back threshold
pub(crate) fn tdm_tx_desc_wr_wb_threshold_set<R: RegIo + ?Sized>(
    r: &R,
    tx_desc_wr_wb_threshold: u32,
    descriptor: u32,
) {
    write_reg_bit(
        r,
        TDM_DESCDWRB_THRESH_ADR(descriptor),
        TDM_DESCDWRB_THRESH_MSK,
        TDM_DESCDWRB_THRESH_SHIFT,
        tx_desc_wr_wb_threshold,
    );
}

/// `hw_atl_tdm_tdm_intr_moder_en_set`: Set TDM Interrupt Moderation Enable
pub(crate) fn tdm_tdm_intr_moder_en_set<R: RegIo + ?Sized>(r: &R, tdm_irq_moderation_en: u32) {
    write_reg_bit(
        r,
        TDM_INT_MOD_EN_ADR,
        TDM_INT_MOD_EN_MSK,
        TDM_INT_MOD_EN_SHIFT,
        tdm_irq_moderation_en,
    );
}

/// `hw_atl_thm_lso_tcp_flag_of_first_pkt_set`: set lso tcp flag of first packet
pub(crate) fn thm_lso_tcp_flag_of_first_pkt_set<R: RegIo + ?Sized>(
    r: &R,
    lso_tcp_flag_of_first_pkt: u32,
) {
    write_reg_bit(
        r,
        THM_LSO_TCP_FLAG_FIRST_ADR,
        THM_LSO_TCP_FLAG_FIRST_MSK,
        THM_LSO_TCP_FLAG_FIRST_SHIFT,
        lso_tcp_flag_of_first_pkt,
    );
}

/// `hw_atl_thm_lso_tcp_flag_of_last_pkt_set`: set lso tcp flag of last packet
pub(crate) fn thm_lso_tcp_flag_of_last_pkt_set<R: RegIo + ?Sized>(
    r: &R,
    lso_tcp_flag_of_last_pkt: u32,
) {
    write_reg_bit(
        r,
        THM_LSO_TCP_FLAG_LAST_ADR,
        THM_LSO_TCP_FLAG_LAST_MSK,
        THM_LSO_TCP_FLAG_LAST_SHIFT,
        lso_tcp_flag_of_last_pkt,
    );
}

/// `hw_atl_thm_lso_tcp_flag_of_middle_pkt_set`: set lso tcp flag of middle packet
pub(crate) fn thm_lso_tcp_flag_of_middle_pkt_set<R: RegIo + ?Sized>(
    r: &R,
    lso_tcp_flag_of_middle_pkt: u32,
) {
    write_reg_bit(
        r,
        THM_LSO_TCP_FLAG_MID_ADR,
        THM_LSO_TCP_FLAG_MID_MSK,
        THM_LSO_TCP_FLAG_MID_SHIFT,
        lso_tcp_flag_of_middle_pkt,
    );
}

/// `hw_atl_tpb_tx_buff_en_set`: set tx buffer enable
pub(crate) fn tpb_tx_buff_en_set<R: RegIo + ?Sized>(r: &R, tx_buff_en: u32) {
    write_reg_bit(
        r,
        TPB_TX_BUF_EN_ADR,
        TPB_TX_BUF_EN_MSK,
        TPB_TX_BUF_EN_SHIFT,
        tx_buff_en,
    );
}

/// `hw_atl_tpb_tps_tx_tc_mode_get`: get TX Traffic Class Mode
pub(crate) fn tpb_tps_tx_tc_mode_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        TPB_TX_TC_MODE_ADDR,
        TPB_TX_TC_MODE_MSK,
        TPB_TX_TC_MODE_SHIFT,
    )
}

/// `hw_atl_tpb_tps_tx_tc_mode_set`: set TX Traffic Class Mode
pub(crate) fn tpb_tps_tx_tc_mode_set<R: RegIo + ?Sized>(r: &R, tx_traf_class_mode: u32) {
    write_reg_bit(
        r,
        TPB_TX_TC_MODE_ADDR,
        TPB_TX_TC_MODE_MSK,
        TPB_TX_TC_MODE_SHIFT,
        tx_traf_class_mode,
    );
}

/// `hw_atl_tpb_tx_buff_hi_threshold_per_tc_set`: set tx buffer high threshold (per tc)
pub(crate) fn tpb_tx_buff_hi_threshold_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    tx_buff_hi_threshold_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        TPB_TXBHI_THRESH_ADR(buffer),
        TPB_TXBHI_THRESH_MSK,
        TPB_TXBHI_THRESH_SHIFT,
        tx_buff_hi_threshold_per_tc,
    );
}

/// `hw_atl_tpb_tx_buff_lo_threshold_per_tc_set`: set tx buffer low threshold (per tc)
pub(crate) fn tpb_tx_buff_lo_threshold_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    tx_buff_lo_threshold_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        TPB_TXBLO_THRESH_ADR(buffer),
        TPB_TXBLO_THRESH_MSK,
        TPB_TXBLO_THRESH_SHIFT,
        tx_buff_lo_threshold_per_tc,
    );
}

/// `hw_atl_tpb_tx_dma_sys_lbk_en_set`: set tx dma system loopback enable
pub(crate) fn tpb_tx_dma_sys_lbk_en_set<R: RegIo + ?Sized>(r: &R, tx_dma_sys_lbk_en: u32) {
    write_reg_bit(
        r,
        TPB_DMA_SYS_LBK_ADR,
        TPB_DMA_SYS_LBK_MSK,
        TPB_DMA_SYS_LBK_SHIFT,
        tx_dma_sys_lbk_en,
    );
}

/// `hw_atl_tpb_tx_dma_net_lbk_en_set`: set tx dma network loopback enable
pub(crate) fn tpb_tx_dma_net_lbk_en_set<R: RegIo + ?Sized>(r: &R, tx_dma_net_lbk_en: u32) {
    write_reg_bit(
        r,
        TPB_DMA_NET_LBK_ADR,
        TPB_DMA_NET_LBK_MSK,
        TPB_DMA_NET_LBK_SHIFT,
        tx_dma_net_lbk_en,
    );
}

/// `hw_atl_tpb_tx_tx_clk_gate_en_set`: set tx clock gating enable
pub(crate) fn tpb_tx_tx_clk_gate_en_set<R: RegIo + ?Sized>(r: &R, tx_clk_gate_en: u32) {
    write_reg_bit(
        r,
        TPB_TX_CLK_GATE_EN_ADR,
        TPB_TX_CLK_GATE_EN_MSK,
        TPB_TX_CLK_GATE_EN_SHIFT,
        tx_clk_gate_en,
    );
}

/// `hw_atl_tpb_tx_pkt_buff_size_per_tc_set`: set tx packet buffer size (per tc)
pub(crate) fn tpb_tx_pkt_buff_size_per_tc_set<R: RegIo + ?Sized>(
    r: &R,
    tx_pkt_buff_size_per_tc: u32,
    buffer: u32,
) {
    write_reg_bit(
        r,
        TPB_TXBBUF_SIZE_ADR(buffer),
        TPB_TXBBUF_SIZE_MSK,
        TPB_TXBBUF_SIZE_SHIFT,
        tx_pkt_buff_size_per_tc,
    );
}

/// `hw_atl_tpb_tx_path_scp_ins_en_set`: set tx path pad insert enable
pub(crate) fn tpb_tx_path_scp_ins_en_set<R: RegIo + ?Sized>(r: &R, tx_path_scp_ins_en: u32) {
    write_reg_bit(
        r,
        TPB_TX_SCP_INS_EN_ADR,
        TPB_TX_SCP_INS_EN_MSK,
        TPB_TX_SCP_INS_EN_SHIFT,
        tx_path_scp_ins_en,
    );
}

/// `hw_atl_tpo_ipv4header_crc_offload_en_set`: set ipv4 header checksum offload enable
pub(crate) fn tpo_ipv4header_crc_offload_en_set<R: RegIo + ?Sized>(
    r: &R,
    ipv4header_crc_offload_en: u32,
) {
    write_reg_bit(
        r,
        TPO_IPV4CHK_EN_ADR,
        TPO_IPV4CHK_EN_MSK,
        TPO_IPV4CHK_EN_SHIFT,
        ipv4header_crc_offload_en,
    );
}

/// `hw_atl_tpo_tcp_udp_crc_offload_en_set`: set tcp/udp checksum offload enable
pub(crate) fn tpo_tcp_udp_crc_offload_en_set<R: RegIo + ?Sized>(
    r: &R,
    tcp_udp_crc_offload_en: u32,
) {
    write_reg_bit(
        r,
        TPOL4CHK_EN_ADR,
        TPOL4CHK_EN_MSK,
        TPOL4CHK_EN_SHIFT,
        tcp_udp_crc_offload_en,
    );
}

/// `hw_atl_tpo_tx_pkt_sys_lbk_en_set`: set tx pkt system loopback enable
pub(crate) fn tpo_tx_pkt_sys_lbk_en_set<R: RegIo + ?Sized>(r: &R, tx_pkt_sys_lbk_en: u32) {
    write_reg_bit(
        r,
        TPO_PKT_SYS_LBK_ADR,
        TPO_PKT_SYS_LBK_MSK,
        TPO_PKT_SYS_LBK_SHIFT,
        tx_pkt_sys_lbk_en,
    );
}

/// `hw_atl_tps_tx_pkt_shed_data_arb_mode_set`: set tx packet scheduler data arbitration mode
pub(crate) fn tps_tx_pkt_shed_data_arb_mode_set<R: RegIo + ?Sized>(
    r: &R,
    tx_pkt_shed_data_arb_mode: u32,
) {
    write_reg_bit(
        r,
        TPS_DATA_TC_ARB_MODE_ADR,
        TPS_DATA_TC_ARB_MODE_MSK,
        TPS_DATA_TC_ARB_MODE_SHIFT,
        tx_pkt_shed_data_arb_mode,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_rate_curr_time_res_set`: set tx packet scheduler descriptor rate current time reset
pub(crate) fn tps_tx_pkt_shed_desc_rate_curr_time_res_set<R: RegIo + ?Sized>(
    r: &R,
    curr_time_res: u32,
) {
    write_reg_bit(
        r,
        TPS_DESC_RATE_TA_RST_ADR,
        TPS_DESC_RATE_TA_RST_MSK,
        TPS_DESC_RATE_TA_RST_SHIFT,
        curr_time_res,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_rate_lim_set`: set tx packet scheduler descriptor rate limit
pub(crate) fn tps_tx_pkt_shed_desc_rate_lim_set<R: RegIo + ?Sized>(
    r: &R,
    tx_pkt_shed_desc_rate_lim: u32,
) {
    write_reg_bit(
        r,
        TPS_DESC_RATE_LIM_ADR,
        TPS_DESC_RATE_LIM_MSK,
        TPS_DESC_RATE_LIM_SHIFT,
        tx_pkt_shed_desc_rate_lim,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_tc_arb_mode_set`: set tx packet scheduler descriptor tc arbitration mode
pub(crate) fn tps_tx_pkt_shed_desc_tc_arb_mode_set<R: RegIo + ?Sized>(r: &R, arb_mode: u32) {
    write_reg_bit(
        r,
        TPS_DESC_TC_ARB_MODE_ADR,
        TPS_DESC_TC_ARB_MODE_MSK,
        TPS_DESC_TC_ARB_MODE_SHIFT,
        arb_mode,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_tc_max_credit_set`: set tx packet scheduler descriptor tc max credit
pub(crate) fn tps_tx_pkt_shed_desc_tc_max_credit_set<R: RegIo + ?Sized>(
    r: &R,
    tc: u32,
    max_credit: u32,
) {
    write_reg_bit(
        r,
        TPS_DESC_TCTCREDIT_MAX_ADR(tc),
        TPS_DESC_TCTCREDIT_MAX_MSK,
        TPS_DESC_TCTCREDIT_MAX_SHIFT,
        max_credit,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_tc_weight_set`: set tx packet scheduler descriptor tc weight
pub(crate) fn tps_tx_pkt_shed_desc_tc_weight_set<R: RegIo + ?Sized>(r: &R, tc: u32, weight: u32) {
    write_reg_bit(
        r,
        TPS_DESC_TCTWEIGHT_ADR(tc),
        TPS_DESC_TCTWEIGHT_MSK,
        TPS_DESC_TCTWEIGHT_SHIFT,
        weight,
    );
}

/// `hw_atl_tps_tx_pkt_shed_desc_vm_arb_mode_set`: set tx packet scheduler descriptor vm arbitration mode
pub(crate) fn tps_tx_pkt_shed_desc_vm_arb_mode_set<R: RegIo + ?Sized>(r: &R, arb_mode: u32) {
    write_reg_bit(
        r,
        TPS_DESC_VM_ARB_MODE_ADR,
        TPS_DESC_VM_ARB_MODE_MSK,
        TPS_DESC_VM_ARB_MODE_SHIFT,
        arb_mode,
    );
}

/// `hw_atl_tps_tx_pkt_shed_tc_data_max_credit_set`: set tx packet scheduler tc data max credit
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

/// `hw_atl_tps_tx_pkt_shed_tc_data_weight_set`: set tx packet scheduler tc data weight
pub(crate) fn tps_tx_pkt_shed_tc_data_weight_set<R: RegIo + ?Sized>(r: &R, tc: u32, weight: u32) {
    write_reg_bit(
        r,
        TPS_DATA_TCTWEIGHT_ADR(tc),
        TPS_DATA_TCTWEIGHT_MSK,
        TPS_DATA_TCTWEIGHT_SHIFT,
        weight,
    );
}

/// `hw_atl_tps_tx_desc_rate_mode_set`: set tx descriptor rate mode
pub(crate) fn tps_tx_desc_rate_mode_set<R: RegIo + ?Sized>(r: &R, rate_mode: u32) {
    write_reg_bit(
        r,
        TPS_TX_DESC_RATE_MODE_ADR,
        TPS_TX_DESC_RATE_MODE_MSK,
        TPS_TX_DESC_RATE_MODE_SHIFT,
        rate_mode,
    );
}

/// `hw_atl_tps_tx_desc_rate_en_set`: set tx packet scheduler descriptor rate enable
pub(crate) fn tps_tx_desc_rate_en_set<R: RegIo + ?Sized>(r: &R, desc: u32, enable: u32) {
    write_reg_bit(
        r,
        TPS_DESC_RATE_EN_ADR(desc),
        TPS_DESC_RATE_EN_MSK,
        TPS_DESC_RATE_EN_SHIFT,
        enable,
    );
}

/// `hw_atl_tps_tx_desc_rate_x_set`: set tx packet scheduler descriptor rate integral value
pub(crate) fn tps_tx_desc_rate_x_set<R: RegIo + ?Sized>(r: &R, desc: u32, rate_int: u32) {
    write_reg_bit(
        r,
        TPS_DESC_RATE_X_ADR(desc),
        TPS_DESC_RATE_X_MSK,
        TPS_DESC_RATE_X_SHIFT,
        rate_int,
    );
}

/// `hw_atl_tps_tx_desc_rate_y_set`: set tx packet scheduler descriptor rate fractional value
pub(crate) fn tps_tx_desc_rate_y_set<R: RegIo + ?Sized>(r: &R, desc: u32, rate_frac: u32) {
    write_reg_bit(
        r,
        TPS_DESC_RATE_Y_ADR(desc),
        TPS_DESC_RATE_Y_MSK,
        TPS_DESC_RATE_Y_SHIFT,
        rate_frac,
    );
}

/// `hw_atl_tx_tx_reg_res_dis_set`: set tx register reset disable
pub(crate) fn tx_tx_reg_res_dis_set<R: RegIo + ?Sized>(r: &R, tx_reg_res_dis: u32) {
    write_reg_bit(
        r,
        TX_REG_RES_DSBL_ADR,
        TX_REG_RES_DSBL_MSK,
        TX_REG_RES_DSBL_SHIFT,
        tx_reg_res_dis,
    );
}

/// `hw_atl_msm_reg_access_status_get`: get register access status
pub(crate) fn msm_reg_access_status_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(
        r,
        MSM_REG_ACCESS_BUSY_ADR,
        MSM_REG_ACCESS_BUSY_MSK,
        MSM_REG_ACCESS_BUSY_SHIFT,
    )
}

/// `hw_atl_msm_reg_addr_for_indirect_addr_set`: set  register address for indirect address
pub(crate) fn msm_reg_addr_for_indirect_addr_set<R: RegIo + ?Sized>(
    r: &R,
    reg_addr_for_indirect_addr: u32,
) {
    write_reg_bit(
        r,
        MSM_REG_ADDR_ADR,
        MSM_REG_ADDR_MSK,
        MSM_REG_ADDR_SHIFT,
        reg_addr_for_indirect_addr,
    );
}

/// `hw_atl_msm_reg_rd_strobe_set`: set register read strobe
pub(crate) fn msm_reg_rd_strobe_set<R: RegIo + ?Sized>(r: &R, reg_rd_strobe: u32) {
    write_reg_bit(
        r,
        MSM_REG_RD_STROBE_ADR,
        MSM_REG_RD_STROBE_MSK,
        MSM_REG_RD_STROBE_SHIFT,
        reg_rd_strobe,
    );
}

/// `hw_atl_msm_reg_rd_data_get`: get  register read data
pub(crate) fn msm_reg_rd_data_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, MSM_REG_RD_DATA_ADR)
}

/// `hw_atl_msm_reg_wr_data_set`: set  register write data
pub(crate) fn msm_reg_wr_data_set<R: RegIo + ?Sized>(r: &R, reg_wr_data: u32) {
    write_reg(r, MSM_REG_WR_DATA_ADR, reg_wr_data);
}

/// `hw_atl_msm_reg_wr_strobe_set`: set register write strobe
pub(crate) fn msm_reg_wr_strobe_set<R: RegIo + ?Sized>(r: &R, reg_wr_strobe: u32) {
    write_reg_bit(
        r,
        MSM_REG_WR_STROBE_ADR,
        MSM_REG_WR_STROBE_MSK,
        MSM_REG_WR_STROBE_SHIFT,
        reg_wr_strobe,
    );
}

/// `hw_atl_pci_pci_reg_res_dis_set`: set pci register reset disable
pub(crate) fn pci_pci_reg_res_dis_set<R: RegIo + ?Sized>(r: &R, pci_reg_res_dis: u32) {
    write_reg_bit(
        r,
        PCI_REG_RES_DSBL_ADR,
        PCI_REG_RES_DSBL_MSK,
        PCI_REG_RES_DSBL_SHIFT,
        pci_reg_res_dis,
    );
}

/// `hw_atl_reg_glb_cpu_scratch_scp_set`: set global microprocessor scratch pad
pub(crate) fn reg_glb_cpu_scratch_scp_set<R: RegIo + ?Sized>(
    r: &R,
    glb_cpu_scratch_scp: u32,
    scratch_scp: u32,
) {
    write_reg(r, GLB_CPU_SCRATCH_SCP_ADR(scratch_scp), glb_cpu_scratch_scp);
}

/// `hw_atl_pcs_ptp_clock_read_enable`: pcs
pub(crate) fn pcs_ptp_clock_read_enable<R: RegIo + ?Sized>(r: &R, ptp_clock_read_enable: u32) {
    write_reg_bit(
        r,
        PCS_PTP_CLOCK_READ_ENABLE_ADR,
        PCS_PTP_CLOCK_READ_ENABLE_MSK,
        PCS_PTP_CLOCK_READ_ENABLE_SHIFT,
        ptp_clock_read_enable,
    );
}

/// `hw_atl_pcs_ptp_clock_get`.
pub(crate) fn pcs_ptp_clock_get<R: RegIo + ?Sized>(r: &R, index: u32) -> u32 {
    read_reg(r, PCS_PTP_TS_VAL_ADDR(index))
}

/// `hw_atl_mcp_up_force_intr_set`: set uP Force Interrupt
pub(crate) fn mcp_up_force_intr_set<R: RegIo + ?Sized>(r: &R, up_force_intr: u32) {
    write_reg_bit(
        r,
        MCP_UP_FORCE_INTERRUPT_ADR,
        MCP_UP_FORCE_INTERRUPT_MSK,
        MCP_UP_FORCE_INTERRUPT_SHIFT,
        up_force_intr,
    );
}

/// `hw_atl_rpfl3l4_ipv4_dest_addr_clear`: clear ipv4 filter destination address
pub(crate) fn rpfl3l4_ipv4_dest_addr_clear<R: RegIo + ?Sized>(r: &R, location: u8) {
    write_reg(r, RPF_L3_DSTA_ADR(u32::from(location)), 0);
}

/// `hw_atl_rpfl3l4_ipv4_src_addr_clear`: clear ipv4 filter source address
pub(crate) fn rpfl3l4_ipv4_src_addr_clear<R: RegIo + ?Sized>(r: &R, location: u8) {
    write_reg(r, RPF_L3_SRCA_ADR(u32::from(location)), 0);
}

/// `hw_atl_rpfl3l4_cmd_clear`: clear command for filter l3-l4
pub(crate) fn rpfl3l4_cmd_clear<R: RegIo + ?Sized>(r: &R, location: u8) {
    write_reg(r, RPF_L3_REG_CTRL_ADR(u32::from(location)), 0);
}

/// `hw_atl_rpfl3l4_ipv6_dest_addr_clear`: clear ipv6 filter destination address
pub(crate) fn rpfl3l4_ipv6_dest_addr_clear<R: RegIo + ?Sized>(r: &R, location: u8) {
    for i in 0..4 {
        write_reg(r, RPF_L3_DSTA_ADR(u32::from(location) + i), 0);
    }
}

/// `hw_atl_rpfl3l4_ipv6_src_addr_clear`: clear ipv6 filter source address
pub(crate) fn rpfl3l4_ipv6_src_addr_clear<R: RegIo + ?Sized>(r: &R, location: u8) {
    for i in 0..4 {
        write_reg(r, RPF_L3_SRCA_ADR(u32::from(location) + i), 0);
    }
}

/// `hw_atl_rpfl3l4_ipv4_dest_addr_set`: set ipv4 filter destination address
pub(crate) fn rpfl3l4_ipv4_dest_addr_set<R: RegIo + ?Sized>(r: &R, location: u8, ipv4_dest: u32) {
    write_reg(r, RPF_L3_DSTA_ADR(u32::from(location)), ipv4_dest);
}

/// `hw_atl_rpfl3l4_ipv4_src_addr_set`: set ipv4 filter source address
pub(crate) fn rpfl3l4_ipv4_src_addr_set<R: RegIo + ?Sized>(r: &R, location: u8, ipv4_src: u32) {
    write_reg(r, RPF_L3_SRCA_ADR(u32::from(location)), ipv4_src);
}

/// `hw_atl_rpfl3l4_cmd_set`: set command for filter l3-l4
pub(crate) fn rpfl3l4_cmd_set<R: RegIo + ?Sized>(r: &R, location: u8, cmd: u32) {
    write_reg(r, RPF_L3_REG_CTRL_ADR(u32::from(location)), cmd);
}

/// `hw_atl_rpfl3l4_ipv6_src_addr_set`: set ipv6 filter source address
pub(crate) fn rpfl3l4_ipv6_src_addr_set<R: RegIo + ?Sized>(
    r: &R,
    location: u8,
    ipv6_src: &[u32; 4],
) {
    for i in 0..4 {
        write_reg(
            r,
            RPF_L3_SRCA_ADR(u32::from(location) + i),
            ipv6_src[(3 - i) as usize],
        );
    }
}

/// `hw_atl_rpfl3l4_ipv6_dest_addr_set`: set ipv6 filter destination address
pub(crate) fn rpfl3l4_ipv6_dest_addr_set<R: RegIo + ?Sized>(
    r: &R,
    location: u8,
    ipv6_dest: &[u32; 4],
) {
    for i in 0..4 {
        write_reg(
            r,
            RPF_L3_DSTA_ADR(u32::from(location) + i),
            ipv6_dest[(3 - i) as usize],
        );
    }
}

/// `hw_atl_sem_ram_get`: get global microprocessor ram semaphore
pub(crate) fn sem_ram_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    reg_glb_cpu_sem_get(r, FW_SM_RAM)
}

/// `hw_atl_sem_mdio_get`: get global microprocessor mdio semaphore
pub(crate) fn sem_mdio_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    reg_glb_cpu_sem_get(r, FW_SM_MDIO)
}

/// `hw_atl_sem_reset1_get`.
pub(crate) fn sem_reset1_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    reg_glb_cpu_sem_get(r, FW_SM_RESET1)
}

/// `hw_atl_sem_reset2_get`.
pub(crate) fn sem_reset2_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    reg_glb_cpu_sem_get(r, FW_SM_RESET2)
}

/// `hw_atl_scrpad_get`: get global microprocessor scratch pad register
pub(crate) fn scrpad_get<R: RegIo + ?Sized>(r: &R, scratch_scp: u32) -> u32 {
    read_reg(r, GLB_CPU_SCRATCH_SCP_ADR(scratch_scp))
}

/// `hw_atl_scrpad12_get`: get global microprocessor scratch pad 12 register
pub(crate) fn scrpad12_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    scrpad_get(r, 0xB)
}

/// `hw_atl_scrpad25_get`: get global microprocessor scratch pad 25 register
pub(crate) fn scrpad25_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    scrpad_get(r, 0x18)
}

/// `hw_atl_glb_mdio_iface1_set`: set Global MDIO Interface 1
pub(crate) fn glb_mdio_iface1_set<R: RegIo + ?Sized>(r: &R, value: u32) {
    write_reg(r, GLB_MDIO_IFACE_N_ADR(1), value);
}

/// `hw_atl_glb_mdio_iface1_get`: get Global MDIO Interface 1
pub(crate) fn glb_mdio_iface1_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MDIO_IFACE_N_ADR(1))
}

/// `hw_atl_glb_mdio_iface2_set`: set Global MDIO Interface 2
pub(crate) fn glb_mdio_iface2_set<R: RegIo + ?Sized>(r: &R, value: u32) {
    write_reg(r, GLB_MDIO_IFACE_N_ADR(2), value);
}

/// `hw_atl_glb_mdio_iface2_get`: get Global MDIO Interface 2
pub(crate) fn glb_mdio_iface2_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MDIO_IFACE_N_ADR(2))
}

/// `hw_atl_glb_mdio_iface3_set`: set Global MDIO Interface 3
pub(crate) fn glb_mdio_iface3_set<R: RegIo + ?Sized>(r: &R, value: u32) {
    write_reg(r, GLB_MDIO_IFACE_N_ADR(3), value);
}

/// `hw_atl_glb_mdio_iface3_get`: get Global MDIO Interface 3
pub(crate) fn glb_mdio_iface3_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MDIO_IFACE_N_ADR(3))
}

/// `hw_atl_glb_mdio_iface4_set`: set Global MDIO Interface 4
pub(crate) fn glb_mdio_iface4_set<R: RegIo + ?Sized>(r: &R, value: u32) {
    write_reg(r, GLB_MDIO_IFACE_N_ADR(4), value);
}

/// `hw_atl_glb_mdio_iface4_get`: get Global MDIO Interface 4
pub(crate) fn glb_mdio_iface4_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MDIO_IFACE_N_ADR(4))
}

/// `hw_atl_glb_mdio_iface5_set`: set Global MDIO Interface 5
pub(crate) fn glb_mdio_iface5_set<R: RegIo + ?Sized>(r: &R, value: u32) {
    write_reg(r, GLB_MDIO_IFACE_N_ADR(5), value);
}

/// `hw_atl_glb_mdio_iface5_get`: get Global MDIO Interface 5
pub(crate) fn glb_mdio_iface5_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg(r, GLB_MDIO_IFACE_N_ADR(5))
}

/// `hw_atl_mdio_busy_get`.
pub(crate) fn mdio_busy_get<R: RegIo + ?Sized>(r: &R) -> u32 {
    read_reg_bit(r, MDIO_BUSY_ADR, MDIO_BUSY_MSK, MDIO_BUSY_SHIFT)
}
