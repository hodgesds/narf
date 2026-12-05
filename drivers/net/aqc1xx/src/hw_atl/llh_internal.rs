// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2014-2019 aQuantia Corporation
// Copyright (C) 2019-2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh_internal.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh_internal.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic (`hw_atl`, AQC100/107/108/109/111/112 and D-series) register
//! bitfield definitions: a complete, mechanical port of Linux 7.4-rc5
//! `atlantic/hw_atl/hw_atl_llh_internal.h`.
//!
//! Every `HW_ATL_<NAME>` macro is a `pub(crate) const <NAME>: u32` (the
//! `HW_ATL_` prefix dropped, the rest of the name unchanged); every
//! parameterised address macro `HW_ATL_<NAME>(i)` is a
//! `pub(crate) const fn <NAME>(i: u32) -> u32`. The Linux comments are
//! carried over as `//` comments, in header order.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(dead_code, non_snake_case)]

// COM Temperature Sense Reset Bitfield Definitions
pub(crate) const TS_RESET_ADR: u32 = 0x00003100;
pub(crate) const TS_RESET_MSK: u32 = 0x00000004;
pub(crate) const TS_RESET_SHIFT: u32 = 2;
pub(crate) const TS_RESET_WIDTH: u32 = 1;

// COM Temperature Sense Power Down Bitfield Definitions
pub(crate) const TS_POWER_DOWN_ADR: u32 = 0x00003100;
pub(crate) const TS_POWER_DOWN_MSK: u32 = 0x00000001;
pub(crate) const TS_POWER_DOWN_SHIFT: u32 = 0;
pub(crate) const TS_POWER_DOWN_WIDTH: u32 = 1;

// COM Temperature Sense Ready Bitfield Definitions
pub(crate) const TS_READY_ADR: u32 = 0x00003120;
pub(crate) const TS_READY_MSK: u32 = 0x80000000;
pub(crate) const TS_READY_SHIFT: u32 = 31;
pub(crate) const TS_READY_WIDTH: u32 = 1;

// COM Temperature Sense Ready Latch High Bitfield Definitions
pub(crate) const TS_READY_LATCH_HIGH_ADR: u32 = 0x00003120;
pub(crate) const TS_READY_LATCH_HIGH_MSK: u32 = 0x40000000;
pub(crate) const TS_READY_LATCH_HIGH_SHIFT: u32 = 30;
pub(crate) const TS_READY_LATCH_HIGH_WIDTH: u32 = 1;

// COM Temperature Sense Data Out [B:0] Bitfield Definitions
pub(crate) const TS_DATA_OUT_ADR: u32 = 0x00003120;
pub(crate) const TS_DATA_OUT_MSK: u32 = 0x00000FFF;
pub(crate) const TS_DATA_OUT_SHIFT: u32 = 0;
pub(crate) const TS_DATA_OUT_WIDTH: u32 = 12;

// SMBUS0 Received Data register
pub(crate) const SMB0_RECEIVED_DATA_ADR: u32 = 0x00000748;
// SMBUS0 Transmitted Data register
pub(crate) const SMB0_TRANSMITTED_DATA_ADR: u32 = 0x00000608;

// SMBUS0 Global Provisioning 2 register
pub(crate) const SMB0_PROVISIONING2_ADR: u32 = 0x00000604;

// SMBUS0 Bus Busy Bitfield Definitions
pub(crate) const SMB0_BUS_BUSY_ADR: u32 = 0x00000744;
pub(crate) const SMB0_BUS_BUSY_MSK: u32 = 0x00000080;
pub(crate) const SMB0_BUS_BUSY_SHIFT: u32 = 7;
pub(crate) const SMB0_BUS_BUSY_WIDTH: u32 = 1;

// SMBUS0 Byte Transfer Complete Bitfield Definitions
pub(crate) const SMB0_BYTE_TRANSFER_COMPLETE_ADR: u32 = 0x00000744;
pub(crate) const SMB0_BYTE_TRANSFER_COMPLETE_MSK: u32 = 0x00000002;
pub(crate) const SMB0_BYTE_TRANSFER_COMPLETE_SHIFT: u32 = 1;
pub(crate) const SMB0_BYTE_TRANSFER_COMPLETE_WIDTH: u32 = 1;

// SMBUS0 Receive Acknowledge Bitfield Definitions
pub(crate) const SMB0_RX_ACKNOWLEDGED_ADR: u32 = 0x00000744;
pub(crate) const SMB0_RX_ACKNOWLEDGED_MSK: u32 = 0x00000100;
pub(crate) const SMB0_RX_ACKNOWLEDGED_SHIFT: u32 = 8;
pub(crate) const SMB0_RX_ACKNOWLEDGED_WIDTH: u32 = 1;

// SMBUS0 Repeated Start Detect Bitfield Definitions
pub(crate) const SMB0_REPEATED_START_DETECT_ADR: u32 = 0x00000744;
pub(crate) const SMB0_REPEATED_START_DETECT_MSK: u32 = 0x00000004;
pub(crate) const SMB0_REPEATED_START_DETECT_SHIFT: u32 = 2;
pub(crate) const SMB0_REPEATED_START_DETECT_WIDTH: u32 = 1;

// global microprocessor semaphore  definitions
// base address: 0x000003a0
// parameter: semaphore {s} | stride size 0x4 | range [0, 15]
pub(crate) const fn GLB_CPU_SEM_ADR(semaphore: u32) -> u32 {
    0x000003a0 + semaphore * 0x4
}
// register address for bitfield rx dma good octet counter lsw [1f:0]
pub(crate) const STATS_RX_DMA_GOOD_OCTET_COUNTERLSW: u32 = 0x00006808;
// register address for bitfield rx dma good packet counter lsw [1f:0]
pub(crate) const STATS_RX_DMA_GOOD_PKT_COUNTERLSW: u32 = 0x00006800;
// register address for bitfield tx dma good octet counter lsw [1f:0]
pub(crate) const STATS_TX_DMA_GOOD_OCTET_COUNTERLSW: u32 = 0x00008808;
// register address for bitfield tx dma good packet counter lsw [1f:0]
pub(crate) const STATS_TX_DMA_GOOD_PKT_COUNTERLSW: u32 = 0x00008800;

// register address for bitfield rx dma good octet counter msw [3f:20]
pub(crate) const STATS_RX_DMA_GOOD_OCTET_COUNTERMSW: u32 = 0x0000680c;
// register address for bitfield rx dma good packet counter msw [3f:20]
pub(crate) const STATS_RX_DMA_GOOD_PKT_COUNTERMSW: u32 = 0x00006804;
// register address for bitfield tx dma good octet counter msw [3f:20]
pub(crate) const STATS_TX_DMA_GOOD_OCTET_COUNTERMSW: u32 = 0x0000880c;
// register address for bitfield tx dma good packet counter msw [3f:20]
pub(crate) const STATS_TX_DMA_GOOD_PKT_COUNTERMSW: u32 = 0x00008804;

// preprocessor definitions for msm rx errors counter register
pub(crate) const MAC_MSM_RX_ERRS_CNT_ADR: u32 = 0x00000120;

// preprocessor definitions for msm rx unicast frames counter register
pub(crate) const MAC_MSM_RX_UCST_FRM_CNT_ADR: u32 = 0x000000e0;

// preprocessor definitions for msm rx multicast frames counter register
pub(crate) const MAC_MSM_RX_MCST_FRM_CNT_ADR: u32 = 0x000000e8;

// preprocessor definitions for msm rx broadcast frames counter register
pub(crate) const MAC_MSM_RX_BCST_FRM_CNT_ADR: u32 = 0x000000f0;

// preprocessor definitions for msm rx broadcast octets counter register 1
pub(crate) const MAC_MSM_RX_BCST_OCTETS_COUNTER1_ADR: u32 = 0x000001b0;

// preprocessor definitions for msm rx broadcast octets counter register 2
pub(crate) const MAC_MSM_RX_BCST_OCTETS_COUNTER2_ADR: u32 = 0x000001b4;

// preprocessor definitions for msm rx unicast octets counter register 0
pub(crate) const MAC_MSM_RX_UCST_OCTETS_COUNTER0_ADR: u32 = 0x000001b8;

// preprocessor definitions for msm tx unicast frames counter register
pub(crate) const MAC_MSM_TX_UCST_FRM_CNT_ADR: u32 = 0x00000108;

// preprocessor definitions for msm tx multicast frames counter register
pub(crate) const MAC_MSM_TX_MCST_FRM_CNT_ADR: u32 = 0x00000110;

// preprocessor definitions for global mif identification
pub(crate) const GLB_MIF_ID_ADR: u32 = 0x0000001c;

// register address for bitfield iamr_lsw[1f:0]
pub(crate) const ITR_IAMRLSW_ADR: u32 = 0x00002090;
// register address for bitfield rx dma drop packet counter [1f:0]
pub(crate) const RPB_RX_DMA_DROP_PKT_CNT_ADR: u32 = 0x00006818;

// register address for bitfield imcr_lsw[1f:0]
pub(crate) const ITR_IMCRLSW_ADR: u32 = 0x00002070;
// register address for bitfield imsr_lsw[1f:0]
pub(crate) const ITR_IMSRLSW_ADR: u32 = 0x00002060;
// register address for bitfield itr_reg_res_dsbl
pub(crate) const ITR_REG_RES_DSBL_ADR: u32 = 0x00002300;
// bitmask for bitfield itr_reg_res_dsbl
pub(crate) const ITR_REG_RES_DSBL_MSK: u32 = 0x20000000;
// lower bit position of bitfield itr_reg_res_dsbl
pub(crate) const ITR_REG_RES_DSBL_SHIFT: u32 = 29;
// register address for bitfield iscr_lsw[1f:0]
pub(crate) const ITR_ISCRLSW_ADR: u32 = 0x00002050;
// register address for bitfield isr_lsw[1f:0]
pub(crate) const ITR_ISRLSW_ADR: u32 = 0x00002000;
// register address for bitfield itr_reset
pub(crate) const ITR_RES_ADR: u32 = 0x00002300;
// bitmask for bitfield itr_reset
pub(crate) const ITR_RES_MSK: u32 = 0x80000000;
// lower bit position of bitfield itr_reset
pub(crate) const ITR_RES_SHIFT: u32 = 31;

// register address for bitfield  rsc_en
pub(crate) const ITR_RSC_EN_ADR: u32 = 0x00002200;

// register address for bitfield  rsc_delay
pub(crate) const ITR_RSC_DELAY_ADR: u32 = 0x00002204;
// bitmask for bitfield  rsc_delay
pub(crate) const ITR_RSC_DELAY_MSK: u32 = 0x0000000f;
// width of bitfield  rsc_delay
pub(crate) const ITR_RSC_DELAY_WIDTH: u32 = 4;
// lower bit position of bitfield  rsc_delay
pub(crate) const ITR_RSC_DELAY_SHIFT: u32 = 0;

// register address for bitfield dca{d}_cpuid[7:0]
pub(crate) const fn RDM_DCADCPUID_ADR(dca: u32) -> u32 {
    0x00006100 + dca * 0x4
}
// bitmask for bitfield dca{d}_cpuid[7:0]
pub(crate) const RDM_DCADCPUID_MSK: u32 = 0x000000ff;
// lower bit position of bitfield dca{d}_cpuid[7:0]
pub(crate) const RDM_DCADCPUID_SHIFT: u32 = 0;
// register address for bitfield dca_en
pub(crate) const RDM_DCA_EN_ADR: u32 = 0x00006180;

// rx dca_en bitfield definitions
// preprocessor definitions for the bitfield "dca_en".
// port="pif_rdm_dca_en_i"

// register address for bitfield dca_en
// (Linux defines `HW_ATL_RDM_DCA_EN_ADR` a second time here, with the same value.)
// bitmask for bitfield dca_en
pub(crate) const RDM_DCA_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield dca_en
pub(crate) const RDM_DCA_EN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield dca_en
pub(crate) const RDM_DCA_EN_SHIFT: u32 = 31;
// width of bitfield dca_en
pub(crate) const RDM_DCA_EN_WIDTH: u32 = 1;
// default value of bitfield dca_en
pub(crate) const RDM_DCA_EN_DEFAULT: u32 = 0x1;

// rx dca_mode[3:0] bitfield definitions
// preprocessor definitions for the bitfield "dca_mode[3:0]".
// port="pif_rdm_dca_mode_i[3:0]"

// register address for bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_ADR: u32 = 0x00006180;
// bitmask for bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_MSK: u32 = 0x0000000f;
// inverted bitmask for bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_MSKN: u32 = 0xfffffff0;
// lower bit position of bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_SHIFT: u32 = 0;
// width of bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_WIDTH: u32 = 4;
// default value of bitfield dca_mode[3:0]
pub(crate) const RDM_DCA_MODE_DEFAULT: u32 = 0x0;

// rx desc{d}_data_size[4:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_data_size[4:0]".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_desc0_data_size_i[4:0]"

// register address for bitfield desc{d}_data_size[4:0]
pub(crate) const fn RDM_DESCDDATA_SIZE_ADR(descriptor: u32) -> u32 {
    0x00005b18 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_data_size[4:0]
pub(crate) const RDM_DESCDDATA_SIZE_MSK: u32 = 0x0000001f;
// inverted bitmask for bitfield desc{d}_data_size[4:0]
pub(crate) const RDM_DESCDDATA_SIZE_MSKN: u32 = 0xffffffe0;
// lower bit position of bitfield desc{d}_data_size[4:0]
pub(crate) const RDM_DESCDDATA_SIZE_SHIFT: u32 = 0;
// width of bitfield desc{d}_data_size[4:0]
pub(crate) const RDM_DESCDDATA_SIZE_WIDTH: u32 = 5;
// default value of bitfield desc{d}_data_size[4:0]
pub(crate) const RDM_DESCDDATA_SIZE_DEFAULT: u32 = 0x0;

// rx dca{d}_desc_en bitfield definitions
// preprocessor definitions for the bitfield "dca{d}_desc_en".
// parameter: dca {d} | stride size 0x4 | range [0, 31]
// port="pif_rdm_dca_desc_en_i[0]"

// register address for bitfield dca{d}_desc_en
pub(crate) const fn RDM_DCADDESC_EN_ADR(dca: u32) -> u32 {
    0x00006100 + dca * 0x4
}
// bitmask for bitfield dca{d}_desc_en
pub(crate) const RDM_DCADDESC_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield dca{d}_desc_en
pub(crate) const RDM_DCADDESC_EN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield dca{d}_desc_en
pub(crate) const RDM_DCADDESC_EN_SHIFT: u32 = 31;
// width of bitfield dca{d}_desc_en
pub(crate) const RDM_DCADDESC_EN_WIDTH: u32 = 1;
// default value of bitfield dca{d}_desc_en
pub(crate) const RDM_DCADDESC_EN_DEFAULT: u32 = 0x0;

// rx desc{d}_en bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_en".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_desc_en_i[0]"

// register address for bitfield desc{d}_en
pub(crate) const fn RDM_DESCDEN_ADR(descriptor: u32) -> u32 {
    0x00005b08 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_en
pub(crate) const RDM_DESCDEN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield desc{d}_en
pub(crate) const RDM_DESCDEN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield desc{d}_en
pub(crate) const RDM_DESCDEN_SHIFT: u32 = 31;
// width of bitfield desc{d}_en
pub(crate) const RDM_DESCDEN_WIDTH: u32 = 1;
// default value of bitfield desc{d}_en
pub(crate) const RDM_DESCDEN_DEFAULT: u32 = 0x0;

// rx desc{d}_hdr_size[4:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_hdr_size[4:0]".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_desc0_hdr_size_i[4:0]"

// register address for bitfield desc{d}_hdr_size[4:0]
pub(crate) const fn RDM_DESCDHDR_SIZE_ADR(descriptor: u32) -> u32 {
    0x00005b18 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_hdr_size[4:0]
pub(crate) const RDM_DESCDHDR_SIZE_MSK: u32 = 0x00001f00;
// inverted bitmask for bitfield desc{d}_hdr_size[4:0]
pub(crate) const RDM_DESCDHDR_SIZE_MSKN: u32 = 0xffffe0ff;
// lower bit position of bitfield desc{d}_hdr_size[4:0]
pub(crate) const RDM_DESCDHDR_SIZE_SHIFT: u32 = 8;
// width of bitfield desc{d}_hdr_size[4:0]
pub(crate) const RDM_DESCDHDR_SIZE_WIDTH: u32 = 5;
// default value of bitfield desc{d}_hdr_size[4:0]
pub(crate) const RDM_DESCDHDR_SIZE_DEFAULT: u32 = 0x0;

// rx desc{d}_hdr_split bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_hdr_split".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_desc_hdr_split_i[0]"

// register address for bitfield desc{d}_hdr_split
pub(crate) const fn RDM_DESCDHDR_SPLIT_ADR(descriptor: u32) -> u32 {
    0x00005b08 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_hdr_split
pub(crate) const RDM_DESCDHDR_SPLIT_MSK: u32 = 0x10000000;
// inverted bitmask for bitfield desc{d}_hdr_split
pub(crate) const RDM_DESCDHDR_SPLIT_MSKN: u32 = 0xefffffff;
// lower bit position of bitfield desc{d}_hdr_split
pub(crate) const RDM_DESCDHDR_SPLIT_SHIFT: u32 = 28;
// width of bitfield desc{d}_hdr_split
pub(crate) const RDM_DESCDHDR_SPLIT_WIDTH: u32 = 1;
// default value of bitfield desc{d}_hdr_split
pub(crate) const RDM_DESCDHDR_SPLIT_DEFAULT: u32 = 0x0;

// rx desc{d}_hd[c:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_hd[c:0]".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="rdm_pif_desc0_hd_o[12:0]"

// register address for bitfield desc{d}_hd[c:0]
pub(crate) const fn RDM_DESCDHD_ADR(descriptor: u32) -> u32 {
    0x00005b0c + descriptor * 0x20
}
// bitmask for bitfield desc{d}_hd[c:0]
pub(crate) const RDM_DESCDHD_MSK: u32 = 0x00001fff;
// inverted bitmask for bitfield desc{d}_hd[c:0]
pub(crate) const RDM_DESCDHD_MSKN: u32 = 0xffffe000;
// lower bit position of bitfield desc{d}_hd[c:0]
pub(crate) const RDM_DESCDHD_SHIFT: u32 = 0;
// width of bitfield desc{d}_hd[c:0]
pub(crate) const RDM_DESCDHD_WIDTH: u32 = 13;

// rx desc{d}_len[9:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_len[9:0]".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_desc0_len_i[9:0]"

// register address for bitfield desc{d}_len[9:0]
pub(crate) const fn RDM_DESCDLEN_ADR(descriptor: u32) -> u32 {
    0x00005b08 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_len[9:0]
pub(crate) const RDM_DESCDLEN_MSK: u32 = 0x00001ff8;
// inverted bitmask for bitfield desc{d}_len[9:0]
pub(crate) const RDM_DESCDLEN_MSKN: u32 = 0xffffe007;
// lower bit position of bitfield desc{d}_len[9:0]
pub(crate) const RDM_DESCDLEN_SHIFT: u32 = 3;
// width of bitfield desc{d}_len[9:0]
pub(crate) const RDM_DESCDLEN_WIDTH: u32 = 10;
// default value of bitfield desc{d}_len[9:0]
pub(crate) const RDM_DESCDLEN_DEFAULT: u32 = 0x0;

// rx desc{d}_reset bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_reset".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rdm_q_pf_res_i[0]"

// register address for bitfield desc{d}_reset
pub(crate) const fn RDM_DESCDRESET_ADR(descriptor: u32) -> u32 {
    0x00005b08 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_reset
pub(crate) const RDM_DESCDRESET_MSK: u32 = 0x02000000;
// inverted bitmask for bitfield desc{d}_reset
pub(crate) const RDM_DESCDRESET_MSKN: u32 = 0xfdffffff;
// lower bit position of bitfield desc{d}_reset
pub(crate) const RDM_DESCDRESET_SHIFT: u32 = 25;
// width of bitfield desc{d}_reset
pub(crate) const RDM_DESCDRESET_WIDTH: u32 = 1;
// default value of bitfield desc{d}_reset
pub(crate) const RDM_DESCDRESET_DEFAULT: u32 = 0x0;

// rdm_desc_init_i bitfield definitions
// preprocessor definitions for the bitfield rdm_desc_init_i.
// port="pif_rdm_desc_init_i"

// register address for bitfield rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_ADR: u32 = 0x00005a00;
// bitmask for bitfield rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_MSKN: u32 = 0x00000000;
// lower bit position of bitfield  rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_SHIFT: u32 = 0;
// width of bitfield rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_WIDTH: u32 = 32;
// default value of bitfield rdm_desc_init_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DEFAULT: u32 = 0x0;

// rdm_desc_init_done_i bitfield definitions
// preprocessor definitions for the bitfield rdm_desc_init_done_i.
// port="pif_rdm_desc_init_done_i"

// register address for bitfield rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_ADR: u32 = 0x00005a10;
// bitmask for bitfield rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield  rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_SHIFT: u32 = 0;
// width of bitfield rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_WIDTH: u32 = 1;
// default value of bitfield rdm_desc_init_done_i
pub(crate) const RDM_RX_DMA_DESC_CACHE_INIT_DONE_DEFAULT: u32 = 0x0;

// rx int_desc_wrb_en bitfield definitions
// preprocessor definitions for the bitfield "int_desc_wrb_en".
// port="pif_rdm_int_desc_wrb_en_i"

// register address for bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_ADR: u32 = 0x00005a30;
// bitmask for bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_MSK: u32 = 0x00000004;
// inverted bitmask for bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_MSKN: u32 = 0xfffffffb;
// lower bit position of bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_SHIFT: u32 = 2;
// width of bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_WIDTH: u32 = 1;
// default value of bitfield int_desc_wrb_en
pub(crate) const RDM_INT_DESC_WRB_EN_DEFAULT: u32 = 0x0;

// rx dca{d}_hdr_en bitfield definitions
// preprocessor definitions for the bitfield "dca{d}_hdr_en".
// parameter: dca {d} | stride size 0x4 | range [0, 31]
// port="pif_rdm_dca_hdr_en_i[0]"

// register address for bitfield dca{d}_hdr_en
pub(crate) const fn RDM_DCADHDR_EN_ADR(dca: u32) -> u32 {
    0x00006100 + dca * 0x4
}
// bitmask for bitfield dca{d}_hdr_en
pub(crate) const RDM_DCADHDR_EN_MSK: u32 = 0x40000000;
// inverted bitmask for bitfield dca{d}_hdr_en
pub(crate) const RDM_DCADHDR_EN_MSKN: u32 = 0xbfffffff;
// lower bit position of bitfield dca{d}_hdr_en
pub(crate) const RDM_DCADHDR_EN_SHIFT: u32 = 30;
// width of bitfield dca{d}_hdr_en
pub(crate) const RDM_DCADHDR_EN_WIDTH: u32 = 1;
// default value of bitfield dca{d}_hdr_en
pub(crate) const RDM_DCADHDR_EN_DEFAULT: u32 = 0x0;

// rx dca{d}_pay_en bitfield definitions
// preprocessor definitions for the bitfield "dca{d}_pay_en".
// parameter: dca {d} | stride size 0x4 | range [0, 31]
// port="pif_rdm_dca_pay_en_i[0]"

// register address for bitfield dca{d}_pay_en
pub(crate) const fn RDM_DCADPAY_EN_ADR(dca: u32) -> u32 {
    0x00006100 + dca * 0x4
}
// bitmask for bitfield dca{d}_pay_en
pub(crate) const RDM_DCADPAY_EN_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield dca{d}_pay_en
pub(crate) const RDM_DCADPAY_EN_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield dca{d}_pay_en
pub(crate) const RDM_DCADPAY_EN_SHIFT: u32 = 29;
// width of bitfield dca{d}_pay_en
pub(crate) const RDM_DCADPAY_EN_WIDTH: u32 = 1;
// default value of bitfield dca{d}_pay_en
pub(crate) const RDM_DCADPAY_EN_DEFAULT: u32 = 0x0;

// RX rdm_int_rim_en Bitfield Definitions
// Preprocessor definitions for the bitfield "rdm_int_rim_en".
// PORT="pif_rdm_int_rim_en_i"

// Register address for bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_ADR: u32 = 0x00005A30;
// Bitmask for bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_MSK: u32 = 0x00000008;
// Inverted bitmask for bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_MSKN: u32 = 0xFFFFFFF7;
// Lower bit position of bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_SHIFT: u32 = 3;
// Width of bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_WIDTH: u32 = 1;
// Default value of bitfield rdm_int_rim_en
pub(crate) const RDM_INT_RIM_EN_DEFAULT: u32 = 0x0;

// general interrupt mapping register definitions
// preprocessor definitions for general interrupt mapping register
// base address: 0x00002180
// parameter: regidx {f} | stride size 0x4 | range [0, 3]
pub(crate) const fn GEN_INTR_MAP_ADR(regidx: u32) -> u32 {
    0x00002180 + regidx * 0x4
}

// general interrupt status register definitions
// preprocessor definitions for general interrupt status register
// address: 0x000021A0

pub(crate) const GEN_INTR_STAT_ADR: u32 = 0x000021A4;

// interrupt global control register  definitions
// preprocessor definitions for interrupt global control register
// address: 0x00002300
pub(crate) const INTR_GLB_CTL_ADR: u32 = 0x00002300;

// interrupt throttle register definitions
// preprocessor definitions for interrupt throttle register
// base address: 0x00002800
// parameter: throttle {t} | stride size 0x4 | range [0, 31]
pub(crate) const fn INTR_THR_ADR(throttle: u32) -> u32 {
    0x00002800 + throttle * 0x4
}

// rx dma descriptor base address lsw definitions
// preprocessor definitions for rx dma descriptor base address lsw
// base address: 0x00005b00
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
pub(crate) const fn RX_DMA_DESC_BASE_ADDRLSW_ADR(descriptor: u32) -> u32 {
    0x00005b00 + descriptor * 0x20
}

// rx dma descriptor base address msw definitions
// preprocessor definitions for rx dma descriptor base address msw
// base address: 0x00005b04
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
pub(crate) const fn RX_DMA_DESC_BASE_ADDRMSW_ADR(descriptor: u32) -> u32 {
    0x00005b04 + descriptor * 0x20
}

// rx dma descriptor status register definitions
// preprocessor definitions for rx dma descriptor status register
// base address: 0x00005b14
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
pub(crate) const fn RX_DMA_DESC_STAT_ADR(descriptor: u32) -> u32 {
    0x00005b14 + descriptor * 0x20
}

// rx dma descriptor tail pointer register definitions
// preprocessor definitions for rx dma descriptor tail pointer register
// base address: 0x00005b10
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
pub(crate) const fn RX_DMA_DESC_TAIL_PTR_ADR(descriptor: u32) -> u32 {
    0x00005b10 + descriptor * 0x20
}

// rx interrupt moderation control register definitions
// Preprocessor definitions for RX Interrupt Moderation Control Register
// Base Address: 0x00005A40
// Parameter: RIM {R} | stride size 0x4 | range [0, 31]
pub(crate) const fn RX_INTR_MODERATION_CTL_ADR(rim: u32) -> u32 {
    0x00005A40 + rim * 0x4
}

// rx filter multicast filter mask register definitions
// preprocessor definitions for rx filter multicast filter mask register
// address: 0x00005270
pub(crate) const RX_FLR_MCST_FLR_MSK_ADR: u32 = 0x00005270;

// rx filter multicast filter register definitions
// preprocessor definitions for rx filter multicast filter register
// base address: 0x00005250
// parameter: filter {f} | stride size 0x4 | range [0, 7]
pub(crate) const fn RX_FLR_MCST_FLR_ADR(filter: u32) -> u32 {
    0x00005250 + filter * 0x4
}

// RX Filter RSS Control Register 1 Definitions
// Preprocessor definitions for RX Filter RSS Control Register 1
// Address: 0x000054C0
pub(crate) const RX_FLR_RSS_CONTROL1_ADR: u32 = 0x000054C0;

// RX Filter Control Register 2 Definitions
// Preprocessor definitions for RX Filter Control Register 2
// Address: 0x00005104
pub(crate) const RX_FLR_CONTROL2_ADR: u32 = 0x00005104;

// tx tx dma debug control [1f:0] bitfield definitions
// preprocessor definitions for the bitfield "tx dma debug control [1f:0]".
// port="pif_tdm_debug_cntl_i[31:0]"

// register address for bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_ADR: u32 = 0x00008920;
// bitmask for bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_MSKN: u32 = 0x00000000;
// lower bit position of bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_SHIFT: u32 = 0;
// width of bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_WIDTH: u32 = 32;
// default value of bitfield tx dma debug control [1f:0]
pub(crate) const TDM_TX_DMA_DEBUG_CTL_DEFAULT: u32 = 0x0;

// tx dma descriptor base address lsw definitions
// preprocessor definitions for tx dma descriptor base address lsw
// base address: 0x00007c00
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
pub(crate) const fn TX_DMA_DESC_BASE_ADDRLSW_ADR(descriptor: u32) -> u32 {
    0x00007c00 + descriptor * 0x40
}

// tx dma descriptor tail pointer register definitions
// preprocessor definitions for tx dma descriptor tail pointer register
// base address: 0x00007c10
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
pub(crate) const fn TX_DMA_DESC_TAIL_PTR_ADR(descriptor: u32) -> u32 {
    0x00007c10 + descriptor * 0x40
}

// rx dma_sys_loopback bitfield definitions
// preprocessor definitions for the bitfield "dma_sys_loopback".
// port="pif_rpb_dma_sys_lbk_i"

// register address for bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_ADR: u32 = 0x00005000;
// bitmask for bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_MSK: u32 = 0x00000040;
// inverted bitmask for bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_MSKN: u32 = 0xffffffbf;
// lower bit position of bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_SHIFT: u32 = 6;
// width of bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_WIDTH: u32 = 1;
// default value of bitfield dma_sys_loopback
pub(crate) const RPB_DMA_SYS_LBK_DEFAULT: u32 = 0x0;

// rx dma_net_loopback bitfield definitions
// preprocessor definitions for the bitfield "dma_net_loopback".
// port="pif_rpb_dma_net_lbk_i"

// register address for bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_ADR: u32 = 0x00005000;
// bitmask for bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_MSK: u32 = 0x00000010;
// inverted bitmask for bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_MSKN: u32 = 0xffffffef;
// lower bit position of bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_SHIFT: u32 = 4;
// width of bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_WIDTH: u32 = 1;
// default value of bitfield dma_net_loopback
pub(crate) const RPB_DMA_NET_LBK_DEFAULT: u32 = 0x0;

// rx rx_tc_mode bitfield definitions
// preprocessor definitions for the bitfield "rx_tc_mode".
// port="pif_rpb_rx_tc_mode_i,pif_rpf_rx_tc_mode_i"

// register address for bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_ADR: u32 = 0x00005700;
// bitmask for bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_MSK: u32 = 0x00000100;
// inverted bitmask for bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_MSKN: u32 = 0xfffffeff;
// lower bit position of bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_SHIFT: u32 = 8;
// width of bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_WIDTH: u32 = 1;
// default value of bitfield rx_tc_mode
pub(crate) const RPB_RPF_RX_TC_MODE_DEFAULT: u32 = 0x0;

// rx rx_buf_en bitfield definitions
// preprocessor definitions for the bitfield "rx_buf_en".
// port="pif_rpb_rx_buf_en_i"

// register address for bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_ADR: u32 = 0x00005700;
// bitmask for bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_SHIFT: u32 = 0;
// width of bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_WIDTH: u32 = 1;
// default value of bitfield rx_buf_en
pub(crate) const RPB_RX_BUF_EN_DEFAULT: u32 = 0x0;

// rx rx{b}_hi_thresh[d:0] bitfield definitions
// preprocessor definitions for the bitfield "rx{b}_hi_thresh[d:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_rpb_rx0_hi_thresh_i[13:0]"

// register address for bitfield rx{b}_hi_thresh[d:0]
pub(crate) const fn RPB_RXBHI_THRESH_ADR(buffer: u32) -> u32 {
    0x00005714 + buffer * 0x10
}
// bitmask for bitfield rx{b}_hi_thresh[d:0]
pub(crate) const RPB_RXBHI_THRESH_MSK: u32 = 0x3fff0000;
// inverted bitmask for bitfield rx{b}_hi_thresh[d:0]
pub(crate) const RPB_RXBHI_THRESH_MSKN: u32 = 0xc000ffff;
// lower bit position of bitfield rx{b}_hi_thresh[d:0]
pub(crate) const RPB_RXBHI_THRESH_SHIFT: u32 = 16;
// width of bitfield rx{b}_hi_thresh[d:0]
pub(crate) const RPB_RXBHI_THRESH_WIDTH: u32 = 14;
// default value of bitfield rx{b}_hi_thresh[d:0]
pub(crate) const RPB_RXBHI_THRESH_DEFAULT: u32 = 0x0;

// rx rx{b}_lo_thresh[d:0] bitfield definitions
// preprocessor definitions for the bitfield "rx{b}_lo_thresh[d:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_rpb_rx0_lo_thresh_i[13:0]"

// register address for bitfield rx{b}_lo_thresh[d:0]
pub(crate) const fn RPB_RXBLO_THRESH_ADR(buffer: u32) -> u32 {
    0x00005714 + buffer * 0x10
}
// bitmask for bitfield rx{b}_lo_thresh[d:0]
pub(crate) const RPB_RXBLO_THRESH_MSK: u32 = 0x00003fff;
// inverted bitmask for bitfield rx{b}_lo_thresh[d:0]
pub(crate) const RPB_RXBLO_THRESH_MSKN: u32 = 0xffffc000;
// lower bit position of bitfield rx{b}_lo_thresh[d:0]
pub(crate) const RPB_RXBLO_THRESH_SHIFT: u32 = 0;
// width of bitfield rx{b}_lo_thresh[d:0]
pub(crate) const RPB_RXBLO_THRESH_WIDTH: u32 = 14;
// default value of bitfield rx{b}_lo_thresh[d:0]
pub(crate) const RPB_RXBLO_THRESH_DEFAULT: u32 = 0x0;

// rx rx_fc_mode[1:0] bitfield definitions
// preprocessor definitions for the bitfield "rx_fc_mode[1:0]".
// port="pif_rpb_rx_fc_mode_i[1:0]"

// register address for bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_ADR: u32 = 0x00005700;
// bitmask for bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_MSK: u32 = 0x00000030;
// inverted bitmask for bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_MSKN: u32 = 0xffffffcf;
// lower bit position of bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_SHIFT: u32 = 4;
// width of bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_WIDTH: u32 = 2;
// default value of bitfield rx_fc_mode[1:0]
pub(crate) const RPB_RX_FC_MODE_DEFAULT: u32 = 0x0;

// rx rx{b}_buf_size[8:0] bitfield definitions
// preprocessor definitions for the bitfield "rx{b}_buf_size[8:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_rpb_rx0_buf_size_i[8:0]"

// register address for bitfield rx{b}_buf_size[8:0]
pub(crate) const fn RPB_RXBBUF_SIZE_ADR(buffer: u32) -> u32 {
    0x00005710 + buffer * 0x10
}
// bitmask for bitfield rx{b}_buf_size[8:0]
pub(crate) const RPB_RXBBUF_SIZE_MSK: u32 = 0x000001ff;
// inverted bitmask for bitfield rx{b}_buf_size[8:0]
pub(crate) const RPB_RXBBUF_SIZE_MSKN: u32 = 0xfffffe00;
// lower bit position of bitfield rx{b}_buf_size[8:0]
pub(crate) const RPB_RXBBUF_SIZE_SHIFT: u32 = 0;
// width of bitfield rx{b}_buf_size[8:0]
pub(crate) const RPB_RXBBUF_SIZE_WIDTH: u32 = 9;
// default value of bitfield rx{b}_buf_size[8:0]
pub(crate) const RPB_RXBBUF_SIZE_DEFAULT: u32 = 0x0;

// rx rx{b}_xoff_en bitfield definitions
// preprocessor definitions for the bitfield "rx{b}_xoff_en".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_rpb_rx_xoff_en_i[0]"

// register address for bitfield rx{b}_xoff_en
pub(crate) const fn RPB_RXBXOFF_EN_ADR(buffer: u32) -> u32 {
    0x00005714 + buffer * 0x10
}
// bitmask for bitfield rx{b}_xoff_en
pub(crate) const RPB_RXBXOFF_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield rx{b}_xoff_en
pub(crate) const RPB_RXBXOFF_EN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield rx{b}_xoff_en
pub(crate) const RPB_RXBXOFF_EN_SHIFT: u32 = 31;
// width of bitfield rx{b}_xoff_en
pub(crate) const RPB_RXBXOFF_EN_WIDTH: u32 = 1;
// default value of bitfield rx{b}_xoff_en
pub(crate) const RPB_RXBXOFF_EN_DEFAULT: u32 = 0x0;

// rx l2_bc_thresh[f:0] bitfield definitions
// preprocessor definitions for the bitfield "l2_bc_thresh[f:0]".
// port="pif_rpf_l2_bc_thresh_i[15:0]"

// register address for bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_ADR: u32 = 0x00005100;
// bitmask for bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_MSK: u32 = 0xffff0000;
// inverted bitmask for bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_MSKN: u32 = 0x0000ffff;
// lower bit position of bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_SHIFT: u32 = 16;
// width of bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_WIDTH: u32 = 16;
// default value of bitfield l2_bc_thresh[f:0]
pub(crate) const RPFL2BC_THRESH_DEFAULT: u32 = 0x0;

// rx l2_bc_en bitfield definitions
// preprocessor definitions for the bitfield "l2_bc_en".
// port="pif_rpf_l2_bc_en_i"

// register address for bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_ADR: u32 = 0x00005100;
// bitmask for bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_SHIFT: u32 = 0;
// width of bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_WIDTH: u32 = 1;
// default value of bitfield l2_bc_en
pub(crate) const RPFL2BC_EN_DEFAULT: u32 = 0x0;

// rx l2_bc_act[2:0] bitfield definitions
// preprocessor definitions for the bitfield "l2_bc_act[2:0]".
// port="pif_rpf_l2_bc_act_i[2:0]"

// register address for bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_ADR: u32 = 0x00005100;
// bitmask for bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_MSK: u32 = 0x00007000;
// inverted bitmask for bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_MSKN: u32 = 0xffff8fff;
// lower bit position of bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_SHIFT: u32 = 12;
// width of bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_WIDTH: u32 = 3;
// default value of bitfield l2_bc_act[2:0]
pub(crate) const RPFL2BC_ACT_DEFAULT: u32 = 0x0;

// rx l2_mc_en{f} bitfield definitions
// preprocessor definitions for the bitfield "l2_mc_en{f}".
// parameter: filter {f} | stride size 0x4 | range [0, 7]
// port="pif_rpf_l2_mc_en_i[0]"

// register address for bitfield l2_mc_en{f}
pub(crate) const fn RPFL2MC_ENF_ADR(filter: u32) -> u32 {
    0x00005250 + filter * 0x4
}
// bitmask for bitfield l2_mc_en{f}
pub(crate) const RPFL2MC_ENF_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield l2_mc_en{f}
pub(crate) const RPFL2MC_ENF_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield l2_mc_en{f}
pub(crate) const RPFL2MC_ENF_SHIFT: u32 = 31;
// width of bitfield l2_mc_en{f}
pub(crate) const RPFL2MC_ENF_WIDTH: u32 = 1;
// default value of bitfield l2_mc_en{f}
pub(crate) const RPFL2MC_ENF_DEFAULT: u32 = 0x0;

// rx l2_promis_mode bitfield definitions
// preprocessor definitions for the bitfield "l2_promis_mode".
// port="pif_rpf_l2_promis_mode_i"

// register address for bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_ADR: u32 = 0x00005100;
// bitmask for bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_MSK: u32 = 0x00000008;
// inverted bitmask for bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_MSKN: u32 = 0xfffffff7;
// lower bit position of bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_SHIFT: u32 = 3;
// width of bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_WIDTH: u32 = 1;
// default value of bitfield l2_promis_mode
pub(crate) const RPFL2PROMIS_MODE_DEFAULT: u32 = 0x0;

// rx l2_uc_act{f}[2:0] bitfield definitions
// preprocessor definitions for the bitfield "l2_uc_act{f}[2:0]".
// parameter: filter {f} | stride size 0x8 | range [0, 37]
// port="pif_rpf_l2_uc_act0_i[2:0]"

// register address for bitfield l2_uc_act{f}[2:0]
pub(crate) const fn RPFL2UC_ACTF_ADR(filter: u32) -> u32 {
    0x00005114 + filter * 0x8
}
// bitmask for bitfield l2_uc_act{f}[2:0]
pub(crate) const RPFL2UC_ACTF_MSK: u32 = 0x00070000;
// inverted bitmask for bitfield l2_uc_act{f}[2:0]
pub(crate) const RPFL2UC_ACTF_MSKN: u32 = 0xfff8ffff;
// lower bit position of bitfield l2_uc_act{f}[2:0]
pub(crate) const RPFL2UC_ACTF_SHIFT: u32 = 16;
// width of bitfield l2_uc_act{f}[2:0]
pub(crate) const RPFL2UC_ACTF_WIDTH: u32 = 3;
// default value of bitfield l2_uc_act{f}[2:0]
pub(crate) const RPFL2UC_ACTF_DEFAULT: u32 = 0x0;

// rx l2_uc_en{f} bitfield definitions
// preprocessor definitions for the bitfield "l2_uc_en{f}".
// parameter: filter {f} | stride size 0x8 | range [0, 37]
// port="pif_rpf_l2_uc_en_i[0]"

// register address for bitfield l2_uc_en{f}
pub(crate) const fn RPFL2UC_ENF_ADR(filter: u32) -> u32 {
    0x00005114 + filter * 0x8
}
// bitmask for bitfield l2_uc_en{f}
pub(crate) const RPFL2UC_ENF_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield l2_uc_en{f}
pub(crate) const RPFL2UC_ENF_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield l2_uc_en{f}
pub(crate) const RPFL2UC_ENF_SHIFT: u32 = 31;
// width of bitfield l2_uc_en{f}
pub(crate) const RPFL2UC_ENF_WIDTH: u32 = 1;
// default value of bitfield l2_uc_en{f}
pub(crate) const RPFL2UC_ENF_DEFAULT: u32 = 0x0;

// register address for bitfield l2_uc_da{f}_lsw[1f:0]
pub(crate) const fn RPFL2UC_DAFLSW_ADR(filter: u32) -> u32 {
    0x00005110 + filter * 0x8
}
// register address for bitfield l2_uc_da{f}_msw[f:0]
pub(crate) const fn RPFL2UC_DAFMSW_ADR(filter: u32) -> u32 {
    0x00005114 + filter * 0x8
}
// bitmask for bitfield l2_uc_da{f}_msw[f:0]
pub(crate) const RPFL2UC_DAFMSW_MSK: u32 = 0x0000ffff;
// lower bit position of bitfield l2_uc_da{f}_msw[f:0]
pub(crate) const RPFL2UC_DAFMSW_SHIFT: u32 = 0;

// rx l2_mc_accept_all bitfield definitions
// Preprocessor definitions for the bitfield "l2_mc_accept_all".
// PORT="pif_rpf_l2_mc_all_accept_i"

// Register address for bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_ADR: u32 = 0x00005270;
// Bitmask for bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_MSK: u32 = 0x00004000;
// Inverted bitmask for bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_MSKN: u32 = 0xFFFFBFFF;
// Lower bit position of bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_SHIFT: u32 = 14;
// Width of bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_WIDTH: u32 = 1;
// Default value of bitfield l2_mc_accept_all
pub(crate) const RPFL2MC_ACCEPT_ALL_DEFAULT: u32 = 0x0;

// width of bitfield rx_tc_up{t}[2:0]
pub(crate) const RPF_RPB_RX_TC_UPT_WIDTH: u32 = 3;
// default value of bitfield rx_tc_up{t}[2:0]
pub(crate) const RPF_RPB_RX_TC_UPT_DEFAULT: u32 = 0x0;

// rx rss_key_addr[4:0] bitfield definitions
// preprocessor definitions for the bitfield "rss_key_addr[4:0]".
// port="pif_rpf_rss_key_addr_i[4:0]"

// register address for bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_ADR: u32 = 0x000054d0;
// bitmask for bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_MSK: u32 = 0x0000001f;
// inverted bitmask for bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_MSKN: u32 = 0xffffffe0;
// lower bit position of bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_SHIFT: u32 = 0;
// width of bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_WIDTH: u32 = 5;
// default value of bitfield rss_key_addr[4:0]
pub(crate) const RPF_RSS_KEY_ADDR_DEFAULT: u32 = 0x0;

// rx rss_key_wr_data[1f:0] bitfield definitions
// preprocessor definitions for the bitfield "rss_key_wr_data[1f:0]".
// port="pif_rpf_rss_key_wr_data_i[31:0]"

// register address for bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_ADR: u32 = 0x000054d4;
// bitmask for bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_MSKN: u32 = 0x00000000;
// lower bit position of bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_SHIFT: u32 = 0;
// width of bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_WIDTH: u32 = 32;
// default value of bitfield rss_key_wr_data[1f:0]
pub(crate) const RPF_RSS_KEY_WR_DATA_DEFAULT: u32 = 0x0;

// rx rss_key_wr_en_i bitfield definitions
// preprocessor definitions for the bitfield "rss_key_wr_en_i".
// port="pif_rpf_rss_key_wr_en_i"

// register address for bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_ADR: u32 = 0x000054d0;
// bitmask for bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_MSK: u32 = 0x00000020;
// inverted bitmask for bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_MSKN: u32 = 0xffffffdf;
// lower bit position of bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_SHIFT: u32 = 5;
// width of bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_WIDTH: u32 = 1;
// default value of bitfield rss_key_wr_en_i
pub(crate) const RPF_RSS_KEY_WR_ENI_DEFAULT: u32 = 0x0;

// rx rss_redir_addr[3:0] bitfield definitions
// preprocessor definitions for the bitfield "rss_redir_addr[3:0]".
// port="pif_rpf_rss_redir_addr_i[3:0]"

// register address for bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_ADR: u32 = 0x000054e0;
// bitmask for bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_MSK: u32 = 0x0000000f;
// inverted bitmask for bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_MSKN: u32 = 0xfffffff0;
// lower bit position of bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_SHIFT: u32 = 0;
// width of bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_WIDTH: u32 = 4;
// default value of bitfield rss_redir_addr[3:0]
pub(crate) const RPF_RSS_REDIR_ADDR_DEFAULT: u32 = 0x0;

// rx rss_redir_wr_data[f:0] bitfield definitions
// preprocessor definitions for the bitfield "rss_redir_wr_data[f:0]".
// port="pif_rpf_rss_redir_wr_data_i[15:0]"

// register address for bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_ADR: u32 = 0x000054e4;
// bitmask for bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_MSK: u32 = 0x0000ffff;
// inverted bitmask for bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_MSKN: u32 = 0xffff0000;
// lower bit position of bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_SHIFT: u32 = 0;
// width of bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_WIDTH: u32 = 16;
// default value of bitfield rss_redir_wr_data[f:0]
pub(crate) const RPF_RSS_REDIR_WR_DATA_DEFAULT: u32 = 0x0;

// rx rss_redir_wr_en_i bitfield definitions
// preprocessor definitions for the bitfield "rss_redir_wr_en_i".
// port="pif_rpf_rss_redir_wr_en_i"

// register address for bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_ADR: u32 = 0x000054e0;
// bitmask for bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_MSK: u32 = 0x00000010;
// inverted bitmask for bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_MSKN: u32 = 0xffffffef;
// lower bit position of bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_SHIFT: u32 = 4;
// width of bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_WIDTH: u32 = 1;
// default value of bitfield rss_redir_wr_en_i
pub(crate) const RPF_RSS_REDIR_WR_ENI_DEFAULT: u32 = 0x0;

// rx tpo_rpf_sys_loopback bitfield definitions
// preprocessor definitions for the bitfield "tpo_rpf_sys_loopback".
// port="pif_rpf_tpo_pkt_sys_lbk_i"

// register address for bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_ADR: u32 = 0x00005000;
// bitmask for bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_MSK: u32 = 0x00000100;
// inverted bitmask for bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_MSKN: u32 = 0xfffffeff;
// lower bit position of bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_SHIFT: u32 = 8;
// width of bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_WIDTH: u32 = 1;
// default value of bitfield tpo_rpf_sys_loopback
pub(crate) const RPF_TPO_RPF_SYS_LBK_DEFAULT: u32 = 0x0;

// rx vl_inner_tpid[f:0] bitfield definitions
// preprocessor definitions for the bitfield "vl_inner_tpid[f:0]".
// port="pif_rpf_vl_inner_tpid_i[15:0]"

// register address for bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_ADR: u32 = 0x00005284;
// bitmask for bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_MSK: u32 = 0x0000ffff;
// inverted bitmask for bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_MSKN: u32 = 0xffff0000;
// lower bit position of bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_SHIFT: u32 = 0;
// width of bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_WIDTH: u32 = 16;
// default value of bitfield vl_inner_tpid[f:0]
pub(crate) const RPF_VL_INNER_TPID_DEFAULT: u32 = 0x8100;

// rx vl_outer_tpid[f:0] bitfield definitions
// preprocessor definitions for the bitfield "vl_outer_tpid[f:0]".
// port="pif_rpf_vl_outer_tpid_i[15:0]"

// register address for bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_ADR: u32 = 0x00005284;
// bitmask for bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_MSK: u32 = 0xffff0000;
// inverted bitmask for bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_MSKN: u32 = 0x0000ffff;
// lower bit position of bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_SHIFT: u32 = 16;
// width of bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_WIDTH: u32 = 16;
// default value of bitfield vl_outer_tpid[f:0]
pub(crate) const RPF_VL_OUTER_TPID_DEFAULT: u32 = 0x88a8;

// rx vl_promis_mode bitfield definitions
// preprocessor definitions for the bitfield "vl_promis_mode".
// port="pif_rpf_vl_promis_mode_i"

// register address for bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_ADR: u32 = 0x00005280;
// bitmask for bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_MSK: u32 = 0x00000002;
// inverted bitmask for bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_MSKN: u32 = 0xfffffffd;
// lower bit position of bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_SHIFT: u32 = 1;
// width of bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_WIDTH: u32 = 1;
// default value of bitfield vl_promis_mode
pub(crate) const RPF_VL_PROMIS_MODE_DEFAULT: u32 = 0x0;

// RX vl_accept_untagged_mode Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_accept_untagged_mode".
// PORT="pif_rpf_vl_accept_untagged_i"

// Register address for bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_ADR: u32 = 0x00005280;
// Bitmask for bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_MSK: u32 = 0x00000004;
// Inverted bitmask for bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_MSKN: u32 = 0xFFFFFFFB;
// Lower bit position of bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_SHIFT: u32 = 2;
// Width of bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_WIDTH: u32 = 1;
// Default value of bitfield vl_accept_untagged_mode
pub(crate) const RPF_VL_ACCEPT_UNTAGGED_MODE_DEFAULT: u32 = 0x0;

// rX vl_untagged_act[2:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_untagged_act[2:0]".
// PORT="pif_rpf_vl_untagged_act_i[2:0]"

// Register address for bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_ADR: u32 = 0x00005280;
// Bitmask for bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_MSK: u32 = 0x00000038;
// Inverted bitmask for bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_MSKN: u32 = 0xFFFFFFC7;
// Lower bit position of bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_SHIFT: u32 = 3;
// Width of bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_WIDTH: u32 = 3;
// Default value of bitfield vl_untagged_act[2:0]
pub(crate) const RPF_VL_UNTAGGED_ACT_DEFAULT: u32 = 0x0;

// RX vl_en{F} Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_en{F}".
// Parameter: filter {F} | stride size 0x4 | range [0, 15]
// PORT="pif_rpf_vl_en_i[0]"

// Register address for bitfield vl_en{F}
pub(crate) const fn RPF_VL_EN_F_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// Bitmask for bitfield vl_en{F}
pub(crate) const RPF_VL_EN_F_MSK: u32 = 0x80000000;
// Inverted bitmask for bitfield vl_en{F}
pub(crate) const RPF_VL_EN_F_MSKN: u32 = 0x7FFFFFFF;
// Lower bit position of bitfield vl_en{F}
pub(crate) const RPF_VL_EN_F_SHIFT: u32 = 31;
// Width of bitfield vl_en{F}
pub(crate) const RPF_VL_EN_F_WIDTH: u32 = 1;
// Default value of bitfield vl_en{F}
pub(crate) const RPF_VL_EN_F_DEFAULT: u32 = 0x0;

// RX vl_act{F}[2:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_act{F}[2:0]".
// Parameter: filter {F} | stride size 0x4 | range [0, 15]
// PORT="pif_rpf_vl_act0_i[2:0]"

// Register address for bitfield vl_act{F}[2:0]
pub(crate) const fn RPF_VL_ACT_F_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// Bitmask for bitfield vl_act{F}[2:0]
pub(crate) const RPF_VL_ACT_F_MSK: u32 = 0x00070000;
// Inverted bitmask for bitfield vl_act{F}[2:0]
pub(crate) const RPF_VL_ACT_F_MSKN: u32 = 0xFFF8FFFF;
// Lower bit position of bitfield vl_act{F}[2:0]
pub(crate) const RPF_VL_ACT_F_SHIFT: u32 = 16;
// Width of bitfield vl_act{F}[2:0]
pub(crate) const RPF_VL_ACT_F_WIDTH: u32 = 3;
// Default value of bitfield vl_act{F}[2:0]
pub(crate) const RPF_VL_ACT_F_DEFAULT: u32 = 0x0;

// RX vl_id{F}[B:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_id{F}[B:0]".
// Parameter: filter {F} | stride size 0x4 | range [0, 15]
// PORT="pif_rpf_vl_id0_i[11:0]"

// Register address for bitfield vl_id{F}[B:0]
pub(crate) const fn RPF_VL_ID_F_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// Bitmask for bitfield vl_id{F}[B:0]
pub(crate) const RPF_VL_ID_F_MSK: u32 = 0x00000FFF;
// Inverted bitmask for bitfield vl_id{F}[B:0]
pub(crate) const RPF_VL_ID_F_MSKN: u32 = 0xFFFFF000;
// Lower bit position of bitfield vl_id{F}[B:0]
pub(crate) const RPF_VL_ID_F_SHIFT: u32 = 0;
// Width of bitfield vl_id{F}[B:0]
pub(crate) const RPF_VL_ID_F_WIDTH: u32 = 12;
// Default value of bitfield vl_id{F}[B:0]
pub(crate) const RPF_VL_ID_F_DEFAULT: u32 = 0x0;

// RX vl_rxq_en{F} Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_rxq{F}".
// Parameter: filter {F} | stride size 0x4 | range [0, 15]
// PORT="pif_rpf_vl_rxq_en_i"

// Register address for bitfield vl_rxq_en{F}
pub(crate) const fn RPF_VL_RXQ_EN_F_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// Bitmask for bitfield vl_rxq_en{F}
pub(crate) const RPF_VL_RXQ_EN_F_MSK: u32 = 0x10000000;
// Inverted bitmask for bitfield vl_rxq_en{F}[
pub(crate) const RPF_VL_RXQ_EN_F_MSKN: u32 = 0xEFFFFFFF;
// Lower bit position of bitfield vl_rxq_en{F}
pub(crate) const RPF_VL_RXQ_EN_F_SHIFT: u32 = 28;
// Width of bitfield vl_rxq_en{F}
pub(crate) const RPF_VL_RXQ_EN_F_WIDTH: u32 = 1;
// Default value of bitfield vl_rxq_en{F}
pub(crate) const RPF_VL_RXQ_EN_F_DEFAULT: u32 = 0x0;

// RX vl_rxq{F}[4:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "vl_rxq{F}[4:0]".
// Parameter: filter {F} | stride size 0x4 | range [0, 15]
// PORT="pif_rpf_vl_rxq0_i[4:0]"

// Register address for bitfield vl_rxq{F}[4:0]
pub(crate) const fn RPF_VL_RXQ_F_ADR(filter: u32) -> u32 {
    0x00005290 + filter * 0x4
}
// Bitmask for bitfield vl_rxq{F}[4:0]
pub(crate) const RPF_VL_RXQ_F_MSK: u32 = 0x01F00000;
// Inverted bitmask for bitfield vl_rxq{F}[4:0]
pub(crate) const RPF_VL_RXQ_F_MSKN: u32 = 0xFE0FFFFF;
// Lower bit position of bitfield vl_rxq{F}[4:0]
pub(crate) const RPF_VL_RXQ_F_SHIFT: u32 = 20;
// Width of bitfield vl_rxw{F}[4:0]
pub(crate) const RPF_VL_RXQ_F_WIDTH: u32 = 5;
// Default value of bitfield vl_rxq{F}[4:0]
pub(crate) const RPF_VL_RXQ_F_DEFAULT: u32 = 0x0;

// rx et_en{f} bitfield definitions
// preprocessor definitions for the bitfield "et_en{f}".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_en_i[0]"

// register address for bitfield et_en{f}
pub(crate) const fn RPF_ET_ENF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_en{f}
pub(crate) const RPF_ET_ENF_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield et_en{f}
pub(crate) const RPF_ET_ENF_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield et_en{f}
pub(crate) const RPF_ET_ENF_SHIFT: u32 = 31;
// width of bitfield et_en{f}
pub(crate) const RPF_ET_ENF_WIDTH: u32 = 1;
// default value of bitfield et_en{f}
pub(crate) const RPF_ET_ENF_DEFAULT: u32 = 0x0;

// rx et_up{f}_en bitfield definitions
// preprocessor definitions for the bitfield "et_up{f}_en".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_up_en_i[0]"

// register address for bitfield et_up{f}_en
pub(crate) const fn RPF_ET_UPFEN_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_up{f}_en
pub(crate) const RPF_ET_UPFEN_MSK: u32 = 0x40000000;
// inverted bitmask for bitfield et_up{f}_en
pub(crate) const RPF_ET_UPFEN_MSKN: u32 = 0xbfffffff;
// lower bit position of bitfield et_up{f}_en
pub(crate) const RPF_ET_UPFEN_SHIFT: u32 = 30;
// width of bitfield et_up{f}_en
pub(crate) const RPF_ET_UPFEN_WIDTH: u32 = 1;
// default value of bitfield et_up{f}_en
pub(crate) const RPF_ET_UPFEN_DEFAULT: u32 = 0x0;

// rx et_rxq{f}_en bitfield definitions
// preprocessor definitions for the bitfield "et_rxq{f}_en".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_rxq_en_i[0]"

// register address for bitfield et_rxq{f}_en
pub(crate) const fn RPF_ET_RXQFEN_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_rxq{f}_en
pub(crate) const RPF_ET_RXQFEN_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield et_rxq{f}_en
pub(crate) const RPF_ET_RXQFEN_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield et_rxq{f}_en
pub(crate) const RPF_ET_RXQFEN_SHIFT: u32 = 29;
// width of bitfield et_rxq{f}_en
pub(crate) const RPF_ET_RXQFEN_WIDTH: u32 = 1;
// default value of bitfield et_rxq{f}_en
pub(crate) const RPF_ET_RXQFEN_DEFAULT: u32 = 0x0;

// rx et_up{f}[2:0] bitfield definitions
// preprocessor definitions for the bitfield "et_up{f}[2:0]".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_up0_i[2:0]"

// register address for bitfield et_up{f}[2:0]
pub(crate) const fn RPF_ET_UPF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_up{f}[2:0]
pub(crate) const RPF_ET_UPF_MSK: u32 = 0x1c000000;
// inverted bitmask for bitfield et_up{f}[2:0]
pub(crate) const RPF_ET_UPF_MSKN: u32 = 0xe3ffffff;
// lower bit position of bitfield et_up{f}[2:0]
pub(crate) const RPF_ET_UPF_SHIFT: u32 = 26;
// width of bitfield et_up{f}[2:0]
pub(crate) const RPF_ET_UPF_WIDTH: u32 = 3;
// default value of bitfield et_up{f}[2:0]
pub(crate) const RPF_ET_UPF_DEFAULT: u32 = 0x0;

// rx et_rxq{f}[4:0] bitfield definitions
// preprocessor definitions for the bitfield "et_rxq{f}[4:0]".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_rxq0_i[4:0]"

// register address for bitfield et_rxq{f}[4:0]
pub(crate) const fn RPF_ET_RXQF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_rxq{f}[4:0]
pub(crate) const RPF_ET_RXQF_MSK: u32 = 0x01f00000;
// inverted bitmask for bitfield et_rxq{f}[4:0]
pub(crate) const RPF_ET_RXQF_MSKN: u32 = 0xfe0fffff;
// lower bit position of bitfield et_rxq{f}[4:0]
pub(crate) const RPF_ET_RXQF_SHIFT: u32 = 20;
// width of bitfield et_rxq{f}[4:0]
pub(crate) const RPF_ET_RXQF_WIDTH: u32 = 5;
// default value of bitfield et_rxq{f}[4:0]
pub(crate) const RPF_ET_RXQF_DEFAULT: u32 = 0x0;

// rx et_mng_rxq{f} bitfield definitions
// preprocessor definitions for the bitfield "et_mng_rxq{f}".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_mng_rxq_i[0]"

// register address for bitfield et_mng_rxq{f}
pub(crate) const fn RPF_ET_MNG_RXQF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_mng_rxq{f}
pub(crate) const RPF_ET_MNG_RXQF_MSK: u32 = 0x00080000;
// inverted bitmask for bitfield et_mng_rxq{f}
pub(crate) const RPF_ET_MNG_RXQF_MSKN: u32 = 0xfff7ffff;
// lower bit position of bitfield et_mng_rxq{f}
pub(crate) const RPF_ET_MNG_RXQF_SHIFT: u32 = 19;
// width of bitfield et_mng_rxq{f}
pub(crate) const RPF_ET_MNG_RXQF_WIDTH: u32 = 1;
// default value of bitfield et_mng_rxq{f}
pub(crate) const RPF_ET_MNG_RXQF_DEFAULT: u32 = 0x0;

// rx et_act{f}[2:0] bitfield definitions
// preprocessor definitions for the bitfield "et_act{f}[2:0]".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_act0_i[2:0]"

// register address for bitfield et_act{f}[2:0]
pub(crate) const fn RPF_ET_ACTF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_act{f}[2:0]
pub(crate) const RPF_ET_ACTF_MSK: u32 = 0x00070000;
// inverted bitmask for bitfield et_act{f}[2:0]
pub(crate) const RPF_ET_ACTF_MSKN: u32 = 0xfff8ffff;
// lower bit position of bitfield et_act{f}[2:0]
pub(crate) const RPF_ET_ACTF_SHIFT: u32 = 16;
// width of bitfield et_act{f}[2:0]
pub(crate) const RPF_ET_ACTF_WIDTH: u32 = 3;
// default value of bitfield et_act{f}[2:0]
pub(crate) const RPF_ET_ACTF_DEFAULT: u32 = 0x0;

// rx et_val{f}[f:0] bitfield definitions
// preprocessor definitions for the bitfield "et_val{f}[f:0]".
// parameter: filter {f} | stride size 0x4 | range [0, 15]
// port="pif_rpf_et_val0_i[15:0]"

// register address for bitfield et_val{f}[f:0]
pub(crate) const fn RPF_ET_VALF_ADR(filter: u32) -> u32 {
    0x00005300 + filter * 0x4
}
// bitmask for bitfield et_val{f}[f:0]
pub(crate) const RPF_ET_VALF_MSK: u32 = 0x0000ffff;
// inverted bitmask for bitfield et_val{f}[f:0]
pub(crate) const RPF_ET_VALF_MSKN: u32 = 0xffff0000;
// lower bit position of bitfield et_val{f}[f:0]
pub(crate) const RPF_ET_VALF_SHIFT: u32 = 0;
// width of bitfield et_val{f}[f:0]
pub(crate) const RPF_ET_VALF_WIDTH: u32 = 16;
// default value of bitfield et_val{f}[f:0]
pub(crate) const RPF_ET_VALF_DEFAULT: u32 = 0x0;

// RX l3_l4_en{F} Bitfield Definitions
// Preprocessor definitions for the bitfield "l3_l4_en{F}".
// Parameter: filter {F} | stride size 0x4 | range [0, 7]
// PORT="pif_rpf_l3_l4_en_i[0]"

pub(crate) const fn RPF_L3_REG_CTRL_ADR(filter: u32) -> u32 {
    0x00005380 + filter * 0x4
}

// RX rpf_l3_sa{D}[1F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "l3_sa{D}[1F:0]".
// Parameter: location {D} | stride size 0x4 | range [0, 7]
// PORT="pif_rpf_l3_sa0_i[31:0]"

// Register address for bitfield pif_rpf_l3_sa0_i[31:0]
pub(crate) const fn RPF_L3_SRCA_ADR(filter: u32) -> u32 {
    0x000053B0 + filter * 0x4
}
// Bitmask for bitfield l3_sa0[1F:0]
pub(crate) const RPF_L3_SRCA_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield l3_sa0[1F:0]
pub(crate) const RPF_L3_SRCA_MSKN: u32 = 0xFFFFFFFF;
// Lower bit position of bitfield l3_sa0[1F:0]
pub(crate) const RPF_L3_SRCA_SHIFT: u32 = 0;
// Width of bitfield l3_sa0[1F:0]
pub(crate) const RPF_L3_SRCA_WIDTH: u32 = 32;
// Default value of bitfield l3_sa0[1F:0]
pub(crate) const RPF_L3_SRCA_DEFAULT: u32 = 0x0;

// RX rpf_l3_da{D}[1F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "l3_da{D}[1F:0]".
// Parameter: location {D} | stride size 0x4 | range [0, 7]
// PORT="pif_rpf_l3_da0_i[31:0]"

// Register address for bitfield pif_rpf_l3_da0_i[31:0]
pub(crate) const fn RPF_L3_DSTA_ADR(filter: u32) -> u32 {
    0x000053D0 + filter * 0x4
}
// Bitmask for bitfield l3_da0[1F:0]
pub(crate) const RPF_L3_DSTA_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield l3_da0[1F:0]
pub(crate) const RPF_L3_DSTA_MSKN: u32 = 0xFFFFFFFF;
// Lower bit position of bitfield l3_da0[1F:0]
pub(crate) const RPF_L3_DSTA_SHIFT: u32 = 0;
// Width of bitfield l3_da0[1F:0]
pub(crate) const RPF_L3_DSTA_WIDTH: u32 = 32;
// Default value of bitfield l3_da0[1F:0]
pub(crate) const RPF_L3_DSTA_DEFAULT: u32 = 0x0;

// RX l4_sp{D}[F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "l4_sp{D}[F:0]".
// Parameter: srcport {D} | stride size 0x4 | range [0, 7]
// PORT="pif_rpf_l4_sp0_i[15:0]"

// Register address for bitfield l4_sp{D}[F:0]
pub(crate) const fn RPF_L4_SPD_ADR(srcport: u32) -> u32 {
    0x00005400 + srcport * 0x4
}
// Bitmask for bitfield l4_sp{D}[F:0]
pub(crate) const RPF_L4_SPD_MSK: u32 = 0x0000FFFF;
// Inverted bitmask for bitfield l4_sp{D}[F:0]
pub(crate) const RPF_L4_SPD_MSKN: u32 = 0xFFFF0000;
// Lower bit position of bitfield l4_sp{D}[F:0]
pub(crate) const RPF_L4_SPD_SHIFT: u32 = 0;
// Width of bitfield l4_sp{D}[F:0]
pub(crate) const RPF_L4_SPD_WIDTH: u32 = 16;
// Default value of bitfield l4_sp{D}[F:0]
pub(crate) const RPF_L4_SPD_DEFAULT: u32 = 0x0;

// RX l4_dp{D}[F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "l4_dp{D}[F:0]".
// Parameter: destport {D} | stride size 0x4 | range [0, 7]
// PORT="pif_rpf_l4_dp0_i[15:0]"

// Register address for bitfield l4_dp{D}[F:0]
pub(crate) const fn RPF_L4_DPD_ADR(destport: u32) -> u32 {
    0x00005420 + destport * 0x4
}
// Bitmask for bitfield l4_dp{D}[F:0]
pub(crate) const RPF_L4_DPD_MSK: u32 = 0x0000FFFF;
// Inverted bitmask for bitfield l4_dp{D}[F:0]
pub(crate) const RPF_L4_DPD_MSKN: u32 = 0xFFFF0000;
// Lower bit position of bitfield l4_dp{D}[F:0]
pub(crate) const RPF_L4_DPD_SHIFT: u32 = 0;
// Width of bitfield l4_dp{D}[F:0]
pub(crate) const RPF_L4_DPD_WIDTH: u32 = 16;
// Default value of bitfield l4_dp{D}[F:0]
pub(crate) const RPF_L4_DPD_DEFAULT: u32 = 0x0;

// rx ipv4_chk_en bitfield definitions
// preprocessor definitions for the bitfield "ipv4_chk_en".
// port="pif_rpo_ipv4_chk_en_i"

// register address for bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_ADR: u32 = 0x00005580;
// bitmask for bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_MSK: u32 = 0x00000002;
// inverted bitmask for bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_MSKN: u32 = 0xfffffffd;
// lower bit position of bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_SHIFT: u32 = 1;
// width of bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_WIDTH: u32 = 1;
// default value of bitfield ipv4_chk_en
pub(crate) const RPO_IPV4CHK_EN_DEFAULT: u32 = 0x0;

// rx desc{d}_vl_strip bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_vl_strip".
// parameter: descriptor {d} | stride size 0x20 | range [0, 31]
// port="pif_rpo_desc_vl_strip_i[0]"

// register address for bitfield desc{d}_vl_strip
pub(crate) const fn RPO_DESCDVL_STRIP_ADR(descriptor: u32) -> u32 {
    0x00005b08 + descriptor * 0x20
}
// bitmask for bitfield desc{d}_vl_strip
pub(crate) const RPO_DESCDVL_STRIP_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield desc{d}_vl_strip
pub(crate) const RPO_DESCDVL_STRIP_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield desc{d}_vl_strip
pub(crate) const RPO_DESCDVL_STRIP_SHIFT: u32 = 29;
// width of bitfield desc{d}_vl_strip
pub(crate) const RPO_DESCDVL_STRIP_WIDTH: u32 = 1;
// default value of bitfield desc{d}_vl_strip
pub(crate) const RPO_DESCDVL_STRIP_DEFAULT: u32 = 0x0;

// rx l4_chk_en bitfield definitions
// preprocessor definitions for the bitfield "l4_chk_en".
// port="pif_rpo_l4_chk_en_i"

// register address for bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_ADR: u32 = 0x00005580;
// bitmask for bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_SHIFT: u32 = 0;
// width of bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_WIDTH: u32 = 1;
// default value of bitfield l4_chk_en
pub(crate) const RPOL4CHK_EN_DEFAULT: u32 = 0x0;

// RX outer_vl_ins_mode Bitfield Definitions
// Preprocessor definitions for the bitfield "outer_vl_ins_mode".
// PORT="pif_rpo_outer_vl_mode_i"

// Register address for bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_ADR: u32 = 0x00005580;
// Bitmask for bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_MSK: u32 = 0x00000004;
// Inverted bitmask for bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_MSKN: u32 = 0xFFFFFFFB;
// Lower bit position of bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_SHIFT: u32 = 2;
// Width of bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_WIDTH: u32 = 1;
// Default value of bitfield outer_vl_ins_mode
pub(crate) const RPO_OUTER_VL_INS_MODE_DEFAULT: u32 = 0x0;

// rx reg_res_dsbl bitfield definitions
// preprocessor definitions for the bitfield "reg_res_dsbl".
// port="pif_rx_reg_res_dsbl_i"

// register address for bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_ADR: u32 = 0x00005000;
// bitmask for bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_SHIFT: u32 = 29;
// width of bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_WIDTH: u32 = 1;
// default value of bitfield reg_res_dsbl
pub(crate) const RX_REG_RES_DSBL_DEFAULT: u32 = 0x1;

// tx dca{d}_cpuid[7:0] bitfield definitions
// preprocessor definitions for the bitfield "dca{d}_cpuid[7:0]".
// parameter: dca {d} | stride size 0x4 | range [0, 31]
// port="pif_tdm_dca0_cpuid_i[7:0]"

// register address for bitfield dca{d}_cpuid[7:0]
pub(crate) const fn TDM_DCADCPUID_ADR(dca: u32) -> u32 {
    0x00008400 + dca * 0x4
}
// bitmask for bitfield dca{d}_cpuid[7:0]
pub(crate) const TDM_DCADCPUID_MSK: u32 = 0x000000ff;
// inverted bitmask for bitfield dca{d}_cpuid[7:0]
pub(crate) const TDM_DCADCPUID_MSKN: u32 = 0xffffff00;
// lower bit position of bitfield dca{d}_cpuid[7:0]
pub(crate) const TDM_DCADCPUID_SHIFT: u32 = 0;
// width of bitfield dca{d}_cpuid[7:0]
pub(crate) const TDM_DCADCPUID_WIDTH: u32 = 8;
// default value of bitfield dca{d}_cpuid[7:0]
pub(crate) const TDM_DCADCPUID_DEFAULT: u32 = 0x0;

// tx lso_en[1f:0] bitfield definitions
// preprocessor definitions for the bitfield "lso_en[1f:0]".
// port="pif_tdm_lso_en_i[31:0]"

// register address for bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_ADR: u32 = 0x00007810;
// bitmask for bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_MSKN: u32 = 0x00000000;
// lower bit position of bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_SHIFT: u32 = 0;
// width of bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_WIDTH: u32 = 32;
// default value of bitfield lso_en[1f:0]
pub(crate) const TDM_LSO_EN_DEFAULT: u32 = 0x0;

// tx dca_en bitfield definitions
// preprocessor definitions for the bitfield "dca_en".
// port="pif_tdm_dca_en_i"

// register address for bitfield dca_en
pub(crate) const TDM_DCA_EN_ADR: u32 = 0x00008480;
// bitmask for bitfield dca_en
pub(crate) const TDM_DCA_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield dca_en
pub(crate) const TDM_DCA_EN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield dca_en
pub(crate) const TDM_DCA_EN_SHIFT: u32 = 31;
// width of bitfield dca_en
pub(crate) const TDM_DCA_EN_WIDTH: u32 = 1;
// default value of bitfield dca_en
pub(crate) const TDM_DCA_EN_DEFAULT: u32 = 0x1;

// tx dca_mode[3:0] bitfield definitions
// preprocessor definitions for the bitfield "dca_mode[3:0]".
// port="pif_tdm_dca_mode_i[3:0]"

// register address for bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_ADR: u32 = 0x00008480;
// bitmask for bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_MSK: u32 = 0x0000000f;
// inverted bitmask for bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_MSKN: u32 = 0xfffffff0;
// lower bit position of bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_SHIFT: u32 = 0;
// width of bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_WIDTH: u32 = 4;
// default value of bitfield dca_mode[3:0]
pub(crate) const TDM_DCA_MODE_DEFAULT: u32 = 0x0;

// tx dca{d}_desc_en bitfield definitions
// preprocessor definitions for the bitfield "dca{d}_desc_en".
// parameter: dca {d} | stride size 0x4 | range [0, 31]
// port="pif_tdm_dca_desc_en_i[0]"

// register address for bitfield dca{d}_desc_en
pub(crate) const fn TDM_DCADDESC_EN_ADR(dca: u32) -> u32 {
    0x00008400 + dca * 0x4
}
// bitmask for bitfield dca{d}_desc_en
pub(crate) const TDM_DCADDESC_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield dca{d}_desc_en
pub(crate) const TDM_DCADDESC_EN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield dca{d}_desc_en
pub(crate) const TDM_DCADDESC_EN_SHIFT: u32 = 31;
// width of bitfield dca{d}_desc_en
pub(crate) const TDM_DCADDESC_EN_WIDTH: u32 = 1;
// default value of bitfield dca{d}_desc_en
pub(crate) const TDM_DCADDESC_EN_DEFAULT: u32 = 0x0;

// tx desc{d}_en bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_en".
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
// port="pif_tdm_desc_en_i[0]"

// register address for bitfield desc{d}_en
pub(crate) const fn TDM_DESCDEN_ADR(descriptor: u32) -> u32 {
    0x00007c08 + descriptor * 0x40
}
// bitmask for bitfield desc{d}_en
pub(crate) const TDM_DESCDEN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield desc{d}_en
pub(crate) const TDM_DESCDEN_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield desc{d}_en
pub(crate) const TDM_DESCDEN_SHIFT: u32 = 31;
// width of bitfield desc{d}_en
pub(crate) const TDM_DESCDEN_WIDTH: u32 = 1;
// default value of bitfield desc{d}_en
pub(crate) const TDM_DESCDEN_DEFAULT: u32 = 0x0;

// tx desc{d}_hd[c:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_hd[c:0]".
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
// port="tdm_pif_desc0_hd_o[12:0]"

// register address for bitfield desc{d}_hd[c:0]
pub(crate) const fn TDM_DESCDHD_ADR(descriptor: u32) -> u32 {
    0x00007c0c + descriptor * 0x40
}
// bitmask for bitfield desc{d}_hd[c:0]
pub(crate) const TDM_DESCDHD_MSK: u32 = 0x00001fff;
// inverted bitmask for bitfield desc{d}_hd[c:0]
pub(crate) const TDM_DESCDHD_MSKN: u32 = 0xffffe000;
// lower bit position of bitfield desc{d}_hd[c:0]
pub(crate) const TDM_DESCDHD_SHIFT: u32 = 0;
// width of bitfield desc{d}_hd[c:0]
pub(crate) const TDM_DESCDHD_WIDTH: u32 = 13;

// tx desc{d}_len[9:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_len[9:0]".
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
// port="pif_tdm_desc0_len_i[9:0]"

// register address for bitfield desc{d}_len[9:0]
pub(crate) const fn TDM_DESCDLEN_ADR(descriptor: u32) -> u32 {
    0x00007c08 + descriptor * 0x40
}
// bitmask for bitfield desc{d}_len[9:0]
pub(crate) const TDM_DESCDLEN_MSK: u32 = 0x00001ff8;
// inverted bitmask for bitfield desc{d}_len[9:0]
pub(crate) const TDM_DESCDLEN_MSKN: u32 = 0xffffe007;
// lower bit position of bitfield desc{d}_len[9:0]
pub(crate) const TDM_DESCDLEN_SHIFT: u32 = 3;
// width of bitfield desc{d}_len[9:0]
pub(crate) const TDM_DESCDLEN_WIDTH: u32 = 10;
// default value of bitfield desc{d}_len[9:0]
pub(crate) const TDM_DESCDLEN_DEFAULT: u32 = 0x0;

// tx int_desc_wrb_en bitfield definitions
// preprocessor definitions for the bitfield "int_desc_wrb_en".
// port="pif_tdm_int_desc_wrb_en_i"

// register address for bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_ADR: u32 = 0x00007b40;
// bitmask for bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_MSK: u32 = 0x00000002;
// inverted bitmask for bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_MSKN: u32 = 0xfffffffd;
// lower bit position of bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_SHIFT: u32 = 1;
// width of bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_WIDTH: u32 = 1;
// default value of bitfield int_desc_wrb_en
pub(crate) const TDM_INT_DESC_WRB_EN_DEFAULT: u32 = 0x0;

// tx desc{d}_wrb_thresh[6:0] bitfield definitions
// preprocessor definitions for the bitfield "desc{d}_wrb_thresh[6:0]".
// parameter: descriptor {d} | stride size 0x40 | range [0, 31]
// port="pif_tdm_desc0_wrb_thresh_i[6:0]"

// register address for bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const fn TDM_DESCDWRB_THRESH_ADR(descriptor: u32) -> u32 {
    0x00007c18 + descriptor * 0x40
}
// bitmask for bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const TDM_DESCDWRB_THRESH_MSK: u32 = 0x00007f00;
// inverted bitmask for bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const TDM_DESCDWRB_THRESH_MSKN: u32 = 0xffff80ff;
// lower bit position of bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const TDM_DESCDWRB_THRESH_SHIFT: u32 = 8;
// width of bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const TDM_DESCDWRB_THRESH_WIDTH: u32 = 7;
// default value of bitfield desc{d}_wrb_thresh[6:0]
pub(crate) const TDM_DESCDWRB_THRESH_DEFAULT: u32 = 0x0;

// tx lso_tcp_flag_first[b:0] bitfield definitions
// preprocessor definitions for the bitfield "lso_tcp_flag_first[b:0]".
// port="pif_thm_lso_tcp_flag_first_i[11:0]"

// register address for bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_ADR: u32 = 0x00007820;
// bitmask for bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_MSK: u32 = 0x00000fff;
// inverted bitmask for bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_MSKN: u32 = 0xfffff000;
// lower bit position of bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_SHIFT: u32 = 0;
// width of bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_WIDTH: u32 = 12;
// default value of bitfield lso_tcp_flag_first[b:0]
pub(crate) const THM_LSO_TCP_FLAG_FIRST_DEFAULT: u32 = 0x0;

// tx lso_tcp_flag_last[b:0] bitfield definitions
// preprocessor definitions for the bitfield "lso_tcp_flag_last[b:0]".
// port="pif_thm_lso_tcp_flag_last_i[11:0]"

// register address for bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_ADR: u32 = 0x00007824;
// bitmask for bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_MSK: u32 = 0x00000fff;
// inverted bitmask for bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_MSKN: u32 = 0xfffff000;
// lower bit position of bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_SHIFT: u32 = 0;
// width of bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_WIDTH: u32 = 12;
// default value of bitfield lso_tcp_flag_last[b:0]
pub(crate) const THM_LSO_TCP_FLAG_LAST_DEFAULT: u32 = 0x0;

// tx lso_tcp_flag_mid[b:0] bitfield definitions
// preprocessor definitions for the bitfield "lso_tcp_flag_mid[b:0]".
// port="pif_thm_lso_tcp_flag_mid_i[11:0]"

// Register address for bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_ADR: u32 = 0x00005598;
// Bitmask for bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_MSKN: u32 = 0x00000000;
// Lower bit position of bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_SHIFT: u32 = 0;
// Width of bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_WIDTH: u32 = 32;
// Default value of bitfield lro_rsc_max[1F:0]
pub(crate) const RPO_LRO_RSC_MAX_DEFAULT: u32 = 0x0;

// RX lro_en[1F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_en[1F:0]".
// PORT="pif_rpo_lro_en_i[31:0]"

// Register address for bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_ADR: u32 = 0x00005590;
// Bitmask for bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_MSK: u32 = 0xFFFFFFFF;
// Inverted bitmask for bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_MSKN: u32 = 0x00000000;
// Lower bit position of bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_SHIFT: u32 = 0;
// Width of bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_WIDTH: u32 = 32;
// Default value of bitfield lro_en[1F:0]
pub(crate) const RPO_LRO_EN_DEFAULT: u32 = 0x0;

// RX lro_ptopt_en Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_ptopt_en".
// PORT="pif_rpo_lro_ptopt_en_i"

// Register address for bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_ADR: u32 = 0x00005594;
// Bitmask for bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_MSK: u32 = 0x00008000;
// Inverted bitmask for bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_MSKN: u32 = 0xFFFF7FFF;
// Lower bit position of bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_SHIFT: u32 = 15;
// Width of bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_WIDTH: u32 = 1;
// Default value of bitfield lro_ptopt_en
pub(crate) const RPO_LRO_PTOPT_EN_DEFALT: u32 = 0x1;

// RX lro_q_ses_lmt Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_q_ses_lmt".
// PORT="pif_rpo_lro_q_ses_lmt_i[1:0]"

// Register address for bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_ADR: u32 = 0x00005594;
// Bitmask for bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_MSK: u32 = 0x00003000;
// Inverted bitmask for bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_MSKN: u32 = 0xFFFFCFFF;
// Lower bit position of bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_SHIFT: u32 = 12;
// Width of bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_WIDTH: u32 = 2;
// Default value of bitfield lro_q_ses_lmt
pub(crate) const RPO_LRO_QSES_LMT_DEFAULT: u32 = 0x1;

// RX lro_tot_dsc_lmt[1:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_tot_dsc_lmt[1:0]".
// PORT="pif_rpo_lro_tot_dsc_lmt_i[1:0]"

// Register address for bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_ADR: u32 = 0x00005594;
// Bitmask for bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_MSK: u32 = 0x00000060;
// Inverted bitmask for bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_MSKN: u32 = 0xFFFFFF9F;
// Lower bit position of bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_SHIFT: u32 = 5;
// Width of bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_WIDTH: u32 = 2;
// Default value of bitfield lro_tot_dsc_lmt[1:0]
pub(crate) const RPO_LRO_TOT_DSC_LMT_DEFALT: u32 = 0x1;

// RX lro_pkt_min[4:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_pkt_min[4:0]".
// PORT="pif_rpo_lro_pkt_min_i[4:0]"

// Register address for bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_ADR: u32 = 0x00005594;
// Bitmask for bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_MSK: u32 = 0x0000001F;
// Inverted bitmask for bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_MSKN: u32 = 0xFFFFFFE0;
// Lower bit position of bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_SHIFT: u32 = 0;
// Width of bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_WIDTH: u32 = 5;
// Default value of bitfield lro_pkt_min[4:0]
pub(crate) const RPO_LRO_PKT_MIN_DEFAULT: u32 = 0x8;

// Width of bitfield lro{L}_des_max[1:0]
pub(crate) const RPO_LRO_LDES_MAX_WIDTH: u32 = 2;
// Default value of bitfield lro{L}_des_max[1:0]
pub(crate) const RPO_LRO_LDES_MAX_DEFAULT: u32 = 0x0;

// RX lro_tb_div[11:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_tb_div[11:0]".
// PORT="pif_rpo_lro_tb_div_i[11:0]"

// Register address for bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_ADR: u32 = 0x00005620;
// Bitmask for bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_MSK: u32 = 0xFFF00000;
// Inverted bitmask for bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_MSKN: u32 = 0x000FFFFF;
// Lower bit position of bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_SHIFT: u32 = 20;
// Width of bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_WIDTH: u32 = 12;
// Default value of bitfield lro_tb_div[11:0]
pub(crate) const RPO_LRO_TB_DIV_DEFAULT: u32 = 0xC35;

// RX lro_ina_ival[9:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_ina_ival[9:0]".
// PORT="pif_rpo_lro_ina_ival_i[9:0]"

// Register address for bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_ADR: u32 = 0x00005620;
// Bitmask for bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_MSK: u32 = 0x000FFC00;
// Inverted bitmask for bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_MSKN: u32 = 0xFFF003FF;
// Lower bit position of bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_SHIFT: u32 = 10;
// Width of bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_WIDTH: u32 = 10;
// Default value of bitfield lro_ina_ival[9:0]
pub(crate) const RPO_LRO_INA_IVAL_DEFAULT: u32 = 0xA;

// RX lro_max_ival[9:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lro_max_ival[9:0]".
// PORT="pif_rpo_lro_max_ival_i[9:0]"

// Register address for bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_ADR: u32 = 0x00005620;
// Bitmask for bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_MSK: u32 = 0x000003FF;
// Inverted bitmask for bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_MSKN: u32 = 0xFFFFFC00;
// Lower bit position of bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_SHIFT: u32 = 0;
// Width of bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_WIDTH: u32 = 10;
// Default value of bitfield lro_max_ival[9:0]
pub(crate) const RPO_LRO_MAX_IVAL_DEFAULT: u32 = 0x19;

// TX dca{D}_cpuid[7:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "dca{D}_cpuid[7:0]".
// Parameter: DCA {D} | stride size 0x4 | range [0, 31]
// PORT="pif_tdm_dca0_cpuid_i[7:0]"

// Register address for bitfield dca{D}_cpuid[7:0]
pub(crate) const fn TDM_DCA_DCPUID_ADR(dca: u32) -> u32 {
    0x00008400 + dca * 0x4
}
// Bitmask for bitfield dca{D}_cpuid[7:0]
pub(crate) const TDM_DCA_DCPUID_MSK: u32 = 0x000000FF;
// Inverted bitmask for bitfield dca{D}_cpuid[7:0]
pub(crate) const TDM_DCA_DCPUID_MSKN: u32 = 0xFFFFFF00;
// Lower bit position of bitfield dca{D}_cpuid[7:0]
pub(crate) const TDM_DCA_DCPUID_SHIFT: u32 = 0;
// Width of bitfield dca{D}_cpuid[7:0]
pub(crate) const TDM_DCA_DCPUID_WIDTH: u32 = 8;
// Default value of bitfield dca{D}_cpuid[7:0]
pub(crate) const TDM_DCA_DCPUID_DEFAULT: u32 = 0x0;

// TX dca{D}_desc_en Bitfield Definitions
// Preprocessor definitions for the bitfield "dca{D}_desc_en".
// Parameter: DCA {D} | stride size 0x4 | range [0, 31]
// PORT="pif_tdm_dca_desc_en_i[0]"

// Register address for bitfield dca{D}_desc_en
pub(crate) const fn TDM_DCA_DDESC_EN_ADR(dca: u32) -> u32 {
    0x00008400 + dca * 0x4
}
// Bitmask for bitfield dca{D}_desc_en
pub(crate) const TDM_DCA_DDESC_EN_MSK: u32 = 0x80000000;
// Inverted bitmask for bitfield dca{D}_desc_en
pub(crate) const TDM_DCA_DDESC_EN_MSKN: u32 = 0x7FFFFFFF;
// Lower bit position of bitfield dca{D}_desc_en
pub(crate) const TDM_DCA_DDESC_EN_SHIFT: u32 = 31;
// Width of bitfield dca{D}_desc_en
pub(crate) const TDM_DCA_DDESC_EN_WIDTH: u32 = 1;
// Default value of bitfield dca{D}_desc_en
pub(crate) const TDM_DCA_DDESC_EN_DEFAULT: u32 = 0x0;

// TX desc{D}_en Bitfield Definitions
// Preprocessor definitions for the bitfield "desc{D}_en".
// Parameter: descriptor {D} | stride size 0x40 | range [0, 31]
// PORT="pif_tdm_desc_en_i[0]"

// Register address for bitfield desc{D}_en
pub(crate) const fn TDM_DESC_DEN_ADR(descriptor: u32) -> u32 {
    0x00007C08 + descriptor * 0x40
}
// Bitmask for bitfield desc{D}_en
pub(crate) const TDM_DESC_DEN_MSK: u32 = 0x80000000;
// Inverted bitmask for bitfield desc{D}_en
pub(crate) const TDM_DESC_DEN_MSKN: u32 = 0x7FFFFFFF;
// Lower bit position of bitfield desc{D}_en
pub(crate) const TDM_DESC_DEN_SHIFT: u32 = 31;
// Width of bitfield desc{D}_en
pub(crate) const TDM_DESC_DEN_WIDTH: u32 = 1;
// Default value of bitfield desc{D}_en
pub(crate) const TDM_DESC_DEN_DEFAULT: u32 = 0x0;

// TX desc{D}_hd[C:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "desc{D}_hd[C:0]".
// Parameter: descriptor {D} | stride size 0x40 | range [0, 31]
// PORT="tdm_pif_desc0_hd_o[12:0]"

// Register address for bitfield desc{D}_hd[C:0]
pub(crate) const fn TDM_DESC_DHD_ADR(descriptor: u32) -> u32 {
    0x00007C0C + descriptor * 0x40
}
// Bitmask for bitfield desc{D}_hd[C:0]
pub(crate) const TDM_DESC_DHD_MSK: u32 = 0x00001FFF;
// Inverted bitmask for bitfield desc{D}_hd[C:0]
pub(crate) const TDM_DESC_DHD_MSKN: u32 = 0xFFFFE000;
// Lower bit position of bitfield desc{D}_hd[C:0]
pub(crate) const TDM_DESC_DHD_SHIFT: u32 = 0;
// Width of bitfield desc{D}_hd[C:0]
pub(crate) const TDM_DESC_DHD_WIDTH: u32 = 13;

// TX desc{D}_len[9:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "desc{D}_len[9:0]".
// Parameter: descriptor {D} | stride size 0x40 | range [0, 31]
// PORT="pif_tdm_desc0_len_i[9:0]"

// Register address for bitfield desc{D}_len[9:0]
pub(crate) const fn TDM_DESC_DLEN_ADR(descriptor: u32) -> u32 {
    0x00007C08 + descriptor * 0x40
}
// Bitmask for bitfield desc{D}_len[9:0]
pub(crate) const TDM_DESC_DLEN_MSK: u32 = 0x00001FF8;
// Inverted bitmask for bitfield desc{D}_len[9:0]
pub(crate) const TDM_DESC_DLEN_MSKN: u32 = 0xFFFFE007;
// Lower bit position of bitfield desc{D}_len[9:0]
pub(crate) const TDM_DESC_DLEN_SHIFT: u32 = 3;
// Width of bitfield desc{D}_len[9:0]
pub(crate) const TDM_DESC_DLEN_WIDTH: u32 = 10;
// Default value of bitfield desc{D}_len[9:0]
pub(crate) const TDM_DESC_DLEN_DEFAULT: u32 = 0x0;

// TX desc{D}_wrb_thresh[6:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "desc{D}_wrb_thresh[6:0]".
// Parameter: descriptor {D} | stride size 0x40 | range [0, 31]
// PORT="pif_tdm_desc0_wrb_thresh_i[6:0]"

// Register address for bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const fn TDM_DESC_DWRB_THRESH_ADR(descriptor: u32) -> u32 {
    0x00007C18 + descriptor * 0x40
}
// Bitmask for bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const TDM_DESC_DWRB_THRESH_MSK: u32 = 0x00007F00;
// Inverted bitmask for bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const TDM_DESC_DWRB_THRESH_MSKN: u32 = 0xFFFF80FF;
// Lower bit position of bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const TDM_DESC_DWRB_THRESH_SHIFT: u32 = 8;
// Width of bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const TDM_DESC_DWRB_THRESH_WIDTH: u32 = 7;
// Default value of bitfield desc{D}_wrb_thresh[6:0]
pub(crate) const TDM_DESC_DWRB_THRESH_DEFAULT: u32 = 0x0;

// TX tdm_int_mod_en Bitfield Definitions
// Preprocessor definitions for the bitfield "tdm_int_mod_en".
// PORT="pif_tdm_int_mod_en_i"

// Register address for bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_ADR: u32 = 0x00007B40;
// Bitmask for bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_MSK: u32 = 0x00000010;
// Inverted bitmask for bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_MSKN: u32 = 0xFFFFFFEF;
// Lower bit position of bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_SHIFT: u32 = 4;
// Width of bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_WIDTH: u32 = 1;
// Default value of bitfield tdm_int_mod_en
pub(crate) const TDM_INT_MOD_EN_DEFAULT: u32 = 0x0;

// TX lso_tcp_flag_mid[B:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "lso_tcp_flag_mid[B:0]".
// PORT="pif_thm_lso_tcp_flag_mid_i[11:0]"
// register address for bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_ADR: u32 = 0x00007820;
// bitmask for bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_MSK: u32 = 0x0fff0000;
// inverted bitmask for bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_MSKN: u32 = 0xf000ffff;
// lower bit position of bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_SHIFT: u32 = 16;
// width of bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_WIDTH: u32 = 12;
// default value of bitfield lso_tcp_flag_mid[b:0]
pub(crate) const THM_LSO_TCP_FLAG_MID_DEFAULT: u32 = 0x0;

// tx tx_tc_mode bitfield definitions
// preprocessor definitions for the bitfield "tx_tc_mode".
// port="pif_tpb_tx_tc_mode_i,pif_tps_tx_tc_mode_i"

// register address for bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_ADDR: u32 = 0x00007900;
// bitmask for bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_MSK: u32 = 0x00000100;
// inverted bitmask for bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_MSKN: u32 = 0xFFFFFEFF;
// lower bit position of bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_SHIFT: u32 = 8;
// width of bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_WIDTH: u32 = 1;
// default value of bitfield tx_tc_mode
pub(crate) const TPB_TX_TC_MODE_DEFAULT: u32 = 0x0;

// tx tx_desc_rate_mode bitfield definitions
// preprocessor definitions for the bitfield "tx_desc_rate_mode".
// port="pif_tps_desc_rate_mode_i"

// register address for bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_MSK: u32 = 0x00000080;
// inverted bitmask for bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_MSKN: u32 = 0xFFFFFF7F;
// lower bit position of bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_SHIFT: u32 = 7;
// width of bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_WIDTH: u32 = 1;
// default value of bitfield tx_desc_rate_mode
pub(crate) const TPS_TX_DESC_RATE_MODE_DEFAULT: u32 = 0x0;

// tx tx_buf_en bitfield definitions
// preprocessor definitions for the bitfield "tx_buf_en".
// port="pif_tpb_tx_buf_en_i"

// register address for bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_SHIFT: u32 = 0;
// width of bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_WIDTH: u32 = 1;
// default value of bitfield tx_buf_en
pub(crate) const TPB_TX_BUF_EN_DEFAULT: u32 = 0x0;

// tx tx{b}_hi_thresh[c:0] bitfield definitions
// preprocessor definitions for the bitfield "tx{b}_hi_thresh[c:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_tpb_tx0_hi_thresh_i[12:0]"

// register address for bitfield tx{b}_hi_thresh[c:0]
pub(crate) const fn TPB_TXBHI_THRESH_ADR(buffer: u32) -> u32 {
    0x00007914 + buffer * 0x10
}
// bitmask for bitfield tx{b}_hi_thresh[c:0]
pub(crate) const TPB_TXBHI_THRESH_MSK: u32 = 0x1fff0000;
// inverted bitmask for bitfield tx{b}_hi_thresh[c:0]
pub(crate) const TPB_TXBHI_THRESH_MSKN: u32 = 0xe000ffff;
// lower bit position of bitfield tx{b}_hi_thresh[c:0]
pub(crate) const TPB_TXBHI_THRESH_SHIFT: u32 = 16;
// width of bitfield tx{b}_hi_thresh[c:0]
pub(crate) const TPB_TXBHI_THRESH_WIDTH: u32 = 13;
// default value of bitfield tx{b}_hi_thresh[c:0]
pub(crate) const TPB_TXBHI_THRESH_DEFAULT: u32 = 0x0;

// tx tx{b}_lo_thresh[c:0] bitfield definitions
// preprocessor definitions for the bitfield "tx{b}_lo_thresh[c:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_tpb_tx0_lo_thresh_i[12:0]"

// register address for bitfield tx{b}_lo_thresh[c:0]
pub(crate) const fn TPB_TXBLO_THRESH_ADR(buffer: u32) -> u32 {
    0x00007914 + buffer * 0x10
}
// bitmask for bitfield tx{b}_lo_thresh[c:0]
pub(crate) const TPB_TXBLO_THRESH_MSK: u32 = 0x00001fff;
// inverted bitmask for bitfield tx{b}_lo_thresh[c:0]
pub(crate) const TPB_TXBLO_THRESH_MSKN: u32 = 0xffffe000;
// lower bit position of bitfield tx{b}_lo_thresh[c:0]
pub(crate) const TPB_TXBLO_THRESH_SHIFT: u32 = 0;
// width of bitfield tx{b}_lo_thresh[c:0]
pub(crate) const TPB_TXBLO_THRESH_WIDTH: u32 = 13;
// default value of bitfield tx{b}_lo_thresh[c:0]
pub(crate) const TPB_TXBLO_THRESH_DEFAULT: u32 = 0x0;

// tx dma_sys_loopback bitfield definitions
// preprocessor definitions for the bitfield "dma_sys_loopback".
// port="pif_tpb_dma_sys_lbk_i"

// register address for bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_ADR: u32 = 0x00007000;
// bitmask for bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_MSK: u32 = 0x00000040;
// inverted bitmask for bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_MSKN: u32 = 0xffffffbf;
// lower bit position of bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_SHIFT: u32 = 6;
// width of bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_WIDTH: u32 = 1;
// default value of bitfield dma_sys_loopback
pub(crate) const TPB_DMA_SYS_LBK_DEFAULT: u32 = 0x0;

// tx dma_net_loopback bitfield definitions
// preprocessor definitions for the bitfield "dma_net_loopback".
// port="pif_tpb_dma_net_lbk_i"

// register address for bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_ADR: u32 = 0x00007000;
// bitmask for bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_MSK: u32 = 0x00000010;
// inverted bitmask for bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_MSKN: u32 = 0xffffffef;
// lower bit position of bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_SHIFT: u32 = 4;
// width of bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_WIDTH: u32 = 1;
// default value of bitfield dma_net_loopback
pub(crate) const TPB_DMA_NET_LBK_DEFAULT: u32 = 0x0;

// tx tx{b}_buf_size[7:0] bitfield definitions
// preprocessor definitions for the bitfield "tx{b}_buf_size[7:0]".
// parameter: buffer {b} | stride size 0x10 | range [0, 7]
// port="pif_tpb_tx0_buf_size_i[7:0]"

// register address for bitfield tx{b}_buf_size[7:0]
pub(crate) const fn TPB_TXBBUF_SIZE_ADR(buffer: u32) -> u32 {
    0x00007910 + buffer * 0x10
}
// bitmask for bitfield tx{b}_buf_size[7:0]
pub(crate) const TPB_TXBBUF_SIZE_MSK: u32 = 0x000000ff;
// inverted bitmask for bitfield tx{b}_buf_size[7:0]
pub(crate) const TPB_TXBBUF_SIZE_MSKN: u32 = 0xffffff00;
// lower bit position of bitfield tx{b}_buf_size[7:0]
pub(crate) const TPB_TXBBUF_SIZE_SHIFT: u32 = 0;
// width of bitfield tx{b}_buf_size[7:0]
pub(crate) const TPB_TXBBUF_SIZE_WIDTH: u32 = 8;
// default value of bitfield tx{b}_buf_size[7:0]
pub(crate) const TPB_TXBBUF_SIZE_DEFAULT: u32 = 0x0;

// tx tx_scp_ins_en bitfield definitions
// preprocessor definitions for the bitfield "tx_scp_ins_en".
// port="pif_tpb_scp_ins_en_i"

// register address for bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_MSK: u32 = 0x00000004;
// inverted bitmask for bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_MSKN: u32 = 0xfffffffb;
// lower bit position of bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_SHIFT: u32 = 2;
// width of bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_WIDTH: u32 = 1;
// default value of bitfield tx_scp_ins_en
pub(crate) const TPB_TX_SCP_INS_EN_DEFAULT: u32 = 0x0;

// tx tx_clk_gate_en bitfield definitions
// preprocessor definitions for the bitfield "tx_clk_gate_en".
// port="pif_tpb_clk_gate_en_i"

// register address for bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_ADR: u32 = 0x00007900;
// bitmask for bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_MSK: u32 = 0x00000010;
// inverted bitmask for bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_MSKN: u32 = 0xffffffef;
// lower bit position of bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_SHIFT: u32 = 4;
// width of bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_WIDTH: u32 = 1;
// default value of bitfield tx_clk_gate_en
pub(crate) const TPB_TX_CLK_GATE_EN_DEFAULT: u32 = 0x1;

// tx ipv4_chk_en bitfield definitions
// preprocessor definitions for the bitfield "ipv4_chk_en".
// port="pif_tpo_ipv4_chk_en_i"

// register address for bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_ADR: u32 = 0x00007800;
// bitmask for bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_MSK: u32 = 0x00000002;
// inverted bitmask for bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_MSKN: u32 = 0xfffffffd;
// lower bit position of bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_SHIFT: u32 = 1;
// width of bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_WIDTH: u32 = 1;
// default value of bitfield ipv4_chk_en
pub(crate) const TPO_IPV4CHK_EN_DEFAULT: u32 = 0x0;

// tx l4_chk_en bitfield definitions
// preprocessor definitions for the bitfield "l4_chk_en".
// port="pif_tpo_l4_chk_en_i"

// register address for bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_ADR: u32 = 0x00007800;
// bitmask for bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_SHIFT: u32 = 0;
// width of bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_WIDTH: u32 = 1;
// default value of bitfield l4_chk_en
pub(crate) const TPOL4CHK_EN_DEFAULT: u32 = 0x0;

// tx pkt_sys_loopback bitfield definitions
// preprocessor definitions for the bitfield "pkt_sys_loopback".
// port="pif_tpo_pkt_sys_lbk_i"

// register address for bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_ADR: u32 = 0x00007000;
// bitmask for bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_MSK: u32 = 0x00000080;
// inverted bitmask for bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_MSKN: u32 = 0xffffff7f;
// lower bit position of bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_SHIFT: u32 = 7;
// width of bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_WIDTH: u32 = 1;
// default value of bitfield pkt_sys_loopback
pub(crate) const TPO_PKT_SYS_LBK_DEFAULT: u32 = 0x0;

// tx data_tc_arb_mode bitfield definitions
// preprocessor definitions for the bitfield "data_tc_arb_mode".
// port="pif_tps_data_tc_arb_mode_i"

// register address for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_ADR: u32 = 0x00007100;
// bitmask for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_SHIFT: u32 = 0;
// width of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_WIDTH: u32 = 1;
// default value of bitfield data_tc_arb_mode
pub(crate) const TPS_DATA_TC_ARB_MODE_DEFAULT: u32 = 0x0;

// tx desc{r}_rate_en bitfield definitions
// preprocessor definitions for the bitfield "desc{r}_rate_en".
// port="pif_tps_desc_rate_en_i[0]"

// register address for bitfield desc{r}_rate_en
pub(crate) const fn TPS_DESC_RATE_EN_ADR(desc: u32) -> u32 {
    0x00007408 + desc * 0x10
}
// bitmask for bitfield desc{r}_rate_en
pub(crate) const TPS_DESC_RATE_EN_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield desc{r}_rate_en
pub(crate) const TPS_DESC_RATE_EN_MSKN: u32 = 0x7FFFFFFF;
// lower bit position of bitfield desc{r}_rate_en
pub(crate) const TPS_DESC_RATE_EN_SHIFT: u32 = 31;
// width of bitfield desc{r}_rate_en
pub(crate) const TPS_DESC_RATE_EN_WIDTH: u32 = 1;
// default value of bitfield desc{r}_rate_en
pub(crate) const TPS_DESC_RATE_EN_DEFAULT: u32 = 0x0;

// tx desc{r}_rate_x bitfield definitions
// preprocessor definitions for the bitfield "desc{r}_rate_x".
// port="pif_tps_desc0_rate_x"
// register address for bitfield desc{r}_rate_x
pub(crate) const fn TPS_DESC_RATE_X_ADR(desc: u32) -> u32 {
    0x00007408 + desc * 0x10
}
// bitmask for bitfield desc{r}_rate_x
pub(crate) const TPS_DESC_RATE_X_MSK: u32 = 0x03FF0000;
// inverted bitmask for bitfield desc{r}_rate_x
pub(crate) const TPS_DESC_RATE_X_MSKN: u32 = 0xFC00FFFF;
// lower bit position of bitfield desc{r}_rate_x
pub(crate) const TPS_DESC_RATE_X_SHIFT: u32 = 16;
// width of bitfield desc{r}_rate_x
pub(crate) const TPS_DESC_RATE_X_WIDTH: u32 = 10;
// default value of bitfield desc{r}_rate_x
pub(crate) const TPS_DESC_RATE_X_DEFAULT: u32 = 0x0;

// tx desc{r}_rate_y bitfield definitions
// preprocessor definitions for the bitfield "desc{r}_rate_y".
// port="pif_tps_desc0_rate_y"
// register address for bitfield desc{r}_rate_y
pub(crate) const fn TPS_DESC_RATE_Y_ADR(desc: u32) -> u32 {
    0x00007408 + desc * 0x10
}
// bitmask for bitfield desc{r}_rate_y
pub(crate) const TPS_DESC_RATE_Y_MSK: u32 = 0x00003FFF;
// inverted bitmask for bitfield desc{r}_rate_y
pub(crate) const TPS_DESC_RATE_Y_MSKN: u32 = 0xFFFFC000;
// lower bit position of bitfield desc{r}_rate_y
pub(crate) const TPS_DESC_RATE_Y_SHIFT: u32 = 0;
// width of bitfield desc{r}_rate_y
pub(crate) const TPS_DESC_RATE_Y_WIDTH: u32 = 14;
// default value of bitfield desc{r}_rate_y
pub(crate) const TPS_DESC_RATE_Y_DEFAULT: u32 = 0x0;

// tx desc_rate_ta_rst bitfield definitions
// preprocessor definitions for the bitfield "desc_rate_ta_rst".
// port="pif_tps_desc_rate_ta_rst_i"

// register address for bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_ADR: u32 = 0x00007310;
// bitmask for bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_MSK: u32 = 0x80000000;
// inverted bitmask for bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_MSKN: u32 = 0x7fffffff;
// lower bit position of bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_SHIFT: u32 = 31;
// width of bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_WIDTH: u32 = 1;
// default value of bitfield desc_rate_ta_rst
pub(crate) const TPS_DESC_RATE_TA_RST_DEFAULT: u32 = 0x0;

// tx desc_rate_limit[a:0] bitfield definitions
// preprocessor definitions for the bitfield "desc_rate_limit[a:0]".
// port="pif_tps_desc_rate_lim_i[10:0]"

// register address for bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_ADR: u32 = 0x00007310;
// bitmask for bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_MSK: u32 = 0x000007ff;
// inverted bitmask for bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_MSKN: u32 = 0xfffff800;
// lower bit position of bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_SHIFT: u32 = 0;
// width of bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_WIDTH: u32 = 11;
// default value of bitfield desc_rate_limit[a:0]
pub(crate) const TPS_DESC_RATE_LIM_DEFAULT: u32 = 0x0;

// tx desc_tc_arb_mode[1:0] bitfield definitions
// preprocessor definitions for the bitfield "desc_tc_arb_mode[1:0]".
// port="pif_tps_desc_tc_arb_mode_i[1:0]"

// register address for bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_ADR: u32 = 0x00007200;
// bitmask for bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_MSK: u32 = 0x00000003;
// inverted bitmask for bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_MSKN: u32 = 0xfffffffc;
// lower bit position of bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_SHIFT: u32 = 0;
// width of bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_WIDTH: u32 = 2;
// default value of bitfield desc_tc_arb_mode[1:0]
pub(crate) const TPS_DESC_TC_ARB_MODE_DEFAULT: u32 = 0x0;

// tx desc_tc{t}_credit_max[b:0] bitfield definitions
// preprocessor definitions for the bitfield "desc_tc{t}_credit_max[b:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_desc_tc0_credit_max_i[11:0]"

// register address for bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const fn TPS_DESC_TCTCREDIT_MAX_ADR(tc: u32) -> u32 {
    0x00007210 + tc * 0x4
}
// bitmask for bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const TPS_DESC_TCTCREDIT_MAX_MSK: u32 = 0x0fff0000;
// inverted bitmask for bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const TPS_DESC_TCTCREDIT_MAX_MSKN: u32 = 0xf000ffff;
// lower bit position of bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const TPS_DESC_TCTCREDIT_MAX_SHIFT: u32 = 16;
// width of bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const TPS_DESC_TCTCREDIT_MAX_WIDTH: u32 = 12;
// default value of bitfield desc_tc{t}_credit_max[b:0]
pub(crate) const TPS_DESC_TCTCREDIT_MAX_DEFAULT: u32 = 0x0;

// tx desc_tc{t}_weight[8:0] bitfield definitions
// preprocessor definitions for the bitfield "desc_tc{t}_weight[8:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_desc_tc0_weight_i[8:0]"

// register address for bitfield desc_tc{t}_weight[8:0]
pub(crate) const fn TPS_DESC_TCTWEIGHT_ADR(tc: u32) -> u32 {
    0x00007210 + tc * 0x4
}
// bitmask for bitfield desc_tc{t}_weight[8:0]
pub(crate) const TPS_DESC_TCTWEIGHT_MSK: u32 = 0x000001ff;
// inverted bitmask for bitfield desc_tc{t}_weight[8:0]
pub(crate) const TPS_DESC_TCTWEIGHT_MSKN: u32 = 0xfffffe00;
// lower bit position of bitfield desc_tc{t}_weight[8:0]
pub(crate) const TPS_DESC_TCTWEIGHT_SHIFT: u32 = 0;
// width of bitfield desc_tc{t}_weight[8:0]
pub(crate) const TPS_DESC_TCTWEIGHT_WIDTH: u32 = 9;
// default value of bitfield desc_tc{t}_weight[8:0]
pub(crate) const TPS_DESC_TCTWEIGHT_DEFAULT: u32 = 0x0;

// tx desc_vm_arb_mode bitfield definitions
// preprocessor definitions for the bitfield "desc_vm_arb_mode".
// port="pif_tps_desc_vm_arb_mode_i"

// register address for bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_ADR: u32 = 0x00007300;
// bitmask for bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_MSK: u32 = 0x00000001;
// inverted bitmask for bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_MSKN: u32 = 0xfffffffe;
// lower bit position of bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_SHIFT: u32 = 0;
// width of bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_WIDTH: u32 = 1;
// default value of bitfield desc_vm_arb_mode
pub(crate) const TPS_DESC_VM_ARB_MODE_DEFAULT: u32 = 0x0;

// tx data_tc{t}_credit_max[b:0] bitfield definitions
// preprocessor definitions for the bitfield "data_tc{t}_credit_max[b:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_data_tc0_credit_max_i[11:0]"

// register address for bitfield data_tc{t}_credit_max[b:0]
pub(crate) const fn TPS_DATA_TCTCREDIT_MAX_ADR(tc: u32) -> u32 {
    0x00007110 + tc * 0x4
}
// bitmask for bitfield data_tc{t}_credit_max[b:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_MSK: u32 = 0x0fff0000;
// inverted bitmask for bitfield data_tc{t}_credit_max[b:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_MSKN: u32 = 0xf000ffff;
// lower bit position of bitfield data_tc{t}_credit_max[b:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_SHIFT: u32 = 16;
// width of bitfield data_tc{t}_credit_max[b:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_WIDTH: u32 = 12;
// default value of bitfield data_tc{t}_credit_max[b:0]
pub(crate) const TPS_DATA_TCTCREDIT_MAX_DEFAULT: u32 = 0x0;

// tx data_tc{t}_weight[8:0] bitfield definitions
// preprocessor definitions for the bitfield "data_tc{t}_weight[8:0]".
// parameter: tc {t} | stride size 0x4 | range [0, 7]
// port="pif_tps_data_tc0_weight_i[8:0]"

// register address for bitfield data_tc{t}_weight[8:0]
pub(crate) const fn TPS_DATA_TCTWEIGHT_ADR(tc: u32) -> u32 {
    0x00007110 + tc * 0x4
}
// bitmask for bitfield data_tc{t}_weight[8:0]
pub(crate) const TPS_DATA_TCTWEIGHT_MSK: u32 = 0x000001ff;
// inverted bitmask for bitfield data_tc{t}_weight[8:0]
pub(crate) const TPS_DATA_TCTWEIGHT_MSKN: u32 = 0xfffffe00;
// lower bit position of bitfield data_tc{t}_weight[8:0]
pub(crate) const TPS_DATA_TCTWEIGHT_SHIFT: u32 = 0;
// width of bitfield data_tc{t}_weight[8:0]
pub(crate) const TPS_DATA_TCTWEIGHT_WIDTH: u32 = 9;
// default value of bitfield data_tc{t}_weight[8:0]
pub(crate) const TPS_DATA_TCTWEIGHT_DEFAULT: u32 = 0x0;

// tx reg_res_dsbl bitfield definitions
// preprocessor definitions for the bitfield "reg_res_dsbl".
// port="pif_tx_reg_res_dsbl_i"

// register address for bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_ADR: u32 = 0x00007000;
// bitmask for bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_SHIFT: u32 = 29;
// width of bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_WIDTH: u32 = 1;
// default value of bitfield reg_res_dsbl
pub(crate) const TX_REG_RES_DSBL_DEFAULT: u32 = 0x1;

// mac_phy register access busy bitfield definitions
// preprocessor definitions for the bitfield "register access busy".
// port="msm_pif_reg_busy_o"

// register address for bitfield register access busy
pub(crate) const MSM_REG_ACCESS_BUSY_ADR: u32 = 0x00004400;
// bitmask for bitfield register access busy
pub(crate) const MSM_REG_ACCESS_BUSY_MSK: u32 = 0x00001000;
// inverted bitmask for bitfield register access busy
pub(crate) const MSM_REG_ACCESS_BUSY_MSKN: u32 = 0xffffefff;
// lower bit position of bitfield register access busy
pub(crate) const MSM_REG_ACCESS_BUSY_SHIFT: u32 = 12;
// width of bitfield register access busy
pub(crate) const MSM_REG_ACCESS_BUSY_WIDTH: u32 = 1;

// mac_phy msm register address[7:0] bitfield definitions
// preprocessor definitions for the bitfield "msm register address[7:0]".
// port="pif_msm_reg_addr_i[7:0]"

// register address for bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_ADR: u32 = 0x00004400;
// bitmask for bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_MSK: u32 = 0x000000ff;
// inverted bitmask for bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_MSKN: u32 = 0xffffff00;
// lower bit position of bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_SHIFT: u32 = 0;
// width of bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_WIDTH: u32 = 8;
// default value of bitfield msm register address[7:0]
pub(crate) const MSM_REG_ADDR_DEFAULT: u32 = 0x0;

// mac_phy register read strobe bitfield definitions
// preprocessor definitions for the bitfield "register read strobe".
// port="pif_msm_reg_rden_i"

// register address for bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_ADR: u32 = 0x00004400;
// bitmask for bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_MSK: u32 = 0x00000200;
// inverted bitmask for bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_MSKN: u32 = 0xfffffdff;
// lower bit position of bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_SHIFT: u32 = 9;
// width of bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_WIDTH: u32 = 1;
// default value of bitfield register read strobe
pub(crate) const MSM_REG_RD_STROBE_DEFAULT: u32 = 0x0;

// mac_phy msm register read data[31:0] bitfield definitions
// preprocessor definitions for the bitfield "msm register read data[31:0]".
// port="msm_pif_reg_rd_data_o[31:0]"

// register address for bitfield msm register read data[31:0]
pub(crate) const MSM_REG_RD_DATA_ADR: u32 = 0x00004408;
// bitmask for bitfield msm register read data[31:0]
pub(crate) const MSM_REG_RD_DATA_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield msm register read data[31:0]
pub(crate) const MSM_REG_RD_DATA_MSKN: u32 = 0x00000000;
// lower bit position of bitfield msm register read data[31:0]
pub(crate) const MSM_REG_RD_DATA_SHIFT: u32 = 0;
// width of bitfield msm register read data[31:0]
pub(crate) const MSM_REG_RD_DATA_WIDTH: u32 = 32;

// mac_phy msm register write data[31:0] bitfield definitions
// preprocessor definitions for the bitfield "msm register write data[31:0]".
// port="pif_msm_reg_wr_data_i[31:0]"

// register address for bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_ADR: u32 = 0x00004404;
// bitmask for bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_MSK: u32 = 0xffffffff;
// inverted bitmask for bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_MSKN: u32 = 0x00000000;
// lower bit position of bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_SHIFT: u32 = 0;
// width of bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_WIDTH: u32 = 32;
// default value of bitfield msm register write data[31:0]
pub(crate) const MSM_REG_WR_DATA_DEFAULT: u32 = 0x0;

// mac_phy register write strobe bitfield definitions
// preprocessor definitions for the bitfield "register write strobe".
// port="pif_msm_reg_wren_i"

// register address for bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_ADR: u32 = 0x00004400;
// bitmask for bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_MSK: u32 = 0x00000100;
// inverted bitmask for bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_MSKN: u32 = 0xfffffeff;
// lower bit position of bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_SHIFT: u32 = 8;
// width of bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_WIDTH: u32 = 1;
// default value of bitfield register write strobe
pub(crate) const MSM_REG_WR_STROBE_DEFAULT: u32 = 0x0;

// register address for bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_ADR: u32 = 0x00004628;
// bitmask for bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_MSK: u32 = 0x00000010;
// inverted bitmask for bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_MSKN: u32 = 0xFFFFFFEF;
// lower bit position of bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_SHIFT: u32 = 4;
// width of bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_WIDTH: u32 = 1;
// default value of bitfield PTP Digital Clock Read Enable
pub(crate) const PCS_PTP_CLOCK_READ_ENABLE_DEFAULT: u32 = 0x0;

// register address for ptp counter reading
pub(crate) const fn PCS_PTP_TS_VAL_ADDR(index: u32) -> u32 {
    0x00004900 + index * 0x4
}

// mif soft reset bitfield definitions
// preprocessor definitions for the bitfield "soft reset".
// port="pif_glb_res_i"

// register address for bitfield soft reset
pub(crate) const GLB_SOFT_RES_ADR: u32 = 0x00000000;
// bitmask for bitfield soft reset
pub(crate) const GLB_SOFT_RES_MSK: u32 = 0x00008000;
// inverted bitmask for bitfield soft reset
pub(crate) const GLB_SOFT_RES_MSKN: u32 = 0xffff7fff;
// lower bit position of bitfield soft reset
pub(crate) const GLB_SOFT_RES_SHIFT: u32 = 15;
// width of bitfield soft reset
pub(crate) const GLB_SOFT_RES_WIDTH: u32 = 1;
// default value of bitfield soft reset
pub(crate) const GLB_SOFT_RES_DEFAULT: u32 = 0x0;

// mif register reset disable bitfield definitions
// preprocessor definitions for the bitfield "register reset disable".
// port="pif_glb_reg_res_dsbl_i"

// register address for bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_ADR: u32 = 0x00000000;
// bitmask for bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_MSK: u32 = 0x00004000;
// inverted bitmask for bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_MSKN: u32 = 0xffffbfff;
// lower bit position of bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_SHIFT: u32 = 14;
// width of bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_WIDTH: u32 = 1;
// default value of bitfield register reset disable
pub(crate) const GLB_REG_RES_DIS_DEFAULT: u32 = 0x1;

// tx dma debug control definitions
pub(crate) const TX_DMA_DEBUG_CTL_ADR: u32 = 0x00008920;

// tx dma descriptor base address msw definitions
pub(crate) const fn TX_DMA_DESC_BASE_ADDRMSW_ADR(descriptor: u32) -> u32 {
    0x00007c04 + descriptor * 0x40
}

// tx dma total request limit
pub(crate) const TX_DMA_TOTAL_REQ_LIMIT_ADR: u32 = 0x00007b20;

// tx interrupt moderation control register definitions
// Preprocessor definitions for TX Interrupt Moderation Control Register
// Base Address: 0x00008980
// Parameter: queue {Q} | stride size 0x4 | range [0, 31]

pub(crate) const fn TX_INTR_MODERATION_CTL_ADR(queue: u32) -> u32 {
    0x00008980 + queue * 0x4
}

// pcie reg_res_dsbl bitfield definitions
// preprocessor definitions for the bitfield "reg_res_dsbl".
// port="pif_pci_reg_res_dsbl_i"

// register address for bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_ADR: u32 = 0x00001000;
// bitmask for bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_MSK: u32 = 0x20000000;
// inverted bitmask for bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_MSKN: u32 = 0xdfffffff;
// lower bit position of bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_SHIFT: u32 = 29;
// width of bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_WIDTH: u32 = 1;
// default value of bitfield reg_res_dsbl
pub(crate) const PCI_REG_RES_DSBL_DEFAULT: u32 = 0x1;

// PCI core control register
pub(crate) const PCI_REG_CONTROL6_ADR: u32 = 0x1014;

// global microprocessor scratch pad definitions
pub(crate) const fn GLB_CPU_SCRATCH_SCP_ADR(scratch_scp: u32) -> u32 {
    0x00000300 + scratch_scp * 0x4
}

// register address for bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_ADR: u32 = 0x00000404;
// bitmask for bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_MSK: u32 = 0x00000002;
// inverted bitmask for bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_MSKN: u32 = 0xFFFFFFFD;
// lower bit position of bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_SHIFT: u32 = 1;
// width of bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_WIDTH: u32 = 1;
// default value of bitfield uP Force Interrupt
pub(crate) const MCP_UP_FORCE_INTERRUPT_DEFAULT: u32 = 0x0;

// Preprocessor definitions for Global MDIO Interfaces
// Address: 0x00000280 + 0x4 * Number of interface
pub(crate) const GLB_MDIO_IFACE_ADDR_BEGIN: u32 = 0x00000280;

pub(crate) const fn GLB_MDIO_IFACE_N_ADR(number: u32) -> u32 {
    GLB_MDIO_IFACE_ADDR_BEGIN + ((number - 1) * 0x4)
}

// MIF MDIO Busy Bitfield Definitions
// Preprocessor definitions for the bitfield "MDIO Busy".
// PORT="mdio_pif_busy_o"

// Register address for bitfield MDIO Busy
pub(crate) const MDIO_BUSY_ADR: u32 = 0x00000284;
// Bitmask for bitfield MDIO Busy
pub(crate) const MDIO_BUSY_MSK: u32 = 0x80000000;
// Inverted bitmask for bitfield MDIO Busy
pub(crate) const MDIO_BUSY_MSKN: u32 = 0x7FFFFFFF;
// Lower bit position of bitfield MDIO Busy
pub(crate) const MDIO_BUSY_SHIFT: u32 = 31;
// Width of bitfield MDIO Busy
pub(crate) const MDIO_BUSY_WIDTH: u32 = 1;

// MIF MDIO Execute Operation Bitfield Definitions
// Preprocessor definitions for the bitfield "MDIO Execute Operation".
// PORT="pif_mdio_op_start_i"

// Register address for bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_ADR: u32 = 0x00000284;
// Bitmask for bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_MSK: u32 = 0x00008000;
// Inverted bitmask for bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_MSKN: u32 = 0xFFFF7FFF;
// Lower bit position of bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_SHIFT: u32 = 15;
// Width of bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_WIDTH: u32 = 1;
// Default value of bitfield MDIO Execute Operation
pub(crate) const MDIO_EXECUTE_OPERATION_DEFAULT: u32 = 0x0;

// MIF Op Mode [1:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "Op Mode [1:0]".
// PORT="pif_mdio_mode_i[1:0]"

// Register address for bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_ADR: u32 = 0x00000284;
// Bitmask for bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_MSK: u32 = 0x00003000;
// Inverted bitmask for bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_MSKN: u32 = 0xFFFFCFFF;
// Lower bit position of bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_SHIFT: u32 = 12;
// Width of bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_WIDTH: u32 = 2;
// Default value of bitfield Op Mode [1:0]
pub(crate) const MDIO_OP_MODE_DEFAULT: u32 = 0x0;

// MIF PHY address Bitfield Definitions
// Preprocessor definitions for the bitfield "PHY address".
// PORT="pif_mdio_phy_addr_i[9:0]"

// Register address for bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_ADR: u32 = 0x00000284;
// Bitmask for bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_MSK: u32 = 0x000003FF;
// Inverted bitmask for bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_MSKN: u32 = 0xFFFFFC00;
// Lower bit position of bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_SHIFT: u32 = 0;
// Width of bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_WIDTH: u32 = 10;
// Default value of bitfield PHY address
pub(crate) const MDIO_PHY_ADDRESS_DEFAULT: u32 = 0x0;

// MIF MDIO WriteData [F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "MDIO WriteData [F:0]".
// PORT="pif_mdio_wdata_i[15:0]"

// Register address for bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_ADR: u32 = 0x00000288;
// Bitmask for bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_MSK: u32 = 0x0000FFFF;
// Inverted bitmask for bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_MSKN: u32 = 0xFFFF0000;
// Lower bit position of bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_SHIFT: u32 = 0;
// Width of bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_WIDTH: u32 = 16;
// Default value of bitfield MDIO WriteData [F:0]
pub(crate) const MDIO_WRITE_DATA_DEFAULT: u32 = 0x0;

// MIF MDIO Address [F:0] Bitfield Definitions
// Preprocessor definitions for the bitfield "MDIO Address [F:0]".
// PORT="pif_mdio_addr_i[15:0]"

// Register address for bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_ADR: u32 = 0x0000028C;
// Bitmask for bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_MSK: u32 = 0x0000FFFF;
// Inverted bitmask for bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_MSKN: u32 = 0xFFFF0000;
// Lower bit position of bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_SHIFT: u32 = 0;
// Width of bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_WIDTH: u32 = 16;
// Default value of bitfield MDIO Address [F:0]
pub(crate) const MDIO_ADDRESS_DEFAULT: u32 = 0x0;

pub(crate) const MIF_RESET_TIMEOUT_ADR: u32 = 0x00000348;

pub(crate) const FW_SM_MDIO: u32 = 0x0;
pub(crate) const FW_SM_RAM: u32 = 0x2;
pub(crate) const FW_SM_RESET1: u32 = 0x3;
pub(crate) const FW_SM_RESET2: u32 = 0x4;
